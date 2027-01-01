# Giden sistem postası (msmtp relay)

Bu belge, CloudPanel host'undan çıkan **sistem postasını** (cron, systemd
`OnFailure`, root/`mail`/`sendmail`) uygulamanın kullandığı SMTP ayarlarına
bağlayan msmtp kurulumunu anlatır. Kapsam yalnızca **giden** postadır; host
üzerinde gelen posta dinleyicisi, MX kaydı veya `:25` inbound servisi yoktur.

## Mimari

```
cron / systemd OnFailure / root / bsd-mailx "mail"
        │  (sendmail arayüzü)
        ▼
/usr/sbin/sendmail ──> msmtp (msmtp-mta shim)
        │  /etc/msmtprc (0600 root) + /etc/aliases (root → admin)
        ▼
   SMTP relay (587 STARTTLS / 465 implicit TLS)
```

| Bileşen | Yol | Görev |
|---|---|---|
| Kimlik bilgileri | `/etc/cloudpanel-control/smtp.env` (0600, `controlapi`) | `SMTP_USER` + `SMTP_PASSWORD`; API mailer ile ortak |
| Relay ayarları | PostgreSQL `mail_settings` satırı | Host, port, mod, from, TLS doğrulama; admin UI'dan yönetilir |
| msmtp yapılandırması | `/etc/msmtprc` (0600 root) | İki kaynaktan üretilir, elle düzenlenmez |
| Alias | `/etc/aliases` yönetilen blok | `root:` → `ADMIN_EMAIL` (yoksa from adresi) |
| sendmail shim | `/usr/sbin/sendmail` → `msmtp` (`msmtp-mta`) | `mail`, cron, systemd uyumluluğu |
| Bildirim yardımcısı | `/usr/local/sbin/cloudpanel-mail-notify` | Unit hatasını journal ile postalar |
| Drop-in | `/etc/systemd/system/cloudpanel-alert@.service.d/10-mail.conf` | `cloudpanel-alert@`'a posta adımı ekler |
| Test aracı | `/usr/local/sbin/cloudpanel-mail-test-send` | `--sink` / `--system` doğrulaması |
| Debug sink | `/usr/local/lib/cloudpanel/mail/debug-sink.py` | 127.0.0.1 üzerinde sahte SMTP |

Tasarım kuralları:

* **Yalnızca giden.** msmtp bir istemcidir; socket unit'i, `ListenStream`'i,
  `:25` dinleyicisi yoktur. `ss -ltn` çıktısında msmtp görünmez.
* **İsteğe bağlı.** msmtp kurulu değilse `cloudpanel-mail-notify` sessizce
  çıkar (`exit 0`); platform postasız da çalışır. `install-msmtp.sh --remove`
  tüm posta yapılandırmasını geri alır.
* **Tek kaynak.** Host postası, API mailer'ın kullandığı `mail_settings`
  satırını ve `smtp.env` kimlik bilgilerini okur. Host/port/mod/from UI'da
  değiştiğinde `install-msmtp.sh --install` tekrar çalıştırılır.
* **Sır sızdırmama.** `smtp.env` kabuk tarafından `source` edilmez; katı
  `KEY=VALUE` ayrıştırıcısı kullanılır. Parola argv'ye, stdout'a veya log
  satırına yazılmaz; dry-run çıktısında `password ****` görünür.

### smtp.env sözleşmesi

`control-api` mailer'ı dosyadan **yalnızca** `SMTP_USER` ve `SMTP_PASSWORD`
okur; mod **tam olarak 0600**, sahibi `controlapi` (veya root) olmalıdır, aksi
halde API `smtp_env_permissions` / `smtp_env_owner` hatası verir. Diğer
anahtarlar API tarafından yok sayılır.

`install-msmtp.sh` aynı dosyayı okur ve `mail_settings` satırını `psql` ile
(PostgreSQL'e `postgres` rolüyle, yalnızca okuma) alır:

| Kaynak | Alanlar |
|---|---|
| `mail_settings` | `host`, `port`, `mode` (`starttls`/`ssl`/`plain`), `username`, `from_addr`, `tls_verify` |
| `smtp.env` | `SMTP_USER`, `SMTP_PASSWORD` + isteğe bağlı `ADMIN_EMAIL`, `SMTP_HELO` |

Bootstrap (UI henüz yapılandırılmadıysa) için `smtp.env` içinde
`SMTP_HOST`/`SMTP_PORT`/`SMTP_FROM`/`SMTP_TLS`/`SMTP_TLS_VERIFY` da
verilebilir; **env değeri DB satırını ezer** ve dry-run çıktısı hangi alanların
ezildiğini `env overrides SMTP_HOST,...` olarak yazar. Üretimde bu anahtarları
boş bırakın: iki kaynak ayrışırsa cron postası UI ayarlarından farklı gider.

## Kurulum (deploy)

Ön koşullar:

1. `/etc/cloudpanel-control/smtp.env` mevcut, `0600`, sahibi `controlapi`;
   `SMTP_USER`/`SMTP_PASSWORD` dolu.
2. Admin UI → Mail Settings: host, port, mod, from adresi ve TLS doğrulama
   girilmiş (veya bootstrap için `smtp.env` override'ları).
3. Host'ta `postfix` gibi başka bir MTA `sendmail`'i elinde tutuyorsa kararı
   verin: msmtp'ye geçiş postfix'i kaldırır.

Kesin komutlar:

```bash
# 1) Doğrulama (hiçbir şey yazmaz, paket kurmaz)
sudo ops/mail/install-msmtp.sh --dry-run

# 2) Kurulum; postfix :25 dinliyorsa açık onayla
sudo ops/mail/install-msmtp.sh --install                  # MTA çakışması yoksa
sudo ops/mail/install-msmtp.sh --install --replace-mta    # postfix'i kaldırır

# 3) Yedekli tek komut (dry-run → yedek → kur → gerçek relay testi)
sudo ops/mail/deploy-mail.sh --install --replace-mta

# 4) Kanıt
sudo /usr/local/sbin/cloudpanel-mail-test-send --system
sudo /usr/local/sbin/cloudpanel-mail-test-send --sink --tls   # kimlik bilgisi gerekmez

# Geri alma
sudo ops/mail/install-msmtp.sh --remove
sudo ops/mail/install-msmtp.sh --remove --purge   # paketleri de kaldırır
```

`deploy-mail.sh` önce `/var/backups/cloudpanel-mail/<UTC>/` altına
`/etc/msmtprc`, `/etc/aliases` ve drop-in dizinini kopyalar; çıktıda geri alma
komutunu yazar. Kurulum idempotenttir: aynı girdilerle tekrar çalıştırmak
dosyaları yeniden yazmaz (`msmtprc_changed: false`).

Postfix çakışması: Ubuntu'da `msmtp-mta` ile `postfix` aynı
`mail-transport-agent`'ı sağlar. `install-msmtp.sh --install` postfix kuruluysa
**reddeder**; `--replace-mta` verilmeden paket kaldırılmaz. Kaldırma sonrası
`:25` kapanır, `sendmail` shim'i msmtp olur. Geri dönmek için
`apt-get install postfix`.

## SMTP sağlayıcı örnekleri

Relay alanları admin UI'daki **Mail Settings**'e, kimlik bilgileri
`/etc/cloudpanel-control/smtp.env` dosyasına yazılır (gerçek parolalar repoya
girmez).

### Gmail (uygulama parolası)

UI: host `smtp.gmail.com`, port `587`, mod `starttls`, from `alerts@example.com`,
TLS doğrulama açık.

```ini
# /etc/cloudpanel-control/smtp.env
SMTP_USER=alerts@example.com
SMTP_PASSWORD=<16 haneli uygulama parolası>
ADMIN_EMAIL=admin@example.com
```

Hesap 2FA açıksa normal parola çalışmaz; Google hesabında **App Password**
üretin. Gmail, `From` adresinin hesap/alias olmasını şart koşar; farklı adres
`550` ile reddedilir. Uygulama parolası boşluklu gösterilir; boşlukları
kaldırarak yazın (msmtprc tarafında tırnaklama desteklenir).

### Yandex

UI: host `smtp.yandex.com`, port `465`, mod `ssl`, from `alerts@example.com`.

```ini
SMTP_USER=alerts@example.com
SMTP_PASSWORD=<uygulama parolası>
ADMIN_EMAIL=admin@example.com
```

465 implicit TLS'tir (`tls_starttls off` üretilir). Yandex'te "Uygulama
parolaları" bölümünden üretin; hesap parolası 535 üretir.

### Mailgun

UI: host `smtp.mailgun.org`, port `587`, mod `starttls`, from
`alerts@mg.example.com`.

```ini
SMTP_USER=postmaster@mg.example.com
SMTP_PASSWORD=<SMTP parolası>
ADMIN_EMAIL=admin@example.com
```

`from_addr` alan adı Mailgun'da doğrulanmış olmalıdır; domain doğrulanmamışsa
`550 from-address` döner.

### Resend

UI: host `smtp.resend.com`, port `587`, mod `starttls`, from
`alerts@example.com`.

```ini
SMTP_USER=resend
SMTP_PASSWORD=<API anahtarı>
ADMIN_EMAIL=admin@example.com
```

Kullanıcı adı sabittir: `resend`. `from` alan adı Resend panelinde
doğrulanmış olmalıdır.

## Cron MAILTO politikası

Cron, komut çıktısını `MAILTO` adresine `sendmail` ile gönderir. Policy:

* `/etc/crontab` ve `/etc/cron.d/*` içinde **varsayılan `MAILTO=root`** olmalı;
  `root` alias'ı `/etc/aliases` üzerinden `ADMIN_EMAIL`'e çözülür.
* `MAILTO=""` yalnızca çıktının bilinçli olarak yutulduğu satırlarda kullanılır
  (CloudPanel'in kendi `cron.d/clp` girdileri böyledir). Sessizleştirme,
  hata görünürlüğünü kaldırdığı için yeni cron işlerinde varsayılan değildir.
* Cron çıktısı msmtp'ye `sendmail` shim'i ile gider; ek yapılandırma gerekmez.

Örnek (`/etc/cron.d/cloudpanel-extra`):

```cron
MAILTO=root
30 2 * * * root /usr/local/sbin/cloudpanel-backup run
```

Alias'ı doğrulama:

```bash
getent aliases root          # root: admin@example.com
printf 'Subject: alias test\n\nbody\n' | sendmail -t
journalctl -t cloudpanel-mail-notify -n 20
```

## systemd entegrasyonu

`cloudpanel-alert@.service` monitoring alarmını yazar; drop-in aynı oneshot
birimine posta adımını **ekler** (mevcut `ExecStart` sıfırlanmaz):

```ini
[Service]
ExecStart=-/usr/local/sbin/cloudpanel-mail-notify %i
TimeoutStartSec=120
```

`-` öneki, posta hatasının alarm yardımcısının sonucunu maskelemesini önler.
`cloudpanel-backup.service` ve `cloudpanel-backup-verify.service` zaten
`OnFailure=cloudpanel-alert@%n.service` taşır; zincir şöyledir:

```
backup unit fails → cloudpanel-alert@<unit>.service
                  → cloudpanel-alert-failure (DB alarmı, journal)
                  → cloudpanel-mail-notify (journal + msmtp)
                  → SMTP relay
```

Uçtan uca doğrulama (kurulum sonrası, gerçek relay'e gitmeden debug sink ile):

```bash
# 1) Debug sink'i geçici birim olarak başlat
sudo systemd-run --unit=cloudpanel-mail-sink --collect \
  /usr/bin/python3 /usr/local/lib/cloudpanel/mail/debug-sink.py \
  --port 1025 --count 1 --timeout 120 --outdir /run/cloudpanel-mail-sink

# 2) Bilerek başarısız bir unit çalıştır (OnFailure tetikler)
sudo systemd-run --unit=cloudpanel-backup-selftest --collect \
  --on-failure=cloudpanel-alert@cloudpanel-backup-selftest.service \
  /bin/false

# 3) Alarm ve posta adımını izle
journalctl -u cloudpanel-alert@cloudpanel-backup-selftest.service -n 30
ls /run/cloudpanel-mail-sink
```

Gerçek relay ile doğrulama: `cloudpanel-mail-test-send --system`.

## Debug sink (kimlik bilgisi olmadan kanıt)

`ops/mail/debug-sink.py` yalnızca loopback'e bağlanır, iletiyi iletmez;
`msg-<n>.eml` ve `messages.jsonl` (sha256, subject, rcpt, auth) üretir.

```bash
# Tek satır (venv gerekmez, stdlib)
python3 /usr/local/lib/cloudpanel/mail/debug-sink.py \
  --port 1025 --count 1 --outdir /tmp/mailsink &

# msmtp ile gönder ve hash'i doğrula
sudo /usr/local/sbin/cloudpanel-mail-test-send --sink --keep
```

`--tls` bayrağı STARTTLS + AUTH yolunu da kanıtlar; `aiosmtpd` ve `openssl`
gerektirir (yoksa test atlanır, hata değildir):

```bash
python3 -m venv /tmp/msmtp-test && /tmp/msmtp-test/bin/pip install aiosmtpd
PATH=/tmp/msmtp-test/bin:$PATH sudo -E /usr/local/sbin/cloudpanel-mail-test-send --sink --tls
```

## Testler

```bash
# Statik + yerel teslim testleri (msmtp yoksa teslim testleri skip)
services/control-api/.venv/bin/python -m pytest tests/test_msmtp_setup.py -q

# Konteynerde uçtan uca (paket konteyner içinde kurulur, host'a dokunmaz)
docker run --rm -v "$PWD:/repo:ro" ubuntu:24.04 bash -lc '
  apt-get update -qq && apt-get install -y -qq msmtp msmtp-mta python3 python3-venv openssl ca-certificates
  python3 -m venv /tmp/v && /tmp/v/bin/pip install -q aiosmtpd
  PATH=/tmp/v/bin:$PATH bash /repo/ops/mail/test-send.sh --sink --tls'
```

Statik testler: `0600` mod, parola sızıntısı yokluğu, env dosyasının shell
olarak çalıştırılmaması, shim yolu, alias bloğu, drop-in kablolaması, dry-run'ın
hiçbir şey yazmaması, eksik env'de reddetme, `mail_settings` birleştirmesi.

## Parola rotasyonu

1. Sağlayıcıda yeni uygulama parolası/API anahtarı üretin (eskisini henüz
   iptal etmeyin).
2. `/etc/cloudpanel-control/smtp.env` içindeki `SMTP_PASSWORD` değerini
   güncelleyin (`0600` ve `controlapi` sahipliği korunur).
3. `sudo ops/mail/install-msmtp.sh --install` — `/etc/msmtprc` atomik yenilenir.
4. `sudo /usr/local/sbin/cloudpanel-mail-test-send --system` ile doğrulayın.
5. Eski parolayı sağlayıcıda iptal edin.
6. API mailer dosyayı her gönderimde okur; yeniden başlatma gerekmez. Yine de
   `systemctl restart cloudpanel-control` planlı pencerede güvenli seçenektir.

`deploy-mail.sh` her kurulumda yedek aldığı için geri dönüş tek `install`
komutudur; yedekler `/var/backups/cloudpanel-mail/` altında `0700` durur.

## Sorun giderme

| Belirti | Olası neden | Çözüm |
|---|---|---|
| `535 Authentication credentials invalid` | Yanlış parola, 2FA'lı hesapta normal parola, sağlayıcı "app password" istiyor | Uygulama parolası üretin; `msmtp --serverinfo` ile kimlik doğrulama yöntemini görün |
| `550 from-address not allowed` | `from_addr` alan adı/adres sağlayıcıda doğrulanmamış veya hesap alias'ı değil | From'u doğrulanmış alan adına çevirin (Gmail'de hesap adresi, Mailgun/Resend'de verified domain) |
| `TLS certificate verification failed` | Eksik CA paketi, kurumsal proxy/self-signed relay | `apt-get install ca-certificates`; özel CA'yı `tls_trust_file`'a ekleyin. `tls_verify=0` yalnızca test sink'i içindir |
| `network read error: timed out` | 465'e STARTTLS veya 587'ye implicit TLS denemesi, firewall | 465 → mod `ssl`, 587 → `starttls`; `timeout 30`/`connect_timeout 10` değerlerini koruyun |
| `cannot use a secure authentication method` | TLS olmadan AUTH denemesi | TLS'siz mod yalnızca loopback sink içindir; gerçek relay'de TLS açın |
| `smtp_env_permissions` / `smtp_env_owner` | `smtp.env` 0600 değil veya sahibi `controlapi` değil | `chown controlapi:controlapi /etc/cloudpanel-control/smtp.env && chmod 600 ...` |
| Posta gitti ama kimse görmedi | Alias/MAILTO yanlış, spam | `getent aliases root`, `journalctl -t cloudpanel-mail-notify`, sağlayıcı spam/karantina |
| `msmtp: account default not found` | `/etc/msmtprc` bozulmuş/elle düzenlenmiş | `install-msmtp.sh --install` ile yeniden üretin |
| systemd birimi posta atmıyor | Drop-in yok, msmtp yok | `systemctl cat cloudpanel-alert@<unit>`, `command -v msmtp`; drop-in sonrası `daemon-reload` |

Hata ayıklama:

```bash
msmtp --serverinfo                       # relay yetenekleri (parola yazmaz)
msmtp --file=/etc/msmtprc --pretend < /dev/null   # yapılandırma özeti
journalctl -t cloudpanel-mail-notify -n 50
journalctl -u cloudpanel-alert@cloudpanel-backup.service -n 50
grep -E '^(host|port|tls|auth|from)' /etc/msmtprc   # parola satırı hariç
```

msmtp hataları `syslog LOG_MAIL` ile rsyslog/journal'a da düşer:
`/var/log/mail.log`.

## Güvenlik notları

* `/etc/msmtprc` **0600 root**; `smtp.env` **0600 `controlapi`** (API ile
  paylaşılır, root okuyabilir). İkisi de `deploy-mail.sh` yedeğinde `0700`
  dizinde tutulur; yedekleri şifreli backup zincirine ayrıca ekleyin.
* Parola argv'de, `ps` çıktısında, `set -x` izinde veya log satırında yer
  almaz. Dry-run maskeler. `smtp.env` asla `source` edilmez; değerler veri
  olarak ayrıştırılır, `$(...)` çalıştırılmaz.
* Yalnızca giden trafik: inbound `:25`, MX, açık relay yok. Postfix kalırsa
  host açık bir MTA olur; bu yüzden `--replace-mta` bilinçli bir karardır.
* Debug sink yalnızca `127.0.0.1`'e bağlanır; `--allow-remote` olmadan diğer
  adresleri reddeder. Üretimde çalıştırmayın.
* Sistem postası journal parçaları içerebilir; `cloudpanel-mail-notify` gövdeyi
  sınırlar (40 satır, 400 karakter/satır) ve alıcıyı `ADMIN_EMAIL` ile
  sabitler. `X-CloudPanel-Unit` ve `Auto-Submitted: auto-generated` başlıkları
  otomatik yanıt döngülerini engeller.
* Sağlayıcı tarafında gönderim kotası/rate limit tanımlayın; ele geçen bir root
  hesabının toplu posta göndermesini sınırlar.
* Parolayı dosyada tutmak istemiyorsanız msmtp `passwordeval` ile bir secret
  manager'a bağlanabilir; API mailer yine `smtp.env` beklediği için bu yalnızca
  host postası için geçerlidir ve ayrı bir çözüm gerektirir.
