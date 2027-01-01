# Yerel Mail Sunucusu (Postfix + Dovecot + OpenDKIM)

Bu belge CloudPanel VM'i üzerinde çalışan yerel mail yığınını anlatır. Amaç,
kontrol panelinden yönetilen alan adları ve posta kutuları için gelen/giden
maili barındırmak; platform bildirimlerini (control-api/msmtp) bozmadan
çalışmaya devam etmektir.

## 1. Mimari

```
Internet ──25/587/465──▶ Postfix ──LMTP (unix socket)──▶ Dovecot LMTP ──▶ Maildir
                             │                                              /var/vmail/<domain>/<local>/Maildir
                             ├─ pgsql: virtual_mailbox_domains/maps, aliases
                             ├─ Dovecot SASL (smtpd_sasl_type=dovecot)
                             └─ OpenDKIM milter (yalnızca public modda)
IMAP/IMAPS 143/993 ─────▶ Dovecot (pgsql passdb/userdb, quota dict)
```

| Bileşen | Görev | Veri |
|---|---|---|
| Postfix | SMTP, teslim kuyruğu, relay | `pgsql-*.cf` haritaları |
| Dovecot | IMAP, LMTP, SASL, kota | `dovecot-sql.conf.ext`, `dovecot-quota` |
| OpenDKIM | Giden mail imzalama | `/etc/opendkim/{KeyTable,SigningTable}` |
| helper | Tek yazma noktası | `/usr/local/sbin/cloudpanel-mail-helper` |

Tüm yapılandırma `cloudpanel-mail-helper` tarafından üretilir. Dosyaların elle
düzenlenmesi doğru değildir; bir sonraki `reconcile` üzerine yazar.

### Dosya yolları

- Posta kutuları: `/var/vmail/<domain>/<local>/Maildir` (uid/gid `vmail` = 5000)
- DKIM: `/etc/opendkim/keys/<domain>/mail.private` (0600, `opendkim:opendkim`)
- Yedekler: `/var/backups/cloudpanel-mail/<zaman>/...`
- Durum: `/var/lib/cloudpanel-mail/config.sha256`
- Kilit: `/run/cloudpanel-mail.lock`
- Helper yapılandırması: `/etc/cloudpanel-mail/helper.json` (0600)

### Veritabanı sözleşmesi

Tablolar başka bir ajan tarafından oluşturulur; bu yığın tablo **yaratmaz**.

- `mail_domains` (`id bigserial`, `domain`, `active`, `dkim_selector`)
- `mailboxes` (`domain_id`, `local_part`, `password_crypt`, `quota_mb`, `active`)
- `mail_aliases` (`domain_id`, `source_local`, `destination`, `active`)
- `mail_hosting_settings` (tek satır): `mode` (`dev`/`public`), `bind_address`,
  `relayhost`, `relay_port`, `relay_tls` (`starttls`/`ssl`/`none`), `hostname`,
  `message_size_limit_mb`, `max_connections`. `mail_settings` (017) yalnızca
  platform bildirim mailer'ına aittir, bu yığın onu okumaz.
- `mail_service_state` (`stack`, `postfix`, `dovecot`, `opendkim`; `desired`
  boolean, `actual` text: `active`/`inactive`/`failed`/`unknown`)
- `mail_events` (017 + 018; hosting denetim kaydı)

PostgreSQL satırlarının sahibi control API'dir. Helper yalnızca
`mail_service_state.actual` alanını günceller; `mailboxes`/`mail_domains`/
`mail_aliases` yazmaz. Bu yüzden `mailbox-set` ve `domain-apply` çağrıları
API'nin satır eklemesinden önce güvenle çalışabilir.

Tek kaynak: hosting API'si ve helper aynı `cloudpanel_control` veritabanındaki
`mail_hosting_settings` satırını okur/yazar; `mail_settings` (017) yalnızca
platform bildirim mailer'ına aittir. Ayrı bir kopya tablo/view yoktur.

PostgreSQL bağlantısı `cloudpanel-mail` rolü ile **peer auth** kullanır.
`install.sh` gerekli `pg_ident` eşlemesini ekler:

```
cloudpanel_mail postfix cloudpanel-mail
cloudpanel_mail dovecot cloudpanel-mail
cloudpanel_mail root    cloudpanel-mail
```

Böylece Postfix/Dovecot süreçleri parola taşımadan aynı rolü kullanır.

## 2. Dev modu ve public modu

### dev (varsayılan, bugünkü VM)

- Postfix yalnızca `127.0.0.1:25` ve `127.0.0.1:587` (submission, STARTTLS +
  SASL) dinler; `smtps`/465 kapalıdır.
- Dovecot yalnızca `127.0.0.1:143` ve `127.0.0.1:993`; 993 yönetilen sertifika
  yoksa yerel snakeoil çiftini kullanır, plaintext auth loopback'te açıktır.
- OpenDKIM loopback milter'i (`inet:127.0.0.1:12301`) Postfix'e bağlıdır; dev'de
  de imzalama yapılır, böylece E2E aynı kod yolunu kanıtlar.
- UFW'ye **hiçbir** kural eklenmez, hiçbir port dışarıya açılmaz.
- Giden mail `relayhost` (varsayılan `[mail.acmehost.example]:587`, STARTTLS) üzerinden gider.
- Alan adı dışından gelen mail kabul edilmez (25 dışarıya kapalı).

### public (statik IP kesintisi sonrası)

- Postfix `0.0.0.0:25`, `587` (submission, STARTTLS + SASL) ve `465` (smtps).
- Dovecot `0.0.0.0:143/993`; `disable_plaintext_auth=yes`.
- OpenDKIM milter `inet:127.0.0.1:12301` Postfix'e bağlanır.
- UFW: `25,143,993,587,465/tcp` eklenir.

Mod, `mail_hosting_settings.mode` üzerinden değişir; `apply-config` yeniden render eder.
Geçiş öncesi mutlaka `dig`/`openssl` ile DNS ve sertifika doğrulanmalıdır.

## 3. Kurulum, kaldırma, doğrulama

```bash
sudo ops/mail-server/install.sh --dry-run --mode dev
sudo ops/mail-server/install.sh --install --mode dev
sudo ops/mail-server/install.sh --install --mode dev --db-name cloudpanel_control
sudo ops/mail-server/install.sh --remove            # paketleri bırakır
sudo ops/mail-server/install.sh --remove --purge    # paketleri de kaldırır
```

Kurulum öncesi RAM kapısı: `MemAvailable < 400 MB` ise kurulum reddedilir.
`--dry-run` hiçbir şey değiştirmez. `--no-apt`, `--no-relay`, `--relay-host`,
`--relay-port`, `--relay-no-tls`, `--hostname` seçenekleri vardır.

msmtp-MTA çakışması: `postfix` paketi `msmtp-mta` ile çakışır. Apt yalnızca
`msmtp-mta` sarmalayıcısını kaldırır; `msmtp` ikilisi (`/usr/bin/msmtp`) kalır.
Postfix MTA olur ve `/usr/sbin/sendmail` Postfix ikilisi olarak korunur. Yerel
kaynaklı (cron/systemd/root) mailin gönderen adresi `/etc/postfix/generic`
üzerinden eski bildirim adresine (`/etc/msmtprc` içindeki `from`) çevrilir;
sanal posta kutusu gönderenleri bu haritadan etkilenmez. control-api kendi
SMTP istemcisini (`smtplib` + `smtp.env`) kullanmaya devam eder. `--remove`
sonrası `/usr/sbin/sendmail` yeniden `msmtp`'ye bağlanır. `mailq` ve
`newaliases` Postfix'e aittir.

Kurulum sonrası:

```bash
cloudpanel-mail-helper status | jq
systemctl status postfix dovecot opendkim --no-pager
ss -lntp | grep -E ':(25|143|993|587|465)\b'
```

## 4. Helper sözleşmesi

Tüm girdi **stdin JSON**, çıktı **tek JSON nesnesi**. Hiçbir parola argv'de yer
almaz. Yardımcı root olarak çalışır, `flock` ile serileşir, hata durumunda
yapılandırmayı geri alır.

| Verb | Girdi | Etki |
|---|---|---|
| `apply-config` | `mode`, `hostname`, relay alanları (opsiyonel) | render + doğrula + reload |
| `sync-maps` | API inventory: `{"domains":[...]}` | pgsql/DKIM haritalarını yenile |
| `service-state` | `{"service":"stack|postfix|dovecot|opendkim","desired":true}` | systemd durumu + DB |
| `status` | — | servis/RSS, `mailboxes.used_mb`, `disk`, `dkim.public_key` |
| `dkim-generate` | `{"domain":"...","selector":"mail"}` | 2048-bit anahtar + DNS TXT |
| `mailbox-set` | `domain`, `local_part`, `password_crypt` (veya `password`), `quota_mb`, `active` | Maildir (DB'ye yazmaz) |
| `mailbox-delete` | `domain`, `local_part` | arşiv (DB'ye yazmaz) |
| `domain-apply` | `domain`, `dkim_selector`, `active` | dizin + DKIM + apply (DB'ye yazmaz) |
| `domain-delete` | `domain`, `purge` | arşiv + apply (DB'ye yazmaz) |
| `reconcile` | — | drift varsa apply + desired state |

Örnekler:

```bash
printf '%s' '{"service":"dovecot","desired":true}' \
  | sudo cloudpanel-mail-helper service-state
printf '%s' '{"domain":"example.com","local_part":"info","password":"REDACTED","quota_mb":2048}' \
  | sudo cloudpanel-mail-helper mailbox-set   # yalnızca Maildir; DB satırını API ekler
printf '%s' '{"domain":"example.com"}' | sudo cloudpanel-mail-helper dkim-generate
```

Doğrulama adımları: `postfix check`, `doveconf -n`, `opendkim-testkey`.
`opendkim-testkey` dev modda DNS yokluğunda uyarı üretir; public modda hata
kabul edilir ve render geri alınır.

### Servis anahtarları

- `stack` = postfix + dovecot + opendkim birlikte.
- Tekil anahtarlar bağımsızdır; biri kapatıldığında diğerleri etkilenmez.
- `desired=false` servisi durdurur ve boot'ta açılmasını engeller.
- `mail_service_state.actual` (text: `active`/`inactive`/`failed`/`unknown`) her
  `status`/`reconcile` turunda güncellenir.

## 5. Servis, reconcile ve sudoers

- `cloudpanel-mail-reconcile.timer` 5 dakikada bir drift'i düzeltir.
- `cloudpanel-mail-status.timer` 2 dakikada bir gerçek durumu DB'ye yazar.
- Unitler oneshot, `MemoryMax` ile sınırlı, root olarak çalışır.

Sudoers yüzeyi verb başına tek çapalı satırdır; joker argv yoktur:

```
controlapi ALL=(root) NOPASSWD: /usr/local/sbin/cloudpanel-mail-helper ^apply-config$
```

API tarafı helper'ı `sudo -n` ile çağırır; JSON gövdesini stdin'e yazar.

### Deploy notu

`ops/deploy-control-api.sh` `mail_hosting_api.py` dosyasını ve 018 tablolarının
grant'larını kurar. Ayrıca yardımcıyı ve statik dosyaları kalıcı yollara yazar:

- `ops/mail-server/cloudpanel-mail-helper` -> `/usr/local/sbin/cloudpanel-mail-helper`
- `ops/mail-server/templates/*` -> `/usr/local/share/cloudpanel-mail/templates/`
- `ops/mail-server/sudoers` -> `/etc/sudoers.d/cloudpanel-mail`
- `ops/mail-server/tls.sh` -> `/usr/local/sbin/cloudpanel-mail-tls`
- `ops/mail-server/tls-reload.sh` -> `/usr/local/sbin/cloudpanel-mail-tls-reload`
- `ops/systemd/cloudpanel-mail-acme.{service,timer}` -> `/etc/systemd/system/`

`cloudpanel-mail-acme.timer` etkinleştirilir; sertifika yokken `--renew` temiz
bir no-op döner. Postfix/Dovecot/OpenDKIM yığını yine ayrıca kurulur:

```bash
sudo ops/mail-server/install.sh --install --mode dev
```

## 6. Statik IP geçiş kontrol listesi

Sıra önemlidir; her adım doğrulanmadan sonrakine geçilmemelidir.

1. **IP/PTR**: Sağlayıcıda statik IP atanır; PTR `mail.<domain>` olur.
   `dig -x <ip> +short` → `mail.<domain>.`
2. **A kaydı**: `mail.<domain> A <statik-ip>`, TTL 300.
3. **MX**: `@ MX 10 mail.<domain>.`; eski MX kayıtları kaldırılır.
4. **SPF**: `@ TXT "v=spf1 mx a -all"` (başka gönderici yoksa).
5. **DKIM**: `cloudpanel-mail-helper dkim-generate` çıktısındaki
   `<selector>._domainkey TXT "v=DKIM1; k=rsa; p=..."` yayınlanır.
   `dig <selector>._domainkey.<domain> TXT +short` ile doğrulanır.
6. **DMARC**: `_dmarc TXT "v=DMARC1; p=quarantine; rua=mailto:postmaster@<domain>"`.
   İlk hafta `p=none`, raporlar temizse `quarantine` → `reject`.
7. **TLS**: `mail.<domain>` için sertifika. İki yol:
   - **DNS-01** (önerilen, 25 kapalıyken de çalışır): ACME istemcisiyle
     `_acme-challenge` TXT kaydı; sertifika
     `/etc/ssl/mail/fullchain.pem` + `privkey.pem` (0600) altına.
   - **HTTP-01 / Let's Encrypt**: 80/443 panelde açıksa webroot yöntemi.
   DNS-01 otomasyonu `ops/mail-server/tls.sh` ile yapılır; ayrıntı §10.
   Sertifika yenileme sonrası `apply-config` (reconcile otomatik yapar).
8. **25 girişi**: Sağlayıcı firewallda 25 inbound açılır; UFW public modda
   `install.sh --install --mode public` veya `mail_hosting_settings.mode='public'` +
   `apply-config` ile açılır. Önce `nc -vz <ip> 25` dışarıdan denenir.
9. **Test**: `swaks --to info@<domain> --server 127.0.0.1` (iç), dışarıdan
   Gmail→kurumsal adres; `openssl s_client -starttls smtp -connect mail.<domain>:25`.
10. **Geri dönüş**: Sorun varsa `mode=dev`, `apply-config`; UFW kuralları
    kaldırılır, 25 kapanır. DNS TTL düşük tutulduğu için MX geri alınabilir.

### Giden mail (relay)

Statik IP ve PTR hazır olana kadar giden mail `relayhost` üzerinden gider.
Public modda doğrudan teslim isteniyorsa `relayhost` boş bırakılır; önce
25 outbound, PTR ve SPF/DKIM/DMARC doğrulanmalıdır. Aksi halde büyük
sağlayıcılar maili reddeder.

## 7. Kaynak kullanımı

Ölçülen değerler (Ubuntu 24.04 ARM64, 2 vCPU, 3.9 GB RAM; boş posta kutusu):

| Süreç | RSS (VM ölçümü) |
|---|---|
| postfix master | ~2.5 MB |
| dovecot master (+ anvil/log) | ~4.1–9.7 MB |
| opendkim | ~8.4 MB |
| **Toplam** | **~12.5–21 MB** (boş kutu, dev modu) |

Ölçüm: Ubuntu 24.04 ARM64, 3.9 GB RAM, 2 vCPU; `ps -eo rss,comm` toplamı.
Kurulum sonrası `MemAvailable` ~2.8 GB kaldı. `status` çıktısındaki `rss_kb`
ana PID'leri verir (postfix master, dovecot master, opendkim).

Kurulum 400 MB `MemAvailable` eşiği ile korunur; reconcile/status unitleri
`MemoryMax=128M/64M` ile sınırlıdır. Posta kutusu başına kota varsayılan
1024 MB'dir (`mailboxes.quota_mb`).

## 8. Sorun giderme

| Belirti | Kontrol |
|---|---|
| 25 dinlemiyor | `postconf -n inet_interfaces`; dev modda `loopback-only` normaldir. `ss -lntp` |
| Gelen mail LMTP'ye düşmüyor | `postconf -n virtual_transport`, `/var/spool/postfix/private/dovecot-lmtp` izinleri (`postfix:postfix 0600`) |
| IMAP login başarısız | `doveadm auth test user@domain`; `dovecot-sql.conf.ext` ve `mailboxes.active` |
| `doveconf` hatası | `/var/log/dovecot.log`; `doveconf -n -c /etc/dovecot/dovecot.conf` |
| Postfix map hatası | `postmap -q user@domain pgsql:/etc/postfix/pgsql-mailboxes.cf`; `postgresql` logu, `pg_ident` |
| DKIM imza yok | `opendkim-testkey -d domain -s mail -k ...`; `SigningTable`/`KeyTable`; public modda milter satırı |
| Giden mail kuyrukta | `mailq`; `relayhost`, `smtp_tls_security_level`; `journalctl -u postfix` |
| Bildirim maili gitmiyor | `/usr/sbin/sendmail` Postfix ikilisi mi; `/etc/postfix/generic`; `relayhost`; control-api `smtp.env` |
| Reconcile sürekli drift | `config.sha256`; elle düzenlenen dosya; `cloudpanel-mail-helper reconcile` çıktısı |

### VM dev doğrulaması (20 Kasım 2026)

- Şema: migration 018 uyumlu (`mail_hosting_settings`, `password_crypt`,
  `domain_id`, `actual` text), kontrol veritabanı `cloudpanel_control`.
- Mod: dev, `127.0.0.1:25/587/143/993`, UFW'de mail portu yok.
- SMTP → LMTP → Maildir → IMAP (auth), alias teslimi ve relayhost → debug sink
  testleri geçti.
- `sendmail` (Postfix) → relay yolu ve `no-reply@...` generic eşlemesi geçti.
- API sırası taklit edildi: `domain-apply` (DB satırı yokken), `mailbox-set`
  (`password_crypt`), `sync-maps` (inventory), `domain-delete`; haritalar doğru.
- Geçersiz `master.cf` ile `apply-config` hata verdi; üç yapılandırma dosyası
  geri döndü, servisler aktif kaldı.
- Toplam RSS ~12.5–21 MB; `mailq` boş; DKIM private `0600 opendkim:opendkim`.

### Geri alma

- Yapılandırma: `apply-config` başarısız olursa helper son yedeği otomatik
  geri yükler. Manuel: `/var/backups/cloudpanel-mail/<zaman>/`.
- Servis: `service-state` ile desired=false.
- Paketler: `install.sh --remove --purge` (veri dizinleri ve TLS sertifikaları korunur).
- Posta kutusu: `mailbox-delete` veriyi kalıcı siler (silme = yok etme, arşiv yok).
- Domain: `domain-delete` postayı ve DKIM anahtarını kalıcı siler. `/var/vmail/.deleted`
  yalnız yarım kalan silme için geçici yerdir; `reconcile` boşaltır.

## 9. Güvenlik

- Dev modda hiçbir public listener yoktur; 25/143/993/587/465 dışarıya kapalıdır.
- Parolalar yalnızca stdin JSON ile helper'a girer; argv, log ve `mail_events`
  içine yazılmaz. Dovecot `SHA512-CRYPT` kullanır.
- `/usr/sbin/sendmail` Postfix'e aittir; yerel bildirimler `smtp_generic_maps`
  ile eski `From` adresine çevrilir, sanal gönderenler değişmez.
- `postfix` haritaları `cloudpanel-mail` rolüyle peer auth; dosyalarda parola yok.
- `dovecot-sql.conf.ext` 0600; DKIM private 0600; helper config 0600.
- Public modda submission/smtps SASL zorunlu, TLS ≥1.2, `disable_plaintext_auth=yes`,
  `smtpd_helo_required`, `disable_vrfy_command`, `reject_unauth_destination`.
- `smtpd_milters` her iki modda loopback milter'e (`127.0.0.1:12301`) bağlıdır; dev'de de imzalama yapılır, böylece aynı kod yolu doğrulanır.
- UFW yalnızca public modda ve yalnızca mail portlarını değiştirir.
- Sudoers verb başına çapalıdır; helper tüm girdiyi yeniden doğrular.

## 10. Otomatik TLS (Let's Encrypt DNS-01)

Sertifika `ops/mail-server/tls.sh` ile alınır. HTTP-01 gerekmez; 25/80 kapalıyken
de çalışır. Cloudflare kimlik bilgileri `/etc/cloudpanel-control/cloudflare.env`
(root, 0600) dosyasından okunur; token argv'ye, çıktıya veya loga yazılmaz.

```bash
sudo ops/mail-server/tls.sh --dry-run          # plan; ağ yazımı yok
sudo ops/mail-server/tls.sh --staging          # staging DNS-01 + SAN kanıtı
sudo ops/mail-server/tls.sh --install          # üretim sertifikası + kurulum
sudo ops/mail-server/tls.sh --renew-status     # sertifika/acme/timer durumu
sudo ops/mail-server/tls.sh --remove           # timer kaldır + son yedeği geri yükle
```

- acme.sh **3.1.6** sabit sürümü, GitHub release tarball'ından indirilir ve
  sha256 (`0d3f9000…c486`) doğrulanmadan açılmaz. `curl | sh` yoktur.
- `--staging` `/etc/ssl/mail/` altına **hiçbir şey yazmaz**; yalnızca DNS-01
  yolunu kanıtlar ve `/var/lib/cloudpanel-mail/tls/staging-ok.<host>` işaretini
  bırakır. `--install` bu işaret yoksa reddeder (`MAIL_TLS_FORCE_PROD=1` acil
  istisna).
- Üretimde `fullchain.pem` 0644, `privkey.pem` 0600 root olur; deploy hook
  (`tls-reload.sh`) postfix + dovecot'u reload eder, opendkim kurulu ve aktifse
  onu da yeniler, ardından `postfix check` / `doveconf -n` çalıştırır.
- Kurulum öncesi mevcut sertifika `/var/backups/cloudpanel-mail/tls/` altına
  yedeklenir; `--install-cert` veya canlı doğrulama başarısız olursa otomatik
  geri yüklenir.
- Yenileme: `cloudpanel-mail-acme.timer` günlük `tls.sh --renew` çalıştırır
  (`OnCalendar=*-*-* 03:50:00`, `RandomizedDelaySec=1h`, `Persistent=true`).
  `systemctl list-timers cloudpanel-mail-acme.timer` ile izlenir.
- Ortam değişkenleri: `MAIL_TLS_HOSTNAME` (varsayılan `mail.acmehost.example`),
  `MAIL_TLS_CERT_DIR`, `MAIL_TLS_ACME_HOME`, `CLOUDPANEL_CF_ENV`.
- `MAIL_TLS_DNSSLEEP=<sn>` acme.sh'in genel DoH yoklamasını sabit bir beklemeyle
  değiştirir (`0` = yoklamayı atla). Zone'un yetkili DNS'i Cloudflare ise TXT
  kaydı API ile aynı anda yayınlanır; laboratuvarda `15` kullanıldı. Üretimde
  varsayılan (boş) bırakılır.

> `--staging` ve `--install` Cloudflare API'sine `_acme-challenge` TXT kaydı
> yazar. Bu işlem yalnızca statik IP geçişinden sonra, MX/A kayıtlarına
> dokunmadan yapılır; geliştirme VM'inde çalıştırılmaz.

## 11. DNS planlama (MX/SPF/DKIM/DMARC)

`ops/mail-server/dns.py` yalnızca tek bir posta alanının yönettiği kayıtları
planlar; apex A/AAAA, tünel CNAME'leri ve diğer adlara dokunmaz. Varsayılan
**dry-run**'dır; yazmak için `--confirm <domain>` gerekir.

```bash
sudo python3 ops/mail-server/dns.py plan   --domain acmehost.example
sudo python3 ops/mail-server/dns.py apply  --domain acmehost.example --confirm acmehost.example
sudo python3 ops/mail-server/dns.py delete --domain acmehost.example --confirm acmehost.example
```

- Planlanan kayıtlar: `@ MX 10 mail.<domain>`, `@ TXT v=spf1 mx a -all`,
  `<selector>._domainkey TXT v=DKIM1;…`, `_dmarc TXT v=DMARC1; p=quarantine;…`.
  `--autodiscover` / `--autoconfig` isteğe bağlı CNAME üretir.
- Mevcut MX farklı bir hedefe bakıyorsa **`--force-mx` olmadan** değiştirilmez.
  SPF/DKIM/DMARC farklıysa `--force` gerekir; aksi halde plan `conflict` döner
  ve hiçbir yazma yapılmaz.
- DKIM değeri `--dkim-txt` ile veya varsayılan
  `/etc/opendkim/keys/<domain>/<selector>.txt` dosyasından okunur. Anahtar yoksa
  plan `blocked` olur; önce `cloudpanel-mail-helper dkim-generate` çalıştırılır.
- Çıktıda `[create] / [update] / [unchanged] / [conflict] / [blocked]` diff'i ve
  PTR için sağlayıcı tarafı yönlendirmesi bulunur.
- `delete` yalnızca bu aracın ürettiği tür/desenlerdeki kayıtları siler.

## 12. Public cutover

`ops/mail-server/cutover.sh` önce tüm ön koşulları doğrular, sonra public moda
geçer ve smoke testleri çalıştırır. Herhangi bir adım başarısız olursa dev moda,
önceki `helper.json`'a ve UFW durumuna geri döner.

```bash
sudo ops/mail-server/cutover.sh --dry-run
sudo ops/mail-server/cutover.sh --apply --confirm mail.acmehost.example
# LAN provası (public IP/PTR yok, UFW yalnızca 10.20.55.0/24):
sudo ops/mail-server/cutover.sh --apply --confirm mail.acmehost.example \
  --force-lab --lan-cidr 10.20.55.0/24 --rollback-after-smoke \
  --external-cmd true
```

Ön koşullar (biri eksikse betik reddeder):

| Kontrol | Kural |
|---|---|
| Statik IP | RFC1918 / CGNAT / loopback / link-local değil; `ip -4 route get 1.1.1.1` |
| Portlar | 25/587/465/143/993 yalnızca postfix/dovecot'a ait; başka süreç reddedilir |
| PTR | `dig -x <ip> +short` → `mail.<domain>.` |
| Sertifika | `/etc/ssl/mail/fullchain.pem` SAN'ında hostname, >7 gün, key 0600 |
| DNS | `dns.py plan` conflict/blocked içermiyor |
| Smoke | 220 banner, 25'te relay reddi, 587 AUTH, IMAPS TLS, DKIM-Signature |
| Dış port | `--external-cmd` verilirse çalıştırılır (Mac'ten `nc -vz <ip> <port>`) |

`--force-lab` yalnızca **özel IP ve PTR** kapılarını gevşetir; sertifika, DNS ve
smoke testleri yine zorunludur. Geliştirme VM'i statik IP olmadığı için normal
`--dry-run` bile "private/CGNAT/reserved" gerekçesiyle reddeder.
`--lan-cidr <CIDR>` UFW kurallarını dünya yerine yalnızca bu ağa açar (listener
yine 0.0.0.0'a bağlanır). `--rollback-after-smoke` smoke geçtikten sonra dev
moda dönüp çıkar; apply+smoke+rollback zincirini tek komutta kanıtlar.

Uygulama sırası: helper `apply-config` (`mode=public`, `bind_address=0.0.0.0`) →
UFW `25,143,993,587,465/tcp` → postfix/dovecot (+opendkim) restart → smoke.
Başarıda `/var/lib/cloudpanel-mail/cutover-state.json` yazılır; başarısızlıkta
`rollback` dev moda döner ve yalnızca bu betiğin eklediği UFW kurallarını siler.

### Cutover kontrol listesi (sıra korunur)

1. Statik public IP sağlayıcıdan atanır; sunucuya tanımlanır.
2. PTR kaydı `mail.<domain>` olur; `dig -x <ip> +short` doğrular.
3. `mail.<domain> A <ip>` (TTL 300) yayınlanır. `dns.py` A kaydına
   dokunmaz; mevcut Mailcow aynı adı kullanıyorsa A kaydı operatör
   tarafından yeni statik IP'ye taşınır (MX hedefi değişmez).
4. MX `@ 10 mail.<domain>`; eski MX'ler kaldırılır (`dns.py` `--force-mx` ile
   planlanır, apex MX değişikliği operatör onayı ister).
5. SPF `v=spf1 mx a -all` (başka gönderici yoksa).
6. DKIM `<selector>._domainkey` TXT (`dkim-generate` çıktısı).
7. DMARC `_dmarc` TXT; ilk hafta `p=none`, sonra `quarantine`/`reject`.
8. TLS: `tls.sh --staging` → `tls.sh --install`; `/etc/ssl/mail/` 0600 key.
9. Portlar: sağlayıcı firewall'ında **25 giriş**, UFW public kuralları.
10. `cutover.sh --apply --confirm <hostname>`; smoke + dış `nc`/`swaks`/`s_client`.
11. Geri dönüş: `cutover.sh` rollback veya `mode=dev` + `apply-config`; UFW
    kurallarını sil; DNS TTL düşük tutulduğu için MX geri alınabilir.

### 25 numaralı port (giriş/çıkış)

- **Giriş:** alan adı MX'i bu sunucuyu gösteriyorsa sağlayıcı firewall'ında 25/tcp
  inbound açık olmalıdır. Bazı sağlayıcılar 25'i varsayılan olarak bloklar;
  cutover öncesi dışarıdan `nc -vz <ip> 25` ile doğrulanır.
- **Çıkış:** doğrudan teslim (relayhost boş) için 25/tcp outbound açık olmalıdır;
  aksi halde relayhost kullanılmaya devam edilir. PTR + SPF/DKIM/DMARC olmadan
  doğrudan teslim büyük sağlayıcılarda reddedilir.
- 587/465 yalnızca istemci gönderimi içindir; MX teslimi 25 üzerinden yapılır.

## 13. TLS/DNS geri alma

```bash
sudo ops/mail-server/tls.sh --remove                 # timer kaldır, son sertifika yedeğini döndür
sudo python3 ops/mail-server/dns.py delete --domain <domain> --confirm <domain>
sudo ops/mail-server/cutover.sh --apply --confirm <hostname>   # yeniden public (idempotent)
```

- Sertifika yedekleri: `/var/backups/cloudpanel-mail/tls/<zaman>/`.
- acme.sh ev dizini: `/var/lib/cloudpanel-mail/acme` (account.conf 0600).
- DNS `delete` yalnızca bu aracın kayıtlarını siler; apex A ve tünel CNAME'leri
  korunur.
- Public moddan çıkmak için `mode=dev` + `apply-config`; UFW kuralları yalnızca
  mail portları için silinir.

## 14. LAN provası (20 Kasım 2026)

Statik public IP, PTR ve gerçek internet MX teslimi olmadan yığının tamamı
10.20.55.0/24 ağında uçtan uca doğrulandı. Mac istemcisi 10.20.55.2, VM
10.20.55.12.

### Sonuçlar

| Adım | Sonuç |
|---|---|
| TLS staging DNS-01 | `_acme-challenge.mail.acmehost.example` Cloudflare API ile yazıldı, staging sertifikası alındı; `/etc/ssl/mail` değişmedi |
| TLS üretim DNS-01 | Let's Encrypt `YR2`, `CN=mail.acmehost.example`, SAN aynı, bitiş `2027-02-18`; `fullchain.pem` 0644, `privkey.pem` 0600 |
| Canlı TLS | 25/587 STARTTLS ve 993 doğrudan TLS aynı sertifikayı sundu; `postfix check` + `doveconf -n` OK |
| Yenileme | `tls.sh --renew` "Skipping. Next renewal 2027-01-19" (no-op dry-run); timer `active/enabled`; staging koşusu DNS-01 yenileme yolunu kanıtladı |
| DKIM | `mail._domainkey.acmehost.example` TXT yetkili NS'lerde (`pearl/joel.ns.cloudflare.com`) ve Cloudflare API'de aynı; `opendkim-testkey` → `key OK`; `default._domainkey` korunmuş ayrı kayıt |
| Public mod | 25/587/465/143/993 `0.0.0.0`; UFW yalnızca `10.20.55.0/24` (dünya kuralı yok) |
| Relay | LAN istemcisinden kimliksiz dış RCPT `554 5.7.1 Relay access denied` |
| Submission | 587'de STARTTLS öncesi AUTH yok, sonrasında var; kimliksiz dış RCPT `530 5.7.0 Must issue STARTTLS` |
| IMAPS | 993'te geçerli sertifika ve `AUTH=PLAIN LOGIN` |
| Bilinmeyen kullanıcı | `550 5.1.1 <nobody@acmehost.example> User unknown` |
| E2E gönderim | Mac → 587 STARTTLS+AUTH → `labalias@` → `labprobe@` INBOX; IMAP 993 ile aynı mesaj geri okundu |
| DKIM doğrulama | `dkimpy.verify` (DNS) → `True`; imza `d= acmehost.example`, `s= mail`, `a= rsa-sha256` |
| Kota | 1 MB kotaya 2.6 MB mesaj → LMTP `552 5.2.2 Quota exceeded` ve bounce |
| Başlık sızıntısı | `Received` yalnızca `10.20.55.2` + `mail.acmehost.example`; kimlik/parola veya 127.0.0.1 yok |
| Cutover | `--dry-run` özel IP'de reddetti; `--force-lab --lan-cidr ... --rollback-after-smoke` apply+smoke+rollback geçti |
| Rollback | `mode=dev`, `inet_interfaces=loopback-only`, mail portları UFW'de kapalı, diğer UFW kuralları değişmedi |

Geçici alan adı/mailbox/alias (`acmehost.example`, `labprobe@`, `labalias@`) API ile
silindi, maildir'ler temizlendi. Kalıcı bırakılanlar: `/etc/ssl/mail/*` gerçek
sertifika ve `mail._domainkey.acmehost.example` TXT + özel anahtarı
(`/etc/opendkim/keys/acmehost.example/mail.private`, 0600). Son durum **dev
(loopback)**; aşağıdaki komutla LAN'a açılır:

```bash
sudo -u postgres psql -d cloudpanel_control -c \
  "UPDATE mail_hosting_settings SET mode='public', bind_address='0.0.0.0' WHERE id"
printf '%s' '{"mode":"public","bind_address":"0.0.0.0","hostname":"mail.acmehost.example","firewall_source":"10.20.55.0/24"}' \
  | sudo /usr/local/sbin/cloudpanel-mail-helper apply-config
```

### Yalnızca gerçek internette kalanlar

- **MX/A/PTR:** `mail.acmehost.example A` şu an `192.0.43.9` (Mailcow). Bu VM'e
  geçiş için A kaydı statik public IP'ye taşınmalı, PTR `mail.acmehost.example`
  olmalı. Bu provada hiçbir MX/A kaydı değiştirilmedi.
- **25/tcp giriş:** sağlayıcı firewall'ı ve olası 25-block kaldırılmalı; dış
  `nc -vz <ip> 25` ile doğrulanmalı.
- **İtibar:** yeni IP'nin SPF/DKIM/DMARC uyumu, PTR, FCrDNS ve itibar ısınması
  gerekir. Mevcut SPF `v=spf1 +a +mx -all`, DMARC `p=quarantine` korundu;
  `dns.py` bunları `--force` olmadan değiştirmez.
- **TLS erişimi:** 80/443 gerekmez (DNS-01), ancak Cloudflare API ve LE erişimi
  sürekli olmalı.
- **Relayhost:** şu an `[mail.acmehost.example]:587` (Mailcow). Doğrudan teslim
  için relayhost boşaltılmalı ve 25/tcp çıkışı açılmalı.

## 15. Mail ekleri (M2): forwarder, tatil yanıtı, webmail, Rspamd, DKIM rotasyonu, kota

Bu katman mevcut Postfix/Dovecot/OpenDKIM yığınını **bozmadan** ekler. Tüm
durum PostgreSQL'dedir; kök yardımcı `cloudpanel-mail-helper` dosyaları üretir,
kontrol API'si yalnızca satır yazar. Şema: `029_mail_extras.sql`
(`mail_forwarders`, `mail_autoresponders`, `mail_webmail_*`, `mail_spam_*`,
`mail_dkim_selectors`). Migration hem `cloudpanel-mail` hem `controlapi`
rolüne gerekli GRANT'ları verir.

### 15.1 Forwarder (yönlendirme)

- API: `GET/POST /domains/{id}/mail/forwarders`,
  `PATCH/DELETE /domains/{id}/mail/forwarders/{fid}`.
- Bir kaynak yerel bölüm, 1–20 hedefe yönlenir. Hedefler dahili veya harici
  olabilir. `keep_copy=true` yalnızca kaynakta posta kutusu varsa kabul edilir;
  haritada kaynak adresin kendisi de hedef olarak döner, böylece Postfix hem
  yerel kutuya hem de forward hedeflerine teslim eder.
- Postfix alias haritası `mail_aliases` + `mail_forwarders` birleşimidir
  (`UNION ALL`); `keep_copy` satırı `DISTINCT` ile tek kez eklenir.
- Döngü denetimi API'de **ve** yardımcıda tüm aktif alias/forwarder grafiği
  üzerinde sınırlı DFS ile yapılır. Kendine hedef, A→B→A, A→B→C→A ve alias ile
  forwarder'ın karıştığı zincirler `422` döner; harici hedefler serbesttir.
- Yardımcı sözleşmesi: `forwarder-apply` (JSON stdin) ve `sync-maps`; ikisi de
  grafiği doğrular, sonra harita yenilenir. Test: `mailtest.example.test`
  üzerinde `fw@` → `drop@` teslimi `orig_to=<fw@...>` ile doğrulandı.

### 15.2 Otomatik yanıt (Pigeonhole)

- API: `GET /domains/{id}/mail/autoresponders`,
  `GET/PUT/DELETE /domains/{id}/mail/mailboxes/{mid}/autoresponder`.
- `dovecot-sieve` + `dovecot-managesieved` kurulur; `dovecot.conf` yeniden
  üretilirken `sieve` eklentisi yalnızca `sievec` varsa eklenir.
- Betik: `~/sieve-panel/vacation.sieve` (`sieve_before`; 2026-11-25 öncesi `~/sieve/cloudpanel-vacation.sieve`
  + `~/.dovecot.sieve` kopyasıydı, ayrıntı §16.1).
  `vacation :days N` ile **gönderen başına günde bir** yanıt; `starts_at` /
  `ends_at` verilirse `currentdate` + `date`/`relational` ile pencere uygulanır.
- Konu CR/LF içeremez; gövde 8192 karakterle sınırlıdır. `sievec` derlemesi
  başarısızsa etkin betik değiştirilmez.
- Test: `drop@mailtest.example.test` için yanıt `probe@` INBOX'a düştü
  (`dovecot-sieve-...` Message-ID, LMTP `status=sent`).

### 15.3 Webmail (SnappyMail)

- Sabitlenmiş görsel:
  `djmaze/snappymail:v2.38.2.1@sha256:cc053169...f60ec0`.
  Yardımcı digest'siz imajı reddeder.
- Konteyner yalnızca `127.0.0.1:8888` dinler; nginx `webmail.<alan adı>`
  SNI vhost'u yalnızca `127.0.0.1:8444` üzerinde TLS ile proxy yapar
  (dev'de genel port açılmaz; URL `https://webmail.<alan adı>:8444`). Sertifika yerel CA
  (`/var/lib/cloudpanel-local-network/ca/ca.key`) ile imzalanır; yoksa
  kendinden imzalı üretilir (`/etc/cloudpanel-mail/webmail/`).
- SSO/ön dolgu: `application.ini` içinde IMAP/SMTP sunucusu ve portu yazılır;
  **parola saklanmaz**. Kullanıcı kendi parolasıyla giriş yapar.
- API: `GET/POST /domains/{id}/mail/webmail`; `global_scope=true` yalnızca
  yöneticide. Etkin alan adları `mail_webmail_domains` ile tek tek kapatılabilir.
- RAM koruması: 384 MB altında konteyner başlatılmaz.
- Genel açılım (tünel): Cloudflare Zero Trust panelinde
  `webmail.<alan adı>` için origin `https://127.0.0.1:8444`,
  `noTLSVerify: true` (veya `originServerName: webmail.<alan adı>`) ekleyin.
  DNS'te `webmail` CNAME'i tünele yönlensin; `dns-record.py` webmail adını
  korumalı saydığı için bu kayıt panelden elle eklenir.

### 15.4 Spam/AV (Rspamd)

- Sürüm sabit: `rspamd=3.8.1-1ubuntu3`; Postfix milter sırası
  `opendkim(12301) → rspamd(11332)`.
- Varsayılanlar: `add_header=6`, `reject=15`, `greylist=off` (dev).
  `mail_spam_settings.enabled` yalnızca rspamd kuruluysa milter'a eklenir.
- Karantina (`quarantine=true`, varsayılan): eşik üstü posta **reddedilmez**;
  `X-Spam-Status` / `X-Spamd-Result` eklenir, Dovecot Junk'a teslim eder (§17.2). Kapatılırsa
  `reject` eşiği uygulanır.
- **Tek yetkili anahtar genel ayardır.** Yalnızca `global_scope=true` çağrısı
  `rspamd` unit'ini başlatır/durdurur; alan adı anahtarı unit'e dokunmaz.
  Genel kapatmada giden posta sınırı açıksa `rspamd` ve milter çalışmaya devam eder,
  yalnız spam işlemleri etkisizdir (tüm eşikler 999); sınır da kapalıysa önce `main.cf`'ten
  milter çıkar, sonra `rspamd` durur.
- Alan adı bazlı kapatma yalnızca `mail_spam_domains` + `local.d/settings.conf`
  (`rcpt="@domain"`, tüm aksiyonlar 999) ile yapılır; aynı anda bir alan adı
  kapalı, başka bir alan adı açık olabilir.
- `reconcile` ve `service-state` (stack açılışı) `mail_spam_settings` ile
  `rspamd` unit durumunu eşitler. `GET .../mail/spam` `global_active` alanında
  gerçek systemd durumunu döndürür; DB satırı tek başına yetmez.
- ClamAV varsayılan **kapalı**; açmak için 900 MB boş RAM gerekir, aksi halde
  `spam-apply` `memory` hatası verir ve açmaz.
- `milter_headers` yerel/otantik posta için de başlık ekler
  (`skip_local=false`), böylece dev testinde başlık görünür.
- Kurulum: `sudo ops/mail-server/extras-install.sh --confirm`
  (ClamAV için `--with-clamav`). Betik pinleri doğrular, yardımcıyı ve
  şablonları kurar, `mail_spam_settings.enabled=true` yapar.
- Test: yerel `probe@` → `drop@` tesliminde
  `X-Spam-Status: No, score=-0.10`, `X-Spamd-Result`, `X-Rspamd-Action`
  başlıkları görüldü; teslim `status=sent`.

### 15.5 DKIM rotasyonu

- İki seçici: mevcut `mail`, yeni `mail2` (API `next_selector`).
- Durum makinesi `mail_dkim_selectors.state`:
  `staged → published → active → retired → expired`.
- API: `GET .../mail/dkim/selectors`,
  `POST .../mail/dkim/rotate` (`action=stage|verify|activate|cleanup`,
  `dry_run`, `confirm=<alan adı>`).
  1. `stage`: 2048-bit anahtar üretir, TXT değerini döndürür (dry-run yazmaz).
  2. `verify`: `dig TXT <seçici>._domainkey.<alan adı>` beklenen `p=` ile
     eşleşmeli; değilse `409`.
  3. `activate`: onay + DNS kontrolü sonrası OpenDKIM imzası yeni seçiciye
     geçer; eski seçici `retired`, `expires_at=+30 gün`.
  4. `cleanup`: süresi dolan `retired` satırların anahtarını siler, `expired`.
- Ops yayını: `sudo ops/mail-server/dkim-rotate.sh --domain <d> --selector mail2
  --confirm <d>` (varsayılan dry-run; `dns.py apply --only dkim` kullanır).
- Zamanlayıcı: `cloudpanel-mail-dkim-expire.timer` günlük `dkim-expire` çalıştırır.
- Test: `mailtest.example.test` için `stage` 392 karakterlik açık anahtar
  üretti; `check` DNS'te kayıt olmadığı için `dns_unavailable` döndü (beklenen).

### 15.6 Kota raporu

- API: `GET /domains/{id}/mail/quota`; kaynak `doveadm quota get -A`,
  yardımcı yoksa `status` kullanımına düşer (`source=db`).
- Çıktı: posta kutusu başına `used_mb/quota_mb/percent/over_quota`,
  `top_consumers` (ilk 5), `over_quota`, toplamlar.
- UI: Mail sekmesinde "Kota raporu" tablosu ve aşım uyarısı.

### 15.7 Geri alma

```bash
# Webmail kapat
printf '%s' '{"enabled":false}' | sudo /usr/local/sbin/cloudpanel-mail-helper webmail-apply
# Spam kapat (giden sınır da kapalıysa milter listeden çıkar)
sudo -u postgres psql -d cloudpanel_control -c \
  "UPDATE mail_spam_settings SET enabled=false WHERE id;"
printf '%s' '{"global_scope":true,"enabled":false}' | \
  sudo /usr/local/sbin/cloudpanel-mail-helper spam-apply
# Tatil betiğini kaldır
printf '%s' '{"domain":"<d>","local_part":"<u>","enabled":false}' | \
  sudo /usr/local/sbin/cloudpanel-mail-helper autoresponder-delete
# Migration 029 tabloları salt ek; mail_domains/mailboxes/aliases korunur.
```

### 15.8 Dev sınırları

- Tüm dinleyiciler loopback; webmail `127.0.0.1:8888`, nginx `127.0.0.1:8444`
  yalnızca yerel/tünel. Genel 8888/8444/11332/3310 portu açılmaz.
- Rspamd/ClamAV bellek koruması vardır; webmail konteyneri 384 MB altında
  başlamaz.
- Sırlar: yardımcı yalnızca stdin JSON okur; DKIM özel anahtarı DB'ye yazılmaz;
  webmail parola saklamaz; sudoers her fiil için çapalı tek satırdır.

## 16. Üretim kurulumu — panel.acmehost.example / acmehost.example (2026-11-23)

Mail sunucusu = panel sunucusu: `panel.acmehost.example` (PTR, HELO, MX hedefi, tek sertifika).
Sıra (hepsi `claude` tmux oturumunda):

1. `install.sh --install --mode dev --hostname panel.acmehost.example --no-relay`
   (doğrudan teslim; sunucudan dışarı 25 açık: Gmail/Yandex TLS ile bağlandı).
2. TLS: `/etc/cloudpanel-mail/tls-source.conf` = `MAIL_HOST=panel.acmehost.example` →
   `cloudpanel-mail-tls-from-panel` panelin LE sertifikasını `/etc/ssl/mail`'e kopyalar;
   `cloudpanel-mail-tls-sync.path` sertifika yenilenince tekrar kopyalayıp postfix/dovecot'u reload eder.
   ACME/Cloudflare gerekmez.
3. `extras-install.sh --confirm` (Rspamd 3.8.1 + Sieve). `cloudpanel-mail-limit apply` + timer.
4. Panelden `POST /domains/{id}/mail/enable` → DKIM seçici `mail`.
5. PowerDNS: `MX 10 panel.acmehost.example.`, `mail._domainkey` = yerel anahtar, eski
   `default._domainkey` silindi; SPF `v=spf1 +a +mx -all`, DMARC `p=quarantine` korundu.
6. `cutover.sh --apply --confirm panel.acmehost.example --mail-domain acmehost.example --dns-source public`
   → UFW 25/587/465/143/993, smoke (banner, relay reddi, AUTH, IMAPS, DKIM imzası).
7. `fail2ban-mail.sh` → `postfix-sasl` + `dovecot` jail'leri.

Doğrulama: dışarıdan 587/465/993 TLS **Verification OK**; `test@acmehost.example` ile 587 AUTH →
`check-auth@verifier.port25.com`: **SPF pass, iprev pass, DKIM pass**; raporu 25 üzerinden geri geldi
(gelen posta + LMTP teslimi kanıtlandı). Test posta kutusu şifresi: `/root/mail-test-mailbox.txt` (0600).

İstemci ayarı: IMAP `panel.acmehost.example:993` (SSL), SMTP `panel.acmehost.example:587` (STARTTLS)
veya `465` (SSL), kullanıcı adı tam e-posta adresi.

Bu kurulumda bulunan hatalar (düzeltildi):
- `tls-reload.sh`: `pipefail` + `grep -q` → kurulu birimler "yok" görünüyordu (dovecot reload edilmiyordu).
- `install.sh`: M2 tablolarına (`mail_spam_settings` …) `cloudpanel-mail` SELECT yetkisi yoktu → extras kurulumu düştü.
- `install.sh`: hostname/relay yalnız `helper.json`'a yazılıyordu; helper DB'deki `mail_hosting_settings`'i
  öncelikli okuyor (migration varsayılanı relay `mail.acmehost.example` = kendine döngü) → artık DB'ye de yazılır.
- `cloudpanel-mail-limit.timer` rspamd deploy'dan sonra kurulduğu için kapalı kaldı → elle `apply` + enable
  (sonraki deploy zaten açar).
- Mac'ten 25 zaman aşımı: ev ISP'si dışarı 25'i kesiyor (portquiz.net:25 da kapalı, 587 açık); sunucu değil.

Açık: — (admin@ ve webmail 2026-11-23'te tamamlandı, bkz. §16.1);
Rspamd reddetme eşiği 999 (yalnız işaretler, 6 puanda başlık).

### 16.1 Webmail: tek Roundcube (2026-11-23, canlı)

Karar: SnappyMail yerine **Roundcube** (Plesk'in varsayılanı, GPL-3.0). Roundcube yalnız bir
IMAP/SMTP istemcisidir; sunucuda **tek konteyner** çalışır, tüm alan adları onu kullanır.
Adres: `https://webmail.<alan adı>` (canlı: `https://webmail.acmehost.example`).

**Konteyner (`cloudpanel-webmail`)** — `roundcube/roundcubemail:1.7.6-apache-nonroot@sha256:9e5c1305…`
- www-data (uid 33), `--read-only`, `--cap-drop ALL`, `no-new-privileges`, 384 MB, 256 pid, 1 CPU.
- Kod `/var/www/html` **tmpfs** (entrypoint her açılışta imajdan kopyalar → içine yazılan hiçbir şey
  yeniden başlatmada kalmaz). tmpfs `exec` olmalı (Docker varsayılanı `noexec`; `bin/initdb.sh` çalışmaz).
- Yazılabilir yalnız: `/var/lib/cloudpanel-mail/webmail/db` (SQLite), `/var/log/cloudpanel-webmail`
  (`userlogins.log`, `errors.log`). Posta deposu bağlanmaz.
- Ek ayar `/var/lib/cloudpanel-mail/webmail/config/cloudpanel.php` (root:www-data 0640; des_key
  `/etc/cloudpanel-mail/webmail/roundcube.des` 0600'den), PHP sınırları `config/php.ini` → `zz-cloudpanel.ini`.
- IMAP `ssl://cp1…:993`, SMTP `tls://cp1…:587`, sertifika doğrulamalı; parola saklanmaz.
- Eklentiler: archive, zipdownload, **managesieve** (2026-11-25). Roundcube filtreleri ve panelin
  otomatik yanıtı artık ayrı dosyalarda:
  - Kullanıcı filtreleri: `~/sieve/roundcube.sieve`, etkin bağ `~/.dovecot.sieve` (ManageSieve depolaması,
    `sieve = file:~/sieve;active=~/.dovecot.sieve`).
  - Panel otomatik yanıtı: `~/sieve-panel/vacation.sieve`, Dovecot `sieve_before` ile kullanıcı betiğinden
    **önce** çalışır; kullanıcı filtresindeki `stop`/`discard` yanıtı susturamaz. ManageSieve bu dizini
    göremez/değiştiremez. `sieve_max_redirects = 2`.
  - Roundcube'da yalnız filtreler açık: `managesieve_vacation = 0` (çift yanıt olmasın; otomatik yanıt
    panelden), `managesieve_forward = 0`, ham düzenleyici kapalı. Bağlantı `tls://<posta host>:4190`,
    sertifika doğrulamalı.
  - 4190 yalnız webmail köprüsünden: ufw `allow in on docker0 to any port 4190` (yorum
    `katman webmail sieve`); internete ve müşteri konteyner köprüsüne kapalı.
  - Eski düzen (`~/sieve/cloudpanel-vacation.sieve` + `~/.dovecot.sieve` kopyası) her `apply`'da yeni yere
    taşınır; kullanıcıya ait `~/.dovecot.sieve` dokunulmaz (yalnız panel işaret satırıyla başlayan kopya silinir).

**Yayın (public mod):** `webmail-apply` her alan adı için `sites-enabled/cloudpanel-webmail-<alan>.conf`
yazar: 80'de `/.well-known/acme-challenge/` (webroot `/var/lib/cloudpanel-mail/webmail-acme/webroot`) +
HTTPS yönlendirme, 443'te proxy `127.0.0.1:8888` (HSTS, nosniff; WAF http düzeyinden miras).
Sertifika: acme.sh HTTP-01, ayrı config/cert home (`webmail-acme/`), önce DNS'in bu sunucuyu gösterdiği
kontrol edilir; yenileme `cloudpanel-webmail-acme.timer` (günlük `acme.sh --cron`). LE yoksa yerel CA/
self-signed ile açılır ve uyarı döner. Dev modda eski loopback `:8444` vhost'u.

**Kaba kuvvet:** Roundcube `login_rate_limit`; fail2ban `katman-roundcube` jail'i `userlogins.log`'daki
`X-Real-IP`'ye bakar (nginx `$remote_addr` ile ezer; açgözlü regex kullanıcı adına gömülen sahte IP'yi
değil, sondakini alır — test edildi). Roundcube eşi docker geçidi (172.17.0.1) olarak görür; bu yüzden
`dovecot`/`postfix-sasl` jail'lerinde `172.17.0.0/16` ignoreip (aksi halde tek saldırgan herkesi kilitler).
`fail2ban-mail.sh` artık deploy'da çalışır.

**Üretimde karşılaşılan:** (1) `--read-only` ile entrypoint kodu kopyalayamadı → kod tmpfs'te;
(2) tmpfs `noexec` → `exec`; (3) hazır `roundcube-auth` filtresi `userlogins.log` biçimini tanımıyor →
kendi filtremiz; (4) migration 034 `schema_migrations` satırı eksikti → eklendi; (5) panel webmail
linki `:8444` gösteriyordu (DB `public_port`) → public modda 443; "IMAP ön dolgu" gerçek host'u gösterir;
(6) kota tablosu satırları `display:grid` yüzünden dağılıyordu → düzeltildi.

**Doğrulama (2026-11-23):** `https://webmail.acmehost.example` LE (YR1, 2027-02-21), HTTP→HTTPS 301;
betikle giriş (test@) → Roundcube'dan test@ → admin@ gönderim → admin@ INBOX'a teslim ✅; hatalı giriş
`katman-roundcube` filtresine düşüyor ✅. `admin@acmehost.example` (DMARC rua, 512 MB) açıldı; parolası
`/root/mail-admin-mailbox.txt` (0600).

Komutlar:
```bash
printf '{"enabled":true}' | /usr/local/sbin/cloudpanel-mail-helper webmail-apply   # uygula / yeniden kur
docker logs --tail 50 cloudpanel-webmail; tail /var/log/cloudpanel-webmail/userlogins.log
fail2ban-client status katman-roundcube
python3 /root/rc-e2e.py   # uçtan uca: test@ ile giriş → admin@'e gönder → teslim kontrolü
```
Yeni alan adı: maili açılınca `webmail-apply` o alan adının vhost'unu ve LE sertifikasını ekler
(`webmail.<alan>` A kaydı bu sunucuyu göstermeli).

### 16.2 Yeni alan adında mail varsayılan açık (2026-11-23)

Abonelik/addon oluşturulunca mail otomatik açılır (`mail_enable_system`): helper `domain-apply`
(DKIM anahtarı), `mail_domains` satırı, sonra DNS şablonundaki mail kayıtları builtin bölgeye
(MX → cp1, SPF, DKIM, DMARC, `webmail` A) ve `webmail-apply`. Public modda `opendkim-testkey`
başarısızlığı artık **uyarı** (yeni anahtar DNS'e mail açıldıktan sonra yazılır; bir alan adı
tüm yapılandırmayı durduramaz). Ayrıntı: `docs/dns-plan.md` "Sunucu DNS şablonu".

## 17. Tümünü yakala, Junk klasörü, spam öğrenme, POP3 (2026-12-17)

### 17.1 Tümünü yakala (catch-all)

- Şema: `070_mail_catchall.sql` → `mail_domains.catchall_mailbox_id bigint REFERENCES mailboxes(id)
  ON DELETE SET NULL`. `NULL` = kapalı (varsayılan; bilinmeyen alıcı `550 User unknown`).
- API (alias ile aynı yetki: müşteri okur, yönetici/bayi yazar; abonelik etkin, posta açık, yığın açık):
  `GET /domains/{id}/mail/catchall`, `PUT /domains/{id}/mail/catchall` `{"mailbox_id": <id>|null}`.
  Hedef **yalnız aynı alan adının etkin bir posta kutusu** olabilir (başka alan adının id'si 404,
  pasif kutu 422). Harici hedef alanı yoktur → relay/backscatter yolu açılmaz. Değişiklik
  `sync-maps` ile doğrulanır; helper hatasında satır geri alınır. Denetim: `mail_events`
  `domain-update` (`action=catchall`). `GET /domains/{id}/mail` yanıtında `catchall` alanı.
- Postfix: `pgsql-virtual-alias-maps.cf` sorgusuna iki parça eklenir (yalnız kolon varsa):
  1. Catch-all açık alan adında her **etkin** posta kutusu kendine eşlenir (`info@d → info@d`);
     joker alias gerçek kutuları gölgelemesin diye. O adres için açık bir alias/forwarder satırı
     varsa kimlik satırı eklenmez — alias/forwarder önceliği aynen korunur.
  2. `@domain` anahtarı → `catchall_mailbox_id` kutusu; `m.domain_id = d.id AND m.active AND d.active`.
  Postfix sırası `user@domain` → `@domain` olduğundan açık adresler her zaman önce çözülür.
  Askıdaki alan adı yine `check_recipient_access` ile 450 alır; pasif posta alan adı
  `virtual_mailbox_domains` dışında kalır. Hedef kutu pasifleşirse catch-all durur (UI uyarır).
- UI: Mail sekmesinde "Tümünü yakala (catch-all)" kartı.

### 17.2 Spam → Junk, 30 gün, öğrenme

- Teslimde: Dovecot `sieve_before = /etc/dovecot/sieve-katman/spam-to-junk.sieve` (genel, root,
  helper `sievec` ile derler). `X-Spam: Yes` veya `X-Spam-Status: Yes,*` (rspamd `add_header` /
  `rewrite_subject`) → `fileinto :create "Junk"; stop;`. `stop` nedeniyle spam'e otomatik yanıt
  gitmez ve kullanıcı filtresi çalışmaz. Sıra: spam → panel tatil betiği (`sieve_before2`) →
  kullanıcının ManageSieve betiği. Alan adı bazlı spam kapalıysa rspamd başlık eklemez → dosyalama yok.
- Red: rspamd `reject` eşiği değişmedi (karantina modunda 999, değilse `reject_threshold`).
- `rewrite_subject` ve Bayes otomatik öğrenme eşiği seçilen spam eşiğinin altına inmez (en az 10 / 12).
- Junk: `special_use \Junk`, `auto = subscribe`, `autoexpunge = 30d` (kaydedilme tarihine göre;
  IMAP/POP3/LMTP oturum sonunda temizlenir).
- Öğrenme (imapsieve, yalnız `dovecot-sieve` eklentileri ve `rspamc` varsa): Junk'a COPY/MOVE →
  `learn-spam.sieve` → `bin/rspamd-learn-spam.sh`; Junk'tan başka klasöre (Trash hariç) →
  `learn-ham.sieve` → `rspamd-learn-ham.sh`. `vnd.dovecot.pipe` yalnız `sieve_global_extensions`
  içinde; kullanıcı betikleri program çalıştıramaz. Program vmail olarak çalışır ve
  `rspamc --connect 127.0.0.1:11334` kullanır; **parola okumaz/argv'ye koymaz**: rspamd
  denetleyicisi loopback'te ve `secure_ip` (paket varsayılanı 127.0.0.1/::1) ile yetkilidir; site
  kullanıcıları 127.0.0.1:11334'e `cloudpanel-egress` (FORBIDDEN_LOOPBACK) yüzünden ulaşamaz.
  Öğrenme hatası taşımayı engellemez (`exit 0`).
- Roundcube: `markasjunk` eklentisi açık, `junk_mbox = 'Junk'`, eklentinin kendi öğrenme sürücüsü
  kapalı (öğrenmeyi imapsieve yapar). Eklenti listesi değiştiği için `webmail-apply` konteyneri bir
  kez yeniden oluşturur.

### 17.3 POP3

- `dovecot-pop3d` (install.sh / extras-install.sh; deploy, kurulu `dovecot-core` sürümüne sabitleyerek
  kurar). Helper `pop3` protokolünü yalnız `/usr/lib/dovecot/pop3` varsa render eder.
- Dinleyiciler IMAP ile aynı adreste: 110 (STARTTLS; public modda `disable_plaintext_auth=yes` →
  TLS'siz kimlik doğrulama reddedilir), 995 (doğrudan TLS, sertifika varsa). Aynı passdb: pasif
  kutu ve askıdaki alan adı POP3'e de giremez.
- UFW (public): `MAIL_PORTS` 110/995 eklendi; `install.sh`, `cutover.sh` port listeleri aynı.
- fail2ban: `postfix-sasl`/`dovecot` jail portlarına `pop3,pop3s`. `dovecot` jail artık
  `/var/log/dovecot-info.log` + `/var/log/dovecot.log` dosyalarını okur (`backend=auto`):
  `log_path` ayarlı olduğundan giriş hataları journal'a hiç düşmüyordu.
- Dinleyici kümesi değişince helper dovecot'u `reload` yerine `restart` eder.
- İstemci bilgisi: `GET /domains/{id}/mail` ve `/capabilities` → `client` (IMAP 993/143,
  POP3 995/110, SMTP 587/465); webmail kartı ve abonelik "posta istemci kurulumu" penceresi POP3'ü gösterir.

Doğrulama (deploy sonrası):
```bash
ss -lntp | grep -E ':(110|995)\b'
openssl s_client -connect panel.acmehost.example:995 -quiet </dev/null | head -1   # +OK
doveconf -n | grep -E 'autoexpunge|imapsieve|sieve_before'
fail2ban-client status dovecot          # dosya listesi dovecot-info.log içermeli
postmap -q nobody@<alan> pgsql:/etc/postfix/pgsql-virtual-alias-maps.cf   # catch-all kapalı → boş
```

## 18. Posta işlemleri (M2): teslim günlüğü, kuyruk, RBL, tek kutu geri yükleme (2026-12-17)

Kod: `services/control-api/mail_ops_api.py` (`app.py` → `install_mail_ops`), yardımcı fiil
`cloudpanel-mail-helper` (`queue-list`, `queue-action`, `log-query`), geri yükleme
`cloudpanel-backup restore-mailbox`, RBL `services/control-api/mail_rbl.py`. Şema:
`071_mail_ops.sql` (`mail_rbl_checks`, `jobs` kısmi indeksi; mevcut anlamlar değişmez).

- **Kapsam:** `superadmin` her şey; `reseller` kendi müşterilerinin aboneliklerinin alan
  adları; `customer` kendi aboneliklerinin alan adları. `load_domain` silinmiş alan adı /
  aboneliği ve kapsam dışını 404 sayar (`UUID` biçimi bozuksa da 404). `POST` kuyruk ve
  `restore` uçları `legacy` oturumunda 403 (`Kullanıcı oturumu gerekli`). `admin/mail/*`
  rotaları yalnız süper yönetici (değilse `superadmin()` → 403).
- **Hata/geri dönüş:** Helper çağrısı (`mail_hosting_api.invoke_helper`) hata verir, JSON
  döndürmez veya `status=error` dönerse API 503 döner (`Posta yardımcısı başarısız…` /
  `Posta yardımcısı işlemi reddetti`); helper stderr'i ve host yolları API'den dışarı
  çıkmaz. Denetim kaydı `best effort`'tur (`backup_api.write_audit`, hata olsa da işlem
  yanıtı değişmez).

### 18.1 Teslim günlüğü

- `GET /domains/{id}/mail/log` — alan adı bazlı. Sorgu: `hours` 1–168 (varsayılan 24),
  `status` ∈ `sent|bounced|deferred|rejected` (dışı 422), `q` (≤254; küçük harfe çevrilir,
  `^[a-z0-9@._+=-]{1,254}$`, dışı 422), `limit` 1–1000 (varsayılan 200). Yanıt:
  `entries`, `source` (`file` → `/var/log/mail.log`, taze değilse/yoksa `journal`),
  `hours`, `truncated`, `matched`, `error`, `domain`. Girdi satırı:
  `time, queue_id, from, to, status, relay, dsn, reason, service`.
- `GET /admin/mail/log` — süper yönetici; aynı parametreler + isteğe bağlı `domain`
  (ana bilgisayar biçimi `HOST_RE`, dışı 422; boşsa tüm alan adları, helper `domains`
  filtresi olmadan çalışır). Yanıtta `domain` alanı yoktur.
- Helper `log-query` (sudoers `ops/mail-server/sudoers`'ta `^log-query$`): girdi `hours`,
  `domains?` (en çok 2000), `status?`, `query?`, `limit`. Kaynak dosya (`/var/log/mail.log`,
  `.1` dahil; geriye 96 MB) veya `journal`; `LOG_TIME_LIMIT=25 sn` içinde toplanır,
  `truncated` bu sınırı veya satır sınırını bildirir. Müşteri/bayi çağrısında API
  `domains=[hostname]` geçirir **ve** dönen satırları `filter_log_entries` ile gönderen /
  alıcı alan adına göre ikinci kez süzer (helper hatası başka kiracının adresini
  sızdıramaz).
- Kilit: `log-query` ve `queue-list` `LOCK_FREE_VERBS` içindedir; helper'ın
  `/run/cloudpanel-mail.lock` kilidini beklemez veya bloklamaz.
- UI: alan adı Mail sekmesinde "Teslim günlüğü" kartı (`mail.js` →
  `KatmanMailOps.deliveryLog`): aralık (1/6/24/72/168 saat), durum, adres/kuyruk araması;
  yönetici Mail barındırma sayfasında tüm alan adları için aynı kart + alan adı süzgeci
  (`mountAdmin`). Kaynak ve "sınırlandı" notu alt satırda; en fazla 7 gün.

### 18.2 Postfix kuyruğu

- `GET /admin/mail/queue` — süper yönetici; helper `queue-list` (`postqueue -j`, kilit yok).
  Yanıt: `total`, `counts` (kuyruk adına göre), `items`, `truncated`. Satır: `id`,
  `queue`, `sender`, `recipients` (ilk 50), `recipient_count`, `size`, `arrival`,
  `age_seconds`, `reason` (ilk gecikme nedeni); en yeni 500 (`QUEUE_MAX_ITEMS`), geliş
  zamanına göre yeniden eskiye.
- `POST /admin/mail/queue` `{"action": "...", "queue_id": "..."}` (`extra=forbid`):
  - `action` ∈ `flush|retry|delete|hold|release` (dışı 422, `legacy` 403).
  - `flush` dışındaki her işlem `queue_id` ister: `^[0-9A-Za-z]{5,20}$`, `ALL` (büyük/küçük
    harf) reddedilir → 422; tek kimlik dışında toplu işlem yoktur. Helper da aynı kuralları
    yeniden doğrular (`bad_input`).
  - Eşleme (helper `queue-action`, zaman aşımı 120 sn): `flush` → `postqueue -f` (tüm
    kuyruk yeniden denenir); `retry` → `postqueue -i <id>`; `delete` → `postsuper -d <id>`
    (**iletiyi teslim etmeden kalıcı olarak siler**); `hold` → `postsuper -h <id>`;
    `release` → `postsuper -H <id>`.
  - Yanıt: `{"action", "queue_id", "affected"}` (`queue_id` flush'ta `null`; `affected`
    `Deleted/Requeued/Placed on hold/Released from hold: N message` satırından, yoksa
    `null`). Denetim: `mail.queue.action` (`action`, `queue_id`).
- UI: yönetici "Posta kuyruğu" paneli — özet sayaç, satır başına "Yeniden dene",
  "Beklet"/"Serbest bırak" (`item.queue === 'hold'` ise release), "Sil" (silmede
  `KatmanUI.confirm` onayı, kalıcı silme uyarısı), "Tümünü yeniden dene" (`flush`),
  "Yenile" ve 500 satır sınırı notu.

### 18.3 RBL günlük kontrolü

- Modül `mail_rbl.py`; şema `071_mail_ops.sql` → `mail_rbl_checks` (`checked_at`, `trigger`
  ∈ `timer|manual`, `status` ∈ `clean|listed|partial|error`, `ips` jsonb, `results` jsonb,
  `listed` ≥0, `error` ≤64; `checked_at DESC` indeksi; `controlapi` rolüne
  SELECT/INSERT/UPDATE/DELETE + sequence).
- Bölgeler (`ZONES`): `zen.spamhaus.org` (Spamhaus ZEN, `critical`, IPv6),
  `b.barracudacentral.org` (Barracuda, `warning`), `bl.spamcop.net` (SpamCop, `warning`),
  `psbl.surriel.com` (PSBL, `warning`). SORBS 2024'te kapandığı için yok. IPv6 adresleri
  yalnız `ipv6=true` bölgelere sorgulanır. `results` her `(ip, zone)` için
  `{ip, zone, name, result, codes}` (`codes` yalnız listede ilk 4 yanıt).
- Çözümleyici: yalnız `127.0.0.1:5335` (rspamd'ın yerel Unbound'u,
  `ops/mail-server/rspamd-resolver.sh`), genel çözümleyiciye **geri dönüş yoktur**
  (genel çözümleyici yanlış "temiz" sonucu verir). Ortam ezmeleri:
  `CONTROL_RBL_RESOLVER=host:port` ve `CONTROL_RBL_IPS="1.2.3.4,5.6.7.8"` (virgül/boşluk);
  yoksa `hostname -I` çıktısındaki genel tek yayın adresleri (IPv4 önce, en çok 4,
  `MAX_IPS`). Sorgu: 3 sn zaman aşımı, 2 deneme, 8 eşzamanlı iş parçacığı.
- Sonuç yorumu (`interpret_answer`): `rcode=3` veya adres yok → `clean`; yanıt
  `127.255.255.0/24` ise **`refused`** (sorgu reddi; **asla "listede" sayılmaz** — genel
  çözümleyici, rate-limit, tip hata); `127/8` dışı adres veya diğer `rcode` → `error`.
  Genel durum (`summarize`): herhangi bir IP herhangi bir bölgede listeliyse `listed`;
  hiç sonuç/yanıt yoksa `error`; bazı bölgeler yanıt vermediyse `partial`; hepsi `clean`
  ise `clean`. `error` alanı: `no_public_ip`, `resolver_unavailable`, `refused`. `per_ip` her IP için
  `{ip, listed: [zone...], complete}` verir (`complete=false` → refused/error var).
- Saklama: her koşu `store()` ile bir satır ekler ve en yeni **120** satırı (`KEEP_ROWS`)
  tutar, fazlasını siler. `latest()` son satırı `per_ip` ile döndürür (satır yoksa `null`).
- Uyarılar (`sync_alerts`): listedeki her IP için `rule='mail_rbl_listed'`,
  `scope='host'` tek uyarı açılır (`fingerprint =
  sha256('mail_rbl_listed:<ip>')[:16]`, `value=listed zone sayısı`, `threshold=1`).
  Şiddet: Spamhaus veya ≥2 bölge → `critical`, değilse `warning`. Hâlâ listedeyse
  `repeat_count` artırılır; o IP için **eksiksiz** (complete) koşu listede değilse uyarı
  `resolved` olur. Sunucudan çıkmış (re-IP) IP'nin açık uyarısı da `clean`/`listed` bir
  koşuda otomatik kapanır. `ops/cloudpanel-metrics.py` `LOAD_OPEN_SQL` bu kuralı
  (`mail_rbl_listed`) hariç tutar; metrics bu satırları sahiplenmez, yoksa kapatırdı.
- API (süper yönetici):
  - `GET /admin/mail/rbl` → `{"last": <son koşu veya null>, "zones": [{zone, name,
    severity, ipv6}]}`.
  - `POST /admin/mail/rbl/check` → aynı kontrolü `trigger='manual'` çalıştırır, denetim
    `mail.rbl.check` (`status`, `listed`), aynı gövdeyle yeni `last`/`zones` döner.
- CLI/systemd: `mail_rbl.py --once` (başka argüman → kullanım hatası, çıkış 2; DB
  bağlantısı `CONTROL_DATABASE_URL`; stdout tek satır JSON `{status, listed, ips, error}`;
  koşu 0 döner). `ops/systemd/cloudpanel-mail-rbl.service`: oneshot,
  `User=controlapi`, `Nice=10`, `MemoryMax=96M`, `TasksMax=16`, `TimeoutStartSec=120`,
  `NoNewPrivileges`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp`,
  `UMask=0077`, `IPAddressAllow=localhost` + `IPAddressDeny=any`,
  `RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK` (`hostname -I` için).
  `cloudpanel-mail-rbl.timer`: `OnBootSec=15min`, `OnCalendar=daily`,
  `RandomizedDelaySec=1h`, `AccuracySec=5min`, `Persistent=true`. `deploy-control-api.sh`
  birimleri kurar ve `systemctl enable --now cloudpanel-mail-rbl.timer` eder (hata
  uyarıdır). RBL kontrolünden önce rspamd çözümleyicisi kurulu olmalıdır; değilse durum
  `error` + `resolver_unavailable` olur.
- UI: yönetici "Kara liste (RBL) kontrolü" paneli — son kontrol zamanı, durum etiketi,
  "Şimdi kontrol et", IP × liste × sonuç tablosu (`listed/clean/refused/error`) ve
  `RBL_ERRORS` (`no_public_ip`, `resolver_unavailable`, `refused`) uyarı kutusu.

### 18.4 Tek kutu geri yükleme (birleştirme)

- **Yalnız birleştirir:** yedekte olup `maildir`'de şu an bulunmayan iletiler eklenir;
  mevcut ileti silinmez, üzerine yazılmaz; yedekten sonra silinen iletiler geri gelir.
  Eksik klasörler (`Maildir++`) 0700 + vmail sahipliğiyle oluşturulur, `subscriptions`
  dosyası satır birleşimi olarak eklenir (mevcut satırlar korunur).
- API:
  - `GET /domains/{id}/mail/mailboxes/{mid}/backups` — alan adı kapsamı + kutu aynı alan
    adında olmalı (değilse 404). Yanıt: `mailbox {id, local_part, email}`, `can_restore`
    (`self_service`: `legacy` 403, rol `superadmin|reseller|customer` dışı 403, müşteride
    abonelik `active` değil veya alan adı askıdaysa 403 → burada `can_restore=false`) ve
    `runs`: `backup_runs` + `backup_artifacts` üzerinden `a.source='var/vmail/<alan>'`,
    `a.name LIKE 'mail-%'`, `r.status ∈ (succeeded, verified)`, `pruned_at IS NULL`,
    `snapshot IS NOT NULL` koşular (en fazla 50, `started_at` yeniden eskiye). Satır:
    `id, snapshot, started_at, finished_at, backup_type, storage, trigger, bytes`
    (`bytes` yalnız süper yöneticide sayı olarak, diğerlerinde `null`).
  - `POST /domains/{id}/mail/mailboxes/{mid}/restore` (HTTP 202) gövde:
    `{"run_id": "<36 karakter>", "confirm": "<yerel bölüm veya tam e-posta>"}`
    (`extra=forbid`). Doğrulama sırası: `run_id` `UUID` değilse 404 (`Yedek bulunamadı`);
    alan adı/kutu kapsamı 404; `self_service` ihlali 403; `confirm` (kırpılmış, küçük harf)
    `local_part` veya `email` değilse 422 (`Onay, posta kutusu adıyla aynı olmalı.`);
    koşu alan adının `mail_runs` listesinde (son 500) değilse 404 (`Bu yedekte alan
    adının postası yok`). İşlemler `pg_advisory_xact_lock(74182001)` altında yapılır; aynı
    alan adı için `queued|running` durumda `restore-run` veya `result` içinde bu alan adını
    taşıyan `restore-mailbox` işi varsa **409** (`Başka bir geri yükleme sürüyor.`).
    `jobs` satırı: `operation='restore-mailbox'`, `status='queued'`, `actor_id`,
    `site_id`, `result={status:'queued', domain, mailbox, run_id, snapshot}` (JSON
    `json.dumps` varsayılanıyla yazılır, `domain_pattern` buna göre arar). Yanıt:
    `{"id", "status": "queued", "mailbox", "url": "/domains/<id>/mail/restores"}`.
    Denetim: `mail.restore.mailbox` (`domain`, `mailbox`, `run_id`, `job_id`).
  - Arka plan işi (`executor.submit` → `backup_api.invoke_backup_verb('restore-mailbox',
    {job_id, run_id, snapshot, domain, local_part, confirm})`): `result.status ==
    'restored'` → `jobs.status='succeeded'`, aksi veya istisna → `failed`
    (`error='restore_failed'`). `result` `safe_job_result` ile sadeleştirilir (host yolu,
    ham detay veya ortam modeli yok): `status, phase, mailbox, snapshot,
    merge{added, present, folders, folders_created, bytes}, error? + sabit Türkçe message,
    warnings` (sayı). Hata kodları `RESTORE_ERRORS`: `not_found`, `invalid_input`,
    `busy`, `verify_failed`, `insufficient_space`, `remote_unavailable`,
    `config_invalid`, `restore_failed` (bilinmeyen kod `restore_failed`'a eşlenir).
  - `GET /domains/{id}/mail/restores?limit=` — `limit` 1–100 (varsayılan 20);
    `operation='restore-mailbox'` ve `result` metninde alan adı geçen işler, `created_at`
    yeniden eskiye; JSON'u ayrıştırılan `result.domain` alan adıyla birebir eşleşmeyen
    satırlar elenir. Yanıt `{jobs: [{id, status, created_at, updated_at, result}]}`;
    `result` yukarıdaki sadeleştirilmiş görünüm, `queued` satırda `status='queued'` kalır.
- Helper `cloudpanel-backup restore-mailbox` (sudoers `services/control-api/sudoers`'ta
  `^restore-mailbox$`; girdi JSON stdin): `FileLock(RESTORE_LOCK)` +
  `FileLock(LOCK_DEFAULT)`; `jobs` satırı helper içinde de (`state.update_job`) güncellenir.
  Akış: `verify` (koşu dizini + manifest + `mail-<alan>.tar.zst` artefaktı + artımlı
  zincir; `manifest`'te alan adının postası yoksa `not_found`), boş alan koruması (spool
  için en az 256 MB; `insufficient_space`), spool'a çıkarım (`MAIL_RESTORE_MAX_FILES =
  1.000.000`, `MAIL_RESTORE_MAX_BYTES = 64 GiB` aşımı `invalid_input`), `merge`, `index`
  (`doveadm force-resync -u <e-posta> '*'` + `doveadm quota recalc -u <e-posta>`; hatalar
  yalnız uyarıdır, işlem başarısız olmaz). Geçici staging her durumda silinir. Çıkış
  kodu: `restored` → 0; `not_found` → 3; `invalid_input`/`config_invalid` → 2; diğer
  başarısızlıklar → 1 (kilit meşgulse 4, `busy`).
- Merge kuralları (`merge_maildir`): kaynak ve hedef gerçek dizin olmalı (`_real_dir`);
  hedef `<local>/Maildir` veya ara bileşen sembolik bağ ise `invalid_input`
  (`_ensure_real_dir` bağı takip etmez, mevcut symlink'i reddeder). Kaynaktan yalnız
  `<klasör>/cur` ve `<klasör>/new` altındaki **normal dosyalar** kopyalanır; sembolik bağ,
  aygıt, Dovecot dizin/uidlist dosyaları yok sayılır (`ignored`). İleti anahtarı dosya
  adının `:` ve `,` öncesi kısmıdır; hedefte var olan anahtar `present` sayılır, kopya
  `O_EXCL` geçici dosya + `os.link` ile yazılır (mevcut dosyaya asla dokunulmaz;
  `O_NOFOLLOW`). Klasör adı `^\.[^/\x00-\x1f\x7f]{1,254}$` ile sınırlıdır.
- UI (`static/views/mail-ops.js`): posta kutusu satırında "Yedekten geri yükle" düğmesi
  (`mail.js` → `KatmanMailOps.restoreMailbox`) → yedek seçimi (tam/artımlı, uzak depo
  etiketi) + birleştirme açıklaması + yerel bölümü yazma onayı → `POST .../restore`;
  ardından 3 sn arayla (ilk 2 sn, hata halinde 6 sn, en çok 400 deneme)
  `restores?limit=20` yoklanır, sonuçta "N ileti geri yüklendi, M ileti zaten vardı"
  bildirimi ve `onDone` ile liste yenilenir. `can_restore=false` veya `runs` boşsa
  bildirimle durur.
- Yerleşim notu: `index.html` `/ui/views/mail-ops.js`'i yükler; `browser.py`
  `/ui/views/{name}` **açık izin listesi** `mail-ops.js`'i içermelidir (bu turda eklendi).
  Eksikse 404 döner; yönetici kuyruk/RBL panelleri, teslim günlüğü kartı ve geri yükleme
  düğmesi görünmez.

### 18.5 Doğrulama komutları

```bash
# Migration ve şema
sudo -u postgres psql -d cloudpanel_control -c "SELECT version FROM schema_migrations WHERE version=71;"
sudo -u postgres psql -d cloudpanel_control -c '\d mail_rbl_checks'
sudo -u postgres psql -d cloudpanel_control -c '\d jobs' | grep restore_mailbox
# RBL birimi, timer'ı ve son koşular
systemctl status cloudpanel-mail-rbl.timer --no-pager
systemctl list-timers 'cloudpanel-mail-rbl*' --no-pager
journalctl -u cloudpanel-mail-rbl.service -n 20 --no-pager
sudo -u postgres psql -d cloudpanel_control -c \
  "SELECT id,checked_at,trigger,status,listed,error FROM mail_rbl_checks ORDER BY checked_at DESC LIMIT 5;"
ss -lunp | grep 5335                 # yerel Unbound çözümleyici (127.0.0.1:5335)
# Helper fiilleri (JSON stdin; sudoers satırları kurulu)
sudo -n /usr/local/sbin/cloudpanel-mail-helper queue-list </dev/null | head -c 300; echo
printf '%s' '{"hours":24,"limit":5}' | sudo -n /usr/local/sbin/cloudpanel-mail-helper log-query
# aşağıdaki geçersiz işlem reddedilmeli (unknown queue action); canlıya delete/hold uygulamayın
printf '%s' '{"action":"bogus"}' | sudo -n /usr/local/sbin/cloudpanel-mail-helper queue-action
# Günlük kaynağı ve API (oturum çereziyle)
ls -l /var/log/mail.log
curl -fsS -b cookies.txt 'https://<panel>/admin/mail/rbl' | head -c 300; echo
curl -fsS -b cookies.txt 'https://<panel>/admin/mail/queue' | head -c 300; echo
curl -fsS -b cookies.txt 'https://<panel>/domains/<alan-id>/mail/log?hours=24&status=bounced&limit=50'
curl -fsS -o /dev/null -w '%{http_code}\n' 'https://<panel>/ui/views/mail-ops.js'   # 200
# Geri yükleme iş geçmişi
sudo -u postgres psql -d cloudpanel_control -c \
  "SELECT id,status,created_at,updated_at FROM jobs WHERE operation='restore-mailbox' ORDER BY created_at DESC LIMIT 5;"
```

Dovecot logları haftalık (veya 50 MB'ta) döner, 4 kopya tutulur: `ops/mail-server/cloudpanel-dovecot.logrotate`.

## 19. Kendi adresinden gönderme, alan adının kendi posta adları, otomatik kurulum (2026-12-27)

**Gönderen denetimi.** Girişli gönderimde (587/465, webmail dahil) hesap yalnız sahibi olduğu adresten yazabilir:
- Zarf göndereni: Postfix `reject_sender_login_mismatch` + `/etc/postfix/pgsql-sender-login-maps.cf`.
  Sahip = kutunun kendisi; kutusu olmayan takma ad/yönlendirme adresinde iletinin ulaştığı kutular; hiç sahibi
  olmayan adreslerde alan adının "tümünü yakala" kutusu. Kutusu da olan bir adresin yönlendirildiği kişi o adresten yazamaz.
- `From` başlığı: rspamd `KATMAN_FROM_MISMATCH` (`/etc/rspamd/rspamd.local.lua`), spam süzgeci kapalıyken de çalışır.
  rspamd kurulu değilse yalnız zarf denetlenir.
- Kapsam dışı: sitelerin PHP `mail()` gönderimi (sendmail yolu, giriş yok).

**`mail.` `imap.` `smtp.` `pop.` + `autoconfig.` `autodiscover.`** (`names-apply`; `cloudpanel-mail-names.timer`, saatlik;
posta açılınca/alan silinince hemen):
- Yalnız DNS'i bu sunucuyu gösteren adlar; sitesi olan ada dokunulmaz. Alan başına tek LE sertifikası
  (`/etc/cloudpanel-mail/names/<alan>.crt|key`), acme durumu webmail'inkiyle ortak → aynı günlük yenileme.
- Dovecot `local_name` (`/etc/dovecot/katman-names.conf`), Postfix `tls_server_sni_maps` (`/etc/postfix/katman-sni`;
  `.db` özel anahtarı içerir, 0600). Yenilemede `names-reload` ikisini de yeniden kurar.
- nginx `cloudpanel-mailnames-<alan>.conf`; tarayıcıyla açılırsa webmail'e gider. Durum: `names.json`,
  hazır adlar `mail_domains.tls_names`. Başarısız istek 6 saat sonra yinelenir. MX değişmez (cp1).

**Otomatik kurulum.** Thunderbird: `autoconfig.<alan>/mail/config-v1.1.xml` (nginx, sabit). Outlook:
`autodiscover.<alan>/autodiscover/autodiscover.xml` → `mail_setup_api.py`. iPhone/iPad/Mac:
`/mail-setup/apple?email=…` (kurulum dosyası, şifre içermez). SRV: `_imaps`, `_pop3s`, `_submissions`, `_submission`,
`_autodiscover`. Kayıtlar DNS şablonunda (migration 100); dış DNS kullananlar için posta sayfasında listelenir.
