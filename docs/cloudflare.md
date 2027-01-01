# Cloudflare Tunnel (acmehost.example → CloudPanel VM)

VM'in genel bir IP'si yoktur. Site trafiği Cloudflare kenarından, VM'den dışarı
kurulan **uzak yönetimli** bir Cloudflare Tunnel üzerinden gelir. Kenar TLS'i
Cloudflare Universal SSL sonlandırır; tünel içinde origin'e sabit bir SNI ile
gidilir ve isteğin `Host` başlığı hangi site vhost'unun seçileceğini belirler.

## Mimari

```
istemci ──TLS──> Cloudflare kenarı (Universal SSL, WAF)
                     │  *.acmehost.example (explicit CNAME -> <tunnel-id>.cfargotunnel.com)
                     ▼
              cloudflared (VM, dışa bağlantı; gelen port yok)
                     │  https://127.0.0.1:443
                     │  SNI=tunnel-origin.internal, noTLSVerify=true
                     ▼
              CloudPanel nginx :443
                 ├─ server_name tunnel-origin.internal → return 444
                 └─ Host: <site> → ilgili site vhost'u (php/node/docker)
```

Kritik noktalar:

- **Genel IP / port açma yok.** cloudflared yalnızca dışarı bağlanır (TCP 7844
  ve QUIC/UDP 7844).
- **Kenar TLS'i** Cloudflare tarafındadır. Origin'de otomatik sertifika yoktur;
  `tunnel-origin.internal` için 10 yıllık self-signed sertifika kullanılır ve
  `noTLSVerify=true` ile doğrulanmaz. Sabit `originServerName` sayesinde
  nginx'in `ssl_reject_handshake` varsayılanı aşılmaz.
- **Universal SSL kapsamı tek seviyedir.** Ücretsiz Universal SSL yalnızca
  `*.acmehost.example` biçimindeki adları kapsar (`clp-test.acmehost.example` gibi).
  İki seviyeli adlar (`app.eu.acmehost.example`) bu sertifikayla eşleşmez ve
  tarayıcıda sertifika hatası verir; bunlar için **Total TLS**
  (Advanced Certificate Manager) gerekir. Aynı nedenle her yayın adı için ayrı
  DNS CNAME'i açılır; iç içe adlar ayrıca Total TLS kapsamına alınmalıdır.
- **Joker (wildcard) DNS kaydı yoktur.** Her site için açık bir CNAME oluşturulur; bu, hangi
  adın yayında olduğunu denetlenebilir kılar ve yanlışlıkla site açılmasını
  engeller.
- `default.conf` `listen 443 ssl default_server; ssl_reject_handshake on;`
  olarak kalır. `tunnel-origin.internal` vhost'u **default değildir** ve
  eşleşmeyen istekleri `return 444` ile kapatır.
- Port 80, CloudPanel tarafından HTTPS'e yönlendirilir; tünel yalnızca 443'ü
  kullanır.

## Bileşenler

| Bileşen | Değer |
| --- | --- |
| Tünel adı | `cloudpanel-acmehost` (`config_src=cloudflare`) |
| Bölge | `acmehost.example` |
| Ingress | `*.acmehost.example` → `https://127.0.0.1:443`, ardından `http_status:404` |
| Origin ayarları | `noTLSVerify=true`, `originServerName=tunnel-origin.internal`, `connectTimeout=10` |
| Origin vhost | `/etc/nginx/sites-enabled/tunnel-origin.internal.conf` |
| Origin sertifika | `/etc/nginx/ssl/tunnel-origin.internal.{crt,key}` (CN aynı, 3650 gün, key 0600) |
| cloudflared | `/usr/local/bin/cloudflared`, sürüm `2026.11.1`, sha256 pinli |
| Servis | `cloudflared.service` (DynamicUser, hardened, `--no-autoupdate`) |
| Bağlayıcı tokenı | `/etc/cloudpanel-control/cloudflared.env` (0600 root, `TUNNEL_TOKEN=`) |
| API kimliği | `/etc/cloudpanel-control/cloudflare.env` (0600 root) |

## Token izinleri

`/etc/cloudpanel-control/cloudflare.env` üç anahtar içerir:

```
CLOUDFLARE_API_TOKEN=***
CLOUDFLARE_ACCOUNT_ID=***
CLOUDFLARE_ZONE_NAME=acmehost.example
```

Token için gereken izinler:

| Kapsam | İzin | Neden |
| --- | --- | --- |
| Zone → DNS | **Edit** (`Zone.DNS:Edit`) | CNAME oluşturma/silme |
| Zone → Zone | **Read** (`Zone:Read`) | bölge kimliği ve MX hedeflerini okuma |
| Account → Cloudflare Tunnel | **Edit** (`Account.Cloudflare Tunnel:Edit`) | tünel oluşturma, ingress PUT, tünel tokenı |

Notlar:

- Token **account-scoped** olmalı ve yalnızca `acmehost.example` bölgesine
  kısıtlanmalıdır.
- `GET /accounts/{account_id}/tokens/verify` bu token türünde "Invalid API
  Token" dönebilir (User Details:Read yok). Araç bunu uyarı sayar; asıl kapı
  bölge okuması ve tünel yazma denemesidir.
- **Zero Trust onboarding:** Hesapta hiç Zero Trust organizasyonu açılmamışsa
  `Account → Cloudflare Tunnel → Edit` izni olsa bile ilk `POST /cfd_tunnel`
  başarısız olabilir. Dashboard → **Networking → Tunnels** bir kez açıldığında
  organizasyon kurulur ve aynı çağrı çalışır.
- Tünel izni yoksa `tunnel-setup.sh` şu hatayı verir: `Account → Cloudflare
  Tunnel → Edit gerekli` ve 403/10000 kodunu yazar. Token değeri hiçbir zaman
  yazdırılmaz.

## Araçlar

```
sudo ops/cloudflare/tunnel-setup.sh --dry-run   # salt-okunur plan
sudo ops/cloudflare/tunnel-setup.sh --install   # idempotent kurulum
sudo ops/cloudflare/tunnel-setup.sh --status    # tünel id, servis, ingress, RAM
sudo ops/cloudflare/tunnel-setup.sh --remove    # servis + vhost; DNS'e dokunmaz
```

`--install` sırası: token/bölge doğrulama → tüneli yeniden kullan veya oluştur
(oluşturmadan önce tek kullanımlık `cloudpanel-permprobe-*` tüneli ile yazma
izni denenir ve silinir) → ingress PUT (aynıysa atlanır) → origin sertifikası +
vhost (`nginx -t`, hata varsa geri alma) → cloudflared indirme/doğrulama →
`cloudflared.env` (0600) → unit + enable/start. Her adım tekrar çalıştırılabilir.

`--remove` yalnızca `cloudflared.service`, `cloudflared.env`, origin vhost ve
sertifikayı kaldırır. Cloudflare tarafındaki tünel ve DNS kayıtları **korunur**.

### cloudflared sürümü ve sha256

Sürüm ve arm64 sha256 `ops/cloudflare/tunnel-setup.sh` içinde pinlidir:

```
2026.11.1  b155cec3e48e489cfb8e5c602769fb8c771083018d8881d68b4d18a791567c5a
```

Güncelleme prosedürü:

1. Yeni sürümü güvenilir bir hostta indirin:
   `https://github.com/cloudflare/cloudflared/releases/download/<sürüm>/cloudflared-linux-arm64`
2. `sha256sum` ile özeti alın ve sürüm numarasıyla birlikte scriptteki
   `CF_VERSION` / `PINNED_SHA256[arm64]` değerlerini güncelleyin.
3. Testleri çalıştırın (`tests/test_cloudflare_tooling.py` pinleri doğrular).
4. `--install` yeniden çalıştırıldığında sürüm eşleşmiyorsa indirir ve doğrular.

amd64 için depoda pin yoktur (VM aarch64). Doğrulanmış özet
`CLOUDFLARED_SHA256_AMD64` (veya genel `CLOUDFLARED_SHA256`) ile verilmelidir.
Hava boşluklu/mirror kurulumunda `CLOUDFLARED_URL` ve `CLOUDFLARED_SHA256` da
kullanılabilir. Özet boşsa araç kurulumu reddeder.

## Runbook

### Yeni site yayına alma

1. Site CloudPanel'de oluşturulur ve nginx vhost'u `Host: <site>` ile 200 verir.
2. DNS kaydı (root, onaylı):
   ```
   sudo ops/cloudflare/dns-record.py create app.acmehost.example --confirm app.acmehost.example
   ```
   Önce plan: `--dry-run`. Kayıt `CNAME <tunnel-id>.cfargotunnel.com`,
   `proxied=true` olur. Var olan aynı kayıt ikinci kez oluşturulmaz (idempotent).
3. Doğrulama: `curl -I https://app.acmehost.example` → 200/301.
4. `dns-record.py list` yalnızca `hostname type proxied` yazar.

### Siteyi kaldırma

```
sudo ops/cloudflare/dns-record.py delete app.acmehost.example --confirm app.acmehost.example
```

Yalnızca bu aracın yönettiği CNAME (hedefi tünel) silinir. Apex, `mail`,
`webmail`, `autoconfig`, `autodiscover`, `_` etiketli adlar ve bölgedeki MX
hedefleri reddedilir; var olan A/TXT/MX kaydı asla ezilmez.

### Uçtan uca doğrulama (VM dışından)

Yayın adı, VM'de değil **internet tarafındaki bir hosttan** doğrulanır:

```
curl -sS -D- https://app.acmehost.example/ -o /tmp/out   # 200, geçerli sertifika, HTTP/2
dig +short app.acmehost.example                          # Cloudflare kenar IP'leri
```

- `server: cloudflare` ve `cf-ray` başlıkları isteğin kenardan geçtiğini
  gösterir; `-k` kullanmadan 200 alınmalıdır.
- WAF origin'de (nginx + ModSecurity CRS) çalışır: zararsız istek `200`,
  SQLi denemesi `403` döner ve `/var/log/nginx/modsec-audit.log` içinde
  `942100` + `949110` kaydı görünür.
- Kaydı olmayan bir alt ad (`yok-boyle.acmehost.example`) DNS'te `NXDOMAIN` olur;
  kenar IP'sine zorlanırsa Cloudflare `1016` döner. Hiçbir durumda `1033`
  (tünel yok) görünmemelidir.
- Panel `:8443` tüm arayüzlerde (`listen 8443 ssl http2`) dinler; panonun
  erişim denetimi tek katmanda, UFW'dedir: `8433:8443/tcp` yalnızca
  `10.20.55.0/24` kaynağına açıktır, `Anywhere`/v6 kuralı yoktur ve varsayılan
  giriş politikası `DROP`'tur. Adresi DHCP'ye sabitlemek paneli bir kira
  değişiminde düşürebildiği için listen satırı IP'ye bağlanmaz. Kontrol API'si
  (`127.0.0.1:18080`) loopback'tedir. Genel/tünel yolundan `:8443`'e
  erişilemez; kenarın desteklediği `:8443` portundan gelen istek tünelle origin
  `:443`'e gider, panele değil. CloudPanel güncellemesi `cloudpanel.conf` listen
  satırlarını yenilerse UFW kuralı yalnız `10.20.55.0/24` kaynağına izin
  vermeye devam eder; iki katman birlikte uygulanır.
- RAM'de tutulan cloudflared süreci bu kurulumda ~30–40 MiB'dir.

### Tüneli kaldırma / yeniden kurma

```
sudo ops/cloudflare/tunnel-setup.sh --remove
sudo ops/cloudflare/tunnel-setup.sh --install
```

`--remove` DNS'i silmez; siteler tünel kapalıyken 1033 verir. Yeniden kurulum
aynı tüneli ve ingress'i geri getirir.

### API token rotasyonu

1. Cloudflare dashboard'da yeni tokenı yukarıdaki üç izinle oluşturun.
2. `/etc/cloudpanel-control/cloudflare.env` dosyasını 0600 root olarak
   güncelleyin (token değerini kabuk geçmişine yazmayın).
3. `sudo ops/cloudflare/tunnel-setup.sh --status` ve `--dry-run` ile doğrulayın.
4. Eski tokenı dashboard'dan iptal edin.

### Token hijyeni (tek kopya kuralı)

Token yalnızca `/etc/cloudpanel-control/cloudflare.env` (0600 root) içinde
durur. Kopya avı ve geçmiş kuralları:

```
sudo grep -rlF "$(sed -n 's/^CLOUDFLARE_API_TOKEN=//p' /etc/cloudpanel-control/cloudflare.env)" \
  / --exclude-dir=proc --exclude-dir=sys --exclude-dir=dev --exclude-dir=run
# yalnızca env dosyasının kendisi dönmeli
```

- Değeri hiçbir zaman `export TOKEN=...`, `env`, `curl -H` argümanı veya
  `systemd Environment=` satırına yazmayın; unit `EnvironmentFile=` kullanır.
- Kabuk geçmişi: `HISTCONTROL=ignoreboth` (boşlukla başlayan komut ve tekrar
  kaydedilmez) ve `HISTIGNORE='*TOKEN*:*PASSWORD*:*SECRET*:*KEY=*'`.
  `/root/.bashrc` ve `/home/panel/.bashrc` bu şekilde ayarlıdır; `HISTSIZE`
  1000/2000 üstüne çıkarılmaz ve geçmiş dosyaları 0600'dür.
- Teşhis komutlarında değeri `sed`/`cut` ile maskeleyin; `journalctl`,
  `ps e`, `systemctl show -p Environment` çıktısını paylaşmayın.
- Rotasyon sonrası aynı `grep` taramasını tekrarlayın ve eski tokenın
  dashboard'da iptal edildiğini doğrulayın.

### Tünel (connector) tokenı rotasyonu

Tünel tokenı Cloudflare tarafında döndürülürse `cloudflared.env` eski kalır ve
connector 1033 verir. Düzeltme:

```
sudo ops/cloudflare/tunnel-setup.sh --install
```

`--install` tünel tokenını yeniden çeker, dosyayı 0600 yazar ve servisi
yeniden başlatır. Token argv'de görünmez.

### Deploy entegrasyonu

`ops/deploy-control-api.sh` bu araçları **otomatik çalıştırmaz**; deploy
sırasında tünel değişikliği istenmiyorsa bu bilinçli bir sınırdır. İstenirse
dağıtım sonrası ayrı, onaylı bir adım olarak eklenebilir:

```
# opsiyonel, deploy'a dahil DEĞİL
sudo ops/cloudflare/tunnel-setup.sh --install
```

Repo'da hiçbir token veya tünel tokenı bulunmaz; tüm kimlikler VM'deki 0600
dosyalarda tutulur.

## Sorun giderme

### 1033 — Argo Tunnel error

Kenar, tünele ulaşamıyor: connector kapalı, token geçersiz veya dışa çıkış
engelli.

```
sudo systemctl status cloudflared.service
sudo journalctl -u cloudflared.service -n 100 --no-pager
sudo ops/cloudflare/tunnel-setup.sh --status
```

- Servis `failed`/`inactive` ise: `sudo ops/cloudflare/tunnel-setup.sh --install`.
- Günlükte `Unauthorized: Invalid tunnel secret` varsa tünel tokenı bayattır →
  `--install` (token yeniden çekilir).
- `dial tcp ... timeout` varsa VM'den `7844/tcp` ve `7844/udp` dışa çıkışı
  kontrol edin; kurumsal güvenlik duvarı QUIC'i kapatıyorsa cloudflared TCP'ye
  düşer, yine de TCP 7844 açık olmalıdır.
- Token dosyası izinleri 0600 değilse systemd `EnvironmentFile` okumaz:
  `sudo chmod 600 /etc/cloudpanel-control/cloudflared.env`.
- Tünel dashboard'da silinmişse `--install` yeni tünel oluşturur; DNS
  CNAME'leri eski `<id>.cfargotunnel.com` hedefinde kalır. `dns-record.py
  delete` + `create` ile hedefi güncelleyin.

### 502 — Bad gateway

Kenar tünele ulaşıyor, origin yanıtı geçersiz.

- `sudo nginx -t` ve `sudo systemctl status nginx`.
- Origin vhost'u var mı: `ls -l /etc/nginx/sites-enabled/tunnel-origin.internal.conf`.
- TLS el sıkışması:
  ```
  curl --resolve tunnel-origin.internal:443:127.0.0.1 \
       -H 'Host: app.acmehost.example' -k -I https://tunnel-origin.internal/
  ```
  `200/301` beklenir; bağlantı kapanıyorsa (444) istek yanlış vhost'a düşüyor
  veya site vhost'u yok.
- Site container'ı uyuyorsa ilk istek uyandırma kapısından geçer; 502 sürüyorsa
  `docker ps` ve site günlüklerine bakın.

### 521 — Web server is down

nginx dinlemiyor veya 443'te değil.

```
sudo systemctl status nginx
sudo ss -ltnp 'sport = :443'
sudo nginx -t
```

`default.conf` içindeki `ssl_reject_handshake on;` beklenen davranıştır;
`tunnel-origin.internal` vhost'u eklenmemişse cloudflared el sıkışamaz ve 502
görülür.

### 530 / 1016 — origin DNS hatası

Tünel ingress'inde `service` değeri bozulmuş olabilir (`http://` veya yanlış
port). `--status` ile ingress'i kontrol edin; `--install` istenen değeri geri
yazar (idempotent PUT yalnızca fark varsa çalışır).

### 403 / code 10000 veya 1001

Token izni eksik. `--dry-run` çıktısındaki ipucu izinleri listeler. Zero Trust
organizasyonu yoksa dashboard'dan bir kez Tunnels sayfasını açın.

### `--dry-run` sonrası değişiklik oldu şüphesi

`--dry-run` yalnızca GET çağrıları yapar; dosya/servis yazmaz, tünel
oluşturmaz, DNS kaydı açmaz. `cloudpanel-permprobe-*` yalnızca `--install`
sırasında oluşturulup aynı çalışmada silinir (hata durumunda adı loglanır).

## Arıza matrisi

| Belirti | Olası neden | Eylem |
| --- | --- | --- |
| 1033 | connector kapalı / token bayat / dışa çıkış kapalı | `--status`, journal, `--install`, 7844 tcp+udp |
| 502 | origin vhost yok, TLS/SNI uyuşmuyor, uygulama kapalı | `nginx -t`, vhost ve `curl --resolve` kontrolü |
| 521 | nginx durmuş veya 443 dinlemiyor | `systemctl restart nginx`, `ss -ltnp` |
| 530 | ingress `service` değeri bozuk | `--status`, `--install` |
| 444 / boş yanıt | istek `tunnel-origin.internal` dışı bir SNI'a düştü | vhost ve `originServerName` kontrolü |
| 403 / 10000 | token izni yok / Zero Trust yok | `Account → Cloudflare Tunnel → Edit`, Tunnels sayfasını aç |
| `dns-record.py` apex hatası | apex CNAME yasak | apex A kaydı korunur, alt alan adı kullanın |
| `sha256 doğrulaması başarısız` | yanlış sürüm/asset veya bozuk indirme | sürüm+özet pinini güncelleyin, tekrar deneyin |
| `--install` 401/403 | `cloudflare.env` izinleri veya token | 0600 root, token izinleri |

## Testler

```
services/control-api/.venv/bin/python -m pytest tests/test_cloudflare_tooling.py -q
```

Kapsam: `bash -n`, Python sözdizimi, sahte HTTP taşıma ile verify/oluşturma/
ingress/DNS kararları, korunan ad reddi, idempotent oluşturma, dry-run'ın yazma
yapmaması, systemd unit ve nginx vhost statik sözleşmeleri, repoda sır
bulunmaması.

## Site DNS (opt-in CNAME automation)

Every site starts with public DNS **off**; no `site_dns` row exists and the
existing tunnel/records are untouched. Enabling is an explicit opt-in per site
from the site card (“Genel DNS'i aç”) or `POST /sites/{id}/public-dns` with
`{"enabled":true,"hostname":"<name>","confirm":"<name>"}`.

- **What is created:** exactly one `CNAME <hostname> → <tunnel-id>.cfargotunnel.com`,
  `proxied=true`, TTL auto, with `comment=cloudpanel-site:<site_id>`. The
  comment is how the helper and the reconcile job know which records belong to
  the panel; a record without it is never modified or deleted.
- **Name policy:** a single label under an allowed zone (`acmehost.example` by
  default, override with `CLOUDPANEL_SITE_DNS_ZONES` or
  `/etc/cloudpanel-control/site-dns.json`). Apex, `*`, `_` service labels,
  `mail`, `webmail`, `autoconfig`, `autodiscover`, `cptest`, MX targets and any
  pre-existing record are refused (409/422). Because Universal SSL is
  single-level, `app.eu.acmehost.example` is rejected; it would need Total TLS.
- **Vhost check:** the hostname must already have a matching nginx
  `server_name` in `/etc/nginx/sites-enabled/<hostname>.conf`. Otherwise the
  edge CNAME would point at the tunnel but nginx would answer 444.
- **Typed confirmation:** both enable and disable require the hostname repeated
  in `confirm`; a mismatch is 422. A name already assigned to another site is
  409.
- **Role model:** the site owner, its reseller and superadmin may toggle it;
  other principals receive 404 so site existence is not disclosed.
- **Edge TLS:** terminated at Cloudflare (Universal SSL). There is no origin
  certificate for the public name; `tunnel-origin.internal` keeps its
  self-signed certificate and `noTLSVerify=true`.

### Delete, rollback and reconcile

- Disabling deletes the managed CNAME and then the `site_dns` row. Repeating
  the disable is idempotent (`removed: 0`).
- A failed create rolls the row back to its previous state (or removes the
  reservation); the helper never leaves a pending row behind after an error.
- Deleting a site cascades its `site_dns` row. The
  `cloudpanel-site-dns-reconcile.timer` (every 15 min) then removes the
  orphaned comment-tagged CNAME and reports counts. It also recreates a
  missing record for an enabled row and marks a conflicting foreign record as
  `failed` instead of overwriting it.
- Manual recovery: `sudo cloudpanel-site-dns reconcile` or
  `POST /admin/public-dns/reconcile` (superadmin). Audit lines are appended to
  `/var/log/cloudpanel-site-dns.log` (0640 root:adm, 5 MiB cap); tokens,
  Cloudflare response bodies and record content are never logged or returned.

### Limits

- One public name per site; no wildcards, no multi-level names, no apex CNAME.
- Only the pinned `cloudpanel-acmehost` tunnel is a target.
- The feature depends on the Cloudflare token having `Zone.DNS:Edit` and
  `Zone:Read`; a 403 is surfaced as an opaque 502/`cloudflare` code, never a
  token value.
