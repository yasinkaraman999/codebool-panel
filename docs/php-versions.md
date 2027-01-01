# PHP sürümleri (site başına)

Bu belge, bir PHP sitesinin kurulu 7.x – 8.5 sürümleri arasında nasıl
geçirileceğini, sürüm/eklenti envanterini ve geri alma davranışını açıklar.
Sürüm, `site_php_settings.php_version` kolonunda tutulur; kök yardımcı
(`/usr/local/sbin/cloudpanel-php-hardening`) her işlemde bu satırı yeniden
okur. Veritabanı tek doğruluk kaynağıdır.

## Desteklenen matris

| Sürüm | Güvenlik desteği bitişi | Durum |
|------|--------------------------|-------|
| 7.1  | 2019-12-01 | EOL |
| 7.2  | 2020-11-30 | EOL |
| 7.3  | 2021-12-06 | EOL |
| 7.4  | 2022-11-28 | EOL |
| 8.0  | 2023-11-26 | EOL |
| 8.1  | 2025-12-31 | EOL |
| 8.2  | 2026-12-31 | Destekli |
| 8.3  | 2027-12-31 | Varsayılan |
| 8.4  | 2028-12-31 | Destekli |
| 8.5  | 2029-12-31 | Destekli |

Yalnızca sunucuda kurulu sürümler seçilebilir. Kurulu sürümler
`/etc/php/<sürüm>/fpm/pool.d/default.conf` ve `php-fpm<sürüm>` ikilisiyle
doğrulanır. EOL rozetleri yalnızca bilgi amaçlıdır; geçişi tek başına
engellemez. EOL bir sürüme geçişte panel uyarı gösterir.

## Plan ve site türü kapıları

- Site türü `php` değilse (node/python/dotnet konteynerleri) sürüm değişikliği
  **422** ile reddedilir. Konteynerler bu özellikten etkilenmez.
- Abonelik planı `limits` içinde `php_versions` listesi veya `php_version`
  alanı taşıyorsa yalnızca izin verilen sürümler seçilebilir; aksi halde tüm
  kurulu sürümler açıktır. Plan anahtarı yoksa kısıt uygulanmaz.
- Site `ready` değilse veya aynı sitede `queued/running/pending/provisioning`
  bir iş varsa **409** döner.
- Sürüm değişikliği `superadmin` ve `reseller` içindir; müşteri hesabı
  **403** alır. GET salt-okunur uç tüm görünür site sahiplerine açıktır.

Yeni siteler, plan anlık görüntüsündeki `php_version` (veya
`php_version_default`) değerini `site_php_settings` tetikleyicisiyle devralır;
plan değeri yoksa varsayılan **8.3**'tür. Kurulum yardımcısı `clpctl
site:add:php --phpVersion=` çağrısında bu değeri kullanır. Oluşturma sonrası
sürüm, aşağıdaki uçla değiştirilebilir.

## API

### `GET /sites/{id}/php`

Mevcut yanıta şu alanlar eklenir:

- `php_version`, `php_version_previous`, `php_version_updated_at`
- `handler`: `fpm`
- `available_versions[]`: `version`, `installed`, `supported`, `default`,
  `current`, `plan_allowed`, `eol`, `eol_date`
- `extensions[]`: `name`, `version`, `enabled` (etkin sürüm)
- `extensions_by_version{}`: kurulu her sürüm için aynı envanter
- `limits{}`: yürürlükteki FPM limit özeti
- `switch_allowed`

Eklenti envanteri `php -m` + `ReflectionExtension` ile üretilir ve sürüm
başına **6 saat** önbelleklenir. Önbellek süreç içidir; servis yeniden
başlarsa ilk okuma yeniden üretir.

### `POST /sites/{id}/php/version`

```json
{"version": "8.4", "confirm": "8.4", "required_extensions": ["redis"]}
```

`confirm` verilirse `version` ile birebir eşleşmelidir. `required_extensions`
isteğe bağlıdır; hedef sürümde eksikse yalnızca **uyarı** üretir, geçişi
engellemez. Aynı sürüm istenirse hiçbir servis yeniden başlatılmaz ve
`{"status":"unchanged"}` döner.

Başarılı yanıt: `status=switched`, `from`, `to`, `health{http,version,
process_version}`, `warnings[]`, `job_id`. Ayrıca `jobs` tablosuna
`switch-php-version` kaydı ve `site_php_version_events` denetim satırı yazılır.

### `GET /admin/php/versions` (superadmin)

Her sürüm için `installed`, `eol`, `eol_date`, `pool_count` (yönetilen havuz
dosyası sayısı), `site_count` (bu sürümü kullanan site sayısı) ve varsayılan
işareti döner.

## Geçiş semantiği

1. API sürümü allow-list, kurulu sürüm, plan, site türü ve iş durumuyla
   doğrular; `php_version_previous` alanına eskisini yazar.
2. Kök yardımcı `switch-version <site-uuid>` çağrılır. Yardımcı:
   - eski havuzu (`/etc/php/<eski>/fpm/pool.d/<domain>.conf`) bulur ve dinleme
     portunu okur,
   - yeni sürümün havuz, özel master (`/etc/php/<yeni>/fpm/sites/<uuid>.conf`),
     systemd unit ve slice dosyalarını yeniden üretir,
   - vhost'taki `fastcgi_pass 127.0.0.1:<port>` satırını aynı porta sabitler ve
     `fastcgi_param PHP_VALUE` bloğunu kaldırır,
   - eski havuzu siler; paylaşımlı `php-fpm.conf` içindeki `pool.d/*.conf`
     glob'unu, yönetilen havuzları dışarıda bırakan açık `include` satırlarına
     çevirir (aynı portun iki FPM servisi tarafından bağlanmasını önler),
   - `php-fpm<yeni> -t` ve master için `-t -y` çalıştırır, `daemon-reload`
     yapar, **yalnızca o sitenin** `cloudpanel-php-<uuid>.service` birimini
     yeniden başlatır.
3. Sağlık kontrolü: HTTPS üzerinden `200` (curl `--resolve` ile loopback),
   systemd `MainPID` → `/proc/<pid>/exe` ikilisinin `php-fpm<yeni>` olması ve
   `php<yeni> -r 'echo PHP_VERSION;'` çıktısının sürümle başlaması.
4. Sağlık veya `php-fpm -t`/systemd hatasında tüm dosyalar (havuz, master,
   unit, slice, vhost, paylaşımlı conf) geri yazılır, eski sürümün birimi
   yeniden başlatılır ve API veritabanı satırını eski sürüme döndürür
   (**502**). Denetim kaydı `rolled_back` olur.

Hiçbir adımda başka bir sitenin birimi yeniden başlatılmaz; paylaşımlı FPM
servisi yalnızca yapılandırma değiştiğinde `reload` edilir.

## Geri alma ve uyarılar

- Başarısız geçişte panel "önceki sürüm korundu" bildirimi gösterir; DB'de
  `php_version` eski değerdir ve `php_version_previous` de eski sürüme çekilir.
- Mevcut sürümde etkin olup hedefte bulunmayan eklentiler (ör. 7.4 `mcrypt`)
  geçiş öncesi uyarı olarak listelenir. Bu bir engel değildir.
- `required_extensions` yalnızca uyarı üretir; uygulama sağlığı uygulama
  sahibinin sorumluluğundadır.

## Dikkat edilecekler

- Eklenti envanteri yalnızca yüklenmiş modülleri `enabled=true` gösterir;
  `extension_dir` içindeki yüklenmemiş `.so` dosyaları `enabled=false` olarak
  listelenir. Sürüm bilgisi bazı eklentilerde boş olabilir.
- 7.x sürümlerinde bulunan `mcrypt`, `imap`, `wddx`, `xmlrpc` gibi eklentiler
  8.x'te yoktur; uygulama bunlara bağımlıysa geçiş öncesi test edin.
- Sürüm değişikliği uygulama kodunu, `composer` bağımlılıklarını veya
  `php.ini` dosyalarını dönüştürmez. `open_basedir`, `disable_functions` ve
  FPM limitleri her sürümde aynı politika ile yeniden yazılır.
- Paylaşımlı `php-fpm.conf` normalizasyonu yalnızca hedef sürümün dosyasını
  değiştirir; `[global]` bölümü korunur.
- Geçiş senkron ve sınırlıdır (yardımcı zaman aşımı 180 sn). Uzun süren
  dağıtımlar için önce dağıtımı durdurun.
- Aynı anda birden fazla sürüm değişikliği gönderilmez; site başına tek iş
  kuralı `jobs` tablosuyla uygulanır.


## Kullanılmayan eski sürümler park edilir (2026-11-26)

Her site kendi biriminde (`cloudpanel-php-<site>.service`, yapılandırma
`/etc/php/<v>/fpm/sites/<site>.conf`) çalışır; ortak `php<v>-fpm` servisi yalnız
boştaki `default` havuzunu taşır. Bu yüzden **8.0 altı** sürümlerin ortak servisi,
o sürümü kullanan site yoksa durdurulur ve devre dışı bırakılır. 8.0 ve üstüne dokunulmaz.

```bash
cloudpanel-php-versions status          # sürüm başına: site sayısı, açık mı, tutuluyor mu
cloudpanel-php-versions reconcile       # kullanıma göre park et / aç (saatlik timer + deploy)
cloudpanel-php-versions enable 7.4      # site olmasa da açık tut (/etc/cloudpanel-control/php-versions-keep)
cloudpanel-php-versions disable 7.4     # tutmayı bırak, reconcile
cloudpanel-php-versions ensure 7.4      # hemen başlat (site kurulumu çağırır)
```

- Yeni site 7.x isterse: `site_helper` `clpctl site:add:php` öncesi `ensure <v>` çalıştırır
  (CloudPanel havuz eklerken ortak servisi reload eder).
- Sürüm değişiminden sonra `switch_version` `reconcile` çağırır: yeni sürüm açılır, geride kalan park edilir.
- Ortak servis reload'ları (`reload_shared`, `reload_version`) park edilmiş sürümü atlar;
  yapılandırma bir sonraki açılışta okunur. Sertleştirme `reconcile --all` drift 0 kalır.
- Birimler: `ops/cloudpanel-php-versions`, `ops/systemd/cloudpanel-php-versions.{service,timer}`.
- cp1 (2026-11-26): 7.1–7.4 park; siteler 8.3'te.
