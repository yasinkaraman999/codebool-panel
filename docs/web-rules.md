# Web kuralları (alan adı başına)

Alan adı → **Web Kuralları** sekmesi. Müşteri, bayi ve yönetici kendi alan adı için düzenler. Takma adlar ana alan adının kurallarını kullanır.

| Kural | Ne yapar | nginx |
|---|---|---|
| Yönlendirme | Tek sayfa, klasör, bütün site (ya da tek takma ad) ve 404 için 301/302; ayrı sekme: **Yönlendirme ve Bakım** | ön sunucuda `if (… $request_uri …) return` ve `error_page 404 =30x` |
| Bakım modu | Ziyaretçiye 503 sayfası; listedeki IP'ler, sunucunun kendisi ve ACME yolu siteyi görür | `geo` + `return 503` + iç konum `/.katman-maintenance/` |
| Çalışma dizini | Ziyaretçiye açılan klasör (Laravel: `/public`); yalnız PHP siteleri | `root` satırları + `# katman-workdir` işareti |
| URL yeniden yazma | Müşterinin nginx kuralları, hazır kurallar, `.htaccess` çevirici | denetlenip yeniden yazılmış `rewrite`/`if`/`location` satırları |
| Hız sınırı | Ziyaretçi başına istek/sn ve bağlantı, site geneli bağlantı, indirme hızı; aşınca 429 | `limit_req`, `limit_conn`, `limit_rate` |
| IP engelleme | Listedeki IP/CIDR'lar siteye erişemez (403) | sunucu düzeyinde `deny` |
| Parola korumalı dizinler | Dizine girişte kullanıcı adı ve şifre sorar; dizin başına en çok 20 kullanıcı | `map $uri` ile dizine göre `auth_basic` ve kullanıcı dosyası |
| Özel hata sayfaları | 400, 401, 403, 404, 500, 502, 503, 504 için panelde yazılan HTML | `error_page` + `proxy_intercept_errors` + iç konum `/.katman-errors/` |
| Hotlink koruması | Başka sitelerden gömülen medya dosyalarına 403; doğrudan erişim, kendi adları ve izinli alan adları serbest | `valid_referers` + `if` |

## Davranış

- **Şifreler:** yalnız SHA-512-crypt (`$6$`) hash'i olarak saklanır. Hash API'de üretilir (`web_rules_api.sha512_crypt`, glibc ve openssl ile birebir aynı). Şifre ne geri döner ne loglanır. Şifre alanı boş bırakılırsa mevcut hash korunur.
- **Özel hata sayfası:** seçilen koddaki uygulama sayfasının da yerini alır (ör. WordPress 404).
- **Cloudflare proxy (turuncu bulut):** gerçek ziyaretçi IP'si `CF-Connecting-IP` başlığından alınır; IP engelleme ve hız sınırı turuncu bulut açıkken de ziyaretçiye göre çalışır.
- **Çalışma dizini:** dosyalar taşınmaz, yalnız sunulan klasör değişir. PHP havuzu (`open_basedir`), zararlı taraması, sürüm yayını ve dosya yöneticisi proje kökünü kullanmaya devam eder: işareti `php_hardening_core.split_workdir` ve aynı deseni kullanan üç yer söker. Klasör sembolik bağ olamaz; `disable_symlinks` denetimi proje kökünden başlar. ACME yolu proje kökünde kalır.
- **URL kuralları:** nginx root çalıştığı için metin vhost'a hiç kopyalanmaz. `rewrite_rules.py` metni ayrıştırır, izin listesine bakar ve kuralı baştan yazar. Dosya/arka uç adı veren yönergeler, `..`, `location ^~`, adlandırılmış grup ve `$katman_*` reddedilir. Kurallar uygulamayı çalıştıran sunucuya, askıya alma kuralından sonra yazılır. PHP sitelerinde kural ya da çalışma dizini varken bulunamayan `.js`/`.jpg` gibi adresler de uygulamaya sorulur (Livewire).
- **Yönlendirme:** eşleşme çözülmemiş istek satırına (`$request_uri`) bakar; adresler kaydedilirken bir kez yüzde kodlanır, böylece `Location` başlığına satır sonu taşınamaz. Kendine dönen kural reddedilir. Askıdaki site yönlenmez. 404 yönlendirmesi yalnız PHP sitelerinde: `proxy_intercept_errors` container sitelerinde uygulamanın 500 sayfasını uyku sayfasıyla değiştirirdi.
- **Eksik alan:** `PUT` isteğinde `workdir`, `rewrite`, `rate_limit` gönderilmezse kayıtlı değer korunur.
- **ACME:** `/.well-known` her zaman açık kalır; parola ve IP kuralları sertifika yenilemeyi bozmaz.

## Parçalar

| Parça | Yer |
|---|---|
| API | `services/control-api/web_rules_api.py` (`GET/PUT /domains/{id}/web-rules`, `GET …/folders`, `POST …/convert`; `GET/PUT /domains/{id}/redirects`, `PUT /domains/{id}/maintenance`), `rewrite_rules.py`; migration 052, 082 ve 084 `domain_web_rules` |
| Root helper | `ops/cloudpanel-web-rules` (`apply`, `status`, `folders`, `reconcile`); sudoers `reconcile` dışındakiler |
| Yönetilen bloklar | vhost başında `# BEGIN KATMAN WEB RULES MAPS`, ön TLS sunucu bloğunda `# BEGIN KATMAN WEB RULES` |
| Destek dosyaları | `/etc/nginx/katman-web-rules/<alan>/` (htpasswd 0640, `errors/<kod>.html`) |
| Geri yazma | `cloudpanel-web-rules.timer` (10 dk). CloudPanel vhost'u yeniden üretirse blokları geri yazar; kuralı kalmayan alan adının bloklarını ve dosyalarını temizler |
| Arayüz | `static/views/web-rules.js`, `static/views/redirects.js` |

Her değişiklik `nginx -t` ile denetlenir. Hata olursa vhost ve dosyalar geri alınır, API de tabloyu önceki kurallara döndürür.

## Doğrulama (cp1, acmehost.example, 2026-11-30)

| Kontrol | Sonuç |
|---|---|
| Engelli IP | 403 + özel 403 sayfası |
| Başka IP | 200 |
| `/gizli/` şifresiz | 401 |
| `/gizli/` yanlış şifre | 401 |
| `/gizli/` doğru şifre | 200 |
| `/gizlilik` | 200 (önek karışmıyor) |
| Olmayan dosya | 404 + özel sayfa |
| Yabancı referer'la medya | 403 |
| Doğrudan, kendi alan adı ya da izinli alan adı | 200 |
| ACME yolu | açık |
| `/.katman-errors/` dışarıdan | 404 |
| Vhost'tan bloklar silinince | zamanlayıcı geri yazdı (200 → 401) |
| Kurallar kaldırılınca | blok ve dosya kalmadı |
