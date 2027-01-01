# PHP sitesinin içine WordPress ya da Laravel

Karar 2026-12-26: hazır kurulum ayrı bir katalog değil, PHP sitesinin bir seçeneğidir. Uygulama
kataloğu (`#catalog`, “Laravel” sayfası, Next.js / Ghost / PHP Starter kayıtları) kaldırıldı.

## Nerede

- **Alan adı eklerken** (abonelik, addon, alt alan adı): tür PHP ise “İçine ne kurulsun?” → Boş site
  (varsayılan), WordPress, Laravel. WordPress başlık, yönetici adı, e-posta ve dil sorar; başlık boş
  kalırsa alan adı yazılır. Laravel bir şey sormaz.
- **Sonradan:** klasörü boş olan PHP sitesinin panosunda ve WordPress sekmesinde aynı kurulum.
- Kurulumu yönetici ve bayi yapar; müşteri süren kurulumu görür.

## Nasıl çalışır

1. İstek `site_php_apps` tablosuna yazılır (migration 098; site başına bir satır; parola yazılmaz).
   `create_subscription` / `create_domain` bunu alan adıyla aynı işlemde yapar: seçim geçersizse
   (PHP sürümü, veritabanı sınırı…) alan adı da eklenmez.
2. `php_apps_api.py` siteyi bekler, `install-app` işini açar (site başka işlemlere kapanır),
   veritabanını oluşturur ve `cloudpanel-tasks install` çağırır. Kurulumlar sırayla yapılır.
3. `cloudpanel-tasks` kurulumu kendi systemd biriminde (`katman-run-<kullanıcı>`) sürdürür; panel
   yeniden başlasa da devam eder, panel açılınca kaldığı yerden izler.
   - **WordPress:** `cloudpanel-wp install`. Sürüm ve sha256 `wordpress_api.WORDPRESS_CORE` içinde sabittir.
   - **Laravel:** `ops/laravel_install.py`, site kullanıcısıyla ve Komutlar sayfasındaki korumalı ortamda.
     `composer create-project` (sürümü sitenin PHP’sine göre Composer seçer) → `.env` → `key:generate` →
     `package:discover` → `migrate` → `storage:link`. Proje ayrı bir klasörde hazırlanır, en son siteye taşınır.
4. Laravel’den sonra çalışma dizini `/public` yapılır. İki kurulumda da site bir kez açılıp denenir;
   5xx gelirse kurulum “bitti” sayılır ama uyarı yazılır.

5. Güvenlik taraması yeni dosyaları içerik özetiyle taban kabul eder (`cloudpanel-malware-scan baseline`);
   yoksa kurulan her dosya “sonradan eklendi” uyarısı verirdi. Sonradan değişen dosya bildirilir.

## Kurallar

- Klasörde panelin başlangıç sayfası (`index.php`), `.well-known` ve `.cpfm-trash` dışında bir şey
  varsa kurulmaz ve nedeni söylenir. Var olan dosyanın üstüne hiç yazılmaz.
- Yarıda kalan kurulumda site boş PHP sitesi olarak kalır, kurulumun veritabanı silinir, hata ve
  çıktı kutuda durur, “Yeniden dene” aynı bilgilerle açılır. Kurulum bittikten sonraki bir adım (çalışma dizini,
  kayıt) aksarsa site ve veritabanı kalır, yalnız uyarı yazılır.
- WordPress yönetici parolası hiçbir yerde saklanmaz. “Giriş bilgilerini göster” WordPress’e yeni bir parola
  koyar (`cloudpanel-wp password`) ve onu gösterir.
- Laravel PHP 8.2 ve üstünü ister (`LARAVEL_PHP`; `views/php-apps.js` ile aynı olmalı).
- Var olan proje için: dosyaları yükleyin, Komutlar’dan `composer install`, Web Kuralları’ndan çalışma dizini.

## WordPress sürümünü yükseltmek

`WORDPRESS_CORE` içindeki `version`, `url` ve `sha256` birlikte değişir. Kurulu siteler kendi
güncellemesini kullanır.
