# Veritabanı web arayüzü (phpMyAdmin)

Müşteri, bayi ve yönetici; abonelik → **Veritabanları** → satır → **phpMyAdmin** ile bir veritabanını tarayıcıda yönetir. Yapabildikleri: tablolar, SQL, içe/dışa aktarma.

Adres panelin kendisi: `https://<panel>/dbadmin/`. Plesk ve cPanel de phpMyAdmin'i böyle, panelin kendi adresinde açar. Bu yapı kullanıcı kararıyla seçildi (2026-12-01); önce denenen Adminer kaldırıldı.

## Giriş akışı (tek oturum açma)

1. **Panel bağlantı üretir.** Panel (`POST /sites/{id}/databases/{db}/web-session`) o veritabanına özel bir MariaDB hesabına (`kw-<sha256(ad)[:16]>`) yeni bir şifre verir.
   - Yetkiler site hesabıyla aynıdır: yalnız o veritabanı, `GRANT OPTION` yok, en çok 5 bağlantı.
   - Tarayıcıya yalnız tek kullanımlık bir bağlantı döner: `/dbadmin/katman-signon.php?katman_token=…`.
2. **`katman-signon.php` bağlantıyı kullanır.** Token'ı iç ağdan (`127.0.0.1:18080/internal/dbadmin/redeem`) şifreyle değiştirir.
   - Token 120 saniye içinde ve bir kez kullanılabilir.
   - Şifre `db_web_sessions` tablosunda yalnız bu ana kadar durur.
3. **phpMyAdmin oturumu açılır.** Script, phpMyAdmin'in `signon` yöntemiyle `KatmanSignon` oturumunu açar ve kullanıcıyı veritabanı sayfasına yönlendirir. phpMyAdmin'in giriş formu hiç görünmez.
4. **Oturum 2 saat sürer.** Süre dolunca API'deki süpürücü (60 sn'de bir) hesabı kilitler ve bağlantıları keser; phpMyAdmin kullanıcıyı "panelden yeniden açın" sayfasına gönderir. Aynı veritabanı için yeni bir oturum eskisini bitirir.
5. **Veritabanı silinince hesap da silinir.**

## Sınırlar

| Konu | Ayar |
|---|---|
| Sunucu | her zaman yerel MariaDB soketi (`host=localhost`) |
| root ve şifresiz giriş | kapalı |
| Sürüm kontrolü ve hata raporu gönderimi | kapalı |
| Sunucu bilgisi ve phpinfo | gizli |
| Yeni veritabanı oluşturma ve şifre değiştirme | gizli |
| Kurulum sihirbazı (`setup/`) ve örnek dosyalar | silinmiş |

**nginx:**
- PHP'ye yalnız `index.php`, `url.php`, `js/messages.php` ve `katman-signon.php` gider.
- `libraries`, `templates`, `vendor`, `sql`, `locale` ve öteki `.php`, `.json`, `.twig` dosyaları 404 döner.
- WAF yalnız bu konumda kapalıdır, SQL metni MariaDB'ye ulaşsın diye.

**Aynı adresin riski:** Hacklenmiş bir sitenin veritabanına yazdığı zararlı içerik phpMyAdmin'de görüntülenebilir. phpMyAdmin çıktıyı kaçışlar. Panel oturum çerezi HttpOnly ve SameSite=Strict'tir; phpMyAdmin çerezleri yalnız `/dbadmin/` yoluna bağlıdır. phpMyAdmin güncel tutulmalıdır: sürüm `ops/dbadmin/phpmyadmin.lock` dosyasında.

## Parçalar

| Parça | Yer |
|---|---|
| Sürüm sabitleme | `ops/dbadmin/phpmyadmin.lock`: 5.2.3, resmi `files.phpmyadmin.net` adresi, sha256 (resmi `.sha256` ile aynı) |
| Ayar ve tek oturum açma | `ops/dbadmin/config.inc.php`, `ops/dbadmin/katman-signon.php` → `/usr/local/lib/katman-dbadmin/` |
| Kurulum | `ops/cloudpanel-dbadmin apply` (ayrıntısı aşağıda) |
| Sistem kullanıcısı `katman-dbadmin` | uid < 1000; oturumlar, twig önbelleği ve `blowfish.key` `/var/lib/katman-dbadmin` altında (0700) |
| `katman-dbadmin.service` | ayrı php-fpm master, **PHP 8.3** (phpMyAdmin 5.2 < 8.4 destekler), `127.0.0.1:18090`, `ProtectSystem=strict`, 512 MB |
| nginx | panel vhost'unda `# BEGIN KATMAN DBADMIN`. Panel vhost'u yeniden üretilirse `cloudpanel-web-rules.service` (10 dk) ve her deploy bloğu geri yazar |
| WAF | `cloudpanel-waf-nginx` bu bloğu Katman'ın bloğu sayar; blok dışındaki yabancı `modsecurity` satırı yine reddedilir |
| API | `db_api.py` (`web-session`, `/internal/dbadmin/redeem`, süpürücü), migration 051 |
| Root helper | `cloudpanel-db-helper web-grant`, `web-revoke` (sudoers'ta tam satır) |
| Egress | 18090 `FORBIDDEN_LOOPBACK`: site hesapları bu porta hiçbir ayarla açılamaz |

`cloudpanel-dbadmin apply` sırasıyla şunları yapar:

1. Sabitlenen sürümü indirip sha256'sını doğrular, `/opt/katman-dbadmin/releases/<sürüm>` altına açar (sahibi root).
2. Katman'ın iki dosyasını içine koyar ve `/opt/katman-dbadmin/phpmyadmin` symlink'ini yeni sürüme çevirir.
3. FPM servisini kurar ve başlatır.
4. Panel vhost'una `/dbadmin/` bloğunu ekler.

## Güncelleme

1. `phpmyadmin.lock` dosyasında `version`, `url` ve `sha256` değerlerini yeni sürüme göre değiştirin. sha256, resmi `.sha256` dosyasıyla aynı olmalı.
2. Deploy edin. Eski sürüm dizini kendiliğinden silinir.

## Doğrulama (cp1, 2026-12-01)

| Kontrol | Sonuç |
|---|---|
| Panelin kullanıcısıyla (`controlapi` sudo) `web-grant` ve `web-revoke` | başarılı |
| Token ile giriş | phpMyAdmin veritabanı sayfası açıldı, giriş formu yok |
| Aynı token tekrar | 403 |
| Ana sayfadaki veritabanı listesi | yalnız kendi veritabanı |
| `mysql` veritabanı | tablolar görünmüyor |
| Tema, js ve doc | 200 |
| `config.inc.php`, `libraries/`, `vendor/`, `setup/`, `templates/`, `sql/`, `composer.json` | 404 |
| Revoke sonrası | signon sayfasına döndü |
| Token'sız `katman-signon.php` | "yalnız Katman panelinden açılır" |
