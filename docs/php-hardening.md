# PHP sertleştirme ve kaynak zarfı (M1)

Bu belge, 4 GB / 2 vCPU geliştirme VM'inde PHP sitelerinin profil başına
kaynak sınırlarını, güvenlik ayarlarını ve geri alma adımlarını tanımlar.

## Neden site başına FPM master?

Tek `php8.3-fpm` servisi tüm havuzları yüklediğinde systemd yalnızca servisin
tamamına `MemoryMax`/`CPUQuota`/`TasksMax` uygulayabilir; tek bir havuzun
çocuklarını ayrı cgroup'a almak mümkün değildir. Bu yüzden her PHP sitesi:

* kendi pool dosyasını (`/etc/php/8.3/fpm/pool.d/<domain>.conf`),
* yalnızca o pool'u include eden özel bir master'ı
  (`/etc/php/8.3/fpm/sites/<site-id>.conf`),
* `cloudpanel-<site-user>.slice` içinde çalışan
  `cloudpanel-php-<site-id>.service` birimini

alır. Paylaşılan `php-fpm.conf` artık `pool.d/*.conf` glob'u kullanmaz; yalnızca
yönetilmeyen (demo) pool'ları açıkça include eder. Böylece aynı loopback portu
iki master tarafından bağlanmaz.

Cgroup kanıtı: bomba sırasında
`/sys/fs/cgroup/cloudpanel.slice/cloudpanel-<site-user>.slice/{pids.max,cpu.max,memory.max}` ve
`pids.current > 0` okunur.

## Profiller

| Ayar | micro | small |
| --- | --- | --- |
| `pm.max_children` | 4 | 8 |
| `memory_limit` | 256M | 512M |
| `pm.max_requests` | 500 | 500 |
| `max_execution_time` | 60 | 60 |
| `request_terminate_timeout` | 65s | 65s |
| `upload_max_filesize` / `post_max_size` | 8M / 10M | 16M / 20M |
| Slice `MemoryMax` | 512M | 1024M |
| Slice `CPUQuota` | 25% (250 milliCPU) | 50% (500 milliCPU) |
| Slice `TasksMax` | 32 | 64 |
| Depolama kotası | 512 MiB | 2 GiB |

Rezervasyon (`sites.ram_mb`/`cpu_millis`) ile zarf farklıdır: rezervasyon kabul
kontrolüdür, slice ise çalışma zamanındaki sert tavandır. `MemoryMax` her zaman
`pm.max_children × memory_limit` toplamından küçük olabilir; bu bilinçli bir
sıkıştırmadır, tek istek `memory_limit` ile, site toplamı slice ile sınırlanır.

## INI ve güvenlik

Her pool `php_admin_value` ile şunları uygular:

* `open_basedir` = yalnızca güncel docroot + `/home/<user>/storage`.
  Release dağıtımı vhost kökünü değiştirdiğinde helper pool'u yeniden yazar;
  eski release yolu erişilebilir kalmaz.
* `disable_functions` = `exec,shell_exec,system,passthru,proc_open,popen,
  pcntl_exec,pcntl_fork,dl,curl_exec,curl_multi_exec,show_source,putenv`.
  `putenv` 2026-11-22'de listeye eklendi: `putenv('LD_PRELOAD=...')` + `mail()`
  (ya da `error_log(..., 1)`, `mb_send_mail`) PHP'ye `/bin/sh -c sendmail`
  başlattırır ve exec ailesi kapalı olsa bile komut çalıştırır. `mail()`'i
  kapatmak yetmez (error_log içeriden çağırır); kapatılan ortam yazımıdır.
  `getenv`, `$_ENV`, `$_SERVER` çalışır; phpdotenv (Laravel) eksik `putenv`'i
  algılayıp atlar. **Uyumluluk:** `putenv()` çağıran eski bir uygulama PHP 8'de
  `Call to undefined function putenv()` hatası verir.
* `security.limit_extensions = .php` (FPM varsayılanı `.php .phar`): `.jpg`,
  `.phtml`, `.phar` hiçbir koşulda yorumlanmaz.
* `auto_prepend_file = none`, `auto_append_file = none` (`php_admin_value`):
  dosyaya bırakılan `.user.ini` ile "resim gibi görünen PHP"yi her isteğe
  ekleme tekniği kapalı. **Uyumluluk:** `auto_prepend_file` kullanan eklentiler
  (ör. Wordfence'in "extended protection" modu) bu modda çalışmaz; Wordfence
  temel modda çalışır.
* `mail.add_x_header=on`, `mail.log=/home/<user>/logs/php/mail.log`: her
  `mail()` iletisi gönderen betiğin yolunu taşır (spam atan shell izlenebilir).
* `allow_url_fopen=Off`, `allow_url_include=Off`, `expose_php=Off`,
  `display_errors=Off`, `log_errors=On`.
* Oturum: `cookie_httponly=1`, `cookie_secure=1`, `cookie_samesite=Lax`,
  `use_strict_mode=1`, `use_only_cookies=1`, `save_path=<storage>/sessions`,
  `sid_length=48`.
* `sys_temp_dir=<storage>/tmp`, opcache 128 MiB / 20 000 dosya,
  `cgi.fix_pathinfo=0`.

## nginx webshell koruması (`katman-php-guard`)

`apply`, sürüm değiştirme ve `reconcile --all`, her PHP vhost'unda her `root`
satırının hemen ardına yönetilen bir blok yazar (CloudPanel'in
`location ~ \.php$`'inden önce; nginx regex location'larını dosya sırasıyla
dener):

```nginx
# katman-php-guard begin (managed by cloudpanel-php-hardening)
disable_symlinks if_not_owner from=$document_root;
location ~ /\.(?!well-known(?:/|$)) { deny all; }
location ~* /(?:uploads|upload|cache|tmp|temp)/.*\.(?:php|phtml|phar|pht|phps|php[0-9])$ { deny all; }
location ~* \.(?:phtml|phar|pht|phps|php[0-9])$ { deny all; }
# katman-php-guard end
```

* Yazılabilir dizinlerden (her derinlikte; `wp-content/uploads` dahil) PHP
  çalışmaz → 403. `/uploads/logo.jpg/x.php` path-info hilesi de yakalanır.
* Alternatif uzantılar her yerde 403 (FPM zaten çalıştırmaz; kural kaynağın
  düz metin olarak sızmasını önler).
* Dotfile'lar (`.user.ini`, `.htaccess`, `.env`, `.git`) 403; `.well-known` açık.
* `disable_symlinks if_not_owner`: nginx worker'ları root çalıştığı için,
  docroot içindeki başka sahibe ait hedefe bağlanan symlink servis edilmez.
* Blok idempotenttir; eski sürümü silinip güncel kurallar yazılır. `nginx -t`
  başarısız olursa vhost eski hâline döner, nginx yeniden yüklenmez.
* Bu dizinlerde gerçekten PHP çalıştırması gereken bir uygulama 403 alır;
  bu durumda betik yazılabilir olmayan bir dizine taşınmalıdır.

## İzolasyon doğrulaması (VM)

`ops/php-hardening-verify.sh` iki duvarı ayrı ayrı sınar:

1. **PHP duvarı** (`open_basedir`): `/etc/passwd`, `/` listeleme, symlink ve
   A→B storage okuma reddedilmeli.
2. **Linux hesabı duvarı** (PHP dışından): `runuser -u <A> --` ile B'nin
   storage/oturum/günlük/htdocs/release dizinlerini okuma, listeleme ve ev
   dizinine yazma denenir (iki yönde); ev dizini `others` izni 0 olmalı;
   `/tmp`, `/dev/shm`, `/var/tmp`'de komşunun okunur dosyası olmamalı.
3. **Webshell**: `uploads/`, `cache/`, path-info, `.phtml`, `.phar`,
   `.user.ini` sondaları çalışmamalı ve kaynak sızdırmamalı; `.user.ini`
   prepend kilidi ve `mail()` izi ini'den doğrulanır.

## Yazılabilir depolama

`/home/<site-user>/storage` 0750 ve site kullanıcısına aittir. Alt dizinler
(`sessions`, `tmp`, `cache`) da 0750'dir. Mühürlü release dizini (`/opt/
cloudpanel-releases/<site-id>/<release>`) root:site-grubu 0750'dir; site
kullanıcısı yazamaz. Depolama boyutu API'de `site_storage` tablosunda
önbelleklenir, `/sites/<id>/storage` ile ölçülür ve site kartında gösterilir.
Yedek motoru `home/ks<hex>/storage` ağaçlarını çalışma anında numaralandırır;
yeni site bir sonraki yedekte kapsanır. `clpctl site:delete` ev dizinini
kaldırdığı için depolama da silinir; artık kalan unit'ler reconcile timer'ı
tarafından temizlenir.

## Composer

`/usr/local/lib/cloudpanel/composer.phar` sabit sürüm ve SHA-256 ile kurulur
(`ops/composer/composer.sha256`). `/usr/local/bin/composer` bir sarmalayıcıdır:

* `install/update/require/create-project` varsayılan olarak `--no-scripts` alır;
  site `CLOUDPANEL_COMPOSER_SCRIPTS=1` ile açıkça katılır.
* Komut site kullanıcısı olarak çalışır (`runuser`).
* `COMPOSER_HOME=$HOME/.composer`, önbellek `$HOME/.composer/cache`,
  `cache-files-maxsize=256MiB`. Durum API'de ve site kartında görünür.

## MariaDB

`/etc/mysql/mariadb.conf.d/110-cloudpanel-hardening.cnf`:

```
max_connections = 64
innodb_buffer_pool_size = 256M
innodb_buffer_pool_instances = 1
performance_schema = OFF
read_buffer_size = 1M
read_rnd_buffer_size = 1M
sort_buffer_size = 1M
join_buffer_size = 1M
tmp_table_size = 32M
max_heap_table_size = 32M
```

`ops/mariadb-tune.sh` değişiklikten önce `mariadb-admin ping` çalıştırır,
servisi yeniden başlatır, değerleri `SHOW VARIABLES` ile doğrular ve herhangi
bir adım başarısız olursa drop-in'i silip MariaDB'yi eski haline döndürür.
`SELECT 1` ve `information_schema` okuması geri dönüş sonrası kanıt olarak
çalıştırılır.

## API ve arayüz

* `GET /sites/<id>/php`: etkin ayarlar, profil varsayılanları, canlı cgroup
  kullanımı, depolama ve Composer durumu.
* `PUT /sites/<id>/php`: yalnızca superadmin; alan bazlı doğrulama (422),
  sürüm çakışması / açık iş (409), helper hatasında DB satırı geri alınır (502).
* `GET /sites/<id>/storage`, `POST /sites/<id>/storage/measure`.
* Site kartında "PHP güvenlik & kaynaklar" bölümü; limitler, canlı kullanım,
  depolama ve Composer tek yerde.

## Dağıtım ve geri alma

Sıra: şifreli yedek → `/root/cloudpanel-src` kopyası → `ops/deploy-control-api.sh`
(migration 014, yardımcılar, sudoers, PHP kurulumu, MariaDB, servis restart).

## Geri alma

1. Kod: deploy'un bıraktığı `/opt/cloudpanel-control.pre-provisioning-*`
   dizinini ve PostgreSQL dump'ını geri yükleyin.
2. Migration 014: `DROP TABLE site_storage, site_php_settings; DELETE FROM
   schema_migrations WHERE version=14;` (yalnızca M1 geri alınıyorsa).
3. PHP: `cloudpanel-php-hardening cleanup <uuid>` her site için; ardından
   `ops/php-hardening-install.sh` içindeki `render_shared_master` glob'a
   döndürülerek `systemctl reload php8.3-fpm`.
4. MariaDB: `110-cloudpanel-hardening.cnf` silinip `systemctl restart mariadb`.
5. Composer sarmalayıcısı: `/usr/local/bin/composer` önceki phar ile değiştirin.

## M2 notları

* Paylaşılan FPM'de kalan demo (`php-demo`) bu şemaya taşınmadı; UUID'siz
  olduğu için helper kapsamı dışındadır ve shared master'da açıkça include
  edilir.
* `TasksMax`/`CPUQuota` anlık olarak `systemctl set-property --runtime` ile de
  uygulanır; kalıcı kaynak slice dosyasıdır.
* Gerçek üretimde ICU/imagick gibi eklentilerin `memory_limit` üstü tahsisi
  için profil başına `memory_max_mb` yeniden ölçülmelidir.

## Legacy havuz mutabakatı (`reconcile --all`)

Yönetilen sitelerin dışında iki havuz türü daha vardır:

* her PHP sürümünün stok `default` havuzu
  (`/etc/php/<sürüm>/fpm/pool.d/default.conf`, `user = www-data`),
* UUID'siz eski demo sitelerinin havuzu (`php.demo.test`, `user = demophp`).

Bunlar `pool.d/*.conf` glob'u kaldırıldıktan sonra paylaşılan
`php<sürüm>-fpm.service` içinde yüklenir; bu yüzden site başına cgroup slice
almazlar. Kaynak zarfları **FPM servis cgroup'udur**:
`/etc/systemd/system/php<sürüm>-fpm.service.d/50-cloudpanel-hardening.conf`
(`MemoryMax=640M`, `CPUQuota=50%`, `TasksMax=64`). Drop-in `daemon-reload` ile
çalışan servise anında uygulanır; servis yeniden başlatılmaz.

Her iki havuz da micro profil varsayılanlarına çekilir: 4 çocuk, 256M,
`max_execution_time=60`, `request_terminate_timeout=65s`, opcache 128M/20000 ve
site havuzuyla aynı INI sertleştirmesi. `open_basedir`:

* `default`: `/var/www/html:/var/lib/php/sessions:/tmp` (hiçbir vhost bu havuza
  bağlı değildir; yine de kaçış yüzeyi kapatılır),
* demo: `<docroot>:/home/demophp/storage` — aynı depolama ağacı
  (`sessions`, `tmp`, `cache`, `logs/php`) 0750 olarak oluşturulur.

Demo vhost'undaki `fastcgi_param PHP_VALUE` bloğu kaldırılır: FastCGI değeri
pool'un `php_admin_value` ayarlarını gölgeliyordu (`memory_limit=512M`,
`post_max_size=64M`). Artık tek sahip pool'dur; sayfa 200 dönmeye devam eder.

### Çalıştırma

```bash
# 1) Sadece tespit (hiçbir dosya yazılmaz, servis yenilenmez)
/usr/local/sbin/cloudpanel-php-hardening reconcile --all --dry-run | jq .
#    çıktı: summary, drift[] (kind, pool/vhost, change_count, changes), errors

# 2) Uygula (yalnızca gerçekten kayan dosyalar yazılır)
/usr/local/sbin/cloudpanel-php-hardening reconcile --all --apply | jq .

# 3) Tekrar çalıştır: summary {} ve changed [] olmalı (idempotent)
/usr/local/sbin/cloudpanel-php-hardening reconcile --all --dry-run | jq '.summary'
```

`reconcile` (bayraksız) systemd timer'ının çağırdığı moddur: yetim unit
temizliği + `default`/demo **pool** dosyalarının mutabakatı. Vhost düzenlemesi
ve servis zarfı yalnızca `--all` ile yapılır; böylece 60 saniyelik timer nginx
yapılandırmasına dokunmaz. `--dry-run` salt okunurdur (orphan temizliği bile
çalışmaz).

### Güvenlik ve geri alma

* Her yazımdan önce dosya `/var/backups/cloudpanel-php-hardening/<UTC>/`
  altına 0600 olarak kopyalanır. Dizin 0700'tür.
* Yazım sonrası `php-fpm<sürüm> -t` çalışır; hata olursa dosya bellek içi
  kopyadan geri yazılır ve servis yeniden yüklenmez.
* Yalnızca değişen sürümler `systemctl reload php<sürüm>-fpm` ile yenilenir ve
  `is-active` doğrulanır; tüm sürümler körlemesine yeniden başlatılmaz.
* Demo vhost'u değişecekse `nginx -t` çalışır; hata olursa vhost geri yazılır.
* Eski araçlar (`ops/deploy-examples.sh`) demo havuzunu yeniden 2 çocuk/64M
  yazarsa timer bir sonraki turda (≤60 s) micro değerlere geri çeker.

### Kanıt komutları

```bash
for v in 7.1 7.2 7.3 7.4 8.0 8.1 8.2 8.3 8.4 8.5; do php-fpm$v -t; done
grep -E 'max_children|memory_limit|request_terminate|open_basedir' \
  /etc/php/8.3/fpm/pool.d/{default,php.demo.test}.conf
systemctl show php8.3-fpm -p MemoryMax,TasksMax,CPUQuotaPerSecUSec
curl -sk https://php.demo.test/ --resolve php.demo.test:443:127.0.0.1
```

## Legacy havuz mutabakatı — riskler

* `default` havuzu hiçbir vhost tarafından kullanılmadığı için 4 çocuk/256M
  değişikliği trafik kaybı yaratmaz; yine de `open_basedir` bu havuzu
  `/var/www/html`, oturum dizini ve `/tmp` ile sınırlar.
* Demo 4 çocukla sınırlıdır; 20 eşzamanlı istek testinde kuyruk `ondemand`
  tarafından karşılanır ve istek süresi 65 s'yi aşarsa FPM isteği sonlandırır.
* 10 sürümün tamamı için drop-in yazılır; `MemoryMax=640M` bir üst sınırdır,
  rezervasyon değildir.

### Migration 014/016 notu

`014_php_hardening.sql` içindeki `site_storage` tohumu, UUID'nin tamamını
(32 hex) yola yazıyordu; `path` CHECK'i tam **18** hex istediği için PHP sitesi
bulunan bir kurulumda migration aborts ediyordu. `014` artık
`substr(replace(id,'-',''),1,18)` kullanır (taze kurulumlar doğru).
Uygulanmış veritabanları için `016_php_hardening_fix.sql` eklenmiştir: yalnızca
yanlış tohum satırlarını düzeltir, doğru satırlara dokunmaz ve tekrar
çalıştırılabilir (idempotent). Bu VM'de `site_storage` boş olduğu için 016
no-op'tur.
