# Disk kullanımı

Dosya Yöneticisi › **Disk kullanımı** (yalnız süper yönetici): diskin nereye gittiği. Yalnız ölçer; dosya silmez, içerik göstermez.

Sayfada iki sekme vardır: **Disk kullanımı** (renkli çubuk, abonelikler, sunucu grupları, en büyük dosyalar) ve **Dosyalar** (bütün sitelerin dosyaları). Bir satıra basınca içine inilir; üstteki konum satırından geri dönülür.

- **Müşteriler ve abonelikler:** aboneliğin toplamı, plan sınırı ve en çok yer tutan parçaları (dosya, veritabanı, posta, Docker uygulaması, günlük); basınca siteleri, siteye basınca dosyaları açılır.
- **Sunucu:** sistem, swap, Docker, veritabanı sunucuları, CloudPanel, panel, yedekler. "Sistem"in içinde işletim sistemi, snap, günlükler, önbellek, posta servisi, `/root`, sahipsiz klasörler ve diğer vardır.
- **En büyük dosyalar:** ilk 6; "Tümünü göster" ile hepsi.
- **Site listesinde** her abonelik ve sitenin boyutu, site dosyalarında gezerken klasörlerin boyutu yazar. Klasör boyutuna basınca o an yeniden sayılır.

## Nasıl ölçülür

`cloudpanel-disk-usage.timer` iki saatte bir (açılıştan 10 dk sonra ilk kez) root olarak `/` dosya sistemini bir kez dolaşır; "Şimdi ölç" aynı işi başlatır. cp1'de 480 bin dosya 17 saniye, 13 MB bellek (`Nice=15`, boşta disk önceliği). Sonuç `/var/lib/cloudpanel-disk/usage.json` (0640, `controlapi`).

- `du -x` gibi sayar: diskte kaplanan yer, sabit bağlantı bir kez, sembolik bağlantı izlenmez, ikinci kez bağlanmış klasörler atlanır.
- 1 MB'tan küçük klasörler ve 10 MB'tan küçük dosyalar ayrı yazılmaz, üst klasörde sayılır.
- Sahibi `disk_usage_api.claims` belirler: en derindeki sahipli klasör geçerlidir, bu yüzden parçaların toplamı ölçülen toplama eşittir. Yeni bir servis klasörü `SERVER` listesine eklenir; eklenmeyen "Diğer"de görünür.
- Müşteri veritabanının boyutu MariaDB klasöründen okunur; ortak dosyalar (`ib_logfile0` gibi) "Veritabanı sunucuları"ndadır.
- Plan sınırındaki kullanım çekirdek kotasından gelir (`quota.py`) ve anlıktır; buradaki sayı son ölçümdür, küçük fark normaldir.

API: `GET /admin/disk-usage`, `GET /admin/disk-usage/folder?path=`, `GET /admin/disk-usage/site/{domain_id}?area=&path=`, `POST /admin/disk-usage/measure`. API diski kendisi gezmez; yalnız ölçüm dosyasındaki klasörleri bilir.
