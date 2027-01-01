# Abonelik içi Docker uygulamaları

Abonelik ekranındaki **Docker** sekmesi: aaPanel'deki gibi herhangi bir herkese açık
imajdan uygulama kurulur.

## Neler yapılır

- Hazır şablon ya da serbest imaj (`redis:7`, `ghcr.io/x/y:1.2`), ortam değişkenleri,
  kalıcı klasörler, port, komut, RAM/CPU sınırı, yeniden başlatma politikası.
- Başlat / durdur / yeniden başlat / düzenle / imajı güncelle / sil, günlükler,
  konteyner içinde tek seferlik komut, anlık RAM/CPU.
- Aboneliğin bir alan adına bağlama: nginx o adı uygulamaya yönlendirir, mevcut SSL geçerli kalır.
- Sekmeler: Genel Bakış, Konteyner, Tek Tıkla Kurulum (28 uygulama), Bulut İmajı, Yerel İmaj,
  Compose, Ağ, Birimler, Depo. Sunucu geneli sayfa ayrıdır: [docker-manager.md](docker-manager.md).
- Compose dosyası **yazıldığı gibi** saklanır (`/etc/cloudpanel-apps/stacks`, yalnız root) ve panel onu
  değiştirmez; her servis ayrı uygulama olur, plan sınırına sayılır (`compose_core.py`). Desteklenmeyen
  anahtar uyarı verir; güvenlik sınırını aşan reddedilir.
- Projenin klasörü `Depolama › docker/<proje>`; dosyadaki `./` burasıdır (`docker_stacks`, migration 081).
  Olmayan klasör kurulumda oluşturulur, olmayan **dosya** oluşturulmaz: panel sorar (imajdaki örnek / boş / klasör).
- Dosyada servisin adı değişirse aynı konteyner güncellenir (`match_services`: önce imaj, sonra sunucu portu); port,
  dosyalar ve alan adı kalır. Projenin kendi portu asla engel sayılmaz: başka servise geçen port için eski servis önce
  durdurulur. Proje adı da değişebilir (`previous`); klasör eski adıyla kalır.
- Compose sekmesi tek panodur (`docker-board.js`, sunucu Docker sayfasıyla ortak): solda projeler, ortada
  düğmeler, konteynerler ve 3 sn'de bir yenilenen birleşik günlük (`GET …/docker/compose/{ad}/logs`), sağda
  dosyanın kendisi. Durum yenilenirken yazılmakta olan dosyaya dokunulmaz.
- Form ve Compose ekranında “Kurunca ne olacak?” tablosu her satırı açıklar (`docker-plan.js`,
  `POST …/docker/preview`). Engel varsa kurulum başlamaz; aynı denetim kayıtta sunucuda da yapılır.
- Özel depo girişi aboneliğe aittir; o girişle inen imaj başka aboneliğe verilmez.
- Aynı aboneliğin uygulamaları birbirine **uygulama adıyla** ulaşır (`postgres:5432`).

Yetki: süper yönetici, aboneliğin bayisi ve sahibi. İnternete port açmak plan iznidir
(`max_public_ports`: 0 = yok, boş = sınırsız; yeni ve eski planlarda 0). Süper yönetici her zaman açabilir.

## Parçalar

| Parça | Görev |
|---|---|
| `migrations/078_docker_apps.sql` | `docker_apps`, `docker_app_networks`, plan sınırları |
| `services/control-api/docker_apps_api.py` | doğrulama, yetki, sıra, durum |
| `ops/cloudpanel-apps` | root yardımcısı; Docker'a dokunan tek yer, isteği veritabanından kendisi okur |
| `cloudpanel-apps.timer` | dakikada bir: askı, disk koruması, nginx blokları |
| `cloudpanel-apps-firewall.service` | açılışta, Docker'dan önce ağ kuralları |
| `static/views/docker-apps.js`, `docker-ui.js` | arayüz |

## Yalıtım (imaj serbest, sınır serbest değil)

- Ayrıcalıklı mod, host ağı, Depolama dışındaki host klasörü, cihaz ve `docker.sock` hiçbir yerden verilemez;
  arayüzde de API'de de böyle bir alan yoktur.
- Yetkiler sıfırlanır, imajların çalışması için gereken 8 tanesi geri verilir;
  `no-new-privileges`, seccomp, AppArmor, 512 süreç sınırı.
- Her aboneliğin ayrı köprü ağı vardır. nft tablosu `katman_apps`: özel ağlar, komşu
  köprüler ve uzak 25 kapalı; sunucunun kendisinde yalnız 80/443/465/587/993 açık.
- Sunucu portu yazılmazsa `127.0.0.1:30000-32767` aralığından seçilir. Yazılırsa o port açılır: 1024–10999 ve
  30000–65535; 11000–29999 (PHP havuzları, site çalışma ortamları) ve sunucunun portları verilmez. Sunucunun yalnız
  içeride kullandığı bir port (8080, 3306…) internete açılırsa sunucunun dış adresinde dinlenir (`outer`), siteler ve
  alan adı ayrı kapalı porttan ulaşır.
- RAM/CPU sınırı yazılmayan uygulamalar aboneliğin ortak diliminde çalışır (`kapp-<abonelik>.slice`): planın Docker
  RAM havuzundan artan kadar, takas yok, işlemcinin yarısı. Kapasite hesabında uygulama başına 128 MB / 0,1 CPU sayılır.
- Kalıcı klasörler sitenin **Depolama** alanındadır: `storage/docker/<uygulama>/<klasör>`
  (migration 080: `data_site`, `data_dir`, `folders`). Bağlı alan adının sitesi, yoksa aboneliğin
  ana PHP sitesi kullanılır; abonelikte PHP sitesi yoksa eski kapalı yer (`/var/lib/katman-apps`)
  sürer. İmajın `VOLUME` dediği yollar kendiliğinden kalıcı yapılır.
- Bir uygulamanın yanıtladığı alan adında **Dosyalar** o uygulamanın klasörünü kök dizin gibi açar; klasör yoksa
  (kalıcı dosyası olmayan uygulama) yayın dizini açılır. Üstteki listede yayın dizini, Depolama ve sitedeki her
  Docker klasörü (`Docker · ad`) vardır. Dosyaların diskteki yeri değişmez, yayın dizininin dışındadır.
- Formda `./x` uygulamanın klasöründen, `ayarlar/x` Depolama kökünden başlar. Tek dosya ve salt okunur bağlanabilir.
  Kullanıcının yazdığı klasöre imajın dosyaları konmaz (Docker gibi); adlı birimlere konur.
- Dosya değişince yeniden başlatmak yeter. Uygulama başka siteye bağlanınca dosyalar **taşınmaz**;
  kullanıcı elle taşır, sonra Yönet › Birimler'de siteyi değiştirir. Yeni yer boşsa panel
  “boş mu başlayalım?” diye sorar (`empty_place`); eski dosyalar silinmez.
- **Güvenlik:** klasör konteynere kimlik eşlemeli ve `nosuid,nodev` bağlanır
  (`/run/cloudpanel-apps/data`). Konteynerin ana kullanıcısı diskte site kullanıcısıdır, diğerleri
  `0x70000000` aralığında kimseye ait olmayan numaralardır. Düz bağlama olsaydı konteynerin
  bıraktığı setuid dosyayla site kullanıcısı sunucuda root olabilirdi. Eşleme kurulamazsa
  uygulama açılmaz; düz bağlamaya asla dönülmez.
- `cloudpanel-apps-mounts.service` açılışta Docker'dan önce klasörleri yeniden bağlar
  (kayıt: `/etc/cloudpanel-apps/mounts/<uygulama>.json`).
- Kalıcı olmayan katman çekirdek kotasına girmez: 1 GB'ı geçen uygulama dakikalık
  kontrolde durdurulur, yazma hızı 40 MB/sn ile sınırlıdır.
- İmaj indirmeden önce boyutuna, indirirken boş diske bakılır (sıkıştırılmış en çok 1,5 GB,
  diskte en az 2 GB boş kalır). Özel ağ adresli kayıt defterleri reddedilir.
- Ortam değişkeni değerleri yalnız `/etc/cloudpanel-apps/<id>.env` (0600) dosyasındadır;
  veritabanı, günlük ve API yanıtı yalnız adları içerir.

Kalan risk: konteyner içindeki root, host çekirdeğini paylaşır (userns-remap yok). Çekirdek
açığına karşı koruma seccomp/AppArmor ve düzenli güncellemedir.

## Yaşam döngüsü

- Kurulum/düzenleme yeni konteyneri hazırlar, eskisini durdurup yenisini başlatır; yenisi
  ayakta kalmazsa eskisine döner.
- Abonelik askıya alınınca uygulamalar durur, açılınca yalnız o yüzden duranlar başlar.
- Uygulama silinince konteyner ve ortam dosyası gider, Depolama'daki dosyalar **kalır**;
  "dosyalarını da sil" işaretlenirse yalnız `docker/<uygulama>` silinir, kullanıcının seçtiği
  klasöre dokunulmaz. Abonelik silinince her şey gider. Bir uygulamanın dosyalarını tutan site silinemez.
- Kalıcı klasörler sitenin yedeğine girer (eski yerdekiler `site-apps-<abonelik>.tar.zst`). Çalışan bir
  veritabanının dosya kopyası tutarlı olmayabilir; önemli veritabanı için kendi dökümünü alın.

## Adresin türü Docker ise

Alan adının Pano sayfasındaki "Site türü" kutusu: uygulamanın adı ya da **Yönet** yönetim penceresini aynı sayfada açar; uygulama yoksa **Uygulama kur** ve **Var olanı bağla** çıkar. Kurallar: `docs/site-type-plan.md`, "Docker da bir tür".

## Bilinen sınır

Docker Hub girişsiz indirmeyi IP başına sınırlar. Panel her kurulumda imajın boyutunu da
sorduğu için kısa sürede çok kurulum yapılırsa "indirme sınırına ulaşıldı" hatası görülür.

## PHP sitelerinden erişim

Bir abonelikteki PHP siteleri, aynı aboneliğin uygulamalarına `127.0.0.1:<sunucu portu>` ile ulaşır.
`cloudpanel-apps sync_access` izinleri `/etc/cloudpanel-apps/site-access.json` dosyasına yazar,
`cloudpanel-egress` bunu `app_ports` kümesine (kullanıcı + port) çevirir. Başka aboneliğin sitesi
reddedilir. Kural konteyner açılmadan önce yüklenir; dosya bozuksa hiçbir port açılmaz.
Veritabanı ve önbellek şablonları bu yüzden kendi portuyla gelir.

## Erişim ekranı

Yönet › Erişim (iki Docker sayfasında da): adres, PHP bağlantı satırları, ağ adı, internet portu.
Uygulamanın gerçekten dinlediği portlar okunur; web portu yanlışsa düzeltme düğmesi çıkar.
“Bağlantıyı sına” uygulama, DNS, SSL ve web sunucusunu sırayla dener (`docker_access.py`; yalnız
veritabanındaki alan adı, yalnız 127.0.0.1). Formda yeni alt alan adı açılabilir, ana sitenin yerine
geçmek ve veritabanı portunu internete açmak ayrıca onay ister.

## Yönetim penceresi

Abonelik › Docker ve Sunucu › Docker aynı pencereyi açar (`KatmanDockerApps.open`); işlemler hep
aboneliğin API yolundan geçer, plan sınırı ve kayıt aynıdır. Bölümler: durum, erişim, terminal, günlük
(zaman aralığı ve arama sunucuda), ayrıntılar (tablo/dosya), birimler, ağ (salt okunur), alan adı ve SSL
(Let's Encrypt düğmesi), sınırlar, yeniden adlandır, imaj oluştur (yalnız süper yönetici).

- Kurulumda girilen ortam değişkenlerinin değeri gösterilmez, imajın kendi değerleri gösterilir.
- Oluşturulan imaj girilen parolaları ve abonelik etiketini taşımaz; var olan imaj adının üzerine yazmaz.
- Ad değişince uygulama yeniden kurulur; başlamazsa eski ada döner. Compose servisinin adı değişmez.
- Bilerek yok: uygulamayı başka ağa bağlama (abonelikler arası duvar) ve root terminal.

## WAF

Docker uygulamasına bağlı adreslerde yalnız iki CRS kuralı kalkar: 911100 (PUT/PATCH/DELETE) ve
920420 (`text/plain` gövde; socket.io, ntfy). Saldırı kuralları açık kalır. Liste
`/etc/nginx/modsecurity/docker-apps.conf`, `cloudpanel-apps` yazar. İstek gövdesi sınırı bütün
sitelerdeki gibidir: 14 MB'lık yükleme 403 alır.

## Cloudflare (turuncu bulut, Full strict)

Yeni alt alan adı kendinden imzalı sertifikayla açılır ve Cloudflare 526 verir. Yönet ›
Alan adı ve SSL'den Let's Encrypt alınca açılır; Cloudflare ayarına dokunmak gerekmez.

## Kapsam dışı

Etkileşimli terminal; Node.js, Python ve .NET sitelerinden uygulama portuna erişim (onlar kendi konteynerlerinde çalışır, aşağıdaki kural yalnız PHP siteleri içindir).
