# Dosya yöneticisi: yükleme, arşiv çıkarma, çöp kutusu ve arama

Bu sayfa, panel dosya yöneticisinin günlük kullanım sınırlarını özetler.
Güvenlik ayrıntıları `docs/security-hardening.md` içindedir.

## Büyük dosya yükleme

- 256 KB üzerindeki dosyalar parçalı (8 MiB) yüklenir; ilerleme yüzdesi gösterilir.
- Bağlantı koparsa aynı dosyayı yeniden seçin: panel son oturumu bulur ve yalnızca
  eksik parçaları gönderir. Oturum **24 saat** sonra silinir.
- Tek dosya en fazla **4 GB**. Gerçek sınır planın disk kotası ve sunucudaki boş yerdir;
  ikisi de yükleme başlarken denetlenir.
- Yükleme sonunda dosyanın SHA-256 özeti doğrulanır; uyuşmazsa yükleme iptal edilir.
- Yükleme sürerken sayfa kendini yenilemez, bulunduğunuz klasör değişmez.

## Zip arşivi çıkarma

- ZIP'e çift tıklayın ya da menüden "Arşivden çıkar". Varsayılan hedef **ZIP'in bulunduğu klasördür**.
- İçindekine karışılmaz: `.env`, `.htaccess`, `wp-config.php`, `.sh`, kısayollar olduğu gibi çıkar.
- Var olan klasörlerle birleşir. Aynı adlı dosyanın üzerine yazılır; kutu kapatılırsa o dosya
  atlanır ve adı sonuçta söylenir. ZIP'te olmayan dosyalarınız yerinde kalır.
- Önce kenarda açılır, sonra yerine konur; hata olursa klasör eski halinde kalır.
- Sınır 300 000 öğe ve açılmış 64 GB; önce disk kotası ya da sunucunun boş yeri (1 GB pay) dolar.
- Reddedilenler: klasörün dışına çıkan yol (`..`), parolalı ve bozuk arşiv.
- Kısayollar kurulur ama panel içlerinden geçip yazmaz. Başka bilgisayarın tam yolunu gösteren
  kısayol burada çalışmaz.
- "Çıkarma sonrası arşivi sil" kutusu: ziyaretçiye açık klasörde kalan ZIP internetten indirilebilir.

## Çöp kutusu

- Silinen öğeler **30 gün** çöp kutusunda kalır; süre dolunca otomatik temizlenir.
- "Çöp kutusu" düğmesinden öğeyi **Geri yükle** veya **Kalıcı sil** yapabilirsiniz.
- Geri yükleme özgün konuma yapılır; aynı adda bir öğe varsa işlem reddedilir.
- Kalıcı silme için öğe kimliğini birebir yazmanız gerekir. Bu işlem geri alınamaz.
- Çöp kutusundaki dosyalar da site kotasına dahildir.

## Arama

- Arama yalnızca **dosya/klasör adında** yapılır; dosya içeriği taranmaz (M1).
- Arama 200 sonuç, 200 000 dizin girdisi ve 16 klasör derinliğiyle sınırlıdır.

## Gizli dosyalar (`.env`, `wp-config.php`, anahtarlar)

- Yazma hakkı olan herkes bunları normal dosya gibi açar, düzenler, indirir, taşır.
- Yalnız salt okunur kullanıcı içlerini göremez; listede "Gizli dosya" yazar.
- Paylaşım bağlantısı verilemez (bağlantı giriş istemez).
- Düzenlerken alınan yedek `.ad.bak` adıyla durur; noktayla başladığı için internetten açılmaz.

## Salt okunur alanlar

Müşteri hesapları varsayılan olarak salt okunurdur; konteyner sitelerinin sürüm
dizini yalnızca dağıtımla değişir. Bu alanlarda yükleme, çıkarma, silme, geri
yükleme ve kalıcı silme reddedilir. Arama ve listeleme her zaman açıktır.

## Alan adı Dosyalar arayüzü (24 Kasım 2026)

- Alan adı ayrıntısındaki **Dosyalar** sekmesinde başlık ve oluşturma/yükleme
  düğmeleri ayrı satırdadır. Dizin seçimi ve arama etiketlidir; yenileme,
  seçilenleri arşivleme ve çöp kutusu aynı araç grubundadır.
- Dar ekranda araçlar alt alta yerleşir; dosya tablosu kendi çerçevesi içinde
  yatay kaydırılır. Uzun adlar satır kırar; indirme bağlantısı işlem düğmeleriyle
  aynı görünür. Kota, güvenlik notları ve sürükle-bırak alanı genişliği aşmaz.
- Düzenleme/onay pencereleri ekranın üzerinde açılır; pencere yüksekliği ekranla
  sınırlıdır. Metin düzenleyici, Kaydet ve Vazgeç dar ekranda da kullanılabilir.
- Seçim sayacı ve tümünü seç kutusu anında güncellenir; tekil seçimde klavye
  odağı korunur. Dosya API'si, CSRF, salt okunur ve gizli dosya kuralları değişmez.

Teknik nedenler: eski araç çubuğunda tam genişlikli dizin seçimi diğer kontrolleri
alt satırlara itiyordu; genel tema hem grid aralığı hem çocuk marjı uyguluyordu.
Pencere katmanı ayrıca `el()` yardımcısına CSS nesnesi veriyordu; yardımcı bunu
`style="[object Object]"` biçimine çevirdiği için pencere sayfa altında kalıyordu.
Dosya görünümüne özel son tema kuralları ve `.files-overlay` sınıfı bunları düzeltir.

## Dosya içinde arama

- Arama kutusunun yanındaki "Dosyaların içinde ara" açıkken yazılan metin dosyaların
  içinde aranır; bulunduğunuz klasörden başlar, alt klasörlere iner.
- Sonuçta dosya, ilk geçtiği satır ve kaç kez geçtiği görünür. Büyük/küçük harf fark etmez,
  metin düz yazıdır (desen değildir).
- 1 MB'tan büyük ve ikili dosyalara bakılmaz. Arama 8 saniyede kesilir;
  `vendor`, `node_modules` ve `.git` en sona bırakılır.

## Adresten indirme

- "Yükle → Adresten indir": dosya bilgisayarınıza uğramadan sunucuya iner. En fazla 1 GB,
  30 dakika; pencere açıkken ilerleme görünür ve durdurulabilir. Pencere kapanırsa indirme sürer.
- Yalnızca internetteki `http`/`https` adresleri. İç ağ ve sunucunun kendi iç servisleri
  reddedilir; yönlendirmelerin her adımı yeniden denetlenir ve bağlantı denetlenen IP'ye yapılır.
- Dosya normal yüklemeyle aynı kurallardan geçer: kota, sahiplik, yedek.
- Panel yeniden başlarsa süren indirme kaybolur; yarım dosya siteye hiç yazılmaz.

## Paylaşım bağlantısı

- Dosyanın menüsünden oluşturulur; 1 saat – 30 gün açık kalır, istenirse indirme sayısı sınırlanır.
- Bağlantı `https://PANEL/share/…` biçimindedir ve yalnızca oluşturulduğu anda gösterilir
  (veritabanında özeti durur). Giriş istemez.
- Şunlarda kapanır: süre dolması, hak bitmesi, elle kapatma, dosyanın silinmesi/taşınması,
  aboneliğin askıya alınması, oluşturan kullanıcının kapatılması. Panel IP kısıtı bu sayfayı etkilemez.
- Klasör paylaşılmaz; önce ziplenir. Aynı anda en çok 3 indirme sürer.
