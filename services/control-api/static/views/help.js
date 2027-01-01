/* Katman · soru işareti yardımları (window.KatmanHelp, docs/help.md).
 *
 *   KatmanHelp.button('docker.port')  → “?” simgesinin HTML'i
 *   KatmanHelp.field('Web portu')     → form etiketine göre konu (uiField kullanır)
 *   KatmanHelp.flow([...])            → oklu akış şeması
 *
 * Üzerine gelince, odaklanınca ya da dokununca açıklama balonu açılır; tıklama
 * balonu sabitler, Esc kapatır. '@page' konusu o an açık sayfaya göre seçilir.
 * Simge bir <span role="button">: <label> içinde gerçek bir <button> etiketin
 * hedefi olur ve asıl alanı bozardı.
 */
(function () {
  'use strict';

  /* konu: { title, flow?, text?, steps?, warn? } */
  var TOPICS = {
    /* ---------------- Docker */
    'docker.overview': { title: N_('Docker nasıl çalışır?'), flow: [N_('İmaj (kalıp)'), N_('Konteyner (çalışan uygulama)'), N_('Alan adı ya da port')],
      text: [N_('İmaj uygulamanın kurulum paketidir. Konteyner o paketten açılan, sitelerden yalıtılmış çalışan kopyadır.'), N_('Konteyner kurulunca kendiliğinden dışarıya açılmaz; nereden erişileceğini siz seçersiniz.')],
      steps: [N_('Tek Tıkla Kurulum’dan bir uygulama seçin ya da kendi imajınızı yazın.'), N_('Web uygulamasıysa bir alan adı seçin.'), N_('Kurulunca “Yönet › Erişim” ekranı adresini gösterir ve açılmıyorsa nedenini söyler.')] },
    'docker.containers': { title: N_('Konteynerler'), text: [N_('Adına tıklayınca yönetim penceresi açılır: durum, erişim, terminal, günlük ve birimler.'), N_('Durdurmak veriyi silmez. Silmek konteyneri kaldırır; hangi verinin kalacağı silme penceresinde yazar.')] },
    'docker.store': { title: N_('Tek tıkla kurulum'), text: [N_('Portu, kalıcı klasörleri ve parolaları önceden doldurulmuş uygulamalar. Her alanı kurmadan önce değiştirebilirsiniz.'), N_('Üretilen parolalar yalnız kurulum formunda görünür; not alın.')] },
    'docker.hub': { title: N_('Bulut imajı'), text: [N_('Docker Hub’daki herkese açık imajlarda arama yapar. “Resmî” etiketli olanları tercih edin.'), N_('İmajın hangi portu ve klasörü kullandığı kendi sayfasında yazar.')] },
    'docker.images': { title: N_('Yerel imajlar'), text: [N_('Sunucuya indirilmiş kurulum paketleri. Aynı imajı kullanan konteynerler tek kopyayı paylaşır.'), N_('Kullanılmayan imajları silmek disk açar; çalışan uygulamaları etkilemez.')] },
    'docker.compose': { title: N_('Compose'), flow: ['docker-compose.yml', N_('birden çok servis'), N_('tek proje')],
      text: [N_('Birlikte çalışan servisleri (ör. uygulama + veritabanı) tek dosyayla kurar.'), N_('Servisler birbirine dosyadaki adlarıyla ulaşır: veritabanı adresi olarak localhost değil, servis adı yazılır.')] },
    'docker.network': { title: N_('Ağ'), flow: [N_('uygulama'), 'redis:6379'],
      text: [N_('Aynı ağdaki konteynerler birbirine adıyla ulaşır; bunun için port açmak gerekmez.'), N_('Her aboneliğin ağı ayrıdır; bir müşterinin konteyneri başkasınınkine ulaşamaz.')] },
    'docker.volumes': { title: N_('Birimler ve kalıcı klasörler'), text: [N_('Konteyner güncellenince içindeki dosyalar sıfırlanır. Korunması gereken veri bir birimde ya da kalıcı klasörde durmalıdır.'), N_('Dosyalar sitenin Dosyalar › Depolama › docker klasöründedir; diskten sayılır ve gece yedeğine girer.'), N_('Soldaki yol sitenin Depolama alanındadır: ./html uygulamanın kendi klasörünü, ayarlar/uygulama ise Depolama’nın kökünden başlayan bir klasörü gösterir. Boş bırakılırsa yeri panel açar.'), N_('Olmayan klasör kurulumda oluşturulur. Depolama alanının dışı bağlanamaz.')], warn: N_('Veritabanı kuruyorsanız veri klasörünü mutlaka ekleyin; yoksa ilk güncellemede veriler gider.') },
    'docker.registries': { title: N_('Depo'), text: [N_('Herkese açık imajlar için gerekmez. Özel imajınız varsa ya da Docker Hub indirme sınırına takılıyorsanız hesabınızı ekleyin.'), N_('Parola yerine yalnız okuma yetkili bir erişim anahtarı kullanın.')] },
    'docker.settings': { title: N_('Docker ayarları'), text: [N_('Günlük sınırı, konteyner günlüklerinin diski doldurmasını önler; yeni konteynerlerde geçerlidir.')], warn: N_('Docker’ı durdurmak konteynerde çalışan bütün siteleri, uygulamaları ve webmail’i kapatır.') },
    'docker.domain': { title: N_('Alan adına bağlama'), flow: [N_('Ziyaretçi'), 'https://app.firma.com', N_('web sunucusu (SSL)'), N_('konteyner')],
      text: [N_('80 ve 443 portları web sunucusundadır. İstenen adrese bakar ve isteği doğru konteynere iletir; konteynerin bu portları açması gerekmez.'), N_('Seçtiğiniz adreste site varsa onun yerine uygulama açılır. Site dosyaları silinmez, bağlantı kalkınca site geri gelir.')],
      steps: [N_('Ana site bozulmasın istiyorsanız “Yeni alt alan adı” seçin (ör. app.firma.com).'), N_('Web portuna uygulamanın konteyner içinde dinlediği portu yazın.')] },
    'docker.webport': { title: N_('Web portu'), flow: [N_('web sunucusu'), N_('konteyner : web portu')],
      text: [N_('Uygulamanın konteyner içinde dinlediği porttur; tarayıcıda yazılan port değildir. Örnekler: Nginx 80, n8n 5678, Grafana 3000.'), N_('Yanlış yazarsanız adres “yanıt vermiyor” der; Yönet › Erişim ekranı doğru portu bulup önerir.')] },
    'docker.ports': { title: N_('Portlar'), flow: [N_('sunucu portu'), N_('konteyner portu')],
      text: [N_('Soldaki sunucuda açılan, sağdaki uygulamanın konteyner içinde dinlediği porttur.'), N_('“Yalnız sunucu içi”: dışarıdan girilemez, alan adına bağlamak için yeterlidir.'), N_('“İnternete açık”: sunucu-ip:port ile herkes ulaşır. Yalnız web olmayan servisler için kullanın (ör. oyun sunucusu).')], warn: N_('Veritabanı ve önbellek portlarını internete açmayın.') },
    'docker.extraports': { title: N_('Ek portlar'), flow: [N_('PHP sitesi'), '127.0.0.1:30001', 'redis:6379'],
      text: [N_('Aynı abonelikteki PHP siteleri konteynere, buraya eklediğiniz portun sunucudaki karşılığıyla bağlanır. Adresi Yönet › Erişim ekranında yazar.'), N_('Diğer konteynerler için eklemek gerekmez; onlar ada göre ulaşır.'), N_('Sunucu portunu boş bırakırsanız panel içeride boş bir port seçer. 1024 altı sunucunun, 11000–29999 arası sitelerin kendi işidir; bu yüzden seçilemez.')] },
    'docker.mounts': { title: N_('Birim mi, klasör mü?'), text: [N_('Birim: Docker’ın yönettiği depolama. Veritabanı ve uygulama verisi için önerilir.'), N_('Klasör: sunucuda yerini bildiğiniz bir dizin. Dosyaları elle koymak istediğinizde kullanın.')] },
    'docker.env': { title: N_('Ortam değişkenleri'), text: [N_('Uygulamanın ayarları: kullanıcı adı, parola, adres gibi. Hangilerini okuduğu imajın sayfasında yazar.'), N_('Değerler kaydedildikten sonra gösterilmez, yalnız değiştirilebilir.')] },
    'docker.memory': { title: N_('RAM sınırı'), text: [N_('Uygulama bu sınırı geçerse kapatılıp yeniden başlatılır.'), N_('Açılır açılmaz kapanan uygulamalarda ilk bakılacak yer burasıdır: sınırı artırıp yeniden deneyin.')] },
    'docker.restart': { title: N_('Kapanırsa ne olsun?'), text: [N_('“Yeniden başlat” seçenekleri uygulamayı çökme ve sunucu yeniden başlaması sonrası kendiliğinden açar.'), N_('Tek seferlik işler için “Yeniden başlatma” seçin.')] },
    'docker.command': { title: N_('Komut ve başlangıç programı'), text: [N_('Boş bırakırsanız imaj kendi komutuyla açılır; çoğu uygulamada boş kalmalıdır.')] },
    'docker.image': { title: N_('İmaj adı'), flow: ['redis', ':', '7-alpine'], text: [N_('Ad ve sürüm etiketidir. Etiket yazmazsanız “latest” kullanılır.'), N_('Veritabanlarında sürümü sabitleyin (ör. postgres:16); büyük sürüm atlaması veriyi açılmaz yapabilir.')] },
    'docker.access': { title: N_('Nereden erişilir?'), text: [N_('Tarayıcıdan: bağlı alan adıyla.'), N_('PHP sitelerinden: 127.0.0.1 ve listedeki portla.'), N_('Diğer konteynerlerden: uygulama adıyla.'), N_('“Bağlantıyı sına” uygulamayı, DNS’i, SSL’i ve web sunucusunu sırayla dener; takılan adımı gösterir.')] },
    /* ---------------- sayfalar */
    'page.dashboard': { title: N_('Anasayfa'), text: [N_('Barındırmanızın özeti: siteler, kaynak kullanımı, son işlemler ve açık uyarılar.')] },
    'page.alerts': { title: N_('Uyarılar'), text: [N_('Sitelerinizle ilgili dikkat isteyen durumlar. Sorun düzelince uyarı kendiliğinden kapanır.')] },
    'page.usage': { title: N_('Kaynak kullanımı'), text: [N_('Aboneliklerinizin disk, RAM ve CPU kullanımı ile plan sınırları.')] },
    'page.customers': { title: N_('Müşteri, abonelik, alan adı'), flow: [N_('Plan'), N_('Müşteri'), N_('Abonelik'), N_('Alan adları')],
      text: [N_('Müşteri giriş yapan kişidir. Hizmeti aboneliktir: bir plana bağlıdır, içinde alan adları, posta ve veritabanları bulunur.')],
      steps: [N_('Müşteriyi ekleyin.'), N_('Ona bir abonelik açın ve planını seçin.'), N_('Müşteri kendi panelinden sitesini yönetir.')], warn: N_('Müşteri silinince bütün abonelikleri ve verileri kalıcı olarak silinir.') },
    'page.resellers': { title: N_('Bayiler'), flow: [N_('Yönetici'), N_('Bayi'), N_('Bayinin müşterileri')], text: [N_('Bayi kendi müşterilerini ve aboneliklerini açar; yalnız onları görür.'), N_('Bayiye verdiğiniz toplam sınır, müşterilerine dağıttıklarının tavanıdır.')] },
    'page.domains': { title: N_('Alan adı türleri'), text: [N_('Birincil: aboneliğin ana sitesi.'), N_('Addon: aynı abonelikte ayrı bir site (ikinci.com).'), N_('Alt alan adı: blog.firma.com gibi, kendi dosyaları olan site.'), N_('Takma ad: var olan siteyi ikinci bir adresle açar; ayrı dosyası olmaz.')] },
    'page.subscriptions': { title: N_('Abonelik nedir?'), flow: [N_('Plan sınırları'), N_('Abonelik'), N_('Siteler, posta, veritabanı')],
      text: [N_('Müşterinin satın aldığı hizmet paketidir. Bütün siteleri tek disk ve kaynak havuzunu paylaşır.'), N_('Askıya alınan abonelikte siteler kapanır ama hiçbir şey silinmez.')], warn: N_('Kaldırılan abonelik bütün verileriyle birlikte silinir.') },
    'page.plans': { title: N_('Servis planları'), text: [N_('Aboneliğe verilecek sınırların şablonu: disk, alan adı, posta, veritabanı, RAM ve CPU.'), N_('RAM ve CPU havuzdur: abonelikteki bütün siteler ortak kullanır.'), N_('Disk sınırı kesindir; dolunca yazma durur.')] },
    'page.billing': { title: N_('Ödemeler'), text: [N_('Aboneliklerin ödeme bildirimleri ve kayıtları. Bunlar resmî fatura değildir.')] },
    'page.jobs': { title: N_('İşlem listesi'), text: [N_('Arka planda yapılan işler: site kurulumu, dağıtım, SSL gibi. Bir şey takıldıysa nedeni burada yazar.')] },
    'page.settings': { title: N_('Araçlar ve Ayarlar'), text: [N_('Sunucu geneli ayarların başlangıç noktası. Buradaki değişiklikler bütün siteleri etkileyebilir.')] },
    'page.metrics': { title: N_('Sunucu istatistikleri'), text: [N_('CPU, RAM, disk ve trafik geçmişi. Yavaşlık şikâyetinde önce o saatteki grafiğe bakın.')] },
    'page.extensions': { title: N_('Uzantılar'), text: [N_('Panele eklenen hazır araçlar. Çoğu, ilgili alan adının kendi sayfasında çalışır.')] },
    'page.wordpress': { title: N_('WordPress'), text: [N_('Panel, sitelerdeki WordPress kurulumlarını bulur; güncelleme, güvenlik taraması ve deneme kopyası sunar.')] },
    'page.health': { title: N_('Monitoring'), text: [N_('Sunucunun ve servislerin sağlığı. Kırmızı uyarı hemen, sarı uyarı gün içinde ilgilenmek ister.')] },
    'page.security-overview': { title: N_('Güvenlik özeti'), text: [N_('Panelin topladığı bütün güvenlik bilgileri tek sayfada. Yapılacakları yukarıdan aşağı bitirin; düzelen madde kendiliğinden aşağıya iner ve puan yükselir.')] },
    'page.firewall': { title: N_('Güvenlik duvarı'), flow: [N_('Dışarıdan gelen bağlantı'), N_('Engeller'), N_('Port kuralları'), N_('Program')], text: [N_('Kuralı olmayan her port kapalıdır. Port açmak için Portlar sekmesinden kural ekleyin.'), N_('Bir şeyi kapatan değişiklik 60 saniye içinde onaylanmazsa kendiliğinden geri alınır.'), N_('Otomatik koruma sitelerin günlüklerinden saldırganları bulur. “İzle” kimseyi engellemez; önce birkaç gün listeye bakın.'), N_('Ülke kuralı ve hazır saldırgan listeleri Engeller sekmesindedir; ikisi de siz açana kadar kapalıdır.'), N_('Dışarı çıkış sekmesi sitelerin ve Docker uygulamalarının hangi adreslere bağlandığını gösterir; istemediğiniz hedefi oradan kapatabilirsiniz.'), N_('Biri siteye ya da panele giremiyorsa Kayıt sekmesinde adresini aratın; nedeni yazar.')], warn: N_('Docker’ın doğrudan dışarı açtığı portlar bu kurallara takılmaz; onlar uygulamanın port ayarından kapatılır.') },
    'page.host-services': { title: N_('Servisler'), text: [N_('Bir servis takılırsa buradan yeniden başlatın; ayarı bozuksa panel dokunmaz ve nedenini yazar.')] },
    'page.updates': { title: N_('Güvenlik ve güncellemeler'), text: [N_('İşletim sistemi güncellemeleri ve sunucunun güvenlik durumu. Büyük güncellemeden önce yedeğin alındığını kontrol edin.')] },
    'page.files': { title: N_('Dosya yöneticisi'), text: [N_('Disk kullanımı müşterilerin, aboneliklerin ve sistemin ne kadar yer kapladığını gösterir; klasörlerin içine inilebilir. Dosya silmez, içerik göstermez.'), N_('Bütün sitelerin dosyaları tek ekranda. Bir sitede Kes ya da Kopyala, başka sitede Yapıştır.'), N_('Taşınan öğenin aslı kaynak sitenin çöp kutusuna gider; dosya sahipliği yeni siteye göre düzeltilir.')], warn: N_('Bir Docker uygulamasının klasörünü taşımadan önce uygulamayı durdurun.') },
    'page.email-notifications': { title: N_('E-posta bildirimleri'), flow: ['SMTP', N_('bildirim türleri'), N_('alıcılar')], text: [N_('Panelin gönderdiği uyarı ve hatırlatmaların ayarı. Müşterilerin posta kutularıyla ilgisi yoktur.')] },
    'page.python': { title: 'Python', text: [N_('Python ile çalışan sitelerin durumu ve sunucuda kurulu sürümler.'), N_('Her uygulama kendi sitesinin kullanıcısıyla ve kendi venv klasörüyle çalışır; çökerse yeniden açılır.'), N_('Kod, paketler ve ayarlar alan adının Python sekmesindedir.')] },
    'page.dotnet': { title: '.NET', text: [N_('.NET ile çalışan sitelerin durumu ve sunucuda kurulu sürümler.'), N_('6, 7, 8, 9 ve sonrası yan yana kurulabilir; hangisinin kullanılacağını proje kendisi söyler.'), N_('Derleme aracı yalnız kaynak koddan derlemek içindir. Derlenmiş dosya yükleyen siteler ona ihtiyaç duymaz.')] },
    'page.nodejs': { title: 'Node.js', text: [N_('Node.js ile çalışan sitelerin durumu ve sunucuda kurulu sürümler.'), N_('Her uygulama kendi sitesinin kullanıcısıyla çalışır; çökerse PM2 yeniden açar.'), N_('Kod, paketler ve ayarlar alan adının Node.js sekmesindedir.')] },
    'page.databases': { title: N_('Veritabanları'), text: [N_('Her veritabanının kendi kullanıcısı ve parolası olur. PHP sitelerinde sunucu adresi 127.0.0.1’dir.')] },
    'page.mail': { title: N_('Posta'), text: [N_('Posta kutuları alan adına bağlıdır. Mailin gelmesi için alan adının MX kaydı bu sunucuyu göstermelidir.')] },
    'page.backups': { title: N_('Yedekler'), flow: [N_('gece yedeği'), N_('sunucuda kopya'), N_('uzak depo')], text: [N_('Siteler, veritabanları ve posta her gece yedeklenir. Uzak depo tanımlıysa bir kopya da oraya gider.'), N_('Geri yüklemeden önce o anki hâlin bir kopyası alınır.')] },
    'page.profile': { title: N_('Profil ve tercihler'), text: [N_('Dil, tema ve hesap bilgileriniz. İki adımlı doğrulamayı açmanız önerilir.')] },
    /* ---------------- abonelik ve alan adı sekmeleri */
    'sub.stats': { title: N_('İstatistikler'), text: [N_('Aboneliğin disk, trafik ve istek sayıları. Disk toplamına posta, veritabanı ve Docker klasörleri de girer.')] },
    'sub.cron': { title: N_('Zamanlanmış görevler'), flow: [N_('zaman'), N_('komut ya da adres'), N_('sonuç kaydı')], text: [N_('Belirli aralıkla çalışan işler. Komutlar sitenin kendi kullanıcısıyla çalışır.')] },
    'sub.account': { title: N_('Hesap'), text: [N_('Aboneliğin sahibi, planı ve kaynak sınırları. Plan değişince yeni sınırlar hemen uygulanır.')] },
    'dom.dash': { title: N_('Alan adı panosu'), text: [N_('Bu adrese ait bütün araçlar: dosyalar, veritabanı, SSL, DNS, posta ve günlükler.')] },
    'dom.general': { title: N_('Barındırma'), text: [N_('Sitenin çalışma türü ve klasörü. Yönlendirme ve erişim kuralları da buradan ayarlanır.')] },
    'dom.php': { title: N_('PHP ayarları'), text: [N_('Yükleme sınırı, bellek ve çalışma süresi. “Dosya çok büyük” hatasında yükleme sınırını artırın.')] },
    'dom.deploy': { title: N_('Dağıtım'), flow: [N_('kod (ZIP ya da Git)'), N_('yeni sürüm'), N_('yayında')], text: [N_('Her yükleme ayrı bir sürüm olur. Yeni sürüm açılmazsa eski sürüm yayında kalır; istediğiniz sürüme dönebilirsiniz.')] },
    'dom.dns': { title: 'DNS', flow: ['firma.com', N_('A kaydı'), N_('bu sunucunun IP adresi')],
      text: [N_('DNS, adresin hangi sunucuya gideceğini söyler. Kayıtları kimin tuttuğu üç şekilde olabilir:'), N_('Panel: kayıtları bu panel tutar; alan adını aldığınız yerde ad sunucularını panele çevirin.'), N_('Cloudflare: kayıtlar Cloudflare hesabınızda yönetilir.'), N_('Dış: kayıtları başka yerde siz girersiniz; panel yalnız neyi gireceğinizi gösterir.')], warn: N_('DNS değişikliğinin yayılması birkaç dakikadan bir güne kadar sürebilir.') },
    'dom.ssl': { title: 'SSL', text: [N_('Adresin https ile açılmasını sağlar. Panel sertifikayı ücretsiz alır ve süresi dolmadan yeniler.'), N_('Alınamıyorsa en sık neden DNS’tir: adres önce bu sunucuyu göstermelidir.')] },
    'dom.mail': { title: N_('Alan adı postası'), text: [N_('Posta kutuları, yönlendirmeler ve spam ayarları.'), N_('Maillerin spama düşmemesi için DNS’te SPF, DKIM ve DMARC kayıtları tamam olmalıdır.')] },
    'dom.files': { title: N_('Dosyalar'), text: [N_('Sitenin dosyaları. Ziyaretçilerin gördüğü klasör sitenin kök klasörüdür; ana sayfa orada index.php ya da index.html olmalıdır.')] },
    'dom.redirects': { title: N_('Yönlendirme ve Bakım'), text: [N_('Sayfanın adresi değiştiyse eskisini yenisine yönlendirin; gelen ziyaretçi ve arama motoru kaybolmaz.'), N_('Siteyi güncellerken bakım modunu açın: siz siteyi görürsünüz, ziyaretçi bakım sayfasını.')] },
    'dom.commands': { title: N_('Komutlar'), text: [N_('Composer ve Laravel (artisan) komutlarını SSH olmadan çalıştırın. Hazır düğmeler en sık kullanılanlardır.'), N_('E-posta, bildirim gibi işler kuyrukta bekliyorsa bir kuyruk işçisi; planlı görevler çalışmıyorsa zamanlayıcıyı ekleyin.')] },
    'dom.node': { title: 'Node.js', flow: [N_('kodu yükle'), N_('paketleri kur'), N_('derle'), N_('yeniden başlat')], text: [N_('Projeyi Dosyalar, SFTP ya da Git ile yükleyin; sonra “Kur, derle ve yeniden başlat” düğmesine basın.'), N_('Uygulama portu process.env.PORT ile almalıdır. Kodda sabit port varsa Ayarlar’a o portu yazın.'), N_('Açılmıyorsa nedeni Genel sekmesindeki son satırlarda ya da Günlük’te yazar.')], warn: N_('Kurulum package-lock.json, yarn.lock ve pnpm-lock.yaml dosyalarını siler; paketlerin izin verilen en yeni sürümleri gelir.') },
    'dom.sftp': { title: 'SFTP', flow: ['FileZilla', 'SFTP', N_('site dosyaları')], text: [N_('Bilgisayarınızdaki bir programla site dosyalarına bağlanmak için. Çok dosyalı yüklemelerde Dosyalar ekranından hızlıdır.'), N_('Ajansa ya da yazılımcıya panel parolası vermek yerine süreli bir hesap açın.')] },
    'dom.logs': { title: N_('Günlükler'), text: [N_('Ziyaret ve hata kayıtları. Site “500” veriyorsa neden hata kaydının son satırlarındadır.')] },
    'dom.dotnet': { title: '.NET', flow: [N_('dosyaları yükle'), N_('derle (kaynak kodsa)'), N_('başlat')], text: [N_('İki yol var: projeyi bilgisayarınızda yayınlayıp (publish) çıkan dosyaları yükleyin ya da kaynak kodu yükleyip panelde derleyin.'), N_('Sürüm seçilmez; proje hangi .NET sürümünü istiyorsa o kullanılır. Sunucuda yoksa sayfa söyler.'), N_('Açılmıyorsa nedeni Genel sekmesindeki son satırlarda ya da Günlük’te yazar.')], warn: N_('.NET Framework 4.x projeleri Linux’ta çalışmaz.') },
    'dom.git': { title: 'Git', flow: [N_('depo'), N_('çek'), N_('dağıt')], text: [N_('Kodu Git deposundan alıp sitede yayınlar. Özel depolar için erişim anahtarını deponuza ekleyin.')] },
    /* ---------------- form alanları */
    'field.runtime': { title: N_('Çalışma zamanı'), text: [N_('PHP: WordPress, Laravel gibi siteler; dosyaları yükleyince çalışır.'), N_('Node.js: uygulama sürekli açık kalır; kod Dosyalar, SFTP ya da Git ile yüklenir.'), N_('Python ve .NET: aynı şekilde kendi sayfasından başlatılır, durdurulur; dosyalar yerinde durur.')] },
    'field.alias': { title: N_('Takma ad'), flow: ['firma.net', 'firma.com'], text: [N_('Aynı siteyi ikinci bir adresle açar. Takma adın DNS kaydı da bu sunucuyu göstermelidir.')] },
    'field.cron': { title: N_('Zaman ifadesi'), flow: [N_('dakika'), N_('saat'), N_('gün'), N_('ay'), N_('haftanın günü')], text: [N_('* “her” demektir. “*/5 * * * *” beş dakikada bir, “30 3 * * *” her gece 03:30 çalışır.')] },
    'field.plan': { title: N_('Servis planı'), text: [N_('Aboneliğin disk, alan adı, posta ve kaynak sınırlarını belirler. Sonradan değiştirilebilir.')] },
    'field.hosting': { title: N_('Barındırma türü'), text: [N_('Standart: web sitesi, posta ve veritabanı.'), N_('Yalnızca mail / DNS: site açılmaz, alan adının yalnız postası ya da DNS’i burada durur.')] },
    'field.smtp': { title: N_('SMTP sunucusu'), text: [N_('Panelin bildirim göndereceği posta sunucusu. Çoğu sağlayıcı normal parola yerine “uygulama parolası” ister.')] },
    'field.quota': { title: N_('Kota uyarı eşiği'), text: [N_('Kullanım bu yüzdeyi geçince uyarı gönderilir. %80, sorun çıkmadan önlem almak için uygundur.')] }
  };
  var PAGES = { sites: 'domains', users: 'customers', password: 'profile', security: 'profile', 'subscription-new': 'subscriptions', 'domain-new': 'domains', overview: 'dashboard', reconcile: 'jobs' };
  var SUB = { domains: 'page.domains', mail: 'page.mail', databases: 'page.databases', docker: 'docker.overview', backups: 'page.backups', billing: 'page.billing' };
  var DOM = { stats: 'sub.stats', wordpress: 'page.wordpress', backups: 'page.backups' };
  /* Form etiketi → konu; etiketler ekranda çevrilmiş geldiği için t() ile karşılaştırılır. */
  var FIELDS = [[N_('Çalışma zamanı'), 'field.runtime'], [N_('Takma ad (hostname)'), 'field.alias'], [N_('Cron ifadesi'), 'field.cron'], [N_('Servis planı'), 'field.plan'],
    [N_('Barındırma türü'), 'field.hosting'], [N_('SMTP sunucusu'), 'field.smtp'], [N_('Kota uyarı eşiği (%)'), 'field.quota'], [N_('Web portu'), 'docker.webport'], [N_('Kapanırsa'), 'docker.restart'],
    [N_('İmaj'), 'docker.image'], [N_('Ortam değişkenleri'), 'docker.env'], [N_('Başlangıç programı (entrypoint)'), 'docker.command'], [N_('RAM sınırı (MB)'), 'docker.memory'], [N_('Komut (boş = imajın kendi komutu)'), 'docker.command'], ['compose.yaml', 'docker.compose']];

  function page() {
    if (tab === 'subscriptions' && subDetail) return SUB[subTab] || (TOPICS['sub.' + subTab] ? 'sub.' + subTab : 'page.subscriptions');
    if (tab === 'domains' && domDetail) return DOM[domTab] || (TOPICS['dom.' + domTab] ? 'dom.' + domTab : 'dom.dash');
    return tab === 'docker' ? 'docker.overview' : 'page.' + (PAGES[tab] || tab);
  }
  function find(topic) { return TOPICS[topic === '@page' ? page() : topic]; }
  function button(topic) {
    var item = topic === '@page' ? null : TOPICS[topic];
    if (topic !== '@page' && !item) return '';
    return '<span class="hp-btn" role="button" tabindex="0" data-help="' + esc(topic) + '" aria-label="' + esc(item ? t('Yardım: {konu}', { konu: t(item.title) }) : t('Bu sayfa hakkında yardım')) + '">?</span>';
  }
  function field(label) {
    var hit = FIELDS.filter(function (x) { return t(x[0]) === label; })[0];
    return hit ? button(hit[1]) : '';
  }
  function flow(steps) {
    return '<div class="hp-flow">' + steps.map(function (x) { return '<span>' + esc(t(x)) + '</span>'; }).join('<i aria-hidden="true">→</i>') + '</div>';
  }

  /* ------------------------------------------------ balon */
  var pop = null, owner = null, pinned = false, timer = null;
  function close() {
    clearTimeout(timer);
    if (pop) pop.remove();
    if (owner) owner.removeAttribute('aria-describedby');
    pop = owner = null; pinned = false;
  }
  function open(btn) {
    var x = find(btn.dataset.help);
    if (owner === btn || !x) return;
    close();
    owner = btn;
    pop = document.createElement('div');
    pop.className = 'hp-pop'; pop.id = 'hp-pop'; pop.setAttribute('role', 'tooltip');
    pop.innerHTML = '<strong>' + esc(t(x.title)) + '</strong>' + (x.flow ? flow(x.flow) : '') + (x.text || []).map(function (p) { return '<p>' + esc(t(p)) + '</p>'; }).join('') +
      (x.steps ? '<ol>' + x.steps.map(function (s) { return '<li>' + esc(t(s)) + '</li>'; }).join('') + '</ol>' : '') + (x.warn ? '<p class="hp-warn">' + esc(t(x.warn)) + '</p>' : '');
    document.body.appendChild(pop);
    btn.setAttribute('aria-describedby', 'hp-pop');
    var r = btn.getBoundingClientRect(), w = pop.offsetWidth, h = pop.offsetHeight, below = r.bottom + 8;
    pop.style.left = Math.max(8, Math.min(window.innerWidth - w - 8, r.left + r.width / 2 - 24)) + 'px';
    pop.style.top = Math.max(8, below + h > window.innerHeight - 8 && r.top - h - 8 > 0 ? r.top - h - 8 : Math.min(below, window.innerHeight - h - 8)) + 'px';
    pop.onmouseenter = function () { clearTimeout(timer); };
    pop.onmouseleave = leave;
  }
  function leave() { clearTimeout(timer); if (!pinned) timer = setTimeout(close, 200); }
  function hit(e) { return e.target && e.target.closest ? e.target.closest('[data-help]') : null; }

  document.addEventListener('mouseover', function (e) { var b = hit(e); if (!b || b === owner) { if (b) clearTimeout(timer); return; } clearTimeout(timer); timer = setTimeout(function () { if (b.isConnected) open(b); }, 120); });
  document.addEventListener('mouseout', function (e) { if (hit(e)) leave(); });
  document.addEventListener('focusin', function (e) { var b = hit(e); if (b && b.matches(':focus-visible')) open(b); });
  document.addEventListener('focusout', function (e) { if (hit(e) && !pinned) leave(); });
  /* Yakalama aşaması: etiketin, satırın ya da sekmenin kendi tıklaması çalışmasın. */
  document.addEventListener('click', function (e) {
    var b = hit(e);
    if (b) { e.preventDefault(); e.stopPropagation(); if (owner === b && pinned) { close(); return; } open(b); pinned = true; }
    else if (pop && !pop.contains(e.target)) close();
  }, true);
  document.addEventListener('keydown', function (e) {
    var b = hit(e);
    if (b && (e.key === 'Enter' || e.key === ' ')) { e.preventDefault(); e.stopPropagation(); open(b); pinned = true; }
    else if (e.key === 'Escape' && pop) { e.stopPropagation(); e.preventDefault(); close(); }
  }, true);
  document.addEventListener('scroll', function (e) { if (pop && !pop.contains(e.target)) close(); }, true);
  window.addEventListener('hashchange', close);

  window.KatmanHelp = { button: button, field: field, flow: flow, close: close, topics: TOPICS };
})();
