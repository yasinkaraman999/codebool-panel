# .NET uygulamaları

.NET siteleri konteynerde değil, doğrudan sunucuda çalışır: her uygulama kendi sitesinin Linux kullanıcısıyla. Çalıştıran, izleyen ve koruyan taraf Node.js ve Python ile aynıdır ([node-apps.md](node-apps.md)): aynı kum havuzu, aynı port kuralları, aynı günlükler. Burada yalnız farklar yazar.

Alan adı › **.NET**: Genel, Ayarlar, Ortam değişkenleri, Paketler, Komutlar, Günlük. Yönetici: Sunucu Yönetimi › **.NET** (bütün uygulamalar + kurulu sürümler).

Uyku modu ve tek tıkla geri sürüm yoktur (kullanıcı kararı).

## Sürümler

- 6.0'dan yenisine bütün sürümler listelenir ve yan yana kurulur. Desteği biten sürüm de kurulur; "Desteği bitti" yalnız bilgidir.
- **Sürümü proje söyler**, kimse seçmez: derlenmiş dosyada `*.runtimeconfig.json`, kaynak kodda `TargetFramework`. Sunucuda yoksa sayfada "7.0 kurulu değil" yazar; yönetici oradan tek tıkla kurar.
- .NET Core 3.1 ve .NET 5 projeleri kurulu en eski sürümde (6.0) çalışır (`DOTNET_ROLL_FORWARD=Major`). O iki sürüm OpenSSL 1.1 ister, Ubuntu 24.04'te yoktur.
- **Derleme aracı (SDK)** ayrı satırdır, yaklaşık 540 MB. En yenisi 6.0'dan bugüne bütün sürümleri derler, bir tane yeter. Yalnız derlenmiş dosya yükleyenler için gerekmez.
- Bir sitenin kullandığı sürüm kaldırılamaz. Güncelleme o sürümü kullanan uygulamaları yeniden başlatır.

Dosyalar Microsoft'un adresinden, SHA-512 ile denetlenip `/opt/katman-dotnet` içine açılır. Sahibi kilitli `katman-node` kullanıcısıdır, sitelere salt okunurdur.

Çalışmayacaklar, nedeni sayfada yazarak: .NET Framework 4.x, yalnız Windows için hazırlanmış proje (WinForms, WPF, `win-x64`), Blazor WebAssembly (sunucuda çalışan tarafı yok).

## Yayınlama

İki yol var, ikisi de aynı sayfada:

1. **Derlenmiş dosyalar:** bilgisayarda `dotnet publish -c Release`, çıkan klasörün içi siteye yüklenir, **Başlat**. Yeni sürümde: durdur, dosyaları değiştir, başlat.
2. **Kaynak kod ya da Git:** proje klasörü yüklenir, **Derle ve başlat**. Paketler iner, proje derlenir, çıktı `_publish` klasörüne konur, uygulama yeniden başlar. Derleme bozuksa çalışan sürüm açık kalır.

`_publish` içinde uygulamanın kendi yazdığı dosyalar (yüklenenler, `app.db`) yeni derlemede silinmez. Yine de kalıcı dosyalar için depolama klasörü daha doğrudur.

Çözüm (`.sln`) içinde birden çok proje varsa panel web projesinin klasörünü bulur ve "klasörünü kullan" düğmesini gösterir. Test ve kitaplık projeleri sayılmaz.

Yeni .NET sitesi boş ve kapalı açılır; dosya yüklenip başlatılana kadar ziyaretçi "Site şu an kapalı" (503) görür.

## Bilinmesi gerekenler

- **Adres ve port** `ASPNETCORE_URLS` ile verilir. Kodda `UseUrls`, `app.Run("http://…")` ya da `appsettings.json` içinde Kestrel adresi varsa uygulama yanlış porta açılır; sayfa bunu söyler.
- **Ortam değişkenleri:** `ConnectionStrings__Default=…` gibi. `appsettings.json` dosyasındaki değeri ezer.
- **Veritabanı** adresi `127.0.0.1`.
- `global.json` içindeki SDK sürümü dikkate alınmaz; kurulu olan kullanılır.
- `PublishAot` ve `PublishSingleFile` sunucuda kapatılarak derlenir.

## Parçalar

| Ne | Nerede |
|---|---|
| API | `node_api.py` (üç tür de burada); istenen durum `site_dotnet_apps` (migration 097) |
| Kurallar, projeyi okuma, derleme komutları | `dotnet_rules.py` |
| Root helper | `ops/cloudpanel-node` |
| Arayüz | `static/views/node-app.js`, `static/views/node-page.js` |

Konteyner döneminden kalan .NET sitelerinin yayınlanmış dosyaları `/opt/cloudpanel-releases/<site>/<sürüm>/` içindedir; site klasörüne elle taşınır.
