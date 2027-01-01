# Node.js uygulamaları (NVM + PM2)

Node.js siteleri konteynerde değil, doğrudan sunucuda çalışır: her uygulama kendi sitesinin Linux kullanıcısıyla, PM2 altında. Docker yalnız özel uygulamalar içindir ([docker-apps.md](docker-apps.md)). Python siteleri de aynı düzendedir ([python-apps.md](python-apps.md)); .NET konteynerde kalır.

Alan adı › **Node.js**: Genel, Ayarlar, Ortam değişkenleri, Modüller, Komutlar, Günlük. Yönetici: Sunucu Yönetimi › **Node.js** (bütün uygulamalar + kurulu sürümler).

## Kurallar (2026-12-25 kararları)

- Uyku modu ve tek tıkla geri sürüm **yok**. Geri dönmek için Git'te eski sürüme dönülür ya da yedekten alınır.
- Proje sitenin normal klasöründedir (`htdocs/<alan adı>`); Dosyalar, SFTP ve Git aynı klasörü görür.
- "Paketleri kur" önce kilit dosyasını (`package-lock.json`, `yarn.lock`, `pnpm-lock.yaml`) siler, sonra kurar.
- Port: panel 3000'den başlayarak boş olanı önerir, elle de yazılır. Doluysa kaydetmez ve boş olanı söyler. İzin verilen aralık 1024–10999 ve 30000–65535; sunucunun kendi portları hariç.
- Site sürümün ana numarasını seçer (24); güncelleme bütün siteler için birlikte yapılır ve o sürümdeki uygulamaları yeniden başlatır.
- Veritabanı adresi `127.0.0.1` (PHP'de `localhost`).

## Yayınlama

1. Dosyaları yükle ya da Git deposunu bağla.
2. **Kur, derle ve yeniden başlat** (kapalı uygulamada **Kur, derle ve başlat**): paketler → `build` komutu varsa derleme → başlatma.

Git gönderimi aynı adımları kendiliğinden yapar, ama durdurulmuş uygulamayı açmaz. Komut çıktısının sonu ekranda kalır. Site başına aynı anda tek işlem çalışır.

## Durumlar

| Ekranda | Anlamı |
|---|---|
| Çalışıyor | İşlem ayakta ve porta cevap veriyor |
| Porta cevap vermiyor | İşlem ayakta ama ayarlı portu dinlemiyor; dinlediği başka port varsa tek düğmeyle ona geçilir |
| Çöküyor | Açılıp kapanıyor; son hata satırları ekranda |
| Durduruldu | Kullanıcı durdurdu ya da abonelik askıda |

## Güvenlik

- Uygulama, kurulum, derleme ve komutlar sitenin kullanıcısıyla, sitenin kaynak diliminde ve systemd kum havuzunda çalışır: `/home` içinde yalnız kendi klasörü görünür, sistem salt okunur, ayrıcalık yok.
- Uygulama portuna yalnız nginx ve sitenin kendisi erişir; başka siteler erişemez (`cloudpanel-egress`).
- nginx projeden dosya sunmaz, her istek uygulamaya gider. `.env` ya da `server.js` indirilemez.
- Ortam değişkenleri `/etc/katman-node/<kullanıcı>.env` içinde (0600, root); veritabanına ve denetim kaydına yazılmaz.
- NVM ortaktır ve sitelere salt okunurdur; dosyaların sahibi kilitli `katman-node` kullanıcısıdır.

## Parçalar

| Parça | Yer |
|---|---|
| API | `node_api.py`; istenen durum `site_node_apps` (migration 093) |
| Ortak kurallar | `node_rules.py` (port, klasör, komut) |
| Root helper | `ops/cloudpanel-node`; `cloudpanel-node-sync.timer` veritabanıyla eşitler |
| Çalıştırıcı | `ops/katman-pm2.js`; birim `katman-node-<kullanıcı>.service` |
| Sürümler | `/opt/katman-node/nvm`; PM2, pnpm, yarn `/opt/katman-node/tools` |
| Durum | `/run/katman-node/<kullanıcı>/status.json`; işlem çıktısı `/var/lib/katman-node/<site>/` |
| Uygulama günlüğü | `~/.pm2/logs/out.log`, `error.log` |
| Arayüz | `static/views/node-app.js`, `static/views/node-page.js` |

Sorun çıkarsa: `systemctl status katman-node-<kullanıcı>`, `journalctl -u katman-node-<kullanıcı>`, elle eşitleme `cloudpanel-node sync`.
