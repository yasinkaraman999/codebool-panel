# Sunucu geneli Docker sayfası

**Sunucu Yönetimi › Docker**, yalnız süper yönetici. aaPanel'in Docker bölümüyle aynı sekmeler.
Bayi aynı menüde yalnız kendi konteyner sitelerini görür. Aboneliğin kendi Docker sekmesi:
[docker-apps.md](docker-apps.md).

| Sekme | İşler |
|---|---|
| Genel Bakış | sayılar, kullanılan alan, konteyner kutuları (CPU/RAM) |
| Konteyner | oluştur (elle, `docker run`, Compose), toplu işlem, yönet (durum, terminal, günlük, ayrıntı, birim, ağ, sınır, ad, imaj oluştur, alan adı), günlük yönetimi, duranları temizle |
| Tek Tıkla Kurulum | 28 hazır uygulama (`docker_templates.py`) |
| Bulut / Yerel İmaj | Docker Hub araması, çek, içe/dışa aktar, derle, etiketle, gönder, temizle |
| Compose | proje ekle, `compose.yaml` + `.env` düzenle, günlük, güncelle, sil |
| Ağ, Birimler, Depo | ekle, sil, kullanılmayanı temizle; özel depo girişi |
| Ayarlar | servis başlat/durdur, mirror, günlük sınırı, live-restore, sunucu bilgisi |

## Parçalar

| Parça | Görev |
|---|---|
| `ops/cloudpanel-docker-admin` | root yardımcısı; bütün doğrulama burada |
| `services/control-api/docker_admin_api.py` | yetki, denetim kaydı (yalnız adlar), uzun işler arka planda |
| `migrations/079_docker_manager.sql` | `docker_proxies` (alan adı → yönetici konteyneri) |
| `static/views/docker-admin.js`, `docker-ui.js` | ekran; `docker-ui.js` abonelik sekmesiyle ortak |

Veri: `/var/lib/katman-docker/{files,compose,images}`, tanım: `/etc/cloudpanel-docker`.
Tanımlar, klasörler ve adlı birimler gece yedeğindedir (`sites-other.tar.zst`).

## Sınırlar (bilerek)

- Sayfa root kabuğu değildir: ayrıcalıklı mod, host ağı, cihaz, `docker.sock` ve
  `/var/lib/katman-docker` dışındaki klasörler elle de Compose ile de verilemez.
- Panelin konteynerleri (siteler, abonelik uygulamaları, webmail) burada yalnız izlenir.
- Yönetici ağları `kapa1..32` köprülerindedir ve `katman_apps` nft tablosuna tabidir.
- 30000–32767 portları abonelik uygulamalarına ayrılmıştır.
- aaPanel'de olup eklenmeyenler: iptables ve IPv6 anahtarı, Docker'ı kaldırma, güvensiz (HTTP)
  depo, etkileşimli terminal (`vi`, `top`). İlk üçü yalıtımı ya da çalışan siteleri bozar.

## Alan adı ve erişim

Konteyner oluştururken alan adı seçilebilir (`domain_id`, `domain_port`); bağlama kurulumdan sonra yapılır.
Konteyner silinince bağlantısı da silinir ve site geri gelir; ad değişince bağlantı yeni ada geçer.
Erişim ekranı ve “Bağlantıyı sına” [docker-apps.md](docker-apps.md) ile aynıdır.
