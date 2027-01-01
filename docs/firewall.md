# Güvenlik Duvarı

Sunucu Yönetimi › **Güvenlik Duvarı** (yalnız süper yönetici). API `firewall_api.py`, dedektörler `firewall_rules.py`, root helper `ops/cloudpanel-firewall`, günlük okuyan iş `ops/cloudpanel-guard`, ekran `static/views/firewall.js`.

Yeni bir duvar değildir; var olanları tek yerden yönetir:

| Katman | Ne yapar | Panelden |
|---|---|---|
| nft `inet katman_blocks` | Engelli adresler; ufw ve Docker'dan önce | Engeller |
| nginx `katman-blocks.conf` | Aynı liste; Cloudflare üzerinden gelen ziyaretçi için | Engeller |
| nft `inet katman_lists` | Hazır listeler; web dışındaki portlarda ülke kuralı | Engeller |
| nginx `katman-lists.conf`, `katman-country.conf` | Hazır listeler ve sitelerde ülke kuralı | Engeller |
| `cloudpanel-outbound`, nft `katman_outbound` | Sitelerin ve Docker'ın dışarı bağlantılarını sayar, kapatılan hedefleri geri çevirir | Dışarı çıkış |
| `cloudpanel-guard` | Site günlüklerinden saldırgan bulur | Otomatik koruma, Siteler |
| ufw | Port kuralları (kuralı olmayan kapalı) | Portlar |
| Fail2ban | Yanlış parola deneyenler | Engeller (kaldırma) |
| nft `katman_apps`, `katman_egress` | Docker ve sitelerin iç/dış erişimi | değiştirilmez |

## Portlar

- Kaynak `ufw show added` çıktısıdır; veritabanında kopyası yoktur. Elle yazılan ufw kuralı da listede görünür.
- **Kapatılamayanlar:** SSH portu, 80, 443. 2222 FTP hesaplarına bağlıdır (`cloudpanel-sftp`). Arayüzü (`on docker0`) ya da sunucu adresi yazılı kurallar sistem kuralıdır.
- Adrese özel kural başa, genel kural sona yazılır; ufw'de ilk eşleşen geçerlidir.
- Veritabanı portu (`RISKY`) kaynak adres yazılmadan açılırsa ayrıca onay istenir.
- Çıkış kuralları sunucuyu ve PHP sitelerini kapsar, Docker uygulamalarını kapsamaz. DNS ve web çıkışı kapatılamaz.
- Docker'ın `0.0.0.0` ile açtığı port ufw'ye takılmaz; ekranda ayrıca uyarılır.

## 60 saniyede geri alma

Bir şeyi kapatan değişiklik (izin silme, düzenleme, engel ekleme) önce `/var/lib/cloudpanel-firewall/pending.json` dosyasına geri alma komutlarıyla yazılır, sonra `systemd-run` zamanlayıcısı kurulur, en son uygulanır. Panelden onay gelmezse `cloudpanel-firewall expire` geri alır. Panel çökse de çalışır; sunucu bu arada yeniden başlarsa `cloudpanel-blocks.timer` geri alır. Onay beklerken başka kural değiştirilemez. Yalnız port açmak onay istemez.

## Engeller

- `ip_blocks` tablosu (migration 087). Yükleme ve süresi dolanı silme `cloudpanel-blocks.timer` (5 dk) ile. nginx yalnız liste değişince yeniden yüklenir.
- Engellenemeyenler: kendi adresiniz, son 14 günde yönetici ya da SSH girişi yapılmış adresler, iç ağlar, sunucunun kendisi, Cloudflare, /16'dan geniş aralıklar. En çok 500 kayıt.

## Ülkeler ve hazır listeler

İkisi de kapalı gelir. Ayar `firewall_settings.countries` ve `.lists` (migration 091); uygulayan `cloudpanel-firewall block-sync` (panelden kaydedince ve 5 dakikada bir).

- **Ülke kuralı:** seçilenleri engelle ya da yalnız seçilenlere aç; "Siteler" (nginx) ve "Diğer portlar" (nft) ayrı seçilir. Kaydetmeden önce son 30 günün hangi ziyaretçilerini geri çevireceği yazılır.
- **Listeler:** Spamhaus DROP, CINS Army, blocklist.de, Tor çıkışları. Ülke ağları ipdeny.com'dan.
- **İndirme:** `/var/lib/cloudpanel-firewall/lists/`, 20 saatte bir; hata olursa eski kopya kullanılır ve bir saat sonra yeniden denenir. Çok geniş ve iç ağlar atılır. Durum `lists.json`.
- **Hiç takılmayanlar:** sunucu ve iç ağlar, Cloudflare, Googlebot ve Bingbot'un yayımladığı ağlar, güvenli adresler, son 14 günde panele ya da SSH'a girilen adresler; gelen e-posta (25) ve DNS (53); sunucunun kendi açtığı bağlantıların yanıtları; `/.well-known` (SSL doğrulama).
- **Panel** ve "Ülke kuralı bu sitede de geçerli" kutusu kaldırılan siteler `katman-open.conf` ile ülke kuralının dışında kalır; engeller ve listeler onlarda da geçerlidir.
- "Yalnız seçilenlere aç" kuralında ülkelerden birinin listesi inmemişse kural uygulanmaz, ekranda yazar. Yönetici o an bağlandığı ülkeyi engelleyemez.
- Kendi IP engeli ya da muafiyeti olan sitede liste dosyalarını `cloudpanel-web-rules` sunucu bloğuna da yazar; nginx'te içteki `allow/deny` dıştakini kapatır.
- Ölçüm (2026-12-25): 71 bin satır istek başına 0,03 ms ve yaklaşık 13 MB bellek; dört liste + iki ülkenin ilk indirmesi 6 sn, sonraki turlar 0,7 sn.

## Durum sekmesi

Harita, saatlik grafik ve sıralamalar çekirdek günlüğünün son 24 saatidir (en çok 8000 satır). Ülke sunucudaki GeoIP dosyasından gelir. Harita çizimi `static/views/world.js` (Natural Earth 1:110m, kamu malı).

## Otomatik koruma

`cloudpanel-guard.timer` dakikada bir çalışır: her sitenin `access.log` dosyasındaki yeni satırları okur, `firewall_rules.Engine`'e verir, bulduğunu `firewall_findings` tablosuna yazar (30 gün). İlk kurulumda her şey **İzle** modundadır.

| Dedektör | Ne zaman | Varsayılan |
|---|---|---|
| `honeypot` Tuzak adres | `/.env`, `/.git/config` gibi bir dosya istendi | tek istek |
| `scan404` Olmayan sayfa taraması | 60 sn'de farklı 404 | 5 |
| `sweep` Siteden siteye tarama | 10 sn'de geri çevrildiği farklı site | 3 |
| `flood` İstek yağmuru | 10 sn / 60 sn'de istek (dosya, 206, 304 hariç) | 100 / 400 |
| `login` Parola denemesi | 5 dk'da reddedilen giriş / giriş denemesi | 8 / 15 |
| `fakebot` Sahte arama motoru | Google, Bing, Yandex, Apple adı; DNS doğrulamıyor | tek istek |

- **Mod:** genel ayar + siteye özel (`firewall_sites`): Kapalı, İzle, Engelle. Sitede tek tek dedektör de kapatılabilir.
- **Ceza:** yakalandıkça 1, 2, 12, 24 saat; dört basamak da Otomatik koruma sekmesinden değişir (15 dakika – 30 gün, `rules.penalty.steps`, dakika). Ceza bittikten sonra 7 temiz gün geçerse baştan. Kalıcı ceza yoktur. Fail2ban (SSH, posta, SFTP, webmail) aynı artışı sabit uygular: `ops/fail2ban/`. IPv6'da `/64` cezalandırılır.
- **Engel** `ip_blocks` tablosuna `rule` dolu olarak yazılır ve bütün sunucuda geçerlidir. En çok 2000 otomatik kayıt; dolarsa yalnız izlenir. Elle engellenen adres otomatik kaydın yerine geçer.
- **Hiç cezalandırılmaz:** sunucu ve iç ağlar, Cloudflare, son 14 günde panele ya da SSH'a giriş yapılan adresler, güvenli liste (`firewall_allow`), DNS ile doğrulanmış arama motorları. DNS yanıt vermezse bot suçlanmaz.
- Engelleyen site "İzle"ye alınırsa ya da adres güvenli listeye girerse engel hemen kalkar.
- "Güvenli say" ve "Engeli kaldır" kaydı yanlış alarm sayar; sonraki cezayı büyütmez.
- Durum: `/var/lib/cloudpanel-guard/state.json` (okuma yeri, son istekler, DNS önbelleği). Silinirse günlüğün sonundan başlar. 10 dakika çalışmazsa Durum sekmesi uyarır.
- Panelin kendi günlüğü okunmaz; panel girişini Fail2ban korur.
- Eşikler 2026-12-25'te 8 günlük gerçek günlükle (247 bin istek) denendi: 134 adres.

## Dışarı çıkış

`cloudpanel-outbound.timer` dakikada bir çalışır. Saymayı çekirdek yapar: `inet katman_outbound` tablosu site hesaplarının ve konteynerlerin başlattığı her yeni bağlantıyı bütün kurallardan önce (`*_tried*`) ve sonra (`*_sent*`) not eder. Denenmiş ama gönderilmemiş olan geri çevrilmiştir. İş sayaçları okuyup sıfırlar ve `outbound_daily` tablosuna ekler (migration 092, 30 gün).

- **Kim:** PHP sitesi Linux hesabından, Node/Python/.NET sitesi ve Docker uygulaması konteyner etiketinden bulunur; öbür konteynerler kendi adıyla yazılır. Sunucunun kendi programları (apt, posta) sayılmaz.
- **Ne sayılır:** yeni bağlantı, gönderilen veri, geri çevrilen deneme. Gelen ziyaretçiye verilen yanıt sayılmaz. Sunucu içindeki izinli bağlantılar (MariaDB gibi) yazılmaz, geri çevrilenler yazılır.
- **Sınır:** bir sahip için dakikada 500, günde 1000 ayrı hedef; fazlası tek satırda ("Diğer adresler") toplanır.
- **Uyarılar** (`firewall_rules.outbound_findings`, son 5 dakika): `listed` açık olan hazır listelerdeki ya da engelli bir adres, `scan` web dışı bir portta 30 ayrı adres, `flood` tek adrese 2 GB ya da 20 bin bağlantı, `odd` madencilik/IRC portları, `mail` uzak 25, `inner` geri çevrilen iç servis denemesi. `/run/cloudpanel-metrics/outbound.json` üzerinden `outbound_suspicious` uyarısı ve e-postası olur; PHP sitelerinin `mail` ve `inner` denemelerini zaten `egress_blocked` bildirir.
- **Beklenen bir şey:** o hedef için bir daha uyarılmaz; geri alınabilir.
- **Hedefi kapat** (`outbound_closed`): bir site/uygulama ya da hepsi için. Açık bağlantıyı da keser. Yeniden başlayan konteynerin yeni adresi en geç bir dakikada kurala girer.
- Sitelerin iç/dış duvarı `katman_egress` ve `katman_apps` tablolarıdır; bu sekme onları değiştirmez.

## Kayıt

- Geri çevrilen bağlantılar çekirdek günlüğünden (`UFW BLOCK`, `KATMAN BLOCK`, `KATMAN LIST BLOCK`) okunur, son 24 saat. Günlük hız sınırlıdır; sayılar örnektir.
- "Bu adres neden giremiyor?": engel listesi, Fail2ban, ufw, sitelerin Web Kuralları, panel giriş kısıtı, WAF retleri, hazır listeler, ülke kuralı ve denenen kapalı portlar birlikte aranır. Adresin bugün sitelerde yaptığı son 15 istek de yazar.

## Kilitlenirse

- Port kuralı: `ufw status numbered`, `ufw allow 22/tcp`.
- Engel: `nft delete table inet katman_blocks`, sonra kaydı silin (`DELETE FROM ip_blocks WHERE …`), yoksa 5 dakikada geri gelir.
- Ülke kuralı ve listeler: `UPDATE firewall_settings SET countries='{}', lists='{}'`, sonra `cloudpanel-firewall block-sync`.
- Dışarı çıkış: `nft delete table inet katman_outbound` ve `systemctl stop cloudpanel-outbound.timer`.
- Otomatik koruma: `systemctl stop cloudpanel-guard.timer` ya da `UPDATE firewall_settings SET mode='observe'`.
