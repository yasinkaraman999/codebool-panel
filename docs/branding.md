# White-label markalama

Panelin global markası ve bayi bazlı marka geçersiz kılmaları. Uygulama
`services/control-api/branding_api.py`, şema `migrations/027_branding.sql`,
arayüz `static/views/brand.js` içindedir.

## Kapsamlar

| Kapsam | Satır | Kim düzenler | Kime uygulanır |
| --- | --- | --- | --- |
| `global` | `branding` (`reseller_id IS NULL`) | yalnızca sistem yöneticisi | oturumu olmayan giriş ekranı, süper yönetici ve markası olmayan bayiler |
| `reseller` | `branding` (`reseller_id = users.id`) | o bayi veya sistem yöneticisi | bayinin kendisi ve `reseller_id` o bayi olan müşteriler |

Çözümleme sunucuda yapılır: istemci kapsam seçemez. Sıra — bayinin satırı,
yoksa global satır, o da yoksa kod içindeki varsayılanlar (`branding` tablosu
`POST …/reset` ile silinebilir). `GET /branding` oturum çerezini görürse
kullanıcının markasını, görmüyorsa global markayı döner; giriş ekranı bu yüzden
her zaman globaldir. Ayrı bir `?r=` slug yoktur (enumerate edilebilir kiracı
listesi sızdırmamak için).

Uçlar:

* `GET /branding` — herkese açık; yalnızca ad, renkler, logo/favicon URL,
  giriş metinleri, alt bilgi ve destek e-postası. Yol, sha256, aktör ve asset
  kimlikleri dönmez.
* `GET /admin/branding` — süper yönetici; global marka, bayi listesi, son 200
  görsel ve sınırlar.
* `GET /resellers/{id}/branding` — süper yönetici veya o bayi.
* `PUT /admin/branding` — süper yönetici.
* `PUT /resellers/{id}/branding` — o bayi veya süper yönetici.
* `POST /admin/branding/reset`, `POST /resellers/{id}/branding/reset` —
  satırı siler (varsayılana dönüş).
* `POST /admin/branding/assets` (multipart `file`, isteğe bağlı `reseller_id`)
  ve `DELETE /admin/branding/assets/{id}`.
* `GET /ui/brand/{id}` — herkese açık görsel.

Yazma uçlarının tümü tarayıcı çerez oturumunda çift gönderimli CSRF başlığı
(`X-CSRF-Token`) ister; bearer/API çağrıları çerez taşımadığı için bu kontrol
atlanır ve kimlik doğrulaması yine zorunludur. Her yazma `branding_events`
tablosuna aktör, kapsam ve değişen alan adlarıyla yazılır (değer kopyalanmaz).

## Görsel kuralları

* Kabul edilen türler: **PNG, JPEG, WebP**. En fazla **512 KiB**, kenar başına
  **4096 piksel**.
* Tür, hem bildirilen `Content-Type` hem de sihirli baytlar ile doğrulanır ve
  ikisi birebir eşleşmelidir. **SVG kabul edilmez** — ne `image/svg+xml` olarak
  ne de PNG taklidi olarak. SVG sanitize edilmez; politika "fail closed".
* Pillow çalışma zamanı bağımlılığı değildir, bu yüzden dosya yeniden
  kodlanmaz: baytlar olduğu gibi saklanır. Güvenlik, pasif raster tür
  listesine ve `nosniff` başlığına dayanır.
* Dosyalar veritabanında değil, `CONTROL_BRAND_ROOT` altında
  (varsayılan `/var/lib/cloudpanel-control/brand`, dizin 0700, dosya 0600)
  `sha256.<uzantı>` adıyla tutulur. Aynı kapsamda aynı bayt ikinci kez
  yüklenirse yeni satır açılmaz; mevcut satır döner.
* Yükleme adı `basename` ile tek segmente indirilir, `..` ve ayırıcılar
  atılır; yol bileşeni asla istekten alınmaz.
* Silme referans kontrollüdür: markada `logo_asset_id`/`favicon_asset_id`
  olarak kullanılan görsel `409` döner. Dosya, aynı `sha256`'yı kullanan başka
  satır yoksa diskten silinir.
* Markaya bir saat içinde bağlanmayan kapsam görselleri temizlenir.

## Güvenlik

* Metin alanları veridir: `<`, `>` ve kontrol karakterleri reddedilir, uzunluk
  sınırlanır; **kullanıcı CSS/HTML enjeksiyonu yoktur**. `custom_css` alanı
  bilinçli olarak yoktur. İstemci değerleri tekrar `esc()` ile kaçırır ve logo
  URL'sini yalnızca `/ui/brand/<uuid>` biçiminde kabul eder.
* Renkler `#rrggbb` ile sınırlıdır ve beyaz metne karşı **en az 3:1** WCAG
  kontrastı aranır (düğme arka planı beyaz yazı taşır).
* `GET /ui/brand/{id}` yalnızca UUID biçimini kabul eder, dosya yolunu
  `resolve()` sonrası kök dizinle karşılaştırır, `public, max-age=31536000,
  immutable` ve `X-Content-Type-Options: nosniff` gönderir; `ETag` ile 304
  desteklenir. Panelin diğer yanıtları `no-store` kalır.
* E-posta şablonları global marka adını ve destek adresini kullanır; çözücü
  yoksa veya hata verirse eski sabit metin ("Katman Kontrol Paneli") geçerlidir.
  Bayi bazlı e-posta markalaması yoktur (sunucu geneli tek SMTP kimliği).

## Sıfırlama

* Global: `POST /admin/branding/reset` → `branding` global satırı silinir;
  `GET /branding` varsayılanları döner (`source: "default"`).
* Bayi: `POST /resellers/{id}/branding/reset` → bayi satırı silinir; o bayi ve
  müşterileri global markaya döner.
* Görseller reset ile silinmez; kullanılmadıkları için bir saatlik ek süreden
  sonra temizlenir veya `DELETE /admin/branding/assets/{id}` ile kaldırılır.
* Arayüzde "Varsayılana dön" düğmesi bu uçları çağırır ve ardından
  `brandLoad(true)` ile kabuğu tazeler.

## Kurulum

`branding_api.py` `app.py` içinde diğer `install_*` çağrılarının yanında
devrededir:

```python
from branding_api import install_branding
# create_app() içinde, install_git_deploy(...) çağrısından sonra:
install_branding(app, connect, authenticate, superadmin)
```

`install_branding`, `mail_templates.set_brand_resolver` üzerinden e-posta marka
çözücüsünü de kaydeder; ayrı bir mailer değişikliği gerekmez. Görsel kök dizini
`/var/lib/cloudpanel-control/brand` yoksa ilk kurulumda 0700 olarak
oluşturulur; servis kullanıcısı `controlapi` bu dizine yazabilmelidir.

Dağıtım: `ops/deploy-control-api.sh` manifestine `branding_api.py` ve
`static/views/brand.js` satırları eklendi. `027_branding.sql` mevcut
`migrations/*.sql` kopyalama adımıyla taşınır ve `admin.py migrate` ile
uygulanır. Tablo GRANT'ları migration içinde `controlapi` rolü varsa verilir
(throwaway test veritabanında rol yoksa atlanır).

Kurulum sonrası doğrulama:

```sh
curl -fsS http://127.0.0.1:18080/branding | jq .brand
curl -fsS http://127.0.0.1:18080/admin/branding -H "Authorization: Bearer $TOKEN" | jq .global
```
