# Ödemeler (ödeme bildirimleri) ve otomatik askıya alma

Migration `055_billing.sql`, API `services/control-api/billing_api.py`, kurallar
`billing_core.py`, arayüz `static/views/billing.js` (+ `static/invoice.css`).

## Kararlar

- **Panel resmî fatura düzenlemez (karar 2026-12-17).** Paneldeki belgeler
  *ödeme bildirimi* / borç kaydıdır; resmî faturayı muhasebeci ayrıca keser.
  Arayüzde, e-postalarda, yazdırılabilir sayfada ve PDF'te "fatura" yerine
  "ödeme bildirimi" denir; yazdırma sayfası ve PDF üstte ve altta
  "Bu belge fatura yerine geçmez. · This document is not an invoice." yazar,
  başlık "ÖDEME BİLDİRİMİ". Vergi dairesi / VKN / adres alanı eklenmez. İç
  adlar (tablo/kolon `invoices`, API yolları `/billing/invoices…`, JSON
  anahtarları, `billing.*` olayları, rota `/#hosting/billing`) değişmedi; bu
  belgede "fatura" geçen teknik ifadeler bu iç modeli anlatır.
- **Çoklu para birimi, kur çevrimi yok.** Varsayılan TRY; USD/EUR (ve eklenen
  her kod) Ayarlar'dan açılır. Her plan için açık para birimlerinde ayrı aylık
  ve yıllık fiyat girilir (`billing_plan_prices`).
- **Vergi fiyatın üzerine eklenir** ve faturada ayrı satırdır: ara toplam,
  vergi satırı (`KDV %20`), genel toplam. Birden çok oran tanımlanır, biri
  varsayılandır; yurt dışı için %0 oranı hazır. Kesilmiş fatura oran adını ve
  değerini saklar.
- **Dönem:** aylık veya yıllık. Aylık dönem başlangıç gününe sabittir
  (31 Ocak → 28/29 Şubat → 31 Mart); yıllıkta 29 Şubat → 28 Şubat → artık yılda
  29 Şubat.
- **Para:** `numeric(14,2)` + Python `Decimal`, her adımda ROUND_HALF_UP iki
  hane; `vergi = round(ara_toplam × oran / 100)`.
- **Ödemeler elle kaydedilir** (havale/EFT, nakit, kart, diğer + referans +
  tarih + not). Kısmi ödeme olur; ödemeler toplamı genel toplama ulaşınca
  fatura ödenir. Kalan tutarı aşan kısım müşterinin bakiyesine aktarılır
  ("Bakiye ve iade", migration 069). `payments.method`,
  `provider`, `provider_ref` (tekil) iyzico/PayTR eklemek için ayrıldı.
- **Mevcut abonelikler etkilenmez:** `billing_enabled` varsayılan `false`.
  Fatura, uyarı ve askıya alma yalnız faturalaması açık aboneliklerde çalışır.

## Akış

Abonelikte faturalama açılırken **ilk vade tarihi** girilir: bu tarihe kadar
hizmet ödenmiş sayılır ve ilk dönem o gün başlar.

| Gün | Ne olur |
|---|---|
| dönem başı − `issue_days_before` (7) | dönem faturası kesilir, son ödeme = dönem başı |
| son ödeme + `warn_days` (3) | `warned_at`, `billing.invoice-warn` olayı, müşteri anasayfasında bant |
| son ödeme + `suspend_days` (7) | abonelik askıya alınır: `suspend_source='billing'`, neden `Ödenmemiş ödeme bildirimi: CB-…` |
| fatura tamamen ödenince | `paid_until` dönem sonuna uzar; başka gecikmiş fatura yoksa askı kalkar |

Günler Ayarlar'dan değişir. E-posta gönderilmez (mailer bilinçli olarak
kapalı); uyarı panelde görünür.

- Döngü: `CONTROL_BILLING_CHECK=thread` (varsayılan), 15 dakikada bir; testler
  `off`. Superadmin "Kontrolü şimdi çalıştır" = `POST /billing/run`.
- Her adım `serialize(db)` altında ve koşulunu SQL'de yeniden doğrular; iki kez
  (ya da aynı anda) çalışmak ikinci fatura kesmez. `invoices_one_renewal`
  tekil indeksi (abonelik, dönem başı) son güvencedir. İlk vade geçmişteyse
  kaçırılan dönemler tek çalıştırmada (en çok 12) kesilir, son ödemeleri bugün.
- Ara verilen süre sonradan istenmez: faturalama kapalıyken veya ödeme dışı bir
  askıda başlayıp biten dönemler atlanır (`billing.period-skip`). Ödenmediği için
  askıda olan abonelik her ay bildirim almaya devam eder.
- Tutarı sıfır olan bildirim hemen ödenmiş sayılır, askıya yol açmaz.
- İlk vade, bildirimi kesilmiş dönemin bitişinden önceye alınamaz (422).
- Bir abonelikte bildirim oluşturulamazsa diğerleri devam eder; sonuçta `failed`,
  günde en çok bir `billing.issue-failed` olayı ve yöneticiye `billing_issue_failed`
  uyarısı; ilk başarılı çalışmada kapanır.
- Numara: `<önek>-<yıl>-<000001>`, yıl başına sayaç (`billing_invoice_counters`),
  fatura ile aynı işlemde artar; önek yeniden kullanılırsa o önek ve yıldaki en
  yüksek numaradan devam eder. Taslağın numarası yoktur.
- `paid_until = greatest(ilk vade, ödenmiş son dönem faturasının bitişi)`;
  ödeme silinince yeniden hesaplanır.
- İptal edilen dönem faturası yeniden kesilmez (o dönem bağışlanmış sayılır);
  düzeltme için manuel fatura kesin. Ödemesi olan fatura iptal edilemez.

## Askı kaynağı

`subscriptions.suspend_source`: `manual` (yönetici), `traffic` (trafik kotası),
`billing`. Otomatik açma **yalnız `billing`** satırlarına dokunur. Elle ya da
trafik nedeniyle askıdaki abonelik ödeme gelse de askıda kalır. Yönetici
billing askısındaki aboneliği elle açarsa ve gecikmiş fatura duruyorsa, bir
sonraki döngü yeniden askıya alır; erteleme için faturanın son ödeme tarihini
değiştirin (Vade değiştir) veya faturalamayı kapatın (kapatmak billing askısını
kaldırır).

## Roller

- **Superadmin:** her şey (ayarlar, para birimi, vergi, plan fiyatı, fatura,
  ödeme, iptal, vade, ödeme silme).
- **Bayi:** kendi müşterilerinin bildirimleri ve abonelik ödeme kartı, salt
  okunur; süper yönetici bayinin ödeme takibini açtıysa ("Bayi ödeme
  takibi") kendi müşterilerine bildirim oluşturur, ödeme/iade/bakiye kaydeder.
  Rapor ve CSV: yalnız kendi müşterileri. Ayarlar, para birimi, vergi oranı,
  panel plan fiyatları ve döngü çalıştırma hiçbir durumda bayiye açık değildir.
- **Müşteri:** kendi faturaları (taslaklar hariç), yazdırma, anasayfada
  ödenmemiş/gecikmiş fatura bandı (tutar, son ödeme, IBAN bilgisi).

## API

| Yöntem | Yol | Rol |
|---|---|---|
| GET/PUT | `/billing/settings` | superadmin |
| GET, POST, PATCH | `/billing/currencies`, `/billing/currencies/{code}` | okuma herkes, yazma superadmin |
| GET, POST, PATCH, DELETE | `/billing/tax-rates`, `/billing/tax-rates/{id}` | okuma herkes, yazma superadmin |
| GET / PUT | `/billing/plan-prices?plan_key=`, `/billing/plan-prices/{plan}` | superadmin+bayi / superadmin |
| GET / PATCH | `/billing/subscriptions/{id}` | kapsamlı / superadmin |
| POST | `/billing/subscriptions/{id}/invoice` (sonraki dönemi şimdi kes) | superadmin |
| GET / POST | `/billing/invoices?status=unpaid\|overdue\|paid\|cancelled\|draft&customer=&subscription=&q=` | kapsamlı / superadmin |
| GET / PATCH | `/billing/invoices/{id}` (PATCH: `due_at`, `notes`) | kapsamlı / superadmin |
| POST | `/billing/invoices/{id}/issue`, `/cancel`, `/payments` | superadmin |
| DELETE | `/billing/invoices/{id}` (taslak), `/billing/payments/{id}` | superadmin |
| GET | `/billing/invoices/{id}/print` (yazdırılabilir HTML; Yazdır → PDF) | kapsamlı |
| GET | `/billing/invoices/{id}/pdf` (sunucuda üretilen PDF, `attachment; filename="<numara veya taslak-id>.pdf"`; fpdf2 veya DejaVu yazı tipi yoksa 503) | kapsamlı (print ile aynı) |
| GET | `/billing/summary` (bant) | herkes, kapsamlı |
| POST | `/billing/run` | superadmin |
| GET | `/billing/invoices?sort=issued_at\|due_at\|total\|status\|number&dir=asc\|desc` (beyaz liste; eşitlikte `created_at DESC, id`; bilinmeyen anahtar 422) | kapsamlı |
| GET / POST | `/billing/customers/{id}/credit` (bakiye + hareketler / `{currency, amount ±, note, payout}`) | okuma: superadmin, bayi (kendi müşterisi), müşteri (kendisi); yazma: faturalayan |
| POST | `/billing/payments/{id}/refunds` (`{amount, destination: balance\|customer, method, reference, note, refunded_at}`) | faturalayan |
| GET | `/billing/reports/collections?from=&to=&group=month\|year&currency=` | superadmin, bayi (kendi müşterileri) |
| GET | `/billing/reports/payments.csv?from=&to=`, `/billing/invoices.csv?status=&from=&to=` | superadmin, bayi (kendi müşterileri) |
| GET | `/billing/resellers` (bayi listesi + anahtar) | superadmin |
| GET / PUT | `/billing/resellers/{id}/settings` (`enabled` yalnız superadmin) | superadmin, bayinin kendisi |
| PUT | `/billing/resellers/{id}/prices/{plan}` (`{prices: [{currency, period, amount\|null}]}`) | superadmin, bayinin kendisi |

"Faturalayan": superadmin her bildirimde; bayi yalnız `seller_id` kendisi olan
bildirimlerde ve ödeme takibi açıkken. Diğer durumlarda 403 (görünmeyen kayıt 404).

Her değişiklik `subscription_events`'e `billing.*` olayı olarak yazılır.

## Arayüz

- Menü: Barındırma Hizmetleri → **Ödemeler** (`/#hosting/billing`):
  Ödeme bildirimleri (durum çipleri, para birimi bazında ödenmemiş/gecikmiş
  toplamlar), bildirim detayı (kalemler, ara toplam/vergi/toplam, ödemeler,
  Ödeme kaydet, Vade değiştir, İptal, Yazdır, PDF indir), Ayarlar
  (firma/IBAN, önek, günler, para birimleri, vergi oranları). Müşteride
  başlık "Ödemelerim". PDF indir müşteri ve bayide de görünür.
- Servis Planları → Düzenle: açık her para birimi için aylık/yıllık fiyat.
- Abonelik → **Ödemeler** sekmesi: ödeme takibi aç/kapat, para birimi, dönem,
  plan fiyatı veya özel fiyat, vergi, ilk vade, ödendiği tarih, sonraki
  bildirim, bildirimler, "Sonraki dönem bildirimini şimdi oluştur".
- Müşteri anasayfası: ödenmemiş ödeme bandı.

## PDF

`invoice_pdf.py` → `build_pdf(invoice_detail sözlüğü) -> bytes` (saf fonksiyon,
`tests/test_invoice_pdf.py`). fpdf2 (`requirements.in`) tembel içe aktarılır;
Türkçe karakterler için DejaVu TTF gömülür (`/usr/share/fonts/truetype/dejavu`,
Ubuntu paketi `fonts-dejavu-core`: `bootstrap-server.sh` paket listesinde,
`deploy-control-api.sh` yoksa kurar; başka dizin için
`CONTROL_PDF_FONT_DIR`). Biri eksikse uç 503 ve Türkçe açıklama döner;
Yazdır sayfası çalışmaya devam eder. İçerik yazdırma sayfasıyla aynıdır;
uyarı her sayfanın altında da yazar.

## Bakiye ve iade (migration 069, `billing_ledger.py`)

- **Bakiye** müşteri ve para birimi başına, ekleme-yalnız defter
  (`billing_credit_entries`): `amount` ±, `kind` = `overpayment`, `refund`,
  `applied`, `manual_adjust`, `proration_credit`; bildirim/ödeme/iade/abonelik
  bağlantısı, işlemi yapan, not. Bakiye = toplam; API bakiyeyi hiçbir zaman
  sıfırın altına indirmez.
- **Fazla ödeme:** ödeme satırı tam tutarla yazılır, fazlası
  `payments.credited` alanına ve bakiyeye (`overpayment`) gider. Bildirimin
  ödenen tutarı tek tanımdan gelir: SQL `billing_invoice_paid(id)` =
  Σ(ödeme − credited) − Σ(müşteriye iade). "Kalan" bildirim için aynı kalır.
- **Otomatik düşme:** bildirim kesinleştiğinde (dönem, manuel, taslaktan
  kesinleştirme, plan farkı) aynı para birimindeki bakiye `method='credit'`
  bir ödeme satırı + eksi `applied` hareketiyle düşülür ("Bakiyeden düşülen";
  detayda, yazdırma/PDF ödemeler tablosunda bu adla görünür). Tamamı
  karşılanırsa bildirim hemen ödenir; `paid_until` ve askı kaldırma normal tam
  ödemeyle aynı yoldan (`settle_if_paid`) çalışır, "yeni bildirim" e-postası
  ödenmiş bildirime gitmez. Bakiye yalnız *yeni* bildirime uygulanır, açıkta
  bekleyen eski bildirimlere değil.
- **Credit ödemesi** iade edilmez; silinirse tutar bakiyeye geri döner
  (`applied` +). Fazla ödemesi bakiyeden harcanmış ödeme ve iadesi olan ödeme
  silinemez (409).
- **İade** bir ödemeye karşı kaydedilir (`payment_refunds`); üst sınır
  `ödeme − credited − önceki iadeler` (fazla ödeme kısmı bakiyede durur, oradan
  "Bakiyeden iade" ile ödenir). İki seçenek:
  - *Bakiyeye aktar* (`destination=balance`): tutar bakiyeye (`refund` +)
    gider, bildirimin ödenen tutarı **değişmez** (bildirim ödenmiş kalır).
  - *Müşteriye iade edildi* (`destination=customer`): ödenen tutar düşer;
    toplamın altına inerse bildirim yeniden `unpaid` olur ve `paid_until`
    yeniden hesaplanır (döngü süre dolunca yeniden askıya alabilir).
- **Elle düzeltme:** +/− tutar, zorunlu not. "Müşteriye geri ödendi" işaretli
  düzeltme (`payout`) bakiyeden düşer, `kind='refund'` eksi hareket olarak
  yazılır ve tahsilat raporunda iade sayılır.
- Bakiye bayi/panel ayrımı yapmaz (müşteri başına): bayi ödeme takibi
  anahtarı değiştirilecekse önce bakiyeyi sıfırlayın.
- Arayüz: abonelik → Ödemeler sekmesinde "Müşteri bakiyesi" (para birimi
  başına + hareketler, yetkiliye "Bakiye düzelt"); bildirim detayında
  "Bakiyeden düşülen" satırı, "İadeler" bölümü ve "İade kaydet"; müşteri
  Ödemelerim sayfasında bakiyesini salt okunur görür.

## Plan değişikliği farkı (proration)

`PATCH /subscriptions/{id}` plan değiştirince aynı işlemde
`app.state.billing_plan_change` çağrılır (savepoint içinde; hata plan
değişikliğini bozmaz, yanıtta `proration.status='error'`). Yanıt alanı
`proration`: `invoiced` (`invoice_id`, `number`, `amount` vergisiz, `total`),
`credited` (`amount` vergi dahil), `pending` (alacak, bildirim ödenince), `skipped` (`reason`: `disabled`,
`override`, `no-price`, `no-period`, `zero`) ya da `error`.

- Hesap `billing_core.proration_amount`: dönemi bitmemiş, iptal edilmemiş her
  dönem bildirimi (ödenmiş **veya** ödenmemiş; eski fiyatla kesilmiş) için
  `(yeni − eski) × kalan gün / dönem günü`; kalan gün bugünden (ileri tarihli
  dönemde dönem başından) sayılır; toplam bir kez ROUND_HALF_UP kuruşa
  yuvarlanır. Eski fiyat, para birimi ve dönem **kesilmiş bildirimden** alınır
  (dönem içi değişiklikler `billing_plan_adjustments`, 077); yeni fiyat planın o
  para birimi ve dönemdeki fiyatıdır (bayi faturalıyorsa bayinin fiyatı).
- **Yükseltme:** fark için manuel tür bildirim, satır
  `Plan farkı (Eski → Yeni), gg.aa.yyyy – gg.aa.yyyy`, vergi aboneliğin
  oranıyla üstüne eklenir, son ödeme bugün, bakiye varsa düşülür.
- **Düşürme:** fark + vergisi `proration_credit` olarak, kaynağı olan bildirim
  ödendiğinde bakiyeye eklenir; bildirim yeniden ödenmemiş olursa geri alınır
  (alacak harcandıysa işlem 409).
- **Özel fiyatlı abonelik:** otomatik hesap yok; yanıt `reason='override'` ve
  açıklama döner (arayüz bildirim olarak gösterir). Faturalama kapalıysa,
  fiyat eksikse veya kesilmiş dönem yoksa hiçbir şey yapılmaz. Dönem ya da
  fiyat değişikliği kapsam dışıdır.

## Tahsilat raporu ve CSV

- `GET /billing/reports/collections`: dönem (`month` → `YYYY-MM`, `year` →
  `YYYY`, `CONTROL_BILLING_TZ` saat diliminde) ve para birimi başına:
  `issued` (aralıkta düzenlenen, iptal hariç bildirim toplamı), `count`,
  `received` (credit hariç ödemeler, ödeme tarihine göre), `refunded`
  (müşteriye iadeler + bakiyeden iade), `collected = received − refunded`,
  `outstanding` (o dönemde düzenlenip hâlâ açık kalan), `overdue_count`;
  ayrıca para birimi başına `totals`. Varsayılan aralık: yıl başı → bugün;
  en çok 10 yıl.
- `payments.csv`: Tarih;Tür;Bildirim no;Müşteri;Hizmet;Yöntem;Referans;Tutar;
  Tahsilat etkisi;Para birimi;Not — ödemeler, bakiyeden düşülenler, iadeler
  ve bakiyeden iadeler; "Tahsilat etkisi" sütununun toplamı rapordaki
  `collected` ile aynıdır. `invoices.csv`: kesilmiş bildirimler (taslak yok),
  `status=unpaid|overdue|paid|cancelled`.
- Biçim: UTF-8 + BOM, `;` ayraç, **ondalık virgül, binlik ayraç yok**
  (`1234,56`), tarih `gg.aa.yyyy` — Türkçe Excel çift tıkla doğru açar. `=`,
  `+`, `-`, `@` ile başlayan metin hücrelerinin başına `'` eklenir (formül
  enjeksiyonu). En çok 50.000 satır.
- Arayüz: Ödemeler → **Rapor** sekmesi (superadmin ve bayi): tarih aralığı,
  gruplama, para birimi, tablo, "Ödemeler CSV indir" / "Bildirimler CSV
  indir" (oturum çerezli fetch + blob).

## Bayi ödeme takibi

- Bayi başına anahtar (`billing_reseller_settings.enabled`, varsayılan kapalı
  = önceki davranış, panel faturalar). Yalnız superadmin değiştirir
  (Ödemeler → Ayarlar → "Bayi ödeme takibi" → Düzenle). Açmak için önek şart;
  önek panelin önekinden ve diğer bayilerden farklı olmalı (panel önekini bir
  bayinin önekine çevirmek de 409).
- Bayi kendi satıcı bilgilerini (firma, adres, vergi, IBAN/ödeme bilgisi, alt
  not), önekini, isteğe bağlı uyarı/askı günlerini (boş = panelin değeri) ve
  satabildiği planlar için fiyatlarını (`billing_reseller_prices`, panel
  fiyatına geri düşme yok) Ödemeler → Ayarlar'da girer. Para birimi ve vergi
  oranını panelin etkin listesinden seçer.
- Anahtar açıkken o bayinin müşterilerinin bildirimleri (dönem, manuel, plan
  farkı) `seller_id` = bayi, bayinin satıcı anlık görüntüsü, öneki ve
  **bayi + yıl başına ayrı sıra** (`billing_reseller_counters`) ile kesilir;
  uyarı/askı günleri bildirimin satıcısına göre uygulanır. Müşteri bandı ve
  e-postalar bayinin ödeme bilgisini gösterir; e-postada "Gönderen: <bayi
  firması>" satırı vardır (SMTP göndereni panelindir).
- Anahtar kapatılınca yeni bildirimleri panel keser; bayinin önceki
  bildirimleri `seller_id` ile kalır ve onları yalnız superadmin yönetir.

## Uzun askı uyarısı

`billing_settings.long_suspension_days` (varsayılan 30, 0 = kapalı). Döngü,
`suspend_source='billing'` ile en az N gündür askıdaki her abonelik için
`alerts` tablosuna `billing_long_suspension` kurallı tek bir uyarı açar
(parmak izi abonelik başına; her çalışmada gün sayısı güncellenir):
"Ödenmediği için N gündür askıda: <alan adı> — silinmeye aday". Askı bitince,
abonelik silinince ya da ayar 0 olunca uyarı çözülür. **Hiçbir şey otomatik
silinmez.** `alerts` tablosunda kullanıcı kapsamı olmadığından uyarı yalnız
yöneticiler içindir (bayiye bildirilmez). Metrik motoru bu kuralı
(`disk_quota` gibi) sahiplenmez (`ops/cloudpanel-metrics.py` LOAD_OPEN_SQL).

## Sınırlar / sonra

- Ödeme altyapısı (iyzico/PayTR) yok; model hazır.
- E-fatura/e-arşiv entegrasyonu yok ve planlanmıyor: panel belgeleri ödeme bildirimidir, resmî fatura muhasebeden gelir.
- Proration yalnız plan değişikliğinde; dönem/fiyat/para birimi değişikliği
  bir sonraki dönemden geçer.
