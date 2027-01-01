# Servis planları: ne atar, sistemde neyi belirler

Tek başvuru belgesi. Son doğrulama: 2026-11-27, kod (`main` @ `9c5254c` sonrası) + cp1 canlı verisi. #1-#3 düzeltmeleri (migrasyon 049) ve #4 sert disk kotası (migrasyon 050, §8) kodda; cp1'e dağıtımla uygulanır, kota ayrıca sunucuda etkinleştirilir.
Değerler değişirse önce bu belgeyi güncelle.

## 1. Kısaca

Abonelik açarken seçilen plan iki şeyi belirler:

1. **Kotalar**: aboneliğe ne kadar şey açılabilir (site, alan adı, posta kutusu, disk...). Panel yeni bir şey
   eklenirken bakar; sınır doluysa reddeder, çalışan hiçbir şey kapanmaz. Tek istisna disk: sunucuda etkinse çekirdek sert sınırı da koyar (§8).
2. **Çalışma profili**: aboneliğin her sitesi ne kadar güçlü çalışır (RAM/CPU tavanı, PHP işçi sayısı...).
   Her site kendi systemd biriminde çalışır; tavanı aşan site yalnız kendini etkiler.

Ek olarak barındırma türlerine izin verir (Standart / Yalnızca mail / Yalnızca DNS) ve sunucu kapasite
sayacına site başına bir rezerv düşer (§4).

## 2. Planlar (cp1, `service_plans` tablosu)

| | **Micro** (varsayılan) | **Small** | Legacy demo |
|---|---|---|---|
| Site (`max_sites`) | 1 | 4 | 10 |
| Alan adı toplam (`max_domains`) | 15 | 25 | 10 |
| Addon (`max_addon`) | 0 | 4 | 0 |
| Alt alan (`max_subdomains`) | 0 | 6 | 0 |
| Takma ad (`max_aliases`) | 5 | 10 | 0 |
| Disk (`max_disk_mb`) | 512 MB | 2 GB | 0 |
| Posta kutusu (`max_mailboxes`) | 10 | 50 | 0 |
| Veritabanı (`max_databases`) | 3 | 10 | 0 |
| Barındırma türleri | hepsi | hepsi | yalnız Standart |

Micro tek sitelidir: addon ve alt alan ayrı site açtığı için hakları 0, yalnız takma ad eklenebilir (kullanıcı kararı, migrasyon 049 mevcut kurulumlarda da uygular).
Legacy demo eski demo verisinden kalma; yalnız süper yönetici görür, yeni abonelikte seçilmez.
Canlı abonelikler (acmehost.example, example.org) **Small**.

Opsiyonel limitler: `max_db_mb` (veritabanı toplamı) ve `max_mail_mb` (posta toplamı), ayrıntı §9; `max_traffic_gb` (aylık HTTP + posta trafiği). Mevcut planlarda yok = sınırsız. Tanımlanırsa
aşımda uyarı; abonelik `traffic_policy='suspend'` ise askıya alınır. Saatlik giden posta sınırı
(`subscriptions.mail_per_hour`) plana değil aboneliğe aittir; boşsa sunucu varsayılanı.

## 3. Çalışma profili (site başına)

| | Micro | Small | Nerede uygulanır |
|---|---|---|---|
| RAM tavanı | 512 MB | 1 GB | site slice `MemoryMax` |
| CPU tavanı | 0,25 çekirdek (%25) | 0,5 çekirdek (%50) | `CPUQuota` |
| Süreç sayısı | 32 | 64 | `TasksMax` |
| PHP işçisi (aynı anda istek) | 4 | 8 | `pm.max_children`, `pm = ondemand` |
| PHP `memory_limit` | 256 MB | 512 MB | havuz |
| Yükleme / POST | 8 / 10 MB | 16 / 20 MB | havuz |
| İstek süresi | 60 sn (65 sn'de kesilir) | aynı | havuz |
| Node/Python/.NET konteyneri | 128 MB / 0,25 çekirdek | 256 MB / 0,5 çekirdek | konteyner cgroup |
| Kapasite sayacı rezervi | 128 MB / 250 m | 256 MB / 500 m | `sites.ram_mb/cpu_millis` |

Tablo Micro/Small **şablonlarıdır** (kaynak: `php_hardening_core.PROFILES`, `provisioning.PROFILES`).
Yeni abonelik her zaman **PHP 8.3** açar.

**Plan başına elle düzenlenen profil (2026-12-16, migrasyon 065).** Her plan kendi değerlerini taşır:
`service_plans.profile_values` (jsonb). Servis Planları → plan ekle/düzenle → **Kaynak profili**: şablon
seçici (Micro / Small / Özel) ve 12 alan. Micro/Small seçmek alanları doldurur, bir alanı değiştirmek “Özel”
yapar. `service_plans.profile` şablon adı olarak kalır (`micro`|`small`; özel değerlerde son şablon); API
`PlanIn/PlanPatch.profile_values`, yalnız `profile` gönderilirse o şablonun değerleri yazılır.

| Anahtar | Ne | Sınır | Nereye gider |
|---|---|---|---|
| `ram_mb` | RAM tavanı | 128–4096 | slice `MemoryMax` (`site_php_settings.memory_max_mb`) |
| `cpu_percent` | CPU tavanı (100 = 1 çekirdek) | 5–100 | `CPUQuota` (`cpu_millis` = ×10) |
| `tasks_max` | süreç sayısı | 4–512, ≥ PHP işçisi + 2 | `TasksMax` |
| `php_max_children` | PHP işçisi | 1–32 | `pm.max_children` |
| `php_memory_limit_mb` | PHP `memory_limit` | 64–2048, ≤ `ram_mb` | havuz |
| `upload_max_mb` / `post_max_mb` | yükleme / POST | 1–512 / 1–1024, POST ≥ yükleme | havuz |
| `request_timeout_s` | istek süresi | 5–600 | `max_execution_time`; `request_terminate_timeout` = +5 sn (60 → 65) |
| `container_ram_mb` / `container_cpu_millis` | Node/Python/.NET konteyneri | 64–4096 / 100–4000 | `sites.container_ram_mb/cpu_millis` → `docker --memory/--cpus` |
| `reserve_ram_mb` / `reserve_cpu_millis` | kapasite sayacı rezervi | 16–4096 / 10–4000, ≤ ilgili tavan | `sites.ram_mb/cpu_millis` |

Sınırlar alttaki sert zarfla aynıdır (migrasyon 014 CHECK'leri, PHP sertleştirme `BOUNDS`); ayrıca RAM tavanları sunucu belleğini, uygulama CPU'su çekirdek sayısını aşamaz. Hata
mesajları Türkçe (`provisioning.validate_profile_values`). Değerler tavandır, rezerv değildir (§4); yalnız
`reserve_*` kapasite sayacına düşer.

Migrasyon 065 mevcut planlara eski profilin değerlerini **birebir** yazdı (micro→Micro, small→Small,
legacy→Micro), aboneliklere planlarının değerlerini kopyaladı; site konteyner sütunları boş kalır (boş = eski
profil varsayılanı). Dağıtım hiçbir etkin sınırı değiştirmez.

**Değerler siteye nasıl ulaşır.** Kod yolu `provisioning.subscription_profile(db, abonelik)`: önce aboneliğin
kopyası (`subscriptions.profile_values`), yoksa planın değerleri, aboneliği olmayan site için şablon.
Bunu kullananlar: site kabulü (`app.admit_site`: rezerv, `site_php_settings`, konteyner sütunları),
`ensure_host_capacity`, `capacity_preview`, WordPress staging, `GET /service-plans` `runtime` önizlemesi ve
`GET /sites/{id}/php` “varsayılanlar”. Kök yardımcılar (`site_helper`, `release_helper`,
`local_network_helper`) konteyner belleğini/CPU'sunu site satırından okur.

**Profil planın kendi alanıdır:** `service_plans.profile` (`micro` | `small`), Servis Planları ekranında
“Kaynak profili” bölümünün şablon seçicisi (API: `PlanIn/PlanPatch.profile`, boşsa yeni planda `micro`; 2026-12-16'dan beri değerler ayrıca `profile_values`, aşağıda). `plan_profile(db, plan_key)`
bu alanı okur; yalnız alan boş/bilinmiyorsa eski kurala düşer (anahtar `small` ise small, aksi micro). Migrasyon 049
mevcut planlara eski davranışı birebir yazdı (micro→micro, small→small, legacy→micro).

## 4. Tavan mı rezerv mi? → Havuz

- Profil değerleri **tavandır**, kimseye önceden bellek/CPU ayrılmaz.
- PHP havuzları `ondemand`: işçi istek gelince açılır, 10 sn boşta kalınca kapanır. Boştaki site ≈ 0 RAM.
  Örnek (cp1, 2026-11-26): acmehost'ün 4 sitesi toplam ~29 MB.
- Tüm siteler sunucunun fiziksel RAM'ini ve CPU'sunu paylaşır; tavan tek sitenin hepsini yemesini engeller.
- **Kapasite sayacı** gerçek ayırma değildir, yalnız yeni site kabulü içindir: tüm sitelerin rezervleri toplamı
  RAM × 4 ve CPU × 4'ü (`provisioning.ADMISSION_OVERCOMMIT = 4`) geçerse yeni site reddedilir.
  cp1: 1966 MB × 4 ≈ 7,7 GB → toplam ~61 Micro ya da ~30 Small. Ayar: `CONTROL_ADMISSION_RAM_MB`,
  `CONTROL_ADMISSION_CPU_MILLIS` (API ortamı).
- 100 site örneği: 100 Micro = 12,8 GB sayaç → cp1'de ~60. siteden sonra panel reddeder. Çoğu site az
  harcıyorsa oran artırılabilir.
- **Risk:** tavan alt sınır garanti etmez. Çok site aynı anda yoğunlaşırsa RAM dolar → takas → yavaşlama;
  en kötü durumda çekirdek en büyük süreci sonlandırır. Oranı artırmadan önce Sağlık & İzleme →
  Kaynak kullanımı'ndan gerçek tepe kullanıma bakılır (`docs/monitoring.md`).

## 5. Plan sisteme nasıl iner

1. **Plan = şablon** (`service_plans`). Yalnız süper yönetici ekler/düzenler.
2. **Abonelik oluşunca limitlerin kopyasını alır** (`subscriptions.limits`). Plan sonradan değişirse mevcut
   abonelik eski değerde kalır; yeni değer abonelik sayfasındaki **[Planı eşitle]** ile aktarılır
   (`POST /subscriptions/{id}/sync-plan`).
   **Kaynak profili de aynı modelle kopyalanır (2026-12-16):** `subscriptions.profile_values`. Plan düzenlemesi
   siteleri değiştirmez; **Planı eşitle** (önizlemede `profile.diff`, ekranda “Site kaynağı · …” satırları) ve
   plan değişikliği (`PATCH /subscriptions/{id}` `plan_key`) yeni değerleri mevcut sitelere uygular
   (`subscription_api.apply_profile_to_sites`):
   - rezerv: `sites.ram_mb/cpu_millis`;
   - PHP: `site_php_settings` yazılır, sonra `cloudpanel-php-hardening apply` havuzu ve slice'ı satırdan yeniden
     üretir. Profilden gelen satır yeni değerleri alır; elle ayarlanmış satırda (`overridden_by`) tavanın altındaki
     değerler korunur, tavanı aşanlar tavana düşürülür. Yardımcı başarısız olursa satır eski haline döner;
   - Node/Python/.NET: `sites.container_*` yazılır; `cloudpanel-node` tavan olarak kullanır.
   Yalnız hazır siteler sunucuda değişir; sonuç yanıtın `profile.sites` / `profile.failed` alanlarında ve
   `subscription.profile-apply` denetim kaydında. Fark yoksa hiçbir yardımcı çağrılmaz.
3. Üç yoldan uygulanır:
   - **Panel kapıları**: alan adı/site/posta kutusu ekleme anında `domain_kind_checks`, `_violations`.
   - **systemd + PHP-FPM**: site kurulurken `site_php_settings` aboneliğin kaynak profiliyle yazılır, slice ve havuz buna göre.
   - **Barındırma**: Standart → PHP 8.3 sitesi (+ posta/DNS seçimine göre); Yalnızca mail → site yok, rezerv yok;
     Yalnızca DNS → yalnız PowerDNS bölgesi.

**Alan adı sayımı:** `max_domains` = birincil + addon + alt alan + takma ad toplamı (plan doğrulaması
`addon + alt + takma + 1 ≤ max_domains` ister). Addon ve alt alan **ayrı site açar**, `max_sites`'tan da düşer.
Takma ad mevcut siteye yönlenir, site açmaz.

## 6. Tutarsızlıklar (1-4 kodda düzeltildi)

| # | Sorun | Durum | Kod |
|---|---|---|---|
| 1 | Micro'da addon/alt alan hakkı vardı ama `max_sites=1` | **Düzeltildi:** Micro addon=0, alt alan=0 (takma ad açık). Migrasyon 049 plan satırını ve henüz addon/alt alan kullanmayan Micro abonelik kopyalarını günceller, tekrar çalışması zararsız; kullanımda olanlar [Planı eşitle] ile | `049_plan_profile_micro_single_site.sql` |
| 2 | Panelden DB oluştururken plan `max_databases` uygulanmıyordu | **Düzeltildi:** panel ve kurulumlar aynı yardımcıyı kullanır; sınır **abonelik toplamı** (tüm sitelerin DB'leri), 0 = hak yok. Planı/aboneliği olmayan site eski site başına 3 sınırına düşer | `subscription_api.database_quota_error`, `db_api.quota_state`, `catalog_api` |
| 3 | Profil plan anahtarına bağlıydı | **Düzeltildi:** `service_plans.profile` alanı, plan ekranından seçilir | `plan_profile()`, migrasyon 049 |
| 4 | Disk sınırı sert kota değildi | **Düzeltildi; cp1'de etkin (2026-11-27):** abonelik başına bir ext4 proje kotası, havuz mantığı. Sert sınır = `max_disk_mb` × 1,05 (%5 pay), uyarı ve yüzde plan değerine göre, 0 = sınırsız. Veritabanı ve posta sayılmaz. Ayrıntı §8 | `quota.py`, migrasyon `050_subscription_disk_quota.sql`, `subscription_api._usage`, `files_api`, `ops/cloudpanel-files-helper` |

Kalan iş yok. Veritabanı boyutu ve posta toplamı için ayrı sınırlar 2026-12-16'da eklendi (§9).

## 7. Panelde nerede görünür

- **Abonelik sihirbazı** (2026-11-27): plan seçilince altında canlı kart: kotalar, site başına tavanlar,
  “tavan ≠ rezerv” notu, “bu plandan yaklaşık N site daha açılabilir”; 3. adımda aynı özet.
  Veri `GET /service-plans` → her plan için `runtime`, listede `capacity`. UI `uiSubPlanPreview` (`static/app.js`).
- **Servis Planları** sayfası: plan ekle/düzenle (süper yönetici).
- **Abonelik → Hesap** sekmesi: plan, izinli türler; **Planı eşitle**.
- **Abonelik → Genel / İstatistikler**: disk havuzu çubuğu (kullanılan / plan MB, yüzde, “Sert kota etkin/kapalı”), süper yönetici için **Kotaları yeniden uygula**.
- **Sağlık & İzleme → Kaynak kullanımı**: gerçek RAM/CPU (abonelik ve site başına).

## 8. Sert disk kotası (ext4 proje kotası)

**Ne yapar.** Her abonelik bir proje kimliği alır (`subscriptions.quota_project`, 10000'den başlayan sıra,
tekrar kullanılmaz; yeni aboneliğe sütun varsayılanı verir, eski satırları migrasyon 050 doldurur). Aboneliğin
bütün site kökleri (`/home/ks<18hex>`) ve konteyner/sürüm ağaçları (`/opt/cloudpanel-sites/<id>`,
`/opt/cloudpanel-releases/<id>`) bu kimlikle işaretlenir; yeni dosyalar kimliği otomatik devralır. Plan diski
(`max_disk_mb`) böylece aboneliğin **tek havuzu** olur.

| | Değer |
|---|---|
| Çekirdek sert sınırı | `max_disk_mb × 1,05` (yukarı yuvarlanır; Micro 538 MB, Small 2151 MB). `max_disk_mb = 0` → sınır yok, ağaçlar yine işaretlenir (sayım için) |
| Yüzde, uyarı, abonelik çubuğu | `max_disk_mb`'nin kendisine göre (%100 = plan değeri) |
| Sayılmayanlar | Veritabanı (MariaDB dosyaları), posta (Dovecot kendi kutu kotasını uygular), konteyner imajları. Disk havuzu yalnız site dosyası, günlük, yedek ve sürüm ağaçlarıdır |
| inode sınırı | `max(200000, max_disk_mb × 500)`; inode tükenmesine karşı geniş tutulmuş koruma |
| Aşımda | Site kullanıcısı ve PHP-FPM yazarken `EDQUOT` alır. **Root yazmaları sınırı aşabilir** (deploy, geri yükleme, WordPress kurulumu): sayılır ama başarısız olmaz; bu yüzden panel kendi yazmalarını önceden denetler |
| Panel dosya yöneticisi | Site başına 512/2048 sayısı kalktı; abonelik havuzunu gösterir (kullanılan / plan MB) ve yazmayı havuz plan değerine ulaşınca reddeder (HTTP 507, “Disk kotası doldu…”). Havuzu okunamayan veya aboneliği olmayan site eski sayıya düşer |
| Geri yükleme | Kök (root) çalıştığı için sınır uygulanmaz; yardımcı önce havuzun çekirdek sınırını aşıp aşmayacağına bakar, aşacaksa `insufficient_space` ile reddeder. Hazırlama alanından (proje kimliği yok) site ağacına `rename` `EXDEV` verir, kod kopyalayıp `fsync` ile yerine koyar |
| Uyarılar | %80 / %90 / %100: `alerts` tablosunda `rule='disk_quota'`, parmak izi aboneliğe özgü (tek açık satır; seviye artınca onaylanmış satır yeniden açılır, 80'in altına inince kapanır). E-posta kapalı, yalnız panel |

**Yaşam döngüsü.** Site hazır olunca (`flush_finished`), sürüm kurulunca (`release_api.flush`) ve WordPress
staging hazır olunca ilgili aboneliğin ağaçları işaretlenir ve limit yazılır. Plan değişikliği,
`limits_override` ve **Planı eşitle** yalnız limiti günceller. Abonelik silinince limit kaldırılır
(`quota.clear_subscription`). Aboneliği olmayan site işaretlenmez.

**Kota kapalıysa.** `cloudpanel-quota status` `active=false` verirse (özellik sunucuda yok, yardımcı yok,
`CONTROL_QUOTA=off`) hiçbir şey bozulmaz: kullanım eski site ölçüm toplamından gelir (`usage.disk_source =
measured`), abonelik ekranı “Sert kota kapalı” der, kapılar (`_violations`, `capacity_preview`) yine UX
kapısıdır. Yardımcı hata verirse site kurulumu başarısız olmaz; hata `subscriptions.quota_error`'a ve
`subscription_events`'e (`quota.apply-failed`) yazılır, 5 dakikalık döngü ve elle “Kotaları yeniden uygula”
yeniden dener.

**Uç noktalar (süper yönetici).** `GET /admin/quota/status` (özellik açık mı, kaç abonelik uygulandı/hatalı),
`POST /admin/quota/reconcile` (tüm abonelikler için işaretle + limit + kullanım ölçümü + uyarı değerlendirme;
abonelik ekranı İstatistikler sekmesindeki **Kotaları yeniden uygula** düğmesi). Abonelik ayrıntısı
`disk_pool` alanını döndürür (kullanım, plan, sert sınır, yüzde, kaynak).

**Kullanım kaynağı.** Kota açıkken `usage.disk_bytes` çekirdek proje sayacıdır (tam site ağaçları, 20 sn önbellek);
kapalıyken eski toplam. Kullanım toplamı veritabanı ve posta içermez; abonelik İstatistikler sekmesindeki
“Servislere göre kullanım” dökümü bunları bilgi olarak göstermeye devam eder.

Görsel açıklama sayfası (özel): https://claude.ai/artifact/JsR7sAHRY5zmn7oyjfue2E

## 9. Veritabanı ve posta boyut sınırları (2026-12-16)

Kullanıcı kararı: disk havuzu (§8) yalnız dosyadır; veritabanı ve posta aboneliğe ayrı iki havuzla sınırlanır.

| | `max_db_mb` — Veritabanı toplamı | `max_mail_mb` — Posta toplamı |
|---|---|---|
| Ne sayılır | Aboneliğin sitelerine kayıtlı (`site_databases`, silinmemiş) tüm MariaDB veritabanlarında `information_schema.tables` `data_length + index_length` toplamı | Aboneliğin alan adlarındaki posta kutularının Dovecot kota kullanımı (`doveadm quota get -A`) |
| Boş / 0 | Sınırsız (`max_traffic_gb` ile aynı kural: opsiyonel anahtar, yoksa 0, 0 = sınırsız). “Hiç izin yok” yoktur; veritabanı/posta kutusu açmayı engellemek için `max_databases` / `max_mailboxes` = 0 kullanılır | aynı |
| Uygulama | Plan değeri × 1,05 aşılınca yazma kapanır, plan değerinin altına inince açılır (arada durum korunur) | Dağıtılan kutu kotaları toplamı plan değerini aşamaz; her kutuyu Dovecot ayrıca sınırlar |
| Uyarı | %80 / %90 / %100, kural `db_quota` | aynı, kural `mail_quota` |

**Deploy etkisi.** Migrasyon 066 yalnız sütun ekler (`subscriptions.db_used_bytes/db_measured_at/mail_used_bytes/mail_measured_at/db_write_locked/db_locked_at`, `site_databases.write_locked`). Planlara ve aboneliklere anahtar yazılmaz: mevcut her şey sınırsız kalır, kilit hiç devreye girmez. Plan ekranında alanlar 0 gelir; plan kaydedilince 0 (sınırsız) olarak yazılır.

**Ölçüm (5 dakikalık kota döngüsü).** `subscription_api.quota_loop` her turda `quota.reconcile`'dan sonra `resource_quota.cycle` çalıştırır (ayrıca **Kotaları yeniden uygula** düğmesi / `POST /admin/quota/reconcile`):
1. `cloudpanel-db-helper sizes` (root, argümansız): adları yalnız `site_databases`'den alır, yeniden doğrular, sistem şemalarını (`mysql`, `information_schema`, `performance_schema`, `sys`) hem addan hem SQL'den dışlar; `{site_id, name, bytes}` döner. API site → abonelik eşlemesiyle toplar, `subscriptions.db_used_bytes`'e yazar.
2. Kilit/aç (aşağıda).
3. `cloudpanel-mail-helper quota-report {}` (mevcut fiil; yeni sudoers satırı yok): kutu başına `used_mb`, alan adı → abonelik eşlemesiyle toplanıp `mail_used_bytes`'e yazılır. Dovecot raporu alınamazsa (`source=unavailable`) eski değer korunur.
4. Uyarılar: `quota.evaluate_alert` artık `rule`/`label` alır; parmak izi `sha256(kural:abonelik)`, disk ile aynı aç/yükselt/kapat döngüsü.
Yardımcılar yoksa veya `CONTROL_SIZE_QUOTA=off` ise ölçüm atlanır, kilit durumu değişmez. Test çalışmasında (pytest) yardımcılar hiç çağrılmaz.

**Gösterim.** `usage.db_bytes`, `usage.mail_bytes`, `usage.db_write_locked`; abonelik ayrıntısı `size_pools.db` / `size_pools.mail` (kullanım, plan MB, yüzde, seviye, ölçüm zamanı; veritabanı için sert sınır ve `write_locked`, posta için kutulara ayrılan / kalan MB ve sınırsız kutu sayısı). Arayüz: Genel kenar kartı ve İstatistikler sekmesinde “Veritabanı: X / Y MB”, “Posta: X / Y MB” çubukları; Hesap sekmesinde süper yönetici için iki alanlı geçersiz kılma formu (`limits_override: {max_db_mb, max_mail_mb}`); Servis Planları formunda “Veritabanı toplamı (MB)” ve “Posta toplamı (MB)” (yardım metniyle), plan kartında ve sihirbaz önizlemesinde gösterim; Planı eşitle farkında etiketli.

**Veritabanı kilidi.** `resource_quota.enforce_subscription` hedef durumu `lock_target(kullanım, plan, mevcut)` ile seçer: kullanım > plan × 1,05 → kilit; < plan → aç; arada → aynen. Yalnız `write_locked` değeri hedeften farklı olan (aboneliğin `ready`/`rotating`) veritabanları yardımcıya gider:
- `cloudpanel-db-helper write-lock <site> <ad>`: o veritabanının hesaplarına (site hesabı kayıtlı host'unda; varsa içe aktarma `…i` ve Adminer `kw-…` hesapları) önce `GRANT SELECT, DELETE, DROP, SHOW VIEW, LOCK TABLES, CREATE TEMPORARY TABLES ON \`ad\`.*`, sonra `REVOKE INSERT, UPDATE, CREATE, ALTER, INDEX, REFERENCES, CREATE VIEW, TRIGGER ON \`ad\`.*`. Önce GRANT çalıştığı için REVOKE hep `mysql.db` satırını bulur; tekrar çalıştırmak aynı sonucu verir. Ardından `site_databases.write_locked=true` (yardımcı yazar).
- `write-unlock`: özgün liste (`create_sql` ile aynı `PRIVILEGES`) yeniden `GRANT` edilir, bayrak false.
- `*.*`, başka veritabanı veya sistem şeması hiçbir zaman hedef olmaz; ad sistem şemasıysa yardımcı reddeder.
- Her değişiklik `subscription_events`'e `db_quota.lock` / `db_quota.unlock` (kullanım, plan, sert sınır, veritabanları, başarısızlar) yazılır; değişiklik yoksa kayıt yok. Yardımcı hatası kalan veritabanlarını durdurmaz, sonraki tur yeniden dener.
- Kilitliyken: `verify` kilitli izin setini doğru sayar (uzlaştırma “tutarsız” demez), Adminer oturumu (`web-grant`) kilitli setle açılır, içe aktarma yardımcıda ve API'de reddedilir (409), yeni veritabanı (panel ve katalog) reddedilir.
- Plan değişikliği, `limits_override` ve Planı eşitle (`max_db_mb` farkı) kilidi beklemeden önbellekteki kullanımla hemen değerlendirir.
- Not: MariaDB veritabanı düzeyindeki yetki değişikliği açık bağlantıda bir sonraki `USE`/yeni bağlantıda etkili olur (PHP isteği başına bağlantı açar). `DELETE` InnoDB dosyasını küçültmeyebilir; yer açmanın kesin yolu `DROP TABLE` / `TRUNCATE` (DROP yetkisi açık) ya da sınırın yükseltilmesidir.

**Posta havuzu.** `resource_quota.mailbox_quota` her iki posta API'sinde (`/domains/{id}/mail/mailboxes`, eski `/admin/mail/mailboxes`) oluşturma ve kota değişikliğinde çağrılır; sınır yoksa hiçbir şey değişmez. Sınır varken:
- ayrılan = aboneliğin kutularındaki pozitif kotalar toplamı (değiştirilen kutu hariç), kalan = plan − ayrılan;
- kota belirtilmeden açılan kutu `min(1024, kalan)` alır; kalan 0 ise 409 “Posta alanı doldu…”;
- açık kota kalanı aşarsa 409 “Posta alanı yetersiz: bu kutuya en fazla N MB verilebilir…”;
- 0 (sınırsız) kota 409 ile reddedilir; sınırdan önce açılmış sınırsız kutular kalır, ayrılana sayılmaz, gerçek kullanımları ölçüm ve uyarıya girer;
- kotayı düşürmek veya sınırsız kutuya sınır koymak her zaman serbesttir.

**Plan değişikliği.** `_violations` ölçülen `db_bytes` / `mail_bytes`'i (MB'ye yukarı yuvarlanmış) yeni plan değeriyle karşılaştırır; 0 = sınırsız hiçbir zaman ihlal değildir. Posta için ayrılan toplam değil ölçülen kullanım esas alınır.

**Bildirim.** Müşteri `quota_warning` e-postası (eşik ayarı `quota_threshold_pct`) `db_quota` ve `mail_quota` uyarılarını da tarar (tür “Veritabanı alanı” / “Posta alanı”, tekrar anahtarı `quota-db:<uyarı>:<seviye>`, `quota-mail:…`); bu kurallar genel site uyarısı e-postasından çıkarıldı. Uyarılar müşteri/bayi Uyarılar sayfasında `site_alerts_api` kapsamıyla görünür.

**Kod.** `resource_quota.py` (yeni), `db_helper.py` (`sizes`, `write-lock`, `write-unlock`, kilit farkındalığı), `quota.evaluate_alert`, `subscription_api` (`OPTIONAL_LIMIT_KEYS`, `_usage`, `_violations`, `size_pools`, döngü), `db_api` / `catalog_api` (oluşturma/içe aktarma kapısı), `mail_domain_api` / `mail_hosting_api`, `notifications`, `site_alerts_api`, `mail_templates`, `static/app.js`, `static/views/site-alerts.js`, migrasyon `066_db_mail_size_limits.sql`, sudoers (3 yeni db-helper satırı), deploy (`resource_quota.py`). Testler: `services/control-api/tests/test_resource_quota.py`.

**cp1'de dağıtım sonrası kontrol.** (1) `sudo -u controlapi sudo -n /usr/local/sbin/cloudpanel-db-helper sizes` yalnız kayıtlı `db-…` adlarını döndürür. (2) 5 dk sonra `SELECT id,db_used_bytes,mail_used_bytes,db_write_locked FROM subscriptions` dolu, `db_write_locked` hepsi false; `subscription_events`'te `db_quota.*` yok. (3) Planlarda ve aboneliklerde `max_db_mb`/`max_mail_mb` yok veya 0. (4) Test aboneliğinde (acmehost) küçük `max_db_mb` ile kilit → `SHOW GRANTS` kilitli set, yazma `ERROR 1142`; sınırı geri alınca özgün grant'lar.


## 10. Sayı sınırları: zamanlanmış görev, FTP/SFTP hesabı, uygulama (2026-12-16)

Üç yeni plan/abonelik anahtarı (migrasyon 067). Değer `limits` jsonb içinde; **boş (anahtar yok ya da `null`) = sınırsız, 0 = izin yok**.
Mevcut plan ve abonelik satırlarına dokunulmadı, dağıtımdan sonra hepsi sınırsız kalır.

| Anahtar | Sayılan | Kapı (aşımda 409, Türkçe ileti) |
|---|---|---|
| `max_cron` | aboneliğin tüm sitelerindeki `site_cron_jobs` | `POST /sites/{id}/cron` (site başına 20 sınırı ayrıca sürer) |
| `max_ftp_users` | ek FTP/SFTP/SSH hesapları | `sftp_accounts` satırları (docs/sftp.md). Migration 083 yok/`null` değerleri 0 yaptı: SFTP kapalı gelir. Süperadmin sınıra takılmaz |
| `max_apps` | Node.js/Python/.NET konteyner siteleri (`sites.kind`); PHP siteleri sayılmaz | alan adı sihirbazı (`POST /subscriptions/{id}/domains`, runtime node/python/dotnet), eski `POST /sites` yolu, katalog kurulumu. Çalışma ortamını PHP'den konteynere çeviren bir uç nokta yok; eklenirse aynı kapıyı çağırmalı |

- Plan formunda alanlar boş bırakılabilir (“Sınırsız”); plan kartı, sihirbaz önizlemesi ve abonelik Hesap sekmesi kullanılan/sınır gösterir. `GET /subscriptions/{id}/capacity` `counts` alanı, `GET /subscriptions/{id}/cron` `plan_limit` alanı.
- `limits_override` ile abonelik bazında değer verilir; `null` göndermek sınırsıza döndürür.
- **Planı eşitle:** plan anahtarı tanımlamıyorsa aboneliğin değeri korunur (trafik kotasıyla aynı kural); plan açıkça `null` tutuyorsa abonelik sınırsız olur.
- `_usage` artık `cron`, `ftp_users`, `apps` sayılarını da döndürür; `_violations` bu anahtarları da denetler.

## 11. Ek paketler ve etkin sınırlar (2026-12-16)

Plesk “add-on” mantığı. Süper yönetici **Servis Planları** sayfasının altındaki **Ek paketler** bölümünden paket tanımlar
(ad, birim başına eklenen sınırlar, isteğe bağlı aylık fiyat + para birimi, aktif/pasif). Örnek: “+1 site” → `{"max_sites":1}`,
“+5 GB disk” → `{"max_disk_mb":5120}`, “+1 GB veritabanı” → `{"max_db_mb":1024}`. Her limit anahtarı kullanılabilir
(§2 anahtarları, `max_traffic_gb`, §9 `max_db_mb`/`max_mail_mb`, §10 anahtarları).

**Tablolar (migrasyon 067).** `service_addons` (tanım), `subscription_addons` (abonelik + paket + adet, 1-1000),
`subscriptions.addon_limits` (bağlı paketlerin toplamı; ekle/kaldır/paket düzenle her seferinde API yeniden yazar, varsayılan `{}`).

**Etkin sınır = `limits` (plan anlık görüntüsü + override) + `addon_limits`.** Tek çözücü `limits_core.py`
(`effective_limits`, `row_limits`, `disk_limit_mb`, `limit_value`). Kurallar:
- boyut anahtarları (`*_mb`, `*_gb`): 0/yok = sınırsız; sınırsız taban paketle **sınırsız kalır**;
- §10 sayı anahtarları: yok/`null` = sınırsız kalır; 0 + paket = paket kadar;
- eski sayı anahtarları (`max_sites` …): taban + paket.

Etkin sınırı kullananlar: alan adı/site kapıları (`enforce`, `capacity_preview`, `enforce_resource_limit`), DB (`db_api.quota_state`, `new_database_error`),
posta kutusu (`mail_domain_api`), §9 boyut sınırları (`resource_quota`), **sert disk kotası** (`quota.apply_subscription`, `pool_state`, `measure` ve
%80/90/100 uyarıları), geri yükleme denetimi (`backup_helper.site_quota` aynı kuralı SQL'de uygular), trafik kotası ve bildirimleri, müşteri/bayi özetleri,
WordPress staging kapısı, plan değişikliği/eşitleme ihlal hesabı. Abonelik API'si `limits` alanında **etkin** değeri, `base_limits` alanında
düzenlenebilir anlık görüntüyü, `addon_limits` alanında paket toplamını döndürür. Paket ekleme/kaldırma disk değerini değiştirirse çekirdek sınırı hemen güncellenir.

**API.** `GET/POST /service-addons`, `PATCH/DELETE /service-addons/{key}` (süper yönetici; bayi listeyi salt okur; bağlı paket silinemez, pasif yapılır),
`GET /subscriptions/{id}/addons` (aboneliği gören herkes), `POST /subscriptions/{id}/addons` `{addon_key, quantity, force}` (ekle / adedi ayarla),
`DELETE /subscriptions/{id}/addons/{key}?force=`. Ekleme/kaldırma **yalnız süper yönetici**: bayi abonelik planını da değiştiremediği için
(PATCH süper yönetici işidir) paketler de ona bağlandı; bayi için `reseller_plans` benzeri kısıt eklenmedi.
UI: abonelik **Hesap** sekmesinde “Ek paketler” listesi (ekle/adet/kaldır) ve **Planı değiştir**.

**Faturalama.** Fiyatlı paketler yinelenen fatura (`issue_renewal`) satırı olur: “Ek paket: ad (aylık)” × adet; yıllık dönemde birim fiyat ×12.
Yalnız aboneliğin fatura para birimiyle aynı para birimindeki paketler faturalanır (kur çevrimi yok); diğerleri `GET /billing/subscriptions/{id}`
yanıtında `addons_skipped` olarak görünür. Aynı yanıt `addons`, `addons_amount`, `subtotal` döndürür; `total` paketleri ve vergisini içerir.
Plan fiyatı tanımsızsa (`no-price`) yalnız paketler için fatura kesilmez.

## 12. Sınırın altına düşürme kuralı (2026-12-16)

Plan değişikliği (`PATCH plan_key`), `limits_override`, paket kaldırma/adet azaltma ve paket tanımında miktar düşürme, yeni **etkin** sınırlar
mevcut kullanımın altındaysa **409** döner: `{"code":"usage_over_limits","message":…,"violations":[{"limit","resource","current","max"}],"force_allowed":…}`.
Süper yönetici `force=true` gönderirse işlem yapılır: **çalışan hiçbir şey silinmez**, yalnız kullanım sınırın altına inene kadar yeni ekleme
engellenir ve `subscription_events`'e `subscription.limits-forced` (neden + aşım listesi) yazılır. **Planı eşitle** eski davranışını korur
(zorlama + birincil alan adı onayı) ve zorlandığında aynı olayı yazar. UI: aşım listesi bir onay penceresinde gösterilir; “Yine de geçir” düğmesi
yalnız süper yöneticiye görünür.

**Disk sert kotası zorlamada:** yeni (düşük) sınır çekirdeğe hemen yazılır (`max_disk_mb × 1,05`). Havuz zaten doluysa site kullanıcısı ve PHP-FPM
yazmaları normal kota gibi `EDQUOT` alır; dosyalar silinmez, panel dosya yöneticisi 507 verir. Kullanıcı yer açınca yazma kendiliğinden döner.

## 13. Kotaya yaklaşan abonelikler (2026-12-16)

`GET /subscription-reports/near-quota?threshold=80` (süper yönetici tümü, bayi yalnız kendi müşterileri; müşteri 403). Herhangi bir kaynağı etkin
sınırının %80'i veya üstünde olan abonelikler, en kötü yüzdeye göre sıralı; her satırda kaynak ve kullanılan/sınır. Kaynaklar: site, alan adı türleri,
veritabanı, posta kutusu, disk, §9 veritabanı/posta alanı (ölçüldüyse), §10 sayı sınırları. Sınırsız kaynak hiç görünmez; 0 sınırı varken kullanım
varsa aşım (%100+) sayılır. UI: **Servis Planları** sayfasında Ek paketler bölümünün altında.

**cp1'de dağıtım sonrası kontrol (067).** (1) `SELECT count(*) FROM subscriptions WHERE addon_limits <> '{}'` = 0. (2) Her canlı abonelikte
`GET /subscriptions/{id}` → `limits` = `base_limits` (etkin sınırlar değişmedi); `GET /admin/quota/status` hatasız, `quota.apply` olaylarındaki
`hard_mb` öncekiyle aynı. (3) Servis Planları sayfasında Ek paketler ve Kotaya yaklaşan abonelikler görünür. (4) Test aboneliğinde (acmehost):
“+1 GB disk” paketi ekle → disk çubuğu ve `pool_state.hard_bytes` artar; kaldır → geri döner. Kaldırma kullanımın altına düşürürse aşım penceresi çıkar.
(5) `max_apps: 0` override ile Node alan adı ekleme 409 verir; override `null` ile geri alınır.
