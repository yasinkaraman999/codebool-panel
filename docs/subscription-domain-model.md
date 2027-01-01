# Abonelik ve Alan Adı Modeli — Karar Dokümanı (M1)

Durum: **karar / tasarım** (kod ve migration yok; yalnız doküman). Tarih: 2026-11-20.
Girdi: `plesk_subscriptions.md` (425 satır), `plesk_domain_flows.md` (742), `our_subscription_model.md` (863);
repo: `panel-modernization-plan.md`, `capacity.md`, `new-sites.md`, `mail-server.md`, `cloudflare.md`.

Etiketler: **[D]** Plesk resmî dokümanında açık · **[Ç]** Plesk davranışı için çıkarım (dokümanda açık değil) ·
**[Ö]** bu VM'de ölçülmüş · **[V]** mühendislik varsayımı · **[H]** bizim kararımız.

> Bu belge Plesk'in `psa` şemasını kopyalamaz. Plesk'ten alınan şey **nesne ilişkisi ve davranış**;
> şema, isimler, API ve görsel dil bize aittir (`panel-modernization-plan.md` §10).

---

## 1. Neden bu model

Bugünkü sistemde **site = alan adı**'dır: bir `sites` satırı bir vhost, bir Linux kullanıcısı, bir FPM havuzu
veya bir konteyner ve bir kaynak rezervasyonudur (`our_subscription_model.md` §0, fact 1). İkinci bir alan adı
eklemenin tek yolu ikinci bir site açmaktır. Bu, 4 GB'lık düğümde pahalıdır ve "paket satma" kavramı yoktur.

Plesk'in çözdüğü sorun tam olarak bu:

1. **Abonelik faturalanabilir birimdir**, alan adı değil. Bir abonelik bir planın limitlerini taşır ve
   altında N alan adı barındırır [D].
2. **Her alan adı bir çalışma zamanı değildir.** Alias yalnızca bir hostname'dir; kendi docroot'u, maili ve
   sertifikası yoktur [D]. Alias sayesinde "10 alan adı" satıp 1 runtime tüketmek mümkündür.
3. **Limitler abonelik düzeyinde sayılır**; dosya, DB, mail ve yedek aynı disk kotasını paylaşır [D].

Bizim ihtiyacımız aynı üç madde, ama 6–8 runtime'lık gerçek kapasiteyle (`capacity.md`
"Kapasite düzeltmesi", `[Ö]`). Bu yüzden model:

* **runtime sayısını** (RAM tüketen şey) plan limitinden ayrı sayar;
* **hostname sayısını** ayrı sayar;
* alias'ı bedava, addon/subdomain'i yeni runtime slotu olarak fiyatlar.

Plesk'te olmayan ama bizde zorunlu olan kısıt: CloudPanel'in **alias/subdomain fiili yoktur**; alias için yeni
bir root helper fiili gerekir (`our_subscription_model.md` §0, fact 2). Model bunu gizlemez, helper sınırına
açıkça dayanır.

---

## 2. Kavram sözlüğü

| Kavram | Plesk tanımı | Bizim karşılığımız |
|---|---|---|
| **Servis planı** | Limit + izin + hosting parametreleri şablonu; runtime nesnesi yok, alan adı yok [D] | `service_plans` satırı. `micro`/`small` profilinin üstünde ticari zarf. |
| **Abonelik** | Bir planın bir müşteriye atanmış kopyası; limitler, izinler, IP, sistem kullanıcısı [D] | `subscriptions` satırı + `limits` JSONB anlık görüntüsü + `status`. |
| **Birincil (primary) alan adı** | Abonelikte ilk oluşturulan alan adı; aboneliğin adıdır; **silinemez, yalnız yeniden adlandırılır** [D] | `domains.kind='primary'`; abonelik başına tam olarak bir canlı satır. |
| **Addon alan adı** | Aynı abonelik içindeki, ilk olmayan ikinci seviye alan adı; kendi hosting/DNS/mail/DB'si var [D] | `domains.kind='addon'`. Ayrı `sites` runtime'ı. |
| **Alt alan adı (subdomain)** | Bir alan adının altındaki üçüncü seviye ad; kendi docroot'u ve vhost'u var [D] | `domains.kind='subdomain'`, `parent_domain_id` dolu. Ayrı runtime. |
| **Alan adı takma adı (alias)** | Var olan bir siteye işaret eden ek ad; kendi içeriği/docroot'u yok, mailbox açılamaz [D] | `domains.kind='alias'`; hedef runtime'ın `server_name` + sertifika SAN'ı. |
| **Mail-only abonelik** | Web hosting kapalı (`none`), mail açık; alan adı yine "Domains" limitinden düşer [D] | `subscriptions.kind='mail_only'`, `max_sites=0`, primary `site_id NULL`. |
| **DNS-only abonelik** | Web yok, DNS zone var; ayrı doküman sayfası yok [Ç] | `kind='standard'`, `max_sites=0`, primary `mail_enabled=false`, `dns_enabled=true`. |
| **Limit anlık görüntüsü (snapshot)** | Plesk'te plan canlı bağdır; `Customize` aboneliği kilitler [D] | `subscriptions.limits` JSONB; plan düzenlemesi mevcut aboneliği değiştirmez [H]. |
| **Kullanım (usage)** | Abonelik geneli; disk site+DB+mail+log+yedek toplamı [D] | `subscription_usage` önbelleği + gece mutabakat işi. |
| **Kota** | Plan limitleri + reseller allocation [D] | Üç katman: abonelik limiti → reseller zarfı → host admission (6–8 runtime). |
| **Runtime / site** | Plesk'te ayrı kavram değil; "domain with hosting" [D] | `sites` satırı: vhost + kullanıcı + FPM/konteyner + rezervasyon. |
| **Locked / unsynced** | `Customize` sonrası plan değişimi durur; plan fiziksel olarak sağlanamıyorsa unsynced [D] | M1'de yok. Snapshot + açık `resnapshot` ile aynı ihtiyaç karşılanır [H]. |
| **Parked domain** | Plesk'te böyle bir nesne **yok**; cPanel sözlüğü [D] | Karşılığı: alias (web kapalı/mail açık) veya `std_fwd` forwarding. M1'de alias. |

---

## 3. Plesk semantiği özeti (araştırmadan)

### 3.1 Nesne ilişkileri

```
Service Plan (şablon, runtime yok)
      │ 1..n (synced / locked / unsynced)
      ▼
Subscription (plan kopyası + limit + izin + sistem kullanıcısı)
      │ 1..n
      ├── Domain (primary = ilk site)      → kendi vhost/docroot/zone/cert/mail
      ├── Domain (addon  = sonraki site)   → kendi vhost/docroot/zone/cert/mail
      │      └── Subdomain                 → kendi vhost/docroot; zone varsayılan parent'ın
      └── Domain alias                     → docroot yok, mailbox yok, cert parent SAN'ında
```

* 1 abonelik → N domain; ilk domain **primary/default**, gerisi **addon** [D].
* 1 domain → N subdomain + N alias; 1 domain = 1 vhost = 1 website. Aynı domain üzerinde iki site yok [D].
* Aboneliğin adı varsayılan olarak primary domain'in adıdır [D].

### 3.2 Docroot ve vhost

| Nesne | Docroot | Kendi vhost'u |
|---|---|---|
| Primary | `/var/www/vhosts/<abonelik>/httpdocs` | var |
| Addon | `/var/www/vhosts/<abonelik>/<addon.tld>/httpdocs` | var |
| Subdomain | `/var/www/vhosts/<abonelik>/<sub.domain>/httpdocs` | var |
| Alias | yok (hedefin docroot'unu servis eder) | yok |

Eski `/var/www/vhosts/<domain>/subdomains/<name>/httpdocs` düzeni **11.5'te kaldırıldı** [D].
PHP `open_basedir` varsayılanı `{WEBSPACEROOT}` olduğu için aynı abonelikteki kardeş domainler birbirini
okuyabilir [D] — bizde bu izolasyon `sites` başına ayrı Linux kullanıcısıyla daha sıkıdır [Ö].

### 3.3 Limitler ve sayım

| Limit | Neyi sayar | Not |
|---|---|---|
| Domains | website + forwarding + **no hosting** domain | Mail-only domain de bu sayaca girer [D] |
| Subdomains | subdomain | Wildcard `*` bir subdomain sayılır [D] |
| Domain aliases | alias | Alias kendi başına "domain" sayılmaz [D] |
| Disk | Abonelik geneli: site + DB + mail + log + **yedek** | Alt abonelikler arasında paylaşılmaz [D] |
| Traffic | Aylık, web + FTP | [D] |
| Mailboxes / DB / FTP | Abonelik geneli sayılar | [D] |

**CPU / RAM / disk I/O çekirdek Plesk'te plan kaynağı değildir.** Yalnızca opsiyonel Cgroups Manager eklentisiyle
plan veya tek abonelik düzeyinde sınırlanır; reseller düzeyinde sınırlanamaz; varsayılan limitsizdir [D].
PHP `memory_limit` / `max_execution_time` "kaynak" değil, PHP ayarıdır [D]. Bu ayrım bizim modelde korunur:
plan `ram_mb_per_site`/`cpu_millis_per_site` için **tavan** koyar, gerçek değer `sites`/`site_php_settings`'te kalır.

### 3.4 Silme, taşıma, alias

| Davranış | Plesk | Etiket |
|---|---|---|
| Primary silme | **Yasak**; yalnız yeniden adlandırılır. Tek yol aboneliği silmektir. | [D] / silme = abonelik silme [Ç] |
| Primary yeniden adlandırma | Aboneliği de yeniden adlandırır; `/var/www/vhosts/<eski>` → `<yeni>`, iç içe yollar değişir | [D] |
| Addon/subdomain silme | Dosya + DB + mail + DNS + sertifika silinir | [D] (kapsam ayrıntısı [Ç]) |
| Abonelik silme | Tüm siteler + **abonelik yedekleri** silinir; dosya/DB/mail/DNS/cert cascade'i açıkça listelenmemiş | [D] + [Ç] |
| Domain taşıma | Yalnız **addon**; primary taşınamaz; hedefte kota + docroot çakışmaması + mail uyumu gerekir; **uygulama DB'si taşınmaz** | [D] |
| Alias özellikleri | Docroot yok; mailbox açılamaz; DNS zone opsiyonel ve senkronize ise salt-okunur; sertifika parent cert'ine "selected alias" olarak eklenir; web/mail/301 anahtarları var | [D] |
| Alias zinciri | Desteklenmez: alias her zaman bir **site**'a işaret eder, alias'a alias olmaz | [D] |
| Aynı FQDN | Sunucu genelinde tekil; ikinci abonelik reddedilir | [D] (sunucular arası tekil değil [Ç]) |

### 3.5 "Addon domain ayrı nesne değildir"

Plesk'te `addon` diye bir nesne tipi **yoktur**; "addon domain" yalnızca "aboneliğin ilk domain'i olmayan
domain" için kullanılan UI sözcüğüdür. Veri modelinde hepsi `site`'tır; addon, `webspace`e bağlı ikinci
`site` satırıdır [D]. Bizde de ayrı `addon_domains` tablosu yoktur; tek `domains` tablosunda `kind` vardır.
Bu, global hostname tekilliğini ve RBAC/audit tekrarını tek yerde tutar.

### 3.6 Bizim için sonuç

Plesk'in **kavramları** doğru, **maliyet modeli** bizim düğüme uymuyor: Plesk'te "10 domain", website tipinde
en az 10 domain nesnesi ve çoğunlukla 10 vhost demektir (subdomain ayrı sayılır); bizde 6–8 runtime tavanı var.
Bu yüzden "domain sayısı" ile "runtime sayısı" iki ayrı limit olmak zorunda (§8).

---

## 4. Bizim modelimiz

### 4.1 ER diyagramı

```
users (superadmin | reseller | customer)
  │ 1..n
  ▼
subscriptions ───1..n───▶ domains ───0..1───▶ sites (runtime, korunur)
  │ id (uuid)                │ id (uuid)          │ id text (uuid | legacy)
  │ owner_user_id            │ hostname (citext,  │ domain (mirror)
  │ reseller_id              │   global UNIQUE)   │ kind/profile/ram/cpu
  │ plan_id ──▶ service_plans│ kind               │ subscription_id (yeni)
  │ plan_profile             │   primary|addon|   └──1..n──▶ site_databases,
  │ limits (jsonb snapshot)  │   subdomain|alias           site_php_settings,
  │ status                   │ parent_domain_id            waf/sleep alanları
  │ primary_domain_id ──────▶│ zone_domain_id
  └──1..1──▶ subscription_usage
                             └──1..1──▶ domain_dns / domain_tls

service_plans ──1..n──▶ subscriptions        reseller_quotas ──zarf──▶ subscriptions
```

### 4.2 DDL taslağı (PostgreSQL; uygulanmadı)

```sql
CREATE EXTENSION IF NOT EXISTS citext;   -- hostname tekilliği büyük/küçük harf duyarsız

CREATE TABLE service_plans (
  id                    uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  name                  text NOT NULL UNIQUE CHECK (name ~ '^[a-z][a-z0-9-]{2,40}$'),
  profile               text NOT NULL CHECK (profile IN ('micro','small')),
  -- ticari haklar (hostname ve runtime ayrı sayılır)
  max_sites             integer NOT NULL CHECK (max_sites BETWEEN 0 AND 100),
  max_domains           integer NOT NULL CHECK (max_domains BETWEEN 0 AND 200),
  max_addon_domains     integer NOT NULL CHECK (max_addon_domains BETWEEN 0 AND 50),
  max_subdomains        integer NOT NULL CHECK (max_subdomains BETWEEN 0 AND 100),
  max_aliases           integer NOT NULL CHECK (max_aliases BETWEEN 0 AND 50),
  max_databases         integer NOT NULL CHECK (max_databases BETWEEN 0 AND 30),
  max_mail_domains      integer NOT NULL CHECK (max_mail_domains BETWEEN 0 AND 20),
  max_mailboxes         integer NOT NULL CHECK (max_mailboxes BETWEEN 0 AND 500),
  disk_mb               integer NOT NULL CHECK (disk_mb BETWEEN 0 AND 102400),
  -- runtime teknik tavanları; gerçek değer sites/site_php_settings'te kalır
  ram_mb_per_site       integer NOT NULL CHECK (ram_mb_per_site BETWEEN 64 AND 1024),
  cpu_millis_per_site   integer NOT NULL CHECK (cpu_millis_per_site BETWEEN 50 AND 1000),
  php_memory_mb         integer NOT NULL CHECK (php_memory_mb BETWEEN 64 AND 2048),
  mail_only             boolean NOT NULL DEFAULT false,
  active                boolean NOT NULL DEFAULT true,
  created_at            timestamptz NOT NULL DEFAULT now(),
  CHECK (max_domains >= max_addon_domains + max_subdomains + max_aliases + 1),
  CHECK (NOT (mail_only AND max_sites > 0))
);

CREATE TABLE subscriptions (
  id                 uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  owner_user_id      text REFERENCES users(id),           -- legacy'de NULL
  reseller_id        text REFERENCES users(id),           -- users'tan denormalize
  plan_id            uuid NOT NULL REFERENCES service_plans(id),
  plan_profile       text NOT NULL CHECK (plan_profile IN ('micro','small')),
  primary_domain_id  uuid,                                -- FK, domains'tan sonra
  kind               text NOT NULL DEFAULT 'standard'
                     CHECK (kind IN ('standard','mail_only','legacy')),
  status             text NOT NULL DEFAULT 'active'
                     CHECK (status IN ('active','suspended','deleted')),
  limits             jsonb NOT NULL                       -- planın dondurulmuş kopyası
                     CHECK (pg_column_size(limits) <= 8192),
  billing_ref        text CHECK (billing_ref IS NULL OR length(billing_ref) <= 120),
  created_at         timestamptz NOT NULL DEFAULT now(),
  updated_at         timestamptz NOT NULL DEFAULT now(),
  suspended_at       timestamptz,
  deleted_at         timestamptz,
  CHECK ((status = 'suspended') = (suspended_at IS NOT NULL)),
  CHECK ((status = 'deleted')   = (deleted_at   IS NOT NULL)),
  CHECK (kind <> 'legacy' OR owner_user_id IS NULL)
);
CREATE INDEX subscriptions_owner    ON subscriptions(owner_user_id) WHERE status <> 'deleted';
CREATE INDEX subscriptions_reseller ON subscriptions(reseller_id)   WHERE status <> 'deleted';

CREATE TABLE domains (
  id                uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  subscription_id   uuid NOT NULL REFERENCES subscriptions(id) ON DELETE CASCADE,
  hostname          citext NOT NULL UNIQUE,               -- yalnız A-label (punycode), küçük harf
  kind              text NOT NULL CHECK (kind IN ('primary','addon','subdomain','alias')),
  parent_domain_id  uuid REFERENCES domains(id) ON DELETE RESTRICT,  -- subdomain/alias hedefi
  site_id           text REFERENCES sites(id) ON DELETE RESTRICT,    -- runtime; mail-only'de NULL
  zone_domain_id    uuid REFERENCES domains(id) ON DELETE SET NULL,  -- DNS zone sahibi
  docroot           text CHECK (docroot IS NULL OR
                                (docroot LIKE '/%' AND docroot !~ '\.\.' AND length(docroot) <= 255)),
  runtime_kind      text CHECK (runtime_kind IN ('php','node','python','dotnet')),
  runtime_profile   text CHECK (runtime_profile IN ('micro','small')),
  dns_enabled       boolean NOT NULL DEFAULT false,       -- Cloudflare opt-in (site_dns ardılı)
  ssl_enabled       boolean NOT NULL DEFAULT true,
  mail_enabled      boolean NOT NULL DEFAULT false,
  status            text NOT NULL DEFAULT 'pending'
                    CHECK (status IN ('pending','provisioning','active','suspended','failed','deleted')),
  created_at        timestamptz NOT NULL DEFAULT now(),
  updated_at        timestamptz NOT NULL DEFAULT now(),
  deleted_at        timestamptz,
  CHECK (hostname::text = lower(hostname::text)),
  CHECK (hostname::text ~ '^[a-z0-9](?:[a-z0-9.-]{1,126}[a-z0-9])?$'),
  CHECK (length(hostname::text) BETWEEN 3 AND 128),
  CHECK (status <> 'deleted' OR deleted_at IS NOT NULL),
  CHECK (kind <> 'primary'   OR parent_domain_id IS NULL),
  CHECK (kind <> 'addon'     OR (parent_domain_id IS NULL AND docroot IS NOT NULL AND site_id IS NOT NULL)),
  CHECK (kind <> 'subdomain' OR (parent_domain_id IS NOT NULL AND docroot IS NOT NULL AND site_id IS NOT NULL)),
  CHECK (kind <> 'alias'     OR (parent_domain_id IS NOT NULL AND docroot IS NULL
                                 AND runtime_kind IS NULL AND site_id IS NOT NULL)),
  CHECK (runtime_kind IS NULL OR kind IN ('primary','addon','subdomain'))
);

-- abonelik başına tam olarak bir canlı primary
CREATE UNIQUE INDEX domains_one_primary
  ON domains(subscription_id) WHERE kind = 'primary' AND status <> 'deleted';
CREATE INDEX domains_zone_owner ON domains(zone_domain_id) WHERE zone_domain_id IS NOT NULL;
CREATE INDEX domains_subscription ON domains(subscription_id, kind) WHERE status <> 'deleted';
CREATE INDEX domains_site         ON domains(site_id) WHERE site_id IS NOT NULL;

ALTER TABLE subscriptions
  ADD CONSTRAINT subscriptions_primary_domain_fk
  FOREIGN KEY (primary_domain_id) REFERENCES domains(id)
  DEFERRABLE INITIALLY DEFERRED;   -- abonelik, primary domain'den önce yazılır

-- sayaç önbelleği; kaynak doğruluk değil, mutabakatla denetlenir
CREATE TABLE subscription_usage (
  subscription_id uuid PRIMARY KEY REFERENCES subscriptions(id) ON DELETE CASCADE,
  sites           integer NOT NULL DEFAULT 0 CHECK (sites >= 0),
  domains         integer NOT NULL DEFAULT 0 CHECK (domains >= 0),
  addon_domains   integer NOT NULL DEFAULT 0 CHECK (addon_domains >= 0),
  subdomains      integer NOT NULL DEFAULT 0 CHECK (subdomains >= 0),
  aliases         integer NOT NULL DEFAULT 0 CHECK (aliases >= 0),
  databases       integer NOT NULL DEFAULT 0 CHECK (databases >= 0),
  mail_domains    integer NOT NULL DEFAULT 0 CHECK (mail_domains >= 0),
  mailboxes       integer NOT NULL DEFAULT 0 CHECK (mailboxes >= 0),
  disk_bytes      bigint  NOT NULL DEFAULT 0 CHECK (disk_bytes >= 0),
  measured_at     timestamptz,
  updated_at      timestamptz NOT NULL DEFAULT now()
);

-- sites korunur; yalnız abonelik bağı eklenir
ALTER TABLE sites ADD COLUMN subscription_id uuid REFERENCES subscriptions(id);
CREATE INDEX sites_subscription ON sites(subscription_id);
```

`domain_dns` ve `domain_tls` uydu tabloları (hostname başına DNS kaydı ve sertifika durumu) bu dokümanın
DDL kapsamı dışında bırakıldı; şekilleri `our_subscription_model.md` §1.4'tedir. `subscription_usage` bir
**önbellektir**, doğruluk kaynağı değildir.

**`sites` üzerinde değişmeyenler (helper güvenliği):** `sites.domain`, `sites.kind/profile/ram_mb/cpu_millis`
ve tüm helper manifest anahtarları aynı kalır. `sites.domain` runtime'ın CloudPanel kimliğidir; primary
domain satırının **aynası** olur, mutabakat işiyle doğrulanır, uyuşmazlıkta fail-closed davranır
(`our_subscription_model.md` §1.5, fact 13).

**Neden tek `domains` tablosu:** hostname tekilliği tek yerde (`citext UNIQUE`) zorlanır; bugün
`sites.domain`, `site_dns.hostname`, `mail_domains.domain` üç ayrı kısmi garanti veriyor ve yarışabiliyor.
RBAC, listeleme, soft delete, DNS/TLS/mail bayrakları ve audit dört tür için aynıdır. Alias ↔ hedef ilişkisi
çoktan-çoğa değil, bire bir olduğu için ayrı alias tablosu fayda sağlamaz.

### 4.3 Alan adı türü → davranış karar tablosu

| Tür | Runtime? | vhost / docroot | Sertifika | DNS zone | Mail | WAF / uyku | Kota |
|---|---|---|---|---|---|---|---|
| **primary** | Evet (yeni `sites`) | Yeni vhost; `/home/<user>/htdocs/<domain>` (PHP) veya release root (konteyner) | Kendi vhost sertifikası (apex + `www`) | Kendi zone'u (`zone_domain_id = id`) | Abonelik izin veriyorsa açılabilir | Kendi WAF/uyku durumu | 1 site + 1 domain |
| **addon** | Evet (yeni `sites`) | Yeni vhost + yeni docroot; tür `php/node/python/dotnet` olabilir | Kendi sertifikası | Kendi zone'u | Açılabilir | Kendi WAF/uyku durumu | 1 site + 1 addon |
| **subdomain** | Evet (yeni `sites`) | Yeni vhost + yeni docroot | Kendi sertifikası | **Yok**; parent zone'unda kayıt (`zone_domain_id = parent`) | M1'de kapalı | Kendi WAF/uyku durumu | 1 site + 1 subdomain |
| **alias** | **Hayır** | Yok; hedef runtime'ın docroot'u | Hedef sertifikasına **SAN** eklenir (ayrı cert yok) | Kendi zone'u yok; hedef zone'una CNAME/A | Yok; hedefin mailbox'ları kullanılır | Hedefin WAF/uyku durumunu **miras alır** | Yalnız hostname; runtime tüketmez |
| **mail-only primary** | Hayır | Yok | Web sertifikası yok (mail TLS ayrı) | Opsiyonel (MX/SPF/DKIM) | Var; asıl amaç | Yok | 1 domain; 0 runtime |
| **DNS-only primary** | Hayır | Yok | Yok | Var | Kapalı | Yok | 1 domain; 0 runtime |

Kararın gerekçesi:

* Addon/subdomain **yeni docroot** ister. CloudPanel vhost kökünü `/home/<user>/htdocs/<domain>`'e bağlar ve
  doğrular; "tek vhost'ta iki docroot" şablon değiştirmeden ifade edilemez. Ayrıca DB sahipliği, release/rollback,
  cgroup, uyku ve WAF hep `sites.id`'ye bağlıdır.
* Alias'ın bağımsız durumu yoktur: tek upstream, tek vhost, tek WAF kural seti, tek uyku durumu. Ayrı vhost
  açmak ikinci bir upstream ve ikinci bir WAF include'u demektir.
* Alias paylaşımının iki zorunlu takibi var: (a) uyku host haritası alias hostname'lerini de yayınlamalı,
  yoksa alias uyandırma kapısını atlar; (b) sertifika SAN'ı + **tek** `nginx -t`/reload; reload başına
  ~33–37 MB sızıntı ölçüldü (`capacity.md:685-699`), bu yüzden alias değişiklikleri tek işte toplanır.

### 4.4 Limit ve kullanım hesaplama kuralları

| Katman | Nerede | Örnek |
|---|---|---|
| Abonelik hakkı | `subscriptions.limits` snapshot; `create_site` / `create_domain` / DB / mailbox içinde tek transaction | `max_addon_domains`, `max_aliases`, `disk_mb` |
| Site teknik tavanı | `site_php_settings`, konteyner cgroup, `site_storage.quota_mb` | `memory_max_mb`, 128/256 MiB konteyner |
| Reseller zarfı | `reseller_quotas` (mevcut) + yeni `max_subscriptions`, `max_domains` | rezerve edilmiş RAM/CPU, müşteri sayısı |
| Host kapasitesi | admission bütçesi (512 MiB / 1000 m) | 6–8 runtime |

Kurallar:

1. **Uygulama sırası:** RBAC → abonelik durumu → abonelik limiti → reseller zarfı → host kapasitesi → rezervasyon.
   Hepsi tek transaction; reddedilen istek rezervasyon bırakmaz.
2. **Aşağı çekme:** limit, mevcut kullanımın altına indirilemez → `409` (bugünkü `check_limits` deseni).
3. **Snapshot:** plan düzenlemesi mevcut aboneliği **değiştirmez**. Plan değişimi açık `resnapshot` çağrısıdır ve
   `audit_events`'e yazılır. Gerekçe: satılmış hak sessizce değişmemeli.
4. **Sayım kaynakları:** `sites` (failed dahil — rezervasyon bilinçli olarak yaşar), `domains` (`kind`,
   `status <> 'deleted'`), canlı `site_databases`, canlı `mailboxes`, ölçülen disk.
5. **Sayaç önbelleği:** `subscription_usage` aynı transaction'da güncellenir; gece mutabakat işi yeniden hesaplar.
   Uyuşmazlık **alarm** üretir ve o abonelikte yeni admission'ı durdurur (fail-closed), sessiz aşım yapmaz.
6. **Disk dürüstlüğü:** bugün yalnız `<home>/storage` (PHP) ölçülüyor. Docroot, release root, MariaDB verisi ve
   `/var/vmail` ölçülmüyor. M1'de `measure --subscription <uuid>` fiili eklenene kadar disk sayacı
   **`approximate`** işaretlenir ve admission'ı disk yüzünden sert düşürmez.
7. **Reseller ilişkisi:** abonelik limitleri oluşturma anında reseller'ın kalan zarfından **büyük olamaz**, ama
   önceden rezerve edilmez; `max_sites` gerçek `sites` satırlarını sayar (bugünkü kota felsefesi). Plan kataloğu
   superadmin'e aittir; reseller plan yaratamaz veya aboneliği kendi tavanının üstüne çıkaramaz.
8. **Alias limiti** RAM ile değil sertifika ve reload ile ilgilidir: varsayılan 10, sert 50 / abonelik;
   site başına önerilen SAN tavanı 20.

### 4.5 Mail-only ve DNS-only abonelik (M1 kapsamı)

| Konu | Karar |
|---|---|
| Tetikleyici | Müşteri yalnız mail veya yalnız DNS istiyor; 4 GB'ta runtime slotu harcamak istemiyoruz. |
| Model | `kind='mail_only'`, `max_sites=0`, primary `site_id NULL`, `mail_enabled=true`. DNS-only aynı "no-host" şekli `kind='standard'`, `max_sites=0`, `mail_enabled=false`, `dns_enabled=true` ile kullanır. |
| Runtime | Yok: vhost, WAF, uyku, web sertifikası yok. UI bu sekmeleri gizler. |
| Mail | `mail_domains.domain_id`'ye taşınır (bugün `site_id`); mevcut mail helper'ı `domain-apply`, `dkim-generate` ile satır oluşturur. DKIM domain başına kalır. |
| Reseller istisnası | Bugün reseller mail yolu "site + altında domain" istiyor; "site zorunlu" kuralı "abonelik çağırana ait" olarak gevşetilir. Alan adı sonek kuralı yalnız gerçek bir web domain'inin subdomain'i için kalır. |
| Silme | Domain silme → mail deactivate + arşiv (mevcut `domain-delete` davranışı); hard delete yok. |
| DNS-only sınırı | DNS editörü bu dokümanın kapsamı değil; M1'de kayıtlar API + mail helper üzerinden yazılır, UI minimal. |

Gerekçe: Plesk'te de "no web hosting" + mail açık bir abonelik geçerlidir ve alan adı yine "Domains" limitinden
düşer [D]. Bizde fark, bunun **runtime tüketmemesi** ve 6–8 tavanını korumasıdır.

### 4.6 Container addon (node / python / dotnet)

Semantik: **container aboneliğinde addon, ayrı bir container runtime'ıdır.** Plesk'te addon kendi docroot'u ve
vhost'u olan ikinci bir sitedır; bizde de `domains.kind='addon'` satırı kendi `sites` satırını, container'ını,
sabit bridge IP'sini, vhost'unu ve release jurnalini alır. Bu yüzden:

* Addon **bir site slotu** sayılır (`max_sites` ve `max_addon` birlikte), PHP addon'la aynı admission yolundan
  geçer (`admit`); alias ise runtime üretmez ve yalnız hostname limitini tüketir.
* Runtime seçimi istek gövdesindeki `runtime` alanıdır (`php|node|python|dotnet`). Alias'ta `runtime` yalnız
  `php` olabilir; aksi 422'dir (sessiz downgrade yok). Subdomain de aynı kuralla container olabilir.
* Provisioning **mevcut** `POST /subscriptions/{id}/domains` → `admit` yolundan yapılır; bu modül `sites`
  satırını kendisi yazmaz. `domains.kind='addon'`, `site_id` ve `sites.subscription_id` aynı transaction'da
  bağlanır; hata olursa transaction rollback olur ve öksüz `sites`/`domains` satırı kalmaz.
* Container addon **release'siz doğar**: `domains.status` `pending` kalır, API yanıtı
  `state='provisioned_no_release'`, `release_state='none'` ve Türkçe `deploy_hint` döner. Sağlık kontrolü
  asenkron provisioner'ın işidir; API oluşturma yanıtını health'e bağlamaz ve oluşturmayı düşürmez. Site kartı
  `active_release` boşken **"release yok"** gösterir; ilk başarılı dağıtım `tests`/`sites.accept` ile
  `release_state='deployed'` olur.
* PHP addon davranışı değişmez: docroot `/home/<site-user>/htdocs/<hostname>`, `state='pending'`.
* Host kapasitesi: her runtime 512 MiB / 1000 milliCPU zarfından pay alır (`micro` 128/250, `small` 256/500).
  Plan limiti uygun olsa bile zarf doluysa API **422** ve `code='capacity_runtime'` döner; alias bu kontrolü
  atlar. Mesaj tavanı (512/1000) ve istenen/kullanılan değerleri taşır, böylece UI bunun plan hatası değil
  kapasite hatası olduğunu söyler.
* Hostname kuralları addon/alias'ta aynıdır: global tekil, nested zone yok, alias hedefi runtime olmalı,
  alias zinciri yok.

UI sözleşmesi: alan adı sihirbazı addon adımında runtime seçimini ve kapasite uyarısını gösterir
(`static/views/domain-addon.js` → `KatmanDomainAddon.capacityWarning`); site kartı
`releaseLabel(site)` ile "release yok" rozetini basar. Metinler Türkçedir.

Canlı durum (2026-11-21): `subscription_api.py` container addon'ı kabul ediyor ve `release_state` döndürüyor;
`/ui/views/domain-addon.js` 200 servis ediliyor, `index.html` onu yüklüyor ve addon sihirbazı seçilen runtime'ı gönderiyor.

---

## 5. API yüzeyi

Mevcut kurallar korunur: bearer oturum, yazmalarda `serialize(db)` advisory lock, helper işleri `202`,
limit/durum çakışması `409`, doğrulama `422`, kapsam dışı `404`, rol hatası `403`, dört açık iş sınırı `429`.

| Method | Path | Rol | Amaç | Ana doğrulamalar |
|---|---|---|---|---|
| GET | `/subscriptions` | superadmin tümü; reseller kendi müşterileri; customer kendi | Liste (`?status=&owner_id=&reseller_id=`) | Kapsam filtresi zorunlu |
| POST | `/subscriptions` | superadmin; reseller kendi müşterisi | Abonelik (+ opsiyonel primary) oluştur | Owner aktif, plan aktif, hostname boş, reseller zarfı, idempotent `request_id` |
| GET | `/subscriptions/{id}` | kapsam | Detay + limit/kullanım | Kapsam |
| PATCH | `/subscriptions/{id}` | superadmin | `status`, `plan_id`, `resnapshot` | Limit < kullanım → 409; resnapshot audit'li |
| DELETE | `/subscriptions/{id}` | superadmin | Soft delete | `confirm=<primary hostname>`; runtime silmez |
| POST | `/subscriptions/{id}/suspend` \| `/resume` | superadmin | Askıya al / aç | Zaten o durumda → 409 |
| GET | `/subscriptions/{id}/usage` | kapsam | Sayaçlar + `approximate` bayrağı | Kapsam |
| GET | `/plans` | superadmin, reseller | Plan kataloğu | Reseller yalnız aktif planları görür |
| POST/PATCH | `/plans`, `/plans/{id}` | superadmin | Plan CRUD | `max_domains >= alt türler + 1`; `mail_only ⇒ max_sites=0` |
| GET | `/subscriptions/{id}/domains` | kapsam | Domain listesi | Kapsam |
| POST | `/subscriptions/{id}/domains` | addon/subdomain: admin+reseller; alias: müşteri (self-service açıksa) | Domain ekle | Global hostname tekilliği, `kind` şekli, parent aynı abonelikte, alt limit, docroot çakışması |
| GET | `/domains/{id}` | kapsam | Domain detayı | Kapsam |
| PATCH | `/domains/{id}` | admin/reseller; alias'ta müşteri sınırlı | DNS/mail/SSL/docroot bayrakları | Bayrak türü `kind` ile uyumlu; primary docroot değişimi runtime'a bağlı |
| DELETE | `/domains/{id}` | admin/reseller; primary yalnız superadmin | Domain sil | `confirm=<hostname>`; primary → 409 (önce terfi veya abonelik silme) |
| POST | `/domains/{id}/primary` | superadmin | Primary rolünü devret | Hedef aynı abonelikte addon, `hostname = sites.domain`, site `ready`, çalışan iş yok |
| POST | `/domains/{id}/move` | superadmin | Abonelikler arası taşı | M1'de yalnız alias; hedef abonelik aktif ve alias limiti müsait |
| GET/POST | `/domains/{id}/dns` | kapsam | Public DNS opt-in / durum | Tek etiket, apex CNAME yasak, korunan adlar, `dns_enabled` |
| GET | `/domains/{id}/tls` | kapsam | Sertifika durumu + SAN listesi | Kapsam |
| POST | `/domains/{id}/tls/reissue` | admin | Sertifikayı yeniden ver | SAN tavanı; tek reload |
| POST | `/domains/{id}/mail/enable` | admin/reseller | Mail domain aç | Abonelik `max_mail_domains`, hostname tekilliği, DKIM selector |
| GET | `/sites/{id}/domains` | kapsam | Site → hostname listesi (ek alan) | Kapsam |
| POST/DELETE | `/sites/{id}/aliases`, `/sites/{id}/aliases/{domain_id}` | admin/reseller; müşteri açıksa | Alias ekle/sil (helper tabanlı) | `nginx -T` çakışması, hedef runtime aynı abonelikte, SAN tavanı, tek reload |

**Uyumluluk shim'leri (dual-read):** `GET /sites` şekli korunur, `subscription_id`/`domain_id`/`domains_count`
eklenir. `POST /sites` eski çağıranlar için çalışmaya devam eder; `subscription_id` yoksa `legacy-default`
planıyla varsayılan abonelik + primary açar. `GET/POST /sites/{id}/public-dns` primary domain'in
`/domains/{id}/dns` yüzeyine eşlenir ve `domain_id` döner.

---

## 6. UI akışları

Mevcut tek sayfa + sekme kabuğu ve kart dili yeniden kullanılır; ikinci bir UI yazılmaz.

### 6.1 Abonelik oluşturma sihirbazı (provider)

| Adım | Alanlar | Kural |
|---|---|---|
| 1. Sahip | Müşteri seç / yeni müşteri; reseller kendi müşterisi | Customer abonelik **yaratamaz** (Plesk ile aynı) [D] |
| 2. Plan | Plan (micro/small/mail-only); plan özeti: site, domain, alias, disk, RAM | Plan limitleri düzenlenemez; override ayrı ekran |
| 3. Birincil alan adı | Hostname; "sonra ekle" seçeneği | Boş bırakılırsa 201 boş abonelik; doluysa runtime + domain 202 |
| 4. Runtime | Tür (PHP/Node/Python/.NET), profil (micro/small), docroot önizleme | mail-only'de gizlenir |
| 5. DNS / mail | DNS opt-in, mail aç/kapa | Kapalı varsayılan; Cloudflare tek CNAME |
| 6. Onay | Özet + maliyet uyarısı: "1 runtime = 1 site slotu" | `request_id` ile idempotent |

**Uygulanan hâl (2026-11-27).** Sihirbaz üç adım: (1) alan adı + plan, (2) sahip + barındırma türü
+ posta/DNS, (3) özet. Plan seçilince altında canlı önizleme kartı çıkar: kotalar
(`limits`), site başına tavanlar ve kapasite (`GET /service-plans` → `runtime`, `capacity`).
Çalışma profili plan anahtarından gelir (`plan_profile`: `small` → small, diğerleri micro);
yeni abonelik her zaman PHP 8.3 açar. Plan değerleri, havuz/rezerv ve bilinen tutarsızlıklar: `docs/service-plans.md`.

### 6.2 Abonelik listesi ve kartı

| Ekran | İçerik |
|---|---|
| Liste kolonları | Abonelik/primary adı, sahip, plan, **runtime sayısı / 6–8 bütçesi**, domain sayısı, disk (bar), durum, işlemler |
| Filtre | Durum, plan, sahip, aşım; arama hostname/müşteri |
| Kart başlığı | Primary adı, durum, plan, sahip; `Askıya al` / `Plan değiştir` / `Sil` |
| Kart gövdesi | Limit vs kullanım (site, domain, alias, disk, mailbox), primary domain, domain listesi kısayolu |
| Uyarılar | `runtime bütçesi %80`, `disk approximate`, `SAN tavanına yakın`, `reseller zarfı dolu` |

### 6.3 Alan adları listesi

| Kolon | İçerik |
|---|---|
| Alan adı | Hostname + tür rozeti (Primary/Addon/Subdomain/Alias) |
| Tür | `primary` / `addon` / `subdomain` / `alias` |
| Hosting | `Website` / `Mail-only` / `DNS-only` / `Alias` |
| Durum | Active / Pending / Suspended / Failed |
| SSL | Secured / Not secured / SAN'a dahil |
| Runtime | Site kimliği + profil; alias'ta "paylaşımlı: `<hedef>`" |
| İşlem | Yönet, DNS, Mail, Sil (primary'de kilitli) |

### 6.4 "Alan adı ekle" — üç niyet

Plesk üç ayrı düğme kullanır [D]; biz tek sihirbazda ilk adım olarak sunabiliriz (bizim iyileştirmemiz, parity değil).

| Niyet | Sorulan alanlar | Sonuç |
|---|---|---|
| **Addon** (bağımsız site) | Hostname, runtime türü/profil, docroot, DNS, mail | Yeni `sites` + `domains(kind=addon)`; maliyet: 1 runtime |
| **Subdomain** | Sol etiket, parent domain, docroot | Yeni `sites` + `domains(kind=subdomain)`; parent zone'a kayıt |
| **Alias** (ek ad) | Hostname, hedef site, 301?, mail? | Yalnız `domains(kind=alias)`; maliyet ≈ 0; "vhost, WAF ve uyku `<hedef>` ile paylaşılır" uyarısı |

Doğrulama sırası: sözdizimi → global tekillik → abonelik limiti → runtime kapasitesi → docroot/SAN çakışması.

### 6.5 Domain kartı sekmeleri

| Sekme | İçerik | Alias'ta |
|---|---|---|
| Genel | Hostname, tür, parent, sahip abonelik, docroot, runtime bağlantısı | Hedef site gösterilir |
| DNS | Opt-in durumu, CNAME/zone kaydı, hata | Salt-okunur "hedef zone" |
| SSL | Sertifika, SAN listesi, yenile | "Hedef sertifikasında SAN" |
| Mail | Mail domain, DKIM, mailbox sayısı | Yok / gizli |
| WAF & Uyku | Runtime durumu, mod | "Miras alınır" bilgisi, değiştirilemez |
| Tehlikeli | Sil / primary yap / taşı | Primary yap kapalı (409) |

### 6.6 Rol bazlı görünürlük

| Yetenek | superadmin | reseller | customer |
|---|---|---|---|
| Plan CRUD | ✓ | salt-okunur | — |
| Abonelik oluşturma | ✓ | kendi müşterisi | — |
| Abonelik plan değiştir / sil | ✓ | — | — |
| Primary oluştur / terfi / sil | ✓ | oluştur (kendi müşterisi) | salt-okunur |
| Addon / subdomain | ✓ | kendi müşterisi | `self_service` kapalıysa — |
| Alias | ✓ | kendi müşterisi | `self_service` açıksa ✓ |
| DNS opt-in | ✓ | kendi müşterisi | yalnız primary, açıksa |
| TLS reissue / mail enable | ✓ | kendi müşterisi | — |

Kural: limit veya izin yoksa düğme **gizlenir**, gri gösterilmez (Plesk davranışı [D]); admin impersonation'da
tüm kontroller görünür.

---

## 7. Migrasyon

### 7.1 İlke

**1 site → 1 abonelik + 1 primary domain.** Aynı sahibin birden çok sitesi olsa bile varsayılan olarak
birleştirilmez. Bu, kimlikleri/sahipleri korur ve geri almayı mümkün kılar; "aynı sahibin aboneliklerini birleştir"
sonraki bir ürün operasyonudur, migrasyon kısayolu değil.

### 7.2 Sıra

1. Tabloları oluştur (`service_plans`, `subscriptions`, `domains`, `subscription_usage`, `domain_dns`,
   `domain_tls`); planları seed et: `legacy-demo`, `starter`, `small`, `mail-only`.
2. **Legacy demolara** (`php-demo`, `node-demo`; `kind IS NULL`, UUID değil): birer `kind='legacy'`,
   `owner_user_id NULL`, `plan_id=legacy-demo` abonelik; primary domain `status='active'`, `zone_domain_id` kendisi.
   Müşteriye görünmez, domain operasyonu yok, kota dışı (helper'lar zaten UUID olmayanı filtreliyor).
3. **Yönetilen UUID siteler:** her site için `kind='standard'`, `owner_user_id=sites.owner_id`,
   `reseller_id` users'tan, profil `micro`/`small`. Primary domain: `hostname=sites.domain`,
   `site_id=sites.id`, `docroot` PHP için `/home/<user>/htdocs/<domain>`, konteyner için release root.
   `sites.subscription_id` ve `subscriptions.primary_domain_id` bağlanır.
4. **`site_dns` → `domain_dns`**: her satır sitenin primary domain'ine kopyalanır; `site_dns` bir sürüm boyunca
   dual-write ile kalır.
5. **`mail_domains.site_id` → `domain_id`**: hostname eşleşmesi; eşleşmeyen satır için superadmin sahipli
   `mail_only` abonelik + domain yaratılır, böylece mail satırı öksüz kalmaz.
6. `subscription_usage` mutabakat işiyle aynı SQL ile doldurulur.
7. **Hiçbir kolon/tablo düşürülmez.** `sites.domain`, `site_dns`, `mail_domains.site_id` M1 boyunca kalır.

`legacy_subscription_map(old_site_id, subscription_id, domain_id)` geri alma için yazılır.

### 7.3 Aşamalı yayın ve geri alma

| Faz | Yazma | Okuma | Geri alma |
|---|---|---|---|
| A — genişlet | Yeni tablolar dolu; yeni API hem yeni hem legacy satır yazar | Eski okumalar değişmez | Yeni tabloları düşür; legacy'ye dokunulmadı |
| B — çift okuma | Yeni API doğruluk kaynağı; legacy alanlar ayna | `GET /sites` önce `domains`, yoksa `sites.domain`; `SUBSCRIPTIONS_ENFORCE=0` | Flag'i kapat; okuma legacy'ye düşer |
| C — zorla | Kota kontrolleri abonelikte; shim'ler deprecated | UI yeni uçları kullanır; public-dns primary'ye map | Shim'ler durduğu için flag + API rollback; veri geri alınmaz |

### 7.4 Invariant'lar ve testler

1. Abonelik başına tam bir canlı primary; `subscriptions.primary_domain_id` ona işaret eder.
2. `domains.site_id` dolu ⇒ `sites.subscription_id = domains.subscription_id`.
3. `kind='alias'` ⇒ `docroot NULL`, `runtime_kind NULL`, hedef site aynı abonelikte, `parent_domain_id` hedef,
   hostname ≠ hedefin `sites.domain`'i ve ≠ örtük `www.<hedef>`.
4. `kind IN ('addon','subdomain')` ⇒ kendi `sites` satırı, türü uyumlu, docroot o site kökünün altında.
5. Hostname küçük harf A-label, global tekil, wildcard/servis etiketi yok.
6. `zone_domain_id` zincirinde ata/torun zone çakışması yok.
7. `mail_domains.domain` tekil ve `mail_enabled` ise tam bir domain'e bağlı.
8. `subscription_usage` taze recompute'a eşit (disk toleranslı).
9. `site_id`'li her canlı domain için `hostname = sites.domain`; her runtime tam bir hostname satırı sahibi.
10. Çift yazma boyunca her `site_dns` satırı 1:1 primary domain'e ve `domain_dns.hostname = domains.hostname`.

Eklenecek testler: fixture migration (2 legacy + 3 UUID + 1 subdomain + 2 alias + 1 mail-only), write parity,
RBAC matrisi, her limit için 409, her hostname kuralı için 422, "addon slot tüketir / alias tüketmez" admission
testi, alias helper'ının `nginx -T` çakışmasını reddetmesi, 6 runtime + 10 alias sığar / 9 runtime reddedilir.

---

## 8. Kapasite ve limitler

Tavan **runtime** sayısıdır, hostname sayısı değil. Bugünkü ölçüm: 4 GB VM, platform PSS ≈ 1 112 MB,
admission 512 MiB / 1000 m, steady-state **6–8 runtime** (`capacity.md`, `[Ö]`). PHP micro birim ≈ 175 MB,
konteyner micro `MemoryMax` = 192 MB (`capacity.md:611-618`).

### 8.1 Senaryolar

| Senaryo | Runtime | Hostname | Sonuç |
|---|---|---|---|
| 1 abonelik, 1 primary | 1 | 1 | Sığar; tipik başlangıç |
| 1 primary + 3 addon | 4 | 4 | Sığar (≤6–8); her addon yeni slot |
| 1 primary + 3 addon + 2 subdomain | 6 | 6 | Sığar, **üst sınırda**; burst payı daralır |
| 1 primary + 20 alias | **1** | 21 | Runtime olarak sığar; ancak apex+`www`+20 alias = 22 SAN, önerilen 20 SAN tavanını aşar → alias'ları 2 runtime'a dağıt veya SAN tavanını operatör onayıyla yükselt |
| 1 primary + 10 alias | 1 | 11 | Sığar; varsayılan alias limiti 10, tek reload'da toplanır |
| 10 addon (alias yok) | 11 | 11 | **Reddedilir**: plan 10 domain dese bile `409 capacity_runtime` |
| 6 runtime + 5 alias | 6 | 11 | Sığar; sertifika/reload maliyeti izlenir |

### 8.2 Kurallar

* Plan **hem** `max_domains` (hostname) **hem** `max_sites`/`max_addon_domains` (runtime) ifade eder.
* Admission runtime sayar; alias runtime tüketmez. Kapasite reddi ayrı kod döner (`capacity_runtime`), böylece
  operatör bunun plan hatası olmadığını anlar.
* Alias limiti sertifika ve reload içindir: varsayılan 10, sert 50 / abonelik, site başına önerilen 20 SAN.
* 4 GB'ta "10 domain" planı yalnız alias ağırlıklı satılabilir; 10 addon satılamaz. UI runtime sayısını
  bütçeyle birlikte gösterir.
* 8 GB düğümde aynı birimlerle ~20 site sığar (`capacity.md`), ancak bu M1 kapsamı değildir.

---

## 9. Riskler ve edge case'ler

| # | Durum | Karar |
|---|---|---|
| 1 | Aynı hostname iki abonelikte / DNS-mail çakışması | `domains.hostname UNIQUE (citext)` tek hakem; ikinci istek `409`. Çift yazma boyunca `site_dns`/`mail_domains` tekilliği korunur; yarışan taraf kısmi satır değil 409 alır. |
| 2 | Primary silme | Abonelik yaşarken **409**. Önce başka domain terfi eder veya abonelik silinir. Canlı abonelik primary'siz bırakılmaz. |
| 3 | Primary değiştirme | İki mevcut runtime arasında **rol takası**; vhost yeniden adlandırılmaz. Hedef aynı abonelikte addon ve `hostname = sites.domain` olmalı; subdomain hariç (zone'u parent'ta). Alias terfi edemez (409, önce addon'a çevir). |
| 4 | Domain taşıma | M1'de yalnız **alias** taşınır (satır güncelleme + tek helper işi). Addon/subdomain taşıma = yeni runtime + içerik taşıma (non-goal). Primary taşınmaz. |
| 5 | Alias zinciri / alias'a alias | Reddedilir: alias hedefi her zaman bir `site`'tır, alias satırı olamaz. |
| 6 | Punycode / IDN | Girdi U-label kabul, depo A-label; karışık alfabe/büyük harf reddedilir; UI U-label gösterir. `citext` büyük/küçük harf kopyasını engeller. |
| 7 | DNS çakışması: yönetilen zone altında addon/subdomain | Subdomain **zone yaratmaz**, parent `zone_domain_id` kullanır; addon apex kendi zone'unu sahiplenir; mevcut zone altındaysa `422 Nested zone unsupported`. |
| 8 | İç içe public ad | Cloudflare yolu tek etiket; iki seviyeli ad `422` (Total TLS ayrı proje). |
| 9 | Addon + konteyner | İzinli, **kendi** konteyneri/bridge IP'si/release root'u ile; primary konteynerini paylaşamaz. Runtime ve DB bridge havuzundan düşer. |
| 10 | Addon'un subdomain'i | İzinli; `parent_domain_id` = addon, `zone_domain_id` = addon; M1'de tek seviye. Runtime ayrı. |
| 11 | Nested subdomain (`a.b.example.com`) | M1'de zone sahibinin bir seviye altı; daha derin `422 Nested subdomain depth unsupported`. |
| 12 | Örtük `www` çakışması | CloudPanel `www.<x>`'i otomatik yaratır; aynı x için açık `www.` satırı reddedilir; `www` primary/addon için örtük kabul edilir. |
| 13 | Alias uykuyu atlar | Uyku host haritası alias hostname'lerini de yayınlamalı; yoksa istek durmuş konteynere ulaşır. Test zorunlu. |
| 14 | Sertifika / reload maliyeti | Alias değişiklikleri tek iş + tek `nginx -t`/reload; SAN tavanı; nginx cgroup reload sızıntısı izlenir. |
| 15 | Askıya alınan abonelik servis vermeye devam ediyor | Askıya alma yalnız DB durumu değil, servis davranışı olmalı: helper yönetimli vhost 503 bayrağı; konteynerde uyandırmayı da kapat. |
| 16 | Eksik disk muhasebesi | `measure --subscription` eklenene kadar disk `approximate`; admission disk yüzünden sert düşmez. |
| 17 | Plan düzenlemesi satılmış limiti değiştirir | Snapshot; plan düzenlemesi geriye yürümez; yalnız açık resnapshot. |
| 18 | Mail-only domain + DNS/SSL | Vhost yok; DNS/SSL/WAF sekmeleri gizli; MX/SPF/DKIM yalnız mail helper'ından yazılır. |
| 19 | İki reseller aynı müşteri domain'ini ister | Tekillik global; ikinci istek 409; reseller başına kapsamlanmaz. |
| 20 | Doğrudan SQL drift | `subscription_usage` mutabakatı + invariant işi; uyuşmazlık alarm + o abonelikte admission durur. |

---

## 10. Efor ve fazlar

Tahminler repo'yu bilen bir geliştirici için geliştirici-günü, ±%30. Ayrıntılı iş akışı (A–G) tasarım
dosyasında 30–40'a tamamlanır; aşağıdaki kesim görev tanımındaki faz aralıklarını kullanır.

| Faz | Kapsam | Gün | Çıkış kriteri |
|---|---|---|---|
| **1. Model + API** | Şema + backfill iskeleti, alias helper fiili, abonelik/domain API, RBAC, limit kontrolleri, dual-write, shim'ler | **10–14** | Migration fixture + canlı VM'de uygulanır; enforcement kapalı API çalışır; alias uçtan uca (vhost + SAN + reload + geri alma) kanıtlı; parity testi yeşil |
| **2. UI** | Abonelik listesi/kartı, domain listesi, üç niyetli ekleme sihirbazı, domain kartı sekmeleri, alias uyarısı, rol görünürlüğü | **8–12** | superadmin/reseller abonelik açıp domain ekleyebilir; mevcut site kartları bozulmaz; runtime vs alias maliyeti ekranda açık |
| **3. Migrasyon + sertleştirme** | Legacy/UUID backfill, `site_dns`/`mail_domains` geçişi, enforcement açma, mutabakat/invariant işleri, kapasite soak, rollback tatbikatı | **8–12** | Tüm okumalar yeni modelde; çift yazma yalnız legacy alanlarda; 6 runtime + N alias soak geçer; rollback yazılı ve denenmiş |
| **Ara toplam** | | **26–38** | |
| Entegrasyon / QA / güvenlik tamponu | Kesişen işler, negatif testler, doküman | **+2–4** | |
| **Toplam** | | **30–40** | |

Bağımlılıklar:

* Faz 1, `sites`/helper sözleşmesinin dondurulmasına bağlı (`sites.domain` asla düşmez).
* Alias helper fiili olmadan UI'daki alias akışı yazılamaz (CloudPanel'de CLI fiili yok).
* Faz 3, mail `domain_id` geçişi ve DNS `zone_domain_id` kararı olmadan kapanmaz.
* 6–8 runtime soak'u için kapasite kararı (4 GB mı 8 GB mı) netleşmiş olmalı.

M1 kesimi Faz 1 + Faz 2'nin minimum dilimiyle (liste + alias ekleme) çıkabilir; tam UI ve DNS/mail cutover
Faz 2/3'tür.

---

## 11. M1 kapsam dışı

| Kapsam dışı | Gerekçe |
|---|---|
| Faturalama, fatura, ödeme, vergi, plan marketplace, trial/proration | Plesk'te de panelde değil, billing katmanında [D]; Faz 6 |
| Sunucular arası abonelik/domain taşıma (`node_id` yok) | Tek düğüm M1; HA ayrı program |
| Runtime/docroot/release/DB/mailbox **hard delete** | Soft delete + operatör runbook'u; yanlışlıkla veri kaybı riski |
| Wildcard DNS / wildcard sertifika, LE DNS-01 otomasyonu | Açık CNAME politikası + yerel CA tam-ad doğrulaması |
| Zone sahibinin bir seviye altından derin nested subdomain | Sertifika/SAN, Total TLS ve tek etiketli DNS helper'ı |
| Domain başına WAF politikası | WAF runtime başına; alias miras alır |
| Tek runtime içinde ikinci docroot / iki uygulama | İzolasyon modeli değişir; addon kendi runtime'ını alır |
| Registrar transferi, DNSSEC, IMAP mail taşıma | Ayrı entegrasyonlar |
| Windows / IIS / MSSQL | Kalıcı Linux-only kararı (`panel-modernization-plan.md` §1.3) |
| Özel nginx direktifi, PHP sürüm değiştirme, FTP, cron paneli | Faz 1/3 işleri; bu modelin kapsamı değil |

---

## 12. Karar gerekenler

| # | Soru | Seçenekler | Öneri | Gerekçe |
|---|---|---|---|---|
| 1 | **Alias için ayrı sertifika mı?** | Ayrı vhost+cert / hedef cert'ine SAN | **SAN** (ayrı cert yok) | Ayrı vhost ikinci upstream, ikinci WAF, ikinci uyku durumu demek; SAN tek reload ile çözülür. Tavan: alias 10 (sert 50), site başına 20 SAN. |
| 2 | **Mail-only M1'de mi?** | Ertele / M1'e al | **M1'e al** | 4 GB'ta runtime slotu harcamadan mail satmak gerçek gelir; modelde `max_sites=0` ile temiz duruyor; reseller kuralı tek satır gevşetmeyle çözülür. |
| 3 | **Addon domain konteynere izinli mi?** | Yasak / yalnız PHP / kendi konteyneriyle izinli | **Kendi konteyneriyle izinli** | Ayrı docroot/isolation zaten runtime gerektiriyor; paylaşılan konteyner DB kimliği ve WAF/uyku'yu bozar. Kapasite ve DB bridge havuzundan düşer. |
| 4 | **Plan limitleri sabit mi, snapshot mı?** | Canlı plan bağı / oluşturmada snapshot | **Snapshot + açık resnapshot** | Satılmış hak sessizce değişmemeli; Plesk'in "locked" semantiğinin bizdeki sade karşılığı; enforcement tek satır okur. |
| 5 | *(ek)* DNS-only abonelik M1'de UI'da mı? | Yalnız API / minimal UI | **API + minimal UI (salt-okunur DNS durumu)** | Model aynı "no-host" yolunu kullanıyor; DNS editörü ayrı faz işi. |
| 6 | *(ek)* Aynı sahibin abonelikleri birleştirilsin mi? | Migrasyonda / sonra | **Sonra** | Migrasyonu geri alınabilir tutar; birleştirme ürün operasyonudur. |

**Kilitlenmesi gereken üç şey:** (a) alias SAN kararı ve tavanları, (b) mail-only'un M1'de olması,
(c) 6–8 runtime bütçesinin config'e taşınması. Bunlar olmadan Faz 1'in kabul kriteri yazılamaz.

---

## Appendix — Kanıt dizini

* Runtime şekli: `migrations/001_identity.sql:17`, `002_provisioning.sql:1-8`, `009_sleep.sql:8-21`, `013_waf.sql:12`.
* Provisioning domain başına: `site_helper.py:180-193, 276-297, 312-320, 364, 626-628`.
* Örtük `www` / SAN: `site_helper.py:279, 289-293`; `local_network_helper.py:203-204, 523-526`.
* Zone çakışması: `local_network_helper.py:457-478`.
* Public DNS sınırı: `site_dns_api.py:37-38, 65-86, 189-234`; `migrations/020_site_dns.sql:18-23`; `docs/cloudflare.md:35-41`.
* Mail: `018_mail_hosting.sql`; `mail_hosting_api.py:651-672`; `docs/mail-server.md:32, 140, 213`.
* DB: `db_api.py:32, 472-473`; `migrations/008_site_databases_reuse.sql`; `012_container_db.sql`.
* WAF/uyku: `waf_api.py:193-229`; `sleep_api.py:409, 442-470`.
* Limit/admission: `app.py:234-240, 382-398, 471-472, 486-501`; `php_hardening_core.py:17-59`;
  `storage_api.py:20-70`; `docs/capacity.md:7-10, 151-158, 600-620, 685-699`.
* Helper manifest: `site_helper.py:180, 272`; `local_network_helper.py:163`; `php_hardening_helper.py:712-723`.
* DDL hakkı: `docs/control-api.md:9-14`.
* Önceki niyet: `docs/panel-modernization-plan.md:45, 498, 558, 609-611`.

---

## Ek — Domain alias helper (M1 uygulama sözleşmesi)

Alias, mevcut bir site vhost'una ikinci hostname ekler; ayrı vhost, upstream,
WAF bloğu veya uyku kapısı üretmez. `/usr/local/sbin/cloudpanel-domain-alias`
yalnızca stdin'den JSON alır (`add`, `remove`, `status`); hostname argv'de
görünmez.

`add`, alias'ı hedef domain'i taşıyan her `server_name` satırına ekler ve yerel
CA ile mevcut SAN'lara alias'ı ekleyerek leaf'i yeniden imzalar (tekilleştirme,
en fazla **100 SAN**). Anahtar 0600, sertifika 0644 yazılır; `nginx -t` ve reload
sonrası döner. `remove` alias'ı vhost'tan ve SAN kümesinden çıkarır; hedef ve
diğer SAN'lar korunur, SAN değişmiyorsa sertifika yeniden imzalanmaz. Her iki fiil
idempotenttir; tekrar çağrı `server_name_added=false`, `cert_reissued=false`
döndürür. Eşzamanlı iki `add`, `flock` ile sıraya girer ve iki hostname de aynı
sertifikada SAN olarak kalır.

Yönlendirme: alias aynı vhost'a düşer; nginx Host başlığını (`$host`) korur,
uygulama ve aynı vhost'un WAF/uyku kuralları alias'ı da görür. Konteyner site
alias'ı, vhost var olduğu sürece kabul edilir; sleep `auth_request` ve WAF
marker'ları değişmeden uygulanır. Aynı vhost'un yalnızca başka bir server
bloğunda yaşayan ad (CloudPanel `www` yönlendirme bloğu) alias'a alınmaz; bu ad
için `remove` da no-op'tur.

Güvenlik: hedefe eşit alias, başka vhost'a ait hostname, başka bir zone'un
apex/parent'ı, wildcard, büyük harf ve tek etiket reddedilir. Yalnızca
`/etc/nginx/ssl-certificates/<target>.{crt,key}` kabul edilir. Her dosya
`/var/backups/cloudpanel-domain-alias/` altına yedeklenir; imzalama, `nginx -t`
veya reload hatasında vhost, sertifika ve anahtar snapshot'tan geri alınır ve
`nginx -t` yeniden çalıştırılır (rollback, kısmi durum yok). Anahtar materyali
hiçbir çıktıya yazılmaz.

## Üretim notları (2026-11-22/23)

- Müşteri bayiye **veya doğrudan yöneticiye** bağlı olabilir (migration 033, `reseller_id` NULL);
  müşteri dışı rollerde bayi yasak (`users_reseller_role_check`). Root helper'lar ve sahip kontrolleri
  bayiyi LEFT JOIN ile arar: bayi yoksa "etkin" sayılır, bayi kapatılırsa müşterileri engellenir.
- Abonelik sihirbazı: etkin müşteriler ("· doğrudan") + "+ Yeni müşteri oluştur".
- Kabul kapasitesi sunucudan: RAM×4 / CPU×4 (`provisioning.admission_limits()`).
- Alt alan adı oluşturulunca üst zone'a A kaydı eklenir (`dns_api.ensure_host_record`; builtin
  ve Cloudflare; external'da atlanır; mevcut A/AAAA/CNAME'e dokunmaz). Yanıt alanı: `dns_record`.

## Silme = sunucudan tamamen kaldırma (2026-11-23, kullanıcı kararı: arşiv yok)

Eski davranış (yalnız satır `deleted`, runtime "operatör incelemesi için" korunur) kaldırıldı.
Plesk gibi: alan adı/abonelik silinince ona ait her şey **hemen ve kalıcı** silinir; arşiv tutulmaz
(geri dönüş yalnız günlük yedeklerden).

Sıra (`subscription_api.destroy_domain`, alt öğeler önce):
1. Altındaki takma adlar ve alt alan adları (her biri aynı akışla).
2. Mail: helper `domain-delete purge` (kutular, maildir, DKIM, haritalar) → `mail_domains` satırı
   (CASCADE: kutular, takma adlar, yönlendirmeler, otomatik yanıtlar) → `webmail-apply`.
3. DNS: birincil/addon builtin bölge silinir (`cloudpanel-dns delete`, NS bölgesini asla silmez);
   alt alan adının kayıtları üst bölgeden kaldırılır. Müşterinin Cloudflare bölgesi silinmez,
   yalnız panelin bu sunucuya yazdığı A kaydı kaldırılır.
4. Site: `sites.state='deleting'` → her veritabanı için `cloudpanel-db-helper delete` →
   `cloudpanel-site-helper destroy-site <uuid>` (konteyner, `clpctl site:delete`, Linux kullanıcısı
   + ev dizini, `/opt/cloudpanel-sites/<id>`, sertifikalar, yerel ağ durumu, journal; nginx reload)
   → satırlar (`jobs`, `releases`, `site_network`, `sites` + CASCADE).
5. Alan adı satırı `deleted` + `domain.destroy` olayı; uyku host haritası yeniden yayımlanır.

Güvenlik: root helper yalnız API'nin `deleting` işaretlediği satırı siler (migration 036 durumu
ekler). Kurulumu/işi süren site 409 ile reddedilir. Başarısız silmede alan adı silinmez, site
`failed` olur; tekrar silmek kaldığı yerden devam eder (her adım idempotent). Silinen abonelikler
listede görünmez (yönetici `?status=deleted` ile görür).

Canlı doğrulama (2026-11-23): `silme-deneme.test` (PHP sitesi + mail + DNS + webmail) panelden
silindi → kullanıcı, ev dizini, vhost'lar, DKIM, maildir, bölge, sertifikalar, satırlar yok.
Veritabanı silme adımı yalnız birim testle doğrulandı (canlı testte veritabanı yoktu).
