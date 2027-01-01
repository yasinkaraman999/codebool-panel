# Üretim / HA Mimarisi ve Geçiş Planı — 50–200 Site

Durum: **tasarım + geçiş planı** (uygulama yok). Tarih: 2026-11-20.
Kaynak: salt-okuma VM örneklemesi (`panel@10.20.55.12`), `docs/capacity.md`, `docs/backups.md`,
`docs/monitoring.md`, `docs/mail-server.md`, `docs/cloudflare.md`, `docs/database-remote.md`,
`docs/php-hardening.md`, `docs/control-api.md`.

Etiketler: **[Ö]** = bu ortamda ölçüldü, **[V]** = varsayım (doğrulanmadı), **[H]** = hedef/karar.

---

## 0. Yönetici özeti

Bugünkü sistem tek VM'de çalışan bir **geliştirme** ortamıdır: 3 901 MB RAM, 2 vCPU, 30 GB disk,
2 demo site, 6–8 site steady-state tavanı. Üretim için ölçülen gerçekler şunlardır:

| Ölçüm | Değer | Kaynak |
|---|---|---|
| RAM / vCPU | 3 901 MB / 2 | [Ö] `/proc/meminfo`, `nproc` |
| Boşta kullanılan | 1 038 MB (`MemAvailable` 2 863 MB) | [Ö] 2026-11-20 11:23 |
| Platform PSS (idle) | **1 112 MB** | [Ö] `capacity.md` §2 |
| Disk | 30 GB, 12 GB dolu (%40) | [Ö] `df -h` |
| Swap | 2 047 MB, **0 kullanım** | [Ö] |
| Aktif site | 2 demo (`php.demo.test`, `node.demo.test`) | [Ö] |
| PHP sürümü çalışan | **10** (7.1–8.5), her biri ayrı master | [Ö] `systemctl` |
| nginx + WAF + pagespeed | 152 MB PSS | [Ö] |
| MariaDB | 103 MB PSS, buffer pool 512 MB, datadir 1.1 GB | [Ö] |
| PostgreSQL 16 (kontrol DB) | 36 MB PSS, mantıksal veri 7,5 MB | [Ö] `pg_database_size` |
| dockerd + containerd | 134 MB | [Ö] |
| control-api | 49 MB (cap 384) | [Ö] |
| cloudflared | 38 MB | [Ö] |
| Yedek | **yalnız local**, GFS 7/4/3, haftalık `verify` | [Ö] `backup.json` |
| WAF | global **active**, tek geçiş, 3,00 → 1,05 ms | [Ö] `capacity.md` |
| Mail | **dev-mode**, yalnız loopback 25/587/143/993, relay | [Ö] `ss -lntp` |
| Genel IP | yok; Cloudflare Tunnel | [Ö] `cloudflared.env` |

**Karar [H]:** 50 → 200 site için **site-affinity'li aktif-aktif uygulama düğümleri** (L7
yönlendirme, her site tek düğümün yerel diskine sahip) + **paylaşılan ama replike kontrol DB'si**
+ **ayrı mail/DNS çifti** + **offsite S3 yedek**. Dağıtık dosya sistemi (NFS/Gluster/CephFS)
**ilk adım değildir**; 50–200 bant genişliğinde riski faydasından büyüktür.

Neden bu: PHP `open_basedir`/FPM slice modeli POSIX dosya sistemi ve tek düğümde yerel dosya
varsayar; siteleri düğüme sabitlemek yatay ölçek sağlar, blast-radius'u tekdüğüme indirir,
kontrol düzlemini ise küçük ve replike tutar. 200 site için gereken RAM 51 GB mertebesindedir
(200 × 256 MB); 4 × 32 GB uygulama düğümü bunu %65 dolulukta karşılar.

---

## 1. Hedefler ve boyutlandırma

### 1.1 Planlama birimleri (ölçüme dayalı)

`docs/capacity.md`'deki ölçüm ve slice tavanları:

| Tür | Rezervasyon (kabul) | Sert tavan (cgroup) | Ölçülen/plan birimi |
|---|---|---|---|
| PHP micro | 128 MB | `MemoryMax=512M`, `CPUQuota=25%` | 4 × 28 MB × 1,25 = **140 MB** |
| PHP small | 256 MB | `MemoryMax=1024M`, `CPUQuota=50%` | 8 × 28 × 1,25 = **280 MB** |
| Container micro | 128 MB | 128 MB / 0,25 CPU / 64 PID | **192 MB** (margin) |
| Container small | 256 MB | 384 MB / 0,5 CPU / 64 PID | **384 MB** (margin) |

Planlamada **256 MB/site** kullanılır (karışık %70 PHP-micro, %20 PHP-small, %10 container;
ortalama ≈ 180 MB, üstüne %40 burst payı). Bu, 512 MB slice tavanının altında kalır ve
eşzamanlı burst'te OOM riskini sınırlar.

CPU: 2 vCPU'da 6–8 site **boşta** sorunsuz [Ö]; üretim planı **[V] 0,10 vCPU/site ortalama,
0,25 vCPU/site p95**, WAF + TLS + PHP için %20 pay. Yani 8 vCPU ≈ 25–50 site (yüke göre).

Disk: bugünkü 12 GB taban 2 demo ile [Ö]. Plan **[V] 2,5 GB/site** (2 GB dosya + 0,3 GB DB +
0,2 GB log/geçici), yıllık **+%20** büyüme, yerel yedek için **1,5×** ek alan.

### 1.2 50 / 100 / 200 site boyutlandırma

| Hedef | Tenant RAM (256 MB×) | vCPU (p95) | Veri diski | Önerilen topoloji |
|---|---|---|---|---|
| **50** | 12,8 GB | 12,5 | 165 GB → **500 GB** | 2 × app (8 vCPU/16 GB), 1 × DB (8/32), 1 × mail (4/8), LB çifti |
| **100** | 25,6 GB | 25 | 290 GB → **1 TB** | 4 × app (8/16), 1 × DB (12/64), 2 × mail (4/8), LB çifti |
| **200** | 51,2 GB | 50 | 540 GB → **2 TB** | 4 × app (16/32) + 1 yedek, 2 × DB (16/64), 2 × mail (8/16), 2 × DNS, LB çifti |

Düğüm başına doluluk (70% hedef, düğüm tabanı 2,2 GB app / 6 GB DB):

```
8 GB  düğüm: 0.70×8  − 2.2 = 3.4 GB tenant  → ~13 site
16 GB düğüm: 0.70×16 − 2.4 = 8.8 GB tenant  → ~34 site
32 GB düğüm: 0.70×32 − 2.8 = 19.6 GB tenant → ~76 site
```

Bu yüzden: 50 site → 2 × 16 GB (25/düğüm, %73 tenant doluluğu); 100 → 4 × 16 GB (25/düğüm,
%73; bir düğüm kaybında kalanlar sığar) veya 2 × 32 GB; 200 → 4 × 32 GB (50/düğüm, %65) +
N+1 yedek.

### 1.3 Somut VM spesifikasyonları

| Rol | 50 site | 100 site | 200 site | Not |
|---|---|---|---|---|
| **app** (nginx+WAF+PHP+Docker+control-api) | 2 × 8 vCPU / 16 GB / 250 GB NVMe | 4 × 8/16 / 250 GB | 4 × 16/32 / 500 GB (+1 yedek) | 70% RAM hedefi; `worker_processes auto` |
| **db** (PostgreSQL + MariaDB) | 1 × 8 vCPU / 32 GB / 500 GB NVMe | 1 × 12/64 / 1 TB | 2 × 16/64 / 2 TB | 200'de PG ve MariaDB ayrı çift |
| **mail** (Postfix+Dovecot+OpenDKIM+Rspamd) | 1 × 4/8 / 100 GB | 2 × 4/8 / 200 GB | 2 × 8/16 / 500 GB | PTR'li ayrı genel IP zorunlu |
| **dns** (PowerDNS) | app üzerinde | 2 × 2/4 / 40 GB | 2 × 2/4 / 40 GB | hidden primary + 2 secondary |
| **lb / ingress** | 2 × 2/4 / 40 GB | 2 × 4/8 | 2 × 4/8 | keepalived VIP veya sağlayıcı LB |
| **backup/object** | S3 (harici) | S3 | S3 + cross-region | yerel disk yedek değildir |

Disk ve IOPS:

| Katman | Boyut | IOPS hedefi | Throughput |
|---|---|---|---|
| app NVMe | 250–500 GB | ≥ 5 000 karışık | ≥ 500 MB/s |
| db NVMe | 500 GB–2 TB | **≥ 30 000** yazma (RAID10/yerel NVMe) | ≥ 1 GB/s |
| mail | 100–500 GB | ≥ 2 000 | ≥ 200 MB/s |
| yedek | S3, 1,5× veri | — | — |

Bant genişliği **[V]**: 50 site → 200 Mbit commit / 1 Gbit burst / ~10 TB/ay; 100 → 500 Mbit /
20 TB; 200 → 1 Gbit / 40 TB. Mail egress ayrı ölçülür (giden SMTP itibarı için ayrı IP).

> **Ölçüm uyarısı:** Bugünkü disk yazma 1,9 GB/s (buffered) ve 317 MB/s (direct) [Ö]; bu bir
> VM/virtio ölçümüdür, üretim IOPS garantisi değildir. Üretimde `fio` ile doğrulanmalıdır.

---

## 2. Mimari seçenekler ve karşılaştırma

### (a) Tek büyük düğüm (scale-up)

Tek 32–64 GB VM; tüm roller üzerinde. Avantaj: en basit, en düşük gecikme, dosya tutarlılığı
sorunsuz. Dezavantaj: tek arıza noktası; bakım penceresi = kesinti; 200 site için tek noktada
~51 GB tenant + DB + mail = 64 GB üstü, yükseltme de kesintili. **Verdict:** 25–30 siteye kadar
geçici; 50+ için kabul edilemez.

### (b) Aktif-pasif (keepalived/VRRP + replike depolama/DB)

İki özdeş düğüm; VIP aktifte, pasif bekler. Avantaj: basit failover, tek yazma noktası (split-brain
kolay önlenir), lisans/uygulama değişikliği gerekmez. Dezavantaj: kapasitenin yarısı boşta;
failover süresi VRRP + servis açılışı + DB promote ile 30–120 s; dosya senkronu (DRBD/rsync)
kırılgan; 200 site için 2 × 64 GB gerekir → maliyet yüksek.

### (c) Aktif-aktif uygulama düğümleri + L4/L7 (önerilen)

Birden çok app düğümü LB arkasında; DB ve depolama paylaşımlı/replike. İki alt-varyant:

- **c1 — paylaşımlı dosya sistemi:** NFS/Gluster/CephFS tüm düğümlere aynı ağacı verir; her site
  her düğümde çalışabilir. Artı: gerçek aktif-aktif, taşıma yok. Eksi: POSIX kilit/performans
  sorunları, `open_basedir` + NFS gecikmesi, tek depolama arızası tüm siteleri vurur, 200 sitede
  NFS sunucusu yeni SPOF olur.
- **c2 — site-affinity (site→düğüm sabitleme):** her site deterministik olarak bir düğüme atanır; LB hostname'e
  göre L7 yönlendirir (`map $host`), dosyalar düğümde **yerel NVMe**'de kalır. Artı: dağıtık FS
  yok, PHP davranışı birebir korunur, blast-radius tek düğüm, yatay ölçek doğrusal. Eksi: düğüm
  arızasında o düğümdeki siteler taşınana kadar (rsync + DNS/LB güncellemesi) düşer; kapasite
  dengesi site taşıma ile yapılır.

**Öneri [H]: (c2) + paylaşılan kontrol DB + ayrı mail/DNS.** 50 sitede 2, 200 sitede 4+1 app
düğümü. Site taşıma (`rsync` + `pg_dump/mariadb-dump` + LB map) otomatikleştirilir; hedef
taşıma süresi 50 GB site için < 15 dk.

### (d) Yönetilen servisler vs kendi barındırma

| Bileşen | Yönetilen (ör. RDS/Cloud SQL, S3, managed Redis) | Kendi barındırma |
|---|---|---|
| Kontrol DB (PG) | Kolay PITR, otomatik failover; maliyet yüksek, ağ gecikmesi | Patroni + etcd, tam kontrol, düşük maliyet, operasyon yükü |
| Site DB (MariaDB) | Genelde MariaDB yok; PG'e taşıma gerekir | Primary/replica + GTID, site başına DB modeli korunur |
| Dosya/objekt | S3: yedek/statik için ideal | PHP için POSIX gerekir; S3 doğrudan uygun değil |
| Mail | Çoğu sağlayıcı teslim/itibar yönetir | PTR, IP ısıtma, spam itibarı operatörde |
| DNS | Cloudflare/Route53 | PowerDNS + DB replikasyonu |

**Öneri [H]:** DB'ler self-hosted (MariaDB site başına DB modeli korunur, PG Patroni), **yedek
ve statik/asset katmanı yönetilen S3**, DNS edge'de Cloudflare + otorite PowerDNS, mail
self-hosted ama **ayrı düğüm ve ayrı IP** ile. Tam yönetilen DB'ye geçiş, mevcut `site_databases`
ve `GRANT` modelini yeniden yazmayı gerektirir; 50–200 ölçeğinde erken optimizasyon olur.

### Karşılaştırma matrisi

| Kriter | (a) tek düğüm | (b) aktif-pasif | (c2) aktif-aktif affinity | (d) yönetilen |
|---|---|---|---|---|
| Erişilebilirlik | tek nokta | iyi (30–120 s) | iyi (düğüm başına) | en iyi |
| Yatay ölçek | yok | yok | **doğrusal** | sınırlı |
| Dosya tutarlılığı | sorunsuz | DRBD/rsync riski | **sorunsuz (yerel)** | N/A |
| Operasyon yükü | düşük | orta | orta-yüksek | düşük |
| Maliyet (200 site) | düşük ama kesinti | yüksek (2×) | **orta** | en yüksek |
| 50→200 uygunluk | hayır | kısmi | **evet** | evet (DB hariç) |

---

## 3. Durum ayrıştırma (state separation)

| Durum | Nerede | Strateji | Tutarlılık | Failover | Split-brain önleme |
|---|---|---|---|---|---|
| **Kontrol DB (PostgreSQL)** | db düğümü | Patroni + 3× etcd; streaming replikasyon (1 sync) | Güçlü (sync commit) | Patroni otomatik promote, 30–60 s | etcd quorum; `pg_rewind`; eski primary fencing (`pg_stop`) |
| **Site DB'leri (MariaDB)** | db düğümü | primary/replica, GTID, semi-sync; 100+ sitede 2 shard | Site başına güçlü; shard içi async | Manuel/orkestre promote + VIP/DNS | Tek yazma uç noktası; `read_only` + `super_read_only`; fencing |
| **Site dosyaları** | app düğümü yerel NVMe | Site-affinity; gece `restic` → S3; taşımada rsync | Dosya bazında son-yazma kazanır | Düğüm arızası: son yedekten geri (RPO 1 sa) | Aynı site iki düğümde çalışmaz (LB map tek sahip) |
| **Mail (vmail/Maildir)** | mail düğümü | `doveadm sync` çift yönlü veya DRBD; MX tek öncelik | Maildir seviyesinde | VIP/MX ikincile, 1–5 dk | Tek aktif MX; ikinci `read-only` IMAP |
| **Docker ağları** | app düğümü | Düğüm başına ayrı `/24` (ör. 172.30.**N**.0/24), `cpsites0` | Yerel | Site taşınca yeni düğümde yeniden yaratılır | Subnet çakışması yasak; IP defteri node-scoped |
| **Oturumlar** | app + Redis | Redis replica + Sentinel, ya da imzalı cookie (stateless) | Eventual | Sentinel promote, 10–30 s | Sentinel quorum; uygulama `retry` |
| **Sertifikalar** | app düğümleri | ACME DNS-01 (Cloudflare), merkezi depo + dağıtım | Sonuçta tutarlı | Her düğüm kendi yeniler; merkezden çekebilir | Aynı ada iki issuance yok (kilit) |
| **PowerDNS** | dns çifti | hidden primary + 2 secondary, PG replikasyonu | Sonuçta tutarlı (AXFR/IXFR) | Secondary zaten cevap verir | Primary tekil; yazma yalnız primary |
| **Yedekler** | S3 + yerel | restic/zstd+AES; GFS; object lock | Bağımsız | Yedekten restore | Tek yazıcı (zamanlanmış iş kilidi) |
| **Secrets/CA** | Vault veya şifreli dosya | `backup.key`, `totp.key` bugünkü model [Ö] | Güçlü | Vault HA veya offline kopya | Tek kaynak; rotasyon |

Kurallar:

- **PostgreSQL** kontrol düzleminin tek doğruluk kaynağıdır; MariaDB site verisi ayrı kalır
  (bugünkü ayrım korunur [Ö]).
- **Site DB'leri ile kontrol DB'si asla aynı düğümde tek başına bırakılmaz**; 50 sitede
  birlikte olabilir ama ayrı örnek/ayrı yedek zinciri zorunlu.
- **Fencing olmadan otomatik promote yok.** Ağ bölünmesinde eski primary `read_only` +
  VIP düşürülür; aksi halde iki primary kabul edilmez.
- **Dosya ve DB aynı ana değildir:** site taşımada önce DB dump, sonra dosya rsync, sonra LB
  map; sıra sabittir.

---

## 4. Ağ tasarımı

### 4.1 Adresleme

| Amaç | 50 site | 200 site |
|---|---|---|
| app genel IPv4 | 2 | 5 |
| ingress VIP | 1 (keepalived) veya sağlayıcı LB | 1 |
| mail genel IPv4 | 1 (PTR zorunlu) | 2 (MX + yedek) |
| DNS | app üzerinde | 2 ayrı IP |
| IPv6 | /64 (web + mail AAAA) | /64 |
| özel ağ | 10.0.0.0/24 (app↔db) | 10.0.0.0/24 + ayrı mail/DNS |

VIP notu: `keepalived` VRRP **aynı L2 ağında** çalışır. Bulut sağlayıcı VRRP'ye izin
vermiyorsa (çoğu vermez) ya sağlayıcı floating IP/LB kullanılır ya da BGP anycast. **[H]**
Sağlayıcı LB + iki ingress düğümü; VRRP yalnızca L2 erişimi varsa yedek plan.

### 4.2 Cloudflare: proxy / tunnel / doğrudan

| Trafik | Yol | Karar |
|---|---|---|
| HTTP/HTTPS (web) | Cloudflare proxy (orange) → origin 443, Full (Strict) + Authenticated Origin Pulls | **[H]** proxy; DDoS/WAF kenarda |
| Yönetim paneli | VPN veya Tunnel (`cloudflared`), genel port yok | **[H]** tunnel/VPN |
| Mail (25/465/587/143/993) | **Doğrudan genel IP**, proxy yok, PTR'li | **[H]** zorunlu |
| DNS otorite | 53 tcp/udp doğrudan (veya Cloudflare secondary) | **[H]** PowerDNS + Cloudflare secondary |
| Acil origin erişimi | Tunnel fallback | opsiyonel |

Cloudflare proxy'nin bedeli: gerçek istemci IP'si `CF-Connecting-IP`/`X-Forwarded-For` ile
alınmalı, fail2ban ve rate limit buna göre; origin yalnız Cloudflare IP aralıklarına açılır
(mail/DNS hariç).

### 4.3 Güvenlik duvarı matrisi

| Kaynak → Hedef | Port | İzin |
|---|---|---|
| Internet → ingress LB | 80, 443 tcp/udp | allow (Cloudflare aralıkları tercih) |
| Internet → mail | 25, 465, 587, 143, 993 | allow (yalnız mail IP) |
| Internet → DNS | 53 tcp/udp | allow |
| Internet → herhangi | 22, 3306, 5432, 6379, 2375, 8080, 18080 | **deny** |
| Yönetim VPN → app/db | 22, 8443 | allow |
| app → db | 5432, 3306 | allow (özel ağ) |
| app → mail | 587 | allow (submission, SASL) |
| app → S3 | 443 | allow |
| monitoring → tümü | 9100, 9113, 9187, 9152 | allow (pull) |
| db → db | 5432, 3306, 2379/2380 (etcd) | allow |
| container ağı `cpsites0` | 3306 → 172.30.0.1 | yalnız köprü içi [Ö] |

Ek: `fail2ban` SSH/SMTP/IMAP, `nftables` default-drop, `ufw` yerine nftables set'leri (200
sitede kural sayısı sabit kalmalı; site başına kural yazılmaz).

### 4.4 DDoS, TLS, rate limit

- **DDoS:** L3/4 Cloudflare; L7 için WAF + rate limit (IP + path). Origin'de `limit_req`
  (genel 20 r/s, PHP 10 r/s, login 5 r/m) ve `limit_conn` (50/IP). Mailde `postscreen`/
  `smtpd_client_rate_limit`.
- **TLS:** Kenarda Cloudflare Universal/Advanced; origin'de Cloudflare Origin CA veya ACME
  DNS-01. Site sertifikaları için ACME DNS-01 (wildcard yok, her ad ayrı — mevcut tunnel
  modeliyle uyumlu [Ö]). HSTS, TLS 1.2+, OCSP stapling.
- **Mail TLS:** 465 implicit TLS, 587 STARTTLS zorunlu, 143 STARTTLS, 993 TLS; MTA-STS +
  DANE opsiyonel, DMARC zorunlu.

---

## 5. Dağıtım ve yükseltme

### 5.1 Artefakt akışı

```
git tag → CI (test + build) → imza (cosign) → S3 artefakt
   → düğüm çeker (pull) → doğrular (digest) → atomik symlink/unit değişimi
```

- Kontrol API: sürümlü Python paketi/wheel + systemd unit; imaj kullanılıyorsa **digest pin**.
- Site konteynerleri: `image@sha256:...` zorunlu; `latest` yasak; bugünkü `--pull=never`
  davranışı korunur (imaj önceden dağıtılır) [Ö].
- Statik asset/CDN: S3 + Cloudflare; origin'e dokunmadan yayın.

### 5.2 Kontrol API blue-green

1. Yeni sürüm ikinci portta (`18082`) ikinci unit olarak başlar.
2. `/healthz` + migration sürümü + smoke (read-only uçlar) kontrol edilir.
3. nginx upstream atomik flip (`least_conn`, `backup` eski).
4. 30 dk gözlem; hata oranı eşiği aşılırsa upstream geri alınır.
5. Eski unit 24 saat sonra kapatılır.

### 5.3 nginx rolling

Düğüm başına: LB'de ağırlık 0 → mevcut bağlantılar boşalır (`keepalive_timeout` kadar bekle) →
`nginx -t` → `systemctl reload` → health check → ağırlık geri. Aynı anda tek düğüm; WAF
kural değişiminde önce **canary düğüm** 24–48 s soak.

### 5.4 DB migration (expand/contract)

Mevcut şema sürümü **19** [Ö]. Kural:

1. **Expand:** yeni kolon/tablo/index ekle (nullable, default'suz veya `NOT VALID`).
2. **Backfill:** arka plan işi, batch, idempotent.
3. **Dual-write/dual-read:** yeni kod eski+yeni yazar; okuma yeni.
4. **Cutover:** feature flag; eski yol kapatılır.
5. **Contract:** eski kolon/tablo ayrı sürümde düşürülür (en az 1 hafta sonra).

Geri dönüş: her adım geri alınabilir; `DROP` geri alınamaz olduğu için en sona bırakılır.
Migration `schema_version` kilidi ile tek düğümde çalışır; uygulama sürümü şema sürümünden
küçükse başlamaz.

### 5.5 WAF / CRS, sertifika, drift

- **WAF/CRS:** yeni CRS sürümü önce canary app düğümünde, `SecRuleEngine DetectionOnly`
  24 s; FP oranı < %0,5 ise enforce; sonra diğer düğümler. Mevcut `cloudpanel-waf-soak`
  mekanizması ve host+URI süreli istisna modeli korunur [Ö].
- **Sertifika:** ACME DNS-01, 30 gün kala yenile, deploy hook ile reload; < 14 gün alarm.
- **Drift:** bugünkü `GET /admin/reconcile` salt-okunur raporu [Ö] saatlik çalışır ve
  **fark > 0 ise alarm** üretir; config yönetimi Ansible (check mode) ile, elle değişiklik
  yasak. PHP hardening reconcile timer'ı model olarak kullanılır [Ö].

---

## 6. Operasyon

### 6.1 İzleme ve alarm

- **Mevcut:** `cloudpanel-metrics` exporter + PostgreSQL `alerts`/`alert_ack` + HMAC webhook
  (varsayılan kapalı) [Ö]. Bu korunur.
- **Eklenecek [H]:** Prometheus çifti (veya Grafana Cloud `remote_write`), `node_exporter`,
  `postgres_exporter`, `mysqld_exporter`, `blackbox_exporter` (HTTP/TLS/SMTP), Alertmanager →
  PagerDuty/Opsgenie + e-posta (relay üzerinden).
- **Kritik kurallar:** mem > %70 (15 dk), disk > %75, inode > %80, load1 > vCPU, 5xx > %1
  (5 dk), p95 > 2 s, DB replikasyon lag > 30 s, backup yaşı > 26 s [Ö eşik], sertifika
  < 14 gün, WAF blok oranı > %35 (mevcut `waf_fp_spike` [Ö]), OOM kill > 0.
- **Sentetik:** her site için 1 dk'da bir HTTPS + içerik hash kontrolü; mail için 5 dk'da bir
  SMTP banner + AUTH + teslim testi (dış hesaba).

### 6.2 Log

`journald` (kısa) → Vector/Fluent Bit → Loki (30 gün) + S3 (1 yıl, şifreli). Site başına
nginx erişim logu ayrı; PII maskeleme; 200 sitede log hacmi **[V] 5–20 GB/gün**. Merkezî
toplama olmadan düğüm arızasında log kaybolur — kabul edilmez.

### 6.3 Yedekleme ve RPO/RTO

| Katman | Yöntem | RPO | RTO | Offsite |
|---|---|---|---|---|
| Kontrol DB (PG) | WAL arşivi + günlük base backup, PITR | **5 dk** | 30 dk | S3, object lock |
| Site DB (MariaDB) | binlog + günlük dump, haftalık `verify` | 15 dk | 1 sa | S3 |
| Site dosyaları | saatlik `restic` artımlı | 1 sa | 2–4 sa | S3 |
| Mail | `doveadm sync`/DRBD + günlük | 15 dk | 1 sa | S3 |
| Config/secrets | Git + şifreli kasa | 0 | 15 dk | ayrı bölge |
| Tam DR | Yukarıdakiler + IaC | 1 sa | 4–8 sa | — |

Mevcut yedek: zstd + AES-256-CBC (PBKDF2 200k), GFS 7/4/3, `verify` [Ö]. **Eksik olan tek
şey offsite** [Ö]; S3 object lock + ayrı hesap/region zorunlu.

### 6.4 DR runbook (özet)

1. **İlan:** SEV1, olay komutanı, durum sayfası.
2. **Dondur:** otomatik deploy/promote kapat (`maintenance` bayrağı).
3. **Sıra:** DNS/LB → kontrol DB → app düğümleri → site DB → dosyalar → mail → doğrulama.
4. **Doğrula:** health, 10 örnek site, DB yazma, mail gönder/al, sertifika, yedek tazeliği.
5. **Geri dönüş:** eski ortam 7 gün sıcak; DNS TTL 300 s.
6. **Kapanış:** timeline, kök neden, aksiyon.

Çeyrekte bir **restore tatbikatı** (ör. tek site + kontrol DB) zorunlu; tatbikatsız yedek
"yedek" sayılmaz.

### 6.5 Nöbet, kapasite, güvenlik

- **On-call:** 1 primer + 1 sekonder, haftalık rotasyon; SEV1 15 dk ack, SEV2 1 sa.
- **Kapasite:** düğüm başına %70 RAM / %75 disk alarmı; yeni site kabulü rezervasyonla
  (mevcut atomik kota modeli [Ö]); düğüm ekleme eşiği %65.
- **Güvenlik tabanı:** CIS L1, SSH anahtar + 2FA (panelde mevcut [Ö]), root login kapalı,
  `unattended-upgrades`, `auditd`, imza doğrulama (cosign), imaj taraması (Trivy),
  secret'lar Vault/şifreli dosya (bugünkü 0600 modeli [Ö]), sudoers'ta tam argv [Ö],
  aylık erişim gözden geçirmesi, WAF + fail2ban + rate limit birlikte.

---

## 7. Geçiş runbook'u (bu VM'den üretime)

### 7.1 Envanter (D-14)

- Siteler, kullanıcılar, DB'ler, cron, TLS, DNS kayıtları, mail hesapları/alias, kota.
- Trafik profili (p95 RPS, egress), en büyük 20 site, bağımlılıklar (SMTP relay, API).
- Mevcut durumdan çıkarılacaklar: 10 PHP sürümü, `pm.max_children=250` genel ayarı,
  çakışan PG config'i (`postgresql.conf` vs `auto.conf`) [Ö] — üretimde tek kaynak.

### 7.2 Hazırlık (D-10 … D-2)

1. Hedef düğümler + LB + S3 + monitoring kurulur; IaC ile.
2. TLS: ACME DNS-01 hesabı, origin sertifikaları; mail için PTR sağlayıcıdan **önce** alınır.
3. Mail: yeni IP'de PTR/rDNS, `A`, `MX`, SPF, DKIM (yeni selector), DMARC `p=none`.
4. Yedek: offsite S3 bucket + object lock + restore testi.
5. DNS TTL **300 s**'ye düşürülür (en az 48 s önce).

### 7.3 Dondurma ve senkron (D-1 … D0)

1. Yazma dondur (`maintenance`), cron/queue durdur.
2. `rsync` 2 geçiş (dry-run + delta), `pg_dump`/`mysqldump` + GTID/binlog konumu.
3. Hedefe restore; satır sayısı + checksum + `verify` karşılaştır.
4. Son delta: binlog uygula, dosya `rsync --delete` tekrar.

### 7.4 DNS/MX kesme sırası (önemli)

1. **PTR/rDNS** (sağlayıcı; geri alınamaz, en önce).
2. Mail `A` + `MX` (düşük öncelikli yeni, eski yüksek öncelikli 7 gün).
3. SPF (iki IP'yi de içerir) → DKIM yayınla → DMARC `p=none` (2 hafta) → `quarantine`.
4. Web: Cloudflare proxy açık, origin yeni LB; DNS A/AAAA güncelle.
5. Yönetim: tunnel/VPN yeni düğüme.

### 7.5 Doğrulama

- 20 örnek site: HTTP 200/301, TLS zinciri, form POST, DB yazma, upload.
- Mail: inbound 25, submission 587 AUTH, IMAPS, DKIM `pass`, SPF `pass`, DMARC, `mailq` boş.
- Yedek: yeni ortamda ilk yedek + `verify`; alarm üretimi testi.
- Kapasite: 1 saat soak, p95, 5xx, OOM, DB lag.

### 7.6 Geri dönüş

DNS TTL 300 s olduğu için geri dönüş < 10 dk. Eski düğüm **7 gün** kapatılmaz; yazma
dondurulduktan sonra yeni veri varsa ters senkron (`pg_dump`/binlog) yapılır. Mail'de eski MX
7 gün ikincil kalır; PTR geri alınana kadar giden mail yeni IP'den çıkar (itibar için).

### 7.7 Kapatma (D+14)

Eski VM snapshot + son yedek; 30 gün sonra sil. Envanter ve DNS kayıtları tek kaynağa
indirilir; runbook güncellenir.

---

## 8. Maliyet ve efor (kaba)

Varsayım [V]: Avrupa bulut, 2026-11, EUR/ay, vergi hariç; NVMe dahil.

| Kalem | 50 site | 100 site | 200 site |
|---|---|---|---|
| app düğümleri | 2 × 30 = 60 | 4 × 30 = 120 | 5 × 60 = 300 |
| db düğümleri | 1 × 50 = 50 | 1 × 110 = 110 | 2 × 180 = 360 |
| mail | 1 × 12 | 2 × 12 = 24 | 2 × 35 = 70 |
| LB/ingress | 2 × 8 = 16 | 2 × 12 = 24 | 2 × 20 = 40 |
| S3 + trafik | 15 | 30 | 60 |
| Cloudflare | 25 | 25 | 200 (Business/Enterprise) |
| monitoring/log | 0–20 | 20 | 50 |
| **Toplam (yaklaşık)** | **~180–200** | **~350–370** | **~1 050–1 150** |

Efor (1 kıdemli DevOps + yarı zamanlı backend):

| Aşama | Süre | Efor |
|---|---|---|
| Faz 0 — envanter, IaC, offsite yedek, static IP | 2 hafta | 1,0 FTE |
| Faz 1 — 50 site (2 app + DB + mail + LB) | 4–6 hafta | 1,0 FTE |
| Faz 2 — 100 site (3 app, PG Patroni, MariaDB replika) | 4–6 hafta | 1,0 FTE |
| Faz 3 — 200 site (4+1 app, shard, DR tatbikatı) | 6–8 hafta | 0,7 FTE + on-call |

### 3 adımlı yol haritası (50 siteye güvenli)

**Adım 1 (0–4 hafta) — Tek düğümü üretime hazırla:** 16 GB'a yükselt, statik IP + PTR,
offsite S3 yedek + restore testi, mail public mod + TLS + DKIM/SPF/DMARC, monitoring +
Alertmanager. Çıktı: **~20 site** güvenli, tek nokta riski kabul edilmiş.

**Adım 2 (5–10 hafta) — Yatay:** 2. app düğümü + LB, site-affinity map, PG replika
(Patroni 3 düğüm), MariaDB replica, Redis Sentinel. Çıktı: **50 site**, düğüm arızasında
etkilenen site sayısı yarıya iner, RTO < 15 dk.

**Adım 3 (11–16 hafta) — Otomasyon ve DR:** otomatik site taşıma, WAF canary, migration
expand/contract otomasyonu, çeyreklik DR tatbikatı, kapasite alarmları. Çıktı: **100–200
site** için tekrarlanabilir düğüm ekleme; 200'e çıkış aynı modelin kopyası.

---

## 9. Yapılmayacaklar listesi

1. **200 siteyi tek düğümde barındırma.** 51 GB tenant + DB + mail tek noktada; bakım =
   kesinti, arıza = tüm müşteriler.
2. **Mail'i aynı düğümde 200 site için çalıştırma.** Giden IP itibarı, PTR, spam geri
   dönüşü web'i de vurur; mail ayrı IP/düğüm olmalı.
3. **PITR'siz tek MariaDB.** Binlog + günlük dump + doğrulanmış restore olmadan üretim
   DB'si işletme; "dump var" yedek değildir.
4. **WAF'ı tek savunma sanmak.** WAF + yama + rate limit + fail2ban + least privilege +
   güncel CRS birlikte; WAF tek başına RCE/0-day durdurmaz.
5. **İlk adımda NFS/Gluster/CephFS'e geçmek.** 50–200 sitede yeni SPOF ve POSIX kilit
   riski; site-affinity daha güvenli ve daha hızlı.
6. **Fencing olmadan otomatik DB promote.** Ağ bölünmesinde iki primary = veri kaybı.
7. **VRRP'yi sağlayıcı desteklemiyorsa zorlamak.** Yüzen IP/LB/BGP kullan.
8. **Mail'i Cloudflare proxy arkasına almak.** 25/465/587 proxy'lenmez; PTR'li doğrudan IP.
9. **`latest` etiketi veya pinsiz konteyner.** Digest pin; imza doğrulama.
10. **Yalnız yerel yedek.** Aynı disk/düğüm = yedek değil; offsite + object lock.
11. **Sırları repoya/git'e koymak.** 0600 dosya/Vault; token rotasyonu.
12. **10 PHP sürümünü × `pm.max_children=250` ile üretime taşımak.** Sürüm başına havuz
    şişmesi; yalnız kullanılan sürümler, ölçülmüş `max_children`.
13. **Joker DNS + tek sertifika.** Her ad açık kayıt; wildcard yok (mevcut model [Ö]).
14. **Tatbikatsız DR.** Çeyreklik restore testi yoksa RTO bilinmiyordur.

---

## Ek A — Varsayımlar ve doğrulanması gerekenler

| Varsayım | Değer | Nasıl doğrulanır |
|---|---|---|
| Site başına disk | 2,5 GB | Mevcut müşteri örneklemi, `du` |
| Site başına RAM | 256 MB (burst dahil) | 30 gün p95 cgroup `memory.peak` |
| CPU/site | 0,10 ort / 0,25 p95 | Üretim öncesi soak |
| Trafik | 200 Mbit/50 site | Egress ölçümü |
| Mail hacmi | 50 site ~50k mail/gün | Mevcut relay logları |
| IOPS | DB 30k | `fio` ile doğrulama |
| Cloudflare proxy | Tüm web | İstemci IP/rate limit testi |
| Maliyet | §8 tablosu | Sağlayıcı teklifi |

## Ek B — Açık riskler

1. **Tek DB düğümü 50 sitede SPOF** — Adım 2'de replika zorunlu.
2. **Site-affinity taşıma manuelse RTO büyür** — Adım 3'te otomasyon.
3. **Cloudflare bağımlılığı** — bypass/rollback için doğrudan origin IP'leri saklı, ama
   DDoS'a açık; acil mod prosedürü yazılmalı.
4. **Mail IP itibarı sıfırdan** — ısıtma planı (günlük hacim kademeli), feedback loop.
5. **Mevcut config çelişkileri** (PG iki dosya, global `max_children`) — üretime taşınmadan
   tekilleştirilmeli.
