# Kapasite Modeli ve Güvenli Varsayılan Limitler — 4 GB VM

Ölçüm tarihi: 2026-11-19, VM `panel@10.20.55.12`, uptime ~6 dk (temiz açılış).
Bu belge **salt-okuma** ölçümlere dayanır: hiçbir servis yeniden başlatılmadı, yapılandırma
değiştirilmedi, site oluşturulmadı. Yük testi yalnızca mevcut `php.demo.test` üzerinde koştu.

> **Güncel karar (2026-11-20): steady-state üst sınır 6–8 site, %70 hedefiyle.**
> Bu belgedeki §3–§8 ve "Ölçüm 2/3" tabloları **eski ölçümdür** (ortalama yüke dayalı,
> burst payı yok). Tarihsel kanıt olarak korunur; kapasite tavsiyesi için son bölüm
> [Kapasite düzeltmesi — steady-state 6–8 site](#kapasite-düzeltmesi--steady-state-68-site-burst-payı)
> geçerlidir. Bölünme nedeni: PHP micro slice `MemoryMax=512M`; 10 × 512 MB = **5 120 MB**,
> 3 901 MB kullanılabilir RAM'in üzerindedir.

---

## 1. Donanım ve temel gerçekler

| Kalem | Değer |
|---|---|
| RAM toplam | 3 901 MB (`MemTotal` 3 995 556 kB) |
| vCPU | 2 (`worker_processes auto` = 2 nginx worker) |
| Swap | 2 047 MB, **kullanım 0 MB** (açılışta 512 kB'e dokundu, sonra 0) |
| Disk | 30 GB ext4 (LVM), 9,6 GB dolu → **19 GB boş (%34)** |
| Disk yazma | 1,9 GB/s (`dd oflag=direct`, 512 MB) |
| Disk okuma | 317 MB/s (direct) / 5,4 GB/s (page cache) |
| cgroup | v2, `memory`/`cpu`/`pids` controller açık |
| Açılış boşta | `MemAvailable` ≈ 2 786 MB, load1 ≈ 0,14, CPU %3–6 |

### Ölçüm yöntemi
- **PSS** (`/proc/<pid>/smaps_rollup` → `Pss`) kullanıldı, **RSS değil**. RSS, nginx ve PHP gibi
  `fork`/COW kullanan süreçlerde aynı sayfayı 3 kez sayar: toplam RSS 1 887 MB, toplam PSS
  **1 112 MB**. Gerçek tüketim PSS'tir; `free -m` ile uyumludur (3901 − 2786 = 1 115 MB).
- Yük testi macOS'tan `curl` ile sürüldü, örnekleme VM'de 3 sn aralıkla yapıldı.

---

## 2. Bileşen bazında ölçüm (boşta, PSS)

| Bileşen | PSS (MB) | cgroup `memory.current` | Not |
|---|---|---|---|
| nginx master + 2 worker (**WAF + pagespeed**) | **152** | 195 MB (peak 223 MB) | master 49, w1 56, w2 58 |
| varnish (`cache-main`) | **87** | 121 MB | **istek yolunda değil** (bkz. §5) |
| mariadbd | 103 | 123 MB | buffer pool 512 MB henüz ısınmadı |
| dockerd + containerd | 134 | 125 / 66 MB | |
| container `node-demo` | 65 | 78 MB (cap 128 MB) | 75,6 MiB RSS |
| control-api (uvicorn) | 49 | 69 MB (cap 384 MB) | |
| cloudflared | 38 | 53 MB | |
| php-fpm master × 10 (7.1–8.5) | **250** | 22–46 MB/versiyon | sıfır istek için |
| clp-php-fpm master × 2 | 15 | 31 MB | |
| postgresql 16 | 36 | 37 MB (cap 256 MB) | veri 113 MB |
| fail2ban | 23 | 31 MB | |
| multipathd | 23 | 22 MB | |
| pdns | 16 | 17 MB (cap 128 MB) | |
| journald | 11 | 70 MB | disk 75,6 MB |
| redis | 6 | 7 MB | |
| systemd/udev/logind/resolved/networkd | ~30 | ~40 MB | |
| postfix, proftpd, chrony, cron, memcached, polkit, udisks, ModemManager, unattended | ~50 | ~70 MB | |
| **Toplam** | **≈ 1 112** | | |

### nginx / WAF bellek yapısı
`smaps_rollup` ayrıştırması (worker başına):

```
nginx: worker  Rss 154 MB  Pss 56 MB  Shared_Dirty 130 MB  Anon 140 MB  Private_Dirty 10 MB
nginx: master  Rss 137 MB  Pss 49 MB  Anon 136 MB
```

- ModSecurity + CRS + pagespeed kuralları ~**130 MB ortak (COW)** bellek tutuyor; master ile
  worker'lar bunu paylaşıyor, worker başına yalnız **+10–14 MB** özel bellek ekleniyor.
- Yani 3. worker ≈ +10 MB, 4. worker ≈ +10 MB. WAF'ın bellek maliyeti worker sayısıyla
  **neredeyse sabit**; CPU maliyeti ise her istekte ödeniyor (§4).

### Veritabanı ayarları (yapılandırılmış)
| Ayar | MariaDB | PostgreSQL 16 |
|---|---|---|
| buffer pool / shared_buffers | 512 MB (`instances=8`) | 64 MB |
| bağlantı | `max_connections=512` | 20 |
| oturum başına | sort 8M + join 8M + read_rnd 16M + read 2M | work_mem 2M |
| geçici tablo | tmp_table 128M / heap 128M | temp_buffers 8M |
| log | `innodb_log_file_size=1G` | wal_buffers 2M |
| diğer | key_buffer 128M, table_open_cache 2048 | maintenance_work_mem 32M, effective_cache_size 4G (default) |

PG'nin düşük değerleri `/var/lib/postgresql/16/main/postgresql.auto.conf` (ALTER SYSTEM) ile
geliyor; `/etc/postgresql/16/main/postgresql.conf` hâlâ 128 MB / 100 bağlantı yazıyor — **iki
dosya çelişiyor**, yürürlükte olan auto.conf'tur. `effective_cache_size=4G` yanıltıcı ama
yalnız planlayıcıyı etkiler, bellek ayırmaz.

### PHP-FPM (kritik)
- **10 sistem sürümü + clp** ayağa kalkıyor; her sürümde **`pm.max_children = 250`**.
  Teorik tavan: 2 500 worker.
- `request_terminate_timeout = 7200s` (2 saat) — tek kaçak istek bir worker'ı 2 saat tutar.
- `memory_limit = 768M` (php.ini genel), site düzeyinde 512M.
- `opcache.memory_consumption = 768` MB, `max_accelerated_files = 1000000` (sürüm başına
  bildirilen 768 MB SHM × 10 sürüm = 7,7 GB).
- Havuzlar **sürüm başına ortaktır** (`www-data`, 18000/19000/20000…), site başına ayrı havuz
  yoktur. Bu yüzden `pm.max_children` sürüm başına ölçeklenir, site başına değil.
- Ölçülen worker maliyeti: taze worker 3–6 MB RSS, ısınmış (opcache) worker **25 MB RSS**.
- Yük altında demo havuzu (cap 2) hiç aşmadı: en fazla **3** worker (1 boşta + 2).

### Docker
| Ayar | Değer |
|---|---|
| `node-demo` mem / cpu / pids | 128 MB / 0,5 CPU / 64 |
| gerçek kullanım | 75,6 MiB (%59), CPU %0,02, 8 PID |
| dockerd + containerd | 134 MB PSS (ayrı cgroup) |

---

## 3. Kapasite formülü (eski ölçüm)

> **Eski ölçüm (2026-11-19).** Aşağıdaki formül ve sonuçlar *ortalama* tüketime dayanır;
> eşzamanlı burst ve PHP slice tavanını hesaba katmaz. Güncel tavsiye 6–8 sitedir.

```
MemTotal      = 3901 MB
Tavan (70%)   = 0.70 × 3901              = 2731 MB
Taban (bugün) =                             1112 MB  (PSS, ölçüldü)
Tenant bütçesi= 2731 − 1112              = 1619 MB
```

Site başına planlama birimi:

```
PHP site (micro) = pm.max_children × 28 MB × 1.25 (emniyet)
                 = 4 × 28 × 1.25         = 140 MB
PHP site (small) = 8 × 28 × 1.25         = 280 MB
Container micro  = MemoryMax             = 192 MB
Container small  = MemoryMax             = 384 MB
```

```
Azami site = Tavan − Taban
             ─────────────────────────────
             site birimi × (1 + 0.10 pay)
```

### Sonuç (bugünkü taban ile, %70 doluluk) — eski ölçüm
| Senaryo | Hesap | Sonuç |
|---|---|---|
| Yalnız PHP micro | 1619 / 140 | **11 site** |
| Yalnız container micro | 1619 / 192 | **8 site** |
| Karışık | 7 × 140 + 3 × 192 = 1 556 | **10 site (7 PHP + 3 container)** |

### Faz-0 temizliğinden sonra (§7) — eski ölçüm
Taban ≈ 845 MB → bütçe 1 886 MB:
| Senaryo | Sonuç |
|---|---|
| Yalnız PHP micro | **13 site** |
| Karışık | **12 site (9 PHP + 3 container)** |

> **Düzeltme (2026-11-20):** Yukarıdaki 10–13 site sonuçları **geçersiz tavsiyedir**
> (eski ölçüm). Aynı tabanla bile PHP micro slice `MemoryMax=512M` olduğundan
> 10 × 512 MB = 5 120 MB > 3 901 MB'dir. **Güncel öneri: %70 hedefiyle steady-state
> 6–8 site** (2 demo dâhil). Faz-0 sonrası da 6–8 korunur; sayıyı artıran şey CPU/pay
> değil, slice tavanıdır. Ayrıntı: son bölüm.

---

## 4. CPU modeli — ilk darboğaz

Tek istek işlem maliyeti (loopback, keepalive, `/proc/stat` delta ile ölçüldü):

| Yol | CPU/istek | Sıralı tavan |
|---|---|---|
| 8080 → 1 WAF geçişi + PHP | **1,65 ms** | 635 rps |
| 443 → **2 WAF geçişi** + PHP | **3,15 ms** | 335 rps |
| 8080 → yalnız WAF (statik 404) | **1,45 ms** | 778 rps |
| 443 → 2 WAF + node | 2,70 ms | 453 rps |
| 443 → **yeni TLS bağlantısı** + 2 WAF + PHP | **16,40 ms** | 64 rps |

- **WAF, istek başına CPU'nun ~%92'si** (2 × 1,45 ms = 2,90 ms / 3,15 ms).
- PHP'nin kendi payı ~0,20 ms; node ~0,15 ms. Yani sorun uygulama değil, **ModSecurity**.
- TLS el sıkışması (RSA-4096) tek başına **~13 ms CPU**; yeni bağlantıda maliyetin %80'i.
- Latency (yinelemeli, keepalive): 8080 = 1,7 ms, 443 = 3,4 ms, TLS'li yeni bağlantı = 11,4 ms.

**Darboğaz: CPU.** Kanıt: 30 eşzamanlı yükte CPU **%99** olurken `MemAvailable` 2 738 MB'ta
kaldı, swap **0 MB**, disk %1,5 util. 2 vCPU'nun tamamı nginx worker'ları tarafından
tüketildi (nginx ~%6/worker, PHP ~%2).

Pratik eşikler:
- Keepalive'lı gerçek trafik: **~335 rps** toplam tavan.
- Yeni bağlantı ağırlıklı (mobil/CDN): **~75–120 rps**.
- Tek site 30 eşzamanlı istekte 2 vCPU'yu doyurdu (75 rps @ %99 CPU).

---

## 5. Boşa harcanan kaynak (ölçüldü, değişiklik yapılmadı) — eski ölçüm

| Kalem | Kayıp | Kanıt |
|---|---|---|
| **varnish** | **87 MB PSS + 121 MB cgroup** | `client_req=0`, `cache_hit=0`, `n_object=0`; hiçbir nginx conf'unda `6081` yok. Vhost'lar doğrudan `127.0.0.1:8080`'e (nginx) proxy'liyor. Tamamen ölü. |
| Kullanılmayan PHP sürümleri | **141–229 MB** | 7.1–8.1 master'ları 141 MB; 8.3 dışındaki tümü 229 MB PSS (boşta 18–42 MB/sürüm). Yalnız 8.3 kullanımda. |
| **Çift WAF geçişi** | **+1,45 ms CPU/istek (~%46)** | `php.demo.test` 443 bloğunda `modsecurity on` + 8080 bloğunda tekrar `modsecurity on`. Bir istek CRS'ten iki kez geçiyor. |
| opcache bildirimi | 768 MB × 10 sürüm (lazy) | `memory_consumption=768`, `max_accelerated_files=1000000` |
| Boşta PHP master toplamı | 250 MB | 6,8% RAM, sıfır istek |

Faz-0 (yalnız öneri, bu görevde uygulanmadı): varnish kapat → +87 MB, 6 kullanılmayan PHP
sürümünü kapat → **+141 MB** (8.3 dışındaki tümü kapatılırsa +229 MB), çift `modsecurity`
satırını tekilleştir → CPU tavanı ~1,8×. Muhafazakâr hesap: **+228 MB RAM + %46 CPU**
(taban 845 MB). Eski ölçümde bu, tavanı 10 siteden 12'ye çıkarıyordu; **güncel 6–8 site
tavsiyesi slice tavanıyla sınırlı olduğu için bu artış geçerli değildir**. Tüm PHP sürümleri kapatılırsa taban
796 MB olur ve karışık tavan 12 sitede kalır (CPU sınırı devreye girer).

---

## 6. Güvenli varsayılanlar

### 6.1 PHP-FPM (sürüm başına ortak havuz)
`/etc/php/<v>/fpm/pool.d/*.conf` içinde, `pm.max_children = 250` yerine:

| Profil | `pm.max_children` | `memory_limit` | `pm.max_requests` | `request_terminate_timeout` |
|---|---|---|---|---|
| **micro** | **4** | 128M | 200 | **60s** |
| **small** | **8** | 256M | 200 | 120s |

Zorunlu ek düzeltmeler:
- `opcache.memory_consumption` 768 → **128**; `max_accelerated_files` 1000000 → **20000**
- `pm = ondemand` kalsın; `pm.process_idle_timeout = 10s` uygun.
- Sürüm sayısı 3'ü geçmesin (bugün 10 açık).

Uygulama / geri alma (drop-in, upstream dosya değişmez):
```bash
# uygula (micro):
systemctl edit php8.3-fpm      # [Service] MemoryMax=640M / CPUQuota=100% / TasksMax=64
# geri al:
rm -rf /etc/systemd/system/php8.3-fpm.service.d && systemctl daemon-reload && systemctl restart php8.3-fpm
```
> `MemoryMax` = `max_children × memory_limit × 1.25` olmalı; küçük seçilirse OOM killer
> worker'ları öldürür ve site 502 verir.

### 6.2 systemd kaynak tavanları
| Servis | `MemoryHigh` | `MemoryMax` | `CPUQuota` | `TasksMax` | Gerekçe |
|---|---|---|---|---|---|
| `nginx` | 384M | **512M** | 150% | 200 | gözlenen peak 223 MB, WAF sızıntısına karşı |
| `mariadb` | 640M | **768M** | 150% | 200 | pool 256 MB + 64 conn + pay |
| `postgresql@16-main` | — | 256M *(mevcut)* | 50% *(mevcut)* | 40 *(mevcut)* | yeterli, dokunma |
| `php<v>-fpm` (micro) | 512M | **640M** | 100% | 64 | 4 × 128 MB × 1,25 |
| `php<v>-fpm` (small) | 1G | **1.25G** | 200% | 128 | 8 × 256 MB × 1,25 |
| `clp-php-fpm` | 192M | **256M** | 50% | 48 | 2 × 25 child × cap 25 |
| `docker` | 384M | **512M** | 100% | 1024 | dockerd+containerd 134 MB |
| `cloudflared` | 96M | **128M** | 50% | 32 | 38 MB ölçüldü |
| `cloudpanel-control` | — | 384M *(mevcut)* | 50% *(mevcut)* | 64 *(mevcut)* | yeterli |
| `cloudpanel-metrics` | — | 48M *(mevcut)* | 10% *(mevcut)* | 16 | yeterli |
| `pdns` | — | 128M *(mevcut)* | 25% *(mevcut)* | 32 | yeterli |

Uygulama: `systemctl set-property <unit> MemoryMax=... CPUQuota=... TasksMax=...`
(`/etc/systemd/system/<unit>.service.d/` altına yazar; `systemctl revert <unit>` ile geri alınır.)

### 6.3 MariaDB — 4 GB için somut değerler
`/etc/mysql/mariadb.conf.d/100-cloudpanel.cnf`, `[mysqld]` altında:

| Ayar | Bugün | **4 GB önerisi** | Neden |
|---|---|---|---|
| `innodb_buffer_pool_size` | 512M | **256M** | veri 1,1 GB; 256M ≈ %23 cache, MariaDB'yi ~380 MB'ta tutar. 512M üst sınırdır. |
| `innodb_buffer_pool_instances` | 8 | **1** | <1 GB pool'da 8 instance zararlı (64 MB/instance) |
| `max_connections` | 512 | **64** | 512 × ~34 MB oturum belleği = teorik 17 GB |
| `sort_buffer_size` | 8M | **1M** | |
| `join_buffer_size` | 8M | **1M** | |
| `read_rnd_buffer_size` | 16M | **1M** | |
| `read_buffer_size` | 2M | **512K** | |
| `tmp_table_size` / `max_heap_table_size` | 128M | **32M** | |
| `key_buffer_size` | 128M | **16M** | MyISAM neredeyse yok |
| `innodb_log_file_size` | 1G | **256M** | 1 GB redo, 30 GB diskte gereksiz |
| `table_open_cache` | 2048 | **800** | |
| `thread_cache_size` | 32 | **16** | |
| `myisam_sort_buffer_size` | 128M | **8M** | |
| `bulk_insert_buffer_size` | 64M | **8M** | |

Oturum başına yeni tavan: ~3,5 MB → 64 bağlantı ≈ 224 MB + pool 256 MB + taban ~100 MB ≈ **580 MB**.

Uygula / geri al:
```bash
cp /etc/mysql/mariadb.conf.d/100-cloudpanel.cnf /root/100-cloudpanel.cnf.bak
# değerleri düzenle, sonra:
systemctl restart mariadb && mariadb-admin ping        # doğrula
# geri al:
cp /root/100-cloudpanel.cnf.bak /etc/mysql/mariadb.conf.d/100-cloudpanel.cnf && systemctl restart mariadb
```

### 6.4 PostgreSQL — 4 GB için
`postgresql.auto.conf` zaten küçük profile çekilmiş (64 MB / 20 conn / 2 MB work_mem).

| Ayar | Bugün | Öneri |
|---|---|---|
| `shared_buffers` | 64M | **128M** (veri 113 MB; 256M gereksiz) |
| `max_connections` | 20 | **20** (koru) |
| `work_mem` | 2M | 2M (koru) |
| `maintenance_work_mem` | 32M | 32M (koru) |
| `effective_cache_size` | 4G (default) | **1536M** (yalnız planlayıcı; 4G yanıltıcı) |

```sql
ALTER SYSTEM SET shared_buffers = '128MB';        -- restart gerekir
ALTER SYSTEM SET effective_cache_size = '1536MB';  -- anında
SELECT pg_reload_conf();
-- geri al: ALTER SYSTEM RESET shared_buffers;
```
`postgresql.conf` ile `auto.conf` çelişkisi kapatılmalı: tek doğru kaynak `auto.conf` olsun,
`postgresql.conf` içindeki 128MB/100 satırları yorum satırına alınsın.

### 6.5 Docker container tavanları
| Profil | `--memory` | `--cpus` | `--pids-limit` | Tipik kullanım |
|---|---|---|---|---|
| **micro** | **192m** | 0,5 | 64 | 76 MB ölçüldü (node-demo) |
| **small** | **384m** | 1,0 | 128 | |

Bugünkü `node-demo` 128m ile %59 dolu — payı dar; micro profil 192m olmalı.
`docker.service` için ayrıca `MemoryMax=512M` (§6.2) — daemon'ın kendisi 134 MB.

### 6.6 Uyarı eşikleri (4 GB'a göre düzeltilmiş)
`docs/monitoring.md` §Eşikler tablosuna eklenecek/değişecek satırlar:

| Kural | Mevcut | **Öneri** | Gerekçe |
|---|---|---|---|
| `swap_used` | %60 / %85 (1 228 / 1 740 MB) | **>64 MB / >256 MB** | 4 GB'ta her swap gecikme demek; %60 eşiği ölümcül geç |
| `mem_available` | %15 / %8 (585 / 312 MB) | **%18 / %10 (700 / 390 MB)** | tenanta yer bırak |
| `load1` | 2,0 / 4,0 | **2,0 / 4,0** (koru) | 2 vCPU'da doğru |
| `oom_kills_total` | — | **>0 = kritik** | tek OOM bile limit ihlali |
| `cgroup memory.current/max` | — | **%85 uyarı / %95 kritik** | limit yaklaşımını erken yakala |
| `nginx 499+502` | — | **>5/dk uyarı** | worker ölümü / OOM belirtisi |
| `disk_used` / `inode_used` | %85 / %95 | koru | 19 GB boş, yedek staging ~600 MB |
| `mariadb_threads_running` | — | **>40 uyarı** | `max_connections=64` ile uyumlu |

---

## 7. Sentetik yük doğrulaması (swap 0 kaldı mı?) — eski ölçüm

`php.demo.test` üzerinde 3 fazlı, 150 saniyelik yük; 3 sn aralıkla örneklendi.

| Faz | Yük | İstek | Ortalama latency | Sonuç |
|---|---|---|---|---|
| A | 1 req/s, 60 s | 60 | 31 ms | 200/200 |
| B | 10 req/s, 60 s | 600 | 121 ms | 200/600 |
| C | 30 eşzamanlı, 30 s | 2 260 | 303 ms | 200/2 260 |

Toplam **2 920 istek, hepsi HTTP 200**, hata yok.

| Gözlem | Değer |
|---|---|
| **Swap kullanımı (tüm test boyunca)** | **0 MB** — maksimum 0 |
| `MemAvailable` ortalama / minimum | 2 761 MB / **2 738 MB** |
| CPU yoğun (busy) maksimum | **%99** |
| load1 maksimum | 1,07 |
| nginx RSS (PSS değil) 441 → | 455 MB (+14 MB) |
| php-fpm worker sayısı maksimum | 3 (havuz cap'i 2 olduğu için) |
| Mariadb / varnish / docker RSS | değişmedi (108 / 87 / 89 MB) |
| Disk util | %1,5 |

**Yorum:** Swap'a hiç dokunulmadı, bellek başlığı 2 738 MB'ta korundu; darboğaz CPU oldu.
Yani 4 GB RAM, *bugünkü* yükte rahat; ama bu yalnızca demo havuzunun `max_children=2`
olması sayesinde. `max_children=250` olan gerçek bir sürümde aynı yük 2 500 worker'a kadar
şişebilir → OOM. **Limitler bu yüzden zorunlu.**

### Yedekleme tepe noktası
| Kalem | Boyut |
|---|---|
| MariaDB verisi | 1,1 GB (`mariadb-dump --single-transaction`) |
| PostgreSQL | 113 MB |
| `/home/clp/htdocs` | 350 MB |
| Hariç: `/home/clp/backups` | 698 MB (zincire girmiyor) |
| Staging (`/var/backups/cloudpanel`) | şu an 7,4 MB |

Bir tam çalışmanın tepe RSS'i: `mariadb-dump` ~80 MB + `zstd` ~150 MB + `tar` ~100 MB ≈
**250–400 MB**; diskte ~400–600 MB staging. 19 GB boş alanla güvenli.
Eşzamanlı **yedek + container build** = ~1 GB geçici; `MemAvailable` 2,7 GB olduğu için sorun yok.

### Deploy tepe noktası
| Tür | Tepe |
|---|---|
| PHP release (rsync + snapshot) | 20–50 MB |
| Container (npm ci --offline + `npm run build`) | **300–600 MB** |

---

## 8. Ölçekleme tablosu (eski ölçüm)

> **Eski ölçüm.** Bu tablo ortalama birim maliyetine göre türetilmiştir ve burst payı
> içermez. Geçerli öneri: 4 GB → **6–8 site**; ~20 site hedefi için **≈8 GB** gerekir.

| | **4 GB (bugün)** | **8 GB** | **16 GB** |
|---|---|---|---|
| RAM / vCPU | 3 901 MB / 2 | ~7 800 MB / 4 | ~15 600 MB / 8 |
| %70 tavan | 2 731 MB | 5 460 MB | 10 920 MB |
| Taban (temizlenmiş) | ~845 MB | ~900 MB | ~1 000 MB |
| Tenant bütçesi | 1 886 MB | 4 560 MB | 9 920 MB |
| **PHP micro site (140 MB)** | **13** | **32** | **70** |
| **Container micro (192 MB)** | **9** | **23** | **51** |
| Karışık öneri | 12 (9 PHP + 3 C) | **29 (21 PHP + 8 C)** | **64 (48 PHP + 16 C)** |
| MariaDB buffer pool | 256M (üst 512M) | 1G | 2G |
| `max_connections` | 64 | 128 | 256 |
| PG `shared_buffers` | 128M | 256M | 512M |
| nginx worker | 2 | 4 | 8 (+ `worker_connections 4000`) |
| WAF CPU tavanı (keepalive) | ~335 rps | ~670 rps | ~1 340 rps |
| **İlk darboğaz** | **CPU (WAF)** | **CPU (WAF)** | **disk IOPS / CPU** |

### İlk darboğaz hangisi?
**CPU.** Kanıt: yük altında CPU %99, RAM'de 2 738 MB boş, swap 0, disk %1,5.
8 GB'ta da CPU birinci kalır (WAF doğrusal ölçeklenir, RAM 2 katına çıkar).
16 GB + 8 vCPU'da WAF hâlâ baskın; ancak 50+ PHP sitesinde disk IOPS (opcache/file
stat, günlük rotasyon) öne geçer — o noktada disk `iostat %util` izlenmeli.

**CPU'yu iki katına çıkarmanın en ucuz yolu:** çift `modsecurity` satırını kaldırmak
(+%46) ve TLS sertifikalarını ECDSA P-256'ya çevirmek (el sıkışma 16,4 ms → ~2 ms).

---

## 9. Riskler (öncelik sırası)

1. **PHP-FPM `pm.max_children=250` ve `memory_limit=768M`** — 10 sürüm × 250 = 2 500 worker;
   teorik 1,9 TB bellek talebi. Tek bir trafik artışı veya bellek kaçağı VM'i OOM'a götürür.
   Bu, mevcut en büyük tek risk.
2. **Çift WAF geçişi** — istek başına CPU'nun %46'sı boşa gidiyor; 2 vCPU'nun tavanı
   ~335 rps'te kalıyor. Aynı zamanda `request_terminate_timeout=7200s` ile birleşince
   yavaş istekler worker'ları saatlerce tutabiliyor.
3. **Swap uyarı eşiği %60** — 4 GB'lık bir VM'de 1,2 GB swap kullanımına kadar alarm
   çalmıyor; o noktada gecikme çoktan kabul edilemez. Ayrıca ölü varnish (87 MB) ve
   6 kullanılmayan PHP sürümü (~180 MB) boşuna RAM tutuyor.

---

## 10. Nasıl yeniden ölçülür

```bash
# 0) Toplam (PSS = gerçek tüketim)
for p in /proc/[0-9]*; do awk '/^Pss:/{s+=$2} END{print s}' $p/smaps_rollup 2>/dev/null; done \
  | awk '{s+=$1} END{printf "TOTAL PSS = %d MB\n", s/1024}'

# 1) Bileşen bazında cgroup
for f in /sys/fs/cgroup/system.slice/*/memory.current; do
  printf "%8d MB  %s\n" $(( $(cat $f)/1048576 )) "$(basename $(dirname $f))"
done | sort -rn | head -25

# 2) systemd-cgtop (anlık)
systemd-cgtop -m -n 1 -d 1 --depth=3

# 3) nginx WAF belleği (ortak vs özel)
for pid in $(pgrep -f 'nginx: worker'); do
  echo "--- $pid"; grep -E '^(Rss|Pss|Shared_Dirty|Private_Dirty)' /proc/$pid/smaps_rollup
done

# 4) İstek başına CPU (yeniden üretilebilir)
cpustat(){ read -r _ u n s i w q si st _ </proc/stat; echo $((u+n+s+q+si+st)); }
T0=$(cpustat)
curl -s -H 'Host: php.demo.test' -o /dev/null \
  $(for i in $(seq 1 200); do echo "http://127.0.0.1:8080/?n=$i"; done)
echo "cpu_per_req_ms = $(( ($(cpustat)-T0)*10/200 ))"

# 5) Swap gözlemi (yük altında)
watch -n 2 'grep -E "MemAvailable|SwapFree" /proc/meminfo; cat /proc/loadavg'

# 6) Disk
iostat -x 1 3 | tail -12
```

Referans değerler (bu belgedekiyle karşılaştırma):
`TOTAL PSS ≈ 1112 MB` · `swap used = 0` · `1 WAF geçişi ≈ 1,45 ms CPU` ·
`2 WAF geçişi ≈ 3,15 ms CPU` · `yeni TLS ≈ 16,4 ms CPU` · `MemAvailable boşta ≈ 2786 MB`.

---

## Düzeltmeler (2026-11-19)

Ölçüm yöntemi aynı: `/proc/stat` deltası, 200 keepalive istek, 3 tur, medyan.

| Yol | Önce | Sonra | Fark |
|---|---|---|---|
| `443` → WAF + PHP | **3,00 ms** (3,20 / 3,00 / 3,00) | **1,05 ms** (1,15 / 1,00 / 1,05) | **−1,95 ms (~%65)** |
| `8080` → iç blok | **1,55 ms** (1,60 / 1,55 / 1,55) | **0,25 ms** (0,25 / 0,25 / 0,20) | −1,30 ms |

- **Çift WAF giderildi.** `php.demo.test` için tek istek artık **1** ModSecurity
  transaction'ı üretiyor (önce 2: HTTP/2 istemci + HTTP/1.1 proxy). 443 bloğu
  tam CRS çalıştırmaya devam ediyor; iç 8080 bloğu WAF taşımıyor ve yalnız
  `127.0.0.1` / `[::1]` üzerinde dinliyor. Dışarıdan `:8080` erişimi kapalı
  (`curl http://10.20.55.12:8080` → bağlantı yok), dolayısıyla kapsam zayıflamadı.
  Saldırı testi hâlâ `403`.
- **Varnish kapatıldı.** `client_req=0`, `cache_hit=0`, `n_object=0`, nginx'te
  `6081` referansı yok. `ops/disable-varnish.sh` ile `stop` + `disable`;
  cgroup **118 MB → 0**, `MemAvailable` **2734,6 → 2821,9 MB (+87 MB)**.
  Geri alma: `sudo systemctl enable --now varnish`.
- Sıralı CPU tavanı 443 yolunda **~335 rps → ~950 rps** (1,05 ms/istek).

Kanıt: `ops/cloudpanel-waf-nginx.py` (upstream blok sınıflandırması + loopback
bağlama), `tests/test_waf_single_pass.py`, canlı `nginx -T` çıktısı ve
`/var/log/nginx/modsec-audit.log` transaction sayımı.

---

## Ölçüm 2 (sertleştirme sonrası) — 2026-11-19 22:45–23:05 UTC (eski ölçüm)

Yöntem aynı: salt-okuma, PSS, `/proc/stat` deltası, 200 keepalive istek × 3 tur medyan.
Değişiklik yok; yük yalnız mevcut demolar üzerinde. **Not:** ölçüm penceresinde PHP
sertleştirme E2E koşucusu paralel çalıştı (`phv-*` geçici siteleri, site aç/sil + deploy).
Bu, `nginx` RSS'ini ve `MemAvailable`'ı etkiledi; aşağıda ayrıca işaretlendi.

### Bileşen PSS/RSS (boşta, sertleştirme sonrası)

| Bileşen | PSS (MB) | RSS (MB) | cgroup `memory.current` / peak | Not |
|---|---|---|---|---|
| nginx sistem (WAF, 2 site) | **374** | 1 053 | **371 / 818 MB** | master 138 + 2 worker ×120 |
| clp-nginx (panel, WAF'sız) | 5 | 20 | 6 / 6 MB | 8443 |
| mariadbd | 107 | 115 | 92 / 93 MB | buffer pool 256M |
| php-fpm master ×11 (10 sürüm + clp) | 267 | 468 | — | 37–60 MB RSS/master |
| sertleştirilmiş site FPM master (1) | 17 | 47 | 21 / **157** MB | slice `memory.max` 512M |
| control-api (uvicorn) | 49 | 58 | 41 / **324** MB | cap 384M → %84'e çıkmış |
| dockerd + containerd | 150 | 155 | 128 / 129 MB | |
| container `node-demo` | 65 | 70 | 78 / 78 MB | cap 128M |
| cloudflared | 36 | 36 | 52 / 54 MB | |
| exporter (`cloudpanel-metrics`) | 11 | 19 | 11 / 15 MB | |
| postgresql 16 | 19 | 69 | 37 MB | |
| pdns / fail2ban / journald / multipathd / redis | 17 / 25 / 23 / 22 / 5 | — | — | |
| varnish | **0** | 0 | servis yok | kapalı + disable |
| diğer (systemd, udev, modem, udisks…) | ~161 | 297 | — | |
| **Toplam** | **≈ 1 280** | 2 438 | | 1 274–1 287 aralığı |

`MemAvailable` boşta **2 610–2 700 MB** (taban ölçümde 2 786 MB idi): varnish'ten kazanılan
87 MB, nginx'in büyümesiyle geri gitti.

### WAF belleği site sayısıyla DOĞRUSAL (önceki "sabit" varsayımı yanlış)

Kontrollü ölçüm (geçici `nginx -c /tmp/...`, üretim config'ine dokunulmadı; her server bloğu
`modsecurity on; modsecurity_rules_file main.conf;`):

| WAF server bloğu | master RSS | Fark |
|---|---|---|
| 0 | 3 MB | — |
| 1 | 41 MB | +38 |
| 2 | 78 MB | +37 |
| 4 | 152 MB | +37 |
| 6 | 228 MB | +38 |
| 10 | 378 MB | +37 |

- **Blok başına ≈ 37,5 MB.** ModSecurity v3 derlenmiş CRS'yi her `server` bloğu için ayrı
  tutuyor; location sayısı, TLS/HTTP2/QUIC eklemiyor (4 location = 1 blok maliyeti).
- **Tek kopya mümkün:** `modsecurity` + `rules_file` `http` düzeyine konunca 4 server bloğu
  toplam **41 MB** (site başına ≈ 0).
- **Reload sızıntısı:** aynı süreçte 2 blok 78 MB iken **1 reload sonrası 157 MB** (+78 MB,
  yani tam bir jenerasyon), sonraki reload'lar +1 MB. Açılıştan beri **268 nginx reload**
  (≈2,4/dk, büyük kısmı deploy/E2E site aç-kapa) → mevcut 371 MB ve **818 MB peak** bunun
  sonucu. Bu sızıntı site sayısından bağımsız, **sınırsız** büyür.

### İstek başına CPU (medyan, 200 keepalive istek)

| Yol | CPU/istek | Sıralı tavan |
|---|---|---|
| 443 → WAF + PHP | **1,05 ms** (1,10/1,05/1,05) | ~950 rps |
| 8080 → PHP (WAF'sız) | **0,30 ms** (0,35/0,30/0,25) | ~3 300 rps |
| 443 → WAF + statik dosya yolu | **0,65 ms** | ~1 540 rps |
| 8080 → statik (WAF'sız) | **0,25 ms** | ~4 000 rps |
| 443 → WAF + node | 1,55 ms | ~645 rps |
| 443 → **yeni TLS** + WAF + PHP | **10,0 ms** | ~100 rps/vCPU |

Tek geçiş doğrulandı (3,00 → 1,05 ms). WAF hâlâ PHP yolunun ~%70'i. Sertifika **RSA-4096**;
ECDSA P-256 el sıkışmayı ~4× ucuzlatır.

### Yük testi (20 eşzamanlı, 60 s, yalnız `php.demo.test`)

| Gözlem | Değer |
|---|---|
| İstek | **11 415** (190 rps), **hepsi HTTP 200** |
| Gecikme | ort 80 ms · p50 65 · **p95 101** · p99 127 · max 6 776 ms (1 tekil) |
| CPU yoğun | medyan **%91**, maks **%96** |
| `MemAvailable` ort/min | 2 613 / **2 605 MB** |
| Swap | **0 MB** |
| load1 maks | 1,24 |
| nginx cgroup | 371 → 377 MB |
| php-fpm worker maks | 3 (havuz cap 2 → 1 master + 2) |
| 502 / 504 / 499 | **0 / 0 / 0** |
| `php-fpm` pool hatası, OOM (`dmesg`) | yok / **yok** |

Eski tabanla kıyas: 30 eşzamanlıda 75 rps / 303 ms iken, 20 eşzamanlıda **190 rps / 101 ms p95**.
CPU hâlâ ilk doygun kaynak; ancak darboğaz artık *istek başına* değil, **yeni TLS el sıkışması**
(her `curl` ayrı bağlantı → 10 ms).

### MariaDB (11.4.13, sertleştirme sonrası)

| Ayar | Yürürlükte |
|---|---|
| `max_connections` | **64** |
| `innodb_buffer_pool_size` | **256M** (16 224 sayfa; 15 920 boş → ~4,7 MB sıcak) |
| `sort/join/read/read_rnd` | **1M** |
| `tmp_table_size` / `max_heap_table_size` | 32M / 32M |
| `performance_schema` | OFF |
| `innodb_log_file_size` | 1G (değişmedi) |

- `SELECT 1`: **0,22 ms** boşta → **0,35 ms** 40 bağlantı tutulurken (aynı oturumda 200 sorgu).
- 40 eşzamanlı tutulan bağlantı: `Threads_connected` tepe **41**, `Max_used_connections` 41,
  `Connection_errors_max_connections` **0** → **`Too many connections` yok**.
- 64 − (control-api/backup/admin ~10 rezerv) = ~54 uygulama bağlantısı → **4 child/site ile
  ~13 site** eşzamanlı doygunlukta sınır. RAM'den önce buraya çarpılır.
- `innodb_buffer_pool_instances` ve `innodb_thread_concurrency` MariaDB 11.4'te yok; 100-cloudpanel.cnf
  hâlâ yazıyor ama yürürlükte değil (zararsız, kafa karıştırıcı).

### Revize kapasite (4 GB) — eski ölçüm

> **Eski ölçüm (2026-11-19).** Bu tablo ortalama birim maliyetiyle 10 site verir;
> PHP micro slice `MemoryMax=512M` ile burst hâlinde 5 120 MB'a çıkar. Geçerli
> tavsiye **6–8 site**dir (son bölüm).

```
Tavan (70%)        = 0,70 × 3 901            = 2 731 MB
Taban (tenantsız)  =                             918 MB
  OS/journald/fail2ban/pdns/redis/wake/misc  273
  nginx WAF'sız taban                          6
  mariadb                                    107
  11 php-fpm master (eski sürüm havuzları)   267
  control-api 49 · docker 150 · cloudflared 36 · exporter 11 · pg 19
Tenant bütçesi     = 2 731 − 918             = 1 813 MB
```

| Birim | Hesap | MB |
|---|---|---|
| PHP micro (sertleştirilmiş) | master 17 + 4×25 worker + WAF 38 + %10 | **≈ 175** |
| Container micro | `MemoryMax` (ölçülen 75,6/128) | **192** |

| Senaryo | Hesap | Sonuç |
|---|---|---|
| Yalnız PHP micro | 1 813 / 175 | **10 site** (2 demo dâhil → 8 yeni) |
| Yalnız container micro | 1 813 / 192 | **9 site** |
| Karışık | 7×175 + 3×192 = 1 801 | **10 site (teorik tavan; pratikte 6–8)** |
| **20 PHP site** | 20×175 + 918 = 4 418 MB | **Sığmaz** (≈8 GB gerekir) |

WAF tek kopyaya (http düzeyi) alınırsa PHP birimi 175 → ~140 MB, eski hesapta tavan **12 site**
görünür; slice tavanı (10 × 512 MB) nedeniyle geçerli steady-state sayı **6–8** kalır. 20 site değil.

### Revize güvenli varsayılanlar

| Kalem | Yeni değer | Gerekçe |
|---|---|---|
| nginx ModSecurity | **http düzeyinde tek kopya** (41 MB) | blok başına 37,5 MB + reload sızıntısı |
| nginx reload | deploy başına **1**; site aç-kapa başına reload yok | reload başına +78 MB sızıntı |
| PHP micro | `pm.max_children=4`, master/site, `MemoryMax=512M`, `CPUQuota=25%`, `TasksMax=32` | uygulandı; eski havuzlar **taşınmadı** |
| Eski havuzlar | php8.3 `default` hâlâ **250 child / 7200 s**; demo havuzu 2 child / 7200 s | taşınana kadar risk |
| MariaDB | `max_connections=64` → **site başına ≤3 bağlantı** bütçesi | 20 site × 4 = 80 > 64 |
| TLS | **ECDSA P-256** | yeni el sıkışma 10 ms → ~2–3 ms |
| Disk | 19 GB boş, `%util` ≈ 0 | ilk üç riskte değil |

### Ölçüm 2 regresyonları / riskler

1. **RAM — nginx/ModSecurity (yeni birinci risk).** 2 WAF bloğu 78 MB iken bugün 371 MB
   (peak 818 MB): blok başına 37,5 MB + reload başına 78 MB sızıntı. Reload sayısı 268.
   Sınırsız büyüdüğü için site sayısından önce OOM'a götürür.
2. **CPU.** 2 vCPU; keepalive 1,05 ms iyi, ama yeni TLS 10 ms → pratikte ~190 rps'te %96.
   RSA-4096 sabit; WAF PHP yolunun %70'i.
3. **MariaDB bağlantı tavanı + taşınmamış eski havuzlar.** 64 bağlantı ~13 site eder;
   php8.3 `default` 250 child / 7200 s ile hâlâ eski tavanı taşıyor.
4. Disk değil: 19 GB boş, IO %0; yedek staging ~600 MB.

Kanıt: `/tmp/cap2_*.sh|py` (salt-okuma ölçüm), `/tmp/cap2_samples.csv`, kontrollü
`nginx -c /tmp/ngxtest/*.conf` deneyleri, `mariadb-admin` (`/etc/cloudpanel-control/mariadb-admin.cnf`),
`nginx -T`, `journalctl -u nginx` reload sayımı, `dmesg`.

---

## Ölçüm 3 — tek http düzeyi ModSecurity (2026-11-19 23:18–23:30 UTC) (eski ölçüm)

Amaç: server bloğu başına CRS derlemesini ve reload sızıntısını kaldırmak.
Değişiklik: `modsecurity_rules_file` yalnızca `nginx.conf` `http` bloğunda bir
kez; vhost'ta yalnızca `modsecurity on|off;`, iç 8080 bloğunda `modsecurity off;`.
CRS, `exceptions.conf`, `site-waf.conf` ve tek `site-modes.conf` aynı include'un
içinde. Ölçüm yöntemi önceki bölümlerle aynı (PSS, cgroup, `/proc/stat` deltası).

### Önce / sonra (canlı, 2 site, 2 worker)

| Metrik | Önce | Sonra | Fark |
|---|---|---|---|
| nginx cgroup `memory.current` | **367,8 MB** | **83,8 MB** | **−284 MB** |
| nginx cgroup `memory.peak` | 818,2 MB | 80,5 MB (restart sonrası sıfırlandı) | — |
| nginx PSS (master + 2 worker) | **374,9 MB** | **70,4 MB** | **−304,5 MB** |
| `modsecurity_rules_file` (nginx -T) | **4** (2 blok × 2 dosya) | **1** | tek include |
| `MemAvailable` (boşta) | 2 552 MB | 2 975 MB | +423 MB |

Master PSS 135,9 → 20,2 MB; worker başına 118,6/117,4 → 22,4/22,4 MB.

### 10 vhost simülasyonu (geçici `nginx -c`, üretim config'ine dokunulmadı)

| Biçim | PSS (master + 2 worker) |
|---|---|
| `http` düzeyinde tek kurallar dosyası, 10 server | **48 MB** |
| Her server bloğunda `modsecurity_rules_file`, 10 server | **377 MB** |

Fark **329 MB**; yani eski biçimde blok başına ~33–37 MB, yeni biçimde site
başına ~0. Docker (CRS 4.30, 1 worker) ölçümü de aynı eğilimi verdi:
http 1/2/6 site = **27,6 / 27,7 / 27,8 MiB**; vhost başına = **27,6 / 45,9 /
119,1 MiB**.

### Reload sızıntısı ve geri kazanım

Ardışık 3 `systemctl reload nginx` (her turda 3 sn bekleme):

| Adım | cgroup |
|---|---|
| Başlangıç (restart sonrası) | **86 MB** |
| 1. reload | 119 MB (+33) |
| 2. reload | 121 MB (+2) |
| 3. reload | 147 MB (+26) |
| Peak (eski worker'lar) | **267 MB** |
| `systemctl restart nginx` sonrası | **84 MB** |

Yani reload başına yaklaşık bir CRS jenerasyonu (~33–37 MB) birikiyor;
restart anında geri kazanıyor. Koruma: `cloudpanel-waf-memory.timer` 5 dakikada
bir cgroup'u okur, 600 MB üstünde journal'a uyarı yazar; operatör
`cloudpanel-waf-memory-check --restart` ile `nginx -t` kapılı restart yapar.

### CPU (200 keepalive istek, 3 tur, medyan)

| Yol | Önce | Sonra |
|---|---|---|
| `443` → WAF + PHP | ~1,0 ms | ~1,0 ms |
| `8080` → PHP (WAF'sız) | 0,30 ms | 0,30 ms |

Tek geçiş korunmuş durumda: bir saldırı isteği **1** audit transaction'ı üretiyor
(önce 2). Sağlık `/health` 200, `/.well-known/acme-challenge/x` 404 (403 değil),
saldırı 403. Host+URI kapsamlı soak istisnası (`^/waf-mem-test` + 942100)
saldırıyı 403 → 404'e çevirdi; istisna silinince 403 geri geldi. Site kapatma
(`modsecurity off;`) saldırıyı 404 yaptı; yeniden `active` edilince 403 döndü.

1 CPU ölçümünde 10 ms tik çözünürlüğü nedeniyle tek turlar 0/1 ms arasında
yuvarlanır; 200 istekte fark ölçüm gürültüsünün altında.

### Kapasite etkisi

WAF artık **sabit ~70 MB** (2 worker, tüm siteler) tutuyor; önceki modelde her
yeni site +37,5 MB ve her reload +33–37 MB ekliyordu. PHP micro birimindeki
WAF payı 38 MB → ~0 olduğu için birim 175 MB yerine **~140 MB** planlanabilir;
ancak bu, eski "10 site" hesabını canlandırmaz: PHP micro slice tavanı
`MemoryMax=512M` olduğundan 10 site burst'te 5 120 MB ister. **Geçerli steady-state
6–8 site**; WAF bellek riski birinci sıradan çıkar. Kalan birinci risk CPU (yeni TLS
el sıkışması) ve taşınmamış eski PHP havuzlarıdır.

Kanıt: canlı `nginx -T` (tek `modsecurity_rules_file`), `/sys/fs/cgroup/
system.slice/nginx.service/memory.{current,peak}`, `/proc/<pid>/smaps_rollup`,
`/tmp/waf10_sim.sh` çıktısı, `journalctl -u nginx` reload sayacı,
`cloudpanel-waf-memory-check --json`, audit log blok sayımı.

## Kapasite düzeltmesi — steady-state 6–8 site (burst payı)

Önceki "10 site" önerisi yalnızca ortalamayla uyumludur; burst hâlinde
sınırları aşar. PHP micro birimi `MemoryMax=512M` slice ile sınırlıdır ve
`pm.max_children=4` × `memory_limit=256M` + 128 MB opcache aynı anda
tetiklenebilir. 10 × 512 MB = **5 120 MB** slice tavanı, 3 901 MB kullanılabilir
RAM'in üzerindedir.

- **4 GB VM (bugün):** %70 hedefiyle steady-state üst sınır **6–8 site**
  (2 demo dâhil). 8 site × 512 MB = 4 096 MB mutlak tavan; pratikte 6–8 aralığı
  burst için pay bırakır. 10 site yalnızca ortalama yükte ~%60 görünür ve
  eşzamanlı burst'te OOM riski taşır.
- **8 GB VM:** aynı birimlerle 10 site burst payıyla birlikte sığar
  (8 GB × %70 ≈ 5,5 GB kullanılabilir; 10 × 512 MB = 5 120 MB slice tavanı
  bunun altında kalır). 20 PHP site için gereken figür ≈ **8 GB**'tır; 4 GB'ta
  kesinlikle sığmaz.
- **Birleşik tavsiye:** 4 GB → **6–8 site** (%70); 20 site hedefi → **8 GB**
  (20 × 512 MB slice + taban ≈ 8 GB sınıfı). Ara adım yok: 10 site ne 4 GB'ta
  burst güvenli, ne de 8 GB'ta gerekli.

## Yük testi düzeltmeleri — conntrack, fd limitleri ve alert gürültüsü (2026-11-20)

Bu bölüm 2026-11-20 yük testinin (`load_test.md`) birinci hata modunu ve
gözlenen iki yanlış kritik alarmı kalıcı hâle getirir.

### conntrack (birinci darboğaz)

Test öncesi tablo `46 849 / 65 536` (%72) doluydu; `nf_conntrack_tcp_timeout_
established` **432 000 s (5 gün)** idi ve Docker NAT akışları temizlenmeden
birikiyordu. 20–30 eşzamanlı istemcide tablo taştı: `dmesg` 345 kez
`nf_conntrack: table full, dropping packet` yazdı, TCP geri çekilmesi 10–28 s
kuyruk gecikmesi ve `499`/timeout üretti. `nf_conntrack_max=262144` çalışma
anında uygulandığında p20 rps 778 → 1 576, p30 hata 27 → 0, 60 s maksimum
gecikme 27 839 ms → 223 ms oldu.

Kalıcı yapılandırma: `/etc/sysctl.d/90-cloudpanel-conntrack.conf`
(kaynak: `ops/sysctl/`, kurulum: `ops/install-sysctl-tuning.sh`, deploy'a bağlı).

| Anahtar | Önce | Sonra | Gerekçe |
|---|---|---|---|
| `net.netfilter.nf_conntrack_max` | 65 536 | **262 144** | 50 istemci + Docker NAT için pay; ~80 MB üst sınır (3 901 MB VM) |
| `..._tcp_timeout_established` | 432 000 s | **86 400 s** | Bayat NAT kayıtlarını 1 günde sınırla; keep-alive oturumları etkilenmez |
| `..._tcp_timeout_close_wait` | 60 s | 60 s | Değişmedi (belgelenmiş varsayılan) |
| `..._tcp_timeout_fin_wait` | 120 s | **60 s** | Kapanan soketleri hızlı bırak |
| `..._tcp_timeout_time_wait` | 120 s | **30 s** | Kısa ömürlü bağlantı kuyruğunu küçült |

`modprobe nf_conntrack` + `/etc/modules-load.d/cloudpanel-conntrack.conf`
boot sırasında anahtarın var olmasını garanti eder. Doğrulama:
`sysctl --system` sonrası `nf_conntrack_max=262144`,
`established=86400`, `count < max`.

### Dosya tanımlayıcı limitleri

Systemd varsayılanı yumuşak **1024** fd idi; nginx her proksilenmiş istek için
istemci + upstream olmak üzere iki fd tutar, control-api ise 64 PostgreSQL
bağlantısına ek olarak istemci soketleri açar. Drop-in'ler:

- `/etc/systemd/system/nginx.service.d/limits.conf` → `LimitNOFILE=131072`
- `/etc/systemd/system/cloudpanel-control.service.d/limits.conf` → `LimitNOFILE=65536`

`LimitNOFILE` yalnızca yeni süreçte etkin olur; deploy sonunda nginx graceful
restart edilir (`systemctl try-restart nginx.service`). Doğrulama:
`grep 'open files' /proc/$(systemctl show -p MainPID --value nginx)/limits`.

### Alarm probe sertleştirmesi

`mariadb_down` ve `control_api_down` tek bir zaman aşımıyla kritik açıyordu
(CPU %100 iken 2 kez, ~61 s). Artık:

- MariaDB: bilgi şeması sorgusu **2 deneme**, her denemede **3 s + jitter**
  timeout; sorgu düşerse `mariadb-admin ping` süreç-seviyesi yedeği denenir.
  Yalnızca sorgu **ve** ping birlikte başarısızsa `ok=false`.
- Control API: `/health` **2 deneme**, 3 s + jitter; breaker yalnızca tüm
  denemeler bitince bir kez sayılır ve 60 s'de yeniden denenir.
- `mariadb_down` / `control_api_down` için `reopen_cooldown=1800 s`: gerçek bir
  kesinti ilk turda açılır (retry'ler zaten tükendi), geçici doygunluk ise aynı
  kuralı 30 dakika yeniden açamaz.

Gerçek kesinti testi: `systemctl stop mariadb` / `stop cloudpanel-control`
sonrası alarm 60 s içinde açılmalı; servis dönünce ilk sağlıklı turda kapanmalı.


## Tavan, rezerv değil (2026-11-27)

Soru: “100 site ekledim, çoğu az harcıyor; verdiğimiz RAM/CPU havuz mu, rezerv mi?” Cevap: **havuz**.

- Plan profilinin değerleri (Micro: `MemoryMax` 512 MB, `CPUQuota` %25, 4 PHP işçisi;
  Small: 1 GB, %50, 8 işçi) **tavandır**. Kimseye önceden bellek ayrılmaz.
- PHP havuzları `pm = ondemand`: işçi istek gelince açılır, 10 sn boşta kalınca kapanır.
  Boştaki site neredeyse sıfır RAM kullanır (cp1, 2026-11-26: acmehost'ün 4 sitesi toplam ~29 MB).
- Bütün siteler fiziksel RAM'i paylaşır; tavan, tek sitenin hepsini yemesini engeller. CPU da öyle.
- “Kapasite rezervi” (`provisioning.PROFILES`: Micro 128 MB / 250 m, Small 256 MB / 500 m) yalnız
  **kabul sayacıdır**: toplam, RAM × `ADMISSION_OVERCOMMIT` (4) ve CPU × 4'ü geçerse yeni site reddedilir.
  cp1 (1,9 GB): sınır ~7,7 GB → ~60 Micro. Değiştirmek için `CONTROL_ADMISSION_RAM_MB` /
  `CONTROL_ADMISSION_CPU_MILLIS`.
- Risk: tavan alt sınır garanti etmez. Çok site aynı anda yoğunlaşırsa RAM dolar → takas → yavaşlama;
  en kötü durumda çekirdek en büyük süreci sonlandırır. Oranı artırmadan önce Sağlık & İzleme →
  Kaynak kullanımı'ndan gerçek tepe kullanıma bakılır.
- Sihirbaz bu bilgiyi plan seçilirken gösterir. Ayrıntılı başvuru: `docs/service-plans.md`.
