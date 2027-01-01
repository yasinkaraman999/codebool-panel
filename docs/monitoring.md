# İzleme ve Uyarılar (M1)

Sağlık sekmesi, uyarılar ve exporter bu belgede anlatılır. Bu belge CloudPanel geliştirme sunucusundaki izleme servisini, eşikleri ve
operatör adımlarını anlatır. Tasarım ilkesi: sunucuda Prometheus, Grafana,
Alertmanager, Netdata veya benzeri ağır bir bileşen **kurulmaz**. Ölçümler
bellekte halka tamponlarda tutulur; kalıcı olan yalnızca uyarı durumudur.

## Bileşenler

| Bileşen | Kullanıcı | Görev |
| --- | --- | --- |
| `cloudpanel-metrics.service` | `cloudpanel-metrics` | `127.0.0.1:18081/metrics` (Prometheus metin) ve `/summary` (panel JSON) |
| `cloudpanel-metrics-collect.timer` | root | 60 saniyede bir docker / MariaDB / yedek / DNS anlık görüntüsü |
| `alerts`, `alert_ack` | PostgreSQL | Açık uyarı durumu ve kabul (ack) denetim kaydı |
| `monitoring_api.py` | control API | Süper yönetici uçları, exporter kapalıyken de veri gösterir |

Exporter 127.0.0.1'e bağlanır; SSH tünelinde yalnızca 18080 iletilir, 18081
dışarı açılmaz. `IPAddressDeny=any` ve `IPAddressAllow=localhost` bunu ikinci
kez garanti eder. Bellek hedefi **32 MiB** RSS'in altındadır (25 idi; güvenlik duvarı ve dışarı çıkış sinyalleriyle 26,3 ölçüldü, 2026-12-25); servis birimi
`MemoryMax=48M` ile sınırlıdır.

## Uçlar

- `GET /metrics` — Prometheus metin biçimi; 50'den fazla seri, etiketli.
- `GET /summary?range=1h|24h|7d` — 60 noktalı sparkline verisi.
- `GET /admin/health/overview` — süper yönetici; durum, sayaçlar, uyarılar, siteler.
- `GET /admin/alerts?status=open|all&limit=100` — uyarı listesi.
- `POST /admin/alerts/{id}/ack` — uyarıyı kabul et; tekrar gönderim aynı sonucu verir.
- `GET /admin/metrics/summary?range=1h` — exporter özeti; exporter kapalıysa
  `exporter: down` ile 200 döner, panel bozulmaz.
- `GET /alerts?status=open|all`, `POST /alerts/{id}/ack` — müşteri ve bayi
  (2026-12-01, `site_alerts_api.py`). Arayüzde menü → Anasayfa → **Uyarılar**.
  - **Görünen uyarılar:** kapsamı `site` olanlar, bir siteye bağlı satırlar ve
    disk kotası. Sunucu uyarıları yalnız süper yöneticide.
  - **Sahip nasıl bulunur:** okuma anında, sırayla `site_id`, `detail.domain`,
    `detail.account` (`ks<hex>`), `detail.container` (`katman-<hex>`) ve
    `detail.subscription_id`. Müşteri kendi sitelerini, bayi kendi
    müşterilerininkini görür.
  - **Dışarı ne gider:** yalnız özet, dosya yolları ve engellenen hedefler.

Uyarı kabulü (`Kabul et`) bildirimleri 24 saat veya uyarı çözülene kadar susturur;
satır panelde “Kabul edildi” olarak görünür. Aynı parmak izi için tek açık kayıt
vardır (kısmi benzersiz indeks).

## Metrik kataloğu

Depolama: **R** = bellek halkası (15 sn / 1 dk / 5 dk), **S** = root toplayıcı
anlık görüntüsü (`/run/cloudpanel-metrics/*.json`), **P** = PostgreSQL sorgusu.

| # | Metrik | Kaynak | Sıklık | Depo |
| --- | --- | --- | --- | --- |
| 1 | `host_cpu_percent{core}` | `/proc/stat` | 15 sn | R |
| 2 | `host_load1/5/15` | `/proc/loadavg` | 15 sn | R |
| 3 | `host_mem_total/available/used_percent` | `/proc/meminfo` | 15 sn | R |
| 4 | `host_swap_total/used/free/used_percent` | `/proc/meminfo` | 15 sn | R |
| 5 | `host_disk_used_percent{mount}` | `statvfs` | 60 sn | R |
| 6 | `host_inode_used_percent{mount}` | `statvfs` | 60 sn | R |
| 7 | `host_uptime_seconds` | `/proc/uptime` | 60 sn | R |
| 8 | `host_oom_kills_total` | `/proc/vmstat` | 60 sn | R |
| 9 | `docker_container_state{site,name,kind}` | `docker inspect` | 60 sn | S |
| 10 | `docker_containers{state}` | #9 toplamı | 60 sn | R |
| 11 | `docker_restarts_total{site}` | `RestartCount` | 60 sn | R |
| 12 | `docker_oom_killed{site}` | `State.OOMKilled` | 60 sn | R |
| 13 | `mariadb_up` + 7 sayaç | MariaDB `SHOW STATUS` | 60 sn | S |
| 14 | `pg_up` + 7 metrik | `pg_stat_*` | 60 sn | P/R |
| 15 | `control_api_up`, `control_api_health_seconds` | `/health` | 15 sn | R |
| 16 | `control_api_http_requests_total{class}` | uygulama ara katmanı | 15 sn | R |
| 17 | `control_api_request_seconds{quantile}` | uygulama ara katmanı | 15 sn | R |
| 18 | `jobs_total{status,operation}`, `jobs_open`, `jobs_oldest_open_seconds` | `jobs` | 60 sn | P/R |
| 19 | `job_success_total`, `job_failure_total` | `jobs.status` | 60 sn | R |
| 20 | `job_duration_seconds{operation,quantile}` | `jobs.updated_at-created_at` | 60 sn | R |
| 21 | `deploy_duration_seconds{quantile}` | #20 alt kümesi | 60 sn | R |
| 25 | `tls_expiry_days{site}`, `tls_expiring_14d`, `tls_expired` | `site_network` | 60 sn | P/R |
| 26 | `ca_expiry_days` | yerel CA dosyası | 1 saat | R |
| 27 | `backup_age_seconds{source}` | zorunlu yedek kökleri (`pg_dump`, `mariadb`) mtime | 60 sn | S |
| 27b | `clp_backup_age_seconds{source}` | isteğe bağlı CloudPanel anlık görüntü ağacı (`clp_backups`), yalnızca readdir | 60 sn | S |
| 28 | `dns_zones_expected/actual/drift` | PostgreSQL + PowerDNS | 60 sn | S/R |
| 29 | `dns_up` | PowerDNS API | 60 sn | S |
| 30 | `site_health{site}` | PostgreSQL + kapsayıcı durumu | 60 sn | P/S |

## Eşikler

| Kural | Uyarı | Kritik |
| --- | --- | --- |
| `disk_used` | %85 | %95 |
| `inode_used` | %85 | %95 |
| `mem_available` | toplamın %15'i | %8'i |
| `swap_used` | %60 | %85 |
| `load1` | 4.0 | 8.0 |
| `disk_forecast` | 14 gün içinde dolacak | — |
| `control_api_down` | — | 2 örnek |
| `control_api_5xx` | 5 dk'da 5 | 5 dk'da 20 |
| `control_api_latency` p95 | 1.5 sn | 3 sn |
| `job_stuck` | 10 dk | 30 dk |
| `job_failure_spike` | 15 dk'da 3 | 15 dk'da 5 |
| `tls_expiry` | 14 gün | 7 gün |
| `backup_stale` | 26 saat | 50 saat |
| `clp_backup_stale` | 14 gün | — (yalnızca uyarı) |
| `mariadb_down`, `pg_down` | — | 2 başarısız örnek |
| `collector_stale` | 3× çevrim | — |

Bir kural iki ardışık ihlalden sonra açılır, iki sağlıklı örnekten sonra çözülür.
Tekrarlı bildirim kritik için 60 dakika, uyarı için 6 saat aralıklıdır.

### CloudPanel'in kendi yedek ağacı (`/home/clp/backups`)

Bu ağaç CloudPanel'in kendi cron'uyla (~günlük) oluşur, şifreli yedek
zincirinden **hariçtir** ve saatlik `backup_stale` sözleşmesine dahil
**edilmez**: kadansı bizim kontrolümüzde değildir ve her anlık görüntü
~350 MB'tır (1,1 GB / 3 anlık görüntü); saatlik tazelik kontrolü yanlış alarm
üretir, haftalık artefakt olarak eklemek ise aynı LUN'a haftada yüzlerce MB
kopya yazar. Bunun yerine yaş yalnızca dizin adından (`YYYY-MM-DD_HH-MM-SS`,
tam ağaç taranmaz) hesaplanır ve 14 günü aşarsa yalnızca **uyarı** seviyesinde
`clp_backup_stale` açılır. Bu kural `backup_stale`'a yükselmez; `backup_stale`
fingerprint'i her kaynak için ayrıdır.

## Webhook

> Güncel yol ve yönlendirme kuralları için aşağıdaki
> “Uyarı hijyeni ve webhook kanalı (M1.1)” bölümüne bakın; bu bölümdeki
> `/etc/cloudpanel-metrics/webhook.json` yolu artık kullanılmıyor.

Varsayılan olarak kapalıdır. Etkinleştirmek için root sahipliğinde **0600**
izinli `/etc/cloudpanel-metrics/webhook.json` oluşturun:

```json
{"version": 1, "url": "https://ornek.invalid/hook", "secret": "uzun-rastgele-deger"}
```

Gövde:

```json
{"version":1,"event":"opened|escalated|repeat|resolved","alert":{"id":"…","rule":"disk_used",
 "severity":"critical","scope":"host","site_id":null,"summary":"…","value":95.2,
 "threshold":95.0,"opened_at":"…","last_seen":"…"}}
```

`X-CloudPanel-Signature: sha256=<hmac>` başlığı gövdenin HMAC-SHA256 özetidir.
Zaman aşımı 5 sn, 3 deneme (1/5/30 sn), yönlendirme kapalı, yanıt gövdesi en
fazla 2 KiB okunur ve loglanmaz. 4xx yanıtı yeniden denenmez. E-posta uyarı teslimi M1'de
bilinçli olarak kapalıdır: yerel mail yığını dev modundadır (yalnız loopback,
dış teslim yok, bkz. [mail-server.md](mail-server.md)); dış aktarıcı webhook'u
e-postaya çevirebilir.

## Neler izlenmez

- **nginx `stub_status` yok.** CloudPanel yapılandırmayı sahiplenir; 18082 gibi
  yeni bir dinleyici yapılandırma sahipliği kanıtlanmadan eklenmez. API 5xx ve
  site/kapsayıcı durumu en önemli sinyalleri kapsar.
- Erişim günlüğü ayrıştırılmaz (`--no-access-log` bilinçli).
- Kalıcı metrik veritabanı, journald kazıma ve istek izleme yoktur.
- Yedek yaşı yalnızca gerçek bir yedek dizini varsa raporlanır; “Yedek yaşı:
  bilinmiyor” kalıcı bir kritik uyarı üretmez.

## Operatör notları

- Durum: `systemctl status cloudpanel-metrics.service cloudpanel-metrics-collect.timer`
- Anlık görüntü: `ls -l /run/cloudpanel-metrics/*.json`
- Toplayıcı `Type=oneshot` olduğu için birimi `RuntimeDirectoryPreserve=yes` taşır;
  aksi hâlde çalışma dizini her turda silinir ve anlık görüntüler exporter'a ulaşmaz.
- Uyarılar: `psql -d cloudpanel_control -c "select rule,severity,status,summary from alerts where status <> 'resolved'"`
- Servis kapalıysa panel “İzleme servisi yanıt vermiyor; yalnızca kayıtlı
  uyarılar gösteriliyor.” der; kayıtlar PostgreSQL'den okunur.
- Exporter yeniden başladığında açık parmak izleri veritabanından gelir; aynı
  uyarı için ikinci kez bildirim gönderilmez.
- Veritabanı erişimi `cloudpanel-metrics` rolüyle, Unix soketi üzerinden peer
  auth ile yapılır; parola saklanmaz. Rol `users`, `sessions` ve kimlik
  bilgilerini okuyamaz.
- M1 yeni bir sudoers kuralı eklemez: exporter ayrıcalıksızdır, ayrıcalıklı okuma root oneshot toplayıcıdadır.
- Toplayıcı bir kaynağı okuyamazsa yalnızca o kaynağın serileri düşer; devre
  kesici 5 dakika boyunca yeniden denemeyi durdurur ve exporter çalışmaya
  devam eder.

## Uyarı hijyeni ve webhook kanalı (M1.1)

Bu bölüm yukarıdaki Webhook bölümünün yerine geçer.

### Neden 16 kez açıldı

`control_api_latency` 24 saatte 16 kez açıldı; her satır 30–90 saniyede
kendiliğinden kapandı ve hiçbirinde `repeat_count` artmadı. Değerler 4–12 sn,
oysa servis taban çizgisi p95'i 4 ms. Kök neden iki katmanlıydı:

1. **Örnek sayısı**: p95 tek bir 60 sn'lik pencerede ~25 istekle
   hesaplanıyordu. `ceil(0.95×25)−1 = 23` indeksi, 25 örneğin 24.'sü, yani
   pratikte **en yavaş istek**. Tek bir 6–12 sn'lik yönetim isteği (ağır test
   koşusu, yavaş istemci, eşzamanlı dağıtım) p95'i anında eşiğin üstüne taşıdı.
2. **Kanıt süresi**: kural 2 × 30 sn ihlalden sonra açılıyor, 2 sağlıklı
   örnekten sonra kapanıyordu. Tek bir yavaş saniye, 60 sn içinde açılıp
   kapanan bir satır üretmeye yetiyordu.

Gecikme **gerçekti** (istek gerçekten saniyeler sürdü) ama **alarm değildi**:
p95 bir persentil değil tekilliğin kendisiydi. Hiçbir kural gizlenmedi; ölçüm
ve kanıt eşikleri düzeltildi.

### Yeni davranış

| Kural | Ardışık ihlal | Sağlıklı örnek | Yeniden açılma beklemesi | Asgari örnek |
| --- | --- | --- | --- | --- |
| varsayılan | 2 | 2 | 0 | 0 |
| `control_api_latency` | 4 | 4 | 30 dk | 25 |

- `/internal/metrics.json` gecikmeyi **300 sn** pencerede, `samples` ve `max`
  alanlarıyla yayınlar. `p95` gerçek persentildir; tek bir yavaş istek
  `max`'ı büyütür, `p95`'i büyütmez.
- Örnek sayısı 25'in altındaysa latency kuralı **açılmaz**; açık bir satır da
  kanıt yokken çözülmez (donar). Tek istisna: **medyan (p50) da uyarı eşiğinin
  üstündeyse** bu tekilliğin değil, tüm API'nin yavaşladığının kanıtıdır; asgari
  örnek koşulu atlanır ve gerçek yavaşlama gizlenmez.
- Şiddet **mandallıdır**: açık uyarı yükselir (warning → critical), asla
  düşmez; düşüş yalnızca çözülünce olur.
- Yükselme bir kez `escalated` olayıdır: satır güncellenir, onaylanmış uyarı
  yeniden açılır, e-posta ve Telegram `alerts.notify_due_at` (074) ile haber verir.
- Kaynağı okunamayan kuralın açık uyarısı olduğu gibi kalır (`unknown_rules`).
- Süre koşulu: `load1` ve `swap_used` 5 dk, `mem_available` 2 dk; `oom_kill` hemen
  açılır, 1 saat görünür. Kritik için de aynı süre aranır.
- `disk_forecast` saatte bir `metric_history`'deki son 14 günün günlük disk
  ortalamalarından hesaplanır (en az 5 gün veri). Günlük artış, günden güne
  değişimin ortancası ile toplam değişimin küçüğüdür; tek seferlik büyük yükleme
  veya yedek döngüsü uyarı açmaz. Artış yokken iki saat sonra çözülür.
- Aynı parmak izi çözüldükten sonra 30 dk içinde aynı veya daha düşük şiddette
  yeniden açılmaz. Yükseltme (critical) bu beklemeyi atlar.
- Çözülme yalnızca `healthy` sayısı kadar **ardışık** sağlıklı değerlendirmeden
  sonra olur; tek bir sessiz tur uyarıyı kapatmaz.

### Yeniden başlatma ve mükerrer kayıt

Parmak izi `sha256(rule|scope|site)` ile deterministiktir. Servis açılışta
`alerts` tablosundaki açık/kabul edilmiş satırları okur (`load_open`) ve motor
durumuna alır; bu yüzden yeniden başlatma yeni bir `open` satırı veya ikinci
bir bildirim üretmez. Veritabanındaki kısmi benzersiz indeks
(`alerts_one_open`) son savunmadır. Kabul edilmiş (`acknowledged`) satır
yeniden başlatmada 24 saat susturulmuş olarak devralınır.

### Çırpınma (flap) dedektörü

Bir kaynak 1 saat içinde **3'ten fazla** aç/kapa döngüsü tamamlarsa 30 dakika
bastırılır ve tek bir `alert_flapping` özeti açılır:

```json
{"rule":"alert_flapping","scope":"source","severity":"warning",
 "summary":"mariadb_down kaynağı 60 dakikada 4 kez açılıp kapandı; 30 dakika bastırıldı.",
 "detail":{"source":"mariadb_down","cycles":4,"window_seconds":3600,
           "suppressed_until":"2026-11-20T13:37:33Z"}}
```

Özet parmak izi kaynak başına ayrıdır, dolayısıyla tek satır olur. Bastırma
süresi dolunca özet kendiliğinden çözülür ve döngü sayacı sıfırdan başlar.
Döngü durumu `/var/lib/cloudpanel-metrics/flap.json` içinde tutulur; servis
yeniden başlasa da bastırma kaybolmaz. `alert_flapping` kendisi asla
bastırılmaz.

### Test koşusu bastırma dikişi

Kodda gömülü kural listesi yoktur. Bir kural yalnızca root tarafından
yazılabilen, **son kullanma tarihi zorunlu** bir dosya adı verdiyse bastırılır:

```json
{"version":1,"rules":{
  "control_api_latency":{"until":"2026-11-20T14:00:00Z","reason":"e2e-suite"}}}
```

Dosya: `/run/cloudpanel-metrics/suppressions.json` (ya da
`METRICS_SUPPRESS_FILE`). Süre dolunca kural kendiliğinden geri gelir; süresiz
kayıt kabul edilmez. Bastırma yalnızca **yeni açmayı** engeller; açık bir
uyarı normal şekilde çözülebilir. Bozuk/eksik dosya yok sayılır.

### Webhook kanalı

Yapılandırma: `/etc/cloudpanel-control/alert-webhook.json`, **0600**. 0600
"yalnızca sahibi okur" demektir; bu yüzden dosyanın sahibi exporter'ın servis
kullanıcısıdır (`cloudpanel-metrics`). Dizin `0711/0751` ile yalnızca geçiş
(traverse) izni verir; içerik listelenemez. `root` sahipliği de kabul edilir.

```json
{"version":1,"enabled":true,
 "url":"https://ornek.invalid/hook","secret":"uzun-rastgele-deger",
 "headers":{"X-CloudPanel-Env":"prod"},
 "timeout":5,"retries":3,"backoff":[1,5,30],
 "base_url":"https://panel.ornek",
 "routes":{
   "panel":true,
   "webhook":{"enabled":true,"min_severity":"warning",
              "events":["opened","resolved"],
              "rules":{"alert_flapping":{"enabled":true}}},
   "email":{"enabled":false,"min_severity":"critical"}}}
```

- `enabled:false`, geçersiz JSON, 0644+, sembolik bağ, 32 KiB üstü veya
  `http(s)` dışı URL → kanal sessizce kapalıdır.
- Gövde genel amaçlı JSON'dur: `version,event,id,fingerprint,severity,source,
  rule,title,summary,status,scope,site_id,value,threshold,opened_at,last_seen,
  resolved_at,links{panel,alert}`. Sır, başlık değeri ve yapılandırma gövdeye
  girmez.
- `X-CloudPanel-Signature: sha256=<hex>` gövdenin HMAC-SHA256 özetidir;
  `X-CloudPanel-Timestamp` ve `X-CloudPanel-Event` de gönderilir. Yapılandırma
  başlıkları `Content-Type`, `User-Agent` ve imza başlığını ezemez.
- 2xx başarı; 429 ve 5xx yeniden denenir (yapılandırılmış backoff, en çok 5
  deneme); diğer 4xx yeniden denenmez; yönlendirme izlenmez.
- Devre kesici: 3 başarısız teslimattan sonra 5 dakika `circuit_open`; bu
  sırada istek atılmaz ve exporter beklemez.
- Teslimat **ayrı, sınırlı bir kuyruk iş parçacığında** yapılır (`queue_size`
  64). Webhook kapalıyken panel, `/metrics` ve `/summary` etkilenmez; kuyruk
  dolarsa olay düşürülür ve sayaç artar.
- Yönlendirme kaynak (kural) ve şiddet bazlıdır; `panel` (veritabanı satırı)
  her zaman açıktır, webhook ve e-posta isteğe bağlıdır. `repeat` olayları
  webhook'a ve e-postaya **gitmez**; yalnızca açılış ve çözülme gider.
- E-posta M1'de kapalıdır (MTA yok); `email_sender` enjekte edilebilir bir
  kancadır, varsayılanı hiçbir şey göndermez.

### Test gönderimi

`POST /admin/alerts/test-webhook` — yalnızca süper yönetici. API, exporter'ın
loopback `/internal/test-webhook` ucunu çağırır; yanıt yalnızca
`{ok,status,attempts,error,target}` alanlarını taşır (URL/sır/başlık yok).
5 saniyede bir sınır, ikinci çağrıda `429`; exporter kapalıysa `503`. Test
olayı `"test":true` ve `rule:"webhook_test"` ile işaretlenir.

### Operatör komutları

```bash
# kanal durumu (URL/sır yok)
curl -s http://127.0.0.1:18081/summary | jq .channels
# uçtan uca test (süper yönetici oturumu ile)
curl -s -X POST -H "Authorization: Bearer $SESSION" \
  http://127.0.0.1:18080/admin/alerts/test-webhook
# açık uyarılar ve çırpınma durumu
psql -d cloudpanel_control -c \
  "select rule,severity,status,repeat_count from alerts where status<>'resolved'"
cat /var/lib/cloudpanel-metrics/flap.json
# test koşusu bastırma örneği
printf '%s' '{"version":1,"rules":{"control_api_latency":{"until":"2026-11-20T14:00:00Z","reason":"e2e"}}}' \
  | sudo tee /run/cloudpanel-metrics/suppressions.json >/dev/null
```

## Docker toplayıcısı (Docker 29 düzeltmesi, 2026-11-20)

`cloudpanel-metrics-collect` artık kapsayıcıları `docker ps -aq` ile listeler,
sonra yalnızca bulunan kimlikleri `docker inspect --type container <id...>` ile
denetler. Docker 29 argümansız `inspect` çağrısını `rc=1` ile reddettiği için
eski toplayıcı tüm kapsayıcı metriklerini sessizce sıfırlıyordu. Boş host
geçerli bir durumdur: kimlik yoksa `ok: true`, boş liste yazılır.

| Seri | Anlam |
| --- | --- |
| `docker_up` | Toplayıcı kaynağı sağlıklı (1) / başarısız (0) |
| `container_count` | Toplayıcının bildirdiği kapsayıcı sayısı |
| `docker_container_state{site,name,kind,state,health}` | Kapsayıcı başına durum |
| `docker_containers{state}` | Durum başına toplam |
| `docker_restarts_total{site}`, `docker_oom_killed{site}` | Restart / OOM |

`docker.json` üç ardışık toplamada `ok: false` dönerse `docker_down` (critical,
host) uyarısı açılır; tek bir `docker ps` hatası sayfa üretmez. Kaynak
düzeldiğinde `docker_up=1` döner ve uyarı iki sağlıklı örneklemde kapanır.

## Yayın sırasında uyarı

`deploy-control-api.sh` API'yi durdurmadan önce `/run/katman-deploy` dosyasını yazar, bitince siler.
Dosya tazeyken `control_api_down` uyarısı açılmaz. Dosya 10 dakikadan eskiyse ya da root'a ait
değilse sayılmaz. Panelden yapılan sunucu güncellemesi de aynı dosyayı kullanır. Yani takılan bir yayın ve gerçek çökme yine bildirilir.

## Alan adı bazlı log ve trafik istatistikleri

**Ziyaretçiler (migration 089).** Tekil ziyaretçi = aynı gün aralığında aynı IP ve tarayıcıyla en az
bir sayfa açan kişi. Sayfa = başarılı GET; resim, script, API ve hatalı istekler sayılmaz. Bot =
kendini bot, kütüphane ya da izleme aracı olarak tanıtan (veya hiç tanıtmayan) istemci; tarayıcı
taklidi yapan bot ayırt edilemez. Ülke sunucudaki GeoIP dosyalarından bulunur (dışarıya sorulmaz;
veri 2024 tarihli). IP yerine özet saklanır, 31 günde silinir; alan adı başına günde en çok 50.000
ziyaretçi yazılır. Günler UTC'dir.

Loglar ve İstatistikler sekmeleri domain tab kayıt defterine
(`KatmanDomainTabs.register('logs'|'stats', …)`) bağlı bağımsız görünümlerdir;
`app.js`/`index.html` değişmez. Kontrol API'si log dosyasını **hiç okumaz**:
her istek, veritabanındaki `hostname` + `site_id` ile kök yardımcıya gider.

### Bileşenler

| Bileşen | Kullanıcı | Görev |
| --- | --- | --- |
| `services/control-api/logs_api.py` | control API | `/domains/{id}/logs*` uçları, RBAC, redaksiyon, indirme denetimi |
| `services/control-api/stats_api.py` | control API | `/domains/{id}/stats` okuma, süper yönetici yeniden kurma |
| `ops/cloudpanel-logreader` | root | Yol allow-list'li okuma/tail/indirme (sudo ile) |
| `ops/cloudpanel-logstats-job` | root | Artımlı nginx erişim log toplayıcı (oneshot) |
| `ops/systemd/cloudpanel-logstats.timer` | root | 5 dakikada bir toplayıcı |

### Log kaynakları ve uçlar

- `GET /domains/{id}/logs/sources` — `access`, `error`, `php`, `app`
  (konteyner) kaynakları; boyut ve son 14 döndürülmüş tarih.
- `GET /domains/{id}/logs?source=&lines=&q=&level=&cursor=` — en çok **500**
  satır, 1 MiB pencere, satır başına 8 KiB; `cursor` bir **satır sınırı**
  byte offset'idir (geri sayfalama parça üretmez).
- `GET /domains/{id}/logs/tail?cursor=<inode>:<offset>` — takip modu; tam
  satırlar ilerletilir, yarım yazım tekrar denenir, inode değişimi veya dosya
  küçülmesi rotasyon sayılır ve baştan başlanır.
- `GET /domains/{id}/logs/download?source=&date=YYYY-MM-DD` — güncel veya
  döndürülmüş (`.gz` dahil) dosya; **50 MiB** üstü `413`; spool
  `/var/lib/cloudpanel-control/log-spool` altında, sunulduktan sonra silinir.
  Her indirme `subscription_events` tablosuna `logs.download` olarak yazılır.

### Log erişim modeli (kimlik yoldan değil, veritabanından gelir)

Yol hiçbir zaman istemciden **ve dosya sistemindeki konumdan** türetilmez:

1. Kontrol API'si istenen domain'i veritabanında çözer ve yardımcıya yalnızca
   `hostname` + `sites.id` gönderir.
2. Yardımcı beklenen hesabı bu kimlikten yeniden türetir: UUID site kimliği →
   `ks<hex>` (provision ile aynı kural); eski slug kimlikler → `htdocs/<hostname>`
   dizinini sahiplenen **tek** hesap (0 veya >1 eşleşme kapalı kapı = `site`).
3. Bağ doğrulanır: `/home/<user>` ve `/home/<user>/htdocs/<hostname>` gerçek
   dizin olmalı ve o hesaba ait olmalıdır. Böylece (hostname, site_id) çifti
   birbirine bağlanır; uyuşmaz çift okuma yapamaz.
4. Okunacak dosya listesi sabittir (`logs/nginx/{access,error}.log`,
   `logs/php/error.log`, `logs/mail/mail.log` ve `…-YYYY-MM-DD[.gz]`).
   Vhost bir başka yol bildiriyorsa okunmaz: kanonik yol tek yetkili kaynaktır
   (uyuşmazlık `path` hatasıdır).
   Konteyner (`app`) kaynağı yalnızca UUID site kimlikleri için açılır: konteyner
   yalnız site kimliğiyle eşleştiği için, hesaba bağlanamayan eski slug
   kimliklerde bu kaynak kapalı (fail-closed) döner.
5. Dosya `/home` → kullanıcı → `logs` → tür sırasıyla **bileşen bileşen**
   `O_NOFOLLOW` + `dir_fd` ile açılır; her dizin dünya-yazılabilir değil ve
   sahibi hesap (veya root) olmalıdır. Dosya için: normal dosya, `st_nlink==1`
   (hardlink reddi), dünya-yazılabilir değil, sahibi hesap **veya** root + site
   grubu / root:adm, ve son `realpath` beklenen `logs/<kind>/` altında.
6. Açılan **tek fd** üzerinden `fstat`/`seek`/`read` yapılır; `stat` sonrası
   dosya değiştirilse bile okuma başka yere yönlenemez (yarış yok).

Bu nedenle bir tenant kendi `logs` dizinini başka bir tenant'a ya da
`/etc/hostname`, `/etc/cloudpanel-control/*` gibi kök dosyalara symlink/hardlink
ile yönlendiremez: symlink bileşeni, hardlink, yabancı sahiplik ve dünya
yazılabilirliği reddedilir; hata kapalı (fail-closed) döner.

`Authorization`, `Cookie`/`Set-Cookie` ve `password|token|api_key|secret`
parametreleri kökte ve API sınırında ikinci kez maskelenir. Sorgu dizesi
ayrıştırıcısı değeri gerçek sınırda (`&`, boşluk, tırnak, `[`/`]`, `{`/`}`)
keser; `password=[redacted]` sonrası kalan parametreler görünür kalır.

Yetki: süper yönetici tüm alan adlarını, reseller kendi aboneliklerini,
müşteri yalnızca kendi aboneliğini görür. Yabancı veya bozuk kimlik `404`
döner (varlık sızdırmaz). Kullanıcı başına dakikalık hız sınırı vardır
(kaynak 60, okuma 120, takip 240, indirme 6).

### İstatistik toplama

`cloudpanel-logstats-job` her çalışmada en çok **100 000 satır / 20 saniye**
okur (birim `MemoryMax=192M`). Erişim logu okuyucuyla aynı modelle açılır
(DB kimliğinden türetilen hesap + kanonik yol + `O_NOFOLLOW` bileşen yürüyüşü +
sahiplik/hardlink kontrolü). Durum (`offset`, `inode`, `file_size`) kovalarla
**aynı işlemde** yazılır; çökme yalnızca sayılmamış byte'ları tekrar okutur.

Dayanıklılık: ani kapanmadan kalan NUL baytlar satırdan ayıklanır. Bir domain'in
hatası yalnız onu etkiler (işlemi geri alınır, sonraki çalışmada yeniden denenir);
birim yine başarısız çıkar ve `systemd_failure` uyarısı açılır.

Eşzamanlılık: her domain için `/run/lock/cloudpanel-logstats/<id>.lock`
üzerinde `flock` alınır ve işlem içinde `pg_advisory_xact_lock` ile ikinci katman
vardır. Yeniden kurma (`--rebuild`) tek işlemde önce domain'in saatlik
kovalarını siler, sonra dosyayı baştan okuyup yazar; 4 paralel rebuild bile tam
sayı üretir (şişme yok).
Küçülen dosya veya inode değişimi offset'i sıfırlar; tek satır 1 MiB'ı aşarsa
tamponlanmadan atlanır. Kovalar UPSERT edilir; aynı girdi iki kez sayılmaz.

- `domain_stats_hourly` — saat (UTC) başına istek, byte, `2xx/3xx/4xx/5xx`,
  top-20 URL/IP/UA/durum ve ms histogramı.
- `domain_stats_state` — kaynak başına byte offset + inode.
- Saklama **90 gün**; her çalıştırmada eski satırlar silinir.
- p95, sınırlı histogramdan (5…10000 ms kovaları) yaklaşık hesaplanır; log
  biçiminde `$request_time` yoksa `null` döner.

`GET /domains/{id}/stats?range=24h|7d|30d` en çok 745 saatlik satırı Python'da
birleştirir; seri boşlukludur (veri olmayan saat `0`). `POST
/domains/{id}/stats/rebuild` yalnızca süper yönetici içindir, aynı işi tek
domain için sınırlı çalıştırır ve `stats.rebuild` olayı yazar.

### Operatör komutları

```bash
# toplayıcıyı elle çalıştır (tek domain)
sudo /usr/local/sbin/cloudpanel-logstats-job --domain <uuid> --max-lines 50000
# son çalıştırma ve kova durumu
systemctl list-timers cloudpanel-logstats.timer
psql -d cloudpanel_control -c \
  "select domain_id,hour,requests,bytes from domain_stats_hourly order by hour desc limit 5"
# log okuyucunun gördüğü yollar (sır içermez)
printf '%s' '{"hostname":"ornek.com","site_id":"ks12ab"}' \
  | sudo /usr/local/sbin/cloudpanel-logreader paths
# indirme spool'u
sudo ls -l /var/lib/cloudpanel-control/log-spool
```

Bellek hedefi: okuyucu 1 MiB pencere + 8 KiB satır tavanı; toplayıcı tek
seferde sabit histogram ve top-20 sayaçları tutar. 4 GB RAM'li sunucuda
ölçülen 10 MB parse süresi **< 1 s**, tepe RSS **< 20 MB** (`tests/test_stats_parser.py`).

### Veritabanı rolleri (en az yetki)

| Rol | Yetki | Kullanan |
| --- | --- | --- |
| `cloudpanel_logstats` | yalnız `logstats_domains` görünümünde `SELECT` + `domain_stats_hourly`/`domain_stats_state` üzerinde `SELECT/INSERT/UPDATE/DELETE` | `cloudpanel-logstats-job` (timer + API rebuild) |
| `root` (peer) | istatistik/domain tablolarına erişim **kaldırıldı** | — |

`cloudpanel_logstats` parolası deploy sırasında üretilir, `ALTER ROLE … PASSWORD`
ile stdin'den uygulanır ve `/etc/cloudpanel-control/logstats.dsn` dosyasına
`0600 root:root` olarak yazılır (DSN `user=root` içermez). Deploy sonunda
`has_table_privilege` ile users/sessions/auth/… tablolarının okunamadığı ve
görünümün okunabildiği doğrulanır; gerçek bir DSN girişi de denenir.

### Kurulum

```bash
install -m 0755 ops/cloudpanel-logreader ops/cloudpanel-logstats-job /usr/local/sbin/
install -m 0644 ops/systemd/cloudpanel-logstats.service \
  ops/systemd/cloudpanel-logstats.timer /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now cloudpanel-logstats.timer
# /etc/sudoers.d/cloudpanel-logreader
#   controlapi ALL=(root) NOPASSWD: /usr/local/sbin/cloudpanel-logreader
```

Kontrol API birimi değişmez; `logs_api.install_logs(...)` ve
`stats_api.install_stats(...)` çağrıları `app.py` sahibinin kapsamındadır.

## DNS beklenen bölge sayısı (2026-11-23)

`dns_zones_expected` = builtin moddaki, `dns_enabled`, silinmemiş/başarısız olmayan birincil ve addon
alan adları + dev `.test` ağına bağlı siteler. Cloudflare/external alan adları sayılmaz (eskiden her
`*.test` site sayılıyordu; üretimde demo satırları sahte `dns_drift` üretiyordu). Exporter rolü
`cloudpanel-metrics`'e `domains` için SELECT verilir (deploy).


## Kaynak kullanımı: abonelik ve servis başına RAM/CPU (2026-11-26)

Sağlık & İzleme sayfasının “Kaynak kullanımı” bölümü.

- Toplayıcı (`cloudpanel-metrics-collect`, dakikada bir) cgroup v2'den okur ve
  `/run/cloudpanel-metrics/resources.json` yazar. Bellek: `memory.current - file + shmem - slab_reclaimable`
  (geri alınabilir önbellek sayılmaz); takas `memory.swap.current`; CPU `cpu.stat usage_usec` farkı.
- Gruplar: PHP siteleri `cloudpanel.slice/cloudpanel-ks<hex18>.slice`; Node/Python/.NET siteleri
  `katman-<site>` konteynerleri; servisler kategoriye göre (veritabanı, posta, web, panel, DNS, sistem);
  ortak `php*-fpm` içinde kalan havuzlar site kullanıcısına göre ayrılır.
- Exporter `/resources?range=1h|24h|7d`; API `GET /admin/resources` (superadmin) siteleri aboneliklere bağlar.
- Görünüm `static/views/resources.js`: RAM dağılım çubuğu, abonelik tablosu (siteler RAM tavanıyla),
  bileşen tablosu, eğilim çizgileri.
- Ayrıntı ve doğrulama: PROGRESS §2.43.

## Telegram kanalı (2026-12-16)

Operatör bildirimleri e-postaya ek olarak Telegram'a da gidebilir. Ayar yeri:
Sunucu Yönetimi › E-posta Bildirimleri › **Telegram** sekmesi (yalnız superadmin).

- **Bot anahtarı (token):** yalnız `/etc/cloudpanel-control/telegram.env`
  (`TELEGRAM_BOT_TOKEN=`, 0600, sahibi `controlapi`, smtp.env ile aynı desen).
  Panel anahtarı stdin JSON ile root yardımcısına verir:
  `cloudpanel-telegram-secret set|clear` (sudoers'ta tek tek sabitlenmiş iki satır).
  PostgreSQL'e yazılmaz (tablolarda token biçimine karşı CHECK var), hiçbir API
  döndürmez (yalnız `token_set` + son 4 karakter), loglanmaz. Biçim:
  `^\d{5,12}:[A-Za-z0-9_-]{30,64}$`.
- **PG'de:** `telegram_settings` (sohbet kimliği `-100…` veya `@kanal`, ana
  anahtar, olay seçimi, son test sonucu) ve `telegram_outbox` (gönderim kaydı:
  benzersiz idempotency anahtarı, durum, deneme sayısı, redakte hata). Migration 064.
- **Olaylar (ayrı anahtarlar):** kritik uyarılar (site_down dahil), kritik
  uyarı çözüldü "✅ Çözüldü" (varsayılan kapalı; yalnız Telegram'a gönderilmiş
  uyarılar için), disk, yedek başarısız/eski (günde bir), WAF artışı. Açılmadan
  önceki olaylar gönderilmez (`enabled_at`).
- **Gönderim:** `cloudpanel-mailer.timer` (30 sn) içinde `telegram.run`; SMTP
  kapalıyken de çalışır (unit artık smtp.env **veya** telegram.env varsa koşar).
  HTTPS POST `api.telegram.org/bot…/sendMessage`, düz metin (parse_mode yok),
  10 sn zaman aşımı, yönlendirme ve proxy yok; URL hiçbir yere yazılmaz.
  Ağ/5xx: üstel geri çekilme (30 sn → 30 dk, en çok 6 deneme); 429:
  `retry_after` kadar bekler ve partinin kalanını erteler; diğer 4xx: durur
  (401/403/404'te parti 10 dk ertelenir).
- **Yoğunluk sınırı:** dakikada en çok 20 mesaj; fazlası öncelik sırasına göre
  (kritik > disk > yedek > WAF > çözüldü) tek "⚠️ Bildirim yoğunluğu" mesajında
  birleşir (`collapsed`).
- **Test mesajı:** "Test mesajı gönder" — kapalıyken de çalışır, kullanıcı başına
  15 dakikada 5 deneme, `auth_events`'e `telegram_test` olarak yazılır; Telegram'ın
  hata açıklaması (token temizlenmiş) gösterilir.

Kontrol:

```bash
sudo ls -l /etc/cloudpanel-control/telegram.env      # -rw------- controlapi
sudo -u controlapi /opt/cloudpanel-control/venv/bin/python /usr/local/sbin/cloudpanel-mailer --once | jq .telegram
sudo -u postgres psql -d cloudpanel_control -c "SELECT event,status,attempts,last_error,created_at FROM telegram_outbox ORDER BY created_at DESC LIMIT 10"
```

## Site erişilebilirlik kontrolü (2026-12-16)

Her site dakikada bir sunucunun içinden HTTP ile kontrol edilir; yüzde, ayrı bir
örnek tablosu olmadan `site_down` uyarı geçmişinden hesaplanır.

- **Kontrol (root toplayıcı, `cloudpanel-metrics-collect`).** Site listesi
  PostgreSQL'den, exporter'ın salt okunur `cloudpanel-metrics` rolüyle (peer
  auth; yalnız psql alt süreci o uid'e düşer) okunur: `state='ready'`, türü olan
  siteler, en çok 300. Exporter'ın yazdığı bir hedef dosyası kullanılmaz; root
  süreç ayrıcalıksız bir servisin yeniden yazabileceği dosyaya göre iş yapmaz.
  - Atlananlar: sahibinin durdurduğu uygulama, askıdaki alan adı
    (`domains.status='suspended'`, abonelik askısı da bunu ayarlar), geçersiz
    alan adı (katı regex).
  - İstek `GET /`, TCP her zaman `127.0.0.1`'e sabit; SNI ve `Host` alan adıdır
    (`curl --resolve` gibi). Vhost'ta `listen … ssl` yoksa http. Sertifika
    doğrulanmaz (geçerlilik `tls_expiry`'nin işi). Yönlendirme izlenmez, gövde
    okunmaz/saklanmaz. Zaman aşımı 8 sn, 8 iş parçacığı, 40 sn bütçe; bitmeyen
    site önceki sonucunu `skipped: budget` ile korur.
  - UP = 500'ün altındaki her HTTP yanıtı (2xx/3xx/401/403/404). DOWN =
    `timeout`, `refused`, `connect`, `tls`, `protocol` veya `http_5xx`.
  - Çıktı `/run/cloudpanel-metrics/uptime.json` (0644): site başına
    `site_id, domain, kind, mode, up, status, error, ms, checked_at, skipped,
    fail_streak, ok_streak`. Ardışık sayaçlar dosyada taşınır.
  - Birim: `TasksMax=32` (prob iş parçacıkları docker/psql çocuklarıyla aynı anda).
- **Kural `site_down`** (critical, scope `site`, `site_id` dolu, `detail.domain`):
  2 başarısız kontrolde açılır, 2 başarılı kontrolde kapanır (sayım kontrol
  başına, 30 sn'lik değerlendirme başına değil). Arada ve `uptime.json`
  bayat (>180 sn), yok ya da `ok:false` iken açık uyarı **tutulur**
  (`samples=0`); hiçbir şey açılmaz/kapanmaz. Özet: `acmehost.example yanıt
  vermiyor (HTTP 502).` Gauge'lar: `site_http_up{site}`, `site_http_ms{site}`.
  Askıya alınan ya da durdurulan sitenin açık uyarısı kontrol dışına çıkınca kapanır.
- **Bildirim:** yalnız operatöre (kritik uyarı e-postası, konu “Site yanıt
  vermiyor: …”). `notifications.CUSTOMER_MAIL_EXCLUDED_RULES` ile müşteri
  e-postası gitmez; müşteri ve bayi uyarıyı panelde **Uyarılar**'da görür.
- **Durdurulan uygulama:** Node.js/Python sayfasından durdurulan (ya da türü yeni değişip
  henüz başlatılmamış) site denenmez, `skipped='stopped'`; uyarı açılmaz. Çöken uygulama
  "açık" sayıldığı için uyarı verir.
- **Yüzde:** pencere (varsayılan 30 gün, en çok 90) içinde `site_down`
  aralıklarının ([opened_at, resolved_at veya şimdi]) birleşiminin kesişimi;
  pencere site oluşturma anından önce başlamaz. Uyarı 2. başarısız kontrolde
  açıldığı için kesinti süresi ~1 dk eksik/geç ölçülür.
  - `GET /admin/uptime?days=30` (süper yönetici): site, durum, yüzde, kesinti
    süresi/sayısı, son kontrol.
  - `GET /sites/{id}/uptime?days=30` (sahip müşteri, bayisi, süper yönetici;
    yabancıya 404): durum, yüzde, son 20 kesinti (başlangıç, bitiş, süre, HTTP
    durumu/hata sınıfı).
  - Anlık durum `uptime.json`'dan okunur (control API dosyayı doğrudan okur;
    exporter kapalıyken de çalışır). Durumlar: Açık, Yanıt vermiyor, Kontrol
    ediliyor (tek başarısız), Kontrol edilmiyor: uyuyor/askıda.
- **Arayüz:** Sağlık sayfasında “Erişilebilirlik” tablosu, alan adı panosunda
  “Erişilebilirlik” kartı (`static/views/uptime.js`).
- **Çırpınma site bazlıdır:** `site_down` için kaynak `site_down.<site_id>`
  (`flap_source`). Bir sitede bir saatte 3'ten fazla aç/kapa yalnız o sitenin
  `site_down` açılışlarını 30 dk bastırır ve o siteye bağlı `alert_flapping`
  açar; diğer siteler etkilenmez. Diğer kurallar kural bazlı kalır.

## Panelden düzenlenebilir eşikler (2026-12-16)

- **Arayüz:** Monitoring sayfası → **Eşikler** düğmesi (modal, `static/views/resources.js`
  `KatmanThresholds`). Gruplar: Disk, Inode, RAM (boş), Takas, Yük, API hata/gecikme,
  Takılan iş (dk), İş hatası, SSL gün, CA gün, Yedek yaşı (saat). Her alanın yanında
  varsayılan görünür; satırda ve altta “Varsayılana dön”.
- **Depo:** `metric_thresholds` (061): yalnız varsayılandan farklı anahtarlar
  (`key`, `value`, `updated_by`, `updated_at`). Yedek yaşı **saniye**, takılan iş
  **saniye** saklanır; arayüz saat/dakika gösterir. Varsayılana eşit değer satırı siler.
- **API (süper yönetici):** `GET /admin/monitoring/thresholds` (varsayılan, güncel
  değer, sınırlar, Türkçe etiket ve birim), `PUT` (`{"values": {"disk_warn": 80}}`,
  kısmi; sayı zorunlu, anahtar başına sınır, uyarı < kritik; “düşük değer kötü”
  olan `mem_available`/`tls`/`ca` için uyarı > kritik), `POST …/reset`. Her yazım
  `auth_events`'e `monitoring_thresholds_updated` / `monitoring_thresholds_reset`
  olarak düşer (eski → yeni değerler).
- **Exporter:** dakikalık `DB_SQL` anlık görüntüsü `metric_thresholds`'i okur,
  `merge_thresholds` her değeri yeniden doğrular (bilinmeyen anahtar, sayı değil,
  sınır dışı → yok sayılır; sırası bozuk çift → iki anahtar da varsayılana döner)
  ve sonraki değerlendirmede kullanır. PG kapalıyken son geçerli eşikler kalır.
  Etkin değerler `/summary` içinde `thresholds` alanındadır. Rol yalnız `SELECT`
  alır (migration + deploy).
- `clp_backup_warn` panelden düzenlenmez. `/summary?range=` artık gerçekten
  aralığa uyar (önceden her zaman 1 saat dönüyordu).

## 30 günlük kalıcı grafik geçmişi (2026-12-16)

- **Tablo:** `metric_history(key, ts, value real)` (062), birincil anahtar
  `(key, ts)`, `ts` üzerinde BRIN. Anahtarlar: `host:cpu|mem|load1|disk|swap|net_rx|net_tx`,
  `mem:site:<hex18>`, `cpu:site:<hex18>` (yalnız site grupları; servisler tutulmaz).
- **Örnekleyici:** `cloudpanel-metrics-history.timer` (her 5 dk, `:x0:30`/`:x5:30`)
  → `cloudpanel-metrics-history.service` (oneshot, `controlapi`, yalnız localhost)
  → `/opt/cloudpanel-control/api/metrics_history.py --once`. Exporter'ın
  `/summary?range=1h` ve `/resources?range=1h` son değerlerini 5 dakikalık kovaya
  UPSERT eder (aynı kovada tekrar çalışma satır eklemez), sonra 31 günden eski
  satırları siler. Exporter kapalıysa yazmaz, yalnız budar.
- **API:** `/admin/metrics/summary` ve `/admin/resources` `range=30d` kabul eder;
  30 gün PG'den ~90 noktaya (8 saatlik ortalama) indirgenir. 1h/24h/7d exporter'dan
  gelir; 24h/7d'de bir serinin ilk noktası pencere başından %10'dan geç başlıyorsa
  (exporter yeniden başladı) eksik baş kısım PG'den tamamlanır (`source:
  exporter+history`). Exporter kapalıyken 24h/7d özet de PG'den döner.
- **Arayüz:** Monitoring → Kaynak kullanımı bölümünde aralık seçicide **30 gün** ve
  yeni “Sunucu eğilimi” grafikleri (CPU, bellek, yük, disk, takas, ağ).
- **Hacim:** site başına günde 576 satır; 30 site × 31 gün ≈ 540 bin satır.

## Müşteri ve bayi kaynak görünümü (2026-12-16)

- **Uç:** `GET /resources?range=1h|24h|7d|30d` (`monitoring_api.py`). Müşteri kendi
  sitelerini, bayi kendi müşterilerinin (ve kendi) sitelerini, süper yönetici tüm
  siteleri görür; sahiplik `site_alerts_api` ile aynı kuraldır
  (`coalesce(sub.owner_user_id, s.owner_id)`, `sub.reseller_id`, `users.reseller_id`).
- **Sızıntı yok:** exporter yanıtındaki gruplar, PG geçmişine dokunmadan önce
  çağıranın site anahtarlarıyla süzülür; sunucu servisleri, host toplamları ve başka
  müşteriler yanıta girmez.
- **İçerik:** site başına RAM, takas, CPU, RAM tavanı (PHP: `site_php_settings.memory_max_mb`,
  diğerleri `sites.ram_mb`) ve RAM/CPU eğilimi; abonelik ve genel toplamlar.
- **Arayüz:** menü → Anasayfa → **Kaynak kullanımı** (`usage`, müşteri ve bayi;
  `resources.js` içinde kayıtlı sayfa).
