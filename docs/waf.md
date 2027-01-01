# Web uygulaması güvenlik duvarı (ModSecurity + OWASP CRS, M1)

CloudPanel'in herkese açık nginx süreci (`nginx.service`) istekleri **süreç içi**
ModSecurity v3 + OWASP Core Rule Set 4.30 ile inceler. Panel arayüzü ayrı bir
nginx sürecidir (`clp-nginx.service`, `:8443`); bu WAF yalnızca site trafiğine
uygulanır, panele hiç dokunmaz.

Şablon varsayılanı **Active**'tir (`SecRuleEngine On`): eşleşen istekler
engellenir ve denetim günlüğüne yazılır. Global mod daha önce yalnızca elle
`active`'e alınıyordu; deploy `main.conf` dosyasını yeniden yazdığı için her
dağıtım host'u sessizce `detection` moduna düşürüyordu. Artık şablon da
`On`'dur, böylece dağıtım sonrası durum kalıcıdır. Mod site bazında veya global
olarak, iki adımlı onayla değiştirilir.

## Bileşenler

| Bileşen | Sürüm / konum |
| --- | --- |
| nginx | `1.30.6-1+clp-noble`, `--with-compat`, modül yolu `/usr/lib/nginx/modules` |
| ModSecurity-nginx | `v1.0.4`, `ngx_http_modsecurity_module.so` |
| libmodsecurity | Ubuntu noble `3.0.12-1.1build2` (`libmodsecurity3t64`) |
| OWASP CRS | `v4.30.0`, `/usr/share/modsecurity-crs` |
| Ana kural dosyası | `/etc/nginx/modsecurity/main.conf` |
| Site kuralları | `/etc/nginx/modsecurity/site-waf.conf` (sağlık/uyandırma/ACME) |
| Site modu | `/etc/nginx/modsecurity/site-modes.conf` (tek dosya, host kapsamlı ctl) |
| Bellek koruması | `/usr/local/sbin/cloudpanel-waf-memory-check` + `cloudpanel-waf-memory.timer` |
| Denetim günlüğü | `/var/log/nginx/modsec-audit.log` (0640 `root:www-data`) |
| Geçici dizinler | `/var/lib/modsecurity/{tmp,data,audit}` (disk, tmpfs değil) |

Ubuntu'nun `libnginx-mod-http-modsecurity` paketi nginx **1.24** ABI'si için
derlenmiştir ve çalışan 1.30.6'ya yüklenemez. Bu yüzden modül, çalışan nginx'in
kaynak sürümüyle `--with-compat` altında derlenir (`ops/waf/build-modsecurity.sh`).

## İstek sırası

```
istemci ──TLS──> CloudPanel nginx
                    └─ http{}: modsecurity on;
                         modsecurity_rules_file main.conf   # CRS bir kez
                         └─ server{}: modsecurity on|off;   # yalnızca anahtar
                              ├─ PREACCESS: WAF incelemesi (aktif modda 403)
                              └─ proxy_pass / fastcgi_pass
```

**Tek motor kuralı.** ModSecurity v3, kendi `modsecurity_rules_file` direktifini
taşıyan her `server` bloğu için CRS'i ayrı derler (~37,5 MB/blok). Bu yüzden
kural dosyası artık yalnızca `http` düzeyinde bir kez yüklenir; vhost'ta sadece
`modsecurity on;` / `off;` bulunur. Böylece bellek site sayısıyla büyümez.

## Kurulum

`ops/deploy-control-api.sh` sırayla şunları yapar (VM'de yalnızca bu betik
çalıştırılır; hiçbir adım elle paket kurmaz):

1. `/etc/nginx/modsecurity/` ağacını, `main.conf`, `site-waf.conf`,
   `global-before.conf` ve `site-modes.conf` dosyalarını kurar.
2. `cloudpanel-waf-build` betiğini çalıştırır. Betik idempotenttir: damga
   (`/usr/lib/nginx/modules/ngx_http_modsecurity_module.so.stamp`) çalışan nginx
   sürümüyle eşleşiyorsa yeniden derlemez.
3. `cloudpanel-waf-install-crs` ile CRS 4.30.0'ı sha256 doğrulamasıyla kurar.
4. `/etc/nginx/modules-enabled/50-mod-http-modsecurity.conf` dosyasını yazar.
5. `cloudpanel-waf-nginx apply --all` ile `http` bloğuna tek kural include'unu
   ve her site vhost'una yalnızca `modsecurity on|off;` işaretini ekler,
   `nginx -t` çalıştırır ve başarılıysa yeniden başlatır (ilk kurulum modül
   yapılandırması değişikliğidir).
6. `nginx -t` kapısını son kez çalıştırır.

> Deploy `main.conf` dosyasını şablondan yeniden yazdığı için global mod
> şablondaki değere döner; şablon `SecRuleEngine On` olduğundan dağıtım global
> modu `active` bırakır (doğrulama: `SecRuleEngine On`). Site bazlı override'lar
> `site-modes.conf` içinde korunur.

Modülü elle yeniden kurmak gerekirse:

```bash
sudo /usr/local/sbin/cloudpanel-waf-build
sudo /usr/local/sbin/cloudpanel-waf-install-crs
sudo /usr/local/sbin/cloudpanel-waf-nginx apply --all
sudo nginx -t
```

## Modlar ve API

| Mod | Anlamı |
| --- | --- |
| `off` | Kural motoru kapalı; istekler taranmaz, denetim yazılmaz |
| `detection` | Kurallar çalışır, eşleşmeler yazılır, istek geçer (şablon varsayılanı) |
| `active` | CRS anomali eşiğini (5) aşan istek 403 ile engellenir |

- **Global mod:** `POST /admin/waf/mode` `{mode, confirm}`; `confirm` mod adıyla
  birebir aynı olmalıdır (`off`, `detection` veya `active`).
- **Site modu:** `POST /admin/sites/{id}/waf` `{enabled}`. Yalnızca superadmin
  veya siteyi yöneten bayi değiştirebilir; müşteri 403 alır.
- `GET /admin/waf` motor modunu, CRS sürümünü, modül durumunu, en çok eşleşen
  kuralları ve site durumlarını döner.

Site bazlı **kapatma** vhost içindeki `modsecurity off;` işaretiyle yapılır;
motor `http` düzeyinden miras alındığı için istek hiç işlenmez. Sitenin kendi
modu saklanır: yeniden açılınca o moda, yoksa global moda döner. Site bazlı
**detection/active** farkı ise tek bir `site-modes.conf` dosyasındaki host
kapsamlı `ctl:ruleEngine=On|DetectionOnly` kuralıyla uygulanır. `SecRuleEngine`
yönergesi kullanılmaz: ModSecurity v3 onu yalnızca ilk ayarlayan kural
dosyasından alır ve vhost başına kural dosyası CRS'i yeniden derler. `ctl`
işlem kapsamlıdır ve CRS'in faz 2 engelleme değerlendirmesinden önce çalışır.
Eski `site-mode/<domain>.conf` dosyaları ilk `apply` sırasında tek dosyaya taşınır.

> Global mod `off` iken site bazlı `active` etkisizdir: kural motoru kapalıyken
> `ctl` kuralı hiç çalışmaz. API bu durumda 409 döner.

## Denetim ve olay toplama

`SecAuditEngine RelevantOnly` yalnızca kural eşleşmesi veya 4xx/5xx üreten
işlemleri yazar. `SecAuditLogParts ABH` gövdeyi yazmaz; H bölümü kural kimliğini
taşır. `cloudpanel-waf-nginx status --json --events` günlüğün yalnızca **yeni** baytlarını
okur (offset: `/var/lib/cloudpanel-waf/audit.offset`), olayları
`(mode, rule_id, uri, host)` bazında toplar ve API bunları `waf_events` tablosuna
upsert eder. 949110 (anomali özeti) sayılmaz.

Günlük `copytruncate` ile haftalık / 50 MB sınırında döner
(`/etc/logrotate.d/cloudpanel-waf`); ModSecurity'nin açık dosya tanıtıcısı
korunur.

> `logrotate` çakışması: dağıtımın `/etc/logrotate.d/nginx` girdisi
> `/var/log/nginx/*.log` globu ile `modsec-audit.log`'u da kapsıyordu; bu,
> "duplicate log entry" hatası ve `logrotate.service` failure üretiyordu.
> nginx girdisi `access.log error.log` ile sınırlandırıldı; audit günlüğünü
> yalnızca `cloudpanel-waf` (copytruncate) döndürür.

## Yanlış pozitif yönetimi

1. En az bir hafta `detection` modunda çalıştırın.
2. `GET /admin/waf` çıktısındaki kural/site/URI dağılımına bakın.
3. Tek siteyi etkileyen kural için o sitenin mod dosyasına istisna ekleyin:
   `SecRuleRemoveById 942100` (önce site, sonra global).
4. Birden çok siteyi etkileyen gürültülü kuralı `global-before.conf` içine
   tarih ve gerekçe yorumuyla taşıyın.
5. Yalnızca iyi huylu istek matrisi 200 döndükten sonra siteyi `active` yapın.

`Expect: 100-continue` başlığı CRS 920450 tarafından engelleniyordu; büyük
yüklemeleri (curl, bazı istemciler) kırmamak için `global-before.conf` yalnızca
bu başlık adını 920450'den çıkarır. Diğer kısıtlı başlıklar yürürlükte kalır.

## Gövde sınırları

| Ayar | Değer | Etki |
| --- | --- | --- |
| `SecRequestBodyLimit` | 12.5 MiB | Aşan istek aktif modda 403 |
| `SecRequestBodyLimitAction` | `Reject` | Aşımda bağlantı işlenmez |
| `SecRequestBodyNoFilesLimit` | 128 KiB | Dosyasız gövde üst sınırı |
| `SecResponseBodyAccess` | `Off` | Yanıt gövdeleri taranmaz |
| `SecDebugLogLevel` | `0` | Debug günlüğü yok |
| `SecCollectionTimeout` | 600 s | IP/oturum koleksiyonları sınırlı |

Dosya yüklemeleri **panel tarafındaki ayrı nginx** üzerinden yapılır
(`:8443`), bu WAF'tan geçmez. Site uygulamalarının kendi yüklemeleri 12.5 MiB
sınırına tabidir.

## Geri alma

Hızlı ve güvenli sıra:

```bash
# 1) Panik: tüm istekleri taramadan çıkar (config geçerli kalır)
sudo /usr/local/sbin/cloudpanel-waf-nginx set-mode --global off

# 2) Ya da tüm vhost bloklarını ve http düzeyi include'u kaldır
sudo /usr/local/sbin/cloudpanel-waf-nginx remove --all

# 3) Modülü tamamen devre dışı bırak
sudo rm -f /etc/nginx/modules-enabled/50-mod-http-modsecurity.conf
sudo nginx -t && sudo systemctl reload nginx
```

`set-mode` ve `apply/remove` her yazmadan sonra `nginx -t` çalıştırır; hata
olursa dokunduğu dosyaları geri yükler ve reload etmez. CRS kurulumu da eski
ağacı geri yükler.

## Bellek koruması

Derleme ve mod değiştirme 300 MiB (`307200 KiB`) `MemAvailable` altında
reddedilir (`exit 3`). Ölçüm (Ubuntu 24.04 ARM64 Docker, CRS 4.30, 1 master +
1 worker):

- nginx RSS toplamı: ~164 MiB (paylaşımlı sayfalar iki kez sayılır),
- cgroup `memory.current`: ~136 MiB,
- tek http düzeyi motor ile VM'de 2 worker + 2 site: **cgroup ~84 MiB, PSS ~70 MiB**;
  site sayısı arttıkça WAF payı sabit kalır (~10 MiB/site değil, ~0).

Bellek darsa önce `detection` modunda kalın; modülün kendisi aktif modla aynı
maliyettedir, fark yalnızca 403 kararıdır.

## CloudPanel nginx yükseltmesi

CloudPanel nginx'i `apt upgrade` ile yükseltirse modül ABI imzası (`1.30.6`)
uyumsuz olur ve `nginx -t` başarısız olabilir. Koruma:

```bash
sudo apt-mark hold nginx nginx-common nginx-full \
  libnginx-mod-http-auth-pam libnginx-mod-http-dav-ext libnginx-mod-http-geoip \
  libnginx-mod-http-image-filter libnginx-mod-http-subs-filter \
  libnginx-mod-http-upstream-fair libnginx-mod-http-xslt-filter \
  libnginx-mod-mail libnginx-mod-stream libnginx-mod-ngx-brotli
```

Yükseltme sonrası `cloudpanel-waf-build` yeniden çalıştırılır; damga yeni nginx
sürümüyle eşleşmediği için modül yeniden derlenir. `nginx -t` yeşil olmadan
reload edilmemelidir.

## Testler

- `tests/test_waf_config.py`: pinler, limitler, denetim, istisnalar, sudoers.
- `tests/test_waf_patcher.py`: idempotency, geri alma, tek `proxy_pass`, PHP,
  eski site-mode taşıma.
- `tests/test_waf_memory.py`: tek kural include'u, iç blokta `modsecurity off;`,
  Docker'da 1/2/6 site PSS'inin düz kalması.
- `tests/test_waf_single_pass.py`: iç blok loopback + tek geçiş.
- `services/control-api/tests/test_waf_{migration,api,ui}.py`: şema, roller,
  409 geçişleri, Türkçe arayüz.
- `tests/waf/`: Ubuntu 24.04 ARM64 Docker'da gerçek derleme + saldırı/iyi huylu
  matris. Çalıştırma:

```bash
docker build -f tests/waf/Dockerfile -t cloudpanel-waf-e2e .
docker run --rm cloudpanel-waf-e2e
```

## WAF soak (M1)

Active modda yanlış pozitif (FP) avı, denetim günlüğünü **artımlı** okuyan ayrı
bir tarayıcıyla yapılır. Tarayıcı istek yoluna girmez; yalnızca durum dosyası ve
özet üretir, istisna dosyasını ise yalnızca root helper yazar.

### Akış: tespit → aday → istisna → süre sonu

1. **Tespit.** `cloudpanel-waf-soak.timer` her 10 dakikada
   `/var/log/nginx/modsec-audit.log` dosyasının yalnızca yeni baytlarını okur.
   Durum `/var/lib/cloudpanel-waf-soak/state.json` içinde `(dev, inode, offset)`
   olarak tutulur. Inode değişirse veya boyut ofsetin altına düşerse
   (`copytruncate`) ofset sıfırlanır; yarım kalan `A/B` bloğu tüketilmez,
   sonraki tura bırakılır. İstek kimlikleri son 5000 kayıt için hatırlanır, bu
   yüzden aynı baytların yeniden okunması sayacı ikiye katlamaz.
2. **Aday.** Özet üç sınıf üretir: engellenen `GET/HEAD` isteğinde URI veya
   eşleşen veride saldırı imzası yoksa (`benign_get_block`), yol sağlık/ACME/
   statik varlıksa (`health_static_block`), veya aynı kullanıcı ajanı çok kez
   engellendiyse (`high_volume_user_agent`). `nikto`, `sqlmap` gibi tarayıcı
   ajanları üçüncü sınıftan çıkarılır. Aday listesi **karar değildir**; her
   satır host, yol, kural ve örnek `request_id` ile birlikte insan incelemesine
   sunulur.
3. **İstisna.** `POST /admin/waf/exceptions` gövdesi `host`, `path_regex`,
   isteğe bağlı `rule_id`, `reason`, `expires_at` ve **host adının birebir
   tekrarlandığı** `confirm` alanını taşır. Yalnızca superadmin yazabilir.
   Kayıt `waf_exceptions` tablosuna düşer, `waf_soak_audit`'e denetim satırı
   yazılır ve tüm etkin kayıtlar root helper'a stdin'den JSON olarak verilir.
   Helper `/etc/nginx/modsecurity/exceptions.conf` dosyasını yeniden üretir,
   `nginx -t` çalıştırır; test kırmızıysa dosyayı geri alır ve reload etmez.
4. **Süre sonu.** Her istisnanın `expires_at` değeri zorunludur (en fazla 180
   gün). Süresi geçen satırlar üretim sırasında dosyaya **hiç yazılmaz**;
   API her dakika süresi dolanları denetler, dosyayı onlarsız yeniden üretir ve
   kaydı kapatır (`CONTROL_WAF_EXPIRY=off` durdurur). Ayrıca
   `waf_exceptions` üzerindeki `CHECK (expires_at > created_at)` ve API
   doğrulaması süresiz kaydı reddeder. `DELETE /admin/waf/exceptions/{id}`
   kaydı `active=false` yapar ve dosyayı yeniden üretir; geçmiş
   `waf_soak_audit` içinde kalır.

### Üretilen istisna biçimi

Kural motoru global olarak kapatılmaz. Her istisna, faz 1'de çalışan ve yalnızca
tek host + tek URI düzeni eşleştiğinde etkili olan bir `ctl` zinciridir:

```apache
SecRule REQUEST_HEADERS:Host "@rx ^app\.example\.com$" \
    "id:900700,phase:1,pass,nolog,chain"
    SecRule REQUEST_URI "@rx ^/api/items" \
        "t:none,ctl:ruleRemoveById=942100"
```

`rule_id` boş bırakılırsa aynı kapsamda `ctl:ruleEngine=DetectionOnly`
yazılır: yalnızca o yol için kural motoru gözlem moduna düşer, engelleme
durur ama kayıt devam eder. `SecRuleUpdateTargetById` yapılandırma zamanlı
olduğu ve host/URI ile kapsamlanamadığı için bilinçli olarak kullanılmaz;
hedef daraltmak gerekiyorsa kural kimliği verilip `ctl:ruleRemoveById`
kullanılır. Üretilen dosyada `SecRuleEngine Off` veya kapsamsız
`SecRuleRemoveById` **bulunmaz**.

### Güvenlik kuralları

- Bir kuralı **global** kapatmak yasaktır; yalnızca host+URI kapsamlı ve
  süreli istisna yazılır. `949110`, `949100` ve soak aracının kendi
  `900700-900799` aralığı istisna hedefi olamaz.
- Tüm yolları kapsayan (`^/.*` gibi) düzenler reddedilir; regex 200 karakterle,
  istisna sayısı 100 ile sınırlıdır. `"`, `;`, `\`, boşluk ve kontrol
  karakterleri yasaktır; `(?...)` grupları kabul edilmez.
- Her değişiklik `nginx -t` kapısından geçer; hata hâlinde dosya eski hâline
  döner. API yapılandırma uygulanamazsa veritabanı kaydını da geri alır.
- Denetim günlüğü `copytruncate` ile döner; tarayıcı bunu inode/boyut ile
  algılar. Log ve özet dosyaları yalnızca yeni baytları işler, tek okuma 8 MiB,
  tek işlem 512 KiB ve toplama anahtarı 20 000 ile sınırlıdır.
- `GET /admin/waf/soak` yalnızca superadmin'e açıktır. Engel oranı eşiği
  aşarsa (`> %35`, en az 50 istek) `waf_fp_spike` uyarısı açılır; aynı
  parmak izi için 1 saat içinde yeni uyarı üretilmez, yalnızca `last_seen`
  güncellenir.

### Kurulum ve dağıtım (dağıtım betiği değiştirilmez)

`ops/deploy-control-api.sh` bu dosyaları henüz kopyalamıyor; aşağıdaki parça
dağıtım betiğine eklenecek adımları gösterir (elle çalıştırılmaz):

```bash
install -o root -g root -m 0755 ops/waf_soak.py /usr/local/sbin/cloudpanel-waf-soak
install -d -o root -g root -m 0700 /var/lib/cloudpanel-waf-soak
install -o root -g root -m 0644 ops/systemd/cloudpanel-waf-soak.service \
  /etc/systemd/system/cloudpanel-waf-soak.service
install -o root -g root -m 0644 ops/systemd/cloudpanel-waf-soak.timer \
  /etc/systemd/system/cloudpanel-waf-soak.timer
systemctl daemon-reload
systemctl enable --now cloudpanel-waf-soak.timer
```

`services/control-api/sudoers` içine iki birebir satır eklenir
(`^summary$` ve `^apply-exceptions$`); başka argv kabul edilmez. İstisna
dosyasının yürürlüğe girmesi için `main.conf` içinde CRS kurallarından sonra,
`site-waf.conf`'dan önce tek satır bulunmalıdır:

```apache
Include /etc/nginx/modsecurity/exceptions.conf
```

> Dizin adı bu VM'de `/etc/nginx/modsecurity/`; kısaltılmış `modsec` yolu
> kullanılmaz.

### Active'e geçiş

1. En az bir hafta `detection` modunda kalın; `GET /admin/waf/soak` özetinde
   aday listesi boşalana ve `blocked/total` oranı eşiğin altına inene kadar
   istisnaları süreli olarak ekleyin.
2. Her istisnayı yalnızca kanıtlanmış FP için, tek host + dar URI ile açın;
   gerekçeyi ve süre sonunu yazın. Süre dolduğunda satır sessizce düşer, bu
   yüzden süresi yaklaşanları `expires_at` sırasıyla izleyin.
3. İyi huylu istek matrisi (GET, form, JSON, yükleme sınırı) 200 dönüyorsa
   siteyi veya global modu `active` yapın (`POST /admin/waf/mode`,
   `confirm: "active"`).
4. Active sonrası ilk 24 saatte `waf_fp_spike` uyarısı ve aday listesini
   izleyin. Yeni aday çıkarsa önce istisnayı daraltın; gerekirse global modu
   geçici olarak `detection`'a alın, körlemesine kural kapatmayın.
5. Geri alma: `POST /admin/waf/mode` ile `detection`, ardından sorunlu
   istisnayı `DELETE` ile kaldırın. `exceptions.conf` boşaltıldığında dosya
   yalnızca yönetilen blok başlıklarını taşır.

### Tek geçiş kuralı (443 → 8080)

CloudPanel PHP vhost'u tek dosyada iki `server` bloğu tutar: genel TLS bloğu ve
`proxy_pass http://127.0.0.1:8080` hedefindeki iç düz-HTTP bloğu. Patcher artık
iç bloğu **upstream** olarak sınıflandırır:

- iç bloğa `modsecurity off;` **yazılır** (motor artık `http` düzeyinden miras
  alındığı için açıkça kapatılmazsa istek CRS'ten ikinci kez geçerdi),
- iç bloğun `listen 8080` / `listen [::]:8080` satırları `127.0.0.1:8080` /
  `[::1]:8080` olarak loopback'e bağlanır; dışarıdan doğrudan erişim WAF'ı
  atlayamaz,
- `proxy_pass` sayısı ve genel bloğun WAF kapsamı değişmez.

Dinleyici adresi değiştiğinde patcher `systemctl reload` yerine
`systemctl restart nginx` kullanır; `reload` eski worker'ların wildcard
socket'ini bırakmadığı için yeni loopback bağlaması başarısız olur.

Doğrulama: tek saldırı isteği **1** audit transaction'ı üretir (önce 2);
saldırı isteği hâlâ `403`, sağlık/ACME yolları `403` değildir.

### Reload sızıntısı ve bellek koruması

nginx her `reload`da eski worker'ları bir süre yaşatır; ModSecurity'nin derlenmiş
CRS jenerasyonu da o süre boyunca cgroup'ta kalır. Ölçüm: bir reload ~**33–37 MB**
ekler, yoğun deploy gününde cgroup sınırsız büyür. Bu yüzden:

- **CRS/modül/include değişikliği → `systemctl restart nginx`.** Patcher ilk
  `http` include'unu eklerken veya dinleyici değişirken restart kullanır.
- **Küçük mod değişikliği → `reload` kabul edilebilir**, ama her reload bir
  jenerasyon bırakır. Beş reload'dan sonra boşta restart ile geri kazanın.
- `cloudpanel-waf-memory.timer` her 5 dakikada
  `/usr/local/sbin/cloudpanel-waf-memory-check --quiet` çalıştırır. Eşik
  `WAF_NGINX_MEM_LIMIT_MB` (varsayılan **600 MB**); aşımda journal'a uyarı ve
  `/var/lib/cloudpanel-waf/memory-alert` işareti yazılır, unit başarısız olmaz.
- Operatör: `cloudpanel-waf-memory-check` (durum), `--json`, `--restart`
  (`nginx -t` kapılı, sızıntıyı hemen geri kazanır), `--strict` (eşikte exit 1).

Ölçülen sonuç (2 site, 2 worker): nginx cgroup **368 → 84 MB**, PSS
**375 → 70 MB**. 10 vhost simülasyonu: http düzeyi **48 MB**, vhost başına kural
dosyası **377 MB**. Ayrıntı: `docs/capacity.md` "Ölçüm 3".

### Varnish

Ölçümde kullanılmıyordu (`client_req=0`, `cache_hit=0`, `n_object=0`, nginx'te
`6081` yok). `ops/disable-varnish.sh` `stop` + `disable` yapar, 6081'e referans
varsa **reddeder** (exit 3). Geri alma: `sudo systemctl enable --now varnish`.

## WAF soak paneli ve canlı iş akışı (dağıtıldı)

Panel artık `static/app.js` içinde **Güvenlik duvarı → WAF soak** başlığıyla
görünür ve yalnızca superadmin'e açıktır. İlk açılışta `/admin/waf/soak`
çağrılır; okuma sırasında tarayıcı özeti `waf_rule_hits` kovalarına yazılır,
uyarı kancası çalışır. Görünenler: son tarama özeti (istek / engel oranı),
24 saatlik kural isabetleri, yanlış pozitif adayları, etkin istisnalar ve
süreli istisna formu.

- İstisna formu ana makine, yol düzeni, isteğe bağlı kural kimliği, gerekçe,
  bitiş ve **ana makine adının birebir yazıldığı** onay alanını ister.
- Silme de ana makine adının yazılmasını ister (tarayıcı `prompt`).
- Form `POST /admin/waf/exceptions`, silme `DELETE /admin/waf/exceptions/{id}`
  çağırır; her ikisi de audit tablosuna `create`/`delete` ve başarılı nginx
  uygulaması için `apply` satırı yazar.
- Uyarı açılışı `waf_soak_audit` içine `alert` satırı olarak düşer; aynı
  parmak izi 1 saat içinde yeniden açılmaz.

### Dağıtımda gerçekleşen adımlar

`ops/deploy-control-api.sh` yalnızca `app.py`, `static/*` ve
`migrations/*.sql` dosyalarını kopyalar; soak parçaları ayrı kurulur:

```bash
install -o root -g root -m 0755 ops/waf_soak.py /usr/local/sbin/cloudpanel-waf-soak
install -d -o root -g root -m 0700 /var/lib/cloudpanel-waf-soak
install -o root -g root -m 0644 ops/systemd/cloudpanel-waf-soak.service /etc/systemd/system/
install -o root -g root -m 0644 ops/systemd/cloudpanel-waf-soak.timer /etc/systemd/system/
systemctl daemon-reload && systemctl enable --now cloudpanel-waf-soak.timer
install -o root -g root -m 0644 services/control-api/waf_soak.py /opt/cloudpanel-control/api/
```

`main.conf` içine **CRS kurallarından önce**, `global-before.conf`'dan sonra
tek satır eklenir:

```apache
Include /etc/nginx/modsecurity/exceptions.conf
```

Sıra önemlidir: ModSecurity `ctl` eylemlerini kural sırasına göre işler;
`ctl:ruleRemoveById` hedef kuraldan sonra yüklenirse etkisiz kalır (canlıda
CRS'den sonra denendi ve 942100 hâlâ 403 döndü). `ctl:ruleEngine=DetectionOnly`
sıradan bağımsız çalışır, ancak dosya tek sırada tutulur.

Dosya ilk istisnadan önce yoksa `nginx -t` kırılır; bu yüzden dağıtımda boş
yönetilen blok `printf '[]' | cloudpanel-waf-soak apply-exceptions` ile bir kez
oluşturulur. `controlapi` rolüne `waf_rule_hits`, `waf_exceptions`,
`waf_soak_state` ve `waf_soak_audit` tabloları ile ilgili sequence'lar için
SELECT/INSERT/UPDATE/DELETE yetkisi verilir; migration bunu yapmaz.

Doğrulama sırası: `nginx -t` → istisna oluştur → aynı saldırı isteği istisna
yolunda 200, başka yolda 403 → istisnayı sil → tekrar 403 ve
`exceptions.conf` yalnızca yönetilen başlıkları taşır.

## Include sırası ve istisna önceliği (düzeltme)

`main.conf` sırası artık `global-before.conf` → `site-modes.conf` →
`exceptions.conf` → CRS → `site-waf.conf` şeklindedir. Öncelik kuralları:

- **Dar istisna** (host + yol + kural kimliği) `ctl:ruleRemoveById` üretir; CRS'ten
  önce yüklendiği için hedef kuralı etkisiz bırakır ve site modundan bağımsız
  kazanır.
- **Geniş istisna** (`rule_id=NULL`) `ctl:ruleEngine=DetectionOnly` üretir ve
  `site-modes.conf`'tan **sonra** yüklendiği için sitenin host kapsamlı
  `ctl:ruleEngine=On` ayarını geçersiz kılar (istek 403 yerine geçer).
- Site `modsecurity off;` ile kapatıldıysa istek motora hiç girmez; geniş bir
  istisna kapalı siteyi sessizce yeniden açamaz.
- Geniş istisna hiçbir zaman `SecRuleEngine Off` yazmaz ve CRS'i global olarak
  kapatmaz; yalnızca eşleşen host+yol işlemi için motoru DetectionOnly yapar.

Regresyon: `php.demo.test` aktifken `^/__broad_` geniş istisnası saldırıyı
403 → 200 yapar; istisna silinince 403 geri gelir. Dar kural istisnası ve
site bazlı kapatma bu sıradan etkilenmez.

## Panel host policy (2026-11-23)

`ops/waf/panel-methods.sh` (run by every deploy) renders `/etc/nginx/modsecurity/panel-methods.conf`,
included from `global-before.conf` before CRS. For the panel host only it allows
`PUT PATCH DELETE` (CRS 911100) and sets `ctl:ruleEngine=DetectionOnly`: release ZIP uploads
(920420), PHP source in the file manager and DNS TXT values otherwise produce 403s. Customer
sites are unaffected. Details: `docs/security-hardening.md` → "Panel WAF policy".
