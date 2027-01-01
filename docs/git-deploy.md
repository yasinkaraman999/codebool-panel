# Git ile dağıtım (GitHub / GitLab)

> **2026-12-25:** Node.js sitesinde Git kodu site klasörüne açar, paketleri kurar, derler ve yeniden başlatır; sürüm ve geri dönüş yoktur: [node-apps.md](node-apps.md).

Bu belge, panelin Git tabanlı dağıtım yolunu açıklar: depo bağlama, webhook,
elle dağıtım, derleme adımı, geçmiş ve geri alma.

## Nasıl çalışır

1. Panel, depoyu **root yardımcısı** `cloudpanel-git` üzerinden çeker.
   Jetonlu bağlantıda sağlayıcı API tarball'ı, jeton/anahtarsız bağlantıda ve
   deploy anahtarında sığ (`--depth 1`) `git fetch` kullanılır; GitHub ve
   GitLab `git archive --remote` sunmadığı için pratik yol budur.
2. Yardımcı, kaynağı mevcut sürüm hattının beklediği **kanonik artefakt**
   biçimine dönüştürür (`/var/lib/cloudpanel-control/sources/<sürüm>.json`).
3. Panel, **aynı** `cloudpanel-release-helper` hattını çağırır: hazırlık,
   atomik geçiş, sağlık kontrolü, etkin sürüm + 2 yedek sürüm.
4. Git dağıtımı ayrı bir dağıtım motoru değildir; ZIP/GitHub yolunun
   kullandığı staging/swap/rollback mantığı aynen kullanılır.

Derleme (build) adımı root yardımcısı içinde, **site kullanıcısı** olarak ve
yalnızca izin verilen paket yöneticileriyle çalışır. Kabuk (`sh -c`) hiç
kullanılmaz; komut bir argv dizisidir.

## Gereksinimler ve bağlama

### GitHub

1. Alan adı sekmesinde **Git → Depo bağla**.
2. Sağlayıcı: GitHub, depo: `https://github.com/kullanici/depo`, dal: örn. `main`.
3. Kimlik doğrulama:
   - **Herkese açık**: yalnızca public depo.
   - **Erişim jetonu**: salt okunur bir fine-grained token (`Contents: Read`).
     Jeton yalnızca sunucuda `0600` izinli dosyada saklanır.
   - **Deploy anahtarı**: panel ed25519 ana çifti üretir; **genel anahtar bir kez**
     gösterilir. Depo → Settings → Deploy keys bölümüne **salt okunur** ekleyin.
4. Bağlantı yanıtındaki **webhook adresi** ve **webhook sırrını** hemen kaydedin;
   bunlar bir daha gösterilmez.
5. Depo → Settings → Webhooks → Add webhook:
   - Payload URL: panelin verdiği adres (`/webhooks/git/<token>`).
   - Content type: `application/json`.
   - Secret: panelin verdiği webhook sırrı.
   - Olay: yalnızca **push**.

### GitLab

1. Aynı form; sağlayıcı GitLab, depo `https://gitlab.com/grup/depo`.
2. Erişim jetonu için `read_repository` kapsamlı proje erişim jetonu yeterlidir.
3. Deploy anahtarını **Settings → Repository → Deploy keys** bölümüne salt
   okunur ekleyin.
4. **Settings → Webhooks**:
   - URL: panelin verdiği adres.
   - Secret token: panelin verdiği webhook sırrı.
   - Trigger: **Push events**.

Yalnızca bağlantıda tanımlı dal (`refs/heads/<dal>`) dağıtım tetikler. Diğer
dallar `202` ile yok sayılır; hata döndürülmez.

## Webhook güvenliği

- GitHub: `X-Hub-Signature-256` HMAC-SHA256, gövde üzerinde sabit zamanlı
  karşılaştırılır.
- GitLab: `X-Gitlab-Token` sabit zamanlı karşılaştırılır.
- Teslim kimliği (`X-GitHub-Delivery` / `X-Gitlab-Event-UUID`) bağlantı başına
  bir kez işlenir; aynı teslim tekrar gönderilirse yeni dağıtım açılmaz.
- IP ve bağlantı başına dakikalık istek sınırı vardır. Aşımda `429`.
- İmza/token hatasında yanıt **gövdesiz `401`**'dir; token veya bağlantı var
  mı bilgisi sızdırılmaz.
- Webhook adresindeki `<token>` yalnızca bağlantıyı seçer; asıl doğrulama
  sırdır. Sır ve jeton veritabanına yazılmaz.

### Sırların saklanması

| Sır | Konum | İzin |
| --- | --- | --- |
| Erişim jetonu | `/var/lib/cloudpanel-control/git-secrets/<site>/token` | `0600` |
| Webhook sırrı | `.../<site>/webhook` | `0600` |
| Deploy özel anahtarı | `.../<site>/deploy_key` | `0600` |
| Deploy genel anahtarı | veritabanı (sır değil) | — |

Jeton hiçbir zaman argv'de, ortam değişkeninde veya logda görünmez: yardımcı
`curl --config` dosyasıyla Authorization başlığını okur. Sırlar bağlantı veya
rotasyon yanıtında **bir kez** döner.

## Elle dağıtım

**Şimdi dağıt** düğmesi bir iş (job) oluşturur ve `202` döner. İsteğe bağlı
olarak dal, etiket veya commit belirtilebilir. Aynı site için eşzamanlı iş
yoktur; toplam eşzamanlı iş sınırı 4'tür.

- Site `ready` olmalıdır.
- Dağıtım sırasında sağlık kontrolü başarısız olursa sürüm hattı önceki
  doğrulanmış sürümü geri yükler.
- Başarıda `sites.active_release` güncellenir; son 3 sürüm tutulur
  (etkin + 2).

## Derleme komutu

`build_cmd` bir **argv dizisidir**; panelde her satır bir argümandır:

```
npm
run
build
```

İzin verilen ilk komut: `npm`, `pnpm`, `yarn`, `composer`, `pip`, `dotnet`.
Mutlak yollar, `..`, ters bölü ve kabuk metakarakterleri reddedilir. Komut
site kullanıcısı olarak, depo kopyasının içinde çalışır. Toplam süre bütçesi
300 saniyedir.

Derleme çıktısı dahil tüm ağaç mevcut kaynak sınırlarına tabidir: en fazla
1500 dosya, dosya başına 8 MiB, toplam 24 MiB, 16 seviye dizin. `node_modules`
gibi büyük çıktılar bu sınırı aşarsa dağıtım `failed` olur. Sembolik veya sabit
bağlantı (hardlink) içeren çıktılar güvenlik nedeniyle reddedilir; pnpm'in
varsayılan `node_modules` yerleşimi bu nedenle uygun değildir. Derleme
araçlarının (npm/pnpm/yarn/composer/pip/dotnet) sunucuda kurulu olması
gerekir; eksik araç dağıtımı açık bir hatayla durdurur. Node siteleri için
giriş dosyası `server.mjs`, PHP için kök `index.php`, Python için
`app.py`/`main.py`/`wsgi.py` olmalıdır.

## Geçmiş, loglar ve geri alma

- `GET /sites/{id}/git/deployments` son 50 dağıtımı döner: kısa SHA, dal,
  durum, süre, aktör, tetikleyici ve log bağlantısı.
- Loglar sınırlıdır (64 KiB) ve ANSI/control karakterleri ile kimlik bilgisi
  görünümlü metinler temizlenir.
- **Geri alma** ayrı bir Git işlemi değildir. Mevcut sürüm geçmişindeki
  `POST /sites/{id}/rollback` ile yapılır; Git dağıtımları da bu hattın
  ürettiği sürümlerdir.

## RBAC ve plan

- **Superadmin** ve **bayi (kendi sitesi)**: bağlama, ayar, dağıtım, rotasyon,
  bağlantı kaldırma.
- **Müşteri**: yalnızca kendi sitesi ve abonelik planı izin veriyorsa dağıtım
  başlatabilir; bağlantı/ayar yönetemez.
- Plan izni `subscriptions.limits` içinde `"git_deploy": true` ile verilir.
  Anahtar yoksa veya `false` ise müşteri dağıtımı reddedilir (fail closed).
- Başka bir kullanıcının sitesi her zaman `404` döner (IDOR savunması).

## Sınırlar

- Yalnızca `https://github.com` ve `https://gitlab.com` depoları.
- Sağlayıcı API tarball boyutu 36 MiB, işlem süresi 90 sn; toplam işlem
  bütçesi 480 sn.
- Aynı site için tek eşzamanlı Git işlemi (kilit).
- Webhook gövdesi 1 MiB.
- Deploy anahtarı SSH bağlantısında ana makine anahtarı ilk kullanımda
  güvenilir kabul edilir (`accept-new`). Yüksek güvenlikli kurulumlarda
  bilinen ana makine anahtarları önceden sabitlenmelidir.

## Entegrasyon (bu değişikliğin dışında kalan bağlama)

Bu modül `app.py` ve `index.html` dosyalarına dokunmaz. Yayına almak için
entegrasyon değişikliği şunları yapmalıdır:

1. `app.py`: `from git_deploy_api import install_git_deploy` ve
   `install_git_deploy(app, connect, authenticate, visible_site, executor=executor)`.
2. `ops/deploy-control-api.sh`: `ops/cloudpanel-git` dosyasını
   `/usr/local/sbin/cloudpanel-git` olarak `root:root 0755` kur; sudoers
   dosyasını (git satırı dahil) yükle.
3. `static/index.html`: `<script src="/ui/views/git.js" defer></script>`.
4. `browser.py`: `/ui/views/git.js` dosyasını servis allow-list'ine ekle.
5. `026_git_deploy.sql` migrasyonunu uygula (025'ten sonra).

## Webhook replay koruması

Dedupe anahtarı istemcinin `X-GitHub-Delivery` / `X-GitLab-Event-UUID`
başlığından **türetilmez**. Doğrulanmış HMAC imzası (`x-hub-signature-256`
veya GitLab token'ı) ve ham gövdenin sha256'sı birlikte hash'lenir:

```
sha256("cloudpanel-webhook-v1|" + provider + "|" + signature + "|" + sha256(body))
```

Aynı imzalı gövde yeni/uydurma bir delivery id ile tekrar gönderilirse aynı
anahtar üretilir ve `git_webhook_deliveries` birincil anahtarı ikinci isteği
`duplicate` olarak reddeder. Sağlayıcı delivery id'si yalnızca operatör için
`git_deployments.delivery_id` alanına yazılır; karar anahtarı değildir.
Kayıtlar 30 gün sonra temizlenir.

## Build timeout ve atık temizliği

Her build komutu kendi **process group**'unda başlar (`start_new_session`).
Süre aşılırsa `killpg(SIGKILL)` ile grup (fork'lanmış npm/node alt süreçleri
dahil) öldürülür, çocuklar reap edilir ve hata döner; asılı build süreci
kalmaz. Geçici çalışma dizini (`/var/lib/cloudpanel-control/git-work/fetch-*`)
`finally` bloğunda silinir; helper SIGKILL ile öldürülmüşse bir sonraki fetch
`TOTAL_DEADLINE*2`'den eski `fetch-*` dizinlerini en fazla 16 adet olacak
şekilde temizler (`sweep_workspaces`).
