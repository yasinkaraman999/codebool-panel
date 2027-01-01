# İki adımlı doğrulama (2FA) ve denetim kaydı

Bu belge panelin TOTP tabanlı ikinci faktörünü, kurtarma kodlarını, rol
politikalarını, denetim görüntüleyicisini ve acil durum sıfırlama prosedürünü
açıklar. Parola, TOTP anahtarı veya kurtarma kodu hiçbir yerde düz metin olarak
saklanmaz; günlüklere ve API yanıtlarına yazılmaz.

## Politika

Rol başına üç mod vardır (`auth_policy` tablosu):

| Mod | Anlamı |
| --- | --- |
| `off` | İkinci faktör uygulanmaz; kayıtlı bir doğrulayıcı olsa bile giriş parola ile tamamlanır. |
| `optional` | Doğrulayıcı kayıtlıysa girişte ikinci adım istenir; kayıtlı değilse parola yeterlidir. |
| `required` | Girişte ikinci adım zorunludur. Doğrulayıcısı olmayan kullanıcı, parola sonrası yalnızca kurulum uçlarına erişebilen 30 dakikalık bir "kayıt" oturumu alır ve kurulumu tamamlamadan panele giremez. |

Varsayılan: her rol için `optional`. Yayın sonrası `superadmin` için `required`
yapılır; bu ancak en az bir superadmin doğrulayıcısı doğrulandıktan sonra
mümkündür (API aksi halde `409` döner). `required` moduna geçiş, o rolün mevcut
parola oturumlarını iptal eder.

Yönetim uçları (yalnızca superadmin):

```
GET /admin/2fa/policy
PUT /admin/2fa/policy   {"role":"superadmin","mode":"required"}
```

Acil durumda politika DB üzerinden gevşetilip sonra geri alınabilir (DB owner):

```sql
-- Gevşet: parolayla girişe izin ver, kayıtlı faktör varsa yine sorulur.
UPDATE auth_policy SET mode='optional', updated_at=now() WHERE role='superadmin';
-- Geri al: en az bir superadmin doğrulayıcısı doğrulandıktan sonra.
UPDATE auth_policy SET mode='required', updated_at=now() WHERE role='superadmin';
```

API eşdeğeri `PUT /admin/2fa/policy {"role":"superadmin","mode":"required"}`
olup doğrulanmış bir superadmin faktörü yoksa `409` döner.

## Kayıt (enrollment)

1. **Güvenlik** sekmesi → *Doğrulayıcı kur* (`POST /auth/2fa/setup`).
2. Yanıt tek seferde `secret` (base32), `otpauth://` adresi ve satır içi SVG QR
   kodu döner. QR sunucuda üretilir; tarayıcıya üçüncü taraf betik veya dış
   görsel yüklenmez. Anahtar yalnızca bu yanıtta gösterilir.
3. Authenticator uygulamasında SHA1 / 6 hane / 30 saniye ayarları kullanılır.
4. Uygulamadaki kod `POST /auth/2fa/confirm` ile doğrulanır. Başarılı onayda
   10 adet tek kullanımlık kurtarma kodu **bir kez** gösterilir; indirilebilir.
5. Onay oturumu yeniler (yeni oturum belirteci) ve denetim kaydına
   `2fa_enabled` yazılır.

Zaten doğrulanmış bir faktör varken yeniden kurulum `409` döner. Cihaz
değişiminde önce 2FA kapatılır (politika izin veriyorsa) veya yönetici
sıfırlaması / break-glass kullanılır.

## Girişte ikinci adım

Parola doğruysa ve kullanıcının doğrulanmış faktörü varsa oturum `pending`
durumunda oluşturulur (30 dakika, `PENDING_SECONDS = 1800`). Bu oturum normal API çağrılarında `401`
alır; yalnızca ikinci adım uçları çalışır:

```
POST /auth/2fa/verify     {"code":"123456"}
POST /auth/2fa/recovery   {"code":"ABCDE-FGHIJ"}
```

Başarılı doğrulamada oturum belirteci **yeniden üretilir** (eski satır silinir)
ve `verified` durumuna geçer. Böylece yarım kalmış oturum çerezi yükseltilemez.

- **Saat toleransı:** ±1 adım (30 sn). Sunucu saati doğru olmalıdır.
- **Tekrar koruması:** `user_totp.last_step` yalnızca artan adımları kabul eder;
  aynı kod ikinci kez reddedilir ve `2fa_replay_blocked` yazılır.
- **Kilit:** 5 hatalı denemede hesap 15 dakika kilitlenir (`locked_until`).
  Kurtarma kodu bu kilit sırasında kullanılabilir; kilit yalnızca TOTP
  denemelerini sınırlar.
- **Hız sınırı:** kullanıcı+IP başına 15 dakikada 10 doğrulama denemesi
  (`auth_limits`). Parola girişinde mevcut `login_limits` sayacı korunur.
- Hatalar geneldir (`Invalid authentication`, `Verification failed`); kullanıcı
  varlığı veya faktör durumu sızdırılmaz.
- **Süre dolumu:** bekleyen/kayıt oturumu 30 dakika sonra `401` döner. Arayüz
  genel hata ekranına düşmez; MFA görünümünde "Oturum süresi doldu, yeniden
  giriş yapın" iletisini ve girişe dön bağlantısını gösterir. Sayfa yenilense
  de `/browser/session` bekleyen `mfa_stage` değerini döndürdüğü sürece
  kurulum/doğrulama görünümü korunur.

## Kapatma

`POST /auth/2fa/disable` — parola + geçerli TOTP kodu + onay olarak kullanıcı adı
(`confirm`) gerekir. `required` politikada kapatma `409` ile reddedilir. Kapatma
faktörü ve kurtarma kodlarını siler, diğer oturumları iptal eder, oturumu
yeniler ve `2fa_disabled` olayı yazar.

## Kurtarma kodları

- 10 kod, `XXXXX-XXXXX` biçiminde, karışık olmayan alfabe (0/1/I/O yok).
- Yalnızca SHA-256 özeti saklanır (`recovery:<user_id>:<kod>`), tek kullanım.
- Kalan sayı güvenlik sayfasında ve `GET /auth/2fa/status` yanıtında görünür.
- Kodlar tekrar gösterilmez. Kaybedilirse yönetici sıfırlaması veya break-glass
  gerekir.

## Yönetici sıfırlaması ve acil durum (break-glass)

Superadmin, kullanıcı listesinden **2FA sıfırla** (`POST
/admin/users/{id}/2fa/reset`) ile hedefin faktörünü, kodlarını ve oturumlarını
siler. Kendi hesabı için bu uç `409` döner.

Sunucuda root erişimi varsa, panelden bağımsız acil komut:

```
sudo cloudpanel-2fa-reset <kullanıcıadı>
```

Komut `/usr/local/sbin/cloudpanel-2fa-reset` altındadır; kullanıcı adını
`^[a-z0-9._-]{1,64}$` ile doğrular, `user_totp` ve `user_recovery_codes`
kayıtlarını siler, tüm oturumları iptal eder ve `auth_events` tablosuna
`2fa_breakglass_reset` (IP `local`, UA `cloudpanel-2fa-reset`) yazar. Parola
değiştirmez, sır yazdırmaz. `/etc/sudoers.d/cloudpanel-control` içinde yalnızca
`controlapi` için daraltılmış bir satır bulunur; operatör komutu normal `sudo`
ile çalıştırır.

**Politika `required` iken erişimini kaybettiyseniz:**

1. `sudo cloudpanel-2fa-reset <kullanıcıadı>` çalıştırın.
2. Kullanıcı parolasıyla giriş yapar ve zorunlu kurulum ekranından yeni
   doğrulayıcıyı kaydeder.
3. Kurulum tamamlanamıyorsa politika geçici olarak gevşetilebilir (DB owner):

```sql
UPDATE auth_policy SET mode='optional', updated_at=now() WHERE role='superadmin';
DELETE FROM sessions WHERE user_id IN (SELECT id FROM users WHERE role='superadmin');
```

Ardından giriş yapıp faktörü kurun ve politikayı yeniden `required` yapın.

## Denetim görüntüleyici

```
GET /admin/audit?actor=&type=&from=&to=&page=    (superadmin)
```

- `auth_events` ile birlikte `waf_events` ve `mail_events` toplamları
  birleştirilir (`source`: `auth`, `waf`, `mail`).
- `actor` kullanıcı adında büyük/küçük harf duyarsız arama, `type` önek
  eşleşmesi (`2fa_`, `login`), `from`/`to` ISO tarih veya tarih-saat.
- Sayfa başına 50 (en fazla 200) kayıt; yanıt `total`, `pages`, `page`.
- E-posta olaylarında alıcı adresi, WAF olaylarında istek URI'si
  **döndürülmez**; yalnızca kural kimliği ve sayı görünür. Böylece gereksiz
  kişisel veri sızıntısı önlenir.
- Saklama: **180 gün**. Süre dışı `auth_events` kayıtları uygulama başlangıcında
  ve denetim sorgusundan önce (saatte en fazla bir kez) silinir. İndeksler:
  `auth_events_created`, `auth_events_actor`, `auth_events_type`,
  `auth_events_user`.

## Tehdit notları

- **Kimlik avı:** TOTP, gerçek zamanlı kod isteyen kimlik avına karşı korumaz.
  Yönetim hesaplarında yalnızca güvenilir ağdan erişim ve kısa oturum ömrü
  korunmalıdır; FIDO2 bu sürümün kapsamı dışındadır.
- **Sır (secret) koruması:** TOTP anahtarı `/etc/cloudpanel-control/totp.key`
  (32 bayt; `0600` ya da `0640 root:controlapi`) ile HMAC-SHA256 sayaç-modu akışı ve
  encrypt-then-MAC etiketi kullanılarak mühürlenir. Anahtar dosyası yoksa veya
  izinleri genişse 2FA uçları `503` döner; parola girişi çalışmaya devam eder.
  Anahtar yedeği DB yedeğinden ayrı, root-only saklanmalıdır; anahtar kaybı
  tüm faktörleri kullanılamaz hale getirir (break-glass ile yeniden kayıt).
- **Oturum bağlama:** `sessions.mfa_state` olmadan hiçbir oturum API'ye geçmez.
  İkinci adımda belirteç yenilenir; CSRF tüm POST'larda zorunludur (çerez +
  `X-CSRF-Token` + `Origin`).
- **Kaba kuvvet:** 6 haneli kod için 30 sn'lik pencerede ±1 adım ve 10
  deneme/15 dk sınırı vardır; 5 hatada hesap kilitlenir. Kilit, kurtarma
  kodunu engellemez (meşru kullanıcının çıkış yolu korunur).
- **Günlükler:** kod, sır, parola veya kurtarma kodu hiçbir log satırına,
  hata mesajına ya da denetim `meta` alanına yazılmaz.
- **Saat:** Sunucu saati kayarsa doğrulama başarısız olur. VM'de NTP etkin
  olmalıdır; ±1 adım toleransı yalnızca küçük sapmalar içindir.

## Yayın notları (operatör)

1. `019_2fa_audit.sql` migration'ı uygulanır (deploy `admin.py migrate`).
2. Anahtar dosyası yoksa oluşturulur:

```bash
install -m 0640 -o root -g controlapi /dev/null /etc/cloudpanel-control/totp.key
head -c 32 /dev/urandom > /etc/cloudpanel-control/totp.key
chown root:controlapi /etc/cloudpanel-control/totp.key
chmod 0640 /etc/cloudpanel-control/totp.key
```

3. `controlapi` rolüne yeni tablo/sequence yetkileri verilir (deploy betiğine
   eklenmesi gereken satırlar):

```sql
GRANT SELECT,INSERT,UPDATE,DELETE ON auth_policy,user_totp,user_recovery_codes,auth_events,auth_limits TO controlapi;
GRANT USAGE,SELECT ON SEQUENCE auth_events_id_seq,user_recovery_codes_id_seq TO controlapi;
```

4. En az bir superadmin doğrulayıcısını doğruladıktan sonra
   `PUT /admin/2fa/policy {"role":"superadmin","mode":"required"}` çağrılır.
   Bu çağrı superadmin oturumlarını iptal eder; herkes 2FA ile yeniden girer.
5. `cloudpanel-2fa-reset` `/usr/local/sbin` altına root:root 0755 kurulur;
   sudoers satırı `visudo -cf` ile doğrulanır.
