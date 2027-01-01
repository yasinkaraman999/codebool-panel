# Panele giriş adresleri ve giriş bildirimleri

## Giriş adresi kuralı

Araçlar ve Ayarlar › Kimlik & 2FA › **Panele giriş adresleri**. Migration 086 `panel_access`, kod `panel_access.py`.

| Seçenek | Anlamı |
|---|---|
| Kapalı | Panel her adresten açılır (varsayılan) |
| Yalnız yönetici | Süper yönetici yalnız listedeki adreslerden girer; müşteri ve bayi etkilenmez |
| Herkes | Bütün hesaplar yalnız listedeki adreslerden girer |

- Kural girişte ve **her istekte** denetlenir; çalınan oturum çerezi de başka adreste işe yaramaz. "Müşteri olarak görüntüle" oturumu yönetici sayılır.
- O an bağlanılan adres listede yoksa kural kaydedilmez. Sunucunun kendisi (loopback) hiçbir zaman engellenmez.
- Kilitlenince: `sudo cloudpanel-panel-access off` (liste silinmez). Durum: `status`.
- nginx değil panel uygular: giriş sayfası herkese açılır, giriş yapılamaz. CloudPanel arayüzü (8443) ayrı kapatılır (`cloudpanel-clp-ui`).

## Bildirimler

| Tür | Ne zaman |
|---|---|
| `op_login` | Yönetici girişi; izinsiz adresten **doğru parolayla** deneme |
| `op_ssh_login` | Sunucuya SSH girişi (port 22) |

E-posta ve Telegram'a gider, ikisi de Bildirimler ekranından kapatılır. Aynı hesap ve adres için günde bir kez. Adres ilk kez görülüyorsa yazar.

SSH girişlerini `cloudpanel-login-watch` (dakikada bir) günlükten `auth_events` tablosuna aktarır; yalnız `ssh.service` ve uid 0 satırları okunur, bir site sahte satır yazamaz. SFTP müşterileri (2222) dahil değildir.
