# SFTP hesapları

PHP sitelerinin dosyalarına FileZilla, WinSCP ya da VS Code ile bağlanmak için. Alan adı › **SFTP** sekmesi.
Düz FTP yoktur. Python/.NET sitelerinde yoktur; kod "Dağıtım" ya da "Git" ile yayınlanır.

## Kurallar

- Kapalı gelir: `max_ftp_users` planda/abonelikte 0'dır. Süperadmin sınıra takılmaz; bayi ve müşteri takılır. Site başına en çok 10 hesap.
- Kullanıcı adı `<alan adı>_<ad>`. Parolayı panel üretir, bir kez gösterir, yalnız SHA-512-crypt özetini saklar. SSH anahtarı verilirse parola üretilmez.
- İsteğe bağlı: yalnız belirli IP'ler, bitiş tarihi. Süre dolunca, abonelik ya da alan adı askıya alınınca hesap en geç bir dakikada kapanır, açık bağlantılar kesilir.

## Nasıl çalışır

- `cloudpanel-sftp.service`: 2222 portunda ayrı bir sshd (`/usr/local/sbin/katman-sftpd`, ayar `/etc/cloudpanel-sftp/sshd_config`). Yönetici SSH'ı (22) ile ilgisi yoktur ve bu hesapları kabul etmez. Etkin hesap yoksa servis durur, port kapanır.
- `sftp_accounts` tablosu (migration 083) istenen durumdur; `cloudpanel-sftp sync` (dakikalık `cloudpanel-sftp-sync.timer`) sunucuyu ona uydurur. API `apply` ile hemen çalıştırır.
- Her hesap, sitenin uid/gid'siyle açılmış kabuksuz bir sistem hesabıdır: yüklenen dosya sitenin olur, disk kotasına sayılır.
- Kök `/run/katman-sftp/<hesap>/`: `<alan adı>/` (site) ve `storage/`. İkisi de bind mount (nosuid, nodev, noexec); kaynak klasör sembolik bağ izlenmeden açılır.
- Yalnız `internal-sftp`: komut, terminal, tünel, sembolik ve sabit bağ yok.
- Hesap varken site klasörünün üst düzeyi `1775 root:<site>` olur (yoksa kullanıcı oraya dosya koyamaz). **Bu sırada sitenin PHP kodu da üst düzeye yazabilir.** `.well-known` root'ta kalır. Son hesap kapanınca `0755`e döner.
- fail2ban `katman-sftp`: 10 dakikada 8 hatalı deneme → 1 saat engel, yalnız 2222 portu.

## Sorun giderme

- `/usr/local/sbin/cloudpanel-sftp sync` tek satır JSON döner; `failed` listesinde hesap ve neden yazar.
- `journalctl -u cloudpanel-sftp`: girişler ve retler.
- Engeli kaldırma: `fail2ban-client set katman-sftp unbanip <IP>`.
