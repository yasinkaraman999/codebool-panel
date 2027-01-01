# Veritabanına uzaktan erişim

Abonelik → **Veritabanları** → veritabanı → **Uzaktan erişim**. DBeaver, HeidiSQL ya da yereldeki bir proje sunucu dışından bağlanabilsin diye. Veritabanı bazında, varsayılan kapalı. Kullanıcı kararı 2027-01-01: izin yalnız panelden, IP listesiyle verilir; phpMyAdmin yalnız panelin içinden açılır.

| Konu | Kural |
|---|---|
| Kim bağlanır | Veritabanının kendi kullanıcısı ve şifresi, yalnız listedeki adreslerden, yalnız o veritabanına |
| Kim izin verir | Sitenin sahibi, bayisi, süper yönetici |
| Adres | IPv4 adresi ya da aralık (en geniş /16). "Her yerden" ve iç ağ adresi yalnız süper yöneticide |
| Şifreleme | Zorunlu (`REQUIRE SSL`); sertifika panelin Let's Encrypt sertifikası |
| Sunucu adresi | Panelin adı. Sitenin adı Cloudflare'e bakıyor olabilir |
| Sınır | Adres başına en çok 20 açık bağlantı (sunucunun toplam sınırı bütün sitelerin) |

## Nasıl çalışır

1. Liste `database_remote_hosts` tablosunda, anahtar `site_databases.remote_enabled` (migration 101). `PUT /sites/{id}/databases/{db}/remote` listeyi bütün olarak değiştirir; sunucu uygulayamazsa eski liste geri yazılır.
2. `cloudpanel-db-helper remote-sync` her adres için `kullanıcı@adres` hesabını kurar: şifre özeti sitenin hesabından kopyalanır, yetki aynıdır. Listeden çıkan adresin hesabı silinir, açık bağlantısı kesilir. Şifre yenileme ve yazma kilidi bu hesaplara da uygulanır; veritabanı silinince hepsi gider.
3. `cloudpanel-firewall db-remote` 3306'yı yalnız bu adreslere açar: `katman db` notlu ufw kuralları ve gelen bağlantıyı `172.30.0.1:3306` adresine veren `katman_db` nft tablosu. MariaDB dış adresi dinlemez; liste boşsa tablo da kural da yoktur. `cloudpanel-blocks.timer` (5 dk, açılışta 30 sn) yeniden kurar.
4. `cloudpanel-db-tls` panelin sertifikasını `/etc/mysql/katman-tls` altına kopyalar. İlk kurulum MariaDB'yi bir kez yeniden başlatır, yenilemede yalnız `FLUSH SSL` çalışır (`cloudpanel-db-tls.path`).

## MariaDB listener, UFW and boot order

```
# /etc/mysql/mariadb.conf.d/99-cloudpanel-sites.cnf
[mysqld]
bind-address = 127.0.0.1,172.30.0.1
skip-name-resolve = 1
```

`172.30.0.1` exists only on `cpsites0`, so the listener is not public.
`cloudpanel-sites-network.service` (oneshot, `After=docker.service`,
`Before=mariadb.service`, `RemainAfterExit=yes`) creates the network before
MariaDB binds; the drop-in uses `Wants=` so a failure degrades to
loopback-only instead of blocking MariaDB.

```
ufw allow in on cpsites0 from 172.30.0.0/24 to 172.30.0.1 port 3306 proto tcp \
    comment 'cloudpanel sites db'
```

Host services traverse INPUT, so UFW applies; containers never publish 3306.

If the bridge is missing, recreate exactly this one: `cloudpanel-network-helper ensure-network`.
