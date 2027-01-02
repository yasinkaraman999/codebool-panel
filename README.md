# Codebool Panel

Kendi sunucunda çalışan hosting paneli. CloudPanel CE'nin üzerine kurulur ve ona abonelik,
müşteri, bayi, Docker, e-posta, güvenlik duvarı ve izleme özelliklerini ekler.

> Geliştirme aşamasındadır. Gerçek müşteri sitelerinde kullanmadan önce kendi sunucunda dene ve yedek al.

## Neler var

- **Siteler:** PHP, Node.js, Python, .NET ve Docker; alan adı başına seçilir, sonradan değiştirilebilir.
- **Abonelik ve planlar:** müşteri, bayi, kota, ödeme bildirimi.
- **Veritabanı:** MariaDB ve PostgreSQL, phpMyAdmin, izinli IP'den uzaktan bağlantı.
- **E-posta:** Postfix, Dovecot, Rspamd, DKIM ve webmail.
- **DNS ve SSL:** kendi DNS'i, Cloudflare ya da harici DNS; Let's Encrypt.
- **Güvenlik:** güvenlik duvarı, ModSecurity + OWASP CRS, iki adımlı doğrulama, site başına ayrılmış kullanıcı.
- **Yedek ve izleme:** yerel ve S3/R2 yedek, doğrulama, uyarılar.

## Gereksinimler

Temiz bir Ubuntu 24.04 (x86_64), en az 2 GB RAM, root erişimi ve sunucuyu gösteren bir alan adı.

## Kurulum

```bash
git clone https://github.com/yasinkaraman999/codebool-panel.git /root/cloudpanel-src
cd /root/cloudpanel-src
sudo PANEL_DOMAIN=panel.alanadin.com bash ops/install-server.sh
```

Giriş bilgileri sunucuda `/root/katman-giris-bilgileri.txt` dosyasına yazılır. Kurulum 10-20 dakika
sürer. Alan adı verilmezse panel internete açılmaz; kendi bilgisayarından SSH tüneliyle girilir:

```bash
ssh -L 18880:127.0.0.1:18080 root@SUNUCU_IP
```

Bu pencere açıkken tarayıcıda `http://127.0.0.1:18880/` adresini aç. Kurulum CloudPanel adımında yarım kalırsa
sunucuyu temiz Ubuntu ile yeniden kurup baştan çalıştır.

## Belgeler

Konu konu belgeler [docs/](docs/README.md) klasöründedir.

## Güvenlik açığı bildirimi

Açık bulursan herkese açık bir "issue" yazma; GitHub'da **Security > Report a vulnerability** bölümünü kullan.

## Lisans

[GNU AGPL-3.0](LICENSE). Kullanabilir, değiştirebilir ve dağıtabilirsin; değiştirdiğin sürümü dağıtır ya da
ağ üzerinden başkalarına kullandırırsan onun kaynak kodunu da aynı lisansla açman gerekir.
