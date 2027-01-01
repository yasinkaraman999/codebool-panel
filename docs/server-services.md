# Servisler ekranı

Sunucu Yönetimi › **Servisler** (yalnız süper yönetici). API `host_api.py`, root helper `ops/cloudpanel-hostctl`. Portlar ve engeller: [firewall.md](firewall.md).

- **Servisler:** durum, bellek, günlük, yeniden başlatma. Liste helper'da sabittir (`SERVICES`); panel birim adı göndermez. Durdurma yoktur. Ayarı sınanabilen servis (nginx, Postfix, Dovecot, Rspamd, SSH) bozuk ayarla yeniden başlatılmaz. SSH yalnız yeniden yüklenir.
- PostgreSQL, Docker ve panel 2 saniye gecikmeli başlatılır; yoksa yanıt tarayıcıya ulaşmadan panel kapanır.
