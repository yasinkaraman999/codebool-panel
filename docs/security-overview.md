# Güvenlik Özeti

Sunucu Yönetimi › **Güvenlik Özeti** (yalnız süper yönetici). `GET /admin/security/overview`, kod `security_overview_api.py`.

Sayfa kendisi tarama yapmaz; panelin zaten topladığını okur: güncelleme denetimi, zararlı dosya ve siteler arası duvar anlık görüntüleri, WAF kipi, açık uyarılar, giriş kaydı, yedekler, PHP sürümleri, WordPress taramaları.

- Puan 100'den başlar, her açık maddenin ağırlığı düşer (önemli 15–30, düzeltin 4–10, öneri 3). Okunamayan bilgi puanı düşürmez ama "Okunamadı" diye görünür.
- PHP destek bitiş tarihleri `PHP_END` sözlüğünde; yeni sürüm çıkınca eklenir.
- Yeni bir uyarı kuralı puana girsin isteniyorsa `ALERT_RULES`'a eklenir.
