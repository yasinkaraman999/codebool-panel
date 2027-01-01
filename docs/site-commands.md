# Komutlar ve sürekli çalışan işler (PHP siteleri)

Alan adı › **Komutlar**. Composer, Laravel (artisan) ve sitedeki bir PHP dosyası panelden çalışır; SSH gerekmez.

## Kurallar

- Sitede aynı anda tek komut, en çok 30 dakika. Çıktının son 200 KB'ı saklanır; yalnız son komut görünür.
- Metin kabuğa gitmez, argümanlara ayrılır (`site_commands.py`). `&&`, `|`, `>` reddedilir.
- **Sürekli işler** (kuyruk, `schedule:work`): site başına 5, her biri 1–4 işlem. Kapanınca 5 saniyede yeniden açılır; sunucu açılışında zamanlayıcı başlatır. Askıya alınan abonelikte en geç 2 dakikada durur, açılınca döner.
- Denetim kaydına yalnız komutun adı yazılır, argümanları yazılmaz (parola olabilir).
- "Dağıtım" ile yayınlanan sitede dosyalar değişmez olduğu için Composer kapalıdır; Git sekmesindeki derleme komutu kullanılır.

## Sınırlar (güvenlik)

- Sitenin Linux kullanıcısı ve kaynak dilimi (`cloudpanel-ks….slice`); ağ kuralları uid'ye göre aynen geçerli.
- Web havuzundaki `open_basedir` ve `disable_functions` burada yoktur, çünkü Composer ve zamanlayıcı alt işlem açar. Yerine systemd kum havuzu: `/home` içinde yalnız sitenin klasörü, `/run` içinde yalnız veritabanı soketleri ve DNS, sistem salt okunur, ayrıcalık yok.
- Site klasörünün üst düzeyi root'undur. Composer çalışırken `1775` yapılır, bitince `0755`e döner (`cloudpanel-sftp` ile aynı yöntem).

## Parçalar

| Parça | Yer |
|---|---|
| API | `site_commands_api.py`: `GET/POST/DELETE /domains/{id}/commands`, `/domains/{id}/workers…`; migration 085 `site_workers` |
| Root helper | `ops/cloudpanel-tasks`; durum `/var/lib/katman-tasks/<site>/` |
| Birimler | `katman-run-<kullanıcı>` (gözetmen), `katman-cmd-<kullanıcı>` (komut), `katman-worker-<id>@<n>` (sürekli iş) |
| Geri yazma | `cloudpanel-tasks-sync.timer` (2 dk) |
| Arayüz | `static/views/commands.js` |

Günlük: `journalctl -u 'katman-worker-<id>@*'`.
