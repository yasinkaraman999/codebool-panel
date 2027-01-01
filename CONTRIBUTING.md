# Katkı Kuralları

## Dal ve commit

- `main` korumalıdır; çalışma dalları: `feat/<konu>`, `fix/<konu>`, `chore/<konu>`, `docs/<konu>`.
- Commit mesajı kısa ve emir kipi: `feat: sleep API zamanlayıcısı`, `fix: migration 013 varlık kontrolü`.
- Tek commit tek konu; karışık refactor + davranış değişikliği aynı commit'e girmez.
- `git push --force` yalnızca kişisel dalda ve gerekçesiyle.

## Test

- Tam yerel kontrol: `make check` (lint + DB'siz test).
- Veritabanı gerektiren testler için: `make db-up` ardından
  `CONTROL_TEST_DATABASE_URL=postgresql://postgres:postgres@127.0.0.1:55477/cloudpanel_control_test make test-db`.
- DB testleri yalnızca adı `_test` ile biten veritabanında çalışır; üretim DSN'i asla kullanılmaz.
- Kanonik yorumlayıcı `services/control-api/.venv` (Python 3.12); `scripts/run-tests.sh` bunu tercih eder ve seçilen yorumlayıcı `cryptography`'yi içe aktaramazsa net bir hatayla durur. `requirements-test.txt` artık `cryptography==44.0.3` pinler; başka bir venv (örn. 3.13) kullanacaksanız `pip install -r services/control-api/requirements-test.txt` çalıştırın.
- Yeni migration eklerken `make migrate-check` çalıştırın.
- CI kullanılmıyor (karar 2026-11-27). Geliştirme aşamasında yalnız değişen kodun ve ondan etkilenenlerin testleri koşulur; tam takım ve smoke yalnız istendiğinde (karar 2026-12-24).

## Sırlar

- Şifre, token, özel anahtar, DSN ve `.env` commit'lenmez.
- `.env.example` dışındaki `.env*` dosyaları ve `*.pem`/`*.key` desenleri `.gitignore` ile dışlanmıştır.
- Commit öncesi `gitleaks` elle çalıştırılabilir (`.gitleaks.toml`). Gerçek sır commit'lendiyse anahtarı döndürün, geçmişi temizleyin ve ekibe bildirin.
- Üretim veritabanı dökümleri, yedek arşivleri ve `*.sql.gz` dosyaları repoya eklenmez.

## Kapsam

- `services/control-api/**` üretim modülleri, migration'lar ve deploy script'leri değiştirilirken ilgili doküman güncellenir.
- Deploy elle yapılır (`docs/production-install.md`), ardından değişen özellikler canlıda kontrol edilir.
