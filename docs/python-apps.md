# Python uygulamaları (venv + PM2)

Python siteleri konteynerde değil, doğrudan sunucuda çalışır: her uygulama kendi sitesinin Linux kullanıcısıyla, projedeki `venv` klasörüyle. Çalıştıran, izleyen ve koruyan taraf Node.js ile aynıdır ([node-apps.md](node-apps.md)): aynı kum havuzu, aynı port kuralları, aynı günlükler. Burada yalnız farklar yazar.

Alan adı › **Python**: Genel, Ayarlar, Ortam değişkenleri, Modüller, Komutlar, Günlük. Yönetici: Sunucu Yönetimi › **Python** (bütün uygulamalar + kurulu sürümler).

## Yayınlama

1. Dosyaları yükle ya da Git deposunu bağla.
2. **Paketleri kur ve yeniden başlat** (kapalı uygulamada **Paketleri kur ve başlat**): `venv` yoksa ya da başka sürümle yapılmışsa kurulur → `requirements.txt` (yoksa `pyproject.toml`) → Django'da `collectstatic` → başlatma.

Veritabanı değişikliği (`migrate`) kendiliğinden yapılmaz; Komutlar sekmesinde düğmesi vardır.

## Uygulama nasıl bulunur

"Otomatik bul" açıkken panel her kurulumda ve yeniden başlatmada koda bakar:

| Projede | Nasıl başlar |
|---|---|
| `manage.py` + `<proje>/wsgi.py` | gunicorn `<proje>.wsgi:application` (requirements'ta `channels` varsa uvicorn + `asgi.py`) |
| `app = Flask(...)` ya da `def create_app()` | gunicorn `app:app` |
| `app = FastAPI(...)`, Starlette, Quart, Litestar | uvicorn `main:app` |
| Kendi sunucusunu açan `app.py`, `main.py`… | `python app.py` (portu `os.environ["PORT"]`) |

Bulamazsa sayfada söyler; Ayarlar'dan elle seçilir ya da komut yazılır. gunicorn ve uvicorn projede yoksa kurulur.

- **İşçi sayısı:** aynı anda çalışan süreç; hepsi bellek sınırını paylaşır (Node'daki "kopya" her biri için ayrı sınır alır).
- **/static/ ve /media/:** seçilen iki klasörü nginx doğrudan verir. Django ayarındaki `STATIC_ROOT` ve `MEDIA_ROOT` okunur, elle de yazılır. Projenin geri kalanı hiçbir zaman sunulmaz.
- **Derlenmesi gereken paketler:** hazır sürümü olmayan paket (`psycopg2`, `mysqlclient`) kurulamazsa panel hazır karşılığını söyler (`psycopg2-binary`, `PyMySQL`).

## Sürümler

Hazır derlenmiş [python-build-standalone](https://github.com/astral-sh/python-build-standalone) paketleri, SHA-256 ile denetlenip `/opt/katman-python/<3.14.11>/` içine açılır; `3.14` bunun bağlantısıdır. Sahibi kilitli `katman-node` kullanıcısıdır, sitelere salt okunurdur. Sunucunun kendi Python'una dokunulmaz. İlk kurulumda en yeni değil bir önceki sürüm gelir: yeni çıkan sürüm için birçok paketin hazır derlemesi henüz olmaz.

Yama güncellemesi (3.14.10 → 3.14.11) uygulamaları yeniden başlatır, `venv` aynen çalışır. Ana sürüm değişince paketler yeniden kurulur.

## Parçalar

| Parça | Yer |
|---|---|
| API | `node_api.py` (üç tür de burada); istenen durum `site_python_apps` (migration 096) |
| Kurallar, uygulamayı bulma, pip komutları | `python_rules.py` |
| Root helper | `ops/cloudpanel-node` |
| Arayüz | `static/views/node-app.js`, `static/views/node-page.js` |

Eski konteynerli Python siteleri ilk eşitlemede kendiliğinden bu düzene geçer; klasör boşsa karşılama sayfası konur.
