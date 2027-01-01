"""Erişilebilirlik UI and deploy wiring (static checks)."""
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[1]
API = ROOT / 'services' / 'control-api'
STATIC = API / 'static'


def read(path):
    return path.read_text(encoding='utf-8')


def test_uptime_view_wired_everywhere():
    view = read(STATIC / 'views' / 'uptime.js')
    assert 'window.KatmanUptime' in view
    assert '/admin/uptime?days=30' in view and "'/sites/' + encodeURIComponent(siteId) + '/uptime" in view
    for text in ('Erişilebilirlik', 'Açık', 'Yanıt vermiyor',
                 'Kontrol edilmiyor: askıda', 'Kesinti sayısı', 'Son kesintiler'):
        assert text in view, text
    # strict CSP: no inline styles or handlers
    assert not re.search(r'style\s*=|\bon[a-z]+\s*=\s*["\']', view)
    assert '/ui/views/uptime.js' in read(STATIC / 'index.html')
    assert "'uptime.js'" in read(API / 'browser.py')
    deploy = read(ROOT / 'ops' / 'deploy-control-api.sh')
    assert 'static/views/uptime.js' in deploy and 'services/control-api/uptime_api.py' in deploy
    assert deploy.count('uptime_api.py') >= 2


def test_health_page_and_domain_pano_mount_uptime():
    app = read(STATIC / 'app.js')
    assert 'id="site-uptime"' in app and 'KatmanUptime.mountAdmin' in app
    assert 'data-uptime-site=' in app and 'KatmanUptime.mountAll' in app
    assert "site_down:N_('Site yanıt vermiyor'" in app
    assert "site_down: [N_('Site yanıt vermiyor')" in read(STATIC / 'views' / 'site-alerts.js')
    assert 'install_uptime(app, connect, authenticate, superadmin, visible_site)' in read(API / 'app.py')
