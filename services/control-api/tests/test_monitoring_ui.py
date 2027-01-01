"""Sağlık tab static checks: superadmin-only, Turkish copy, safe interpolation."""
import shutil
import subprocess
from pathlib import Path

SERVICE_DIR = Path(__file__).resolve().parents[1]
APP_JS = SERVICE_DIR / 'static' / 'app.js'
STYLE = SERVICE_DIR / 'static' / 'style.css'


def test_health_tab_is_superadmin_only():
    text = APP_JS.read_text()
    assert "names.health=N_('Sağlık'" in text
    # The Plesk tree keeps Monitoring under Sunucu Yönetimi and pins the item
    # itself to superadmin.
    assert "{id:'server',label:'Sunucu Yönetimi',icon:'server',items:[" in text
    assert "{key:'health',label:'Monitoring',roles:['superadmin']}" in text
    assert "tab==='health'&&admin" in text
    assert "me.role==='superadmin'?api('/admin/health/overview')" in text


def test_turkish_health_copy_is_present():
    text = APP_JS.read_text()
    for phrase in ('Genel durum', 'Sağlıklı', 'Dikkat', 'Kritik', 'Bilinmiyor',
                   'Açık uyarı yok.', 'Kabul et', 'Kabul edildi', 'Çözüldü',
                   'Çözülenleri göster', 'İzleme servisi yanıt vermiyor; yalnızca kayıtlı uyarılar gösteriliyor.',
                   'İşlemci', 'Bellek', 'Takas', 'Disk', 'Kapsayıcılar', 'İş kuyruğu'):
        assert phrase in text, phrase


def test_sparkline_has_title_and_aria_label():
    text = APP_JS.read_text()
    assert 'class="health-spark"' in text
    assert '<title>' in text
    assert 'aria-label=' in text
    assert 'function healthSpark' in text


def test_dynamic_values_use_esc():
    text = APP_JS.read_text()
    assert "${esc(a.summary)}" in text
    assert "${esc(s.domain)}" in text
    assert "${esc(healthRules[a.rule]||a.rule)}" in text
    assert '<section class="panel health-panel">' in text


def test_alerts_go_to_the_bell_not_a_page_banner():
    text = APP_JS.read_text()
    assert 'id="health-banner"' not in text
    assert "me?.role==='superadmin'&&health" in text
    assert "classList.toggle('ringing'" in text
    assert 'açık uyarı' in text


def test_health_actions_bind_ack_and_resolved_lists():
    text = APP_JS.read_text()
    assert "data-ack-alert" in text
    assert "/admin/alerts/" in text and "/ack" in text
    assert "status=all&limit=100" in text
    assert "function bindHealthActions" in text


def test_node_syntax_check():
    node = shutil.which('node')
    if not node:
        return
    result = subprocess.run([node, '--check', str(APP_JS)], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
