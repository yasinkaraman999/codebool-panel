"""WAF UI static checks: superadmin tab, Turkish copy, safe interpolation."""
import shutil
import subprocess
from pathlib import Path

SERVICE_DIR = Path(__file__).resolve().parents[1]
APP_JS = SERVICE_DIR / 'static' / 'app.js'
STYLE = SERVICE_DIR / 'static' / 'style.css'


def test_waf_tab_is_superadmin_only():
    text = APP_JS.read_text()
    assert "names.waf=N_('Güvenlik duvarı'" in text
    # The shell menu is the single nav authority: the server group that owns
    # Sağlık and WAF is superadmin-only, and the panels are admin-gated again.
    assert "{id:'server',label:'Sunucu Yönetimi',icon:'server',items:[" in text
    assert "{key:'health',label:'Monitoring',roles:['superadmin']}" in text
    # WAF lost its own sidebar item in the Plesk tree; the panel stays
    # admin-gated when reached from the health screen/direct hash.
    assert "tab==='waf'&&admin" in text
    assert "me.role==='superadmin'?api('/admin/waf')" in text


def test_turkish_waf_copy_is_present():
    text = APP_JS.read_text()
    for phrase in ('Güvenlik duvarı', 'Kapalı', 'İzleme', 'Aktif',
                   'Tespit edilen istek', 'Modu değiştir',
                   'Onay metni mod adıyla birebir eşleşmeli.',
                   'Sitenin WAF korumasını devre dışı bırak',
                   'Sitenin WAF korumasını aç',
                   'Aktif modda 403 ile engellenir'):
        assert phrase in text, phrase


def test_site_card_has_waf_toggle_bound_to_the_api():
    text = APP_JS.read_text()
    assert 'data-waf-toggle' in text
    assert "api('/sites/'+encodeURIComponent(id)+'/waf','POST',{enabled:enable})" in text
    assert 'function wafSiteCard' in text
    assert 'function wafPanel' in text
    assert 'function bindWafActions' in text


def test_mode_form_posts_typed_confirmation():
    text = APP_JS.read_text()
    assert "bindForm('waf-mode'" in text
    assert "api('/admin/waf/mode','POST',{mode,confirm:d.confirm})" in text
    assert "if(String(d.confirm||'')!==mode)" in text
    assert '<select name="mode">' in text


def test_dynamic_values_use_esc():
    text = APP_JS.read_text()
    assert '${esc(r.rule_id)}' in text
    assert '${esc(r.host)}' in text
    assert '${esc(r.uri)}' in text
    assert '${esc(s.domain)}' in text
    assert 'class="panel waf-panel"' in STYLE.read_text() or 'waf-panel' in text


def test_node_syntax_check():
    node = shutil.which('node')
    if not node:
        return
    result = subprocess.run([node, '--check', str(APP_JS)], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


def test_soak_panel_is_compact_and_typed():
    text = APP_JS.read_text()
    assert 'function soakPanel' in text
    assert "api('/admin/waf/soak')" in text
    assert 'id="soak-exception"' in text
    assert "bindForm('soak-exception'" in text
    assert 'data-soak-delete' in text
    assert 'data-soak-refresh' in text
    assert 'Onay için ana makine adını birebir yazın.' in text
    assert 'type="datetime-local"' in text
    assert 'Yanlış pozitif adayları' in text
    assert '/admin/waf/exceptions' in text
