"""Static contract for the standalone WordPress tab.

There is no DOM harness in this tree, so the source is asserted as text and the
real parser is run when Node exists. The security invariant is that no server
string can reach an HTML sink: all text goes through `textContent` or
`createTextNode`, and the module is not wired into the shell by this change.
"""
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
VIEW = ROOT / 'services' / 'control-api' / 'static' / 'views' / 'wordpress.js'
APP = ROOT / 'services' / 'control-api' / 'static' / 'app.js'
INDEX = ROOT / 'services' / 'control-api' / 'static' / 'index.html'


@pytest.fixture(scope='module')
def js():
    return VIEW.read_text()


def test_view_exists_and_parses(js):
    assert VIEW.is_file() and len(js) > 8000
    node = shutil.which('node')
    if not node:
        pytest.skip('node is not installed; parser check skipped')
    result = subprocess.run([node, '--check', str(VIEW)], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


def test_registers_as_a_domain_tab_with_a_standalone_fallback(js):
    assert "window.KatmanDomainTabs.register('wordpress'" in js
    assert "label: 'WordPress'" in js
    assert "window.KatmanViews.wordpress = view" in js
    assert 'key: \'wordpress\'' in js


def test_wired_into_the_shell_without_a_static_tab_list(js):
    # The shell loads the module after app.js and derives the tab bar from the
    # registry, so this change must not reintroduce a hard-coded tab list.
    assert 'wordpress.js' in INDEX.read_text()
    assert "register('wordpress'" not in APP.read_text()
    assert 'UI_TABS_DOMAIN_BASE' in APP.read_text()
    assert 'uiDomainTabs()' in APP.read_text()


def test_uses_only_the_documented_routes(js):
    assert 'base()' in js
    for suffix in ('/update', '/scan', '/backup', '/clone-staging'):
        assert "base('" + suffix + "')" in js, suffix
    assert "BASE + encodeURIComponent(state.domainId) + '/wordpress'" in js


def test_never_writes_server_data_through_an_html_sink(js):
    for token in ('innerHTML', 'outerHTML', 'insertAdjacentHTML', 'document.write',
                  'eval(', 'new Function'):
        assert token not in js, token
    assert 'textContent' in js and 'createTextNode' in js
    assert '.src =' not in js and 'setAttribute(\'href\'' not in js


def test_no_inline_event_attributes(js):
    assert not re.search(r'\son(?:click|change|submit|load|error|input)\s*=\s*["\']', js)
    assert 'addEventListener' in js


def test_uses_the_injected_api_client(js):
    assert "ctx.api.request" in js
    assert "credentials: 'same-origin'" in js
    assert 'JSON.stringify(body)' in js


def test_never_hardcodes_or_logs_a_secret(js):
    assert 'console.log' not in js and 'console.error' not in js
    assert 'one-time' not in js.lower()


def test_the_installation_is_the_box_of_the_php_site(js):
    # views/php-apps.js holds the form and shows the password once; no second copy here.
    assert "KatmanPhpApps.mount(" in js and "only: 'wordpress'" in js
    assert 'admin_password' not in js and "'/install'" not in js


def test_inventory_tables_and_update_selection(js):
    for phrase in ('Eklentiler', 'Temalar', 'Sürüm', 'Yeni sürüm', 'Çekirdeği güncelle',
                   'Eklentileri güncelle', 'Temaları güncelle', 'Yedek al'):
        assert phrase in js, phrase
    assert 'selectedPlugins' in js and 'selectedThemes' in js
    assert "type: 'checkbox'" in js


def test_dry_run_and_backup_first_are_explicit(js):
    assert 'Deneme (dry-run)' in js
    assert 'Güncelleme öncesi yedek' in js
    assert 'checked: true, disabled: true' in js
    assert "create_backup: !state.dryRun" in js
    assert 'dry_run' in js


def test_security_findings_and_score(js):
    for phrase in ('Güvenlik taraması', 'Puan', 'Son tarama', 'Bulgu', 'Kritik',
                   'Yüksek', 'Orta', 'Düşük', 'Tara'):
        assert phrase in js, phrase
    assert "base('/scan')" in js
    assert 'item.remediation' in js


def test_staging_form_and_one_time_basic_auth(js):
    for phrase in ('Staging', 'Alt alan adı', 'Staging oluştur',
                   'Staging temel kimlik doğrulama bilgileri yalnızca bir kez gösterilir.'):
        assert phrase in js, phrase
    assert "base('/clone-staging')" in js
    assert 'basic_auth' in js


def test_rbac_capabilities_gate_actions(js):
    for capability in ('capabilities.install', 'c.update', 'c.update_core', 'c.scan',
                       'c.clone_staging'):
        assert capability in js, capability
    assert 'Bu işlem için yetkiniz yok.' in js
    assert 'WordPress’i yönetici veya bayi kurar.' in js


def test_shows_version_locale_and_db_size(js):
    for phrase in ('WordPress CLI', 'Veritabanı boyutu', 'Dil', 'Sürüm',
                   'Çekirdek güncellemesi'):
        assert phrase in js, phrase
    assert 'fmtBytes' in js and 'fmtDate' in js


def test_turkish_copy_and_accessibility(js):
    for phrase in ('Kurulu', 'Kurulu değil', 'Yenile', 'Yükleniyor…', 'Bulgu yok.',
                   'Veri yok.', 'Desteklenmiyor'):
        assert phrase in js, phrase
    assert "'status'" in js and "'alert'" in js and 'role:' in js


def test_view_is_destroyable(js):
    assert 'destroy: function ()' in js
    assert 'state.destroyed = true' in js
    assert 'if (state.destroyed) return' in js
