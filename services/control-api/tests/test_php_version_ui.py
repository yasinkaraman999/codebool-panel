"""Static guarantees for the PHP version UI, docs and helper boundary."""
from __future__ import annotations

from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PHP_JS = ROOT / 'static' / 'views' / 'php.js'
INDEX = ROOT / 'static' / 'index.html'
DOC = Path(__file__).resolve().parents[3] / 'docs' / 'php-versions.md'


def text(path):
    return path.read_text()


def test_php_view_is_shipped_and_registered():
    source = text(PHP_JS)
    assert "KatmanDomainTabs.register('php'" in source
    assert "label: 'PHP'" in source
    assert 'KatmanViews.php' in source


def test_index_loads_the_php_view_once():
    source = text(INDEX)
    assert source.count('/ui/views/php.js') == 1
def test_browser_asset_gate_and_deploy_wildcard_serve_php_js():
    browser = text(ROOT / 'browser.py')
    deploy = text(Path(__file__).resolve().parents[3] / 'ops' / 'deploy-control-api.sh')
    assert "'php.js'" in browser
    assert 'static/views/*.js' in deploy




def test_php_view_uses_only_reviewed_endpoints():
    source = text(PHP_JS)
    assert "'/sites/' + encodeURIComponent(state.siteId) + '/php'" in source
    assert "base('/version')" in source
    assert "api('/domains/' + encodeURIComponent(domainId))" in source
    assert '/admin/' not in source
    assert 'fetch(' not in source


def test_php_view_is_xss_safe():
    source = text(PHP_JS)
    assert '.innerHTML' not in source
    assert 'document.write' not in source
    assert 'eval(' not in source
    assert 'onclick="' not in source
    assert 'textContent' in source
    assert 'createElement' in source


def test_php_view_confirms_before_switching():
    source = text(PHP_JS)
    assert 'await ask({' in source and 'window.confirm(' not in source
    assert "base('/version'), 'POST'" in source
    assert 'confirm: target' in source


def test_php_view_shows_eol_and_rollback_notice():
    source = text(PHP_JS)
    assert "'EOL'" in source
    assert 'eol_date' in source
    assert 'Geri alma' in source
    assert 'önceki sürüm korundu' in source


def test_php_view_is_turkish_and_covers_extensions():
    source = text(PHP_JS)
    for phrase in ('PHP sürümü', 'Sürüm seçimi', 'Eklenti envanteri',
                   'sağlık kontrolü'):
        assert phrase in source
    assert 'extensions_by_version' in source
    assert "'Etkin'" in source and "'Kapalı'" in source


def test_docs_cover_matrix_eol_rollback_and_caveats():
    source = text(DOC)
    for version in ('7.1', '7.4', '8.0', '8.1', '8.2', '8.3', '8.4', '8.5'):
        assert version in source
    for phrase in ('EOL', 'Geri alma', 'rolled_back', 'Konteyner',
                   'open_basedir', 'switch-version'):
        assert phrase in source


def test_python_boundary_has_no_shell_strings():
    for name in ('php_version_api.py', 'php_hardening_helper.py'):
        source = text(ROOT / name)
        assert 'shell=True' not in source
        assert 'os.system' not in source
        assert 'shell = True' not in source


def test_version_api_validates_against_compiled_allow_list():
    source = text(ROOT / 'php_version_api.py')
    assert 'VERSION_RE.fullmatch(version)' in source
    assert "version not in SUPPORTED" in source
    assert 'required_extensions' in source
    assert 'EXTENSION_TTL = 6 * 60 * 60' in source


def test_sudoers_allows_only_the_switch_verb():
    source = text(ROOT / 'sudoers')
    assert 'cloudpanel-php-hardening ^switch-version [0-9a-f-]{36}$' in source
    assert source.count('switch-version') == 1


def test_controller_extends_the_existing_get_without_duplicate_route():
    source = text(ROOT / 'php_hardening.py')
    assert 'php_version_view(db, row, user)' in source
    assert "install_php_versions(app, connect, authenticate, superadmin" in source
    assert "app.get('/sites/{site_id}/php')" in source
    assert source.count("app.get('/sites/{site_id}/php')") == 1
