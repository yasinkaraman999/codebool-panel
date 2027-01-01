"""Per-site Databases UI in `static/app.js`: contract, copy, CSP safety.

There is no JavaScript DOM harness in this tree (the same limitation recorded in
`tests/test_dotnet_ui.py`), so the served source is asserted as text; nothing here
executes `app.js` against a DOM. Only `node --check` needs the runtime, and it is
skipped with a clear reason when `node` is absent.
"""
import re
import shutil
import subprocess
from pathlib import Path

import pytest

APP = Path(__file__).parents[1] / 'static' / 'app.js'


@pytest.fixture(scope='module')
def js():
    return APP.read_text()


def test_route_strings_match_the_api_contract(js):
    assert "api('/sites/'+encodeURIComponent(id)+'/databases')" in js
    assert "api('/sites/'+encodeURIComponent(id)+'/databases','POST',payload)" in js
    assert ("api('/sites/'+encodeURIComponent(id)+'/databases/'+encodeURIComponent(current.id),'DELETE',"
            "{confirm:d.confirm,request_id:crypto.randomUUID()})") in js


def test_create_flow_has_optional_name_validation_and_request_id(js):
    assert "const payload={request_id:crypto.randomUUID()}" in js
    assert "const name=String(d.name||'').trim()" in js
    assert 'if(!/^[a-z][a-z0-9-]{2,30}$/.test(name))throw Error(t(dbNameHint))' in js
    assert 'pattern="[a-z][a-z0-9-]{2,30}"' in js
    assert 'Boş bırakılırsa ad sunucuda otomatik üretilir.' in js


def test_password_is_shown_once_with_warning_and_copy_button(js):
    assert 'Bu şifre bir daha gösterilmeyecek' in js
    assert 'TEK SEFERLİK PAROLA' in js
    assert 'id="db-secret-copy"' in js
    assert 'navigator.clipboard.writeText(secret.password)' in js
    assert 'id="db-secret-close"' in js
    # The secret is held in page memory only. Web storage is pinned to the two
    # navigation-chrome keys, so no secret can be persisted through it.
    assert set(re.findall(r"localStorage\.(?:get|set)Item\('([^']+)'", js)) <= {
        'clp_nav_collapsed', 'clp_nav_groups', 'clp_theme'}
    assert 'sessionStorage' not in js
    assert js.count('dbSecret={site:id,name:result.name,username:result.username,password:result.password}') == 1


def test_delete_flow_requires_the_typed_database_name(js):
    assert 'name="confirm"' in js
    assert 'd.confirm!==current.name' in js
    assert 'Onay metni veritabanı adıyla birebir eşleşmeli.' in js
    assert 'dökümü (dump) alınır' in js
    assert 'Bu işlem geri alınamaz.' in js


def test_row_list_shows_name_username_status_and_created_at(js):
    assert "<th>${esc(t('Veritabanı'))}</th><th>${esc(t('Kullanıcı'))}</th><th>${esc(t('Bağlantı'))}</th><th>${esc(t('Durum'))}</th><th>${esc(t('Oluşturulma'))}</th>" in js
    assert "`<tr><td><code>${esc(d.name)}</code></td><td><code>${esc(d.username)}</code></td><td><code>${esc(d.connection||'unix socket')}</code>" in js
    assert '${esc(date(d.created_at))}' in js


def test_pending_states_are_turkish_and_poll_like_job_flows(js):
    assert ("const dbStatuses=uiLazyT({provisioning:N_('Hazırlanıyor'),ready:N_('Hazır'),deleting:N_('Siliniyor'),rotating:N_('Parola yenileniyor'),failed:N_('Başarısız'),deleted:N_('Silindi')}") in js
    assert "const busy=jobs.some(j=>j.site_id===id&&['queued','running','pending','provisioning'].includes(j.status))" in js
    assert 'İşlem sürüyor; liste birkaç saniyede bir yenilenir.' in js
    # Re-opens the panel after the 5 s job poll re-render.
    assert "if(dbOpen&&document.getElementById('databases-'+dbOpen))databaseEditor(dbOpen)" in js


def test_quota_is_three_per_site_and_create_is_disabled_at_the_limit(js):
    assert 'const DB_LIMIT=3' in js
    assert "const dbActive=['provisioning','ready','deleting','rotating']" in js
    assert '>${used}/${limit}</span>' in js
    assert 'Veritabanı sınırına ulaşıldı ({kullanilan}/{sinir})' in js
    assert 'type="button" disabled>${esc(t(\'Veritabanı oluştur\'))}</button>' in js


def test_every_runtime_gets_the_database_panel(js):
    # M1: no disabled container panel and no dead PHP-only copy.
    assert "<button data-databases=\"${esc(s.id)}\" class=\"quiet\"" in js
    assert 'data-databases="${esc(s.id)}" class="quiet" aria-disabled' not in js
    assert 'konteyner çalışma zamanlarına henüz MariaDB erişimi verilmiyor' not in js
    assert 'PHP sitesi' not in js
    # No site type runs in a container: every application uses 127.0.0.1.
    assert '<code>127.0.0.1:3306</code>' in js
    assert 'mariadb:3306' not in js and 'Kimlik dosyası hazır' not in js


def test_409_and_422_details_are_surfaced_in_turkish(js):
    assert "if(/\\/databases(\\/|$)/.test(path))" in js
    assert 'dbMessage(data.detail,r.status)' in js
    for needle in ('Database limit reached', 'Confirmation must match', 'already in use',
                   'Site must be ready'):
        assert needle in js, needle
    assert "const dbFallback=uiLazyT({404:N_('Veritabanı bulunamadı veya erişiminiz yok.'" in js


def test_no_inline_handlers_or_external_assets_were_added(js):
    assert 'javascript:' not in js
    assert re.search(r'<[a-zA-Z][^>]*\son[a-z]+\s*=', js) is None
    assert '<script' not in js and '<link' not in js and '<img' not in js
    # style-src 'self' in browser.py forbids inline styles, so no style attributes.
    assert 'style=' not in js


def test_app_js_parses_with_node():
    node = shutil.which('node')
    if not node:
        pytest.skip('node is not installed; the source-text assertions above still cover the contract')
    result = subprocess.run([node, '--check', str(APP)], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
