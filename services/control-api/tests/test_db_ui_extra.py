"""Password rotation, reconcile report and dump-retention UI contracts.

Same limitation as `test_db_ui.py`: there is no JavaScript DOM harness in this
tree, so the served source is asserted as text and only `node --check` runs the
real parser. Manual verification is recorded in `docs/new-sites.md`.
"""
import re
import shutil
import subprocess
from pathlib import Path

import pytest

APP = Path(__file__).parents[1] / 'static' / 'app.js'
DOCS = Path(__file__).parents[3] / 'docs'
# The architecture note is internal: the public copy of the repository has no such file.
DOC_FILES = tuple(name for name in ('new-sites.md', 'control-api.md',
                                    'zel_multi_tenant_hosting_ve_paas_sistem_mimarisi.md')
                  if (DOCS / name).is_file())


@pytest.fixture(scope='module')
def js():
    return APP.read_text()


def test_row_exposes_rotate_action_for_ready_databases(js):
    assert 'Şifreyi yenile' in js
    assert 'data-db-menu="${esc(d.id)}"' in js and "data-db-rot=" in js
    assert 'dbRotate={site:id,id:b.dataset.dbMenu,name:b.dataset.dbName}' in js


def test_rotate_confirmation_explains_the_old_password_stops_working(js):
    assert 'parolası yenilenecek' in js
    assert 'Yenilemeden sonra eski parola geçersiz olur' in js
    assert 'bu parolayı kullanan uygulamalar yeni parola girilene kadar bağlantı kuramaz' in js
    # Rotation is destructive for credentials, so it uses the typed-name pattern.
    assert 'db-rotate-' in js and 'Yenileme onayı zaman aşımına uğradı' in js


def test_rotate_calls_the_contract_route_with_a_request_id(js):
    assert ("api('/sites/'+encodeURIComponent(id)+'/databases/'+encodeURIComponent(current.id)+'/rotate',"
            "'POST',{request_id:crypto.randomUUID()})") in js


def test_rotated_password_is_shown_once_in_the_same_one_time_box(js):
    assert ("dbSecret={site:id,name:result.name||current.name,username,password:result.password||null,"
            "kind:'rotate'}") in js
    assert 'Eski parola artık geçerli değil.' in js
    assert js.count('id="db-secret-value"') == 1
    assert js.count('${esc(secret.password)}') == 1
    assert js.count('id="db-secret-copy"') == 1


def test_replay_without_password_shows_the_documented_notice(js):
    assert 'şifre yalnızca ilk yanıtta gösterilir' in js
    # The null-password branch must not render a value element at all.
    assert "`<p>${uiRich(t('{ad} için parola bu yanıtta dönmedi;" in js


def test_password_never_reaches_web_storage(js):
    # The shell persists nav chrome only; pin the key set so a future secret
    # write would fail this test instead of relying on a blanket ban.
    assert set(re.findall(r"localStorage\.(?:get|set)Item\('([^']+)'", js)) <= {
        'clp_nav_collapsed', 'clp_nav_groups', 'clp_theme'}
    assert 'sessionStorage' not in js
    assert 'indexedDB' not in js
    assert 'document.cookie' in js  # only the CSRF cookie is read
    # The only secret sink is the in-memory module variable.
    assert js.count('dbSecret=') >= 2


def test_delete_confirmation_documents_dump_retention(js):
    assert "const dumpPolicy=N_('30 gün / en yeni 10 dump saklanır'" in js
    assert 'Döküm saklama: {kural}; 24 saatten yeni dump silinmez.' in js
    assert 'dökümü (dump) alınır' in js


def test_reuse_of_a_deleted_name_is_documented_in_the_panel(js):
    assert 'Silinen veritabanının adı yeniden kullanılabilir.' in js
    assert 'Silinen ad sonradan yeniden kullanılabilir.' in js


def test_reconcile_view_is_superadmin_only(js):
    assert "const names=uiLazyT({overview:N_('Genel bakış'),sites:N_('Siteler'),users:N_('Kullanıcılar'),jobs:N_('İş geçmişi'),reconcile:N_('Tutarlılık raporu')}" in js
    # Reconcile lost its sidebar entry with the Plesk tree; the route survives
    # only as an admin-gated legacy hash.
    assert "{key:'jobs',label:'İşlem Listesi',badge:'jobs_open'}" in js
    assert "const UI_EXTRA_ROUTES=[" in js and "'reconcile'" in js
    assert "tab==='reconcile'&&admin" in js
    assert "if(tab==='reconcile'&&admin)html+=reconcilePanel();" in js
    assert "if(tab==='reconcile'&&admin)bindReconcile();" in js
    assert "if(me.role!=='superadmin')return;" in js


def test_reconcile_view_is_read_only_and_explains_no_repair(js):
    assert 'Tutarlılık raporu' in js
    assert '<span class="pill">${esc(t(\'salt okunur\'))}</span>' in js
    assert 'Bu görünüm hiçbir kaydı onarmaz, silmez veya yeniden oluşturmaz; yalnızca farkları listeler.' in js
    assert 'Onarım için yerel yönetici incelemesi gerekir.' in js


def test_reconcile_view_covers_every_category_counts_items_and_paging(js):
    for category, label in (('missing_db', 'Eksik veritabanı'),
                            ('missing_user', 'Eksik kullanıcı'),
                            ('extra_db', 'Kayıtsız veritabanı'),
                            ('orphan_row', 'Sahipsiz satır'),
                            ('status_mismatch', 'Durum uyuşmazlığı')):
        assert "missing_db:N_('Eksik veritabanı'" in js
        assert "%s:N_('%s')" % (category, label) in js
    assert "api('/admin/reconcile?limit='+RECON_LIMIT+'&offset='+offset)" in js
    assert 'const RECON_LIMIT=50' in js
    assert 'id="recon-prev"' in js and 'id="recon-next"' in js
    assert "siteInfo.truncated===true" in js
    assert "<th>${esc(t('Kategori'))}</th><th>${esc(t('Site'))}</th><th>${esc(t('Veritabanı'))}</th><th>${esc(t('Kayıt durumu'))}</th><th>${esc(t('Ayrıntı'))}</th>" in js
    # The optional helper/inventory error counter is surfaced, not hidden.
    assert 'report.errors??report.inventory_error??0' in js
    assert 'Envanter hatası' in js
    # Helper/inventory failures surface as an item with a Turkish label.
    assert "reconExtra=uiLazyT({inventory_error:N_('Envanter okunamadı')}" in js
    assert 'reconCategories[it.category]||reconExtra[it.category]' in js


def test_no_inline_handlers_or_external_assets_were_added(js):
    assert 'javascript:' not in js
    assert re.search(r'<[a-zA-Z][^>]*\son[a-z]+\s*=', js) is None
    assert '<script' not in js and '<link' not in js and '<img' not in js
    assert 'style=' not in js


def test_app_js_parses_with_node():
    node = shutil.which('node')
    if not node:
        pytest.skip('node is not installed; the source-text assertions above still cover the contract')
    result = subprocess.run([node, '--check', str(APP)], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


def _tables(text):
    """Yield column lists for each contiguous Markdown table block."""
    block = []
    for line in text.splitlines():
        stripped = line.strip()
        if stripped.startswith('|') and stripped.endswith('|'):
            cells = [cell.strip() for cell in re.split(r'(?<!\\)\|', stripped)[1:-1]]
            block.append(cells)
        else:
            if block:
                yield block
                block = []
    if block:
        yield block


def test_docs_tables_have_consistent_column_counts():
    for name in DOC_FILES:
        text = (DOCS / name).read_text()
        for block in _tables(text):
            widths = {len(row) for row in block}
            assert len(widths) == 1, (name, widths, block[:3])


def test_docs_document_the_four_risk_closures():
    sites = (DOCS / 'new-sites.md').read_text()
    api = (DOCS / 'control-api.md').read_text()
    # Rotation
    assert '/rotate' in sites and '/rotate' in api
    for name in DOC_FILES[2:]:
        assert 'rotate' in (DOCS / name).read_text()
    # Name reuse
    assert 'reused' in sites or 'reuse' in sites
    assert '008_site_databases_reuse.sql' in sites
    # Dump retention + audit log
    assert '30 days' in sites and 'newest 10' in sites
    assert '/var/log/cloudpanel-db-helper.log' in sites
    assert 'logrotate' in sites
    # Reconcile endpoint
    assert '/admin/reconcile' in api and '/admin/reconcile' in sites
    assert 'superadmin' in api
    assert 'pagination' in api or 'offset' in api
