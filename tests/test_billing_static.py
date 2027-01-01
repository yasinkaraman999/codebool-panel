"""Static guarantees for billing: migration shape, wiring, CSP-safe UI."""
import re
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
API = ROOT / 'services' / 'control-api'
STATIC = API / 'static'
MIGRATION = (API / 'migrations' / '055_billing.sql').read_text(encoding='utf-8')
JS = (STATIC / 'views' / 'billing.js').read_text(encoding='utf-8')
PY = (API / 'billing_api.py').read_text(encoding='utf-8')
DEPLOY = (ROOT / 'ops' / 'deploy-control-api.sh').read_text(encoding='utf-8')


def test_migration_is_last_and_records_its_version():
    names = sorted(p.name for p in (API / 'migrations').glob('[0-9]*.sql'))
    assert '055_billing.sql' in names
    assert 'INSERT INTO schema_migrations(version) VALUES (55)' in MIGRATION
    assert 'ON CONFLICT (version) DO NOTHING' in MIGRATION


def test_migration_keeps_existing_subscriptions_unbilled():
    assert 'billing_enabled boolean NOT NULL DEFAULT false' in MIGRATION
    assert "suspend_source IN ('manual','traffic','billing')" in MIGRATION
    for table in ('billing_currencies', 'billing_tax_rates', 'billing_plan_prices',
                  'billing_settings', 'billing_invoice_counters', 'invoices',
                  'invoice_lines', 'payments'):
        assert 'CREATE TABLE IF NOT EXISTS ' + table in MIGRATION, table
        assert table in MIGRATION.split('GRANT SELECT, INSERT, UPDATE, DELETE ON', 1)[1], table
    assert 'numeric(14,2)' in MIGRATION
    assert "ON invoices(subscription_id, period_start) WHERE kind = 'renewal'" in MIGRATION
    assert "invoice_prefix      text NOT NULL DEFAULT 'CB'" in MIGRATION


def test_suspend_paths_record_their_source():
    sub = (API / 'subscription_api.py').read_text(encoding='utf-8')
    assert "suspend_rows(db, row['id'], 'manual')" in sub
    assert "suspend_rows(db, row['id'], 'traffic', 'Aylık trafik kotası aşıldı')" in sub
    assert "suspend_rows(db, row['subscription_id'], 'billing'" in PY
    # Auto-resume is limited to billing suspensions.
    assert "AND s.suspend_source='billing'" in PY


def test_wiring_app_browser_index_deploy():
    app = (API / 'app.py').read_text(encoding='utf-8')
    assert 'install_billing(app, connect, authenticate, superadmin)' in app
    browser = (API / 'browser.py').read_text(encoding='utf-8')
    assert "'billing.js'" in browser and "'invoice.css'" in browser
    index = (STATIC / 'index.html').read_text(encoding='utf-8')
    assert '/ui/views/billing.js' in index
    for path in ('services/control-api/billing_api.py', 'services/control-api/billing_core.py',
                 'services/control-api/static/views/billing.js', 'services/control-api/static/invoice.css'):
        assert path in DEPLOY, path
    conftest = (API / 'tests' / 'conftest.py').read_text(encoding='utf-8')
    assert "os.environ.setdefault('CONTROL_BILLING_CHECK', 'off')" in conftest
    assert "os.environ.get('CONTROL_BILLING_CHECK', 'thread') == 'thread'" in PY


def test_billing_view_is_csp_safe():
    assert "register('billing'" in JS and 'window.KatmanBilling' in JS
    for banned in ('style="', 'sessionStorage', 'innerHTML +=', '<img', 'onclick="',
                   'eval(', 'new Function', 'window.prompt'):
        assert banned not in JS, banned
    # Interpolated values go through esc(); there are no template literals.
    assert '${' not in JS


def test_print_page_has_no_script_or_inline_style():
    template = PY.split('def render_invoice_html', 1)[1]
    assert '<script' not in template and 'style=' not in template
    assert 'href="/ui/invoice.css"' in template
    css = (STATIC / 'invoice.css').read_text(encoding='utf-8')
    assert '@media print' in css and 'http' not in css and '@import' not in css


def test_app_shell_mounts_billing_hooks():
    app_js = (STATIC / 'app.js').read_text(encoding='utf-8')
    assert "['billing',N_('Ödemeler')]" in app_js
    assert 'window.KatmanBilling.mountSubscription(billHost,subDetail,me)' in app_js
    assert 'window.KatmanBilling.mountBanner(billBanner)' in app_js
    assert "'/billing/plan-prices/'+encodeURIComponent(saved.key),'PUT'" in app_js


def test_billing_js_parses():
    node = shutil.which('node')
    if not node:
        return
    result = subprocess.run([node, '--check', str(STATIC / 'views' / 'billing.js')],
                            capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr
    assert re.search(r"api\('/billing/invoices/' \+ encodeURIComponent\(inv\.id\) \+ '/payments', 'POST'", JS)
