"""Static guarantees for payment notices part 2 (migration 069): migration
shape, wiring of billing_ledger.py / billing-extra.js, CSP-safe UI, hooks."""
import shutil
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
API = ROOT / 'services' / 'control-api'
STATIC = API / 'static'
MIGRATION = (API / 'migrations' / '069_billing_credit_reseller.sql').read_text(encoding='utf-8')
LEDGER = (API / 'billing_ledger.py').read_text(encoding='utf-8')
PY = (API / 'billing_api.py').read_text(encoding='utf-8')
EXTRA = (STATIC / 'views' / 'billing-extra.js').read_text(encoding='utf-8')
JS = (STATIC / 'views' / 'billing.js').read_text(encoding='utf-8')
DEPLOY = (ROOT / 'ops' / 'deploy-control-api.sh').read_text(encoding='utf-8')


def test_migration_records_version_and_keeps_old_rows_meaning():
    assert MIGRATION.rstrip().endswith(
        'INSERT INTO schema_migrations(version) VALUES (69)\n  ON CONFLICT (version) DO NOTHING;')
    assert 'credited numeric(14,2) NOT NULL DEFAULT 0' in MIGRATION
    assert 'enabled         boolean NOT NULL DEFAULT false' in MIGRATION
    assert 'long_suspension_days integer NOT NULL DEFAULT 30' in MIGRATION
    for table in ('payment_refunds', 'billing_credit_entries', 'billing_reseller_settings',
                  'billing_reseller_counters', 'billing_reseller_prices'):
        assert 'CREATE TABLE IF NOT EXISTS ' + table in MIGRATION, table
        assert table in MIGRATION.split('GRANT SELECT, INSERT, UPDATE, DELETE ON', 1)[1], table
    assert "kind IN ('overpayment','refund','applied','manual_adjust','proration_credit')" in MIGRATION
    assert 'CREATE OR REPLACE FUNCTION billing_invoice_paid(inv uuid)' in MIGRATION
    assert 'ON billing_reseller_settings(invoice_prefix) WHERE invoice_prefix IS NOT NULL' in MIGRATION


def test_paid_sum_has_one_definition():
    assert "'SELECT billing_invoice_paid(%s) AS s'" in PY
    assert "' billing_invoice_paid(i.id) AS paid_amount,'" in PY
    assert 'FROM payments p WHERE p.invoice_id=i.id),0) AS paid_amount' not in PY


def test_wiring_module_asset_and_deploy():
    assert 'ledger.install(app, connect, authenticate, superadmin, SimpleNamespace(' in PY
    assert 'app.state.billing_plan_change = plan_change_safe' in LEDGER
    sub = (API / 'subscription_api.py').read_text(encoding='utf-8')
    assert "hook = getattr(app.state, 'billing_plan_change', None)" in sub
    assert "out['proration'] = proration" in sub
    assert "'billing-extra.js'" in (API / 'browser.py').read_text(encoding='utf-8')
    index = (STATIC / 'index.html').read_text(encoding='utf-8')
    assert index.index('/ui/views/billing.js') < index.index('/ui/views/billing-extra.js')
    assert "'services/control-api/billing_ledger.py|/opt/cloudpanel-control/api/billing_ledger.py'" in DEPLOY
    assert 'services/control-api/billing_ledger.py ' in DEPLOY.split('install -m 644 services/control-api/deployment.py', 1)[1]
    assert "'services/control-api/static/views/billing-extra.js|" in DEPLOY


def test_metrics_engine_does_not_adopt_the_long_suspension_alert():
    metrics = (ROOT / 'ops' / 'cloudpanel-metrics.py').read_text(encoding='utf-8')
    excluded = metrics.split("FROM alerts WHERE status <> 'resolved' AND rule NOT IN (", 1)[1]
    assert "'billing_long_suspension'" in excluded.split(')', 1)[0]
    assert "LONG_RULE = 'billing_long_suspension'" in LEDGER
    # Never deletes: the alert path only writes alerts rows.
    body = LEDGER.split('def long_suspension_alerts', 1)[1].split('\n# ---', 1)[0]
    assert 'DELETE' not in body and 'UPDATE subscriptions' not in body


def test_reports_are_staff_only_and_csv_is_turkish_excel():
    assert "raise HTTPException(403, 'Raporlar yönetici ve bayi içindir')" in LEDGER
    assert "media_type='text/csv; charset=utf-8'" in LEDGER
    core = (API / 'billing_core.py').read_text(encoding='utf-8')
    assert "return '\\ufeff' + '\\r\\n'.join(lines) + '\\r\\n'" in core


def test_extra_view_is_csp_safe_and_parses():
    assert 'window.KatmanBillingExtra' in EXTRA
    for banned in ('style="', 'sessionStorage', 'innerHTML +=', '<img', 'onclick="',
                   'eval(', 'new Function', 'window.prompt', '${'):
        assert banned not in EXTRA, banned
        assert banned not in JS, banned
    assert "credentials: 'same-origin'" in EXTRA
    for hook in ('KatmanBillingExtra.refundsHtml(inv, canBill)', 'KatmanBillingExtra.bindRefunds(root, inv, reload)',
                 'X.mountReport(rep, me)', 'X.mountResellerSettings(rs, me.id, me, loadSeller)',
                 'X.mountResellerSwitches(sw, me)', "'&sort=' + SORT_KEYS[p.sort]",
                 "'long_suspension_days'"):
        assert hook in JS, hook
    node = shutil.which('node')
    if not node:
        return
    for name in ('billing-extra.js', 'billing.js', 'addons.js'):
        result = subprocess.run([node, '--check', str(STATIC / 'views' / name)],
                                capture_output=True, text=True, timeout=60)
        assert result.returncode == 0, result.stderr
