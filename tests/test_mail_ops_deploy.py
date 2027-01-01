"""Deploy contract for mail operations (mailbox restore, queue, delivery log, RBL).

Pins the view wiring (index.html <-> browser allow-list <-> deploy manifest),
the module copy lines, the RBL systemd service/timer and migration 071 so a
later refactor cannot silently ship a 404 tab or a half-installed module.
These are literal checks on reviewed artefacts; no DB, no network.
"""
from __future__ import annotations

import ast
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
API = ROOT / 'services' / 'control-api'
STATIC = API / 'static'
DEPLOY = (ROOT / 'ops' / 'deploy-control-api.sh').read_text(encoding='utf-8')
BROWSER = (API / 'browser.py').read_text(encoding='utf-8')
INDEX = (STATIC / 'index.html').read_text(encoding='utf-8')
APP = (API / 'app.py').read_text(encoding='utf-8')
MIGRATION_071 = (API / 'migrations' / '071_mail_ops.sql').read_text(encoding='utf-8')
MIGRATION_070 = (API / 'migrations' / '070_mail_catchall.sql').read_text(encoding='utf-8')
RBL_SERVICE = (ROOT / 'ops' / 'systemd' / 'cloudpanel-mail-rbl.service').read_text(encoding='utf-8')
RBL_TIMER = (ROOT / 'ops' / 'systemd' / 'cloudpanel-mail-rbl.timer').read_text(encoding='utf-8')

INDEX_VIEWS = re.findall(r'<script[^>]+src="/ui/views/([^"]+\.js)"', INDEX)


def _view_allow_list():
    """Read the literal tuple in browser.py view_asset() without importing it."""
    tree = ast.parse(BROWSER)
    for node in ast.walk(tree):
        if not isinstance(node, ast.FunctionDef) or node.name != 'view_asset':
            continue
        for child in ast.walk(node):
            if (isinstance(child, ast.Compare) and len(child.ops) == 1
                    and isinstance(child.ops[0], ast.NotIn)
                    and isinstance(child.left, ast.Name) and child.left.id == 'name'):
                literal = child.comparators[0]
                assert isinstance(literal, (ast.Tuple, ast.List, ast.Set))
                return {elt.value for elt in literal.elts if isinstance(elt, ast.Constant)}
    raise AssertionError('view_asset allow-list not found in browser.py')


def test_every_index_view_is_in_the_browser_asset_allow_list():
    assert INDEX_VIEWS, 'no /ui/views/*.js scripts found in index.html'
    allowed = _view_allow_list()
    missing = sorted(set(INDEX_VIEWS) - allowed)
    assert missing == [], f'views loaded but not served (404): {missing}'


def test_mail_ops_view_is_loaded_and_in_the_deploy_manifest():
    target = STATIC / 'views' / 'mail-ops.js'
    assert target.is_file()
    assert '/ui/views/mail-ops.js' in INDEX
    assert ('services/control-api/static/views/mail-ops.js|'
            '/opt/cloudpanel-control/api/static/views/mail-ops.js') in DEPLOY


def test_deploy_installs_mail_ops_modules_and_rbl_units():
    copy_block = DEPLOY.split('install -m 644 services/control-api/deployment.py', 1)[1]
    for module in ('mail_ops_api.py', 'mail_rbl.py'):
        assert (f"'services/control-api/{module}|/opt/cloudpanel-control/api/{module}'"
                in DEPLOY), module
        # installed_files alone is a verification list; the explicit copy line
        # must also carry the module or the deploy fails after stopping the API.
        assert f'services/control-api/{module} ' in copy_block, module
    for unit in ('cloudpanel-mail-rbl.service', 'cloudpanel-mail-rbl.timer'):
        assert (f"'ops/systemd/{unit}|/etc/systemd/system/{unit}'" in DEPLOY), unit
        assert (f'install -o root -g root -m 644 ops/systemd/{unit} '
                f'/etc/systemd/system/{unit}') in DEPLOY, unit
    assert 'systemctl enable --now cloudpanel-mail-rbl.timer' in DEPLOY


def test_mail_ops_api_is_wired_into_app():
    assert 'from mail_ops_api import install_mail_ops' in APP
    assert 'install_mail_ops(app, connect, authenticate, superadmin' in APP


def test_rbl_service_is_hardened_and_oneshot():
    assert 'Type=oneshot' in RBL_SERVICE
    assert 'User=controlapi' in RBL_SERVICE
    assert 'Group=controlapi' in RBL_SERVICE
    exec_line = [line for line in RBL_SERVICE.splitlines() if line.startswith('ExecStart=')]
    assert len(exec_line) == 1
    assert exec_line[0].endswith('mail_rbl.py --once')
    assert 'IPAddressAllow=localhost' in RBL_SERVICE
    assert 'IPAddressDeny=any' in RBL_SERVICE


def test_rbl_timer_runs_daily_and_persists():
    assert 'OnCalendar=daily' in RBL_TIMER
    assert 'Persistent=true' in RBL_TIMER
    assert 'Unit=cloudpanel-mail-rbl.service' in RBL_TIMER
    assert 'WantedBy=timers.target' in RBL_TIMER


def test_migration_071_records_version_and_grants_guarded():
    assert ('INSERT INTO schema_migrations(version) VALUES (71) '
            'ON CONFLICT (version) DO NOTHING;') in MIGRATION_071
    assert 'CREATE TABLE IF NOT EXISTS mail_rbl_checks' in MIGRATION_071
    assert ('CREATE INDEX IF NOT EXISTS jobs_restore_mailbox_created\n'
            '  ON jobs(created_at DESC)\n'
            "  WHERE operation = 'restore-mailbox';") in MIGRATION_071
    # Every GRANT lives inside the role-existence guard: no unconditional grant.
    assert "IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'controlapi')" in MIGRATION_071
    before, rest = MIGRATION_071.split('DO $$', 1)
    body, after = rest.split('END $$;', 1)
    assert 'GRANT' not in before and 'GRANT' not in after
    assert 'GRANT SELECT, INSERT, UPDATE, DELETE ON mail_rbl_checks TO controlapi;' in body
    assert 'GRANT USAGE, SELECT ON SEQUENCE mail_rbl_checks_id_seq TO controlapi;' in body


def test_migration_070_stays_catchall_only():
    assert 'mail_rbl_checks' not in MIGRATION_070
    assert 'INSERT INTO schema_migrations(version) VALUES (70)' in MIGRATION_070
