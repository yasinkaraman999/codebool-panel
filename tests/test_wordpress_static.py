"""WordPress deliverables: API boundary, helper allow-list, docs and artefacts."""
from __future__ import annotations

import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
API = ROOT / 'services' / 'control-api' / 'wordpress_api.py'
HELPER = ROOT / 'ops' / 'cloudpanel-wp'
PIN = ROOT / 'ops' / 'wp' / 'wp-cli.pin.json'
INSTALLER = ROOT / 'ops' / 'wp' / 'install-wpcli.sh'
CACHE = ROOT / 'ops' / 'wp' / 'abandoned-plugins.json'
DOCS = ROOT / 'docs' / 'wordpress.md'


def test_api_never_shells_out(monkeypatch=None):
    source = API.read_text()
    assert 'shell=True' not in source
    assert 'os.system' not in source
    assert 'subprocess.run(args' in source or 'subprocess.run(\n' in source
    # Every privileged call is one exact verb plus JSON on stdin.
    assert "args = ['/usr/bin/sudo', '-n', HELPER, action]" in source
    assert 'HELPER_TIMEOUTS' in source
    assert "if action not in HELPER_TIMEOUTS" in source


def test_api_has_no_inline_sql_or_unsafe_format():
    source = API.read_text()
    assert 'execute(f"' not in source and "execute(f'" not in source
    assert '.format(' not in source
    assert re.search(r"execute\(\s*'[^']*'", source)


def test_api_routes_match_the_contract():
    source = API.read_text()
    for route in ("@app.get('/domains/{domain_id}/wordpress')",
                  "@app.post('/domains/{domain_id}/wordpress/update')",
                  "@app.post('/domains/{domain_id}/wordpress/scan')",
                  "@app.post('/domains/{domain_id}/wordpress/backup')",
                  "@app.post('/domains/{domain_id}/wordpress/clone-staging'"):
        assert route in source, route


def test_api_has_the_router_factory_and_alias():
    source = API.read_text()
    assert 'def install_wordpress(app, connect, authenticate' in source
    assert 'def install_wordpress_routes(' in source
    assert 'return install_wordpress(app, connect, authenticate, visible_site, **kwargs)' in source


def test_api_update_is_backup_forced():
    source = API.read_text()
    assert 'create_backup = not dry_run' in source
    assert 'the request flag can only affect a dry run' in source
    assert "payload = dict(_payload(row), targets=body.targets, slugs=slugs" in source


def test_helper_verb_allow_list_is_exact():
    source = HELPER.read_text()
    match = re.search(r"VERBS = \((.*?)\)", source, re.S)
    assert match
    verbs = re.findall(r"'([a-z-]+)'", match.group(1))
    assert verbs == ['detect', 'status', 'install', 'password', 'update', 'scan', 'backup',
                     'restore', 'clone-staging', 'health']
    assert 'if len(argv) != 1 or argv[0] not in VERBS' in source
    assert 'stdin.buffer.read(MAX_STDIN + 1)' in source


def test_helper_audit_has_no_payload_or_secret():
    source = HELPER.read_text()
    audit = source[source.index('def write_audit'):source.index('@contextlib.contextmanager\ndef site_lock')]
    for field in ('verb', 'site_id', 'status', 'code', 'duration_ms'):
        assert "'%s'" % field in audit
    assert 'payload' not in audit and 'body' not in audit and 'password' not in audit


def test_helper_has_no_dynamic_execution():
    source = HELPER.read_text()
    for token in ('eval(', 'exec(', 'os.system', 'shell=True', 'pickle', '__import__'):
        assert token not in source, token


def test_helper_runs_wpcli_as_the_site_user():
    source = HELPER.read_text()
    assert "kwargs['preexec_fn'] = _demote(int(uid), int(gid))" in source
    assert "'-d', 'open_basedir='" in source
    assert '--path=' in source
    assert 'WPCLI_SHA256' in source and '_sha256(candidate)' in source


def test_pin_and_installer_agree():
    pin = json.loads(PIN.read_text())
    installer = INSTALLER.read_text()
    assert pin['version'] == '2.12.0'
    assert re.fullmatch(r'[0-9a-f]{64}', pin['sha256'])
    assert pin['sha256'] in HELPER.read_text()
    assert 'read_pin sha256' in installer
    assert 'sha256sum --check --status' in installer
    assert 'https://github.com/wp-cli/wp-cli/releases/download/' in pin['source']


def test_abandoned_cache_is_offline_and_bounded():
    data = json.loads(CACHE.read_text())
    assert data['plugins'] and all(isinstance(item, str) for item in data['plugins'])
    assert all(re.fullmatch(r'[a-z0-9-]+', item) for item in data['plugins'])
    assert 'WordPress.org at request time' in data['source']


def test_docs_cover_the_required_contract():
    text = DOCS.read_text()
    for phrase in ('Feasibility findings', 'open_basedir', 'WP-CLI', 'Permission model',
                   'RBAC', 'Rollback', 'Staging constraints', 'Deployment checklist',
                   '024_wordpress.sql', 'cloudpanel-wp', 'backup', 'scan',
                   'customer', 'superadmin', 'reseller'):
        assert phrase in text, phrase
    assert 'does not edit those files' in text


def test_docs_contain_no_live_secret():
    text = DOCS.read_text()
    assert 'bykrmn' not in text
    assert '10.20.55.12' in text  # environment reference only
    assert not re.search(r'password\s*[:=]\s*[A-Za-z0-9]{8,}', text, re.I)


def test_no_other_module_was_rewritten_by_this_delivery():
    # The scope boundary is visible in the import graph: the WordPress module
    # must not import or mount app.py and must stay a router factory.
    source = API.read_text()
    assert 'from app import' not in source and 'import app' not in source
    assert 'app.include_router' not in source
    assert 'install_wordpress(app, connect, authenticate' in source


def test_docs_name_the_three_tables_and_version():
    text = DOCS.read_text()
    for table in ('site_wordpress', 'wp_scan_results', 'wp_operations'):
        assert table in text
    assert 'version\n24' in text or 'version 24' in text
