"""Static contract for the standalone Git deployment tab and migration."""
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
VIEW = ROOT / 'services' / 'control-api' / 'static' / 'views' / 'git.js'
MIGRATION = ROOT / 'services' / 'control-api' / 'migrations' / '026_git_deploy.sql'
SUDOERS = ROOT / 'services' / 'control-api' / 'sudoers'
DOC = ROOT / 'docs' / 'git-deploy.md'


@pytest.fixture(scope='module')
def js():
    return VIEW.read_text()


@pytest.fixture(scope='module')
def sql():
    return MIGRATION.read_text()


def test_view_exists_and_parses(js):
    assert VIEW.is_file() and len(js) > 8000
    node = shutil.which('node')
    if not node:
        pytest.skip('node is not installed; parser check skipped')
    result = subprocess.run([node, '--check', str(VIEW)], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


def test_registers_as_domain_tab_with_standalone_fallback(js):
    assert "window.KatmanDomainTabs.register('git'" in js
    assert "label: 'Git'" in js
    assert 'window.KatmanViews.git = view' in js
    assert "key: 'git'" in js


def test_uses_only_documented_routes(js):
    for suffix in ('/connect', '/deploy', '/deployments', '/webhook/rotate',
                   '/token', '/disconnect'):
        assert "'" + suffix + "'" in js, suffix
    assert "apiPath('/deployments/' + encodeURIComponent(id))" in js
    assert "'/domains/' + encodeURIComponent(id)" in js


def test_never_writes_server_data_through_an_html_sink(js):
    for token in ('innerHTML', 'outerHTML', 'insertAdjacentHTML', 'document.write',
                  'eval(', 'new Function'):
        assert token not in js, token


def test_all_server_strings_use_text_nodes(js):
    assert 'textContent' in js
    assert 'createTextNode' in js
    assert 'replaceChildren' in js


def test_turkish_operator_labels_are_present(js):
    for label in ('Git dağıtımı', 'Depo bağla', 'Şimdi dağıt', 'Webhook',
                  'Dağıtım geçmişi', 'Erişim jetonu', 'Deploy anahtarı',
                  'Bağlantıyı kaldır'):
        assert label in js, label


def test_secrets_are_shown_once_and_never_persisted_client_side(js):
    assert 'Bir kez gösterilen değerler' in js
    assert 'localStorage.setItem' not in js
    assert 'state.revealed = null' in js


def test_build_command_is_a_line_per_argument(js):
    assert "state.build.split(/\\r?\\n/)" in js
    assert 'Her satır bir argümandır' in js


def test_status_badges_cover_all_deployment_states(js):
    for status in ('queued', 'running', 'ready', 'failed'):
        assert status + ':' in js, status


# ------------------------------------------------------------------- migration


def test_migration_declares_tables_and_version(sql):
    for table in ('git_connections', 'git_deployments', 'git_webhook_deliveries'):
        assert 'CREATE TABLE IF NOT EXISTS ' + table in sql
    assert 'INSERT INTO schema_migrations(version) VALUES (26)' in sql


def test_migration_has_no_plaintext_secret_column(sql):
    connection = sql.split('CREATE TABLE IF NOT EXISTS git_connections', 1)[1] \
        .split('CREATE TABLE IF NOT EXISTS git_deployments', 1)[0]
    assert 'token_ref' in connection and 'webhook_secret_ref' in connection
    assert not re.search(r'^\s*token\s+text', connection, re.MULTILINE)
    assert not re.search(r'^\s*webhook_secret\s+text', connection, re.MULTILINE)


def test_migration_deduplicates_webhook_deliveries(sql):
    assert 'PRIMARY KEY (connection_id, delivery_id)' in sql
    assert 'webhook_token     text NOT NULL UNIQUE' in sql


def test_sudoers_grants_only_the_fetch_verb():
    text = SUDOERS.read_text()
    assert '/usr/local/sbin/cloudpanel-git ^fetch [0-9a-f-]{36}$' in text
    assert 'cloudpanel-git ^build' not in text
    assert 'cloudpanel-git fetch' not in text.replace('cloudpanel-git ^fetch', '')


def test_docs_cover_flow_security_rollback_and_limits():
    text = DOC.read_text()
    for heading in ('GitHub', 'GitLab', 'Webhook güvenliği', 'Geri alma',
                    'Sınırlar', 'RBAC ve plan'):
        assert heading in text, heading
    assert 'git_deploy' in text


def test_shell_and_router_wiring():
    index = (ROOT / 'services' / 'control-api' / 'static' / 'index.html').read_text()
    browser = (ROOT / 'services' / 'control-api' / 'browser.py').read_text()
    app_py = (ROOT / 'services' / 'control-api' / 'app.py').read_text()
    assert '/ui/views/git.js' in index
    assert "'git.js'" in browser
    assert 'from git_deploy_api import install_git_deploy' in app_py
    assert 'install_git_deploy(app, connect, authenticate, visible_site, executor=executor)' in app_py
    assert "webhook_path = request.url.path.startswith('/webhooks/git/')" in browser
    assert 'not webhook_path' in browser
