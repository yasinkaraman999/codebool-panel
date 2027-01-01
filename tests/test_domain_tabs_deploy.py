"""Deploy contract for the four domain-tab modules.

Pins the manifest entries, sudoers verbs and browser asset allow-list so a
later refactor cannot silently stop installing a router, its helper or its
view. These are literal checks on reviewed artefacts, not behaviour tests.
"""
from pathlib import Path

ROOT = Path(__file__).parents[1]
API = ROOT / 'services' / 'control-api'
DEPLOY = (ROOT / 'ops' / 'deploy-control-api.sh').read_text()
SUDOERS = (API / 'sudoers').read_text()
APP = (API / 'app.py').read_text()
BROWSER = (API / 'browser.py').read_text()
INDEX = (API / 'static' / 'index.html').read_text()

MODULES = ('dns_api.py', 'ssl_api.py', 'mail_domain_api.py', 'files_api.py')
VIEWS = ('dns.js', 'ssl.js', 'mail.js', 'files.js')


def test_routers_are_wired():
    for module in MODULES:
        assert f'from {module[:-3]} import ' in APP, module
    for installer in ('install_dns(', 'install_domain_ssl(', 'install_mail_domains(', 'install_files('):
        assert installer in APP, installer


def test_manifest_installs_modules_views_and_helpers():
    for module in MODULES:
        assert f'services/control-api/{module}|/opt/cloudpanel-control/api/{module}' in DEPLOY
    for view in VIEWS:
        assert f'services/control-api/static/views/{view}|/opt/cloudpanel-control/api/static/views/{view}' in DEPLOY
    for helper in ('cloudpanel-dns', 'cloudpanel-domain-ssl', 'cloudpanel-files-helper'):
        assert f'/usr/local/sbin/{helper}' in DEPLOY, helper
    assert 'services/control-api/dns_api.py|/usr/local/sbin/cloudpanel-dns' in DEPLOY
    assert 'ops/cloudpanel-domain-ssl|/usr/local/sbin/cloudpanel-domain-ssl' in DEPLOY
    assert 'ops/cloudpanel-files-helper|/usr/local/sbin/cloudpanel-files-helper' in DEPLOY
    assert 'install -m 644 services/control-api/static/views/*.js' in DEPLOY
    assert '/var/lib/cloudpanel-control/files-spool' in DEPLOY
    assert '/var/lib/cloudpanel-control/files-incoming' in DEPLOY
    assert 'python-multipart' in (API / 'requirements.txt').read_text()


def test_sudoers_verbs_are_exact():
    for verb in ('list', 'read', 'apply'):
        assert f'/usr/local/sbin/cloudpanel-dns ^{verb}$' in SUDOERS
    for verb in ('list', 'read', 'write', 'upload', 'mkdir', 'rename', 'delete',
                 'chmod', 'archive', 'download', 'usage'):
        assert f'/usr/local/sbin/cloudpanel-files-helper ^{verb}$' in SUDOERS
    assert '/usr/local/sbin/cloudpanel-dns ^' in SUDOERS
    assert '/usr/local/sbin/cloudpanel-files-helper ^' in SUDOERS


def test_browser_serves_only_reviewed_views():
    assert "@app.get('/ui/views/{name}'" in BROWSER
    for view in VIEWS:
        assert f"'{view}'" in BROWSER, view
    assert 'ASSETS / \'views\' / name' in BROWSER


def test_index_loads_views_after_registry():
    app_at = INDEX.index('/ui/app.js')
    for view in VIEWS:
        assert f'/ui/views/{view}' in INDEX, view
        assert INDEX.index(f'/ui/views/{view}') > app_at, view
    assert INDEX.count('defer') >= 5


def test_dns_helper_is_executable_as_a_script():
    # The router file is also installed as /usr/local/sbin/cloudpanel-dns and
    # executed directly by sudo; without a shebang the kernel runs it with sh.
    assert (API / 'dns_api.py').read_text().startswith('#!/usr/bin/python3')
