"""Pinned behaviour of PHP releases, resource profiles and the local network health step.

Change these literals only with an intended behaviour change. Nothing here
touches a server.
"""
import ast
from pathlib import Path
import types
import pytest

import deployment
import local_network_helper
import provisioning
import site_helper

SITE_ID = '11111111-1111-4111-8111-111111111111'
RELEASE_ID = '33333333-3333-4333-8333-333333333333'
DOMAIN = 'app.test'
USER = 'ks111111111111411181'

PHP_VHOST_BEFORE = (
    'server {\n'
    '    listen 443 ssl;\n'
    '    server_name app.test www.app.test;\n'
    '    root /home/ks111111111111411181/htdocs/app.test;\n'
    '\n'
    '    index index.php;\n'
    '    location ~ \\.php$ {\n'
    '        include fastcgi_params;\n'
    '        fastcgi_pass unix:/run/php/php8.3-fpm-app.test.sock;\n'
    '    }\n'
    '}\n'
)

PHP_VHOST_AFTER = (
    'server {\n'
    '    listen 443 ssl;\n'
    '    server_name app.test www.app.test;\n'
    '    root /opt/cloudpanel-releases/11111111-1111-4111-8111-111111111111/33333333-3333-4333-8333-333333333333;\n'
    '  location ~ /\\.(?!well-known(?:/|$)) { deny all; }\n'
    '\n'
    '    index index.php;\n'
    '    location ~ \\.php$ {\n'
    '        include fastcgi_params;\n'
    '        fastcgi_pass unix:/run/php/php8.3-fpm-app.test.sock;\n'
    '    }\n'
    '}\n'
)


@pytest.fixture
def release_helper(monkeypatch):
    """Load release_helper with its installed-path module loader replaced.

    Same established pattern as tests/test_release_helper.py: only the module-level
    `for module in [...]` trusted import is dropped; the reviewed source modules
    are injected, no production behaviour is bypassed.
    """
    path = Path(__file__).parents[1] / 'release_helper.py'
    tree = ast.parse(path.read_text())
    tree.body = [n for n in tree.body if not isinstance(n, ast.For)]
    module = types.ModuleType('release_baseline')
    module.__dict__.update(site_helper=site_helper, deployment=deployment)
    exec(compile(tree, str(path), 'exec'), module.__dict__)
    return module


# --- 1. admission profiles -------------------------------------------------

def test_profiles_php_and_node_unchanged():
    frozen = {
        'php': {'micro': (128, 250), 'small': (256, 500)},
        'node': {'micro': (128, 250), 'small': (256, 500)},
    }
    live = provisioning.PROFILES
    assert live['php'] == frozen['php']
    assert live['node'] == frozen['node']
    assert {key: live[key] for key in frozen} == frozen


def test_profiles_dotnet_admitted_unchanged():
    assert provisioning.PROFILES['dotnet'] == {'micro': (128, 250), 'small': (256, 500)}


def test_php_vhost_rewrite_unchanged(release_helper, monkeypatch):
    monkeypatch.setattr(release_helper.s, 'trusted', lambda path: path)
    monkeypatch.setattr(Path, 'read_text', lambda self, *a, **k: PHP_VHOST_BEFORE)
    m = {'site': {'id': SITE_ID, 'domain': DOMAIN, 'kind': 'php'}}
    directory = Path('/opt/cloudpanel-releases') / SITE_ID / RELEASE_ID
    original, updated = release_helper.php_text(m, directory, USER)
    assert original == PHP_VHOST_BEFORE
    assert updated == PHP_VHOST_AFTER


def test_post_configure_health_reports_explicit_readiness(monkeypatch):
    answer = {'code': '200'}
    health = local_network_helper.post_configure_health
    monkeypatch.setattr(local_network_helper, 'health_probe', lambda *a: answer['code'])
    assert health({'domain': DOMAIN, 'kind': 'node'}, '/') == 'healthy'
    answer['code'] = '503'
    # Its owner stopped it: nginx answers, which is all this step sets up.
    assert health({'domain': DOMAIN, 'kind': 'dotnet'}, '/') == 'healthy'
    with pytest.raises(RuntimeError, match='Application health is not HTTP 200'):
        health({'domain': DOMAIN, 'kind': 'php'}, '/index.php')
    answer['code'] = '502'
    with pytest.raises(RuntimeError, match='Application health is not HTTP 200'):
        health({'domain': DOMAIN, 'kind': 'node'}, '/')
