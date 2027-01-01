"""ops/cloudpanel-site-type: the vhost keeps what belongs to the site, a failed
change goes back, and the site's files are never touched."""
import importlib.machinery
import importlib.util
import json
import re
import sqlite3
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace('-', '_') + '_test', str(ROOT / 'ops' / name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    sys.dont_write_bytecode = True
    loader.exec_module(module)
    return module


h = load('cloudpanel-site-type')
SITE_ID = '11f326c0-689b-4654-af9c-cbb19ca12f58'
USER = 'ks11f326c0689b4654af'
HOME = '/home/%s/htdocs/app.test' % USER
HEAD = '''  listen 80;
  listen 443 ssl;
  listen [::]:443 ssl;
  %s
  ssl_certificate /etc/nginx/ssl-certificates/app.test.crt;
  server_name app.test takma.test;
  %s

  access_log /home/x/logs/nginx/access.log main;

  # BEGIN KATMAN ACME HTTP (managed; do not edit)
  set $katman_https_redirect 1;
  # END KATMAN ACME HTTP

'''
WAF = '# BEGIN CLOUDPANEL WAF (managed; do not edit)\n    modsecurity off;\n# END CLOUDPANEL WAF\n'
REDIRECT = 'server {\n  listen 443 ssl;\n  server_name www.app.test;\n  return 301 https://app.test$request_uri;\n}\n\n'
GUARD = '  # katman-php-guard begin (managed by cloudpanel-php-hardening)\n  disable_symlinks if_not_owner from=$document_root;\n  # katman-php-guard end\n'


def vhost(kind, root=HOME, hsts='# katman hsts'):
    """What a site of this type has on the server, with every managed block."""
    site = {'user': USER, 'domain': 'app.test'}
    if kind == 'template':
        return 'server {\n' + HEAD % (hsts, '{{root}}') + h.TAILS['php'] + '}\n\n' + h.BACKEND.replace('{{names}}', 'server_name app.test takma.test;')
    base = 'server {\n' + HEAD % (hsts, 'root %s;' % root) + h.TAILS['node'].replace('{{reverse_proxy_url}}', 'http://127.0.0.1:3000') + WAF + '}\n'
    text = REDIRECT + base
    if kind == 'php':
        text = h.live_vhost(text, site, 'php', 18005)
        text = text.replace('root %s;\n' % HOME, 'root %s;\n' % root + GUARD)
    return text


SITE = {'user': USER, 'domain': 'app.test'}


def names_of(text):
    return re.findall(r'server_name ([^;]+);', text)


def test_php_becomes_a_proxy_to_the_application():
    text = h.live_vhost(vhost('php', root='/opt/cloudpanel-releases/%s/%s' % (SITE_ID, SITE_ID)), SITE, 'node', 3004)
    assert 'proxy_pass http://127.0.0.1:3004;' in text and 'try_files "" @reverse_proxy;' in text
    assert '@katman_app_down' in text                       # a stopped application has a page
    for gone in ('fastcgi', '8080', 'katman-php-guard', '/opt/cloudpanel-releases', '{{', 'location ~*'):
        assert gone not in text, gone
    assert text.count('root %s;' % HOME) == 1


def test_node_becomes_a_php_site():
    text = h.live_vhost(vhost('node'), SITE, 'php', 18009)
    assert 'fastcgi_pass 127.0.0.1:18009;' in text and 'listen 127.0.0.1:8080;' in text
    for gone in ('@reverse_proxy', '3000', 'katman_app_down', '{{', 'PHP_VALUE'):
        assert gone not in text, gone
    assert text.count('root %s;' % HOME) == 2
    assert names_of(text) == ['www.app.test', 'app.test takma.test', 'app.test takma.test']


@pytest.mark.parametrize('start,kind', [('php', 'node'), ('node', 'php')])
def test_what_belongs_to_the_site_stays(start, kind):
    text = h.live_vhost(vhost(start), SITE, kind, 3000)
    for kept in ('# katman hsts', 'ssl_certificate /etc/nginx/ssl-certificates/app.test.crt;', '# BEGIN KATMAN ACME HTTP',
                 'server_name app.test takma.test;', 'return 301 https://app.test$request_uri;', 'access_log /home/x', 'modsecurity off;'):
        assert kept in text, kept
    assert text.count('{') == text.count('}')


def test_there_and_back_is_the_same_file():
    first = h.live_vhost(vhost('node'), SITE, 'php', 18005)
    again = h.live_vhost(h.live_vhost(first, SITE, 'node', 3000), SITE, 'php', 18005)
    assert [line for line in again.splitlines() if line.strip()] == [line for line in first.splitlines() if line.strip()]


def test_the_template_keeps_its_placeholders():
    node = h.template(vhost('template'), 'app.test', 'node')
    assert '{{reverse_proxy_url}}' in node and '{{root}}' in node and '{{settings}}' in node and '8080' not in node
    php = h.template(node, 'app.test', 'php')
    assert '{{php_fpm_port}}' in php and '{{varnish_proxy_pass}}' in php and php.count('{{root}}') == 2


@pytest.mark.parametrize('broken', [
    vhost('node').replace('location @reverse_proxy {', 'location @baska {'),
    vhost('node').replace('server_name app.test takma.test;', 'server_name baska.test;')])
def test_an_edited_vhost_is_refused(broken):
    with pytest.raises(h.TaskError):
        h.live_vhost(broken, SITE, 'php', 18005)


# -- CloudPanel's record ------------------------------------------------------

@pytest.fixture
def panel(tmp_path, monkeypatch):
    path = tmp_path / 'db.sq3'
    with sqlite3.connect(path) as db:
        db.executescript('''
          CREATE TABLE site (id INTEGER PRIMARY KEY, type TEXT, application TEXT, domain_name TEXT, user TEXT, reverse_proxy_url TEXT,
            php_settings_id INTEGER, varnish_cache INTEGER, vhost_template TEXT, basic_auth_id INTEGER,
            allow_traffic_from_cloudflare_only INTEGER DEFAULT 0, page_speed_enabled INTEGER DEFAULT 0);
          CREATE TABLE php_settings (id INTEGER PRIMARY KEY AUTOINCREMENT, site_id INTEGER UNIQUE, created_at TEXT, updated_at TEXT,
            php_version TEXT, pool_port INTEGER, memory_limit TEXT);''')
        db.execute("INSERT INTO site(id,type,application,domain_name,user,php_settings_id,varnish_cache,vhost_template)"
                   " VALUES(7,'php','Generic','app.test',?,3,1,'sablon')", (USER,))
        db.execute("INSERT INTO php_settings(id,site_id,php_version,pool_port) VALUES(3,7,'8.3',18005)")
    monkeypatch.setattr(h.node, 'CPDB', str(path))
    return path


def test_the_record_changes_and_comes_back(panel):
    old = h.cloudpanel(SITE)
    h.put_cloudpanel(7, {'type': 'reverse-proxy', 'application': 'ReverseProxy', 'reverse_proxy_url': 'http://127.0.0.1:3000',
                         'php_settings_id': None, 'varnish_cache': 0, 'vhost_template': 'x'}, None)
    now = h.cloudpanel(SITE)
    assert now['php'] is None and now['site']['type'] == 'reverse-proxy' and now['site']['php_settings_id'] is None
    h.put_cloudpanel(old['id'], old['site'], old['php'])
    assert h.cloudpanel(SITE) == old


def test_a_setting_only_cloudpanel_knows_is_not_lost(panel):
    with sqlite3.connect(panel) as db:
        db.execute('UPDATE site SET basic_auth_id=4')
    with pytest.raises(h.TaskError):
        h.cloudpanel(SITE)


def test_the_pool_port_is_free(tmp_path, monkeypatch, panel):
    monkeypatch.setattr(h, 'PHP_ETC', tmp_path)
    monkeypatch.setattr(h.node, 'listeners', lambda: [(18001, '0100007F', 0)])
    for version, name, port in (('8.3', 'default', 18000), ('8.3', 'a.test', 18002), ('8.4', 'b.test', 18003)):
        folder = tmp_path / version / 'fpm/pool.d'
        folder.mkdir(parents=True, exist_ok=True)
        (folder / (name + '.conf')).write_text('[x]\nlisten = 127.0.0.1:%d\n' % port)
    assert h.pool_port('8.3') == 18004                      # 18005 is in CloudPanel's table, 18001-18003 are taken


# -- the order of things ------------------------------------------------------

@pytest.fixture
def flow(tmp_path, monkeypatch):
    log = []
    site = {'id': 1, 'site': SITE_ID, 'domain': 'app.test', 'user': USER, 'from': 'php', 'to': 'node', 'kind': 'php',
            'state': 'ready', 'active': True, 'docker': False, 'version': '24', 'php': '8.3'}
    old = {'site': site, 'kept': {}, 'cloudpanel': {'id': 7}, 'provision': json.dumps({'manifest': {'id': SITE_ID, 'kind': 'php'}, 'stage': 'deployed'})}
    monkeypatch.setattr(h, 'STATE', tmp_path)
    (tmp_path / 'provision').mkdir()
    monkeypatch.setattr(h, 'PROVISION', tmp_path / 'provision')
    monkeypatch.setattr(h.node.os, 'fchown', lambda *a: None)
    monkeypatch.setattr(h, 'request', lambda _: site)
    monkeypatch.setattr(h, 'snapshot', lambda _: old)
    monkeypatch.setattr(h.node, 'unit_active', lambda unit: False)
    monkeypatch.setattr(h.node, 'locked', lambda work: work())
    monkeypatch.setattr(h, 'psql', lambda query: log.append(query.split()[0]) or '')
    for name in ('turn', 'enter_app', 'leave_php', 'start_app', 'enter_php', 'leave_app', 'bring_back_rules', 'common'):
        monkeypatch.setattr(h, name, lambda *a, name=name: log.append(name))
    monkeypatch.setattr(h, 'take_back', lambda state: log.append('take_back') or [])
    monkeypatch.setattr(h, 'close_request', lambda site_id, status, kept=None, message='': log.append((status, message)))
    return site, log, tmp_path


def test_php_is_left_only_when_node_is_in_place(flow):
    site, log, folder = flow
    assert h.switch(SITE_ID)['status'] == 'ok'
    assert log == ['turn', 'enter_app', 'leave_php', 'start_app', 'bring_back_rules', 'common', 'DELETE', ('done', '')]
    # A later upload compares the site's type with this file.
    assert json.loads((folder / 'provision' / (SITE_ID + '.json')).read_text())['manifest']['kind'] == 'node'
    assert not list(folder.glob('*.json'))
    site.update({'from': 'node', 'to': 'php', 'kind': 'node'})
    log.clear()
    h.switch(SITE_ID)
    assert log[:3] == ['turn', 'leave_app', 'enter_php']
    # One application after the other: nothing between them may start it again.
    site.update({'from': 'node', 'to': 'python', 'kind': 'node'})
    log.clear()
    h.switch(SITE_ID)
    assert log[:3] == ['turn', 'leave_app', 'enter_app'] and 'leave_php' not in log and 'enter_php' not in log


def test_a_failed_step_takes_the_site_back(flow, monkeypatch):
    _, log, folder = flow

    def fail(*_):
        raise h.TaskError('no_port', 'yer yok')
    monkeypatch.setattr(h, 'common', fail)
    with pytest.raises(h.TaskError) as error:
        h.switch(SITE_ID)
    assert error.value.code == 'no_port' and log[-2:] == ['take_back', ('failed', 'yer yok')]
    assert not list(folder.glob('*.json'))


@pytest.mark.parametrize('change', [{'active': False}, {'docker': True}, {'kind': 'node'}, {'state': 'provisioning'}, {'to': 'static'}])
def test_nothing_is_touched_when_it_is_not_the_moment(flow, change):
    site, log, _ = flow
    site.update(change)
    with pytest.raises(h.TaskError):
        h.switch(SITE_ID)
    assert [step for step in log if not isinstance(step, tuple)] == []


def test_files_of_the_site_are_not_touched():
    source = (ROOT / 'ops' / 'cloudpanel-site-type').read_text()
    code = source[source.index('# -- the change'):]
    assert 'starter' not in code.replace('starter page', '') and 'rmtree' not in source and 'shutil' not in source
    # The looks into the project: are the files of the application there?
    assert code.count("app['project']") == 1 and code.count('node.package(app)') == 1


@pytest.mark.parametrize('info,starts', [(None, False), ({'installed': False, 'needs': 3}, False), ({'installed': True, 'needs': 3}, True),
                                         ({'installed': False, 'needs': 0}, True)])
def test_an_application_starts_again_only_when_it_can(monkeypatch, info, starts):
    monkeypatch.setattr(h.node, 'package', lambda app: info)
    assert h.can_start({'runtime': 'node', 'kind': 'script'}) is starts
    app = {'runtime': 'python', 'kind': 'file', 'project': '/p', 'folder': '', 'value': 'app.py'}
    monkeypatch.setattr(h.node, 'as_site', lambda site, work: True)
    assert h.can_start(app) is (starts or info is None)     # a single file needs no package list
    monkeypatch.setattr(h.node, 'as_site', lambda site, work: False)
    assert h.can_start(app) is False


def test_a_dotnet_site_starts_again_only_when_the_helper_would_start_it(monkeypatch):
    app = {'runtime': 'dotnet', 'kind': 'dll'}
    monkeypatch.setattr(h.node, 'runnable', lambda site: None)
    assert h.can_start(app) is True

    def refuse(_site):
        raise h.TaskError('no_version', 'yok')
    monkeypatch.setattr(h.node, 'runnable', refuse)
    assert h.can_start(app) is False


def test_a_failed_change_leaves_php_running():
    """PHP and applications use one slice name; PHP is set up last."""
    source = (ROOT / 'ops' / 'cloudpanel-site-type').read_text()
    back = source[source.index('def take_back'):source.index('def journal')]
    assert back.index("node.locked(node.sync)") < back.index("'cloudpanel-php-hardening', 'apply'")
