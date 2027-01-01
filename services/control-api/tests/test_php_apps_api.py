"""WordPress or Laravel into a PHP site (php_apps_api.py): with the new address
or later, what is asked of the server, what is left after a failure."""
import json
import time

import pytest

import subscription_api
import wordpress_api
from database import connect
from tests.test_subscription_api import create_domain, settle, small_sub, subs  # noqa: F401

WORDPRESS = {'app': 'wordpress', 'title': 'Mağaza', 'admin_user': 'ayse', 'admin_email': 'ayse@example.test', 'locale': 'tr_TR'}


class Server:
    """cloudpanel-tasks, the database helper and the folder of the site."""
    def __init__(self):
        self.runs, self.orders, self.databases, self.folders = {}, [], [], []
        self.passwords = []
        self.empty, self.result, self.hold = True, {'status': 'ok', 'version': '7.2'}, False

    def call(self, verb, payload):
        site = payload['site']
        if verb == 'install':
            self.orders.append(payload)
            self.runs[site] = dict({'status': 'running', 'tool': payload['app'], 'started_at': time.time(), 'output': 'indiriliyor'},
                                   **({} if self.hold else self.result))
            return {'status': 'ok'}
        return {'status': 'ok', 'run': self.runs.get(site), 'empty': self.empty}

    def database(self, action, site, name, *rest):
        self.databases.append((action, name))
        return {'status': 'ok'}


@pytest.fixture
def panel(subs, monkeypatch):  # noqa: F811
    client, headers, dsn, _ = subs
    monkeypatch.setattr(subscription_api.php_version_api, 'installed_versions', lambda: ['8.1', '8.3', '8.4'])
    server, state = Server(), client.app.state
    state.php_app_tools.call, state.php_app_tools.sleep = server.call, lambda seconds: time.sleep(.01)
    state.php_app_tools.check = lambda host: 200
    monkeypatch.setattr(state.php_app_tools, 'database', server.database)
    state.php_app_tools.wordpress = lambda verb, payload: server.passwords.append((verb, payload)) or {'status': 'ok'}
    state.serve_folder = lambda domain, folder, user: server.folders.append(folder)
    return client, headers['root'], dsn, server, headers


def ended(client, root, url, wanted='done'):
    for _ in range(600):
        found = client.get(url, headers=root).json()['install']
        if found and found['status'] in ('done', 'failed'):
            assert found['status'] == wanted, found
            settle(client, root)
            return found
        time.sleep(.02)
    raise AssertionError('installation did not end')


def site(client, root, sub, **extra):
    made = create_domain(client, root, sub['id'], 'yeni.example.test', **extra)
    assert made.status_code == 201, made.text
    return made.json(), '/domains/%s/php-app' % made.json()['id']


def test_wordpress_comes_with_the_new_address(panel):
    client, root, dsn, server, headers = panel
    sub = small_sub(client, root)
    settle(client, root)
    made, url = site(client, root, sub, runtime='php', version='8.4', app=WORDPRESS)
    assert made['app'] == 'wordpress'
    found = ended(client, root, url)
    assert found['version'] == '7.2' and found['login'] and not found['message']
    order = server.orders[0]
    data = order['data']
    assert order['app'] == 'wordpress' and data['core'] == wordpress_api.WORDPRESS_CORE and data['title'] == 'Mağaza'
    assert server.databases == [('create', data['db_name'])] and data['db_name'].startswith('wordpress-') and len(data['db_password']) >= 32
    # Showing the password sets a new one; it is nowhere in the database.
    login = client.post(url + '/login', headers=root).json()
    verb, sent = server.passwords[0]
    assert login == {'url': 'https://yeni.example.test/wp-admin/', 'user': 'ayse', 'password': sent['admin_password']}
    assert verb == 'password' and sent['admin_user'] == 'ayse' and sent['admin_password'] != data['admin_password']
    assert client.post(url + '/login', headers=headers['c1']).status_code == 403
    with connect(dsn) as db:
        row = db.execute('SELECT row_to_json(a)::text AS row FROM site_php_apps a').fetchone()['row']
        assert not any(secret in row for secret in (data['admin_password'], data['db_password'], sent['admin_password']))
        assert db.execute('SELECT detected,version FROM site_wordpress').fetchone() == {'detected': True, 'version': '7.2'}
        assert db.execute("SELECT status FROM jobs WHERE operation='install-app'").fetchone()['status'] == 'succeeded'
    assert client.get(url, headers=headers['c1']).json()['install']['login'] is False
    assert client.delete(url, headers=root).status_code == 200 and client.get(url, headers=root).json()['install'] is None


def test_laravel_with_a_new_subscription(panel):
    client, root, _, server, _ = panel
    made = small_sub(client, root, app={'app': 'laravel'})
    ended(client, root, '/domains/%s/php-app' % made['primary_domain_id'])
    data = server.orders[0]['data']
    assert data['url'] == 'https://small.example.test' and data['database']['name'].startswith('laravel-')
    assert server.folders == ['/public']


def test_a_failure_leaves_an_empty_site_and_can_be_tried_again(panel):
    client, root, _, server, headers = panel
    sub = small_sub(client, root)
    settle(client, root)
    server.result = {'status': 'failed', 'message': 'Laravel kurulamadı: “Laravel indiriliyor” adımı tamamlanmadı'}
    _, url = site(client, root, sub, app={'app': 'laravel'})
    found = ended(client, root, url, 'failed')
    assert 'indiriliyor' in found['message'] and found['output'] == 'indiriliyor'
    name = server.databases[0][1]
    assert server.databases == [('create', name), ('delete', name)] and server.folders == []
    assert client.get(url, headers=root).json()['empty'] is True
    server.empty = False                                    # somebody has put files there
    refused = client.post(url, headers=root, json={'app': 'laravel'})
    assert refused.status_code == 409 and 'dosya var' in refused.json()['detail']
    server.empty, server.result = True, {'status': 'ok', 'version': '13.1.0'}
    assert client.post(url, headers=headers['c1'], json={'app': 'laravel'}).status_code == 403
    assert client.post(url, headers=headers['r2'], json={'app': 'laravel'}).status_code == 404
    assert client.post(url, headers=root, json={'app': 'laravel'}).status_code == 202
    assert ended(client, root, url)['version'] == '13.1.0' and server.folders == ['/public']


def test_wrong_choices_add_nothing(panel):
    client, root, dsn, server, _ = panel
    sub = small_sub(client, root)
    settle(client, root)
    for extra, needle in ((dict(runtime='php', version='8.1', app={'app': 'laravel'}), 'PHP 8.2'),
                          (dict(runtime='node', app={'app': 'laravel'}), 'PHP sitesine'),
                          (dict(app=dict(WORDPRESS, admin_user='iki kelime')), 'yönetici adı'),
                          (dict(app=dict(WORDPRESS, admin_email='yok')), 'e-posta'),
                          (dict(kind='alias', parent_id=sub['primary_domain_id'], app=WORDPRESS), 'Takma ad')):
        answer = create_domain(client, root, sub['id'], 'yanlis.example.test', **extra)
        assert answer.status_code == 422 and needle in answer.json()['detail'], answer.text
    with connect(dsn) as db:
        db.execute("UPDATE subscriptions SET limits=jsonb_set(limits,'{max_databases}','0')")
    full = create_domain(client, root, sub['id'], 'yanlis.example.test', app=WORDPRESS)
    assert full.status_code == 409 and 'veritabanı' in full.json()['detail']
    with connect(dsn) as db:
        assert db.execute("SELECT count(*) AS n FROM domains WHERE hostname='yanlis.example.test'").fetchone()['n'] == 0
        assert db.execute('SELECT count(*) AS n FROM site_php_apps').fetchone()['n'] == 0
    assert server.orders == [] and server.databases == []


def test_a_restart_of_the_panel_goes_on_with_the_installation(panel):
    client, root, dsn, server, _ = panel
    sub = small_sub(client, root)
    settle(client, root)
    made, url = site(client, root, sub)
    settle(client, root)
    with connect(dsn) as db:
        db.execute("INSERT INTO site_php_apps(site_id,app,options,status,database) VALUES(%s,'wordpress',%s,'running','wordpress-1')",
                   (made['site_id'], json.dumps({'admin_user': 'ayse'})))
    with connect(dsn) as db:                                # the job is still open and is used again
        db.execute("INSERT INTO jobs(id,operation,status,site_id) VALUES('eski','install-app','running',%s)", (made['site_id'],))
    server.runs[made['site_id']] = {'status': 'ok', 'tool': 'wordpress', 'version': '7.2', 'started_at': time.time()}
    client.app.state.php_app_start(made['site_id'], True)
    found = ended(client, root, url)
    assert found['version'] == '7.2' and server.orders == []
    with connect(dsn) as db:
        assert [row['status'] for row in db.execute("SELECT status FROM jobs WHERE operation='install-app'")] == ['succeeded']


def test_a_finished_installation_keeps_its_database_whatever_comes_after(panel):
    client, root, _, server, _ = panel
    sub = small_sub(client, root)
    settle(client, root)

    def broken(*args):
        raise RuntimeError('no connection')
    client.app.state.serve_folder = broken
    server.result = {'status': 'ok', 'version': '13.1.0'}
    _, url = site(client, root, sub, app={'app': 'laravel'})
    found = ended(client, root, url)
    assert found['version'] == '13.1.0' and '/public' in found['message'] and 'no connection' not in found['message']
    assert [action for action, _ in server.databases] == ['create']
