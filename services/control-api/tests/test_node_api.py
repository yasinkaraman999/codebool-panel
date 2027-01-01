"""Node.js, Python and .NET sites: who may, what is stored, what is refused (node_api.py)."""
import pytest

from database import connect
from tests.test_subscription_api import create_domain, settle, small_sub, subs  # noqa: F401


class Helper:
    def __init__(self):
        self.calls, self.fail = [], {}

    def __call__(self, verb, payload=None):
        self.calls.append((verb, payload))
        if verb in self.fail:
            return {'status': 'error', **self.fail[verb]}
        if verb == 'port':
            return {'status': 'ok', 'problem': 'dolu' if payload['port'] == 3999 else None, 'free': 3001}
        if verb == 'overview':
            return {'status': 'ok', 'apps': [{'site': site, 'state': 'running'} for site in self.sites]}
        return {'status': 'ok', 'state': 'running', 'text': 'A=1', 'files': []}


@pytest.fixture
def node(subs):  # noqa: F811
    client, headers, dsn, _ = subs
    sub = small_sub(client, headers['root'])
    settle(client, headers['root'])
    made = create_domain(client, headers['root'], sub['id'], 'node.example.test', runtime='node')
    assert made.status_code == 201, made.text
    settle(client, headers['root'])
    with connect(dsn) as db:
        row = db.execute("SELECT id,site_id FROM domains WHERE hostname='node.example.test'").fetchone()
        db.execute('INSERT INTO site_node_apps(site_id,node_major,port) VALUES(%s,24,3000) ON CONFLICT DO NOTHING', (row['site_id'],))
    helper = client.app.state.node_helper = Helper()
    helper.sites = [str(row['site_id'])]
    return client, headers, dsn, '/domains/%s' % row['id'], str(row['site_id']), helper


GOOD = {'node_major': 22, 'folder': '/server', 'start_kind': 'file', 'start_value': 'dist/main.js',
        'package_manager': 'pnpm', 'port': 3005, 'instances': 1, 'memory_mb': 256}


def test_settings(node):
    client, headers, dsn, url, site, helper = node
    c1 = headers['c1']
    seen = client.get(url + '/node', headers=c1).json()
    assert seen['settings']['port'] == 3000 and seen['state'] == 'running' and seen['enabled'] is True
    assert client.put(url + '/node', headers=c1, json=GOOD).status_code == 200
    assert client.get(url + '/node', headers=c1).json()['settings'] == GOOD
    assert ('apply', {'site': site}) in helper.calls
    taken = client.put(url + '/node', headers=c1, json=dict(GOOD, port=3999))
    assert taken.status_code == 409 and '3001' in taken.json()['detail']
    for bad in (dict(GOOD, port=20001), dict(GOOD, port=3306), dict(GOOD, folder='/../x'), dict(GOOD, start_value='x.sh'),
                dict(GOOD, start_kind='script', start_value='start', instances=2), dict(GOOD, memory_mb=16384), dict(GOOD, node_major=4)):
        assert client.put(url + '/node', headers=c1, json=bad).status_code == 422, bad
    assert client.put(url + '/node', headers=headers['root'], json=dict(GOOD, memory_mb=4096)).status_code == 200


def test_a_setting_the_server_refuses_is_taken_back(node):
    client, headers, _, url, _, helper = node
    helper.fail['apply'] = {'code': 'no_version', 'message': 'Node.js 22 sunucuda kurulu değil'}
    answer = client.put(url + '/node', headers=headers['c1'], json=GOOD)
    assert answer.status_code == 409 and '22' in answer.json()['detail']
    assert client.get(url + '/node', headers=headers['c1']).json()['settings']['node_major'] == 24


def test_start_stop_and_jobs(node):
    client, headers, dsn, url, site, helper = node
    c1 = headers['c1']
    assert client.post(url + '/node/stop', headers=c1).status_code == 200
    assert client.get(url + '/node', headers=c1).json()['enabled'] is False
    assert client.post(url + '/node/start', headers=c1).status_code == 200
    assert client.post(url + '/node/kill', headers=c1).status_code == 422
    run = lambda **body: client.post(url + '/node-jobs', headers=c1, json=body).status_code  # noqa: E731
    assert run(action='deploy') == 202 and run(action='command', value='TOKEN=gizli npx prisma migrate') == 202
    assert helper.calls[-1] == ('run', {'site': site, 'action': 'command', 'value': 'TOKEN=gizli npx prisma migrate', 'dev': False})
    assert run(action='add', value='a;id') == 422 and run(action='git') == 422
    helper.fail['run'] = {'code': 'busy', 'message': 'Çalışıyor'}
    assert run(action='install') == 409
    assert client.put(url + '/node-env', headers=c1, json={'text': 'SIFRE=cokgizli'}).status_code == 200
    assert client.put(url + '/node-env', headers=c1, json={'text': 'PORT=1'}).status_code == 422
    with connect(dsn) as db:
        rows = str(db.execute('SELECT to_jsonb(e)::text AS row FROM auth_events e').fetchall())
    assert 'gizli' not in rows and 'prisma' not in rows and 'npx' in rows and 'node_app' in rows


def test_only_the_people_of_the_site(node):
    client, headers, _, url, _, _ = node
    for path in ('/node', '/node-env', '/node-modules', '/node-logs'):
        assert client.get(url + path, headers=headers['c2']).status_code == 404, path
    assert client.put(url + '/node', headers=headers['c2'], json=GOOD).status_code == 404
    assert client.post(url + '/node-jobs', headers=headers['c2'], json={'action': 'deploy'}).status_code == 404
    assert client.get('/node/apps', headers=headers['c1']).status_code == 403
    assert client.get('/node/versions', headers=headers['c1']).status_code == 403
    apps = client.get('/node/apps', headers=headers['root']).json()['apps']
    assert [a['hostname'] for a in apps] == ['node.example.test'] and apps[0]['live'] == {'state': 'running'}
    assert client.post('/node/versions', headers=headers['root'], json={'major': 24}).status_code == 202
    assert client.delete('/node/versions/24', headers=headers['c1']).status_code == 403


# -- Python: the same routes under its own name --------------------------------

PYTHON = {'version': '3.13', 'folder': '/web', 'start_auto': False, 'start_kind': 'wsgi', 'start_value': 'proje.wsgi:application',
          'port': 3006, 'workers': 2, 'memory_mb': 256, 'static_dir': '/staticfiles', 'media_dir': ''}


@pytest.fixture
def python(node):
    client, headers, dsn, url, site, helper = node
    with connect(dsn) as db:
        db.execute('DELETE FROM site_node_apps WHERE site_id=%s', (site,))
        db.execute("UPDATE sites SET kind='python',runtime='python' WHERE id=%s", (site,))
        db.execute("INSERT INTO site_python_apps(site_id,version,port) VALUES(%s,'3.14',3000)", (site,))
    return node


def test_python_settings(python):
    client, headers, dsn, url, site, helper = python
    c1 = headers['c1']
    seen = client.get(url + '/python', headers=c1).json()
    assert (seen['settings']['start_auto'], seen['settings']['start_value'], seen['settings']['port']) == (True, 'app.py', 3000)
    assert client.get(url + '/node', headers=c1).status_code == 422            # not a Node.js site
    assert client.put(url + '/python', headers=c1, json=PYTHON).status_code == 200
    assert client.get(url + '/python', headers=c1).json()['settings'] == PYTHON
    for bad in (dict(PYTHON, version='3'), dict(PYTHON, start_value='proje'), dict(PYTHON, static_dir='/.git'), dict(PYTHON, media_dir='/'),
                dict(PYTHON, folder='/../x'), dict(PYTHON, workers=9), dict(PYTHON, port=3306), dict(PYTHON, memory_mb=16384), GOOD):
        assert client.put(url + '/python', headers=c1, json=bad).status_code == 422, bad
    # Workers share the limit, copies of a Node.js application do not.
    assert client.put(url + '/python', headers=c1, json=dict(PYTHON, workers=8, memory_mb=512)).status_code == 200


def test_python_jobs_versions_and_people(python):
    client, headers, dsn, url, site, helper = python
    c1, root = headers['c1'], headers['root']
    run = lambda **body: client.post(url + '/python-jobs', headers=c1, json=body).status_code  # noqa: E731
    assert run(action='deploy') == 202 and run(action='add', value='flask==3.1') == 202 and run(action='script', value='migrate') == 202
    assert run(action='add', value='git+https://x') == 422 and run(action='script', value='shell') == 422
    assert client.post(url + '/python/stop', headers=c1).status_code == 200
    assert client.get(url + '/python', headers=c1).json()['enabled'] is False
    assert client.get(url + '/python', headers=headers['c2']).status_code == 404
    apps = client.get('/python/apps', headers=root).json()['apps']
    assert [(app['hostname'], app['version']) for app in apps] == [('node.example.test', '3.14')]
    assert ('overview', {'runtime': 'python'}) in helper.calls and client.get('/node/apps', headers=root).json()['apps'] == []
    assert client.post('/python/versions', headers=root, json={'major': '3.12'}).status_code == 202
    assert helper.calls[-1] == ('version', {'runtime': 'python', 'verb': 'install', 'major': '3.12'})
    assert client.delete('/python/versions/3.12', headers=root).status_code == 202
    assert client.delete('/python/versions/..', headers=root).status_code in (404, 405, 422)
    assert client.post('/python/versions', headers=root, json={'major': 24}).status_code == 422
    assert client.get('/python/versions', headers=c1).status_code == 403
    with connect(dsn) as db:
        events = {row["type"] for row in db.execute('SELECT type FROM auth_events').fetchall()}
    assert {'python_app', 'python_version'} <= events


def test_migration_moves_container_sites(python):
    """A Python site of the container days keeps its folder, sleeps no more."""
    client, headers, dsn, url, site, _ = python
    from pathlib import Path
    with connect(dsn) as db:
        db.execute("DELETE FROM site_storage WHERE site_id=%s", (site,))
        db.execute("UPDATE sites SET runtime='docker',sleep_enabled=true,sleep_state='sleeping' WHERE id=%s", (site,))
        db.execute((Path(__file__).parents[1] / 'migrations' / '096_python_apps.sql').read_text())
        row = db.execute('SELECT runtime,sleep_enabled,sleep_state FROM sites WHERE id=%s', (site,)).fetchone()
        assert (row['runtime'], row['sleep_enabled'], row['sleep_state']) == ('python', False, 'awake')
        assert db.execute('SELECT path FROM site_storage WHERE site_id=%s', (site,)).fetchone()['path'].endswith('/storage')


# -- .NET ---------------------------------------------------------------------

NET = {'folder': '/src/Web', 'start_auto': False, 'start_kind': 'dll', 'start_value': '_publish/Web.dll', 'port': 3007, 'memory_mb': 512}


@pytest.fixture
def dotnet(node):
    client, headers, dsn, url, site, helper = node
    with connect(dsn) as db:
        db.execute('DELETE FROM site_node_apps WHERE site_id=%s', (site,))
        db.execute("UPDATE sites SET kind='dotnet' WHERE id=%s", (site,))
        db.execute('INSERT INTO site_dotnet_apps(site_id,port) VALUES(%s,3000)', (site,))
    return node


def test_dotnet_settings_have_no_version_to_choose(dotnet):
    client, headers, _, url, _, helper = dotnet
    c1 = headers['c1']
    seen = client.get(url + '/dotnet', headers=c1).json()
    assert seen['enabled'] is False and seen['settings']['start_auto'] is True and 'version' not in seen['settings']
    assert client.put(url + '/dotnet', headers=c1, json=NET).status_code == 200
    assert client.get(url + '/dotnet', headers=c1).json()['settings'] == NET
    for bad in (dict(NET, version='8.0'), dict(NET, start_value='../x.dll'), dict(NET, start_kind='exe', start_value='a/b'), dict(NET, folder='/../x'),
                dict(NET, port=3306), dict(NET, memory_mb=16384), GOOD, PYTHON):
        assert client.put(url + '/dotnet', headers=c1, json=bad).status_code == 422, bad
    for name in ('PORT', 'ASPNETCORE_URLS'):
        assert client.put(url + '/dotnet-env', headers=c1, json={'text': name + '=1'}).status_code == 422
    assert client.put(url + '/dotnet-env', headers=c1, json={'text': 'ConnectionStrings__Default=Server=127.0.0.1'}).status_code == 200


def test_dotnet_start_that_is_refused_stays_stopped(dotnet):
    client, headers, _, url, _, helper = dotnet
    c1 = headers['c1']
    refused = {'code': 'no_version', 'message': 'Bu proje .NET 7.0 istiyor'}
    helper.fail = {'apply': refused, 'restart': refused, 'start': refused}
    answer = client.post(url + '/dotnet/start', headers=c1)
    assert answer.status_code == 409 and '7.0' in answer.json()['detail']
    helper.fail = {}
    assert client.get(url + '/dotnet', headers=c1).json()['enabled'] is False
    assert client.post(url + '/dotnet/start', headers=c1).status_code == 200
    assert client.get(url + '/dotnet', headers=c1).json()['enabled'] is True


def test_dotnet_jobs_versions_and_people(dotnet):
    client, headers, _, url, _, helper = dotnet
    c1, root = headers['c1'], headers['root']
    run = lambda **body: client.post(url + '/dotnet-jobs', headers=c1, json=body).status_code  # noqa: E731
    assert run(action='deploy') == 202 and run(action='add', value='Serilog@4.2.0') == 202 and run(action='remove', value='Serilog') == 202
    assert run(action='add', value='--source http://x') == 422 and run(action='script', value='x') == 422
    for major in ('6.0', '7.0', 'sdk'):
        assert client.post('/dotnet/versions', headers=root, json={'major': major}).status_code == 202
        assert helper.calls[-1] == ('version', {'runtime': 'dotnet', 'verb': 'install', 'major': major})
    assert client.delete('/dotnet/versions/sdk', headers=root).status_code == 202
    for bad in ('5.0', '6', 10):
        assert client.post('/dotnet/versions', headers=root, json={'major': bad}).status_code == 422, bad
    assert client.post('/dotnet/versions', headers=c1, json={'major': '8.0'}).status_code == 403
    assert [app['hostname'] for app in client.get('/dotnet/apps', headers=root).json()['apps']] == ['node.example.test']


def test_migration_moves_container_dotnet_sites(dotnet):
    client, headers, dsn, url, site, _ = dotnet
    from pathlib import Path
    with connect(dsn) as db:
        db.execute("DELETE FROM site_storage WHERE site_id=%s", (site,))
        db.execute("UPDATE sites SET runtime='docker',sleep_enabled=true,sleep_state='sleeping' WHERE id=%s", (site,))
        db.execute("UPDATE domains SET docroot=NULL WHERE site_id::text=%s", (site,))
        db.execute((Path(__file__).parents[1] / 'migrations' / '097_dotnet_apps.sql').read_text())
        row = db.execute('SELECT s.runtime,s.sleep_enabled,s.sleep_state,d.docroot FROM sites s JOIN domains d ON d.site_id::text=s.id WHERE s.id=%s', (site,)).fetchone()
        assert (row['runtime'], row['sleep_enabled'], row['sleep_state']) == ('dotnet', False, 'awake')
        assert row['docroot'].endswith('/htdocs/node.example.test')
