"""Docker applications of a subscription: scope, limits, lifecycle, secrecy."""
import json
import time

from database import connect
from tests.test_subscription_api import create_sub, settle, subs  # noqa: F401


class Helper:
    def __init__(self):
        self.calls, self.fail, self.there, self.left, self.files = [], None, {}, [], {}

    def __call__(self, verb, target, payload=None, timeout=None):
        if verb == 'paths':
            return {'status': 'ok', 'left': self.left,
                    'items': [self.there.get(rel, {'state': 'new'}) for rel in payload.get('rels') or []]}
        self.calls.append((verb, target, payload))
        if self.fail:
            return {'status': 'error', **self.fail}
        if verb == 'stack':
            if payload['action'] == 'put':
                self.files[payload['name']] = payload
            return {'status': 'ok', **{'yaml': None, **self.files.get(payload['name'], {})}}
        if verb == 'list':
            return {'status': 'ok', 'apps': {}}
        return {'status': 'ok', 'exposed': ['80/tcp'], 'warning': None, 'text': 'hello', 'exit_code': 0}


def ready(client, headers, app_id):
    for _ in range(100):
        app = [a for a in listing(client, headers)['apps'] if a['id'] == app_id][0]
        if app['state'] != 'deploying':
            return app
        time.sleep(0.05)
    raise AssertionError('still deploying')


SUB = {}


def listing(client, headers):
    return client.get('/subscriptions/' + SUB['id'] + '/docker', headers=headers).json()


def setup(subs):
    client, headers, dsn, _ = subs
    sub = create_sub(client, headers['root'], hostname='dock.example.test', owner='u-c1')
    settle(client, headers['root'])
    SUB.clear()
    SUB.update(sub)
    helper = client.app.state.docker_apps_helper = Helper()
    client.app.state.docker_apps_listening = lambda: {(8080, 'tcp'): False, (9000, 'tcp'): True}
    with connect(dsn) as db:
        db.execute("UPDATE subscriptions SET limits=limits||'{\"max_containers\":2,\"max_docker_ram_mb\":512}' WHERE id=%s",
                   (sub['id'],))
        domain = str(db.execute('SELECT id FROM domains WHERE subscription_id=%s', (sub['id'],)).fetchone()['id'])
    return client, headers, dsn, helper, domain


def post(client, headers, **body):
    return client.post('/subscriptions/' + SUB['id'] + '/docker', headers=headers,
                       json={'name': 'web', 'image': 'nginx:alpine', **body})


def test_create_edit_rollback_and_delete(subs):
    client, headers, dsn, helper, domain = setup(subs)
    made = post(client, headers['c1'], env=[{'key': 'TOKEN', 'value': 's3cret-value'}], domain_id=domain, web_port=80)
    assert made.status_code == 202, made.text
    app = ready(client, headers['c1'], made.json()['id'])
    assert app['state'] == 'ready' and app['hostname'] == 'dock.example.test'
    assert 30000 <= app['ports'][0]['host'] <= 32767 and app['ports'][0]['container'] == 80
    assert ('deploy', app['id'], {'env': {'TOKEN': 's3cret-value'}}) in helper.calls
    # the value reaches the helper only: not the database, not any answer
    with connect(dsn) as db:
        assert 's3cret' not in json.dumps(db.execute('SELECT * FROM docker_apps').fetchall(), default=str)
        assert 's3cret' not in json.dumps(db.execute('SELECT * FROM auth_events').fetchall(), default=str)
    assert 's3cret' not in json.dumps(listing(client, headers['c1']))
    # scope: another customer sees nothing, the reseller and the owner do
    assert client.get('/subscriptions/' + SUB['id'] + '/docker', headers=headers['c2']).status_code == 404
    for method, path in (('get', '/logs'), ('post', '/stop'), ('post', '/redeploy'), ('delete', '?confirm=web')):
        assert getattr(client, method)('/docker-apps/' + app['id'] + path, headers=headers['c2']).status_code == 404
    assert client.get('/docker-apps/' + app['id'] + '/logs', headers=headers['r1']).json()['text'] == 'hello'
    # a change that does not start returns to the former settings
    helper.fail = {'code': 'start_failed', 'message': 'kapandı'}
    edit = client.put('/docker-apps/' + app['id'], headers=headers['c1'], json={
        'name': 'web', 'image': 'nginx:broken', 'env': [{'key': 'TOKEN'}], 'memory_mb': 128})
    assert edit.status_code == 202, edit.text
    back = ready(client, headers['c1'], app['id'])
    assert back['state'] == 'ready' and back['image'] == 'nginx:alpine' and back['domain_id'] == domain
    assert back['memory_mb'] == 256 and 'kapandı' in back['detail']
    helper.fail = None
    assert client.post('/docker-apps/' + app['id'] + '/stop', headers=headers['c1']).json()['desired'] == 'stopped'
    ran = client.post('/docker-apps/' + app['id'] + '/console/run', headers=headers['c1'], json={'script': 'ls'})
    assert ran.json()['exit_code'] == 0
    assert client.delete('/docker-apps/' + app['id'] + '?confirm=x', headers=headers['c1']).status_code == 422
    assert client.delete('/docker-apps/' + app['id'] + '?confirm=web', headers=headers['c1']).status_code == 200
    assert listing(client, headers['c1'])['apps'] == []


def test_limits_and_validation(subs):
    client, headers, dsn, helper, domain = setup(subs)
    assert post(client, headers['c1'], ports=[{'container': 25565, 'public': True}]).status_code == 403
    for bad in ({'image': 'localhost:5000/x'}, {'name': 'Büyük'}, {'volumes': ['/a:/b']}, {'volumes': ['../x']},
                {'env': [{'key': 'A', 'value': 'x\ny'}]}, {'env': [{'key': 'A'}]}, {'domain_id': domain},
                {'restart_policy': 'always'}, {'privileged': True}):
        assert post(client, headers['c1'], **bad).status_code == 422, bad
    assert post(client, headers['c1'], memory_mb=600).status_code == 409           # Docker memory pool
    first = post(client, headers['c1'], domain_id=domain, web_port=80)
    ready(client, headers['c1'], first.json()['id'])
    assert post(client, headers['c1']).status_code == 409                          # same name
    assert post(client, headers['c1'], name='b', domain_id=domain, web_port=80).status_code == 409
    assert post(client, headers['c1'], name='b', memory_mb=300).status_code == 409
    # fits the plan pool but not the host (test envelope: 512 MB with the site)
    full = post(client, headers['c1'], name='b')
    assert full.status_code == 409 and 'kapasite' in full.json()['detail']
    second = post(client, headers['c1'], name='b', memory_mb=64, cpu_millis=100)
    assert second.status_code == 202, second.text
    ready(client, headers['c1'], second.json()['id'])
    assert post(client, headers['c1'], name='c', memory_mb=64).status_code == 409   # max_containers
    hosts = [a['ports'][0]['host'] for a in listing(client, headers['c1'])['apps'] if a['ports']]
    assert len(hosts) == len(set(hosts))


def test_failed_install_and_subscription_delete(subs):
    client, headers, dsn, helper, _ = setup(subs)
    helper.fail = {'code': 'image', 'message': 'İmaj bulunamadı'}
    app = ready(client, headers['c1'], post(client, headers['c1']).json()['id'])
    assert app['state'] == 'failed' and 'İmaj bulunamadı' in app['detail']
    helper.fail = {'code': 'docker_failed', 'message': 'x'}
    url = '/subscriptions/' + SUB['id'] + '?confirm=dock.example.test'
    assert client.delete(url, headers=headers['root']).status_code == 502
    helper.fail = None
    done = client.delete(url, headers=headers['root'])
    assert done.status_code == 200, done.text
    assert helper.calls[-1][:2] == ('destroy-sub', SUB['id'])
    with connect(dsn) as db:
        assert not db.execute('SELECT 1 FROM docker_apps').fetchone()
        assert not db.execute('SELECT 1 FROM docker_app_networks').fetchone()


COMPOSE = '''services:
  web:
    image: nginx:alpine
    depends_on: [db]
    ports: ["8080:80"]
    environment: {TOKEN: s3cret-value}
    mem_limit: 128m
  db:
    image: redis:7
    volumes: ["d:/data"]
    mem_limit: 64m
    cpus: 0.1
'''


def test_compose_project(subs):
    client, headers, dsn, helper, domain = setup(subs)
    with connect(dsn) as db:
        db.execute("UPDATE subscriptions SET limits=limits||'{\"max_public_ports\":1}' WHERE id=%s", (SUB['id'],))
    url = '/subscriptions/' + SUB['id'] + '/docker/compose'
    made = client.post(url, headers=headers['c1'], json={'name': 'shop', 'yaml': COMPOSE})
    assert made.status_code == 202, made.text
    apps = {a['name']: a for a in listing(client, headers['c1'])['apps']}
    assert set(apps) == {'web', 'db'} and apps['web']['stack'] == 'shop' and apps['web']['web_port'] == 80
    for app in apps.values():
        assert ready(client, headers['c1'], app['id'])['state'] == 'ready'
    order = [c[1] for c in helper.calls if c[0] == 'deploy']
    assert order == [apps['db']['id'], apps['web']['id']]
    shown = client.get(url + '/shop', headers=headers['c1']).json()
    assert shown['yaml'] == COMPOSE and shown['as_written']                  # not one letter changed
    with connect(dsn) as db:
        for table in ('docker_apps', 'docker_stacks', 'auth_events'):
            assert 's3cret' not in json.dumps(db.execute('SELECT * FROM ' + table).fetchall(), default=str)
    helper.files.clear()                                                     # a project saved before
    text = client.get(url + '/shop', headers=headers['c1']).json()['yaml']
    assert 's3cret' not in text and 'TOKEN:' in text
    assert client.get(url + '/shop', headers=headers['c2']).status_code == 404
    stream = client.get(url + '/shop/logs', headers=headers['c1']).json()['text']      # every service in one log
    assert 'web | hello' in stream and 'db  | hello' in stream
    assert client.get(url + '/shop/logs', headers=headers['c2']).status_code == 404
    # the file as shown changes nothing; a service left out is only reported
    assert client.post(url, headers=headers['c1'], json={'name': 'shop', 'yaml': text}).json()['changed'] == 0
    less = client.post(url, headers=headers['c1'], json={'name': 'shop', 'yaml': 'services:\n  db:\n    image: redis:7.4\n'}).json()
    assert less['changed'] == 1 and [o['name'] for o in less['orphans']] == ['web']
    # plan limits hold for the whole file and nothing is half created
    ready(client, headers['c1'], apps['db']['id'])
    third = client.post(url, headers=headers['c1'], json={'name': 'b', 'yaml': 'services:\n  c:\n    image: x\n'})
    assert third.status_code == 409 and len(listing(client, headers['c1'])['apps']) == 2


def test_registry_and_volume_scope(subs):
    client, headers, dsn, helper, _ = setup(subs)
    url = '/subscriptions/' + SUB['id'] + '/docker'
    helper_call = helper.__call__
    client.app.state.docker_apps_helper = lambda v, *a: {**helper_call(v, *a), 'registries': [], 'volumes': []}
    body = {'host': 'https://ghcr.io/', 'username': 'u', 'password': 's3cret-value'}
    assert client.post(url + '/registries', headers=headers['c1'], json=body).status_code == 200
    assert helper.calls[-1][2]['host'] == 'ghcr.io'
    for host in ('10.0.0.1', 'localhost', 'a b.com', 'x.com:5000'):
        assert client.post(url + '/registries', headers=headers['c1'], json={**body, 'host': host}).status_code == 422
    for path in ('/registries', '/volumes'):
        assert client.get(url + path, headers=headers['c2']).status_code == 404
    with connect(dsn) as db:
        assert 's3cret' not in json.dumps(db.execute('SELECT * FROM auth_events').fetchall(), default=str)


def test_server_page_is_superadmin_only(subs):
    client, headers, dsn, _, domain = setup(subs)
    calls, names = [], {'site': '0' * 8 + '-0000-4000-8000-' + '0' * 12}

    def admin(verb, payload=None, timeout=None):
        calls.append((verb, payload))
        if verb == 'container-remove':
            return {'status': 'error', 'code': 'conflict', 'message': 'panel'}
        return {'status': 'ok', 'containers': [{'name': 'web', 'owner': {'kind': 'free'}, 'ports': [
            {'host': '8080', 'container': '80/tcp'}]}, {'name': 'katman-' + names['site'].replace('-', ''), 'owner': {'kind': 'site'}, 'ports': [
                {'host': '9000', 'container': '80/tcp'}]}]}
    client.app.state.docker_admin_helper = admin
    for who in ('c1', 'r1'):
        for path in ('containers', 'tasks', 'proxies', 'templates'):
            assert client.get('/docker-admin/' + path, headers=headers[who]).status_code == 403
        assert client.post('/docker-admin/container-exec', headers=headers[who], json={'id': 'x'}).status_code == 403
        assert client.post('/docker-admin/proxies', headers=headers[who], json={}).status_code in (403, 422)
    assert not calls
    root = headers['root']
    with connect(dsn) as db:
        site = db.execute('SELECT site_id::text,hostname::text FROM domains WHERE id=%s', (domain,)).fetchone()
    site = dict(site)
    names['site'] = site['site_id']
    shown = client.get('/docker-admin/containers', headers=root).json()['containers']
    assert shown[1]['owner'] == {'kind': 'site', 'id': site['site_id'], 'label': site['hostname']}
    assert client.get('/docker-admin/service', headers=root).status_code == 404
    assert client.post('/docker-admin/nope', headers=root, json={}).status_code == 404
    assert client.post('/docker-admin/container-remove', headers=root, json={'id': 'x'}).status_code == 409
    task = client.post('/docker-admin/image-pull', headers=root, json={'image': 'nginx'}).json()['task']
    for _ in range(100):
        state = client.get('/docker-admin/tasks', headers=root).json()['tasks'][0]
        if state['state'] != 'running':
            break
        time.sleep(0.05)
    assert state['id'] == task['id'] and state['state'] == 'done'
    client.post('/docker-admin/registry-add', headers=root, json={'host': 'ghcr.io', 'password': 's3cret-value'})
    with connect(dsn) as db:
        assert 's3cret' not in json.dumps(db.execute('SELECT * FROM auth_events').fetchall(), default=str)
    # a domain can only point at a port of the administrator's own containers
    proxy = {'domain_id': domain, 'container': 'web', 'host_port': 8080}
    assert client.post('/docker-admin/proxies', headers=root, json={**proxy, 'host_port': 5432}).status_code == 422
    assert client.post('/docker-admin/proxies', headers=root, json={**proxy, 'container': 'katman-' + names['site'].replace('-', ''), 'host_port': 9000}).status_code == 422
    assert client.post('/docker-admin/proxies', headers=root, json=proxy).status_code == 200
    assert client.get('/docker-admin/proxies', headers=root).json()['proxies'][0]['host_port'] == 8080
    taken = post(client, headers['c1'], domain_id=domain, web_port=80)
    assert taken.status_code == 409
    assert client.delete('/docker-admin/proxies/' + domain, headers=root).status_code == 200


def test_access_check_and_domain_labels(subs, monkeypatch):
    import docker_apps_api
    client, headers, dsn, helper, domain = setup(subs)
    made = post(client, headers['c1'], domain_id=domain, web_port=80)
    app_id = made.json()['id']
    app = ready(client, headers['c1'], app_id)
    data = listing(client, headers['c1'])
    mine = [d for d in data['domains'] if d['id'] == domain][0]
    assert mine['kind'] == 'primary' and mine['used_by'] == 'web' and 'server_ip' in data
    seen = []
    monkeypatch.setattr(docker_apps_api, 'diagnose', lambda *a: seen.append(a) or [])
    assert client.get('/docker-apps/' + app_id + '/check', headers=headers['c1']).status_code == 200
    assert seen[0][:2] == ('dock.example.test', app['ports'][0]['host'])
    assert client.get('/docker-apps/' + app_id + '/check', headers=headers['c2']).status_code in (403, 404)


def test_server_page_domain_binding_follows_the_container(subs):
    client, headers, dsn, helper, domain = setup(subs)
    root, box = headers['root'], [{'id': 'a' * 64, 'name': 'blog', 'owner': {'kind': 'free'},
                                   'ports': [{'host': 18080, 'container': '80/tcp', 'public': False}]}]

    def admin_helper(verb, payload=None, timeout=None):
        if verb == 'container-remove':
            box.clear()
        if verb == 'container-rename':
            box[0]['name'] = payload['name']
        return {'status': 'ok', 'containers': json.loads(json.dumps(box)), 'busy_ports': []}
    client.app.state.docker_admin_helper = admin_helper
    bad = client.post('/docker-admin/container-create', headers=root,
                      json={'name': 'blog', 'image': 'nginx', 'ports': [], 'domain_id': domain, 'domain_port': 18080})
    assert bad.status_code == 422, bad.text
    made = client.post('/docker-admin/container-create', headers=root,
                       json={'name': 'blog', 'image': 'nginx', 'ports': [{'host': 18080, 'container': 80}],
                             'domain_id': domain, 'domain_port': 18080})
    assert made.status_code in (200, 202), made.text

    def bound():
        with connect(dsn) as db:
            return [row['container'] for row in db.execute('SELECT container FROM docker_proxies').fetchall()]
    for _ in range(100):
        if bound():
            break
        time.sleep(0.05)
    assert bound() == ['blog']
    assert client.get('/docker-admin/check/' + domain, headers=headers['c1']).status_code == 403
    assert client.post('/docker-admin/container-rename', headers=root, json={'id': 'blog', 'name': 'blog2'}).status_code == 200
    assert bound() == ['blog2']
    assert client.post('/docker-admin/container-remove', headers=root, json={'id': 'blog2'}).status_code == 200
    assert bound() == []


def test_rename_and_details(subs):
    client, headers, dsn, helper, _ = setup(subs)
    first = ready(client, headers['c1'], post(client, headers['c1']).json()['id'])
    second = ready(client, headers['c1'], post(client, headers['c1'], name='other', memory_mb=64, cpu_millis=100).json()['id'])
    put = lambda who, name: client.put('/docker-apps/' + first['id'], headers=headers[who],  # noqa: E731
                                       json={'name': name, 'image': 'nginx:alpine'})
    assert put('c2', 'new').status_code == 404 and put('c1', 'other').status_code == 409
    assert put('c1', 'Bad Name').status_code == 422
    assert put('c1', 'new').status_code == 202
    assert ready(client, headers['c1'], first['id'])['name'] == 'new'
    helper.fail = {'code': 'start_failed', 'message': 'kapandı'}
    assert put('c1', 'broken').status_code == 202
    assert ready(client, headers['c1'], first['id'])['name'] == 'new'       # rolled back
    helper.fail = None
    # the old name of a running rename stays reserved, a finished one is free
    with connect(dsn) as db:
        db.execute("UPDATE docker_apps SET previous='{\"name\":\"kept\"}' WHERE id=%s", (second['id'],))
    assert put('c1', 'kept').status_code == 409 and put('c1', 'web').status_code == 202
    ready(client, headers['c1'], first['id'])
    with connect(dsn) as db:
        db.execute("UPDATE docker_apps SET stack='s' WHERE id=%s", (first['id'],))
    assert put('c1', 'again').status_code == 422
    path = '/docker-apps/' + first['id']
    assert client.get(path + '/inspect', headers=headers['c2']).status_code == 404
    assert client.get(path + '/inspect', headers=headers['c1']).status_code == 200
    client.get(path + '/logs?lines=5&since=2026-12-01T00:00:00Z&search=err', headers=headers['c1'])
    assert helper.calls[-1][2] == {'lines': 5, 'since': '2026-12-01T00:00:00Z', 'until': None, 'search': 'err'}


def test_persistent_folders_live_in_the_sites_storage(subs):
    client, headers, dsn, helper, domain = setup(subs)
    with connect(dsn) as db:
        site = str(db.execute('SELECT site_id FROM domains WHERE id=%s', (domain,)).fetchone()['site_id'])
    for bad in ('../../../x', 'sessions', 'a/../..', '.ssh', '/etc', '..'):
        assert post(client, headers['c1'], volumes=['/data'], folders={'/data': bad}).status_code == 422, bad
    made = post(client, headers['c1'], volumes=['/data', '/conf'], folders={'/conf': 'ayar/web', '/gone': 'x'})
    assert made.status_code == 202, made.text
    app = ready(client, headers['c1'], made.json()['id'])
    assert app['files_domain_id'] == domain and app['data_dir'] == 'docker/web' and app['folders'] == {'/conf': 'ayar/web'}
    with connect(dsn) as db:
        assert db.execute('SELECT data_site FROM docker_apps').fetchone()['data_site'] == site
    # a rename keeps the folder; another subscription's site is refused
    edit = {'name': 'yeni', 'image': 'nginx:alpine', 'volumes': ['/data']}
    assert client.put('/docker-apps/' + app['id'], headers=headers['c1'], json=edit).status_code == 202
    assert ready(client, headers['c1'], app['id'])['data_dir'] == 'docker/web'
    stranger = create_sub(client, headers['root'], hostname='far.example.test', owner='u-c2')
    settle(client, headers['root'])
    with connect(dsn) as db:
        other = str(db.execute('SELECT id FROM domains WHERE subscription_id=%s', (stranger['id'],)).fetchone()['id'])
    assert client.put('/docker-apps/' + app['id'], headers=headers['c1'],
                      json={**edit, 'files_domain': other}).status_code == 422
    # files stay unless the user asks
    client.delete('/docker-apps/' + app['id'] + '?confirm=yeni', headers=headers['c1'])
    assert helper.calls[-1] == ('remove', app['id'], {'files': False})
    again = post(client, headers['c1'], volumes=['/data']).json()['id']
    assert ready(client, headers['c1'], again)['data_dir'] == 'docker/web'
    client.delete('/docker-apps/' + again + '?confirm=web&files=true', headers=headers['c1'])
    assert helper.calls[-1] == ('remove', again, {'files': True})


def test_site_whose_storage_an_app_uses_is_not_deleted(subs):
    client, headers, dsn, _, domain = setup(subs)
    with connect(dsn) as db:
        db.execute("UPDATE subscriptions SET limits=limits||'{\"max_subdomains\":2,\"max_sites\":3}' WHERE id=%s", (SUB['id'],))
    sub = client.post('/subscriptions/' + SUB['id'] + '/domains', headers=headers['root'],
                      json={'hostname': 'app.dock.example.test', 'kind': 'subdomain', 'runtime': 'php', 'parent_id': domain})
    assert sub.status_code in (200, 201, 202), sub.text
    settle(client, headers['root'])
    with connect(dsn) as db:
        child = str(db.execute("SELECT id FROM domains WHERE hostname='app.dock.example.test'").fetchone()['id'])
    made = post(client, headers['root'], volumes=['/data'], domain_id=child, web_port=80).json()
    app = ready(client, headers['root'], made['id'])
    assert app['files_hostname'] == 'app.dock.example.test'
    row = [d for d in client.get('/subscriptions/' + SUB['id'] + '/domains', headers=headers['root']).json()['domains']
           if d['id'] == child][0]
    assert row['docker_app'] == 'web'
    gone = client.delete('/domains/' + child + '?confirm=app.dock.example.test', headers=headers['root'])
    assert gone.status_code == 409 and 'web' in gone.text


NGINX = """services:
  nginx:
    image: nginx:alpine
    container_name: simple-nginx
    restart: unless-stopped
    ports:
      - "8080:80"
    volumes:
      - ./html:/usr/share/nginx/html:ro
"""


def test_compose_file_does_what_it_says(subs):
    client, headers, dsn, helper, domain = setup(subs)
    base = '/subscriptions/' + SUB['id'] + '/docker'
    look = lambda who, **c: client.post(base + '/preview', headers=headers[who],  # noqa: E731
                                        json={'compose': {'name': 'site', 'yaml': NGINX, **c}}).json()
    offer = listing(client, headers['c1'])                                   # what the forms show
    assert offer['port_ranges'] == [[1024, 10999], [30000, 65535]] and offer['free_ports'][0] == 8082
    seen = look('root')
    port, mount = seen['services'][0]['ports'][0], seen['services'][0]['mounts'][0]
    assert not seen['blocked'] and seen['project']['dir'] == 'docker/site' and port['host'] == 8080 and port['public']
    assert mount['rel'] == 'docker/site/html' and mount['state'] == 'new' and mount['ro']
    # a customer needs the plan's permission; the reason is on the line
    assert look('c1')['blocked'] and 'Planınız' in look('c1')['services'][0]['ports'][0]['message']
    assert client.post(base + '/compose', headers=headers['c1'], json={'name': 'site', 'yaml': NGINX}).status_code == 409
    assert client.post(base + '/preview', headers=headers['c2'], json={}).status_code == 404
    busy = look('root', yaml=NGINX.replace('8080', '9000'))['services'][0]['ports'][0]
    assert busy['message'] and busy['suggest'] == 9001
    for bad in ('443', '15000', '4190'):
        assert look('root', yaml=NGINX.replace('8080', bad))['blocked']
    for bad in ('../../..', '/etc'):
        assert look('root', yaml=NGINX.replace('./html', bad))['services'][0]['mounts'][0]['state'] == 'error'
        refused = client.post(base + '/compose', headers=headers['root'], json={'name': 'site', 'yaml': NGINX.replace('./html', bad)})
        assert refused.status_code == 422, refused.text
    made = client.post(base + '/compose', headers=headers['root'], json={'name': 'site', 'yaml': NGINX})
    assert made.status_code == 202, made.text
    app = listing(client, headers['root'])['apps'][0]
    app = ready(client, headers['root'], app['id'])
    # 8080 is used inside the server: opened on the outer address, sites keep a closed one
    assert app['ports'][0]['outer'] == 8080 and 30000 <= app['ports'][0]['host'] <= 32767
    assert app['folders'] == {'/usr/share/nginx/html': 'docker/site/html'} and app['memory_mb'] is None
    assert app['mount_opts'] == {'/usr/share/nginx/html': {'bind': True, 'ro': True, 'file': False}}
    assert client.post(base + '/compose', headers=headers['root'], json={'name': 'site', 'yaml': NGINX}).json()['changed'] == 0
    assert not look('root')['blocked']                                       # its own port is not busy
    # the data stays in the old folder: ask instead of losing sight of it
    helper.left = [['docker/site/html', 'docker/site/www']]
    move = {'name': 'site', 'yaml': NGINX.replace('./html', './www')}
    asked = client.post(base + '/compose', headers=headers['root'], json=move)
    assert asked.status_code == 409 and asked.json()['detail']['code'] == 'empty_place'
    assert client.post(base + '/compose', headers=headers['root'], json={**move, 'start_empty': True}).json()['changed'] == 1
    ready(client, headers['root'], app['id'])
    client.delete('/docker-apps/' + app['id'] + '?confirm=nginx', headers=headers['root'])
    with connect(dsn) as db:
        assert not db.execute('SELECT 1 FROM docker_stacks').fetchone()


def test_single_file_and_form_folders(subs):
    client, headers, dsn, helper, domain = setup(subs)
    body = {'volumes': ['/etc/nginx/nginx.conf', '/www'], 'folders': {'/etc/nginx/nginx.conf': './nginx.conf', '/www': 'public/www'}}
    missing = post(client, headers['c1'], **body)
    assert missing.status_code == 422 and 'nginx.conf' in missing.text
    helper.there['docker/web/nginx.conf'] = {'state': 'file', 'files': 1}
    made = post(client, headers['c1'], ports=[{'container': 81, 'host': 8088}], memory_mb=None, cpu_millis=None, **body)
    assert made.status_code == 202, made.text
    app = ready(client, headers['c1'], made.json()['id'])
    assert app['folders'] == {'/etc/nginx/nginx.conf': 'docker/web/nginx.conf', '/www': 'public/www'}
    assert app['mount_opts']['/etc/nginx/nginx.conf']['file'] and not app['mount_opts']['/www']['file']
    assert [(p['host'], p['public'], p['fixed']) for p in app['ports'] if p['container'] == 81] == [(8088, False, True)]
    base = '/subscriptions/' + SUB['id'] + '/docker'
    for rel, code in (('docker/web/x', 200), ('../x', 422), ('docker', 422), ('tmp/x', 422)):
        assert client.post(base + '/paths', headers=headers['c1'], json={'domain_id': domain, 'rel': rel}).status_code == code
    assert client.post(base + '/paths', headers=headers['c2'], json={'domain_id': domain, 'rel': 'a'}).status_code == 404


def test_compose_changes_are_not_blocked_by_the_projects_own_ports(subs):
    client, headers, dsn, helper, domain = setup(subs)
    with connect(dsn) as db:
        db.execute("UPDATE subscriptions SET limits=limits||'{\"max_public_ports\":2}' WHERE id=%s", (SUB['id'],))
    base = '/subscriptions/' + SUB['id'] + '/docker'
    text = ('services:\n  a:\n    image: nginx:alpine\n    ports: ["8090:80"]\n    volumes: ["d:/data"]\n'
            '  b:\n    image: redis:7\n    ports: ["8091:81"]\n')

    def save(yaml, name='p', previous='p'):
        body = {'name': name, 'previous': previous, 'yaml': yaml}
        seen = client.post(base + '/preview', headers=headers['c1'], json={'compose': body}).json()
        out = client.post(base + '/compose', headers=headers['c1'], json=body)
        assert out.status_code == 202 and not seen['blocked'], (out.text, seen)
        for app in listing(client, headers['c1'])['apps']:
            assert ready(client, headers['c1'], app['id'])['state'] == 'ready'
        return out.json(), {a['name']: a for a in listing(client, headers['c1'])['apps']}

    _, first = save(text)
    client.app.state.docker_apps_listening = lambda: {(8090, 'tcp'): True, (8091, 'tcp'): True}   # its own containers
    # a renamed service is the same container with the same port and files (the plan is full: 2 of 2)
    done, apps = save(text.replace('  a:', '  web:'))
    assert done['changed'] == 1 and not done['orphans'] and set(apps) == {'web', 'b'}
    assert apps['web']['id'] == first['a']['id'] and apps['web']['folders'] == first['a']['folders']
    assert apps['web']['ports'] == first['a']['ports']
    # two services swap their ports: both are stopped before either starts
    helper.calls.clear()
    text = text.replace('  a:', '  web:')
    swapped = text.replace('8090', 'X').replace('8091', '8090').replace('X', '8091')
    save(swapped)
    order = [c[0] for c in helper.calls if c[0] in ('stop', 'deploy')]
    assert order == ['stop', 'stop', 'deploy', 'deploy']
    # the project's name alone restarts nothing
    done, apps = save(swapped, name='yeni')
    assert done['changed'] == 0 and {a['stack'] for a in apps.values()} == {'yeni'}
    assert client.get(base + '/compose/yeni', headers=headers['c1']).json()['yaml'] == swapped
    # one service leaves and the other takes its port over
    helper.calls.clear()
    done, _ = save('services:\n  web:\n    image: nginx:alpine\n    ports: ["8090:80"]\n    volumes: ["d:/data"]\n', 'yeni', 'yeni')
    assert [o['name'] for o in done['orphans']] == ['b'] and ('stop', apps['b']['id']) in [c[:2] for c in helper.calls]
    # really somebody else's: say whose
    other = client.post(base + '/preview', headers=headers['c1'], json={'compose': {
        'name': 'baska', 'yaml': 'services:\n  z:\n    image: x\n    ports: ["8090:80"]\n'}}).json()
    assert other['blocked'] and '“web”' in other['services'][0]['ports'][0]['message']
