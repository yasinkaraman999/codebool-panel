"""Changing the type of an existing address: who may, what is asked of the
server, what is refused (site_type_api.py)."""
import pytest

import site_type_api
import subscription_api
from database import connect
from tests.test_subscription_api import create_domain, settle, small_sub, subs  # noqa: F401


class Helper:
    """Does in the registry what cloudpanel-site-type does on the server."""
    def __init__(self, dsn):
        self.dsn, self.calls, self.answer = dsn, [], {'status': 'ok'}

    def __call__(self, site_id):
        with connect(self.dsn) as db:
            row = db.execute("SELECT * FROM site_type_switches WHERE site_id=%s AND status='running'", (site_id,)).fetchone()
            self.calls.append((row['from_kind'], row['to_kind'], row['version']))
            if self.answer is None:
                return None
            done = self.answer['status'] == 'ok'
            db.execute("UPDATE site_type_switches SET status=%s,message=%s WHERE id=%s",
                       ('done' if done else 'failed', self.answer.get('message'), row['id']))
            db.execute("UPDATE jobs SET status=%s WHERE site_id=%s AND operation='switch-site-type'",
                       ('succeeded' if done else 'failed', site_id))
            if done:
                db.execute('UPDATE sites SET kind=%s WHERE id=%s', (row['to_kind'], site_id))
        return self.answer


@pytest.fixture
def site(subs, monkeypatch):  # noqa: F811
    client, headers, dsn, _ = subs
    monkeypatch.setattr(subscription_api, 'node_majors', lambda: [26, 24])
    monkeypatch.setattr(subscription_api, 'python_versions', lambda: ['3.14', '3.13'])
    monkeypatch.setattr(subscription_api.dotnet_rules, 'installed', lambda: {'10.0': []})
    monkeypatch.setattr(subscription_api.php_version_api, 'installed_versions', lambda: ['8.3', '8.4'])
    sub = small_sub(client, headers['root'])
    settle(client, headers['root'])
    made = create_domain(client, headers['root'], sub['id'], 'tur.example.test', runtime='php')
    assert made.status_code == 201, made.text
    settle(client, headers['root'])
    with connect(dsn) as db:
        row = db.execute("SELECT id,site_id FROM domains WHERE hostname='tur.example.test'").fetchone()
    helper = client.app.state.site_type_helper = Helper(dsn)
    return client, headers, dsn, '/domains/%s/site-type' % row['id'], str(row['site_id']), helper


def test_there_and_back(site):
    client, headers, dsn, url, site_id, helper = site
    root = headers['root']
    seen = client.get(url, headers=root).json()
    assert seen['runtime'] == 'php' and seen['blocked'] is None
    assert [(x['value'], x['default'], x['returning']) for x in seen['types']] == [('node', '26', False), ('python', '3.14', False), ('dotnet', None, False), ('docker', None, False)]
    assert client.post(url, headers=root, json={'runtime': 'node', 'version': '24'}).json()['version'] == '24'
    with connect(dsn) as db:
        row = db.execute('SELECT runtime_version,container_ram_mb FROM sites WHERE id=%s', (site_id,)).fetchone()
        assert row['runtime_version'] == '24' and row['container_ram_mb']
        db.execute('INSERT INTO site_node_apps(site_id,node_major,port) VALUES(%s,24,3000)', (site_id,))
        db.execute("UPDATE site_php_settings SET php_version='8.4' WHERE site_id=%s", (site_id,))
    # The version the site had before is offered first.
    assert [(x['value'], x['default'], x['returning']) for x in client.get(url, headers=root).json()['types']] == [('php', '8.4', True), ('python', '3.14', False), ('dotnet', None, False), ('docker', None, False)]
    assert client.post(url, headers=root, json={'runtime': 'php'}).json()['version'] == '8.4'
    assert client.post(url, headers=root, json={'runtime': 'python', 'version': '3.9'}).status_code == 422
    assert client.post(url, headers=root, json={'runtime': 'python', 'version': '3.13'}).json()['version'] == '3.13'
    assert helper.calls == [('php', 'node', '24'), ('node', 'php', '8.4'), ('php', 'python', '3.13')]


def test_a_node_site_gets_php_settings(site):
    client, headers, dsn, url, site_id, _ = site
    with connect(dsn) as db:
        db.execute("UPDATE sites SET kind='node' WHERE id=%s", (site_id,))
        db.execute('DELETE FROM site_php_settings WHERE site_id=%s', (site_id,))
    assert client.post(url, headers=headers['root'], json={'runtime': 'php', 'version': '8.4'}).status_code == 200
    with connect(dsn) as db:
        assert db.execute('SELECT php_version FROM site_php_settings WHERE site_id=%s', (site_id,)).fetchone()['php_version'] == '8.4'


def test_a_failure_is_told_and_can_be_tried_again(site):
    client, headers, _, url, _, helper = site
    helper.answer = {'status': 'error', 'code': 'vhost', 'message': 'nginx kabul etmedi'}
    answer = client.post(url, headers=headers['root'], json={'runtime': 'node'})
    assert answer.status_code == 409 and 'nginx kabul etmedi' in answer.json()['detail'] and 'eski halinde' in answer.json()['detail']
    seen = client.get(url, headers=headers['root']).json()
    assert seen['runtime'] == 'php' and seen['blocked'] is None and seen['last']['status'] == 'failed'
    helper.answer = {'status': 'ok'}
    assert client.post(url, headers=headers['root'], json={'runtime': 'node'}).status_code == 200


def test_an_unknown_result_keeps_the_site_locked(site):
    client, headers, _, url, _, helper = site
    helper.answer = None                                    # still running, or nobody knows
    assert client.post(url, headers=headers['root'], json={'runtime': 'node'}).status_code == 502
    assert 'işlem sürüyor' in client.get(url, headers=headers['root']).json()['blocked']
    assert client.post(url, headers=headers['root'], json={'runtime': 'node'}).status_code == 409


def test_only_staff(site):
    client, headers, _, url, _, helper = site
    for call in (client.get(url, headers=headers['c1']), client.post(url, headers=headers['c1'], json={'runtime': 'node'})):
        assert call.status_code == 403
    assert client.get(url, headers=headers['c2']).status_code in (403, 404)
    assert helper.calls == []


def test_refusals(site, monkeypatch):
    client, headers, dsn, url, site_id, helper = site
    root = headers['root']
    post = lambda **body: client.post(url, headers=root, json=body)  # noqa: E731
    assert post(runtime='php').status_code == 422 and post(runtime='ruby').status_code == 422
    assert post(runtime='node', version='18').status_code == 422 and post(runtime='dotnet', version='10.0').status_code == 422

    def refused(change, back, word):
        with connect(dsn) as db:
            db.execute(change, (site_id,))
        assert word in client.get(url, headers=root).json()['blocked'] and post(runtime='node').status_code == 409
        with connect(dsn) as db:
            db.execute(back, (site_id,))
    refused("UPDATE domains SET status='suspended' WHERE site_id::text=%s", "UPDATE domains SET status='active' WHERE site_id::text=%s", 'askıda')
    refused("INSERT INTO jobs(id,operation,status,site_id) VALUES('j1','deploy-release','running',%s)",
            "DELETE FROM jobs WHERE id='j1' AND site_id=%s", 'sürüyor')
    monkeypatch.setattr(subscription_api, 'node_majors', lambda: [])
    assert post(runtime='node').status_code == 409
    assert helper.calls == []


def test_to_dotnet_without_a_version(site, monkeypatch):
    client, headers, dsn, url, site_id, helper = site
    root = headers['root']
    assert client.post(url, headers=root, json={'runtime': 'dotnet'}).json() == {'status': 'ok', 'runtime': 'dotnet', 'version': ''}
    assert helper.calls == [('php', 'dotnet', None)]
    with connect(dsn) as db:
        db.execute('INSERT INTO site_dotnet_apps(site_id,port) VALUES(%s,3000)', (site_id,))
    assert client.post(url, headers=root, json={'runtime': 'python'}).status_code == 200
    seen = {item['value']: item for item in client.get(url, headers=root).json()['types']}
    assert seen['dotnet']['returning'] is True and seen['dotnet']['versions'] == []
    monkeypatch.setattr(subscription_api.dotnet_rules, 'installed', lambda: {})
    answer = client.post(url, headers=root, json={'runtime': 'dotnet'})
    assert answer.status_code == 409 and '.NET' in answer.json()['detail']


def test_the_application_limit_counts_the_new_type(site):
    client, headers, dsn, url, _, _ = site
    with connect(dsn) as db:
        db.execute("UPDATE subscriptions SET limits=limits||'{\"max_apps\":0}'")
    seen = client.get(url, headers=headers['root']).json()['types'][0]
    assert seen['allowed'] is False and seen['reason']
    assert client.post(url, headers=headers['root'], json={'runtime': 'node'}).status_code == 409


def test_what_is_switched_off_is_listed(site):
    client, headers, dsn, url, site_id, _ = site
    with connect(dsn) as db:
        db.execute("INSERT INTO domain_web_rules(domain_id,workdir) SELECT id,'/public' FROM domains WHERE site_id::text=%s"
                   " ON CONFLICT (domain_id) DO UPDATE SET workdir='/public'", (site_id,))
    seen = client.get(url, headers=headers['root']).json()['affected']
    assert seen == {'cron': 0, 'workers': 0, 'git': False, 'release': False, 'workdir': '/public', 'rewrite': False, 'databases': 0}


def test_no_answer_from_the_server_is_not_a_success(monkeypatch):
    def broken(*args, **kwargs):
        raise OSError
    monkeypatch.setattr(site_type_api.subprocess, 'run', broken)
    assert site_type_api.invoke('x') is None


class Docker:
    """What cloudpanel-site-type docker would find in the registry."""
    def __init__(self, dsn):
        self.dsn, self.seen, self.answers = dsn, [], []

    def __call__(self, site_id):
        with connect(self.dsn) as db:
            row = db.execute('SELECT d.docker_mode,a.name,a.web_port FROM domains d LEFT JOIN docker_apps a ON a.domain_id=d.id'
                             ' WHERE d.site_id::text=%s', (site_id,)).fetchone()
        self.seen.append((row['docker_mode'], row['name'], row['web_port']))
        return self.answers.pop(0) if self.answers else {'status': 'ok'}


def add_app(dsn, site_id, name='kuma', ports=(3001,), bound=False):
    import json
    from uuid import uuid4
    with connect(dsn) as db:
        d = db.execute('SELECT id,subscription_id FROM domains WHERE site_id::text=%s', (site_id,)).fetchone()
        app_id = str(uuid4())
        db.execute("INSERT INTO docker_apps(id,subscription_id,name,image,ports,web_port,domain_id,state) VALUES(%s,%s,%s,'x:1',%s,%s,%s,'ready')",
                   (app_id, str(d['subscription_id']), name,
                    json.dumps([{'container': n, 'proto': 'tcp', 'host': 40000 + n % 1000, 'public': False} for n in ports]),
                    ports[0] if bound else None, str(d['id']) if bound else None))
    return app_id


def test_docker_as_the_type(site):
    client, headers, dsn, url, site_id, helper = site
    root, docker = headers['root'], Docker(dsn)
    client.app.state.site_docker_helper = docker
    bind = url.replace('site-type', 'docker-app')
    listed = lambda: next(d for d in client.get('/domains?page_size=100', headers=root).json()['domains'] if d['hostname'] == 'tur.example.test')  # noqa: E731
    assert client.post(url, headers=root, json={'runtime': 'docker'}).json()['runtime'] == 'docker'
    assert docker.seen == [(True, None, None)] and helper.calls == []        # the site below is not converted
    seen = client.get(url, headers=root).json()
    assert (seen['runtime'], seen['base'], seen['docker_app']) == ('docker', 'php', None)
    assert [x['value'] for x in seen['types']] == ['php', 'node', 'python', 'dotnet']
    assert (listed()['docker_mode'], listed()['docker_app'], listed()['runtime']) == (True, None, 'php')
    app_id = add_app(dsn, site_id, ports=(80, 443))
    assert client.post(bind, headers=root, json={'app_id': app_id}).status_code == 422      # which of the two?
    assert client.post(bind, headers=root, json={'app_id': app_id, 'web_port': 81}).status_code == 422
    assert client.post(bind, headers=headers['c2'], json={'app_id': app_id, 'web_port': 80}).status_code == 404
    assert client.post(bind, headers=root, json={'app_id': app_id, 'web_port': 443}).json() == {'status': 'ok', 'app': 'kuma'}
    assert docker.seen[-1] == (True, 'kuma', 443) and listed()['docker_app_id'] == app_id
    assert client.post(bind, headers=root, json={'app_id': app_id}).status_code == 409
    with connect(dsn) as db:                                                 # deleted: the type stays
        db.execute('UPDATE docker_apps SET domain_id=NULL WHERE id=%s', (app_id,))
    assert client.get(url, headers=root).json()['runtime'] == 'docker'
    client.post(bind, headers=root, json={'app_id': app_id})
    assert client.post(url, headers=root, json={'runtime': 'php'}).status_code == 200
    assert docker.seen[-1] == (False, None, None) and helper.calls == []
    with connect(dsn) as db:
        assert db.execute('SELECT count(*) AS n FROM docker_apps WHERE id=%s', (app_id,)).fetchone()['n'] == 1
    assert client.get(url, headers=root).json()['runtime'] == 'php'


def test_from_docker_to_another_type(site):
    client, headers, dsn, url, site_id, helper = site
    root, docker = headers['root'], Docker(dsn)
    client.app.state.site_docker_helper = docker
    add_app(dsn, site_id, bound=True)                                        # bound only: the type below was never left
    assert client.get(url, headers=root).json()['runtime'] == 'docker'
    helper.answer = {'status': 'error', 'code': 'vhost', 'message': 'nginx'}
    assert client.post(url, headers=root, json={'runtime': 'node'}).status_code == 409
    assert docker.seen[-1] == (False, 'kuma', 3001)                          # back as it was
    helper.answer = {'status': 'ok'}
    assert client.post(url, headers=root, json={'runtime': 'node'}).json()['version'] == '26'
    assert helper.calls[-1] == ('php', 'node', '26') and docker.seen[-1] == (False, None, None)


def test_docker_refusals(site):
    client, headers, dsn, url, site_id, _ = site
    root, docker = headers['root'], Docker(dsn)
    client.app.state.site_docker_helper = docker
    docker.answers = [{'status': 'error', 'message': 'nginx kabul etmedi'}]
    answer = client.post(url, headers=root, json={'runtime': 'docker'})
    assert answer.status_code == 502 and 'nginx kabul etmedi' in answer.json()['detail']
    assert docker.seen == [(True, None, None), (False, None, None)] and client.get(url, headers=root).json()['runtime'] == 'php'
    assert client.post(url, headers=headers['c1'], json={'runtime': 'docker'}).status_code == 403
    with connect(dsn) as db:
        db.execute("UPDATE subscriptions SET limits=limits||'{\"max_containers\":0}'")
    seen = next(x for x in client.get(url, headers=root).json()['types'] if x['value'] == 'docker')
    assert seen['allowed'] is False and client.post(url, headers=root, json={'runtime': 'docker'}).status_code == 409
