"""Commands and always-running jobs: who may, what is stored, what is refused."""
from database import connect
from tests.test_subscription_api import create_domain, create_sub, settle, subs  # noqa: F401


class Helper:
    def __init__(self):
        self.calls, self.failed = [], []

    def __call__(self, verb, payload=None):
        self.calls.append((verb, payload))
        if verb == 'apply':
            return {'status': 'ok', 'failed': [dict(item) for item in self.failed]}
        if verb == 'start' and payload['args'] == 'mesgul':
            return {'status': 'error', 'code': 'busy', 'message': 'Bu sitede bir komut zaten çalışıyor'}
        return {'status': 'ok', 'run': None, 'folders': [{'path': '', 'artisan': True, 'composer': True}], 'workers': []}


def test_commands_and_workers(subs):  # noqa: F811
    client, headers, dsn, _ = subs
    sub = create_sub(client, headers['root'], hostname='laravel.example.test', owner='u-c1')
    settle(client, headers['root'])
    helper = client.app.state.tasks_helper = Helper()
    with connect(dsn) as db:
        row = db.execute('SELECT id,site_id FROM domains WHERE subscription_id=%s', (sub['id'],)).fetchone()
    url = '/domains/%s' % row['id']
    c1, c2 = headers['c1'], headers['c2']
    assert client.get(url + '/commands', headers=c1).json()['folders'][0]['artisan']
    body = {'tool': 'artisan', 'args': 'php artisan migrate --password=gizli'}
    assert client.post(url + '/commands', headers=c1, json=body).status_code == 202
    assert helper.calls[-1][0] == 'start' and helper.calls[-1][1]['site'] == str(row['site_id'])
    with connect(dsn) as db:
        assert 'gizli' not in str(db.execute("SELECT to_jsonb(e)::text AS row FROM auth_events e").fetchall())
    assert client.post(url + '/commands', headers=c1, json=dict(body, args='mesgul')).status_code == 409
    for bad in (dict(body, args='a && b'), dict(body, folder='/../x'), dict(body, tool='sh')):
        assert client.post(url + '/commands', headers=c1, json=bad).status_code == 422, bad
    for method, path in (('get', '/commands'), ('delete', '/commands')):
        assert getattr(client, method)(url + path, headers=c2).status_code == 404
    assert client.post(url + '/workers', headers=c2, json={'args': 'queue:work'}).status_code == 404

    made = client.post(url + '/workers', headers=c1, json={'args': 'queue:work', 'processes': 2})
    assert made.status_code == 201, made.text
    one = url + '/workers/' + made.json()['id']
    assert client.patch(one, headers=c1, json={'enabled': False}).status_code == 200
    seen = client.get(url + '/commands', headers=c1).json()['workers'][0]
    assert (seen['enabled'], seen['processes'], seen['args']) == (False, 2, 'queue:work')
    assert client.delete(one, headers=c2).status_code == 404
    for _ in range(4):
        assert client.post(url + '/workers', headers=c1, json={'args': 'queue:work'}).status_code == 201
    assert client.post(url + '/workers', headers=c1, json={'args': 'queue:work'}).status_code == 409
    assert client.delete(one, headers=c1).status_code == 200
