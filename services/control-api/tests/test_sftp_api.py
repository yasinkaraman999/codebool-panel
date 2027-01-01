"""SFTP accounts: who may open one, what is stored, what is shown."""
from database import connect
from tests.test_subscription_api import create_sub, settle, subs  # noqa: F401

KEY = 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIJ1c0l0c0l0c0l0c0l0c0l0c0l0c0l0c0l0c0l0c0l0c me@pc'


class Helper:
    def __init__(self):
        self.calls, self.answer = [], {'status': 'ok', 'failed': []}

    def __call__(self, verb, payload=None):
        self.calls.append(verb)
        return self.answer if verb == 'apply' else {'status': 'ok', 'entries': [], 'fingerprint': 'SHA256:x'}


def setup(subs):  # noqa: F811
    client, headers, dsn, _ = subs
    sub = create_sub(client, headers['root'], hostname='files.example.test', owner='u-c1')
    settle(client, headers['root'])
    helper = client.app.state.sftp_helper = Helper()
    with connect(dsn) as db:
        domain = str(db.execute('SELECT id FROM domains WHERE subscription_id=%s', (sub['id'],)).fetchone()['id'])
    return client, headers, dsn, helper, '/domains/' + domain + '/sftp', sub


def test_closed_until_the_plan_allows_it(subs):  # noqa: F811
    client, headers, dsn, helper, url, sub = setup(subs)
    seen = client.get(url, headers=headers['c1']).json()
    assert seen['limit'] == 0 and seen['can_add'] is False and seen['name_prefix'] == 'files_'
    assert client.post(url, headers=headers['c1'], json={'name': 'ajans'}).status_code == 409
    assert client.post(url, headers=headers['r1'], json={'name': 'ajans'}).status_code == 409
    assert client.get(url, headers=headers['c2']).status_code == 404
    assert client.post(url, headers=headers['c2'], json={'name': 'ajans'}).status_code == 404
    # the superadmin is not bound by the plan; the customer is, with one allowed
    assert client.post(url, headers=headers['root'], json={'name': 'admin'}).status_code == 201
    with connect(dsn) as db:
        db.execute("UPDATE subscriptions SET limits=limits||'{\"max_ftp_users\":2}' WHERE id=%s", (sub['id'],))
    assert client.post(url, headers=headers['c1'], json={'name': 'ajans'}).status_code == 201
    assert client.post(url, headers=headers['c1'], json={'name': 'diger'}).status_code == 409


def test_password_is_shown_once_and_stored_as_a_hash(subs):  # noqa: F811
    client, headers, dsn, helper, url, _ = setup(subs)
    made = client.post(url, headers=headers['root'], json={'name': 'ajans', 'days': 7, 'allow_from': ['203.0.113.7']}).json()
    assert made['name'] == 'files_ajans' and len(made['password']) == 20
    with connect(dsn) as db:
        row = db.execute('SELECT * FROM sftp_accounts').fetchone()
    assert row['password_hash'].startswith('$6$') and made['password'] not in str(row) and row['expires_at']
    listed = client.get(url, headers=headers['root'])
    assert '$6$' not in listed.text and made['password'] not in listed.text
    assert listed.json()['accounts'][0]['allow_from'] == ['203.0.113.7']
    again = client.post(url + '/' + made['id'] + '/password', headers=headers['root']).json()
    assert again['password'] != made['password']
    assert client.post(url, headers=headers['root'], json={'name': 'ajans'}).status_code == 409


def test_keys_changes_and_delete(subs):  # noqa: F811
    client, headers, dsn, helper, url, _ = setup(subs)
    post = lambda **body: client.post(url, headers=headers['root'], json=body)  # noqa: E731
    for bad in ('-----BEGIN OPENSSH PRIVATE KEY-----', 'ssh-rsa AAAA', 'command="sh" ' + KEY, KEY + '\n' + KEY):
        assert post(name='dev', public_key=bad).status_code == 422, bad
    assert post(name='Dev').status_code == 422
    assert post(name='dev', allow_from=['x']).status_code == 422
    made = post(name='dev', public_key=KEY).json()
    assert made['password'] is None
    one = url + '/' + made['id']
    # without a password the key cannot be taken away
    assert client.patch(one, headers=headers['root'], json={'public_key': ''}).status_code == 422
    assert client.patch(one, headers=headers['root'], json={'enabled': False, 'days': 0}).status_code == 200
    account = client.get(url, headers=headers['root']).json()['accounts'][0]
    assert account['enabled'] is False and account['has_key'] and account['expires_at'] is None
    assert client.delete(one, headers=headers['c2']).status_code == 404
    assert client.delete(one, headers=headers['root']).status_code == 200
    assert client.get(url, headers=headers['root']).json()['accounts'] == []


def test_an_account_the_server_refused_is_not_kept(subs):  # noqa: F811
    client, headers, dsn, helper, url, _ = setup(subs)
    helper.answer = {'status': 'ok', 'failed': [{'name': 'files_ajans', 'code': 'mount'}]}
    assert client.post(url, headers=headers['root'], json={'name': 'ajans'}).status_code == 502
    with connect(dsn) as db:
        assert db.execute('SELECT count(*)::int AS n FROM sftp_accounts').fetchone()['n'] == 0
