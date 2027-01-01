"""Scheduled tasks: validation, containment rules, scope, sync calls."""
import json
import types
import uuid

import pytest

import threading
import time

from database import connect
from tests.test_subscription_api import create_sub, settle, subs  # noqa: F401
import cron_api


def test_schedule_validation():
    good = ['*/5 * * * *', '0 3 * * 1-5', '@daily', '0 0 31 12 7', '15,45 8-18 * * *']
    bad = ['60 * * * *', '* * * *', '*/0 * * * *', '5-1 * * * *', '; rm -rf /',
           '* * * * * echo', '@reboot']
    assert all(cron_api.valid_schedule(x) for x in good)
    assert not any(cron_api.valid_schedule(x) for x in bad)


def test_cron_url_jobs_for_php_and_scope(subs):
    client, headers, dsn, _ = subs
    sub = create_sub(client, headers['root'], hostname='cron.example.test', owner='u-c1')
    settle(client, headers['root'])
    calls = []
    client.app.state.cron_helper = lambda *a: calls.append(a) or True
    sid = sub['site_id']
    ok = client.post('/sites/' + sid + '/cron', headers=headers['c1'], json={
        'kind': 'url', 'schedule': '*/15 * * * *', 'host': 'cron.example.test',
        'target': '/wp-cron.php?doing_wp_cron', 'description': 'WP cron'})
    assert ok.status_code == 201, ok.text
    job = ok.json()
    assert job['applied'] and calls[-1] == ('sync',)
    # a PHP site never gets a shell command; foreign hosts and odd paths are refused
    assert client.post('/sites/' + sid + '/cron', headers=headers['c1'], json={
        'kind': 'command', 'schedule': '@daily', 'target': 'id'}).status_code == 422
    assert client.post('/sites/' + sid + '/cron', headers=headers['c1'], json={
        'kind': 'url', 'schedule': '@daily', 'host': 'evil.test', 'target': '/'}).status_code == 422
    assert client.post('/sites/' + sid + '/cron', headers=headers['c1'], json={
        'kind': 'url', 'schedule': '@daily', 'host': 'cron.example.test',
        'target': '/x y'}).status_code == 422
    assert client.post('/sites/' + sid + '/cron', headers=headers['c1'], json={
        'kind': 'url', 'schedule': '* * *', 'host': 'cron.example.test',
        'target': '/'}).status_code == 422
    # listing, scope, update, run, delete
    listed = client.get('/subscriptions/' + sub['id'] + '/cron', headers=headers['c1']).json()
    assert [j['id'] for j in listed['jobs']] == [job['id']]
    assert listed['sites'][0]['hosts'] == ['cron.example.test'] and not listed['sites'][0]['commands']
    assert client.get('/subscriptions/' + sub['id'] + '/cron', headers=headers['c2']).status_code == 404
    assert client.patch('/cron/' + job['id'], headers=headers['c2'], json={'enabled': False}).status_code == 404
    off = client.patch('/cron/' + job['id'], headers=headers['r1'], json={'enabled': False})
    assert off.status_code == 200 and off.json()['enabled'] is False
    assert client.post('/cron/' + job['id'] + '/run', headers=headers['c1']).status_code == 202
    assert client.delete('/cron/' + job['id'], headers=headers['c1']).json()['status'] == 'deleted'
    with connect(dsn) as db:
        assert db.execute('SELECT count(*) AS n FROM site_cron_jobs').fetchone()['n'] == 0
        types = {r['type'] for r in db.execute(
            "SELECT type FROM auth_events WHERE type LIKE 'cron_%'").fetchall()}
    assert {'cron_create', 'cron_update', 'cron_run', 'cron_delete'} <= types


def test_concurrent_creates_cannot_pass_the_plan_limit(subs):
    client, headers, dsn, _ = subs
    sub = create_sub(client, headers['root'], hostname='race.example.test', owner='u-c1')
    settle(client, headers['root'])
    client.app.state.cron_helper = lambda *a: True
    with connect(dsn) as db:
        db.execute("UPDATE subscriptions SET limits=limits||'{\"max_cron\":1}' WHERE id=%s", (sub['id'],))
    codes = []

    def create():
        codes.append(client.post('/sites/' + sub['site_id'] + '/cron', headers=headers['c1'], json={
            'kind': 'url', 'schedule': '@daily', 'host': 'race.example.test', 'target': '/'}).status_code)
    # Hold the row back until every request has read the count (or waits for the lock).
    with connect(dsn) as gate:
        gate.execute('LOCK TABLE site_cron_jobs IN SHARE ROW EXCLUSIVE MODE')
        threads = [threading.Thread(target=create) for _ in range(4)]
        for t in threads:
            t.start()
        time.sleep(1)
    for t in threads:
        t.join()
    assert sorted(codes) == [201, 409, 409, 409]


def test_cron_runner_validation_matches_api():
    import importlib.machinery
    import importlib.util
    from pathlib import Path
    path = Path(__file__).resolve().parents[3] / 'ops' / 'cloudpanel-cron.py'
    loader = importlib.machinery.SourceFileLoader('katman_cron', str(path))
    spec = importlib.util.spec_from_loader('katman_cron', loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    for text in ('*/5 * * * *', '@daily', '60 * * * *', '; rm', '* * * * * x'):
        assert mod.valid_schedule(text) == cron_api.valid_schedule(text), text
    assert mod.PATH_RE.match('/wp-cron.php?doing_wp_cron') and not mod.PATH_RE.match('/a b')


def test_php_cli_jobs_validation(subs):
    client, headers, dsn, _ = subs
    sub = create_sub(client, headers['root'], hostname='phpcron.example.test', owner='u-c1')
    settle(client, headers['root'])
    client.app.state.cron_helper = lambda *a: True
    sid = sub['site_id']
    ok = client.post('/sites/' + sid + '/cron', headers=headers['c1'], json={
        'kind': 'php', 'schedule': '@hourly', 'host': 'phpcron.example.test',
        'target': 'wp-cron.php'})
    assert ok.status_code == 201, ok.text
    for bad in ('../secret.php', 'a/../../b.php', '/abs.php', 'x.sh', 'a b.php'):
        assert client.post('/sites/' + sid + '/cron', headers=headers['c1'], json={
            'kind': 'php', 'schedule': '@hourly', 'host': 'phpcron.example.test',
            'target': bad}).status_code == 422, bad
    listed = client.get('/subscriptions/' + sub['id'] + '/cron', headers=headers['c1']).json()
    assert listed['sites'][0]['php_cli'] is True


def test_runner_reads_only_the_sites_own_pool(tmp_path):
    import importlib.machinery
    import importlib.util
    from pathlib import Path
    path = Path(__file__).resolve().parents[3] / 'ops' / 'cloudpanel-cron.py'
    loader = importlib.machinery.SourceFileLoader('katman_cron2', str(path))
    spec = importlib.util.spec_from_loader('katman_cron2', loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    pools = tmp_path / '8.3' / 'fpm' / 'pool.d'
    pools.mkdir(parents=True)
    (pools / 'other.conf').write_text('user = ksother\nphp_admin_value[open_basedir] = /tmp\n')
    (pools / 'mine.conf').write_text('[mine]\nuser = ks0d30fdca553b4c75b6\n'
                                     'php_admin_value[open_basedir] = /home/ks0d30fdca553b4c75b6/htdocs\n'
                                     'php_admin_flag[log_errors] = On\n; php_admin_value[x] = y\n')
    mod.PHP_ROOT = str(tmp_path)
    assert mod.pool_settings('8.3', 'ks0d30fdca553b4c75b6') == [
        ('open_basedir', '/home/ks0d30fdca553b4c75b6/htdocs'), ('log_errors', 'On')]
    import pytest
    with pytest.raises(mod.Failure):
        mod.pool_settings('8.3', 'ksmissing')
    for bad in ('../x.php', 'a/../b.php', '/x.php'):
        assert not mod.PHP_PATH_RE.match(bad)


def load_runner(name):
    import importlib.machinery
    import importlib.util
    from pathlib import Path
    path = Path(__file__).resolve().parents[3] / 'ops' / 'cloudpanel-cron.py'
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    mod = importlib.util.module_from_spec(importlib.util.spec_from_loader(name, loader))
    loader.exec_module(mod)
    return mod


@pytest.mark.parametrize('kind,site_kind', [('command', 'python'), ('command', 'node'), ('php', 'php'), ('url', 'php')])
def test_suspended_subscription_runs_no_job(tmp_path, monkeypatch, kind, site_kind):
    mod = load_runner('katman_cron_suspended')
    job = {'enabled': True, 'state': 'ready', 'suspended': True, 'kind': kind,
           'site_kind': site_kind, 'site_id': str(uuid.uuid4()), 'host': 'a.example.test',
           'host_ok': True, 'target': '/x.php'}
    saved, started = [], []
    monkeypatch.setattr(mod, 'LOCK_DIR', tmp_path / 'locks')
    monkeypatch.setattr(mod, 'load_job', lambda _: job)
    monkeypatch.setattr(mod, 'save', lambda _id, status, *rest: saved.append((status, rest[-1])))
    monkeypatch.setattr(mod, 'fetch', lambda *a: started.append('url') or (200, ''))
    monkeypatch.setattr(mod, 'run_php', lambda j: started.append('php') or (0, ''))
    if site_kind != 'php':
        def helper(argv, **options):
            started.append('command')
            assert argv[1:] == ['cron', job['site_id']] and options['input'] == job['target'].encode()
            return types.SimpleNamespace(stdout=b'{"status":"ok","exit":0,"output":""}')
        monkeypatch.setattr(mod, 'subprocess', types.SimpleNamespace(run=helper, TimeoutExpired=TimeoutError))
    assert mod.run(str(uuid.uuid4()))['status'] == 'skipped'
    assert saved == [('skipped', 'subscription is suspended')] and not started
    job['suspended'] = False
    mod.run(str(uuid.uuid4()))
    assert started == [kind]


def test_suspension_change_resyncs_the_crontab(monkeypatch):
    import time
    import types
    import subscription_api
    calls = []
    monkeypatch.delenv('CONTROL_SUSPEND_APPLY', raising=False)

    def run(args, **kwargs):
        calls.append(args[2:])
        return types.SimpleNamespace(returncode=1 if args[2] == subscription_api.CRON_HELPER else 0)

    monkeypatch.setattr(subscription_api.subprocess, 'run', run)
    # A failed cron sync is logged; it does not change the web result.
    assert subscription_api.default_suspend_apply() is True
    # Docker applications are stopped/started from a thread: its place varies.
    apps = ['/usr/local/sbin/cloudpanel-apps', 'reconcile']
    deadline = time.time() + 5
    while apps not in calls and time.time() < deadline:
        time.sleep(0.01)
    assert apps in calls
    assert [call for call in calls if call != apps] == [
        ['/usr/local/sbin/cloudpanel-cron', 'sync'], [subscription_api.SUSPEND_HELPER, 'apply']]


def test_crontab_follows_suspend_and_resume(subs, tmp_path, monkeypatch):
    client, headers, dsn, _ = subs
    sub = create_sub(client, headers['root'], hostname='cronsusp.example.test', owner='u-c1')
    settle(client, headers['root'])
    client.app.state.cron_helper = lambda *a: True
    job = client.post('/sites/' + sub['site_id'] + '/cron', headers=headers['c1'], json={
        'kind': 'url', 'schedule': '@daily', 'host': 'cronsusp.example.test',
        'target': '/x.php'}).json()
    mod = load_runner('katman_cron_sync')

    def psql(sql):
        with connect(dsn) as db:
            value = next(iter(db.execute(sql).fetchone().values()))
        return value if isinstance(value, str) else json.dumps(value)

    monkeypatch.setattr(mod, 'psql', psql)
    monkeypatch.setattr(mod, 'LOCK_DIR', tmp_path / 'locks')
    monkeypatch.setattr(mod, 'CRON_FILE', tmp_path / 'cron')
    client.app.state.suspend_apply = lambda: bool(mod.sync())
    mod.sync()
    assert job['id'] in mod.CRON_FILE.read_text()
    path = '/subscriptions/' + sub['id']
    assert client.post(path + '/suspend', headers=headers['root']).status_code == 200
    assert job['id'] not in mod.CRON_FILE.read_text()
    assert mod.load_job(job['id'])['suspended'] is True
    assert client.post(path + '/resume', headers=headers['root']).status_code == 200
    assert job['id'] in mod.CRON_FILE.read_text()
    assert mod.load_job(job['id'])['suspended'] is False
