"""Backup manager API: Yedekle options, Çizelge/Ayarlar, chain-aware Sil,
run-level restore and contents. Mounted on a throwaway app with a fake
repository, a small fake database and injected helper runners."""
import json
import sys
from pathlib import Path

import pytest
from fastapi import FastAPI, HTTPException, Request
from fastapi.testclient import TestClient

ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / 'services' / 'control-api'))
sys.path.insert(0, str(ROOT / 'tests'))

from backup_api import install_backups, is_site_artifact  # noqa: E402
from test_backup_restore_api import (  # noqa: E402
    FakeRepo, ImmediateExecutor, USERS, R1, R3, S1, S2, artifact)

FULL = '55555555-5555-4555-8555-555555555555'
INCR = '66666666-6666-4666-8666-666666666666'


class Result:
    def __init__(self, rows=None, rowcount=0):
        self.rows = rows or []
        self.rowcount = rowcount

    def fetchone(self):
        return self.rows[0] if self.rows else None

    def fetchall(self):
        return list(self.rows)


class FakeDB:
    """Just the statements the manager routes issue."""

    def __init__(self):
        self.runs = {
            FULL: {'id': FULL, 'status': 'succeeded', 'snapshot': '20261207T010000Z',
                   'chain_id': '20261207T010000Z', 'started_at': '2026-12-07T01:00:00Z',
                   'comment': 'ilk', 'backup_type': 'full', 'actor_id': 'u-root', 'pruned_at': None},
            INCR: {'id': INCR, 'status': 'succeeded', 'snapshot': '20261207T020000Z',
                   'chain_id': '20261207T010000Z', 'started_at': '2026-12-07T02:00:00Z',
                   'comment': None, 'backup_type': 'incremental', 'actor_id': 'u-root',
                   'pruned_at': None},
        }
        self.inserted = []
        self.jobs = []

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def execute(self, sql, params=()):
        if 'pg_advisory_xact_lock' in sql:
            return Result()
        if sql.startswith('SELECT * FROM backup_runs WHERE id=%s'):
            row = self.runs.get(params[0])
            return Result([dict(row)] if row else [])
        if sql.startswith('SELECT id FROM backup_runs WHERE'):
            return Result([row for row in self.runs.values() if row['status'] in ('queued', 'running')][:1])
        if sql.startswith('INSERT INTO backup_runs'):
            run_id, actor, kind, comment, options = params
            self.inserted.append({'id': run_id, 'type': kind, 'comment': comment,
                                  'options': json.loads(options)})
            self.runs[run_id] = {'id': run_id, 'status': 'queued', 'snapshot': None,
                                 'chain_id': None, 'actor_id': actor, 'pruned_at': None}
            return Result()
        if sql.startswith('INSERT INTO jobs'):
            self.jobs.append(params)
            return Result()
        if 'WHERE chain_id=%s AND snapshot > %s' in sql:
            chain, snapshot = params
            rows = [dict(row) for row in self.runs.values()
                    if row.get('chain_id') == chain and (row.get('snapshot') or '') > snapshot
                    and not row.get('pruned_at') and row['status'] in ('succeeded', 'verified')]
            return Result(sorted(rows, key=lambda row: row['snapshot']))
        if sql.startswith('UPDATE backup_runs'):
            return Result()
        if 'FROM backup_runs ORDER BY started_at DESC' in sql:
            return Result([])
        if sql.startswith('SELECT count(*) AS count,coalesce(sum(bytes),0)'):
            return Result([{'count': 0, 'bytes': 0}])
        raise AssertionError('unexpected SQL: ' + sql)


class ManagerRepo(FakeRepo):
    def admit_run_restore(self, job_id, actor_id, payload):
        if any(job['status'] in ('queued', 'running') for job in self.jobs.values()):
            return None
        self.create_job(job_id, 'restore-run', None, actor_id, payload)
        return job_id


@pytest.fixture
def manager(tmp_path):
    repo = ManagerRepo(tmp_path)
    db = FakeDB()
    audits, config_calls, delete_calls, restore_calls = [], [], [], []
    behavior = {}
    config = {'status': 'ok',
              'schedule': {'enabled': True, 'frequency': 'daily', 'time': '06:40',
                           'timezone': 'Europe/Istanbul', 'incremental': True,
                           'full_every': 'weekly', 'content': {'config': True, 'mail': True,
                                                               'sites': True, 'databases': True},
                           'exclude_logs': False, 'exclude_patterns': [], 'storage': None,
                           'max_full_backups': None, 'weekday': 7, 'monthday': 1},
              'settings': {'compression': 'fast', 'low_priority': False,
                           'keep_local_on_remote_failure': True, 'min_free_mb': 2048},
              'remote_configured': True, 'target': 's3',
              'oncalendar': '*-*-* 06:40:00 Europe/Istanbul',
              'encryption': {'enabled': True, 'key_present': True, 'key_file': '/etc/secret'}}

    def config_runner(verb, payload):
        config_calls.append((verb, payload))
        if verb == 'config-set':
            return behavior.get('config-set', dict(config))
        return dict(config)

    def delete_runner(payload):
        delete_calls.append(payload)
        return behavior.get('delete', {'status': 'ok', 'deleted': payload['snapshots']})

    def restore_runner(operation, payload):
        restore_calls.append((operation, payload))
        return {'status': 'restored', 'scope': payload.get('scope')}

    def authenticate(request: Request):
        name = request.headers.get('x-user', 'root')
        if name == 'anon':
            raise HTTPException(401, 'Invalid authentication')
        return USERS[name]

    app = FastAPI()
    install_backups(app, connect=lambda: db, authenticate=authenticate,
                    executor=ImmediateExecutor(), trigger=lambda: None, disk_free=lambda: 0,
                    repo=repo, restore_runner=restore_runner, audit=audits.append,
                    audit_path=tmp_path / 'audit.jsonl', config_runner=config_runner,
                    delete_runner=delete_runner)
    with TestClient(app) as client:
        yield {'client': client, 'repo': repo, 'db': db, 'audits': audits,
               'config_calls': config_calls, 'delete_calls': delete_calls,
               'restore_calls': restore_calls, 'behavior': behavior}


def h(user='root'):
    return {'x-user': user}


def test_site_artifact_names():
    assert is_site_artifact('sites.tar.zst')
    assert is_site_artifact('site-ksaaaaaaaa1111411181.tar.zst')
    assert is_site_artifact('sites-other.tar.zst')
    assert not is_site_artifact('mail-example.test.tar.zst')
    assert not is_site_artifact('configs.tar.zst')


@pytest.mark.parametrize('path,method', [
    ('/admin/backups/config', 'get'), ('/admin/backups/schedule', 'put'),
    ('/admin/backups/settings', 'put'), ('/admin/backups/delete', 'post'),
    ('/admin/backups/%s/dependents' % FULL, 'get'), ('/admin/backups/%s/contents' % R1, 'get'),
    ('/admin/backups/%s/restore' % R1, 'post'),
])
@pytest.mark.parametrize('user', ['res', 'cust'])
def test_manager_routes_are_superadmin_only(manager, path, method, user):
    body = {'run_ids': [FULL]} if path.endswith('delete') else (
        {'scope': 'all', 'confirm': 'x'} if path.endswith('restore') else {})
    response = getattr(manager['client'], method)(path, headers=h(user),
                                                  **({} if method == 'get' else {'json': body}))
    assert response.status_code == 403


def test_run_request_stores_validated_options(manager):
    response = manager['client'].post('/admin/backups/run', headers=h(), json={
        'type': 'incremental', 'comment': '  Güncelleme öncesi ', 'exclude_logs': True,
        'exclude_patterns': ['*/cache/*', '*/cache/*'], 'storage': 'both',
        'content': {'config': True, 'mail': False, 'sites': True, 'databases': True}})
    assert response.status_code == 202, response.text
    inserted = manager['db'].inserted[-1]
    assert inserted['type'] == 'incremental' and inserted['comment'] == 'Güncelleme öncesi'
    assert inserted['options'] == {
        'content': {'config': True, 'mail': False, 'sites': True, 'databases': True},
        'type': 'incremental', 'comment': 'Güncelleme öncesi', 'exclude_logs': True,
        'exclude_patterns': ['*/cache/*'], 'storage': 'both'}


@pytest.mark.parametrize('body', [
    {'type': 'differential'}, {'comment': 'x' * 201}, {'storage': 'ftp'},
    {'exclude_patterns': ['-rf']}, {'exclude_patterns': ['/etc']}, {'exclude_patterns': ['a/../b']},
    {'exclude_patterns': ['p%d' % index for index in range(51)]},
    {'content': {'config': False, 'mail': False, 'sites': False, 'databases': False}},
    {'content': {'logs': True}}, {'surprise': 1}, {'comment': 'a\x01b'},
])
def test_run_request_rejects_invalid_options(manager, body):
    response = manager['client'].post('/admin/backups/run', headers=h(), json=body)
    assert response.status_code == 422, response.text
    assert not manager['db'].inserted


def test_config_get_drops_unknown_fields(manager):
    data = manager['client'].get('/admin/backups/config', headers=h()).json()
    assert data['schedule']['time'] == '06:40'
    assert data['settings']['compression'] == 'fast'
    assert data['encryption'] == {'enabled': True, 'key_present': True}
    assert 'key_file' not in json.dumps(data)


def test_schedule_put_forces_istanbul_and_validates(manager):
    response = manager['client'].put('/admin/backups/schedule', headers=h(), json={
        'frequency': 'weekly', 'time': '02:30', 'weekday': 3, 'incremental': True,
        'full_every': 'monthly', 'max_full_backups': 4, 'exclude_patterns': ['*.tmp']})
    assert response.status_code == 200, response.text
    verb, payload = manager['config_calls'][-2]
    assert verb == 'config-set'
    assert payload['schedule']['timezone'] == 'Europe/Istanbul'
    assert payload['schedule']['weekday'] == 3 and payload['schedule']['max_full_backups'] == 4
    for bad in ({'time': '24:00'}, {'monthday': 29}, {'frequency': 'hourly'},
                {'max_full_backups': 0}, {'colour': 'red'}, {'exclude_patterns': ['..']}):
        assert manager['client'].put('/admin/backups/schedule', headers=h(), json=bad).status_code == 422


def test_schedule_helper_rejection_is_422(manager):
    manager['behavior']['config-set'] = {'status': 'failed', 'error': 'invalid_input',
                                         'detail': 'remote storage needs a configured remote target'}
    response = manager['client'].put('/admin/backups/schedule', headers=h(), json={'storage': 'remote'})
    assert response.status_code == 422
    assert 'Uzak depolama' in response.json()['detail']


def test_settings_put(manager):
    response = manager['client'].put('/admin/backups/settings', headers=h(), json={
        'compression': 'max', 'low_priority': True, 'min_free_mb': 1024,
        'keep_local_on_remote_failure': False})
    assert response.status_code == 200
    assert manager['config_calls'][-2][1] == {'settings': {
        'compression': 'max', 'low_priority': True, 'min_free_mb': 1024,
        'keep_local_on_remote_failure': False}}
    assert manager['client'].put('/admin/backups/settings', headers=h(),
                                 json={'compression': 'zip'}).status_code == 422
    assert manager['audits'][-1]['event'] == 'backup.settings'


def test_delete_with_dependents_is_refused_and_names_them(manager):
    response = manager['client'].post('/admin/backups/delete', headers=h(), json={'run_ids': [FULL]})
    assert response.status_code == 409
    detail = response.json()['detail']
    assert [item['snapshot'] for item in detail['dependents']] == ['20261207T020000Z']
    assert not manager['delete_calls']


def test_delete_tail_and_with_dependents(manager):
    response = manager['client'].post('/admin/backups/delete', headers=h(), json={'run_ids': [INCR]})
    assert response.status_code == 200, response.text
    assert manager['delete_calls'][-1] == {'snapshots': ['20261207T020000Z'], 'include_dependents': False}
    response = manager['client'].post('/admin/backups/delete', headers=h(),
                                      json={'run_ids': [FULL], 'include_dependents': True})
    assert response.status_code == 200
    assert manager['delete_calls'][-1]['include_dependents'] is True
    assert manager['audits'][-1]['event'] == 'backup.delete'


def test_delete_helper_dependents_and_unknown_run(manager):
    manager['behavior']['delete'] = {'status': 'failed', 'error': 'has_dependents',
                                     'dependents': ['20261208T010000Z']}
    response = manager['client'].post('/admin/backups/delete', headers=h(), json={'run_ids': [INCR]})
    assert response.status_code == 409
    missing = manager['client'].post('/admin/backups/delete', headers=h(),
                                     json={'run_ids': ['77777777-7777-4777-8777-777777777777']})
    assert missing.status_code == 404
    assert manager['client'].post('/admin/backups/delete', headers=h(), json={'run_ids': []}).status_code == 422


def test_dependents_route(manager):
    data = manager['client'].get('/admin/backups/%s/dependents' % FULL, headers=h()).json()
    assert [item['id'] for item in data['dependents']] == [INCR]


def test_contents_lists_sites_databases_and_mail(manager):
    manager['repo'].artifact_map[R1].append(
        artifact('mail-example.test.tar.zst', source='var/vmail/example.test'))
    manager['repo'].sites[S1]['subscription_id'] = '88888888-8888-4888-8888-888888888888'
    data = manager['client'].get('/admin/backups/%s/contents' % R1, headers=h()).json()
    assert [item['id'] for item in data['sites']] == [S1, S2]
    assert data['databases'] == ['appdb'] and data['mail'] == ['example.test']
    assert data['subscriptions'] == [{'id': '88888888-8888-4888-8888-888888888888',
                                      'label': 'one.example.test'}]


def test_run_restore_confirmations_and_job(manager):
    client = manager['client']
    url = '/admin/backups/%s/restore' % R1
    assert client.post(url, headers=h(), json={'scope': 'all', 'confirm': 'yes'}).status_code == 422
    assert client.post(url, headers=h(), json={'scope': 'site', 'target': S1,
                                               'confirm': 'wrong'}).status_code == 422
    assert client.post(url, headers=h(), json={'scope': 'mail', 'confirm': 'x'}).status_code == 422
    assert client.post(url, headers=h(), json={'scope': 'galaxy', 'confirm': 'x'}).status_code == 422
    response = client.post(url, headers=h(), json={'scope': 'all', 'confirm': '20261122T000000Z'})
    assert response.status_code == 202, response.text
    operation, payload = manager['restore_calls'][-1]
    assert operation == 'restore-run' and payload['scope'] == 'all'
    assert payload['snapshot'] == '20261122T000000Z'
    job = manager['repo'].jobs[response.json()['id']]
    assert job['operation'] == 'restore-run' and job['status'] == 'succeeded'
    site = client.post(url, headers=h(), json={'scope': 'site', 'target': S1,
                                               'confirm': 'one.example.test', 'db': False})
    assert site.status_code == 202
    assert manager['restore_calls'][-1][1]['db'] is False


def test_run_restore_refuses_unrestoreable_run(manager):
    response = manager['client'].post('/admin/backups/22222222-2222-4222-8222-222222222222/restore',
                                      headers=h(), json={'scope': 'all', 'confirm': 'x'})
    assert response.status_code == 409


def test_legacy_restore_checks_accept_per_site_artifacts(manager):
    repo = manager['repo']
    repo.coverage_rows = [{'run_id': R3, 'site_id': S1, 'artifact': 'site-ksaaaaaaaa1111411181.tar.zst',
                           'files': 3, 'bytes': 128, 'truncated': False}]
    response = manager['client'].post('/sites/%s/restore' % S1, headers=h(), json={
        'run_id': R3, 'files': True, 'db': False, 'confirm': 'one.example.test'})
    assert response.status_code == 202, response.text
    single = manager['client'].post('/sites/%s/restore/file' % S1, headers=h(), json={
        'run_id': R3, 'path': 'index.php', 'confirm': 'one.example.test'})
    assert single.status_code == 202, single.text


def test_retention_put_passes_both_policies(manager):
    response = manager['client'].put('/admin/backups/retention', headers=h(), json={
        'local': {'mode': 'count', 'max_full': 2},
        'remote': {'mode': 'gfs', 'daily': 14, 'weekly': 8, 'monthly': 12, 'max_full': 9},
        'max_local_gb': 10})
    assert response.status_code == 200, response.text
    verb, payload = manager['config_calls'][-2]
    assert verb == 'config-set'
    assert payload['retention']['local']['max_full'] == 2
    # GFS mode never carries a chain count.
    assert 'max_full' not in payload['retention']['remote']
    assert payload['retention']['max_local_gb'] == 10


def test_retention_put_validates(manager):
    for bad in ({'local': {'mode': 'count'}, 'remote': {'mode': 'gfs'}},
                {'local': {'mode': 'gfs', 'daily': 0, 'weekly': 0, 'monthly': 0}, 'remote': {'mode': 'gfs'}},
                {'local': {'mode': 'gfs'}},
                {'local': {'mode': 'gfs'}, 'remote': {'mode': 'gfs'}, 'max_local_gb': -1},
                {'local': {'mode': 'count', 'max_full': 101}, 'remote': {'mode': 'gfs'}}):
        assert manager['client'].put('/admin/backups/retention', headers=h(), json=bad).status_code == 422, bad


def test_polled_list_reuses_the_config_and_changes_refresh_it(manager):
    client, calls = manager['client'], manager['config_calls']
    reads = lambda: [verb for verb, _ in calls].count('config-get')
    first = client.get('/admin/backups', headers=h()).json()
    assert client.get('/admin/backups', headers=h()).json()['schedule'] == first['schedule']
    assert reads() == 1
    client.get('/admin/backups/config', headers=h())   # the settings page reads through
    assert reads() == 2
    manager['behavior']['config-set'] = {'status': 'error', 'error': 'busy'}
    body = {'compression': 'fast', 'low_priority': False,
            'keep_local_on_remote_failure': True, 'min_free_mb': 2048}
    assert client.put('/admin/backups/settings', json=body, headers=h()).status_code == 409
    client.get('/admin/backups', headers=h())
    assert reads() == 3                                # even a failed change drops the cache
