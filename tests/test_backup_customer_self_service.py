"""Customer self-service backups: restore own site, download own artifacts,
"Şimdi yedek al" with a per-site rate limit, and the scoping rules around it.

Mounted on a throwaway FastAPI app with an injected fake repository and
helper callables (same harness as test_backup_restore_api), so neither
PostgreSQL nor the root helper is needed.
"""
import datetime
import sys
from pathlib import Path

import pytest
from fastapi import FastAPI, HTTPException, Request
from fastapi.testclient import TestClient

ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / 'services' / 'control-api'))
sys.path.insert(0, str(ROOT / 'tests'))

from backup_api import CUSTOMER_DAILY_LIMIT, install_backups  # noqa: E402
from test_backup_restore_api import (  # noqa: E402
    FakeRepo, ImmediateExecutor, USERS, R1, R2, R3, S1, S2, CU1, artifact, run)

UNIT1 = 'site-ksaaaaaaaa1111411181.tar.zst'
UNIT2 = 'site-%s.tar.zst' % S2
INC = '77777777-7777-4777-8777-777777777777'
REM = '88888888-8888-4888-8888-888888888888'
GEN1 = '99999999-9999-4999-8999-999999999999'
NOW = datetime.datetime(2026, 12, 16, 12, 0, tzinfo=datetime.timezone.utc)


class SelfServiceRepo(FakeRepo):
    """FakeRepo with per-site units, suspension fields and customer runs."""

    def __init__(self, tmp):
        super().__init__(tmp)
        for item in self.sites.values():
            item.update({'subscription_status': 'active', 'domain_suspended': False})
        self.runs[R1].update({'backup_type': 'full', 'storage': 'local', 'trigger': 'schedule'})
        self.runs[R3].update({'backup_type': 'full', 'storage': 'local', 'trigger': 'schedule'})
        self.runs[INC] = run(INC, snapshot='20261123T000000Z', backup_type='incremental',
                             storage='local', trigger='schedule')
        self.runs[REM] = run(REM, snapshot='20261124T000000Z', backup_type='full',
                             storage='remote', trigger='schedule')
        self.runs[GEN1] = run(GEN1, snapshot='20261101T000000Z', backup_type='full',
                              storage='local', trigger='schedule')
        self.artifact_map[R1] = [artifact(UNIT1), artifact(UNIT2),
                                 artifact('mariadb-appdb.sql.zst', 'mariadb', 'appdb'),
                                 artifact('mariadb-otherdb.sql.zst', 'mariadb', 'otherdb')]
        self.artifact_map[INC] = [artifact(UNIT1),
                                  artifact('mariadb-appdb.sql.zst', 'mariadb', 'appdb')]
        self.artifact_map[REM] = [artifact(UNIT1)]
        self.artifact_map[GEN1] = [artifact('sites.tar.zst')]
        self.coverage_rows = [
            {'run_id': R1, 'site_id': S1, 'artifact': UNIT1, 'files': 12, 'bytes': 2048,
             'truncated': False},
            {'run_id': R1, 'site_id': S1, 'artifact': 'mariadb-appdb.sql.zst', 'files': 0,
             'bytes': 100, 'truncated': False},
            {'run_id': R1, 'site_id': S2, 'artifact': UNIT2, 'files': 5, 'bytes': 512,
             'truncated': False},
            {'run_id': R1, 'site_id': S2, 'artifact': 'mariadb-otherdb.sql.zst', 'files': 0,
             'bytes': 10, 'truncated': False},
            {'run_id': R3, 'site_id': S1, 'artifact': 'sites.tar.zst', 'files': 3,
             'bytes': 128, 'truncated': False},
            {'run_id': INC, 'site_id': S1, 'artifact': UNIT1, 'files': 2, 'bytes': 64,
             'truncated': False},
            {'run_id': INC, 'site_id': S1, 'artifact': 'mariadb-appdb.sql.zst', 'files': 0,
             'bytes': 100, 'truncated': False},
            {'run_id': REM, 'site_id': S1, 'artifact': UNIT1, 'files': 2, 'bytes': 64,
             'truncated': False},
            {'run_id': GEN1, 'site_id': S1, 'artifact': 'sites.tar.zst', 'files': 2,
             'bytes': 64, 'truncated': False},
            {'run_id': GEN1, 'site_id': S2, 'artifact': 'sites.tar.zst', 'files': 2,
             'bytes': 64, 'truncated': False},
        ]
        self.databases[S2] = [{'name': 'otherdb', 'status': 'ready'}]
        self.customer_runs = []
        self.server_busy = False
        self.now = NOW

    def site_runs(self, site_id, limit=100):
        rows = super().site_runs(site_id, limit)
        for row in rows:
            parent = self.runs[str(row['id'])]
            row.update({key: parent.get(key) for key in ('trigger', 'backup_type', 'storage')})
        return rows

    # -- customer self-service contract ---------------------------------------
    def _counted(self, site_id):
        cutoff = self.now - datetime.timedelta(hours=24)
        return [item for item in self.customer_runs if item['site_id'] == site_id
                and item['started_at'] > cutoff
                and not (item['status'] == 'failed' and item.get('error_code') == 'interrupted')]

    def _active(self, site_id):
        return next((item for item in self.customer_runs if item['site_id'] == site_id
                     and item['status'] in ('queued', 'running')), None)

    def customer_backups(self, site_id):
        active = self._active(site_id)
        return {'active': active['id'] if active else None,
                'used': len(self._counted(site_id))}

    site_job = False

    def admit_customer_run(self, run_id, site_id, actor_id, options, limit):
        if self.site_job:
            return 'site_job'
        if self._active(site_id):
            return 'site_active'
        if len(self._counted(site_id)) >= limit:
            return 'limit'
        if self.server_busy or any(item['status'] in ('queued', 'running')
                                   for item in self.customer_runs):
            return 'busy'
        self.customer_runs.append({'id': run_id, 'site_id': site_id, 'actor_id': actor_id,
                                   'status': 'queued', 'started_at': self.now,
                                   'options': dict(options), 'trigger': 'customer'})
        return 'ok'

    def fail_customer_run(self, run_id, detail):
        for item in self.customer_runs:
            if item['id'] == run_id:
                item.update({'status': 'failed', 'error_code': 'interrupted'})

    def finish_all(self):
        for item in self.customer_runs:
            if item['status'] in ('queued', 'running'):
                item['status'] = 'succeeded'


@pytest.fixture
def panel(tmp_path):
    repo = SelfServiceRepo(tmp_path)
    audits = []
    behavior = {}
    restore_calls = []
    site_calls = []
    triggers = []
    download_root = tmp_path / 'downloads'
    download_root.mkdir()

    def restore_runner(operation, payload):
        restore_calls.append((operation, dict(payload)))
        return dict(behavior.get(operation, {'status': 'restored'}))

    def site_preparer(payload):
        site_calls.append(dict(payload))
        if 'site-artifact-copy' in behavior:
            return behavior['site-artifact-copy']
        path = download_root / ('plain-%s' % payload['artifact'])
        path.write_bytes(b'(zstd plaintext)')
        return {'status': 'ok', 'path': str(path), 'bytes': 16, 'name': payload['artifact'],
                'snapshot': '20261122T000000Z', 'plaintext': True}

    def trigger():
        triggers.append(1)
        if behavior.get('trigger_fails'):
            raise RuntimeError('unit')

    def authenticate(request: Request):
        name = request.headers.get('x-user', 'root')
        if name == 'anon':
            raise HTTPException(401, 'Invalid authentication')
        return USERS[name]

    app = FastAPI()
    install_backups(app, connect=lambda: None, authenticate=authenticate,
                    executor=ImmediateExecutor(), trigger=trigger, disk_free=lambda: 0,
                    repo=repo, restore_runner=restore_runner,
                    remote_runner=lambda payload: {'status': 'ok'},
                    artifact_preparer=lambda payload: {'status': 'failed', 'error': 'internal'},
                    site_artifact_preparer=site_preparer,
                    audit=lambda event: audits.append(event),
                    download_root=download_root, audit_path=tmp_path / 'audit.jsonl')
    with TestClient(app) as client:
        yield {'client': client, 'repo': repo, 'audits': audits, 'behavior': behavior,
               'restore_calls': restore_calls, 'site_calls': site_calls,
               'triggers': triggers, 'download_root': download_root}


def h(user='cust'):
    return {'x-user': user}


def suspend(panel, site_id=S1, *, domain=False):
    if domain:
        panel['repo'].sites[site_id]['domain_suspended'] = True
    else:
        panel['repo'].sites[site_id]['subscription_status'] = 'suspended'


# --------------------------------------------------------------------------- restore

def test_customer_can_restore_own_site_with_domain_confirmation(panel):
    response = panel['client'].post('/sites/%s/restore' % S1, headers=h(),
                                     json={'run_id': R1, 'files': True, 'db': True,
                                           'confirm': 'one.example.test'})
    assert response.status_code == 202, response.text
    job = panel['repo'].jobs[response.json()['id']]
    assert job['status'] == 'succeeded' and job['actor_id'] == 'u-c1'
    operation, payload = panel['restore_calls'][-1]
    assert operation == 'restore-site' and payload['confirm'] == 'one.example.test'
    event = panel['audits'][-1]
    assert event['event'] == 'backup.restore.requested' and event['role'] == 'customer'


def test_customer_restore_still_requires_typed_domain(panel):
    response = panel['client'].post('/sites/%s/restore' % S1, headers=h(),
                                     json={'run_id': R1, 'files': True, 'db': False,
                                           'confirm': 'ONE.example.test'})
    assert response.status_code == 422
    assert not panel['restore_calls']


@pytest.mark.parametrize('route,body', [
    ('/sites/%s/restore', {'run_id': R1, 'files': True, 'db': True,
                           'confirm': 'two.example.test'}),
    ('/sites/%s/restore/file', {'run_id': R1, 'path': 'index.php',
                                'confirm': 'two.example.test'}),
    ('/sites/%s/restore/db', {'run_id': R1, 'database': 'otherdb', 'confirm': 'otherdb'}),
])
def test_customer_cannot_restore_another_customers_site(panel, route, body):
    response = panel['client'].post(route % S2, headers=h(), json=body)
    assert response.status_code == 404
    assert not panel['restore_calls']


def test_customer_restores_single_file_and_database(panel):
    response = panel['client'].post('/sites/%s/restore/file' % S1, headers=h(),
                                     json={'run_id': R1, 'path': 'wp-config.php',
                                           'confirm': 'one.example.test'})
    assert response.status_code == 202, response.text
    assert panel['restore_calls'][-1][0] == 'restore-file'
    response = panel['client'].post('/sites/%s/restore/db' % S1, headers=h(),
                                     json={'run_id': R1, 'database': 'appdb', 'confirm': 'appdb'})
    assert response.status_code == 202, response.text
    assert panel['restore_calls'][-1] == ('restore-db', {
        'job_id': response.json()['id'], 'site_id': S1, 'run_id': R1,
        'database': 'appdb', 'confirm': 'appdb'})
    assert panel['audits'][-1]['role'] == 'customer'


def test_database_restore_confirmation_must_name_the_database(panel):
    response = panel['client'].post('/sites/%s/restore/db' % S1, headers=h(),
                                     json={'run_id': R1, 'database': 'appdb', 'confirm': 'yes'})
    assert response.status_code == 422


def test_customer_cannot_restore_a_foreign_database_into_own_site(panel):
    response = panel['client'].post('/sites/%s/restore/db' % S1, headers=h(),
                                     json={'run_id': R1, 'database': 'otherdb',
                                           'confirm': 'otherdb'})
    assert response.status_code == 422


def test_one_active_restore_per_site_applies_to_customers(panel):
    panel['repo'].create_job('busy', 'restore-db', S1, 'u-root', {'status': 'queued'})
    response = panel['client'].post('/sites/%s/restore' % S1, headers=h(),
                                     json={'run_id': R1, 'files': True, 'db': False,
                                           'confirm': 'one.example.test'})
    assert response.status_code == 409


@pytest.mark.parametrize('domain', [False, True])
def test_suspended_site_blocks_customer_restore(panel, domain):
    suspend(panel, domain=domain)
    response = panel['client'].post('/sites/%s/restore' % S1, headers=h(),
                                     json={'run_id': R1, 'files': True, 'db': True,
                                           'confirm': 'one.example.test'})
    assert response.status_code == 403
    assert 'askıda' in response.json()['detail']
    assert panel['client'].get('/sites/%s/backups' % S1, headers=h()).json()['can_restore'] is False


def test_suspended_site_does_not_block_operators(panel):
    suspend(panel)
    response = panel['client'].post('/sites/%s/restore' % S1, headers=h('res'),
                                     json={'run_id': R1, 'files': True, 'db': False,
                                           'confirm': 'one.example.test'})
    assert response.status_code == 202


def test_reseller_scope_is_unchanged(panel):
    assert panel['client'].post('/sites/%s/restore' % S1, headers=h('res'), json={
        'run_id': R1, 'files': True, 'db': False, 'confirm': 'one.example.test'}).status_code == 202
    assert panel['client'].post('/sites/%s/restore' % S2, headers=h('res'), json={
        'run_id': R1, 'files': True, 'db': False, 'confirm': 'two.example.test'}).status_code == 404
    assert panel['client'].get('/sites/%s/backups/%s/download?part=files' % (S2, R1),
                               headers=h('res')).status_code == 404


def test_legacy_token_stays_excluded(panel):
    assert panel['client'].post('/sites/%s/restore' % S1, headers=h('legacy'), json={
        'run_id': R1, 'files': True, 'db': False, 'confirm': 'one.example.test'}).status_code == 403
    assert panel['client'].post('/sites/%s/backups' % S1, headers=h('legacy')).status_code == 403


# --------------------------------------------------------------------------- listing

def test_site_list_marks_downloads_customer_runs_and_quota(panel):
    panel['repo'].runs[R3]['trigger'] = 'customer'
    data = panel['client'].get('/sites/%s/backups' % S1, headers=h()).json()
    assert data['can_restore'] is True and data['can_download'] is True
    by_id = {item['id']: item for item in data['runs']}
    assert by_id[R1]['download'] == {'files': True, 'databases': ['appdb']}
    # Incremental: DB dumps yes, the files delta no.
    assert by_id[INC]['download'] == {'files': False, 'databases': ['appdb']}
    assert by_id[INC]['incremental'] is True
    # Remote-only and the shared generation-1 archive are not offered.
    assert by_id[REM]['download']['files'] is False and by_id[REM]['remote_only'] is True
    assert by_id[GEN1]['download']['files'] is False
    assert by_id[R3]['customer'] is True and by_id[R1]['customer'] is False
    assert data['self_service'] == {'limit': 3, 'keep': 3, 'used': 0, 'remaining': 3,
                                    'active': False, 'failed': None}
    # A customer never sees another site's databases in a shared run.
    assert 'otherdb' not in str(by_id[R1])


def test_other_customer_cannot_list_or_use_site(panel):
    assert panel['client'].get('/sites/%s/backups' % S1, headers=h('other')).status_code == 404


# --------------------------------------------------------------------------- download

def test_download_own_files_streams_plaintext_with_friendly_name(panel):
    response = panel['client'].get('/sites/%s/backups/%s/download?part=files' % (S1, R1),
                                   headers=h())
    assert response.status_code == 200, response.text
    assert response.content == b'(zstd plaintext)'
    assert ('filename="one.example.test-20261122T000000Z-files.tar.zst"'
            in response.headers['content-disposition'])
    assert response.headers['cache-control'] == 'no-store'
    assert panel['site_calls'][-1] == {'run_id': R1, 'site_id': S1, 'part': 'files',
                                       'artifact': UNIT1}
    assert not any(panel['download_root'].iterdir())
    event = panel['audits'][-1]
    assert event['event'] == 'backup.site.download' and event['role'] == 'customer'
    assert event['artifact'] == UNIT1


def test_download_own_database_dump(panel):
    response = panel['client'].get('/sites/%s/backups/%s/download?part=db:appdb' % (S1, INC),
                                   headers=h())
    assert response.status_code == 200, response.text
    assert ('filename="one.example.test-20261123T000000Z-db-appdb.sql.zst"'
            in response.headers['content-disposition'])
    assert panel['site_calls'][-1]['artifact'] == 'mariadb-appdb.sql.zst'


@pytest.mark.parametrize('site_id,run_id,part,status', [
    (S2, R1, 'files', 404),                 # another customer's site
    (S2, R1, 'db:otherdb', 404),
    (S1, R1, 'db:otherdb', 404),            # foreign database through own site
    (S1, R1, 'db:../../etc', 422),
    (S1, R1, 'db:AppDB', 422),
    (S1, R1, '../site-x.tar.zst', 422),
    (S1, R1, 'sites.tar.zst', 422),
    (S1, CU1, 'files', 404),                # unknown run
    (S1, 'not-a-uuid', 'files', 404),
    ('bad%2Fid', R1, 'files', 404),
])
def test_download_idor_and_validation_matrix(panel, site_id, run_id, part, status):
    response = panel['client'].get('/sites/%s/backups/%s/download?part=%s' % (site_id, run_id, part),
                                   headers=h())
    assert response.status_code == status, response.text
    assert not panel['site_calls']


def test_download_refuses_run_without_the_site(panel):
    panel['repo'].coverage_rows = [row for row in panel['repo'].coverage_rows
                                   if not (row['run_id'] == R1 and row['site_id'] == S1)]
    response = panel['client'].get('/sites/%s/backups/%s/download?part=files' % (S1, R1),
                                   headers=h())
    assert response.status_code == 404


def test_download_refuses_shared_generation1_archive(panel):
    response = panel['client'].get('/sites/%s/backups/%s/download?part=files' % (S1, GEN1),
                                   headers=h())
    assert response.status_code == 404
    assert not panel['site_calls']


def test_download_refuses_a_unit_shared_with_another_site(panel):
    panel['repo'].coverage_rows.append({'run_id': R1, 'site_id': S2, 'artifact': UNIT1,
                                        'files': 1, 'bytes': 1, 'truncated': False})
    response = panel['client'].get('/sites/%s/backups/%s/download?part=files' % (S1, R1),
                                   headers=h())
    assert response.status_code == 409
    assert not panel['site_calls']


def test_download_refuses_incremental_files(panel):
    response = panel['client'].get('/sites/%s/backups/%s/download?part=files' % (S1, INC),
                                   headers=h())
    assert response.status_code == 409
    assert 'tam yedek' in response.json()['detail']
    assert not panel['site_calls']


def test_download_remote_only_is_409_with_turkish_text(panel):
    panel['behavior']['site-artifact-copy'] = {'status': 'failed', 'error': 'remote_only'}
    response = panel['client'].get('/sites/%s/backups/%s/download?part=files' % (S1, REM),
                                   headers=h())
    assert response.status_code == 409
    assert 'uzak depolamada' in response.json()['detail']


def test_download_refuses_failed_run_and_helper_mismatch(panel):
    assert panel['client'].get('/sites/%s/backups/%s/download?part=files' % (S1, R2),
                               headers=h()).status_code == 409
    path = panel['download_root'] / 'x'
    path.write_bytes(b'data')
    panel['behavior']['site-artifact-copy'] = {'status': 'ok', 'path': str(path),
                                               'name': 'site-other.tar.zst', 'plaintext': True}
    assert panel['client'].get('/sites/%s/backups/%s/download?part=files' % (S1, R1),
                               headers=h()).status_code == 502


def test_download_rejects_spool_path_outside_root(panel):
    panel['behavior']['site-artifact-copy'] = {'status': 'ok', 'path': '/etc/passwd',
                                               'name': UNIT1, 'plaintext': True}
    assert panel['client'].get('/sites/%s/backups/%s/download?part=files' % (S1, R1),
                               headers=h()).status_code == 502


def test_download_blocked_when_suspended(panel):
    suspend(panel)
    response = panel['client'].get('/sites/%s/backups/%s/download?part=files' % (S1, R1),
                                   headers=h())
    assert response.status_code == 403


# --------------------------------------------------------------------------- backup now

def test_backup_now_queues_site_only_full_local_run(panel):
    response = panel['client'].post('/sites/%s/backups' % S1, headers=h())
    assert response.status_code == 202, response.text
    queued = panel['repo'].customer_runs[-1]
    assert queued['site_id'] == S1 and queued['actor_id'] == 'u-c1'
    assert queued['options']['site_id'] == S1
    assert queued['options']['type'] == 'full' and queued['options']['storage'] == 'local'
    assert queued['options']['content'] == {'config': False, 'mail': False,
                                            'sites': True, 'databases': True}
    assert panel['triggers'] == [1]
    assert panel['audits'][-1]['event'] == 'backup.site.run'
    data = panel['client'].get('/sites/%s/backups' % S1, headers=h()).json()
    assert data['self_service']['active'] is True
    assert data['self_service']['remaining'] == CUSTOMER_DAILY_LIMIT - 1


def test_backup_now_one_at_a_time_per_site(panel):
    assert panel['client'].post('/sites/%s/backups' % S1, headers=h()).status_code == 202
    response = panel['client'].post('/sites/%s/backups' % S1, headers=h())
    assert response.status_code == 409
    assert 'zaten sırada' in response.json()['detail']


def test_backup_now_refused_while_a_site_job_runs(panel):
    panel['repo'].site_job = True
    response = panel['client'].post('/sites/%s/backups' % S1, headers=h())
    assert response.status_code == 409
    assert 'başka bir işlem' in response.json()['detail']


def test_backup_now_rate_limit_three_per_rolling_day(panel):
    client, repo = panel['client'], panel['repo']
    for _ in range(3):
        assert client.post('/sites/%s/backups' % S1, headers=h()).status_code == 202
        repo.finish_all()
    response = client.post('/sites/%s/backups' % S1, headers=h())
    assert response.status_code == 429
    assert '24 saatte en fazla 3' in response.json()['detail']
    assert client.get('/sites/%s/backups' % S1, headers=h()).json()['self_service']['remaining'] == 0
    # Rolling window: once the oldest is older than 24 h a slot frees up.
    repo.customer_runs[0]['started_at'] = NOW - datetime.timedelta(hours=25)
    assert client.post('/sites/%s/backups' % S1, headers=h()).status_code == 202


def test_backup_now_unit_start_failure_does_not_use_a_slot(panel):
    panel['behavior']['trigger_fails'] = True
    response = panel['client'].post('/sites/%s/backups' % S1, headers=h())
    assert response.status_code == 503
    assert panel['repo'].customer_runs[-1]['status'] == 'failed'
    data = panel['client'].get('/sites/%s/backups' % S1, headers=h()).json()
    assert data['self_service']['used'] == 0


def test_backup_now_while_server_backup_runs(panel):
    panel['repo'].server_busy = True
    response = panel['client'].post('/sites/%s/backups' % S1, headers=h())
    assert response.status_code == 409
    assert 'başka bir yedekleme' in response.json()['detail']


def test_backup_now_scoping_and_suspension(panel):
    assert panel['client'].post('/sites/%s/backups' % S2, headers=h()).status_code == 404
    assert panel['client'].post('/sites/%s/backups' % S2, headers=h('res')).status_code == 404
    assert panel['client'].post('/sites/%s/backups' % S1, headers=h('anon')).status_code == 401
    suspend(panel)
    response = panel['client'].post('/sites/%s/backups' % S1, headers=h())
    assert response.status_code == 403
    assert not panel['repo'].customer_runs


def test_backup_now_refused_while_site_is_deleting(panel):
    panel['repo'].sites[S1]['state'] = 'deleting'
    assert panel['client'].post('/sites/%s/backups' % S1, headers=h()).status_code == 409
