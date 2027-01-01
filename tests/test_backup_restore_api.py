"""Granular backup restore API: RBAC/IDOR, confirmations, caps, remote, audit.

The router is mounted on a throwaway FastAPI app with an injected repository
and helper callables, so no PostgreSQL or root helper is required.
"""
import json
import sys
from pathlib import Path

import pytest
from fastapi import FastAPI, HTTPException, Request
from fastapi.testclient import TestClient

ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / 'services' / 'control-api'))

from backup_api import cipher_of, install_backups  # noqa: E402

S1 = 'aaaaaaaa-1111-4111-8111-111111111111'
S2 = 'bbbbbbbb-2222-4222-8222-222222222222'
S3 = 'cccccccc-3333-4333-8333-333333333333'
R1 = '11111111-1111-4111-8111-111111111111'
R2 = '22222222-2222-4222-8222-222222222222'
R3 = '33333333-3333-4333-8333-333333333333'
CU1 = '44444444-4444-4444-8444-444444444444'

USERS = {
    'root': {'id': 'u-root', 'role': 'superadmin', 'reseller_id': None},
    'res': {'id': 'u-res', 'role': 'reseller', 'reseller_id': None},
    'cust': {'id': 'u-c1', 'role': 'customer', 'reseller_id': 'u-res'},
    'other': {'id': 'u-c2', 'role': 'customer', 'reseller_id': 'u-res2'},
    'legacy': {'id': None, 'role': 'superadmin', 'reseller_id': None, 'legacy': True},
}


def site(identifier, domain, owner='u-c1', reseller='u-res', kind='php', **extra):
    data = {'id': identifier, 'domain': domain, 'kind': kind, 'state': 'ready',
            'owner_id': owner, 'owner_reseller_id': reseller, 'storage_bytes': 1024,
            'storage_files': 4}
    data.update(extra)
    return data


def run(identifier, status='succeeded', snapshot='20261122T000000Z', **extra):
    data = {'id': identifier, 'status': status, 'snapshot': snapshot,
            'started_at': '2026-11-22T00:00:00Z', 'finished_at': '2026-11-22T00:01:00Z',
            'bytes': 4096, 'artifact_count': 2, 'pruned_at': None,
            'verified_at': '2026-11-22T00:02:00Z', 'actor_id': 'u-root'}
    data.update(extra)
    return data


def artifact(name, kind='tar', source='x', encrypted=True, **extra):
    data = {'name': name, 'kind': kind, 'source': source, 'bytes': 1024,
            'raw_bytes': 0, 'sha256': 'a' * 64, 'compression': 'zstd-3',
            'encryption': 'aes-256-gcm+hkdf-sha256-v2' if encrypted else None,
            'verified': False}
    data.update(extra)
    return data


class FakeRepo:
    def __init__(self, tmp):
        self.tmp = tmp
        self.sites = {
            S1: site(S1, 'one.example.test'),
            S2: site(S2, 'two.example.test', owner='u-c2', reseller='u-res2', kind='dotnet'),
            S3: site(S3, 'three.example.test', owner='u-c2', reseller='u-res2'),
        }
        self.runs = {
            R1: run(R1),
            R2: run(R2, status='failed', error_code='dump_failed'),
            R3: run(R3, snapshot='20261121T000000Z'),
        }
        self.artifact_map = {
            R1: [artifact('sites.tar.zst'), artifact('mariadb-appdb.sql.zst', 'mariadb', 'appdb'),
                 artifact('configs.tar.zst', encrypted=False)],
            R2: [artifact('sites.tar.zst')],
            R3: [],
        }
        self.coverage_rows = [
            {'run_id': R1, 'site_id': S1, 'artifact': 'sites.tar.zst',
             'files': 12, 'bytes': 2048, 'truncated': False},
            {'run_id': R1, 'site_id': S2, 'artifact': 'sites.tar.zst',
             'files': 5, 'bytes': 512, 'truncated': True},
            {'run_id': R3, 'site_id': S1, 'artifact': 'sites.tar.zst',
             'files': 3, 'bytes': 128, 'truncated': False},
        ]
        self.databases = {
            S1: [{'name': 'appdb', 'status': 'ready'}],
            S2: [], S3: [],
        }
        self.jobs = {}
        self.active = {}

    # -- repository contract used by the router --------------------------------
    def site(self, site_id):
        return self.sites.get(site_id)

    def run(self, run_id):
        return self.runs.get(run_id)

    def artifacts(self, run_id):
        return self.artifact_map.get(run_id, [])

    def artifact(self, run_id, name):
        return next((item for item in self.artifact_map.get(run_id, [])
                     if item['name'] == name), None)

    def artifact_site_counts(self, run_id):
        counts = {}
        for row in self.coverage_rows:
            if row['run_id'] == run_id:
                counts[row['artifact']] = counts.get(row['artifact'], 0) + 1
        return [{'artifact': key, 'sites': value} for key, value in counts.items()]

    def coverage(self, run_id, site_id=None):
        return [row for row in self.coverage_rows if row['run_id'] == run_id
                and (site_id is None or row['site_id'] == site_id)]

    def site_runs(self, site_id, limit=100):
        rows = []
        for row in self.coverage_rows:
            if row['site_id'] != site_id:
                continue
            parent = self.runs.get(row['run_id'])
            if not parent:
                continue
            rows.append({'id': parent['id'], 'status': parent['status'],
                         'snapshot': parent['snapshot'], 'started_at': parent['started_at'],
                         'finished_at': parent['finished_at'], 'run_bytes': parent['bytes'],
                         'verified_at': parent['verified_at'], 'pruned_at': parent['pruned_at'],
                         'artifact': row['artifact'], 'files': row['files'],
                         'bytes': row['bytes'], 'truncated': row['truncated']})
        return rows[-limit:]

    def site_databases(self, site_id):
        return self.databases.get(site_id, [])

    def create_job(self, job_id, operation, site_id, actor_id, payload):
        self.jobs[job_id] = {'id': job_id, 'operation': operation, 'status': 'queued',
                             'site_id': site_id, 'actor_id': actor_id,
                             'created_at': '2026-11-22T00:00:00Z',
                             'updated_at': '2026-11-22T00:00:00Z',
                             'result': dict(payload)}
        if site_id:
            self.active[site_id] = job_id

    def admit_restore(self, job_id, operation, site_id, actor_id, payload):
        if self.active_restore(site_id):
            return None
        self.create_job(job_id, operation, site_id, actor_id, payload)
        return job_id

    def update_job(self, job_id, payload, status=None):
        job = self.jobs[job_id]
        job['result'] = dict(payload)
        if status:
            job['status'] = status
            if status in ('succeeded', 'failed') and job.get('site_id'):
                self.active.pop(job['site_id'], None)

    def job(self, job_id):
        job = self.jobs.get(job_id)
        return dict(job) if job else None

    def active_restore(self, site_id):
        identifier = self.active.get(site_id)
        if not identifier:
            return None
        job = self.jobs.get(identifier)
        if not job or job['status'] not in ('queued', 'running'):
            return None
        return {'id': identifier, 'operation': job['operation']}

    def recent_restores(self, site_id=None, limit=30):
        rows = [dict(job) for job in self.jobs.values()
                if site_id is None or job.get('site_id') == site_id]
        return rows[-limit:]

    def customer_backups(self, site_id):
        return {'active': None, 'used': 0}


class ImmediateExecutor:
    def __init__(self):
        self.calls = []

    def submit(self, function):
        self.calls.append(function)
        function()


@pytest.fixture
def panel(tmp_path):
    repo = FakeRepo(tmp_path)
    audits = []
    behavior = {}
    restore_calls = []
    remote_calls = []
    download_root = tmp_path / 'downloads'
    download_root.mkdir()

    def restore_runner(operation, payload):
        restore_calls.append((operation, dict(payload)))
        result = behavior.get(operation, {'status': 'restored', 'scope': payload.get('scope', 'files')})
        return dict(result)

    def remote_runner(payload):
        remote_calls.append(dict(payload))
        if 'prefix' in payload:
            return behavior.get('remote-list', {
                'status': 'ok', 'configured': True, 'target': 's3',
                'runs': [{'snapshot': '20261122T000000Z', 'bytes': 10, 'complete': True,
                          'artifact_count': 1,
                          'artifacts': [{'name': 'sites.tar.zst', 'bytes': 10,
                                         'mtime': '2026-11-22'}]}],
            })
        return behavior.get('remote-pull', {
            'status': 'pulled', 'run_id': R1, 'snapshot': '20261122T000000Z',
            'bytes': 10, 'artifact_count': 1,
        })

    def preparer(payload):
        result = behavior.get('artifact-copy')
        if result is not None:
            return result
        path = download_root / ('cloudpanel-%s' % payload['artifact'])
        path.write_bytes(b'CPGCM1\x00\x00ciphertext')
        return {'status': 'ok', 'path': str(path), 'bytes': 17,
                'sha256': 'a' * 64, 'name': payload['artifact'],
                'encryption': {'cipher': 'aes-256-gcm+hkdf-sha256-v2'}}

    def authenticate(request: Request):
        name = request.headers.get('x-user', 'root')
        if name == 'anon':
            raise HTTPException(401, 'Invalid authentication')
        return USERS[name]

    app = FastAPI()
    install_backups(app, connect=lambda: None, authenticate=authenticate,
                    executor=ImmediateExecutor(), trigger=lambda: None,
                    disk_free=lambda: 0, repo=repo, restore_runner=restore_runner,
                    remote_runner=remote_runner, artifact_preparer=preparer,
                    audit=lambda event: audits.append(event),
                    download_root=download_root, audit_path=tmp_path / 'audit.jsonl')
    with TestClient(app) as client:
        yield {'client': client, 'repo': repo, 'audits': audits, 'behavior': behavior,
               'restore_calls': restore_calls, 'remote_calls': remote_calls,
               'download_root': download_root}


def headers(user='root', **extra):
    return {'x-user': user, **extra}


def test_artifacts_superadmin_lists_manifest_rows(panel):
    response = panel['client'].get('/admin/backups/%s/artifacts' % R1, headers=headers())
    assert response.status_code == 200, response.text
    data = response.json()
    assert data['run']['snapshot'] == '20261122T000000Z'
    by_name = {item['name']: item for item in data['artifacts']}
    assert by_name['sites.tar.zst']['site_count'] == 2
    assert by_name['sites.tar.zst']['encrypted'] is True
    assert by_name['sites.tar.zst']['downloadable'] is True
    assert by_name['configs.tar.zst']['encrypted'] is False
    assert by_name['configs.tar.zst']['downloadable'] is False


@pytest.mark.parametrize('user', ['res', 'cust', 'other'])
def test_artifacts_rejects_non_superadmin(panel, user):
    response = panel['client'].get('/admin/backups/%s/artifacts' % R1, headers=headers(user))
    assert response.status_code == 403


def test_artifacts_unknown_run_and_anonymous(panel):
    assert panel['client'].get('/admin/backups/%s/artifacts' % CU1,
                               headers=headers()).status_code == 404
    assert panel['client'].get('/admin/backups/%s/artifacts' % R1,
                               headers=headers('anon')).status_code == 401


def test_download_streams_encrypted_artifact_and_audits(panel):
    response = panel['client'].get('/admin/backups/%s/download/sites.tar.zst' % R1,
                                   headers=headers())
    assert response.status_code == 200, response.text
    assert response.content == b'CPGCM1\x00\x00ciphertext'
    assert 'attachment; filename="cloudpanel-20261122T000000Z-sites.tar.zst"' in \
        response.headers['content-disposition']
    assert response.headers['cache-control'] == 'no-store'
    assert response.headers['x-content-type-options'] == 'nosniff'
    event = panel['audits'][-1]
    assert event['event'] == 'backup.artifact.download'
    assert event['artifact'] == 'sites.tar.zst'
    assert event['bytes'] == len(b'CPGCM1\x00\x00ciphertext')
    assert not (panel['download_root'] / 'cloudpanel-sites.tar.zst').exists()


def test_download_refuses_unencrypted_artifact(panel):
    panel['behavior']['artifact-copy'] = {'status': 'failed', 'error': 'invalid_input'}
    response = panel['client'].get('/admin/backups/%s/download/configs.tar.zst' % R1,
                                   headers=headers())
    assert response.status_code == 409
    assert 'encrypted' in response.json()['detail'].lower()


def test_download_requires_helper_encryption_evidence(panel):
    path = panel['download_root'] / 'x'
    path.write_bytes(b'plain')
    panel['behavior']['artifact-copy'] = {'status': 'ok', 'path': str(path), 'bytes': 5}
    response = panel['client'].get('/admin/backups/%s/download/sites.tar.zst' % R1,
                                   headers=headers())
    assert response.status_code == 409
    assert path.exists()


def test_download_unknown_artifact_and_bad_name(panel):
    assert panel['client'].get('/admin/backups/%s/download/nope.tar.zst' % R1,
                               headers=headers()).status_code == 404
    assert panel['client'].get('/admin/backups/' + R1 + '/download/..%2Fetc%2Fpasswd',
                               headers=headers()).status_code == 404


def test_download_refuses_failed_run(panel):
    response = panel['client'].get('/admin/backups/%s/download/sites.tar.zst' % R2,
                                   headers=headers())
    assert response.status_code == 409


@pytest.mark.parametrize('user', ['res', 'cust', 'other'])
def test_download_rejects_non_superadmin(panel, user):
    response = panel['client'].get('/admin/backups/%s/download/sites.tar.zst' % R1,
                                   headers=headers(user))
    assert response.status_code == 403


def test_download_rejects_path_outside_download_root(panel):
    panel['behavior']['artifact-copy'] = {'status': 'ok', 'path': '/etc/passwd',
                                          'bytes': 1,
                                          'encryption': {'cipher': 'aes'}}
    response = panel['client'].get('/admin/backups/%s/download/sites.tar.zst' % R1,
                                   headers=headers())
    assert response.status_code == 502


def test_download_preparer_failure_is_mapped(panel):
    panel['behavior']['artifact-copy'] = {'status': 'failed', 'error': 'verify_failed'}
    response = panel['client'].get('/admin/backups/%s/download/sites.tar.zst' % R1,
                                   headers=headers())
    assert response.status_code == 409


def test_site_backups_customer_sees_own_site(panel):
    response = panel['client'].get('/sites/%s/backups' % S1, headers=headers('cust'))
    assert response.status_code == 200, response.text
    data = response.json()
    assert data['site']['domain'] == 'one.example.test'
    # Customer self-service: the owner may restore their own site.
    assert data['can_restore'] is True
    assert [run['id'] for run in data['runs']] == [R1, R3]
    assert data['runs'][0]['restoreable'] is True
    assert data['runs'][0]['files'] == 12
    assert data['databases'][0]['name'] == 'appdb'


def test_site_backups_customer_cannot_read_other_tenant(panel):
    assert panel['client'].get('/sites/%s/backups' % S2,
                               headers=headers('cust')).status_code == 404


def test_site_backups_reseller_sees_own_customer_site(panel):
    response = panel['client'].get('/sites/%s/backups' % S1, headers=headers('res'))
    assert response.status_code == 200
    assert response.json()['can_restore'] is True


def test_site_backups_unknown_and_invalid_ids(panel):
    assert panel['client'].get('/sites/%s/backups' % CU1,
                               headers=headers()).status_code == 404
    assert panel['client'].get('/sites/bad%2Fid/backups',
                               headers=headers()).status_code == 404
    assert panel['client'].get('/sites/%s/backups' % S1,
                               headers=headers('anon')).status_code == 401


def test_preflight_reports_files_databases_and_warnings(panel):
    response = panel['client'].post('/sites/%s/restore/preflight' % S1,
                                    headers=headers('cust'),
                                    json={'run_id': R1, 'files': True, 'db': True})
    assert response.status_code == 200, response.text
    data = response.json()
    assert data['confirm_required'] == 'one.example.test'
    assert data['files']['files'] == 12 and data['files']['bytes'] == 2048
    assert data['databases'][0]['available'] is True
    assert data['current']['storage_bytes'] == 1024
    assert data['warnings'] == []


def test_preflight_warns_for_missing_database_dump_and_truncated(panel):
    panel['repo'].artifact_map[R1] = [artifact('sites.tar.zst')]
    for row in panel['repo'].coverage_rows:
        if row['site_id'] == S1:
            row['truncated'] = True
    response = panel['client'].post('/sites/%s/restore/preflight' % S1,
                                    headers=headers('root'),
                                    json={'run_id': R1, 'files': True, 'db': True})
    assert response.status_code == 200
    data = response.json()
    assert any(item.startswith('database_dump_missing') for item in data['warnings'])
    assert 'coverage_truncated' in data['warnings']


def test_preflight_rejects_empty_scope_and_unknown_run(panel):
    assert panel['client'].post('/sites/%s/restore/preflight' % S1,
                                headers=headers(),
                                json={'run_id': R1, 'files': False, 'db': False}
                                ).status_code == 422
    assert panel['client'].post('/sites/%s/restore/preflight' % S1,
                                headers=headers(), json={'run_id': CU1}
                                ).status_code == 404


def test_restore_confirmation_must_match_domain(panel):
    response = panel['client'].post('/sites/%s/restore' % S1, headers=headers(),
                                     json={'run_id': R1, 'files': True, 'db': True,
                                           'confirm': 'wrong.test'})
    assert response.status_code == 422


def test_restore_requires_a_scope(panel):
    response = panel['client'].post('/sites/%s/restore' % S1, headers=headers(),
                                     json={'run_id': R1, 'files': False, 'db': False,
                                           'confirm': 'one.example.test'})
    assert response.status_code == 422


def test_restore_customer_other_tenant_is_not_found(panel):
    # The owning customer may restore (test_backup_customer_self_service.py);
    # another customer's site stays invisible.
    response = panel['client'].post('/sites/%s/restore' % S2, headers=headers('cust'),
                                     json={'run_id': R1, 'files': True, 'db': True,
                                           'confirm': 'two.example.test'})
    assert response.status_code == 404


def test_restore_reseller_own_site_runs_job(panel):
    response = panel['client'].post('/sites/%s/restore' % S1, headers=headers('res'),
                                     json={'run_id': R1, 'files': True, 'db': True,
                                           'confirm': 'one.example.test'})
    assert response.status_code == 202, response.text
    identifier = response.json()['id']
    job = panel['repo'].jobs[identifier]
    assert job['status'] == 'succeeded'
    assert job['result']['status'] == 'restored'
    assert panel['restore_calls'][-1][0] == 'restore-site'
    assert panel['restore_calls'][-1][1]['confirm'] == 'one.example.test'
    assert panel['audits'][-1]['event'] == 'backup.restore.requested'


def test_restore_other_tenant_is_idor_safe(panel):
    response = panel['client'].post('/sites/%s/restore' % S2, headers=headers('res'),
                                     json={'run_id': R1, 'files': True, 'db': False,
                                           'confirm': 'two.example.test'})
    assert response.status_code == 404


def test_restore_rejects_failed_or_missing_run(panel):
    response = panel['client'].post('/sites/%s/restore' % S1, headers=headers(),
                                     json={'run_id': R2, 'files': True, 'db': False,
                                           'confirm': 'one.example.test'})
    assert response.status_code == 409
    response = panel['client'].post('/sites/%s/restore' % S1, headers=headers(),
                                     json={'run_id': CU1, 'files': True, 'db': False,
                                           'confirm': 'one.example.test'})
    assert response.status_code == 404


def test_restore_rejects_run_without_site_coverage(panel):
    response = panel['client'].post('/sites/%s/restore' % S3, headers=headers(),
                                     json={'run_id': R1, 'files': True, 'db': False,
                                           'confirm': 'three.example.test'})
    # S3 has no coverage row in this fixture, but the admin can still read it.
    assert response.status_code == 409


def test_restore_rejects_missing_file_artifact(panel):
    panel['repo'].coverage_rows = [row for row in panel['repo'].coverage_rows
                              if row['artifact'] != 'sites.tar.zst']
    response = panel['client'].post('/sites/%s/restore' % S1, headers=headers(),
                                     json={'run_id': R1, 'files': True, 'db': False,
                                           'confirm': 'one.example.test'})
    assert response.status_code == 409


def test_restore_rejects_missing_database_artifacts(panel):
    panel['repo'].artifact_map[R1] = [artifact('sites.tar.zst')]
    response = panel['client'].post('/sites/%s/restore' % S1, headers=headers(),
                                     json={'run_id': R1, 'files': False, 'db': True,
                                           'confirm': 'one.example.test'})
    assert response.status_code == 409


def test_restore_rejects_active_job(panel):
    panel['repo'].create_job('active-job', 'restore-site', S1, 'u-root',
                             {'status': 'queued'})
    response = panel['client'].post('/sites/%s/restore' % S1, headers=headers(),
                                     json={'run_id': R1, 'files': True, 'db': False,
                                           'confirm': 'one.example.test'})
    assert response.status_code == 409


def test_restore_helper_failure_marks_job_failed(panel):
    panel['behavior']['restore-site'] = {'status': 'failed', 'error': 'rollback_failed'}
    response = panel['client'].post('/sites/%s/restore' % S1, headers=headers(),
                                     json={'run_id': R1, 'files': True, 'db': False,
                                           'confirm': 'one.example.test'})
    identifier = response.json()['id']
    job = panel['repo'].jobs[identifier]
    assert job['status'] == 'failed'
    assert job['result']['error'] == 'rollback_failed'


def test_restore_legacy_token_is_rejected(panel):
    response = panel['client'].post('/sites/%s/restore' % S1, headers=headers('legacy'),
                                     json={'run_id': R1, 'files': True, 'db': False,
                                           'confirm': 'one.example.test'})
    assert response.status_code == 403


@pytest.mark.parametrize('path', [
    '../etc/passwd', '/etc/passwd', 'a/../../x', 'a\\b', 'a//b', './a', '..',
    'a\x00b', 'x' * 600,
])
def test_restore_file_rejects_traversal_matrix(panel, path):
    response = panel['client'].post('/sites/%s/restore/file' % S1, headers=headers(),
                                     json={'run_id': R1, 'path': path,
                                           'confirm': 'one.example.test'})
    assert response.status_code == 422


def test_restore_file_success(panel):
    response = panel['client'].post('/sites/%s/restore/file' % S1, headers=headers(),
                                     json={'run_id': R1, 'path': 'wp-content/a.txt',
                                           'confirm': 'one.example.test'})
    assert response.status_code == 202, response.text
    identifier = response.json()['id']
    assert panel['repo'].jobs[identifier]['status'] == 'succeeded'
    assert panel['restore_calls'][-1][0] == 'restore-file'
    assert panel['restore_calls'][-1][1]['path'] == 'wp-content/a.txt'


def test_restore_file_requires_sites_artifact(panel):
    panel['repo'].coverage_rows = [row for row in panel['repo'].coverage_rows
                              if row['artifact'] != 'sites.tar.zst']
    response = panel['client'].post('/sites/%s/restore/file' % S1, headers=headers(),
                                     json={'run_id': R1, 'path': 'a.txt',
                                           'confirm': 'one.example.test'})
    assert response.status_code == 409


def test_restore_database_rejects_foreign_database(panel):
    response = panel['client'].post('/sites/%s/restore/db' % S1, headers=headers(),
                                     json={'run_id': R1, 'database': 'otherdb',
                                           'confirm': 'one.example.test'})
    assert response.status_code == 422


def test_restore_database_rejects_missing_artifact(panel):
    panel['repo'].artifact_map[R1] = [artifact('sites.tar.zst')]
    response = panel['client'].post('/sites/%s/restore/db' % S1, headers=headers(),
                                     json={'run_id': R1, 'database': 'appdb',
                                           'confirm': 'one.example.test'})
    assert response.status_code == 404


def test_restore_database_success(panel):
    response = panel['client'].post('/sites/%s/restore/db' % S1, headers=headers(),
                                     json={'run_id': R1, 'database': 'appdb',
                                           'confirm': 'one.example.test'})
    assert response.status_code == 202, response.text
    assert panel['restore_calls'][-1][0] == 'restore-db'
    assert panel['restore_calls'][-1][1]['database'] == 'appdb'


def test_remote_list_is_sanitized(panel):
    response = panel['client'].get('/admin/backups/remote?prefix=runs', headers=headers())
    assert response.status_code == 200, response.text
    data = response.json()
    assert data['configured'] is True and data['target'] == 's3'
    assert data['runs'][0]['snapshot'] == '20261122T000000Z'
    assert data['runs'][0]['artifacts'][0]['name'] == 'sites.tar.zst'
    assert 'access_key' not in json.dumps(data).lower()


def test_remote_list_rejects_bad_prefix_and_customer(panel):
    assert panel['client'].get('/admin/backups/remote?prefix=../etc',
                               headers=headers()).status_code == 422
    assert panel['client'].get('/admin/backups/remote',
                               headers=headers('cust')).status_code == 403


def test_remote_list_local_target(panel):
    panel['behavior']['remote-list'] = {'status': 'ok', 'configured': False,
                                        'target': 'local', 'runs': []}
    response = panel['client'].get('/admin/backups/remote', headers=headers())
    assert response.status_code == 200
    assert response.json()['configured'] is False


def test_remote_pull_creates_job(panel):
    response = panel['client'].post('/admin/backups/remote/pull', headers=headers(),
                                     json={'run_id': '20261122T000000Z'})
    assert response.status_code == 202, response.text
    identifier = response.json()['id']
    assert panel['repo'].jobs[identifier]['status'] == 'succeeded'
    assert panel['remote_calls'][-1]['run_id'] == '20261122T000000Z'


def test_remote_pull_validates_run_id_and_role(panel):
    assert panel['client'].post('/admin/backups/remote/pull', headers=headers(),
                                json={'run_id': '../etc'}).status_code == 422
    assert panel['client'].post('/admin/backups/remote/pull', headers=headers('cust'),
                                json={'run_id': '20261122T000000Z'}).status_code == 403


def test_admin_restores_history_is_not_shadowed_by_run_route(panel):
    response = panel['client'].get('/admin/backups/restores', headers=headers())
    assert response.status_code == 200
    assert 'jobs' in response.json()


def test_site_restores_history_customer_scoped(panel):
    response = panel['client'].get('/sites/%s/restores' % S1, headers=headers('cust'))
    assert response.status_code == 200 and 'jobs' in response.json()
    assert panel['client'].get('/sites/%s/restores' % S2,
                               headers=headers('cust')).status_code == 404


def test_no_plaintext_secret_or_absolute_path_in_responses(panel):
    payloads = []
    for path, user in [('/admin/backups/%s/artifacts' % R1, 'root'),
                       ('/sites/%s/backups' % S1, 'cust'),
                       ('/admin/backups/restores', 'root'),
                       ('/admin/backups/remote', 'root')]:
        response = panel['client'].get(path, headers=headers(user))
        assert response.status_code == 200, (path, response.text)
        payloads.append(response.text)
    text = '\n'.join(payloads).lower()
    for needle in ('password', 'secret_key', '/var/backups', '/var/lib/cloudpanel',
                   'private key', 'access_key'):
        assert needle not in text


def test_download_logs_audit_without_secrets(panel):
    panel['client'].get('/admin/backups/%s/download/sites.tar.zst' % R1, headers=headers())
    event = panel['audits'][-1]
    assert event['event'] == 'backup.artifact.download'
    assert 'password' not in json.dumps(event).lower()
    assert event['sha256'] == 'a' * 64


GCM = 'aes-256-gcm+hkdf-sha256-v2'
CBC = 'aes-256-cbc+pbkdf2-sha256-200000'


@pytest.mark.parametrize('value,expected', [
    (GCM, GCM),                                          # flat GCM column
    (CBC, CBC),                                          # flat legacy CBC column
    ({'enabled': True, 'cipher': GCM}, GCM),             # manifest encryption block
    ({'enabled': True, 'cipher': CBC}, CBC),             # manifest CBC block
    ({'enabled': False, 'cipher': None}, None),          # encryption disabled
    ({'cipher': ''}, None),
    (None, None),                                        # legacy row, no evidence
    ('', None),
    (True, None),
])
def test_cipher_of_handles_gcm_cbc_and_missing_legacy(value, expected):
    assert cipher_of(value) == expected


def test_artifacts_renders_gcm_block_and_legacy_missing(panel):
    repo = panel['repo']
    repo.artifact_map[R1] = [
        artifact('sites.tar.zst', encryption={'enabled': True, 'cipher': GCM}),
        artifact('configs.tar.zst', encryption=CBC),
        artifact('api.tar.zst', encryption=None),
        artifact('secrets.tar.zst', encryption={'enabled': False, 'cipher': None}),
    ]
    data = panel['client'].get('/admin/backups/%s/artifacts' % R1,
                               headers=headers()).json()
    by_name = {item['name']: item for item in data['artifacts']}
    assert by_name['sites.tar.zst']['encrypted'] is True
    assert by_name['sites.tar.zst']['downloadable'] is True
    assert by_name['sites.tar.zst']['encryption'] == GCM
    assert by_name['configs.tar.zst']['encrypted'] is True
    assert by_name['configs.tar.zst']['encryption'] == CBC
    # A legacy row with no cipher is not downloadable, but is not a hard error.
    assert by_name['api.tar.zst']['encrypted'] is False
    assert by_name['api.tar.zst']['downloadable'] is False
    assert by_name['secrets.tar.zst']['encrypted'] is False
