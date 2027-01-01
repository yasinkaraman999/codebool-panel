"""Git deployment router contract: connect, webhook, deploy, history, RBAC.

The router is mounted on a throwaway FastAPI app. The repository, root helper,
release pipeline, executor, key generator and secret store are injected, so the
full matrix runs without PostgreSQL, sudo, Docker or a real provider.
"""
from __future__ import annotations

import datetime
import hashlib
import hmac
import json
import stat
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / 'services' / 'control-api'))

import pytest
from fastapi import FastAPI, Header, HTTPException
from fastapi.testclient import TestClient

from git_deploy_api import (
    FileSecretStore, HelperError, RateLimiter, normalize_ref, normalize_repo,
    install_git_deploy, validate_build_cmd, validate_token,
)

S1 = 'aaaaaaaa-1111-4111-8111-111111111111'
S2 = 'bbbbbbbb-2222-4222-8222-222222222222'
C1 = 'cccccccc-3333-4333-8333-333333333333'
C2 = 'dddddddd-4444-4444-8444-444444444444'
NOW = datetime.datetime(2026, 11, 21, 12, 0, tzinfo=datetime.timezone.utc)
TOKEN = 'tok_' + 'a' * 32
WEBHOOK_SECRET = 's3cret-webhook-value'
GH_TOKEN = 'ghp_abcdefgh12345678'

USERS = {
    'root': {'id': 'u-root', 'role': 'superadmin'},
    'r1': {'id': 'u-r1', 'role': 'reseller', 'reseller_id': None},
    'r2': {'id': 'u-r2', 'role': 'reseller', 'reseller_id': None},
    'c1': {'id': 'u-c1', 'role': 'customer', 'reseller_id': 'u-r1'},
    'c2': {'id': 'u-c2', 'role': 'customer', 'reseller_id': 'u-r2'},
}


def site_row(site_id=S1, owner='u-c1', reseller='u-r1', limits=None, state='ready'):
    return {
        'id': site_id, 'domain': 'shop.example.test', 'kind': 'php',
        'state': state, 'owner_id': owner, 'profile': 'micro',
        'subscription_id': 'sub-' + site_id, 'reseller_id': reseller,
        'owner_enabled': True, 'reseller_enabled': True,
        'limits': {'git_deploy': True} if limits is None else limits,
        'subscription_status': 'active',
    }


class FakeRepo:
    def __init__(self):
        self.sites = {S1: site_row(), S2: site_row(S2, owner='u-c2', reseller='u-r2', limits={})}
        self.connections = {}
        self.releases = {}
        self.jobs = {}
        self.rows = []
        self.deliveries = set()
        self.audits = []
        self.enqueue_error = None
        self.active = False
        self.release_state = {}
        self._sequence = 0

    def site(self, site_id):
        return self.sites.get(str(site_id))

    def connection(self, site_id):
        return self.connections.get(str(site_id))

    def connection_by_token(self, token):
        return next((row for row in self.connections.values()
                     if row['webhook_token'] == token), None)

    def create_connection(self, site_id, actor_id, provider, repo_url, branch,
                          auth, token_ref, deploy_public_key, webhook_token,
                          webhook_secret_ref, build_cmd):
        row = {
            'id': 'conn-' + str(site_id), 'site_id': str(site_id),
            'created_by': actor_id, 'provider': provider, 'repo_url': repo_url,
            'branch': branch, 'auth': auth, 'token_ref': token_ref,
            'deploy_public_key': deploy_public_key, 'webhook_token': webhook_token,
            'webhook_secret_ref': webhook_secret_ref, 'build_cmd': list(build_cmd),
            'created_at': NOW, 'updated_at': NOW,
        }
        self.connections[str(site_id)] = row
        return dict(row)

    def update_connection(self, site_id, fields):
        row = self.connections[str(site_id)]
        row.update(fields)
        row['updated_at'] = NOW
        return dict(row)

    def delete_connection(self, site_id):
        self.connections.pop(str(site_id), None)

    def active_job(self, site_id):
        return self.active

    def enqueue(self, site, connection, actor_id, request_id, ref, trigger,
                delivery_id, branch):
        if self.enqueue_error:
            raise self.enqueue_error
        self._sequence += 1
        rid, jid = 'release-%d' % self._sequence, 'job-%d' % self._sequence
        dep = 'dep-%d' % self._sequence
        self.releases[rid] = {'state': 'pending', 'stage': 'queued', 'logs': '',
                              'digest': None}
        self.jobs[jid] = {'status': 'pending'}
        self.rows.insert(0, {
            'id': dep, 'site_id': site['id'], 'connection_id': connection.get('id'),
            'release_id': rid, 'job_id': jid, 'provider': connection.get('provider'),
            'branch': branch, 'ref': ref, 'commit_sha': None,
            'commit_message': None, 'trigger': trigger, 'actor_id': actor_id,
            'delivery_id': delivery_id, 'status': 'queued', 'stage': 'queued',
            'duration_ms': None, 'logs': '', 'created_at': NOW, 'finished_at': None,
            'actor_username': USERS.get('c1', {}).get('username'),
        })
        return {'release_id': rid, 'job_id': jid, 'deployment_id': dep}

    def forget_delivery(self, connection_id, delivery_id):
        self.deliveries.discard((str(connection_id), str(delivery_id)))

    def record_delivery(self, connection_id, delivery_id):
        key = (str(connection_id), str(delivery_id))
        if key in self.deliveries:
            return False
        self.deliveries.add(key)
        return True

    def mark_running(self, release_id, job_id, deployment_id):
        self.releases[release_id].update({'state': 'running', 'stage': 'source'})
        self.jobs[job_id]['status'] = 'running'
        self._deployment(deployment_id)['status'] = 'running'

    def set_digest(self, release_id, digest):
        self.releases[release_id].update({'digest': digest, 'stage': 'snapshot'})

    def fail_release(self, release_id, job_id, stage, logs):
        self.releases[release_id].update({'state': 'failed', 'stage': stage, 'logs': logs})
        self.jobs[job_id]['status'] = 'failed'

    def finish_deployment(self, deployment_id, status, stage, commit_sha,
                          commit_message, duration_ms, logs, release_id=None):
        row = self._deployment(deployment_id)
        row.update({'status': status, 'stage': stage, 'commit_sha': commit_sha,
                    'commit_message': commit_message, 'duration_ms': duration_ms,
                    'logs': logs, 'finished_at': NOW})

    def _deployment(self, deployment_id):
        return next(row for row in self.rows if row['id'] == deployment_id)

    def deployments(self, site_id, limit=50):
        return [dict(row) for row in self.rows if row['site_id'] == str(site_id)][:limit]

    def deployment(self, site_id, deployment_id):
        return next((dict(row) for row in self.rows
                     if row['id'] == str(deployment_id) and row['site_id'] == str(site_id)), None)

    def last_deployment(self, site_id):
        rows = [row for row in self.rows if row['site_id'] == str(site_id)]
        return dict(rows[0]) if rows else None

    def reconcile(self, site_id):
        for row in self.rows:
            if row['site_id'] != str(site_id) or row['status'] not in ('queued', 'running'):
                continue
            release = self.releases.get(row['release_id'])
            if release and release['state'] in ('ready', 'failed'):
                row['status'] = 'ready' if release['state'] == 'ready' else 'failed'
                row['stage'] = release.get('stage')
                row['logs'] = release.get('logs', '')
                row['finished_at'] = NOW

    def audit(self, site, user, event, detail):
        self.audits.append({'site': site.get('id'), 'event': event, 'detail': detail})


class FakeHelper:
    def __init__(self):
        self.calls = []
        self.result = {'status': 'ok', 'digest': 'a' * 64, 'commit_sha': 'abcdef1234567890',
                       'commit_message': 'Build the app', 'logs': 'fetched'}
        self.error = None

    def __call__(self, action, payload):
        self.calls.append({'action': action, 'payload': json.loads(json.dumps(payload))})
        if self.error:
            raise HelperError(self.error)
        return dict(self.result)


class FakeExecutor:
    def __init__(self):
        self.calls = []
        self.tasks = []
        self.run = False

    def submit(self, fn, *args):
        self.calls.append(args)
        self.tasks.append((fn, *args))
        if self.run:
            fn(*args)


class FakeRelease:
    def __init__(self):
        self.calls = []
        self.report = {'status': 'ready', 'stage': 'ready', 'logs': 'release ok',
                       'active_release': 'release-1', 'retained': ['release-1']}

    def __call__(self, release_id, job_id, site_id):
        self.calls.append((release_id, job_id, site_id))
        return dict(self.report)


def authenticate(x_user: str = Header(default='')):
    user = USERS.get(x_user)
    if not user:
        raise HTTPException(401, 'Authentication required')
    return user


def headers(user):
    return {'x-user': user}


@pytest.fixture
def panel(tmp_path):
    repo = FakeRepo()
    helper = FakeHelper()
    executor = FakeExecutor()
    release = FakeRelease()
    store = FileSecretStore(tmp_path / 'secrets')
    audits = []
    app = FastAPI()
    install_git_deploy(app, None, authenticate,
                       visible_site=lambda user, site: (
                           user['role'] == 'superadmin' or
                           (user['role'] == 'customer' and site['owner_id'] == user['id']) or
                           (user['role'] == 'reseller' and site.get('reseller_id') == user['id'])),
                       executor=executor, helper=helper, release_runner=release,
                       repository=repo, secret_store=store, clock=lambda: NOW,
                       keygen=lambda: ('PRIVATE-KEY', 'ssh-ed25519 AAAATEST cloudpanel-deploy'),
                       limiter=RateLimiter(limit=120, window=60))
    return {'client': TestClient(app), 'repo': repo, 'helper': helper,
            'executor': executor, 'release': release, 'store': store,
            'audits': audits}


def connect_body(**overrides):
    body = {'provider': 'github', 'repo_url': 'https://github.com/acme/app',
            'branch': 'main', 'auth': 'token', 'token': GH_TOKEN}
    body.update(overrides)
    return body


def connected(panel, **overrides):
    row = {
        'id': 'conn-' + S1, 'site_id': S1, 'created_by': 'u-root',
        'provider': 'github', 'repo_url': 'https://github.com/acme/app',
        'branch': 'main', 'auth': 'token', 'token_ref': 'token',
        'deploy_public_key': None, 'webhook_token': TOKEN,
        'webhook_secret_ref': 'webhook', 'build_cmd': [],
        'created_at': NOW, 'updated_at': NOW,
    }
    row.update(overrides)
    panel['repo'].connections[S1] = row
    panel['store'].write(S1, 'webhook', WEBHOOK_SECRET)
    return row


# --------------------------------------------------------------- pure validation


def test_github_repository_is_canonicalised():
    assert normalize_repo('github', 'https://github.com/acme/app.git/') == 'https://github.com/acme/app'


def test_gitlab_subgroup_repository_is_accepted():
    assert normalize_repo('gitlab', 'https://gitlab.com/team/sub/app') == 'https://gitlab.com/team/sub/app'


@pytest.mark.parametrize('url', [
    'http://github.com/acme/app',
    'https://gitlab.com/acme/app',
    'https://github.com/acme/app?x=1',
    'https://github.com/acme/app#x',
    'https://user:pass@github.com/acme/app',
    'https://github.com:8443/acme/app',
    'https://github.com/acme',
    'https://github.com/a/b/c',
    'https://github.com/acme/../app',
    'https://github.com/%61cme/app',
])
def test_github_repository_rejects_unsafe_shapes(url):
    with pytest.raises(ValueError):
        normalize_repo('github', url)


def test_gitlab_traversal_is_rejected():
    with pytest.raises(ValueError):
        normalize_repo('gitlab', 'https://gitlab.com/team/../app')


def test_unknown_provider_is_rejected():
    with pytest.raises(ValueError):
        normalize_repo('bitbucket', 'https://github.com/acme/app')


@pytest.mark.parametrize('ref', ['main', 'release/1.2', 'v1.0.0', 'abcdef1'])
def test_ref_accepts_branch_tag_and_sha(ref):
    assert normalize_ref(ref) == ref


@pytest.mark.parametrize('ref', ['../main', 'a..b', 'a//b', 'main/', '-bad', ''])
def test_ref_rejects_unsafe_values(ref):
    with pytest.raises(ValueError):
        normalize_ref(ref)


@pytest.mark.parametrize('argv', [
    ['npm', 'run', 'build'],
    ['pnpm', 'install', '--frozen-lockfile'],
    ['yarn', 'build'],
    ['composer', 'install', '--no-dev'],
    ['pip', 'install', '-r', 'requirements.txt'],
    ['dotnet', 'publish', '-c', 'Release'],
])
def test_build_allow_list_accepts_documented_managers(argv):
    assert validate_build_cmd(argv) == argv


@pytest.mark.parametrize('argv', [
    ['sh', '-c', 'id'],
    ['bash', '-c', 'id'],
    ['node', 'build.js'],
    ['npm', '/etc/passwd'],
    ['npm', '..'],
    ['npm', 'run', 'build;id'],
    ['npm', 'run', 'a b'],
    ['npm', 'run', 'x\ny'],
    'npm run build',
    [1, 2],
])
def test_build_allow_list_rejects_shell_and_unsafe_argv(argv):
    with pytest.raises(ValueError):
        validate_build_cmd(argv)


def test_token_validation_rejects_whitespace():
    with pytest.raises(ValueError):
        validate_token('ghp token with spaces')


# --------------------------------------------------------------------- connect


def test_connect_requires_manage_role(panel):
    response = panel['client'].post('/sites/%s/git/connect' % S1,
                                    headers=headers('c1'), json=connect_body())
    assert response.status_code == 403


def test_connect_unknown_site_is_404(panel):
    response = panel['client'].post('/sites/99999999-1111-4111-8111-111111111111/git/connect',
                                    headers=headers('root'), json=connect_body())
    assert response.status_code == 404


def test_connect_stores_token_in_file_not_database(panel):
    response = panel['client'].post('/sites/%s/git/connect' % S1,
                                    headers=headers('root'), json=connect_body())
    assert response.status_code == 201
    row = panel['repo'].connection(S1)
    assert row['token_ref'] == 'token'
    assert GH_TOKEN not in json.dumps(row, default=str)
    assert GH_TOKEN not in [str(value) for value in row.values()]
    path = panel['store'].path(S1, 'token')
    assert path.read_text() == GH_TOKEN
    assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_connect_rejects_token_without_auth_token(panel):
    body = connect_body(auth='none')
    body['token'] = GH_TOKEN
    response = panel['client'].post('/sites/%s/git/connect' % S1,
                                    headers=headers('root'), json=body)
    assert response.status_code == 422


def test_connect_requires_public_key_for_deploy_key_once(panel):
    body = connect_body(auth='deploy_key')
    body.pop('token')
    response = panel['client'].post('/sites/%s/git/connect' % S1,
                                    headers=headers('root'), json=body)
    assert response.status_code == 201
    data = response.json()
    assert data['deploy_key']['public_key'].startswith('ssh-ed25519')
    assert data['deploy_key']['algorithm'] == 'ed25519'
    key_path = panel['store'].path(S1, 'deploy_key')
    assert key_path.read_text() == 'PRIVATE-KEY'
    assert stat.S_IMODE(key_path.stat().st_mode) == 0o600


def test_connect_returns_webhook_secret_once(panel):
    response = panel['client'].post('/sites/%s/git/connect' % S1,
                                    headers=headers('root'), json=connect_body())
    data = response.json()
    assert data['webhook']['secret']
    assert data['webhook']['url'].endswith(TOKEN) or '/webhooks/git/' in data['webhook']['url']
    assert panel['store'].read(S1, 'webhook') == data['webhook']['secret']


def test_connect_duplicate_is_refused(panel):
    connected(panel)
    response = panel['client'].post('/sites/%s/git/connect' % S1,
                                    headers=headers('root'), json=connect_body())
    assert response.status_code == 409


def test_connect_invalid_repo_is_422(panel):
    response = panel['client'].post('/sites/%s/git/connect' % S1,
                                    headers=headers('root'),
                                    json=connect_body(repo_url='http://github.com/a/b'))
    assert response.status_code == 422
    assert panel['repo'].connection(S1) is None


def test_connect_invalid_provider_is_422(panel):
    response = panel['client'].post('/sites/%s/git/connect' % S1,
                                    headers=headers('root'),
                                    json=connect_body(provider='bitbucket'))
    assert response.status_code == 422


# ------------------------------------------------------------------------- GET


def test_get_without_connection_reports_capabilities(panel):
    body = panel['client'].get('/sites/%s/git' % S1, headers=headers('root')).json()
    assert body['connection'] is None
    assert body['capabilities']['can_manage'] is True


def test_get_masks_webhook_token_and_never_returns_secret(panel):
    connected(panel)
    body = panel['client'].get('/sites/%s/git' % S1, headers=headers('root')).json()
    url = body['connection']['webhook']['url']
    assert TOKEN not in url and '…' in url
    assert 'secret' not in body['connection']['webhook']
    assert body['connection']['webhook']['secret_set'] is True
    assert WEBHOOK_SECRET not in json.dumps(body)


def test_get_returns_deploy_public_key(panel):
    connected(panel, auth='deploy_key', token_ref=None,
              deploy_public_key='ssh-ed25519 AAAATEST cloudpanel-deploy')
    body = panel['client'].get('/sites/%s/git' % S1, headers=headers('root')).json()
    assert body['connection']['deploy_public_key'].startswith('ssh-ed25519')


def test_get_customer_own_site_only(panel):
    connected(panel)
    own = panel['client'].get('/sites/%s/git' % S1, headers=headers('c1'))
    other = panel['client'].get('/sites/%s/git' % S2, headers=headers('c1'))
    assert own.status_code == 200
    assert other.status_code == 404
    assert own.json()['capabilities']['can_manage'] is False


def test_get_anonymous_is_401(panel):
    assert panel['client'].get('/sites/%s/git' % S1).status_code == 401


# ----------------------------------------------------------------------- PATCH


def test_patch_updates_branch(panel):
    connected(panel)
    response = panel['client'].patch('/sites/%s/git' % S1, headers=headers('root'),
                                     json={'branch': 'release/1.0'})
    assert response.status_code == 200
    assert response.json()['connection']['branch'] == 'release/1.0'


def test_patch_updates_build_cmd(panel):
    connected(panel)
    response = panel['client'].patch('/sites/%s/git' % S1, headers=headers('root'),
                                     json={'build_cmd': ['npm', 'run', 'build']})
    assert response.status_code == 200
    assert response.json()['connection']['build_cmd'] == ['npm', 'run', 'build']


def test_patch_rejects_shell_build(panel):
    connected(panel)
    response = panel['client'].patch('/sites/%s/git' % S1, headers=headers('root'),
                                     json={'build_cmd': ['sh', '-c', 'id']})
    assert response.status_code == 422


def test_patch_empty_body_is_422(panel):
    connected(panel)
    response = panel['client'].patch('/sites/%s/git' % S1, headers=headers('root'), json={})
    assert response.status_code == 422


def test_patch_customer_is_403(panel):
    connected(panel)
    response = panel['client'].patch('/sites/%s/git' % S1, headers=headers('c1'),
                                     json={'branch': 'dev'})
    assert response.status_code == 403


def test_patch_other_site_is_404(panel):
    connected(panel)
    response = panel['client'].patch('/sites/%s/git' % S2, headers=headers('root'),
                                     json={'branch': 'dev'})
    assert response.status_code == 404


# ------------------------------------------------------------------ disconnect


def test_disconnect_removes_connection_and_secrets(panel):
    connected(panel)
    response = panel['client'].post('/sites/%s/git/disconnect' % S1,
                                    headers=headers('root'))
    assert response.status_code == 200
    assert panel['repo'].connection(S1) is None
    assert panel['store'].read(S1, 'webhook') is None


def test_disconnect_waits_for_active_job(panel):
    connected(panel)
    panel['repo'].active = True
    response = panel['client'].post('/sites/%s/git/disconnect' % S1,
                                    headers=headers('root'))
    assert response.status_code == 409


def test_disconnect_customer_is_403(panel):
    connected(panel)
    assert panel['client'].post('/sites/%s/git/disconnect' % S1,
                                headers=headers('c1')).status_code == 403


# ------------------------------------------------------------------ deploy now


def test_deploy_without_connection_is_409(panel):
    response = panel['client'].post('/sites/%s/git/deploy' % S1,
                                    headers=headers('root'), json={})
    assert response.status_code == 409


def test_deploy_customer_plan_allows(panel):
    connected(panel)
    response = panel['client'].post('/sites/%s/git/deploy' % S1,
                                    headers=headers('c1'), json={})
    assert response.status_code == 202
    assert panel['repo'].rows[0]['trigger'] == 'manual'


def test_deploy_customer_plan_denied_is_403(panel):
    connected(panel, site_id=S2)
    panel['repo'].connections[S2] = dict(panel['repo'].connections[S1], site_id=S2)
    response = panel['client'].post('/sites/%s/git/deploy' % S2,
                                    headers=headers('c2'), json={})
    assert response.status_code == 403


def test_deploy_other_customer_is_404(panel):
    connected(panel)
    response = panel['client'].post('/sites/%s/git/deploy' % S1,
                                    headers=headers('c2'), json={})
    assert response.status_code == 404


def test_deploy_site_not_ready_is_409(panel):
    connected(panel)
    panel['repo'].sites[S1]['state'] = 'provisioning'
    panel['repo'].enqueue_error = HTTPException(409, 'Site must be ready')
    response = panel['client'].post('/sites/%s/git/deploy' % S1,
                                    headers=headers('root'), json={})
    assert response.status_code == 409


def test_deploy_active_job_is_409(panel):
    connected(panel)
    panel['repo'].enqueue_error = HTTPException(409, 'Wait for this site’s current job')
    response = panel['client'].post('/sites/%s/git/deploy' % S1,
                                    headers=headers('root'), json={})
    assert response.status_code == 409


def test_deploy_capacity_is_429(panel):
    connected(panel)
    panel['repo'].enqueue_error = HTTPException(429, 'Job capacity exceeded')
    response = panel['client'].post('/sites/%s/git/deploy' % S1,
                                    headers=headers('root'), json={})
    assert response.status_code == 429


def test_deploy_invalid_ref_is_422(panel):
    connected(panel)
    response = panel['client'].post('/sites/%s/git/deploy' % S1,
                                    headers=headers('root'), json={'ref': '../etc'})
    assert response.status_code == 422


def test_deploy_enqueues_and_does_not_run_inline_by_default(panel):
    connected(panel)
    response = panel['client'].post('/sites/%s/git/deploy' % S1,
                                    headers=headers('root'), json={})
    assert response.status_code == 202
    assert panel['executor'].calls
    assert panel['helper'].calls == []


def test_deploy_helper_payload_never_contains_token_value(panel):
    connected(panel)
    panel['executor'].run = True
    panel['client'].post('/sites/%s/git/deploy' % S1, headers=headers('root'), json={})
    payload = json.dumps(panel['helper'].calls[0]['payload'])
    assert GH_TOKEN not in payload
    assert panel['helper'].calls[0]['payload']['token_path'].endswith('/token')


def test_deploy_success_records_sha_and_status(panel):
    connected(panel)
    panel['executor'].run = True
    response = panel['client'].post('/sites/%s/git/deploy' % S1,
                                    headers=headers('root'), json={})
    assert response.status_code == 202
    dep = panel['repo'].rows[0]
    assert dep['status'] == 'ready', (dep['stage'], dep['logs'])
    assert dep['commit_sha'] == 'abcdef1234567890'
    assert dep['commit_message'] == 'Build the app'
    assert dep['duration_ms'] is not None
    assert panel['release'].calls


def test_deploy_helper_failure_marks_failed_without_release(panel):
    connected(panel)
    panel['executor'].run = True
    panel['helper'].error = 'fetch failed'
    panel['client'].post('/sites/%s/git/deploy' % S1, headers=headers('root'), json={})
    dep = panel['repo'].rows[0]
    assert dep['status'] == 'failed'
    assert panel['release'].calls == []


def test_deploy_release_failure_marks_failed(panel):
    connected(panel)
    panel['executor'].run = True
    panel['release'].report = {'status': 'failed', 'stage': 'health', 'logs': 'probe failed'}
    panel['client'].post('/sites/%s/git/deploy' % S1, headers=headers('root'), json={})
    dep = panel['repo'].rows[0]
    assert dep['status'] == 'failed' and dep['stage'] == 'health'


def test_deploy_invalid_digest_is_rejected(panel):
    connected(panel)
    panel['executor'].run = True
    panel['helper'].result['digest'] = 'nope'
    panel['client'].post('/sites/%s/git/deploy' % S1, headers=headers('root'), json={})
    assert panel['repo'].rows[0]['status'] == 'failed'


def test_deploy_logs_redact_token_shapes(panel):
    connected(panel)
    panel['executor'].run = True
    panel['helper'].error = 'token=' + GH_TOKEN
    panel['client'].post('/sites/%s/git/deploy' % S1, headers=headers('root'), json={})
    logs = panel['repo'].rows[0]['logs']
    assert GH_TOKEN not in logs
    assert '[redacted]' in logs


# -------------------------------------------------------------------- history


def test_history_returns_expected_fields(panel):
    connected(panel)
    panel['executor'].run = True
    panel['client'].post('/sites/%s/git/deploy' % S1, headers=headers('root'), json={})
    body = panel['client'].get('/sites/%s/git/deployments' % S1,
                               headers=headers('root')).json()
    item = body['deployments'][0]
    for key in ('id', 'branch', 'commit_sha', 'status', 'duration_ms',
                'trigger', 'logs_url', 'created_at'):
        assert key in item
    assert item['status'] == 'ready'


def test_history_other_customer_is_404(panel):
    response = panel['client'].get('/sites/%s/git/deployments' % S1,
                                   headers=headers('c2'))
    assert response.status_code == 404


def test_history_limit_is_bounded(panel):
    connected(panel)
    body = panel['client'].get('/sites/%s/git/deployments?limit=10000' % S1,
                               headers=headers('root'))
    assert body.status_code == 200


def test_deployment_detail_redacts_logs(panel):
    connected(panel)
    panel['repo'].rows.append({
        'id': 'd1000000-1111-4111-8111-111111111111', 'site_id': S1, 'status': 'failed', 'stage': 'source',
        'branch': 'main', 'ref': 'main', 'commit_sha': None, 'commit_message': None,
        'trigger': 'manual', 'duration_ms': 10, 'actor_username': 'root',
        'release_id': None, 'created_at': NOW, 'finished_at': NOW,
        'logs': 'password=' + GH_TOKEN,
    })
    body = panel['client'].get('/sites/%s/git/deployments/d1000000-1111-4111-8111-111111111111' % S1,
                               headers=headers('root')).json()
    assert GH_TOKEN not in body['logs']
    assert '[redacted]' in body['logs']


def test_deployment_detail_other_site_is_404(panel):
    connected(panel)
    panel['repo'].rows.append({
        'id': 'd2000000-1111-4111-8111-111111111111', 'site_id': S1, 'status': 'ready', 'stage': 'ready',
        'branch': 'main', 'ref': 'main', 'commit_sha': None, 'commit_message': None,
        'trigger': 'manual', 'duration_ms': 10, 'actor_username': None,
        'release_id': None, 'created_at': NOW, 'finished_at': NOW, 'logs': '',
    })
    assert panel['client'].get('/sites/%s/git/deployments/d2000000-1111-4111-8111-111111111111' % S2,
                               headers=headers('root')).status_code == 404


# ------------------------------------------------------------------- rotation


def test_webhook_rotation_changes_url_and_secret(panel):
    connected(panel)
    old = panel['repo'].connection(S1)['webhook_token']
    response = panel['client'].post('/sites/%s/git/webhook/rotate' % S1,
                                    headers=headers('root'))
    assert response.status_code == 200
    data = response.json()
    assert data['webhook']['secret'] != WEBHOOK_SECRET
    assert panel['store'].read(S1, 'webhook') == data['webhook']['secret']
    assert panel['repo'].connection(S1)['webhook_token'] != old


def test_webhook_rotation_customer_is_403(panel):
    connected(panel)
    response = panel['client'].post('/sites/%s/git/webhook/rotate' % S1,
                                    headers=headers('c1'))
    assert response.status_code == 403


def test_token_rotation_stores_new_value_without_echo(panel):
    connected(panel)
    new = 'ghp_newtoken98765432'
    response = panel['client'].post('/sites/%s/git/token' % S1,
                                    headers=headers('root'), json={'token': new})
    assert response.status_code == 200
    assert panel['store'].read(S1, 'token') == new
    assert new not in response.text


def test_token_rotation_requires_token_auth(panel):
    connected(panel, auth='none', token_ref=None)
    response = panel['client'].post('/sites/%s/git/token' % S1,
                                    headers=headers('root'), json={'token': GH_TOKEN})
    assert response.status_code == 409


# -------------------------------------------------------------------- webhooks


def webhook_body(ref='refs/heads/main', **extra):
    data = {'ref': ref, 'after': 'abcdef1234567890',
            'repository': {'clone_url': 'https://github.com/acme/app'}}
    data.update(extra)
    return json.dumps(data).encode()


def github_headers(body, secret=WEBHOOK_SECRET, event='push', delivery='delivery-1'):
    return {
        'x-hub-signature-256': 'sha256=' + hmac.new(
            secret.encode(), body, hashlib.sha256).hexdigest(),
        'x-github-event': event,
        'x-github-delivery': delivery,
        'content-type': 'application/json',
    }


def test_webhook_valid_push_is_accepted(panel):
    connected(panel)
    body = webhook_body()
    response = panel['client'].post('/webhooks/git/' + TOKEN, content=body,
                                    headers=github_headers(body))
    assert response.status_code == 202
    assert response.json()['status'] == 'accepted'
    assert panel['repo'].rows[0]['trigger'] == 'webhook'


def test_webhook_invalid_signature_is_bare_401(panel):
    connected(panel)
    body = webhook_body()
    bad = dict(github_headers(body))
    bad['x-hub-signature-256'] = 'sha256=' + '0' * 64
    response = panel['client'].post('/webhooks/git/' + TOKEN, content=body,
                                    headers=bad)
    assert response.status_code == 401
    assert response.json() == {'detail': 'Unauthorized'}
    assert panel['repo'].rows == []


def test_webhook_missing_signature_is_401(panel):
    connected(panel)
    body = webhook_body()
    response = panel['client'].post('/webhooks/git/' + TOKEN, content=body,
                                    headers={'x-github-event': 'push'})
    assert response.status_code == 401


def test_webhook_unknown_token_is_401(panel):
    body = webhook_body()
    response = panel['client'].post('/webhooks/git/' + 'z' * 32, content=body,
                                    headers=github_headers(body))
    assert response.status_code == 401


def test_webhook_branch_mismatch_is_ignored(panel):
    connected(panel)
    body = webhook_body('refs/heads/dev')
    response = panel['client'].post('/webhooks/git/' + TOKEN, content=body,
                                    headers=github_headers(body))
    assert response.status_code == 202
    assert response.json()['status'] == 'ignored'
    assert panel['repo'].rows == []


def test_webhook_replay_is_deduplicated(panel):
    connected(panel)
    body = webhook_body()
    first = panel['client'].post('/webhooks/git/' + TOKEN, content=body,
                                 headers=github_headers(body))
    second = panel['client'].post('/webhooks/git/' + TOKEN, content=body,
                                  headers=github_headers(body))
    assert first.status_code == 202 and first.json()['status'] == 'accepted'
    assert second.status_code == 202 and second.json()['status'] == 'duplicate'
    assert len(panel['repo'].rows) == 1


def test_webhook_replay_with_forged_delivery_id_is_duplicate(panel):
    """The replay key comes from the signed body, not the client header."""
    connected(panel)
    body = webhook_body()
    first = panel['client'].post('/webhooks/git/' + TOKEN, content=body,
                                 headers=github_headers(body, delivery='delivery-1'))
    forged = panel['client'].post('/webhooks/git/' + TOKEN, content=body,
                                  headers=github_headers(body, delivery='forged-delivery-9'))
    assert first.json()['status'] == 'accepted'
    assert forged.json()['status'] == 'duplicate'
    assert len(panel['repo'].rows) == 1
    # A different body under the same client id is a different delivery.
    fresh = webhook_body(after='ffffffff9999')
    other = panel['client'].post('/webhooks/git/' + TOKEN, content=fresh,
                                 headers=github_headers(fresh, delivery='delivery-1'))
    assert other.json()['status'] in ('accepted', 'ignored')
    assert len(panel['repo'].rows) == 2


def test_webhook_ping_is_acknowledged(panel):
    connected(panel)
    body = webhook_body()
    response = panel['client'].post('/webhooks/git/' + TOKEN, content=body,
                                    headers=github_headers(body, event='ping'))
    assert response.status_code == 202
    assert response.json()['status'] == 'pong'


def test_webhook_other_event_is_ignored(panel):
    connected(panel)
    body = webhook_body()
    response = panel['client'].post('/webhooks/git/' + TOKEN, content=body,
                                    headers=github_headers(body, event='issues'))
    assert response.status_code == 202
    assert response.json()['status'] == 'ignored'


def test_gitlab_webhook_valid_token_is_accepted(panel):
    connected(panel, provider='gitlab', repo_url='https://gitlab.com/acme/app')
    body = webhook_body()
    response = panel['client'].post('/webhooks/git/' + TOKEN, content=body,
                                    headers={'x-gitlab-token': WEBHOOK_SECRET,
                                             'x-gitlab-event': 'Push Hook',
                                             'content-type': 'application/json'})
    assert response.status_code == 202
    assert response.json()['status'] == 'accepted'


def test_gitlab_webhook_wrong_token_is_401(panel):
    connected(panel, provider='gitlab')
    body = webhook_body()
    response = panel['client'].post('/webhooks/git/' + TOKEN, content=body,
                                    headers={'x-gitlab-token': 'wrong',
                                             'x-gitlab-event': 'Push Hook'})
    assert response.status_code == 401
    assert response.json() == {'detail': 'Unauthorized'}


def test_webhook_rate_limit(panel):
    repo = panel['repo']
    helper = panel['helper']
    executor = panel['executor']
    release = panel['release']
    store = panel['store']
    app = FastAPI()
    install_git_deploy(app, None, authenticate,
                       visible_site=lambda user, site: True,
                       executor=executor, helper=helper, release_runner=release,
                       repository=repo, secret_store=store, clock=lambda: NOW,
                       limiter=RateLimiter(limit=1, window=60))
    client = TestClient(app)
    connected(panel)
    body = webhook_body()
    first = client.post('/webhooks/git/' + TOKEN, content=body,
                        headers=github_headers(body))
    second = client.post('/webhooks/git/' + TOKEN, content=body,
                         headers=github_headers(body, delivery='delivery-2'))
    assert first.status_code == 202
    assert second.status_code == 429


def test_webhook_oversized_body_is_413(panel):
    connected(panel)
    body = b'{' + b'a' * (1024 * 1024 + 10) + b'}'
    response = panel['client'].post('/webhooks/git/' + TOKEN, content=body,
                                    headers=github_headers(body))
    assert response.status_code == 413


def test_webhook_busy_site_queues_one_follow_up(panel):
    connected(panel)
    panel['repo'].enqueue_error = HTTPException(409, 'busy')
    body = webhook_body()
    response = panel['client'].post('/webhooks/git/' + TOKEN, content=body,
                                    headers=github_headers(body))
    assert response.status_code == 202
    assert response.json() == {'status': 'queued', 'reason': 'busy'}
    # Later pushes share the queued follow-up: it deploys the branch head.
    other = webhook_body(after='b' * 40)
    assert panel['client'].post('/webhooks/git/' + TOKEN, content=other,
                                headers=github_headers(other)).json()['status'] == 'queued'
    (task, *args), = panel['executor'].tasks
    panel['repo'].enqueue_error = None
    panel['executor'].run = True
    task(*args)
    assert [row['trigger'] for row in panel['repo'].rows] == ['webhook']
    assert len(panel['release'].calls) == 1


@pytest.mark.parametrize('trigger', ['webhook', 'manual'])
def test_suspended_subscription_does_not_deploy(panel, trigger):
    connected(panel)
    panel['repo'].sites[S1]['subscription_status'] = 'suspended'
    if trigger == 'manual':
        assert panel['client'].post('/sites/%s/git/deploy' % S1, headers=headers('root'),
                                    json={}).status_code == 409
    else:
        body = webhook_body()
        response = panel['client'].post('/webhooks/git/' + TOKEN, content=body,
                                        headers=github_headers(body))
        assert response.json() == {'status': 'ignored', 'reason': 'suspended'}
        assert panel['repo'].deliveries == set()
    assert panel['repo'].rows == [] and panel['executor'].calls == []


def test_webhook_never_returns_secret_on_failure(panel):
    connected(panel)
    body = webhook_body()
    bad = dict(github_headers(body))
    bad['x-hub-signature-256'] = 'sha256=' + '1' * 64
    response = panel['client'].post('/webhooks/git/' + TOKEN, content=body,
                                    headers=bad)
    assert WEBHOOK_SECRET not in response.text
    assert GH_TOKEN not in response.text


# ------------------------------------------------------------------ reconcile


def test_history_reconciles_interrupted_release(panel):
    connected(panel)
    panel['repo'].rows.append({
        'id': 'dep-r', 'site_id': S1, 'status': 'running', 'stage': 'source',
        'branch': 'main', 'ref': 'main', 'commit_sha': None, 'commit_message': None,
        'trigger': 'manual', 'duration_ms': None, 'actor_username': None,
        'release_id': 'release-r', 'created_at': NOW, 'finished_at': None, 'logs': '',
    })
    panel['repo'].releases['release-r'] = {'state': 'ready', 'stage': 'ready',
                                           'logs': 'recovered', 'digest': 'a' * 64}
    body = panel['client'].get('/sites/%s/git/deployments' % S1,
                               headers=headers('root')).json()
    assert body['deployments'][0]['status'] == 'ready'


def test_deploy_unsupported_runtime_is_409(panel):
    connected(panel)
    panel['repo'].sites[S1]['kind'] = None
    response = panel['client'].post('/sites/%s/git/deploy' % S1,
                                    headers=headers('root'), json={})
    assert response.status_code == 409


def test_webhook_busy_delivery_can_retry(panel):
    connected(panel)
    panel['repo'].enqueue_error = HTTPException(409, 'busy')
    panel['executor'].run = True  # the follow-up runs and is refused as well
    body = webhook_body()
    first = panel['client'].post('/webhooks/git/' + TOKEN, content=body,
                                 headers=github_headers(body))
    assert first.json()['status'] == 'queued'
    panel['repo'].enqueue_error = None
    second = panel['client'].post('/webhooks/git/' + TOKEN, content=body,
                                  headers=github_headers(body))
    assert second.json()['status'] == 'accepted'


def test_webhook_not_ready_site_delivery_can_retry(panel):
    connected(panel)
    panel['repo'].sites[S1]['state'] = 'provisioning'
    body = webhook_body()
    first = panel['client'].post('/webhooks/git/' + TOKEN, content=body,
                                 headers=github_headers(body))
    assert first.json()['status'] == 'ignored'
    panel['repo'].sites[S1]['state'] = 'ready'
    second = panel['client'].post('/webhooks/git/' + TOKEN, content=body,
                                  headers=github_headers(body))
    assert second.json()['status'] == 'accepted'


def test_webhook_without_ref_is_ignored(panel):
    connected(panel)
    body = json.dumps({'after': 'abcdef1234567890'}).encode()
    response = panel['client'].post('/webhooks/git/' + TOKEN, content=body,
                                    headers=github_headers(body))
    assert response.status_code == 202
    assert response.json()['status'] == 'ignored'


def test_deploy_audit_records_outcome(panel):
    connected(panel)
    panel['executor'].run = True
    panel['client'].post('/sites/%s/git/deploy' % S1, headers=headers('root'), json={})
    events = [item['event'] for item in panel['repo'].audits]
    assert 'git.deploy' in events


def test_invoke_helper_passes_the_release_uuid_on_argv(monkeypatch):
    import git_deploy_api as module
    captured = {}

    class Result:
        returncode = 0
        stdout = b'{"status":"ok","digest":"' + b'a' * 64 + b'"}'

    def fake_run(args, **kwargs):
        captured['args'] = args
        captured['payload'] = kwargs.get('input')
        return Result()

    monkeypatch.setattr(module.subprocess, 'run', fake_run)
    release = '11111111-1111-4111-8111-111111111111'
    module.invoke_helper('fetch', {'release_id': release, 'site_id': release})
    assert captured['args'] == ['/usr/bin/sudo', '-n', module.HELPER, 'fetch', release]
    assert captured['payload'] == ('{"release_id":"%s","site_id":"%s"}'
                                   % (release, release)).encode()
