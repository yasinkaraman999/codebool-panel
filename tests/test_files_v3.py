"""File-manager v3 API: touch, dirsize, copy, move and scoped search.

Same harness as tests/test_files_v2.py: the router is mounted on a throwaway
FastAPI app with an injected domain loader, helper and auditor. The helper is a
fake that records the exact payload; the filesystem rules themselves
(symlinks, ownership, quota walls) are covered against the real FileJail in
tests/test_files_helper_v3.py.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / 'services' / 'control-api'))

import pytest
from fastapi import FastAPI, HTTPException, Request
from fastapi.testclient import TestClient

from files_api import install_files

D1 = '11111111-1111-4111-8111-111111111111'
D3 = '33333333-3333-4333-8333-333333333333'
S1 = 'aaaaaaaa-1111-4111-8111-111111111111'
S3 = 'cccccccc-3333-4333-8333-333333333333'

USERS = {
    'c1': {'id': 'u-c1', 'role': 'customer', 'reseller_id': 'u-r1'},
    'c2': {'id': 'u-c2', 'role': 'customer', 'reseller_id': 'u-r2'},
    'root': {'id': 'u-root', 'role': 'superadmin', 'reseller_id': None},
}


def row(domain_id, hostname, site_id, **overrides):
    data = {'domain_id': domain_id, 'hostname': hostname, 'site_id': site_id,
            'docroot': None, 'kind': 'php', 'state': 'ready',
            'owner_id': 'u-c1', 'reseller_id': 'u-r1',
            'subscription_id': None, 'quota_mb': 512, 'plan_limits': {}}
    data.update(overrides)
    return data


class FakeHelper:
    def __init__(self, incoming):
        self.incoming = incoming
        self.calls = []
        self.fail = {}
        self.sources = []

    def __call__(self, action, payload):
        self.calls.append((action, dict(payload)))
        if action in self.fail:
            return dict(self.fail[action])
        if action == 'upload':
            source = Path(payload['source'])
            self.sources.append((source.exists(), source.stat().st_size))
            return {'status': 'ok', 'size': 0, 'backup': False}
        if action == 'usage':
            return {'status': 'ok', 'bytes': 4096, 'files': 3, 'partial': True}
        if action in ('copy', 'move'):
            return {'status': 'ok', 'count': len(payload['paths']), 'skipped': 1,
                    'names': [p.rsplit('/', 1)[-1] for p in payload['paths']]}
        if action == 'search':
            return {'status': 'ok', 'results': [
                {'path': 'sub/a.txt', 'name': 'a.txt', 'type': 'file', 'size': 3,
                 'mtime': 1, 'secret': False}], 'truncated': False, 'scanned': 2}
        return {'status': 'ok'}


@pytest.fixture
def panel(tmp_path):
    spool = tmp_path / 'spool'
    spool.mkdir(mode=0o700)
    incoming = tmp_path / 'incoming'
    incoming.mkdir(mode=0o700)
    helper = FakeHelper(incoming)
    audits = []
    rows = {
        D1: row(D1, 'one.example.com', S1),
        D3: row(D3, 'app.example.com', S3, kind='dotnet'),
    }

    def authenticate(request: Request):
        name = request.headers.get('x-user', 'c1')
        if name == 'anon':
            raise HTTPException(401, 'Invalid authentication')
        return USERS[name]

    def visible(user, site):
        if user['role'] == 'superadmin':
            return True
        return site['owner_id'] == user['id']

    def audit(site_row, user, event, payload):
        audits.append((event, payload, user['id'], site_row['domain_id']))

    app = FastAPI()
    install_files(app, connect=lambda: None, authenticate=authenticate,
                  visible_site=visible, helper=helper,
                  load_domain=lambda domain_id, _user: rows.get(domain_id),
                  audit=audit, spool_dir=spool, incoming_dir=incoming)
    with TestClient(app) as client:
        yield {'client': client, 'helper': helper, 'audits': audits,
               'incoming': incoming, 'spool': spool}


def root_user(request: Request):
    return USERS['root']


def url(path, domain=D1):
    return '/domains/%s/files%s' % (domain, path)


def root_headers():
    return {'x-user': 'root'}


def actions(panel, name):
    return [call for call in panel['helper'].calls if call[0] == name]


# -- touch ------------------------------------------------------------------

def test_touch_creates_one_empty_file_without_overwrite(panel):
    response = panel['client'].post(url('/touch'), headers=root_headers(),
                                    json={'path': 'sub', 'name': 'new.txt'})
    assert response.status_code == 200
    assert response.json() == {'path': 'sub', 'name': 'new.txt', 'size': 0}
    action, payload = actions(panel, 'upload')[0]
    assert payload['overwrite'] is False and payload['name'] == 'new.txt'
    assert payload['path'] == 'sub'
    # An empty staged source existed during the call and is gone afterwards.
    assert panel['helper'].sources == [(True, 0)]
    assert list(panel['incoming'].glob('up-*')) == []
    events = [(e[0], e[1]['phase']) for e in panel['audits']]
    assert events == [('files.touch', 'intent'), ('files.touch', 'ok')]


def test_touch_existing_name_is_409(panel):
    panel['helper'].fail['upload'] = {'status': 'error', 'code': 'exists'}
    response = panel['client'].post(url('/touch'), headers=root_headers(),
                                    json={'path': '', 'name': 'index.php'})
    assert response.status_code == 409
    assert list(panel['incoming'].glob('up-*')) == []
    assert panel['audits'][-1][1]['phase'] == 'error'


@pytest.mark.parametrize('name', ['..', '.', '.cpfm-x', 'x\x00y', '', 'a\x1fb'])
def test_touch_rejects_bad_names(panel, name):
    response = panel['client'].post(url('/touch'), headers=root_headers(),
                                    json={'path': '', 'name': name})
    assert response.status_code == 422
    assert not actions(panel, 'upload')


@pytest.mark.parametrize('name', ['.env', 'wp-config.php', 'server.pem', '.htaccess', '.user.ini', 'x.SH'])
def test_touch_takes_any_name(panel, name):
    response = panel['client'].post(url('/touch'), headers=root_headers(), json={'path': 'sub', 'name': name})
    assert response.status_code == 200 and actions(panel, 'upload')[0][1]['name'] == name


def test_touch_refuses_what_the_server_blocks(panel, monkeypatch):
    monkeypatch.setenv('CLOUDPANEL_FILES_BLOCKED_NAMES', '.user.ini')
    response = panel['client'].post(url('/touch'), headers=root_headers(), json={'path': '', 'name': '.user.ini'})
    assert response.status_code == 403 and not actions(panel, 'upload')
    assert panel['audits'][-1][1]['phase'] == 'denied'


@pytest.mark.parametrize('path', ['../x', '/etc', 'a/../../b', 'a//b'])
def test_touch_rejects_escaping_dir(panel, path):
    response = panel['client'].post(url('/touch'), headers=root_headers(),
                                    json={'path': path, 'name': 'a.txt'})
    assert response.status_code in (403, 422)
    assert not actions(panel, 'upload')


def test_touch_requires_write_and_blocks_foreign(panel):
    client = panel['client']
    # customer without plan write is read-only
    assert client.post(url('/touch'), headers={'x-user': 'c1'},
                       json={'name': 'a.txt'}).status_code == 403
    # foreign customer cannot even see the domain
    assert client.post(url('/touch'), headers={'x-user': 'c2'},
                       json={'name': 'a.txt'}).status_code == 404
    assert client.post(url('/touch'), headers={'x-user': 'anon'},
                       json={'name': 'a.txt'}).status_code == 401
    assert not actions(panel, 'upload')
    # an application site is edited like a PHP site
    assert client.post(url('/touch', D3), headers=root_headers(),
                       json={'name': 'a.txt'}).status_code < 300


# -- dirsize ----------------------------------------------------------------

def test_dirsize_returns_bounded_result(panel):
    response = panel['client'].get(url('/dirsize'), params={'path': 'sub/deep'},
                                   headers=root_headers())
    assert response.status_code == 200
    assert response.json() == {'path': 'sub/deep', 'bytes': 4096, 'files': 3,
                               'partial': True}
    action, payload = actions(panel, 'usage')[0]
    assert payload['path'] == 'sub/deep' and payload['root'] == 'docroot'


@pytest.mark.parametrize('path', ['../x', '/etc', 'a/./b', 'a//b'])
def test_dirsize_rejects_escape(panel, path):
    response = panel['client'].get(url('/dirsize'), params={'path': path},
                                   headers=root_headers())
    assert response.status_code in (403, 422)
    assert not actions(panel, 'usage')


def test_dirsize_requires_visible_domain_and_a_path(panel):
    client = panel['client']
    assert client.get(url('/dirsize'), params={'path': 'a'},
                      headers={'x-user': 'c2'}).status_code == 404
    assert client.get(url('/dirsize'), headers=root_headers()).status_code == 422
    assert client.get(url('/dirsize'), params={'path': ''},
                      headers=root_headers()).status_code == 422


def test_dirsize_symlink_error_maps_to_403(panel):
    panel['helper'].fail['usage'] = {'status': 'error', 'code': 'symlink'}
    response = panel['client'].get(url('/dirsize'), params={'path': 'link'},
                                   headers=root_headers())
    assert response.status_code == 403


def test_dirsize_is_rate_limited(panel):
    statuses = [panel['client'].get(url('/dirsize'), params={'path': 'a'},
                                    headers=root_headers()).status_code
                for _ in range(32)]
    assert statuses[:30] == [200] * 30 and 429 in statuses[30:]


# -- copy / move ------------------------------------------------------------

@pytest.mark.parametrize('route,action', [('/copy', 'copy'), ('/move', 'move')])
def test_transfer_success_forwards_exact_payload(panel, route, action):
    response = panel['client'].post(
        url(route), headers=root_headers(),
        json={'paths': ['a.txt', 'dir/b.txt'], 'dest': 'target'})
    assert response.status_code == 200
    body = response.json()
    assert body['dest'] == 'target' and body['names'] == ['a.txt', 'b.txt']
    assert body['skipped'] == 1
    verb, payload = actions(panel, action)[0]
    assert payload['paths'] == ['a.txt', 'dir/b.txt'] and payload['dest'] == 'target'
    assert payload['overwrite'] is False and payload['root'] == 'docroot'
    assert payload['blocked_names'] == [] and payload['open_secrets'] is True
    events = [(e[0], e[1]['phase']) for e in panel['audits']]
    assert events == [('files.' + action, 'intent'), ('files.' + action, 'ok')]


def test_copy_carries_keep_both(panel):
    panel['client'].post(url('/copy'), headers=root_headers(),
                         json={'paths': ['a.txt'], 'dest': '', 'keep_both': True})
    payload = actions(panel, 'copy')[0][1]
    assert payload['keep_both'] is True
    # keep_both is a copy-only option
    response = panel['client'].post(url('/move'), headers=root_headers(),
                                    json={'paths': ['a.txt'], 'dest': 'x',
                                          'keep_both': True})
    assert response.status_code == 422


@pytest.mark.parametrize('route', ['/copy', '/move'])
def test_transfer_conflict_reports_name_and_overwrite_is_explicit(panel, route):
    panel['helper'].fail[route[1:]] = {'status': 'error', 'code': 'exists',
                                       'message': 'index.php'}
    response = panel['client'].post(url(route), headers=root_headers(),
                                    json={'paths': ['a/index.php'], 'dest': 'b'})
    assert response.status_code == 409
    detail = response.json()['detail']
    assert detail['code'] == 'exists' and detail['name'] == 'index.php'
    assert 'index.php' in detail['message']
    assert panel['audits'][-1][1]['phase'] == 'error'
    del panel['helper'].fail[route[1:]]
    panel['client'].post(url(route), headers=root_headers(),
                         json={'paths': ['a/index.php'], 'dest': 'b',
                               'overwrite': True})
    assert actions(panel, route[1:])[-1][1]['overwrite'] is True


def test_conflict_name_from_helper_is_validated(panel):
    panel['helper'].fail['copy'] = {'status': 'error', 'code': 'exists',
                                    'message': '../../etc/passwd'}
    response = panel['client'].post(url('/copy'), headers=root_headers(),
                                    json={'paths': ['a'], 'dest': 'b'})
    assert response.status_code == 409
    assert response.json()['detail'] == 'Bu adda bir dosya veya klasör zaten var.'


@pytest.mark.parametrize('route', ['/copy', '/move'])
def test_into_itself_is_refused_before_the_helper(panel, route):
    for dest in ('sub', 'sub/child', 'sub/child/deeper'):
        response = panel['client'].post(url(route), headers=root_headers(),
                                        json={'paths': ['sub'], 'dest': dest})
        assert response.status_code == 422, dest
    assert not actions(panel, route[1:])
    assert panel['audits'][-1][1]['phase'] == 'denied'


def test_move_into_the_same_folder_is_refused(panel):
    response = panel['client'].post(url('/move'), headers=root_headers(),
                                    json={'paths': ['sub/a.txt'], 'dest': 'sub'})
    assert response.status_code == 422
    assert not actions(panel, 'move')


@pytest.mark.parametrize('route', ['/copy', '/move'])
@pytest.mark.parametrize('paths,dest', [
    (['../x'], 'a'), (['/etc/passwd'], 'a'), (['a/../../b'], 'a'), (['a\\b'], 'a'),
    (['a'], '../up'), (['a'], '/abs'), (['a'], 'b/../../c'), ([''], 'a'),
    (['a'], 'b//c'), (['a\x00'], 'b'), (['.cpfm-trash/x'], 'b'), (['a'], '.cpfm-trash'),
])
def test_traversal_in_paths_or_dest_is_rejected(panel, route, paths, dest):
    response = panel['client'].post(url(route), headers=root_headers(),
                                    json={'paths': paths, 'dest': dest})
    assert response.status_code in (403, 422)
    assert not panel['helper'].calls


@pytest.mark.parametrize('route', ['/copy', '/move'])
def test_secret_files_go_along_blocked_names_do_not(panel, route, monkeypatch):
    client = panel['client']
    for paths, dest in ((['.env'], 'b'), (['x/wp-config.php'], 'b'), (['a'], '.git-credentials')):
        assert client.post(url(route), headers=root_headers(),
                           json={'paths': paths, 'dest': dest}).status_code == 200
    monkeypatch.setenv('CLOUDPANEL_FILES_BLOCKED_NAMES', '.htaccess')
    assert client.post(url(route), headers=root_headers(),
                       json={'paths': ['.htaccess'], 'dest': 'b'}).status_code == 403
    assert panel['audits'][-1][1]['phase'] == 'denied'


@pytest.mark.parametrize('route', ['/copy', '/move'])
def test_duplicate_and_nested_selection_is_refused(panel, route):
    for paths in (['a', 'a'], ['a', 'a/b'], ['a/b', 'a']):
        response = panel['client'].post(url(route), headers=root_headers(),
                                        json={'paths': paths, 'dest': 'z'})
        assert response.status_code == 422, paths
    assert not actions(panel, route[1:])


@pytest.mark.parametrize('route', ['/copy', '/move'])
def test_transfer_size_limits_and_unknown_fields(panel, route):
    client = panel['client']
    assert client.post(url(route), headers=root_headers(),
                       json={'paths': [], 'dest': ''}).status_code == 422
    assert client.post(url(route), headers=root_headers(),
                       json={'paths': ['x%d' % i for i in range(5001)],
                             'dest': 'a'}).status_code == 422
    assert client.post(url(route), headers=root_headers(),
                       json={'paths': ['x'], 'dest': 'a', 'root': '/'}).status_code == 422


def test_copy_quota_exceeded_is_507_and_audited(panel):
    panel['helper'].fail['copy'] = {'status': 'error', 'code': 'quota'}
    response = panel['client'].post(url('/copy'), headers=root_headers(),
                                    json={'paths': ['big'], 'dest': 'x'})
    assert response.status_code == 507
    assert 'kota' in response.json()['detail'].lower()
    assert panel['audits'][-1][1]['phase'] == 'error'


def test_copy_forwards_pool_limit_for_the_helper_quota_wall(tmp_path):
    spool = tmp_path / 's'
    spool.mkdir(mode=0o700)
    incoming = tmp_path / 'i'
    incoming.mkdir(mode=0o700)
    helper = FakeHelper(incoming)
    pool = {'limit_mb': 100, 'limit_bytes': 100 << 20, 'used_bytes': 99 << 20,
            'percent': 99.0, 'unlimited': False, 'source': 'test'}
    app = FastAPI()
    install_files(app, connect=lambda: None,
                  authenticate=root_user,
                  visible_site=lambda user, site: True, helper=helper,
                  load_domain=lambda d, u: row(D1, 'one.example.com', S1,
                                               subscription_id='sub-1'),
                  audit=lambda *a: None, spool_dir=spool, incoming_dir=incoming,
                  pool=lambda subscription_id: pool)
    with TestClient(app) as client:
        client.post(url('/copy'), json={'paths': ['a'], 'dest': 'b'})
    payload = helper.calls[0][1]
    assert payload['pool_limit_bytes'] == 100 << 20
    assert payload['pool_used_bytes'] == 99 << 20


@pytest.mark.parametrize('route', ['/copy', '/move'])
def test_transfer_access_control(panel, route):
    client = panel['client']
    body = {'paths': ['a'], 'dest': 'b'}
    assert client.post(url(route), headers={'x-user': 'c1'}, json=body).status_code == 403
    assert client.post(url(route), headers={'x-user': 'c2'}, json=body).status_code == 404
    assert client.post(url(route), headers={'x-user': 'anon'}, json=body).status_code == 401
    assert client.post(url(route, 'nope'), headers=root_headers(), json=body).status_code == 404
    assert not panel['helper'].calls


def test_transfer_requires_csrf_when_a_session_cookie_is_present(panel):
    client = panel['client']
    client.cookies.set('control_session', 'x')
    client.cookies.set('control_csrf', 'token')
    body = {'paths': ['a'], 'dest': 'b'}
    assert client.post(url('/copy'), headers=root_headers(), json=body).status_code == 403
    ok = client.post(url('/copy'), headers={**root_headers(), 'x-csrf-token': 'token'},
                     json=body)
    assert ok.status_code == 200


def test_transfer_is_rate_limited(panel):
    statuses = [panel['client'].post(url('/move'), headers=root_headers(),
                                     json={'paths': ['a%d' % i], 'dest': 'b'}).status_code
                for i in range(122)]
    assert statuses[:120] == [200] * 120 and 429 in statuses[120:]


def test_helper_names_that_are_unsafe_are_dropped(panel):
    class Odd(FakeHelper):
        def __call__(self, action, payload):
            if action == 'copy':
                return {'status': 'ok', 'count': 2, 'names': ['ok.txt', '../evil']}
            return super().__call__(action, payload)
    app = FastAPI()
    install_files(app, connect=lambda: None, authenticate=root_user,
                  visible_site=lambda u, s: True, helper=Odd(panel['incoming']),
                  load_domain=lambda d, u: row(D1, 'one.example.com', S1),
                  audit=lambda *a: None, spool_dir=panel['spool'],
                  incoming_dir=panel['incoming'])
    with TestClient(app) as client:
        data = client.post(url('/copy'), json={'paths': ['a', 'b'], 'dest': 'c'}).json()
    assert data['names'] == ['ok.txt']


# -- search -----------------------------------------------------------------

def test_search_can_be_scoped_to_a_directory(panel):
    response = panel['client'].get(url('/search'), headers=root_headers(),
                                   params={'q': 'a', 'path': 'sub'})
    assert response.status_code == 200 and response.json()['path'] == 'sub'
    assert actions(panel, 'search')[0][1]['path'] == 'sub'
    default = panel['client'].get(url('/search'), headers=root_headers(),
                                  params={'q': 'a'})
    assert default.json()['path'] == ''
    assert actions(panel, 'search')[1][1]['path'] == ''


@pytest.mark.parametrize('path', ['../x', '/etc', 'a//b'])
def test_search_path_cannot_escape(panel, path):
    response = panel['client'].get(url('/search'), headers=root_headers(),
                                   params={'q': 'a', 'path': path})
    assert response.status_code in (403, 422)
    assert not actions(panel, 'search')
