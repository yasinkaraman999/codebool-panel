"""File-manager API contract: RBAC/IDOR, traversal, caps, secrets, audit, CSRF.

The router is mounted on a throwaway FastAPI app. The domain loader, auditor and
root helper are injected so every branch is exercised without PostgreSQL; the
default SQL loader/auditor are covered separately by `test_files_api_db.py`.
"""
import base64
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / 'services' / 'control-api'))

import pytest
from fastapi import FastAPI, HTTPException, Request
from fastapi.testclient import TestClient

import files_api
from files_api import MAX_READ, MAX_WRITE, install_files

D1 = '11111111-1111-4111-8111-111111111111'
D2 = '22222222-2222-4222-8222-222222222222'
D3 = '33333333-3333-4333-8333-333333333333'
D4 = '44444444-4444-4444-8444-444444444444'
D5 = '55555555-5555-4555-8555-555555555555'
D6 = '66666666-6666-4666-8666-666666666666'
D7 = '77777777-7777-4777-8777-777777777777'
S1 = 'aaaaaaaa-1111-4111-8111-111111111111'
S2 = 'bbbbbbbb-2222-4222-8222-222222222222'
S3 = 'cccccccc-3333-4333-8333-333333333333'

USERS = {
    'c1': {'id': 'u-c1', 'role': 'customer', 'reseller_id': 'u-r1'},
    'c2': {'id': 'u-c2', 'role': 'customer', 'reseller_id': 'u-r2'},
    'r1': {'id': 'u-r1', 'role': 'reseller', 'reseller_id': None},
    'r2': {'id': 'u-r2', 'role': 'reseller', 'reseller_id': None},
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
    def __init__(self, tmp):
        self.tmp = tmp
        self.calls = []
        self.fail = {}
        self.binary = False
        self.read_size = None
        self.download_name = 'a.txt'
        self.upload_exists = set()
        self.entries = [
            {'name': 'index.php', 'type': 'file', 'size': 10,
             'mtime': 1700000000, 'mode': 420, 'owner': 'site'},
            {'name': '.env', 'type': 'file', 'size': 12,
             'mtime': 1700000001, 'mode': 420, 'owner': 'site'},
            {'name': 'link', 'type': 'symlink', 'size': 4,
             'mtime': 1700000002, 'mode': 511, 'owner': 'site'},
            {'name': 'dir', 'type': 'dir', 'size': 96,
             'mtime': 1700000003, 'mode': 493, 'owner': 'site'},
            {'name': 'foreign.txt', 'type': 'file', 'size': 1,
             'mtime': 1700000004, 'mode': 420, 'owner': 'other'},
        ]

    def __call__(self, action, payload):
        self.calls.append((action, dict(payload)))
        if action in self.fail:
            return {'status': 'error', 'code': self.fail[action]}
        if action == 'list':
            return {'status': 'ok', 'root': payload['root'], 'kind': 'php',
                    'read_only': False, 'entries': self.entries,
                    'truncated': False,
                    'usage': {'bytes': 10 * 1024 * 1024, 'files': 6, 'partial': False}}
        if action == 'read':
            if self.binary:
                raw = b'\x00binary'
            elif self.read_size is not None:
                raw = b'a' * self.read_size
            else:
                raw = b'hello'
            return {'status': 'ok', 'size': len(raw), 'mtime': 1700000000,
                    'data_b64': base64.b64encode(raw).decode()}
        if action == 'write':
            return {'status': 'ok', 'size': len(payload.get('data_b64', '')),
                    'backup': True, 'mtime': 1700000001}
        if action == 'download':
            path = self.tmp / ('a' * 32 + '.bin')
            path.write_bytes(b'file')
            return {'status': 'ok', 'spool': str(path), 'size': 4,
                    'mtime': 1700000000, 'name': self.download_name}
        if action == 'archive':
            path = self.tmp / ('b' * 32 + '.zip')
            path.write_bytes(b'PK')
            return {'status': 'ok', 'spool': str(path), 'size': 2,
                    'entries': 1, 'skipped': 0}
        if action == 'upload':
            if payload.get('name') in self.upload_exists:
                return {'status': 'error', 'code': 'exists'}
            return {'status': 'ok', 'size': 8, 'backup': True}
        if action == 'mkdir':
            return {'status': 'ok', 'mode': payload.get('mode', 0o755)}
        return {'status': 'ok'}


@pytest.fixture
def panel(tmp_path):
    spool = tmp_path / 'spool'
    spool.mkdir(mode=0o700)
    incoming = tmp_path / 'incoming'
    incoming.mkdir(mode=0o700)
    helper = FakeHelper(spool)
    audits = []
    rows = {
        D1: row(D1, 'one.example.com', S1),
        D2: row(D2, 'two.example.com', S2, owner_id='u-c2', reseller_id='u-r2'),
        D3: row(D3, 'app.example.com', S3, kind='dotnet'),
        D4: row(D4, 'failed.example.com', S1, state='failed'),
        D5: row(D5, 'write.example.com', S1,
                plan_limits={'file_manager_write': True}),
        # Legacy CloudPanel rows: the domain id is a UUID, sites.id is a slug.
        D6: row(D6, 'php.demo.test', 'php-demo', site_domain='php.demo.test'),
        D7: row(D7, 'node.demo.test', 'node-demo', kind='node',
                site_domain='node.demo.test'),
    }

    def authenticate(request: Request):
        name = request.headers.get('x-user', 'c1')
        if name == 'anon':
            raise HTTPException(401, 'Invalid authentication')
        return USERS[name]

    def visible(user, site):
        if user['role'] == 'superadmin':
            return True
        if user['role'] == 'customer':
            return site['owner_id'] == user['id']
        return site.get('reseller_id') == user['id']

    def load(domain_id, _user):
        return rows.get(domain_id)

    def audit(site_row, user, event, payload):
        audits.append((event, payload, user['id'], site_row['domain_id']))

    app = FastAPI()
    install_files(app, connect=lambda: None, authenticate=authenticate,
                  visible_site=visible, helper=helper, load_domain=load,
                  audit=audit, spool_dir=spool, incoming_dir=incoming)
    with TestClient(app) as client:
        yield {'client': client, 'helper': helper, 'audits': audits,
               'spool': spool, 'incoming': incoming, 'rows': rows, 'app': app}


def headers(user='c1', **extra):
    return {'x-user': user, **extra}


def list_url(domain=D1):
    return '/domains/%s/files' % domain


def test_list_contract_and_secret_marking(panel):
    response = panel['client'].get(list_url(), headers=headers('c1'))
    assert response.status_code == 200, response.text
    data = response.json()
    assert data['hostname'] == 'one.example.com'
    assert data['breadcrumb'] == [{'name': 'one.example.com', 'path': ''}]
    assert data['read_only'] is True and data['writable'] is False
    assert data['usage']['quota_mb'] == 512
    assert data['usage']['percent'] > 0
    by_name = {entry['name']: entry for entry in data['entries']}
    assert by_name['.env']['secret'] is True
    assert by_name['.env']['readable'] is False
    assert by_name['link']['symlink'] is True
    assert by_name['link']['readable'] is False
    assert by_name['index.php']['readable'] is True
    assert by_name['index.php']['mode_text'] == '0644'
    assert by_name['foreign.txt']['readable'] is False
    assert data['secret_policy'] == 'blocked'
    assert data['blocked_names'] == [] and data['blocked_suffixes'] == []
    # Whoever may write sees them as files like any other.
    data = panel['client'].get(list_url(D5), headers=headers('c1')).json()
    env = next(entry for entry in data['entries'] if entry['name'] == '.env')
    assert env['secret'] is False and data['secret_policy'] == 'open'


def test_list_breadcrumb_and_path(panel):
    response = panel['client'].get(list_url() + '?path=dir/sub',
                                   headers=headers('c1'))
    assert response.status_code == 200
    data = response.json()
    assert data['path'] == 'dir/sub'
    assert [item['name'] for item in data['breadcrumb']] == [
        'one.example.com', 'dir', 'sub']
    assert panel['helper'].calls[-1][1]['path'] == 'dir/sub'


@pytest.mark.parametrize('path', [
    '/etc/passwd', '../etc', 'a/../../etc', 'a//b', './a', 'a/./b', '..',
    'a%00b'.replace('%00', '\x00'), 'a\\b', 'x' * 300,
])
def test_path_traversal_matrix_rejected(panel, path):
    response = panel['client'].get(list_url(), headers=headers('c1'),
                                   params={'path': path})
    assert response.status_code == 422
    assert panel['helper'].calls == []


def test_double_encoded_traversal_is_a_literal_name(panel):
    response = panel['client'].get(list_url() + '?path=%252e%252e%252fetc',
                                   headers=headers('c1'))
    assert response.status_code == 200
    assert panel['helper'].calls[-1][1]['path'] == '%2e%2e%2fetc'


SECRET_PATHS = ('.env', 'app/.env.local', 'wp-config.php', 'certs/site.key', 'id_rsa', 'sub/.htpasswd')


def test_secret_files_are_closed_to_who_may_only_look(panel):
    client = panel['client']
    for path in SECRET_PATHS:
        for route in ('content', 'download', 'dirsize'):
            assert client.get('/domains/%s/files/%s' % (D1, route), headers=headers('c1'),
                              params={'path': path}).status_code == 403, (route, path)
    assert client.get('/domains/%s/files/search' % D1, headers=headers('c1'),
                      params={'q': 'x', 'path': '.env'}).status_code == 403
    assert panel['helper'].calls == []


@pytest.mark.parametrize('user,domain', [('root', D1), ('c1', D5)])
def test_who_may_write_opens_changes_and_renames_them(panel, user, domain):
    client = panel['client']
    for path in SECRET_PATHS:
        assert client.get('/domains/%s/files/content' % domain, headers=headers(user),
                          params={'path': path}).status_code == 200
        assert client.put('/domains/%s/files/content' % domain, headers=headers(user), params={'path': path},
                          json={'content': 'x'}).status_code == 200
        assert client.post('/domains/%s/files/rename' % domain, headers=headers(user),
                           json={'path': path, 'new_name': '.env.old'}).status_code == 200
        assert panel['helper'].calls[-1][1]['open_secrets'] is True
    # The helper keeps them closed on its own for the others.
    client.get('/domains/%s/files' % D1, headers=headers('c1'))
    assert panel['helper'].calls[-1][1]['open_secrets'] is False


def test_legacy_slug_site_lists_docroot(panel):
    php = panel['client'].get('/domains/%s/files' % D6, headers=headers('c1'))
    assert php.status_code == 200, php.text
    action, payload = panel['helper'].calls[-1]
    assert action == 'list'
    assert payload['site_id'] == 'php-demo'
    assert payload['root'] == 'docroot'
    assert payload['legacy'] is True
    node = panel['client'].get('/domains/%s/files' % D7, headers=headers('root'))
    assert node.status_code == 200, node.text
    action, payload = panel['helper'].calls[-1]
    assert payload['site_id'] == 'node-demo'
    assert payload['root'] == 'docroot'
    assert payload['legacy'] is True


def test_legacy_site_is_not_found_for_foreign_user(panel):
    response = panel['client'].get('/domains/%s/files' % D6,
                                   headers=headers('c2'))
    assert response.status_code == 404


def test_spool_retention_removes_only_stale_spool_files(tmp_path):
    spool = tmp_path / 'spool'
    spool.mkdir(mode=0o700)
    stale = spool / ('a' * 32 + '.zip')
    fresh = spool / ('b' * 32 + '.bin')
    other = spool / 'keep.txt'
    for path in (stale, fresh, other):
        path.write_bytes(b'x')
    old = 1_700_000_000
    os.utime(stale, (old, old))
    os.utime(fresh, (old, old))
    os.utime(other, (old, old))
    removed = files_api._sweep_spool(spool, max_age=0, now=old + 7200)
    assert removed == 2
    assert not stale.exists() and not fresh.exists()
    assert other.exists()


def test_write_and_rename_reject_blocked_targets(panel, monkeypatch):
    """Only what the server's administrator names; nothing is refused by default."""
    monkeypatch.setenv('CLOUDPANEL_FILES_BLOCKED_NAMES', '.user.ini,.htaccess')
    monkeypatch.setenv('CLOUDPANEL_FILES_BLOCKED_EXT', '.sh,.phtml')
    for name in ('run.sh', 'x.phtml', '.user.ini', '.htaccess'):
        write = panel['client'].put('/domains/%s/files/content' % D1,
                                    headers=headers('root'),
                                    params={'path': name}, json={'content': 'x'})
        assert write.status_code == 403, name
        rename = panel['client'].post('/domains/%s/files/rename' % D1,
                                      headers=headers('root'),
                                      json={'path': 'index.php', 'new_name': name})
        assert rename.status_code == 403, name
    assert panel['helper'].calls == []


def test_download_filename_cannot_inject_headers(panel):
    panel['helper'].download_name = 'a\r\nX-Evil: 1.txt'
    response = panel['client'].get('/domains/%s/files/download' % D1,
                                   headers=headers('c1'),
                                   params={'path': 'a.txt'})
    assert response.status_code == 200
    assert 'x-evil' not in {key.lower() for key in response.headers}
    disposition = response.headers['content-disposition']
    assert '\r' not in disposition and '\n' not in disposition


def test_content_read(panel):
    response = panel['client'].get('/domains/%s/files/content' % D1,
                                   headers=headers('c1'),
                                   params={'path': 'index.php'})
    assert response.status_code == 200
    assert response.json()['content'] == 'hello'


def test_binary_content_returns_download_hint(panel):
    panel['helper'].binary = True
    response = panel['client'].get('/domains/%s/files/content' % D1,
                                   headers=headers('c1'),
                                   params={'path': 'image.png'})
    assert response.status_code == 415
    detail = response.json()['detail']
    assert detail['code'] == 'binary'
    assert '/files/download?' in detail['download']


def test_content_over_read_cap(panel):
    panel['helper'].read_size = MAX_READ + 1
    response = panel['client'].get('/domains/%s/files/content' % D1,
                                   headers=headers('c1'),
                                   params={'path': 'big.txt'})
    assert response.status_code == 413


def test_write_requires_csrf_cookie(panel):
    response = panel['client'].put('/domains/%s/files/content' % D1,
                                   headers=headers('root'),
                                   params={'path': 'index.php'},
                                   json={'content': 'x'},
                                   cookies={'control_session': 's',
                                            'control_csrf': 'token'})
    assert response.status_code == 403
    response = panel['client'].put(
        '/domains/%s/files/content' % D1,
        headers=headers('root', **{'x-csrf-token': 'wrong'}),
        params={'path': 'index.php'}, json={'content': 'x'},
        cookies={'control_session': 's', 'control_csrf': 'token'})
    assert response.status_code == 403


def test_write_customer_default_is_read_only(panel):
    response = panel['client'].put('/domains/%s/files/content' % D1,
                                   headers=headers('c1'),
                                   params={'path': 'index.php'},
                                   json={'content': 'x'})
    assert response.status_code == 403
    assert panel['helper'].calls == []


def test_write_allowed_for_superadmin_and_audited(panel):
    response = panel['client'].put('/domains/%s/files/content' % D1,
                                   headers=headers('root'),
                                   params={'path': 'index.php'},
                                   json={'content': 'new', 'mtime': 1700000000})
    assert response.status_code == 200, response.text
    assert response.json()['backup'] is True
    action, payload = panel['helper'].calls[-1]
    assert action == 'write'
    assert base64.b64decode(payload['data_b64']) == b'new'
    assert payload['mtime'] == 1700000000
    phases = [item[1]['phase'] for item in panel['audits']]
    assert phases == ['intent', 'ok']


def test_write_allowed_by_plan_toggle(panel):
    response = panel['client'].put('/domains/%s/files/content' % D5,
                                   headers=headers('c1'),
                                   params={'path': 'index.php'},
                                   json={'content': 'x'})
    assert response.status_code == 200


def test_write_too_large(panel):
    response = panel['client'].put('/domains/%s/files/content' % D1,
                                   headers=headers('root'),
                                   params={'path': 'index.php'},
                                   json={'content': 'x' * (MAX_WRITE + 1)})
    assert response.status_code == 413


def test_write_conflict_maps_to_409(panel):
    panel['helper'].fail['write'] = 'conflict'
    response = panel['client'].put('/domains/%s/files/content' % D1,
                                   headers=headers('root'),
                                   params={'path': 'index.php'},
                                   json={'content': 'x'})
    assert response.status_code == 409


def test_rbac_and_idor_matrix(panel):
    client = panel['client']
    assert client.get(list_url(D1), headers=headers('c1')).status_code == 200
    assert client.get(list_url(D1), headers=headers('c2')).status_code == 404
    assert client.get(list_url(D1), headers=headers('r1')).status_code == 200
    assert client.get(list_url(D1), headers=headers('r2')).status_code == 404
    assert client.get(list_url(D1), headers=headers('root')).status_code == 200
    assert client.get(list_url(D2), headers=headers('c1')).status_code == 404
    assert client.get(list_url('not-a-uuid'), headers=headers('root')).status_code == 404
    assert client.get(list_url('99999999-9999-4999-8999-999999999999'),
                      headers=headers('root')).status_code == 404


def test_a_legacy_application_site_is_read_only(panel):
    assert panel['client'].get(list_url(D3), headers=headers('root')).json()['read_only'] is False
    response = panel['client'].get(list_url(D7), headers=headers('root'))
    assert response.status_code == 200
    assert response.json()['read_only'] is True
    write = panel['client'].put('/domains/%s/files/content' % D7,
                                headers=headers('root'),
                                params={'path': 'app.js'}, json={'content': 'x'})
    assert write.status_code == 403


def test_non_ready_site_is_read_only(panel):
    response = panel['client'].get(list_url(D4), headers=headers('root'))
    assert response.json()['read_only'] is True


def test_download_headers_and_spool_cleanup(panel):
    response = panel['client'].get('/domains/%s/files/download' % D1,
                                   headers=headers('c1'),
                                   params={'path': 'a.txt'})
    assert response.status_code == 200
    assert response.content == b'file'
    assert response.headers['content-disposition'].startswith('attachment;')
    assert response.headers['x-content-type-options'] == 'nosniff'
    assert not (panel['spool'] / ('a' * 32 + '.bin')).exists()


def test_download_rejects_foreign_spool_path(panel):
    panel['helper'].fail.clear()
    class Bad(FakeHelper):
        def __call__(self, action, payload):
            if action == 'download':
                return {'status': 'ok', 'spool': '/etc/passwd', 'size': 1,
                        'mtime': 1, 'name': 'x'}
            return super().__call__(action, payload)
    # A fresh install is the cleanest way to swap the helper.
    app = FastAPI()
    def root_auth(request: Request):
        return USERS['root']
    install_files(
        app, connect=lambda: None, authenticate=root_auth,
        visible_site=lambda u, s: True,
        helper=Bad(panel['spool']), load_domain=lambda i, u: panel['rows'][D1],
        audit=lambda *a: None, spool_dir=panel['spool'],
        incoming_dir=panel['incoming'])
    client = TestClient(app)
    response = client.get('/domains/%s/files/download' % D1,
                          params={'path': 'a.txt'})
    assert response.status_code == 502


def test_upload_success_streams_and_cleans_temp(panel):
    response = panel['client'].post(
        '/domains/%s/files/upload' % D1, headers=headers('root'),
        data={'path': '', 'area': 'docroot'},
        files=[('file', ('a.txt', b'01234567', 'text/plain'))])
    assert response.status_code == 200, response.text
    assert response.json()['uploaded'][0]['name'] == 'a.txt'
    action, payload = panel['helper'].calls[-1]
    assert action == 'upload'
    assert payload['name'] == 'a.txt'
    assert Path(payload['source']).parent == panel['incoming']
    assert not Path(payload['source']).exists()
    assert [item[1]['phase'] for item in panel['audits']] == ['intent', 'ok']


def test_upload_accepts_both_multipart_field_names(panel):
    response = panel['client'].post(
        '/domains/%s/files/upload' % D1, headers=headers('root'),
        data={'path': ''},
        files=[('files', ('ok.txt', b'x', 'text/plain'))])
    assert response.status_code == 200
    assert panel['helper'].calls[-1][1]['name'] == 'ok.txt'


def test_upload_blocked_extension(panel, monkeypatch):
    monkeypatch.setenv('CLOUDPANEL_FILES_BLOCKED_EXT', '.sh')
    response = panel['client'].post(
        '/domains/%s/files/upload' % D1, headers=headers('root'),
        data={'path': ''},
        files=[('file', ('run.sh', b'echo', 'text/plain'))])
    assert response.status_code == 422
    assert panel['helper'].calls == []


def test_upload_env_file(panel):
    response = panel['client'].post(
        '/domains/%s/files/upload' % D1, headers=headers('root'),
        data={'path': ''},
        files=[('file', ('.env', b'X=1', 'text/plain'))])
    assert response.status_code == 200 and panel['helper'].calls[-1][1]['name'] == '.env'


def test_upload_sanitises_client_path(panel):
    response = panel['client'].post(
        '/domains/%s/files/upload' % D1, headers=headers('root'),
        data={'path': ''},
        files=[('file', ('../../evil.txt', b'x', 'text/plain'))])
    assert response.status_code == 200
    assert panel['helper'].calls[-1][1]['name'] == 'evil.txt'


def test_upload_per_file_cap(panel, monkeypatch):
    monkeypatch.setattr(files_api, 'MAX_UPLOAD_FILE', 4)
    response = panel['client'].post(
        '/domains/%s/files/upload' % D1, headers=headers('root'),
        data={'path': ''},
        files=[('file', ('big.txt', b'12345', 'text/plain'))])
    assert response.status_code == 413
    assert panel['helper'].calls == []


def test_upload_total_cap(panel, monkeypatch):
    monkeypatch.setattr(files_api, 'MAX_UPLOAD_TOTAL', 6)
    response = panel['client'].post(
        '/domains/%s/files/upload' % D1, headers=headers('root'),
        data={'path': ''},
        files=[('file', ('a.txt', b'1234', 'text/plain')),
               ('file', ('b.txt', b'1234', 'text/plain'))])
    assert response.status_code == 413


def test_upload_file_count_cap(panel, monkeypatch):
    monkeypatch.setattr(files_api, 'MAX_UPLOAD_FILES', 1)
    response = panel['client'].post(
        '/domains/%s/files/upload' % D1, headers=headers('root'),
        data={'path': ''},
        files=[('file', ('a.txt', b'1', 'text/plain')),
               ('file', ('b.txt', b'1', 'text/plain'))])
    assert response.status_code == 422


def test_upload_customer_read_only(panel):
    response = panel['client'].post(
        '/domains/%s/files/upload' % D1, headers=headers('c1'),
        data={'path': ''},
        files=[('file', ('a.txt', b'x', 'text/plain'))])
    assert response.status_code == 403
    assert panel['helper'].calls == []


def test_mkdir_success_and_mode_validation(panel):
    response = panel['client'].post('/domains/%s/files/mkdir' % D1,
                                    headers=headers('root'),
                                    json={'path': 'dir', 'name': 'assets',
                                          'mode': 0o750})
    assert response.status_code == 200
    assert panel['helper'].calls[-1][1]['mode'] == 0o750
    bad = panel['client'].post('/domains/%s/files/mkdir' % D1,
                               headers=headers('root'),
                               json={'path': '', 'name': 'x', 'mode': 0o777})
    assert bad.status_code == 422


def test_mkdir_storage_area(panel):
    response = panel['client'].post('/domains/%s/files/mkdir?area=storage' % D1,
                                    headers=headers('root'),
                                    json={'path': '', 'name': 'assets'})
    assert response.status_code == 200
    assert panel['helper'].calls[-1][1]['root'] == 'storage'


def test_rename_success(panel):
    response = panel['client'].post('/domains/%s/files/rename' % D1,
                                    headers=headers('root'),
                                    json={'path': 'a.txt', 'new_name': 'b.txt'})
    assert response.status_code == 200
    assert panel['helper'].calls[-1][1]['new_name'] == 'b.txt'


def test_delete_requires_typed_name(panel):
    bad = panel['client'].post('/domains/%s/files/delete' % D1,
                               headers=headers('root'),
                               json={'path': 'dir/a.txt', 'confirm': 'wrong'})
    assert bad.status_code == 422
    good = panel['client'].post('/domains/%s/files/delete' % D1,
                                headers=headers('root'),
                                json={'path': 'dir/a.txt', 'confirm': 'a.txt',
                                      'recursive': True})
    assert good.status_code == 200
    assert panel['helper'].calls[-1][1]['recursive'] is True


def test_delete_helper_requires_recursive(panel):
    panel['helper'].fail['delete'] = 'recursive_required'
    response = panel['client'].post('/domains/%s/files/delete' % D1,
                                    headers=headers('root'),
                                    json={'path': 'dir', 'confirm': 'dir'})
    assert response.status_code == 409


def test_chmod_customer_forbidden(panel):
    response = panel['client'].post('/domains/%s/files/chmod' % D1,
                                    headers=headers('c1'),
                                    json={'path': 'index.php', 'mode': 0o600,
                                          'confirm': 'index.php'})
    assert response.status_code == 403
    assert panel['helper'].calls == []


def test_chmod_superadmin_and_restricted_modes(panel):
    response = panel['client'].post('/domains/%s/files/chmod' % D1,
                                    headers=headers('root'),
                                    json={'path': 'index.php', 'mode': 0o640,
                                          'confirm': 'index.php'})
    assert response.status_code == 200
    bad = panel['client'].post('/domains/%s/files/chmod' % D1,
                               headers=headers('root'),
                               json={'path': 'index.php', 'mode': 0o777,
                                     'confirm': 'index.php'})
    assert bad.status_code == 422
    confirm = panel['client'].post('/domains/%s/files/chmod' % D1,
                                   headers=headers('root'),
                                   json={'path': 'index.php', 'mode': 0o600,
                                         'confirm': 'nope'})
    assert confirm.status_code == 422


def test_archive_success_and_headers(panel):
    response = panel['client'].post('/domains/%s/files/archive' % D1,
                                    headers=headers('root'),
                                    json={'path': 'dir', 'paths': []})
    assert response.status_code == 200
    assert response.headers['content-type'] == 'application/zip'
    assert response.headers['content-disposition'].startswith('attachment;')
    assert not (panel['spool'] / ('b' * 32 + '.zip')).exists()
    action, payload = panel['helper'].calls[-1]
    assert action == 'archive'
    assert payload['open_secrets'] is True            # the .env belongs to the packed project
    assert '.env' in payload['secret_names']
    assert '.key' in payload['secret_suffixes']
    assert '.env' in payload['secret_prefixes']


def test_archive_save_writes_zip_into_the_folder_under_a_free_name(panel):
    helper = panel['helper']
    helper.entries = helper.entries + [
        {'name': 'site.zip', 'type': 'file', 'size': 2, 'mtime': 1, 'mode': 420, 'owner': 'site'}]
    helper.upload_exists = {'site-2.zip'}  # lost a race for the first free name
    response = panel['client'].post('/domains/%s/files/archive' % D5,
                                    headers=headers('c1'),
                                    json={'path': 'dir', 'paths': ['index.php'],
                                          'name': 'site', 'save': True})
    assert response.status_code == 200, response.text
    assert response.json() == {'saved': True, 'path': 'dir', 'name': 'site-3.zip', 'size': 8}
    uploads = [payload for action, payload in helper.calls if action == 'upload']
    assert [p['name'] for p in uploads] == ['site-2.zip', 'site-3.zip']
    assert all(p['overwrite'] is False and p['path'] == 'dir' for p in uploads)
    # Neither the archive spool nor the incoming copy is left behind.
    assert not (panel['spool'] / ('b' * 32 + '.zip')).exists()
    assert not list((panel['spool'].parent / 'incoming').iterdir())


@pytest.mark.parametrize('name,saved', [
    ('yedek.zip', 'yedek.zip'), ('Yeni Klasör', 'Yeni Klasör.zip'), ('v1.2', 'v1.2.zip'),
    ('.env', 'env.zip'), ('a/../b"c', 'b-c.zip'), ('', 'arsiv.zip')])
def test_archive_keeps_the_name_it_was_given(panel, name, saved):
    names = ['f%d.php' % n for n in range(1500)]      # a whole folder selected
    response = panel['client'].post('/domains/%s/files/archive' % D5, headers=headers('c1'),
                                    json={'path': 'dir', 'paths': names, 'name': name, 'save': True})
    assert response.status_code == 200 and response.json()['name'] == saved


def test_list_reports_owner_name(panel):
    panel['helper'].entries[0]['owner_name'] = 'one-site'
    data = panel['client'].get('/domains/%s/files' % D1, headers=headers('c1')).json()
    names = {entry['name']: entry['owner_name'] for entry in data['entries']}
    assert names['index.php'] == 'one-site'
    assert names['dir'] == ''


def test_archive_requires_writable_site(panel):
    response = panel['client'].post('/domains/%s/files/archive' % D1,
                                    headers=headers('c1'),
                                    json={'path': 'dir', 'paths': []})
    assert response.status_code == 403
    assert all(call[0] != 'archive' for call in panel['helper'].calls)
    denied = [item for item in panel['audits'] if item[1].get('phase') == 'denied']
    assert denied and denied[-1][1]['reason'] == 'read_only'


def test_archive_rejects_nested_selection(panel):
    response = panel['client'].post('/domains/%s/files/archive' % D1,
                                    headers=headers('root'),
                                    json={'path': '', 'paths': ['a/b']})
    assert response.status_code == 422
    secret = panel['client'].post('/domains/%s/files/archive' % D1,
                                  headers=headers('root'),
                                  json={'path': '', 'paths': ['.env']})
    assert secret.status_code == 200


def test_archive_rate_limit(panel):
    app = FastAPI()
    def c1_auth(request: Request):
        return USERS['root']
    install_files(app, connect=lambda: None, authenticate=c1_auth,
                  visible_site=lambda u, s: True, helper=panel['helper'],
                  load_domain=lambda i, u: panel['rows'][D1],
                  audit=lambda *a: None, spool_dir=panel['spool'],
                  incoming_dir=panel['incoming'])
    client = TestClient(app)
    for index in range(60):
        response = client.post('/domains/%s/files/archive' % D1,
                               json={'path': '', 'paths': []})
        if response.status_code != 200:
            pytest.fail('archive request %d failed: %s %s'
                        % (index + 1, response.status_code, response.text))
    response = client.post('/domains/%s/files/archive' % D1,
                           json={'path': '', 'paths': []})
    assert response.status_code == 429


def test_mutation_rate_limit(panel):
    app = FastAPI()
    def root_auth2(request: Request):
        return USERS['root']
    install_files(app, connect=lambda: None, authenticate=root_auth2,
                  visible_site=lambda u, s: True, helper=panel['helper'],
                  load_domain=lambda i, u: panel['rows'][D1],
                  audit=lambda *a: None, spool_dir=panel['spool'],
                  incoming_dir=panel['incoming'], limit_writes=1)
    client = TestClient(app)
    first = client.post('/domains/%s/files/mkdir' % D1,
                        json={'path': '', 'name': 'one'})
    second = client.post('/domains/%s/files/mkdir' % D1,
                         json={'path': '', 'name': 'two'})
    assert first.status_code == 200
    assert second.status_code == 429


def test_helper_error_mapping(panel):
    expected = {'not_found': 404, 'exists': 409, 'symlink': 403,
                'wrong_owner': 403, 'too_large': 413, 'quota': 507,
                'invalid': 422, 'read_only': 403, 'conflict': 409,
                'internal': 503}
    for code, status in expected.items():
        panel['helper'].fail['read'] = code
        response = panel['client'].get('/domains/%s/files/content' % D1,
                                       headers=headers('c1'),
                                       params={'path': 'index.php'})
        assert response.status_code == status, code
    panel['helper'].fail.clear()


def test_helper_unknown_code_is_internal(panel):
    panel['helper'].fail['read'] = 'raw_traceback'
    response = panel['client'].get('/domains/%s/files/content' % D1,
                                   headers=headers('c1'),
                                   params={'path': 'index.php'})
    assert response.status_code == 503
    assert 'raw_traceback' not in response.text


def test_audit_only_for_mutations(panel):
    panel['client'].get(list_url(), headers=headers('c1'))
    panel['client'].get('/domains/%s/files/content' % D1,
                        headers=headers('c1'), params={'path': 'index.php'})
    assert panel['audits'] == []
    panel['client'].post('/domains/%s/files/mkdir' % D1,
                         headers=headers('root'),
                         json={'path': '', 'name': 'x'})
    assert [item[0] for item in panel['audits']] == ['files.mkdir'] * 2


def test_audit_intent_survives_helper_failure(panel):
    panel['helper'].fail['mkdir'] = 'io'
    response = panel['client'].post('/domains/%s/files/mkdir' % D1,
                                    headers=headers('root'),
                                    json={'path': '', 'name': 'x'})
    assert response.status_code == 502
    phases = [item[1]['phase'] for item in panel['audits']]
    assert phases == ['intent', 'error']
    assert panel['audits'][-1][1]['status'] == 502
    assert panel['audits'][-1][1]['reason']


def test_anonymous_is_401(panel):
    response = panel['client'].get(list_url(), headers={'x-user': 'anon'})
    assert response.status_code == 401
