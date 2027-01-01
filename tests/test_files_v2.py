"""File-manager v2 API: chunked upload, extract, trash, search, security.

Router mounted on a throwaway FastAPI app with injected domain loader/helper/
auditor, mirroring tests/test_files_api.py. Every new endpoint is exercised for
traversal, RBAC/IDOR, read-only enforcement, caps and audit rows.
"""
import hashlib
import json
import os
import sys
import time
from pathlib import Path
from types import SimpleNamespace

sys.path.insert(0, str(Path(__file__).parents[1] / 'services' / 'control-api'))

import pytest
from fastapi import FastAPI, HTTPException, Request
from fastapi.testclient import TestClient

import files_api
from files_api import CHUNK_SIZE, MAX_CHUNKED_UPLOAD, install_files

D1 = '11111111-1111-4111-8111-111111111111'
D2 = '22222222-2222-4222-8222-222222222222'
D3 = '33333333-3333-4333-8333-333333333333'
S1 = 'aaaaaaaa-1111-4111-8111-111111111111'
S2 = 'bbbbbbbb-2222-4222-8222-222222222222'
S3 = 'cccccccc-3333-4333-8333-333333333333'
TID = 'f' * 32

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
    def __init__(self, tmp):
        self.tmp = tmp
        self.calls = []
        self.fail = {}
        self.trash_items = []
        self.search_results = []
        self.trash_path = 'sub/a.txt'

    def __call__(self, action, payload):
        self.calls.append((action, dict(payload)))
        if action in self.fail:
            return {'status': 'error', 'code': self.fail[action]}
        if action == 'upload':
            return {'status': 'ok', 'size': payload.get('size') or 5,
                    'backup': False}
        if action == 'delete':
            if payload.get('trash') is True:
                return {'status': 'ok', 'removed': 1, 'trash_id': TID}
            return {'status': 'ok', 'removed': 1}
        if action == 'extract':
            return {'status': 'ok', 'files': 3, 'bytes': 30,
                    'dest': payload.get('dest')}
        if action == 'trash_list':
            return {'status': 'ok', 'items': self.trash_items,
                    'retention_days': 30}
        if action == 'trash_restore':
            return {'status': 'ok', 'path': self.trash_path, 'id': payload.get('id')}
        if action == 'trash_purge':
            return {'status': 'ok', 'id': payload.get('id')}
        if action == 'search':
            return {'status': 'ok', 'results': self.search_results,
                    'truncated': False, 'scanned': 4}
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
        D3: row(D3, 'node.example.com', S3, kind='node'),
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
               'spool': spool, 'incoming': incoming, 'rows': rows}


def headers(user='root', **extra):
    return {'x-user': user, **extra}


def url(path):
    return '/domains/%s/files%s' % (D1, path)


def start_upload(panel, content=b'hello world', filename='big.bin',
                 path='', user='root'):
    client = panel['client']
    response = client.post(url('/upload/init'), headers=headers(user),
                           json={'path': path, 'filename': filename,
                                 'size': len(content),
                                 'sha256': hashlib.sha256(content).hexdigest()})
    return response, content


def put_chunk(panel, upload_id, index, data, user='root'):
    return panel['client'].put(
        url('/upload/%s/chunk' % upload_id) + '?index=%d' % index,
        headers=headers(user), content=data)


def complete(panel, upload_id, user='root'):
    return panel['client'].post(url('/upload/%s/complete' % upload_id),
                                headers=headers(user))


# -- chunked upload ---------------------------------------------------------

def test_upload_init_creates_session_and_audit(panel):
    response, content = start_upload(panel)
    assert response.status_code == 200, response.text
    data = response.json()
    assert len(data['upload_id']) == 32
    assert data['chunk_size'] == CHUNK_SIZE
    assert data['chunks'] == 1
    assert data['filename'] == 'big.bin'
    assert data['size'] == len(content)
    assert (panel['incoming'] / '.uploads' / (data['upload_id'] + '.json')).is_file()
    assert [item[1]['phase'] for item in panel['audits']] == ['intent', 'ok']


def test_upload_init_rejects_bad_sha_and_size(panel):
    client = panel['client']
    bad_sha = client.post(url('/upload/init'), headers=headers(),
                          json={'path': '', 'filename': 'x.bin', 'size': 1,
                                'sha256': 'nope'})
    assert bad_sha.status_code == 422
    too_big = client.post(url('/upload/init'), headers=headers(),
                          json={'path': '', 'filename': 'x.bin',
                                'size': MAX_CHUNKED_UPLOAD + 1,
                                'sha256': '0' * 64})
    assert too_big.status_code == 422


def test_upload_init_takes_every_file_type_unless_the_server_names_one(panel, monkeypatch):
    monkeypatch.setenv('CLOUDPANEL_FILES_BLOCKED_EXT', '.exe')
    for name, status in (('.env', 200), ('run.sh', 200), ('archive.zip', 200), ('x.exe', 403)):
        response = panel['client'].post(
            url('/upload/init'), headers=headers(),
            json={'path': '', 'filename': name, 'size': 0,
                  'sha256': hashlib.sha256(b'').hexdigest()})
        assert response.status_code == status, name


def test_upload_init_read_only_customer_forbidden(panel):
    response, _ = start_upload(panel, user='c1')
    assert response.status_code == 403
    assert all(call[0] != 'upload' for call in panel['helper'].calls)


def test_chunked_upload_ordered_complete(panel):
    content = os.urandom(CHUNK_SIZE + 1234)
    response, content = start_upload(panel, content)
    upload_id = response.json()['upload_id']
    first = put_chunk(panel, upload_id, 0, content[:CHUNK_SIZE])
    second = put_chunk(panel, upload_id, 1, content[CHUNK_SIZE:])
    assert first.status_code == 200, first.text
    assert second.status_code == 200, second.text
    assert second.json()['received'] == [0, 1]
    done = complete(panel, upload_id)
    assert done.status_code == 200, done.text
    assert done.json()['size'] == len(content)
    action, payload = panel['helper'].calls[-1]
    assert action == 'upload'
    assert Path(payload['source']).parent == panel['incoming']
    assert not Path(payload['source']).exists()
    assert not (panel['incoming'] / '.uploads' / (upload_id + '.json')).exists()
    assert [(item[0], item[1]['phase']) for item in panel['audits']] == [
        ('files.upload.init', 'intent'), ('files.upload.init', 'ok'),
        ('files.upload.complete', 'intent'), ('files.upload.complete', 'ok')]


def test_chunked_upload_unordered_and_idempotent(panel):
    content = os.urandom(CHUNK_SIZE * 2 + 10)
    response, _ = start_upload(panel, content)
    upload_id = response.json()['upload_id']
    assert put_chunk(panel, upload_id, 2, content[2 * CHUNK_SIZE:]).status_code == 200
    assert put_chunk(panel, upload_id, 0, content[:CHUNK_SIZE]).status_code == 200
    duplicate = put_chunk(panel, upload_id, 0, content[:CHUNK_SIZE])
    assert duplicate.status_code == 200
    assert duplicate.json()['received'] == [0, 2]
    assert put_chunk(panel, upload_id, 1, content[CHUNK_SIZE:2 * CHUNK_SIZE]).status_code == 200
    assert complete(panel, upload_id).status_code == 200


def test_chunk_wrong_size_and_index(panel):
    response, _ = start_upload(panel, b'hello')
    upload_id = response.json()['upload_id']
    assert put_chunk(panel, upload_id, 0, b'hi').status_code == 422
    assert put_chunk(panel, upload_id, 1, b'hello').status_code == 422
    assert put_chunk(panel, upload_id, 0, b'hello!' ).status_code == 413


def test_complete_missing_chunks(panel):
    content = os.urandom(CHUNK_SIZE + 1)
    response, _ = start_upload(panel, content)
    upload_id = response.json()['upload_id']
    put_chunk(panel, upload_id, 0, content[:CHUNK_SIZE])
    missing = complete(panel, upload_id)
    assert missing.status_code == 409
    assert missing.json()['detail']['missing'] == [1]


def test_complete_hash_mismatch_purges(panel):
    response, _ = start_upload(panel, b'hello world')
    upload_id = response.json()['upload_id']
    put_chunk(panel, upload_id, 0, b'hello w0rld')
    mismatch = complete(panel, upload_id)
    assert mismatch.status_code == 422
    assert not (panel['incoming'] / '.uploads' / (upload_id + '.json')).exists()
    assert all(call[0] != 'upload' for call in panel['helper'].calls)


def test_upload_status_and_abort(panel):
    response, content = start_upload(panel, b'abcdefgh')
    upload_id = response.json()['upload_id']
    status = panel['client'].get(url('/upload/%s' % upload_id), headers=headers())
    assert status.status_code == 200
    assert status.json()['missing'] == [0]
    assert panel['client'].delete(url('/upload/%s' % upload_id),
                                 headers=headers()).status_code == 200
    assert not (panel['incoming'] / '.uploads' / (upload_id + '.json')).exists()
    assert [item[1]['phase'] for item in panel['audits']][-2:] == ['intent', 'ok']


def test_upload_session_expiry_purges(panel):
    response, _ = start_upload(panel, b'hello')
    upload_id = response.json()['upload_id']
    manifest = panel['incoming'] / '.uploads' / (upload_id + '.json')
    data = json.loads(manifest.read_text())
    data['expires'] = int(time.time()) - 10
    manifest.write_text(json.dumps(data))
    status = panel['client'].get(url('/upload/%s' % upload_id), headers=headers())
    assert status.status_code == 410
    assert not manifest.exists()


def test_upload_session_idor(panel):
    response, _ = start_upload(panel, b'hello')
    upload_id = response.json()['upload_id']
    foreign = panel['client'].get('/domains/%s/files/upload/%s' % (D2, upload_id),
                                  headers=headers())
    assert foreign.status_code == 404
    assert panel['client'].put(
        '/domains/%s/files/upload/%s/chunk?index=0' % (D2, upload_id),
        headers=headers(), content=b'hello').status_code == 404
    assert panel['client'].delete(
        '/domains/%s/files/upload/%s' % (D2, upload_id),
        headers=headers()).status_code == 404


def test_upload_abort_allowed_after_read_only(panel):
    response, _ = start_upload(panel, b'hello')
    upload_id = response.json()['upload_id']
    abort = panel['client'].delete(url('/upload/%s' % upload_id), headers=headers('c1'))
    assert abort.status_code == 200


def test_chunk_traversal_ids_are_rejected(panel):
    for bad in ('../x', 'A' * 32, 'f' * 31, 'f' * 33, '%2e%2e'):
        response = panel['client'].get(
            '/domains/%s/files/upload/%s' % (D1, bad), headers=headers())
        assert response.status_code == 404, bad


# -- extract ----------------------------------------------------------------

def extract_body(**overrides):
    data = {'path': 'dir/archive.zip', 'dest': 'dir/out',
            'confirm': 'archive.zip', 'overwrite': False,
            'delete_archive': False}
    data.update(overrides)
    return data


def test_upload_init_says_no_room_before_the_upload(panel, monkeypatch):
    body = {'path': '', 'filename': 'big.zip', 'size': 3 << 30, 'sha256': '0' * 64}
    monkeypatch.setattr(files_api.shutil, 'disk_usage', lambda path: SimpleNamespace(free=9 << 30))
    response = panel['client'].post(url('/upload/init'), headers=headers(), json=body)
    assert response.status_code == 507 and 'diskinde' in response.json()['detail']


def test_extract_success_forwards_policy(panel):
    response = panel['client'].post(url('/extract'), headers=headers(),
                                    json=extract_body())
    assert response.status_code == 200, response.text
    assert response.json()['files'] == 3
    action, payload = panel['helper'].calls[-1]
    assert action == 'extract'
    assert payload['dest'] == 'dir/out'
    assert payload['delete_archive'] is False
    assert payload['open_secrets'] is True and 'max_entries' not in payload
    assert [item[1]['phase'] for item in panel['audits']] == ['intent', 'ok']


def test_extract_typed_confirm(panel):
    response = panel['client'].post(url('/extract'), headers=headers(),
                                    json=extract_body(confirm='wrong.zip'))
    assert response.status_code == 422
    assert all(call[0] != 'extract' for call in panel['helper'].calls)


def test_extract_into_the_root_and_any_folder(panel):
    for dest in ('', 'keys/site.key', 'dir/x.sh'):
        response = panel['client'].post(url('/extract'), headers=headers(), json=extract_body(dest=dest))
        assert response.status_code == 200 and panel['helper'].calls[-1][1]['dest'] == dest


def test_extract_read_only_forbidden(panel):
    response = panel['client'].post(url('/extract'), headers=headers('c1'),
                                    json=extract_body())
    assert response.status_code == 403
    assert all(call[0] != 'extract' for call in panel['helper'].calls)


def test_extract_helper_failure_is_audited(panel):
    panel['helper'].fail['extract'] = 'too_large'
    response = panel['client'].post(url('/extract'), headers=headers(),
                                    json=extract_body())
    assert response.status_code == 413
    assert [item[1]['phase'] for item in panel['audits']] == ['intent', 'error']


def test_extract_rate_limit(panel):
    for _ in range(60):
        assert panel['client'].post(url('/extract'), headers=headers(),
                                    json=extract_body()).status_code == 200
    assert panel['client'].post(url('/extract'), headers=headers(),
                                json=extract_body()).status_code == 429


# -- trash ------------------------------------------------------------------

def test_trash_list_sanitises_items(panel):
    panel['helper'].trash_items = [
        {'id': TID, 'path': 'sub/a.txt', 'ts': 1700000000, 'actor': 'u1',
         'type': 'file', 'size': 3},
        {'id': '../bad', 'path': 'x', 'ts': 1, 'actor': '', 'type': 'file',
         'size': 1},
        {'id': 'e' * 32, 'path': '../etc/passwd', 'ts': 1, 'actor': '',
         'type': 'file', 'size': 1},
    ]
    response = panel['client'].get(url('/trash'), headers=headers('c1'))
    assert response.status_code == 200
    data = response.json()
    assert [item['path'] for item in data['items']] == ['sub/a.txt']
    assert data['retention_days'] == 30
    assert data['read_only'] is True


def test_trash_restore_and_audit(panel):
    response = panel['client'].post(url('/trash/%s/restore' % TID),
                                    headers=headers(), json={})
    assert response.status_code == 200, response.text
    assert response.json()['path'] == 'sub/a.txt'
    action, payload = panel['helper'].calls[-1]
    assert action == 'trash_restore'
    assert payload['id'] == TID
    assert [item[1]['phase'] for item in panel['audits']] == ['intent', 'ok']


def test_trash_restore_invalid_id_and_confirm(panel):
    assert panel['client'].post(url('/trash/not-an-id/restore'),
                                headers=headers(), json={}).status_code == 404
    bad = panel['client'].post(url('/trash/%s/restore' % TID),
                               headers=headers(), json={'confirm': 'x'})
    assert bad.status_code == 422


def test_trash_purge_requires_matching_confirm(panel):
    missing = panel['client'].delete(url('/trash/%s' % TID), headers=headers())
    assert missing.status_code == 422
    wrong = panel['client'].delete(url('/trash/%s?confirm=x' % TID),
                                  headers=headers())
    assert wrong.status_code == 422
    good = panel['client'].delete(url('/trash/%s?confirm=%s' % (TID, TID)),
                                 headers=headers())
    assert good.status_code == 200
    assert [item[1]['phase'] for item in panel['audits']] == ['intent', 'ok']


def test_trash_mutations_read_only_forbidden(panel):
    restore = panel['client'].post(url('/trash/%s/restore' % TID),
                                   headers=headers('c1'), json={})
    purge = panel['client'].delete(url('/trash/%s?confirm=%s' % (TID, TID)),
                                  headers=headers('c1'))
    assert restore.status_code == 403
    assert purge.status_code == 403
    assert all(call[0] not in ('trash_restore', 'trash_purge')
               for call in panel['helper'].calls)


def test_trash_idor(panel):
    response = panel['client'].get('/domains/%s/files/trash' % D2,
                                   headers=headers('c1'))
    assert response.status_code == 404


def test_delete_defaults_to_trash(panel):
    response = panel['client'].post(url('/delete'), headers=headers(),
                                    json={'path': 'sub/a.txt', 'confirm': 'a.txt'})
    assert response.status_code == 200
    assert response.json()['trashed'] is True
    assert response.json()['trash_id'] == TID
    payload = panel['helper'].calls[-1][1]
    assert payload['trash'] is True
    assert payload['actor'] == 'u-root'


def test_delete_permanent_opt_out(panel):
    response = panel['client'].post(url('/delete'), headers=headers(),
                                    json={'path': 'sub/a.txt', 'confirm': 'a.txt',
                                          'trash': False})
    assert response.status_code == 200
    assert response.json()['trashed'] is False
    assert panel['helper'].calls[-1][1]['trash'] is False


# -- search -----------------------------------------------------------------

def test_search_sanitises_and_caps(panel):
    panel['helper'].search_results = [
        {'path': 'sub/a.txt', 'name': 'a.txt', 'type': 'file', 'size': 3,
         'mtime': 1700000000, 'secret': False},
        {'path': '../etc/passwd', 'name': 'passwd', 'type': 'file', 'size': 1,
         'mtime': 1, 'secret': False},
        {'path': 'x', 'name': 'x', 'type': 'other', 'size': 1, 'mtime': 1},
    ]
    response = panel['client'].get(url('/search?q=a&limit=10'),
                                   headers=headers('c1'))
    assert response.status_code == 200
    results = response.json()['results']
    assert [item['path'] for item in results] == ['sub/a.txt']
    payload = panel['helper'].calls[-1][1]
    assert payload['q'] == 'a'
    assert payload['type'] == 'all'
    assert payload['limit'] == 10
    assert '.env' in payload['secret_names']


@pytest.mark.parametrize('query', ['q=', 'q=%00', 'q=%01', 'q=' + 'a' * 200])
def test_search_rejects_bad_query(panel, query):
    response = panel['client'].get(url('/search?' + query), headers=headers('c1'))
    assert response.status_code == 422


def test_search_type_and_limit_bounds(panel):
    assert panel['client'].get(url('/search?q=a&type=other'),
                               headers=headers('c1')).status_code == 422
    assert panel['client'].get(url('/search?q=a&limit=0'),
                               headers=headers('c1')).status_code == 422
    assert panel['client'].get(url('/search?q=a&limit=201'),
                               headers=headers('c1')).status_code == 422


def test_search_rbac_and_no_audit(panel):
    assert panel['client'].get('/domains/%s/files/search?q=a' % D2,
                               headers=headers('c1')).status_code == 404
    assert panel['client'].get(url('/search?q=a'), headers=headers('c1')).status_code == 200
    assert panel['audits'] == []


# -- traversal matrix across every new endpoint -----------------------------

BAD_PATHS = ['/etc/passwd', '../etc', 'a/../../etc', 'a//b', './a', 'a/./b',
             '..', 'a\\b', 'x' * 300]


@pytest.mark.parametrize('path', BAD_PATHS)
def test_init_path_traversal(panel, path):
    response = panel['client'].post(
        url('/upload/init'), headers=headers(),
        json={'path': path, 'filename': 'x.bin', 'size': 0,
              'sha256': hashlib.sha256(b'').hexdigest()})
    assert response.status_code == 422
    assert all(call[0] != 'upload' for call in panel['helper'].calls)


@pytest.mark.parametrize('path', BAD_PATHS)
def test_extract_archive_path_traversal(panel, path):
    response = panel['client'].post(url('/extract'), headers=headers(),
                                    json=extract_body(path=path))
    assert response.status_code == 422


@pytest.mark.parametrize('path', BAD_PATHS)
def test_extract_dest_traversal(panel, path):
    response = panel['client'].post(url('/extract'), headers=headers(),
                                    json=extract_body(dest=path))
    assert response.status_code == 422


@pytest.mark.parametrize('path', BAD_PATHS)
def test_delete_trash_path_traversal(panel, path):
    response = panel['client'].post(url('/delete'), headers=headers(),
                                    json={'path': path, 'confirm': 'x'})
    assert response.status_code == 422


def test_new_endpoints_require_authentication(panel):
    cases = (
        ('post', '/upload/init',
         {'path': '', 'filename': 'x.bin', 'size': 0,
          'sha256': hashlib.sha256(b'').hexdigest()}),
        ('get', '/trash', None),
        ('get', '/search?q=a', None),
        ('post', '/extract', extract_body()),
    )
    for method, target, body in cases:
        response = getattr(panel['client'], method)(
            url(target), headers=headers('anon'),
            **({'json': body} if method == 'post' else {}))
        assert response.status_code == 401, target


def test_upload_staging_sessions_are_bounded(panel, monkeypatch):
    monkeypatch.setattr(files_api, 'MAX_ACTIVE_UPLOADS', 1)
    first, _ = start_upload(panel, b'one')
    assert first.status_code == 200
    second, _ = start_upload(panel, b'two')
    assert second.status_code == 429


def test_upload_staging_bytes_are_bounded(panel, monkeypatch):
    monkeypatch.setattr(files_api, 'MAX_STAGING_BYTES', 4)
    first, _ = start_upload(panel, b'12345')
    assert first.status_code == 507


def test_complete_uses_the_area_chosen_at_the_start(panel):
    content = b'hello'
    response = panel['client'].post(url('/upload/init') + '?area=storage', headers=headers(), json={
        'path': '', 'filename': 'a.bin', 'size': len(content),
        'sha256': hashlib.sha256(content).hexdigest()})
    upload_id = response.json()['upload_id']
    assert put_chunk(panel, upload_id, 0, content).status_code == 200
    done = panel['client'].post(url('/upload/%s/complete' % upload_id), headers=headers())
    assert done.status_code == 200, done.text
    sent = [call for call in panel['helper'].calls if call[0] == 'upload'][-1]
    assert sent[1]['root'] == 'storage'
