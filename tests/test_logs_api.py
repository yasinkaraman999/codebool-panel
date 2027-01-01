"""Per-domain Logs API: contract, RBAC/IDOR, caps, redaction, audit, limits.

The router is mounted on a throwaway FastAPI app; the domain loader, root
helper and auditor are injected so every branch runs without PostgreSQL. The
default SQL loader and auditor are covered with a recording fake connection.
"""
from __future__ import annotations

import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parents[1] / 'services' / 'control-api'))

import pytest
from fastapi import FastAPI, HTTPException, Request
from fastapi.testclient import TestClient

import logs_api
from logs_api import (RateLimiter, clean_entry, install_logs,
                      parse_line_fields, redact)

D1 = '11111111-1111-4111-8111-111111111111'
D2 = '22222222-2222-4222-8222-222222222222'
D3 = '33333333-3333-4333-8333-333333333333'

USERS = {
    'c1': {'id': 'u-c1', 'role': 'customer'},
    'c2': {'id': 'u-c2', 'role': 'customer'},
    'r1': {'id': 'u-r1', 'role': 'reseller'},
    'r2': {'id': 'u-r2', 'role': 'reseller'},
    'root': {'id': 'u-root', 'role': 'superadmin'},
}

DOMAINS = {
    D1: {'domain_id': D1, 'hostname': 'one.example.com', 'site_id': 'site-one',
         'subscription_id': 's-1', 'owner_user_id': 'u-c1',
         'reseller_id': 'u-r1'},
    D2: {'domain_id': D2, 'hostname': 'two.example.com', 'site_id': None,
         'subscription_id': 's-2', 'owner_user_id': 'u-c2',
         'reseller_id': 'u-r2'},
    D3: {'domain_id': D3, 'hostname': 'three.example.com', 'site_id': 'site-3',
         'subscription_id': 's-3', 'owner_user_id': 'u-c1',
         'reseller_id': 'u-r1'},
}


class FakeHelper:
    def __init__(self, spool):
        self.spool = spool
        self.calls = []
        self.fail = {}
        self.error = None
        self.entries = [
            {'ts': '2026-11-21T09:13:20Z', 'level': 'INFO', 'status': 200,
             'raw': 'Cookie: session=abc123\nkeep-me password=hunter2 '
                    'authorization: Bearer abcdefgh1234'},
            {'ts': None, 'level': 'weird', 'status': 999, 'raw': 'x' * 9000},
        ]
        self.cursor = None
        self.truncated = False

    def __call__(self, action, payload):
        self.calls.append((action, dict(payload)))
        if self.error is not None:
            raise RuntimeError(self.error)
        if action in self.fail:
            return {'status': 'error', 'code': self.fail[action]}
        if action == 'sources':
            return {'status': 'ok', 'sources': [
                {'id': 'access', 'label': 'A', 'available': True, 'size': 42,
                 'rotated': ['2026-11-20']},
                {'id': 'error', 'label': 'E', 'available': True, 'size': 7,
                 'rotated': []},
                {'id': 'php', 'label': 'P', 'available': False, 'size': 0,
                 'rotated': []},
                {'id': 'app', 'label': 'C', 'available': False, 'size': 0,
                 'rotated': []},
                {'id': 'mail', 'label': 'M', 'available': True, 'size': 1,
                 'rotated': []},
            ]}
        if action == 'read':
            return {'status': 'ok', 'entries': list(self.entries),
                    'cursor': self.cursor, 'truncated': self.truncated}
        if action == 'tail':
            return {'status': 'ok', 'entries': list(self.entries),
                    'cursor': '1234:99', 'rotated': True, 'truncated': False}
        if action == 'download':
            target = self.spool / ('a' * 20 + '.log')
            target.write_bytes(b'log line\n')
            name = payload.get('date') or '../../etc/passwd;rm -rf'
            return {'status': 'ok', 'spool': str(target),
                    'size': target.stat().st_size, 'name': name}
        return {'status': 'ok'}


@pytest.fixture
def panel(tmp_path, monkeypatch):
    spool = tmp_path / 'spool'
    spool.mkdir()
    monkeypatch.setattr(
        logs_api, 'SPOOL_RE',
        re.compile(r'^' + re.escape(str(spool)) + r'/[A-Za-z0-9._-]{1,120}$'))
    helper = FakeHelper(spool)
    audits = []
    loads = []

    def authenticate(request: Request):
        name = request.headers.get('x-user')
        if not name or name == 'anon':
            raise HTTPException(401, 'Invalid authentication')
        return USERS[name]

    def load(user, domain_id):
        loads.append((user['id'], domain_id))
        row = DOMAINS.get(domain_id)
        if row is None:
            raise HTTPException(404, 'Alan adı bulunamadı')
        if user['role'] == 'superadmin':
            return row
        if user['role'] == 'reseller':
            if row['reseller_id'] == user['id']:
                return row
        elif row['owner_user_id'] == user['id']:
            return row
        raise HTTPException(404, 'Alan adı bulunamadı')

    def audit(row, user, event, detail):
        audits.append((event, detail, user['id'], row['domain_id']))

    app = FastAPI()
    install_logs(app, connect=lambda: None, authenticate=authenticate,
                 visible_site=lambda user, row: True, helper=helper,
                 load_domain=load, audit=audit)
    with TestClient(app) as client:
        yield {'client': client, 'helper': helper, 'audits': audits,
               'loads': loads, 'spool': spool, 'app': app}


def headers(user='c1'):
    return {'x-user': user}


def url(domain=D1, suffix=''):
    return '/domains/%s/logs%s' % (domain, suffix)


# ---------------------------------------------------------------- sources

def test_sources_contract(panel):
    response = panel['client'].get(url(suffix='/sources'), headers=headers())
    assert response.status_code == 200, response.text
    data = response.json()
    assert data['domain'] == 'one.example.com'
    ids = [item['id'] for item in data['sources']]
    assert ids == ['access', 'error', 'php', 'app']     # mail is not readable
    access = data['sources'][0]
    assert access == {'id': 'access', 'label': 'Nginx erişim',
                      'available': True, 'size': 42, 'rotated': ['2026-11-20']}
    assert data['sources'][2]['available'] is False


def test_sources_without_runtime_is_empty(panel):
    response = panel['client'].get(url(D2, '/sources'), headers=headers('c2'))
    assert response.status_code == 200
    assert all(item['available'] is False
               for item in response.json()['sources'])
    assert all(size == 0 for size in
               (item['size'] for item in response.json()['sources']))
    assert panel['helper'].calls == []


def test_sources_requires_authentication(panel):
    assert panel['client'].get(url(suffix='/sources')).status_code == 401


# ------------------------------------------------------------------- read

def test_read_defaults_and_payload(panel):
    response = panel['client'].get(url(), headers=headers())
    assert response.status_code == 200, response.text
    action, payload = panel['helper'].calls[-1]
    assert action == 'read'
    assert payload == {'hostname': 'one.example.com', 'site_id': 'site-one',
                       'source': 'access', 'lines': 200, 'q': '', 'level': 'all',
                       'cursor': None}
    data = response.json()
    assert data['source'] == 'access'
    assert data['limits'] == {'lines': 500, 'window_bytes': 1024 * 1024}
    assert len(data['entries']) == 2


def test_entries_are_redacted_and_normalised(panel):
    data = panel['client'].get(url(), headers=headers()).json()
    first, second = data['entries']
    assert first['level'] == 'info'            # "INFO" normalised
    assert first['status'] == 200
    assert 'hunter2' not in first['raw']
    assert 'abc123' not in first['raw']
    assert 'abcdefgh1234' not in first['raw']
    assert 'keep-me' in first['raw']
    assert 'password=[redacted]' in first['raw'].lower()
    assert second['level'] == 'info'           # unknown level falls back
    assert second['status'] is None            # out-of-range status dropped
    assert second['raw'].endswith('…[truncated]')
    assert len(second['raw']) < 8300


def test_lines_above_cap_is_rejected(panel):
    response = panel['client'].get(url(), headers=headers(), params={'lines': 501})
    assert response.status_code == 422
    assert panel['helper'].calls == []


def test_lines_zero_is_rejected(panel):
    assert panel['client'].get(url(), headers=headers(),
                               params={'lines': 0}).status_code == 422


def test_unknown_source_is_rejected(panel):
    response = panel['client'].get(url(), headers=headers(),
                                   params={'source': 'mail'})
    assert response.status_code == 422
    assert panel['helper'].calls == []


def test_oversized_query_is_rejected(panel):
    response = panel['client'].get(url(), headers=headers(),
                                   params={'q': 'x' * 201})
    assert response.status_code == 422


def test_invalid_level_is_rejected(panel):
    assert panel['client'].get(url(), headers=headers(),
                               params={'level': 'notice'}).status_code == 422


def test_invalid_cursor_is_rejected(panel):
    for cursor in ('1:2', '../etc', 'abc'):
        response = panel['client'].get(url(), headers=headers(),
                                       params={'cursor': cursor})
        assert response.status_code == 422, cursor
    assert panel['helper'].calls == []


def test_read_paginates_with_cursor(panel):
    panel['helper'].cursor = '512'
    data = panel['client'].get(url(), headers=headers()).json()
    assert data['next_cursor'] == '512'


def test_read_truncation_flag(panel):
    panel['helper'].truncated = True
    assert panel['client'].get(url(), headers=headers()).json()['truncated'] is True


def test_read_without_runtime_is_404(panel):
    assert panel['client'].get(url(D2), headers=headers('c2')).status_code == 404
    assert panel['helper'].calls == []


def test_read_missing_log_is_404(panel):
    panel['helper'].fail['read'] = 'missing'
    response = panel['client'].get(url(), headers=headers())
    assert response.status_code == 404
    assert response.json()['detail'] == 'Bu kaynak için log dosyası yok'


def test_helper_codes_map_to_status(panel):
    expected = {'hostname': 503, 'site': 503, 'path': 503, 'internal': 503,
                'too_large': 413, 'missing': 404, 'unknown-code': 503}
    for code, status in expected.items():
        panel['helper'].fail['read'] = code
        response = panel['client'].get(url(), headers=headers())
        assert response.status_code == status, code


def test_helper_exception_is_opaque_503(panel):
    panel['helper'].error = 'boom'
    response = panel['client'].get(url(), headers=headers())
    assert response.status_code == 503
    assert 'boom' not in response.json()['detail']


def test_helper_non_dict_response_is_503(panel, monkeypatch):
    app = FastAPI()
    install_logs(app, connect=lambda: None,
                 authenticate=lambda: USERS['c1'],
                 visible_site=lambda user, row: True,
                 helper=lambda action, payload: ['not', 'a', 'dict'],
                 load_domain=lambda user, domain_id: DOMAINS[D1])
    client = TestClient(app)
    assert client.get(url()).status_code == 503


# ------------------------------------------------------------------- tail

def test_tail_returns_cursor_and_rotation(panel):
    response = panel['client'].get(url(suffix='/tail'), headers=headers(),
                                   params={'source': 'error', 'cursor': '55:77'})
    assert response.status_code == 200, response.text
    data = response.json()
    assert data['cursor'] == '1234:99'
    assert data['rotated'] is True
    action, payload = panel['helper'].calls[-1]
    assert action == 'tail'
    assert payload['cursor'] == '55:77'
    assert payload['source'] == 'error'


def test_tail_rejects_bad_cursor(panel):
    response = panel['client'].get(url(suffix='/tail'), headers=headers(),
                                   params={'cursor': '55'})
    assert response.status_code == 422


def test_tail_without_runtime_is_404(panel):
    assert panel['client'].get(url(D2, '/tail'),
                               headers=headers('c2')).status_code == 404


# --------------------------------------------------------------- download

def test_download_serves_and_audits(panel):
    response = panel['client'].get(url(suffix='/download'), headers=headers())
    assert response.status_code == 200, response.text
    assert response.content == b'log line\n'
    assert 'attachment' in response.headers['content-disposition']
    event, detail, actor, domain_id = panel['audits'][-1]
    assert event == 'logs.download'
    assert detail['source'] == 'access'
    assert detail['bytes'] == 9
    assert actor == 'u-c1' and domain_id == D1
    # The spool file is removed once the response has been sent.
    assert list(panel['spool'].glob('*.log')) == []


def test_download_filename_is_sanitised(panel):
    panel['helper'].fail.pop('download', None)
    response = panel['client'].get(url(suffix='/download'), headers=headers(),
                                   params={'date': '2026-11-20'})
    assert response.status_code == 200
    disposition = response.headers['content-disposition']
    assert '..' not in disposition.replace('filename=', '')
    assert ';rm' not in disposition
    assert '2026-11-20' in disposition


def test_download_rejects_invalid_date(panel):
    response = panel['client'].get(url(suffix='/download'), headers=headers(),
                                   params={'date': '../../etc'})
    assert response.status_code == 422
    assert panel['helper'].calls == []


def test_download_rejects_spool_outside_root(panel, monkeypatch):
    outside = Path(panel['spool']).parent / 'outside.log'
    outside.write_text('x')
    panel['helper'].fail.pop('download', None)

    def evil(action, payload):
        return {'status': 'ok', 'spool': str(outside), 'size': 1, 'name': 'x.log'}

    app = FastAPI()
    install_logs(app, connect=lambda: None, authenticate=lambda: USERS['c1'],
                 visible_site=lambda user, row: True, helper=evil,
                 load_domain=lambda user, domain_id: DOMAINS[D1],
                 audit=lambda *args: None)
    response = TestClient(app).get(url(suffix='/download'))
    assert response.status_code == 503
    assert outside.exists()


def test_download_rejects_symlink(panel, monkeypatch):
    target = panel['spool'] / ('b' * 20 + '.log')
    outside = Path(panel['spool']).parent / 'target.log'
    outside.write_text('secret')
    target.symlink_to(outside)

    def linked(action, payload):
        return {'status': 'ok', 'spool': str(target), 'size': 6,
                'name': 'x.log'}

    app = FastAPI()
    install_logs(app, connect=lambda: None, authenticate=lambda: USERS['c1'],
                 visible_site=lambda user, row: True, helper=linked,
                 load_domain=lambda user, domain_id: DOMAINS[D1],
                 audit=lambda *args: None)
    response = TestClient(app).get(url(suffix='/download'))
    assert response.status_code == 503


def test_download_cap(panel, monkeypatch):
    monkeypatch.setattr(logs_api, 'MAX_DOWNLOAD', 4)
    response = panel['client'].get(url(suffix='/download'), headers=headers())
    assert response.status_code == 413
    assert panel['audits'] == []


def test_download_missing_spool_file_is_404(panel):
    def gone(action, payload):
        return {'status': 'ok', 'spool': str(panel['spool'] / 'nope.log'),
                'size': 0, 'name': 'nope.log'}

    app = FastAPI()
    install_logs(app, connect=lambda: None, authenticate=lambda: USERS['c1'],
                 visible_site=lambda user, row: True, helper=gone,
                 load_domain=lambda user, domain_id: DOMAINS[D1],
                 audit=lambda *args: None)
    assert TestClient(app).get(url(suffix='/download')).status_code == 404


def test_download_without_runtime_is_404(panel):
    assert panel['client'].get(url(D2, '/download'),
                               headers=headers('c2')).status_code == 404


# ------------------------------------------------------------- RBAC / IDOR

def test_customer_cannot_read_foreign_domain(panel):
    # u-c1 owns D1, not D2.
    for suffix in ('', '/sources', '/tail', '/download'):
        response = panel['client'].get(url(D2, suffix), headers=headers('c1'))
        assert response.status_code == 404, suffix
    assert panel['helper'].calls == []


def test_reseller_sees_own_subscription(panel):
    response = panel['client'].get(url(D3), headers=headers('r1'))
    assert response.status_code == 200


def test_reseller_cannot_see_other_reseller(panel):
    assert panel['client'].get(url(D1), headers=headers('r2')).status_code == 404


def test_superadmin_sees_every_domain(panel):
    for domain in (D1, D2, D3):
        response = panel['client'].get(url(domain, '/sources'),
                                       headers=headers('root'))
        assert response.status_code == 200, domain


def test_malformed_domain_id_is_404(panel):
    for bad in ('not-a-uuid', '../1', '1' * 40, '%00'):
        assert panel['client'].get(url(bad), headers=headers()).status_code == 404


def test_loader_is_called_with_the_authenticated_user(panel):
    panel['client'].get(url(), headers=headers('root'))
    assert panel['loads'][-1] == ('u-root', D1)


# --------------------------------------------------------- default loader

class _Cursor:
    def __init__(self, row):
        self.row = row

    def fetchone(self):
        return self.row


class _DB:
    def __init__(self, row, sink, params):
        self.row = row
        self.sink = sink
        self.params = params

    def __enter__(self):
        return self

    def __exit__(self, *args):
        return False

    def execute(self, sql, params=()):
        self.sink.append((' '.join(sql.split()), tuple(params)))
        return _Cursor(self.row)


def _connect(row, sink):
    def connect():
        return _DB(row, sink, None)
    return connect


def test_default_loader_rejects_malformed_uuid():
    sink = []
    with pytest.raises(HTTPException) as error:
        logs_api.default_load_domain(_connect(None, sink), USERS['root'], 'x/../y')
    assert error.value.status_code == 404
    assert sink == []


def test_default_loader_superadmin_has_no_scope_clause():
    sink = []
    row = {'domain_id': D1}
    assert logs_api.default_load_domain(_connect(row, sink), USERS['root'], D1) == row
    sql, params = sink[-1]
    assert 'TRUE' in sql
    assert params == (D1,)


def test_default_loader_reseller_scope():
    sink = []
    logs_api.default_load_domain(_connect({'domain_id': D1}, sink), USERS['r1'], D1)
    sql, params = sink[-1]
    assert 'sub.reseller_id=%s' in sql
    assert params == (D1, 'u-r1')


def test_default_loader_customer_scope():
    sink = []
    logs_api.default_load_domain(_connect({'domain_id': D1}, sink), USERS['c1'], D1)
    sql, params = sink[-1]
    assert 'sub.owner_user_id=%s' in sql
    assert params == (D1, 'u-c1')


def test_default_loader_hides_deleted_rows():
    sink = []
    with pytest.raises(HTTPException) as error:
        logs_api.default_load_domain(_connect(None, sink), USERS['c1'], D1)
    assert error.value.status_code == 404
    sql, _ = sink[-1]
    assert "d.status<>'deleted'" in sql and "sub.status<>'deleted'" in sql


def test_default_auditor_writes_subscription_event(tmp_path, monkeypatch):
    sink = []
    monkeypatch.setattr(
        logs_api, 'SPOOL_RE',
        re.compile(r'^' + re.escape(str(tmp_path)) + r'/[A-Za-z0-9._-]{1,120}$'))
    app = FastAPI()

    def helper(action, payload):
        target = tmp_path / 'x.log'
        target.write_bytes(b'abc')
        return {'status': 'ok', 'spool': str(target), 'size': 3, 'name': 'x.log'}

    install_logs(app, connect=_connect(None, sink),
                 authenticate=lambda: USERS['c1'],
                 visible_site=lambda user, row: True, helper=helper,
                 load_domain=lambda user, domain_id: DOMAINS[D1])
    response = TestClient(app).get(url(suffix='/download'))
    assert response.status_code == 200
    sql, params = sink[-1]
    assert 'INSERT INTO subscription_events' in sql
    assert params[0] == 's-1' and params[1] == D1
    assert params[2] == 'u-c1'
    assert params[3] == 'logs.download'
    assert '"source":"access"' in params[4]


# ---------------------------------------------------------------- limiter

def test_rate_limit_returns_429(tmp_path, monkeypatch):
    app = FastAPI()
    monkeypatch.setattr(
        logs_api, 'SPOOL_RE', re.compile(r'^/nonexistent$'))
    install_logs(app, connect=lambda: None, authenticate=lambda: USERS['c1'],
                 visible_site=lambda user, row: True,
                 helper=lambda action, payload: {'status': 'ok', 'entries': []},
                 load_domain=lambda user, domain_id: DOMAINS[D1],
                 limiter=RateLimiter({'read': 1}))
    client = TestClient(app)
    assert client.get(url()).status_code == 200
    assert client.get(url()).status_code == 429


def test_rate_limiter_window_slides():
    clock = [1000.0]
    limiter = RateLimiter({'read': 2}, window=60, clock=lambda: clock[0])
    limiter.take('u', 'read')
    limiter.take('u', 'read')
    with pytest.raises(HTTPException):
        limiter.take('u', 'read')
    clock[0] += 61
    limiter.take('u', 'read')      # old hits expire


def test_rate_limiter_ignores_actions_without_limit():
    limiter = RateLimiter({})
    for _ in range(1000):
        limiter.take('u', 'anything')


def test_rate_limiter_is_per_user():
    limiter = RateLimiter({'read': 1})
    limiter.take('a', 'read')
    limiter.take('b', 'read')


# ------------------------------------------------------------- primitives

@pytest.mark.parametrize('secret,marker', [
    ('Authorization: Bearer supersecrettoken', 'supersecrettoken'),
    ('Cookie: sid=deadbeefdeadbeef', 'deadbeefdeadbeef'),
    ('Set-Cookie: sid=deadbeef; Path=/', 'deadbeef'),
    ('/x?password=hunter2&next=1', 'hunter2'),
    ('api_key=sk_live_abcdef', 'sk_live_abcdef'),
    ('refresh_token=refresh_value_1', 'refresh_value_1'),
])
def test_redaction_matrix(secret, marker):
    assert marker not in redact(secret)


def test_clean_entry_drops_nul_and_caps_raw():
    entry = clean_entry({'level': 'ERROR', 'status': '500',
                         'raw': 'a\x00b' + 'z' * 9000})
    assert entry['level'] == 'error'
    assert entry['status'] == 500
    assert '\x00' not in entry['raw']
    assert entry['raw'].endswith('…[truncated]')


def test_clean_entry_coerces_bad_types():
    entry = clean_entry({'level': None, 'status': 'abc', 'ts': 7, 'raw': None})
    assert entry == {'ts': None, 'level': 'info', 'status': None,
                     'bytes': None, 'ip': None, 'request': None, 'raw': ''}


ACCESS = ('203.0.113.9 - - [10/Dec/2026:10:00:01 +0000] '
          '"GET /iletisim?token=abc12345 HTTP/2.0" 200 6985 "-" "curl/8"')


def test_parse_line_fields_access():
    fields = parse_line_fields(ACCESS)
    assert fields == {'ip': '203.0.113.9',
                      'request': 'GET /iletisim?token=abc12345 HTTP/2.0'}
    v6 = parse_line_fields(ACCESS.replace('203.0.113.9', '2001:db8::1'))
    assert v6['ip'] == '2001:db8::1'


def test_parse_line_fields_error_line():
    raw = ('2026/12/10 10:00:01 [error] 12#12: *3 open() "/x" failed (2: No '
           'such file), client: 198.51.100.7, server: a.example, request: '
           '"GET /x HTTP/1.1", host: "a.example"')
    assert parse_line_fields(raw) == {'ip': '198.51.100.7',
                                      'request': 'GET /x HTTP/1.1'}


def test_parse_line_fields_rejects_garbage():
    assert parse_line_fields('') == {'ip': None, 'request': None}
    assert parse_line_fields(None) == {'ip': None, 'request': None}
    bad = parse_line_fields('999.1.1.1 - - [x] "GET / HTTP/1.1" 200 1')
    assert bad['ip'] is None and bad['request'] == 'GET / HTTP/1.1'
    assert parse_line_fields('plain text line') == {'ip': None, 'request': None}
    dash = parse_line_fields('1.2.3.4 - - [x] "-" 400 0')
    assert dash == {'ip': '1.2.3.4', 'request': None}


def test_clean_entry_passes_bytes_ip_request_and_redacts():
    entry = clean_entry({'ts': '2026-12-10T10:00:01Z', 'level': 'info',
                         'status': 200, 'bytes': 6985, 'raw': ACCESS})
    assert entry['bytes'] == 6985
    assert entry['ip'] == '203.0.113.9'
    assert entry['request'] == 'GET /iletisim?token=[redacted] HTTP/2.0'
    assert 'abc12345' not in entry['raw']


def test_clean_entry_bytes_must_be_nonnegative_int():
    for bad in (-1, '12', 1.5, True, None):
        assert clean_entry({'bytes': bad, 'raw': 'x'})['bytes'] is None
    assert clean_entry({'bytes': 0, 'raw': 'x'})['bytes'] == 0


def test_clean_entry_ignores_non_dict():
    assert clean_entry('string')['raw'] == ''


def test_out_of_range_status_is_dropped():
    assert clean_entry({'status': 700})['status'] is None
    assert clean_entry({'status': 99})['status'] is None


def test_install_logs_returns_helper_callable():
    app = FastAPI()
    result = install_logs(app, connect=lambda: None,
                          authenticate=lambda: USERS['c1'],
                          visible_site=lambda user, row: True,
                          helper=lambda action, payload: {})
    assert callable(result)


def test_site_visibility_rule_is_enforced(panel):
    # ``visible_site`` from app.py is the shared site guard; a domain the
    # caller may not see answers 404 even if the SQL scope said otherwise.
    app = FastAPI()

    def authenticate(request: Request):
        return USERS['c2']

    row = dict(DOMAINS[D1])

    app2 = FastAPI()
    install_logs(app2, connect=lambda: None, authenticate=authenticate,
                 visible_site=lambda user, site: False, helper=panel['helper'],
                 load_domain=lambda user, domain_id: row)
    with TestClient(app2) as client:
        response = client.get('/domains/%s/logs/sources' % D1,
                              headers={'x-user': 'c2'})
    assert response.status_code == 404
    assert panel['helper'].calls == []
