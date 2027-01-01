"""WAF soak API contract: validators, role gates, dedup and audit side effects.

No PostgreSQL is required: the pure validators carry the risk rules and the
route tests inject a tiny cursor shim, so the suite runs standalone.
"""
import json
from pathlib import Path
from datetime import datetime, timedelta, timezone

import pytest
from fastapi import FastAPI, HTTPException, Request
from fastapi.testclient import TestClient

import waf_soak

NOW = datetime(2026, 11, 20, 12, 0, tzinfo=timezone.utc)
UUID_A = '00000000-0000-4000-8000-00000000000a'
UUID_B = '00000000-0000-4000-8000-00000000000b'


class Cursor:
    def __init__(self, one=None, rows=None):
        self._one = one
        self._rows = rows or []

    def fetchone(self):
        return self._one

    def fetchall(self):
        return self._rows


class Conn:
    def __init__(self, db):
        self.db = db

    def __enter__(self):
        return self.db

    def __exit__(self, *_exc):
        return False


def make_client(db=None, helper=None, clock=lambda: NOW):
    app = FastAPI()

    def authenticate(request: Request):
        if not request.headers.get('authorization'):
            raise HTTPException(401, 'Not authenticated')
        return {'id': 'user-1', 'role': request.headers.get('x-role', 'superadmin')}

    def superadmin(user):
        if user.get('role') != 'superadmin':
            raise HTTPException(403, 'Superadmin only')

    def connect():
        if db is None:
            raise AssertionError('the database must not be touched')
        return Conn(db)

    waf_soak.install_waf_soak(app, connect, authenticate, superadmin,
                              helper=helper, clock=clock)
    return TestClient(app)


def body(**overrides):
    payload = {
        'host': 'app.example.com',
        'path_regex': '^/api/items',
        'rule_id': '942100',
        'reason': 'pagination query is a false positive',
        'expires_at': (NOW + timedelta(days=7)).isoformat(),
        'confirm': 'app.example.com',
    }
    payload.update(overrides)
    return payload


# ---------------------------------------------------------------- validation

def test_exception_validation_accepts_a_scoped_row():
    values = waf_soak.validate_exception(body(), now=NOW)
    assert values['host'] == 'app.example.com'
    assert values['path_regex'] == '^/api/items'
    assert values['rule_id'] == '942100'
    assert values['expires_at'] > NOW


@pytest.mark.parametrize('overrides,message', [
    ({'confirm': 'other.example.com'}, 'Onay'),
    ({'host': 'not a host'}, 'ana makine'),
    ({'path_regex': '^/.*'}, 'tüm yolları'),
    ({'path_regex': '^/x"\nSecRuleEngine Off'}, 'yasaklı'),
    ({'rule_id': '949110'}, 'devre dışı'),
    ({'rule_id': '900700'}, 'ayrılmış'),
    ({'reason': 'short'}, 'Gerekçe'),
    ({'expires_at': (NOW - timedelta(minutes=1)).isoformat()}, 'gelecekte'),
    ({'expires_at': (NOW + timedelta(days=400)).isoformat()}, 'en fazla'),
])
def test_exception_validation_refuses_unsafe_rows(overrides, message):
    with pytest.raises(ValueError) as error:
        waf_soak.validate_exception(body(**overrides), now=NOW)
    assert message in str(error.value)


def test_path_regex_is_anchored_and_backslash_is_rejected():
    assert waf_soak.validate_path_regex('/api/items') == '^/api/items'
    with pytest.raises(ValueError):
        waf_soak.validate_path_regex('^/api\\/items')


# ------------------------------------------------------------------- alerts

def test_spike_candidate_needs_a_minimum_sample_and_a_threshold():
    assert waf_soak.spike_candidate({'totals': {'requests': 10, 'blocked': 10}}) is None
    assert waf_soak.spike_candidate({'totals': {'requests': 100, 'blocked': 10}}) is None
    candidate = waf_soak.spike_candidate({'totals': {'requests': 100, 'blocked': 60}})
    assert candidate['ratio'] == 0.6
    assert candidate['scope'] == 'global'


def test_fingerprint_is_stable_hex_and_scope_specific():
    first = waf_soak.spike_fingerprint('global', '')
    assert first == waf_soak.spike_fingerprint('global', '')
    assert len(first) == 16 and all(char in '0123456789abcdef' for char in first)
    assert first != waf_soak.spike_fingerprint('host', 'app.example.com')


def test_dedup_decision_window_is_one_hour():
    assert waf_soak.dedup_decision(None, NOW) == 'open'
    assert waf_soak.dedup_decision(NOW - timedelta(minutes=59), NOW) == 'deduped'
    assert waf_soak.dedup_decision(NOW - timedelta(minutes=61), NOW) == 'repeat'


class AlertDB:
    def __init__(self, existing=None):
        self.existing = existing
        self.calls = []

    def execute(self, sql, params=None):
        self.calls.append((sql, params))
        if 'FROM alerts WHERE fingerprint' in sql:
            return Cursor(one=self.existing)
        return Cursor()


def test_alert_hook_opens_once_then_dedups_then_repeats():
    payload = {'totals': {'requests': 100, 'blocked': 60}}
    db = AlertDB(existing=None)
    opened = waf_soak.maybe_alert(db, payload, now=NOW)
    assert opened['action'] == 'opened'
    insert = [sql for sql, _ in db.calls if sql.startswith('INSERT INTO alerts')]
    assert insert and 'waf_fp_spike' in db.calls[1][1]
    assert any('waf_soak_audit' in sql for sql, _ in db.calls)

    db = AlertDB(existing={'id': UUID_A, 'last_seen': NOW - timedelta(minutes=10)})
    assert waf_soak.maybe_alert(db, payload, now=NOW)['action'] == 'deduped'
    assert not any('repeat_count=repeat_count+1' in sql for sql, _ in db.calls)

    db = AlertDB(existing={'id': UUID_A, 'last_seen': NOW - timedelta(hours=2)})
    assert waf_soak.maybe_alert(db, payload, now=NOW)['action'] == 'repeat'
    assert any('repeat_count=repeat_count+1' in sql for sql, _ in db.calls)


def test_alert_hook_is_silent_below_threshold():
    db = AlertDB()
    assert waf_soak.maybe_alert(db, {'totals': {'requests': 100, 'blocked': 5}}, now=NOW) is None
    assert db.calls == []


# --------------------------------------------------------------- ingest/view

class ViewDB:
    def __init__(self):
        self.calls = []
        self.rows = []

    def execute(self, sql, params=None):
        self.calls.append((sql, params))
        if 'GROUP BY rule_id' in sql:
            return Cursor(rows=[{'rule_id': '942100', 'hits': 12, 'blocked': 8,
                                 'severity': 2, 'last_seen': NOW}])
        if 'coalesce(sum(hits)' in sql:
            return Cursor(one={'hits': 12, 'blocked': 8})
        if 'FROM waf_exceptions' in sql:
            return Cursor(rows=[])
        if 'FROM alerts WHERE fingerprint' in sql:
            return Cursor(one=None)
        return Cursor()


def summary_payload():
    return {
        'version': 1,
        'run_id': 'r1',
        'generated_at': NOW.isoformat(),
        'window': {'from': NOW.isoformat(), 'to': NOW.isoformat()},
        'state': {'offset': 100, 'inode': 5, 'rotated_at': None},
        'totals': {'requests': 100, 'blocked': 60, 'logged': 40},
        'rules': [{'bucket_start': NOW.isoformat(), 'host': 'app.example.com',
                   'rule_id': '942100', 'path': '/api/items', 'hits': 4,
                   'blocked': 3, 'severity': 2, 'last_seen': NOW.isoformat()}],
        'candidates': [{'kind': 'benign_get_block', 'host': 'app.example.com',
                        'path': '/api/items', 'rule_id': '942100', 'count': 3}],
    }


def test_ingest_upserts_with_greatest_not_addition():
    db = ViewDB()
    stored = waf_soak.ingest_summary(db, summary_payload())
    assert stored == 1
    sql = db.calls[0][0]
    assert 'ON CONFLICT (bucket_start,host,rule_id,path)' in sql
    assert 'GREATEST(waf_rule_hits.hits,EXCLUDED.hits)' in sql
    assert '+ EXCLUDED.hits' not in sql


def test_ingest_skips_malformed_rows_and_bounds_the_batch():
    db = ViewDB()
    payload = summary_payload()
    payload['rules'] = [{'rule_id': 'x'}] * (waf_soak.INGEST_LIMIT + 10)
    assert waf_soak.ingest_summary(db, payload) == 0
    assert len(db.calls) == 1          # only the state upsert ran


# --------------------------------------------------------------------- gates

def test_all_routes_require_superadmin():
    client = make_client(db=None)
    assert client.get('/admin/waf/soak').status_code == 401
    assert client.post('/admin/waf/exceptions', json=body()).status_code == 401
    assert client.delete('/admin/waf/exceptions/%s' % UUID_A).status_code == 401
    customer = {'Authorization': 'Bearer x', 'X-Role': 'customer'}
    assert client.get('/admin/waf/soak', headers=customer).status_code == 403
    assert client.post('/admin/waf/exceptions', json=body(),
                       headers=customer).status_code == 403
    assert client.delete('/admin/waf/exceptions/%s' % UUID_A,
                         headers=customer).status_code == 403


# --------------------------------------------------------------------- happy

class CreateDB(ViewDB):
    def __init__(self):
        super().__init__()
        self.audit = []

    def execute(self, sql, params=None):
        self.calls.append((sql, params))
        if 'SELECT count(*)' in sql:
            return Cursor(one={'n': 0})
        if 'INSERT INTO waf_exceptions' in sql:
            return Cursor(one={'id': UUID_B, 'host': 'app.example.com',
                               'path_regex': '^/api/items', 'rule_id': '942100',
                               'reason': 'pagination query is a false positive',
                               'created_by': 'user-1', 'created_at': NOW,
                               'expires_at': NOW + timedelta(days=7),
                               'active': True})
        if 'INSERT INTO waf_soak_audit' in sql:
            self.audit.append(params)
            return Cursor()
        if 'FROM waf_exceptions WHERE id=%s' in sql:
            return Cursor(one={'id': UUID_B, 'host': 'app.example.com',
                               'path_regex': '^/api/items', 'rule_id': '942100',
                               'reason': 'pagination query is a false positive',
                               'created_by': 'user-1', 'created_at': NOW,
                               'expires_at': NOW + timedelta(days=7),
                               'active': True})
        if 'WHERE active AND expires_at > now()' in sql:
            return Cursor(rows=[])
        return super().execute(sql, params)


def test_create_exception_writes_audit_and_applies_snapshot():
    db = CreateDB()
    calls = []

    def helper(*args, payload=None):
        calls.append((args, payload))
        return {'status': 'changed'}

    client = make_client(db=db, helper=helper)
    response = client.post('/admin/waf/exceptions', json=body(),
                           headers={'Authorization': 'Bearer x'})
    assert response.status_code == 201, response.text
    assert response.json()['rule_id'] == '942100'
    assert db.audit
    assert any("'create'" in sql for sql, _ in db.calls if 'waf_soak_audit' in sql)
    assert any(params[1] == 'apply' for params in db.audit)
    assert calls and calls[0][0] == ('apply-exceptions',)
    assert json.loads(calls[0][1])['exceptions'] == []


def test_create_exception_rolls_back_when_the_patch_fails():
    db = CreateDB()

    def helper(*args, payload=None):
        raise RuntimeError('nginx -t failed')

    client = make_client(db=db, helper=helper)
    response = client.post('/admin/waf/exceptions', json=body(),
                           headers={'Authorization': 'Bearer x'})
    assert response.status_code == 503
    assert any('active=false' in sql for sql, _ in db.calls)


def test_delete_exception_deactivates_and_reapplies():
    db = CreateDB()

    def helper(*args, payload=None):
        return {'status': 'changed'}

    client = make_client(db=db, helper=helper)
    response = client.delete('/admin/waf/exceptions/%s' % UUID_B,
                             headers={'Authorization': 'Bearer x'})
    assert response.status_code == 200
    assert response.json() == {'status': 'deleted', 'id': UUID_B}
    assert any('active=false' in sql for sql, _ in db.calls)
    assert any("'delete'" in sql for sql, _ in db.calls if 'waf_soak_audit' in sql)


class ExpiryDB(ViewDB):
    def __init__(self, expired):
        super().__init__()
        self.expired = expired

    def execute(self, sql, params=None):
        self.calls.append((sql, params))
        if 'expires_at <= now()' in sql:
            return Cursor(rows=[{'id': item} for item in self.expired])
        if 'expires_at > now()' in sql:
            return Cursor(rows=[{'id': UUID_B, 'host': 'app.example.com',
                                 'path_regex': '^/api/items', 'rule_id': '942100',
                                 'reason': 'pagination query is a false positive',
                                 'expires_at': NOW + timedelta(days=7)}])
        return Cursor()


def test_expired_exceptions_are_removed_from_nginx_then_closed():
    db, calls = ExpiryDB([UUID_A]), []

    def helper(*args, payload=None):
        # the row is only closed once nginx no longer has it
        assert not any('active=false' in sql for sql, _ in db.calls)
        calls.append((args, json.loads(payload)))
        return {'status': 'changed'}

    client = make_client(db=db, helper=helper)
    assert client.app.state.expire_waf_exceptions() == 1
    assert calls[0][0] == ('apply-exceptions',)
    assert [row['id'] for row in calls[0][1]['exceptions']] == [UUID_B]
    closed = [params for sql, params in db.calls if 'active=false' in sql]
    assert closed == [([UUID_A],)]
    audit = [params for sql, params in db.calls if 'INSERT INTO waf_soak_audit' in sql]
    assert audit[0][1:3] == ('apply', UUID_A) and 'expire' in audit[0][3]


def test_expiry_does_nothing_without_expired_rows_and_retries_after_a_failure():
    def failing(*args, payload=None):
        raise RuntimeError('nginx -t failed')

    idle = ExpiryDB([])
    assert make_client(db=idle, helper=failing).app.state.expire_waf_exceptions() == 0
    db = ExpiryDB([UUID_A])
    with pytest.raises(RuntimeError):
        make_client(db=db, helper=failing).app.state.expire_waf_exceptions()
    assert not any('active=false' in sql for sql, _ in db.calls)


def test_get_soak_returns_summary_candidates_and_top_rules():
    db = ViewDB()
    client = make_client(db=db, helper=lambda *args, **kwargs: summary_payload())
    response = client.get('/admin/waf/soak', headers={'Authorization': 'Bearer x'})
    assert response.status_code == 200, response.text
    payload = response.json()
    assert payload['soak']['summary']['requests'] == 100
    assert payload['soak']['summary']['block_ratio'] == 0.6
    assert payload['soak']['candidates'][0]['kind'] == 'benign_get_block'
    assert payload['soak']['top_rules'][0]['rule_id'] == '942100'
    assert payload['alert']['action'] == 'opened'
    assert any('waf_rule_hits' in sql for sql, _ in db.calls)


# ------------------------------------------------------------------- wiring

def test_app_registers_the_soak_router():
    text = (Path(__file__).resolve().parents[1] / 'app.py').read_text()
    assert 'from waf_soak import install_waf_soak' in text
    assert 'install_waf_soak(app, connect, authenticate, superadmin)' in text


def test_quiet_spike_alerts_are_closed_and_recent_ones_stay(pg_dsn):
    from database import connect
    with connect(pg_dsn) as db:
        for mark, hours in (('a', 25), ('b', 1)):
            db.execute("INSERT INTO alerts(fingerprint,rule,severity,status,scope,summary,detail,"
                       "first_seen,last_seen,opened_at) VALUES(%s,%s,'warning','open','global','s','{}',"
                       "now()-interval '30 hours',now()-make_interval(hours => %s),now()-interval '30 hours')",
                       (mark * 16, waf_soak.FP_RULE, hours))
        assert waf_soak.resolve_quiet_spikes(db) == 1
        rows = db.execute('SELECT fingerprint,status FROM alerts ORDER BY fingerprint').fetchall()
    assert [row['status'] for row in rows] == ['resolved', 'open']
