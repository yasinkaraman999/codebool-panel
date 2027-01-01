"""Per-site databases: admission, quota, gates, secrets and restart recovery.

The injected helper stands in for db_helper.py and reproduces its registry side
effects (reserve, then transition), so the API contract is exercised without
MariaDB or root access.
"""
import json
import logging
import re
import threading
import time
import pytest
from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4
from fastapi.testclient import TestClient
from app import create_app
from database import connect
from db_api import HELPER_ERRORS, MAX_DATABASES_PER_SITE, NAME_PATTERN
from test_identity import auth

PASSWORD_RE = re.compile(r'^[A-Za-z0-9]{32,}$')


class Registry:
    """Same callable contract as db_api.invoke_db_helper, with helper effects."""

    def __init__(self, dsn):
        self.dsn = dsn
        self.calls = []
        self.outcomes = []

    def __call__(self, action, site_id, name=None, username=None, password=None):
        self.calls.append({'action': action, 'site_id': site_id, 'name': name,
                           'username': username, 'password': password})
        outcome = self.outcomes.pop(0) if self.outcomes else None
        error = outcome if isinstance(outcome, Exception) else None
        kind = None if error else outcome
        if action in ('verify', 'stats', 'check', 'export', 'import', 'web-grant', 'web-revoke', 'remote-sync'):
            # Read-only probe: same contract, no registry mutation.
            if error:
                raise error
            return kind
        # The real helper commits its reserve before touching MariaDB, so a
        # crash leaves a committed provisioning row behind.
        with connect(self.dsn) as db:
            if action == 'create':
                if not db.execute('SELECT 1 FROM site_databases WHERE name=%s AND status<>\'deleted\'', (name,)).fetchone():
                    db.execute("INSERT INTO site_databases(id,site_id,name,username,status) VALUES(%s,%s,%s,%s,'provisioning')",
                               (uuid4(), site_id, name, username))
                if not error:
                    db.execute("UPDATE site_databases SET status=%s,last_error=%s WHERE site_id=%s AND name=%s AND status<>'deleted'",
                               ('failed' if kind else 'ready', HELPER_ERRORS.get(kind) if kind else None, site_id, name))
            elif action == 'rotate':
                # Mirrors the helper's rotate: only last_error changes.
                if not error:
                    db.execute("UPDATE site_databases SET last_error=%s WHERE site_id=%s AND name=%s AND status='ready'",
                               (HELPER_ERRORS.get(kind) if kind else None, site_id, name))
            else:
                # Mirrors the helper's own transition; not_found leaves the row.
                if not error and kind != 'not_found':
                    db.execute("UPDATE site_databases SET status=%s,last_error=%s,"
                               "deleted_at=CASE WHEN %s THEN now() ELSE deleted_at END WHERE site_id=%s AND name=%s AND status<>'deleted'",
                               ('failed' if kind else 'deleted', HELPER_ERRORS.get(kind) if kind else None,
                                not kind, site_id, name))
        if error:
            raise error
        return kind


def setup(auth):
    client, admin, login, user, password, dsn = auth
    reseller = user('db-reseller', 'reseller')
    assert client.put('/resellers/' + reseller['id'] + '/quota', headers=admin,
                      json={'max_customers': 4, 'max_sites': 8, 'ram_mb': 4000, 'cpu_millis': 4000}).status_code == 200
    customer = user('db-customer', 'customer', reseller['id'])
    other = user('db-other', 'reseller')
    assert client.put('/resellers/' + other['id'] + '/quota', headers=admin,
                      json={'max_customers': 1, 'max_sites': 1, 'ram_mb': 128, 'cpu_millis': 250}).status_code == 200
    stranger = user('db-stranger', 'customer', other['id'])
    helper = Registry(dsn)
    app = create_app(dsn=dsn, runner=lambda *a: {}, provisioner=lambda sid: {'status': 'ready'},
                     networker=lambda sid: {'status': 'failed', 'stage': 'helper'}, database_helper=helper)
    return TestClient(app), admin, login, customer, reseller, stranger, dsn, helper


def make_site(client, admin, customer, domain, kind='php'):
    response = client.post('/sites', headers=admin, json={'domain': domain, 'kind': kind, 'profile': 'micro',
                                                          'owner_id': customer['id'], 'request_id': str(uuid4())})
    assert response.status_code == 202, response.text
    sid, job = response.json()['site_id'], response.json()['id']
    settle(client, admin, job)
    return sid


def insert_site(dsn, customer, kind, domain):
    sid = str(uuid4())
    with connect(dsn) as db:
        db.execute("INSERT INTO sites(id,domain,runtime,owner_id,ram_mb,cpu_millis,kind,profile,state) "
                   "VALUES(%s,%s,'docker',%s,128,250,%s,'micro','ready')", (sid, domain, customer['id'], kind))
    return sid


def settle(client, headers, job_id):
    for _ in range(300):
        row = client.get('/jobs/' + job_id, headers=headers).json()
        if row['status'] not in {'pending', 'queued', 'running', 'provisioning'}:
            return row
        time.sleep(.02)
    raise AssertionError('job did not settle')


def rows(client, headers, sid):
    response = client.get('/sites/' + sid + '/databases', headers=headers)
    assert response.status_code == 200, response.text
    return response.json()['databases']


def create_database(client, headers, sid, body=None, expect=202):
    response = client.post('/sites/' + sid + '/databases', headers=headers, json=body or {})
    assert response.status_code == expect, response.text
    return response.json()


def test_create_password_once_quota_and_listing(auth):
    client, admin, login, customer, reseller, stranger, dsn, helper = setup(auth)
    with client:
        sid = make_site(client, admin, customer, 'dbquota.org')
        first = create_database(client, admin, sid)
        password = first['password']
        assert PASSWORD_RE.match(password) and '\n' not in password
        assert re.fullmatch(NAME_PATTERN, first['name']) and first['name'].startswith('db-')
        assert re.fullmatch(NAME_PATTERN, first['username']) and first['username'].startswith('cp-')
        # The secret appears exactly once in the response body.
        assert json.dumps(first).count(password) == 1
        settled = settle(client, admin, first['id'])
        assert settled['status'] == 'ready' and password not in json.dumps(settled)
        assert settled['result']['database_id']
        listing = rows(client, admin, sid)
        assert len(listing) == 1 and listing[0]['status'] == 'ready'
        assert listing[0]['name'] == first['name'] and password not in json.dumps(listing)
        assert 'password' not in listing[0] and listing[0]['created_by']
        for explicit in ('shop-one', 'shop-two'):
            body = create_database(client, admin, sid, {'name': explicit})
            assert body['name'] == explicit and PASSWORD_RE.match(body['password'])
            assert settle(client, admin, body['id'])['status'] == 'ready'
        listing = rows(client, admin, sid)
        assert len(listing) == MAX_DATABASES_PER_SITE == 3
        assert len({row['username'] for row in listing}) == 3
        over = client.post('/sites/' + sid + '/databases', headers=admin, json={'name': 'shop-four'})
        assert over.status_code == 409 and str(MAX_DATABASES_PER_SITE) in over.json()['detail']
        assert len(rows(client, admin, sid)) == 3


def set_plan_databases(dsn, site_id, maximum):
    with connect(dsn) as db:
        sub = db.execute('SELECT subscription_id FROM sites WHERE id=%s', (site_id,)).fetchone()['subscription_id']
        db.execute("UPDATE subscriptions SET limits=jsonb_set(limits,'{max_databases}',%s::jsonb) WHERE id=%s",
                   (str(maximum), sub))
    return str(sub)


def test_plan_max_databases_is_enforced_by_the_panel(auth):
    client, admin, login, customer, reseller, stranger, dsn, helper = setup(auth)
    with client:
        sid = make_site(client, admin, customer, 'planquota.org')
        set_plan_databases(dsn, sid, 5)
        # The plan value replaces the fixed 3: five fit, the sixth does not.
        for _ in range(5):
            body = create_database(client, admin, sid)
            assert settle(client, admin, body['id'])['status'] == 'ready'
        listing = client.get('/sites/' + sid + '/databases', headers=admin).json()
        assert listing['limit'] == 5 and listing['used'] == 5
        over = client.post('/sites/' + sid + '/databases', headers=admin, json={})
        assert over.status_code == 409 and 'planınız en fazla 5' in over.json()['detail']
        assert len(rows(client, admin, sid)) == 5


def test_plan_without_database_allowance_rejects_creation(auth):
    client, admin, login, customer, reseller, stranger, dsn, helper = setup(auth)
    with client:
        sid = make_site(client, admin, customer, 'nodbplan.org')
        set_plan_databases(dsn, sid, 0)
        refused = client.post('/sites/' + sid + '/databases', headers=admin, json={})
        assert refused.status_code == 409 and 'hakkı yok' in refused.json()['detail']
        assert rows(client, admin, sid) == []


def test_plan_database_limit_is_per_subscription_not_per_site(auth):
    client, admin, login, customer, reseller, stranger, dsn, helper = setup(auth)
    with client:
        first = make_site(client, admin, customer, 'shared-one.org')
        second = make_site(client, admin, customer, 'shared-two.org')
        sub = set_plan_databases(dsn, first, 2)
        with connect(dsn) as db:
            db.execute('UPDATE sites SET subscription_id=%s WHERE id=%s', (sub, second))
        for _ in range(2):
            body = create_database(client, admin, first)
            assert settle(client, admin, body['id'])['status'] == 'ready'
        refused = client.post('/sites/' + second + '/databases', headers=admin, json={})
        assert refused.status_code == 409 and 'planınız en fazla 2' in refused.json()['detail']
        assert client.get('/sites/' + second + '/databases', headers=admin).json()['used'] == 2


def test_site_without_subscription_keeps_the_per_site_cap(auth):
    client, admin, login, customer, reseller, stranger, dsn, helper = setup(auth)
    with client:
        sid = make_site(client, admin, customer, 'nosub.org')
        with connect(dsn) as db:
            db.execute('UPDATE sites SET subscription_id=NULL WHERE id=%s', (sid,))
        for _ in range(MAX_DATABASES_PER_SITE):
            body = create_database(client, admin, sid)
            assert settle(client, admin, body['id'])['status'] == 'ready'
        over = client.post('/sites/' + sid + '/databases', headers=admin, json={})
        assert over.status_code == 409 and str(MAX_DATABASES_PER_SITE) in over.json()['detail']


def test_kind_gate_and_scope(auth):
    client, admin, login, customer, reseller, stranger, dsn, helper = setup(auth)
    with client:
        sid = make_site(client, admin, customer, 'dbkind.org')
        # M1: every runtime owns a database. Container kinds allocate a bridge
        # address and authenticate from that exact IP; PHP keeps the socket.
        for kind in ('node', 'python', 'dotnet'):
            other = insert_site(dsn, customer, kind, kind + 'kind.org')
            listing = client.get('/sites/' + other + '/databases', headers=admin)
            assert listing.status_code == 200, listing.text
            assert listing.json()['databases'] == []
            created = client.post('/sites/' + other + '/databases', headers=admin, json={})
            assert created.status_code == 202, created.text
            assert PASSWORD_RE.match(created.json()['password'])
            assert settle(client, admin, created.json()['id'])['status'] == 'ready'
        own, res = login('db-customer'), login('db-reseller')
        outsider = login('db-stranger')
        assert client.get('/sites/' + sid + '/databases', headers=outsider).status_code == 404
        assert client.post('/sites/' + sid + '/databases', headers=outsider, json={}).status_code == 404
        assert client.get('/sites/' + sid + '/databases', headers=own).status_code == 200
        assert client.get('/sites/' + sid + '/databases', headers=res).status_code == 200
        created = create_database(client, own, sid)
        assert settle(client, own, created['id'])['status'] == 'ready'
        database = rows(client, own, sid)[0]
        path = '/sites/' + sid + '/databases/' + database['id']
        assert client.request('DELETE', path, headers=outsider, json={'confirm': database['name']}).status_code == 404
        assert client.request('DELETE', path, headers=own, json={'confirm': database['name']}).status_code == 202


def test_name_collision_and_request_replay(auth):
    client, admin, login, customer, reseller, stranger, dsn, helper = setup(auth)
    with client:
        sid = make_site(client, admin, customer, 'dbname.org')
        other = make_site(client, admin, customer, 'dbname2.org', kind='php')
        request_id = str(uuid4())
        first = create_database(client, admin, sid, {'name': 'shop-db', 'request_id': request_id})
        assert settle(client, admin, first['id'])['status'] == 'ready'
        replay = create_database(client, admin, sid, {'name': 'shop-db', 'request_id': request_id})
        assert replay['replayed'] is True and replay['id'] == first['id']
        assert replay['password'] is None and replay['name'] == 'shop-db'
        assert len(rows(client, admin, sid)) == 1
        assert client.post('/sites/' + sid + '/databases', headers=admin, json={'name': 'shop-db'}).status_code == 409
        # A live name stays globally reserved across sites (migration 008 only
        # releases names whose row status is 'deleted').
        assert client.post('/sites/' + other + '/databases', headers=admin, json={'name': 'shop-db'}).status_code == 409
        conflict = client.post('/sites/' + sid + '/databases', headers=admin,
                               json={'name': 'other-db', 'request_id': request_id})
        assert conflict.status_code == 409
        generated = create_database(client, admin, sid)
        assert generated['name'] != 'shop-db' and generated['name'].startswith('db-')


def test_name_reuse_after_delete(auth):
    """Migration 008: a deleted name/account can be claimed again."""
    client, admin, login, customer, reseller, stranger, dsn, helper = setup(auth)
    with client:
        sid = make_site(client, admin, customer, 'dbreuse.org')
        first = create_database(client, admin, sid, {'name': 'reuse-db'})
        assert settle(client, admin, first['id'])['status'] == 'ready'
        database = next(row for row in rows(client, admin, sid) if row['name'] == 'reuse-db')
        deleted = client.request('DELETE', '/sites/' + sid + '/databases/' + database['id'],
                                 headers=admin, json={'confirm': 'reuse-db'})
        assert deleted.status_code == 202
        assert settle(client, admin, deleted.json()['id'])['result']['status'] == 'deleted'
        second = create_database(client, admin, sid, {'name': 'reuse-db'})
        assert second['name'] == 'reuse-db' and PASSWORD_RE.match(second['password'])
        assert settle(client, admin, second['id'])['status'] == 'ready'
        with connect(dsn) as db:
            stored = db.execute("SELECT id,status FROM site_databases WHERE name='reuse-db'"
                                " ORDER BY created_at,id").fetchall()
        assert [row['status'] for row in stored] == ['deleted', 'ready']
        assert stored[0]['id'] != stored[1]['id']


def test_concurrent_same_name_create_one_wins(auth):
    """Serialized admission: exactly one 202, the loser is 409, never 500."""
    client, admin, login, customer, reseller, stranger, dsn, helper = setup(auth)
    with client:
        sid = make_site(client, admin, customer, 'dbrace.org')
        barrier = threading.Barrier(2)

        def attempt():
            barrier.wait()
            return client.post('/sites/' + sid + '/databases', headers=admin, json={'name': 'race-db'})

        with ThreadPoolExecutor(max_workers=2) as pool:
            responses = [future.result() for future in
                         (pool.submit(attempt), pool.submit(attempt))]
        assert sorted(response.status_code for response in responses) == [202, 409], \
            [response.text for response in responses]
        winner = next(response for response in responses if response.status_code == 202)
        assert settle(client, admin, winner.json()['id'])['status'] == 'ready'
        with connect(dsn) as db:
            live = db.execute("SELECT count(*) AS n FROM site_databases"
                              " WHERE site_id=%s AND name='race-db' AND status<>'deleted'",
                              (sid,)).fetchone()['n']
        assert live == 1


def test_rotate_password_once_and_no_persist(auth, caplog):
    caplog.set_level(logging.DEBUG)
    client, admin, login, customer, reseller, stranger, dsn, helper = setup(auth)
    with client:
        sid = make_site(client, admin, customer, 'dbrotate.org')
        created = create_database(client, admin, sid, {'name': 'rot-db'})
        assert settle(client, admin, created['id'])['status'] == 'ready'
        row = next(row for row in rows(client, admin, sid) if row['name'] == 'rot-db')
        path = '/sites/' + sid + '/databases/' + row['id'] + '/rotate'
        with connect(dsn) as db:
            db.execute("UPDATE site_databases SET last_error='stale failure' WHERE id=%s", (row['id'],))
        request_id = str(uuid4())
        response = client.post(path, headers=admin, json={'request_id': request_id})
        assert response.status_code == 202, response.text
        body = response.json()
        password = body['password']
        assert PASSWORD_RE.match(password)
        assert json.dumps(body).count(password) == 1
        settled = settle(client, admin, body['id'])
        assert settled['status'] == 'succeeded' and settled['result']['status'] == 'ready'
        assert password not in json.dumps(settled)
        rotated = next(row for row in rows(client, admin, sid) if row['name'] == 'rot-db')
        assert rotated['status'] == 'ready' and rotated['last_error'] is None
        with connect(dsn) as db:
            job = db.execute('SELECT * FROM jobs WHERE id=%s', (body['id'],)).fetchone()
            stored = db.execute('SELECT * FROM site_databases WHERE id=%s', (row['id'],)).fetchone()
            columns = {entry['column_name'] for entry in db.execute(
                "SELECT column_name FROM information_schema.columns WHERE table_schema=current_schema()"
                " AND table_name='site_databases'")}
        assert password not in json.dumps(job, default=str)
        assert password not in json.dumps(stored, default=str)
        assert password not in caplog.text
        assert 'password' not in columns
        calls = [call for call in helper.calls if call['action'] == 'rotate']
        assert [call['password'] for call in calls] == [password]
        assert password not in json.dumps({k: v for k, v in calls[0].items() if k != 'password'})
        # A replayed request id returns no password and starts no second job.
        replay = client.post(path, headers=admin, json={'request_id': request_id})
        assert replay.status_code == 202
        assert replay.json()['replayed'] is True and replay.json()['password'] is None
        # Ownership gate is unchanged.
        assert client.post(path, headers=login('db-stranger'), json={}).status_code == 404
        # A failed rotation records reviewed text and keeps the row ready.
        helper.outcomes = ['conflict']
        failed = client.post(path, headers=admin, json={})
        assert failed.status_code == 202
        failed_job = settle(client, admin, failed.json()['id'])
        assert failed_job['status'] == 'failed'
        after = next(row for row in rows(client, admin, sid) if row['name'] == 'rot-db')
        assert after['status'] == 'ready' and after['last_error'] == HELPER_ERRORS['conflict']
        assert failed.json()['password'] not in json.dumps(failed_job)


def test_helper_failure_mapping_and_delete_states(auth):
    client, admin, login, customer, reseller, stranger, dsn, helper = setup(auth)
    with client:
        sid = make_site(client, admin, customer, 'dbfail.org')
        good = create_database(client, admin, sid, {'name': 'keep-db'})
        assert settle(client, admin, good['id'])['status'] == 'ready'
        helper.outcomes = ['conflict', RuntimeError('crashed after reserve')]
        rejected = create_database(client, admin, sid, {'name': 'clash-db'})
        job = settle(client, admin, rejected['id'])
        assert job['status'] == 'failed' and job['result']['error'] == HELPER_ERRORS['conflict']
        clash = next(row for row in rows(client, admin, sid) if row['name'] == 'clash-db')
        assert clash['status'] == 'failed' and clash['last_error'] == HELPER_ERRORS['conflict']
        crashed = create_database(client, admin, sid, {'name': 'crash-db'})
        job = settle(client, admin, crashed['id'])
        assert job['status'] == 'failed' and job['result']['error'] == HELPER_ERRORS['internal']
        crash = next(row for row in rows(client, admin, sid) if row['name'] == 'crash-db')
        assert crash['status'] == 'failed' and crash['last_error'] == HELPER_ERRORS['internal']
        # Exploding helper: the API fails the job closed with reviewed text.
        helper.outcomes = [RuntimeError('master credential leak in trace')]
        exploded = create_database(client, admin, sid, {'name': 'boom-db'})
        job = settle(client, admin, exploded['id'])
        assert job['status'] == 'failed'
        assert job['result']['error'] == HELPER_ERRORS['internal']
        assert 'trace' not in json.dumps(job)
        target = next(row for row in rows(client, admin, sid) if row['name'] == 'keep-db')
        path = '/sites/' + sid + '/databases/' + target['id']
        helper.outcomes = ['not_found']
        gone = client.request('DELETE', path, headers=admin, json={'confirm': 'keep-db'})
        assert gone.status_code == 202 and settle(client, admin, gone.json()['id'])['status'] == 'failed'
        failed = next(row for row in rows(client, admin, sid) if row['name'] == 'keep-db')
        assert failed['status'] == 'failed' and failed['last_error'] == HELPER_ERRORS['not_found']
        retried = client.request('DELETE', path, headers=admin, json={'confirm': 'keep-db'})
        assert retried.status_code == 202
        settled = settle(client, admin, retried.json()['id'])
        # A successful delete is terminal in both the job result and the row;
        # only create reports "ready". jobs.status has no 'deleted' value, so
        # the job closes as 'succeeded' while the payload stays exact.
        assert settled['status'] == 'succeeded' and settled['result']['status'] == 'deleted'
        assert settled['result']['name'] == 'keep-db' and settled['result']['site_id'] == sid
        deleted = next(row for row in rows(client, admin, sid) if row['name'] == 'keep-db')
        assert deleted['status'] == 'deleted' and deleted['deleted_at'] is not None
        assert client.request('DELETE', path, headers=admin, json={'confirm': 'keep-db'}).status_code == 404


def test_verify_api_maps_helper_outcomes(auth):
    """verify: absent 404, mismatch 409, bad input 422, unexpected 502."""
    client, admin, login, customer, reseller, stranger, dsn, helper = setup(auth)
    with client:
        sid = make_site(client, admin, customer, 'dbverify.org')
        created = create_database(client, admin, sid, {'name': 'check-db'})
        assert settle(client, admin, created['id'])['status'] == 'ready'
        path = '/sites/' + sid + '/databases/check-db/verify'
        for outcome, status in (('not_found', 404), ('conflict', 409),
                                ('invalid', 422), ('internal', 502)):
            helper.outcomes = [outcome]
            response = client.get(path, headers=admin)
            assert response.status_code == status, (outcome, response.text)
            assert response.json()['detail'] == HELPER_ERRORS[outcome]
        # Nothing the helper prints reaches the client; unknown kinds fail closed.
        for outcome in (None, 'unexpected'):
            helper.outcomes = [outcome]
            response = client.get(path, headers=admin)
            if outcome is None:
                assert response.status_code == 200
                assert response.json() == {'status': 'ok', 'site_id': sid, 'name': 'check-db'}
            else:
                assert response.status_code == 502
                assert response.json()['detail'] == HELPER_ERRORS['internal']
        # A name that violates the reviewed pattern never reaches the helper.
        helper.outcomes = []
        before = len(helper.calls)
        assert client.get('/sites/' + sid + '/databases/Bad/verify', headers=admin).status_code == 422
        assert len(helper.calls) == before


def test_delete_confirmation_mismatch(auth):
    client, admin, login, customer, reseller, stranger, dsn, helper = setup(auth)
    with client:
        sid = make_site(client, admin, customer, 'dbconfirm.org')
        created = create_database(client, admin, sid, {'name': 'shop-db'})
        assert settle(client, admin, created['id'])['status'] == 'ready'
        database = rows(client, admin, sid)[0]
        path = '/sites/' + sid + '/databases/' + database['id']
        for wrong in ('', 'shop', 'Shop-db', ' shop-db', 'shop-db '):
            response = client.request('DELETE', path, headers=admin, json={'confirm': wrong})
            assert response.status_code == 422, (wrong, response.text)
        assert rows(client, admin, sid)[0]['status'] == 'ready'
        assert client.request('DELETE', path, headers=admin, json={'confirm': 'shop-db'}).status_code == 202


def test_password_never_logged(auth, caplog):
    caplog.set_level(logging.DEBUG)
    client, admin, login, customer, reseller, stranger, dsn, helper = setup(auth)
    with client:
        sid = make_site(client, admin, customer, 'dblog.org')
        response = client.post('/sites/' + sid + '/databases', headers=admin, json={'name': 'secret-db'})
        assert response.status_code == 202
        password = response.json()['password']
        assert PASSWORD_RE.match(password)
        assert json.dumps(response.json()).count(password) == 1
        settle(client, admin, response.json()['id'])
        assert password not in caplog.text
        assert all(password not in str(record.__dict__) for record in caplog.records)
        with connect(dsn) as db:
            job = db.execute('SELECT * FROM jobs WHERE id=%s', (response.json()['id'],)).fetchone()
            database = db.execute('SELECT * FROM site_databases WHERE site_id=%s', (sid,)).fetchone()
        assert password not in json.dumps(job, default=str)
        assert password not in json.dumps(database, default=str)
        assert password not in json.dumps(rows(client, admin, sid), default=str)
        createlogs = [call for call in helper.calls if call['action'] == 'create']
        assert [call['password'] for call in createlogs] == [password]


def test_one_active_job_and_restart_recovery(auth):
    client, admin, login, customer, reseller, stranger, dsn, helper = setup(auth)
    with client:
        sid = make_site(client, admin, customer, 'dbjob.org')
        actor = client.get('/auth/me', headers=admin).json()['id']
        pending = str(uuid4())
        with connect(dsn) as db:
            db.execute("INSERT INTO jobs(id,operation,status,actor_id,site_id,request_id) "
                       "VALUES(%s,'create-database','pending',%s,%s,%s)", (pending, actor, sid, str(uuid4())))
        blocked = client.post('/sites/' + sid + '/databases', headers=admin, json={})
        assert blocked.status_code == 409 and "current job" in blocked.json()['detail']
        with connect(dsn) as db:
            db.execute('DELETE FROM jobs WHERE id=%s', (pending,))
            database_id = uuid4()
            db.execute("INSERT INTO site_databases(id,site_id,name,username,status) VALUES(%s,%s,'stuck-db','cp-stuck-1','provisioning')",
                       (database_id, sid))
            db.execute("INSERT INTO jobs(id,operation,status,actor_id,site_id,request_id) "
                       "VALUES(%s,'create-database','running',%s,%s,%s)", (pending, actor, sid, str(uuid4())))
    # A fresh process must fail interrupted work and scrub no secret.
    with TestClient(create_app(dsn=dsn, runner=lambda *a: {}, provisioner=lambda sid: {'status': 'ready'},
                               networker=lambda sid: {'status': 'failed', 'stage': 'helper'},
                               database_helper=helper)) as restarted:
        row = restarted.get('/sites/' + sid + '/databases', headers=admin).json()['databases'][0]
        assert row['status'] == 'failed' and 'Service restarted' in row['last_error']
        job = restarted.get('/jobs/' + pending, headers=admin).json()
        assert job['status'] == 'failed' and 'Service restarted' in job['result']['error']


# --- Adapter and policy unit tests (no database required) -------------------

def test_generated_password_shape_and_uniqueness():
    from db_api import PASSWORD_LENGTH, generate_password
    values = {generate_password() for _ in range(20)}
    assert len(values) == 20
    assert all(PASSWORD_RE.match(value) and len(value) >= 32 for value in values)
    assert all(len(value) == PASSWORD_LENGTH for value in values)


def test_database_name_policy():
    from pydantic import ValidationError
    from db_api import DatabaseCreate
    assert DatabaseCreate(name='shop-db').name == 'shop-db'
    assert DatabaseCreate().name is None
    for bad in ('sh', 'shop db', 'Shop-db', '1shop', 'shop_db', 'a' * 32, 'shop-db\nx'):
        with pytest.raises(ValidationError):
            DatabaseCreate(name=bad)


def test_canonical_uuid_rejects_anything_else():
    from fastapi import HTTPException
    from db_api import canonical
    sid = str(uuid4())
    assert canonical(sid) == sid
    for bad in ('demo', 'node-demo', str(uuid4()) + 'x', ''):
        with pytest.raises(HTTPException) as error:
            canonical(bad)
        assert error.value.status_code == 404


@pytest.mark.parametrize('kind,status', [
    ('not_found', 404), ('conflict', 409), ('invalid', 422),
    ('internal', 502), ('unexpected', 502),
])
def test_helper_outcome_maps_to_reviewed_http_error(kind, status):
    from fastapi import HTTPException
    from db_api import helper_http_error
    error = helper_http_error(kind)
    assert isinstance(error, HTTPException)
    assert error.status_code == status
    assert error.detail == HELPER_ERRORS[kind if kind in HELPER_ERRORS else 'internal']


@pytest.mark.parametrize('code,stdout,stderr,expected', [
    (0, b'{"status":"ok"}', b'', None),
    (0, b'{"status":"deleted"}', b'', None),
    (4, b'{"status":"error"}', b'{"status":"error","code":"conflict"}', 'conflict'),
    (3, b'', b'{"status":"error","code":"not_found"}', 'not_found'),
    (2, b'', b'{"status":"error","code":"invalid_input"}', 'invalid'),
    (1, b'', b'{"status":"error","code":"internal"}', 'internal'),
    (1, b'', b'', 'internal'),
    (0, b'{"status":"inconsistent"}', b'', 'internal'),
    (0, b'not json', b'', 'internal'),
])
def test_helper_failure_mapping_and_stdin(monkeypatch, code, stdout, stderr, expected):
    import types
    import db_api
    secret = 'Aa1' + 'x' * 37
    seen = {}

    def fake(args, **kwargs):
        seen['args'] = args
        seen['input'] = kwargs.get('input')
        return types.SimpleNamespace(returncode=code, stdout=stdout, stderr=stderr)

    monkeypatch.setattr(db_api.subprocess, 'run', fake)
    sid = str(uuid4())
    outcome = db_api.invoke_db_helper('create', sid, 'shop-db', 'cp-abcdef-1', secret)
    if expected is None:
        # Success now yields the helper's parsed report (needed by reconcile).
        assert isinstance(outcome, dict) and outcome.get('status') in db_api.SUCCESS_STATUSES
    else:
        assert outcome == expected
    assert sid in seen['args'] and 'shop-db' in seen['args'] and 'cp-abcdef-1' in seen['args']
    assert secret not in ' '.join(seen['args'])
    assert json.loads(seen['input']) == {'password': secret}


def test_helper_failure_normalises_every_return_shape():
    from db_api import helper_failure
    assert helper_failure(None) is None
    assert helper_failure({'status': 'ok'}) is None
    assert helper_failure({'status': 'rotated'}) is None
    assert helper_failure({'status': 'error', 'code': 'conflict'}) == 'conflict'
    assert helper_failure({'status': 'inconsistent', 'consistent': False}) == 'conflict'
    assert helper_failure({'status': 'error'}) == 'internal'
    assert helper_failure('not_found') == 'not_found'
    assert helper_failure('unexpected') == 'internal'


def test_stats_check_and_one_shot_export(auth, tmp_path, monkeypatch):
    import db_api
    client, admin, login, customer, reseller, stranger, dsn, helper = setup(auth)
    with client:
        sid = make_site(client, admin, customer, 'dbtools.org')
        created = create_database(client, admin, sid)
        settle(client, admin, created['id'])
        dbid = rows(client, admin, sid)[0]['id']
        base = '/sites/' + sid + '/databases/' + dbid
        helper.outcomes.append({'status': 'ok', 'tables': 85, 'size_bytes': 4634000})
        stats = client.get(base + '/stats', headers=login('db-customer'))
        assert stats.status_code == 200 and stats.json() == {'tables': 85, 'size_bytes': 4634000}
        assert helper.calls[-1]['action'] == 'stats' and helper.calls[-1]['name'] == created['name']
        assert client.get(base + '/stats', headers=login('db-stranger')).status_code == 404
        helper.outcomes.append({'status': 'ok', 'tables': 2, 'ok': 1,
                                'issues': [{'table': 'wp_posts', 'detail': 'error : Corrupt'}]})
        checked = client.post(base + '/check', headers=admin)
        assert checked.status_code == 200 and checked.json()['issues'][0]['table'] == 'wp_posts'
        # export: helper hands back a one-shot file which is streamed then removed
        monkeypatch.setattr(db_api, 'EXPORT_DIR', str(tmp_path))
        token = 'ab' * 16 + '.sql.gz'
        (tmp_path / token).write_bytes(b'\x1f\x8bfake')
        helper.outcomes.append({'status': 'ok', 'file': token, 'bytes': 7})
        response = client.get(base + '/export', headers=login('db-customer'))
        assert response.status_code == 200 and response.content == b'\x1f\x8bfake'
        assert created['name'] in response.headers['content-disposition']
        assert not (tmp_path / token).exists()
        # a helper answer that is not a bare token never becomes a path
        helper.outcomes.append({'status': 'ok', 'file': '../../etc/passwd'})
        assert client.get(base + '/export', headers=admin).status_code == 502
        assert client.get(base + '/export', headers=login('db-stranger')).status_code == 404
        with connect(dsn) as db:
            events = [r['type'] for r in db.execute(
                "SELECT type FROM auth_events WHERE type IN ('database_export','database_check')").fetchall()]
        assert events.count('database_export') >= 2 and 'database_check' in events


def test_import_streams_upload_and_reports(auth, tmp_path, monkeypatch):
    import db_api
    client, admin, login, customer, reseller, stranger, dsn, helper = setup(auth)
    monkeypatch.setattr(db_api, 'IMPORT_DIR', str(tmp_path))
    with client:
        sid = make_site(client, admin, customer, 'dbimport.org')
        created = create_database(client, admin, sid)
        settle(client, admin, created['id'])
        dbid = rows(client, admin, sid)[0]['id']
        url = '/sites/' + sid + '/databases/' + dbid + '/import'
        seen = []
        helper.outcomes.append({'status': 'ok', 'tables': 3, 'size_bytes': 49152})
        r = client.post(url, headers=login('db-customer'),
                        files={'file': ('dump.sql', b'CREATE TABLE a(id int);\n', 'application/sql')})
        assert r.status_code == 200 and r.json()['tables'] == 3, r.text
        call = helper.calls[-1]
        assert call['action'] == 'import' and call['name'] == created['name']
        assert re.fullmatch(r'[0-9a-f]{32}\.sql', call['username'])
        assert list(tmp_path.iterdir()) == []          # upload removed afterwards
        assert client.post(url, headers=admin, files={'file': ('x.txt', b'a', 'text/plain')}).status_code == 422
        assert client.post(url, headers=login('db-stranger'),
                           files={'file': ('d.sql', b'x', 'application/sql')}).status_code == 404
        helper.outcomes.append({'status': 'error', 'code': 'conflict',
                                'detail': 'Import failed (MariaDB error 1064 at line 7)'})
        bad = client.post(url, headers=admin, files={'file': ('d.sql.gz', b'x', 'application/gzip')})
        assert bad.status_code == 409 and '1064' in bad.json()['detail'] and 'satır 7' in bad.json()['detail']


def test_web_session_one_time_token_redeem_and_sweep(auth, tmp_path, monkeypatch):
    import db_api
    client, admin, login, customer, reseller, stranger, dsn, helper = setup(auth)
    config = tmp_path / 'dbadmin.json'
    monkeypatch.setattr(db_api, 'WEB_CONFIG', str(config))
    loopback = TestClient(client.app, client=('127.0.0.1', 40000))
    with client:
        sid = make_site(client, admin, customer, 'dbweb.org')
        created = create_database(client, admin, sid)
        settle(client, admin, created['id'])
        dbid = rows(client, admin, sid)[0]['id']
        url = '/sites/' + sid + '/databases/' + dbid + '/web-session'
        # not configured on this server yet
        assert client.post(url, headers=admin).status_code == 503
        config.write_text(json.dumps({'host': 'cp1.example.org', 'path': '/dbadmin/'}))
        web_user = 'kw-' + '0123456789abcdef'
        helper.outcomes.append({'status': 'ok', 'username': web_user, 'name': created['name']})
        response = client.post(url, headers=login('db-customer'))
        assert response.status_code == 200, response.text
        body = response.json()
        assert body['url'].startswith('/dbadmin/katman-signon.php?katman_token=')
        assert body['username'] == web_user and body['expires_in'] == db_api.WEB_SESSION_SECONDS
        grant = helper.calls[-1]
        assert grant['action'] == 'web-grant' and grant['name'] == created['name']
        assert PASSWORD_RE.match(grant['password']) and grant['password'] not in response.text
        token = body['url'].split('katman_token=', 1)[1]
        # strangers and the public path cannot mint or redeem
        assert client.post(url, headers=login('db-stranger')).status_code == 404
        assert client.post('/internal/dbadmin/redeem', json={'token': token}).status_code == 404
        assert loopback.post('/internal/dbadmin/redeem', json={'token': token},
                             headers={'X-Real-IP': '1.2.3.4'}).status_code == 404
        redeemed = loopback.post('/internal/dbadmin/redeem', json={'token': token})
        assert redeemed.status_code == 200, redeemed.text
        assert redeemed.json()['password'] == grant['password']
        assert redeemed.json()['username'] == web_user and redeemed.json()['database'] == created['name']
        # one-time: the secret is gone from the table and a replay fails
        assert loopback.post('/internal/dbadmin/redeem', json={'token': token}).status_code == 404
        with connect(dsn) as db:
            assert db.execute('SELECT count(*) AS n FROM db_web_sessions WHERE secret IS NOT NULL').fetchone()['n'] == 0
        # a second session ends the first; expiry locks the account via the sweeper
        helper.outcomes.append({'status': 'ok', 'username': web_user})
        assert client.post(url, headers=admin).status_code == 200
        with connect(dsn) as db:
            assert db.execute('SELECT count(*) AS n FROM db_web_sessions WHERE revoked_at IS NULL').fetchone()['n'] == 1
            db.execute("UPDATE db_web_sessions SET redeem_by=now()-interval '1 second',"
                       " expires_at=now()-interval '1 second' WHERE revoked_at IS NULL")
        assert client.app.state.dbweb_sweep() == 1
        assert helper.calls[-1]['action'] == 'web-revoke' and helper.calls[-1]['name'] == created['name']
        with connect(dsn) as db:
            assert db.execute('SELECT count(*) AS n FROM db_web_sessions WHERE revoked_at IS NULL OR secret IS NOT NULL').fetchone()['n'] == 0
            events = [r['type'] for r in db.execute(
                "SELECT type FROM auth_events WHERE type='database_web_session'").fetchall()]
        assert len(events) == 2


def test_web_path_config_is_validated(tmp_path):
    import db_api
    path = tmp_path / 'dbadmin.json'
    assert db_api.web_path(str(path)) is None
    path.write_text('{"host": "cp1.example.org", "path": "/dbadmin/"}')
    assert db_api.web_path(str(path)) == '/dbadmin/'
    for bad in ('{"host": "evil.org/x", "path": "/dbadmin/"}', '{"host": "cp1.example.org", "path": "//evil.org/"}',
                '{"host": "cp1.example.org"}', '[1]', 'nope'):
        path.write_text(bad)
        assert db_api.web_path(str(path)) is None


def test_remote_access_list(auth, tmp_path, monkeypatch):
    import db_api
    client, admin, login, customer, reseller, stranger, dsn, helper = setup(auth)
    config = tmp_path / 'dbadmin.json'
    config.write_text(json.dumps({'host': 'cp1.example.org', 'path': '/dbadmin/'}))
    monkeypatch.setattr(db_api, 'WEB_CONFIG', str(config))
    visitor = TestClient(client.app, client=('8.8.4.4', 40000))
    with client:
        sid = make_site(client, admin, customer, 'dbremote.org')
        created = create_database(client, admin, sid)
        settle(client, admin, created['id'])
        url = '/sites/' + sid + '/databases/' + rows(client, admin, sid)[0]['id'] + '/remote'
        owner = login('db-customer')
        first = visitor.get(url, headers=owner).json()
        assert first == {**first, 'enabled': False, 'hosts': [], 'host': 'cp1.example.org', 'port': 3306,
                         'current_ip': '8.8.4.4', 'can_everywhere': False}
        assert client.get(url, headers=login('db-stranger')).status_code == 404
        put = lambda who, hosts, enabled=True: client.put(  # noqa: E731
            url, headers=who, json={'enabled': enabled, 'hosts': [{'network': n, 'note': 'ofis'} for n in hosts]})
        saved = put(owner, ['8.8.4.4', '9.9.9.77/24'])
        assert saved.status_code == 200, saved.text
        assert [h['network'] for h in saved.json()['hosts']] == ['8.8.4.4', '9.9.9.0/24']
        assert helper.calls[-1]['action'] == 'remote-sync' and helper.calls[-1]['name'] == created['name']
        for bad in ('0.0.0.0/0', '8.0.0.0/8', '10.1.2.3', '127.0.0.1', '2001:db8::1', 'ev'):
            assert put(owner, [bad]).status_code == 422, bad
        assert put(login('db-stranger'), ['8.8.8.8']).status_code == 404
        # the superadmin may open it for everyone; the owner keeps that entry when editing
        assert put(admin, ['0.0.0.0/0']).status_code == 200
        assert put(owner, ['0.0.0.0/0', '8.8.4.4']).status_code == 200
        # the server refused: the list is what it was
        helper.outcomes.append('internal')
        assert put(owner, []).status_code == 502
        kept = client.get(url, headers=owner).json()
        assert kept['enabled'] and {h['network'] for h in kept['hosts']} == {'0.0.0.0/0', '8.8.4.4'}
        assert put(owner, ['8.8.4.4'], enabled=False).json()['enabled'] is False
        with connect(dsn) as db:
            assert db.execute("SELECT count(*) AS n FROM auth_events WHERE type='database_remote_access'").fetchone()['n'] == 4
