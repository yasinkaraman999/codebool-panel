"""Read-only drift reconciler: categorisation, bounding, pagination, role gate.

The helper is injected, so the report is exercised without MariaDB or root.
Integration cases reuse the real PostgreSQL fixture; pure normalisation cases
run without a database.
"""
import pytest
from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4

from psycopg import sql
from fastapi import FastAPI
from fastapi.testclient import TestClient

from app import create_app
from database import connect
from db_api import install_databases, inventory_scan, listed_databases, verify_state
from test_identity import auth  # noqa: F401 - re-exported fixture


class Inventory:
    """Same callable contract as invoke_db_helper, with scripted read payloads."""

    def __init__(self, listed=None, checks=None):
        self.listed = listed or {}
        self.checks = checks or {}
        self.calls = []

    def __call__(self, action, site_id, name=None, username=None, password=None):
        self.calls.append((action, site_id, name))
        if action == 'inventory':
            return {'status': 'ok', 'site_id': site_id,
                    'databases': [{'name': entry} for entry in self.listed.get(site_id, [])],
                    'users': []}
        if action == 'verify':
            return self.checks.get((site_id, name), {'status': 'ok', 'consistent': True})
        return {'status': 'ok'}


def insert_site(dsn, domain, kind='php', state='ready'):
    site_id = str(uuid4())
    with connect(dsn) as db:
        db.execute("INSERT INTO sites(id,domain,runtime,ram_mb,cpu_millis,kind,profile,state)"
                   " VALUES(%s,%s,'docker',128,250,%s,'micro',%s)",
                   (site_id, domain, kind, state))
    return site_id


def insert_row(dsn, site_id, name, username, status='ready'):
    with connect(dsn) as db:
        db.execute("INSERT INTO site_databases(site_id,name,username,status)"
                   " VALUES(%s,%s,%s,%s)", (site_id, name, username, status))


def reconcile_client(dsn, inventory):
    return TestClient(create_app(dsn=dsn, runner=lambda *a: {}, provisioner=lambda sid: {'status': 'ready'},
                                 networker=lambda sid: {'status': 'failed', 'stage': 'helper'},
                                 database_helper=inventory))


def test_reconcile_categorises_every_drift_kind(auth):
    client, admin, login, user, password, dsn = auth
    site = insert_site(dsn, 'reconcile-one.test')
    insert_row(dsn, site, 'db-missing', 'cp-missing-1')
    insert_row(dsn, site, 'db-nouser', 'cp-nouser-1')
    insert_row(dsn, site, 'db-drift', 'cp-drift-1')
    insert_row(dsn, site, 'db-ok', 'cp-ok-1')
    inventory = Inventory(
        listed={site: ['db-missing', 'db-nouser', 'db-drift', 'db-ok', 'db-extra']},
        checks={
            (site, 'db-missing'): {'status': 'inconsistent', 'database': False, 'user': True, 'consistent': False},
            (site, 'db-nouser'): {'status': 'inconsistent', 'database': True, 'user': False, 'consistent': False},
            (site, 'db-drift'): {'status': 'inconsistent', 'database': True, 'user': True, 'consistent': False},
        })
    with connect(dsn) as db:
        fk = db.execute("SELECT conname FROM pg_constraint"
                        " WHERE conrelid='site_databases'::regclass AND contype='f'").fetchone()['conname']
        db.execute(sql.SQL('ALTER TABLE site_databases DROP CONSTRAINT {}').format(sql.Identifier(fk)))
        db.execute("INSERT INTO site_databases(site_id,name,username,status)"
                   " VALUES('ghost-site','db-orphan','cp-orphan-1','ready')")
    with reconcile_client(dsn, inventory) as reporter:
        response = reporter.get('/admin/reconcile', headers=admin)
    assert response.status_code == 200, response.text
    report = response.json()
    assert report['counts'] == {'missing_db': 1, 'missing_user': 1, 'extra_db': 1,
                                'orphan_row': 1, 'status_mismatch': 1}
    categories = {(item['category'], item['name']) for item in report['items']}
    assert categories == {('missing_db', 'db-missing'), ('missing_user', 'db-nouser'),
                          ('extra_db', 'db-extra'), ('orphan_row', 'db-orphan'),
                          ('status_mismatch', 'db-drift')}
    # No credentials (or account names) leak into the report.
    assert 'cp-missing-1' not in response.text and 'password' not in response.text
    assert report['errors'] == 0
    # extra_db is derived from the server inventory verb, not the registry.
    assert {call[0] for call in inventory.calls} == {'inventory', 'verify'}


def test_reconcile_extra_db_comes_from_inventory(auth):
    client, admin, login, user, password, dsn = auth
    site = insert_site(dsn, 'reconcile-inventory.test')
    inventory = Inventory(listed={site: ['db-11111111-9']})
    with reconcile_client(dsn, inventory) as reporter:
        report = reporter.get('/admin/reconcile', headers=admin).json()
    extras = [item for item in report['items'] if item['category'] == 'extra_db']
    assert [item['name'] for item in extras] == ['db-11111111-9']
    assert extras[0]['site_id'] == site
    reads = [call[0] for call in inventory.calls]
    assert 'inventory' in reads and 'list' not in reads


def test_reconcile_requires_superadmin(auth):
    client, admin, login, user, password, dsn = auth
    user('recon-reseller', 'reseller')
    with reconcile_client(dsn, Inventory()) as reporter:
        assert reporter.get('/admin/reconcile').status_code == 401
        assert reporter.get('/admin/reconcile', headers=login('recon-reseller')).status_code == 403
        assert reporter.get('/admin/reconcile', headers=admin).status_code == 200


def test_reconcile_is_bounded_and_paginated(auth):
    client, admin, login, user, password, dsn = auth
    for index in range(3):
        insert_site(dsn, 'reconcile-page-%d.test' % index)
    with reconcile_client(dsn, Inventory()) as reporter:
        total = reporter.get('/admin/reconcile', headers=admin).json()['sites']['total']
        first = reporter.get('/admin/reconcile', headers=admin,
                             params={'limit': 2, 'offset': 0}).json()
        assert first['sites']['checked'] == 2 and first['sites']['total'] == total
        assert first['sites']['truncated'] is True and first['sites']['next_offset'] == 2
        second = reporter.get('/admin/reconcile', headers=admin,
                              params={'limit': 2, 'offset': 2}).json()
        assert second['sites']['offset'] == 2 and second['sites']['checked'] <= 2
        over = reporter.get('/admin/reconcile', headers=admin, params={'limit': 101})
        assert over.status_code == 422


def test_reconcile_helper_errors_are_counted_not_raised(auth):
    client, admin, login, user, password, dsn = auth
    site = insert_site(dsn, 'reconcile-error.test')
    insert_row(dsn, site, 'db-boom', 'cp-boom-1')

    class Broken(Inventory):
        def __call__(self, action, *args, **kwargs):
            raise RuntimeError('helper unavailable')

    with reconcile_client(dsn, Broken()) as reporter:
        response = reporter.get('/admin/reconcile', headers=admin)
    assert response.status_code == 200
    report = response.json()
    assert report['errors'] >= 1
    assert sum(report['counts'].values()) == 0
    failures = [item for item in report['items'] if item['category'] == 'inventory_error']
    assert failures and failures[0]['site_id'] == site
    assert set(report['counts']) == {'missing_db', 'missing_user', 'extra_db',
                                     'orphan_row', 'status_mismatch'}


@pytest.mark.parametrize('outcome,kind', [
    ('not_found', 'not_found'),
    ('invalid', 'invalid'),
    ('conflict', 'conflict'),
    ('internal', 'internal'),
    ('unexpected', 'internal'),
    ({'status': 'error', 'code': 'not_found', 'detail': 'x'}, 'not_found'),
    ({'status': 'error', 'code': 'invalid_input'}, 'invalid'),
    ({'status': 'error', 'code': 'internal'}, 'internal'),
])
def test_inventory_scan_classifies_failures_instead_of_an_empty_list(outcome, kind):
    """A failure kind must never be read as "no databases" (the reconcile
    regression): the scan returns the kind so the caller emits an item."""
    assert inventory_scan(outcome) == ([], kind)


class _Result:
    def __init__(self, rows):
        self.rows = list(rows)

    def fetchone(self):
        return self.rows[0] if self.rows else None

    def fetchall(self):
        return self.rows


def route_client(sites, live_rows, helper):
    """Route under test without PostgreSQL: `connect` is injected by
    install_databases(), so a scripted cursor is enough for /admin/reconcile."""
    app = FastAPI()
    install_databases(app, connect=scripted_connect(sites, live_rows),
                      authenticate=lambda: {'id': None, 'role': 'superadmin'},
                      executor=ThreadPoolExecutor(max_workers=1), helper=helper)
    return TestClient(app)


def scripted_connect(sites, live_rows):
    class DB:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def execute(self, query, params=()):
            if 'count(*) AS n FROM sites' in query:
                return _Result([{'n': len(sites)}])
            if 'LEFT JOIN sites' in query:
                return _Result([])
            if 'FROM sites ORDER BY id' in query:
                return _Result(sites)
            if 'FROM site_databases' in query:
                return _Result(live_rows)
            return _Result([])
    return DB


@pytest.mark.parametrize('outcome', ['not_found', 'internal',
                                     {'status': 'error', 'code': 'internal'}])
def test_reconcile_route_emits_inventory_error_for_a_failed_helper(outcome):
    """Route-level proof without a database: a helper failure becomes an item
    and an error count instead of an empty inventory and `errors == 0`."""
    site_id = str(uuid4())

    class Failing:
        def __call__(self, action, *args, **kwargs):
            return outcome if action == 'inventory' else {'status': 'ok'}

    with route_client([{'id': site_id, 'kind': 'php'}], [], Failing()) as reporter:
        response = reporter.get('/admin/reconcile')
    assert response.status_code == 200
    report = response.json()
    assert report['errors'] == 1
    assert report['items'] == [{'category': 'inventory_error', 'site_id': site_id,
                                'name': None, 'status': None,
                                'detail': 'internal' if outcome != 'not_found' else 'not_found'}]
    assert report['counts'] == {'missing_db': 0, 'missing_user': 0, 'extra_db': 0,
                                'orphan_row': 0, 'status_mismatch': 0}


def test_reconcile_route_keeps_a_healthy_inventory_quiet():
    site_id = str(uuid4())

    class Healthy:
        def __call__(self, action, *args, **kwargs):
            return {'status': 'ok', 'databases': [{'name': 'db-11111111-1'}]}

    with route_client([{'id': site_id, 'kind': 'php'}], [], Healthy()) as reporter:
        report = reporter.get('/admin/reconcile').json()
    assert report['errors'] == 0
    assert report['items'] == [{'category': 'extra_db', 'site_id': site_id,
                                'name': 'db-11111111-1', 'status': None,
                                'detail': 'listed by helper with no registry row'}]


def test_inventory_scan_success_returns_names_and_no_kind():
    payload = {'status': 'ok', 'site_id': 'x',
               'databases': [{'name': 'db-11111111-1'}, 'db-22222222-2'], 'users': []}
    assert inventory_scan(payload) == (['db-11111111-1', 'db-22222222-2'], None)
    # The lenient bare-list payload keeps working and is never a failure.
    assert inventory_scan(['db-11111111-1']) == (['db-11111111-1'], None)
    assert inventory_scan([]) == ([], None)
    # bare success labels from a minimal fake are not failures either
    assert inventory_scan('ok') == ([], None)
    assert inventory_scan(None) == ([], None)


@pytest.mark.parametrize('kind', ['not_found', 'internal', 'conflict'])
def test_reconcile_inventory_failure_kind_is_an_item_not_an_empty_list(auth, kind):
    """A helper failure returned as a plain kind string used to be read as an
    empty inventory, so drift was hidden and `errors` stayed 0."""
    client, admin, login, user, password, dsn = auth
    site = insert_site(dsn, 'reconcile-kind-%s.test' % kind)
    insert_row(dsn, site, 'db-keep-1', 'cp-keep-1')

    class Failing(Inventory):
        def __call__(self, action, *args, **kwargs):
            self.calls.append((action, *args))
            if action == 'inventory':
                return kind
            return {'status': 'ok', 'consistent': True}

    failing = Failing()
    with reconcile_client(dsn, failing) as reporter:
        response = reporter.get('/admin/reconcile', headers=admin)
    assert response.status_code == 200
    report = response.json()
    failures = [item for item in report['items'] if item['category'] == 'inventory_error']
    assert len(failures) == 1 and failures[0]['site_id'] == site
    assert failures[0]['name'] is None and failures[0]['detail'] == kind
    assert report['errors'] >= 1
    # counts keeps its documented shape and no phantom drift is derived.
    assert set(report['counts']) == {'missing_db', 'missing_user', 'extra_db',
                                     'orphan_row', 'status_mismatch'}
    assert sum(report['counts'].values()) == 0


def test_reconcile_inventory_error_report_is_an_item(auth):
    """The dict error envelope takes the same path as a kind string."""
    client, admin, login, user, password, dsn = auth
    site = insert_site(dsn, 'reconcile-report.test')

    class Failing(Inventory):
        def __call__(self, action, *args, **kwargs):
            self.calls.append((action, *args))
            if action == 'inventory':
                return {'status': 'error', 'code': 'internal', 'detail': 'boom'}
            return {'status': 'ok', 'consistent': True}

    with reconcile_client(dsn, Failing()) as reporter:
        report = reporter.get('/admin/reconcile', headers=admin).json()
    failures = [item for item in report['items'] if item['category'] == 'inventory_error']
    assert len(failures) == 1 and failures[0]['detail'] == 'internal'
    assert report['errors'] >= 1


def test_reconcile_healthy_inventory_never_emits_inventory_error(auth):
    client, admin, login, user, password, dsn = auth
    site = insert_site(dsn, 'reconcile-healthy.test')
    with reconcile_client(dsn, Inventory(listed={site: []})) as reporter:
        report = reporter.get('/admin/reconcile', headers=admin).json()
    assert [item for item in report['items'] if item['category'] == 'inventory_error'] == []
    assert report['errors'] == 0


@pytest.mark.parametrize('outcome,expected', [
    (None, 'ok'),
    ('ok', 'ok'),
    ('not_found', 'missing_db'),
    ('conflict', 'mismatch'),
    ('unexpected', 'error'),
    ({'status': 'ok', 'consistent': True}, 'ok'),
    ({'status': 'inconsistent', 'database': False, 'user': True, 'consistent': False}, 'missing_db'),
    ({'status': 'inconsistent', 'database': True, 'user': False, 'consistent': False}, 'missing_user'),
    ({'status': 'inconsistent', 'database': True, 'user': True, 'consistent': False}, 'mismatch'),
    ({'status': 'error', 'code': 'not_found'}, 'missing_db'),
])
def test_verify_state_normalisation(outcome, expected):
    assert verify_state(outcome) == expected


def test_listed_databases_ignores_malformed_entries():
    assert listed_databases({'databases': [{'name': 'shop-db'}, 'other-db', {'name': 'Bad'},
                                           {'name': 'ab'}, None, 7]}) == ['shop-db', 'other-db']
    assert listed_databases({'status': 'error'}) == []
    assert listed_databases('not_found') == []


def test_inventory_payload_is_the_extra_db_source():
    # Same payload shape the helper prints for `inventory <site-id>`; the
    # reconciler feeds it through listed_databases() before diffing the registry.
    payload = {'status': 'ok',
               'databases': [{'name': 'db-11111111-1'}, 'db-22222222-2',
                             {'name': 'Bad'}, None, 7],
               'users': ['cp-111111-1', 'root']}
    assert listed_databases(payload) == ['db-11111111-1', 'db-22222222-2']
