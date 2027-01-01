"""'Log in as customer': scope, fixed lifetime, restore, deny list, audit."""
import secrets

from fastapi.testclient import TestClient

from admin import bootstrap
from app import create_app
from database import connect

BASE = 'http://127.0.0.1:18880'


def browser(dsn):
    return TestClient(create_app(dsn=dsn, runner=lambda *a: {'ok': True}), base_url=BASE)


def login(c, username, password):
    c.get('/browser/session')
    h = {'Origin': BASE, 'X-CSRF-Token': c.cookies['control_csrf']}
    assert c.post('/browser/login', json={'username': username, 'password': password},
                  headers=h).status_code == 200
    return h


def test_impersonation_flow_and_guards(pg_dsn):
    password = secrets.token_urlsafe(24)
    with connect(pg_dsn) as db:
        bootstrap(db, 'admin', password)
    with browser(pg_dsn) as c:
        h = login(c, 'admin', password)
        r1 = c.post('/users', headers=h, json={'username': 'res1', 'password': password,
                                               'role': 'reseller'}).json()
        r2 = c.post('/users', headers=h, json={'username': 'res2', 'password': password,
                                               'role': 'reseller'}).json()
        assert c.put('/resellers/' + r1['id'] + '/quota', headers=h,
                     json={'max_customers': 2, 'max_sites': 1, 'ram_mb': 256,
                           'cpu_millis': 500}).status_code == 200
        cust = c.post('/users', headers=h, json={'username': 'cust1', 'password': password,
                                                 'role': 'customer', 'reseller_id': r1['id']}).json()
        admin_cookie = c.cookies['control_session']

        # a superadmin may enter a reseller (and come back), never another superadmin
        res = c.post('/browser/impersonation/start', headers=h, json={'user_id': r1['id']})
        assert res.status_code == 200 and c.get('/auth/me').json()['role'] == 'reseller'
        assert c.post('/browser/impersonation/stop', headers=h).json()['restored'] is True
        with connect(pg_dsn) as db:
            admin_id = db.execute("SELECT id FROM users WHERE username='admin'").fetchone()['id']
        assert c.post('/browser/impersonation/start', headers=h,
                      json={'user_id': admin_id}).status_code == 404
        started = c.post('/browser/impersonation/start', headers=h, json={'user_id': cust['id']})
        assert started.status_code == 200 and started.json()['username'] == 'cust1'
        assert c.cookies['control_session'] != admin_cookie
        me = c.get('/auth/me').json()
        assert me['username'] == 'cust1' and me['impersonation']['by'] == 'admin'

        # credentials and nesting are refused while impersonating
        assert c.post('/auth/password', headers=h, json={'current_password': password,
                                                         'new_password': 'x' * 20}).status_code == 403
        assert c.post('/auth/2fa/setup', headers=h).status_code == 403
        assert c.get('/auth/2fa/status').status_code == 200   # read-only stays available
        assert c.post('/browser/impersonation/start', headers=h,
                      json={'user_id': cust['id']}).status_code == 403
        assert c.patch('/users/' + cust['id'], headers=h, json={'enabled': False}).status_code == 403

        # lifetime is fixed at 30 minutes
        with connect(pg_dsn) as db:
            row = db.execute("SELECT extract(epoch FROM expires_at-now()) AS s, impersonator_id"
                             " FROM sessions WHERE impersonator_id IS NOT NULL").fetchone()
        assert 1700 < row['s'] <= 1800

        # every change from the impersonated session is attributed to the operator
        c.post('/auth/password', headers=h, json={'current_password': 'x', 'new_password': 'y' * 20})
        with connect(pg_dsn) as db:
            trail = db.execute("SELECT username,meta FROM auth_events WHERE type='impersonated_action'"
                               " ORDER BY id DESC LIMIT 1").fetchone()
        assert trail['username'] == 'cust1' and trail['meta']['impersonated_by'] == 'admin'
        assert trail['meta']['path'] == '/auth/password' and trail['meta']['status'] == 403

        stopped = c.post('/browser/impersonation/stop', headers=h)
        assert stopped.status_code == 200 and stopped.json()['restored'] is True
        assert c.get('/auth/me').json()['username'] == 'admin'
        with connect(pg_dsn) as db:
            assert db.execute('SELECT count(*) AS n FROM sessions WHERE impersonator_id IS NOT NULL'
                              ).fetchone()['n'] == 0
            events = [r['type'] for r in db.execute(
                "SELECT type FROM auth_events WHERE type IN ('impersonate_start','impersonate_stop')"
                " ORDER BY id").fetchall()]
        assert events == ['impersonate_start', 'impersonate_stop'] * 2
        assert c.post('/browser/impersonation/stop', headers=h).status_code == 400

        # a disabled operator ends the impersonation at once
        assert c.post('/browser/impersonation/start', headers=h,
                      json={'user_id': cust['id']}).status_code == 200
        with connect(pg_dsn) as db:
            db.execute("UPDATE users SET enabled=false WHERE username='admin'")
        assert c.get('/auth/me').status_code == 401
        with connect(pg_dsn) as db:
            db.execute("UPDATE users SET enabled=true WHERE username='admin'")

    # a reseller may enter only its own customers
    with browser(pg_dsn) as c:
        h = login(c, 'res2', password)
        assert c.post('/browser/impersonation/start', headers=h,
                      json={'user_id': cust['id']}).status_code == 404
    with browser(pg_dsn) as c:
        h = login(c, 'res1', password)
        assert c.post('/browser/impersonation/start', headers=h,
                      json={'user_id': r2['id']}).status_code == 404   # resellers enter customers only
        assert c.post('/browser/impersonation/start', headers=h,
                      json={'user_id': cust['id']}).status_code == 200
        assert c.get('/auth/me').json()['impersonation']['by'] == 'res1'
        assert c.post('/browser/impersonation/stop', headers=h).json()['restored'] is True
        assert c.get('/auth/me').json()['username'] == 'res1'
    # a customer cannot impersonate anyone
    with browser(pg_dsn) as c:
        h = login(c, 'cust1', password)
        assert c.post('/browser/impersonation/start', headers=h,
                      json={'user_id': cust['id']}).status_code == 403
    assert r2['id']
