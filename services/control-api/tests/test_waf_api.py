"""WAF API: superadmin gates, typed confirmation, 409 transitions, role-correct toggles."""
from uuid import uuid4

from fastapi.testclient import TestClient

from app import create_app
from database import connect
from waf_api import restored_mode
from test_identity import auth  # noqa: F401  (fixture shared by API suites)


def client_for(dsn, helper):
    return TestClient(create_app(dsn=dsn, runner=lambda *a: {'ok': True},
                                 provisioner=lambda sid: {'status': 'ready'},
                                 waf_helper=helper))


def status(module_loaded=True, mode='detection', events=None):
    return {
        'mode': mode,
        'crs_version': '4.30.0',
        'module': {'loaded': module_loaded, 'file': '/x.so', 'enabled_conf': '/y.conf'},
        'sites': [],
        'events': events or [],
    }


def make_reseller(client, admin, user, name):
    reseller = user(name, 'reseller')
    assert client.put('/resellers/' + reseller['id'] + '/quota', headers=admin,
                      json={'max_customers': 4, 'max_sites': 4, 'ram_mb': 512,
                            'cpu_millis': 1000}).status_code == 200
    return reseller


def seed_site(dsn, owner_id=None, state='ready', kind='node'):
    site_id, domain = str(uuid4()), uuid4().hex[:8] + '.example'
    with connect(dsn) as db:
        db.execute(
            "INSERT INTO sites(id,domain,runtime,owner_id,ram_mb,cpu_millis,kind,profile,state)"
            " VALUES(%s,%s,'docker',%s,128,500,%s,'micro',%s)",
            (site_id, domain, owner_id, kind, state))
    return site_id, domain


def test_waf_routes_require_superadmin(auth):
    client, admin, login, user, password, dsn = auth
    reseller = make_reseller(client, admin, user, 'waf-reseller')
    customer = user('waf-customer', 'customer', reseller['id'])
    calls = []

    def helper(*args):
        calls.append(args)
        return status()

    with client_for(dsn, helper) as waf:
        assert waf.get('/admin/waf').status_code == 401
        assert waf.get('/admin/waf', headers=login('waf-customer')).status_code == 403
        assert waf.post('/admin/waf/mode').status_code == 401
        assert waf.post('/admin/waf/mode', headers=login('waf-customer'),
                        json={'mode': 'off', 'confirm': 'off'}).status_code == 403
        assert waf.get('/admin/waf', headers=admin).status_code == 200
    assert calls and calls[0] == ('status', '--json', '--events')


def test_overview_upserts_events_and_returns_counts(auth):
    client, admin, login, user, password, dsn = auth
    events = [
        {'mode': 'detection', 'rule_id': '942100', 'uri': '/?id=1',
         'host': 'app.test', 'count': 2, 'last_seen': '2026-11-19T10:00:00+00:00'},
        {'mode': 'detection', 'rule_id': '941100', 'uri': '/?q=x',
         'host': 'app.test', 'count': 1, 'last_seen': '2026-11-19T10:01:00+00:00'},
    ]
    calls = {'n': 0}

    def helper(*args):
        calls['n'] += 1
        return status(events=events if calls['n'] == 1 else [])

    with client_for(dsn, helper) as waf:
        body = waf.get('/admin/waf', headers=admin).json()
        assert body['mode'] == 'detection'
        assert body['crs_version'] == '4.30.0'
        assert body['module']['loaded'] is True
        assert body['counts']['total'] == 3
        assert body['counts']['rules'][0]['rule_id'] in ('942100', '941100')
        with connect(dsn) as db:
            assert db.execute('SELECT count(*) AS n FROM waf_events').fetchone()['n'] == 2
            assert db.execute("SELECT count FROM waf_events WHERE rule_id='942100'").fetchone()['count'] == 2


def test_mode_change_requires_typed_confirmation_and_calls_helper(auth):
    client, admin, login, user, password, dsn = auth
    calls = []

    def helper(*args):
        calls.append(args)
        return status(mode=args[-1] if args[0] == 'set-mode' else 'detection')

    with client_for(dsn, helper) as waf:
        bad = waf.post('/admin/waf/mode', headers=admin,
                       json={'mode': 'active', 'confirm': 'aktif'})
        assert bad.status_code == 422
        ok = waf.post('/admin/waf/mode', headers=admin,
                      json={'mode': 'active', 'confirm': 'active'})
        assert ok.status_code == 200
        assert ok.json()['mode'] == 'active'
    assert ('set-mode', '--global', 'active') in calls


def test_active_mode_is_409_when_module_is_missing(auth):
    client, admin, login, user, password, dsn = auth

    def helper(*args):
        return status(module_loaded=False)

    with client_for(dsn, helper) as waf:
        response = waf.post('/admin/waf/mode', headers=admin,
                            json={'mode': 'active', 'confirm': 'active'})
        assert response.status_code == 409


def test_site_toggle_updates_db_and_helper(auth):
    client, admin, login, user, password, dsn = auth
    reseller = make_reseller(client, admin, user, 'site-reseller')
    customer = user('site-customer', 'customer', reseller['id'])
    site_id, domain = seed_site(dsn, customer['id'])
    calls = []

    def helper(*args):
        calls.append(args)
        return status(mode='detection')

    with client_for(dsn, helper) as waf:
        disabled = waf.post('/admin/sites/%s/waf' % site_id, headers=admin,
                            json={'enabled': False})
        assert disabled.status_code == 200
        assert disabled.json()['waf_disabled'] is True
        with connect(dsn) as db:
            assert db.execute('SELECT waf_disabled FROM sites WHERE id=%s',
                              (site_id,)).fetchone()['waf_disabled'] is True
        assert ('set-mode', '--domain', domain, '--mode', 'off') in calls

        again = waf.post('/admin/sites/%s/waf' % site_id, headers=admin,
                         json={'enabled': False})
        assert again.json()['status'] == 'unchanged'

        # Owning reseller may re-enable; the customer may not toggle at all.
        assert waf.post('/admin/sites/%s/waf' % site_id, headers=login('site-reseller'),
                        json={'enabled': True}).status_code == 200
        assert waf.post('/admin/sites/%s/waf' % site_id, headers=login('site-customer'),
                        json={'enabled': False}).status_code == 403

        other = make_reseller(client, admin, user, 'other-reseller')
        assert waf.post('/admin/sites/%s/waf' % site_id, headers=login('other-reseller'),
                        json={'enabled': False}).status_code == 403


def test_restored_mode_prefers_the_own_mode_then_the_global_one():
    own = {'mode': 'active', 'sites': [{'domain': 'a.test', 'mode': 'off', 'configured': 'detection'},
                                       {'domain': 'b.test', 'mode': 'off', 'configured': 'inherit'}]}
    assert restored_mode(own, 'a.test') == 'detection'
    assert restored_mode(own, 'b.test') == 'active'
    assert restored_mode(own, 'c.test') == 'active'
    assert restored_mode({'mode': 'detection', 'sites': []}, 'b.test') == 'detection'
    assert restored_mode({'mode': 'unknown', 'sites': []}, 'b.test') is None


def test_reenabled_site_returns_to_blocking(auth):
    client, admin, login, user, password, dsn = auth
    site_id, domain = seed_site(dsn)
    calls = []

    def helper(*args):
        calls.append(args)
        return status(mode='active')

    with client_for(dsn, helper) as waf:
        for enabled in (False, True):
            response = waf.post('/admin/sites/%s/waf' % site_id, headers=admin,
                                json={'enabled': enabled})
            assert response.status_code == 200
    assert response.json()['mode'] == 'active'
    assert ('set-mode', '--domain', domain, '--mode', 'active') in calls


def test_site_toggle_requires_ready_site_and_global_engine_on(auth):
    client, admin, login, user, password, dsn = auth
    pending, _ = seed_site(dsn, state='pending')
    ready, _ = seed_site(dsn)

    def helper(*args):
        return status(mode='off')

    with client_for(dsn, helper) as waf:
        assert waf.post('/admin/sites/%s/waf' % pending, headers=admin,
                        json={'enabled': True}).status_code == 409
        assert waf.post('/admin/sites/%s/waf' % ready, headers=admin,
                        json={'enabled': True}).status_code == 409
        assert waf.post('/admin/sites/%s/waf' % ready, headers=admin,
                        json={'enabled': False}).status_code == 200


def test_site_toggle_is_409_while_a_job_runs(auth):
    client, admin, login, user, password, dsn = auth
    ready, _ = seed_site(dsn)

    def helper(*args):
        return status(mode='detection')

    with client_for(dsn, helper) as waf:
        # Insert after lifespan recovery, which fails any stale running job.
        with connect(dsn) as db:
            db.execute("INSERT INTO jobs(id,operation,status,site_id) VALUES(%s,'provision-site','running',%s)",
                       (str(uuid4()), ready))
        assert waf.post('/admin/sites/%s/waf' % ready, headers=admin,
                        json={'enabled': False}).status_code == 409


def test_helper_failure_is_503_and_rolls_back(auth):
    client, admin, login, user, password, dsn = auth
    site_id, _ = seed_site(dsn)

    def helper(*args):
        raise RuntimeError('boom')

    with client_for(dsn, helper) as waf:
        assert waf.post('/admin/waf/mode', headers=admin,
                        json={'mode': 'off', 'confirm': 'off'}).status_code == 503
        assert waf.post('/admin/sites/%s/waf' % site_id, headers=admin,
                        json={'enabled': False}).status_code == 503
    with connect(dsn) as db:
        assert db.execute('SELECT waf_disabled FROM sites WHERE id=%s',
                          (site_id,)).fetchone()['waf_disabled'] is False
