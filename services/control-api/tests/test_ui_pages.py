"""Menu pages: static contracts and the three small read/write endpoints.

Static half pins the five new modules to index.html, the browser asset
allow-list and the page registry, so a deploy that forgets one file fails here
instead of rendering an empty tab. The endpoint half covers the two rules that
matter most for this surface: operations aggregation never widens a role's
visibility, and a password change always needs the current password.
"""
import json
import re
import secrets
from pathlib import Path
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app import create_app
from database import connect
from test_identity import auth  # noqa: F401 - fixture re-export

SERVICE = Path(__file__).resolve().parents[1]
STATIC = SERVICE / 'static'
PAGES = ('operations', 'stats-page', 'settings', 'profile', 'extensions')
SUMMARY = {
    'status': 'ok', 'generated_at': '2026-11-21T00:00:00Z', 'exporter': 'up',
    'channels': {'webhook': 'enabled', 'email': 'disabled'},
    'series': [
        {'name': 'host_cpu_percent', 'labels': {'core': 'all'},
         'points': [[1, 10], [2, 12]], 'min': 10, 'max': 12, 'last': 12},
        {'name': 'host_cpu_percent', 'labels': {'core': '0'},
         'points': [[1, 90], [2, 95]], 'min': 90, 'max': 95, 'last': 95},
        {'name': 'host_mem_used_percent', 'labels': {},
         'points': [[1, 40], [2, 44]], 'min': 40, 'max': 44, 'last': 44},
        {'name': 'host_disk_used_percent', 'labels': {'mount': '/'},
         'points': [[1, 61], [2, 62]], 'min': 61, 'max': 62, 'last': 62},
        {'name': 'unrelated_metric', 'labels': {},
         'points': [[1, 1]], 'min': 1, 'max': 1, 'last': 1},
    ],
    'alerts': [], 'sources': {'pg': True},
}


def client_for(dsn, summary=SUMMARY):
    def fetch(url, timeout):
        assert url.endswith('/summary?range=1h') or '/summary?range=' in url
        assert timeout <= 2
        return summary

    return TestClient(create_app(
        dsn=dsn, monitoring_fetch=fetch, monitoring_exporter='http://127.0.0.1:18081',
        ui_service_probe=lambda name: 'active'))


# --------------------------------------------------------------------- static

def test_every_page_module_is_served_and_loaded():
    index = (STATIC / 'index.html').read_text(encoding='utf-8')
    browser = (SERVICE / 'browser.py').read_text(encoding='utf-8')
    manifest = (SERVICE.parents[1] / 'ops' / 'deploy-control-api.sh').read_text(encoding='utf-8')
    for name in PAGES:
        target = STATIC / 'views' / (name + '.js')
        assert target.is_file(), name + ' module missing'
        assert '/ui/views/' + name + '.js' in index, name + ' not in index.html'
        assert "'" + name + ".js'" in browser, name + ' not in the asset allow-list'
        assert 'static/views/' + name + '.js' in manifest, name + ' not in the deploy manifest'


def test_page_registry_covers_every_new_menu_route():
    app_js = (STATIC / 'app.js').read_text(encoding='utf-8')
    modules = '\n'.join((STATIC / 'views' / (name + '.js')).read_text(encoding='utf-8')
                        for name in PAGES)
    assert 'window.KatmanPages' in app_js
    assert 'KatmanPages.get(tab)' in app_js
    for key in ('jobs', 'metrics', 'capacity', 'settings', 'profile', 'extensions'):
        assert "'" + key + "'" in modules, key + ' is not registered'


def test_new_views_use_no_inline_style_attribute_under_csp():
    # script-src/style-src are 'self' without 'unsafe-inline'; a style attribute
    # in markup would be blocked and silently break the layout.
    for name in PAGES:
        text = (STATIC / 'views' / (name + '.js')).read_text(encoding='utf-8')
        assert not re.search(r'style="', text), name + ' contains an inline style attribute'


def test_operations_views_do_not_interpolate_unbounded_detail():
    text = (STATIC / 'views' / 'operations.js').read_text(encoding='utf-8')
    assert 'DETAIL_LIMIT' in text
    assert "esc(item.error)" in text


# ------------------------------------------------------------------ fixtures

def seed_timeline(dsn, admin_id):
    with connect(dsn) as db:
        job = db.execute(
            "INSERT INTO jobs(id,operation,status,result,actor_id,site_id)"
            " VALUES(%s,'restart-node','failed',%s,%s,'node-demo') RETURNING id",
            (str(uuid4()), json.dumps({'error': 'boom'}), admin_id)).fetchone()['id']
        release = db.execute(
            "INSERT INTO releases(id,site_id,actor_id,request_id,source,config,state,stage)"
            " VALUES(%s,'node-demo',%s,%s,'github','{}','failed','source') RETURNING id",
            (str(uuid4()), admin_id, str(uuid4()))).fetchone()['id']
        backup = db.execute(
            "INSERT INTO backup_runs(id,status,trigger,target,error_code)"
            " VALUES(%s,'failed','manual','local','dump_failed') RETURNING id",
            (str(uuid4()),)).fetchone()['id']
        waf = db.execute(
            "INSERT INTO waf_soak_audit(actor,action,detail)"
            " VALUES(%s,'create',%s) RETURNING id",
            (admin_id, json.dumps({'host': 'php.demo.test'}))).fetchone()['id']
    return str(job), str(release), str(backup), str(waf)


def me_id(client, headers):
    return client.get('/auth/me', headers=headers).json()['id']


def reseller_with_quota(client, admin, user, name):
    reseller = user(name, 'reseller')
    assert client.put('/resellers/' + reseller['id'] + '/quota', headers=admin,
                      json={'max_customers': 2, 'max_sites': 2,
                            'ram_mb': 512, 'cpu_millis': 1000}).status_code == 200
    return reseller


# ---------------------------------------------------------- operations route

def test_operations_merges_sources_with_retry_links(auth):  # noqa: F811
    client, admin, login, user, password, dsn = auth
    seed_timeline(dsn, me_id(client, admin))
    with client_for(dsn) as app:
        body = app.get('/ui/operations', headers=admin).json()
        assert body['total'] == 4
        kinds = sorted({item['kind'] for item in body['items']})
        assert kinds == ['backup', 'deploy', 'job', 'waf']
        job = next(item for item in body['items'] if item['kind'] == 'job')
        assert job['status'] == 'failed'
        assert job['error'] == 'boom'
        assert job['retry']['path'] == '/jobs'
        assert job['retry']['body'] == {'operation': 'restart-node'}
        backup = next(item for item in body['items'] if item['kind'] == 'backup')
        assert backup['retry']['path'] == '/admin/backups/run'
        assert backup['error'].startswith('dump_failed')
        only_backups = app.get('/ui/operations?kind=backup', headers=admin).json()
        assert only_backups['total'] == 1
        assert app.get('/ui/operations?kind=nope', headers=admin).status_code == 422
        assert app.get('/ui/operations?date_from=not-a-date', headers=admin).status_code == 422
        paged = app.get('/ui/operations?page=2&page_size=2', headers=admin).json()
        assert paged['page'] == 2 and paged['total'] == 4 and len(paged['items']) == 2


def test_operations_never_leaks_across_tenants(auth):  # noqa: F811
    client, admin, login, user, password, dsn = auth
    seed_timeline(dsn, me_id(client, admin))
    reseller = reseller_with_quota(client, admin, user, 'ops-reseller')
    customer = user('ops-customer', 'customer', reseller['id'])
    assert client.put('/sites/node-demo/owner', headers=admin,
                      json={'owner_id': customer['id']}).status_code == 200
    with client_for(dsn) as app:
        assert app.get('/ui/operations').status_code == 401
        body = app.get('/ui/operations', headers=login('ops-customer')).json()
        # Customer sees their site's job + failed release, never backup/WAF.
        assert body['total'] == 2
        assert {item['kind'] for item in body['items']} == {'job', 'deploy'}
        assert app.get('/ui/operations?kind=backup', headers=login('ops-customer')).status_code == 403
        reseller_body = app.get('/ui/operations', headers=login('ops-reseller')).json()
        assert reseller_body['total'] == 2
        assert app.get('/ui/operations?kind=waf', headers=login('ops-reseller')).status_code == 403


# ------------------------------------------------------------- server stats

def test_server_stats_is_bounded_and_superadmin_only(auth, tmp_path):  # noqa: F811
    client, admin, login, user, password, dsn = auth
    reseller = reseller_with_quota(client, admin, user, 'stats-reseller')
    customer = user('stats-customer', 'customer', reseller['id'])
    process = tmp_path / '4242'
    process.mkdir()
    (process / 'status').write_text('Name:\tnginx\nState:\tS\nVmRSS:\t  4096 kB\n',
                                    encoding='utf-8')
    small = tmp_path / '7'
    small.mkdir()
    (small / 'status').write_text('Name:\tpostgres\nVmRSS:\t    512 kB\n', encoding='utf-8')

    def fetch(url, timeout):
        return SUMMARY

    with TestClient(create_app(dsn=dsn, monitoring_fetch=fetch,
                               monitoring_exporter='http://127.0.0.1:18081',
                               ui_service_probe=lambda name: 'active')) as app:
        assert app.get('/admin/server/stats').status_code == 401
        assert app.get('/admin/server/stats', headers=login('stats-customer')).status_code == 403
        body = app.get('/admin/server/stats?range=1h', headers=admin).json()
    assert body['exporter'] == 'up'
    assert body['latest']['host_cpu_percent'] == 12  # 'core=all', not core 0
    assert body['latest']['host_disk_used_percent'] == 62
    assert all(item['name'] != 'unrelated_metric' for item in body['series'])
    assert len(body['services']) == 8
    assert {item['state'] for item in body['services']} == {'active'}
    assert body['capacity']['recommended_max'] == 8
    assert body['capacity']['sites'] >= 0
    assert 'queue' in body['mail']
    assert 'blocked_24h' in body['waf']
    assert body['cloudflare']['api_token_configured'] in (True, False)
    assert body['host']['hostname']
    assert app.get('/admin/server/stats?range=1y', headers=admin).status_code == 422

    # Proc scan is exercised through the module helper so the test does not
    # depend on the host's real /proc contents.
    from ui_api import _read_processes
    rows = _read_processes(str(tmp_path))
    assert [row['pid'] for row in rows] == [4242, 7]
    assert rows[0]['rss_kb'] == 4096


def test_server_stats_degrades_when_exporter_is_down(auth):  # noqa: F811
    client, admin, login, user, password, dsn = auth
    with TestClient(create_app(dsn=dsn, monitoring_fetch=lambda url, timeout: None,
                               ui_service_probe=lambda name: 'inactive')) as app:
        body = app.get('/admin/server/stats', headers=admin).json()
    assert body['exporter'] == 'down'
    assert body['latest'] == {}
    assert {item['state'] for item in body['services']} == {'inactive'}


# --------------------------------------------------------------- profile/2FA

def test_profile_and_sessions_are_self_scoped(auth):  # noqa: F811
    client, admin, login, user, password, dsn = auth
    reseller = reseller_with_quota(client, admin, user, 'prof-reseller')
    user('prof-customer', 'customer', reseller['id'])
    with client_for(dsn) as app:
        assert app.get('/auth/profile').status_code == 401
        body = app.get('/auth/profile', headers=admin).json()
        assert body['user']['username'] == 'admin'
        assert body['user']['email'] is None
        assert body['mfa']['enabled'] in (True, False)
        sessions = app.get('/auth/sessions', headers=admin).json()
        assert sessions['total'] >= 1
        assert any(item['current'] for item in sessions['sessions'])
        other = app.get('/auth/sessions', headers=login('prof-customer')).json()
        assert other['total'] == 1
        customer_profile = app.get('/auth/profile', headers=login('prof-customer')).json()
        assert customer_profile['user']['username'] == 'prof-customer'


# ------------------------------------------------------------ password change

def test_password_change_requires_current_password_and_audits(auth):  # noqa: F811
    client, admin, login, user, password, dsn = auth
    good = secrets.token_urlsafe(24)
    with client_for(dsn) as app:
        wrong = app.post('/auth/password', headers=admin,
                         json={'current_password': 'wrong-password',
                               'new_password': good})
        assert wrong.status_code == 401
        with connect(dsn) as db:
            assert db.execute("SELECT count(*) AS n FROM auth_events"
                              " WHERE type='password_change_failed'").fetchone()['n'] >= 1
        weak = app.post('/auth/password', headers=admin,
                        json={'current_password': password,
                              'new_password': 'admin12345678'})
        assert weak.status_code == 422
        same = app.post('/auth/password', headers=admin,
                        json={'current_password': password,
                              'new_password': password})
        assert same.status_code == 422
        ok = app.post('/auth/password', headers=admin,
                      json={'current_password': password, 'new_password': good,
                            'sign_out_others': True})
        assert ok.status_code == 204
    with connect(dsn) as db:
        assert db.execute("SELECT count(*) AS n FROM auth_events"
                          " WHERE type='password_change'").fetchone()['n'] == 1
    with TestClient(create_app(dsn=dsn)) as fresh:
        new_login = fresh.post('/auth/login',
                               json={'username': 'admin', 'password': good})
        assert new_login.status_code == 200
        old_login = fresh.post('/auth/login',
                               json={'username': 'admin', 'password': password})
        assert old_login.status_code == 401


def test_password_change_throttles_after_five_attempts(auth):  # noqa: F811
    client, admin, login, user, password, dsn = auth
    reseller = reseller_with_quota(client, admin, user, 'pw-reseller')
    user('pw-customer', 'customer', reseller['id'])
    headers = login('pw-customer')
    with client_for(dsn) as app:
        for _ in range(5):
            assert app.post('/auth/password', headers=headers,
                            json={'current_password': 'nope',
                                  'new_password': secrets.token_urlsafe(20)}
                            ).status_code == 401
        blocked = app.post('/auth/password', headers=headers,
                           json={'current_password': 'nope',
                                 'new_password': secrets.token_urlsafe(20)})
        assert blocked.status_code == 429


def test_password_change_can_keep_other_sessions(auth):  # noqa: F811
    client, admin, login, user, password, dsn = auth
    second = login()  # a second independent admin session
    with client_for(dsn) as app:
        assert app.post('/auth/password', headers=admin,
                        json={'current_password': password,
                              'new_password': 'Kept-Session-Pass-2026',
                              'sign_out_others': False}).status_code == 204
        # Both sessions still authenticate because none was revoked.
        assert app.get('/auth/me', headers=admin).status_code == 200
        assert app.get('/auth/me', headers=second).status_code == 200
