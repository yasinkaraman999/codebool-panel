"""Count limits (max_cron/max_ftp_users/max_apps), add-on packages, effective
limits, the downgrade rule and the near-quota report (migration 067,
docs/service-plans.md §10-§13). Pure tests always run; DB tests self-skip."""
import json
from pathlib import Path

import pytest
from fastapi import HTTPException

import limits_core
import quota
import subscription_api
from database import connect
from limits_core import addon_totals, effective_limits, limit_value, row_limits
from tests.test_subscription_api import (create_domain, create_sub, settle, small_sub,  # noqa: F401
                                         subs)

MB = 1048576
BASE = {'max_sites': 4, 'max_domains': 25, 'max_addon': 4, 'max_subdomains': 6,
        'max_aliases': 10, 'max_disk_mb': 2048, 'max_mailboxes': 50, 'max_databases': 10,
        'max_traffic_gb': 0}
USAGE = {'sites': 1, 'domains': 1, 'addon': 0, 'subdomains': 0, 'aliases': 0,
         'databases': 0, 'mailboxes': 0, 'disk_bytes': 0}


# -------------------------------------------------------------- add-on math
def test_effective_limits_add_quantity_and_multiple_packages():
    total = addon_totals([({'max_sites': 1}, 2), ({'max_sites': 1, 'max_disk_mb': 5120}, 1)])
    assert total == {'max_sites': 3, 'max_disk_mb': 5120}
    out = effective_limits(BASE, total)
    assert out['max_sites'] == 7 and out['max_disk_mb'] == 2048 + 5120
    assert BASE['max_sites'] == 4  # input untouched


def test_unlimited_base_stays_unlimited():
    out = effective_limits({**BASE, 'max_disk_mb': 0},
                           {'max_disk_mb': 5120, 'max_traffic_gb': 100, 'max_cron': 5,
                            'max_db_mb': 1024})
    assert out['max_disk_mb'] == 0 and out['max_traffic_gb'] == 0
    assert 'max_cron' not in out and 'max_db_mb' not in out
    assert limit_value(out, 'max_disk_mb') is None and limit_value(out, 'max_cron') is None
    nulled = effective_limits({**BASE, 'max_apps': None}, {'max_apps': 2})
    assert nulled['max_apps'] is None


def test_zero_count_key_is_not_allowed_and_addon_opens_it():
    assert limit_value({'max_apps': 0}, 'max_apps') == 0
    assert effective_limits({'max_apps': 0}, {'max_apps': 2})['max_apps'] == 2
    assert limit_value({'max_sites': 0}, 'max_sites') == 0
    assert limit_value({}, 'max_sites') == 0  # legacy rule: absent count key = 0


def test_no_addons_means_effective_equals_base():
    assert effective_limits(BASE, {}) == BASE
    assert row_limits({'limits': BASE}) == BASE  # older SELECTs without addon_limits
    assert row_limits({'limits': BASE, 'addon_limits': {}}) == BASE
    assert limits_core.disk_limit_mb({'limits': BASE, 'addon_limits': {'max_disk_mb': 512}}) == 2560


def test_addon_totals_ignore_bad_values():
    assert addon_totals([({'max_sites': -1, 'max_cron': True, 'max_apps': 'x'}, 1),
                         ({'max_sites': 1}, 0)]) == {}


# ------------------------------------------------------- validation & gates
def test_plan_limits_keep_count_keys_nullable():
    plain = subscription_api.plan_limits(dict(BASE))
    assert not set(limits_core.NULLABLE_COUNT_KEYS) & set(plain)  # existing plans unchanged
    out = subscription_api.plan_limits({**BASE, 'max_cron': None, 'max_apps': 0, 'max_ftp_users': 3})
    assert out['max_cron'] is None and out['max_apps'] == 0 and out['max_ftp_users'] == 3
    with pytest.raises(HTTPException):
        subscription_api.plan_limits({**BASE, 'max_cron': -1})
    with pytest.raises(HTTPException):
        subscription_api.plan_limits({**BASE, 'max_apps': '2'})


def test_count_limit_error_messages():
    err = subscription_api.count_limit_error
    assert err({}, 'cron', 50) is None  # absent = unlimited
    assert 'hakkı yok' in err({'max_apps': 0}, 'apps', 0)
    message = err({'max_cron': 2}, 'cron', 2)
    assert 'Zamanlanmış görev sınırına ulaşıldı' in message and '2' in message
    assert err({'max_cron': 2}, 'cron', 1) is None
    assert err(effective_limits({'max_cron': 2}, {'max_cron': 1}), 'cron', 2) is None


def test_violations_cover_count_keys():
    usage = {**USAGE, 'cron': 5, 'apps': 2, 'ftp_users': 0}
    assert subscription_api._violations(usage, BASE) == []  # unlimited counts
    found = subscription_api._violations(usage, {**BASE, 'max_cron': 3, 'max_apps': 2})
    assert found == [{'limit': 'max_cron', 'resource': 'cron', 'current': 5, 'max': 3}]
    # an add-on lifts the overage away
    assert subscription_api._violations(
        usage, effective_limits({**BASE, 'max_cron': 3}, {'max_cron': 2})) == []


# ----------------------------------------------- quota.py uses the resolver
class FakeDB:
    def __init__(self, row):
        self.row = row
        self.sql = []

    def execute(self, sql, params=()):
        self.sql.append(sql)
        return self

    def fetchone(self):
        return self.row


def test_pool_state_uses_effective_disk_limit(monkeypatch):
    monkeypatch.setattr(quota, 'disk_usage', lambda db, sid, ttl=None: (600 * MB, 'quota'))
    db = FakeDB({'id': 'sub', 'limits': {'max_disk_mb': 512}, 'addon_limits': {'max_disk_mb': 512},
                 'quota_project': 10001, 'quota_applied_at': None, 'quota_error': None,
                 'status': 'active'})
    state = quota.pool_state(db, 'sub')
    assert state['limit_mb'] == 1024 and state['hard_bytes'] == quota.hard_limit_mb(1024) * MB
    assert 'addon_limits' in db.sql[0]


def test_apply_subscription_sets_kernel_limit_from_effective(monkeypatch):
    calls = []
    db = FakeDB({'id': 'sub', 'limits': {'max_disk_mb': 512}, 'addon_limits': {'max_disk_mb': 1024},
                 'status': 'active', 'quota_applied_at': 'x', 'quota_error': None})
    monkeypatch.setattr(quota, 'ensure_project', lambda db, sid: 10001)
    monkeypatch.setattr(quota, 'limit', lambda project, hard, inodes: calls.append(hard) or {'status': 'ok'})
    monkeypatch.setattr(quota, 'assign', lambda project, paths: {'status': 'ok'})

    class Conn:
        def __enter__(self):
            return db

        def __exit__(self, *exc):
            return False
    quota.apply_subscription(lambda: Conn(), 'sub', retag=False)
    assert calls == [quota.hard_limit_mb(1536)]


def test_every_limit_reader_resolves_through_limits_core():
    """Guard: modules that gate or display subscription limits read
    addon_limits (the add-on sum) next to limits."""
    root = Path(__file__).resolve().parents[1]
    for name in ('quota.py', 'db_api.py', 'mail_domain_api.py',
                 'wordpress_api.py', 'customer_api.py', 'reseller_api.py', 'cron_api.py',
                 'notifications.py', 'backup_helper.py'):
        text = (root / name).read_text()
        assert 'addon_limits' in text, name
    sub = (root / 'subscription_api.py').read_text()
    assert "limit_int(sub['limits']" not in sub


def test_migration_067_keeps_existing_subscriptions():
    sql = (Path(__file__).resolve().parents[1] / 'migrations' / '067_addons_count_limits.sql').read_text()
    assert "addon_limits jsonb NOT NULL DEFAULT '{}'" in sql
    assert 'UPDATE subscriptions' not in sql and 'UPDATE service_plans' not in sql
    assert 'INSERT INTO schema_migrations(version) VALUES (67)' in sql


# ------------------------------------------------------------------ static UI
def test_static_ui_wiring():
    static = Path(__file__).resolve().parents[1] / 'static'
    index = (static / 'index.html').read_text()
    assert '/ui/views/addons.js' in index
    view = (static / 'views' / 'addons.js').read_text()
    for needle in ('Ek paketler', 'Kotaya yaklaşan abonelikler', 'Yine de geçir',
                   '/subscription-reports/near-quota', 'usage_over_limits', 'force'):
        assert needle in view
    assert 'style=' not in view and 'onclick="' not in view
    root = Path(__file__).resolve().parents[1]
    assert "'addons.js'" in (root / 'browser.py').read_text()
    deploy = (root.parents[1] / 'ops' / 'deploy-control-api.sh').read_text()
    assert 'static/views/addons.js' in deploy and 'services/control-api/limits_core.py' in deploy
    app = (static / 'app.js').read_text()
    for needle in ('UI_PLAN_COUNT_FIELDS', "'max_cron'", "'max_apps'", "'max_ftp_users'",
                   'sub-addons-host', 'plan-addons-host', 'KatmanAddons'):
        assert needle in app


# ------------------------------------------------------------------ DB tests
def root_post(client, headers, path, body):
    return client.post(path, headers=headers['root'], json=body)


def make_addon(client, headers, key, limits, **extra):
    response = root_post(client, headers, '/service-addons',
                         {'key': key, 'name': key, 'limits': limits, **extra})
    assert response.status_code == 201, response.text
    return response.json()


def test_addon_attach_raises_effective_limits_and_quota(subs):
    client, headers, dsn, _ = subs
    body = create_sub(client, headers['root'])
    make_addon(client, headers, 'site-1', {'max_sites': 1})
    make_addon(client, headers, 'disk-5g', {'max_disk_mb': 5120})
    assert client.post('/service-addons', headers=headers['r1'], json={
        'name': 'x', 'limits': {'max_sites': 1}}).status_code == 403
    assert root_post(client, headers, '/service-addons',
                     {'name': 'bad', 'limits': {'bogus': 1}}).status_code == 422
    out = root_post(client, headers, '/subscriptions/' + body['id'] + '/addons',
                    {'addon_key': 'site-1', 'quantity': 2})
    assert out.status_code == 200, out.text
    root_post(client, headers, '/subscriptions/' + body['id'] + '/addons',
              {'addon_key': 'disk-5g', 'quantity': 1})
    detail = client.get('/subscriptions/' + body['id'], headers=headers['root']).json()
    assert detail['limits']['max_sites'] == 3 and detail['base_limits']['max_sites'] == 1
    assert detail['limits']['max_disk_mb'] == 512 + 5120
    assert detail['addon_limits'] == {'max_sites': 2, 'max_disk_mb': 5120}
    with connect(dsn) as db:
        pool = quota.pool_state(db, body['id'])
    assert pool['limit_mb'] == 512 + 5120
    # reseller may not attach (plan changes are superadmin-only)
    assert client.post('/subscriptions/' + body['id'] + '/addons', headers=headers['r1'],
                       json={'addon_key': 'site-1'}).status_code == 403
    # customer sees the list of its own subscription
    listed = client.get('/subscriptions/' + body['id'] + '/addons', headers=headers['c1']).json()
    assert {a['addon_key'] for a in listed['addons']} == {'site-1', 'disk-5g'}
    # an attached add-on cannot be deleted
    assert client.delete('/service-addons/site-1', headers=headers['root']).status_code == 409


def test_addon_opens_container_app_slot(subs):
    client, headers, dsn, _ = subs
    body = small_sub(client, headers['root'])
    assert client.patch('/subscriptions/' + body['id'], headers=headers['root'],
                        json={'limits_override': {'max_apps': 0}}).status_code == 200
    refused = create_domain(client, headers['root'], body['id'], 'node.example.test',
                            runtime='node')
    assert refused.status_code == 409 and 'hakkı yok' in refused.json()['detail']
    # the PHP primary site does not count as an app
    cap = client.get('/subscriptions/' + body['id'] + '/capacity', headers=headers['root']).json()
    assert cap['counts']['apps'] == {'key': 'max_apps', 'used': 0, 'limit': 0, 'unlimited': False,
                                     'remaining': 0, 'allowed': False}
    make_addon(client, headers, 'app-1', {'max_apps': 1})
    root_post(client, headers, '/subscriptions/' + body['id'] + '/addons', {'addon_key': 'app-1'})
    assert create_domain(client, headers['root'], body['id'], 'node.example.test',
                         runtime='node').status_code == 201
    with connect(dsn) as db:
        used = subscription_api.count_usage(db, body['id'], 'apps')
        limits = row_limits(db.execute('SELECT limits,addon_limits FROM subscriptions WHERE id=%s',
                                       (body['id'],)).fetchone())
    assert used == 1 and 'sınırına ulaşıldı' in subscription_api.count_limit_error(limits, 'apps', used)
    settle(client, headers['root'])
    # detaching would leave 1 app over a limit of 0: refused with the list ...
    refused = client.delete('/subscriptions/' + body['id'] + '/addons/app-1',
                            headers=headers['root'])
    assert refused.status_code == 409
    detail = refused.json()['detail']
    assert detail['code'] == 'usage_over_limits' and detail['force_allowed'] is True
    assert detail['violations'] == [{'limit': 'max_apps', 'resource': 'apps',
                                     'current': 1, 'max': 0}]
    # ... and forced: nothing deleted, event logged
    forced = client.delete('/subscriptions/' + body['id'] + '/addons/app-1?force=true',
                           headers=headers['root'])
    assert forced.status_code == 200, forced.text
    with connect(dsn) as db:
        apps = db.execute("SELECT count(*) AS n FROM sites WHERE subscription_id=%s"
                          " AND kind='node'", (body['id'],)).fetchone()['n']
        events = db.execute("SELECT detail FROM subscription_events WHERE subscription_id=%s"
                            " AND event='subscription.limits-forced'", (body['id'],)).fetchall()
    assert apps == 1 and len(events) == 1
    assert events[0]['detail']['reason'] == 'addon-detach'


def test_cron_limit_enforced_per_subscription(subs):
    client, headers, _, _ = subs
    body = create_sub(client, headers['root'], hostname='cron.example.test')
    settle(client, headers['root'])
    client.app.state.cron_helper = lambda *a: True
    client.patch('/subscriptions/' + body['id'], headers=headers['root'],
                 json={'limits_override': {'max_cron': 1}})
    job = {'kind': 'url', 'schedule': '@daily', 'host': 'cron.example.test', 'target': '/'}
    assert client.post('/sites/' + body['site_id'] + '/cron', headers=headers['c1'],
                       json=job).status_code == 201
    refused = client.post('/sites/' + body['site_id'] + '/cron', headers=headers['c1'], json=job)
    assert refused.status_code == 409
    assert 'Zamanlanmış görev sınırına ulaşıldı' in refused.json()['detail']
    listed = client.get('/subscriptions/' + body['id'] + '/cron', headers=headers['c1']).json()
    assert listed['plan_limit'] == {'used': 1, 'limit': 1}
    # clearing the override (null) makes it unlimited again
    assert client.patch('/subscriptions/' + body['id'], headers=headers['root'],
                        json={'limits_override': {'max_cron': None}}).status_code == 200
    assert client.post('/sites/' + body['site_id'] + '/cron', headers=headers['c1'],
                       json=job).status_code == 201


def test_downgrade_plan_change_force_and_event(subs):
    client, headers, dsn, _ = subs
    body = small_sub(client, headers['root'])
    # one addon fills the 512 MB test admission envelope (two small sites)
    assert create_domain(client, headers['root'], body['id'],
                         'a0.example.test').status_code == 201
    refused = client.patch('/subscriptions/' + body['id'], headers=headers['root'],
                           json={'plan_key': 'micro'})
    assert refused.status_code == 409
    resources = {v['resource'] for v in refused.json()['detail']['violations']}
    assert {'sites', 'addon'} <= resources
    forced = client.patch('/subscriptions/' + body['id'], headers=headers['root'],
                          json={'plan_key': 'micro', 'force': True})
    assert forced.status_code == 200 and forced.json()['plan_key'] == 'micro'
    with connect(dsn) as db:
        sites = db.execute('SELECT count(*) AS n FROM sites WHERE subscription_id=%s',
                           (body['id'],)).fetchone()['n']
        event = db.execute("SELECT detail FROM subscription_events WHERE subscription_id=%s"
                           " AND event='subscription.limits-forced'", (body['id'],)).fetchone()
    assert sites == 2 and event['detail']['reason'] == 'plan-change'
    # new additions stay blocked
    assert create_domain(client, headers['root'], body['id'],
                         'a9.example.test').status_code == 422


def test_existing_subscription_effective_limits_unchanged(subs):
    client, headers, dsn, _ = subs
    body = create_sub(client, headers['root'])
    with connect(dsn) as db:
        row = db.execute('SELECT limits,addon_limits FROM subscriptions WHERE id=%s',
                         (body['id'],)).fetchone()
    assert row['addon_limits'] == {} and row_limits(row) == row['limits']
    detail = client.get('/subscriptions/' + body['id'], headers=headers['root']).json()
    assert detail['limits'] == detail['base_limits']
    cap = client.get('/subscriptions/' + body['id'] + '/capacity', headers=headers['root']).json()
    assert cap['counts']['apps']['unlimited'] and cap['counts']['cron']['unlimited']


def test_near_quota_report_scoped_and_sorted(subs):
    client, headers, _, _ = subs
    one = small_sub(client, headers['root'], hostname='near.example.test')
    other = create_sub(client, headers['root'], hostname='far.example.test', owner='u-c2')
    # near: 1 of 4 sites -> override max_sites to 1 puts it at 100 %
    client.patch('/subscriptions/' + one['id'], headers=headers['root'],
                 json={'limits_override': {'max_sites': 1}})
    report = client.get('/subscription-reports/near-quota', headers=headers['root']).json()
    ids = [item['subscription_id'] for item in report['subscriptions']]
    assert one['id'] in ids
    first = next(item for item in report['subscriptions'] if item['subscription_id'] == one['id'])
    assert first['resources'][0]['resource'] == 'sites' and first['worst_percent'] == 100.0
    assert report['subscriptions'][0]['worst_percent'] >= report['subscriptions'][-1]['worst_percent']
    # micro has max_sites=1 with one site: also 100 %, but it belongs to reseller r2
    r1 = client.get('/subscription-reports/near-quota', headers=headers['r1']).json()
    assert other['id'] not in [item['subscription_id'] for item in r1['subscriptions']]
    assert one['id'] in [item['subscription_id'] for item in r1['subscriptions']]
    r2 = client.get('/subscription-reports/near-quota', headers=headers['r2']).json()
    assert one['id'] not in [item['subscription_id'] for item in r2['subscriptions']]
    assert client.get('/subscription-reports/near-quota',
                      headers=headers['c1']).status_code == 403


def test_addon_price_lines_on_renewal(subs):
    client, headers, dsn, _ = subs
    body = create_sub(client, headers['root'])
    make_addon(client, headers, 'disk-paid', {'max_disk_mb': 1024}, price='25.50', currency='TRY')
    root_post(client, headers, '/subscriptions/' + body['id'] + '/addons',
              {'addon_key': 'disk-paid', 'quantity': 2})
    with connect(dsn) as db:
        import billing_api
        lines, skipped = billing_api.addon_lines(db, body['id'], 'TRY', 'monthly')
        yearly, _ = billing_api.addon_lines(db, body['id'], 'TRY', 'yearly')
    assert [(item['quantity'], str(item['unit_price']), str(item['amount'])) for item in lines] \
        == [(2, '25.50', '51.00')]
    assert str(yearly[0]['unit_price']) == '306.00'
    assert 'disk-paid' not in skipped
    assert json.dumps([item['description'] for item in lines]).count('Ek paket') == 1
