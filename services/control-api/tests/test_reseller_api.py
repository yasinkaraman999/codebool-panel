"""Reseller overview: pure aggregation helpers and the scoped list/detail routes."""
from datetime import datetime, timezone

import reseller_api
from database import connect
from tests.test_subscription_api import create_sub, settle, subs  # noqa: F401


def row(**extra):
    base = {'id': 'u-r1', 'username': 'r1', 'enabled': True,
            'created_at': datetime(2026, 12, 1, tzinfo=timezone.utc),
            'contact_name': None, 'company': None, 'email': None, 'phone': None, 'note': None,
            'has_quota': True, 'q_customers': 10, 'q_sites': 20, 'q_ram': 2048, 'q_cpu': 2000,
            'customer_count': 3, 'site_count': 2, 'ram_used': 512, 'cpu_used': 500,
            'subscription_count': 2, 'domain_count': 4}
    base.update(extra)
    return base


def test_rollup_disk_sums_per_reseller_and_unlimited_wins():
    owners = {'c1': 'r1', 'c2': 'r1', 'c3': 'r2', 'orphan': None}
    totals = {'c1': (100, 50, False), 'c2': (20, 0, True), 'c3': (7, 10, False),
              'orphan': (999, 1, False), 'unknown': (5, 5, False)}
    out = reseller_api.rollup_disk(owners, totals)
    assert out == {'r1': (120, 50, True), 'r2': (7, 10, False)}


def test_reseller_out_shape_matches_quota_usage_keys():
    out = reseller_api.reseller_out(row(), (1024, 500, False))
    assert out['limits'] == {'max_customers': 10, 'max_sites': 20, 'ram_mb': 2048, 'cpu_millis': 2000}
    assert out['usage'] == {'max_customers': 3, 'max_sites': 2, 'ram_mb': 512, 'cpu_millis': 500}
    assert (out['customers'], out['sites'], out['subscriptions'], out['domains']) == (3, 2, 2, 4)
    assert out['disk_used_bytes'] == 1024 and out['disk_limit_mb'] == 500 and not out['disk_unlimited']
    assert out['created_at'].startswith('2026-12-01')


def test_totals_of_sums_items():
    items = [reseller_api.reseller_out(row(), (10, 0, True)),
             reseller_api.reseller_out(row(id='u-r2', username='r2', enabled=False,
                                           customer_count=1, site_count=0), (5, 0, True))]
    totals = reseller_api.totals_of(items)
    assert totals['resellers'] == 2 and totals['active'] == 1
    assert totals['customers'] == 4 and totals['sites'] == 2 and totals['subscriptions'] == 4
    assert totals['disk_used_bytes'] == 15
    assert totals['limits']['max_customers'] == 20 and totals['usage']['max_customers'] == 4
    assert reseller_api.totals_of([])['resellers'] == 0


def test_list_requires_superadmin_and_counts(subs):
    client, headers, dsn, _ = subs
    create_sub(client, headers['root'], hostname='alpha.example.test', owner='u-c1')
    assert client.get('/resellers', headers=headers['r1']).status_code == 403
    assert client.get('/resellers', headers=headers['c1']).status_code == 403
    body = client.get('/resellers', headers=headers['root']).json()
    by_name = {item['username']: item for item in body['resellers']}
    assert set(by_name) == {'r1', 'r2'}
    r1 = by_name['r1']
    assert (r1['customers'], r1['subscriptions'], r1['domains']) == (1, 1, 1)
    assert r1['limits']['ram_mb'] == 4096
    assert r1['usage']['max_customers'] == 1
    assert by_name['r2']['subscriptions'] == 0
    assert body['totals']['resellers'] == 2 and body['totals']['subscriptions'] == 1
    # usage equals what the quota endpoint enforces
    quota = client.get('/resellers/u-r1/quota', headers=headers['root']).json()
    assert quota['usage'] == r1['usage']


def test_detail_scope_and_lists(subs):
    client, headers, dsn, _ = subs
    create_sub(client, headers['root'], hostname='beta.example.test', owner='u-c1')
    settle(client, headers['root'])
    own = client.get('/resellers/u-r1', headers=headers['r1'])
    assert own.status_code == 200, own.text
    data = own.json()
    assert [c['username'] for c in data['customer_list']] == ['c1']
    assert [s['primary_hostname'] for s in data['subscription_list']] == ['beta.example.test']
    assert data['subscription_list'][0]['customer_username'] == 'c1'
    assert client.get('/resellers/u-r1', headers=headers['r2']).status_code == 404
    assert client.get('/resellers/u-r1', headers=headers['c1']).status_code == 404
    assert client.get('/resellers/u-c1', headers=headers['root']).status_code == 404
    assert client.get('/resellers/u-root', headers=headers['root']).status_code == 404


def test_deleted_reseller_is_hidden(subs):
    client, headers, dsn, _ = subs
    with connect(dsn) as db:
        db.execute("UPDATE users SET deleted_at=now() WHERE id='u-r2'")
    names = [r['username'] for r in client.get('/resellers', headers=headers['root']).json()['resellers']]
    assert names == ['r1']
    assert client.get('/resellers/u-r2', headers=headers['root']).status_code == 404
