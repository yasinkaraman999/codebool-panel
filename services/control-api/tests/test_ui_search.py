"""Command palette search (GET /ui/search) and task bar feed
(GET /ui/operations/active): ownership scoping.

The DB half is skipped unless CONTROL_TEST_DATABASE_URL points at an isolated
*_test database (VM katman_verify_test). It seeds two resellers with one
customer each plus a direct customer and proves that no caller ever receives
another tenant's domain, subscription, customer, mailbox, database or
operation. The fake-DB half runs everywhere and pins the SQL scoping
parameters so a refactor that drops a tenant filter fails locally too.
"""
import json
from contextlib import nullcontext
from uuid import uuid4

import pytest
from database import connect
from test_identity import auth  # noqa: F401 - fixture re-export
import ui_api

CRYPT = '{SHA512-CRYPT}$6$abcdefgh$' + 'a' * 86


# ------------------------------------------------------------------ fake DB

class _Result:
    def fetchall(self):
        return []


class FakeDB:
    def __init__(self):
        self.calls = []

    def execute(self, sql, params=()):
        self.calls.append((sql, tuple(params)))
        return _Result()


def test_tenant_scope_rules():
    assert ui_api.tenant_scope({'role': 'superadmin', 'id': 'a'})[0] == 'TRUE'
    assert ui_api.tenant_scope({'role': 'superadmin', 'legacy': True, 'id': None})[2] == 'TRUE'
    sub, sub_p, site, site_p = ui_api.tenant_scope({'role': 'reseller', 'id': 'r1'})
    assert sub == 'sub.reseller_id=%s' and sub_p == ('r1',)
    assert 'reseller_id=%s' in site and site_p == ('r1',)
    sub, sub_p, site, site_p = ui_api.tenant_scope({'role': 'customer', 'id': 'c1'})
    assert sub == 'sub.owner_user_id=%s' and sub_p == ('c1',)
    assert site == 's.owner_id=%s' and site_p == ('c1',)
    # An unknown role or a user row without id never inherits a wider view.
    assert ui_api.tenant_scope({'role': 'auditor', 'id': 'x'}) == ('FALSE', (), 'FALSE', ())
    assert ui_api.tenant_scope({'role': 'customer', 'id': None}) == ('FALSE', (), 'FALSE', ())


def test_search_short_query_runs_no_sql():
    db = FakeDB()
    assert ui_api.search_groups(db, {'role': 'superadmin', 'id': 'a'}, ' a ') == []
    assert db.calls == []


def test_customer_search_queries_are_all_owner_scoped():
    db = FakeDB()
    ui_api.search_groups(db, {'role': 'customer', 'id': 'cust-1'}, 'example')
    assert db.calls, 'no query ran'
    for sql, params in db.calls:
        assert 'cust-1' in params, sql
        # Customers and resellers are never searched for a customer.
        assert "u.role='customer'" not in sql and "u.role='reseller'" not in sql


def test_reseller_search_scopes_every_group_and_skips_resellers():
    db = FakeDB()
    ui_api.search_groups(db, {'role': 'reseller', 'id': 'res-1'}, 'example')
    for sql, params in db.calls:
        assert 'res-1' in params, sql
        assert "u.role='reseller'" not in sql
    assert any("u.role='customer'" in sql and 'u.reseller_id=%s' in sql for sql, _ in db.calls)


def test_like_pattern_is_escaped():
    db = FakeDB()
    ui_api.search_groups(db, {'role': 'superadmin', 'id': 'a'}, '50%_off')
    assert any('%50\\%\\_off%' in params for _, params in db.calls)


def test_active_operations_scoped_for_tenants():
    for role, uid in (('customer', 'cust-1'), ('reseller', 'res-1')):
        db = FakeDB()
        assert ui_api.active_operations(db, {'role': role, 'id': uid}) == ([], [])
        assert len(db.calls) == 4
        for sql, params in db.calls:
            assert uid in params, sql
    db = FakeDB()
    assert ui_api.active_operations(db, {'role': 'auditor', 'id': 'x'}) == ([], [])
    assert db.calls == []


# ------------------------------------------------------------------ DB half

def _tenant(db, owner, reseller, host, site, dbname, mailbox):
    limits = db.execute("SELECT limits FROM service_plans WHERE key='micro'").fetchone()['limits']
    sub = str(uuid4())
    db.execute("INSERT INTO subscriptions(id,owner_user_id,reseller_id,plan_key,limits,hosting_kind)"
               " VALUES(%s,%s,%s,'micro',%s,'standard')", (sub, owner, reseller, json.dumps(limits)))
    db.execute("INSERT INTO sites(id,domain,runtime,owner_id,ram_mb,cpu_millis,kind,profile,state,"
               "subscription_id) VALUES(%s,%s,'docker',%s,128,250,'php','micro','ready',%s)",
               (site, host, owner, sub))
    dom = db.execute("INSERT INTO domains(subscription_id,hostname,kind,status,site_id)"
                     " VALUES(%s,%s,'primary','active',%s) RETURNING id", (sub, host, site)).fetchone()['id']
    db.execute('UPDATE subscriptions SET primary_domain_id=%s WHERE id=%s', (dom, sub))
    db.execute("INSERT INTO site_databases(site_id,name,username,status) VALUES(%s,%s,%s,'ready')",
               (site, dbname, dbname + '-u'))
    md = db.execute('INSERT INTO mail_domains(site_id,domain) VALUES(%s,%s) RETURNING id',
                    (site, host)).fetchone()['id']
    db.execute('INSERT INTO mailboxes(domain_id,local_part,password_crypt) VALUES(%s,%s,%s)',
               (md, mailbox, CRYPT))
    return sub, str(dom)


def seed(client, admin, user):
    r1 = user('srch-r1', 'reseller')
    r2 = user('srch-r2', 'reseller')
    for r in (r1, r2):
        assert client.put('/resellers/' + r['id'] + '/quota', headers=admin,
                          json={'max_customers': 3, 'max_sites': 3,
                                'ram_mb': 512, 'cpu_millis': 1000}).status_code == 200
    a = user('srch-alpha', 'customer', r1['id'])
    b = user('srch-bravo', 'customer', r2['id'])
    return r1, r2, a, b


def flat(body):
    return {(g['key'], item['label']) for g in body['groups'] for item in g['items']}


def test_search_never_leaks_across_tenants(auth):  # noqa: F811
    client, admin, login, user, password, dsn = auth
    r1, r2, a, b = seed(client, admin, user)
    with connect(dsn) as db:
        sub_a, dom_a = _tenant(db, a['id'], r1['id'], 'zeta-alpha.test', 'site-' + uuid4().hex[:8],
                               'zetaalpha', 'zeta-alpha')
        sub_b, dom_b = _tenant(db, b['id'], r2['id'], 'zeta-bravo.test', 'site-' + uuid4().hex[:8],
                               'zetabravo', 'zeta-bravo')
    with nullcontext(client) as app:
        # Anonymous: rejected (401, or 400 from the browser-host guard).
        assert app.get('/ui/search?q=zeta').status_code in (400, 401)

        everything = flat(app.get('/ui/search?q=zeta', headers=admin).json())
        assert ('domains', 'zeta-alpha.test') in everything
        assert ('domains', 'zeta-bravo.test') in everything
        assert ('databases', 'zetabravo') in everything
        assert ('mailboxes', 'zeta-bravo@zeta-bravo.test') in everything
        assert ('resellers', 'srch-r2') in flat(app.get('/ui/search?q=srch-r', headers=admin).json())

        alpha = app.get('/ui/search?q=zeta', headers=login('srch-alpha')).json()
        got = flat(alpha)
        assert ('domains', 'zeta-alpha.test') in got
        assert ('subscriptions', 'zeta-alpha.test') in got
        assert ('databases', 'zetaalpha') in got
        assert ('mailboxes', 'zeta-alpha@zeta-alpha.test') in got
        text = json.dumps(alpha)
        for foreign in ('bravo', sub_b, dom_b, b['id'], 'srch-r2'):
            assert foreign not in text, foreign
        keys = {g['key'] for g in alpha['groups']}
        assert 'customers' not in keys and 'resellers' not in keys
        # Searching the other tenant's names directly returns nothing.
        assert app.get('/ui/search?q=bravo', headers=login('srch-alpha')).json()['groups'] == []
        assert app.get('/ui/search?q=srch', headers=login('srch-alpha')).json()['groups'] == []

        bravo = json.dumps(app.get('/ui/search?q=zeta', headers=login('srch-bravo')).json())
        assert 'alpha' not in bravo and sub_a not in bravo and dom_a not in bravo

        res1 = app.get('/ui/search?q=zeta', headers=login('srch-r1')).json()
        got = flat(res1)
        assert ('domains', 'zeta-alpha.test') in got and ('databases', 'zetaalpha') in got
        assert 'bravo' not in json.dumps(res1)
        cust = flat(app.get('/ui/search?q=srch', headers=login('srch-r1')).json())
        assert ('customers', 'srch-alpha') in cust
        assert ('customers', 'srch-bravo') not in cust
        assert not any(k == 'resellers' for k, _ in cust)

        # Route targets carry the owner's ids so the palette can open details.
        dom = next(i for g in alpha['groups'] if g['key'] == 'domains' for i in g['items'])
        assert dom['route'] == {'page': 'domains', 'id': dom_a}
        mbox = next(i for g in alpha['groups'] if g['key'] == 'mailboxes' for i in g['items'])
        assert mbox['route'] == {'page': 'domains', 'id': dom_a, 'tab': 'mail'}
        dbi = next(i for g in alpha['groups'] if g['key'] == 'databases' for i in g['items'])
        assert dbi['route'] == {'page': 'subscriptions', 'id': sub_a, 'tab': 'databases'}

        short = app.get('/ui/search?q=z', headers=admin).json()
        assert short['groups'] == [] and short['min_chars'] == 2
        assert app.get('/ui/search?q=zeta&limit=99', headers=admin).status_code == 422
        assert app.get('/ui/search?q=' + 'x' * 65, headers=admin).status_code == 422


def test_search_limits_each_group(auth):  # noqa: F811
    client, admin, login, user, password, dsn = auth
    r1, r2, a, b = seed(client, admin, user)
    with connect(dsn) as db:
        for i in range(4):
            _tenant(db, a['id'], r1['id'], 'lim%d-host.test' % i, 'site-' + uuid4().hex[:8],
                    'limdb%d' % i, 'lim%d' % i)
    with nullcontext(client) as app:
        body = app.get('/ui/search?q=lim&limit=2', headers=login('srch-alpha')).json()
        domains = next(g for g in body['groups'] if g['key'] == 'domains')
        assert len(domains['items']) == 2 and domains['more'] is True


def test_active_operations_scoped_and_reports_recent(auth):  # noqa: F811
    client, admin, login, user, password, dsn = auth
    r1, r2, a, b = seed(client, admin, user)
    with connect(dsn) as db:
        site_a, site_b = 'site-' + uuid4().hex[:8], 'site-' + uuid4().hex[:8]
        _, dom_a = _tenant(db, a['id'], r1['id'], 'ops-alpha.test', site_a, 'opsalpha', 'ops')
        _tenant(db, b['id'], r2['id'], 'ops-bravo.test', site_b, 'opsbravo', 'ops')
        run_a, run_b, done_a, old_a = (str(uuid4()) for _ in range(4))
        db.execute("INSERT INTO jobs(id,operation,status,actor_id,site_id) VALUES"
                   "(%s,'backup-run','running',%s,%s),(%s,'backup-run','running',%s,%s)",
                   (run_a, a['id'], site_a, run_b, b['id'], site_b))
        db.execute("INSERT INTO jobs(id,operation,status,actor_id,site_id,result,updated_at)"
                   " VALUES(%s,'create-database','failed',%s,%s,%s,now())",
                   (done_a, a['id'], site_a, json.dumps({'error': 'disk full'})))
        # Stale and long-finished rows stay out of the feed.
        db.execute("INSERT INTO jobs(id,operation,status,actor_id,site_id,created_at,updated_at)"
                   " VALUES(%s,'provision-site','succeeded',%s,%s,now()-interval '2 days',"
                   " now()-interval '2 days')", (old_a, a['id'], site_a))
        db.execute("INSERT INTO wp_operations(site_id,type,status) VALUES(%s,'update','running')",
                   (site_b,))
    with nullcontext(client) as app:
        assert app.get('/ui/operations/active').status_code in (400, 401)

        body = app.get('/ui/operations/active', headers=login('srch-alpha')).json()
        assert [i['id'] for i in body['active']] == ['job:' + run_a]
        assert body['count'] == 1 and body['poll_s'] == 5
        item = body['active'][0]
        assert item['state'] == 'running' and item['title'] == 'Yedek alma'
        assert item['route'] == {'page': 'domains', 'id': dom_a}
        recent = {i['id']: i for i in body['recent']}
        assert list(recent) == ['job:' + done_a]
        assert recent['job:' + done_a]['state'] == 'failed'
        assert recent['job:' + done_a]['error'] == 'disk full'
        text = json.dumps(body)
        assert run_b not in text and 'bravo' not in text and 'wp:' not in text

        res2 = app.get('/ui/operations/active', headers=login('srch-r2')).json()
        ids = {i['id'] for i in res2['active']}
        assert 'job:' + run_b in ids and any(i.startswith('wp:') for i in ids)
        assert run_a not in json.dumps(res2) and done_a not in json.dumps(res2)

        res1 = app.get('/ui/operations/active', headers=login('srch-r1')).json()
        assert {i['id'] for i in res1['active']} == {'job:' + run_a}

        everything = app.get('/ui/operations/active', headers=admin).json()
        ids = {i['id'] for i in everything['active']}
        assert {'job:' + run_a, 'job:' + run_b} <= ids
        assert 'job:' + old_a not in json.dumps(everything)


def test_active_operations_idle_poll_hint(auth):  # noqa: F811
    client, admin, login, user, password, dsn = auth
    customer = user('srch-idle', 'customer')
    with nullcontext(client) as app:
        body = app.get('/ui/operations/active', headers=login('srch-idle')).json()
        assert body['active'] == [] and body['count'] == 0 and body['poll_s'] == 30
        assert customer['id']
