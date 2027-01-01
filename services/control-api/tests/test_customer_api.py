"""Customer pages: scoped list/detail, contact edit, full delete (soft row)."""
import psycopg
import pytest
from database import connect
from tests.test_subscription_api import create_sub, create_domain, settle, subs  # noqa: F401


def test_list_is_scoped_and_counts(subs):
    client, headers, dsn, _ = subs
    create_sub(client, headers['root'], hostname='alpha.example.test', owner='u-c1')
    root = client.get('/customers', headers=headers['root']).json()['customers']
    assert {c['username'] for c in root} == {'c1', 'c2'}
    c1 = next(c for c in root if c['username'] == 'c1')
    assert c1['subscriptions'] == 1 and c1['domains'] == 1
    assert c1['primary_hostnames'] == ['alpha.example.test']
    assert c1['reseller_username'] == 'r1'
    mine = client.get('/customers', headers=headers['r1']).json()['customers']
    assert [c['username'] for c in mine] == ['c1']
    assert client.get('/customers', headers=headers['c1']).status_code == 403
    # search by domain
    found = client.get('/customers?q=alpha', headers=headers['root']).json()['customers']
    assert [c['username'] for c in found] == ['c1']


def test_detail_lists_subscriptions_and_domains(subs):
    client, headers, dsn, _ = subs
    sub = create_sub(client, headers['root'], hostname='beta.example.test', owner='u-c1', plan='small')
    settle(client, headers['root'])
    assert create_domain(client, headers['root'], sub['id'], 'addon.example.test').status_code == 201
    settle(client, headers['root'])
    data = client.get('/customers/u-c1', headers=headers['root']).json()
    assert [s['primary_hostname'] for s in data['subscription_list']] == ['beta.example.test']
    assert [d['hostname'] for d in data['domain_list']] == ['beta.example.test', 'addon.example.test']
    assert client.get('/customers/u-c1', headers=headers['r2']).status_code == 404
    assert client.get('/customers/u-r1', headers=headers['root']).status_code == 404


def test_contact_update_and_validation(subs):
    client, headers, dsn, _ = subs
    ok = client.patch('/customers/u-c1', headers=headers['r1'], json={
        'contact_name': ' Kafkas Börek ', 'company': 'Kafkas', 'email': 'Info@Example.COM',
        'phone': '+90 (262) 555 00 00', 'note': 'satır1\nsatır2'})
    assert ok.status_code == 200, ok.text
    body = ok.json()
    assert body['contact_name'] == 'Kafkas Börek' and body['email'] == 'info@example.com'
    assert client.patch('/customers/u-c1', headers=headers['root'],
                        json={'email': 'not-an-email'}).status_code == 422
    assert client.patch('/customers/u-c1', headers=headers['root'],
                        json={'phone': 'abc'}).status_code == 422
    assert client.patch('/customers/u-c1', headers=headers['root'],
                        json={'company': 'a\nb'}).status_code == 422
    assert client.patch('/customers/u-c1', headers=headers['root'],
                        json={'role': 'superadmin'}).status_code == 422
    cleared = client.patch('/customers/u-c1', headers=headers['root'], json={'email': ''})
    assert cleared.json()['email'] is None
    assert client.patch('/customers/u-c1', headers=headers['r2'],
                        json={'company': 'x'}).status_code == 404
    assert client.patch('/customers/u-c1', headers=headers['c1'],
                        json={'company': 'x'}).status_code == 403


def test_email_is_unique_across_accounts_case_insensitive(subs):
    client, headers, dsn, _ = subs
    first = client.patch('/customers/u-c1', headers=headers['root'], json={'email': 'tek@example.com'})
    assert first.status_code == 200, first.text
    taken = client.patch('/customers/u-c2', headers=headers['root'], json={'email': 'TEK@example.com'})
    assert taken.status_code == 409
    assert 'u-c1' not in taken.text and 'tek@' not in taken.text.lower()
    # Re-saving the same address on its own account is not a conflict.
    again = client.patch('/customers/u-c1', headers=headers['root'], json={'email': 'tek@example.com'})
    assert again.status_code == 200
    with psycopg.connect(dsn) as db:
        with pytest.raises(psycopg.errors.UniqueViolation):
            db.execute("UPDATE users SET email='Tek@Example.com' WHERE id='u-c2'")


def test_disable_revokes_sessions(subs):
    client, headers, dsn, _ = subs
    assert client.get('/auth/me', headers=headers['c1']).status_code == 200
    off = client.patch('/customers/u-c1', headers=headers['root'], json={'enabled': False})
    assert off.status_code == 200 and off.json()['enabled'] is False
    assert client.get('/auth/me', headers=headers['c1']).status_code == 401


def test_delete_customer_destroys_everything(subs):
    client, headers, dsn, _ = subs
    sub = create_sub(client, headers['root'], hostname='gamma.example.test', owner='u-c1')
    settle(client, headers['root'])
    # reseller may not delete; confirmation must match the username
    assert client.delete('/customers/u-c1?confirm=c1', headers=headers['r1']).status_code == 403
    assert client.delete('/customers/u-c1?confirm=c2', headers=headers['root']).status_code == 422
    response = client.delete('/customers/u-c1?confirm=c1', headers=headers['root'])
    assert response.status_code == 200, response.text
    assert response.json()['subscriptions'] == ['gamma.example.test']
    with connect(dsn) as db:
        row = db.execute("SELECT * FROM users WHERE id='u-c1'").fetchone()
        assert row['deleted_at'] is not None and not row['enabled']
        assert row['username'] == '~deleted~u-c1'
        assert db.execute('SELECT status FROM subscriptions WHERE id=%s',
                          (sub['id'],)).fetchone()['status'] == 'deleted'
        assert db.execute('SELECT count(*) AS n FROM sessions WHERE user_id=%s',
                          ('u-c1',)).fetchone()['n'] == 0
    assert ('destroy-site', sub['site_id'], None) in client.app.state.site_destroyer.calls
    names = [c['username'] for c in client.get('/customers', headers=headers['root']).json()['customers']]
    assert names == ['c2']
    users = [u['username'] for u in client.get('/users', headers=headers['root']).json()['users']]
    assert 'c1' not in users and '~deleted~u-c1' not in users
    assert client.get('/customers/u-c1', headers=headers['root']).status_code == 404
    # the username is free again
    again = client.post('/users', headers=headers['root'], json={
        'username': 'c1', 'password': 'CorrectHorseBatteryStaple', 'role': 'customer',
        'reseller_id': 'u-r1'})
    assert again.status_code == 201, again.text


def test_subscription_detail_has_hosting_card_data(subs):
    client, headers, dsn, _ = subs
    sub = create_sub(client, headers['root'], hostname='delta.example.test', owner='u-c1')
    settle(client, headers['root'])
    client.patch('/customers/u-c1', headers=headers['root'], json={'contact_name': 'Delta Ltd'})
    data = client.get('/subscriptions/' + sub['id'], headers=headers['root']).json()
    assert data['owner_contact']['contact_name'] == 'Delta Ltd'
    assert data['hosting']['system_user'] == 'ks' + sub['site_id'].replace('-', '')[:18]
    assert 'public_ip' in data['hosting']
    domains = client.get('/subscriptions/' + sub['id'] + '/domains',
                         headers=headers['root']).json()['domains']
    assert domains[0]['php_version'] and 'disk_bytes' in domains[0]
    assert domains[0]['traffic_month_bytes'] == 0 and domains[0]['requests_month'] == 0
    with connect(dsn) as db:
        db.execute("INSERT INTO domain_stats_hourly(domain_id,hour,requests,bytes) VALUES"
                   " (%s,date_trunc('hour',now()),7,5000),"
                   " (%s,date_trunc('month',now())-interval '2 days',3,9999)",
                   (domains[0]['id'], domains[0]['id']))
    domains = client.get('/subscriptions/' + sub['id'] + '/domains',
                         headers=headers['root']).json()['domains']
    assert domains[0]['traffic_month_bytes'] == 5000 and domains[0]['requests_month'] == 7
    traffic = client.get('/subscriptions/' + sub['id'], headers=headers['root']).json()['traffic']
    assert traffic == {'month_bytes': 5000, 'http_bytes': 5000, 'smtp_in_bytes': 0,
                       'smtp_out_bytes': 0, 'imap_bytes': 0, 'month_requests': 7,
                       'previous_month_bytes': 9999, 'limit_gb': None, 'over': False}
    with connect(dsn) as db:
        db.execute("INSERT INTO mail_stats_hourly(domain,hour,smtp_in,smtp_out,imap)"
                   " VALUES ('delta.example.test',date_trunc('hour',now()),100,200,300),"
                   " ('other.example.test',date_trunc('hour',now()),9,9,9)")
    traffic = client.get('/subscriptions/' + sub['id'], headers=headers['root']).json()['traffic']
    assert traffic['smtp_in_bytes'] == 100 and traffic['imap_bytes'] == 300
    assert traffic['month_bytes'] == 5600


def test_disk_measure_uses_real_site_measurement(subs):
    client, headers, dsn, _ = subs
    sub = create_sub(client, headers['root'], hostname='eps.example.test', owner='u-c1')
    settle(client, headers['root'])
    calls = []

    def fake(site_id):
        calls.append(site_id)
        return {'status': 'ok', 'web': 3 << 20, 'mail': 1 << 20, 'databases': 2 << 20,
                'logs': 512, 'backups': 256, 'total': 6 << 20, 'truncated': False}
    client.app.state.disk_measurer = fake
    response = client.post('/subscriptions/' + sub['id'] + '/disk/measure', headers=headers['c1'])
    assert response.status_code == 200 and response.json()['measured'] == 1
    assert calls == [sub['site_id']]
    data = client.get('/subscriptions/' + sub['id'], headers=headers['root']).json()
    assert data['usage']['disk_bytes'] == 6 << 20
    assert data['disk']['web'] == 3 << 20 and data['disk']['complete']
    assert data['disk']['logs'] == 512 and data['disk']['backups'] == 256
    domains = client.get('/subscriptions/' + sub['id'] + '/domains', headers=headers['root']).json()['domains']
    assert domains[0]['disk_bytes'] == 6 << 20
    # fresh measurements are not repeated within a minute
    client.post('/subscriptions/' + sub['id'] + '/disk/measure', headers=headers['root'])
    assert len(calls) == 1
    # bad helper output is rejected, other principals cannot measure
    client.app.state.disk_measurer = lambda sid: {'status': 'ok', 'web': -1, 'mail': 0,
                                                  'databases': 0, 'total': -1}
    assert client.post('/subscriptions/' + sub['id'] + '/disk/measure',
                       headers=headers['c2']).status_code == 404


def test_site_helper_walk_skips_symlinks(tmp_path):
    import time as _time
    import site_helper
    (tmp_path / 'a').mkdir()
    (tmp_path / 'a' / 'f.txt').write_bytes(b'x' * 100)
    (tmp_path / 'big').write_bytes(b'y' * 1000)
    outside = tmp_path.parent / ('outside-' + tmp_path.name)
    outside.write_bytes(b'z' * 5000)
    (tmp_path / 'link').symlink_to(outside)
    budget = [1000, False]
    assert site_helper.walk_bytes(tmp_path, _time.monotonic() + 5, budget) == 1100
    assert site_helper.walk_bytes(tmp_path / 'link', _time.monotonic() + 5, [10, False]) == 0
    assert site_helper.validate_args(['measure-site', '0d30fdca-553b-4c75-b666-37bfc1531607'])


def test_subscription_databases_listing_is_scoped(subs):
    client, headers, dsn, _ = subs
    sub = create_sub(client, headers['root'], hostname='dbs.example.test', owner='u-c1')
    settle(client, headers['root'])
    with connect(dsn) as db:
        db.execute("INSERT INTO site_databases(id,site_id,name,username,status) VALUES"
                   " (gen_random_uuid(),%s,'db-abcdef12-1','cp-abcdef-1','ready')", (sub['site_id'],))
    data = client.get('/subscriptions/' + sub['id'] + '/databases', headers=headers['c1']).json()
    assert [d['name'] for d in data['databases']] == ['db-abcdef12-1']
    item = data['databases'][0]
    assert item['hostname'] == 'dbs.example.test' and item['host'] == 'localhost'
    assert data['sites'][0]['used'] == 1 and data['sites'][0]['limit'] == 3
    assert client.get('/subscriptions/' + sub['id'] + '/databases',
                      headers=headers['c2']).status_code == 404


def test_site_preview_is_scoped_cached_and_local_only(subs):
    import site_preview
    client, headers, dsn, _ = subs
    sub = create_sub(client, headers['root'], hostname='prev.example.test', owner='u-c1')
    settle(client, headers['root'])
    did = client.get('/subscriptions/' + sub['id'] + '/domains',
                     headers=headers['root']).json()['domains'][0]['id']
    calls = []

    def fake(hostname):
        calls.append(hostname)
        return {'status': 200, 'title': 'Prev', 'description': None, 'location': None,
                'response_ms': 12, 'certificate': None, 'content_type': 'text/html', 'server': 'nginx'}
    client.app.state.preview_fetch = fake
    first = client.get('/domains/' + did + '/preview', headers=headers['c1']).json()
    assert first['state'] == 'ok' and first['title'] == 'Prev' and not first['cached']
    assert client.get('/domains/' + did + '/preview', headers=headers['c1']).json()['cached']
    assert calls == ['prev.example.test']
    assert client.get('/domains/' + did + '/preview?refresh=true', headers=headers['root']).json()['cached'] is False
    assert client.get('/domains/' + did + '/preview', headers=headers['c2']).status_code == 404
    assert len(calls) == 2
    # the fetcher refuses anything that is not a plain hostname
    import pytest as _pytest
    with _pytest.raises(ValueError):
        site_preview.fetch_preview('evil.test\r\nX: y')


def test_preview_parser_extracts_title_meta_and_redirect():
    import site_preview
    raw = (b'HTTP/1.1 301 Moved Permanently\r\nServer: nginx\r\nLocation: https://www.x.test/\r\n'
           b'Content-Type: text/html\r\n\r\n<html><head><title> Merhaba &amp; D\xc3\xbcnya </title>'
           b'<meta name="description" content="A\nB"></head></html>')
    out = site_preview.parse_response(raw)
    assert out['status'] == 301 and out['location'] == 'https://www.x.test/'
    assert out['title'] == 'Merhaba & Dünya' and out['description'] == 'A B'


def test_domain_suspend_survives_subscription_resume_and_enforces(subs):
    client, headers, dsn, _ = subs
    sub = create_sub(client, headers['root'], hostname='susp.example.test', owner='u-c1', plan='small')
    settle(client, headers['root'])
    assert create_domain(client, headers['root'], sub['id'], 'two.example.test').status_code == 201
    settle(client, headers['root'])
    applied = []
    client.app.state.suspend_apply = lambda: applied.append(1) or True
    doms = {d['hostname']: d for d in client.get('/subscriptions/' + sub['id'] + '/domains',
                                                 headers=headers['root']).json()['domains']}
    two = doms['two.example.test']['id']
    # customers cannot, other resellers cannot see it
    assert client.post('/domains/' + two + '/suspend', headers=headers['c1']).status_code == 403
    assert client.post('/domains/' + two + '/suspend', headers=headers['r2']).status_code == 404
    out = client.post('/domains/' + two + '/suspend', headers=headers['r1'])
    assert out.status_code == 200 and out.json()['status'] == 'suspended' and out.json()['web_enforced']
    assert client.post('/domains/' + two + '/suspend', headers=headers['root']).status_code == 409
    # subscription suspend + resume keeps the domain-level suspension
    assert client.post('/subscriptions/' + sub['id'] + '/suspend', headers=headers['root']).status_code == 200
    assert client.post('/domains/' + two + '/resume', headers=headers['root']).status_code == 409
    assert client.post('/subscriptions/' + sub['id'] + '/resume', headers=headers['root']).status_code == 200
    doms = {d['hostname']: d for d in client.get('/subscriptions/' + sub['id'] + '/domains',
                                                 headers=headers['root']).json()['domains']}
    assert doms['susp.example.test']['status'] == 'active'
    assert doms['two.example.test']['status'] == 'suspended' and doms['two.example.test']['suspended_self']
    back = client.post('/domains/' + two + '/resume', headers=headers['root'])
    assert back.status_code == 200 and back.json()['status'] == 'active'
    assert len(applied) == 4


def test_suspend_nginx_block_is_idempotent():
    import importlib.machinery
    import importlib.util
    from pathlib import Path
    path = Path(__file__).resolve().parents[3] / 'ops' / 'cloudpanel-suspend-nginx.py'
    loader = importlib.machinery.SourceFileLoader('suspend_nginx', str(path))
    spec = importlib.util.spec_from_loader('suspend_nginx', loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    base = 'add_header X-Frame-Options SAMEORIGIN;'
    once = mod.with_block(base)
    assert once.count(mod.BEGIN) == 1 and mod.with_block(once) == once
    assert 'include /etc/nginx/katman-pages/suspended.conf;' in once
    assert mod.map_text(['a.test', 'b.test']).endswith('a.test 1;\nb.test 1;\n')
    assert not mod.HOST_RE.match('bad host;') and mod.HOST_RE.match('acmehost.example')


def test_traffic_quota_is_optional_and_flags_overuse(subs):
    client, headers, dsn, _ = subs
    sub = create_sub(client, headers['root'], hostname='quota.example.test', owner='u-c1')
    settle(client, headers['root'])
    data = client.get('/subscriptions/' + sub['id'], headers=headers['root']).json()
    assert data['traffic']['limit_gb'] is None and data['traffic']['over'] is False
    r = client.patch('/subscriptions/' + sub['id'], headers=headers['root'],
                     json={'limits_override': {'max_traffic_gb': 1}})
    assert r.status_code == 200, r.text
    did = client.get('/subscriptions/' + sub['id'] + '/domains',
                     headers=headers['root']).json()['domains'][0]['id']
    with connect(dsn) as db:
        db.execute("INSERT INTO domain_stats_hourly(domain_id,hour,requests,bytes)"
                   " VALUES (%s,date_trunc('hour',now()),1,%s)", (did, 2 * 1024 ** 3))
    data = client.get('/subscriptions/' + sub['id'], headers=headers['root']).json()
    assert data['traffic']['limit_gb'] == 1 and data['traffic']['over'] is True
    assert client.patch('/subscriptions/' + sub['id'], headers=headers['root'],
                        json={'limits_override': {'max_traffic_gb': -1}}).status_code == 422
    # plan sync keeps a quota the plan does not define
    synced = client.post('/subscriptions/' + sub['id'] + '/sync-plan', headers=headers['root'],
                         json={'force': True, 'confirm': 'quota.example.test'})
    assert synced.status_code == 200, synced.text
    assert synced.json()['next']['max_traffic_gb'] == 1


def test_overuse_policy_suspends_and_resume_clears_reason(subs):
    client, headers, dsn, _ = subs
    sub = create_sub(client, headers['root'], hostname='over.example.test', owner='u-c1')
    settle(client, headers['root'])
    client.app.state.suspend_apply = lambda: True
    assert client.patch('/subscriptions/' + sub['id'], headers=headers['root'],
                        json={'limits_override': {'max_traffic_gb': 1}}).status_code == 200
    did = client.get('/subscriptions/' + sub['id'] + '/domains',
                     headers=headers['root']).json()['domains'][0]['id']
    with connect(dsn) as db:
        db.execute("INSERT INTO domain_stats_hourly(domain_id,hour,requests,bytes)"
                   " VALUES (%s,date_trunc('hour',now()),1,%s)", (did, 2 * 1024 ** 3))
    # policy 'allow' never suspends
    assert client.app.state.check_overuse() == []
    r = client.patch('/subscriptions/' + sub['id'], headers=headers['root'], json={'traffic_policy': 'suspend'})
    assert r.status_code == 200 and r.json()['traffic_policy'] == 'suspend'
    assert client.app.state.check_overuse() == [sub['id']]
    data = client.get('/subscriptions/' + sub['id'], headers=headers['root']).json()
    assert data['status'] == 'suspended' and data['suspend_reason'] == 'Aylık trafik kotası aşıldı'
    assert client.app.state.check_overuse() == []          # already suspended
    back = client.post('/subscriptions/' + sub['id'] + '/resume', headers=headers['root']).json()
    assert back['status'] == 'active' and back['suspend_reason'] is None


def test_preview_screenshot_endpoints_scope_and_rate_limit(subs, tmp_path, monkeypatch):
    import site_preview
    client, headers, dsn, _ = subs
    sub = create_sub(client, headers['root'], hostname='shot.example.test', owner='u-c1')
    settle(client, headers['root'])
    did = client.get('/subscriptions/' + sub['id'] + '/domains',
                     headers=headers['root']).json()['domains'][0]['id']
    monkeypatch.setattr(site_preview, 'SHOT_DIR', str(tmp_path))
    calls = []

    def fake(domain_id):
        calls.append(domain_id)
        (tmp_path / (domain_id + '.png')).write_bytes(b'\\x89PNG\\r\\n\\x1a\\nfake')
        return True
    client.app.state.preview_shot = fake
    assert client.get('/domains/' + did + '/preview.png', headers=headers['c1']).status_code == 404
    r = client.post('/domains/' + did + '/preview/shot', headers=headers['c1'])
    assert r.status_code == 200 and r.json()['status'] == 'ok' and r.json()['shot_at']
    png = client.get('/domains/' + did + '/preview.png', headers=headers['c1'])
    assert png.status_code == 200 and png.headers['content-type'] == 'image/png'
    assert client.post('/domains/' + did + '/preview/shot', headers=headers['c1']).status_code == 429
    assert client.get('/domains/' + did + '/preview.png', headers=headers['c2']).status_code == 404
    assert calls == [did]


def test_delete_reseller_requires_no_customers(subs):
    client, headers, dsn, _ = subs
    assert client.delete('/resellers/u-r1?confirm=r1', headers=headers['r1']).status_code == 403
    assert client.delete('/resellers/u-r1?confirm=x', headers=headers['root']).status_code == 422
    busy = client.delete('/resellers/u-r1?confirm=r1', headers=headers['root'])
    assert busy.status_code == 409   # r1 still owns c1
    assert client.delete('/customers/u-c1?confirm=c1', headers=headers['root']).status_code == 200
    ok = client.delete('/resellers/u-r1?confirm=r1', headers=headers['root'])
    assert ok.status_code == 200, ok.text
    users = [u['username'] for u in client.get('/users', headers=headers['root']).json()['users']]
    assert 'r1' not in users
    assert client.get('/auth/me', headers=headers['r1']).status_code == 401
