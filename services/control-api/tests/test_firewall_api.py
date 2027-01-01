"""Port rules, blocked addresses and the lookup page (firewall_api.py)."""
import firewall_api
import panel_access
from database import connect
from tests.test_notifications_api import nt  # noqa: F401


class Helper:
    def __init__(self):
        self.calls, self.error = [], None

    def __call__(self, verb, payload=None):
        self.calls.append((verb, payload))
        if self.error:
            return {'status': 'error', 'code': self.error, 'message': 'neden'}
        return {'status': 'ok', 'active': True, 'rules': [], 'loose': [], 'banned': [], 'blocks_loaded': False, 'pending': None, 'own': ['192.0.43.8'],
                'text': '8080/tcp', 'ip': (payload or {}).get('ip'), 'recent': [], 'countries': {'8.8.4.4': 'TR'}}


def setup(nt, monkeypatch, tmp_path):  # noqa: F811
    helper = nt[0].app.state.firewall_helper = Helper()
    edges = tmp_path / 'cf.txt'
    edges.write_text('# x\n104.16.0.0/13\n')
    monkeypatch.setattr(firewall_api, 'CLOUDFLARE', str(edges))
    monkeypatch.setattr(panel_access, 'client_ip', lambda request: '8.8.4.4')
    return nt[0], nt[1], nt[2], helper


def test_rules_reach_the_helper_and_are_recorded(nt, monkeypatch, tmp_path):  # noqa: F811
    client, root, dsn, helper = setup(nt, monkeypatch, tmp_path)
    made = client.post('/admin/firewall/rules', headers=root, json={'port': '8080', 'note': 'x'})
    assert made.status_code == 201 and made.json() == {'pending': None, 'text': '8080/tcp'}
    assert helper.calls[-1] == ('rule-add', {'action': 'allow', 'direction': 'in', 'proto': 'tcp', 'port': '8080', 'source': '',
                                             'note': 'x', 'accept_risk': False, 'actor': 'root'})
    assert client.put('/admin/firewall/rules/abcdefabcdef', headers=root, json={'port': '81'}).status_code == 200
    assert client.delete('/admin/firewall/rules/abcdefabcdef', headers=root).status_code == 200
    assert client.post('/admin/firewall/confirm', headers=root, json={'token': 'a' * 16}).status_code == 200
    assert client.post('/admin/firewall/rules', headers=root, json={'port': '1', 'action': 'reject'}).status_code == 422
    events = client.get('/admin/firewall/log', headers=root).json()['events']
    assert [event['type'] for event in events] == ['firewall_rule_removed', 'firewall_rule_changed', 'firewall_rule_added']
    for code, status in (('risky', 409), ('pending', 409), ('missing', 404), ('invalid', 422), ('internal', 502)):
        helper.error = code
        out = client.post('/admin/firewall/rules', headers=root, json={'port': '3306'})
        assert out.status_code == status and (out.json()['detail'] == 'neden') == (status != 502)


def test_blocks(nt, monkeypatch, tmp_path):  # noqa: F811
    client, root, dsn, helper = setup(nt, monkeypatch, tmp_path)
    with connect(dsn) as db:
        db.execute("INSERT INTO auth_events(username,type,ip) VALUES('root','ssh_login','9.9.9.9')")
    bad = ['8.8.4.0/24', '9.9.9.9', '127.0.0.1', '10.0.0.0/16', '1.0.0.0/8', 'x', '0.0.0.0/0', '104.16.5.5', '192.0.43.8', '192.0.0.0/16']
    for item in bad:
        assert client.post('/admin/firewall/blocks', headers=root, json={'addresses': [item]}).status_code == 422, item
    assert not [call for call in helper.calls if call[0] == 'block-sync']
    helper.calls.clear()
    made = client.post('/admin/firewall/blocks', headers=root,
                       json={'addresses': [' 1.1.1.1', '1.1.1.1', '1.1.1.1/32', 'x', '9.9.9.0/24', '5.5.0.0/16'], 'note': ' bot ', 'hours': 24})
    assert made.status_code == 200, made.text
    assert made.json()['added'] == ['1.1.1.1/32', '5.5.0.0/16'] and [s['address'] for s in made.json()['skipped']] == ['1.1.1.1/32', 'x', '9.9.9.0/24']
    assert [call[0] for call in helper.calls] == ['status', 'block-sync']
    data = client.get('/admin/firewall', headers=root).json()
    assert len(data['blocks']) == 2 and data['blocks'][0]['note'] == 'bot' and data['blocks'][0]['expires_at'] and not data['blocks_loaded']
    found = client.post('/admin/firewall/lookup', headers=root, json={'ip': '5.5.7.8'}).json()
    assert [b['address'] for b in found['blocks']] == ['5.5.0.0/16'] and not found['yours'] and found['panel'] == ''
    ids = [b['id'] for b in data['blocks']]
    assert client.post('/admin/firewall/blocks/remove', headers=root, json={'ids': ids + ['x']}).json() == {'removed': 2}
    assert client.post('/admin/firewall/blocks/remove', headers=root, json={'ids': ids}).status_code == 404
    assert client.get('/admin/firewall', headers=root).json()['blocks_loaded']


def test_lookup_names_the_site_and_the_panel_rule(nt, monkeypatch, tmp_path):  # noqa: F811
    client, root, dsn, _helper = setup(nt, monkeypatch, tmp_path)
    with connect(dsn) as db:
        db.execute("UPDATE panel_access SET scope='admin',addresses='[{\"address\":\"8.8.4.4/32\",\"note\":\"\"}]' WHERE id")
    out = client.post('/admin/firewall/lookup', headers=root, json={'ip': '5.5.7.8'})
    assert out.status_code == 200, out.text
    assert out.json()['panel'] == 'admin' and out.json()['sites'] == []
    assert client.post('/admin/firewall/lookup', headers=root, json={'ip': '8.8.4.4'}).json()['yours']


def test_automatic_protection(nt, monkeypatch, tmp_path):  # noqa: F811
    client, root, dsn, helper = setup(nt, monkeypatch, tmp_path)
    first = client.get('/admin/firewall/guard', headers=root).json()
    assert first['mode'] == 'observe' and first['rules'] == first['defaults'] and not first['found'] and not first['total']
    put = lambda body: client.put('/admin/firewall/guard', headers=root, json=body)  # noqa: E731
    assert put({'rules': {'scan404': {'paths': 1}}}).status_code == 422 and put({'mode': 'x'}).status_code == 422
    assert put({'rules': {'scan404': {'paths': 9}}}).status_code == 200
    with connect(dsn) as db:
        assert db.execute('SELECT mode,rules FROM firewall_settings').fetchone() == {'mode': 'observe', 'rules': {'scan404': {'paths': 9}}}
        site = str(db.execute("SELECT id FROM domains WHERE status<>'deleted' LIMIT 1").fetchone()['id'])
    assert put({'mode': 'block'}).status_code == 200
    now = client.get('/admin/firewall/guard', headers=root).json()
    assert now['mode'] == 'block' and now['rules']['scan404'] == {'on': True, 'paths': 9}

    def catch(address, action='blocked'):
        with connect(dsn) as db:
            db.execute("INSERT INTO firewall_findings(address,rule,domain_id,hostname,action,level,until) VALUES(%s,'honeypot',%s,'x.com',%s,1,now()+interval '1 hour')",
                       (address, site, action))
            if action == 'blocked':
                db.execute("INSERT INTO ip_blocks(address,rule,expires_at) VALUES(%s,'honeypot',now()+interval '1 hour')", (address,))

    def blocked():
        return sorted(b['address'] for b in client.get('/admin/firewall', headers=root).json()['blocks'])

    for ip in ('5.5.5.5', '6.6.6.6', '7.7.7.7'):
        catch(ip)
    catch('4.4.4.4', 'observed')
    # The operator's own block takes the place of the automatic one.
    assert client.post('/admin/firewall/blocks', headers=root, json={'addresses': ['7.7.7.7']}).status_code == 200
    assert client.post('/admin/firewall/blocks', headers=root, json={'addresses': ['7.7.7.7']}).status_code == 422
    found = client.post('/admin/firewall/lookup', headers=root, json={'ip': '5.5.5.5'}).json()
    assert found['caught'][0]['rule'] == 'honeypot' and found['blocks'][0]['rule'] == 'honeypot' and not found['safe']
    # Safe list: the block goes, the mistake is not counted.
    helper.calls.clear()
    assert client.post('/admin/firewall/safe', headers=root, json={'address': '5.5.5.0/24', 'note': 'ofis'}).status_code == 201
    assert [call[0] for call in helper.calls] == ['block-sync'] and blocked() == ['6.6.6.6/32', '7.7.7.7/32']
    assert client.post('/admin/firewall/safe', headers=root, json={'address': '5.5.5.0/24'}).status_code == 409
    for bad in ('x', '5.0.0.0/7', '0.0.0.0/0'):
        assert client.post('/admin/firewall/safe', headers=root, json={'address': bad}).status_code == 422
    seen = client.get('/admin/firewall/guard', headers=root).json()
    assert seen['total'] == 3 and [f['address'] for f in seen['found'] if f['released_at']] == ['5.5.5.5/32']
    assert client.delete('/admin/firewall/safe/' + seen['safe'][0]['id'], headers=root).status_code == 200
    assert client.delete('/admin/firewall/safe/' + seen['safe'][0]['id'], headers=root).status_code == 404
    # A site that stops blocking lets go of what was blocked for it; the operator's own block stays.
    assert client.put('/admin/firewall/sites', headers=root, json={'ids': [site], 'mode': 'observe', 'rules_off': ['flood']}).json() == {'changed': 1}
    assert blocked() == ['7.7.7.7/32']
    assert client.put('/admin/firewall/sites', headers=root, json={'ids': [site], 'rules_off': ['x']}).status_code == 422
    assert client.put('/admin/firewall/sites', headers=root, json={'ids': ['x']}).status_code == 404
    types = [event['type'] for event in client.get('/admin/firewall/log', headers=root).json()['events']]
    assert types[:3] == ['firewall_sites_changed', 'firewall_safe_removed', 'firewall_safe_added']


def test_countries_and_lists(nt, monkeypatch, tmp_path):  # noqa: F811
    client, root, dsn, helper = setup(nt, monkeypatch, tmp_path)
    put = lambda path, body: client.put('/admin/firewall/' + path, headers=root, json=body)  # noqa: E731
    first = client.get('/admin/firewall', headers=root).json()
    assert first['countries'] == {'mode': 'off', 'list': [], 'web': True, 'ports': False} and first['lists_on'] == [] and 'TR' in first['codes']
    # The administrator connects from TR.
    assert put('countries', {'mode': 'deny', 'list': ['TR']}).status_code == 422 and put('countries', {'mode': 'allow', 'list': ['DE']}).status_code == 422
    for bad in ({'mode': 'deny'}, {'mode': 'deny', 'list': ['ZZ']}, {'mode': 'deny', 'list': ['DE'], 'web': False}, {'mode': 'x'}):
        assert put('countries', bad).status_code == 422
    assert not [call for call in helper.calls if call[0] == 'block-sync']
    assert put('countries', {'mode': 'allow', 'list': ['TR', 'DE'], 'ports': True}).json() == {'mode': 'allow', 'list': ['DE', 'TR'], 'web': True, 'ports': True}
    assert helper.calls[-1][0] == 'block-sync'
    assert put('lists', {'lists': ['x']}).status_code == 422 and put('lists', {'lists': ['cins', 'spamhaus']}).json() == {'lists': ['spamhaus', 'cins']}
    now = client.get('/admin/firewall', headers=root).json()
    assert now['lists_on'] == ['spamhaus', 'cins'] and now['countries']['mode'] == 'allow'
    # A site outside the country rule gets its nginx rules written again, once.
    with connect(dsn) as db:
        site = str(db.execute("SELECT id FROM domains WHERE status<>'deleted' LIMIT 1").fetchone()['id'])
    written = []
    nt[0].app.state.firewall_site_rules = lambda host: written.append(host) or True
    for _ in range(2):
        assert put('sites', {'ids': [site], 'country_off': True}).status_code == 200
    assert len(written) == 1
    nt[0].app.state.firewall_site_rules = lambda host: False
    assert put('sites', {'ids': [site]}).status_code == 502


def test_outgoing_connections(nt, monkeypatch, tmp_path):  # noqa: F811
    client, root, dsn, helper = setup(nt, monkeypatch, tmp_path)
    with connect(dsn) as db:
        site = db.execute('SELECT id,domain FROM sites LIMIT 1').fetchone()
        owner = 'site:' + site['id']
        for day, address, port, tries, refused in ((0, '1.1.1.1', 443, 5, 0), (3, '1.1.1.1', 443, 2, 0), (0, '9.9.9.9', 25, 3, 3), (0, '0.0.0.0', 0, 7, 0)):
            db.execute("INSERT INTO outbound_daily(day,owner,address,port,proto,tries,refused,bytes) VALUES(current_date-%s,%s,%s,%s,'tcp',%s,%s,10)",
                       (day, owner, address, port, tries, refused))
        finding = db.execute("INSERT INTO outbound_findings(owner,rule,target,detail) VALUES('box:web','odd','5.5.5.5:3333','{}') RETURNING id").fetchone()['id']
    url = '/admin/firewall/outbound'
    day = client.get(url, headers=root).json()
    assert [(x['name'], x['addresses'], x['more'], x['tries'], x['refused'], x['bytes']) for x in day['owners']] == [(site['domain'], 2, True, 15, 3, 30)]
    assert client.get(url + '?days=7', headers=root).json()['owners'][0]['tries'] == 17 and client.get(url + '?days=90', headers=root).status_code == 422
    places = client.get(url + '/places', headers=root, params={'owner': owner}).json()
    assert places['name'] == site['domain'] and [x['address'] for x in places['places']] == ['9.9.9.9', '0.0.0.0', '1.1.1.1']
    # Closing a destination
    for bad in ({'address': '10.0.0.1'}, {'address': 'x'}, {'address': '8.0.0.0/8'}, {'address': '8.8.8.8', 'owner': "x'; DROP"}):
        assert client.post(url + '/closed', headers=root, json=bad).status_code == 422
    assert not [call for call in helper.calls if call[0] == 'outbound-apply']
    made = client.post(url + '/closed', headers=root, json={'address': '9.9.9.9', 'owner': owner})
    assert made.status_code == 201 and helper.calls[-1][0] == 'outbound-apply'
    assert client.post(url + '/closed', headers=root, json={'address': '9.9.9.9', 'owner': owner}).status_code == 409
    assert client.post(url + '/closed', headers=root, json={'address': '9.9.9.9'}).status_code == 201
    assert sorted((x['name'] or '') for x in client.get(url, headers=root).json()['closed']) == ['', site['domain']]
    gone = url + '/closed/' + made.json()['id']
    assert client.delete(gone, headers=root).status_code == 200 and client.delete(gone, headers=root).status_code == 404
    # Expected behaviour is not reported again
    assert day['found'][0]['name'] == 'web' and day['found'][0]['accepted_at'] is None
    for wanted in (True, False):
        assert client.put(url + '/findings/%d' % finding, headers=root, json={'accepted': wanted}).status_code == 200
        assert bool(client.get(url, headers=root).json()['found'][0]['accepted_at']) == wanted
    assert client.put(url + '/findings/999999', headers=root, json={'accepted': True}).status_code == 404
    assert [event['type'] for event in client.get('/admin/firewall/log', headers=root).json()['events']][:2] == ['outbound_unaccepted', 'outbound_accepted']
