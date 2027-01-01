"""Site alerts for customers/resellers: owner resolution, scope, ack, counts."""
import json
from uuid import uuid4

from database import connect
from test_db_api import make_site, setup
from test_identity import auth  # noqa: F401  (fixture)


def add_alert(dsn, rule, scope, detail, site_id=None, severity='warning'):
    with connect(dsn) as db:
        return str(db.execute(
            'INSERT INTO alerts(fingerprint,rule,severity,scope,site_id,summary,detail)'
            ' VALUES(%s,%s,%s,%s,%s,%s,%s::jsonb) RETURNING id',
            (uuid4().hex[:16], rule, severity, scope, site_id, rule + ' test', json.dumps(detail))).fetchone()['id'])


def test_owner_resolution_scope_and_ack(auth):  # noqa: F811
    client, admin, login, customer, reseller, stranger, dsn, helper = setup(auth)
    with client:
        mine = make_site(client, admin, customer, 'alerts-mine.org')
        other = make_site(client, admin, stranger, 'alerts-other.org')
        hexid = mine.replace('-', '')
        by_account = add_alert(dsn, 'egress_blocked', 'site',
                               {'account': 'ks' + hexid[:18], 'destinations': {'tcp/127.0.0.1:8443': 2}})
        by_container = add_alert(dsn, 'container_unhealthy', 'site', {'container': 'katman-' + hexid},
                                 severity='critical')
        by_site = add_alert(dsn, 'php_file_changed', 'site',
                            {'findings': [{'path': 'index.php', 'root': '/home/x'}]}, site_id=mine)
        foreign = add_alert(dsn, 'php_file_changed', 'site', {}, site_id=other)
        host = add_alert(dsn, 'disk_used', 'host', {})

        own = client.get('/alerts', headers=login('db-customer')).json()
        ids = {a['id'] for a in own['alerts']}
        assert ids == {by_account, by_container, by_site}
        assert foreign not in ids and host not in ids
        assert own['counts'] == {'open': 3, 'acknowledged': 0, 'critical': 1}
        detail = {a['id']: a for a in own['alerts']}
        assert detail[by_account]['items'] == ['tcp/127.0.0.1:8443']
        assert detail[by_site]['items'] == ['index.php']
        assert detail[by_site]['domain'] == 'alerts-mine.org'
        assert 'root' not in json.dumps(own) and '/home/x' not in json.dumps(own)

        res = {a['id'] for a in client.get('/alerts', headers=login('db-reseller')).json()['alerts']}
        assert {by_account, by_container, by_site} <= res and foreign not in res
        assert foreign in {a['id'] for a in client.get('/alerts', headers=login('db-stranger')).json()['alerts']}

        # the owner acknowledges; a stranger cannot touch it; the badge follows
        assert client.get('/ui/counts', headers=login('db-customer')).json()['site_alerts'] == 3
        assert client.post('/alerts/%s/ack' % by_site, headers=login('db-stranger')).status_code == 404
        done = client.post('/alerts/%s/ack' % by_site, headers=login('db-customer'))
        assert done.status_code == 200 and done.json()['status'] == 'acknowledged'
        assert client.get('/ui/counts', headers=login('db-customer')).json()['site_alerts'] == 2
        menu = client.get('/ui/menu', headers=login('db-customer')).json()
        item = [i for g in menu['groups'] for i in g['items'] if i['key'] == 'alerts'][0]
        assert item['count'] == 2 and item['status'] == 'attention'
        admin_menu = client.get('/ui/menu', headers=admin).json()
        assert not [i for g in admin_menu['groups'] for i in g['items'] if i['key'] == 'alerts']
        with connect(dsn) as db:
            assert db.execute('SELECT count(*) AS n FROM alert_ack WHERE alert_id=%s', (by_site,)).fetchone()['n'] == 1
        all_rows = client.get('/alerts?status=all', headers=login('db-customer')).json()
        assert by_site in {a['id'] for a in all_rows['alerts']}
