"""Uptime routes: superadmin list, owner/reseller scope, outages from alerts."""
import json
from uuid import uuid4

from database import connect
from test_db_api import make_site, setup
from test_identity import auth  # noqa: F401  (fixture)


def add_site_down(dsn, site_id, opened, resolved=None, status=502, error='http_5xx'):
    with connect(dsn) as db:
        db.execute(
            'INSERT INTO alerts(fingerprint,rule,severity,scope,site_id,summary,detail,status,'
            'opened_at,first_seen,resolved_at) VALUES(%s,%s,%s,%s,%s,%s,%s::jsonb,%s,'
            "now()-make_interval(hours=>%s),now()-make_interval(hours=>%s),"
            "CASE WHEN %s::int IS NULL THEN NULL ELSE now()-make_interval(hours=>%s::int) END)",
            (uuid4().hex[:16], 'site_down', 'critical', 'site', site_id, 'x yanıt vermiyor',
             json.dumps({'domain': 'x', 'status': status, 'error': error}),
             'open' if resolved is None else 'resolved', opened, opened, resolved, resolved))


def test_uptime_scope_and_outages(auth):  # noqa: F811
    client, admin, login, customer, reseller, stranger, dsn, helper = setup(auth)
    with client:
        mine = make_site(client, admin, customer, 'uptime-mine.org')
        other = make_site(client, admin, stranger, 'uptime-other.org')
        with connect(dsn) as db:
            db.execute("UPDATE sites SET created_at=now()-interval '40 days' WHERE id IN (%s,%s)",
                       (mine, other))
        add_site_down(dsn, mine, opened=30, resolved=29)          # 1 h, resolved
        add_site_down(dsn, mine, opened=2, status=None, error='timeout')  # open, 2 h
        add_site_down(dsn, other, opened=5, resolved=4)

        own = client.get('/sites/%s/uptime' % mine, headers=login('db-customer'))
        assert own.status_code == 200, own.text
        body = own.json()
        assert body['status'] == 'down' and body['outages'] == 2
        assert 2.9 * 3600 < body['downtime_seconds'] < 3.1 * 3600
        assert 99.5 < body['uptime_percent'] < 99.7
        first = body['recent_outages'][0]
        assert first['ongoing'] is True and first['error'] == 'timeout' and first['http_status'] is None
        assert body['recent_outages'][1]['http_status'] == 502

        assert client.get('/sites/%s/uptime' % mine, headers=login('db-reseller')).status_code == 200
        assert client.get('/sites/%s/uptime' % mine, headers=login('db-stranger')).status_code == 404
        assert client.get('/sites/%s/uptime' % other, headers=login('db-customer')).status_code == 404
        assert client.get('/sites/nope/uptime', headers=login('db-customer')).status_code == 404
        assert client.get('/admin/uptime', headers=login('db-customer')).status_code == 403
        assert client.get('/admin/uptime', headers=login('db-reseller')).status_code == 403

        listing = client.get('/admin/uptime?days=7', headers=admin).json()
        rows = {s['site_id']: s for s in listing['sites']}
        assert rows[mine]['status'] == 'down' and rows[mine]['outages'] == 2
        assert rows[other]['outages'] == 1 and rows[other]['status'] != 'down'
        assert client.get('/admin/uptime?days=0', headers=admin).status_code == 422
