"""Disk usage pages against PostgreSQL (disk_usage_api.py)."""
import json

import disk_usage_api
from database import connect
from tests.test_notifications_api import nt  # noqa: F401


def node(name, size, *inside, folder=1):
    return [name, size, 3, folder, list(inside)]


def test_overview_folder_and_site_sizes(nt, tmp_path):  # noqa: F811
    client, root, dsn = nt[0], nt[1], nt[2]
    app = client.app
    app.state.disk_usage_path = str(tmp_path / 'usage.json')
    assert client.get('/admin/disk-usage', headers=root).status_code == 503
    with connect(dsn) as db:
        row = db.execute('SELECT d.id AS domain_id,s.id,s.domain,s.subscription_id FROM domains d JOIN sites s ON s.id=d.site_id'
                         " WHERE s.subscription_id IS NOT NULL AND d.status<>'deleted' LIMIT 1").fetchone()
        site = '59f4f5a5-819b-45b8-9c9d-15e4d1b13673'
        db.execute("INSERT INTO sites(id,domain,runtime,owner_id,ram_mb,cpu_millis,kind,profile,state,subscription_id)"
                   " SELECT %s,'boyut.example.test',runtime,owner_id,ram_mb,cpu_millis,'php',profile,state,subscription_id FROM sites WHERE id=%s",
                   (site, row['id']))
        db.execute("INSERT INTO domains(id,subscription_id,hostname,kind,site_id,status) VALUES"
                   "('11111111-1111-4111-8111-111111111111',%s,'boyut.example.test','addon',%s,'active')", (row['subscription_id'], site))
    user = disk_usage_api.site_user(site)
    big = 5 << 20
    tree = node('/', big * 4, node('home', big * 3, node(user, big * 2, node('htdocs', big, node('boyut.example.test', big, node('vendor', big))), node('logs', 7)),
                                   node('clp', big)))
    (tmp_path / 'usage.json').write_text(json.dumps({
        'measured_at': 1700000000, 'disk': {'total': big * 10, 'used': big * 4 + 9, 'free': big * 5}, 'tree': tree,
        'files': [['/home/clp/x.tar', 99]]}))
    data = client.get('/admin/disk-usage', headers=root).json()
    sub = next(s for s in data['subscriptions'] if s['id'] == str(row['subscription_id']))
    assert sub['bytes'] == big * 2 and sub['parts']['logs'] == 7 and [s['name'] for s in sub['sites']] == ['boyut.example.test']
    assert data['customers_bytes'] + sum(b['bytes'] for b in data['server']) == big * 4 and data['unmeasured'] == 9
    assert next(b for b in data['server'] if b['key'] == 'cloudpanel')['bytes'] == big
    assert data['files'] == [{'path': '/home/clp/x.tar', 'bytes': 99, 'owner': 'CloudPanel'}]
    inside = client.get('/admin/disk-usage/folder', headers=root, params={'path': '/home'}).json()
    assert [(i['name'], i['owner'], i['opens']) for i in inside['items']] == [(user, 'boyut.example.test', True), ('clp', 'CloudPanel', False)]
    for path in ('/etc', '/home/../etc', 'home'):
        assert client.get('/admin/disk-usage/folder', headers=root, params={'path': path}).status_code == 404
    where = '/admin/disk-usage/site/11111111-1111-4111-8111-111111111111'
    assert client.get(where, headers=root).json()['sizes'] == {'vendor': big}
    assert client.get(where, headers=root, params={'path': '../..'}).json()['sizes'] == {}
    assert client.get(where, headers=root, params={'area': 'x'}).status_code == 422


def test_only_the_superadmin(nt, monkeypatch):  # noqa: F811
    client, root, dsn = nt[0], nt[1], nt[2]
    for method, path in (('get', ''), ('get', '/folder?path=/'), ('get', '/site/x'), ('post', '/measure')):
        assert getattr(client, method)('/admin/disk-usage' + path).status_code == 401
    from identity import PASSWORDS
    with connect(dsn) as db:
        db.execute("INSERT INTO users(id,username,password_hash,role) VALUES('u-disk','diskmusteri',%s,'customer')", (PASSWORDS.hash('CorrectHorseBatteryStaple'),))
    token = client.post('/auth/login', json={'username': 'diskmusteri', 'password': 'CorrectHorseBatteryStaple'}).json()['access_token']
    headers = {'Authorization': 'Bearer ' + token}
    for method, path in (('get', ''), ('get', '/folder?path=/'), ('get', '/site/x'), ('post', '/measure')):
        assert getattr(client, method)('/admin/disk-usage' + path, headers=headers).status_code == 403
