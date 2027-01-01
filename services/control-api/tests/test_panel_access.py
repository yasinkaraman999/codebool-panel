"""Panel address rule, login notices, SSH login reader (docs/panel-access.md)."""
import importlib.machinery
import importlib.util
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

import notifications
import panel_access
import telegram
from database import connect
from tests.test_notifications_api import nt  # noqa: F401

ROOT = Path(__file__).resolve().parents[3]


def watcher():
    loader = importlib.machinery.SourceFileLoader('login_watch_test', str(ROOT / 'ops' / 'cloudpanel-login-watch'))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    sys.dont_write_bytecode = True
    loader.exec_module(module)
    return module


def test_addresses():
    items = [{'address': '10.0.0.0/8'}, {'address': '2001:db8::1'}]
    for ip, ok in (('10.1.2.3', True), ('::ffff:10.1.2.3', True), ('2001:db8::1', True), ('11.0.0.1', False),
                   ('testclient', False), ('', False)):
        assert panel_access.inside(ip, items) is ok, ip
    entry = lambda a: panel_access.Address(address=a, note=' a  b ')  # noqa: E731
    assert panel_access.clean([entry('10.1.2.3/24'), entry('1.2.3.4'), entry('1.2.3.4/32')]) == [
        {'address': '10.1.2.0/24', 'note': 'a b'}, {'address': '1.2.3.4', 'note': 'a b'}]
    for bad in ('0.0.0.0/0', 'ev', '::/0'):
        with pytest.raises(Exception):
            panel_access.clean([entry(bad)])


def test_only_real_ssh_logins_are_read():
    parse = watcher().parse
    line = 'Accepted publickey for root from 203.0.113.9 port 17099 ssh2: ED25519 SHA256:' + 'a' * 43
    found = parse({'MESSAGE': line, '__REALTIME_TIMESTAMP': '1798138161097909'})
    assert (found['name'], found['ip'], found['method']) == ('root', '203.0.113.9', 'publickey')
    assert parse({'MESSAGE': 'Accepted password for x from 1.2.3.4 port 1 ssh2', '__REALTIME_TIMESTAMP': '1'})['key'] is None
    for bad in ('Failed password for root from 1.2.3.4 port 1 ssh2', 'x ' + line, 'Accepted publickey for a b from 1.2.3.4 port 1 ssh2',
                'Accepted publickey for root from evil port 1 ssh2'):
        assert parse({'MESSAGE': bad, '__REALTIME_TIMESTAMP': '1'}) is None, bad


def test_rule_limits_login_and_sessions(nt, monkeypatch):  # noqa: F811
    client, headers, dsn = nt[0], nt[1], nt[2]
    here = {'ip': '203.0.113.5'}
    monkeypatch.setattr(panel_access, 'client_ip', lambda request: here['ip'])
    root = headers['root'] if isinstance(headers, dict) and 'root' in headers else headers
    url = '/admin/panel-access'
    assert client.get(url, headers=root).json()['scope'] == 'off'
    refused = client.put(url, headers=root, json={'scope': 'admin', 'addresses': [{'address': '198.51.100.1'}]})
    assert refused.status_code == 422 and here['ip'] in refused.json()['detail']
    saved = client.put(url, headers=root, json={'scope': 'admin', 'addresses': [{'address': '203.0.113.0/24', 'note': 'ofis'}]})
    assert saved.status_code == 200, saved.text
    here['ip'] = '192.0.2.7'
    assert client.get(url, headers=root).status_code == 401
    here['ip'] = '127.0.0.1'
    assert client.get(url, headers=root).status_code == 200
    with connect(dsn) as db:
        admin = db.execute("SELECT * FROM users WHERE role='superadmin' LIMIT 1").fetchone()
        customer = db.execute("SELECT * FROM users WHERE role<>'superadmin' LIMIT 1").fetchone()
        here['ip'] = '192.0.2.7'
        assert not panel_access.allowed(db, admin, None)
        assert panel_access.allowed(db, customer, None)
        assert not panel_access.allowed(db, dict(customer, impersonator_id=admin['id']), None)


def test_login_notices_once_per_address_and_day(nt):  # noqa: F811
    dsn = nt[2]
    now = datetime.now(timezone.utc)
    with connect(dsn) as db:
        admin = db.execute("SELECT id,username FROM users WHERE role='superadmin' LIMIT 1").fetchone()
        other = db.execute("SELECT id,username FROM users WHERE role<>'superadmin' LIMIT 1").fetchone()
        db.execute('DELETE FROM auth_events')
        for user, kind, ip in ((admin, 'login_success', '1.1.1.1'), (admin, 'login_success', '1.1.1.1'),
                               (admin, 'login_address_blocked', '9.9.9.9'), (other, 'login_success', '2.2.2.2')):
            db.execute('INSERT INTO auth_events(user_id,username,type,ip) VALUES(%s,%s,%s,%s)',
                       (user['id'], user['username'], kind, ip))
        db.execute("INSERT INTO auth_events(username,type,ip,meta) VALUES('root','ssh_login','3.3.3.3','{\"key_name\":\"mac\"}')")
        panel = notifications.login_notices(db, now.replace(year=2000), False, now)
        ssh = notifications.login_notices(db, now.replace(year=2000), True, now)
        assert sorted((c['ip'], c['blocked'], c['known']) for _, c in panel) == [('1.1.1.1', False, False), ('9.9.9.9', True, False)]
        assert [(c['ip'], c['key_name']) for _, c in ssh] == [('3.3.3.3', 'mac')]
        message = telegram.render_login(ssh[0][1])
        assert 'SSH' in message and '3.3.3.3' in message and 'mac' in message
