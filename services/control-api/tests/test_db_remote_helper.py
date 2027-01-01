"""Remote access accounts of one database (db_helper remote-sync)."""
import pytest

import db_helper

SITE = '11111111-1111-4111-8111-111111111111'
NAME, USER, HASH = 'shop-db', 'shopdbuser', '*' + 'AB12' * 10


@pytest.fixture
def server(monkeypatch):
    class Server:
        row = {'id': 'i', 'name': NAME, 'username': USER, 'status': 'ready', 'account_host': 'localhost', 'write_locked': False}
        hosts, networks, processes, sent, firewall = ['localhost'], [], '', [], 0

        def mysql(self, text, timeout=90):
            if text.startswith('SELECT Host'):
                return '\n'.join(self.hosts) + '\n'
            if text.startswith('SELECT authentication_string'):
                assert "Host='localhost'" in text
                return HASH + '\n'
            if text.startswith('SELECT CONCAT(ID'):
                return self.processes
            self.sent.append(text)
            return ''

        def run(self, argv):
            assert argv == ['/usr/local/sbin/cloudpanel-firewall', 'db-remote']
            self.firewall += 1
    fake = Server()
    fake.sent = []
    monkeypatch.setattr(db_helper, 'mysql', fake.mysql)
    monkeypatch.setattr(db_helper, 'run', fake.run)
    monkeypatch.setattr(db_helper, 'database_row', lambda site, name: fake.row)
    monkeypatch.setattr(db_helper, 'psql_json', lambda query, params=(): fake.networks)
    return fake


def test_networks_become_account_hosts():
    assert db_helper.remote_host('203.0.113.7/32') == '203.0.113.7'
    assert db_helper.remote_host('203.0.113.0/24') == '203.0.113.0/255.255.255.0'
    assert db_helper.remote_host('0.0.0.0/0') == '%'
    for bad in ("1.2.3.4' OR '1", '2001:db8::/32', '', '203.0.113.7/24'):
        with pytest.raises(db_helper.InvalidInput):
            db_helper.remote_host(bad)
    with pytest.raises(db_helper.InvalidInput):
        db_helper.remote_account(USER, "%' --")


def test_listed_addresses_get_an_encrypted_account_and_the_rest_goes(server):
    server.hosts = ['localhost', '198.51.100.4', '203.0.113.7']
    server.networks = ['203.0.113.7/32', '203.0.113.0/24']
    server.processes = '5 198.51.100.4:5050\n6 203.0.113.9:5051\n7 localhost\n8 127.0.0.1:99\n9 172.30.0.12:99\n'
    out = db_helper.remote_sync(SITE, NAME)
    sql = server.sent[0]
    assert "DROP USER IF EXISTS 'shopdbuser'@'198.51.100.4'" in sql and "DROP USER IF EXISTS 'shopdbuser'@'203" not in sql
    created = [line for line in sql.splitlines() if line.startswith('CREATE USER')]
    assert len(created) == 2 and all('REQUIRE SSL' in line and HASH in line for line in created)
    grants = [line for line in sql.splitlines() if line.startswith('GRANT')]
    assert len(grants) == 2 and all('ON `shop-db`.* TO' in line and 'GRANT OPTION' not in line for line in grants)
    assert "'localhost'" not in sql            # the site's own account is never touched
    assert server.sent[1:] == ['KILL CONNECTION 5;\n'] and out['killed'] == 1 and out['hosts'] == 2
    assert server.firewall == 1


def test_switched_off_removes_every_remote_account(server):
    server.hosts = ['localhost', '%']
    db_helper.remote_sync(SITE, NAME)
    assert server.sent == ["DROP USER IF EXISTS 'shopdbuser'@'%';\n"] and server.firewall == 1


def test_a_full_database_stays_read_only_from_outside(server):
    server.row = {**server.row, 'write_locked': True}
    server.networks = ['203.0.113.7/32']
    db_helper.remote_sync(SITE, NAME)
    assert 'REVOKE INSERT' in server.sent[0]


def test_new_password_reaches_the_remote_accounts(server, monkeypatch):
    server.hosts = ['localhost', '203.0.113.7']
    monkeypatch.setattr(db_helper, 'mariadb_exists', lambda *a: (1, 1, 1))
    db_helper.rotate(SITE, NAME, 'x' * 32)
    assert server.sent[1] == "ALTER USER 'shopdbuser'@'203.0.113.7' IDENTIFIED BY PASSWORD '" + HASH + "';\n"


def test_delete_closes_the_door_too(server, monkeypatch):
    server.hosts = ['localhost', '203.0.113.7']
    monkeypatch.setattr(db_helper, 'set_status', lambda *a, **k: None)
    monkeypatch.setattr(db_helper, 'purge_dumps', lambda *a: 0)
    db_helper.delete(SITE, NAME)
    assert "DROP USER IF EXISTS 'shopdbuser'@'203.0.113.7'" in server.sent[0] and server.firewall == 1
