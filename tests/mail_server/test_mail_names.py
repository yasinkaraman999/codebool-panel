"""Own sender only, and mail/imap/smtp/pop.<domain> with their certificate."""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from mail_fixtures import ROOT, FakeDB

SCHEMA = {
    'mail_domains': {'id', 'domain', 'active', 'catchall_mailbox_id'},
    'mailboxes': {'local_part', 'domain_id', 'active'},
    'mail_aliases': {'source_local', 'domain_id', 'destination', 'active'},
    'mail_forwarders': {'source_local', 'domain_id', 'destination', 'active', 'keep_copy'},
}


def test_authenticated_listeners_check_the_sender(helper, conf, tmp_path):
    cert = tmp_path / 'c.pem'
    cert.write_text('x')
    db = FakeDB(columns=SCHEMA)
    st = helper.resolve_settings(conf, db, {
        'mode': 'public', 'hostname': 'mail.example.com', 'bind_address': '0.0.0.0',
        'tls_cert': str(cert), 'tls_key': str(cert)})
    files = helper.render_all(conf, db, st, [])
    lines = files['/etc/postfix/master.cf'][0].splitlines()
    for name in ('submission inet', 'smtps '):
        line = next(item for item in lines if item.startswith(name))
        assert 'smtpd_sender_restrictions=reject_sender_login_mismatch' in line
        assert 'smtpd_sender_login_maps=pgsql:/etc/postfix/pgsql-sender-login-maps.cf' in line
    # Mail coming in from other servers is not a login and keeps its sender.
    assert 'sender_login' not in next(item for item in lines if item.startswith('smtp '))
    body, mode, owner = files['/etc/postfix/pgsql-sender-login-maps.cf']
    assert (mode, owner) == (0o640, 'root:postfix') and 'query = SELECT' in body
    assert 'tls_server_sni_maps = hash:/etc/postfix/katman-sni' in files['/etc/postfix/main.cf'][0]
    assert '!include_try /etc/dovecot/katman-names.conf' in files['/etc/dovecot/dovecot.conf'][0]


def owners(helper, address):
    """Run the real query on SQLite: it uses nothing PostgreSQL-only."""
    import sqlite3
    con = sqlite3.connect(':memory:')
    con.executescript("""
      CREATE TABLE mail_domains(id, domain, active, catchall_mailbox_id);
      CREATE TABLE mailboxes(id, local_part, domain_id, active);
      CREATE TABLE mail_aliases(source_local, domain_id, destination, active);
      CREATE TABLE mail_forwarders(source_local, domain_id, destination, active, keep_copy);
      INSERT INTO mail_domains VALUES (1,'a.com',1,2),(2,'b.com',1,NULL),(3,'off.com',0,NULL);
      INSERT INTO mailboxes VALUES (1,'boss',1,1),(2,'ali',1,1),(3,'eve',2,1),(4,'x',3,1),(5,'old',2,0);
      INSERT INTO mail_aliases VALUES ('info',1,'ali@a.com',1),('ext',1,'me@gmail.com',1),('dead',1,'ali@a.com',0);
      INSERT INTO mail_forwarders VALUES ('boss',1,'ali@a.com',1,1),('sales',2,'eve@b.com',1,0);
    """)
    query = helper.sender_login_query(FakeDB(columns=SCHEMA)).replace("'%s'", '?')
    return sorted(row[0] for row in con.execute(query, [address] * query.count('?')))


@pytest.mark.parametrize('address, expected', [
    ('boss@a.com', ['boss@a.com']),       # a copy to ali does not make ali the boss
    ('ali@a.com', ['ali@a.com']),
    ('info@a.com', ['ali@a.com']),
    ('sales@b.com', ['eve@b.com']),
    ('ext@a.com', []), ('dead@a.com', []), ('x@off.com', []), ('old@b.com', []),
    ('nobody@b.com', []), ('@b.com', []),
    ('@a.com', ['ali@a.com']),            # catch-all, reached only without an owner
])
def test_owner_of_an_address(helper, address, expected):
    assert owners(helper, address) == expected


def test_from_header_rule_runs_with_the_filter_off(helper):
    for enabled in (True, False):
        lua = helper.render_rspamd({'enabled': enabled})['/etc/rspamd/rspamd.local.lua']
        assert "type = 'prefilter'" in lua and "task:set_pre_result('reject'" in lua


class NamesDB(FakeDB):
    def __init__(self, domains, sites=(), mode='public'):
        super().__init__(domains=[{'domain': d, 'selector': 'mail'} for d in domains],
                         settings={'mode': mode, 'hostname': 'cp1.host.net'})
        self.sites, self.saved = set(sites), None

    def site_hostnames(self):
        return self.sites

    def save_names(self, names):
        self.saved = names

    def webmail_settings(self):
        return {'enabled': True, 'domains': [{'domain': 'a.com', 'enabled': True}]}


@pytest.fixture
def world(helper, conf, tmp_path, monkeypatch):
    conf = dict(conf, names_dir=str(tmp_path / 'names'), state_dir=str(tmp_path / 'state'),
                nginx_conf_dir=str(tmp_path / 'nginx'), webmail_acme_dir=str(tmp_path / 'acme'))
    for name in ('state', 'nginx'):
        (tmp_path / name).mkdir(exist_ok=True)
    seen = {'issued': [], 'reloads': 0, 'ok': True, 'dns': lambda name: True}
    monkeypatch.setattr(helper, 'DOVECOT_NAMES', str(tmp_path / 'dovecot-names.conf'))
    monkeypatch.setattr(helper, 'POSTFIX_SNI', str(tmp_path / 'sni'))
    monkeypatch.setattr(helper, '_resolves_here', lambda name: seen['dns'](name))
    monkeypatch.setattr(helper, 'systemctl_active', lambda name: False)

    def reload():
        seen['reloads'] += 1
        return {'reloaded': True, 'error': None}

    def issue(conf_, domain, names):
        seen['issued'].append((domain, list(names)))
        if seen['ok']:
            for path in helper.name_pair(conf_, domain):
                path.parent.mkdir(exist_ok=True)
                path.write_text('pem')
        return seen['ok']
    monkeypatch.setattr(helper, 'run', lambda cmd, **_kw: Path(cmd[-1][5:] + '.db').write_text(''))
    monkeypatch.setattr(helper.shutil, 'which', lambda name: '/usr/sbin/' + name)
    monkeypatch.setattr(helper, '_nginx_reload', reload)
    monkeypatch.setattr(helper, '_names_issue', issue)
    return conf, seen, tmp_path


def test_names_get_one_certificate_and_a_second_run_changes_nothing(helper, world):
    conf, seen, tmp = world
    db = NamesDB(['a.com'], sites={'imap.a.com'})
    out = helper.do_names(conf, db, {})
    expected = ['mail.a.com', 'smtp.a.com', 'pop.a.com', 'autoconfig.a.com', 'autodiscover.a.com']
    assert seen['issued'] == [('a.com', expected)] and out['names'] == {'a.com': expected}
    assert db.saved == {'a.com': expected}
    vhost = (tmp / 'nginx' / 'cloudpanel-mailnames-a.com.conf').read_text()
    assert 'imap.a.com' not in vhost and 'listen 443 ssl' in vhost
    assert 'https://webmail.a.com/' in vhost and '%EMAILADDRESS%' in vhost
    assert '<hostname>cp1.host.net</hostname><port>993' in vhost  # imap. is the customer's site
    dovecot = (tmp / 'dovecot-names.conf').read_text()
    assert 'local_name mail.a.com {' in dovecot and 'autoconfig' not in dovecot
    reloads = seen['reloads']
    assert helper.do_names(conf, db, {})['changed'] is False
    assert len(seen['issued']) == 1 and seen['reloads'] == reloads


def test_nginx_strings_stay_inside_their_limit(helper, conf):
    domain = 'a' * 60 + '.' + 'b' * 60 + '.com.tr'
    xml = helper.autoconfig_xml(domain, lambda kind: kind + '.' + domain)
    assert len(xml) < 4000 and "'" not in xml and '$' not in xml


def test_failure_waits_and_deleted_domain_leaves_nothing(helper, world):
    conf, seen, tmp = world
    seen['ok'] = False
    db = NamesDB(['a.com'])
    assert helper.do_names(conf, db, {})['names'] == {'a.com': []}
    helper.do_names(conf, db, {})
    assert len(seen['issued']) == 1
    # A name that DNS answers now is a new question: no waiting.
    seen.update(ok=True, dns=lambda name: name.startswith('mail.'))
    assert helper.do_names(conf, db, {})['names'] == {'a.com': ['mail.a.com']}
    helper.do_names(conf, NamesDB([]), {})
    assert not list((tmp / 'nginx').iterdir()) and not list((tmp / 'names').iterdir())
    assert json.loads((tmp / 'state' / 'names.json').read_text()) == {}


def test_unreadable_database_never_removes_names(helper, world):
    conf, _seen, tmp = world
    helper.do_names(conf, NamesDB(['a.com']), {})
    broken = NamesDB([])
    broken._settings = {}
    with pytest.raises(helper.HelperError):
        helper.do_names(conf, broken, {})
    assert list((tmp / 'nginx').iterdir())


def test_long_interval_timers_use_a_clock_time():
    """"So long after the last run" plus a random delay lost its next run on
    daemon-reload: renewal and scans stopped without any failed unit."""
    for path in (ROOT / 'ops' / 'systemd').glob('*.timer'):
        text = path.read_text()
        if re.search(r'^RandomizedDelaySec=', text, re.M):
            assert re.search(r'^OnCalendar=', text, re.M), path.name
