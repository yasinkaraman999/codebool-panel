"""Catch-all map, spam -> Junk filing/learning and POP3 rendering (2026-12-17)."""
from __future__ import annotations

import sqlite3
from pathlib import Path

from mail_fixtures import FakeDB, ROOT

SCHEMA_COLUMNS = {
    'mail_domains': {'id', 'domain', 'active', 'dkim_selector', 'catchall_mailbox_id'},
    'mailboxes': {'id', 'domain_id', 'local_part', 'password_crypt', 'quota_mb', 'active'},
    'mail_aliases': {'domain_id', 'source_local', 'destination', 'active'},
    'mail_forwarders': {'domain_id', 'source_local', 'destination', 'active', 'keep_copy'},
}


def schema_db(catchall=True):
    columns = {name: set(cols) for name, cols in SCHEMA_COLUMNS.items()}
    if not catchall:
        columns['mail_domains'].discard('catchall_mailbox_id')
    return FakeDB(tables=tuple(columns), columns=columns)


def render(helper, conf, db, overrides=None):
    st = helper.resolve_settings(conf, db, overrides or {'mode': 'dev',
                                                         'hostname': 'mail.example.com'})
    return helper.render_all(conf, db, st, [])


def alias_query(helper, db):
    return helper.postfix_map_queries(db)['aliases']


# ------------------------------------------------------------------ catch-all
def test_catchall_absent_column_keeps_alias_map_unchanged(helper):
    query = alias_query(helper, schema_db(catchall=False))
    assert "WHERE '@' || d.domain" not in query
    assert 'catchall_mailbox_id' not in query


def test_catchall_map_is_same_domain_active_mailbox_only(helper):
    query = alias_query(helper, schema_db())
    assert "'@' || d.domain = '%s'" in query
    assert 'JOIN mailboxes m ON m.id = d.catchall_mailbox_id AND m.domain_id = d.id' in query
    assert '\n' not in query  # pgsql map query is one line


def _sqlite(helper):
    """Run the rendered Postfix alias query against an equivalent schema."""
    con = sqlite3.connect(':memory:')
    con.executescript('''
      CREATE TABLE mail_domains(id INTEGER PRIMARY KEY, domain TEXT, active INT,
                                dkim_selector TEXT, catchall_mailbox_id INT);
      CREATE TABLE mailboxes(id INTEGER PRIMARY KEY, domain_id INT, local_part TEXT,
                             password_crypt TEXT, quota_mb INT, active INT);
      CREATE TABLE mail_aliases(domain_id INT, source_local TEXT, destination TEXT,
                                active INT);
      CREATE TABLE mail_forwarders(domain_id INT, source_local TEXT, destination TEXT,
                                   active INT, keep_copy INT);
      INSERT INTO mail_domains VALUES (1,'a.test',1,'mail',NULL),(2,'b.test',1,'mail',NULL),
                                      (3,'off.test',0,'mail',NULL);
      INSERT INTO mailboxes VALUES (10,1,'info','x',1,1),(11,1,'bob','x',1,1),
                                   (12,1,'gone','x',1,0),(20,2,'admin','x',1,1),
                                   (30,3,'info','x',1,1);
      INSERT INTO mail_aliases VALUES (1,'sales','bob@a.test',1),(1,'bob','ext@remote.test',1);
      INSERT INTO mail_forwarders VALUES (1,'info','copy@remote.test',1,1);
    ''')
    query = alias_query(helper, schema_db())

    def lookup(key):
        rows = con.execute(query.replace('%s', key.replace("'", "''"))).fetchall()
        return sorted(row[0] for row in rows)
    return con, lookup


def test_catchall_resolution_matches_postfix_order(helper):
    con, lookup = _sqlite(helper)
    # Off (default): nothing for the wildcard, explicit rows as before.
    assert lookup('@a.test') == []
    assert lookup('sales@a.test') == ['bob@a.test']
    assert lookup('info@a.test') == ['copy@remote.test', 'info@a.test']  # keep_copy
    assert lookup('bob@a.test') == ['ext@remote.test']
    assert lookup('nobody@a.test') == []

    con.execute('UPDATE mail_domains SET catchall_mailbox_id=10 WHERE id=1')
    assert lookup('@a.test') == ['info@a.test']
    # Mailboxes map to themselves so the wildcard cannot shadow them ...
    assert lookup('info@a.test') == ['copy@remote.test', 'info@a.test']
    # ... but explicit aliases/forwarders keep winning (no extra identity row).
    assert lookup('bob@a.test') == ['ext@remote.test']
    assert lookup('sales@a.test') == ['bob@a.test']
    # Unknown and inactive local parts fall through to "@a.test" (catch-all).
    assert lookup('nobody@a.test') == []
    assert lookup('gone@a.test') == []
    # Other domains are not affected.
    assert lookup('@b.test') == [] and lookup('admin@b.test') == []


def test_catchall_never_crosses_domains_or_uses_inactive_targets(helper):
    con, lookup = _sqlite(helper)
    con.execute('UPDATE mail_domains SET catchall_mailbox_id=20 WHERE id=1')  # b.test box
    assert lookup('@a.test') == []
    con.execute('UPDATE mail_domains SET catchall_mailbox_id=12 WHERE id=1')  # inactive
    assert lookup('@a.test') == []
    con.execute('UPDATE mail_domains SET catchall_mailbox_id=30 WHERE id=3')  # inactive domain
    assert lookup('@off.test') == []


def test_suspended_domain_still_defers_before_aliases(helper, conf):
    main = render(helper, conf, schema_db())['/etc/postfix/main.cf'][0]
    assert ('smtpd_recipient_restrictions = check_recipient_access '
            'pgsql:/etc/postfix/pgsql-suspended-domains.cf, permit_sasl_authenticated, '
            'reject_unauth_destination') in main
    assert 'smtpd_relay_restrictions = permit_sasl_authenticated, reject_unauth_destination' in main


# --------------------------------------------------------------- spam / Junk
def _with_sieve(helper, monkeypatch, learn=True, pop3=False):
    real_exists = helper.os.path.exists
    monkeypatch.setattr(helper.shutil, 'which',
                        lambda name, *a, **k: '/usr/bin/' + name
                        if name in ('sievec', 'rspamc') else None)
    paths = {helper.IMAPSIEVE_PLUGIN: learn, helper.EXTPROGRAMS_PLUGIN: learn,
             helper.POP3_BINARY: pop3, helper.MANAGESIEVE_BINARY: False}
    monkeypatch.setattr(helper.os.path, 'exists',
                        lambda path: paths[path] if path in paths else real_exists(path))


def test_junk_is_special_use_subscribed_and_autoexpunged(helper, conf):
    dovecot = render(helper, conf, schema_db())['/etc/dovecot/dovecot.conf'][0]
    block = dovecot.split('mailbox Junk {', 1)[1].split('}', 1)[0]
    assert 'special_use = \\Junk' in block
    assert 'auto = subscribe' in block
    assert 'autoexpunge = 30d' in block


def test_spam_sieve_files_and_order(helper, conf, monkeypatch):
    _with_sieve(helper, monkeypatch)
    files = render(helper, conf, schema_db())
    dovecot = files['/etc/dovecot/dovecot.conf'][0]
    assert 'sieve_before = /etc/dovecot/sieve-katman/spam-to-junk.sieve' in dovecot
    assert 'sieve_before2 = ~/sieve-panel/vacation.sieve' in dovecot
    spam = files[helper.SPAM_SIEVE][0]
    assert 'fileinto :create "Junk";' in spam and 'stop;' in spam
    assert 'header :is "X-Spam" "Yes"' in spam
    assert 'header :matches "X-Spam-Status" "Yes,*"' in spam
    assert files[helper.SPAM_SIEVE][1] == 0o644


def test_imapsieve_learning_uses_global_pipe_only(helper, conf, monkeypatch):
    _with_sieve(helper, monkeypatch)
    files = render(helper, conf, schema_db())
    dovecot = files['/etc/dovecot/dovecot.conf'][0]
    assert 'mail_plugins = $mail_plugins quota imap_quota imap_sieve' in dovecot
    assert 'sieve_global_extensions = +vnd.dovecot.pipe +vnd.dovecot.environment' in dovecot
    # Users' own scripts never get the pipe extension.
    assert '\n  sieve_extensions' not in dovecot
    assert 'imapsieve_mailbox1_name = Junk' in dovecot
    assert 'imapsieve_mailbox2_from = Junk' in dovecot
    ham = files[helper.LEARN_HAM_SIEVE][0]
    assert 'if string "${mailbox}" "Trash"' in ham and 'rspamd-learn-ham.sh' in ham
    assert 'rspamd-learn-spam.sh' in files[helper.LEARN_SPAM_SIEVE][0]
    program = files[helper.SIEVE_PIPE_DIR + '/rspamd-learn-spam.sh']
    assert program[1] == 0o755 and program[2] == 'root:root'
    assert '--connect 127.0.0.1:11334' in program[0] and 'learn_spam' in program[0]
    assert '-P' not in program[0] and 'password' not in program[0].lower()
    assert program[0].rstrip().endswith('exit 0')


def test_no_learning_without_imapsieve_plugins(helper, conf, monkeypatch):
    _with_sieve(helper, monkeypatch, learn=False)
    files = render(helper, conf, schema_db())
    dovecot = files['/etc/dovecot/dovecot.conf'][0]
    assert 'imap_sieve' not in dovecot and 'imapsieve_' not in dovecot
    assert helper.SPAM_SIEVE in files and helper.LEARN_SPAM_SIEVE not in files


def test_global_sieve_compiled_and_failure_is_a_warning(helper, monkeypatch):
    calls = []

    class Proc:
        returncode = 1
        stdout = ''
        stderr = 'error: boom'

    monkeypatch.setattr(helper.shutil, 'which', lambda name, *a, **k: '/usr/bin/sievec')
    monkeypatch.setattr(helper, 'run', lambda cmd, **k: calls.append(cmd) or Proc())
    warnings = helper.compile_global_sieve({
        helper.SPAM_SIEVE: ('', 0o644, 'root:root'),
        helper.SIEVE_PIPE_DIR + '/rspamd-learn-spam.sh': ('', 0o755, 'root:root'),
        '/etc/postfix/main.cf': ('', 0o644, 'root:root')})
    assert calls == [['/usr/bin/sievec', helper.SPAM_SIEVE]]
    assert warnings and 'spam-to-junk.sieve' in warnings[0]


def test_reject_threshold_kept(helper):
    files = helper.render_rspamd({'enabled': True, 'spam_threshold': 6,
                                  'reject_threshold': 15, 'quarantine': False})
    assert 'reject = 15.0;\nadd_header = 6.0;' in files['/etc/rspamd/local.d/actions.conf']


# ---------------------------------------------------------------------- POP3
def test_pop3_rendered_only_when_installed(helper, conf, monkeypatch, tmp_path):
    cert, key = tmp_path / 'c.pem', tmp_path / 'k.pem'
    cert.write_text('c')
    key.write_text('k')
    tls = {'mode': 'public', 'hostname': 'mail.example.com', 'bind_address': '0.0.0.0',
           'tls_cert': str(cert), 'tls_key': str(key)}
    _with_sieve(helper, monkeypatch, pop3=False)
    off = render(helper, conf, schema_db(), dict(tls))['/etc/dovecot/dovecot.conf'][0]
    assert 'pop3-login' not in off and 'protocols = imap lmtp' in off
    _with_sieve(helper, monkeypatch, pop3=True)
    on = render(helper, conf, schema_db(), dict(tls))['/etc/dovecot/dovecot.conf'][0]
    assert 'protocols = imap pop3 lmtp' in on
    service = on.split('service pop3-login {', 1)[1].split('\n}\n', 1)[0]
    assert 'port = 110' in service and 'port = 995' in service and 'ssl = yes' in service
    # Same passdb (suspension/active rules) and TLS-only auth in public mode.
    assert 'disable_plaintext_auth = yes' in on
    assert helper.dovecot_listener_signature(off) != helper.dovecot_listener_signature(on)


def test_pop3_dev_mode_is_loopback(helper, conf, monkeypatch):
    _with_sieve(helper, monkeypatch, pop3=True)
    dovecot = render(helper, conf, schema_db())['/etc/dovecot/dovecot.conf'][0]
    service = dovecot.split('service pop3-login {', 1)[1].split('\n}\n', 1)[0]
    assert 'address = 127.0.0.1' in service and '*' not in service


def test_suspended_domain_blocks_pop3_login_via_shared_passdb(helper):
    password_query, _, _ = helper.mailbox_sql(FakeDB(
        tables=('mail_domains', 'mailboxes', 'domains'),
        columns={'mail_domains': {'id', 'domain', 'active'},
                 'mailboxes': {'domain_id', 'local_part', 'password_crypt', 'active'}}))
    assert "x.status = 'suspended'" in password_query and 'm.active' in password_query


def test_pop3_ports_in_firewall_and_fail2ban():
    helper_text = (ROOT / 'ops/mail-server/cloudpanel-mail-helper').read_text()
    assert 'MAIL_PORTS = (25, 143, 993, 587, 465, 110, 995)' in helper_text
    jail = (ROOT / 'ops/mail-server/fail2ban-mail.sh').read_text()
    assert 'port     = imap,imaps,pop3,pop3s,submission,submissions' in jail
    assert 'logpath  = /var/log/dovecot-info.log' in jail
    deploy = (ROOT / 'ops/deploy-control-api.sh').read_text()
    assert 'dovecot-pop3d=$dovecot_version' in deploy
    assert 'dovecot-pop3d' in (ROOT / 'ops/mail-server/install.sh').read_text()


def test_migration_070_catchall():
    sql = (ROOT / 'services/control-api/migrations/070_mail_catchall.sql').read_text()
    assert 'catchall_mailbox_id bigint' in sql
    assert 'REFERENCES mailboxes(id) ON DELETE SET NULL' in sql
    assert sql.rstrip().endswith('ON CONFLICT (version) DO NOTHING;')
    assert 'VALUES (70)' in sql
    assert Path(ROOT / 'services/control-api/migrations/070_mail_catchall.sql').exists()
