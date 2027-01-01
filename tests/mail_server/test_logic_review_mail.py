"""Logic review fixes: rate limit without the spam filter (E2), alias loops (E10),
per-domain filter off (E11), real deletion (E12), keep-copy without a box (E13)."""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from test_catchall_spam_pop3 import _sqlite, render, schema_db

LOCAL = '/etc/rspamd/local.d/'


# ------------------------------------------------------------------------- E2
@pytest.fixture
def rspamd(helper, monkeypatch, tmp_path):
    """A host with rspamd; returns (ratelimit.conf path, systemctl calls, state)."""
    limit = tmp_path / 'ratelimit.conf'
    calls, state = [], {'active': True}
    monkeypatch.setattr(helper, 'RSPAMD_RATELIMIT_CONF', str(limit))
    monkeypatch.setattr(helper.shutil, 'which',
                        lambda name: '/usr/bin/' + name if name.startswith('rspam') else None)
    monkeypatch.setattr(helper, '_write_secure', lambda *a, **k: None)
    monkeypatch.setattr(helper.subprocess, 'run',
                        lambda cmd, **k: helper.subprocess.CompletedProcess(cmd, 0, '', ''))
    monkeypatch.setattr(helper, 'systemctl_active',
                        lambda name: state['active'] if name == 'rspamd' else False)

    def systemctl(service, action, timeout=60):
        calls.append(action)
        state['active'] = {'stop': False, 'restart': True}.get(action, state['active'])
        return 0, ''
    monkeypatch.setattr(helper, 'systemctl', systemctl)
    return limit, calls, state


def off_db(**extra):
    db = schema_db()
    db.spam_settings = lambda: dict(
        {'enabled': False, 'clamav': False, 'disabled_domains': []}, **extra)
    return db


@pytest.mark.parametrize('text,milter', [('rates {\n}\n', True), ('enabled = false;\n', False),
                                         (None, False)])
def test_milter_follows_the_limiter_when_the_filter_is_off(helper, conf, rspamd, text, milter):
    if text is not None:
        rspamd[0].write_text(text)
    main = render(helper, conf, off_db())['/etc/postfix/main.cf'][0]
    line = next(row for row in main.splitlines() if row.startswith('non_smtpd_milters'))
    # OpenDKIM keeps its place in front
    assert line.endswith('inet:127.0.0.1:12301' + (', inet:127.0.0.1:11332' if milter else ''))


def test_filter_off_keeps_rspamd_running_for_the_limits(helper, conf, rspamd, monkeypatch):
    limit, calls, state = rspamd
    limit.write_text('rates {\n}\n')
    monkeypatch.setattr(helper, '_apply', lambda *a, **k: {'status': 'ok'})
    out = helper.do_spam(conf, off_db(clamav=True), {'global_scope': True, 'enabled': False})
    assert out['enabled'] is False and out['rspamd'] == 'active' and out['clamav'] is False
    assert 'stop' not in calls and state['active']
    out = helper._reconcile_spam(conf, off_db())
    assert (out['enabled'], out['active']) == (False, True) and 'stop' not in calls
    # a stopped rspamd is brought back by reconcile
    state['active'] = False
    assert helper._reconcile_spam(conf, off_db())['active'] is True


def test_rspamd_stops_when_neither_filter_nor_limits_need_it(helper, conf, rspamd):
    limit, calls, state = rspamd
    limit.write_text('enabled = false;\n')
    assert helper._reconcile_spam(conf, off_db())['active'] is False and 'stop' in calls


def test_filter_can_be_switched_on_again_on_a_small_host(helper, conf, rspamd, monkeypatch):
    monkeypatch.setattr(helper, '_apply', lambda *a, **k: {'status': 'ok'})
    monkeypatch.setattr(helper, '_available_mb', lambda: 200)
    payload = {'global_scope': True, 'enabled': True}
    assert helper.do_spam(conf, off_db(), payload)['enabled'] is True
    rspamd[2]['active'] = False
    with pytest.raises(helper.HelperError):
        helper.do_spam(conf, off_db(), payload)


def test_neutral_rspamd_takes_no_spam_action(helper):
    files = helper.render_rspamd({'enabled': False, 'greylist': True, 'clamav': True,
                                  'quarantine': False, 'reject_threshold': 15}, redis='r:1')
    actions = files[LOCAL + 'actions.conf']
    for name in ('reject', 'add_header', 'greylist', 'rewrite_subject'):
        assert '%s = 999;\n' % name in actions
    assert files[LOCAL + 'milter_headers.conf'].endswith('enabled = false;\n')
    assert 'enabled = false;' in files[LOCAL + 'greylist.conf']
    assert 'servers' not in files[LOCAL + 'antivirus.conf']
    assert 'autolearn' not in files[LOCAL + 'classifier-bayes.conf']
    assert LOCAL + 'ratelimit.conf' not in files     # owned by cloudpanel-mail-limit


# ------------------------------------------------------------------------ E11
@pytest.mark.parametrize('threshold,rewrite,learn', [(6, 10, 12), (11, 11, 12), (20, 20, 20)])
def test_high_spam_threshold_is_not_undercut(helper, threshold, rewrite, learn):
    files = helper.render_rspamd({'enabled': True, 'spam_threshold': threshold,
                                  'reject_threshold': 25}, redis='r:1')
    actions = files[LOCAL + 'actions.conf']
    assert 'add_header = %.1f;' % threshold in actions
    assert 'rewrite_subject = %.1f;' % rewrite in actions
    assert 'autolearn = [-2.0, %.1f];' % learn in files[LOCAL + 'classifier-bayes.conf']


def test_domain_with_filter_off_has_no_threshold_left(helper):
    settings = helper.render_rspamd({'enabled': True, 'disabled_domains': ['off.example']})[
        LOCAL + 'settings.conf']
    for name in ('reject', 'add_header', 'greylist', 'rewrite_subject'):
        assert '%s = 999;' % name in settings


# ------------------------------------------------------------------------ E13
def test_keep_copy_needs_an_active_mailbox(helper):
    con, lookup = _sqlite(helper)
    assert lookup('info@a.test') == ['copy@remote.test', 'info@a.test']
    con.execute('UPDATE mailboxes SET active=0 WHERE id=10')
    assert lookup('info@a.test') == ['copy@remote.test']
    con.execute('DELETE FROM mailboxes WHERE id=10')
    assert lookup('info@a.test') == ['copy@remote.test']


# ------------------------------------------------------------------------ E10
def test_existing_loop_does_not_block_other_tenants(helper, conf, fake_db, monkeypatch):
    fake_db._forward_edges = [('a@loop.test', 'b@loop.test'), ('b@loop.test', 'a@loop.test')]
    monkeypatch.setattr(helper, '_apply', lambda *a, **k: {'status': 'ok', 'warnings': []})
    out = helper.do_sync(conf, fake_db, {})
    assert out['status'] == 'ok' and any('cycle' in item for item in out['warnings'])
    ok = {'domain': 'other.test', 'source_local': 'x', 'destinations': ['y@other.test']}
    assert helper.do_forwarder(conf, fake_db, ok)['status'] == 'ok'
    with pytest.raises(helper.HelperError):
        helper.do_forwarder(conf, fake_db, {'domain': 'loop.test', 'source_local': 'a',
                                            'destinations': ['b@loop.test']})


# ------------------------------------------------------------------------ E12
def _box(conf, domain, local, text='mail'):
    cur = Path(conf['vmail_home']) / domain / local / 'Maildir' / 'cur'
    cur.mkdir(parents=True)
    (cur / '1').write_text(text)
    return Path(conf['vmail_home']) / domain / local


def _everything(conf):
    return [p for p in Path(conf['vmail_home']).rglob('*') if p.is_file() or p.is_symlink()]


def test_mailbox_delete_destroys_only_that_mailbox(helper, conf, fake_db):
    gone, kept = _box(conf, 'a.test', 'info'), _box(conf, 'a.test', 'bob')
    out = helper.do_mailbox_delete(conf, fake_db, {'domain': 'a.test', 'local_part': 'info'})
    assert out['deleted'] is True and not gone.exists()
    assert _everything(conf) == [kept / 'Maildir' / 'cur' / '1']
    again = helper.do_mailbox_delete(conf, fake_db, {'domain': 'a.test', 'local_part': 'info'})
    assert again['deleted'] is False


def test_delete_never_follows_symlinks(helper, conf, fake_db, tmp_path):
    outside = tmp_path / 'outside'
    outside.mkdir()
    (outside / 'keep').write_text('x')
    home = _box(conf, 'a.test', 'info')
    (home / 'link').symlink_to(outside)
    (home.parent / 'alias').symlink_to(outside)
    helper.do_mailbox_delete(conf, fake_db, {'domain': 'a.test', 'local_part': 'info'})
    helper.do_mailbox_delete(conf, fake_db, {'domain': 'a.test', 'local_part': 'alias'})
    assert not (home.parent / 'alias').is_symlink() and (outside / 'keep').exists()
    # the domain directory itself is a symlink: refuse
    (Path(conf['vmail_home']) / 'b.test').symlink_to(outside)
    with pytest.raises(helper.HelperError):
        helper.do_mailbox_delete(conf, fake_db, {'domain': 'b.test', 'local_part': 'keep'})
    assert (outside / 'keep').exists()


def test_domain_delete_keeps_mail_and_key_when_apply_fails(helper, conf, fake_db, monkeypatch):
    home = _box(conf, 'a.test', 'info')
    key = Path(conf['dkim_dir']) / 'a.test'
    key.mkdir()

    def broken(*a, **k):
        raise helper.HelperError('command_failed', 'postfix check')
    monkeypatch.setattr(helper, '_apply', broken)
    with pytest.raises(helper.HelperError):
        helper.do_domain_delete(conf, fake_db, {'domain': 'a.test'})
    assert (home / 'Maildir' / 'cur' / '1').exists() and key.exists()
    monkeypatch.setattr(helper, '_apply', lambda *a, **k: {'status': 'ok'})
    assert helper.do_domain_delete(conf, fake_db, {'domain': 'a.test'})['deleted'] is True
    assert _everything(conf) == [] and not key.exists()


def test_old_archives_are_purged_and_live_mail_is_kept(helper, conf, tmp_path):
    outside = tmp_path / 'outside'
    outside.mkdir()
    (outside / 'keep').write_text('x')
    _box(conf, '.deleted/20261101T000000Z/a.test', 'info')
    live = _box(conf, 'a.test', 'info')
    (Path(conf['vmail_home']) / '.deleted' / 'link').symlink_to(outside)
    assert helper.purge_deleted_mail(conf) == 2
    assert _everything(conf) == [live / 'Maildir' / 'cur' / '1'] and (outside / 'keep').exists()
    trash = Path(conf['vmail_home']) / '.deleted'
    os.rmdir(trash)
    trash.symlink_to(outside)
    helper.purge_deleted_mail(conf)
    assert not trash.is_symlink() and (outside / 'keep').exists()


def test_dovecot_logs_rotate_and_mailstats_can_follow():
    from pathlib import Path
    ops = Path(__file__).resolve().parents[2] / 'ops'
    rule = (ops / 'mail-server/cloudpanel-dovecot.logrotate').read_text()
    template = (ops / 'mail-server/templates/dovecot.conf').read_text()
    for path in ('/var/log/dovecot.log', '/var/log/dovecot-info.log'):
        assert path in template and path in rule
    for word in ('delaycompress', 'missingok', 'doveadm log reopen', 'create 0600 root root'):
        assert word in rule
    assert 'copytruncate' not in rule      # the job follows the inode
    deploy = (ops / 'deploy-control-api.sh').read_text()
    assert deploy.count('ops/mail-server/cloudpanel-dovecot.logrotate') == 2
