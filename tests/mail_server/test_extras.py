"""Pure and static checks for the mail extras (forwarders, sieve, rspamd, webmail)."""
from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
HELPER = ROOT / 'ops' / 'mail-server' / 'cloudpanel-mail-helper'
SUDOERS = ROOT / 'ops' / 'mail-server' / 'sudoers'
INSTALL = ROOT / 'ops' / 'mail-server' / 'extras-install.sh'
ROTATE = ROOT / 'ops' / 'mail-server' / 'dkim-rotate.sh'
MIGRATION = ROOT / 'services' / 'control-api' / 'migrations' / '029_mail_extras.sql'
DOVECOT = ROOT / 'ops' / 'mail-server' / 'templates' / 'dovecot.conf'


def test_vacation_without_dates(helper):
    text = helper.render_vacation_sieve('İzinde', 'Yarın dönerim.', interval_days=3)
    assert 'vacation :days 3 :subject "İzinde" "Yarın dönerim.";' in text
    assert 'currentdate' not in text
    assert text.startswith('# Managed by cloudpanel-mail-helper')


def test_vacation_with_date_window(helper):
    text = helper.render_vacation_sieve('A', 'B', '2026-01-01', '2026-02-01', 2)
    assert 'require ["vacation", "date", "relational"];' in text
    assert 'currentdate :value "ge" "date" "2026-01-01"' in text
    assert 'currentdate :value "le" "date" "2026-02-01"' in text
    assert 'if allof (' in text


def test_vacation_rejects_crlf_subject(helper):
    with pytest.raises(helper.HelperError):
        helper.render_vacation_sieve('a\r\nBcc: x@y.z', 'body')


@pytest.mark.parametrize('body', ['', 'x' * 8193])
def test_vacation_body_bounds(helper, body):
    with pytest.raises(helper.HelperError):
        helper.render_vacation_sieve('subject', body)


@pytest.mark.parametrize('days', [0, 366, 'x'])
def test_vacation_interval_bounds(helper, days):
    with pytest.raises(helper.HelperError):
        helper.render_vacation_sieve('subject', 'body', interval_days=days)


def test_vacation_rejects_inverted_window(helper):
    with pytest.raises(helper.HelperError):
        helper.render_vacation_sieve('s', 'b', '2026-02-01', '2026-01-01')


def test_sieve_quote_escapes_backslash_quote_and_newline(helper):
    assert helper.sieve_quote('a"b\\c\nd') == '"a\\"b\\\\c\\nd"'


def test_parse_doveadm_quota_standard(helper):
    text = ('Username Quota name Type Value Limit %\n'
            'a@example.test User quota STORAGE 1024 2048 50%\n')
    rows = helper.parse_doveadm_quota(text)
    assert rows == [{'email': 'a@example.test', 'quota_name': 'User quota',
                     'type': 'STORAGE', 'used_kb': 1024, 'limit_kb': 2048,
                     'percent': 50}]


def test_parse_doveadm_quota_skips_noise_and_dash(helper):
    text = 'junk line\nb@example.test User quota STORAGE - - -\n'
    rows = helper.parse_doveadm_quota(text)
    assert rows[0]['used_kb'] is None and rows[0]['limit_kb'] is None
    assert rows[0]['percent'] is None


def test_parse_doveadm_quota_empty(helper):
    assert helper.parse_doveadm_quota('') == []


def test_rspamd_milter_header_routines_are_valid(helper):
    files = helper.render_rspamd({'enabled': True})
    text = files['/etc/rspamd/local.d/milter_headers.conf']
    assert 'x-spam-status' in text
    assert 'skip_local = false;' in text
    assert 'x-spam"' not in text


def test_rspamd_actions_use_valid_keys(helper):
    text = helper.render_rspamd({'enabled': True})[
        '/etc/rspamd/local.d/actions.conf']
    assert 'soft_reject' not in text and 'soft reject' not in text
    assert 'rewrite_subject =' in text and '"rewrite subject"' not in text


def test_rspamd_quarantine_never_rejects(helper):
    files = helper.render_rspamd({'enabled': True, 'spam_threshold': 6,
                                  'reject_threshold': 15, 'quarantine': True})
    assert 'reject = 999.0;' in files['/etc/rspamd/local.d/actions.conf']


def test_rspamd_rejects_at_threshold_when_not_quarantined(helper):
    files = helper.render_rspamd({'enabled': True, 'spam_threshold': 6,
                                  'reject_threshold': 14, 'quarantine': False})
    assert 'reject = 14.0;' in files['/etc/rspamd/local.d/actions.conf']
    assert 'add_header = 6.0;' in files['/etc/rspamd/local.d/actions.conf']


def test_rspamd_greylist_off_in_dev(helper):
    files = helper.render_rspamd({'enabled': True, 'greylist': False})
    assert 'enabled = false;' in files['/etc/rspamd/local.d/greylist.conf']


def test_rspamd_clamav_on_has_server(helper):
    files = helper.render_rspamd({'enabled': True, 'clamav': True})
    assert 'servers = "127.0.0.1:3310";' in files['/etc/rspamd/local.d/antivirus.conf']


def test_rspamd_clamav_off_has_no_server(helper):
    files = helper.render_rspamd({'enabled': True, 'clamav': False})
    antivirus = files['/etc/rspamd/local.d/antivirus.conf']
    assert 'servers' not in antivirus
    assert 'disabled' in antivirus


def test_rspamd_per_domain_disable_settings(helper):
    files = helper.render_rspamd({'enabled': True,
                                  'disabled_domains': ['off.example']})
    settings = files['/etc/rspamd/local.d/settings.conf']
    assert 'rcpt = "@off.example";' in settings
    assert 'reject = 999;' in settings


def test_rspamd_worker_uses_loopback_milter_port(helper):
    files = helper.render_rspamd({'enabled': True}, 11399)
    assert 'bind_socket = "127.0.0.1:11399";' in files[
        '/etc/rspamd/local.d/worker-proxy.inc']


def test_rspamd_never_enables_dkim_signing(helper):
    files = helper.render_rspamd({'enabled': True})
    assert 'enabled = false;' in files['/etc/rspamd/local.d/dkim_signing.conf']


def test_webmail_nginx_is_loopback_and_tls(helper, tmp_path):
    conf = helper.webmail_nginx_config(
        'example.test', 8888, 443, '/crt.pem', '/key.pem', 8888)
    assert 'server_name webmail.example.test;' in conf
    assert 'proxy_pass http://127.0.0.1:8888;' in conf
    assert 'listen 127.0.0.1:443 ssl;' in conf
    assert 'ssl_certificate /crt.pem;' in conf
    assert 'proxy_set_header X-Forwarded-Proto $scheme;' in conf


def test_webmail_nginx_rejects_bad_domain(helper):
    with pytest.raises(helper.HelperError):
        helper.webmail_nginx_config('../evil', 8888, 443, 'c', 'k', 8888)


def test_snappymail_requires_digest_pin(helper):
    with pytest.raises(helper.HelperError):
        helper.snappymail_run_args('djmaze/snappymail:latest', 'c', 8888, '/d')


def test_snappymail_binds_loopback(helper):
    args = helper.snappymail_run_args(
        'djmaze/snappymail:v2@sha256:' + 'a' * 64, 'c', 8899, '/data')
    assert '127.0.0.1:8899:8888' in args
    assert args[-1].endswith('@sha256:' + 'a' * 64)


RC = 'roundcube/roundcubemail:1.7.6-apache-nonroot@sha256:' + 'b' * 64


def test_default_webmail_is_pinned_roundcube(helper):
    image = helper.DEFAULTS['webmail_image']
    assert image.startswith('roundcube/roundcubemail:') and '@sha256:' in image
    assert helper.webmail_engine(image) == 'roundcube'
    assert helper.webmail_engine('djmaze/snappymail:v2@sha256:' + 'a' * 64) == 'snappymail'


def test_roundcube_container_is_locked_down(helper):
    args = helper.roundcube_run_args(RC, 'cloudpanel-webmail', 8888, '/data',
                                     '/data/config', '/logs', 'cp1.example.com')
    joined = ' '.join(args)
    for flag in ('--read-only', '--cap-drop ALL', 'no-new-privileges',
                 '--memory 384m', '--pids-limit'):
        assert flag in joined, flag
    assert '127.0.0.1:8888:8000' in args
    assert '/data/config:/var/roundcube/config:ro' in args
    assert any(a.startswith('/var/www/html:') for a in args)  # code on tmpfs
    assert 'ROUNDCUBEMAIL_DEFAULT_HOST=ssl://cp1.example.com' in args
    assert 'ROUNDCUBEMAIL_SMTP_SERVER=tls://cp1.example.com' in args
    assert '/var/vmail' not in joined
    assert args[-1] == RC
    with pytest.raises(helper.HelperError):
        helper.roundcube_run_args('roundcube/roundcubemail:latest', 'c', 8888,
                                  '/d', '/c', '/l', 'cp1.example.com')
    with pytest.raises(helper.HelperError):
        helper.roundcube_run_args(RC, 'c', 8888, '/d', '/c', '/l', 'bad host;')


def test_roundcube_config_has_no_password_and_rate_limit(helper):
    body = helper.roundcube_config('A' * 24)
    assert "$config['des_key'] = '" + 'A' * 24 in body
    assert "'login_rate_limit'] = 3" in body
    assert "'enable_installer'] = false" in body
    assert "'verify_peer' => true" in body
    with pytest.raises(helper.HelperError):
        helper.roundcube_config("x';system('id');//")


def test_webmail_public_vhost_serves_acme_and_https(helper):
    conf = helper.webmail_nginx_config(
        'example.com', 8888, 443, '/crt.pem', '/key.pem', 8888,
        public=True, acme_root='/var/acme')
    assert 'listen 80;' in conf and 'listen 443 ssl;' in conf
    assert 'location ^~ /.well-known/acme-challenge/' in conf
    assert 'root /var/acme;' in conf
    assert 'return 301 https://$host$request_uri;' in conf
    assert 'listen 127.0.0.1' not in conf
    # X-Forwarded-For is overwritten, never appended (no client spoofing).
    assert 'proxy_set_header X-Forwarded-For $remote_addr;' in conf
    with pytest.raises(helper.HelperError):
        helper.webmail_nginx_config('example.com', 8888, 443, 'c', 'k', 8888,
                                    public=True, acme_root='relative')


def test_helper_table_allow_list_includes_extras(helper):
    for table in ('mail_forwarders', 'mail_autoresponders',
                  'mail_webmail_settings', 'mail_webmail_domains',
                  'mail_spam_settings', 'mail_spam_domains',
                  'mail_dkim_selectors'):
        assert table in helper.DB.TABLES, table


def test_helper_verbs_include_mail_extras(helper):
    for verb in ('forwarder-apply', 'autoresponder-apply',
                 'autoresponder-delete', 'webmail-apply', 'spam-apply',
                 'dkim-rotate', 'dkim-expire', 'quota-report'):
        assert verb in helper.VERBS


def test_sudoers_are_anchored_allow_list():
    text = SUDOERS.read_text()
    lines = [line for line in text.splitlines()
             if line.startswith('controlapi ')]
    assert lines and all('NOPASSWD:' in line and line.rstrip().endswith('$')
                         for line in lines)
    for verb in ('forwarder-apply', 'autoresponder-apply', 'webmail-apply',
                 'spam-apply', 'dkim-rotate', 'quota-report'):
        assert any(verb in line for line in lines), verb
    assert 'ALL' not in re.sub(r'ALL=\(root\)', '', text)


def test_postfix_alias_map_unions_forwarders(helper, fake_db):
    queries = helper.postfix_map_queries(fake_db)
    assert 'mail_aliases' in queries['aliases']
    assert 'mail_forwarders' in queries['aliases']


def test_postfix_alias_map_keeps_copy_for_forwarders(helper, fake_db):
    fake_db._columns['mail_forwarders'] = {
        'source_local', 'domain_id', 'destination', 'keep_copy', 'active'}
    queries = helper.postfix_map_queries(fake_db)
    text = queries['aliases']
    assert 'f.keep_copy' in text
    assert "f.source_local || '@' || d.domain" in text


def test_forward_loop_detects_cycles_and_allows_external(helper):
    assert helper.forward_loop({'a@x.test': ['b@x.test'],
                                'b@x.test': ['c@x.test']},
                               'c@x.test', ['a@x.test']) is True
    assert helper.forward_loop({'a@x.test': ['b@x.test']},
                               'a@x.test', ['outside@remote.test']) is False
    assert helper.forward_loop({}, 'a@x.test', ['a@x.test']) is True
    assert helper.graph_has_cycle({'a@x.test': ['b@x.test'],
                                   'b@x.test': ['a@x.test']}) is True
    assert helper.graph_has_cycle({'a@x.test': ['b@x.test'],
                                   'b@x.test': ['c@x.test']}) is False


def test_forward_loop_is_bounded(helper):
    graph = {'n%d@x.test' % index: ['n%d@x.test' % (index + 1)]
             for index in range(200)}
    assert helper.forward_loop(graph, 'start@x.test', ['n0@x.test'],
                               max_depth=5) is True


def test_migration_029_declares_all_extras_tables():
    text = MIGRATION.read_text()
    for table in ('mail_forwarders', 'mail_autoresponders',
                  'mail_webmail_settings', 'mail_webmail_domains',
                  'mail_spam_settings', 'mail_spam_domains',
                  'mail_dkim_selectors'):
        assert 'CREATE TABLE ' + table in text, table
    assert 'schema_migrations(version) VALUES(29)' in text


def test_dovecot_template_has_sieve_tokens():
    text = DOVECOT.read_text()
    assert '{{SIEVE_LMTP}}' in text
    assert '{{SIEVE_CONF}}' in text


def test_helper_has_no_secrets_or_private_keys():
    text = HELPER.read_text()
    assert 'BEGIN RSA PRIVATE KEY' not in text
    assert 'BEGIN OPENSSH PRIVATE KEY' not in text
    assert not re.search(r'(?i)(ghp_|sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})', text)


def test_install_script_dry_run_plan():
    result = subprocess.run(['bash', str(INSTALL)], capture_output=True,
                            text=True, timeout=30,
                            env={**os.environ, 'PATH': '/usr/bin:/bin'})
    assert result.returncode == 0, result.stderr
    assert 'PLAN' in result.stdout
    assert 'rspamd=3.8.1-1ubuntu3' in result.stdout
    assert '--confirm' in result.stdout


def test_install_script_bash_syntax():
    result = subprocess.run(['bash', '-n', str(INSTALL)], capture_output=True,
                            text=True, timeout=30)
    assert result.returncode == 0, result.stderr


def test_rotate_script_help_and_confirm_contract():
    result = subprocess.run(['bash', str(ROTATE), '--help'], capture_output=True,
                            text=True, timeout=30)
    assert result.returncode == 0, result.stderr
    assert '--confirm' in result.stdout
    assert '--selector' in result.stdout
    text = ROTATE.read_text()
    assert 'DNS yazılmadı' in text
    assert '--only dkim' in text


def test_dkim_expire_service_and_timer_exist():
    service = ROOT / 'ops' / 'systemd' / 'cloudpanel-mail-dkim-expire.service'
    timer = ROOT / 'ops' / 'systemd' / 'cloudpanel-mail-dkim-expire.timer'
    assert 'dkim-expire' in service.read_text()
    assert 'OnCalendar' in timer.read_text()


# --- ManageSieve + panel autoresponder share one mailbox (2026-11-25) -------

def test_dovecot_sieve_layout_keeps_panel_and_user_scripts_apart(helper):
    conf = helper.sieve_conf(True)
    assert 'sieve = file:~/sieve;active=~/.dovecot.sieve' in conf
    # Spam filing runs first (no vacation reply to spam), then the panel
    # autoresponder, then the user's own script.
    assert 'sieve_before = /etc/dovecot/sieve-katman/spam-to-junk.sieve' in conf
    assert 'sieve_before2 = ~/sieve-panel/vacation.sieve' in conf
    assert helper.sieve_conf(False) == ''
    service = helper.managesieve_service('*', True)
    assert 'service managesieve-login' in service and 'port = 4190' in service
    assert helper.managesieve_service('*', False) == ''
    text = DOVECOT.read_text()
    assert 'protocols = imap{{POP3_PROTOCOL}} lmtp{{SIEVE_PROTOCOL}}' in text
    assert '{{MANAGESIEVE_SERVICE}}' in text


def _vac_conf(tmp_path):
    return {'vmail_home': str(tmp_path / 'vmail')}


def test_autoresponder_writes_only_the_panel_location(helper, tmp_path, monkeypatch):
    monkeypatch.setattr(helper.shutil, 'which', lambda name: None)
    conf = _vac_conf(tmp_path)
    home = tmp_path / 'vmail' / 'example.com' / 'info'
    (home / 'sieve').mkdir(parents=True)
    user_script = home / 'sieve' / 'roundcube.sieve'
    user_script.write_text('require ["fileinto"];\n')
    (home / '.dovecot.sieve').symlink_to('sieve/roundcube.sieve')
    out = helper.do_autoresponder(conf, None, {
        'domain': 'example.com', 'local_part': 'info', 'subject': 'İzin',
        'body': 'Dönünce yazarım.'})
    panel = home / 'sieve-panel' / 'vacation.sieve'
    assert out['enabled'] is True and Path(out['script']) == panel
    assert panel.read_text().startswith(helper.VACATION_MARKER)
    # The user's Roundcube filter and its active symlink are untouched.
    assert (home / '.dovecot.sieve').is_symlink()
    assert user_script.read_text() == 'require ["fileinto"];\n'
    helper.do_autoresponder(conf, None, {
        'domain': 'example.com', 'local_part': 'info', 'enabled': False})
    assert not panel.exists() and (home / '.dovecot.sieve').is_symlink()


def test_legacy_vacation_is_migrated_and_old_copy_removed(helper, tmp_path):
    conf = _vac_conf(tmp_path)
    home = tmp_path / 'vmail' / 'example.com' / 'info'
    (home / 'sieve').mkdir(parents=True)
    body = helper.render_vacation_sieve('A', 'B')
    (home / 'sieve' / 'cloudpanel-vacation.sieve').write_text(body)
    (home / '.dovecot.sieve').write_text(body)
    other = tmp_path / 'vmail' / 'example.com' / 'own'
    other.mkdir(parents=True)
    (other / '.dovecot.sieve').write_text('keep;\n')  # a user's own script
    assert helper.migrate_legacy_vacations(conf) == 1
    assert (home / 'sieve-panel' / 'vacation.sieve').read_text() == body
    assert not (home / '.dovecot.sieve').exists()
    assert not (home / 'sieve' / 'cloudpanel-vacation.sieve').exists()
    assert (other / '.dovecot.sieve').read_text() == 'keep;\n'
    assert helper.migrate_legacy_vacations(conf) == 0


def test_roundcube_managesieve_is_filters_only_over_verified_tls(helper):
    body = helper.roundcube_config('A' * 24, mail_host='cp1.example.com')
    assert "'managesieve_host'] = 'tls://cp1.example.com'" in body
    assert "'managesieve_port'] = 4190" in body
    assert "'managesieve_vacation'] = 0" in body
    assert "'managesieve_raw_editor'] = false" in body
    assert body.count("'verify_peer' => true") == 3
    assert 'managesieve' not in helper.roundcube_config('A' * 24)
    args = helper.roundcube_run_args(RC, 'c', 8888, '/d', '/c', '/l', 'cp1.example.com')
    assert 'ROUNDCUBEMAIL_PLUGINS=archive,zipdownload,managesieve,markasjunk' in args
    with pytest.raises(helper.HelperError):
        helper.roundcube_config('A' * 24, mail_host="x';system('id');//")


def test_managesieve_port_opens_only_on_the_webmail_bridge(helper, monkeypatch):
    calls, status = [], {'text': 'Status: active\n'}

    def fake_run(argv, timeout=0, check=True):
        calls.append(argv)
        if argv[:2] == ['ufw', 'status']:
            return subprocess.CompletedProcess(argv, 0, status['text'], '')
        return subprocess.CompletedProcess(argv, 0, '', '')
    monkeypatch.setattr(helper, 'run', fake_run)
    monkeypatch.setattr(helper.shutil, 'which', lambda name: '/usr/sbin/ufw')
    assert helper.sync_sieve_firewall('public', True)['changed'] is True
    assert ['ufw', 'allow', 'in', 'on', 'docker0', 'to', 'any', 'port', '4190',
            'proto', 'tcp', 'comment', 'katman webmail sieve'] in calls
    status['text'] += '4190/tcp on docker0 ALLOW IN Anywhere # katman webmail sieve\n'
    calls.clear()
    assert helper.sync_sieve_firewall('public', True)['changed'] is False
    assert helper.sync_sieve_firewall('dev', True)['changed'] is True
    assert ['ufw', 'delete', 'allow', 'in', 'on', 'docker0', 'to', 'any', 'port',
            '4190', 'proto', 'tcp'] in calls


def test_rspamd_dns_uses_local_resolver_when_present(helper):
    files = helper.render_rspamd({'enabled': True}, resolver='127.0.0.1:5335')
    assert 'nameserver = ["127.0.0.1:5335"];' in files[
        '/etc/rspamd/local.d/options.inc']


def test_rspamd_dns_keeps_system_resolver_without_local_one(helper):
    options = helper.render_rspamd({'enabled': True})[
        '/etc/rspamd/local.d/options.inc']
    assert 'nameserver' not in options
    assert 'timeout = 2s' in options


def test_rspamd_redis_enables_bayes_backend(helper):
    files = helper.render_rspamd({'enabled': True}, redis='127.0.0.1:6379')
    assert 'servers = "127.0.0.1:6379";' in files['/etc/rspamd/local.d/redis.conf']
    bayes = files['/etc/rspamd/local.d/classifier-bayes.conf']
    assert 'backend = "redis";' in bayes and 'autolearn = [-2.0, 12.0];' in bayes


def test_rspamd_without_redis_sets_no_servers(helper):
    files = helper.render_rspamd({'enabled': True})
    assert 'servers =' not in files['/etc/rspamd/local.d/redis.conf']
    assert 'backend =' not in files['/etc/rspamd/local.d/classifier-bayes.conf']


def test_rspamd_resolver_script_stays_off_port_53():
    from pathlib import Path
    text = (Path(__file__).resolve().parents[2]
            / 'ops/mail-server/rspamd-resolver.sh').read_text()
    assert 'port: 5335' in text and 'interface: 127.0.0.1' in text
    assert 'mask unbound-resolvconf.service' in text


def test_rspamd_restarts_when_config_is_newer_than_process(helper, tmp_path, monkeypatch):
    conf = tmp_path / 'options.inc'
    conf.write_text('x')
    monkeypatch.setattr(helper, '_rspamd_started_at', lambda: conf.stat().st_mtime - 60)
    assert helper._rspamd_config_newer([str(conf)])
    monkeypatch.setattr(helper, '_rspamd_started_at', lambda: conf.stat().st_mtime + 60)
    assert not helper._rspamd_config_newer([str(conf)])
    monkeypatch.setattr(helper, '_rspamd_started_at', lambda: 0.0)
    assert not helper._rspamd_config_newer([str(conf)])
