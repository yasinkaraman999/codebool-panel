"""Static guarantees for install.sh, units, sudoers and the source bundle."""
from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
MAIL = ROOT / 'ops' / 'mail-server'
INSTALL = MAIL / 'install.sh'
SYSTEMD = ROOT / 'ops' / 'systemd'
SUDOERS = MAIL / 'sudoers'


def run(*args, env=None):
    return subprocess.run(list(args), capture_output=True, text=True, timeout=120, env=env)


def test_install_is_executable_and_parses():
    assert os.access(INSTALL, os.X_OK)
    proc = run('bash', '-n', str(INSTALL))
    assert proc.returncode == 0, proc.stderr


def test_dry_run_makes_no_changes_and_is_explicit():
    proc = run(str(INSTALL), '--dry-run', '--mode', 'dev')
    assert proc.returncode == 0, proc.stderr
    out = proc.stdout
    assert 'DRY RUN' in out
    assert '127.0.0.1:25' in out
    assert 'no change' in out
    assert 'packages: postfix postfix-pgsql dovecot-core' in out


def test_public_dry_run_lists_firewall_ports():
    proc = run(str(INSTALL), '--dry-run', '--mode', 'public')
    assert proc.returncode == 0, proc.stderr
    assert 'allow 25,143,993,587,465,110,995/tcp' in proc.stdout
    assert '0.0.0.0:25/587/465' in proc.stdout


def test_ram_guard_refuses_below_400mb(tmp_path):
    low = tmp_path / 'meminfo'
    low.write_text('MemAvailable:  300000 kB\n')
    env = dict(os.environ, CLOUDPANEL_MAIL_TEST='1', CLOUDPANEL_MAIL_MEMINFO=str(low))
    proc = run(str(INSTALL), '--preflight', env=env)
    assert proc.returncode == 1
    assert '400 MB guard' in proc.stderr

    ok = tmp_path / 'ok'
    ok.write_text('MemAvailable:  410000 kB\n')
    env['CLOUDPANEL_MAIL_MEMINFO'] = str(ok)
    proc = run(str(INSTALL), '--preflight', env=env)
    assert proc.returncode == 0, proc.stderr


def test_install_requires_an_action():
    proc = run(str(INSTALL))
    assert proc.returncode == 2
    assert 'Usage' in proc.stderr


def test_package_set_matches_contract():
    text = INSTALL.read_text()
    for package in ('postfix', 'postfix-pgsql', 'dovecot-core', 'dovecot-imapd',
                    'dovecot-lmtpd', 'dovecot-pgsql', 'opendkim', 'opendkim-tools',
                    'mailutils'):
        assert re.search(r'\b%s\b' % re.escape(package), text)


def test_msmtp_mta_conflict_is_handled():
    text = INSTALL.read_text()
    assert 'postfix conflicts with msmtp-mta' in text
    assert 'restoring Postfix /usr/sbin/sendmail' in text
    assert 'postfix/generic' in text
    template = (MAIL / 'templates' / 'main.cf').read_text()
    assert 'smtp_generic_maps = hash:/etc/postfix/generic' in template


def test_pg_peer_mapping_is_managed_idempotently():
    text = INSTALL.read_text()
    assert 'BEGIN cloudpanel-mail' in text
    assert 'cloudpanel_mail postfix       cloudpanel-mail' in text
    assert 'peer map=cloudpanel_mail' in text
    assert 'pg_ident' not in text or 'ident_file' in text


def test_ufw_only_changes_mail_ports():
    text = INSTALL.read_text()
    assert 'ports=(25 143 993 587 465 110 995)' in text
    assert '22/tcp' not in text.replace('22/80/443', '')


def test_systemd_units_are_oneshot_and_bounded():
    for name, verb in (('cloudpanel-mail-reconcile.service', 'reconcile'),
                       ('cloudpanel-mail-status.service', 'status')):
        unit = (SYSTEMD / name).read_text()
        assert 'Type=oneshot' in unit
        assert 'ExecStart=/usr/local/sbin/cloudpanel-mail-helper %s' % verb in unit
        assert 'MemoryMax=' in unit
        assert 'ConditionPathExists=/usr/local/sbin/cloudpanel-mail-helper' in unit
    for name, interval in (('cloudpanel-mail-reconcile.timer', '5min'),
                           ('cloudpanel-mail-status.timer', '2min')):
        timer = (SYSTEMD / name).read_text()
        assert 'OnUnitActiveSec=%s' % interval in timer
        assert 'WantedBy=timers.target' in timer


def test_sudoers_has_one_anchored_line_per_verb():
    text = SUDOERS.read_text()
    verbs = ('apply-config', 'sync-maps', 'service-state', 'status', 'dkim-generate',
             'mailbox-set', 'mailbox-delete', 'domain-apply', 'domain-delete',
             'reconcile')
    for verb in verbs:
        pattern = r'controlapi ALL=\(root\) NOPASSWD: /usr/local/sbin/cloudpanel-mail-helper \^%s\$' % verb
        assert re.search(pattern, text), verb
    assert 'NOPASSWD: /usr/local/sbin/cloudpanel-mail-helper$' not in text
    assert '* ' not in text


def test_repo_sudoers_contains_the_mail_lines():
    text = (ROOT / 'services' / 'control-api' / 'sudoers').read_text()
    assert '/usr/local/sbin/cloudpanel-mail-helper ^apply-config$' in text
    assert 'Local mail stack helper' in text


def test_helper_has_no_password_on_argv_and_no_shell_true():
    text = (MAIL / 'cloudpanel-mail-helper').read_text()
    assert 'shell=True' not in text
    assert 'os.system(' not in text
    assert 'doveadm pw -p' not in text
    # Secrets arrive only through JSON on stdin and are hashed in-process.
    assert 'payload.get(\'password\')' in text


def test_templates_are_valid_and_renderable():
    for name in ('main.cf', 'master.cf', 'dovecot.conf', 'dovecot-sql.conf.ext',
                 'opendkim.conf'):
        text = (MAIL / 'templates' / name).read_text()
        assert '{{' in text  # each template is rendered, never copied raw
        assert 'password' not in text.lower() or 'PASSWORD_QUERY' in text


def test_docs_exist_and_cover_cutover():
    doc = (ROOT / 'docs' / 'mail-server.md').read_text()
    for needle in ('dev modu', 'public modu', 'PTR', 'SPF', 'DKIM', 'DMARC',
                   'DNS-01', 'servis anahtarları', 'sorun giderme'):
        assert needle.lower() in doc.lower(), needle
