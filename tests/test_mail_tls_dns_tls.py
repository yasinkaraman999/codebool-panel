"""Static and dry-run tests for ops/mail-server/tls.sh and the renewal units."""
from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
TLS = ROOT / 'ops' / 'mail-server' / 'tls.sh'
RELOAD = ROOT / 'ops' / 'mail-server' / 'tls-reload.sh'
SYSTEMD = ROOT / 'ops' / 'systemd'
TOKEN = 'cf-token-SECRET-9f3a'


def bash(*args, env=None):
    return subprocess.run(['bash', *map(str, args)], capture_output=True,
                          text=True, timeout=120, env=env)


def write_env(tmp_path):
    env_file = tmp_path / 'cloudflare.env'
    env_file.write_text('CLOUDFLARE_API_TOKEN=%s\n'
                        'CLOUDFLARE_ACCOUNT_ID=acc-123\n'
                        'CLOUDFLARE_ZONE_NAME=acmehost.example\n' % TOKEN)
    env_file.chmod(stat.S_IRUSR | stat.S_IWUSR)
    return env_file


def tls_env(tmp_path, **extra):
    values = dict(os.environ)
    values.update({
        'CLOUDPANEL_MAIL_TEST': '1',
        'MAIL_TLS_CERT_DIR': str(tmp_path / 'certs'),
        'MAIL_TLS_ACME_HOME': str(tmp_path / 'acme'),
        'MAIL_TLS_CERT_HOME': str(tmp_path / 'acme-certs'),
        'MAIL_TLS_STATE_DIR': str(tmp_path / 'state'),
        'MAIL_TLS_BACKUP_DIR': str(tmp_path / 'backup'),
        'MAIL_TLS_SYSTEMD_DIR': str(SYSTEMD),
    })
    values.update(extra)
    return values


def test_scripts_parse():
    for script in (TLS, RELOAD):
        proc = bash('-n', script)
        assert proc.returncode == 0, proc.stderr
        assert os.access(script, os.X_OK)


def test_pinned_release_and_no_curl_pipe():
    text = TLS.read_text()
    assert 'ACME_VERSION="3.1.6"' in text
    assert ('ACME_SHA256="0d3f9000ac44a6331314742a88c475f79134e24fc99199788365'
            '2adc59efc486"') in text
    code = '\n'.join(line for line in text.splitlines()
                      if not line.strip().startswith('#'))
    assert not re.search(r'curl[^\n|]*\|\s*(ba)?sh', code)
    assert 'sha256' in text.lower()
    assert 'set -euo pipefail' in text


def test_secrets_are_exported_not_passed_on_argv():
    text = TLS.read_text()
    assert 'export CF_Token="$CF_TOKEN"' in text
    assert '--token' not in text
    assert 'CF_TOKEN=$CF_TOKEN ' not in text  # no inline VAR=value argv
    assert 'set -x' not in text


def test_staging_then_production_gate():
    text = TLS.read_text()
    assert 'LE_STAGING' in text and 'LE_PROD' in text
    assert 'staging-first required' in text
    assert '--staging' in text and '--install' in text


def test_reload_hook_targets_all_three_services():
    text = RELOAD.read_text()
    assert 'postfix' in text and 'dovecot' in text and 'opendkim' in text
    assert 'postfix check' in text
    assert 'doveconf -n' in text


def test_dry_run_prints_plan_and_creates_nothing(tmp_path):
    env_file = write_env(tmp_path)
    env = tls_env(tmp_path)
    proc = bash(TLS, '--dry-run', '--hostname', 'mail.acmehost.example',
                '--env-file', env_file, env=env)
    assert proc.returncode == 0, proc.stderr
    out = proc.stdout + proc.stderr
    assert 'DRY RUN' in out
    assert 'token=set' in out
    assert 'staging DNS-01' in out
    assert TOKEN not in out
    assert not (tmp_path / 'certs').exists()
    assert not (tmp_path / 'acme').exists()


def test_dry_run_is_idempotent(tmp_path):
    env_file = write_env(tmp_path)
    env = tls_env(tmp_path)
    first = bash(TLS, '--dry-run', '--hostname', 'mail.acmehost.example',
                 '--env-file', env_file, env=env)
    second = bash(TLS, '--dry-run', '--hostname', 'mail.acmehost.example',
                  '--env-file', env_file, env=env)
    assert first.returncode == second.returncode == 0
    assert first.stdout == second.stdout


def test_install_refuses_without_staging_marker(tmp_path):
    env_file = write_env(tmp_path)
    env = tls_env(tmp_path)
    proc = bash(TLS, '--install', '--hostname', 'mail.acmehost.example',
                '--env-file', env_file, env=env)
    assert proc.returncode == 1
    assert 'staging-first required' in proc.stderr
    assert not (tmp_path / 'certs').exists()
    assert not (tmp_path / 'acme').exists()


def test_hostname_outside_zone_is_refused(tmp_path):
    env_file = write_env(tmp_path)
    env = tls_env(tmp_path)
    proc = bash(TLS, '--dry-run', '--hostname', 'mail.example.net',
                '--env-file', env_file, env=env)
    assert proc.returncode == 1
    assert 'outside zone' in proc.stderr


def test_env_loader_fails_closed_without_test_mode(tmp_path):
    env_file = write_env(tmp_path)
    env = tls_env(tmp_path)
    env.pop('CLOUDPANEL_MAIL_TEST')
    proc = bash(TLS, '--dry-run', '--hostname', 'mail.acmehost.example',
                '--env-file', env_file, env=env)
    assert proc.returncode == 1
    assert 'owned by root' in proc.stderr or 'mode must be 0600' in proc.stderr
    assert TOKEN not in proc.stderr


def test_renewal_units_are_static_and_bounded():
    service = (SYSTEMD / 'cloudpanel-mail-acme.service').read_text()
    timer = (SYSTEMD / 'cloudpanel-mail-acme.timer').read_text()
    assert 'Type=oneshot' in service
    assert 'ExecStart=/usr/local/sbin/cloudpanel-mail-tls --renew' in service
    assert 'MemoryMax=128M' in service
    assert 'ConditionPathExists=/usr/local/sbin/cloudpanel-mail-tls' in service
    assert 'OnCalendar=*-*-* 03:50:00' in timer
    assert 'Persistent=true' in timer
    assert 'WantedBy=timers.target' in timer


@pytest.mark.skipif(shutil.which('shellcheck') is None,
                    reason='shellcheck not installed')
@pytest.mark.parametrize('script', [TLS, RELOAD])
def test_shellcheck(script):
    proc = subprocess.run(['shellcheck', '-x', '-S', 'warning', str(script)],
                          capture_output=True, text=True, timeout=120)
    assert proc.returncode == 0, proc.stdout + proc.stderr


def test_helper_and_installer_use_etc_ssl_mail():
    helper = (ROOT / 'ops' / 'mail-server' / 'cloudpanel-mail-helper').read_text()
    installer = (ROOT / 'ops' / 'mail-server' / 'install.sh').read_text()
    assert "'tls_cert': '/etc/ssl/mail/fullchain.pem'" in helper
    assert "'tls_key': '/etc/ssl/mail/privkey.pem'" in helper
    assert 'install -d -m 0755 -o root -g root /etc/ssl/mail' in installer
    assert "say \"  dirs: /var/vmail" in installer


def test_acme_installer_runs_from_extracted_dir_and_supports_dns_wait():
    text = TLS.read_text()
    assert 'cd "$tmp/acme.sh-$ACME_VERSION"' in text
    assert 'MAIL_TLS_DNSSLEEP' in text
    assert '--dnssleep' in text
