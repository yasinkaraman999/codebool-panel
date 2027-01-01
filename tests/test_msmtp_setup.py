"""Static and local-delivery guarantees for the outbound msmtp relay.

Static tests never touch /etc and never need root; they drive the scripts with
CLOUDPANEL_MAIL_TEST_UNPRIVILEGED=1 and temporary prefixes. The delivery tests
start ops/mail/debug-sink.py on loopback and skip when msmtp is unavailable.
"""
from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
MAIL = ROOT / 'ops' / 'mail'
SYSTEMD = ROOT / 'ops' / 'systemd'
INSTALL = MAIL / 'install-msmtp.sh'
TEST_SEND = MAIL / 'test-send.sh'
SINK = MAIL / 'debug-sink.py'
NOTIFY = MAIL / 'cloudpanel-mail-notify'
RENDER = MAIL / 'render_msmtprc.py'
DROPIN = SYSTEMD / 'cloudpanel-alert@.service.d' / '10-mail.conf'
DOCS = ROOT / 'docs' / 'mail.md'

SECRET = 'test-password-not-real'


def run(*args, env=None, timeout=120, **kwargs):
    return subprocess.run(list(args), capture_output=True, text=True,
                          timeout=timeout, env=env, **kwargs)


def load_renderer():
    spec = importlib.util.spec_from_file_location('render_msmtprc', RENDER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def write_env(path: Path, **overrides) -> Path:
    values = {
        'SMTP_HOST': 'smtp.example.com',
        'SMTP_PORT': '587',
        'SMTP_USER': 'alerts@example.com',
        'SMTP_PASSWORD': SECRET,
        'SMTP_FROM': 'alerts@example.com',
        'SMTP_TLS': 'starttls',
        'SMTP_TLS_VERIFY': '1',
        'ADMIN_EMAIL': 'admin@example.com',
    }
    values.update(overrides)
    path.write_text(''.join('%s=%s\n' % item for item in values.items()
                            if item[1] is not None))
    path.chmod(0o600)
    return path


@pytest.fixture()
def prefix(tmp_path):
    for name in ('etc', 'state', 'sbin', 'lib', 'systemd'):
        (tmp_path / name).mkdir()
    (tmp_path / 'etc' / 'aliases').write_text('postmaster: root\n')
    return tmp_path


def mail_env(prefix: Path, env_file: Path) -> dict:
    env = dict(os.environ)
    env.update({
        'CLOUDPANEL_MAIL_ETC': str(prefix / 'etc'),
        'CLOUDPANEL_SMTP_ENV': str(env_file),
        'CLOUDPANEL_MAIL_STATE': str(prefix / 'state'),
        'CLOUDPANEL_MAIL_SBIN': str(prefix / 'sbin'),
        'CLOUDPANEL_MAIL_LIB': str(prefix / 'lib'),
        'CLOUDPANEL_SYSTEMD_DIR': str(prefix / 'systemd'),
        'CLOUDPANEL_MAIL_TEST_UNPRIVILEGED': '1',
        'CLOUDPANEL_MAIL_SRC': str(MAIL),
    })
    return env


# --- static -----------------------------------------------------------------

def test_shell_and_python_parse():
    for script in (INSTALL, TEST_SEND, MAIL / 'deploy-mail.sh', NOTIFY):
        result = run('bash', '-n', str(script))
        assert result.returncode == 0, (script.name, result.stderr)
    for module in (SINK, RENDER):
        result = run(sys.executable, '-c',
                     'import sys; compile(open(sys.argv[1]).read(), sys.argv[1], "exec")',
                     str(module))
        assert result.returncode == 0, (module.name, result.stderr)


def test_install_contract():
    text = INSTALL.read_text()
    assert text.startswith('#!/usr/bin/env bash')
    assert 'set -euo pipefail' in text
    for marker in ('--dry-run', '--install', '--remove', 'msmtp-mta', 'sendmail',
                   '--replace-mta', 'apt-get install', 'cloudpanel-alert@.service.d',
                   '/etc/cloudpanel-control/smtp.env', 'mail_settings', '--db-json'):
        assert marker in text, marker
    assert re.search(r'(?m)^\s*(source|\.)\s', text) is None
    assert 'SMTP_PASSWORD' in (RENDER.read_text())
    assert 'eval ' not in text
    assert 'apt-get install -y postfix' not in text


def test_renderer_never_prints_or_sources_secrets(prefix):
    env_file = write_env(prefix / 'smtp.env')
    result = run('bash', str(INSTALL), '--dry-run', env=mail_env(prefix, env_file))
    assert result.returncode == 0, result.stderr
    assert SECRET not in result.stdout and SECRET not in result.stderr
    assert 'password ****' in result.stdout
    assert 'tls_trust_file /etc/ssl/certs/ca-certificates.crt' in result.stdout
    assert not (prefix / 'etc' / 'msmtprc').exists()


def test_install_writes_secure_config_and_is_idempotent(prefix):
    env_file = write_env(prefix / 'smtp.env')
    env = mail_env(prefix, env_file)

    first = run('bash', str(INSTALL), '--install', env=env)
    assert first.returncode == 0, first.stderr
    assert SECRET not in first.stdout and SECRET not in first.stderr

    msmtprc = prefix / 'etc' / 'msmtprc'
    assert msmtprc.exists()
    assert oct(msmtprc.stat().st_mode & 0o777) == '0o600'
    text = msmtprc.read_text()
    assert 'account default' in text
    assert 'host smtp.example.com' in text
    assert 'port 587' in text
    assert 'tls_starttls on' in text
    assert 'tls_certcheck on' in text
    assert 'aliases /etc/aliases' in text
    assert SECRET in text  # the 0600 config must be able to authenticate

    aliases = (prefix / 'etc' / 'aliases').read_text()
    assert 'postmaster: root' in aliases
    assert 'root: admin@example.com' in aliases
    assert aliases.count('root: admin@example.com') == 1

    assert (prefix / 'systemd' / 'cloudpanel-alert@.service.d' / '10-mail.conf').exists()
    notify = prefix / 'sbin' / 'cloudpanel-mail-notify'
    assert notify.exists() and os.access(notify, os.X_OK)
    assert (prefix / 'sbin' / 'cloudpanel-mail-test-send').exists()
    assert (prefix / 'lib' / 'debug-sink.py').exists()

    before = msmtprc.read_bytes()
    second = run('bash', str(INSTALL), '--install', env=env)
    assert second.returncode == 0, second.stderr
    assert msmtprc.read_bytes() == before
    assert (prefix / 'etc' / 'aliases').read_text().count('# BEGIN cloudpanel-mail') == 1


def test_install_refuses_missing_env(prefix):
    missing = prefix / 'absent.env'
    result = run('bash', str(INSTALL), '--install', env=mail_env(prefix, missing))
    assert result.returncode != 0
    assert 'smtp env missing' in result.stderr
    assert not (prefix / 'etc' / 'msmtprc').exists()


def test_remove_restores_alias_file(prefix):
    env_file = write_env(prefix / 'smtp.env')
    env = mail_env(prefix, env_file)
    assert run('bash', str(INSTALL), '--install', env=env).returncode == 0
    result = run('bash', str(INSTALL), '--remove', env=env)
    assert result.returncode == 0, result.stderr
    assert not (prefix / 'etc' / 'msmtprc').exists()
    assert not (prefix / 'systemd' / 'cloudpanel-alert@.service.d' / '10-mail.conf').exists()
    assert not (prefix / 'sbin' / 'cloudpanel-mail-notify').exists()
    aliases = (prefix / 'etc' / 'aliases').read_text()
    assert 'cloudpanel-mail' not in aliases
    assert 'postmaster: root' in aliases


def test_env_values_are_data_not_shell(prefix):
    env_file = write_env(prefix / 'smtp.env',
                         SMTP_PASSWORD='$(touch %s/pwned)' % prefix)
    env = mail_env(prefix, env_file)
    result = run('bash', str(INSTALL), '--install', env=env)
    assert result.returncode == 0, result.stderr
    assert not (prefix / 'pwned').exists()
    assert '$(touch' not in result.stdout


@pytest.mark.parametrize('overrides,needle', [
    ({'SMTP_HOST': ''}, 'SMTP_HOST'),
    ({'SMTP_PORT': '70000'}, 'SMTP_PORT'),
    ({'SMTP_FROM': 'not-an-address'}, 'SMTP_FROM'),
    ({'SMTP_TLS': 'plain'}, 'SMTP_TLS'),
    ({'SMTP_TLS_VERIFY': 'maybe'}, 'SMTP_TLS_VERIFY'),
    ({'SMTP_AUTH': 'on', 'SMTP_USER': None, 'SMTP_PASSWORD': None}, 'SMTP_AUTH'),
])
def test_invalid_env_is_rejected(prefix, overrides, needle):
    env_file = write_env(prefix / 'smtp.env', **overrides)
    result = run('bash', str(INSTALL), '--dry-run', env=mail_env(prefix, env_file))
    assert result.returncode == 1
    assert needle in result.stderr


def test_unknown_key_is_rejected(prefix):
    env_file = write_env(prefix / 'smtp.env')
    with env_file.open('a') as handle:
        handle.write('SMTP_PASSWORD_REF=/run/secrets/x\n')
    result = run('bash', str(INSTALL), '--dry-run', env=mail_env(prefix, env_file))
    assert result.returncode == 1
    assert 'unknown key' in result.stderr


def test_admin_defaults_to_from_and_password_is_quoted(tmp_path):
    renderer = load_renderer()
    values = renderer.parse_env(str(write_env(tmp_path / 'smtp.env',
                                              ADMIN_EMAIL=None,
                                              SMTP_PASSWORD='pass with space')))
    settings = renderer.build_settings(values)
    assert settings['admin'] == 'alerts@example.com'
    config = renderer.render_config(settings)
    assert 'password "pass with space"' in config
    assert renderer.redact_config(config).count('pass with space') == 0


def test_legacy_password_alias_is_normalised(tmp_path):
    renderer = load_renderer()
    legacy = tmp_path / 'legacy.env'
    write_env(legacy)
    body = legacy.read_text().replace('SMTP_PASSWORD=', 'SMTP_PASS=')
    legacy.write_text(body)
    legacy.chmod(0o600)
    values = renderer.parse_env(str(legacy))
    assert values['SMTP_PASSWORD'] == SECRET
    assert 'SMTP_PASS' not in values

    legacy.write_text(legacy.read_text() + 'SMTP_PASSWORD=%s\n' % SECRET)
    with pytest.raises(renderer.EnvError):
        renderer.parse_env(str(legacy))


def test_mail_settings_row_merges_with_env(tmp_path):
    renderer = load_renderer()
    env_file = tmp_path / 'smtp.env'
    env_file.write_text('SMTP_USER=alerts@example.com\n'
                        'SMTP_PASSWORD=%s\n' % SECRET)
    env_file.chmod(0o600)
    db_file = tmp_path / 'mail_settings.json'
    db_file.write_text(json.dumps({
        'host': 'smtp.provider.test', 'port': 465, 'mode': 'ssl',
        'username': 'db-user', 'from_addr': 'alerts@provider.test',
        'tls_verify': False, 'enabled': True}))

    values = renderer.parse_env(str(env_file))
    merged, overrides = renderer.merge_sources(values, renderer.load_db_values(str(db_file)))
    settings = renderer.build_settings(merged)
    assert overrides == ['SMTP_USER']  # env user differs from mail_settings.username
    assert settings['host'] == 'smtp.provider.test'
    assert settings['port'] == 465
    assert settings['tls'] == 'ssl'
    assert settings['verify'] is False
    assert settings['from'] == 'alerts@provider.test'

    config = renderer.render_config(settings)
    assert 'tls_starttls off' in config
    assert 'tls_certcheck off' in config
    assert 'password %s' % SECRET in config


def test_install_uses_mail_settings_row(prefix):
    env_file = prefix / 'smtp.env'
    env_file.write_text('SMTP_USER=alerts@example.com\n'
                        'SMTP_PASSWORD=%s\n' % SECRET)
    env_file.chmod(0o600)
    db_file = prefix / 'mail_settings.json'
    db_file.write_text(json.dumps({
        'host': 'smtp.from-db.test', 'port': 587, 'mode': 'starttls',
        'username': 'alerts@example.com', 'from_addr': 'alerts@from-db.test',
        'tls_verify': True, 'enabled': True}))
    env = mail_env(prefix, env_file)
    env['CLOUDPANEL_MAIL_DB_JSON'] = str(db_file)

    result = run('bash', str(INSTALL), '--install', env=env)
    assert result.returncode == 0, result.stderr
    assert SECRET not in result.stdout and SECRET not in result.stderr
    text = (prefix / 'etc' / 'msmtprc').read_text()
    assert 'host smtp.from-db.test' in text
    assert 'from alerts@from-db.test' in text
    assert 'tls_trust_file' in text
    assert 'root: alerts@from-db.test' in (prefix / 'etc' / 'aliases').read_text()

    again = run('bash', str(INSTALL), '--install', env=env)
    assert again.returncode == 0, again.stderr
    assert (prefix / 'etc' / 'msmtprc').read_text() == text


def test_sendmail_shim_and_optional_posture():
    text = INSTALL.read_text()
    assert 'dpkg-query' in text and 'postfix' in text
    assert 'ss -ltn' in text
    assert 'listener: none' in text
    assert 'no socket unit' in text or 'no :25' in text
    notify = NOTIFY.read_text()
    assert 'command -v msmtp' in notify and 'skipping mail' in notify
    assert 'CLOUDPANEL_MAIL_STRICT' in notify
    for path in (MAIL / 'install-msmtp.sh', MAIL / 'test-send.sh', DROPIN):
        body = path.read_text()
        assert 'ListenStream' not in body and 'ListenDatagram' not in body


def test_unit_wiring_mails_on_failure():
    dropin = DROPIN.read_text()
    assert 'ExecStart=-/usr/local/sbin/cloudpanel-mail-notify %i' in dropin
    assert not re.search(r'^ExecStart=\s*$', dropin, re.M)
    for name in ('cloudpanel-backup.service', 'cloudpanel-backup-verify.service'):
        unit = (SYSTEMD / name).read_text()
        assert 'OnFailure=cloudpanel-alert@' in unit, name
    helper = NOTIFY.read_text()
    assert 'journalctl -u "$UNIT"' in helper
    assert 'ADMIN_EMAIL' in helper
    assert 'timeout 45' in helper


def test_test_send_contract():
    text = TEST_SEND.read_text()
    for marker in ('--sink', '--system', '--serverinfo', 'sha256',
                   '127.0.0.1', '--auth test-user:test-pass', '--tls',
                   'aiosmtpd'):
        assert marker in text, marker
    assert 'mktemp -d' in text


def test_env_example_has_no_secret():
    example = (MAIL / 'smtp.env.example').read_text()
    assert 'SMTP_PASSWORD=\n' in example
    for path in MAIL.glob('*'):
        if path.is_file() and path.suffix in ('.sh', '.py', '.example', ''):
            body = path.read_text(errors='replace')
            assert SECRET not in body, path.name
            assert re.search(r'SMTP_(PASSWORD|PASS)=\S+', body) is None, path.name


def test_docs_are_turkish_and_cover_operations():
    assert DOCS.exists()
    text = DOCS.read_text()
    for marker in ('msmtp', 'gönderim', 'Gmail', 'Yandex', 'Mailgun', 'Resend',
                   '535', '550', 'TLS', 'rotasyon', 'Sorun giderme', 'güvenlik'):
        assert marker.lower() in text.lower(), marker
    assert '25' in text


# --- local delivery ---------------------------------------------------------

def start_sink(tmp_path, *extra, impl='builtin'):
    process = subprocess.Popen(
        [sys.executable, str(SINK), '--host', '127.0.0.1', '--port', '0',
         '--outdir', str(tmp_path), '--count', '1', '--timeout', '30',
         '--impl', impl, *extra],
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    deadline = time.time() + 10
    while time.time() < deadline:
        line = process.stdout.readline()
        if line:
            ready = json.loads(line)
            if ready.get('status') == 'listening':
                return process, ready['port'], ready['impl']
        if process.poll() is not None:
            break
    stderr = process.stderr.read() if process.poll() is not None else ''
    process.kill()
    raise AssertionError('sink did not start: %s' % stderr)


def wait_sink(process):
    try:
        process.wait(timeout=20)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=5)
    out, err = process.communicate(timeout=5)
    assert process.returncode == 0, out + (err or '')


def records(outdir):
    path = Path(outdir) / 'messages.jsonl'
    assert path.exists(), list(Path(outdir).iterdir())
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


@pytest.mark.skipif(shutil.which('msmtp') is None, reason='msmtp not installed')
def test_msmtp_delivers_to_loopback_sink(tmp_path):
    outdir = tmp_path / 'capture'
    process, port, impl = start_sink(str(outdir))
    config = tmp_path / 'msmtprc'
    config.write_text(
        'defaults\nauth off\ntls off\ntimeout 10\n\naccount default\n'
        'host 127.0.0.1\nport %d\nfrom mailtest@cloudpanel.invalid\n' % port)
    config.chmod(0o600)
    body = 'Subject: pytest sink plain\n\nhello from msmtp\n'
    sent = run('msmtp', '--file=%s' % config, '-t',
               input='From: mailtest@cloudpanel.invalid\n'
                     'To: root@cloudpanel.invalid\n' + body)
    assert sent.returncode == 0, sent.stderr
    wait_sink(process)
    record = records(outdir)[0]
    raw = (outdir / record['file']).read_bytes()
    assert hashlib.sha256(raw).hexdigest() == record['sha256']
    assert record['subject'] == 'pytest sink plain'
    assert b'hello from msmtp' in raw
    assert impl in ('builtin', 'aiosmtpd')


@pytest.mark.skipif(shutil.which('msmtp') is None, reason='msmtp not installed')
def test_sendmail_shim_delivery(tmp_path):
    sendmail = Path('/usr/sbin/sendmail')
    if not sendmail.exists():
        pytest.skip('/usr/sbin/sendmail missing')
    version = run(str(sendmail), '--version')
    if not version.stdout.startswith('msmtp '):
        pytest.skip('sendmail shim is not msmtp')
    if Path('/etc/msmtprc').exists():
        pytest.skip('/etc/msmtprc shadows the per-test HOME config')

    outdir = tmp_path / 'capture'
    process, port, _ = start_sink(str(outdir))
    home = tmp_path / 'home'
    home.mkdir()
    config = home / '.msmtprc'
    config.write_text(
        'defaults\nauth off\ntls off\ntimeout 10\n\naccount default\n'
        'host 127.0.0.1\nport %d\nfrom mailtest@cloudpanel.invalid\n' % port)
    config.chmod(0o600)
    env = dict(os.environ, HOME=str(home))
    # Debian cron passes this exact flag set; the shim must accept it.
    sent = run(str(sendmail), '-i', '-FCronDaemon', '-B8BITMIME', '-oem', '-t',
               env=env,
               input='From: mailtest@cloudpanel.invalid\n'
                     'To: root@cloudpanel.invalid\n'
                     'Subject: shim path\n\nvia sendmail\n')
    assert sent.returncode == 0, sent.stderr
    wait_sink(process)
    assert records(outdir)[0]['subject'] == 'shim path'


@pytest.mark.skipif(shutil.which('msmtp') is None, reason='msmtp not installed')
def test_bsd_mail_delivery(tmp_path):
    mail = shutil.which('mail')
    if mail is None:
        pytest.skip('bsd-mailx not installed')
    sendmail = Path('/usr/sbin/sendmail')
    if not sendmail.exists() or not run(str(sendmail), '--version').stdout.startswith('msmtp '):
        pytest.skip('sendmail shim is not msmtp')
    if Path('/etc/msmtprc').exists():
        pytest.skip('/etc/msmtprc shadows the per-test HOME config')

    outdir = tmp_path / 'capture'
    process, port, _ = start_sink(str(outdir))
    home = tmp_path / 'home'
    home.mkdir()
    config = home / '.msmtprc'
    config.write_text(
        'defaults\nauth off\ntls off\ntimeout 10\n\naccount default\n'
        'host 127.0.0.1\nport %d\nfrom root@cloudpanel.invalid\n' % port)
    config.chmod(0o600)
    env = dict(os.environ, HOME=str(home))
    sent = run(mail, '-s', 'mail binary path', 'root@cloudpanel.invalid',
               env=env, input='body from bsd-mailx\n')
    assert sent.returncode == 0, sent.stderr
    wait_sink(process)
    record = records(outdir)[0]
    assert record['subject'] == 'mail binary path'
    assert record['authenticated'] is False


def test_starttls_auth_delivery(tmp_path):
    if shutil.which('msmtp') is None:
        pytest.skip('msmtp not installed')
    pytest.importorskip('aiosmtpd')
    if shutil.which('openssl') is None:
        pytest.skip('openssl not installed')

    key = tmp_path / 'tls.key'
    cert = tmp_path / 'tls.crt'
    generated = run('openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
                    '-sha256', '-days', '1', '-keyout', str(key), '-out', str(cert),
                    '-subj', '/CN=localhost',
                    '-addext', 'subjectAltName=DNS:localhost,IP:127.0.0.1')
    if generated.returncode != 0:
        pytest.skip('openssl could not create a test certificate')

    outdir = tmp_path / 'capture'
    process, port, _ = start_sink(str(outdir), '--auth', 'test-user:test-pass',
                                 '--tls-cert', str(cert), '--tls-key', str(key),
                                 impl='aiosmtpd')
    config = tmp_path / 'msmtprc-tls'
    config.write_text(
        'defaults\nauth on\ntls on\ntls_starttls on\ntls_certcheck on\n'
        'tls_trust_file %s\ntimeout 10\n\naccount default\n'
        'host 127.0.0.1\nport %d\nfrom mailtest@cloudpanel.invalid\n'
        'user test-user\npassword test-pass\n' % (cert, port))
    config.chmod(0o600)
    sent = run('msmtp', '--file=%s' % config, '-t',
               input='From: mailtest@cloudpanel.invalid\n'
                     'To: root@cloudpanel.invalid\n'
                     'Subject: starttls auth\n\nsecure path\n')
    assert sent.returncode == 0, sent.stderr
    wait_sink(process)
    record = records(outdir)[0]
    assert record['authenticated'] is True
    assert record['subject'] == 'starttls auth'


@pytest.mark.skipif(shutil.which('msmtp') is None, reason='msmtp not installed')
def test_unit_failure_notify_reaches_sink(tmp_path):
    """cloudpanel-mail-notify -> sendmail shim -> msmtp -> debug sink."""
    sendmail = Path('/usr/sbin/sendmail')
    if not sendmail.exists() or not run(str(sendmail), '--version').stdout.startswith('msmtp '):
        pytest.skip('sendmail shim is not msmtp')
    if Path('/etc/msmtprc').exists():
        pytest.skip('/etc/msmtprc shadows the per-test HOME config')

    outdir = tmp_path / 'capture'
    process, port, _ = start_sink(str(outdir))
    home = tmp_path / 'home'
    home.mkdir()
    config = home / '.msmtprc'
    config.write_text(
        'defaults\nauth off\ntls off\ntimeout 10\n\naccount default\n'
        'host 127.0.0.1\nport %d\nfrom alerts@cloudpanel.invalid\n' % port)
    config.chmod(0o600)
    smtp_env = tmp_path / 'smtp.env'
    smtp_env.write_text('SMTP_USER=alerts@cloudpanel.invalid\n'
                        'SMTP_PASSWORD=not-used\n'
                        'ADMIN_EMAIL=admin@cloudpanel.invalid\n')
    smtp_env.chmod(0o600)
    env = dict(os.environ, HOME=str(home), CLOUDPANEL_SENDMAIL=str(sendmail),
               CLOUDPANEL_SMTP_ENV=str(smtp_env), CLOUDPANEL_MAIL_STRICT='1')
    result = run('bash', str(NOTIFY), 'cloudpanel-backup.service', env=env)
    assert result.returncode == 0, result.stderr + result.stdout
    wait_sink(process)
    record = records(outdir)[0]
    raw = (outdir / record['file']).read_bytes()
    assert b'Subject: [cloudpanel] systemd unit failed: cloudpanel-backup.service' in raw
    assert b'To: admin@cloudpanel.invalid' in raw
    assert b'X-CloudPanel-Unit: cloudpanel-backup.service' in raw
    assert b'journal (last 40 lines)' in raw
    assert hashlib.sha256(raw).hexdigest() == record['sha256']


def test_debug_sink_refuses_non_loopback(tmp_path):
    result = run(sys.executable, str(SINK), '--host', '0.0.0.0', '--port', '0',
                 '--outdir', str(tmp_path), '--count', '1', '--timeout', '2')
    assert result.returncode == 2
    assert 'non-loopback' in result.stderr
