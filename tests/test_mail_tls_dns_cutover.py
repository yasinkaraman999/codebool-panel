"""Refusal-path and dry-run tests for ops/mail-server/cutover.sh."""
from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CUTOVER = ROOT / 'ops' / 'mail-server' / 'cutover.sh'


def run(args, env):
    return subprocess.run(['bash', str(CUTOVER), *map(str, args)],
                          capture_output=True, text=True, timeout=120, env=env)


def stub(tmp_path, name, body):
    path = tmp_path / name
    path.write_text('#!/bin/sh\n' + body + '\n')
    path.chmod(0o755)
    return path


def make_cert(tmp_path, host):
    cert_dir = tmp_path / 'certs'
    cert_dir.mkdir()
    config = tmp_path / 'openssl.cnf'
    config.write_text(
        '[req]\n'
        'distinguished_name=dn\n'
        'x509_extensions=v3\n'
        'prompt=no\n'
        '[dn]\n'
        'CN=%s\n'
        '[v3]\n'
        'subjectAltName=DNS:%s\n'
        'basicConstraints=CA:FALSE\n' % (host, host))
    subprocess.run(['openssl', 'req', '-x509', '-newkey', 'rsa:2048',
                    '-nodes', '-days', '30',
                    '-keyout', str(cert_dir / 'privkey.pem'),
                    '-out', str(cert_dir / 'fullchain.pem'),
                    '-config', str(config)],
                   check=True, capture_output=True)
    (cert_dir / 'privkey.pem').chmod(0o600)
    return cert_dir


def base_env(tmp_path, dig_body='echo mail.example.com.', ss_body='exit 0'):
    dns_stub = tmp_path / 'dns_stub.py'
    dns_stub.write_text('import sys\nprint(\'{"records": []}\')\n')
    values = dict(os.environ)
    values.update({
        'CLOUDPANEL_MAIL_TEST': '1',
        'CUTOVER_DIG': str(stub(tmp_path, 'dig', dig_body)),
        'CUTOVER_SS': str(stub(tmp_path, 'ss', ss_body)),
        'CUTOVER_DNS_PY': str(dns_stub),
    })
    return values


def test_script_parses_and_refuses_private_ip(tmp_path):
    proc = subprocess.run(['bash', '-n', str(CUTOVER)],
                          capture_output=True, text=True)
    assert proc.returncode == 0, proc.stderr
    env = base_env(tmp_path)
    proc = run(['--dry-run', '--public-ip', '10.20.55.12',
                '--hostname', 'mail.example.com'], env)
    assert proc.returncode == 1
    assert 'private/CGNAT/reserved' in proc.stderr


def test_cgnat_is_refused(tmp_path):
    env = base_env(tmp_path)
    proc = run(['--dry-run', '--public-ip', '100.64.0.10',
                '--hostname', 'mail.example.com'], env)
    assert proc.returncode == 1
    assert 'private/CGNAT/reserved' in proc.stderr


def test_confirmation_mismatch(tmp_path):
    env = base_env(tmp_path)
    proc = run(['--apply', '--confirm', 'other.example',
                '--public-ip', '8.8.8.8', '--hostname', 'mail.example.com'], env)
    assert proc.returncode == 1
    assert 'confirmation mismatch' in proc.stderr


def test_apply_requires_confirm(tmp_path):
    env = base_env(tmp_path)
    proc = run(['--apply'], env)
    assert proc.returncode == 1
    assert 'requires --confirm' in proc.stderr


def test_missing_ptr_is_refused(tmp_path):
    env = base_env(tmp_path, dig_body='exit 0')
    proc = run(['--dry-run', '--public-ip', '8.8.8.8',
                '--hostname', 'mail.example.com', '--cert-dir',
                str(make_cert(tmp_path, 'mail.example.com'))], env)
    assert proc.returncode == 1
    assert 'PTR mismatch' in proc.stderr


def test_missing_certificate_is_refused(tmp_path):
    env = base_env(tmp_path)
    empty = tmp_path / 'empty-certs'
    empty.mkdir()
    proc = run(['--dry-run', '--public-ip', '8.8.8.8',
                '--hostname', 'mail.example.com', '--cert-dir', str(empty)], env)
    assert proc.returncode == 1
    assert 'certificate missing' in proc.stderr


def test_port_owned_by_another_process_is_refused(tmp_path):
    ss = 'echo \'LISTEN 0 100 0.0.0.0:25 0.0.0.0:* users:(("nginx",pid=1,fd=3))\''
    env = base_env(tmp_path, ss_body=ss)
    proc = run(['--dry-run', '--public-ip', '8.8.8.8',
                '--hostname', 'mail.example.com', '--cert-dir',
                str(make_cert(tmp_path, 'mail.example.com'))], env)
    assert proc.returncode == 1
    assert 'expected postfix/dovecot' in proc.stderr


def test_full_dry_run_succeeds(tmp_path):
    env = base_env(tmp_path)
    cert_dir = make_cert(tmp_path, 'mail.example.com')
    proc = run(['--dry-run', '--public-ip', '8.8.8.8',
                '--hostname', 'mail.example.com', '--mail-domain',
                'example.com', '--cert-dir', str(cert_dir)], env)
    assert proc.returncode == 0, proc.stderr
    assert 'DRY RUN' in proc.stdout
    assert 'no change' in proc.stdout
    for marker in ('public IP', 'certificate', 'PTR', 'DNS plan'):
        assert marker in proc.stdout


def test_force_lab_relaxes_only_ip_and_ptr(tmp_path):
    env = base_env(tmp_path)
    cert_dir = make_cert(tmp_path, 'mail.example.com')
    proc = run(['--dry-run', '--force-lab', '--public-ip', '10.0.0.5',
                '--hostname', 'mail.example.com', '--cert-dir',
                str(cert_dir)], env)
    assert proc.returncode == 0, proc.stderr
    assert '--force-lab set' in proc.stderr


def test_rollback_and_smoke_contract_are_present():
    text = CUTOVER.read_text()
    assert 'rollback()' in text
    assert 'mode\\":\\"dev' in text or '"mode":"dev"' in text
    for probe in ('smoke_banner', 'smoke_auth_required', 'smoke_imap',
                  'smoke_dkim', 'smoke_external'):
        assert probe in text
    assert 'PORTS=(25 587 465 143 993 110 995)' in text
    # Only the mail ports may be opened; 22/80/443 must not appear in allow calls.
    assert not re.search(r'ufw allow (22|80|443)/', text)


def test_lan_restricted_public_mode_contract():
    text = CUTOVER.read_text()
    assert '--lan-cidr' in text
    assert 'firewall_source' in text
    assert 'allow from "$LAN_CIDR"' in text
    assert '--rollback-after-smoke' in text
    # Source-restricted rules still only cover the five mail ports.
    assert not re.search(r'allow from .*\b(22|80|443)\b', text)


def test_dry_run_accepts_lan_cidr_with_force_lab(tmp_path):
    env = base_env(tmp_path)
    cert_dir = make_cert(tmp_path, 'mail.example.com')
    proc = run(['--dry-run', '--force-lab', '--public-ip', '10.0.0.5',
                '--hostname', 'mail.example.com', '--cert-dir', str(cert_dir),
                '--lan-cidr', '10.20.55.0/24'], env)
    assert proc.returncode == 0, proc.stderr
    assert '--force-lab set' in proc.stderr
