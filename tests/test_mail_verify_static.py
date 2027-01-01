"""Static guarantees for the mail hosting verifier harness.

Bu testler platforma bağlanmaz; yalnızca betiğin yapısını, yardım çıktısını,
sır/IP sızdırmadığını, temizlik tuzağını ve kendi kendini test ettiğini
doğrular. Canlı mail yığını veya root gerekmez.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'ops' / 'mail-server-verify.sh'
HELPER = ROOT / 'ops' / 'mail_server_verify.py'
PYTHON = sys.executable


def run(*args: str, env: dict[str, str] | None = None, timeout: int = 90) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(args), capture_output=True, text=True, timeout=timeout,
        env=env if env is not None else dict(os.environ),
    )


def clean_env() -> dict[str, str]:
    env = dict(os.environ)
    for key in ('MV_API_TOKEN', 'MAIL_VERIFY_API_TOKEN', 'CLOUDPANEL_API_TOKEN',
                'MV_CONFIRM', 'MV_DOMAIN'):
        env.pop(key, None)
    env['MV_TOKEN_FILE'] = '/nonexistent/mail-verify-token'
    return env


def test_files_exist_and_are_executable() -> None:
    assert SCRIPT.is_file(), SCRIPT
    assert HELPER.is_file(), HELPER
    assert os.access(SCRIPT, os.X_OK), 'script must be executable'
    assert os.access(HELPER, os.X_OK), 'helper must be executable'


def test_bash_syntax() -> None:
    result = run('bash', '-n', str(SCRIPT))
    assert result.returncode == 0, result.stderr


def test_python_syntax() -> None:
    result = run(PYTHON, '-m', 'py_compile', str(HELPER))
    assert result.returncode == 0, result.stderr


def test_shell_structure() -> None:
    text = SCRIPT.read_text()
    assert text.startswith('#!/usr/bin/env bash\n')
    assert 'set -Eeuo pipefail' in text
    assert re.search(r'^trap\s+\w+\s+EXIT', text, re.MULTILINE), 'EXIT trap required'
    assert 'trap cleanup EXIT INT TERM' in text
    assert 'mail_server_verify.py' in text
    assert 'MV_API_BASE' in text and 'MV_API_TOKEN' in text
    assert '--confirm' in text and 'MV_DOMAIN' in text
    assert 'mktemp -d' in text
    assert '--self-test' in text
    assert 'cleanup --state' in text
    for code in ('0 PASS', '1 doğrulama FAIL', '2 kullanım', '3 platform'):
        assert code in text, code


def test_helper_structure() -> None:
    text = HELPER.read_text()
    assert text.startswith('#!/usr/bin/env python3\n')
    for command in ("'run'", "'cleanup'", "'self-test'"):
        assert command in text, command
    for path in ('/admin/mail/status', '/admin/mail/domains', '/admin/mail/mailboxes',
                 '/admin/mail/aliases', '/admin/mail/services/', '/admin/mail/domains/{domain_id}/dkim'):
        assert path in text, path
    assert 'input_text=json.dumps' in text, 'helper JSON stdin contract'
    assert 'desired' in text and "payload, route = api.create_domain" in text
    for token in ('cloudpanel-mail-helper', 'apply-config', 'domain-delete',
                  'dkim-generate', 'service-state', 'opendkim-testkey', 'postfix', 'dovecot'):
        assert token in text, token
    for token in ('DKIM-Signature', '2048', '0o600', 'over quota', '452', '552',
                  'desired', 'actual', '503', '0.0.0.0', 'ufw'):
        assert token in text, token
    assert 'render_public_config' in text
    assert "apply_config('public'" not in text
    assert 'def cleanup(' in text and 'state.data' in text


def test_no_secrets_or_real_ips() -> None:
    for path in (SCRIPT, HELPER):
        text = path.read_text()
        assert 'BEGIN RSA PRIVATE KEY' not in text
        assert not re.search(r'(?i)(ghp_|sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})', text)
        for value in re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', text):
            assert value in {'127.0.0.1', '0.0.0.0'}, f'beklenmeyen IP: {value}'


def test_help_runs_without_environment() -> None:
    result = run(str(SCRIPT), '--help', env=clean_env())
    assert result.returncode == 0, result.stderr
    assert 'Mail hosting' in result.stdout
    assert 'MV_API_BASE' in result.stdout
    assert 'MV_API_TOKEN' in result.stdout
    assert 'Kullanım' in result.stdout
    assert 'set -Eeuo pipefail' not in result.stdout
    assert 'export MV_' not in result.stdout


def test_missing_environment_fails_loudly() -> None:
    result = run(str(SCRIPT), env=clean_env())
    assert result.returncode == 2, (result.returncode, result.stderr)
    assert 'ORTAM' in result.stderr


def test_self_test_passes() -> None:
    result = run(str(SCRIPT), '--self-test', env=clean_env(), timeout=120)
    assert result.returncode == 0, (result.returncode, result.stderr[-2000:])
    payload = json.loads(result.stdout)
    assert payload['status'] == 'ok'
    assert payload['failures'] == []
    assert len(payload['self_test']) >= 40


def test_self_test_has_no_secrets_in_output() -> None:
    result = run(str(HELPER), 'self-test', env=clean_env(), timeout=120)
    assert result.returncode == 0, result.stderr
    assert 'self-test-secret-value' not in result.stdout
    assert 'Authorization: Bearer' not in result.stdout
    assert 'BEGIN RSA PRIVATE KEY' not in result.stdout


def test_public_mode_is_dry_run_only() -> None:
    text = HELPER.read_text()
    start = text.find('def public_simulation')
    end = text.find('# Güvenlik: geçersiz yapılandırma', start)
    body = text[start:end]
    assert body, 'public_simulation bulunamadı'
    assert 'render_public_config' in body
    assert "apply_config('public'" not in body
    assert 'public.noapply.config' in body
    assert 'public_listeners' in text
    assert 'public.ufw.add' in body and 'public.ufw.remove' in body


def test_cleanup_trap_and_state_contract() -> None:
    shell = SCRIPT.read_text()
    assert 'STATE_FILE=$STATE_DIR/state.json' in shell
    assert 'cleanup()' in shell
    assert 'python' in shell and 'cleanup' in shell
    helper = HELPER.read_text()
    assert "state.data['domain'] = fixtures.domain" in helper
    assert "state.data.setdefault('mailboxes', [])" in helper
    assert "state.data.setdefault('aliases', [])" in helper
    assert 'cleanup.fixtures' in helper
    assert 'cleanup.baseline' in helper


def test_production_guard_is_before_writes() -> None:
    text = HELPER.read_text()
    guard = text.find('cfg.guard(mode, write=')
    assert guard > 0
    create = text.find('create_fixtures(cfg, api, helper, fixtures, state, rec)')
    assert create > guard, 'guard yazma işleminden önce çağrılmalı'
    assert 'SafetyError' in text
    assert 'üretim hedef' in text


def test_toggle_and_safety_checks_exist() -> None:
    text = HELPER.read_text()
    for check in ('toggle.postfix.off.smtp', 'toggle.postfix.off.api503',
                  'toggle.dovecot.off.imap', 'toggle.dovecot.off.smtp4xx',
                  'toggle.stack.off', 'toggle.stack.on', 'toggle.systemd',
                  'safety.invalid_config', 'safety.rollback', 'safety.ram'):
        assert check in text, check
    assert '400 <= auth.code < 500' in text
    assert 'def api_degraded' in text and 'HTTP 503' in text


def test_exit_code_contract() -> None:
    text = HELPER.read_text()
    assert 'def final_exit' in text
    assert 'if rc in {2, 3}' in text
    assert 'return 1' in text
    assert "'error' if rc in {2, 3} else 'fail'" in text


def test_no_destructive_public_apply() -> None:
    text = HELPER.read_text()
    assert 'render_public_config(cfg, helper.path)' in text
    assert "helper.apply_config('public'" not in text
    assert "apply_config({'mode': 'invalid-mode'}" in text
    assert 'public.noapply.config' in text
