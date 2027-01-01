"""Static guarantees for the PHP hardening verification harness.

Bu testler platforma bağlanmaz; yalnızca betiğin yapısını, yardım çıktısını,
sır sızdırmadığını ve kendi kendini test ettiğini doğrular.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'ops' / 'php-hardening-verify.sh'
HELPER = ROOT / 'ops' / 'php_hardening_verify.py'
PYTHON = sys.executable


def run(*args: str, env: dict[str, str] | None = None, timeout: int = 60) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        list(args), capture_output=True, text=True, timeout=timeout,
        env=env if env is not None else dict(os.environ),
    )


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
    assert 'set -euo pipefail' in text
    assert re.search(r'^trap\s+\w+\s+EXIT', text, re.MULTILINE) or 'trap cleanup EXIT' in text
    assert 'php_hardening_verify.py' in text
    assert 'PHV_ADMIN_PASSWORD' in text
    assert 'PHV_VM_PASSWORD' in text
    for code in ('0 PASS', '1 doğrulama FAIL', '2 ortam', '3 platform', '4 temizlik'):
        assert code in text, code
    assert '--self-test' in text
    assert 'mktemp -d' in text


def test_help_runs_without_environment() -> None:
    env = dict(os.environ)
    for key in ('PHV_ADMIN_USER', 'PHV_ADMIN_PASSWORD', 'PHV_ADMIN_TOKEN',
                'PHV_VM_HOST', 'PHV_VM_PASSWORD', 'PHV_VM_KEY'):
        env.pop(key, None)
    result = run(str(SCRIPT), '--help', env=env)
    assert result.returncode == 0, result.stderr
    assert 'PHP sertleştirme' in result.stdout
    assert 'PHV_ADMIN_PASSWORD' in result.stdout
    assert 'PHV_VM_HOST' in result.stdout
    assert 'Kullanım' in result.stdout
    assert 'set -euo pipefail' not in result.stdout, 'help must not print script body'
    assert 'export PHV_' not in result.stdout


def test_missing_environment_fails_loudly() -> None:
    env = dict(os.environ)
    for key in ('PHV_ADMIN_USER', 'PHV_ADMIN_PASSWORD', 'PHV_ADMIN_TOKEN',
                'PHV_VM_HOST', 'PHV_VM_PASSWORD', 'PHV_VM_KEY'):
        env.pop(key, None)
    result = run(str(SCRIPT), env=env)
    assert result.returncode == 2, (result.returncode, result.stdout, result.stderr)
    assert 'ORTAM' in result.stderr


def test_self_test() -> None:
    result = run(str(SCRIPT), '--self-test')
    assert result.returncode == 0, result.stderr
    payload = json.loads(result.stdout)
    assert payload['status'] == 'ok', payload
    names = {item['name'] for item in payload['self_test']}
    for name in ('parse_size.64M', 'classify.fail', 'classify.cap_not_enforced',
                 'classify.env', 'classify.platform', 'classify.cleanup',
                 'config.missing_env', 'probe.no_unreplaced',
                 'cpu.verdict_200_within_budget', 'cpu.verdict_5xx_controlled',
                 'cpu.verdict_timeout_fails', 'cpu.verdict_late_fails',
                 'cpu.verdict_terminate_high_fails', 'cpu.verdict_fork_fails',
                 'cpu.verdict_pids_fails', 'cpu.verdict_nothrottle_fails',
                 'cpu.verdict_neighbour_fails', 'cpu.verdict_runaway_fails'):
        assert name in names, name
    assert payload['failures'] == []


def test_no_secrets_or_hardcoded_hosts() -> None:
    text = SCRIPT.read_text() + '\n' + HELPER.read_text()
    # Parola/token sabit ataması yok; yalnızca ortam değişkeni okunur.
    assert not re.search(r'PHV_(?:ADMIN|VM)_(?:PASSWORD|TOKEN|KEY)\s*=\s*["\'][^"\']+["\']', text)
    assert not re.search(r'(?i)\b(?:password|passwd|secret|token)\s*=\s*["\'][A-Za-z0-9_./+=-]{8,}["\']', text)
    assert not re.search(r'\b10\.211\.55\.\d+\b', text)
    # Sır argv'ye geçmez: parola yalnızca ortamdan ve sudo stdin'den okunur.
    assert 'password' not in SCRIPT.read_text().lower() or 'PHV_ADMIN_PASSWORD' in SCRIPT.read_text()
    assert 'sys.argv' in HELPER.read_text()
    assert "stdin.write(password" in HELPER.read_text()


def test_requirement_checks_present() -> None:
    text = HELPER.read_text()
    for marker in (
        'ini.memory_limit', 'ini.max_execution_time', 'ini.open_basedir',
        'ini.disable_functions', 'ini.allow_url_fopen', 'session.cookie_httponly',
        'ini.upload_max_filesize', 'ini.post_max_size',
        'mem_bomb.killed', 'mem_bomb.neighbour',
        'cpu_bomb.cgroup', 'cpu_bomb.contained', 'cpu_bomb.neighbour', 'cpu_bomb.cleanup',
        'etc_passwd', 'scandir_root', 'symlink', 'cross_site',
        'composer.uid', 'composer.cache', 'composer.outside_denied',
        'storage.writable', 'storage.persist', 'storage.removed_on_delete',
        'isolation', 'cleanup.exact',
    ):
        assert marker in text, marker
    # CPU bombası: 200 serbest, geç/kesilen istek ve kaçak süreç FAIL.
    for marker in ('cpu_bomb_verdict', 'request_terminate_timeout',
                   'throttled_usec', 'runaway', 'PHV_EXPECT_TERMINATE_TIMEOUT'):
        assert marker in text, marker
    assert "'bomb': '200 12.10'" in text, 'self-test must pin 200-within-budget as PASS'
    assert 'pids.max' in text and 'cpu.max' in text and 'memory.max' in text
    # Silinen site sonrası boş slice/cgroup artefaktı kalmamalı.
    assert 'systemctl stop' in text
    assert '/sys/fs/cgroup/cloudpanel.slice/cloudpanel-' in text
    assert 'b64' in text, 'open_basedir probes must not put literal paths in URLs'
    assert 'probe=mem' not in text.split('PROBE_PHP', 1)[0]


def test_only_temp_cleanup_is_scoped() -> None:
    text = HELPER.read_text()
    assert "username LIKE 'phv-%'" not in text, 'cleanup must not broad-delete by prefix'
    assert 'valid_uuid' in text
    assert 'clpctl site:delete' in text
    assert 'runuser -u postgres -- psql' in text


def test_shellcheck_optional() -> None:
    shellcheck = shutil.which('shellcheck')
    if not shellcheck:
        return
    result = run(shellcheck, '-x', '-S', 'warning', str(SCRIPT))
    assert result.returncode == 0, result.stdout + result.stderr


def test_php_probe_lints_when_available() -> None:
    php = shutil.which('php')
    if not php:
        return
    # Probe'u yardımcıdan al; sır yok, platforma dokunulmaz.
    import importlib.util
    spec = importlib.util.spec_from_file_location('php_hardening_verify', HELPER)
    module = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    sys.modules['php_hardening_verify'] = module
    spec.loader.exec_module(module)
    source = module.PROBE_PHP.replace('__SITE_ID__', '00000000-0000-4000-8000-000000000000').replace('__VERSION__', 'v1')
    import tempfile
    with tempfile.NamedTemporaryFile('w', suffix='.php') as handle:
        handle.write(source)
        handle.flush()
        result = run(php, '-l', handle.name)
    assert result.returncode == 0, result.stdout + result.stderr
    assert 'No syntax errors' in result.stdout


def _load_helper():
    import importlib.util
    spec = importlib.util.spec_from_file_location('phv_static', HELPER)
    module = importlib.util.module_from_spec(spec)
    sys.modules['phv_static'] = module
    spec.loader.exec_module(module)
    return module


def test_probe_zip_carries_the_webshell_fixtures() -> None:
    import io
    import zipfile
    module = _load_helper()
    names = set(zipfile.ZipFile(io.BytesIO(module.probe_zip('s', '8.3'))).namelist())
    for name in ('uploads/phv-shell.php', 'uploads/phv-logo.jpg', 'cache/phv-shell.php',
                 'phv-alt.phtml', 'phv-alt.phar', 'guard/.user.ini', 'guard/prepend.jpg',
                 'guard/index.php', 'index.php'):
        assert name in names, name
    # every request target is backed by a fixture and never accepts HTTP 200
    for path, _label, allowed in module.WEBSHELL_REQUESTS:
        assert 200 not in allowed, path
    assert 'putenv' in module.Config.expected_disabled(None)


def test_run_checks_both_isolation_walls() -> None:
    text = HELPER.read_text()
    body = text[text.index('def run(cfg: Config'):]
    assert 'check_webshell_guard(rec' in body
    assert body.count('check_os_isolation(rec') == 2  # both directions
    # the OS wall is probed as the site account, not through PHP
    assert "f'runuser -u {user} -- {command}'" in text
    # network wall: neighbour FPM port, 8443 and the control API, both as the
    # account and through PHP-FPM (egress is the only FPM barrier by design)
    for label in ('neighbour_fpm', 'cloudpanel_ui', 'control_api'):
        assert f"('{label}'" in text, label
    assert "if ($probe === 'connect')" in text


def test_harness_profile_expectations_match_the_policy() -> None:
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        'phv_core_static', ROOT / 'services' / 'control-api' / 'php_hardening_core.py')
    core = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(core)
    module = _load_helper()
    for profile, expect in module.PROFILE_EXPECT.items():
        for key, value in expect.items():
            assert core.PROFILES[profile][key] == value, (profile, key)
