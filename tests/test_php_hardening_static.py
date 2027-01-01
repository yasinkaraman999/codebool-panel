"""Static guarantees for the M1 PHP hardening integration files."""
from __future__ import annotations

import os
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OPS = ROOT / 'ops'


def run(*args, timeout=60):
    return subprocess.run(list(args), capture_output=True, text=True, timeout=timeout)


def test_shell_scripts_parse():
    for name in ('php-hardening-install.sh', 'mariadb-tune.sh', 'deploy-control-api.sh'):
        result = run('bash', '-n', str(OPS / name))
        assert result.returncode == 0, (name, result.stderr)


def test_install_script_is_idempotent_and_guarded():
    text = (OPS / 'php-hardening-install.sh').read_text()
    assert 'set -euo pipefail' in text
    assert '[[ $(id -u) == 0 ]]' in text
    assert 'pool.d/*.conf' not in text.split('render_shared_master', 1)[1][:200]
    assert 'composer.sha256' in text
    assert '--no-scripts' in text
    assert 'mariadb-tune.sh' in text
    assert 'cloudpanel-php-hardening-reconcile.timer' in text


def test_mariadb_tune_has_check_and_rollback():
    text = (OPS / 'mariadb-tune.sh').read_text()
    assert 'max_connections = 64' in text
    assert 'innodb_buffer_pool_size = 256M' in text
    assert 'performance_schema = OFF' in text
    assert 'mariadb-admin' in text and 'rollback' in text
    assert 'read_buffer_size = 1M' in text and 'join_buffer_size = 1M' in text


def test_systemd_units_are_oneshot_timer_pair():
    service = (OPS / 'systemd/cloudpanel-php-hardening-reconcile.service').read_text()
    timer = (OPS / 'systemd/cloudpanel-php-hardening-reconcile.timer').read_text()
    assert 'Type=oneshot' in service
    assert 'ExecStart=/usr/local/sbin/cloudpanel-php-hardening reconcile' in service
    assert 'WantedBy=timers.target' in timer
    assert 'OnUnitActiveSec=60s' in timer


def test_sudoers_are_anchored_uuid_verbs():
    text = (ROOT / 'services/control-api/sudoers').read_text()
    for verb in ('apply', 'show', 'storage', 'composer-status', 'cleanup'):
        pattern = rf'cloudpanel-php-hardening \^ ?{verb} \[0-9a-f-\]\{{36\}}\$'
        assert re.search(pattern, text), verb
    assert 'cloudpanel-php-hardening ^reconcile$' in text
    assert 'cloudpanel-php-hardening *' not in text


def test_deploy_installs_and_grants_the_new_surface():
    text = (OPS / 'deploy-control-api.sh').read_text()
    for marker in ('php_hardening.py|/opt/cloudpanel-control/api/php_hardening.py',
                   'php_hardening_helper.py|/usr/local/sbin/cloudpanel-php-hardening',
                   'composer.sha256|/usr/local/lib/cloudpanel/composer.sha256',
                   'site_php_settings,site_storage TO controlapi',
                   'ops/php-hardening-install.sh'):
        assert marker in text, marker


def test_ui_card_and_endpoints_exist():
    js = (ROOT / 'services/control-api/static/app.js').read_text()
    for marker in ('PHP GÜVENLİK & KAYNAKLAR', 'PHP güvenlik & kaynaklar',
                   "'/sites/'+encodeURIComponent(id)+'/php'",
                   '/storage', 'composer_scripts', 'MemoryMax'):
        assert marker in js, marker
    assert 'Micro 4, Small 8 FPM süreci' in js


def test_migration_is_fourteen_and_seeds_uuid_sites():
    text = (ROOT / 'services/control-api/migrations/014_php_hardening.sql').read_text()
    assert 'CREATE TABLE site_php_settings' in text
    assert 'CREATE TABLE site_storage' in text
    assert 'INSERT INTO schema_migrations(version) VALUES (14)' in text
    assert "kind='php'" in text


def test_docs_exist_and_are_turkish():
    text = (ROOT / 'docs/php-hardening.md').read_text()
    assert '## Geri alma' in text
    assert 'pm.max_children' in text
    assert 'open_basedir' in text
    assert 'MariaDB' in text


def test_no_secrets_or_hardcoded_vm_ip():
    paths = [OPS / 'php-hardening-install.sh', OPS / 'mariadb-tune.sh',
             ROOT / 'services/control-api/php_hardening_helper.py',
             ROOT / 'services/control-api/php_hardening.py']
    for path in paths:
        text = path.read_text()
        assert 'bykrmn' not in text
        assert not re.search(r'\b10\.211\.55\.\d+\b', text)


def test_helper_is_root_only_and_exact_argv():
    text = (ROOT / 'services/control-api/php_hardening_helper.py').read_text()
    assert "if os.geteuid() != 0" in text
    assert "if len(argv) != 2 or argv[0] not in VERBS" in text
    assert 'subprocess.run' in text and 'shell=True' not in text
