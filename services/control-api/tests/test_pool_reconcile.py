from pathlib import Path
import sys

import pytest


@pytest.mark.parametrize('setting', ['', 'php_admin_value[memory_limit] = 1G\n', 'php_admin_value[memory_limit] = 64M\nphp_admin_value[memory_limit] = 512M\n'])
def test_php_quota_is_reconciled_not_only_appended(tmp_path, monkeypatch, setting):
    script = (Path(__file__).parents[3] / 'ops/deploy-examples.sh').read_text()
    code = script.split("<<'POOL'\n", 1)[1].split('\nPOOL', 1)[0]
    pool = tmp_path / 'pool.conf'
    pool.write_text('[php.demo.test]\npm = ondemand\npm.max_children = 250\n' + setting)
    monkeypatch.setattr(sys, 'argv', ['reconcile', str(pool)])
    exec(compile(code, 'pool-reconcile', 'exec'), {})
    first = pool.read_text()
    exec(compile(code, 'pool-reconcile', 'exec'), {})
    assert pool.read_text() == first
    assert first.count('php_admin_value[memory_limit]') == 1
    assert 'php_admin_value[memory_limit] = 64M' in first
    assert 'pm.max_children = 2' in first
