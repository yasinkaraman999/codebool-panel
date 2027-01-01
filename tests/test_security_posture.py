"""Security posture snapshot: CloudPanel UI state and hardening drift."""
from __future__ import annotations

import importlib.machinery
import importlib.util
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'ops' / 'cloudpanel-security-posture'


def load():
    loader = importlib.machinery.SourceFileLoader('security_posture_test', str(SCRIPT))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


sp = load()


def runner(active=(), drift=None, rc=0, raw=None, versions='cloudpanel 2.5.4-3\nnginx 1.30.6-1\n'):
    def run(args, timeout=60):
        if args[0].endswith('dpkg-query'):
            return 0, versions, ''
        if args[1] == 'is-active':
            return (0, 'active\n', '') if args[2] in active else (3, 'inactive\n', '')
        if raw is not None:
            return rc, raw, ''
        return rc, json.dumps({'status': 'ok', 'drift': drift or [], 'errors': []}), ''
    return run


def test_ui_off_and_no_drift_is_ok(tmp_path):
    state = sp.collect(runner(), tmp_path / 'none')
    assert state['ok'] is True
    assert state['clp_ui'] == {'active_units': [], 'auto_off_pending': False, 'ok': True}
    assert state['hardening']['drift_count'] == 0


def test_ui_on_without_timer_is_not_ok_but_timed_session_is():
    assert sp.clp_ui(runner(active=('clp-nginx.service',)))['ok'] is False
    timed = sp.clp_ui(runner(active=('clp-nginx.service', sp.UI_TIMER)))
    assert timed['ok'] is True and timed['auto_off_pending'] is True


def test_drift_and_broken_helper_are_reported():
    drift = [{'kind': 'legacy-vhost', 'domain': 'a.test',
              'changes': [{'key': 'katman-php-guard'}]}]
    state = sp.hardening(runner(drift=drift))
    assert state['ok'] is False and state['drift'] == [
        {'kind': 'legacy-vhost', 'domain': 'a.test', 'keys': ['katman-php-guard']}]
    broken = sp.hardening(runner(rc=1, raw='Traceback ...'))
    assert broken['ok'] is False and broken['drift_count'] is None


def test_snapshot_is_world_readable(tmp_path):
    path = tmp_path / 'm' / 'posture.json'
    sp.write_snapshot({'ok': True}, path)
    assert json.loads(path.read_text()) == {'ok': True}
    assert oct(path.stat().st_mode & 0o777) == '0o644'


def test_package_change_outside_safe_update_is_flagged(tmp_path):
    verified = tmp_path / 'versions.verified'
    # no baseline yet: nothing to compare, not an alert
    assert sp.packages(runner(), verified) == {'ok': True, 'baseline': False, 'changed': []}
    verified.write_text('cloudpanel 2.5.4-3\nnginx 1.30.6-1\n')
    assert sp.packages(runner(), verified)['ok'] is True
    state = sp.packages(runner(versions='cloudpanel 2.5.5-1\nnginx 1.30.6-1\n'), verified)
    assert state['ok'] is False
    assert state['changed'] == [{'package': 'cloudpanel', 'verified': '2.5.4-3', 'current': '2.5.5-1'}]
