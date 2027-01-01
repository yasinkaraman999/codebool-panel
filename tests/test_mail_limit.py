"""Per-site outgoing mail limit: config, rspamd render, maildrop quarantine."""
from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCRIPT = ROOT / 'ops' / 'cloudpanel-mail-limit'


def load():
    loader = importlib.machinery.SourceFileLoader('mail_limit_test', str(SCRIPT))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


ml = load()


def test_defaults_are_100_per_hour():
    config = ml.load_config(None)
    assert config['per_hour'] == 100 and config['enabled'] is True


@pytest.mark.parametrize('raw', [{'per_hour': 0}, {'per_hour': True}, {'burst': 'x'},
                                 {'unknown': 1}, {'enabled': 'yes'}])
def test_config_validation(tmp_path, raw):
    path = tmp_path / 'mail-limit.json'
    path.write_text(json.dumps(raw))
    with pytest.raises(ml.Failure):
        ml.load_config(path)


def test_render_limits_local_and_authenticated_mail():
    text = ml.render(dict(ml.load_config(None), per_hour=50, burst=60))
    # rspamd skips local/authenticated mail by default: the outgoing path
    assert 'check_local = true;' in text and 'check_authed = true;' in text
    assert 'servers = "127.0.0.1:6379";' in text       # module-scoped redis
    assert 'header("X-PHP-Originating-Script").regexp("^([0-9]+):").last' in text
    assert 'bucket = { burst = 60; rate = "50 / 1h"; }' in text
    assert '  user {' in text                            # SASL submission bucket
    assert ml.render(dict(ml.load_config(None), enabled=False)).endswith('enabled = false;\n')


def test_render_site_overrides_exclude_uid_from_generic_bucket():
    text = ml.render(ml.load_config(None), {1002: 500, 1005: 20, 0: 9, 1009: 0})
    assert 'regexp("^(?!(?:1002|1005):)([0-9]+):").last' in text
    assert '  katman_uid_1002 {' in text and 'rate = "500 / 1h"' in text
    assert '  katman_uid_1005 {' in text and 'rate = "20 / 1h"' in text
    # root/daemon uids and zero rates are never rendered
    assert 'katman_uid_0 ' not in text and 'katman_uid_1009' not in text
    assert text.count('{') == text.count('}')


def _drop(maildrop, name, age, uid=None):
    path = maildrop / name
    path.write_bytes(b'X-PHP-Originating-Script: 1002:x.php\nSubject: spam\n\nx\n')
    os.utime(path, (1000 - age, 1000 - age))
    return path


def test_sweep_quarantines_only_stuck_site_mail(tmp_path, monkeypatch):
    maildrop, quarantine = tmp_path / 'maildrop', tmp_path / 'q'
    maildrop.mkdir()
    _drop(maildrop, 'AAAAAA01', age=60)
    _drop(maildrop, 'AAAAAA02', age=5)          # fresh: pickup may still take it
    (maildrop / 'not-a-queue-file!').write_text('x')
    monkeypatch.setattr(ml, '_owner', lambda u: 'ks000000000000400080')
    monkeypatch.setattr(ml, 'MIN_UID', 0)
    result = ml.sweep(maildrop, quarantine, now=1000, postfix_running=True)
    assert result == {'status': 'ok', 'moved': {'ks000000000000400080': 1}}
    assert sorted(p.name for p in maildrop.iterdir()) == ['AAAAAA02', 'not-a-queue-file!']
    assert ml.inventory(quarantine)['ks000000000000400080']['count'] == 1
    assert oct(quarantine.stat().st_mode & 0o777) == '0o700'


def test_sweep_does_nothing_when_postfix_is_down(tmp_path):
    maildrop = tmp_path / 'maildrop'
    maildrop.mkdir()
    _drop(maildrop, 'AAAAAA01', age=600)
    assert ml.sweep(maildrop, tmp_path / 'q', now=1000, postfix_running=False)['status'] == 'postfix-down'
    assert (maildrop / 'AAAAAA01').exists()


def test_release_and_purge(tmp_path):
    maildrop, quarantine = tmp_path / 'maildrop', tmp_path / 'q'
    maildrop.mkdir()
    (quarantine / 'ks1').mkdir(parents=True)
    for name in ('BBBBBB01', 'BBBBBB02'):
        (quarantine / 'ks1' / name).write_text('x')
    assert ml.release('ks1', maildrop, quarantine)['count'] == 2
    assert sorted(p.name for p in maildrop.iterdir()) == ['BBBBBB01', 'BBBBBB02']
    (quarantine / 'ks1' / 'BBBBBB03').write_text('x')
    assert ml.purge('ks1', quarantine)['count'] == 1
    with pytest.raises(ml.Failure):
        ml.release('../etc', maildrop, quarantine)


def test_move_preserves_mode(tmp_path):
    source = tmp_path / 'a'
    source.write_text('x')
    os.chmod(source, 0o640)
    ml.move_preserving(str(source), str(tmp_path / 'b'))
    assert oct((tmp_path / 'b').stat().st_mode & 0o777) == '0o640'


def test_system_mail_is_never_quarantined(tmp_path, monkeypatch):
    maildrop = tmp_path / 'maildrop'
    maildrop.mkdir()
    _drop(maildrop, 'AAAAAA01', age=600)
    monkeypatch.setattr(ml, 'MIN_UID', os.getuid() + 1)   # file owner below the floor
    assert ml.stuck_files(maildrop, now=1000) == []


UID = os.getuid()


def _held(quarantine, user, *names, age=86400):
    (quarantine / user).mkdir(parents=True, exist_ok=True)
    for name in names:
        path = quarantine / user / name
        path.write_bytes(b'x')
        os.chmod(path, 0o700)
        os.utime(path, (ml.time.time() - age,) * 2)


def test_released_mail_is_not_quarantined_again_before_pickup(tmp_path, monkeypatch):
    maildrop, quarantine = tmp_path / 'maildrop', tmp_path / 'q'
    maildrop.mkdir()
    _held(quarantine, 'ks1', 'CCCCCC01')
    monkeypatch.setattr(ml, '_owner', lambda u: 'ks1')
    monkeypatch.setattr(ml, 'MIN_UID', 0)
    now = ml.time.time()
    assert ml.release('ks1', maildrop, quarantine)['count'] == 1
    released = (maildrop / 'CCCCCC01').stat()
    assert released.st_uid == UID and released.st_mode & 0o777 == 0o700
    assert abs(released.st_mtime - now) < 10        # fresh Postfix arrival time
    # pickup wakes up every 60 s, the sweep runs every 30 s
    for later in (30, 60, 90):
        assert ml.sweep(maildrop, quarantine, now=now + later, postfix_running=True)['moved'] == {}
    # still over the limit after a full pickup cycle: held again
    assert ml.sweep(maildrop, quarantine, now=now + 200, postfix_running=True)['moved'] == {'ks1': 1}
    assert list(ml.inventory(quarantine)) == ['ks1']   # the marker is not an account


def test_release_grace_is_per_user(tmp_path, monkeypatch):
    maildrop, quarantine = tmp_path / 'maildrop', tmp_path / 'q'
    maildrop.mkdir()
    _held(quarantine, 'ks1', 'CCCCCC01')
    ml.release('ks1', maildrop, quarantine)
    monkeypatch.setattr(ml, '_owner', lambda u: 'ks2')
    monkeypatch.setattr(ml, 'MIN_UID', 0)
    moved = ml.sweep(maildrop, quarantine, now=ml.time.time() + 30, postfix_running=True)['moved']
    assert moved == {'ks2': 1}


def test_cross_device_move_never_exposes_a_root_owned_queue_file(tmp_path, monkeypatch):
    source, target = tmp_path / 'DDDDDD01', tmp_path / 'drop' / 'DDDDDD01'
    target.parent.mkdir()
    source.write_text('x')
    os.chmod(source, 0o700)
    real, renames, owned = os.rename, [], []

    def rename(a, b):
        if str(a) == str(source):
            raise OSError(18, 'cross-device')
        assert not ml.QUEUE_FILE.match(os.path.basename(a))   # invisible to pickup
        assert owned == [os.path.basename(a)]                 # owner set before it appears
        renames.append(b)
        real(a, b)
    monkeypatch.setattr(ml.os, 'rename', rename)
    monkeypatch.setattr(ml.os, 'chown', lambda path, *a, **k: owned.append(os.path.basename(path)))
    ml.move_preserving(str(source), str(target))
    assert renames == [str(target)] and target.stat().st_mode & 0o777 == 0o700
    assert not source.exists() and len(list(target.parent.iterdir())) == 1


def _limiter(tmp_path, monkeypatch):
    conf = tmp_path / 'ratelimit.conf'
    commands = []
    monkeypatch.setattr(ml, 'RSPAMD_FILE', conf)
    # The path is bound as a default argument: patch that, not only the constant.
    monkeypatch.setattr(ml.load_config, '__defaults__', (tmp_path / 'none.json',))
    monkeypatch.setattr(ml, 'command', lambda args, timeout=60: commands.append(args) or '')
    return conf, commands


def test_refresh_applies_the_subscription_limit_to_a_new_site(tmp_path, monkeypatch):
    conf, commands = _limiter(tmp_path, monkeypatch)
    assert ml.refresh({1002: 500}) is None and not conf.exists()   # limiter not installed here
    ml.apply({1002: 500})
    commands.clear()
    assert ml.refresh({1002: 500}) is None and commands == []      # unchanged: no reload
    assert ml.refresh({1002: 500, 1007: 500}) is None
    assert 'katman_uid_1007' in conf.read_text()
    assert [ml.SYSTEMCTL, 'reload-or-restart', 'rspamd'] in commands


def test_refresh_keeps_limits_when_the_database_is_unreadable(tmp_path, monkeypatch):
    conf, _ = _limiter(tmp_path, monkeypatch)
    ml.apply({1002: 500})
    before = conf.read_text()

    class Failed:
        returncode, stdout = 1, b''
    monkeypatch.setattr(ml.subprocess, 'run', lambda *a, **k: Failed())
    assert ml.site_overrides() is None
    assert ml.refresh(ml.site_overrides()) is None and conf.read_text() == before


def test_sweep_verb_refreshes_the_limits(tmp_path, monkeypatch, capsys):
    seen = []
    monkeypatch.setattr(ml.os, 'geteuid', lambda: 0)
    monkeypatch.setattr(ml, 'site_overrides', lambda: {1002: 5})
    monkeypatch.setattr(ml, 'refresh', lambda limits: seen.append(limits))
    monkeypatch.setattr(ml, 'sweep', lambda: {'status': 'ok', 'moved': {}})
    assert ml.main(['sweep']) == 0 and seen == [{1002: 5}]
