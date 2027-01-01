"""CloudPanel's own snapshot tree is mode-hardened without touching contents."""
import os
import stat
import subprocess
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / 'ops' / 'harden-clp-backups.sh'


def modes(root):
    dirs, files = [], []
    for dirpath, dirnames, filenames in os.walk(root):
        for name in dirnames:
            dirs.append(stat.S_IMODE((Path(dirpath) / name).stat().st_mode))
        for name in filenames:
            files.append(stat.S_IMODE((Path(dirpath) / name).stat().st_mode))
    return set(dirs), set(files)


def test_hardens_tree_and_keeps_contents(tmp_path):
    run = tmp_path / '2026-11-19_04-15-01' / 'app' / 'files'
    run.mkdir(parents=True)
    env_file = run / '.env'
    env_file.write_text('APP_KEY=redacted\n')
    other = run / 'index.php'
    other.write_text('<?php\n')
    for path in (tmp_path, tmp_path / '2026-11-19_04-15-01', run.parent, run):
        os.chmod(path, 0o775)
    os.chmod(env_file, 0o644)
    os.chmod(other, 0o664)
    before = {path: path.read_bytes() for path in (env_file, other)}

    env = dict(os.environ, CLP_BACKUPS_DIR=str(tmp_path), CLP_BACKUPS_OWNER='')
    result = subprocess.run([str(SCRIPT)], capture_output=True, text=True, env=env)
    assert result.returncode == 0, result.stderr
    assert '"status": "ok"' in result.stdout

    dirs, files = modes(tmp_path)
    assert dirs == {0o700}
    assert files == {0o600}
    assert {path: path.read_bytes() for path in (env_file, other)} == before


def test_missing_root_is_a_noop(tmp_path):
    env = dict(os.environ, CLP_BACKUPS_DIR=str(tmp_path / 'absent'), CLP_BACKUPS_OWNER='')
    result = subprocess.run([str(SCRIPT)], capture_output=True, text=True, env=env)
    assert result.returncode == 0
    assert result.stdout == ''
