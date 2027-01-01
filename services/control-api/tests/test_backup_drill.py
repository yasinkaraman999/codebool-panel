"""Drill script structure with fake PG/MariaDB clients; no real database needed."""
import hashlib
import json
import os
import stat
import subprocess
from pathlib import Path

import pytest

DRILL = Path(__file__).resolve().parents[3] / 'ops' / 'backup-drill.sh'


def sha(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def fake_bin(tmp_path):
    directory = tmp_path / 'bin'
    directory.mkdir()
    scripts = {
        'psql': '#!/bin/sh\ncase "$*" in *\'count(*) FROM "sites"\'*) echo 2;; *) echo 0;; esac\n',
        'pg_restore': '#!/bin/sh\ncat >/dev/null\nexit 0\n',
        'createdb': '#!/bin/sh\nexit 0\n',
        'dropdb': '#!/bin/sh\nexit 0\n',
        'mariadb': '#!/bin/sh\nexit 0\n',
    }
    for name, body in scripts.items():
        path = directory / name
        path.write_text(body)
        path.chmod(0o755)
    return directory


def make_run(tmp_root):
    root = Path(tmp_root)
    run = root / 'runs' / '20261119T034002Z'
    run.mkdir(parents=True)
    source = root / 'source'
    (source / 'home/demophp/htdocs').mkdir(parents=True)
    file = source / 'home/demophp/htdocs/index.php'
    file.write_text('<?php echo "ok";\n')
    dump = run / 'control-db.dump.zst'
    subprocess.run(['zstd', '-q', '-f', '-o', str(dump)],
                   input=b'PGDUMP', check=True)
    archive = run / 'sites.tar.zst'
    subprocess.run(['tar', '-C', str(source), '-cf', '-', 'home/demophp/htdocs'],
                   stdout=subprocess.PIPE, check=True)
    raw = subprocess.run(['tar', '-C', str(source), '-cf', '-', 'home/demophp/htdocs'],
                         stdout=subprocess.PIPE, check=True).stdout
    subprocess.run(['zstd', '-q', '-f', '-o', str(archive)], input=raw, check=True)
    artifacts = []
    for path, kind in ((dump, 'pg_dump'), (archive, 'tar')):
        artifacts.append({'name': path.name, 'kind': kind, 'status': 'ok',
                          'source': 'cloudpanel_control' if kind == 'pg_dump' else 'x',
                          'bytes': path.stat().st_size, 'sha256': sha(path)})
    manifest = {'schema': 1, 'run_id': '00000000-0000-0000-0000-000000000001',
                'complete': True, 'artifacts': artifacts,
                'counts': {'pg': {'sites': 2}, 'mariadb': {}, 'sqlite': {}, 'pdns': {}},
                'trees': {'sites.tar.zst': {'files': [{
                    'path': 'home/demophp/htdocs/index.php', 'bytes': file.stat().st_size,
                    'sha256': sha(file), 'mode': oct(stat.S_IMODE(file.stat().st_mode)),
                    'uid': os.getuid(), 'gid': os.getgid()}], 'truncated': False}},
                'totals': {'bytes': sum(item['bytes'] for item in artifacts)}}
    payload = json.dumps(manifest, indent=2, sort_keys=True).encode()
    (run / 'manifest.json').write_bytes(payload)
    (run / 'manifest.json.sha256').write_text(hashlib.sha256(payload).hexdigest() + '  manifest.json\n')
    latest = root / 'latest'
    os.symlink('runs/' + run.name, latest)
    return root, run


def test_drill_passes_with_fake_clients(tmp_path):
    root, _ = make_run(tmp_path / 'target')
    env = dict(os.environ)
    env['PATH'] = str(fake_bin(tmp_path)) + ':' + env['PATH']
    completed = subprocess.run([str(DRILL), '--target-root', str(root), '--json'],
                               capture_output=True, text=True, env=env)
    assert completed.returncode == 0, completed.stderr + completed.stdout
    payload = json.loads(completed.stdout)
    assert payload['status'] == 'ok'
    assert payload['checks']['pg'] == 'ok:1'
    assert payload['checks']['files'] == 'ok'


def test_drill_detects_a_tampered_artifact(tmp_path):
    root, run = make_run(tmp_path / 'target')
    path = run / 'control-db.dump.zst'
    path.write_bytes(path.read_bytes() + b'x')
    env = dict(os.environ)
    env['PATH'] = str(fake_bin(tmp_path)) + ':' + env['PATH']
    completed = subprocess.run([str(DRILL), '--target-root', str(root)],
                               capture_output=True, text=True, env=env)
    assert completed.returncode == 1
    assert 'DRILL: FAIL' in completed.stderr


def test_drill_reports_a_missing_run_as_exit_three(tmp_path):
    root = tmp_path / 'target'
    (root / 'runs').mkdir(parents=True)
    env = dict(os.environ)
    env['PATH'] = str(fake_bin(tmp_path)) + ':' + env['PATH']
    completed = subprocess.run([str(DRILL), '--target-root', str(root)],
                               capture_output=True, text=True, env=env)
    assert completed.returncode == 3
