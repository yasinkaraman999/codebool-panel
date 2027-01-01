"""Restore CLI/library: dry-run, confirmation, destination safety, selection."""
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

import backup_helper as bh
from backup_util import run, write_config, write_tree

OPS = Path(__file__).resolve().parents[3] / 'ops' / 'restore.py'


def make_run(tmp_path):
    source = write_tree(tmp_path / 'src')
    config = bh.load_config(write_config(tmp_path, source_root=source))
    return run(tmp_path, config)


def test_dry_run_prints_plan_and_requires_the_run_id(tmp_path):
    result = make_run(tmp_path)
    plan = bh.restore(Path(result['path']).parents[1], {
        'run': result['snapshot'], 'into': 'files',
        'destination': str(tmp_path / 'out'), 'apply': False}, executor=bh.RecordingExecutor())
    assert plan['status'] == 'dry-run'
    assert plan['confirm_required'] == result['run_id']
    assert plan['plan']
    assert not (tmp_path / 'out').exists()


def test_apply_requires_exact_confirm(tmp_path):
    result = make_run(tmp_path)
    target_root = Path(result['path']).parents[1]
    with pytest.raises(bh.BackupError) as error:
        bh.restore(target_root, {'run': result['snapshot'], 'into': 'files',
                                 'destination': str(tmp_path / 'out'),
                                 'apply': True, 'confirm': 'wrong'}, executor=bh.RecordingExecutor())
    assert error.value.code == 'invalid_input'


def test_non_empty_destination_requires_force(tmp_path):
    result = make_run(tmp_path)
    destination = tmp_path / 'out'
    destination.mkdir()
    (destination / 'keep.txt').write_text('keep')
    with pytest.raises(bh.BackupError):
        bh.restore(Path(result['path']).parents[1], {
            'run': result['snapshot'], 'into': 'files', 'destination': str(destination),
            'apply': True, 'confirm': result['run_id']}, executor=bh.RecordingExecutor())


def test_single_artifact_selection(tmp_path):
    result = make_run(tmp_path)
    plan = bh.restore(Path(result['path']).parents[1], {
        'run': result['snapshot'], 'into': 'files',
        'artifact': 'site-demophp.tar.zst', 'destination': str(tmp_path / 'out')}, executor=bh.RecordingExecutor())
    assert plan['status'] == 'dry-run'
    assert [item['artifact'] for item in plan['plan']] == ['site-demophp.tar.zst']


def test_ops_restore_list_works_offline(tmp_path):
    result = make_run(tmp_path)
    target_root = Path(result['path']).parents[1]
    completed = subprocess.run([os.environ.get('PYTHON', 'python3'), str(OPS),
                                '--target-root', str(target_root), '--list'],
                               capture_output=True, text=True)
    assert completed.returncode == 0, completed.stderr
    payload = json.loads(completed.stdout)
    assert payload['latest'] == result['snapshot']


def test_ops_restore_refuses_apply_without_confirm(tmp_path):
    result = make_run(tmp_path)
    target_root = Path(result['path']).parents[1]
    completed = subprocess.run([os.environ.get('PYTHON', 'python3'), str(OPS),
                                '--target-root', str(target_root), '--run', result['snapshot'],
                                '--into', 'files', '--destination', str(tmp_path / 'out'),
                                '--apply'], capture_output=True, text=True)
    assert completed.returncode != 0
    assert 'confirm' in (completed.stdout + completed.stderr).lower()
