"""Bounded artifact GC: only old, unreferenced, regular spool files go away."""
from __future__ import annotations

import os
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'services' / 'control-api'))

import artifact_gc  # noqa: E402

OLD = '11111111-1111-4111-8111-111111111111'
KEEP = '22222222-2222-4222-8222-222222222222'
YOUNG = '33333333-3333-4333-8333-333333333333'


class FakeDB:
    def __init__(self, ids):
        self.ids = set(ids)

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def execute(self, sql, params=()):
        assert 'releases' in sql
        self.ids  # referenced ids are looked up here
        return self

    def fetchall(self):
        return [{'id': value} for value in sorted(self.ids)]


class FakeConnect:
    def __init__(self, ids):
        self.ids = set(ids)

    def __call__(self):
        return FakeDB(self.ids)


def artifact(root, identifier, age_seconds=7200):
    path = root / (identifier + '.json')
    path.write_bytes(b'{}')
    stamp = time.time() - age_seconds
    os.utime(path, (stamp, stamp))
    return path


def test_only_unreferenced_old_artifacts_are_removed(tmp_path):
    orphan = artifact(tmp_path, OLD)
    kept = artifact(tmp_path, KEEP)
    young = artifact(tmp_path, YOUNG, age_seconds=30)
    report = artifact_gc.sweep(FakeConnect({KEEP}), spool=tmp_path)
    assert report['scanned'] == 2
    assert report['removed'] == [OLD]
    assert not orphan.exists()
    assert kept.exists() and young.exists()


def test_foreign_names_and_symlinks_are_ignored(tmp_path):
    artifact(tmp_path, OLD)
    (tmp_path / 'notes.json').write_text('x')
    (tmp_path / 'not-a-uuid.json').write_text('x')
    target = tmp_path / (KEEP + '.json')
    target.write_text('x')
    link = tmp_path / (YOUNG + '.json')
    link.symlink_to(target)
    report = artifact_gc.sweep(FakeConnect(set()), spool=tmp_path)
    assert report['removed'] == [OLD]
    assert target.exists() and link.is_symlink()
    assert (tmp_path / 'notes.json').exists()


def test_pass_is_bounded_by_limit(tmp_path):
    for index in range(5):
        identifier = '%08d-1111-4111-8111-111111111111' % index
        artifact(tmp_path, identifier)
    report = artifact_gc.sweep(FakeConnect(set()), spool=tmp_path, limit=2)
    assert len(report['removed']) == 2


def test_leftovers_behind_many_live_releases_are_reached(tmp_path):
    live = ['%08d-1111-4111-8111-111111111111' % index for index in range(5)]
    for identifier in live:
        artifact(tmp_path, identifier)
    artifact(tmp_path, OLD)
    report = artifact_gc.sweep(FakeConnect(set(live)), spool=tmp_path, limit=2)
    assert report['removed'] == [OLD] and report['referenced'] == 5


def test_missing_spool_is_not_an_error(tmp_path):
    report = artifact_gc.sweep(FakeConnect(set()), spool=tmp_path / 'absent')
    assert report == {'scanned': 0, 'referenced': 0, 'removed': [], 'failed': 0}


def test_main_rejects_unsafe_arguments(tmp_path, capsys):
    with pytest.raises(SystemExit):
        artifact_gc.main(['--spool', str(tmp_path), '--max-age', '5'])
