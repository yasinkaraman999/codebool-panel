"""Spool retention: the API sweep must actually remove aged helper output.

The deployed spool is 0770 root:controlapi so the API can enumerate and unlink;
these tests pin the age/name rules the sweep applies.
"""
import os
import time

import files_api


def test_sweep_removes_only_aged_spool_files(tmp_path, monkeypatch):
    monkeypatch.setattr(files_api, '_SPOOL_LAST', [0.0])
    aged = tmp_path / ('a' * 32 + '.zip')
    fresh = tmp_path / ('b' * 32 + '.bin')
    unrelated = tmp_path / 'notes.txt'
    for path in (aged, fresh, unrelated):
        path.write_bytes(b'x')
    old = time.time() - files_api.SPOOL_MAX_AGE - 60
    os.utime(aged, (old, old))
    os.utime(unrelated, (old, old))

    removed = files_api._sweep_spool(tmp_path, now=time.time())

    assert removed == 1
    assert not aged.exists()
    assert fresh.exists()
    assert unrelated.exists()
