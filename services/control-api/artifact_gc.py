"""Bounded garbage collection for unreferenced sealed release artifacts.

Every deploy path writes ``/var/lib/cloudpanel-control/sources/<release>.json``
before the release helper reads it. A failed install or a removed release can
leave that file behind. The API already deletes the artifact on rollback; this
job is the periodic safety net for the remaining cases (crashed worker, killed
helper, manually deleted rows).

Safety rules:

* only regular files named exactly ``<uuid>.json`` are considered;
* files younger than ``max_age`` seconds are never touched, so an artifact
  written by an in-flight deploy keeps its grace period;
* a file is removed only when no ``releases`` row with that id exists;
* one pass removes at most ``limit`` files, with one query per 100 ids.

Runs as ``controlapi`` (the spool owner) from a systemd timer; needs no root.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from pathlib import Path

SPOOL = Path(os.getenv('CLOUDPANEL_SOURCES',
                       '/var/lib/cloudpanel-control/sources'))
ARTIFACT_RE = re.compile(
    r'^([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\.json$')
MAX_AGE = 3600
LIMIT = 200
BATCH = 100


def _candidates(root, max_age, now):
    found = []
    try:
        entries = os.scandir(root)
    except OSError:
        return found
    with entries:
        for entry in entries:
            match = ARTIFACT_RE.match(entry.name)
            if not match:
                continue
            try:
                if entry.is_symlink() or not entry.is_file(follow_symlinks=False):
                    continue
                info = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            if info.st_mtime > now - max_age:
                continue
            found.append((match.group(1), entry.path))
    return found


def _referenced(connect, identifiers):
    referenced = set()
    for start in range(0, len(identifiers), BATCH):
        chunk = identifiers[start:start + BATCH]
        with connect() as db:
            rows = db.execute(
                'SELECT id::text AS id FROM releases WHERE id = ANY(%s)',
                (chunk,)).fetchall()
        for row in rows:
            value = row['id'] if isinstance(row, dict) else row[0]
            referenced.add(str(value))
    return referenced


def sweep(connect, spool=None, max_age=MAX_AGE, limit=LIMIT, now=None):
    """Remove at most ``limit`` unreferenced artifacts older than ``max_age``."""
    root = Path(spool) if spool is not None else SPOOL
    moment = time.time() if now is None else now
    result = {'scanned': 0, 'referenced': 0, 'removed': [], 'failed': 0}
    try:
        if root.is_symlink() or not root.is_dir():
            return result
    except OSError:
        return result
    candidates = _candidates(root, max_age, moment)
    if not candidates:
        return result
    result['scanned'] = len(candidates)
    referenced = _referenced(connect, [item[0] for item in candidates])
    result['referenced'] = len(referenced)
    # The limit counts removals, not files looked at: with many live releases
    # the leftovers behind them were never reached.
    for identifier, path in [item for item in candidates if item[0] not in referenced][:limit]:
        target = Path(path)
        try:
            if target.is_symlink():
                continue
            target.unlink()
            result['removed'].append(identifier)
        except OSError:
            result['failed'] += 1
    return result


def main(argv=None):
    parser = argparse.ArgumentParser(description='Sweep unreferenced release artifacts')
    parser.add_argument('--spool', default=str(SPOOL))
    parser.add_argument('--max-age', type=int, default=MAX_AGE)
    parser.add_argument('--limit', type=int, default=LIMIT)
    args = parser.parse_args(argv)
    if args.max_age < 60 or args.limit < 1 or args.limit > 2000:
        parser.error('max-age must be >= 60 and limit 1..2000')
    try:
        from database import connect
    except Exception:
        print(json.dumps({'status': 'error', 'message': 'database module missing'}))
        return 2
    try:
        report = sweep(connect, spool=args.spool, max_age=args.max_age,
                       limit=args.limit)
    except Exception:
        print(json.dumps({'status': 'error', 'message': 'sweep failed'}))
        return 1
    print(json.dumps({'status': 'ok', **report}, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
