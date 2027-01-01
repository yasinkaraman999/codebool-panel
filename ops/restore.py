#!/usr/bin/python3
"""Offline-safe restore CLI for local backup runs.

No network access and no write without `--apply`. The selected run's manifest
hash and every artifact's sha256/zstd structure are verified before a restore
plan is printed or applied. `--confirm` must equal the run id; a non-empty
destination needs `--force`.
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import sys
from pathlib import Path

SERVICE_DIR = Path(__file__).resolve().parents[1] / 'services' / 'control-api'
for candidate in (SERVICE_DIR, Path('/opt/cloudpanel-control/api')):
    if (candidate / 'backup_helper.py').is_file():
        sys.path.insert(0, str(candidate))
        break

import backup_helper as bh  # noqa: E402

JOURNAL = Path('/var/log/cloudpanel-restore.log')


def journal(entry):
    if not entry:
        return
    try:
        fd = os.open(JOURNAL, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, 'a') as stream:
            stream.write(json.dumps(entry, sort_keys=True) + '\n')
    except OSError:
        return


def main(argv=None):
    parser = argparse.ArgumentParser(description='Restore a CloudPanel backup run')
    parser.add_argument('--run', default='latest')
    parser.add_argument('--target-root', default='/var/backups/cloudpanel')
    parser.add_argument('--from', dest='source', default='local', choices=['local', 'remote'],
                        help='restore from the local tree or download the verified remote run')
    parser.add_argument('--config', default=None, help='backup.json (required for --from remote)')
    parser.add_argument('--artifact', action='append', default=None)
    parser.add_argument('--into', default='all', choices=['all', 'host', 'accounts', 'pg', 'mariadb', 'files'])
    parser.add_argument('--accounts-file', default=None,
                        help='accounts JSON for runs without accounts.json.zst (owner mapping)')
    parser.add_argument('--database', default=None)
    parser.add_argument('--destination', default='/')
    parser.add_argument('--cnf', default='/etc/cloudpanel-control/mariadb-admin.cnf')
    parser.add_argument('--list', action='store_true')
    parser.add_argument('--apply', action='store_true')
    parser.add_argument('--dry-run', action='store_true')
    parser.add_argument('--confirm', default='')
    parser.add_argument('--force', action='store_true')
    parser.add_argument('--no-same-owner', action='store_true')
    args = parser.parse_args(argv)

    if args.list:
        print(json.dumps(bh.list_runs(args.target_root), indent=2, default=str))
        return bh.EXIT_OK
    config = None
    if args.config:
        config = bh.load_config(args.config)
    elif args.source == 'remote':
        config = bh.load_config()
    options = {
        'run': args.run,
        'from': args.source,
        'into': args.into,
        'database': args.database,
        'destination': args.destination,
        'cnf': args.cnf,
        'confirm': args.confirm,
        'force': args.force,
        'no_same_owner': args.no_same_owner,
        'accounts_file': args.accounts_file,
        'apply': bool(args.apply and not args.dry_run),
    }
    try:
        if args.artifact:
            results = []
            for artifact in args.artifact:
                selected = dict(options, artifact=artifact)
                results.append(bh.restore(args.target_root, selected, config=config))
            result = {'status': results[-1]['status'], 'results': results}
        else:
            result = bh.restore(args.target_root, options, config=config)
    except bh.BackupError as error:
        print(json.dumps({'status': 'failed', 'error': error.code, 'detail': error.detail}))
        return bh.EXIT_FAILED
    except Exception as error:  # never echo helper output
        print(json.dumps({'status': 'failed', 'error': 'internal', 'detail': error.__class__.__name__}))
        return bh.EXIT_FAILED
    if result.get('status') == 'restored':
        journal({'at': datetime.datetime.now(datetime.timezone.utc).isoformat(),
                 'run': result.get('run'), 'artifacts': result.get('artifacts'),
                 'operator': os.getenv('SUDO_USER') or os.getenv('USER') or 'root'})
    print(json.dumps(result, indent=2, default=str))
    return bh.EXIT_OK if result.get('status') in ('dry-run', 'restored') else bh.EXIT_FAILED


if __name__ == '__main__':
    sys.exit(main())
