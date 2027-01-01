#!/usr/bin/env python3
"""Requeue idempotent backup-verify jobs left failed by a service restart.

Normal startup recovery (services/control-api/backup_api.py) is automatic and
needs the `run_id` that the API stored in the job payload. Builds before that
policy overwrote the payload with only the restart error, so this one-off
command can pair those legacy rows with the oldest unverified completed runs
(`--include-orphaned-payloads`). It never marks a run verified: the regular
helper drain performs the real verification.

Run as the database owner, installed layout:

  sudo runuser -u postgres -- env \
    CONTROL_DATABASE_URL='dbname=cloudpanel_control user=postgres host=/var/run/postgresql' \
    /opt/cloudpanel-control/venv/bin/python \
    /usr/local/lib/cloudpanel/requeue_verify_jobs.py --include-orphaned-payloads

Use --dry-run first. Only `verify-backup` rows are considered; destructive
operations are never requeued.
"""
import argparse
import json
import sys
from pathlib import Path

API = Path('/opt/cloudpanel-control/api')
if not (API / 'backup_api.py').is_file():
    API = Path(__file__).resolve().parents[1] / 'services' / 'control-api'
sys.path.insert(0, str(API))

from backup_api import requeue_orphaned_verifies, requeue_restart_jobs  # noqa: E402
from database import connect  # noqa: E402


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--include-orphaned-payloads', action='store_true',
                        help='pair legacy restart-failed rows that lost run_id '
                             'with the oldest unverified runs')
    parser.add_argument('--dry-run', action='store_true',
                        help='report what would change and roll back')
    args = parser.parse_args()
    with connect() as db:
        summary = {'restart_marker': requeue_restart_jobs(db)}
        if args.include_orphaned_payloads:
            summary['orphaned_payload'] = requeue_orphaned_verifies(db)
        if args.dry_run:
            db.rollback()
    print(json.dumps(summary, sort_keys=True))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
