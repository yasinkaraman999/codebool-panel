#!/usr/bin/env python3
"""CloudPanel mail delivery worker (oneshot; systemd timer every 30 s).

Each run does three bounded things:

1. reclaim outbox rows stuck in ``sending`` after a crash,
2. enqueue notifications that durable state already implies (critical alerts,
   hourly warning digest, backup failures/staleness, WAF false-positive spikes)
   with stable idempotency keys, plus the configurable customer/operator
   notifications (notifications.scan: reminders, quotas, site alerts,
   welcome mails, daily digest),
3. claim and deliver at most ``BATCH_LIMIT`` due rows,
4. run the Telegram channel tick (telegram.run: own outbox, own idempotency
   keys, own rate limit; works even while SMTP sending is off).

The process never holds a long-lived connection, never prints credentials and
exits non-zero only on an unexpected failure so the timer can retry next tick.
"""
from __future__ import annotations

import argparse
import json
import os
import sys

DEFAULT_API_DIR = '/opt/cloudpanel-control/api'


def _mailer_module():
    directory = os.getenv('CONTROL_API_DIR', DEFAULT_API_DIR)
    if directory not in sys.path:
        sys.path.insert(0, directory)
    import mailer  # noqa: PLC0415 (path is resolved at runtime)
    return mailer


def run_telegram(connect, do_enqueue=True, do_drain=True):
    """Telegram channel (telegram.py): independent of the SMTP switch; a
    failure here never affects mail delivery and never prints secrets."""
    try:
        import telegram  # noqa: PLC0415 (same API directory)
    except ImportError:
        return None
    try:
        return telegram.run(connect, env=os.getenv('CONTROL_TELEGRAM_ENV') or None,
                            do_enqueue=do_enqueue, do_drain=do_drain)
    except Exception as exc:  # noqa: BLE001
        return {'error': exc.__class__.__name__}


def run(mailer, connect, limit=25, do_enqueue=True, do_drain=True):
    summary = {'enqueued': None, 'reclaimed': 0, 'drained': {},
               'health': None, 'enabled': False}
    engine = mailer.Mailer(connect, env_path=os.getenv('CONTROL_SMTP_ENV') or None)
    if do_enqueue:
        summary['enqueued'] = mailer.notify_from_state(connect, engine)
        summary['enabled'] = bool(summary['enqueued'].get('enabled'))
        try:
            import notifications  # noqa: PLC0415 (same API directory)
            summary['notifications'] = notifications.scan(connect)
        except ImportError:
            summary['notifications'] = None
    if do_drain:
        with connect() as db:
            summary['reclaimed'] = engine.reclaim(db)
        delivered = {}
        for _ in range(4):  # bounded: never loop forever on one tick
            with connect() as db:
                rows = engine.claim(db, limit=limit)
            if not rows:
                break
            for row in rows:
                outcome = engine.process(row)
                delivered[outcome] = delivered.get(outcome, 0) + 1
            if len(rows) < limit:
                break
        summary['drained'] = delivered
    summary['telegram'] = run_telegram(connect, do_enqueue, do_drain)
    with connect() as db:
        summary['health'] = mailer.health(db, os.getenv('CONTROL_SMTP_ENV') or None)
    return summary


def main(argv=None):
    parser = argparse.ArgumentParser(description='CloudPanel mail worker')
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--enqueue', action='store_true', help='only enqueue from state')
    group.add_argument('--drain', action='store_true', help='only deliver due rows')
    group.add_argument('--health', action='store_true', help='print the queue metric')
    parser.add_argument('--limit', type=int, default=25)
    parser.add_argument('--once', action='store_true', help='enqueue then drain (default)')
    args = parser.parse_args(argv)

    mailer = _mailer_module()
    connect = mailer.default_connect()
    if args.health:
        with connect() as db:
            print(json.dumps(mailer.health(db, os.getenv('CONTROL_SMTP_ENV') or None),
                             sort_keys=True))
        return 0
    try:
        summary = run(mailer, connect, limit=args.limit,
                      do_enqueue=not args.drain, do_drain=not args.enqueue)
    except Exception as exc:  # never leak DSN or credentials
        print('cloudpanel-mailer: delivery tick failed (%s)' % exc.__class__.__name__,
              file=sys.stderr)
        return 1
    print(json.dumps(summary, sort_keys=True, default=str))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
