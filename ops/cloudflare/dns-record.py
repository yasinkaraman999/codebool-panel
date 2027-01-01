#!/usr/bin/python3 -I
"""CloudPanel — acmehost.example için yönetilen CNAME kayıtları.

Kullanım (root):

    dns-record.py list
    dns-record.py create <hostname> --confirm <hostname>
    dns-record.py delete <hostname> --confirm <hostname>
    dns-record.py create <hostname> --dry-run

Kurallar:

* Yalnızca ``cloudpanel-acmehost`` tünelinin CNAME'i yönetilir; hedef
  ``<tunnel-id>.cfargotunnel.com`` ve ``proxied=true``.
* Apex, joker (``*``), ``_`` etiketli adlar, ``mail``/``webmail``/
  ``autoconfig``/``autodiscover`` ve bölgedeki MX hedefleri reddedilir.
* Var olan farklı türde veya farklı hedefli kayıt ezilmez; çakışma hatası verir.
* ``--dry-run`` hiçbir yazma çağrısı yapmaz. Yazma için ``--confirm <hostname>``
  zorunludur. Çıktı yalnızca hostname/type/proxied alanlarını içerir.
"""
import argparse
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import cf_api  # noqa: E402  (same directory, stdlib-only module)

# Public decisions re-exported for the offline tests and for reuse by other
# root tooling; the HTTP client and policy live in cf_api.
create_plan = cf_api.create_plan
execute_create = cf_api.execute_create
delete_plan = cf_api.delete_plan
execute_delete = cf_api.execute_delete


def _print_error(exc):
    print('hata: %s' % exc, file=sys.stderr)
    hint = cf_api.permission_hint(exc)
    if hint:
        print(hint, file=sys.stderr)


def _print_record(name, record_type, proxied):
    print('%s %s proxied=%s' % (name, record_type,
                                'true' if proxied else 'false'))


def parse_args(argv):
    parser = argparse.ArgumentParser(
        prog='dns-record.py',
        description='cloudpanel-acmehost tüneli için idempotent CNAME aracı')
    parser.add_argument('--env-file', default=None)
    parser.add_argument('action', choices=('create', 'delete', 'list'))
    parser.add_argument('hostname', nargs='?')
    parser.add_argument('--dry-run', action='store_true')
    parser.add_argument('--confirm', default=None)
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(sys.argv[1:] if argv is None else argv)
    if os.geteuid() != 0:
        print('sudo ile çalıştırın', file=sys.stderr)
        return 1
    try:
        api = cf_api.api_from_env(args.env_file)
        zone = api.zone()
        zone_id = zone['id']
        zone_name = zone['name']

        if args.action == 'list':
            records = api.dns_records(zone_id)
            for record in sorted(records, key=lambda r: (r.get('name') or '',
                                                         r.get('type') or '')):
                _print_record(record.get('name'), record.get('type'),
                              bool(record.get('proxied')))
            return 0

        if not args.hostname:
            print('%s için hostname gerekli' % args.action, file=sys.stderr)
            return 2

        # Fail on protected/apex/wildcard names before any write or confirm
        # prompt; MX targets need one read-only API call and are checked again
        # inside the plan functions.
        name = cf_api.validate_hostname(args.hostname, zone_name)

        if not args.dry_run:
            try:
                confirmed = (cf_api.normalize_name(args.confirm)
                             if args.confirm else None)
            except cf_api.DnsPolicyError:
                confirmed = None
            if confirmed != name:
                print('Onay gerekli: --confirm %s' % name, file=sys.stderr)
                return 2

        mx_targets = api.mx_targets(zone_id)

        if args.action == 'create':
            plan = cf_api.create_plan(api, zone_id, name, zone_name, mx_targets)
            cf_api.execute_create(api, zone_id, plan, dry_run=args.dry_run)
            _print_record(plan['name'], 'CNAME', True)
            if args.dry_run:
                print('dry-run: DNS kaydı oluşturulmadı', file=sys.stderr)
            return 0

        plan = cf_api.delete_plan(api, zone_id, name, zone_name, mx_targets)
        cf_api.execute_delete(api, zone_id, plan, dry_run=args.dry_run)
        _print_record(plan['name'], 'CNAME', plan['action'] == 'delete')
        if args.dry_run:
            print('dry-run: DNS kaydı silinmedi', file=sys.stderr)
        return 0
    except (cf_api.ConfigError, cf_api.CloudflareError,
            cf_api.DnsPolicyError, OSError) as exc:
        _print_error(exc)
        return 1


if __name__ == '__main__':
    sys.exit(main())
