#!/usr/bin/python3 -I
"""CloudPanel mail DNS planner: MX, SPF, DKIM, DMARC (+ autodiscover/autoconfig).

The tool is deliberately narrow:

* It only manages the records listed above for one mail domain. Apex A/AAAA
  records, tunnels and any other hostname are never read for writing and never
  modified.
* ``plan`` is read-only. ``apply`` and ``delete`` are dry-run by default and
  require ``--confirm <domain>`` before a single write.
* An existing MX pointing somewhere else is never replaced without
  ``--force-mx``; other managed records with a different value are refused
  unless ``--force`` is given.
* Credentials come from the same root-owned 0600 env file as the Cloudflare
  tooling (``/etc/cloudpanel-control/cloudflare.env``) and are never printed.

Usage::

    dns.py plan   --domain acmehost.example
    dns.py apply  --domain acmehost.example --confirm acmehost.example
    dns.py delete --domain acmehost.example --confirm acmehost.example
"""
import argparse
import json
import os
import re
import stat
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

API_BASE = os.environ.get('CLOUDPANEL_CF_API_BASE', 'https://api.cloudflare.com/client/v4')
ENV_FILE = '/etc/cloudpanel-control/cloudflare.env'
ENV_KEYS = ('CLOUDFLARE_API_TOKEN', 'CLOUDFLARE_ACCOUNT_ID',
            'CLOUDFLARE_ZONE_NAME')
TIMEOUT = 20
LABEL_RE = re.compile(r'\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z')
PREFIX = {'spf': 'v=spf1', 'dkim': 'v=DKIM1', 'dmarc': 'v=DMARC1'}
MANAGED_TYPES = ('MX', 'TXT', 'CNAME')


class ConfigError(Exception):
    """Missing or unsafe local configuration."""


class CloudflareError(Exception):
    """Non-success Cloudflare response or transport failure."""

    def __init__(self, status, code=None, message='', path=''):
        self.status = status
        self.code = code
        self.message = message
        self.path = path
        super().__init__('HTTP %s code %s: %s' % (status, code, message))


def normalize(value):
    return (value or '').strip().lower().rstrip('.')


def validate_domain(domain):
    name = normalize(domain)
    if not name or len(name) > 253:
        raise ValueError('invalid domain: %r' % domain)
    labels = name.split('.')
    if len(labels) < 2:
        raise ValueError('domain must have at least two labels: %s' % name)
    for label in labels:
        if not LABEL_RE.match(label):
            raise ValueError('invalid DNS label: %s' % label)
    return name


def parse_env(text):
    values = {}
    for line in (text or '').splitlines():
        line = line.strip()
        if not line or line.startswith('#') or '=' not in line:
            continue
        key, _, value = line.partition('=')
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in '"\'':
            value = value[1:-1]
        if key:
            values[key] = value
    return values


def load_env(path=None):
    """Read the root-owned 0600 credential file; fail closed on loose modes."""
    configured = path or os.environ.get('CLOUDPANEL_CF_ENV') or ENV_FILE
    env_path = Path(configured)
    try:
        lst = env_path.lstat()
    except OSError as exc:
        raise ConfigError('%s could not be read: %s' % (env_path, exc)) from exc
    if stat.S_ISLNK(lst.st_mode):
        raise ConfigError('%s must not be a symlink' % env_path)
    if not stat.S_ISREG(lst.st_mode):
        raise ConfigError('%s must be a regular file' % env_path)
    if env_path.stat().st_uid != 0 and os.environ.get('CLOUDPANEL_MAIL_TEST') != '1':
        raise ConfigError('%s must be owned by root' % env_path)
    mode = stat.S_IMODE(env_path.stat().st_mode)
    if mode & 0o077 and os.environ.get('CLOUDPANEL_MAIL_TEST') != '1':
        raise ConfigError('%s must be mode 0600 (is %04o)' % (env_path, mode))
    values = parse_env(env_path.read_text(encoding='utf-8'))
    missing = [key for key in ENV_KEYS if not values.get(key)]
    if missing:
        raise ConfigError('missing key(s): %s' % ', '.join(missing))
    return values


def _decode(raw):
    try:
        payload = json.loads(raw.decode('utf-8') or '{}')
    except (UnicodeDecodeError, ValueError):
        return {}
    return payload if isinstance(payload, dict) else {}


class HttpTransport:
    """Minimal bearer-token JSON transport (stdlib only)."""

    def __init__(self, token, base=API_BASE, timeout=TIMEOUT):
        self.token = token
        self.base = base.rstrip('/')
        self.timeout = timeout

    def request(self, method, path, body=None):
        data = None if body is None else json.dumps(body).encode('utf-8')
        request = urllib.request.Request(self.base + path, data=data,
                                         method=method)
        request.add_header('Authorization', 'Bearer ' + self.token)
        request.add_header('Accept', 'application/json')
        if data is not None:
            request.add_header('Content-Type', 'application/json')
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as resp:
                return resp.status, _decode(resp.read())
        except urllib.error.HTTPError as exc:
            return exc.code, _decode(exc.read())
        except urllib.error.URLError as exc:
            raise CloudflareError(0, None, 'network error: %s' % exc.reason,
                                  path) from exc


class CloudflareAPI:
    def __init__(self, token, zone_name, transport=None):
        self.zone_name = normalize(zone_name)
        self.transport = transport or HttpTransport(token)
        self._zone = None

    def call(self, method, path, body=None):
        status, payload = self.transport.request(method, path, body)
        if status >= 400 or not (payload or {}).get('success', False):
            errors = (payload or {}).get('errors') or [{}]
            first = errors[0] if isinstance(errors[0], dict) else {}
            raise CloudflareError(status, first.get('code'),
                                  first.get('message', ''), path)
        return (payload or {}).get('result')

    def zone(self):
        if self._zone is None:
            found = self.call('GET', '/zones?name=%s'
                              % urllib.parse.quote(self.zone_name)) or []
            for zone in found:
                if normalize(zone.get('name')) == self.zone_name and zone.get('id'):
                    self._zone = zone
                    break
            if self._zone is None:
                raise CloudflareError(404, None,
                                      'zone not found: %s' % self.zone_name,
                                      '/zones')
        return self._zone

    def list_records(self, zone_id, name=None):
        records = []
        page = 1
        while True:
            query = '?per_page=100&page=%d' % page
            if name:
                query += '&name=%s' % urllib.parse.quote(name)
            batch = self.call('GET', '/zones/%s/dns_records%s'
                              % (urllib.parse.quote(zone_id), query)) or []
            records.extend(batch)
            if len(batch) < 100:
                break
            page += 1
        return records

    def create_record(self, zone_id, payload):
        return self.call('POST', '/zones/%s/dns_records'
                         % urllib.parse.quote(zone_id), payload)

    def update_record(self, zone_id, record_id, payload):
        return self.call('PUT', '/zones/%s/dns_records/%s'
                         % (urllib.parse.quote(zone_id),
                            urllib.parse.quote(record_id)), payload)

    def delete_record(self, zone_id, record_id):
        return self.call('DELETE', '/zones/%s/dns_records/%s'
                         % (urllib.parse.quote(zone_id),
                            urllib.parse.quote(record_id)))


# --------------------------------------------------------------------------- #
# Planning
# --------------------------------------------------------------------------- #
def dkim_value(domain, selector, dkim_txt=None, dkim_file=None):
    """Return the DKIM TXT value or ``None`` when no key material is present."""
    if dkim_txt:
        value = dkim_txt.strip()
        if not value.startswith('v=DKIM1'):
            raise ValueError('--dkim-txt must start with v=DKIM1')
        return value
    path = Path(dkim_file) if dkim_file else Path(
        '/etc/opendkim/keys/%s/%s.txt' % (domain, selector))
    try:
        raw = path.read_text(encoding='utf-8').strip()
    except OSError:
        return None
    # opendkim-genkey writes a zone-file fragment:
    #   mail._domainkey IN TXT ( "v=DKIM1; h=sha256; k=rsa; "
    #                             "p=MIIB..." )  ; ----- DKIM key mail
    # Join the quoted chunks and return the canonical record the panel stores.
    parts = re.findall(r'"([^"]*)"', raw)
    value = ''.join(parts) if parts else raw
    key = re.search(r'p=([A-Za-z0-9+/=]+)', value)
    if not key:
        raise ValueError('DKIM file does not contain a p= key: %s' % path)
    return 'v=DKIM1; k=rsa; p=' + key.group(1)


def desired_records(domain, mail_host, selector='mail', dmarc_policy='quarantine',
                    dkim_txt=None, autodiscover=False, autoconfig=False,
                    ttl=300):
    apex = domain
    dkim_name = '%s._domainkey.%s' % (selector, domain)
    dmarc = ('v=DMARC1; p=%s; adkim=r; aspf=r; rua=mailto:postmaster@%s'
             % (dmarc_policy, domain))
    records = [
        {'key': 'mx', 'type': 'MX', 'name': apex,
         'content': mail_host, 'priority': 10, 'ttl': ttl},
        {'key': 'spf', 'type': 'TXT', 'name': apex,
         'content': 'v=spf1 mx a -all', 'ttl': ttl},
        {'key': 'dkim', 'type': 'TXT', 'name': dkim_name,
         'content': dkim_txt, 'ttl': ttl},
        {'key': 'dmarc', 'type': 'TXT', 'name': '_dmarc.%s' % domain,
         'content': dmarc, 'ttl': ttl},
    ]
    if autodiscover:
        records.append({'key': 'autodiscover', 'type': 'CNAME',
                        'name': 'autodiscover.%s' % domain,
                        'content': mail_host, 'ttl': ttl})
    if autoconfig:
        records.append({'key': 'autoconfig', 'type': 'CNAME',
                        'name': 'autoconfig.%s' % domain,
                        'content': mail_host, 'ttl': ttl})
    for record in records:
        assert record['type'] != 'A', 'apex A records are never managed'
    return records


def _txt_matches(value, key):
    prefix = PREFIX.get(key)
    return bool(prefix) and (value or '').strip().startswith(prefix)


def _record_content(record):
    raw = (record.get('content') or '').strip()
    # Cloudflare returns TXT content wrapped in double quotes. Without
    # unwrapping, every existing SPF/DKIM/DMARC TXT looks unmanaged and the
    # planner would try to create a duplicate at the same name.
    if len(raw) >= 2 and raw.startswith('"') and raw.endswith('"'):
        raw = raw[1:-1].strip()
    return raw


def classify(existing, wanted, force_mx=False, force=False):
    """Return ``(action, record_id, extra_ids, reason)`` for one desired record."""
    name = normalize(wanted['name'])
    rtype = wanted['type']
    relevant = [rec for rec in existing
                if normalize(rec.get('name')) == name]
    same_type = [rec for rec in relevant
                 if (rec.get('type') or '').upper() == rtype]

    if rtype == 'MX':
        if not same_type:
            return 'create', None, [], ''
        if (len(same_type) == 1
                and normalize(_record_content(same_type[0])) == normalize(wanted['content'])
                and int(same_type[0].get('priority', 0)) == int(wanted.get('priority', 0))):
            return 'unchanged', same_type[0].get('id'), [], ''
        if not force_mx:
            detail = ', '.join(sorted({_record_content(r) for r in same_type}))
            return ('conflict', None, [],
                    'existing MX points to %s; use --force-mx to replace' % detail)
        ids = [rec.get('id') for rec in same_type]
        return 'update', ids[0], ids[1:], 'forced MX replacement'

    if rtype == 'TXT':
        managed = [rec for rec in same_type if _txt_matches(_record_content(rec),
                                                            wanted['key'])]
        exact = [rec for rec in managed
                 if _record_content(rec) == _record_content(wanted)]
        if exact:
            ids = [rec.get('id') for rec in managed if rec not in exact]
            return 'unchanged', exact[0].get('id'), ids, ''
        if managed:
            if not force:
                return ('conflict', None, [],
                        'different %s record exists; use --force to replace'
                        % wanted['key'].upper())
            ids = [rec.get('id') for rec in managed]
            return 'update', ids[0], ids[1:], 'forced TXT replacement'
        return 'create', None, [], ''

    if rtype == 'CNAME':
        if not relevant:
            return 'create', None, [], ''
        if (len(relevant) == 1
                and (relevant[0].get('type') or '').upper() == 'CNAME'
                and normalize(_record_content(relevant[0])) == normalize(wanted['content'])):
            return 'unchanged', relevant[0].get('id'), [], ''
        if not force:
            types = ', '.join(sorted({(rec.get('type') or '?')
                                      for rec in relevant}))
            return ('conflict', None, [],
                    'existing record(s) at this name (%s); use --force' % types)
        ids = [rec.get('id') for rec in relevant]
        if all((rec.get('type') or '').upper() == 'CNAME' for rec in relevant):
            return 'update', ids[0], ids[1:], 'forced CNAME replacement'
        return 'replace', None, ids, 'forced CNAME replacement'

    raise ValueError('unsupported record type: %s' % rtype)


def build_plan(api, zone_id, domain, mail_host, selector='mail',
               dmarc_policy='quarantine', dkim_txt=None, autodiscover=False,
               autoconfig=False, force_mx=False, force=False, ttl=300,
               only=None):
    zone = api.zone()
    zone_name = normalize(zone.get('name'))
    if not (domain == zone_name or domain.endswith('.' + zone_name)):
        raise ValueError('domain %s is outside zone %s' % (domain, zone_name))
    wanted = desired_records(domain, mail_host, selector, dmarc_policy,
                             dkim_txt, autodiscover, autoconfig, ttl)
    if only:
        wanted = [rec for rec in wanted if rec['key'] in only]
    names = sorted({rec['name'] for rec in wanted})
    existing = []
    for name in names:
        existing.extend(api.list_records(zone_id, name=name))
    # Guard: the planner must never see or act on apex A/AAAA records.
    existing = [rec for rec in existing
                if (rec.get('type') or '').upper() in MANAGED_TYPES]

    plan = []
    for record in wanted:
        if record['type'] == 'TXT' and not record.get('content'):
            plan.append(dict(record, action='blocked', record_id=None,
                             extra_ids=[], reason='DKIM key not found; run '
                             'cloudpanel-mail-helper dkim-generate first'))
            continue
        action, record_id, extra_ids, reason = classify(
            existing, record, force_mx=force_mx, force=force)
        plan.append(dict(record, action=action, record_id=record_id,
                         extra_ids=extra_ids, reason=reason))
    return {'zone': zone_name, 'zone_id': zone.get('id'), 'domain': domain,
            'mail_host': mail_host, 'records': plan}


def plan_exit_code(plan):
    return 1 if any(rec['action'] in ('conflict', 'blocked')
                    for rec in plan['records']) else 0


def _payload(record):
    payload = {'type': record['type'], 'name': record['name'],
               'content': record['content'], 'ttl': record.get('ttl', 300)}
    if record['type'] == 'MX':
        payload['priority'] = record.get('priority', 10)
    return payload


def execute_plan(api, zone_id, plan, writing):
    if any(rec['action'] in ('conflict', 'blocked') for rec in plan['records']):
        raise ValueError('plan has conflicts/blocked records; refusing to write')
    applied = []
    for record in plan['records']:
        action = record['action']
        if action in ('unchanged', 'conflict', 'blocked'):
            continue
        if not writing:
            applied.append((action, record['name'], record['type']))
            continue
        if action == 'create':
            api.create_record(zone_id, _payload(record))
        elif action == 'update':
            api.update_record(zone_id, record['record_id'], _payload(record))
        for extra in record.get('extra_ids') or []:
            api.delete_record(zone_id, extra)
        if action == 'replace':
            api.create_record(zone_id, _payload(record))
        applied.append((action, record['name'], record['type']))
    return applied


def delete_plan(api, zone_id, domain, mail_host, selector='mail'):
    zone = api.zone()
    zone_name = normalize(zone.get('name'))
    if not (domain == zone_name or domain.endswith('.' + zone_name)):
        raise ValueError('domain %s is outside zone %s' % (domain, zone_name))
    names = [domain, '%s._domainkey.%s' % (selector, domain),
             '_dmarc.%s' % domain,
             'autodiscover.%s' % domain, 'autoconfig.%s' % domain]
    existing = []
    for name in names:
        existing.extend(api.list_records(zone_id, name=name))
    removals = []
    for rec in existing:
        rtype = (rec.get('type') or '').upper()
        name = normalize(rec.get('name'))
        content = _record_content(rec)
        keep = False
        if rtype == 'MX' and name == domain:
            keep = normalize(content) == normalize(mail_host)
        elif rtype == 'TXT' and name == domain:
            keep = content.startswith('v=spf1')
        elif rtype == 'TXT' and name.startswith('%s._domainkey.' % selector):
            keep = content.startswith('v=DKIM1')
        elif rtype == 'TXT' and name.startswith('_dmarc.'):
            keep = content.startswith('v=DMARC1')
        elif rtype == 'CNAME' and name in ('autodiscover.%s' % domain,
                                           'autoconfig.%s' % domain):
            keep = normalize(content) == normalize(mail_host)
        if keep:
            removals.append({'type': rtype, 'name': rec.get('name'),
                             'content': content, 'id': rec.get('id')})
    return {'zone': zone_name, 'domain': domain, 'mail_host': mail_host,
            'records': removals}


def execute_delete(api, zone_id, plan, writing):
    removed = []
    for record in plan['records']:
        if writing:
            api.delete_record(zone_id, record['id'])
        removed.append((record['type'], record['name']))
    return removed


# --------------------------------------------------------------------------- #
# Output
# --------------------------------------------------------------------------- #
def short_value(record):
    value = record.get('content') or ''
    if record.get('key') == 'dkim' and len(value) > 64:
        return value[:48] + '...' + value[-8:]
    return value


def print_plan(plan, writing):
    print('domain: %s (zone %s)' % (plan['domain'], plan['zone']))
    print('mode: %s' % ('APPLY' if writing else 'DRY-RUN (default; pass --confirm %s)'
                        % plan['domain']))
    for record in plan['records']:
        extra = ''
        if record['type'] == 'MX':
            extra = ' priority=%s' % record.get('priority', 10)
        reason = ' (%s)' % record['reason'] if record.get('reason') else ''
        print('%-14s %-46s %-10s %s%s%s'
              % ('[%s]' % record['action'], record['name'],
                 record['type'], short_value(record), extra, reason))
    print('PTR (provider-side): publish %s -> %s at the IP provider; verify with '
          '"dig -x <ip> +short".' % ('<public-ip>', plan['mail_host']))


def print_deletions(plan, writing):
    print('domain: %s (zone %s)' % (plan['domain'], plan['zone']))
    print('mode: %s' % ('DELETE' if writing else 'DRY-RUN (default; pass --confirm %s)'
                        % plan['domain']))
    if not plan['records']:
        print('[absent] no managed mail records found')
        return
    for record in plan['records']:
        print('[delete]     %-46s %-10s %s'
              % (record['name'], record['type'], short_value(record)))


# --------------------------------------------------------------------------- #
# CLI
# --------------------------------------------------------------------------- #
def parse_args(argv):
    parser = argparse.ArgumentParser(
        prog='dns.py', description='Plan/apply/delete mail DNS records')
    parser.add_argument('action', choices=('plan', 'apply', 'delete'))
    parser.add_argument('--domain', required=True)
    parser.add_argument('--mail-host', default=None)
    parser.add_argument('--selector', default='mail')
    parser.add_argument('--dmarc-policy', default='quarantine',
                        choices=('none', 'quarantine', 'reject'))
    parser.add_argument('--dkim-txt', default=None)
    parser.add_argument('--dkim-file', default=None)
    parser.add_argument('--autodiscover', action='store_true')
    parser.add_argument('--autoconfig', action='store_true')
    parser.add_argument('--force-mx', action='store_true')
    parser.add_argument('--force', action='store_true')
    parser.add_argument('--ttl', type=int, default=300)
    parser.add_argument('--only', default=None,
                        help='comma-separated record keys (mx,spf,dkim,dmarc)')
    parser.add_argument('--confirm', default=None)
    parser.add_argument('--env-file', default=None)
    parser.add_argument('--json', action='store_true')
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        domain = validate_domain(args.domain)
        mail_host = normalize(args.mail_host or 'mail.%s' % domain)
        if not mail_host.endswith('.' + domain):
            raise ValueError('--mail-host must be inside %s' % domain)
        values = load_env(args.env_file)
        api = CloudflareAPI(values['CLOUDFLARE_API_TOKEN'],
                            values['CLOUDFLARE_ZONE_NAME'])
        zone = api.zone()
        zone_id = zone['id']
        writing = bool(args.confirm)
        if writing and normalize(args.confirm) != domain:
            print('confirmation mismatch: --confirm %s (expected %s)'
                  % (args.confirm, domain), file=sys.stderr)
            return 2

        if args.action == 'delete':
            plan = delete_plan(api, zone_id, domain, mail_host,
                               selector=args.selector)
            if args.json:
                print(json.dumps(plan, ensure_ascii=False, sort_keys=True))
            else:
                print_deletions(plan, writing)
            execute_delete(api, zone_id, plan, writing)
            if not writing:
                print('dry-run: no record deleted', file=sys.stderr)
            return 0

        only = None
        if args.only:
            only = {part.strip().lower() for part in args.only.split(',')
                    if part.strip()}
            unknown = only - {'mx', 'spf', 'dkim', 'dmarc',
                              'autodiscover', 'autoconfig'}
            if unknown:
                raise ValueError('unknown --only key(s): %s'
                                 % ', '.join(sorted(unknown)))
        dkim = (dkim_value(domain, args.selector, args.dkim_txt, args.dkim_file)
                if (only is None or 'dkim' in only) else None)
        plan = build_plan(api, zone_id, domain, mail_host,
                          selector=args.selector,
                          dmarc_policy=args.dmarc_policy,
                          dkim_txt=dkim,
                          autodiscover=args.autodiscover,
                          autoconfig=args.autoconfig,
                          force_mx=args.force_mx, force=args.force,
                          ttl=args.ttl, only=only)
        if args.json:
            print(json.dumps(plan, ensure_ascii=False, sort_keys=True,
                             indent=2))
        else:
            print_plan(plan, writing)
        code = plan_exit_code(plan)
        if code:
            print('plan has conflicts/blocked records; nothing written',
                  file=sys.stderr)
            return code
        if args.action == 'plan':
            return 0
        execute_plan(api, zone_id, plan, writing)
        if not writing:
            print('dry-run: no record written', file=sys.stderr)
        return 0
    except (ConfigError, CloudflareError, ValueError, OSError) as exc:
        print('dns.py: %s' % exc, file=sys.stderr)
        return 1


if __name__ == '__main__':
    sys.exit(main())
