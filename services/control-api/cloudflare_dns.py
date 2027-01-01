#!/usr/bin/python3 -I
"""Cloudflare DNS backend for per-domain ``dns_mode = 'cloudflare'`` (root helper).

Installed as ``/usr/local/sbin/cloudpanel-cfdns``. It speaks exactly the
protocol of the PowerDNS helper (``cloudpanel-dns``): verbs ``list``, ``read``
and ``apply``, JSON on stdin, JSON on stdout, and it returns zones in PowerDNS'
shape (rrsets of canonical content strings). ``dns_api`` therefore drives both
providers with the same validation, template and stale-write protection.

Credentials live only here: ``/etc/cloudpanel-control/cloudflare-dns/<name>.env``
(root 0600, ``CF_API_TOKEN``, ``CF_ACCOUNT_ID``, ``CF_ZONES`` = comma list or
``*``). The token is never returned, logged or passed on a command line.

Cloudflare specifics:
* proxied (orange) A/AAAA/CNAME records must use TTL 1 ("auto"); the panel sees
  them as TTL 300 and the helper restores 1 on write;
* a replaced rrset keeps the proxied state its existing records had; a new
  web record (apex, ``www``) defaults to proxied, everything else (mail host,
  MX/TXT/SRV/CAA) is always DNS-only;
* there is no zone serial: stale writes are detected by the rrset digest.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

CRED_DIR = Path(os.environ.get('CLOUDPANEL_CFDNS_DIR', '/etc/cloudpanel-control/cloudflare-dns'))
API = 'https://api.cloudflare.com/client/v4'
TIMEOUT = 20
OWNER_UID = 0  # credential files must be root-owned (tests patch this)
DEFAULT_TTL = 300
MIN_TTL = 60
MAX_TTL = 86400
MAX_CHANGES = 50
MAX_RECORDS_PER_RRSET = 50
TYPES = ('A', 'AAAA', 'CNAME', 'MX', 'TXT', 'SRV', 'CAA', 'NS')
PROXYABLE = ('A', 'AAAA', 'CNAME')
STALE_MESSAGE = 'The DNS zone changed while editing; reload the record list and retry'
NAME_RE = re.compile(r'^[a-z0-9][a-z0-9_-]{0,31}$')
ZONE_RE = re.compile(r'^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$')


class CfError(Exception):
    def __init__(self, code, message, status=None):
        super().__init__(message)
        self.code = code
        self.status = status


def _failed(code, message):
    return {'status': 'failed', 'code': code, 'message': str(message)[:300]}


# ------------------------------------------------------------ canonical content

def txt_canonical(text):
    """Same rendering as dns_api._txt: 255-char quoted chunks, escaped."""
    if not text:
        return '""'
    chunks = [text[index:index + 255] for index in range(0, len(text), 255)]
    return ' '.join('"%s"' % chunk.replace('\\', '\\\\').replace('"', '\\"')
                    for chunk in chunks)


def txt_plain(content):
    """Cloudflare returns TXT either raw or as quoted chunks; join to plain text."""
    text = str(content or '')
    if not text.startswith('"'):
        return text
    parts = re.findall(r'"((?:[^"\\]|\\.)*)"', text)
    return ''.join(re.sub(r'\\(.)', r'\1', part) for part in parts)


def to_pdns(record):
    """Cloudflare record -> PowerDNS canonical content, or None if unsupported."""
    rtype = str(record.get('type') or '').upper()
    content = str(record.get('content') or '')
    data = record.get('data') if isinstance(record.get('data'), dict) else {}
    if rtype in ('A', 'AAAA'):
        return content
    if rtype in ('CNAME', 'NS'):
        return content.lower().rstrip('.') + '.'
    if rtype == 'MX':
        target = content.lower().rstrip('.')
        return '%d %s' % (int(record.get('priority') or 0), (target + '.') if target else '.')
    if rtype == 'TXT':
        return txt_canonical(txt_plain(content))
    if rtype == 'SRV':
        target = str(data.get('target') or '').lower().rstrip('.')
        return '%d %d %d %s' % (int(data.get('priority') or 0), int(data.get('weight') or 0),
                                int(data.get('port') or 0), (target + '.') if target else '.')
    if rtype == 'CAA':
        return '%d %s "%s"' % (int(data.get('flags') or 0), str(data.get('tag') or ''),
                               str(data.get('value') or ''))
    return None


def to_cloudflare(name, rtype, content):
    """PowerDNS canonical content -> Cloudflare record body (without ttl/proxied)."""
    body = {'type': rtype, 'name': name}
    if rtype in ('A', 'AAAA'):
        body['content'] = content
    elif rtype in ('CNAME', 'NS'):
        body['content'] = content.rstrip('.')
    elif rtype == 'MX':
        priority, target = content.split(None, 1)
        body['priority'] = int(priority)
        body['content'] = target.rstrip('.') or '.'
    elif rtype == 'TXT':
        body['content'] = txt_plain(content)
    elif rtype == 'SRV':
        priority, weight, port, target = content.split()
        body['data'] = {'priority': int(priority), 'weight': int(weight),
                        'port': int(port), 'target': target.rstrip('.') or '.'}
    elif rtype == 'CAA':
        match = re.match(r'^(\d+)\s+(\S+)\s+"(.*)"$', content)
        if not match:
            raise CfError('invalid', 'Invalid CAA content')
        body['data'] = {'flags': int(match.group(1)), 'tag': match.group(2),
                        'value': match.group(3)}
    else:
        raise CfError('invalid', 'Unsupported record type')
    return body


def zone_from_records(zone, records):
    """PowerDNS-shaped zone + the proxied state per (name, type)."""
    rrsets, proxied = {}, {}
    for record in records:
        rtype = str(record.get('type') or '').upper()
        if rtype not in TYPES:
            continue
        content = to_pdns(record)
        if content is None:
            continue
        name = str(record.get('name') or '').lower().rstrip('.')
        try:
            ttl = int(record.get('ttl') or DEFAULT_TTL)
        except (TypeError, ValueError):
            ttl = DEFAULT_TTL
        if ttl == 1:
            ttl = DEFAULT_TTL  # Cloudflare "auto"
        item = rrsets.setdefault((name, rtype), {'ttl': ttl, 'records': []})
        item['records'].append({'content': content, 'disabled': False})
        if record.get('proxied'):
            proxied['%s|%s' % (name, rtype)] = True
    return {'name': zone + '.', 'kind': 'Cloudflare', 'serial': None,
            'rrsets': [{'name': name + '.', 'type': rtype, 'ttl': value['ttl'],
                        'records': value['records']}
                       for (name, rtype), value in sorted(rrsets.items())],
            'proxied': proxied}


def snapshot_digest(zone):
    """Bit-identical to dns_api.snapshot_digest(dns_api.parse_zone(zone))."""
    name = str(zone.get('name') or '').lower().rstrip('.')
    rrsets = []
    for item in zone.get('rrsets') or []:
        records = sorted(({'content': str(r.get('content') or ''),
                           'disabled': bool(r.get('disabled'))}
                          for r in item.get('records') or [] if r.get('content') is not None),
                         key=lambda r: (r['disabled'], r['content']))
        owner = str(item.get('name') or '').lower().rstrip('.')
        rtype = str(item.get('type') or '').upper()
        if owner and rtype and records:
            rrsets.append({'name': owner, 'type': rtype, 'ttl': int(item.get('ttl') or DEFAULT_TTL),
                           'records': records})
    rrsets.sort(key=lambda r: (r['name'], r['type']))
    payload = {'name': name, 'rrsets': rrsets}
    return hashlib.sha256(json.dumps(payload, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def default_proxied(zone, name, rtype):
    return rtype in PROXYABLE and name in (zone, 'www.' + zone)


# ------------------------------------------------------------------ credentials

def load_credential(name):
    if not NAME_RE.match(name or ''):
        raise CfError('invalid', 'Invalid credential name')
    path = CRED_DIR / (name + '.env')
    try:
        info = path.lstat()
    except FileNotFoundError:
        raise CfError('cf_config', 'Cloudflare credential %s is not configured' % name) from None
    if not stat.S_ISREG(info.st_mode) or info.st_uid != OWNER_UID or info.st_mode & 0o077:
        raise CfError('cf_config', 'Cloudflare credential file must be root-owned 0600')
    values = {}
    for line in path.read_text().splitlines():
        if '=' in line and not line.lstrip().startswith('#'):
            key, _, value = line.partition('=')
            values[key.strip()] = value.strip().strip('"').strip("'")
    token = values.get('CF_API_TOKEN', '')
    if not token or any(ch.isspace() for ch in token):
        raise CfError('cf_config', 'CF_API_TOKEN missing')
    zones = [z.strip().lower() for z in values.get('CF_ZONES', '').split(',') if z.strip()]
    return {'token': token, 'account': values.get('CF_ACCOUNT_ID', ''), 'zones': zones}


def allowed(credential, zone):
    return '*' in credential['zones'] or zone in credential['zones']


# ------------------------------------------------------------------- HTTP client

class Client:
    def __init__(self, credential, opener=None):
        self.credential = credential
        self.opener = opener or urllib.request.build_opener()

    def call(self, method, path, body=None, query=None):
        url = API + path + (('?' + urllib.parse.urlencode(query)) if query else '')
        data = None if body is None else json.dumps(body).encode()
        request = urllib.request.Request(url, data=data, method=method, headers={
            'Authorization': 'Bearer ' + self.credential['token'],
            'Content-Type': 'application/json'})
        try:
            with self.opener.open(request, timeout=TIMEOUT) as response:
                payload = json.loads(response.read(4 * 1024 * 1024) or b'{}')
                status = response.status
        except urllib.error.HTTPError as error:
            status = error.code
            try:
                payload = json.loads(error.read(65536) or b'{}')
            except ValueError:
                payload = {}
        except (OSError, ValueError):
            raise CfError('cf_unreachable', 'Cloudflare API is unreachable') from None
        if status in (401, 403):
            raise CfError('cf_auth', 'Cloudflare rejected the token for this operation', status)
        if not payload.get('success', False):
            messages = '; '.join(str(e.get('message', ''))[:120] for e in payload.get('errors') or [])
            raise CfError('invalid' if status == 400 else 'cf_error',
                          messages or 'Cloudflare API error (HTTP %s)' % status, status)
        return payload

    def zone_id(self, zone):
        query = {'name': zone}
        if self.credential['account']:
            query['account.id'] = self.credential['account']
        result = self.call('GET', '/zones', query=query).get('result') or []
        if not result:
            raise CfError('zone_not_found', 'Zone does not exist in this Cloudflare account')
        return result[0]['id']

    def records(self, zone_id):
        out, page = [], 1
        while True:
            payload = self.call('GET', '/zones/%s/dns_records' % zone_id,
                                query={'per_page': 500, 'page': page})
            out.extend(payload.get('result') or [])
            info = payload.get('result_info') or {}
            if page >= int(info.get('total_pages') or 1):
                return out
            page += 1


# ------------------------------------------------------------------------- verbs

def _credential_for(payload, zone=None):
    name = str(payload.get('credential') or 'default')
    credential = load_credential(name)
    if zone and not allowed(credential, zone):
        raise CfError('zone_not_found', 'Zone is not enabled for this Cloudflare credential')
    return credential


def _zone(payload):
    zone = str(payload.get('zone') or '').lower().rstrip('.')
    if not ZONE_RE.match(zone):
        raise CfError('invalid', 'Invalid zone name')
    return zone


def verb_list(payload, client_factory=Client):
    credential = _credential_for(payload)
    client = client_factory(credential)
    zones = []
    for name in credential['zones']:
        if name == '*':
            continue
        try:
            client.zone_id(name)
        except CfError as error:
            if error.code == 'zone_not_found':
                continue
            raise
        zones.append({'name': name, 'kind': 'Cloudflare', 'serial': None, 'dnssec': False})
    return {'status': 'ok', 'zones': zones}


def verb_read(payload, client_factory=Client):
    zone = _zone(payload)
    client = client_factory(_credential_for(payload, zone))
    zone_id = client.zone_id(zone)
    return {'status': 'ok', 'zone': zone_from_records(zone, client.records(zone_id))}


def verb_apply(payload, client_factory=Client):
    zone = _zone(payload)
    changes = payload.get('changes')
    if not isinstance(changes, list) or not changes or len(changes) > MAX_CHANGES:
        raise CfError('invalid', 'Invalid change list')
    client = client_factory(_credential_for(payload, zone))
    zone_id = client.zone_id(zone)
    current = client.records(zone_id)
    if payload.get('digest') and snapshot_digest(zone_from_records(zone, current)) != payload['digest']:
        raise CfError('stale', STALE_MESSAGE)
    by_key = {}
    for record in current:
        rtype = str(record.get('type') or '').upper()
        name = str(record.get('name') or '').lower().rstrip('.')
        by_key.setdefault((name, rtype), []).append(record)
    operations = []
    for change in changes:
        if not isinstance(change, dict):
            raise CfError('invalid', 'Invalid change entry')
        name = str(change.get('name') or '').lower().rstrip('.')
        rtype = str(change.get('type') or '').upper()
        if not name or (name != zone and not name.endswith('.' + zone)):
            raise CfError('invalid', 'Record is outside the zone')
        if rtype not in TYPES or rtype == 'SOA':
            raise CfError('invalid', 'Unsupported record type')
        existing = by_key.get((name, rtype), [])
        if change.get('op') == 'delete':
            operations += [('DELETE', record['id'], None) for record in existing]
            continue
        try:
            ttl = int(change.get('ttl'))
        except (TypeError, ValueError):
            raise CfError('invalid', 'Invalid TTL') from None
        if not MIN_TTL <= ttl <= MAX_TTL:
            raise CfError('invalid', 'TTL out of range')
        records = change.get('records')
        if not isinstance(records, list) or not records or len(records) > MAX_RECORDS_PER_RRSET:
            raise CfError('invalid', 'Invalid record list')
        wanted = []
        for record in records:
            text = str((record or {}).get('content') or '')
            if not text or len(text) > 4096 or any(ord(ch) < 32 for ch in text):
                raise CfError('invalid', 'Invalid record content')
            wanted.append(text)
        if existing:
            proxied = bool(existing[0].get('proxied')) and rtype in PROXYABLE
        elif isinstance(change.get('proxied'), bool):
            proxied = change['proxied'] and rtype in PROXYABLE
        else:
            proxied = default_proxied(zone, name, rtype)
        keep = {}
        for record in existing:
            content = to_pdns(record)
            if content in wanted and content not in keep:
                keep[content] = record
            else:
                operations.append(('DELETE', record['id'], None))
        for content in wanted:
            body = dict(to_cloudflare(name, rtype, content),
                        ttl=1 if proxied else ttl, proxied=proxied)
            if rtype not in PROXYABLE:
                body.pop('proxied')
            if content in keep:
                record = keep[content]
                if int(record.get('ttl') or 0) != body['ttl']:
                    operations.append(('PATCH', record['id'], {'ttl': body['ttl']}))
            else:
                operations.append(('POST', None, body))
    # deletes first: a CNAME -> A change at one owner must free the name
    operations.sort(key=lambda op: {'DELETE': 0, 'PATCH': 1, 'POST': 2}[op[0]])
    for method, record_id, body in operations:
        path = '/zones/%s/dns_records' % zone_id + ('/' + record_id if record_id else '')
        client.call(method, path, body)
    return {'status': 'ok', 'applied': len(changes), 'operations': len(operations)}


ACTIONS = {'list': verb_list, 'read': verb_read, 'apply': verb_apply}


def main(argv=None):
    arguments = list(sys.argv[1:] if argv is None else argv)
    if len(arguments) != 1 or arguments[0] not in ACTIONS:
        sys.stdout.write(json.dumps(_failed('invalid', 'Unsupported action')))
        return 2
    try:
        raw = sys.stdin.buffer.read(1024 * 1024 + 1)
        if len(raw) > 1024 * 1024:
            raise ValueError('payload too large')
        payload = json.loads(raw or b'{}')
        if not isinstance(payload, dict):
            raise ValueError('payload must be an object')
    except (OSError, ValueError):
        sys.stdout.write(json.dumps(_failed('invalid', 'Invalid payload')))
        return 2
    try:
        result = ACTIONS[arguments[0]](payload)
    except CfError as error:
        result = _failed(error.code, str(error))
    except Exception:  # noqa: BLE001 - never leak a traceback (or a token)
        result = _failed('cf_error', 'Cloudflare helper failed')
    sys.stdout.write(json.dumps(result))
    return 0 if result.get('status') == 'ok' else 1


if __name__ == '__main__':
    raise SystemExit(main())
