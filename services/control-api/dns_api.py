#!/usr/bin/python3 -I
"""Per-domain DNS management on the local PowerDNS authoritative server.

PowerDNS (SQLite backend, REST API on ``127.0.0.1:8081``) is the source of
truth. The control API runs as an unprivileged user and never reads the
PowerDNS API key, so every operation goes through the root-owned
``cloudpanel-dns`` helper (JSON on stdin, JSON on stdout). The same file is the
helper: installed once as ``/usr/local/sbin/cloudpanel-dns``, its ``main`` entry
point is inert when the module is imported as a router.

Guarantees:

* a record can only be written inside the *enclosing* PowerDNS zone and inside
  the domain subtree it belongs to; both checks run in the API and again in the
  root helper,
* NS/SOA are panel-managed; only a superadmin with ``force`` may touch NS and
  SOA is never editable,
* every content string is validated per record type before it reaches
  PowerDNS, and a stale snapshot fails with 409 instead of overwriting a
  concurrent change,
* ``subscription_events`` records every mutation. No API key, helper stderr or
  PowerDNS response body is ever returned to a browser.

Deployment (integration agent): ``install_dns(app, connect, authenticate)`` and
install a root-owned copy of this file plus the two sudoers verbs ``read``,
``list`` and ``apply`` (see docs/dns.md).
"""
from __future__ import annotations

import hashlib
import http.client
import ipaddress
import json
import os
import re
import socket
import subprocess
from contextvars import ContextVar
from typing import Literal

try:  # the root helper copy runs on a bare system interpreter
    from fastapi import Depends, HTTPException, Query
except ImportError:  # pragma: no cover - only the helper path on a bare python
    Depends = Query = None

    class HTTPException(Exception):  # type: ignore[no-redef]
        def __init__(self, status_code, detail):
            super().__init__(detail)
            self.status_code = status_code
            self.detail = detail

try:  # pydantic is absent on the bare interpreter used by the root helper
    from pydantic import BaseModel, ConfigDict, Field
except ImportError:  # pragma: no cover - helper path only
    BaseModel = ConfigDict = Field = None

if BaseModel is None:  # pragma: no cover - helper path only
    StrictModel = RecordIn = RecordPatch = TemplateIn = ModeIn = None
    TemplateRowIn = TemplatePutIn = TemplateAllIn = None
else:
    class StrictModel(BaseModel):
        model_config = ConfigDict(extra='forbid')

    class RecordIn(StrictModel):
        name: str = Field(min_length=1, max_length=253)
        type: Literal['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'SRV', 'CAA']
        ttl: int | None = None
        content: str = Field(max_length=4096)
        priority: int | None = None

    class RecordPatch(StrictModel):
        name: str | None = Field(default=None, max_length=253)
        type: Literal['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'SRV', 'CAA'] | None = None
        ttl: int | None = None
        content: str | None = Field(default=None, max_length=4096)
        priority: int | None = None
        force: bool = False

    class TemplateIn(StrictModel):
        """Apply the stored server template to one domain's zone."""
        dry_run: bool = True
        site_ip: str | None = Field(default=None, max_length=64)
        mail: bool | None = None        # default: the domain's mail flag
        overwrite: bool = False
        confirm: str | None = Field(default=None, max_length=253)

    class TemplateRowIn(StrictModel):
        label: str = Field(min_length=1, max_length=200)
        type: str = Field(min_length=1, max_length=8)
        content: str = Field(min_length=1, max_length=2048)
        priority: int | None = None
        ttl: int = 3600
        service: Literal['web', 'mail'] = 'web'
        enabled: bool = True

    class TemplatePutIn(StrictModel):
        rows: list[TemplateRowIn] = Field(max_length=100)

    class TemplateAllIn(StrictModel):
        dry_run: bool = True
        overwrite: bool = False
        confirm: str | None = Field(default=None, max_length=32)

    class ModeIn(StrictModel):
        mode: Literal['builtin', 'cloudflare', 'external']
        credential: str | None = Field(default=None, max_length=32)
        confirm: str | None = Field(default=None, max_length=253)

HELPER = os.environ.get('CLOUDPANEL_DNS_HELPER', '/usr/local/sbin/cloudpanel-dns')
# Cloudflare backend (services/control-api/cloudflare_dns.py): same verbs and
# zone shape as the PowerDNS helper; it alone reads the API token.
CF_HELPER = os.environ.get('CLOUDPANEL_CFDNS_HELPER', '/usr/local/sbin/cloudpanel-cfdns')
# Public, non-secret DNS settings written by bootstrap-server.sh `dns` phase.
DNS_CONFIG = os.environ.get('CLOUDPANEL_DNS_CONFIG', '/etc/cloudpanel-control/dns.json')
CREDENTIAL_RE = re.compile(r'^[a-z0-9][a-z0-9_-]{0,31}$')
DNS_MODES = ('builtin', 'cloudflare', 'external')
# (mode, credential) of the domain the current request loaded.
BACKEND = ContextVar('cloudpanel_dns_backend', default=('builtin', None))
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'}
# Root-owned secret written by ops/setup-local-network.sh; only the helper may
# read it. A readable key enables the in-process fallback for lab installs.
KEY_PATH = '/etc/cloudpanel-local-network/api.key'
PDNS = ('127.0.0.1', 8081)

UUID_RE = re.compile(r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')
RECORD_ID_RE = re.compile(r'^r[0-9a-f]{24}$')
ZONE_RE = re.compile(r'^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$')
LABEL_RE = re.compile(r'^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$')
SRV_LABEL_RE = re.compile(r'^_[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$')
HOST_RE = re.compile(
    r'^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$')

MIN_TTL = 60
MAX_TTL = 86400
DEFAULT_TTL = 300
MAX_RECORDS_PER_RRSET = 50
MAX_CHANGES = 50

EDITABLE_TYPES = ('A', 'AAAA', 'CNAME', 'MX', 'TXT', 'SRV', 'CAA')
MANAGED_TYPES = ('NS', 'SOA')
TYPE_ORDER = {name: index for index, name in enumerate(
    ('A', 'AAAA', 'CNAME', 'MX', 'TXT', 'SRV', 'CAA', 'NS', 'SOA'))}
IDENTITY_TYPES = ('CNAME', 'MX', 'NS', 'SRV')

STALE_MESSAGE = 'The DNS zone changed while editing; reload the record list and retry'


# ---------------------------------------------------------------- pure helpers

def normalize_zone(value):
    name = str(value or '').strip().lower().rstrip('.')
    if not ZONE_RE.match(name):
        raise ValueError('invalid zone name')
    return name


def is_superadmin(user):
    return bool(user) and (user.get('role') == 'superadmin' or user.get('legacy'))


def can_write(user, row):
    """superadmin and the owning reseller may write; customers are read-only M1."""
    if is_superadmin(user):
        return True
    if not user:
        return False
    if user.get('role') == 'reseller':
        return str(row.get('reseller_id') or '') == str(user.get('id'))
    return False


def visible_domain(user, row):
    """Existence is never revealed to an unrelated caller (404, not 403)."""
    if is_superadmin(user):
        return True
    if not user:
        return False
    if user.get('role') == 'reseller':
        return str(row.get('reseller_id') or '') == str(user.get('id'))
    return str(row.get('owner_user_id') or '') == str(user.get('id'))


def validate_ttl(value):
    if value is None:
        return DEFAULT_TTL
    if isinstance(value, bool) or not isinstance(value, int):
        raise HTTPException(422, 'TTL must be an integer')
    if not MIN_TTL <= value <= MAX_TTL:
        raise HTTPException(422, 'TTL must be between %d and %d' % (MIN_TTL, MAX_TTL))
    return value


def validate_name(value, domain, zone, rtype):
    """Return the absolute, lower-case owner name inside domain *and* zone.

    Accepts ``@``/empty (domain apex), a relative label (``www``), a relative
    SRV service name (``_sip._tcp``) and an absolute in-domain FQDN. Anything
    that would land outside the domain subtree is rejected, never rewritten.
    """
    domain = normalize_zone(domain)
    zone = normalize_zone(zone)
    raw = str(value or '').strip().lower().rstrip('.')
    if raw in ('', '@'):
        name = domain
    elif raw == domain or raw.endswith('.' + domain):
        name = raw
    elif '.' not in raw \
            or (rtype == 'SRV' and raw.startswith('_')) \
            or (rtype == 'TXT'
                and any(label.startswith('_') for label in raw.split('.'))):
        name = raw + '.' + domain
    else:
        raise HTTPException(422, 'Record name is outside the domain')
    if len(name) > 253:
        raise HTTPException(422, 'Record name is too long')
    if name != domain and not name.endswith('.' + domain):
        raise HTTPException(422, 'Record name is outside the domain')
    if name != zone and not name.endswith('.' + zone):
        raise HTTPException(422, 'Record name is outside the DNS zone')
    for label in name.split('.'):
        if rtype in ('SRV', 'TXT') and label.startswith('_'):
            if not SRV_LABEL_RE.match(label):
                raise HTTPException(422, 'Invalid service label')
            continue
        if not LABEL_RE.match(label):
            raise HTTPException(422, 'Invalid DNS label')
    return name


def _hostname(value, label='Target'):
    text = str(value or '').strip().lower().rstrip('.')
    if not text or '*' in text or len(text) > 253 or not HOST_RE.match(text):
        raise HTTPException(422, '%s must be a valid hostname' % label)
    return text


def _ipv4(value):
    try:
        return str(ipaddress.IPv4Address(str(value or '').strip()))
    except ValueError:
        raise HTTPException(422, 'Content must be a valid IPv4 address') from None


def _ipv6(value):
    try:
        return str(ipaddress.IPv6Address(str(value or '').strip()))
    except ValueError:
        raise HTTPException(422, 'Content must be a valid IPv6 address') from None


def _int_token(value, label, low, high):
    if isinstance(value, bool):
        raise HTTPException(422, '%s must be an integer' % label)
    try:
        number = int(str(value).strip())
    except (TypeError, ValueError):
        raise HTTPException(422, '%s must be an integer' % label) from None
    if not low <= number <= high:
        raise HTTPException(422, '%s must be between %d and %d' % (label, low, high))
    return number


def _txt(value):
    text = str(value if value is not None else '')
    if len(text) >= 2 and text.startswith('"') and text.endswith('"'):
        text = text[1:-1]
    if len(text) > 4000:
        raise HTTPException(422, 'TXT content is too long')
    if any(ord(char) < 32 or ord(char) > 126 for char in text):
        raise HTTPException(422, 'TXT content must be printable ASCII')
    if not text:
        return '""'
    chunks = [text[index:index + 255] for index in range(0, len(text), 255)]
    return ' '.join('"%s"' % chunk.replace('\\', '\\\\').replace('"', '\\"')
                    for chunk in chunks)


def content_raw(rtype, content, priority, owner=None):
    """Validate ``content`` and return PowerDNS' canonical content string.

    ``priority`` is carried separately in the API for MX and SRV; the returned
    string always contains it in the on-wire position.
    """
    kind = str(rtype or '').upper()
    if kind == 'A':
        return _ipv4(content)
    if kind == 'AAAA':
        return _ipv6(content)
    if kind == 'CNAME':
        target = _hostname(content, 'CNAME target')
        if owner and target == str(owner).lower().rstrip('.'):
            raise HTTPException(422, 'A CNAME cannot point to itself')
        return target + '.'
    if kind == 'MX':
        if priority is None:
            raise HTTPException(422, 'MX requires a priority')
        prio = _int_token(priority, 'MX priority', 0, 65535)
        text = str(content or '').strip()
        if text == '.':
            return '%d .' % prio
        return '%d %s.' % (prio, _hostname(text, 'MX target'))
    if kind == 'TXT':
        return _txt(content)
    if kind == 'SRV':
        parts = str(content or '').split()
        if priority is not None:
            prio = _int_token(priority, 'SRV priority', 0, 65535)
            if len(parts) != 3:
                raise HTTPException(422, 'SRV content must be "weight port target"')
            weight, port, target = parts
        else:
            if len(parts) != 4:
                raise HTTPException(
                    422, 'SRV content must be "priority weight port target"')
            prio = _int_token(parts[0], 'SRV priority', 0, 65535)
            weight, port, target = parts[1:]
        weight_n = _int_token(weight, 'SRV weight', 0, 65535)
        port_n = _int_token(port, 'SRV port', 1, 65535)
        target_text = '.' if target == '.' else _hostname(target, 'SRV target') + '.'
        if not str(owner or '').split('.')[0].startswith('_'):
            raise HTTPException(422, 'SRV records require an _service label')
        return '%d %d %d %s' % (prio, weight_n, port_n, target_text)
    if kind == 'NS':
        return _hostname(content, 'NS target') + '.'
    if kind == 'CAA':
        match = re.match(r'^(\d{1,3})\s+([a-z][a-z0-9]{0,14})\s+(.+)$',
                         str(content or '').strip())
        if not match:
            raise HTTPException(422, 'CAA content must be "flags tag value"')
        flags = _int_token(match.group(1), 'CAA flags', 0, 255)
        tag = match.group(2)
        value = match.group(3).strip()
        if len(value) >= 2 and value.startswith('"') and value.endswith('"'):
            value = value[1:-1]
        if not value or len(value) > 255 or '"' in value \
                or any(ord(char) < 32 for char in value):
            raise HTTPException(422, 'CAA value must be a quoted printable string')
        return '%d %s "%s"' % (flags, tag, value)
    raise HTTPException(422, 'Unsupported record type')


def display_content(rtype, raw):
    """Split PowerDNS canonical content into (display content, priority)."""
    kind = str(rtype or '').upper()
    text = str(raw or '').strip()
    if kind == 'MX':
        parts = text.split()
        if len(parts) == 2 and parts[0].isdigit():
            return parts[1].rstrip('.'), int(parts[0])
        return text, None
    if kind == 'SRV':
        parts = text.split()
        if len(parts) == 4 and parts[0].isdigit():
            target = parts[3].rstrip('.') or '.'
            return '%s %s %s' % (parts[1], parts[2], target), int(parts[0])
        return text, None
    if kind in IDENTITY_TYPES:
        return text.rstrip('.'), None
    return text, None


def record_id(name, rtype, raw):
    digest = hashlib.sha256(
        ('%s\0%s\0%s' % (name, rtype, raw)).encode()).hexdigest()
    return 'r' + digest[:24]


_new_record_id = record_id


def parse_zone(data):
    """Normalize a PowerDNS zone object into ``{name,kind,serial,rrsets}``."""
    zone = normalize_zone(data.get('name') or data.get('id'))
    rrsets = {}
    for item in data.get('rrsets') or []:
        name = str(item.get('name') or '').lower().rstrip('.')
        rtype = str(item.get('type') or '').upper()
        try:
            ttl = int(item.get('ttl'))
        except (TypeError, ValueError):
            ttl = DEFAULT_TTL
        records = [{'content': str(record.get('content') or ''),
                    'disabled': bool(record.get('disabled'))}
                   for record in item.get('records') or []
                   if record.get('content') is not None]
        if name and rtype and records:
            rrsets[(name, rtype)] = {'ttl': ttl, 'records': records}
    return {'name': zone, 'kind': str(data.get('kind') or 'Native'),
            'account': data.get('account'),
            'serial': data.get('serial'), 'rrsets': rrsets}


def _canonical_records(records):
    return sorted(({'content': record['content'],
                    'disabled': bool(record.get('disabled'))} for record in records),
                  key=lambda record: (record['disabled'], record['content']))


def snapshot_digest(snapshot):
    payload = {'name': snapshot['name'], 'rrsets': [
        {'name': name, 'type': rtype, 'ttl': value['ttl'],
         'records': _canonical_records(value['records'])}
        for (name, rtype), value in sorted(snapshot['rrsets'].items())]}
    return hashlib.sha256(
        json.dumps(payload, sort_keys=True, separators=(',', ':')).encode()).hexdigest()


def clone_rrsets(snapshot):
    return {key: {'ttl': value['ttl'],
                  'records': [dict(record) for record in value['records']]}
            for key, value in snapshot['rrsets'].items()}


def set_contents(work, name, rtype, ttl, records):
    if records:
        work[(name, rtype)] = {'ttl': ttl,
                               'records': [dict(record) for record in records]}
    else:
        work.pop((name, rtype), None)


def diff_rrsets(before, after):
    # PowerDNS applies rrsets in payload order. A type change at one owner
    # (CNAME -> A) needs the delete first, otherwise the new record is rejected
    # because the CNAME still exists at that point. Deletes go first, then
    # deterministic replaces.
    deletes, updates = [], []
    for key in sorted(set(before) | set(after)):
        old, new = before.get(key), after.get(key)
        if old == new:
            continue
        if new is None:
            deletes.append({'name': key[0], 'type': key[1], 'op': 'delete'})
        else:
            updates.append({
                'name': key[0], 'type': key[1], 'op': 'replace', 'ttl': new['ttl'],
                'records': [{'content': record['content'],
                             'disabled': bool(record.get('disabled'))}
                            for record in new['records']]})
    return deletes + updates


def resolve_zone(hostname, zones):
    """Longest zone that is the hostname itself or one of its ancestors."""
    name = str(hostname or '').strip().lower().rstrip('.')
    matches = [str(zone).strip().lower().rstrip('.') for zone in zones
               if name == str(zone).strip().lower().rstrip('.')
               or name.endswith('.' + str(zone).strip().lower().rstrip('.'))]
    if not matches:
        return None
    return max(matches, key=len)


def resolve_owned_zone(hostname, zones, owned):
    """Like ``resolve_zone`` but only among zones whose apex is the hostname
    itself or another live domain of the same subscription. A zone that
    belongs to a different tenant (e.g. ``victim.test`` for a foreign
    ``shop.victim.test``) is never chosen, so it is never read or written."""
    allowed = {str(name or '').strip().lower().rstrip('.') for name in owned}
    allowed.add(str(hostname or '').strip().lower().rstrip('.'))
    return resolve_zone(hostname, [zone for zone in zones
                                   if str(zone).strip().lower().rstrip('.') in allowed])


def list_records(snapshot, user):
    records = []
    superadmin = is_superadmin(user)
    for (name, rtype), value in snapshot['rrsets'].items():
        for item in value['records']:
            content, priority = display_content(rtype, item['content'])
            managed = rtype in MANAGED_TYPES
            records.append({
                'id': record_id(name, rtype, item['content']),
                'name': name,
                'type': rtype,
                'ttl': value['ttl'],
                'content': content,
                'priority': priority,
                'disabled': bool(item.get('disabled')),
                'managed': managed,
                'editable': not managed or (superadmin and rtype == 'NS'),
            })
    records.sort(key=lambda item: (
        0 if item['name'] == snapshot['name'] else 1, item['name'],
        TYPE_ORDER.get(item['type'], 99), item['content']))
    return records


def zone_warnings(snapshot, zone_missing=False):
    warnings = []
    if zone_missing:
        warnings.append({'code': 'zone_missing',
                         'message': 'No PowerDNS zone contains this domain'})
        return warnings
    if (snapshot['name'], 'CNAME') in snapshot['rrsets']:
        warnings.append({'code': 'apex_cname',
                         'message': 'A CNAME at the zone apex is invalid and is ignored by resolvers'})
    seen_conflict = set()
    for (name, rtype) in snapshot['rrsets']:
        if rtype != 'CNAME' or name in seen_conflict:
            continue
        others = [key for key in snapshot['rrsets']
                  if key[0] == name and key != (name, 'CNAME')]
        if others:
            seen_conflict.add(name)
            warnings.append({'code': 'cname_conflict',
                             'message': 'CNAME and other records share %s' % name})
    for (name, rtype), value in sorted(snapshot['rrsets'].items()):
        contents = [record['content'] for record in value['records']]
        if len(contents) != len(set(contents)):
            warnings.append({'code': 'duplicate_record',
                             'message': 'Duplicate %s record at %s' % (rtype, name)})
    if (snapshot['name'], 'NS') in snapshot['rrsets']:
        warnings.append({'code': 'managed_ns',
                         'message': 'NS and SOA are managed by the panel'})
    return warnings


# ------------------------------------------------------------- helper transport

def _failed(code, message):
    return {'status': 'failed', 'code': code, 'message': message}


def invoke_helper(action, payload, timeout=20, helper_path=None):
    """Run the root-owned helper; JSON in, JSON out, no shell involved."""
    try:
        result = subprocess.run(
            ['/usr/bin/sudo', '-n', helper_path or HELPER, action],
            input=json.dumps(payload).encode(), capture_output=True,
            timeout=timeout, check=False, env=ENV)
    except (OSError, subprocess.SubprocessError):
        raise RuntimeError('DNS helper unavailable') from None
    try:
        data = json.loads(result.stdout or b'{}')
    except (ValueError, TypeError):
        raise RuntimeError('DNS helper returned an invalid payload') from None
    if not isinstance(data, dict):
        raise RuntimeError('DNS helper returned an invalid payload')
    return data


def _direct_available():
    try:
        return os.access(KEY_PATH, os.R_OK)
    except OSError:
        return False


# ------------------------------------------------------- root helper (pdns API)

def _pdns_request(method, suffix, body=None, timeout=10):
    """PowerDNS HTTP API call; returns (status, parsed json or None)."""
    try:
        with open(KEY_PATH, 'rb') as handle:
            key = handle.read(512).decode('ascii', 'replace').strip()
    except OSError:
        raise RuntimeError('PowerDNS API key is not readable') from None
    if not re.fullmatch(r'[0-9a-fA-F]{64}', key):
        raise RuntimeError('PowerDNS API key is invalid')
    payload = None if body is None else json.dumps(body).encode()
    try:
        connection = http.client.HTTPConnection(PDNS[0], PDNS[1], timeout=timeout)
        connection.request(method, '/api/v1/servers/localhost/zones' + suffix,
                           payload, {'X-API-Key': key,
                                     'Content-Type': 'application/json'})
        response = connection.getresponse()
        raw = response.read(1024 * 1024 + 1)
        status = response.status
        connection.close()
    except (OSError, http.client.HTTPException):
        raise RuntimeError('PowerDNS is unreachable') from None
    if len(raw) > 1024 * 1024:
        raise RuntimeError('PowerDNS response is too large')
    data = None
    if raw:
        try:
            data = json.loads(raw)
        except ValueError:
            data = None
    return status, data


def _helper_list(_payload):
    status, data = _pdns_request('GET', '')
    if status in (401, 403):
        return _failed('pdns_auth', 'PowerDNS rejected the API key')
    if status != 200 or not isinstance(data, list):
        return _failed('pdns_error', 'PowerDNS zone list failed')
    zones = []
    for zone in data:
        try:
            name = normalize_zone(zone.get('name'))
        except ValueError:
            continue
        zones.append({'name': name, 'kind': str(zone.get('kind') or 'Native'),
                      'serial': zone.get('serial'),
                      'dnssec': bool(zone.get('dnssec'))})
    return {'status': 'ok', 'zones': zones}


def _helper_read(payload):
    try:
        zone = normalize_zone(payload.get('zone'))
    except ValueError:
        return _failed('invalid', 'Invalid zone name')
    status, data = _pdns_request('GET', '/' + zone + '.')
    if status == 404:
        return _failed('zone_not_found', 'Zone does not exist')
    if status in (401, 403):
        return _failed('pdns_auth', 'PowerDNS rejected the API key')
    if status != 200 or not isinstance(data, dict):
        return _failed('pdns_error', 'PowerDNS zone read failed')
    return {'status': 'ok', 'zone': data}


def _helper_apply(payload):
    try:
        zone = normalize_zone(payload.get('zone'))
    except ValueError:
        return _failed('invalid', 'Invalid zone name')
    changes = payload.get('changes')
    expected = payload.get('digest')
    if not isinstance(changes, list) or not changes or len(changes) > MAX_CHANGES:
        return _failed('invalid', 'Invalid change list')
    rrsets = []
    for change in changes:
        if not isinstance(change, dict):
            return _failed('invalid', 'Invalid change entry')
        name = str(change.get('name') or '').lower().rstrip('.')
        rtype = str(change.get('type') or '').upper()
        if not name or len(name) > 253 \
                or (name != zone and not name.endswith('.' + zone)):
            return _failed('invalid', 'Record is outside the zone')
        if any(ord(char) < 32 or ord(char) > 126 for char in name):
            return _failed('invalid', 'Invalid record name')
        if rtype == 'SOA':
            return _failed('invalid', 'SOA is managed by PowerDNS')
        if rtype not in set(EDITABLE_TYPES) | {'NS'}:
            return _failed('invalid', 'Unsupported record type')
        if change.get('op') == 'delete':
            rrsets.append({'name': name + '.', 'type': rtype, 'changetype': 'DELETE'})
            continue
        try:
            ttl = int(change.get('ttl'))
        except (TypeError, ValueError):
            return _failed('invalid', 'Invalid TTL')
        if not MIN_TTL <= ttl <= MAX_TTL:
            return _failed('invalid', 'TTL out of range')
        records = change.get('records')
        if not isinstance(records, list) or not records \
                or len(records) > MAX_RECORDS_PER_RRSET:
            return _failed('invalid', 'Invalid record list')
        contents = []
        for record in records:
            if not isinstance(record, dict):
                return _failed('invalid', 'Invalid record entry')
            text = str(record.get('content') if record.get('content') is not None else '')
            if not text or len(text) > 4096 \
                    or any(ord(char) < 32 for char in text):
                return _failed('invalid', 'Invalid record content')
            contents.append({'content': text,
                             'disabled': bool(record.get('disabled'))})
        rrsets.append({'name': name + '.', 'type': rtype,
                       'changetype': 'REPLACE', 'ttl': ttl, 'records': contents})
    status, data = _pdns_request('GET', '/' + zone + '.')
    if status == 404:
        return _failed('zone_not_found', 'Zone does not exist')
    if status in (401, 403):
        return _failed('pdns_auth', 'PowerDNS rejected the API key')
    if status != 200 or not isinstance(data, dict):
        return _failed('pdns_error', 'PowerDNS zone read failed')
    try:
        current = snapshot_digest(parse_zone(data))
    except (ValueError, KeyError):
        return _failed('pdns_error', 'PowerDNS zone read failed')
    if expected and current != expected:
        return _failed('stale', STALE_MESSAGE)
    status, _data = _pdns_request('PATCH', '/' + zone + '.', {'rrsets': rrsets})
    if status in (200, 204):
        return {'status': 'ok', 'applied': len(rrsets)}
    if status == 404:
        return _failed('zone_not_found', 'Zone does not exist')
    if status == 422:
        return _failed('invalid', 'PowerDNS rejected the record content')
    if status in (401, 403):
        return _failed('pdns_auth', 'PowerDNS rejected the API key')
    return _failed('pdns_error', 'PowerDNS zone update failed')


def load_dns_config(path=None):
    """Nameservers and public IP of this host (non-secret, may be absent)."""
    try:
        with open(path or DNS_CONFIG, encoding='utf-8') as handle:
            data = json.load(handle)
    except (OSError, ValueError):
        return {'nameservers': [], 'public_ip': None}
    servers = [str(item).lower().rstrip('.') for item in data.get('nameservers') or []
               if isinstance(item, str) and HOST_RE.match(str(item).lower().rstrip('.'))]
    ip = data.get('public_ip')
    try:
        ip = str(ipaddress.IPv4Address(str(ip))) if ip else None
    except ValueError:
        ip = None
    return {'nameservers': servers[:4], 'public_ip': ip}


def _helper_create(payload):
    """Create a Native zone served by this host's nameservers (idempotent)."""
    try:
        zone = normalize_zone(payload.get('zone'))
    except ValueError:
        return _failed('invalid', 'Invalid zone name')
    servers = load_dns_config()['nameservers']
    if len(servers) < 1:
        return _failed('invalid', 'No nameservers configured in ' + DNS_CONFIG)
    status, _data = _pdns_request('GET', '/' + zone + '.')
    if status == 200:
        return {'status': 'ok', 'created': False}
    body = {'name': zone + '.', 'kind': 'Native', 'soa_edit_api': 'DEFAULT',
            'nameservers': [server + '.' for server in servers]}
    status, _data = _pdns_request('POST', '', body)
    if status in (200, 201):
        return {'status': 'ok', 'created': True}
    if status == 409:
        return {'status': 'ok', 'created': False}
    if status in (401, 403):
        return _failed('pdns_auth', 'PowerDNS rejected the API key')
    return _failed('pdns_error', 'PowerDNS zone create failed')


def _helper_delete(payload):
    """Delete a whole zone (domain removed from the panel). Idempotent."""
    try:
        zone = normalize_zone(payload.get('zone'))
    except ValueError:
        return _failed('invalid', 'Invalid zone name')
    servers = load_dns_config()['nameservers']
    if any(server == zone or server.endswith('.' + zone) for server in servers):
        # Never remove the zone that carries this host's own nameservers.
        return _failed('invalid', 'Refusing to delete the nameserver zone')
    status, _data = _pdns_request('DELETE', '/' + zone + '.')
    if status in (200, 204):
        return {'status': 'ok', 'deleted': True}
    if status in (404, 422):
        return {'status': 'ok', 'deleted': False}
    if status in (401, 403):
        return _failed('pdns_auth', 'PowerDNS rejected the API key')
    return _failed('pdns_error', 'PowerDNS zone delete failed')


ACTIONS = {'list': _helper_list, 'read': _helper_read, 'apply': _helper_apply,
           'create': _helper_create, 'delete': _helper_delete}


def main(argv=None):
    """Entry point used only when this file is installed as the root helper."""
    import sys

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
        if not isinstance(result, dict):
            result = _failed('pdns_error', 'Invalid helper result')
    except RuntimeError as error:
        result = _failed('pdns_error', str(error)[:200])
    except Exception:  # noqa: BLE001 - never leak an internal traceback
        result = _failed('pdns_error', 'DNS helper failed')
    sys.stdout.write(json.dumps(result))
    return 0 if result.get('status') == 'ok' else 1


# ----------------------------------------------------------------------- router

def install_dns(app, connect, authenticate, visible_site=None, helper=None,
                cf_helper=None):
    """Mount ``/domains/{id}/dns``. ``helper`` is injectable for tests.

    ``visible_site`` is accepted for symmetry with the other installers; domain
    visibility is derived from the subscription, not from the site row.
    """
    del visible_site
    # Router-only dependency: this file is also installed alone as the root
    # helper (/usr/local/sbin/cloudpanel-dns), which must not import it.
    import dns_template
    call = helper or invoke_helper
    call_cf = cf_helper or (lambda action, payload: invoke_helper(
        action, payload, helper_path=CF_HELPER))

    def transport(action, payload):
        mode, credential = BACKEND.get()
        if mode == 'external':
            raise HTTPException(409, 'DNS for this domain is managed outside the panel '
                                     '(external mode)')
        if mode == 'cloudflare':
            try:
                data = call_cf(action, dict(payload, credential=credential or 'default'))
            except HTTPException:
                raise
            except Exception:  # noqa: BLE001
                raise HTTPException(503, 'Cloudflare DNS helper is not installed; an '
                                         'administrator must install cloudpanel-cfdns') from None
            if not isinstance(data, dict):
                raise HTTPException(503, 'Cloudflare DNS helper returned an invalid payload')
            if data.get('status') == 'failed':
                code = data.get('code')
                message = str(data.get('message') or 'Cloudflare DNS operation failed')[:300]
                if code in ('stale', 'conflict'):
                    raise HTTPException(409, message or STALE_MESSAGE)
                if code == 'zone_not_found':
                    raise HTTPException(404, 'Zone is not available in the Cloudflare credential')
                if code == 'invalid':
                    raise HTTPException(422, message)
                if code in ('cf_auth', 'cf_config'):
                    raise HTTPException(503, 'Cloudflare credential problem: ' + message)
                raise HTTPException(503, 'Cloudflare DNS is not available right now')
            return data
        try:
            data = call(action, payload)
        except HTTPException:
            raise
        except Exception:  # noqa: BLE001 - helper failures are opaque
            if _direct_available():
                try:
                    data = ACTIONS[action](payload)
                except KeyError:
                    raise HTTPException(
                        503, 'DNS helper returned an invalid payload') from None
                except RuntimeError:
                    raise HTTPException(
                        503, 'PowerDNS is not reachable; an administrator must '
                             'inspect the server') from None
            else:
                raise HTTPException(
                    503, 'DNS helper is not installed; an administrator must install '
                         'cloudpanel-dns') from None
        if not isinstance(data, dict):
            raise HTTPException(503, 'DNS helper returned an invalid payload')
        if data.get('status') == 'failed':
            code = data.get('code')
            message = str(data.get('message') or 'DNS operation failed')[:300]
            if code in ('stale', 'conflict'):
                raise HTTPException(409, message or STALE_MESSAGE)
            if code == 'zone_not_found':
                raise HTTPException(404, 'DNS zone not found')
            if code == 'invalid':
                raise HTTPException(422, message)
            if code in ('pdns_auth', 'pdns_error', 'pdns_unreachable'):
                raise HTTPException(
                    503, 'PowerDNS is not available; an administrator must inspect '
                         'the server')
            raise HTTPException(503, 'DNS operation failed')
        return data

    def load(db, user, domain_id):
        if not UUID_RE.match(str(domain_id)):
            raise HTTPException(404, 'Domain not found')
        row = db.execute(
            'SELECT d.id,d.hostname,d.kind,d.status,d.dns_enabled,d.site_id,'
            ' d.dns_mode,d.dns_credential,'
            ' d.subscription_id,sub.owner_user_id,sub.reseller_id,'
            ' sub.status AS subscription_status'
            ' FROM domains d JOIN subscriptions sub ON sub.id=d.subscription_id'
            ' WHERE d.id=%s', (str(domain_id),)).fetchone()
        if not row or row['status'] == 'deleted' \
                or row['subscription_status'] == 'deleted' \
                or not visible_domain(user, row):
            raise HTTPException(404, 'Domain not found')
        mode = row.get('dns_mode')
        BACKEND.set((mode if mode in DNS_MODES else 'builtin', row.get('dns_credential')))
        return row

    def owned_hostnames(subscription_id):
        if not subscription_id:
            return set()
        with connect() as db:
            rows = db.execute(
                "SELECT lower(hostname::text) AS hostname FROM domains"
                " WHERE subscription_id=%s AND status<>'deleted'",
                (str(subscription_id),)).fetchall()
        return {row['hostname'] for row in rows}

    def foreign_overlap(hostname, subscription_id):
        """True when a live domain of another subscription equals, contains or
        sits under ``hostname``: such a zone must not be created here."""
        from subscription_api import hostname_conflict
        with connect() as db:
            return bool(hostname_conflict(db, hostname, subscription_id,
                                          check_reserved=False))

    def snapshot_for(hostname, subscription_id):
        """Return ``(snapshot, zones)``; snapshot is None when no zone owns it.

        Only a zone whose apex is a live domain of ``subscription_id`` (or the
        hostname itself) is considered: another tenant's zone is invisible."""
        data = transport('list', {})
        zones = [str(item.get('name')) for item in data.get('zones') or []
                 if isinstance(item, dict)]
        zone = resolve_owned_zone(hostname, zones, owned_hostnames(subscription_id))
        if not zone:
            return None, zones
        detail = transport('read', {'zone': zone})
        if not isinstance(detail.get('zone'), dict):
            raise HTTPException(503, 'DNS helper returned an invalid payload')
        snapshot = parse_zone(detail['zone'])
        if isinstance(detail['zone'].get('proxied'), dict):
            snapshot['proxied'] = [key for key, on in detail['zone']['proxied'].items() if on]
        return snapshot, zones

    def capabilities(user, row):
        writable = can_write(user, row)
        return {
            'role': (user or {}).get('role'),
            'read_only': not writable,
            'can_edit': writable,
            'can_manage_ns': is_superadmin(user),
            'types': list(EDITABLE_TYPES),
            'ttl': {'min': MIN_TTL, 'max': MAX_TTL, 'default': DEFAULT_TTL},
        }

    def domain_summary(row):
        return {'id': str(row['id']), 'hostname': str(row['hostname']).lower(),
                'kind': row['kind'], 'status': row['status'],
                'dns_enabled': bool(row['dns_enabled'])}

    def dns_info(row, snapshot=None):
        mode, credential = BACKEND.get()
        config = load_dns_config()
        info = {'mode': mode, 'modes': list(DNS_MODES), 'credential': credential,
                'nameservers': config['nameservers'] if mode == 'builtin' else [],
                'public_ip': config['public_ip']}
        if mode == 'cloudflare' and snapshot is not None:
            info['proxied'] = sorted(snapshot.get('proxied') or [])
        return info

    def build_payload(row, user, snapshot):
        if snapshot is None:
            hostname = str(row['hostname']).lower()
            return {
                'domain': domain_summary(row),
                'zone': {'name': None, 'exists': False, 'kind': None,
                         'serial': None, 'account': None},
                'records': [],
                'warnings': zone_warnings({'name': hostname, 'rrsets': {}},
                                          zone_missing=True),
                'capabilities': capabilities(user, row),
                'dns': dns_info(row),
            }
        return {
            'domain': domain_summary(row),
            'zone': {'name': snapshot['name'], 'exists': True,
                     'kind': snapshot['kind'], 'serial': snapshot['serial'],
                     'account': snapshot.get('account')},
            'records': list_records(snapshot, user),
            'warnings': zone_warnings(snapshot),
            'capabilities': capabilities(user, row),
            'dns': dns_info(row, snapshot),
        }

    def require_writable(user, row):
        if not can_write(user, row):
            raise HTTPException(
                403, 'DNS editing is not allowed for this account '
                     '(M1 customers are read-only)')

    def audit(user, row, event, detail):
        with connect() as db:
            db.execute(
                'INSERT INTO subscription_events(subscription_id,domain_id,actor_id,'
                'event,detail) VALUES(%s,%s,%s,%s,%s)',
                (row['subscription_id'], row['id'], (user or {}).get('id'), event,
                 json.dumps(detail, sort_keys=True)))

    def apply_changes(snapshot, changes):
        if not changes:
            return 0
        data = transport('apply', {'zone': snapshot['name'],
                                   'digest': snapshot_digest(snapshot),
                                   'changes': changes})
        return int(data.get('applied') or len(changes))

    def guard_managed(user, rtype, force):
        if rtype == 'SOA':
            raise HTTPException(422, 'SOA is managed by PowerDNS and cannot be edited')
        if rtype == 'NS' and not (is_superadmin(user) and force):
            raise HTTPException(403, 'Managed NS records require superadmin force')

    def check_exclusive(work, name, rtype):
        if rtype == 'CNAME':
            others = [key for key in work if key[0] == name and key != (name, 'CNAME')]
            if others:
                raise HTTPException(
                    409, 'CNAME cannot coexist with other records at %s' % name)
        elif (name, 'CNAME') in work:
            raise HTTPException(
                409, 'CNAME cannot coexist with other records at %s' % name)

    def find_record(snapshot, record):
        for (name, rtype), value in snapshot['rrsets'].items():
            for item in value['records']:
                if record_id(name, rtype, item['content']) == record:
                    return name, rtype, value['ttl'], item['content']
        return None

    def fetch(row):
        snapshot, _zones = snapshot_for(str(row['hostname']), row['subscription_id'])
        if snapshot is None:
            raise HTTPException(409, 'No PowerDNS zone contains this domain')
        return snapshot

    def expected_records(hostname, public_ip):
        """What an externally hosted zone must contain for this host."""
        ip = public_ip or '<server-ip>'
        rows = [('@', 'A', ip, None), ('www', 'A', ip, None)]
        return [{'name': hostname if label == '@' else label + '.' + hostname,
                 'type': rtype, 'content': content, 'priority': prio}
                for label, rtype, content, prio in rows]

    def external_payload(row, user):
        hostname = str(row['hostname']).lower()
        config = load_dns_config()
        expected = expected_records(hostname, config['public_ip'])
        for item in expected:
            try:
                found = sorted({entry[4][0] for entry in socket.getaddrinfo(
                    item['name'], None, socket.AF_INET)})
            except OSError:
                found = []
            item['live'] = found
            item['ok'] = bool(config['public_ip']) and found == [config['public_ip']]
        return {'domain': domain_summary(row),
                'zone': {'name': None, 'exists': False, 'kind': 'External',
                         'serial': None, 'account': None},
                'records': [], 'expected': expected,
                'warnings': [] if all(item['ok'] for item in expected) else [
                    'Some required records are missing or point elsewhere'],
                'capabilities': dict(capabilities(user, row), can_edit=False, read_only=True),
                'dns': dns_info(row)}

    @app.get('/domains/{domain_id}/dns')
    def get_dns(domain_id: str, user=Depends(authenticate)):
        with connect() as db:
            row = load(db, user, domain_id)
        if BACKEND.get()[0] == 'external':
            return external_payload(row, user)
        snapshot, _zones = snapshot_for(str(row['hostname']), row['subscription_id'])
        return build_payload(row, user, snapshot)

    @app.put('/domains/{domain_id}/dns/mode')
    def set_dns_mode(domain_id: str, body: ModeIn, user=Depends(authenticate)):
        """Switch where this domain's records live. Records are not migrated:
        the new provider's zone is used as it is (create it for builtin)."""
        with connect() as db:
            row = load(db, user, domain_id)
        require_writable(user, row)
        hostname = str(row['hostname']).lower()
        if str(body.confirm or '').strip().lower().rstrip('.') != hostname:
            raise HTTPException(422, 'Confirmation must repeat the domain name')
        credential = None
        if body.mode == 'cloudflare':
            # Credentials are server-wide root files (cloudflare_dns.py), not
            # scoped to a tenant. Only the superadmin may name one; anyone else
            # gets the domain's current credential (set by the superadmin) or
            # the server default.
            current = row.get('dns_credential') if row.get('dns_mode') == 'cloudflare' \
                else None
            fallback = current or 'default'
            credential = body.credential or fallback
            if not CREDENTIAL_RE.match(credential):
                raise HTTPException(422, 'Invalid Cloudflare credential name')
            if not is_superadmin(user) and credential != fallback:
                raise HTTPException(403, 'Cloudflare hesabını yalnızca sunucu yöneticisi '
                                         'seçebilir')
        elif body.credential:
            raise HTTPException(422, 'A credential is only used in cloudflare mode')
        previous = BACKEND.get()
        BACKEND.set((body.mode, credential))
        created = False
        try:
            if body.mode == 'cloudflare':
                snapshot, zones = snapshot_for(hostname, row['subscription_id'])
                if snapshot is None:
                    raise HTTPException(422, 'No zone in Cloudflare credential %s contains %s'
                                        % (credential, hostname))
            elif body.mode == 'builtin':
                snapshot, zones = snapshot_for(hostname, row['subscription_id'])
                if snapshot is None:
                    if row['kind'] not in ('primary', 'addon'):
                        raise HTTPException(422, 'Create the parent domain zone first')
                    if foreign_overlap(hostname, row['subscription_id']):
                        raise HTTPException(409, 'Bu alan adı başka bir aboneliğe ait '
                                                 'bir alan adının altında veya üstünde.')
                    created = bool(transport('create', {'zone': hostname}).get('created'))
        except HTTPException:
            BACKEND.set(previous)
            raise
        with connect() as db:
            db.execute('UPDATE domains SET dns_mode=%s, dns_credential=%s WHERE id=%s',
                       (body.mode, credential, str(row['id'])))
        audit(user, row, 'dns.mode.set', {'from': previous[0], 'to': body.mode,
                                          'credential': credential, 'zone_created': created})
        return {'mode': body.mode, 'credential': credential, 'zone_created': created}

    def ensure_host_record(parent_domain_id, hostname, ttl=300):
        """Point ``hostname`` at this server inside its parent's zone.

        Called after a subdomain is created so the site is reachable without a
        manual DNS step. Works for builtin (PowerDNS) and cloudflare parents;
        an existing A/AAAA/CNAME at the name is left alone. Returns a short
        status string and never raises: DNS is best effort for site creation.
        """
        try:
            with connect() as db:
                row = db.execute('SELECT hostname,dns_mode,dns_credential,subscription_id'
                                 " FROM domains WHERE id=%s AND status<>'deleted'",
                                 (str(parent_domain_id),)).fetchone()
            if not row:
                return 'no_parent'
            mode = row.get('dns_mode') if row.get('dns_mode') in DNS_MODES else 'builtin'
            if mode == 'external':
                return 'external'
            ip = load_dns_config().get('public_ip')
            if not ip:
                return 'no_public_ip'
            BACKEND.set((mode, row.get('dns_credential')))
            snapshot, _zones = snapshot_for(str(row['hostname']), row['subscription_id'])
            if snapshot is None:
                return 'no_zone'
            owner = validate_name(hostname, str(row['hostname']), snapshot['name'], 'A')
            if any((owner, rtype) in snapshot['rrsets'] for rtype in ('A', 'AAAA', 'CNAME')):
                return 'exists'
            work = clone_rrsets(snapshot)
            set_contents(work, owner, 'A', ttl,
                         [{'content': content_raw('A', ip, None, owner), 'disabled': False}])
            apply_changes(snapshot, diff_rrsets(snapshot['rrsets'], work))
            return 'created'
        except Exception:  # noqa: BLE001 - never block site creation on DNS
            return 'failed'

    app.state.dns_ensure_host = ensure_host_record

    @app.post('/domains/{domain_id}/dns/records', status_code=201)
    def create_record(domain_id: str, body: RecordIn, user=Depends(authenticate)):
        with connect() as db:
            row = load(db, user, domain_id)
        require_writable(user, row)
        snapshot = fetch(row)
        owner = validate_name(body.name, str(row['hostname']), snapshot['name'],
                              body.type)
        ttl = validate_ttl(body.ttl)
        raw = content_raw(body.type, body.content, body.priority, owner)
        if body.type == 'CNAME' and owner == snapshot['name']:
            raise HTTPException(422, 'A CNAME cannot be created at the zone apex')
        work = clone_rrsets(snapshot)
        check_exclusive(work, owner, body.type)
        current = work.get((owner, body.type))
        records = [dict(record) for record in current['records']] if current else []
        if body.type == 'CNAME' and records:
            raise HTTPException(409, 'Only one CNAME record is allowed at this name')
        if any(record['content'] == raw for record in records):
            raise HTTPException(409, 'An identical record already exists')
        if len(records) >= MAX_RECORDS_PER_RRSET:
            raise HTTPException(409, 'Too many records of this type at this name')
        records.append({'content': raw, 'disabled': False})
        set_contents(work, owner, body.type, ttl, records)
        changes = diff_rrsets(snapshot['rrsets'], work)
        apply_changes(snapshot, changes)
        audit(user, row, 'dns.record.create',
              {'name': owner, 'type': body.type, 'ttl': ttl})
        snapshot = fetch(row)
        content, priority = display_content(body.type, raw)
        return {'record': {'id': record_id(owner, body.type, raw), 'name': owner,
                           'type': body.type, 'ttl': ttl, 'content': content,
                           'priority': priority},
                'records': list_records(snapshot, user),
                'zone': {'name': snapshot['name'], 'serial': snapshot['serial']}}

    @app.patch('/domains/{domain_id}/dns/records/{record_id}')
    def update_record(domain_id: str, record_id: str, body: RecordPatch,
                      user=Depends(authenticate)):
        if not RECORD_ID_RE.match(str(record_id)):
            raise HTTPException(404, 'Record not found')
        if body.name is None and body.type is None and body.ttl is None \
                and body.content is None and body.priority is None:
            raise HTTPException(422, 'Nothing to update')
        with connect() as db:
            row = load(db, user, domain_id)
        require_writable(user, row)
        snapshot = fetch(row)
        found = find_record(snapshot, record_id)
        if not found:
            raise HTTPException(404, 'Record not found')
        old_name, old_type, old_ttl, old_raw = found
        guard_managed(user, old_type, body.force)
        new_type = body.type or old_type
        new_name = validate_name(body.name or old_name, str(row['hostname']),
                                 snapshot['name'], new_type)
        new_ttl = validate_ttl(body.ttl if body.ttl is not None else old_ttl)
        old_content, old_priority = display_content(old_type, old_raw)
        if body.content is None:
            if new_type != old_type:
                raise HTTPException(422, 'Changing the record type requires content')
            new_raw = old_raw
        else:
            priority = body.priority if body.priority is not None else old_priority
            new_raw = content_raw(new_type, body.content, priority, new_name)
        if new_type == 'CNAME' and new_name == snapshot['name']:
            raise HTTPException(422, 'A CNAME cannot be created at the zone apex')
        if new_type == 'CNAME' and new_raw.lower().rstrip('.') == new_name:
            raise HTTPException(422, 'A CNAME cannot point to itself')
        work = clone_rrsets(snapshot)
        old_value = work[(old_name, old_type)]
        remaining = [dict(item) for item in old_value['records']
                     if item['content'] != old_raw]
        set_contents(work, old_name, old_type, old_value['ttl'], remaining)
        if new_raw != old_raw or (new_name, new_type) != (old_name, old_type):
            check_exclusive(work, new_name, new_type)
            target = work.get((new_name, new_type))
            if target and any(item['content'] == new_raw
                              for item in target['records']):
                raise HTTPException(409, 'An identical record already exists')
        target = work.get((new_name, new_type))
        records = [dict(item) for item in target['records']] if target else []
        if not any(item['content'] == new_raw for item in records):
            records.append({'content': new_raw, 'disabled': False})
        if len(records) > MAX_RECORDS_PER_RRSET:
            raise HTTPException(409, 'Too many records of this type at this name')
        set_contents(work, new_name, new_type, new_ttl, records)
        changes = diff_rrsets(snapshot['rrsets'], work)
        apply_changes(snapshot, changes)
        audit(user, row, 'dns.record.update',
              {'from': {'name': old_name, 'type': old_type},
               'to': {'name': new_name, 'type': new_type, 'ttl': new_ttl}})
        snapshot = fetch(row)
        content, priority = display_content(new_type, new_raw)
        return {'record': {'id': _new_record_id(new_name, new_type, new_raw),
                           'name': new_name, 'type': new_type, 'ttl': new_ttl,
                           'content': content, 'priority': priority},
                'records': list_records(snapshot, user),
                'zone': {'name': snapshot['name'], 'serial': snapshot['serial']}}

    @app.delete('/domains/{domain_id}/dns/records/{record_id}')
    def delete_record(domain_id: str, record_id: str,
                      confirm: str = Query(default='', max_length=253),
                      force: bool = Query(default=False),
                      user=Depends(authenticate)):
        if not RECORD_ID_RE.match(str(record_id)):
            raise HTTPException(404, 'Record not found')
        with connect() as db:
            row = load(db, user, domain_id)
        require_writable(user, row)
        snapshot = fetch(row)
        found = find_record(snapshot, record_id)
        if not found:
            raise HTTPException(404, 'Record not found')
        owner, rtype, ttl, raw = found
        guard_managed(user, rtype, force)
        if str(confirm or '').strip().lower().rstrip('.') != owner:
            raise HTTPException(422, 'Confirmation must repeat the record name')
        current = snapshot['rrsets'][(owner, rtype)]['records']
        if len(current) == 1 and rtype == 'NS' and owner == snapshot['name']:
            raise HTTPException(409, 'The zone needs at least one NS record')
        work = clone_rrsets(snapshot)
        remaining = [dict(item) for item in work[(owner, rtype)]['records']
                     if item['content'] != raw]
        set_contents(work, owner, rtype, ttl, remaining)
        changes = diff_rrsets(snapshot['rrsets'], work)
        apply_changes(snapshot, changes)
        audit(user, row, 'dns.record.delete', {'name': owner, 'type': rtype})
        snapshot = fetch(row)
        return {'deleted': True, 'record': record_id,
                'records': list_records(snapshot, user),
                'zone': {'name': snapshot['name'], 'serial': snapshot['serial']}}

    # ------------------------------------------------------------ template
    def template_rows():
        """Stored server template; the built-in default when the table is absent."""
        try:
            with connect() as db:
                rows = db.execute(
                    'SELECT id,position,label,type,content,priority,ttl,service,enabled'
                    ' FROM dns_template_records ORDER BY position,id').fetchall()
        except Exception:  # noqa: BLE001 - migration 035 not applied yet
            return [dict(item) for item in dns_template.DEFAULT_ROWS]
        return [dict(item) for item in rows]

    def mail_values(hostname):
        getter = getattr(app.state, 'mail_dns_values', None)
        if getter is None:
            return {}
        try:
            return getter(hostname) or {}
        except Exception:  # noqa: BLE001 - mail is optional for DNS
            return {}

    def dkim_key(raw):
        text = str(raw or '').replace('" "', '').strip().strip('"')
        for part in text.split(';'):
            key, _, value = part.strip().partition('=')
            if key.strip().lower() == 'p':
                return value.strip()
        return None

    def txt_kind(raw):
        text = str(raw or '').strip().strip('"').lower()
        for prefix in ('v=spf1', 'v=dmarc1', 'v=dkim1'):
            if text.startswith(prefix):
                return prefix
        return None

    def plan_template(row, snapshot, site_ip, include_mail, overwrite, rows=None):
        """Diff the rendered template against ``snapshot``.

        Never touches NS/SOA. A TXT rrset is merged record by record (an SPF,
        DMARC or DKIM value replaces only its own kind); any other differing
        rrset is a conflict unless ``overwrite``.
        """
        hostname = str(row['hostname']).lower()
        values = {'ip': site_ip}
        if include_mail:
            mail = mail_values(hostname)
            values.update({'mailhost': mail.get('mail_host'),
                           'selector': mail.get('selector') or 'mail',
                           'dkim': mail.get('public_key')})
        rendered = dns_template.render(rows if rows is not None else template_rows(),
                                       hostname, values, include_mail)
        grouped = {}
        for owner, rtype, ttl, content, priority in rendered:
            owner = validate_name(owner, hostname, snapshot['name'], rtype)
            raw = content_raw(rtype, content, priority, owner)
            entry = grouped.setdefault((owner, rtype), {'ttl': ttl, 'contents': []})
            if raw not in entry['contents']:
                entry['contents'].append(raw)
        work = clone_rrsets(snapshot)
        preview = []

        def note(action, owner, rtype, ttl, content, existing=None):
            item = {'action': action, 'name': owner, 'type': rtype, 'ttl': ttl,
                    'content': content}
            if existing is not None:
                item['existing'] = existing
            preview.append(item)

        for (owner, rtype), entry in grouped.items():
            contents, ttl = entry['contents'], entry['ttl']
            existing = snapshot['rrsets'].get((owner, rtype))
            existing_contents = [item['content'] for item in existing['records']] \
                if existing else []
            if rtype != 'CNAME' and (owner, 'CNAME') in snapshot['rrsets'] or \
                    rtype == 'CNAME' and any(key[0] == owner and key[1] != 'CNAME'
                                             for key in snapshot['rrsets']):
                clash = sorted({key[1] for key in snapshot['rrsets'] if key[0] == owner})
                if not overwrite:
                    note('conflict', owner, rtype, ttl, ', '.join(contents),
                         ', '.join(clash))
                    continue
                for key in [key for key in work if key[0] == owner]:
                    work.pop(key, None)
                set_contents(work, owner, rtype, ttl,
                             [{'content': item, 'disabled': False} for item in contents])
                note('update', owner, rtype, ttl, ', '.join(contents), ', '.join(clash))
                continue
            if rtype == 'TXT' and existing:
                merged, changed = list(existing_contents), False
                for raw in contents:
                    if raw in merged:
                        note('skip', owner, rtype, existing['ttl'], raw)
                        continue
                    kind = txt_kind(raw)
                    same = [item for item in merged if kind and txt_kind(item) == kind]
                    if kind == 'v=dkim1' and same and \
                            all(dkim_key(item) == dkim_key(raw) for item in same):
                        note('skip', owner, rtype, existing['ttl'], raw)
                        continue
                    if same and not overwrite:
                        note('conflict', owner, rtype, existing['ttl'], raw, ', '.join(same))
                        continue
                    merged = [item for item in merged if item not in same] + [raw]
                    changed = True
                    note('update' if same else 'create', owner, rtype, existing['ttl'],
                         raw, ', '.join(same) if same else None)
                if changed:
                    set_contents(work, owner, rtype, existing['ttl'],
                                 [{'content': item, 'disabled': False} for item in merged])
                continue
            if existing_contents == contents or \
                    sorted(existing_contents) == sorted(contents):
                note('skip', owner, rtype, existing['ttl'], ', '.join(contents))
                continue
            if existing and not overwrite:
                note('conflict', owner, rtype, existing['ttl'], ', '.join(contents),
                     ', '.join(existing_contents))
                continue
            set_contents(work, owner, rtype, ttl,
                         [{'content': item, 'disabled': False} for item in contents])
            note('update' if existing else 'create', owner, rtype, ttl,
                 ', '.join(contents), ', '.join(existing_contents) if existing else None)
        summary = {key: sum(1 for item in preview if item['action'] == key)
                   for key in ('create', 'update', 'skip', 'conflict')}
        return {'preview': preview, 'summary': summary,
                'changes': diff_rrsets(snapshot['rrsets'], work)}

    def domain_mail_flag(domain_id):
        with connect() as db:
            found = db.execute('SELECT mail_enabled FROM domains WHERE id=%s',
                               (str(domain_id),)).fetchone()
        return bool(found and found['mail_enabled'])

    @app.post('/domains/{domain_id}/dns/template')
    def apply_template(domain_id: str, body: TemplateIn,
                       user=Depends(authenticate)):
        with connect() as db:
            row = load(db, user, domain_id)
        if not body.dry_run:
            require_writable(user, row)
        snapshot = fetch(row)
        hostname = str(row['hostname']).lower()
        site_ip = body.site_ip
        apex = snapshot['rrsets'].get((hostname, 'A'))
        if not site_ip and apex:
            site_ip = display_content('A', apex['records'][0]['content'])[0]
        if not site_ip:
            site_ip = (load_dns_config()['public_ip']
                       or os.environ.get('CLOUDPANEL_DNS_DEFAULT_IP', '').strip() or None)
        if not site_ip:
            raise HTTPException(422, 'site_ip is required to build the DNS template')
        try:
            site_ip = _ipv4(site_ip)
        except HTTPException:
            raise HTTPException(422, 'site_ip must be a valid IPv4 address') from None
        include_mail = body.mail if body.mail is not None else domain_mail_flag(row['id'])
        plan = plan_template(row, snapshot, site_ip, include_mail, body.overwrite)
        summary = plan['summary']
        result = {'dry_run': bool(body.dry_run),
                  'zone': {'name': snapshot['name'], 'serial': snapshot['serial']},
                  'mail': bool(include_mail),
                  'changes': plan['preview'], 'summary': summary,
                  'warnings': zone_warnings(snapshot)}
        if body.dry_run:
            return result
        if summary['conflict']:
            raise HTTPException(
                409, 'Template conflicts with existing records; enable overwrite '
                     'to replace them')
        if str(body.confirm or '').strip().lower().rstrip('.') != hostname:
            raise HTTPException(422, 'Confirmation must repeat the domain name')
        applied = apply_changes(snapshot, plan['changes'])
        if applied:
            audit(user, row, 'dns.template.apply',
                  {'zone': snapshot['name'], 'summary': summary,
                   'names': sorted({item['name'] for item in plan['preview']
                                    if item['action'] != 'skip'})})
        result['dry_run'] = False
        result['applied'] = applied
        return result

    def bootstrap_domain(domain_id):
        """Create the builtin zone of a new primary/addon domain from the template.

        Called by the subscription/domain create flow and after mail is
        enabled. Adds only missing records (never overwrites) and never
        raises: DNS must not block provisioning.
        """
        try:
            with connect() as db:
                row = db.execute(
                    'SELECT id,hostname,kind,status,mail_enabled,dns_mode,subscription_id'
                    ' FROM domains WHERE id=%s', (str(domain_id),)).fetchone()
            if not row or row['status'] == 'deleted':
                return {'status': 'skipped', 'reason': 'not_found'}
            if row['kind'] not in ('primary', 'addon'):
                return {'status': 'skipped', 'reason': 'kind'}
            mode = row.get('dns_mode') or 'builtin'
            if mode != 'builtin':
                return {'status': 'skipped', 'reason': mode}
            ip = load_dns_config()['public_ip']
            if not ip:
                return {'status': 'skipped', 'reason': 'no_public_ip'}
            BACKEND.set(('builtin', None))
            hostname = str(row['hostname']).lower()
            snapshot, _zones = snapshot_for(hostname, row['subscription_id'])
            created = False
            if snapshot is None or snapshot['name'] != hostname:
                if foreign_overlap(hostname, row['subscription_id']):
                    return {'status': 'skipped', 'reason': 'foreign_overlap'}
                created = bool(transport('create', {'zone': hostname}).get('created'))
                snapshot, _zones = snapshot_for(hostname, row['subscription_id'])
            if snapshot is None:
                return {'status': 'failed', 'reason': 'zone_missing'}
            # Mail rows only once the mail domain is really active (MX must not
            # point here for a domain the mail server would reject).
            include_mail = bool(row['mail_enabled']) and bool(mail_values(hostname))
            plan = plan_template(row, snapshot, ip, include_mail, False)
            applied = apply_changes(snapshot, plan['changes'])
            audit(None, row, 'dns.template.bootstrap',
                  {'zone': snapshot['name'], 'zone_created': created,
                   'summary': plan['summary']})
            return {'status': 'ok', 'zone_created': created, 'applied': applied,
                    'summary': plan['summary']}
        except HTTPException as error:
            return {'status': 'failed', 'reason': str(error.detail)[:200]}
        except Exception:  # noqa: BLE001 - never block provisioning on DNS
            return {'status': 'failed', 'reason': 'error'}

    app.state.dns_bootstrap = bootstrap_domain

    def destroy_domain_dns(domain_id):
        """Domain removed: drop its builtin zone, or a subdomain's records in the
        parent zone. A customer's Cloudflare zone is never deleted; only records
        this panel created for a subdomain (pointing at this host) are removed."""
        with connect() as db:
            row = db.execute(
                'SELECT d.id,d.hostname,d.kind,d.dns_mode,d.dns_credential,'
                ' p.hostname AS parent_hostname,p.dns_mode AS parent_mode,'
                ' p.subscription_id AS parent_subscription_id,'
                ' p.dns_credential AS parent_credential'
                ' FROM domains d LEFT JOIN domains p ON p.id=d.parent_domain_id'
                ' WHERE d.id=%s', (str(domain_id),)).fetchone()
        if not row:
            return {'status': 'skipped', 'reason': 'not_found'}
        hostname = str(row['hostname']).lower()
        if row['kind'] in ('primary', 'addon'):
            if (row.get('dns_mode') or 'builtin') != 'builtin':
                return {'status': 'skipped', 'reason': row.get('dns_mode')}
            BACKEND.set(('builtin', None))
            data = transport('delete', {'zone': hostname})
            return {'status': 'ok', 'zone_deleted': bool(data.get('deleted'))}
        if row['kind'] != 'subdomain' or not row.get('parent_hostname'):
            return {'status': 'skipped', 'reason': row['kind']}
        mode = row.get('parent_mode') or 'builtin'
        if mode == 'external':
            return {'status': 'skipped', 'reason': 'external'}
        BACKEND.set((mode, row.get('parent_credential')))
        snapshot, _zones = snapshot_for(str(row['parent_hostname']),
                                        row['parent_subscription_id'])
        if snapshot is None:
            return {'status': 'skipped', 'reason': 'no_zone'}
        ip = load_dns_config()['public_ip']
        work = clone_rrsets(snapshot)
        for (name, rtype) in list(work):
            if rtype in ('NS', 'SOA'):
                continue
            if name != hostname and not name.endswith('.' + hostname):
                continue
            if mode == 'cloudflare':
                values = [item['content'] for item in work[(name, rtype)]['records']]
                if not (rtype == 'A' and ip and values == [ip]):
                    continue
            work.pop((name, rtype))
        changes = diff_rrsets(snapshot['rrsets'], work)
        return {'status': 'ok', 'records_removed': apply_changes(snapshot, changes)}

    app.state.dns_destroy = destroy_domain_dns

    def require_superadmin(user):
        if not is_superadmin(user):
            raise HTTPException(403, 'Only the server administrator can edit the DNS template')

    def template_payload():
        return {'rows': [{key: item.get(key) for key in
                          ('id', 'label', 'type', 'content', 'priority', 'ttl',
                           'service', 'enabled')} for item in template_rows()],
                'placeholders': list(dns_template.PLACEHOLDERS),
                'types': list(dns_template.TYPES),
                'public_ip': load_dns_config()['public_ip']}

    @app.get('/admin/dns/template')
    def get_template(user=Depends(authenticate)):
        require_superadmin(user)
        return template_payload()

    def store_rows(rows):
        sample = {'ip': '192.0.2.10', 'ipv6': '2001:db8::10',
                  'mailhost': 'mail.example.net', 'selector': 'mail', 'dkim': 'MIIBIjANBgkq'}
        clean = []
        for index, item in enumerate(rows):
            try:
                normalized = dns_template.validate_row(item)
            except dns_template.TemplateError as error:
                raise HTTPException(422, 'Satır %d: %s' % (index + 1, error)) from None
            for owner, rtype, _ttl, content, priority in dns_template.render(
                    [dict(normalized, enabled=True)], 'example.com', sample, True):
                try:
                    content_raw(rtype, content, priority, owner)
                except HTTPException as error:
                    raise HTTPException(422, 'Satır %d: %s' % (index + 1, error.detail)) \
                        from None
            clean.append(normalized)
        with connect() as db:
            db.execute('DELETE FROM dns_template_records')
            for index, item in enumerate(clean):
                db.execute(
                    'INSERT INTO dns_template_records(position,label,type,content,priority,'
                    'ttl,service,enabled) VALUES(%s,%s,%s,%s,%s,%s,%s,%s)',
                    ((index + 1) * 10, item['label'], item['type'], item['content'],
                     item['priority'], item['ttl'], item['service'], item['enabled']))

    @app.put('/admin/dns/template')
    def put_template(body: TemplatePutIn, user=Depends(authenticate)):
        require_superadmin(user)
        store_rows([item.model_dump() for item in body.rows])
        return template_payload()

    @app.post('/admin/dns/template/reset')
    def reset_template(user=Depends(authenticate)):
        require_superadmin(user)
        store_rows(dns_template.DEFAULT_ROWS)
        return template_payload()

    @app.post('/admin/dns/template/apply')
    def apply_template_all(body: TemplateAllIn, user=Depends(authenticate)):
        """Plesk "apply the template to all zones": preview, then add what is
        missing on every builtin primary/addon domain. Conflicts are reported
        and left alone unless ``overwrite``."""
        require_superadmin(user)
        if not body.dry_run and str(body.confirm or '').strip().upper() != 'UYGULA':
            raise HTTPException(422, 'Onay için UYGULA yazın')
        ip = load_dns_config()['public_ip']
        if not ip:
            raise HTTPException(409, 'Sunucunun genel IP adresi DNS ayarlarında yok')
        rows = template_rows()
        with connect() as db:
            domains = db.execute(
                "SELECT d.id,d.hostname,d.kind,d.mail_enabled,d.subscription_id"
                " FROM domains d JOIN subscriptions sub ON sub.id=d.subscription_id"
                " WHERE d.kind IN ('primary','addon') AND d.status<>'deleted'"
                " AND sub.status<>'deleted' AND coalesce(d.dns_mode,'builtin')='builtin'"
                " ORDER BY d.hostname").fetchall()
        BACKEND.set(('builtin', None))
        report = []
        for row in domains:
            hostname = str(row['hostname']).lower()
            entry = {'domain_id': str(row['id']), 'hostname': hostname,
                     'mail': bool(row['mail_enabled'])}
            try:
                snapshot, _zones = snapshot_for(hostname, row['subscription_id'])
                if snapshot is None or snapshot['name'] != hostname:
                    if body.dry_run:
                        entry.update(status='zone_missing', summary=None, changes=[])
                        report.append(entry)
                        continue
                    if foreign_overlap(hostname, row['subscription_id']):
                        entry.update(status='failed', detail='foreign_overlap')
                        report.append(entry)
                        continue
                    transport('create', {'zone': hostname})
                    snapshot, _zones = snapshot_for(hostname, row['subscription_id'])
                include_mail = bool(row['mail_enabled']) and bool(mail_values(hostname))
                entry['mail'] = include_mail
                plan = plan_template(row, snapshot, ip, include_mail, body.overwrite, rows)
                entry.update(status='ok', summary=plan['summary'],
                             changes=[item for item in plan['preview']
                                      if item['action'] != 'skip'])
                if not body.dry_run:
                    entry['applied'] = apply_changes(snapshot, plan['changes'])
                    if entry['applied']:
                        audit(user, row, 'dns.template.apply',
                              {'zone': snapshot['name'], 'summary': plan['summary'],
                               'scope': 'all'})
            except HTTPException as error:
                entry.update(status='failed', detail=str(error.detail)[:200])
            report.append(entry)
        return {'dry_run': body.dry_run, 'overwrite': body.overwrite, 'domains': report}

    return transport


if __name__ == '__main__':  # installed helper copy
    raise SystemExit(main())
