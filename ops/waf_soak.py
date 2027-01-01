#!/usr/bin/python3 -I
"""WAF soak scanner and CRS exception patcher (M1).

The tool reads the ModSecurity audit log incrementally, classifies false
positive candidates and can rewrite one managed CRS exclusion file:

    cloudpanel-waf-soak scan                 # timer oneshot (root)
    cloudpanel-waf-soak summary --json       # read-only, used by the API
    cloudpanel-waf-soak apply-exceptions     # JSON rows on stdin (root)

Design rules:

* Stdlib only. The scanner runs on the system interpreter, not the API venv.
* Bounded memory: one read is capped (`MAX_READ_BYTES`), one transaction is
  capped (`MAX_BLOCK_BYTES`), aggregation keys are capped (`MAX_KEYS`) and the
  request-id ring is capped (`SEEN_IDS`).
* Rotation safe: state carries `(dev, inode, offset)`. A new inode or a size
  below the offset (logrotate `copytruncate`) restarts at byte 0.
* Only complete transactions are consumed: a trailing partial block stays in
  the file for the next run.
* Re-parsing the same bytes is idempotent because request ids are remembered.
* Exceptions are host + URI scoped phase-1 `ctl` rules. Nothing here disables a
  rule globally, and every exception must carry a future expiry.
"""
from __future__ import annotations

import argparse
import errno
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

AUDIT_LOG = '/var/log/nginx/modsec-audit.log'
STATE_DIR = '/var/lib/cloudpanel-waf-soak'
STATE_FILE = 'state.json'
SUMMARY_FILE = 'summary.json'
EXCEPTIONS_FILE = '/etc/nginx/modsecurity/exceptions.conf'
NGINX = '/usr/sbin/nginx'
SYSTEMCTL = '/usr/bin/systemctl'

MAX_READ_BYTES = 8 << 20
MAX_BLOCK_BYTES = 512 << 10
MAX_LINE = 16 << 10
MAX_KEYS = 20000
MAX_EVENTS = 100000
MAX_RULES_OUT = 50
MAX_UA_OUT = 20
MAX_EXCEPTIONS = 100
SEEN_IDS = 5000
BUCKET_SECONDS = 600
UA_MIN_BLOCKED = 25
CANDIDATE_MIN = 1
EXCEPTION_MAX_DAYS = 180
EXCEPTION_RULE_BASE = 900700

BEGIN = '# BEGIN CLOUDPANEL WAF SOAK EXCEPTIONS (managed; do not edit)'
END = '# END CLOUDPANEL WAF SOAK EXCEPTIONS'

DOMAIN = re.compile(r'\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
                    r'(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\Z')
PATH_FORBIDDEN = re.compile(r'[\x00-\x1f\x7f"\\;\s]')

REQUEST_RE = re.compile(r'\A(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS|CONNECT|TRACE)\s+(\S+)\s+HTTP/')
HOST_RE = re.compile(r'(?im)^host:\s*([^\s]{1,255})\s*$')
UA_RE = re.compile(r'(?im)^user-agent:\s*(.{0,256})$')
STAMP_RE = re.compile(r'\[(\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2} [+-]\d{4})\]')
RULE_RE = re.compile(r'\[id "(\d{1,10})"\]')
SEVERITY_RE = re.compile(r'\[severity "([0-7])"\]')
MSG_RE = re.compile(r'\[msg "([^"]{0,300})"\]')
UNIQUE_RE = re.compile(r'\[unique_id "([^"]{1,64})"\]')
HOSTNAME_RE = re.compile(r'\[hostname "([^"]{1,255})"\]')

BLOCK_START_B = re.compile(rb'(?m)^---[A-Za-z0-9._-]+---A--[ \t]*\r?\n')
BLOCK_END_B = re.compile(rb'(?m)^---[A-Za-z0-9._-]+---Z--[ \t]*\r?\n?')
BLOCK_ID_RE = re.compile(rb'\A---([A-Za-z0-9._-]+)---A--')

ATTACK_TOKENS = (
    'union', 'select ', 'select+', 'select%20', 'insert into', 'update ',
    'delete from', 'drop table', '<script', 'javascript:', 'onerror=',
    'onload=', '../', '..\\', '%2e%2e', '..%2f', 'etc/passwd', '/bin/sh',
    'cmd=', 'exec(', 'system(', '$(', '${', '%24%7b', '%00', 'sleep(',
    'benchmark(', 'information_schema', 'wp-admin', 'phpmyadmin', '.env',
    '/etc/', 'base64_decode', '%27', '%22', '\'', '%3c', '%3e', '%3b',
    '+or+', '%20or%20', '+and+', '%20and%20', '--+', '--%20', '/*', '*/',
    'alert(', 'prompt(', 'confirm(', 'passwd', '/shadow',
)

SCANNER_UAS = ('nikto', 'sqlmap', 'nuclei', 'nmap', 'masscan', 'zgrab',
               'dirbuster', 'gobuster', 'wpscan', 'acunetix', 'nessus',
               'openvas', 'qualys', 'burp', 'ffuf', 'feroxbuster')

HEALTH_PREFIXES = ('/health', '/healthz', '/_health', '/ping', '/.well-known/acme-challenge',
                   '/favicon.ico', '/robots.txt')
STATIC_SUFFIXES = ('.css', '.js', '.mjs', '.map', '.png', '.jpg', '.jpeg',
                   '.gif', '.svg', '.ico', '.webp', '.avif', '.woff', '.woff2',
                   '.ttf', '.eot', '.mp4', '.webm')

PROTECTED_RULES = {'949110', '949100', '901001', '901002'}


class SoakError(Exception):
    """Invalid input or a refused patch; callers map this to a 4xx/exit code."""


# --------------------------------------------------------------------------- io

def _iso(value):
    if value is None:
        return None
    if isinstance(value, str):
        value = datetime.fromisoformat(value.replace('Z', '+00:00'))
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat().replace('+00:00', 'Z')


def _parse_ts(value, default=None):
    if isinstance(value, datetime):
        parsed = value
    elif isinstance(value, str) and value:
        try:
            parsed = datetime.fromisoformat(value.replace('Z', '+00:00'))
        except ValueError:
            return default
    else:
        return default
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed.astimezone(timezone.utc)


def _atomic_write(path, text, mode=0o640):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(prefix='.' + path.name + '.', dir=str(path.parent))
    try:
        with os.fdopen(handle, 'w', encoding='utf-8') as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        os.chmod(temporary, mode)
        if os.geteuid() == 0:
            try:
                import grp
                os.chown(temporary, 0, grp.getgrnam('www-data').gr_gid)
            except (KeyError, OSError):
                pass
        os.replace(temporary, path)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise


def load_state(path):
    try:
        with open(path, 'r', encoding='utf-8') as stream:
            data = json.load(stream)
        if not isinstance(data, dict) or data.get('version') != 1:
            raise ValueError
        return data
    except (OSError, ValueError, TypeError):
        return {'version': 1, 'offset': 0, 'inode': None, 'dev': None,
                'size': 0, 'rotated_at': None, 'updated_at': None,
                'seen_request_ids': []}


def save_state(path, state):
    payload = dict(state)
    payload['seen_request_ids'] = list(payload.get('seen_request_ids', []))[-SEEN_IDS:]
    _atomic_write(path, json.dumps(payload, sort_keys=True) + '\n', mode=0o600)


# ---------------------------------------------------------------------- parsing

def _clean(value, limit):
    return value.replace('\x00', '')[:limit]


def _has_attack_keyword(uri, matched):
    haystack = (uri + ' ' + ' '.join(matched)).lower()
    return any(token in haystack for token in ATTACK_TOKENS)


def _is_health_or_static(path):
    lowered = path.lower()
    if lowered.startswith(HEALTH_PREFIXES):
        return True
    return lowered.endswith(STATIC_SUFFIXES)


def _is_scanner(user_agent):
    lowered = (user_agent or '').lower()
    return any(name in lowered for name in SCANNER_UAS)


def parse_block(raw, now=None):
    """Normalise one audit transaction. Returns None when it is unusable."""
    now = now or datetime.now(timezone.utc)
    text = raw.decode('utf-8', 'replace')
    if not text:
        return None
    match = BLOCK_ID_RE.match(raw)
    fallback_id = match.group(1).decode('ascii', 'replace') if match else ''
    lines = [line[:MAX_LINE] for line in text.splitlines()[:400]]
    request = None
    for line in lines:
        found = REQUEST_RE.match(line)
        if found:
            request = found
            break
    if request is None:
        return None
    method, uri = request.group(1), _clean(request.group(2), 2048)
    host_match = HOST_RE.search(text)
    if host_match:
        host = host_match.group(1).split(':')[0].strip('. ').lower()
    else:
        fallback_host = HOSTNAME_RE.search(text)
        host = fallback_host.group(1).lower() if fallback_host else ''
    if not host or len(host) > 253:
        return None
    ua_match = UA_RE.search(text)
    user_agent = _clean(ua_match.group(1).strip() if ua_match else '-', 256) or '-'
    stamp = STAMP_RE.search(text[:200])
    seen_at = now
    if stamp:
        try:
            seen_at = datetime.strptime(stamp.group(1), '%d/%b/%Y:%H:%M:%S %z')
        except ValueError:
            seen_at = now
    unique = UNIQUE_RE.search(text)
    request_id = unique.group(1) if unique else fallback_id
    if not request_id:
        return None

    rules = {}
    blocked = False
    matched = []
    for line in lines:
        if not line.startswith('ModSecurity:'):
            continue
        denied = 'Access denied' in line
        blocked = blocked or denied
        rule_match = RULE_RE.search(line)
        if not rule_match:
            continue
        rule_id = rule_match.group(1)
        if rule_id in PROTECTED_RULES:
            continue
        severity_match = SEVERITY_RE.search(line)
        severity = int(severity_match.group(1)) if severity_match else 0
        message = MSG_RE.search(line)
        previous = rules.get(rule_id)
        if previous is None:
            rules[rule_id] = {
                'rule_id': rule_id,
                'severity': severity,
                'action': 'blocked' if denied else 'logged',
                'msg': _clean(message.group(1), 300) if message else '',
            }
        else:
            previous['severity'] = max(previous['severity'], severity)
            if denied:
                previous['action'] = 'blocked'
            if not previous['msg'] and message:
                previous['msg'] = _clean(message.group(1), 300)
        for value in re.findall(r'\[data "([^"]{0,300})"\]', line):
            matched.append(_clean(value, 300))

    path = uri.split('?', 1)[0].split('#', 1)[0][:1024] or '/'
    if not path.startswith('/'):
        path = '/' + path
    bucket = int(seen_at.timestamp()) // BUCKET_SECONDS * BUCKET_SECONDS
    return {
        'ts': _iso(seen_at),
        'bucket_start': _iso(datetime.fromtimestamp(bucket, timezone.utc)),
        'host': host,
        'method': method,
        'uri': uri,
        'path': path,
        'user_agent': user_agent,
        'request_id': request_id[:64],
        'blocked': blocked,
        'keyword': _has_attack_keyword(uri, matched),
        'rules': list(rules.values()),
    }


def read_increment(path, state, max_bytes=MAX_READ_BYTES, now=None):
    """Read only new complete transactions. Returns (data, new_state, meta)."""
    now = now or datetime.now(timezone.utc)
    path = Path(path)
    state = dict(state or {})
    offset = max(0, int(state.get('offset') or 0))
    meta = {'rotated': False, 'skipped': 0, 'read_bytes': 0}
    try:
        info = path.stat()
    except OSError:
        return b'', state, meta
    rotated = False
    if state.get('inode') is not None and (
            int(state.get('inode')) != int(info.st_ino)
            or int(state.get('dev') or 0) != int(info.st_dev)):
        rotated = True
    if info.st_size < offset:
        rotated = True
    # copytruncate can shrink and regrow between two runs. Compare the last
    # bytes before the stored offset so a same-inode rewrite is still caught.
    tail = state.get('tail')
    if not rotated and offset > 0 and isinstance(tail, str):
        try:
            raw_tail = bytes.fromhex(tail)
            if raw_tail and offset >= len(raw_tail):
                with path.open('rb') as probe:
                    probe.seek(offset - len(raw_tail))
                    if probe.read(len(raw_tail)) != raw_tail:
                        rotated = True
        except (OSError, ValueError):
            rotated = True
    if rotated:
        offset = 0
        meta['rotated'] = True
        state['rotated_at'] = _iso(now)
    meta['size'] = info.st_size
    if info.st_size == offset:
        state.update({'offset': offset, 'inode': info.st_ino, 'dev': info.st_dev,
                      'size': info.st_size, 'updated_at': _iso(now)})
        return b'', state, meta
    try:
        with path.open('rb') as stream:
            stream.seek(offset)
            data = stream.read(max_bytes)
    except OSError:
        return b'', state, meta
    meta['read_bytes'] = len(data)
    last_end = None
    for last_end in BLOCK_END_B.finditer(data):
        pass
    if last_end is None:
        state.update({'offset': offset, 'inode': info.st_ino, 'dev': info.st_dev,
                      'size': info.st_size, 'updated_at': _iso(now)})
        return b'', state, meta
    consumed = last_end.end()
    remainder = data[consumed:]
    consumed += len(remainder) - len(remainder.lstrip(b' \t\r\n'))
    data = data[:consumed]
    state.update({'offset': offset + consumed, 'inode': info.st_ino,
                  'dev': info.st_dev, 'size': info.st_size, 'updated_at': _iso(now)})
    state['tail'] = data[-32:].hex()
    return data, state, meta


def split_blocks(data):
    starts = [match.start() for match in BLOCK_START_B.finditer(data)]
    if not starts:
        return []
    blocks = []
    for index, start in enumerate(starts):
        end = starts[index + 1] if index + 1 < len(starts) else len(data)
        blocks.append(data[start:end])
    return blocks


# ----------------------------------------------------------------- aggregation

def aggregate(events):
    """Aggregate normalised events into bounded per-rule/host/path counters."""
    totals = {'requests': 0, 'blocked': 0, 'logged': 0, 'methods': {},
              'user_agents': {}, 'rules': {}}
    truncated = 0
    for event in events:
        totals['requests'] += 1
        if event['blocked']:
            totals['blocked'] += 1
        else:
            totals['logged'] += 1
        totals['methods'][event['method']] = totals['methods'].get(event['method'], 0) + 1
        ua = event['user_agent']
        row = totals['user_agents'].setdefault(ua, {'requests': 0, 'blocked': 0})
        row['requests'] += 1
        row['blocked'] += 1 if event['blocked'] else 0
        for rule in event['rules']:
            key = (event['bucket_start'], event['host'], event['path'], rule['rule_id'])
            if key not in totals['rules'] and len(totals['rules']) >= MAX_KEYS:
                truncated += 1
                key = (event['bucket_start'], event['host'], '/__overflow__', rule['rule_id'])
            row = totals['rules'].get(key)
            if row is None:
                totals['rules'][key] = {
                    'bucket_start': event['bucket_start'], 'host': event['host'],
                    'path': event['path'], 'rule_id': rule['rule_id'],
                    'hits': 1, 'blocked': 1 if event['blocked'] else 0,
                    'severity': rule['severity'], 'action': rule['action'],
                    'msg': rule['msg'], 'last_seen': event['ts'],
                    'sample_request_id': event['request_id'],
                }
            else:
                row['hits'] += 1
                row['blocked'] += 1 if event['blocked'] else 0
                row['severity'] = max(row['severity'], rule['severity'])
                if event['ts'] > row['last_seen']:
                    row['last_seen'] = event['ts']
                if event['blocked']:
                    row['action'] = 'blocked'
    return totals, truncated


def _candidate_add(table, kind, event, rule, reason):
    key = (kind, event['host'], event['path'], rule['rule_id'] if rule else '')
    row = table.get(key)
    if row is None:
        table[key] = {
            'kind': kind, 'host': event['host'], 'path': event['path'],
            'rule_id': rule['rule_id'] if rule else None,
            'count': 1, 'method': event['method'],
            'user_agent': event['user_agent'],
            'severity': rule['severity'] if rule else 0,
            'sample_request_id': event['request_id'],
            'reason': reason,
        }
    else:
        row['count'] += 1


def detect_candidates(events, min_count=CANDIDATE_MIN):
    """Classify blocked traffic that looks benign.

    Three independent signals, all derived from the audit log only:

    * ``benign_get_block``: a blocked GET/HEAD with no attack keyword in the
      URI or the matched data (CRS over-blocking a normal query string).
    * ``health_static_block``: the blocked path is a health/ACME/static asset.
    * ``high_volume_user_agent``: one agent got blocked often; scanners are
      excluded because blocking them is the point.
    """
    candidates = {}
    ua_blocked = {}
    ua_benign = {}
    for event in events:
        if not event['blocked']:
            continue
        agent = event['user_agent']
        ua_blocked[agent] = ua_blocked.get(agent, 0) + 1
        if event['method'] in ('GET', 'HEAD') and not event['keyword']:
            ua_benign[agent] = ua_benign.get(agent, 0) + 1
        if _is_scanner(agent):
            continue
        if _is_health_or_static(event['path']):
            for rule in event['rules'] or [None]:
                _candidate_add(candidates, 'health_static_block', event, rule,
                               'Sağlık/ACME/statik yol engellendi; kural bu yolu taramamalı.')
        elif event['method'] in ('GET', 'HEAD') and not event['keyword']:
            for rule in event['rules'] or [None]:
                _candidate_add(candidates, 'benign_get_block', event, rule,
                               'GET/HEAD istekte saldırı imzası yok; kural gürültülü olabilir.')
    for event in events:
        if not event['blocked'] or _is_scanner(event['user_agent']):
            continue
        if ua_blocked.get(event['user_agent'], 0) < UA_MIN_BLOCKED:
            continue
        # An agent that only ever sent attack-shaped requests is an attacker,
        # not a false-positive source; require at least one benign block.
        if not ua_benign.get(event['user_agent'], 0):
            continue
        if _is_health_or_static(event['path']):
            continue
        for rule in event['rules'] or [None]:
            _candidate_add(candidates, 'high_volume_user_agent', event, rule,
                           'Aynı kullanıcı ajanı çok kez engellendi; istemci mi kural mı?')
    result = [row for row in candidates.values() if row['count'] >= min_count]
    result.sort(key=lambda row: (-row['count'], row['host'], row['path']))
    return result[:50]


def summarise(totals, events, truncated, state, run_id, now=None):
    now = now or datetime.now(timezone.utc)
    rules = sorted(totals['rules'].values(),
                   key=lambda row: (-row['hits'], row['rule_id'], row['host']))
    hosts = {}
    for event in events:
        row = hosts.setdefault(event['host'], {'requests': 0, 'blocked': 0})
        row['requests'] += 1
        row['blocked'] += 1 if event['blocked'] else 0
    host_rows = [dict(host=host, **values) for host, values in hosts.items()]
    host_rows.sort(key=lambda row: (-row['blocked'], -row['requests'], row['host']))
    ua_rows = []
    for agent, values in totals['user_agents'].items():
        ua_rows.append({'user_agent': agent, **values})
    ua_rows.sort(key=lambda row: (-row['blocked'], -row['requests'], row['user_agent']))
    times = [event['ts'] for event in events]
    acceptable = sum(1 for event in events if not event['blocked'])
    return {
        'version': 1,
        'run_id': run_id,
        'generated_at': _iso(now),
        'window': {'from': min(times) if times else None,
                   'to': max(times) if times else None,
                   'bucket_seconds': BUCKET_SECONDS},
        'state': {'offset': state.get('offset'), 'inode': state.get('inode'),
                  'size': state.get('size'), 'rotated_at': state.get('rotated_at')},
        'totals': {'requests': totals['requests'], 'blocked': totals['blocked'],
                   'logged': totals['logged'], 'acceptable': acceptable,
                   'methods': totals['methods'], 'truncated_keys': truncated},
        'rules': rules[:MAX_RULES_OUT],
        'hosts': host_rows[:MAX_RULES_OUT],
        'user_agents': ua_rows[:MAX_UA_OUT],
        'candidates': detect_candidates(events),
    }


def scan(log_path=AUDIT_LOG, state_path=None, summary_path=None,
         max_bytes=MAX_READ_BYTES, now=None):
    """One incremental pass. Writes state and summary atomically."""
    now = now or datetime.now(timezone.utc)
    state_path = Path(state_path or os.path.join(STATE_DIR, STATE_FILE))
    summary_path = Path(summary_path or os.path.join(STATE_DIR, SUMMARY_FILE))
    state = load_state(state_path)
    seen = list(state.get('seen_request_ids') or [])
    seen_set = set(seen)
    data, state, meta = read_increment(log_path, state, max_bytes=max_bytes, now=now)
    events = []
    skipped = 0
    for raw in split_blocks(data):
        if len(raw) > MAX_BLOCK_BYTES:
            skipped += 1
            continue
        event = parse_block(raw, now=now)
        if event is None:
            skipped += 1
            continue
        if event['request_id'] in seen_set:
            continue
        seen.append(event['request_id'])
        seen_set.add(event['request_id'])
        if len(events) < MAX_EVENTS:
            events.append(event)
    state['seen_request_ids'] = seen[-SEEN_IDS:]
    digest = hashlib.sha256(('%s:%s:%s' % (state.get('inode'), state.get('offset'),
                                          state.get('size'))).encode()).hexdigest()[:16]
    totals, truncated = aggregate(events)
    payload = summarise(totals, events, truncated, state, digest, now=now)
    payload['skipped_blocks'] = skipped
    payload['read_bytes'] = meta['read_bytes']
    payload['rotated'] = meta['rotated']
    save_state(state_path, state)
    _atomic_write(summary_path, json.dumps(payload, ensure_ascii=False,
                                           sort_keys=True) + '\n', mode=0o640)
    return payload


def turkish_summary(payload):
    totals = payload.get('totals') or {}
    requests = int(totals.get('requests') or 0)
    blocked = int(totals.get('blocked') or 0)
    ratio = ('%.1f%%' % (100.0 * blocked / requests)) if requests else '-'
    candidates = payload.get('candidates') or []
    lines = ['WAF soak özeti (%s)' % (payload.get('generated_at') or '-'),
             'İstek: %d, engellenen: %d (%s), günlük: %d' % (
                 requests, blocked, ratio, int(totals.get('logged') or 0)),
             'Yanlış pozitif adayı: %d' % len(candidates)]
    for row in (payload.get('rules') or [])[:5]:
        lines.append('  kural %s -> %s%s x%d' % (
            row['rule_id'], row['host'], row['path'], int(row['hits'])))
    for row in candidates[:10]:
        lines.append('  aday %s: %s%s kural=%s x%d (%s)' % (
            row['kind'], row['host'], row['path'], row.get('rule_id') or '-',
            int(row['count']), row.get('user_agent') or '-'))
    if payload.get('rotated'):
        lines.append('  not: günlük döndü/kesildi, ofset sıfırlandı.')
    return '\n'.join(lines)


# ------------------------------------------------------------------ exceptions

def validate_host(value):
    host = str(value or '').strip().lower().rstrip('.')
    if not DOMAIN.match(host):
        raise SoakError('Geçersiz ana makine adı')
    return host


def validate_path_regex(value):
    pattern = str(value or '').strip()
    if not 1 <= len(pattern) <= 200:
        raise SoakError('Yol düzeni 1-200 karakter olmalı')
    if PATH_FORBIDDEN.search(pattern):
        raise SoakError('Yol düzeninde yasaklı karakter var')
    if '(?' in pattern:
        raise SoakError('Yol düzeninde ileri düzey grup kullanılamaz')
    if not pattern.startswith('^'):
        pattern = '^' + pattern
    try:
        compiled = re.compile(pattern)
    except re.error as exc:
        raise SoakError('Yol düzeni derlenemedi: %s' % exc) from None
    try:
        broad = bool(compiled.match('/') and compiled.match('/x') and compiled.match('/x/y'))
    except re.error:
        broad = True
    if broad:
        raise SoakError('Yol düzeni tüm yolları kapsıyor; daha dar bir yol verin')
    return pattern


def validate_rule_id(value):
    if value in (None, ''):
        return None
    text = str(value).strip()
    if not text.isdigit() or not 1 <= len(text) <= 10:
        raise SoakError('Kural kimliği sayı olmalı')
    if text in PROTECTED_RULES:
        raise SoakError('Bu kural devre dışı bırakılamaz')
    if EXCEPTION_RULE_BASE <= int(text) < EXCEPTION_RULE_BASE + 100:
        raise SoakError('Bu kural aralığı soak aracına ayrılmıştır')
    return text


def normalize_exceptions(rows, now=None):
    """Validate, filter expired rows and sort for a stable file."""
    now = now or datetime.now(timezone.utc)
    result = []
    for row in rows or []:
        if not isinstance(row, dict) or row.get('active') is False:
            continue
        expires = _parse_ts(row.get('expires_at'))
        if expires is None:
            raise SoakError('Her istisnanın son kullanma tarihi olmalı')
        if expires <= now:
            continue
        reason = str(row.get('reason') or '').strip()
        if not 8 <= len(reason) <= 300:
            raise SoakError('Gerekçe 8-300 karakter olmalı')
        result.append({
            'id': str(row.get('id') or ''),
            'host': validate_host(row.get('host')),
            'path_regex': validate_path_regex(row.get('path_regex')),
            'rule_id': validate_rule_id(row.get('rule_id')),
            'reason': reason,
            'created_by': str(row.get('created_by') or 'unknown')[:64],
            'expires_at': _iso(expires),
        })
    if len(result) > MAX_EXCEPTIONS:
        raise SoakError('Aynı anda en fazla %d istisna etkin olabilir' % MAX_EXCEPTIONS)
    result.sort(key=lambda row: (row['host'], row['path_regex'],
                                 row['rule_id'] or '', row['expires_at']))
    return result


def _host_regex(host):
    return '^' + re.escape(host) + '$'


def render_exceptions(rows, now=None):
    """Render the managed file. Every rule is host + URI scoped and expiring."""
    now = now or datetime.now(timezone.utc)
    entries = normalize_exceptions(rows, now=now)
    lines = [BEGIN,
             '# Generated by cloudpanel-waf-soak. Change via the control API;',
             '# every entry is a phase-1 ctl scoped to one host and one URI prefix.',
             '# SecRuleUpdateTargetById is config-time only, so scoping uses ctl.',
             '# main.conf includes this file after site-modes.conf: a broad',
             '# (rule_id NULL) ctl:ruleEngine=DetectionOnly must override a site',
             '# ctl:ruleEngine=On, while narrow ctl:ruleRemoveById still runs',
             '# before CRS. Expired rows are dropped; nothing is global.']
    for index, row in enumerate(entries):
        rule_number = EXCEPTION_RULE_BASE + index
        action = ('ctl:ruleRemoveById=%s' % row['rule_id'] if row['rule_id']
                  else 'ctl:ruleEngine=DetectionOnly')
        safe_id = re.sub(r'[^A-Za-z0-9_.-]', '', row['id'])[:64] or '-'
        safe_by = re.sub(r'[^A-Za-z0-9_.@-]', '', row['created_by'])[:64] or 'unknown'
        lines.append('')
        lines.append('# id=%s host=%s rule=%s until=%s by=%s reason=%s' % (
            safe_id, row['host'], row['rule_id'] or '-',
            row['expires_at'], safe_by,
            ' '.join(row['reason'].split())[:200]))
        lines.append('SecRule REQUEST_HEADERS:Host "@rx %s" \\' % _host_regex(row['host']))
        lines.append('    "id:%d,phase:1,pass,nolog,chain"' % rule_number)
        lines.append('    SecRule REQUEST_URI "@rx %s" \\' % row['path_regex'])
        lines.append('        "t:none,%s"' % action)
    lines.append('')
    lines.append(END)
    return '\n'.join(lines) + '\n'


class ApplyError(SoakError):
    pass


def _run(runner, argv, **kwargs):
    return runner(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                  check=False, **kwargs)


def apply_exceptions(rows, path=EXCEPTIONS_FILE, nginx=NGINX, reload=True,
                     runner=subprocess.run, now=None, dry_run=False):
    """Write the snippet, run `nginx -t`, roll back on failure, then reload."""
    now = now or datetime.now(timezone.utc)
    content = render_exceptions(rows, now=now)
    path = Path(path)
    try:
        original = path.read_text(encoding='utf-8')
    except OSError as exc:
        if exc.errno not in (errno.ENOENT,):
            raise ApplyError('İstisna dosyası okunamadı') from None
        original = None
    if original == content:
        return {'status': 'unchanged', 'count': content.count('\nSecRule ')}
    if dry_run:
        return {'status': 'dry-run', 'content': content}
    try:
        _atomic_write(path, content, mode=0o640)
    except OSError:
        raise ApplyError('İstisna dosyası yazılamadı') from None
    result = _run(runner, [nginx, '-t'])
    if getattr(result, 'returncode', 1) != 0:
        _restore(path, original)
        raise ApplyError('nginx -t istisna dosyasını reddetti; geri alındı')
    if reload:
        result = _run(runner, [SYSTEMCTL, 'reload', 'nginx'])
        if getattr(result, 'returncode', 1) != 0:
            _restore(path, original)
            raise ApplyError('nginx yeniden yüklenemedi; istisna dosyası geri alındı')
    return {'status': 'changed', 'count': content.count('\nSecRule ')}


def _restore(path, original):
    try:
        if original is None:
            path.unlink()
        else:
            _atomic_write(path, original, mode=0o640)
    except OSError:
        pass


# ------------------------------------------------------------------------- cli

def _summary_path(state_dir):
    return os.path.join(state_dir, SUMMARY_FILE)


def _state_path(state_dir):
    return os.path.join(state_dir, STATE_FILE)


def _read_rows(stream):
    try:
        payload = json.load(stream)
    except ValueError:
        raise SoakError('Geçersiz JSON') from None
    if isinstance(payload, dict):
        payload = payload.get('exceptions')
    if not isinstance(payload, list):
        raise SoakError('İstisna listesi bekleniyordu')
    return payload


def main(argv=None):
    parser = argparse.ArgumentParser(description='WAF soak scanner / CRS exception patcher')
    sub = parser.add_subparsers(dest='action', required=True)

    scan_parser = sub.add_parser('scan')
    scan_parser.add_argument('--log', default=AUDIT_LOG)
    scan_parser.add_argument('--state-dir', default=STATE_DIR)
    scan_parser.add_argument('--max-bytes', type=int, default=MAX_READ_BYTES)
    scan_parser.add_argument('--json', action='store_true')
    scan_parser.add_argument('--quiet', action='store_true')

    summary_parser = sub.add_parser('summary')
    summary_parser.add_argument('--state-dir', default=STATE_DIR)

    apply_parser = sub.add_parser('apply-exceptions')
    apply_parser.add_argument('--file', default='-')
    apply_parser.add_argument('--target', default=EXCEPTIONS_FILE)
    apply_parser.add_argument('--nginx-bin', default=NGINX)
    apply_parser.add_argument('--no-reload', action='store_true')
    apply_parser.add_argument('--dry-run', action='store_true')

    args = parser.parse_args(argv)
    if args.action == 'scan':
        payload = scan(args.log, _state_path(args.state_dir),
                       _summary_path(args.state_dir), max_bytes=args.max_bytes)
        if args.json:
            sys.stdout.write(json.dumps(payload, ensure_ascii=False, sort_keys=True) + '\n')
        elif not args.quiet:
            sys.stdout.write(turkish_summary(payload) + '\n')
        return 0
    if args.action == 'summary':
        try:
            with open(_summary_path(args.state_dir), 'r', encoding='utf-8') as stream:
                payload = json.load(stream)
        except (OSError, ValueError):
            payload = {'version': 1, 'totals': {'requests': 0, 'blocked': 0},
                       'rules': [], 'hosts': [], 'candidates': [],
                       'generated_at': None, 'state': {}}
        sys.stdout.write(json.dumps(payload, ensure_ascii=False, sort_keys=True) + '\n')
        return 0
    if args.action == 'apply-exceptions':
        stream = sys.stdin if args.file == '-' else open(args.file, 'r', encoding='utf-8')
        try:
            rows = _read_rows(stream)
        finally:
            if stream is not sys.stdin:
                stream.close()
        result = apply_exceptions(rows, path=args.target, nginx=args.nginx_bin,
                                  reload=not args.no_reload, dry_run=args.dry_run)
        if args.dry_run:
            sys.stdout.write(result.pop('content'))
        sys.stdout.write(json.dumps(result, sort_keys=True) + '\n')
        return 0
    return 2


if __name__ == '__main__':
    try:
        sys.exit(main())
    except SoakError as exc:
        sys.stderr.write('cloudpanel-waf-soak: %s\n' % exc)
        sys.exit(2)
