"""Daily DNS blocklist (RBL) check of the server's public mail addresses.

`cloudpanel-mail-rbl.timer` runs `mail_rbl.py --once` as controlapi once a
day; the admin "Şimdi kontrol et" button runs the same check through
`POST /admin/mail/rbl/check`. Results land in `mail_rbl_checks` (migration
071) and every listed address opens one `mail_rbl_listed` alert that is
resolved when a later complete check finds it clean.

Spamhaus (and others) refuse queries that arrive through public resolvers and
answer 127.255.255.x instead of NXDOMAIN, so queries go only to the local
Unbound resolver that rspamd uses (ops/mail-server/rspamd-resolver.sh,
127.0.0.1:5335). There is deliberately no fallback to the host resolver: a
"clean" answer from a refused query would be a false all-clear. A 127.255.255.x
answer is recorded as `refused`, never as a listing.

The alert rows are opened/resolved here, so ops/cloudpanel-metrics.py must
not adopt them (its LOAD_OPEN_SQL excludes `mail_rbl_listed`).
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import random
import socket
import struct
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor

RULE = 'mail_rbl_listed'
DEFAULT_RESOLVER = ('127.0.0.1', 5335)
QUERY_TIMEOUT = 3.0
QUERY_TRIES = 2
KEEP_ROWS = 120
MAX_IPS = 4
# name, zone, severity when listed, IPv6 support. SORBS (dnsbl.sorbs.net) was
# shut down in 2024 and is intentionally absent.
ZONES = (
    {'zone': 'zen.spamhaus.org', 'name': 'Spamhaus ZEN', 'severity': 'critical', 'ipv6': True},
    {'zone': 'b.barracudacentral.org', 'name': 'Barracuda', 'severity': 'warning', 'ipv6': False},
    {'zone': 'bl.spamcop.net', 'name': 'SpamCop', 'severity': 'warning', 'ipv6': False},
    {'zone': 'psbl.surriel.com', 'name': 'PSBL', 'severity': 'warning', 'ipv6': False},
)


# ----------------------------------------------------------------- pure parts
def reverse_name(ip, zone):
    """`4.3.2.1.zone` for IPv4, nibble-reversed name for IPv6."""
    address = ipaddress.ip_address(str(ip))
    if address.version == 4:
        return '.'.join(reversed(str(address).split('.'))) + '.' + zone
    nibbles = address.exploded.replace(':', '')
    return '.'.join(reversed(nibbles)) + '.' + zone


def build_query(name, query_id=None):
    """A recursive DNS query packet for `name IN A`."""
    query_id = random.randint(0, 0xffff) if query_id is None else query_id
    header = struct.pack('!HHHHHH', query_id, 0x0100, 1, 0, 0, 0)
    labels = b''
    for label in name.rstrip('.').split('.'):
        raw = label.encode('ascii')
        if not raw or len(raw) > 63:
            raise ValueError('invalid DNS label')
        labels += bytes([len(raw)]) + raw
    return header + labels + b'\x00' + struct.pack('!HH', 1, 1)


def _skip_name(data, offset):
    for _ in range(128):
        if offset >= len(data):
            raise ValueError('truncated name')
        length = data[offset]
        if length & 0xc0 == 0xc0:
            return offset + 2
        if length == 0:
            return offset + 1
        offset += 1 + length
    raise ValueError('name too long')


def parse_response(data, query_id=None):
    """(rcode, [IPv4 strings]) of a DNS response; raises ValueError if malformed."""
    if len(data) < 12:
        raise ValueError('short response')
    ident, flags, qdcount, ancount, _ns, _ar = struct.unpack('!HHHHHH', data[:12])
    if query_id is not None and ident != query_id:
        raise ValueError('id mismatch')
    if not flags & 0x8000:
        raise ValueError('not a response')
    rcode = flags & 0x000f
    offset = 12
    for _ in range(qdcount):
        offset = _skip_name(data, offset) + 4
    addresses = []
    for _ in range(ancount):
        offset = _skip_name(data, offset)
        if offset + 10 > len(data):
            raise ValueError('truncated record')
        rtype, rclass, _ttl, rdlength = struct.unpack('!HHIH', data[offset:offset + 10])
        offset += 10
        rdata = data[offset:offset + rdlength]
        offset += rdlength
        if rtype == 1 and rclass == 1 and len(rdata) == 4:
            addresses.append(socket.inet_ntoa(rdata))
    return rcode, addresses


def interpret_answer(rcode, addresses):
    """listed / clean / refused / error for one DNSBL answer.

    127.255.255.x is a Spamhaus-style "query refused" code (public resolver,
    rate limit, typo), never a listing; an answer outside 127/8 is a hijacked
    or wildcarding resolver and also not a listing.
    """
    if rcode == 3:
        return 'clean'
    if rcode != 0:
        return 'error'
    if not addresses:
        return 'clean'
    codes = []
    for value in addresses:
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            return 'error'
        if address in ipaddress.ip_network('127.255.255.0/24'):
            return 'refused'
        if address not in ipaddress.ip_network('127.0.0.0/8'):
            return 'error'
        codes.append(value)
    return 'listed' if codes else 'clean'


def public_ips(text):
    """Global unicast addresses from `hostname -I`, IPv4 first, bounded."""
    found = []
    for token in str(text or '').split():
        try:
            address = ipaddress.ip_address(token.split('%', 1)[0])
        except ValueError:
            continue
        if address.is_global and str(address) not in found:
            found.append(str(address))
    found.sort(key=lambda value: (ipaddress.ip_address(value).version, value))
    return found[:MAX_IPS]


def summarize(results):
    """Overall status and listings per IP from the per-zone results."""
    by_ip = {}
    for row in results:
        entry = by_ip.setdefault(row['ip'], {'ip': row['ip'], 'listed': [], 'complete': True})
        if row['result'] == 'listed':
            entry['listed'].append(row['zone'])
        elif row['result'] in ('refused', 'error'):
            entry['complete'] = False
    listed = sum(len(item['listed']) for item in by_ip.values())
    answered = [row for row in results if row['result'] in ('listed', 'clean')]
    if listed:
        status = 'listed'
    elif not results or not answered:
        status = 'error'
    elif len(answered) < len(results):
        status = 'partial'
    else:
        status = 'clean'
    return status, listed, list(by_ip.values())


def severity_for(listed_zones):
    critical = {zone['zone'] for zone in ZONES if zone['severity'] == 'critical'}
    if len(listed_zones) >= 2 or any(zone in critical for zone in listed_zones):
        return 'critical'
    return 'warning'


def fingerprint(ip):
    return hashlib.sha256((RULE + ':' + str(ip)).encode()).hexdigest()[:16]


# --------------------------------------------------------------- side effects
def resolver_address():
    raw = os.environ.get('CONTROL_RBL_RESOLVER', '')
    if raw:
        host, _, port = raw.rpartition(':')
        try:
            return host or '127.0.0.1', int(port)
        except ValueError:
            pass
    return DEFAULT_RESOLVER


def query(name, resolver=None, timeout=QUERY_TIMEOUT, tries=QUERY_TRIES):
    resolver = resolver or resolver_address()
    last = None
    for _ in range(tries):
        query_id = random.randint(0, 0xffff)
        packet = build_query(name, query_id)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            try:
                sock.sendto(packet, resolver)
                data, _addr = sock.recvfrom(4096)
                return parse_response(data, query_id)
            except (OSError, ValueError) as error:
                last = error
    raise OSError(str(last or 'no answer'))


def detect_ips():
    override = os.environ.get('CONTROL_RBL_IPS', '').replace(',', ' ').strip()
    if override:
        return public_ips(override)
    try:
        out = subprocess.run(['hostname', '-I'], capture_output=True, text=True,
                             timeout=10, check=False).stdout
    except (OSError, subprocess.SubprocessError):
        return []
    return public_ips(out)


def check(ips=None, zones=ZONES, resolver=None, lookup=None):
    """Run every (ip, zone) lookup in parallel; returns the stored payload."""
    ips = detect_ips() if ips is None else list(ips)
    lookup = lookup or (lambda name: query(name, resolver))
    jobs = []
    for ip in ips:
        version = ipaddress.ip_address(ip).version
        for zone in zones:
            if version == 6 and not zone.get('ipv6'):
                continue
            jobs.append((ip, zone))

    def one(job):
        ip, zone = job
        try:
            rcode, addresses = lookup(reverse_name(ip, zone['zone']))
            result = interpret_answer(rcode, addresses)
        except OSError:
            rcode, addresses, result = None, [], 'error'
        return {'ip': ip, 'zone': zone['zone'], 'name': zone['name'], 'result': result,
                'codes': addresses[:4] if result == 'listed' else []}

    with ThreadPoolExecutor(max_workers=8) as pool:
        results = list(pool.map(one, jobs))
    status, listed, per_ip = summarize(results)
    error = None
    if not ips:
        error = 'no_public_ip'
    elif status == 'error':
        error = 'resolver_unavailable' if all(row['result'] == 'error' for row in results) \
            else 'refused'
    return {'status': status, 'listed': listed, 'ips': ips, 'results': results,
            'per_ip': per_ip, 'error': error}


def sync_alerts(db, outcome):
    """Open/refresh one alert per listed IP; resolve an IP's alert only after
    a complete answer set without listings. Returns opened fingerprints."""
    opened = []
    seen = set()
    for item in outcome.get('per_ip') or []:
        ip = item['ip']
        fp = fingerprint(ip)
        seen.add(fp)
        current = db.execute("SELECT id FROM alerts WHERE fingerprint=%s AND status<>'resolved'",
                             (fp,)).fetchone()
        if item['listed']:
            names = [zone['name'] for zone in ZONES if zone['zone'] in item['listed']]
            severity = severity_for(item['listed'])
            summary = ('Sunucu IP adresi kara listede: %s (%s)' % (ip, ', '.join(names)))[:300]
            detail = json.dumps({'ip': ip, 'zones': item['listed']})
            if current:
                db.execute("UPDATE alerts SET summary=%s,detail=%s::jsonb,severity=%s,value=%s,"
                           'last_seen=now(),repeat_count=repeat_count+1 WHERE id=%s',
                           (summary, detail, severity, len(item['listed']), current['id']))
            else:
                db.execute('INSERT INTO alerts(fingerprint,rule,severity,scope,summary,detail,'
                           "value,threshold) VALUES(%s,%s,%s,'host',%s,%s::jsonb,%s,1)",
                           (fp, RULE, severity, summary, detail, len(item['listed'])))
                opened.append(fp)
        elif current and item['complete']:
            db.execute("UPDATE alerts SET status='resolved',resolved_at=now(),last_seen=now()"
                       ' WHERE id=%s', (current['id'],))
    # An address that is no longer the server's (re-IP) cannot be re-checked:
    # its open alert is resolved when a complete check of the new set ran.
    if outcome.get('status') in ('clean', 'listed') and outcome.get('ips'):
        for row in db.execute("SELECT id,fingerprint FROM alerts WHERE rule=%s AND status<>'resolved'",
                              (RULE,)).fetchall():
            if row['fingerprint'] not in seen:
                db.execute("UPDATE alerts SET status='resolved',resolved_at=now(),last_seen=now()"
                           ' WHERE id=%s', (row['id'],))
    return opened


def store(db, outcome, trigger='timer'):
    row = db.execute(
        'INSERT INTO mail_rbl_checks(trigger,status,ips,results,listed,error)'
        ' VALUES(%s,%s,%s::jsonb,%s::jsonb,%s,%s) RETURNING id,checked_at',
        (trigger, outcome['status'], json.dumps(outcome['ips']),
         json.dumps(outcome['results']), int(outcome['listed']),
         outcome.get('error'))).fetchone()
    db.execute('DELETE FROM mail_rbl_checks WHERE id NOT IN '
               '(SELECT id FROM mail_rbl_checks ORDER BY checked_at DESC LIMIT %s)', (KEEP_ROWS,))
    return row


def run_check(db, trigger='timer', checker=None):
    outcome = (checker or check)()
    row = store(db, outcome, trigger)
    sync_alerts(db, outcome)
    return dict(outcome, id=row['id'] if row else None,
                checked_at=row['checked_at'] if row else None, trigger=trigger)


def latest(db):
    row = db.execute('SELECT * FROM mail_rbl_checks ORDER BY checked_at DESC LIMIT 1').fetchone()
    if not row:
        return None
    results = row['results'] if isinstance(row['results'], list) else json.loads(row['results'] or '[]')
    ips = row['ips'] if isinstance(row['ips'], list) else json.loads(row['ips'] or '[]')
    _status, _listed, per_ip = summarize(results)
    return {'id': row['id'], 'checked_at': row['checked_at'], 'trigger': row['trigger'],
            'status': row['status'], 'listed': row['listed'], 'error': row['error'],
            'ips': ips, 'results': results, 'per_ip': per_ip}


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv != ['--once']:
        print('usage: mail_rbl.py --once', file=sys.stderr)
        return 2
    sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
    from database import connect
    with connect() as db:
        result = run_check(db, 'timer')
    print(json.dumps({'status': result['status'], 'listed': result['listed'],
                      'ips': len(result['ips']), 'error': result.get('error')}))
    return 0


if __name__ == '__main__':
    sys.exit(main())
