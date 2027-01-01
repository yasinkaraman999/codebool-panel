"""Per-domain log viewer API (subscription-scoped, root-helper backed).

The control API never reads a log file itself. ``install_logs`` mounts four
read-only routes that validate the caller against the subscription domain
authority, then call the root-owned ``cloudpanel-logreader`` helper with the
*hostname and site id from the database row* — never a caller-supplied path.

Guarantees:

* RBAC: superadmin sees every domain, a reseller sees domains of its
  subscriptions, a customer sees only its own subscription's domains. A
  foreign or malformed id answers 404 (no existence leak).
* The helper allow-lists paths below ``/home/<user>/logs/{nginx,php}`` and
  redacts Authorization/Cookie headers and password/token query parameters
  before data leaves root; this module re-applies the same redaction.
* Reads are bounded (1 MiB window, max 500 returned lines, 8 KiB per line);
  downloads are capped at 50 MiB and audited in ``subscription_events``.
* Every route has a per-user sliding-window rate limit.

Integration: ``install_logs(app, connect, authenticate, visible_site)``.
"""
from __future__ import annotations

import ipaddress
import json
import os
import re
import subprocess
import time
from datetime import datetime
from pathlib import Path
from uuid import UUID

from fastapi import Depends, HTTPException, Query
from fastapi.responses import FileResponse
from starlette.background import BackgroundTask

HELPER = os.environ.get('CLOUDPANEL_LOGREADER',
                        '/usr/local/sbin/cloudpanel-logreader')
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'}
SPOOL_ROOT = '/var/lib/cloudpanel-control/log-spool'
SOURCES = ('access', 'error', 'php', 'app')
# ``mail`` exists in the root helper but is not a readable log source here, so
# it is not advertised in ``sources`` (never offer a tab that cannot load).
ALL_SOURCES = SOURCES
LABELS = {'access': 'Nginx erişim', 'error': 'Nginx hata',
          'php': 'PHP-FPM', 'app': 'Uygulama (konteyner)', 'mail': 'Posta'}
LEVELS = ('all', 'debug', 'info', 'warn', 'error')
MAX_LINES = 500
MAX_DOWNLOAD = 50 * 1024 * 1024
MAX_RAW = 8192
MAX_Q = 200
UUID_RE = re.compile(
    r'^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$')
CURSOR_RE = re.compile(r'^\d{1,20}:\d{1,20}$')
OFFSET_RE = re.compile(r'^\d{1,20}$')
SPOOL_RE = re.compile(
    r'^/var/lib/cloudpanel-control/log-spool/[A-Za-z0-9._-]{1,120}$')

REDACTIONS = (
    (re.compile(r'(?i)\b(authorization|proxy-authorization)\s*:\s*'
                r'(?:bearer\s+|basic\s+)?[^\s"\',;]+'), r'\1: [redacted]'),
    (re.compile(r'(?i)\b(set-cookie|cookie)\s*:\s*[^\r\n"\']+'),
     r'\1: [redacted]'),
    (re.compile(r'(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]{8,}'), r'\1 [redacted]'),
    # Same parser as the root helper (keep the two lists identical): a bracket
    # or a redaction marker must never make a later rule swallow the rest of
    # the line, and quoted values may contain spaces.
    (re.compile(r'(?i)\b(password|passwd|pwd|pass|token|api[_-]?key|'
                r'secret|access[_-]?token|refresh[_-]?token)='
                r'([^&\s"\'<>;]+)'),
     r'\1=[redacted]'),
    (re.compile(r'(?i)(["\']?(?:password|passwd|pwd|pass|token|secret|'
                r'api[_-]?key|access[_-]?token|refresh[_-]?token)["\']?'
                r'\s*[:=]\s*)'
                r'(?:"(?!\[redacted\])[^"]{1,}"|\'(?!\[redacted\])[^\']{1,}\''
                r'|(?!\[redacted\])[^\s"\'<>\[\]}{;,&]{3,}'
                r'|["\'][^\s"\'<>\[\]}{;,&]{1,})'),
     r'\1[redacted]'),
)

ERROR_CODES = {
    'hostname': (503, 'Log kaynağı yapılandırılamadı'),
    'site': (503, 'Log kaynağı yapılandırılamadı'),
    'path': (503, 'Log yolu güvenli değil'),
    'internal': (503, 'Log okunamadı; yönetici sunucuyu kontrol etmeli'),
    'missing': (404, 'Bu kaynak için log dosyası yok'),
    'too_large': (413, 'Log dosyası 50 MiB sınırını aşıyor'),
}


def redact(text):
    value = str(text or '').replace('\x00', '')
    for pattern, replacement in REDACTIONS:
        value = pattern.sub(replacement, value)
    return value


ACCESS_LINE = re.compile(
    r'^(\S+) \S+ \S+ \[[^\]]*\] "([^"]{0,2048})" \d{3} ')
ERROR_CLIENT = re.compile(r'[ ,]client: ([0-9A-Fa-f:.]{2,45})[ ,]')
ERROR_REQUEST = re.compile(r'[ ,]request: "([^"]{1,2048})"')
MAX_REQUEST = 1024


def _ip(value):
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        return None


def parse_line_fields(raw):
    """Pull ``ip`` and ``request`` out of an already-redacted log line.

    Understands the nginx combined access format and the ``client:`` /
    ``request:`` fragments of nginx error lines. Only text already present in
    ``raw`` is returned; anything that does not parse yields ``None``.
    """
    text = str(raw or '')
    match = ACCESS_LINE.match(text)
    if match:
        request = match.group(2).strip()
        return {'ip': _ip(match.group(1)),
                'request': request[:MAX_REQUEST] if request and request != '-' else None}
    client = ERROR_CLIENT.search(text)
    request = ERROR_REQUEST.search(text)
    return {'ip': _ip(client.group(1)) if client else None,
            'request': request.group(1).strip()[:MAX_REQUEST] if request else None}


def clean_entry(entry):
    """Defence in depth: the API normalises and re-redacts helper output."""
    data = entry if isinstance(entry, dict) else {}
    level = str(data.get('level') or 'info').lower()
    if level not in ('debug', 'info', 'warn', 'error'):
        level = 'info'
    try:
        status = int(data.get('status')) if data.get('status') is not None else None
    except (TypeError, ValueError):
        status = None
    if status is not None and not 100 <= status <= 599:
        status = None
    ts = data.get('ts')
    if not isinstance(ts, str):
        ts = None
    size = data.get('bytes')
    if isinstance(size, bool) or not isinstance(size, int) or size < 0:
        size = None
    raw = redact(data.get('raw'))
    fields = parse_line_fields(raw)
    if len(raw) > MAX_RAW:
        raw = raw[:MAX_RAW] + '…[truncated]'
    return {'ts': ts, 'level': level, 'status': status, 'bytes': size,
            'ip': fields['ip'], 'request': fields['request'], 'raw': raw}


class RateLimiter:
    """Small in-memory sliding window; one process, one dict."""

    def __init__(self, limits, window=60, clock=time.monotonic):
        self.limits = dict(limits)
        self.window = window
        self.clock = clock
        self.hits = {}

    def take(self, key, action):
        limit = int(self.limits.get(action) or 0)
        if limit <= 0:
            return
        now = self.clock()
        bucket = self.hits.setdefault((key, action), [])
        while bucket and now - bucket[0] > self.window:
            bucket.pop(0)
        if len(bucket) >= limit:
            raise HTTPException(429, 'Çok sık istek; biraz sonra tekrar deneyin')
        bucket.append(now)


def _scope(user):
    if user.get('role') == 'superadmin' or user.get('legacy'):
        return 'TRUE', ()
    if user.get('role') == 'reseller':
        return 'sub.reseller_id=%s', (user.get('id'),)
    return 'sub.owner_user_id=%s', (user.get('id'),)


def default_load_domain(connect, user, domain_id):
    if not UUID_RE.match(str(domain_id or '')):
        raise HTTPException(404, 'Alan adı bulunamadı')
    where, params = _scope(user)
    with connect() as db:
        row = db.execute(
            'SELECT d.id AS domain_id,d.hostname,d.kind,d.site_id,'
            ' d.subscription_id,sub.owner_user_id,sub.reseller_id,'
            ' sub.status AS subscription_status,s.domain AS site_domain,'
            ' s.runtime AS site_runtime'
            ' FROM domains d JOIN subscriptions sub ON sub.id=d.subscription_id'
            ' LEFT JOIN sites s ON s.id=d.site_id'
            " WHERE d.id=%s AND d.status<>'deleted' AND sub.status<>'deleted'"
            ' AND (' + where + ')', (str(domain_id), *params)).fetchone()
    if not row:
        raise HTTPException(404, 'Alan adı bulunamadı')
    return row


def invoke_helper(action, payload, timeout=30):
    try:
        result = subprocess.run(
            ['/usr/bin/sudo', '-n', HELPER, action],
            input=json.dumps(payload).encode(), capture_output=True,
            timeout=timeout, check=False, env=ENV)
    except (OSError, subprocess.SubprocessError):
        raise RuntimeError('log reader helper unavailable') from None
    try:
        data = json.loads(result.stdout or b'{}')
    except (ValueError, TypeError):
        raise RuntimeError('log reader helper returned invalid JSON') from None
    if not isinstance(data, dict):
        raise RuntimeError('log reader helper returned invalid JSON')
    return data


def _datetime(value):
    try:
        return datetime.strptime(str(value), '%Y-%m-%d')
    except (TypeError, ValueError):
        raise HTTPException(422, 'Tarih geçersiz') from None


def install_logs(app, connect, authenticate, visible_site, helper=None,
                 load_domain=None, audit=None, limiter=None):
    """Mount the per-domain logs surface. ``app.py`` wiring is out of scope."""
    call = helper or invoke_helper
    base_load = load_domain or (lambda user, domain_id: default_load_domain(
        connect, user, domain_id))

    def load(user, domain_id):
        """Scope by subscription (SQL) *and* by the shared site visibility rule."""
        row = base_load(user, domain_id)
        if visible_site is not None and not visible_site(user, {
                'owner_id': row.get('owner_user_id'),
                'reseller_id': row.get('reseller_id')}):
            raise HTTPException(404, 'Alan adı bulunamadı')
        return row

    limiter = limiter or RateLimiter(
        {'sources': 60, 'read': 120, 'tail': 240, 'download': 6})

    def helper_data(action, payload, timeout=30):
        try:
            data = call(action, payload, timeout) if helper is None else call(
                action, payload)
        except HTTPException:
            raise
        except Exception:  # noqa: BLE001 - helper faults stay opaque
            raise HTTPException(
                503, 'Log okuyucu yanıt vermedi; yönetici sunucuyu kontrol etmeli'
            ) from None
        if not isinstance(data, dict):
            raise HTTPException(503, 'Log okuyucu geçersiz yanıt verdi')
        if data.get('status') == 'error':
            code = str(data.get('code') or 'internal')
            status, message = ERROR_CODES.get(code, ERROR_CODES['internal'])
            raise HTTPException(status, message)
        return data

    def payload_for(row, **extra):
        data = {'hostname': row.get('hostname'), 'site_id': row.get('site_id')}
        data.update(extra)
        return data

    def audit_download(row, user, source, date, size, name):
        detail = {'source': source, 'date': date, 'bytes': int(size or 0),
                  'name': str(name or '')[:120]}
        if audit is not None:
            audit(row, user, 'logs.download', detail)
            return
        raw = json.dumps(detail, ensure_ascii=True, separators=(',', ':'))
        with connect() as db:
            db.execute(
                'INSERT INTO subscription_events(subscription_id,domain_id,'
                ' actor_id,event,detail) VALUES(%s,%s,%s,%s,%s::jsonb)',
                (row.get('subscription_id'), row.get('domain_id'),
                 (user or {}).get('id'), 'logs.download', raw))

    @app.get('/domains/{domain_id}/logs/sources')
    def log_sources(domain_id: str, user=Depends(authenticate)):
        limiter.take(user.get('id'), 'sources')
        row = load(user, domain_id)
        if not row.get('site_id'):
            return {'domain': row.get('hostname'), 'sources': [
                {'id': key, 'label': LABELS[key], 'available': False,
                 'size': 0, 'rotated': []} for key in ALL_SOURCES]}
        data = helper_data('sources', payload_for(row))
        listed = {item.get('id'): item for item in data.get('sources') or []
                  if isinstance(item, dict)}
        out = []
        for key in ALL_SOURCES:
            item = listed.get(key) or {}
            out.append({
                'id': key,
                'label': LABELS[key],
                'available': bool(item.get('available')),
                'size': int(item.get('size') or 0),
                'rotated': [str(value) for value in item.get('rotated') or []
                            if isinstance(value, str)][:14],
            })
        return {'domain': row.get('hostname'), 'sources': out}

    @app.get('/domains/{domain_id}/logs')
    def read_logs(domain_id: str,
                  source: str = Query('access', pattern='^(access|error|php|app)$'),
                  lines: int = Query(200, ge=1, le=MAX_LINES),
                  q: str = Query('', max_length=MAX_Q),
                  level: str = Query('all', pattern='^(all|debug|info|warn|error)$'),
                  cursor: str | None = Query(None, pattern=r'^\d{1,20}$'),
                  user=Depends(authenticate)):
        limiter.take(user.get('id'), 'read')
        row = load(user, domain_id)
        if not row.get('site_id'):
            raise HTTPException(404, 'Bu alan adının çalışma zamanı yok')
        data = helper_data('read', payload_for(
            row, source=source, lines=lines, q=q, level=level, cursor=cursor))
        return {
            'domain': row.get('hostname'),
            'source': source,
            'entries': [clean_entry(entry)
                        for entry in data.get('entries') or []][-lines:],
            'next_cursor': data.get('cursor'),
            'truncated': bool(data.get('truncated')),
            'limits': {'lines': MAX_LINES, 'window_bytes': 1024 * 1024},
        }

    @app.get('/domains/{domain_id}/logs/tail')
    def tail_logs(domain_id: str,
                  source: str = Query('access', pattern='^(access|error|php|app)$'),
                  cursor: str | None = Query(None, pattern=r'^\d{1,20}:\d{1,20}$'),
                  lines: int = Query(200, ge=1, le=MAX_LINES),
                  q: str = Query('', max_length=MAX_Q),
                  level: str = Query('all', pattern='^(all|debug|info|warn|error)$'),
                  user=Depends(authenticate)):
        limiter.take(user.get('id'), 'tail')
        row = load(user, domain_id)
        if not row.get('site_id'):
            raise HTTPException(404, 'Bu alan adının çalışma zamanı yok')
        data = helper_data('tail', payload_for(
            row, source=source, cursor=cursor, lines=lines, q=q, level=level))
        return {
            'domain': row.get('hostname'),
            'source': source,
            'entries': [clean_entry(entry)
                        for entry in data.get('entries') or []][-lines:],
            'cursor': data.get('cursor') or '',
            'rotated': bool(data.get('rotated')),
            'truncated': bool(data.get('truncated')),
        }

    @app.get('/domains/{domain_id}/logs/download')
    def download_log(domain_id: str,
                     source: str = Query('access',
                                         pattern='^(access|error|php|app)$'),
                     date: str | None = Query(None, pattern=r'^\d{4}-\d{2}-\d{2}$'),
                     user=Depends(authenticate)):
        limiter.take(user.get('id'), 'download')
        row = load(user, domain_id)
        if not row.get('site_id'):
            raise HTTPException(404, 'Bu alan adının çalışma zamanı yok')
        if date:
            _datetime(date)
        data = helper_data('download', payload_for(
            row, source=source, date=date), timeout=120)
        spool = str(data.get('spool') or '')
        if not SPOOL_RE.match(spool):
            raise HTTPException(503, 'İndirme dosyası güvenli değil')
        path = Path(spool)
        try:
            info = path.lstat()
        except OSError:
            raise HTTPException(404, 'İndirilecek log dosyası yok') from None
        if path.is_symlink() or not path.is_file():
            raise HTTPException(503, 'İndirme dosyası güvenli değil')
        if info.st_size > MAX_DOWNLOAD:
            raise HTTPException(413, 'Log dosyası 50 MiB sınırını aşıyor')
        name = str(data.get('name') or '')
        safe = re.sub(r'[^A-Za-z0-9._-]', '_', name)[:120] or 'log.txt'
        if not safe.endswith('.log') and not safe.endswith('.txt'):
            safe += '.log'
        audit_download(row, user, source, date, info.st_size, safe)

        def cleanup():
            try:
                path.unlink()
            except OSError:
                pass

        return FileResponse(path, media_type='text/plain; charset=utf-8',
                            filename=safe, background=BackgroundTask(cleanup))

    return call


# ``UUID`` is imported for callers' convenience (route ids stay strings so a
# malformed id answers 404, not FastAPI's 422).
__all__ = ['install_logs', 'RateLimiter', 'clean_entry', 'redact',
           'parse_line_fields', 'UUID']
