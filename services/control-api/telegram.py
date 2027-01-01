"""Telegram channel for operator notifications (in addition to e-mail).

Design rules
------------
* The bot token lives only in ``/etc/cloudpanel-control/telegram.env``
  (mode 0600, owner controlapi, written by the root helper
  ``cloudpanel-telegram-secret``). It is never stored in PostgreSQL, never
  returned by an API (at most "kayıtlı" + the last 4 characters), never logged
  and never part of an error message: the request URL contains it, so no URL,
  exception text or response header from the HTTP layer is ever surfaced.
* :func:`run` is called from the same oneshot timer as the mailer
  (cloudpanel-mailer, every 30 s). It turns durable state (alerts, backup runs)
  into ``telegram_outbox`` rows with stable idempotency keys (UNIQUE), then
  delivers due rows. Restarts and overlapping runs never double-send.
* Delivery: HTTPS POST to api.telegram.org, plain text (no parse mode, so no
  markup injection), 10 s timeout, redirects refused, proxies ignored.
  Transient failures (network, 5xx) retry with exponential backoff; 429 honours
  ``retry_after``; any other 4xx stops. At most RATE_PER_MINUTE messages per
  minute: extra due messages are collapsed into one summary message.
"""
from __future__ import annotations

import json
import logging
import os
import re
import socket
import ssl
import stat
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

log = logging.getLogger('cloudpanel.telegram')

DEFAULT_ENV_PATH = '/etc/cloudpanel-control/telegram.env'
ENV_KEY = 'TELEGRAM_BOT_TOKEN'
TOKEN_RE = re.compile(r'^\d{5,12}:[A-Za-z0-9_-]{30,64}$')
CHAT_RE = re.compile(r'^(-?\d{1,20}|@[A-Za-z][A-Za-z0-9_]{4,31})$')
# Anything token-shaped (with or without the "bot" URL prefix) is redacted.
TOKEN_SHAPE = re.compile(r'(?:bot)?\d{5,12}:[A-Za-z0-9_-]{20,}')
CONTROL_RE = re.compile(r'[\x00-\x1f\x7f]')
API_HOST = 'api.telegram.org'
TIMEOUT = 10.0
RATE_PER_MINUTE = 20
MAX_ATTEMPTS = 6
BACKOFF_BASE = 30
MAX_BACKOFF = 1800
MAX_RETRY_AFTER = 3600
CLAIM_LIMIT = 500
STALE_SENDING_MINUTES = 10
ALERT_WINDOW = timedelta(minutes=15)
BACKUP_WINDOW = timedelta(hours=24)
BACKUP_STALE_HOURS = 26
MAX_TEXT = 4096
DISK_RULES = ('disk_used', 'disk_forecast')
# Stop the batch (the rest would fail the same way) and retry later.
BATCH_STOP_STATUSES = (401, 403, 404)

# key -> (label, description, default)
EVENTS = {
    'critical': ('Kritik uyarılar',
                 'Servis çöktü, site yanıt vermiyor (site_down) ve diğer kritik izleme uyarıları.', True),
    'resolved': ('Kritik uyarı çözüldü',
                 'Telegram’a bildirilmiş kritik bir uyarı kapandığında kısa "✅ Çözüldü" mesajı.', False),
    'disk': ('Disk dolmak üzere', 'Sunucu diski uyarı (%85) veya kritik (%95) eşiğini geçtiğinde.', True),
    'backup': ('Yedek başarısız / yedek eski',
               'Yedek hata verdiğinde veya son başarılı yedek 26 saatten eskiyse (günde bir).', True),
    'login': ('Yönetici ve SSH girişleri',
              'Panele yönetici hesabıyla ya da sunucuya SSH ile girildiğinde (aynı adres için günde bir).', True),
    'waf': ('WAF yanlış pozitif artışı', 'Engelleme oranı eşiği aştığında.', True),
}
# Kept first when the flood limit collapses messages.
PRIORITY = {'critical': 0, 'disk': 1, 'backup': 2, 'login': 3, 'waf': 4, 'resolved': 5, 'summary': 6}


class TelegramConfigError(Exception):
    """Configuration failure whose ``code`` is safe to expose."""

    def __init__(self, code):
        super().__init__(code)
        self.code = code


# ------------------------------------------------------------------ validation

def valid_token(value):
    return isinstance(value, str) and bool(TOKEN_RE.fullmatch(value))


def normalize_chat_id(value):
    """Return the canonical chat id or raise ValueError."""
    value = (value or '').strip()
    if not CHAT_RE.fullmatch(value):
        raise ValueError('invalid_chat_id')
    return value


def redact(value, token=None, limit=200):
    """Bounded, single-line text with every token-shaped string removed."""
    text = str(value or '')
    if token:
        text = text.replace(token, '***')
    text = TOKEN_SHAPE.sub('***', text)
    text = re.sub(r'https?://\S+', '<url>', text)
    text = CONTROL_RE.sub(' ', text).strip()
    return text[:limit]


# --------------------------------------------------------------------- secret

def env_path(path=None):
    return Path(path or os.getenv('CONTROL_TELEGRAM_ENV') or DEFAULT_ENV_PATH)


def load_token(path=None):
    """Read the 0600 token file. Never log or echo its contents."""
    path = env_path(path)
    try:
        info = path.stat()
    except FileNotFoundError:
        raise TelegramConfigError('token_missing') from None
    except OSError:
        raise TelegramConfigError('token_unreadable') from None
    if stat.S_IMODE(info.st_mode) != 0o600:
        raise TelegramConfigError('token_permissions')
    if info.st_uid not in (os.geteuid(), 0):
        raise TelegramConfigError('token_owner')
    try:
        raw = path.read_text(encoding='utf-8')
    except OSError:
        raise TelegramConfigError('token_unreadable') from None
    token = None
    for line in raw.splitlines():
        key, _, value = line.strip().partition('=')
        if key.strip() == ENV_KEY:
            token = value.strip().strip('"').strip("'")
    if not token:
        raise TelegramConfigError('token_missing')
    if not valid_token(token):
        raise TelegramConfigError('token_invalid')
    return token


def token_status(path=None):
    """Public status: never more than "set" and the last four characters."""
    try:
        token = load_token(path)
    except TelegramConfigError as exc:
        return {'token_set': False, 'token_hint': None, 'code': exc.code}
    hint = '…' + token[-4:]
    del token
    return {'token_set': True, 'token_hint': hint, 'code': None}


# ----------------------------------------------------------------------- HTTP

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        return None  # urllib then raises HTTPError(3xx); handled below


def http_send(token, chat_id, text, timeout=TIMEOUT):
    """POST one sendMessage call. Returns a dict that never contains the token
    or the URL: ``{'ok', 'status', 'retry_after', 'description'}``."""
    body = json.dumps({'chat_id': chat_id, 'text': text,
                       'link_preview_options': {'is_disabled': True}}).encode('utf-8')
    request = urllib.request.Request(
        'https://%s/bot%s/sendMessage' % (API_HOST, token), data=body, method='POST',
        headers={'Content-Type': 'application/json', 'User-Agent': 'katman-panel'})
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), _NoRedirect(),
        urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    raw = b''
    try:
        with opener.open(request, timeout=timeout) as response:
            status = response.status
            raw = response.read(65536)
    except urllib.error.HTTPError as exc:
        status = exc.code
        try:
            raw = exc.read(65536) or b''
        except Exception:  # noqa: BLE001
            raw = b''
    except Exception as exc:  # noqa: BLE001 - URLError/timeout/TLS: class name only
        reason = getattr(exc, 'reason', exc)
        return {'ok': False, 'status': None, 'retry_after': None,
                'description': 'network: ' + reason.__class__.__name__}
    finally:
        del request
    return parse_response(status, raw, token)


def parse_response(status, raw, token=None):
    try:
        data = json.loads(raw.decode('utf-8', 'replace')) if raw else {}
    except ValueError:
        data = {}
    if not isinstance(data, dict):
        data = {}
    params = data.get('parameters') if isinstance(data.get('parameters'), dict) else {}
    retry_after = params.get('retry_after')
    try:
        retry_after = int(retry_after) if retry_after is not None else None
    except (TypeError, ValueError):
        retry_after = None
    ok = bool(data.get('ok')) and status == 200
    description = data.get('description') or ('' if ok else 'HTTP %s' % status)
    return {'ok': ok, 'status': status, 'retry_after': retry_after,
            'description': redact(description, token)}


def classify(result, attempts):
    """Map a send result to ``(outcome, delay_seconds, error)``.

    ``attempts`` counts this attempt. outcome is sent | retry | failed."""
    status = result.get('status')
    if result.get('ok'):
        return 'sent', 0, None
    error = redact('%s: %s' % (status or 'network', result.get('description') or ''), limit=280)
    if status == 429:
        delay = min(max(int(result.get('retry_after') or 1), 1), MAX_RETRY_AFTER)
    elif status is None or status >= 500:
        delay = min(BACKOFF_BASE * (2 ** max(attempts - 1, 0)), MAX_BACKOFF)
    else:
        if status is not None and 300 <= status < 400:
            error = '%s: redirect_refused' % status
        return 'failed', 0, error
    if attempts >= MAX_ATTEMPTS:
        return 'failed', 0, error
    return 'retry', delay, error


# ------------------------------------------------------------------- messages

def clean(value, limit=200):
    return CONTROL_RE.sub(' ', str(value if value is not None else '')).strip()[:limit]


def server_name():
    name = os.getenv('CONTROL_SERVER_NAME') or socket.gethostname() or 'sunucu'
    return clean(name.split('.')[0], 63) or 'sunucu'


def stamp(value=None):
    value = value or datetime.now(timezone.utc)
    if isinstance(value, str):
        try:
            value = datetime.fromisoformat(value.replace('Z', '+00:00'))
        except ValueError:
            return clean(value, 20)
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    try:
        from zoneinfo import ZoneInfo
        value = value.astimezone(ZoneInfo(os.environ.get('CONTROL_BILLING_TZ', 'Europe/Istanbul')))
    except Exception:  # noqa: BLE001
        pass
    return value.strftime('%d.%m.%Y %H:%M')


def compose(head, at=None, panel='', extra=()):
    lines = [clean(head, 600)]
    lines.extend(clean(line, 300) for line in extra if line)
    lines.append('Sunucu: %s · %s' % (server_name(), stamp(at)))
    if panel:
        lines.append(clean(panel, 300))
    return '\n'.join(lines)[:MAX_TEXT]


def _detail(row):
    detail = row.get('detail') or {}
    if isinstance(detail, str):
        try:
            detail = json.loads(detail)
        except ValueError:
            detail = {}
    return detail if isinstance(detail, dict) else {}


def alert_kind(row):
    return 'disk' if row.get('rule') in DISK_RULES else 'critical'


def render_alert(row, panel='', resolved=False):
    summary = clean(row.get('summary') or row.get('rule') or 'Uyarı', 200)
    domain = clean(row.get('domain') or '', 253)
    if domain and domain.lower() not in summary.lower():
        summary = '%s: %s' % (domain, summary)
    if resolved:
        return compose('✅ Çözüldü: ' + summary, row.get('resolved_at'), panel)
    if alert_kind(row) == 'disk':
        icon = '🔴' if row.get('severity') == 'critical' else '🟠'
        return compose('%s Disk: %s' % (icon, summary), row.get('opened_at'), panel)
    return compose('🔴 Kritik: ' + summary, row.get('opened_at'), panel)


def render_login(context, panel=''):
    import mail_templates
    subject, intro, address = mail_templates.login_words(context)
    extra = ['Adres: ' + clean(address)]
    if context.get('key_name'):
        extra.append('Anahtar: ' + clean(context['key_name']))
    icon = '⛔' if context.get('blocked') else '🔑'
    return compose('%s %s' % (icon, clean(subject)), context.get('at_text'), panel, extra + [clean(intro, 300)])


def render_backup_failed(run, panel=''):
    try:
        import mail_templates
        reason = mail_templates.backup_error_text(run.get('error_code'))
    except Exception:  # noqa: BLE001
        reason = clean(run.get('error_code') or 'bilinmeyen hata', 40)
    return compose('🔴 Yedek alınamadı: ' + reason, run.get('finished_at'), panel)


def render_backup_stale(hours, last_success, now, panel=''):
    if last_success is None:
        head = '🟠 Yedek eski: başarılı yedek kaydı yok'
    else:
        head = '🟠 Yedek eski: son başarılı yedek %d saat önce' % int(hours)
    return compose(head, now, panel)


def render_waf(row, panel=''):
    detail = _detail(row)
    host = clean(row.get('domain') or detail.get('host') or 'genel', 253)
    blocked = detail.get('blocked')
    try:
        ratio = '%.0f%%' % (float(row.get('value')) * 100)
    except (TypeError, ValueError):
        ratio = '—'
    count = ('%s istek engellendi' % int(blocked)) if isinstance(blocked, (int, float)) else 'engelleme arttı'
    return compose('🟠 WAF artışı: %s · %s (%s)' % (host, count, ratio), row.get('last_seen'), panel)


def render_summary(bodies, now=None, panel=''):
    shown = [clean(body.split('\n', 1)[0], 120) for body in bodies[:10]]
    extra = ['• ' + line for line in shown]
    if len(bodies) > len(shown):
        extra.append('…ve %d bildirim daha' % (len(bodies) - len(shown)))
    return compose('⚠️ Bildirim yoğunluğu: %d bildirim tek mesajda birleştirildi' % len(bodies),
                   now, panel, extra)


def render_test(panel=''):
    return compose('✅ Test mesajı: Telegram bildirimleri çalışıyor.', None, panel)


# ------------------------------------------------------------------- settings

def _safe_all(db, sql, params=()):
    try:
        with db.transaction():
            return db.execute(sql, params).fetchall()
    except Exception:  # noqa: BLE001 - optional source; never poison the caller
        return []


def read_settings(db):
    out = {'enabled': False, 'chat_id': '', 'events': {}, 'enabled_at': None,
           'last_test_at': None, 'last_error': None}
    try:
        with db.transaction():
            row = db.execute('SELECT * FROM telegram_settings WHERE id').fetchone()
    except Exception:  # noqa: BLE001 - table may not exist before migration 064
        row = None
    if row:
        out.update({key: row[key] for key in out if key in row})
    events = out.get('events') or {}
    if isinstance(events, str):
        try:
            events = json.loads(events)
        except ValueError:
            events = {}
    out['events'] = event_states(events)
    return out


def event_states(stored):
    stored = stored if isinstance(stored, dict) else {}
    return {key: bool(stored.get(key, spec[2])) for key, spec in EVENTS.items()}


def panel_link(db):
    try:
        import notifications
        return notifications.panel_url(db) or ''
    except Exception:  # noqa: BLE001
        return ''


# -------------------------------------------------------------------- enqueue

def enqueue(db, key, event, body):
    """Insert one message; returns True only when it is new."""
    body = redact_body(body)
    with db.transaction():
        row = db.execute(
            'INSERT INTO telegram_outbox(idempotency_key,event,body) VALUES(%s,%s,%s)'
            ' ON CONFLICT (idempotency_key) DO NOTHING RETURNING id',
            (key[:200], event, body)).fetchone()
    return row is not None


def redact_body(body):
    return TOKEN_SHAPE.sub('***', body)[:MAX_TEXT]


def collect(db, conf, now=None, panel=None):
    """Turn durable state into outbox rows (per-event switches applied)."""
    now = now or datetime.now(timezone.utc)
    events = conf['events']
    panel = panel_link(db) if panel is None else panel
    enabled_at = conf.get('enabled_at') or now
    if enabled_at.tzinfo is None:
        enabled_at = enabled_at.replace(tzinfo=timezone.utc)
    alert_since = max(enabled_at, now - ALERT_WINDOW)
    counts = {key: 0 for key in EVENTS}

    def add(key, event, body):
        try:
            if enqueue(db, key, event, body):
                counts[event] += 1
        except Exception:  # noqa: BLE001
            log.warning('telegram.enqueue.failed event=%s', event)

    if events['critical'] or events['disk']:
        rows = _safe_all(
            db, "SELECT a.*,s.domain FROM alerts a LEFT JOIN sites s ON s.id=a.site_id"
                " WHERE a.status<>'resolved' AND greatest(a.opened_at, a.notify_due_at) > %s"
                " AND a.rule<>'waf_fp_spike'"
                " AND (a.severity='critical' OR (a.severity='warning' AND a.rule = ANY(%s)))"
                ' ORDER BY a.opened_at LIMIT 50', (alert_since, list(DISK_RULES)))
        for row in rows:
            kind = alert_kind(row)
            if kind == 'critical' and row.get('severity') != 'critical':
                continue
            if events[kind]:
                # Disk alerts are also sent as warnings; the rise to critical is
                # a second message with its own key.
                escalated = kind == 'disk' and row.get('severity') == 'critical'
                add('tg-alert:%s%s' % (row['id'], ':critical' if escalated else ''),
                    kind, render_alert(row, panel))

    if events['resolved']:
        rows = _safe_all(
            db, "SELECT a.*,s.domain FROM alerts a LEFT JOIN sites s ON s.id=a.site_id"
                " WHERE a.status='resolved' AND a.severity='critical' AND a.resolved_at > %s"
                " AND EXISTS (SELECT 1 FROM telegram_outbox o WHERE o.status='sent'"
                " AND o.idempotency_key IN ('tg-alert:'||a.id::text, 'tg-alert:'||a.id::text||':critical'))"
                ' ORDER BY a.resolved_at LIMIT 50', (alert_since,))
        for row in rows:
            add('tg-resolved:%s' % row['id'], 'resolved', render_alert(row, panel, resolved=True))

    if events['waf']:
        rows = _safe_all(
            db, "SELECT a.*,s.domain FROM alerts a LEFT JOIN sites s ON s.id=a.site_id"
                " WHERE a.rule='waf_fp_spike' AND a.status<>'resolved'"
                ' AND a.last_seen > %s AND a.opened_at > %s'
                ' ORDER BY a.last_seen DESC LIMIT 10', (now - timedelta(hours=1), enabled_at))
        for row in rows:
            add('tg-waf:%s' % row['id'], 'waf', render_waf(row, panel))

    if events['login']:
        try:
            import notifications
            with db.transaction():
                notices = [item for ssh in (False, True)
                           for item in notifications.login_notices(db, alert_since, ssh, now)]
        except Exception:  # noqa: BLE001 - optional source
            notices = []
        for key, context in notices:
            add('tg-login:' + key, 'login', render_login(context, panel))

    if events['backup']:
        rows = _safe_all(
            db, "SELECT * FROM backup_runs WHERE status='failed' AND finished_at > %s"
                ' ORDER BY finished_at DESC LIMIT 5', (max(enabled_at, now - BACKUP_WINDOW),))
        for row in rows:
            add('tg-backup-failed:%s' % row['id'], 'backup', render_backup_failed(row, panel))
        last = _safe_all(db, "SELECT max(coalesce(finished_at, started_at)) AS last_ok"
                             " FROM backup_runs WHERE status IN ('succeeded','verified')")
        last_value = last[0]['last_ok'] if last else None
        if last or last_value is not None:
            age = (now - last_value).total_seconds() / 3600 if last_value is not None else None
            if last_value is None or age > BACKUP_STALE_HOURS:
                add('tg-backup-stale:%s' % now.strftime('%Y-%m-%d'), 'backup',
                    render_backup_stale(age or 0, last_value, now, panel))
    return counts


# ---------------------------------------------------------------------- drain

def plan(rows, budget):
    """Split due rows into (send, collapse) under the per-minute budget.

    When everything fits nothing is collapsed; otherwise ``budget - 1`` rows
    (highest priority first) are sent and the rest become one summary."""
    ordered = sorted(rows, key=lambda r: (PRIORITY.get(r['event'], 9), r['created_at']))
    if budget <= 0:
        return [], []
    if len(ordered) <= budget:
        return ordered, []
    keep = max(budget - 1, 0)
    return ordered[:keep], ordered[keep:]


def drain(connect, conf, token, sender=None, now=None, panel=''):
    sender = sender or http_send
    now = now or datetime.now(timezone.utc)
    result = {'sent': 0, 'retry': 0, 'failed': 0, 'collapsed': 0, 'cancelled': 0, 'deferred': 0}
    disabled = [key for key, on in conf['events'].items() if not on]
    with connect() as db:
        db.execute("UPDATE telegram_outbox SET status='pending',claimed_at=NULL"
                   " WHERE status='sending' AND claimed_at < now() - make_interval(mins => %s)",
                   (STALE_SENDING_MINUTES,))
        if disabled:
            cancelled = db.execute(
                "UPDATE telegram_outbox SET status='cancelled',last_error='event_disabled'"
                " WHERE status='pending' AND event = ANY(%s) RETURNING id", (disabled,)).fetchall()
            result['cancelled'] = len(cancelled)
        recent = db.execute(
            "SELECT count(*) AS n FROM telegram_outbox WHERE status IN ('sent','sending')"
            " AND coalesce(sent_at, claimed_at) > now() - interval '1 minute'").fetchone()['n']
        budget = RATE_PER_MINUTE - int(recent)
        if budget <= 0:
            return result
        rows = db.execute(
            "SELECT id,event,body,attempts,created_at FROM telegram_outbox"
            " WHERE status='pending' AND next_attempt_at <= now()"
            ' ORDER BY created_at LIMIT %s FOR UPDATE SKIP LOCKED', (CLAIM_LIMIT,)).fetchall()
        send, collapse = plan(rows, budget)
        if collapse:
            ids = [row['id'] for row in collapse]
            db.execute("UPDATE telegram_outbox SET status='collapsed',last_error='flood_limit'"
                       ' WHERE id = ANY(%s)', (ids,))
            summary = db.execute(
                "INSERT INTO telegram_outbox(idempotency_key,event,body) VALUES(%s,'summary',%s)"
                ' ON CONFLICT (idempotency_key) DO NOTHING'
                ' RETURNING id,event,body,attempts,created_at',
                ('tg-collapse:%s' % ids[0], redact_body(render_summary([r['body'] for r in collapse],
                                                                        now, panel)))).fetchone()
            result['collapsed'] = len(collapse)
            if summary:
                send.append(summary)
        if send:
            db.execute("UPDATE telegram_outbox SET status='sending',claimed_at=now() WHERE id = ANY(%s)",
                       ([row['id'] for row in send],))
    for index, row in enumerate(send):
        attempts = int(row['attempts']) + 1
        try:
            response = sender(token, conf['chat_id'], row['body'])
        except Exception as exc:  # noqa: BLE001 - a sender bug is transient, never echoed
            response = {'ok': False, 'status': None, 'retry_after': None,
                        'description': 'network: ' + exc.__class__.__name__}
        outcome, delay, error = classify(response, attempts)
        with connect() as db:
            if outcome == 'sent':
                db.execute("UPDATE telegram_outbox SET status='sent',attempts=%s,sent_at=now(),"
                           'last_error=NULL WHERE id=%s', (attempts, row['id']))
            elif outcome == 'retry':
                db.execute("UPDATE telegram_outbox SET status='pending',attempts=%s,claimed_at=NULL,"
                           'next_attempt_at=now()+make_interval(secs => %s),last_error=%s WHERE id=%s',
                           (attempts, delay, error, row['id']))
            else:
                db.execute("UPDATE telegram_outbox SET status='failed',attempts=%s,last_error=%s"
                           ' WHERE id=%s', (attempts, error, row['id']))
        result[outcome] += 1
        if outcome != 'sent':
            log.warning('telegram.send outcome=%s event=%s status=%s', outcome, row['event'],
                        response.get('status'))
        status = response.get('status')
        if status == 429 or status in BATCH_STOP_STATUSES:
            rest = [item['id'] for item in send[index + 1:]]
            if rest:
                wait = delay if status == 429 else 600
                with connect() as db:
                    db.execute("UPDATE telegram_outbox SET status='pending',claimed_at=NULL,"
                               'next_attempt_at=now()+make_interval(secs => %s) WHERE id = ANY(%s)',
                               (max(wait, 1), rest))
                result['deferred'] = len(rest)
            break
    return result


# ------------------------------------------------------------------------ run

def run(connect, env=None, sender=None, now=None, do_enqueue=True, do_drain=True):
    """One timer tick: enqueue from state, then deliver. Never raises for a
    configuration problem; returns a summary without secrets."""
    now = now or datetime.now(timezone.utc)
    with connect() as db:
        conf = read_settings(db)
        panel = panel_link(db)
    summary = {'enabled': bool(conf['enabled'] and conf['chat_id'])}
    if not summary['enabled']:
        return summary
    try:
        token = load_token(env)
    except TelegramConfigError as exc:
        summary['error'] = exc.code
        return summary
    if do_enqueue:
        with connect() as db:
            summary['queued'] = collect(db, conf, now, panel)
    if do_drain:
        summary['delivered'] = drain(connect, conf, token, sender, now, panel)
    del token
    return summary


def send_test(connect, env=None, sender=None, chat_id=None):
    """Synchronous test message (outside the outbox). Returns (ok, error)."""
    sender = sender or http_send
    with connect() as db:
        conf = read_settings(db)
        panel = panel_link(db)
    target = chat_id or conf['chat_id']
    try:
        token = load_token(env)
    except TelegramConfigError as exc:
        return False, exc.code
    try:
        response = sender(token, target, render_test(panel))
    except Exception as exc:  # noqa: BLE001
        response = {'ok': False, 'status': None, 'description': 'network: ' + exc.__class__.__name__}
    error = None if response.get('ok') else redact(
        '%s: %s' % (response.get('status') or 'network', response.get('description') or ''), token, 280)
    del token
    return error is None, error
