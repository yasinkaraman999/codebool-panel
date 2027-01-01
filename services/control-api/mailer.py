"""Platform mailer: configurable SMTP relay, queued outbox and admin surface.

Design rules
------------
* Outbound relay only. The control plane never listens on :25 and never hosts
  per-site mailboxes.
* The SMTP password lives in ``/etc/cloudpanel-control/smtp.env`` (mode 0600).
  It is never stored in PostgreSQL, never returned by the API and never passed
  on a command line. ``mail_settings`` is additionally guarded by a database
  CHECK that rejects password-like material.
* Delivery is a bounded, claim-based queue (``FOR UPDATE SKIP LOCKED``) with
  exponential backoff and a hard attempt ceiling. A oneshot systemd timer runs
  every 30 seconds; no long-lived worker process is required.
* All recipient/subject input is validated against CRLF header injection, and
  every failure is stored as a redacted error code plus a bounded message.
"""
from __future__ import annotations

import email.utils
import json
import logging
import os
import re
import smtplib
import socket
import ssl
import stat
import time
from datetime import datetime, timezone
from email.header import Header
from email.message import EmailMessage
from email.policy import SMTP
from pathlib import Path
from typing import Literal
from uuid import uuid4

from fastapi import Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field, field_validator

import mail_templates

log = logging.getLogger('cloudpanel.mail')

DEFAULT_ENV_PATH = '/etc/cloudpanel-control/smtp.env'
ALLOWED_ENV_KEYS = {'SMTP_PASSWORD', 'SMTP_USER'}
MODES = ('starttls', 'ssl', 'plain')
STATUSES = ('pending', 'sending', 'sent', 'failed', 'suppressed', 'cancelled')
MAX_RECIPIENTS = 10
MAX_SUBJECT = 200
MAX_BODY = 512 * 1024
SMTP_TIMEOUT = 10.0
MAX_ATTEMPTS = 3
BATCH_LIMIT = 25
RATE_PER_MINUTE = 20
RATE_PER_HOUR = 200
STALE_SENDING_MINUTES = 10
BACKUP_STALE_HOURS = 26

ADDRESS_RE = re.compile(
    r"^[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+$")
HOST_RE = re.compile(r'^[A-Za-z0-9](?:[A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$')
KEY_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,199}$')
SECRET_RE = re.compile(r'(?i)(password|passwd|smtp_pass)\s*[=:]|BEGIN [A-Z ]*PRIVATE KEY')
CONTROL_RE = re.compile(r'[\x00-\x1f\x7f]')

SETTINGS_COLUMNS = ('host', 'port', 'mode', 'username', 'from_addr', 'from_name',
                    'reply_to', 'enabled', 'tls_verify', 'last_test_at', 'last_error')


class StrictModel(BaseModel):
    model_config = ConfigDict(extra='forbid')


class MailSettingsIn(StrictModel):
    host: str = Field(default='', max_length=253)
    port: int = Field(default=587, ge=1, le=65535)
    mode: Literal['starttls', 'ssl', 'plain'] = 'starttls'
    username: str = Field(default='', max_length=254)
    from_addr: str = Field(default='', max_length=254)
    from_name: str = Field(default='CloudPanel', max_length=120)
    reply_to: str = Field(default='', max_length=254)
    enabled: bool = False
    tls_verify: bool = True
    # Typed confirmation, required only when live delivery is switched on.
    confirm: str = Field(default='', max_length=32)

    @field_validator('host', 'username', 'from_addr', 'from_name', 'reply_to', 'confirm')
    @classmethod
    def no_control_characters(cls, value):
        if CONTROL_RE.search(value):
            raise ValueError('control characters are not allowed')
        return value.strip()


class PreferencesIn(StrictModel):
    critical: bool = True
    warning_digest: bool = True
    backup: bool = True
    waf: bool = True
    digest_interval_minutes: int = Field(default=60, ge=15, le=1440)
    # Comma-separated recipients; None keeps the stored value (older clients
    # save preferences without this field and must not clear it).
    notify_to: str | None = Field(default=None, max_length=2600)


def parse_recipients(value):
    """'a@x, b@y' -> ['a@x', 'b@y']; ValueError on any invalid address."""
    items = [part.strip() for part in str(value or '').split(',') if part.strip()]
    if len(items) > MAX_RECIPIENTS:
        raise ValueError('too_many_recipients')
    out, seen = [], set()
    for item in items:
        address = validate_address(item)
        if address.lower() not in seen:
            seen.add(address.lower())
            out.append(address)
    return out


# ------------------------------------------------------------------ validation

def validate_address(value):
    """Normalise one mailbox. Rejects display names, CRLF and non-ASCII."""
    if not isinstance(value, str):
        raise ValueError('invalid_recipient')
    address = value.strip()
    if (not address or len(address) > 254 or CONTROL_RE.search(address)
            or '<' in address or '>' in address or ',' in address
            or not ADDRESS_RE.match(address)):
        raise ValueError('invalid_recipient')
    return address


def validate_subject(value):
    if not isinstance(value, str):
        raise ValueError('invalid_subject')
    subject = value.strip()
    if not subject or len(subject) > MAX_SUBJECT or CONTROL_RE.search(subject):
        raise ValueError('invalid_subject')
    return subject


def validate_body(value, limit=MAX_BODY, optional=False):
    if value is None and optional:
        return None
    if not isinstance(value, str):
        raise ValueError('invalid_body')
    if len(value) > limit or '\x00' in value:
        raise ValueError('invalid_body')
    return value


def validate_key(value):
    if not isinstance(value, str) or not KEY_RE.match(value):
        raise ValueError('invalid_idempotency_key')
    return value


def redact_error(exc, secret=None):
    """Return ``code: bounded message`` with credentials and addresses removed."""
    code = error_code(exc)
    raw = str(exc) or exc.__class__.__name__
    if secret:
        raw = raw.replace(secret, '***')
    raw = CONTROL_RE.sub(' ', raw)
    raw = re.sub(r'(?i)(password|passwd|secret|token|auth)\s*[=:]\s*\S+', r'\1=***', raw)
    raw = re.sub(r'[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+', '<adres>', raw)
    return ('%s: %s' % (code, raw.strip()))[:280]


def error_code(exc):
    if (isinstance(exc, smtplib.SMTPServerDisconnected)
            and 'timed out' in str(exc).lower()):
        return 'timeout'
    if isinstance(exc, smtplib.SMTPAuthenticationError):
        return 'auth_failed'
    if isinstance(exc, smtplib.SMTPNotSupportedError):
        return 'tls_failed'
    if isinstance(exc, ssl.SSLError):
        return 'tls_failed'
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return 'timeout'
    if isinstance(exc, smtplib.SMTPRecipientsRefused):
        return 'recipient_rejected'
    if isinstance(exc, smtplib.SMTPServerDisconnected):
        return 'disconnected'
    if isinstance(exc, smtplib.SMTPConnectError):
        return 'connect_failed'
    if isinstance(exc, smtplib.SMTPDataError):
        return 'data_rejected'
    if isinstance(exc, smtplib.SMTPResponseException):
        return 'smtp_rejected'
    if isinstance(exc, ConnectionError):
        return 'connect_failed'
    if isinstance(exc, AuthConfigError):
        return exc.code
    if isinstance(exc, OSError):
        return 'connect_failed'
    return 'unknown'


class AuthConfigError(Exception):
    """Configuration failure whose ``code`` is safe to expose."""

    def __init__(self, code='auth_missing'):
        super().__init__(code)
        self.code = code


class MailRateLimited(Exception):
    code = 'rate_limited'


def _retryable(exc):
    if isinstance(exc, (smtplib.SMTPAuthenticationError, smtplib.SMTPNotSupportedError,
                        smtplib.SMTPRecipientsRefused, ssl.SSLError, AuthConfigError)):
        return False
    if isinstance(exc, smtplib.SMTPDataError):
        return int(getattr(exc, 'smtp_code', 500)) < 500
    if isinstance(exc, smtplib.SMTPResponseException):
        return int(getattr(exc, 'smtp_code', 500)) < 500
    return True


# -------------------------------------------------------------------- settings

def default_settings():
    return {'host': '', 'port': 587, 'mode': 'starttls', 'username': '',
            'from_addr': '', 'from_name': 'CloudPanel', 'reply_to': '',
            'enabled': False, 'tls_verify': True, 'last_test_at': None,
            'last_error': None}


def read_settings(db):
    row = db.execute('SELECT * FROM mail_settings WHERE id').fetchone()
    return dict(row) if row else default_settings()


def read_preferences(db):
    try:
        row = db.execute('SELECT * FROM mail_preferences WHERE id').fetchone()
    except Exception:
        row = None
    return dict(row) if row else {'critical': True, 'warning_digest': True,
                                  'backup': True, 'waf': True,
                                  'digest_interval_minutes': 60,
                                  'digest_last_at': None}


def assert_no_secret_material(settings, secret=None):
    """Guard against secret material reaching PostgreSQL by any path."""
    unknown = set(settings) - set(SETTINGS_COLUMNS) - {'id', 'updated_at'}
    if unknown:
        raise ValueError('unknown_setting')
    for key in SETTINGS_COLUMNS:
        value = settings.get(key)
        if isinstance(value, str) and SECRET_RE.search(value):
            raise ValueError('secret_material_in_settings')
        if secret and isinstance(value, str) and secret and secret in value:
            raise ValueError('secret_material_in_settings')


def load_smtp_env(path=None):
    """Read the 0600 credential file. Never log or echo its contents."""
    path = Path(path or os.getenv('CONTROL_SMTP_ENV') or DEFAULT_ENV_PATH)
    try:
        info = path.stat()
    except FileNotFoundError:
        raise AuthConfigError('smtp_env_missing') from None
    except OSError:
        raise AuthConfigError('smtp_env_unreadable') from None
    if stat.S_IMODE(info.st_mode) != 0o600:
        raise AuthConfigError('smtp_env_permissions')
    if info.st_uid not in (os.geteuid(), 0):
        raise AuthConfigError('smtp_env_owner')
    try:
        raw = path.read_text(encoding='utf-8')
    except OSError:
        raise AuthConfigError('smtp_env_unreadable') from None
    values = {}
    for line in raw.splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        key, _, value = line.partition('=')
        key = key.strip()
        if key not in ALLOWED_ENV_KEYS:
            continue
        value = value.strip().strip('"').strip("'")
        if CONTROL_RE.search(value):
            raise AuthConfigError('smtp_env_invalid')
        values[key] = value
    return values


def env_status(path=None):
    try:
        values = load_smtp_env(path)
    except AuthConfigError as exc:
        return {'ok': False, 'code': exc.code, 'configured': False}
    return {'ok': True, 'code': None, 'configured': bool(values.get('SMTP_PASSWORD'))}


# --------------------------------------------------------------------- message

def format_message(settings, to, cc, subject, body_text, body_html=None, now=None):
    message = EmailMessage(policy=SMTP)
    from_addr = validate_address(settings['from_addr'])
    name = (settings.get('from_name') or '').strip()
    if name:
        message['From'] = email.utils.formataddr((str(Header(name, 'utf-8')), from_addr))
    else:
        message['From'] = from_addr
    message['To'] = ', '.join([to] + list(cc))
    # EmailMessage encodes and folds the header itself; a pre-folded value
    # carries a line break and is refused, which lost every long subject.
    message['Subject'] = ' '.join(str(subject).split())
    message['Date'] = email.utils.formatdate(
        timeval=(now or datetime.now(timezone.utc)).timestamp(), localtime=False)
    message['Message-ID'] = email.utils.make_msgid(
        domain=from_addr.rsplit('@', 1)[-1], idstring=uuid4().hex)
    if settings.get('reply_to'):
        message['Reply-To'] = validate_address(settings['reply_to'])
    message.set_content(body_text, subtype='plain', charset='utf-8')
    if body_html:
        message.add_alternative(body_html, subtype='html', charset='utf-8')
    return message


# ----------------------------------------------------------------------- mailer

class Mailer:
    """Queue + delivery engine. One instance per process is enough."""

    def __init__(self, connect, env_path=None, clock=time.time, sleep=time.sleep,
                 limits=(RATE_PER_MINUTE, RATE_PER_HOUR), timeout=SMTP_TIMEOUT,
                 attempts=MAX_ATTEMPTS):
        self.connect = connect
        self.env_path = env_path
        self.clock = clock
        self.sleep = sleep
        self.per_minute, self.per_hour = limits
        self.timeout = timeout
        self.attempts = attempts

    # -- credentials
    def credentials(self, settings):
        values = load_smtp_env(self.env_path)
        username = settings.get('username') or values.get('SMTP_USER') or ''
        password = values.get('SMTP_PASSWORD') or ''
        if username and not password:
            raise AuthConfigError('auth_missing')
        return username, password

    # -- enqueue
    def enqueue(self, db, *, to, cc=(), subject, text, html=None, template=None,
                payload=None, idempotency_key, now=None):
        now = now or datetime.now(timezone.utc)
        recipient = validate_address(to)
        copies = []
        for item in cc or ():
            address = validate_address(item)
            if address != recipient and address not in copies:
                copies.append(address)
        if len(copies) > MAX_RECIPIENTS:
            raise ValueError('too_many_recipients')
        subject = validate_subject(subject)
        text = validate_body(text)
        html = validate_body(html, limit=MAX_BODY * 2, optional=True)
        key = validate_key(idempotency_key)
        payload = payload or {}
        if not isinstance(payload, dict):
            raise ValueError('invalid_payload')

        if not read_settings(db).get('enabled'):
            self._event(db, None, 'disabled', {'template': template})
            return {'id': None, 'status': 'disabled'}

        suppressed = self._suppressed(db, [recipient] + copies)
        status = 'suppressed' if suppressed else 'pending'
        row = db.execute(
            'INSERT INTO mail_outbox("to",cc,subject,body_text,body_html,template,'
            ' payload_json,status,idempotency_key,created_at,next_attempt_at)'
            ' VALUES(%s,%s,%s,%s,%s,%s,%s::jsonb,%s,%s,%s,%s)'
            ' ON CONFLICT (idempotency_key) DO NOTHING RETURNING id',
            (recipient, copies, subject, text, html, template,
             json.dumps(payload, sort_keys=True), status, key, now, now)).fetchone()
        if row is None:
            existing = db.execute('SELECT id,status FROM mail_outbox WHERE idempotency_key=%s',
                                  (key,)).fetchone()
            return {'id': str(existing['id']) if existing else None,
                    'status': 'duplicate'}
        identifier = str(row['id'])
        self._event(db, identifier, 'suppressed' if suppressed else 'enqueued',
                    {'template': template})
        return {'id': identifier, 'status': status}

    def _suppressed(self, db, addresses):
        rows = db.execute('SELECT email FROM mail_suppression WHERE email = ANY(%s)',
                          ([item.lower() for item in addresses],)).fetchall()
        return bool(rows)

    # -- queue claiming
    def reclaim(self, db):
        row = db.execute(
            "UPDATE mail_outbox SET status='pending', claimed_at=NULL"
            " WHERE status='sending' AND claimed_at < now() - make_interval(mins => %s)"
            ' RETURNING id', (STALE_SENDING_MINUTES,)).fetchall()
        return len(row)

    def claim(self, db, limit=BATCH_LIMIT):
        limit = max(1, min(int(limit), BATCH_LIMIT))
        if not read_settings(db).get('enabled'):
            return []
        rows = db.execute(
            'WITH due AS ('
            ' SELECT id FROM mail_outbox'
            " WHERE status='pending' AND next_attempt_at <= now()"
            ' ORDER BY next_attempt_at, created_at LIMIT %s FOR UPDATE SKIP LOCKED)'
            ' UPDATE mail_outbox o SET status=\'sending\', claimed_at=now(),'
            ' attempts=o.attempts+1 FROM due WHERE o.id=due.id RETURNING o.*',
            (limit,)).fetchall()
        return [dict(row) for row in rows]

    # -- rate limiting
    def rate_counts(self, db):
        row = db.execute(
            "SELECT count(*) FILTER (WHERE created_at > now() - interval '60 seconds') AS minute,"
            " count(*) AS hour FROM mail_events"
            " WHERE event='sent' AND created_at > now() - interval '1 hour'").fetchone()
        return int(row['minute'] or 0), int(row['hour'] or 0)

    def throttled(self, db):
        minute, hour = self.rate_counts(db)
        return minute >= self.per_minute or hour >= self.per_hour

    # -- delivery
    def process(self, row, now=None):
        """Deliver one claimed row and persist the outcome."""
        now = now or datetime.now(timezone.utc)
        identifier = str(row['id'])
        with self.connect() as db:
            settings = read_settings(db)
            if not settings.get('enabled'):
                db.execute("UPDATE mail_outbox SET status='pending', claimed_at=NULL,"
                           ' next_attempt_at=now() + interval \'5 minutes\' WHERE id=%s',
                           (identifier,))
                self._event(db, identifier, 'disabled', {})
                return 'disabled'
            # Per-type switch and link expiry are re-checked at send time: a
            # type switched off after queueing is cancelled, never delivered.
            reason = _notification_block(db, row)
            if reason:
                db.execute("UPDATE mail_outbox SET status='cancelled', claimed_at=NULL,"
                           ' last_error=%s WHERE id=%s', (reason, identifier))
                self._event(db, identifier, 'cancelled', {'reason': reason})
                return 'cancelled'
            if self._suppressed(db, [row['to']] + list(row.get('cc') or [])):
                db.execute("UPDATE mail_outbox SET status='suppressed', claimed_at=NULL,"
                           ' last_error=NULL WHERE id=%s', (identifier,))
                self._event(db, identifier, 'suppressed', {})
                return 'suppressed'
            if self.throttled(db):
                db.execute("UPDATE mail_outbox SET status='pending', claimed_at=NULL,"
                           " next_attempt_at=now() + interval '60 seconds' WHERE id=%s",
                           (identifier,))
                self._event(db, identifier, 'throttled', {})
                return 'throttled'
            try:
                username, password = self.credentials(settings)
                # Defence in depth: if a secret ever reached a settings column,
                # refuse to send rather than keep operating on it.
                assert_no_secret_material(settings, password)
                message = format_message(settings, row['to'], list(row.get('cc') or []),
                                         row['subject'], row['body_text'],
                                         row.get('body_html'), now=now)
                self._deliver(settings, username, password, message, row['to'],
                              list(row.get('cc') or []))
            except Exception as exc:
                attempts = int(row.get('attempts') or 1)
                failure = redact_error(exc, password if 'password' in locals() else None)
                # Configuration errors (bad TLS, rejected credentials, refused
                # recipient) are permanent: retrying cannot fix them.
                if attempts >= self.attempts or not _retryable(exc):
                    db.execute("UPDATE mail_outbox SET status='failed', claimed_at=NULL,"
                               ' last_error=%s WHERE id=%s', (failure, identifier))
                    self._event(db, identifier, 'failed', {'error': failure})
                    log.warning('mail.failed id=%s code=%s', identifier, failure.split(':', 1)[0])
                    return 'failed'
                delay = min(3600, 60 * (2 ** (attempts - 1)))
                db.execute("UPDATE mail_outbox SET status='pending', claimed_at=NULL,"
                           " next_attempt_at=now() + make_interval(secs => %s),"
                           ' last_error=%s WHERE id=%s', (delay, failure, identifier))
                self._event(db, identifier, 'retry', {'error': failure, 'delay': delay})
                return 'retry'
            db.execute("UPDATE mail_outbox SET status='sent', claimed_at=NULL, sent_at=%s,"
                       ' last_error=NULL, next_attempt_at=%s WHERE id=%s',
                       (now, now, identifier))
            self._event(db, identifier, 'sent', {'template': row.get('template')})
            log.info('mail.sent id=%s template=%s', identifier, row.get('template'))
            return 'sent'

    def _deliver(self, settings, username, password, message, to, cc):
        last = None
        for attempt in range(1, self.attempts + 1):
            try:
                self._smtp_send(settings, username, password, message, to, cc)
                return
            except Exception as exc:
                last = exc
                if attempt >= self.attempts or not _retryable(exc):
                    raise
                self.sleep(2 ** (attempt - 1))
        if last:
            raise last

    def _smtp_send(self, settings, username, password, message, to, cc):
        host = settings['host']
        if not host or not HOST_RE.match(host):
            raise AuthConfigError('smtp_host_invalid')
        port = int(settings['port'])
        mode = settings['mode']
        context = ssl.create_default_context()
        if not settings.get('tls_verify', True):
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
        if mode == 'ssl':
            server = smtplib.SMTP_SSL(host, port, timeout=self.timeout, context=context)
        else:
            server = smtplib.SMTP(host, port, timeout=self.timeout)
        try:
            server.ehlo()
            if mode == 'starttls':
                server.starttls(context=context)
                server.ehlo()
            if username:
                server.login(username, password)
            server.send_message(message, from_addr=settings['from_addr'],
                                to_addrs=[to] + list(cc))
        finally:
            try:
                server.quit()
            except Exception:
                try:
                    server.close()
                except Exception:
                    pass

    def _event(self, db, outbox_id, event, detail):
        db.execute('INSERT INTO mail_events(outbox_id,event,detail) VALUES(%s,%s,%s::jsonb)',
                   (outbox_id, event, json.dumps(detail or {}, sort_keys=True)))


def _notification_block(db, row):
    try:
        import notifications
    except ImportError:
        return None
    try:
        return notifications.send_allowed(db, row)
    except Exception:  # noqa: BLE001 - never block delivery on a check bug
        return None


# ----------------------------------------------------------------- state-driven

def notify_from_state(connect, mailer, now=None, window_minutes=15,
                      stale_hours=BACKUP_STALE_HOURS):
    """Enqueue alert/backup/WAF notifications from durable tables.

    Producers (the metrics exporter, the backup helper, the WAF soak scanner)
    only write their own state. This function turns that state into mail, using
    stable idempotency keys so repeats, restarts and overlapping timer runs can
    never send the same event twice.
    """
    now = now or datetime.now(timezone.utc)
    result = {'enabled': False, 'critical': 0, 'digest': 0, 'backup': 0,
              'waf': 0, 'skipped': 0}
    with connect() as db:
        settings = read_settings(db)
        if not settings.get('enabled'):
            return result
        result['enabled'] = True
        prefs = dict(read_preferences(db))
        try:
            recipients = parse_recipients(prefs.get('notify_to'))
        except ValueError:
            recipients = []
        recipient = recipients[0] if recipients else settings.get('from_addr')
        copies = recipients[1:]
        # Operator e-mail types (E-posta Bildirimleri) narrow the legacy
        # preference flags: both must be on.
        types = _operator_types(db)
        prefs['waf'] = prefs.get('waf') and types.get('op_critical', True)
        prefs['backup'] = prefs.get('backup') and types.get('op_backup', True)
        prefs['warning_digest'] = (prefs.get('warning_digest')
                                   and types.get('op_warning_digest', True))
        kinds = {'alert_critical': 'op_critical', 'waf_fp_spike': 'op_critical',
                 'alert_warning_digest': 'op_warning_digest',
                 'backup_failed': 'op_backup', 'backup_stale': 'op_backup'}

        def send(template, context, key, bucket, kind=None):
            try:
                rendered = mail_templates.render(template, context)
                payload = {'key': key}
                if kind or template in kinds:
                    payload['type'] = kind or kinds[template]
                outcome = mailer.enqueue(
                    db, to=recipient, cc=copies, subject=rendered['subject'],
                    text=rendered['text'], html=rendered['html'],
                    template=template, payload=payload, idempotency_key=key)
            except Exception:
                log.warning('mail.notify.failed template=%s', template)
                result['skipped'] += 1
                return
            if outcome.get('status') not in ('duplicate', 'disabled', None):
                result[bucket] += 1

        try:
            rows = db.execute(
                "SELECT a.*,s.domain FROM alerts a LEFT JOIN sites s ON s.id=a.site_id"
                " WHERE a.severity='critical' AND a.status<>'resolved'"
                # notify_due_at: escalated to critical, or written late (074).
                ' AND greatest(a.opened_at, a.notify_due_at) > now() - make_interval(mins => %s)'
                ' ORDER BY greatest(a.opened_at, a.notify_due_at) DESC LIMIT 20',
                (window_minutes,)).fetchall()
        except Exception:
            rows = []
        if prefs.get('critical'):
            for row in rows:
                # Critical disk alerts follow the "Disk dolmak üzere" switch,
                # every other critical alert "Servis çöktü / kritik uyarılar".
                kind = 'op_disk' if row.get('rule') in ('disk_used', 'disk_forecast') else 'op_critical'
                if not types.get(kind, True):
                    continue
                send('alert_critical', {'alert': dict(row)},
                     'alert-critical:%s' % row['id'], 'critical', kind)

        if prefs.get('warning_digest'):
            try:
                warnings = db.execute(
                    "SELECT a.*,s.domain FROM alerts a LEFT JOIN sites s ON s.id=a.site_id"
                    " WHERE a.severity='warning' AND a.status<>'resolved'"
                    " AND (a.opened_at > now() - interval '1 hour'"
                    " OR a.last_seen > now() - interval '1 hour')"
                    ' ORDER BY a.opened_at DESC LIMIT 20').fetchall()
            except Exception:
                warnings = []
            if warnings:
                interval = max(15, int(prefs.get('digest_interval_minutes') or 60))
                bucket = int(now.timestamp()) // (interval * 60)
                send('alert_warning_digest', {'alerts': [dict(row) for row in warnings]},
                     'digest:%s' % bucket, 'digest')

        if prefs.get('waf'):
            try:
                spikes = db.execute(
                    "SELECT a.*,s.domain FROM alerts a LEFT JOIN sites s ON s.id=a.site_id"
                    " WHERE a.rule='waf_fp_spike' AND a.status<>'resolved'"
                    " AND a.last_seen > now() - interval '1 hour'"
                    ' ORDER BY a.last_seen DESC LIMIT 10').fetchall()
            except Exception:
                spikes = []
            for row in spikes:
                detail = row.get('detail') or {}
                if isinstance(detail, str):
                    try:
                        detail = json.loads(detail)
                    except ValueError:
                        detail = {}
                context = {'host': (row.get('domain') or detail.get('host')),
                           'requests': detail.get('requests'),
                           'blocked': detail.get('blocked'),
                           'ratio': row.get('value'),
                           'rule_id': detail.get('rule_id')}
                send('waf_fp_spike', context, 'waf-fp:%s' % row['id'], 'waf')

        if prefs.get('backup'):
            try:
                failures = db.execute(
                    "SELECT * FROM backup_runs WHERE status='failed'"
                    " AND finished_at > now() - interval '24 hours'"
                    ' ORDER BY finished_at DESC LIMIT 5').fetchall()
            except Exception:
                failures = []
            for row in failures:
                send('backup_failed', {'run': dict(row)},
                     'backup-failed:%s' % row['id'], 'backup')
            try:
                last_ok = db.execute(
                    "SELECT max(coalesce(finished_at, started_at)) AS last_ok"
                    " FROM backup_runs WHERE status IN ('succeeded','verified')").fetchone()
            except Exception:
                last_ok = None
            last_value = last_ok['last_ok'] if last_ok else None
            age_hours = None
            if last_value is not None:
                age_hours = (now - last_value).total_seconds() / 3600
            if last_value is None or (age_hours is not None and age_hours > stale_hours):
                hours = int(age_hours) if age_hours is not None else stale_hours
                send('backup_stale',
                     {'hours': hours,
                      'last_success': last_value.isoformat() if last_value else None},
                     'backup-stale:%s' % now.strftime('%Y-%m-%d'), 'backup')
    return result


def _operator_types(db):
    try:
        import notifications
        return notifications.type_states(db)
    except Exception:  # noqa: BLE001
        return {}


def health(db, env_path=None, limits=(RATE_PER_MINUTE, RATE_PER_HOUR)):
    settings = read_settings(db)
    counts = {name: 0 for name in STATUSES}
    for row in db.execute('SELECT status, count(*) AS n FROM mail_outbox GROUP BY status'):
        counts[row['status']] = int(row['n'])
    oldest = db.execute(
        "SELECT extract(epoch FROM now() - min(created_at)) AS age FROM mail_outbox"
        " WHERE status='pending'").fetchone()
    minute, hour = Mailer(lambda: db, limits=limits).rate_counts(db)
    last = db.execute(
        "SELECT id,last_error,sent_at FROM mail_outbox WHERE status='sent'"
        ' ORDER BY sent_at DESC LIMIT 1').fetchone()
    return {
        'enabled': bool(settings.get('enabled')),
        'queue': counts,
        'oldest_pending_seconds': int(oldest['age']) if oldest and oldest['age'] else 0,
        'last_error': settings.get('last_error'),
        'last_sent_at': last['sent_at'].isoformat().replace('+00:00', 'Z') if last else None,
        'rate': {'minute': minute, 'hour': hour,
                 'limit_minute': limits[0], 'limit_hour': limits[1]},
        'secret_configured': env_status(env_path).get('configured', False),
    }


def default_connect():
    """DB connector for the standalone oneshot worker (same files as the API)."""
    import psycopg
    from psycopg.rows import dict_row

    dsn = os.getenv('CONTROL_DATABASE_URL')
    if not dsn:
        dsn = Path(os.getenv('CONTROL_DATABASE_FILE',
                             '/etc/cloudpanel-control/database')).read_text().strip()
    return lambda: psycopg.connect(dsn, row_factory=dict_row, connect_timeout=5)


# --------------------------------------------------------------------------- API

def install_mailer(app, connect, authenticate, superadmin, env_path=None):
    path = env_path or os.getenv('CONTROL_SMTP_ENV') or DEFAULT_ENV_PATH
    mailer = Mailer(connect, env_path=path)

    def public_settings(db):
        settings = read_settings(db)
        status = env_status(path)
        return {
            'settings': {key: settings.get(key) for key in SETTINGS_COLUMNS},
            'smtp_env': {'path': str(path), 'ok': status['ok'],
                         'code': status['code'],
                         'configured': status['configured']},
        }

    @app.get('/admin/mail/settings')
    def get_settings(user=Depends(authenticate)):
        superadmin(user)
        with connect() as db:
            return public_settings(db)

    @app.put('/admin/mail/settings')
    def put_settings(body: MailSettingsIn, user=Depends(authenticate)):
        superadmin(user)
        with connect() as db:
            current = read_settings(db)
            if body.enabled and not current.get('enabled'):
                if body.confirm != 'etkinleştir':
                    raise HTTPException(422, 'Canlı gönderimi etkinleştirmek için "etkinleştir" yazın')
            if body.host and not HOST_RE.match(body.host):
                raise HTTPException(422, 'SMTP sunucusu geçersiz')
            if body.from_addr:
                try:
                    validate_address(body.from_addr)
                except ValueError:
                    raise HTTPException(422, 'Gönderen adresi geçersiz') from None
            if body.reply_to:
                try:
                    validate_address(body.reply_to)
                except ValueError:
                    raise HTTPException(422, 'Yanıt adresi geçersiz') from None
            if body.enabled and (not body.host or not body.from_addr):
                raise HTTPException(422, 'Etkinleştirmek için sunucu ve gönderen adresi gerekir')
            values = {'host': body.host, 'port': body.port, 'mode': body.mode,
                      'username': body.username, 'from_addr': body.from_addr,
                      'from_name': body.from_name, 'reply_to': body.reply_to,
                      'enabled': body.enabled, 'tls_verify': body.tls_verify}
            try:
                assert_no_secret_material(values)
            except ValueError:
                raise HTTPException(422, 'Ayarlarda parola benzeri içerik olamaz') from None
            db.execute(
                'UPDATE mail_settings SET host=%s,port=%s,mode=%s,username=%s,'
                ' from_addr=%s,from_name=%s,reply_to=%s,enabled=%s,tls_verify=%s,'
                ' last_error=NULL,updated_at=now()'
                ' WHERE id',
                (body.host, body.port, body.mode, body.username, body.from_addr,
                 body.from_name, body.reply_to, body.enabled, body.tls_verify))
            mailer._event(db, None, 'settings',
                          {'enabled': body.enabled, 'mode': body.mode})
            log.info('mail.settings user=%s enabled=%s mode=%s',
                     user.get('id'), body.enabled, body.mode)
            return public_settings(db)

    @app.post('/admin/mail/test')
    def test_mail(user=Depends(authenticate)):
        superadmin(user)
        with connect() as db:
            settings = read_settings(db)
            if not settings.get('enabled'):
                raise HTTPException(409, 'Önce e-posta gönderimini etkinleştirin')
            if not settings.get('host') or not settings.get('from_addr'):
                raise HTTPException(409, 'SMTP sunucusu ve gönderen adresi tanımlı değil')
            rendered = mail_templates.render('test_mail', {
                'sent_at': datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z'),
                'host': settings.get('host'), 'mode': settings.get('mode')})
            try:
                targets = parse_recipients(read_preferences(db).get('notify_to'))
            except ValueError:
                targets = []
            outcome = mailer.enqueue(
                db, to=targets[0] if targets else settings['from_addr'], cc=targets[1:],
                subject=rendered['subject'],
                text=rendered['text'], html=rendered['html'], template='test_mail',
                payload={'test': True}, idempotency_key='test:%s' % uuid4().hex)
            if outcome.get('status') == 'suppressed':
                raise HTTPException(409, 'Test adresi bastırma listesinde')
            if not outcome.get('id'):
                raise HTTPException(503, 'Test iletisi kuyruğa alınamadı')
        with connect() as db:
            db.execute("UPDATE mail_outbox SET status='sending', claimed_at=now(),"
                       ' attempts=attempts+1 WHERE id=%s', (outcome['id'],))
            claimed = db.execute('SELECT * FROM mail_outbox WHERE id=%s',
                                 (outcome['id'],)).fetchone()
        status = mailer.process(dict(claimed))
        with connect() as db:
            stored = db.execute('SELECT status,last_error FROM mail_outbox WHERE id=%s',
                                (outcome['id'],)).fetchone()
            if status == 'sent':
                db.execute('UPDATE mail_settings SET last_test_at=now(),last_error=NULL WHERE id')
            else:
                db.execute('UPDATE mail_settings SET last_test_at=now(),last_error=%s WHERE id',
                           (stored['last_error'],))
        if status != 'sent':
            raise HTTPException(503, 'Test e-postası gönderilemedi: %s' %
                                (stored['last_error'] or 'bilinmeyen hata'))
        return {'status': 'sent', 'id': outcome['id']}

    @app.get('/admin/mail/outbox')
    def list_outbox(status: str = Query('all', pattern='^(all|pending|sending|sent|failed|suppressed|cancelled)$'),
                    limit: int = Query(50, ge=1, le=200), user=Depends(authenticate)):
        superadmin(user)
        where, args = ('', []) if status == 'all' else (' WHERE status=%s', [status])
        with connect() as db:
            rows = db.execute(
                'SELECT id,"to",cc,subject,template,status,attempts,next_attempt_at,'
                " last_error,created_at,sent_at,payload_json->>'type' AS type FROM mail_outbox" + where +
                ' ORDER BY created_at DESC LIMIT %s', (*args, limit)).fetchall()
        return {'outbox': [{
            'id': str(row['id']), 'to': row['to'], 'cc': row['cc'] or [],
            'subject': row['subject'], 'template': row['template'],
            'type': row.get('type'),
            'status': row['status'], 'attempts': int(row['attempts']),
            'next_attempt_at': _iso(row['next_attempt_at']),
            'last_error': row['last_error'],
            'created_at': _iso(row['created_at']),
            'sent_at': _iso(row['sent_at']),
        } for row in rows]}

    @app.post('/admin/mail/outbox/{item_id}/retry')
    def retry(item_id: str, user=Depends(authenticate)):
        superadmin(user)
        if not re.match(r'^[0-9a-f-]{36}$', item_id):
            raise HTTPException(404, 'Kayıt bulunamadı')
        with connect() as db:
            row = db.execute('SELECT * FROM mail_outbox WHERE id=%s',
                             (item_id,)).fetchone()
            if not row:
                raise HTTPException(404, 'Kayıt bulunamadı')
            if row['status'] not in ('failed', 'suppressed'):
                raise HTTPException(409, 'Yalnızca başarısız veya bastırılmış iletiler yeniden denenebilir')
            db.execute("UPDATE mail_outbox SET status='pending', attempts=0, claimed_at=NULL,"
                       ' last_error=NULL, next_attempt_at=now() WHERE id=%s', (item_id,))
            mailer._event(db, item_id, 'retry', {'manual': True, 'by': user.get('id')})
        return {'status': 'pending', 'id': item_id}

    @app.get('/admin/mail/events')
    def list_events(limit: int = Query(50, ge=1, le=200), user=Depends(authenticate)):
        superadmin(user)
        with connect() as db:
            rows = db.execute(
                'SELECT id,outbox_id,event,detail,created_at FROM mail_events'
                ' ORDER BY created_at DESC LIMIT %s', (limit,)).fetchall()
        return {'events': [{
            'id': int(row['id']),
            'outbox_id': str(row['outbox_id']) if row['outbox_id'] else None,
            'event': row['event'],
            'detail': row['detail'],
            'created_at': _iso(row['created_at']),
        } for row in rows]}

    @app.get('/admin/mail/preferences')
    def get_preferences(user=Depends(authenticate)):
        superadmin(user)
        with connect() as db:
            prefs = read_preferences(db)
        return {'preferences': {
            'critical': bool(prefs.get('critical')),
            'warning_digest': bool(prefs.get('warning_digest')),
            'backup': bool(prefs.get('backup')),
            'waf': bool(prefs.get('waf')),
            'digest_interval_minutes': int(prefs.get('digest_interval_minutes') or 60),
            'notify_to': prefs.get('notify_to') or '',
        }}

    @app.put('/admin/mail/preferences')
    def put_preferences(body: PreferencesIn, user=Depends(authenticate)):
        superadmin(user)
        notify_to = None
        if body.notify_to is not None:
            try:
                notify_to = ', '.join(parse_recipients(body.notify_to))
            except ValueError:
                raise HTTPException(422, 'Bildirim alıcıları geçersiz (en çok %d adres, virgülle ayırın)'
                                    % MAX_RECIPIENTS) from None
        with connect() as db:
            db.execute(
                'UPDATE mail_preferences SET critical=%s,warning_digest=%s,backup=%s,'
                ' waf=%s,digest_interval_minutes=%s,notify_to=coalesce(%s,notify_to)',
                (body.critical, body.warning_digest, body.backup, body.waf,
                 body.digest_interval_minutes, notify_to))
            mailer._event(db, None, 'preference', body.model_dump())
        return {'status': 'saved'}

    @app.get('/admin/mail/health')
    def mail_health(user=Depends(authenticate)):
        superadmin(user)
        with connect() as db:
            return health(db, path)

    return mailer


def _iso(value):
    if value is None:
        return None
    if isinstance(value, datetime):
        return (value if value.tzinfo else value.replace(tzinfo=timezone.utc)
                ).isoformat().replace('+00:00', 'Z')
    return value
