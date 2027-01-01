"""E-posta Bildirimleri admin surface and the "Şifremi unuttum" flow.

Admin (superadmin only):
  GET    /admin/notifications                 SMTP, types, tunables (never the password)
  PUT    /admin/notifications/smtp            relay settings + master switch
  PUT    /admin/notifications/password        set the SMTP password (root helper, stdin)
  DELETE /admin/notifications/password        clear it (also turns the master switch off)
  PUT    /admin/notifications/types           per-type switches, tunables, operator recipients
  POST   /admin/notifications/test            synchronous test delivery (works while off)
  GET    /admin/notifications/preview/{type}  rendered sample (JSON or .html)

Browser (no session):
  POST /browser/password-reset/request   constant response, never reveals an account
  POST /browser/password-reset/confirm   single-use token -> new password

The SMTP password only ever crosses this process on its way to the helper's
stdin: it is never logged, audited, stored in PostgreSQL or returned.
"""
from __future__ import annotations

import json
import logging
import os
import subprocess
import time
from datetime import datetime, timezone

from fastapi import Depends, HTTPException, Request
from fastapi.responses import HTMLResponse, Response
from pydantic import BaseModel, ConfigDict, Field, field_validator

import mail_templates
import mailer
import notifications as notify
from database import serialize
from identity import PASSWORDS, digest

log = logging.getLogger('cloudpanel.notify.api')

SECRET_HELPER = '/usr/local/sbin/cloudpanel-smtp-secret'
RESET_MIN_SECONDS = 0.6
RESET_IP_LIMIT = 10
RESET_ID_LIMIT = 3
CONFIRM_IP_LIMIT = 20
WINDOW_MINUTES = 15

class StrictModel(BaseModel):
    model_config = ConfigDict(extra='forbid')


class SmtpIn(StrictModel):
    host: str = Field(default='', max_length=253)
    port: int = Field(default=587, ge=1, le=65535)
    mode: str = Field(default='starttls', pattern='^(starttls|ssl|plain)$')
    username: str = Field(default='', max_length=254)
    from_addr: str = Field(default='', max_length=254)
    from_name: str = Field(default='Codebool', max_length=120)
    reply_to: str = Field(default='', max_length=254)
    tls_verify: bool = True
    enabled: bool = False

    @field_validator('host', 'username', 'from_addr', 'from_name', 'reply_to')
    @classmethod
    def clean(cls, value):
        if mailer.CONTROL_RE.search(value):
            raise ValueError('control characters are not allowed')
        return value.strip()


class PasswordIn(StrictModel):
    password: str = Field(min_length=1, max_length=512, repr=False)


class TypesIn(StrictModel):
    types: dict[str, bool] = Field(default_factory=dict)
    due_reminder_days: int | None = Field(default=None, ge=1, le=30)
    quota_threshold_pct: int | None = Field(default=None, ge=50, le=100)
    digest_time: str | None = Field(default=None, pattern=r'^([01][0-9]|2[0-3]):[0-5][0-9]$')
    operator_recipients: str | None = Field(default=None, max_length=2600)
    panel_url: str | None = Field(default=None, max_length=300)


class TestIn(StrictModel):
    to: str | None = Field(default=None, max_length=254)


class ResetRequest(StrictModel):
    identifier: str = Field(min_length=1, max_length=254)


class ResetConfirm(StrictModel):
    token: str = Field(min_length=20, max_length=128, pattern=r'^[A-Za-z0-9_-]+$', repr=False)
    password: str = Field(min_length=12, max_length=256, repr=False)


def invoke_secret_helper(verb, payload=None):
    """Run the root helper; the password goes on stdin only. Output is a
    one-line JSON status that never contains the input."""
    data = json.dumps(payload) if payload is not None else ''
    try:
        result = subprocess.run(['/usr/bin/sudo', '-n', SECRET_HELPER, verb], input=data,
                                capture_output=True, text=True, timeout=20, check=False,
                                env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'})
    except (OSError, subprocess.TimeoutExpired):
        return {'error': 'helper_unavailable'}
    try:
        out = json.loads(result.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        out = {}
    if result.returncode or 'password_set' not in out:
        code = out.get('error') if isinstance(out.get('error'), str) else 'helper_failed'
        return {'error': code[:60]}
    return {'password_set': bool(out['password_set'])}


def install_notifications(app, connect, authenticate, superadmin, env_path=None,
                          secret_helper=None, weak_passwords=frozenset(), record=None):
    path = env_path or os.getenv('CONTROL_SMTP_ENV') or mailer.DEFAULT_ENV_PATH
    helper = secret_helper or invoke_secret_helper

    def password_set():
        return bool(mailer.env_status(path).get('configured'))

    def throttle(db, key, limit):
        db.execute("DELETE FROM login_limits WHERE window_at<now()-make_interval(mins => %s)",
                   (WINDOW_MINUTES,))
        row = db.execute('INSERT INTO login_limits(key,attempts) VALUES(%s,1) ON CONFLICT(key)'
                         ' DO UPDATE SET attempts=login_limits.attempts+1 RETURNING attempts',
                         (digest(key),)).fetchone()
        return row['attempts'] > limit

    def audit(db, request, event, **kwargs):
        if record is not None:
            try:
                with db.transaction():
                    record(db, request, event, **kwargs)
            except Exception:  # noqa: BLE001
                pass

    def state(db):
        settings = mailer.read_settings(db)
        conf = notify.settings(db)
        types = notify.type_states(db)
        prefs = mailer.read_preferences(db)
        return {
            'smtp': {key: settings.get(key) for key in
                     ('host', 'port', 'mode', 'username', 'from_addr', 'from_name', 'reply_to',
                      'enabled', 'tls_verify')} | {
                'last_test_at': mailer._iso(settings.get('last_test_at')),
                'last_error': settings.get('last_error'),
                'password_set': password_set()},
            'settings': {'panel_url': conf.get('panel_url') or '',
                         'panel_url_effective': notify.panel_url(db),
                         'due_reminder_days': int(conf.get('due_reminder_days') or 3),
                         'quota_threshold_pct': int(conf.get('quota_threshold_pct') or 90),
                         'digest_time': conf.get('digest_time') or '08:00',
                         'operator_recipients': prefs.get('notify_to') or ''},
            'types': [{'key': key, 'audience': spec[0], 'label': spec[2], 'description': spec[3],
                       'default': spec[4], 'enabled': bool(types.get(key))}
                      for key, spec in notify.TYPES.items()],
        }

    @app.get('/admin/notifications')
    def get_notifications(user=Depends(authenticate)):
        superadmin(user)
        with connect() as db:
            return state(db)

    @app.put('/admin/notifications/smtp')
    def put_smtp(body: SmtpIn, user=Depends(authenticate)):
        superadmin(user)
        if body.host and not mailer.HOST_RE.match(body.host):
            raise HTTPException(422, 'SMTP sunucusu geçersiz')
        for label, value in (('Gönderen adresi', body.from_addr), ('Yanıt adresi', body.reply_to),
                             ('Kullanıcı adı', body.username if '@' in body.username else '')):
            if value:
                try:
                    mailer.validate_address(value)
                except ValueError:
                    raise HTTPException(422, label + ' geçersiz') from None
        if body.enabled:
            if not body.host or not body.from_addr:
                raise HTTPException(422, 'Etkinleştirmek için SMTP sunucusu ve gönderen adresi gerekir')
            if body.username and not password_set():
                raise HTTPException(409, 'Önce SMTP parolasını kaydedin; parola yokken gönderim açılamaz')
        values = {'host': body.host, 'port': body.port, 'mode': body.mode, 'username': body.username,
                  'from_addr': body.from_addr, 'from_name': body.from_name, 'reply_to': body.reply_to,
                  'enabled': body.enabled, 'tls_verify': body.tls_verify}
        try:
            mailer.assert_no_secret_material(values)
        except ValueError:
            raise HTTPException(422, 'Ayarlarda parola benzeri içerik olamaz') from None
        with connect() as db:
            db.execute('UPDATE mail_settings SET host=%s,port=%s,mode=%s,username=%s,from_addr=%s,'
                       'from_name=%s,reply_to=%s,enabled=%s,tls_verify=%s,updated_at=now() WHERE id',
                       (body.host, body.port, body.mode, body.username, body.from_addr,
                        body.from_name, body.reply_to, body.enabled, body.tls_verify))
            db.execute("INSERT INTO mail_events(event,detail) VALUES('settings',%s::jsonb)",
                       (json.dumps({'enabled': body.enabled, 'mode': body.mode, 'by': user.get('id')}),))
            return state(db)

    @app.put('/admin/notifications/password')
    def put_password(body: PasswordIn, user=Depends(authenticate)):
        superadmin(user)
        value = body.password
        if value != value.strip() or mailer.CONTROL_RE.search(value) or value[0] in '"\'' \
                or value[-1] in '"\'':
            raise HTTPException(422, 'Parola boşluk, tırnak veya kontrol karakteriyle başlayamaz/bitemez')
        result = helper('set', {'password': value})
        del value
        if 'error' in result:
            raise HTTPException(503, 'Parola kaydedilemedi (%s)' % result['error'])
        with connect() as db:
            db.execute("INSERT INTO mail_events(event,detail) VALUES('password-set',%s::jsonb)",
                       (json.dumps({'by': user.get('id')}),))
        return {'password_set': True}

    @app.delete('/admin/notifications/password')
    def delete_password(user=Depends(authenticate)):
        superadmin(user)
        result = helper('clear')
        if 'error' in result:
            raise HTTPException(503, 'Parola silinemedi (%s)' % result['error'])
        with connect() as db:
            db.execute("UPDATE mail_settings SET enabled=false,updated_at=now() WHERE id AND username<>''")
            db.execute("INSERT INTO mail_events(event,detail) VALUES('password-clear',%s::jsonb)",
                       (json.dumps({'by': user.get('id')}),))
        return {'password_set': False}

    @app.put('/admin/notifications/types')
    def put_types(body: TypesIn, user=Depends(authenticate)):
        superadmin(user)
        unknown = set(body.types) - set(notify.TYPES)
        if unknown:
            raise HTTPException(422, 'Bilinmeyen e-posta türü')
        recipients = None
        if body.operator_recipients is not None:
            try:
                recipients = ', '.join(mailer.parse_recipients(body.operator_recipients))
            except ValueError:
                raise HTTPException(422, 'Operatör alıcıları geçersiz (en çok 10 adres, virgülle ayırın)') from None
        panel = None
        if body.panel_url is not None:
            panel = body.panel_url.strip().rstrip('/')
            if panel and not (mail_templates.safe_url(panel) and panel.count('/') == 2):
                raise HTTPException(422, 'Panel adresi https://alan-adi biçiminde olmalı')
        with connect() as db:
            for key, enabled in body.types.items():
                db.execute('INSERT INTO notification_types(key,audience,enabled) VALUES(%s,%s,%s)'
                           ' ON CONFLICT (key) DO UPDATE SET enabled=EXCLUDED.enabled,updated_at=now()',
                           (key, notify.TYPES[key][0], bool(enabled)))
            db.execute('UPDATE notification_settings SET'
                       ' due_reminder_days=coalesce(%s,due_reminder_days),'
                       ' quota_threshold_pct=coalesce(%s,quota_threshold_pct),'
                       ' digest_time=coalesce(%s,digest_time), panel_url=coalesce(%s,panel_url),'
                       ' updated_at=now() WHERE id',
                       (body.due_reminder_days, body.quota_threshold_pct, body.digest_time, panel))
            if recipients is not None:
                db.execute('UPDATE mail_preferences SET notify_to=%s', (recipients,))
            db.execute("INSERT INTO mail_events(event,detail) VALUES('notification-settings',%s::jsonb)",
                       (json.dumps({'types': body.types, 'by': user.get('id')}),))
            return state(db)

    @app.post('/admin/notifications/test')
    def send_test(body: TestIn | None = None, user=Depends(authenticate)):
        """Deliver one test message synchronously, outside the queue, so the
        relay can be verified before live delivery is switched on."""
        superadmin(user)
        with connect() as db:
            settings = mailer.read_settings(db)
            try:
                targets = ([mailer.validate_address(body.to)] if body and body.to
                           else notify.operator_recipients(db))
            except ValueError:
                raise HTTPException(422, 'Test alıcısı geçersiz') from None
        if not settings.get('host') or not settings.get('from_addr'):
            raise HTTPException(409, 'SMTP sunucusu ve gönderen adresi tanımlı değil')
        if not targets:
            raise HTTPException(409, 'Test alıcısı yok; operatör alıcısı girin')
        engine = mailer.Mailer(connect, env_path=path, attempts=1)
        rendered = mail_templates.render('test_mail', {
            'sent_at': datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z'),
            'host': settings.get('host'), 'mode': settings.get('mode')})
        password = None
        try:
            username, password = engine.credentials(settings)
            mailer.assert_no_secret_material(settings, password)
            message = mailer.format_message(settings, targets[0], targets[1:], rendered['subject'],
                                            rendered['text'], rendered['html'])
            engine._smtp_send(settings, username, password, message, targets[0], targets[1:])
            error = None
        except Exception as exc:  # noqa: BLE001 - reported redacted
            error = mailer.redact_error(exc, password)
        password = None
        with connect() as db:
            db.execute('UPDATE mail_settings SET last_test_at=now(),last_error=%s WHERE id', (error,))
            db.execute("INSERT INTO mail_events(event,detail) VALUES('test',%s::jsonb)",
                       (json.dumps({'ok': error is None, 'error': error}),))
        if error:
            raise HTTPException(503, 'Test e-postası gönderilemedi: ' + error)
        return {'status': 'sent', 'to': targets}

    @app.get('/admin/notifications/preview/{name}')
    def preview(name: str, user=Depends(authenticate)):
        superadmin(user)
        html_mode = name.endswith('.html')
        key = name[:-5] if html_mode else name
        if key not in notify.TYPES:
            raise HTTPException(404, 'Bilinmeyen e-posta türü')
        with connect() as db:
            panel = notify.panel_url(db) or 'https://panel.example.com'
        rendered = notify.preview(key, panel)
        if html_mode:
            # Served under the panel's strict CSP: inline e-mail styles are not
            # applied here, but structure, text and links are exactly as sent.
            return HTMLResponse(rendered['html'])
        return {'type': key, 'subject': rendered['subject'], 'text': rendered['text']}

    # ------------------------------------------------- password reset flow
    def pad(started):
        remaining = RESET_MIN_SECONDS - (time.monotonic() - started)
        if remaining > 0:
            time.sleep(remaining)

    @app.post('/browser/password-reset/request')
    def reset_request(body: ResetRequest, request: Request):
        started = time.monotonic()
        ip = request.client.host if request.client else 'unknown'
        identifier = body.identifier.strip().lower()
        with connect() as db:
            serialize(db)
            ip_blocked = throttle(db, 'pwreset:ip:' + ip, RESET_IP_LIMIT)
            id_blocked = throttle(db, 'pwreset:id:' + identifier, RESET_ID_LIMIT)
        if ip_blocked:
            pad(started)
            raise HTTPException(429, 'Çok fazla deneme; biraz sonra tekrar deneyin')
        if not id_blocked and not mailer.CONTROL_RE.search(identifier):
            try:
                with connect() as db:
                    users = db.execute(
                        "SELECT id,username FROM users WHERE role IN ('customer','reseller')"
                        ' AND enabled AND deleted_at IS NULL AND email IS NOT NULL'
                        ' AND (username=%s OR lower(email)=%s) ORDER BY created_at LIMIT 3',
                        (identifier, identifier)).fetchall()
                    for user in users:
                        notify.send_password_reset(db, user)
                        audit(db, request, 'password_reset_requested', username=user['username'],
                              user_id=user['id'])
            except Exception as exc:  # noqa: BLE001 - the answer never changes
                log.warning('password reset request failed: %s', exc.__class__.__name__)
        pad(started)
        return {'status': 'ok'}

    @app.post('/browser/password-reset/confirm', status_code=204)
    def reset_confirm(body: ResetConfirm, request: Request):
        ip = request.client.host if request.client else 'unknown'
        with connect() as db:
            serialize(db)
            blocked = throttle(db, 'pwreset-confirm:ip:' + ip, CONFIRM_IP_LIMIT)
        if blocked:
            raise HTTPException(429, 'Çok fazla deneme; biraz sonra tekrar deneyin')
        invalid = HTTPException(400, 'Bağlantı geçersiz veya süresi dolmuş. Yeni bir sıfırlama isteyin.')
        hashed = notify.token_hash(body.token)
        with connect() as db:
            row = db.execute(
                'SELECT t.user_id,u.username FROM password_reset_tokens t JOIN users u ON u.id=t.user_id'
                ' WHERE t.token_hash=%s AND t.used_at IS NULL AND t.expires_at>now()'
                ' AND u.enabled AND u.deleted_at IS NULL', (hashed,)).fetchone()
        if not row:
            raise invalid
        candidate = body.password
        if candidate.lower() in weak_passwords or row['username'].lower() in candidate.lower():
            raise HTTPException(422, 'Parola çok zayıf: kullanıcı adını içermemeli ve yaygın bir parola olmamalı')
        encoded = PASSWORDS.hash(candidate)
        with connect() as db:
            serialize(db)
            # Single use: the token is burnt in the same transaction that sets
            # the password; a concurrent second use finds used_at set.
            used = db.execute('UPDATE password_reset_tokens SET used_at=now() WHERE token_hash=%s'
                              ' AND used_at IS NULL AND expires_at>now() RETURNING user_id',
                              (hashed,)).fetchone()
            if not used:
                raise invalid
            db.execute('UPDATE password_reset_tokens SET used_at=now() WHERE user_id=%s'
                       ' AND used_at IS NULL', (used['user_id'],))
            db.execute('UPDATE users SET password_hash=%s WHERE id=%s', (encoded, used['user_id']))
            db.execute('DELETE FROM sessions WHERE user_id=%s', (used['user_id'],))
            audit(db, request, 'password_reset', username=row['username'], user_id=used['user_id'])
        return Response(status_code=204)

    # Initial panel URL: the public browser origin, editable later.
    try:
        default = notify.default_panel_url()
        if default:
            with connect() as db:
                db.execute("UPDATE notification_settings SET panel_url=%s WHERE id AND panel_url=''",
                           (default,))
    except Exception:  # noqa: BLE001 - table may not exist before migration
        pass
