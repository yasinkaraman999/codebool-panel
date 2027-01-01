"""Telegram channel settings (Bildirimler › Telegram), superadmin only.

  GET    /admin/notifications/telegram         settings, event switches, send log
  PUT    /admin/notifications/telegram         chat id, master switch, per-event switches
  PUT    /admin/notifications/telegram/token   set the bot token (root helper, stdin)
  DELETE /admin/notifications/telegram/token   clear it (also turns the channel off)
  POST   /admin/notifications/telegram/test    synchronous test message (rate limited)

The bot token only crosses this process on its way to the helper's stdin and,
for delivery, from the 0600 file into the HTTPS request. It is never logged,
audited, stored in PostgreSQL or returned: responses carry ``token_set`` and at
most the last four characters.
"""
from __future__ import annotations

import json
import subprocess

from fastapi import Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

import telegram
from identity import digest

SECRET_HELPER = '/usr/local/sbin/cloudpanel-telegram-secret'
TEST_LIMIT = 5
WINDOW_MINUTES = 15


class StrictModel(BaseModel):
    model_config = ConfigDict(extra='forbid')


class TelegramIn(StrictModel):
    enabled: bool = False
    chat_id: str = Field(default='', max_length=40)
    events: dict[str, bool] = Field(default_factory=dict)


class TokenIn(StrictModel):
    token: str = Field(min_length=1, max_length=128, repr=False)


def invoke_secret_helper(verb, payload=None):
    """Run the root helper; the token goes on stdin only. Output is a one-line
    JSON status that never contains the input."""
    data = json.dumps(payload) if payload is not None else ''
    try:
        result = subprocess.run(['/usr/bin/sudo', '-n', SECRET_HELPER, verb], input=data,
                                capture_output=True, text=True, timeout=20, check=False,
                                env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'})
    except (OSError, subprocess.TimeoutExpired):
        return {'error': 'helper_unavailable'}
    finally:
        data = None
    try:
        out = json.loads(result.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError):
        out = {}
    if result.returncode or 'token_set' not in out:
        code = out.get('error') if isinstance(out.get('error'), str) else 'helper_failed'
        return {'error': code[:60]}
    return {'token_set': bool(out['token_set'])}


def install_telegram(app, connect, authenticate, superadmin, env_path=None,
                     secret_helper=None, sender=None, record=None):
    helper = secret_helper or invoke_secret_helper

    def audit(db, request, event, user, meta=None):
        if record is None:
            return
        try:
            with db.transaction():
                record(db, request, event, user=user, meta=meta or {})
        except Exception:  # noqa: BLE001 - audit never blocks the action
            pass

    def throttled(db, key):
        db.execute("DELETE FROM login_limits WHERE window_at<now()-make_interval(mins => %s)",
                   (WINDOW_MINUTES,))
        row = db.execute('INSERT INTO login_limits(key,attempts) VALUES(%s,1) ON CONFLICT(key)'
                         ' DO UPDATE SET attempts=login_limits.attempts+1 RETURNING attempts',
                         (digest(key),)).fetchone()
        return row['attempts'] > TEST_LIMIT

    def state(db):
        conf = telegram.read_settings(db)
        status = telegram.token_status(env_path)
        log = db.execute(
            'SELECT id,event,status,attempts,last_error,created_at,sent_at,'
            "split_part(body, E'\\n', 1) AS title FROM telegram_outbox"
            ' ORDER BY created_at DESC LIMIT 30').fetchall()
        return {
            'enabled': bool(conf['enabled']),
            'chat_id': conf['chat_id'] or '',
            'token_set': status['token_set'],
            'token_hint': status['token_hint'],
            'token_code': status['code'] if status['code'] not in (None, 'token_missing') else None,
            'last_test_at': _iso(conf.get('last_test_at')),
            'last_error': conf.get('last_error'),
            'rate_per_minute': telegram.RATE_PER_MINUTE,
            'events': [{'key': key, 'label': spec[0], 'description': spec[1], 'default': spec[2],
                        'enabled': conf['events'][key]} for key, spec in telegram.EVENTS.items()],
            'log': [{'id': str(row['id']), 'event': row['event'], 'status': row['status'],
                     'attempts': row['attempts'], 'last_error': row['last_error'],
                     'title': row['title'], 'created_at': _iso(row['created_at']),
                     'sent_at': _iso(row['sent_at'])} for row in log],
        }

    @app.get('/admin/notifications/telegram')
    def get_telegram(user=Depends(authenticate)):
        superadmin(user)
        with connect() as db:
            return state(db)

    @app.put('/admin/notifications/telegram')
    def put_telegram(body: TelegramIn, request: Request, user=Depends(authenticate)):
        superadmin(user)
        if set(body.events) - set(telegram.EVENTS):
            raise HTTPException(422, 'Bilinmeyen Telegram olayı')
        chat_id = ''
        if body.chat_id.strip():
            try:
                chat_id = telegram.normalize_chat_id(body.chat_id)
            except ValueError:
                raise HTTPException(422, 'Sohbet kimliği geçersiz: sayı (ör. -1001234567890) veya @kanaladi olmalı') from None
        if body.enabled:
            if not chat_id:
                raise HTTPException(422, 'Etkinleştirmek için sohbet kimliği gerekir')
            if not telegram.token_status(env_path)['token_set']:
                raise HTTPException(409, 'Önce bot anahtarını (token) kaydedin')
        with connect() as db:
            current = telegram.read_settings(db)
            events = {key: bool(body.events.get(key, current['events'][key])) for key in telegram.EVENTS}
            db.execute('UPDATE telegram_settings SET enabled=%s,chat_id=%s,events=%s::jsonb,'
                       'enabled_at=CASE WHEN %s AND NOT enabled THEN now()'
                       ' WHEN %s THEN coalesce(enabled_at, now()) ELSE enabled_at END,'
                       'updated_at=now() WHERE id',
                       (body.enabled, chat_id, json.dumps(events), body.enabled, body.enabled))
            audit(db, request, 'telegram_settings', user,
                  {'enabled': body.enabled, 'events': events})
            return state(db)

    @app.put('/admin/notifications/telegram/token')
    def put_token(body: TokenIn, request: Request, user=Depends(authenticate)):
        superadmin(user)
        value = body.token.strip()
        if not telegram.valid_token(value):
            raise HTTPException(422, 'Bot anahtarı biçimi geçersiz (ör. 123456789:AA…; BotFather’dan kopyalayın)')
        result = helper('set', {'token': value})
        value = None
        if 'error' in result:
            raise HTTPException(503, 'Bot anahtarı kaydedilemedi (%s)' % result['error'])
        with connect() as db:
            audit(db, request, 'telegram_token_set', user)
        status = telegram.token_status(env_path)
        return {'token_set': status['token_set'], 'token_hint': status['token_hint']}

    @app.delete('/admin/notifications/telegram/token')
    def delete_token(request: Request, user=Depends(authenticate)):
        superadmin(user)
        result = helper('clear')
        if 'error' in result:
            raise HTTPException(503, 'Bot anahtarı silinemedi (%s)' % result['error'])
        with connect() as db:
            db.execute('UPDATE telegram_settings SET enabled=false,updated_at=now() WHERE id')
            audit(db, request, 'telegram_token_clear', user)
        return {'token_set': False, 'token_hint': None}

    @app.post('/admin/notifications/telegram/test')
    def send_test(request: Request, user=Depends(authenticate)):
        """Send one test message now (works while the channel is off)."""
        superadmin(user)
        with connect() as db:
            conf = telegram.read_settings(db)
            blocked = throttled(db, 'telegram-test:%s' % user.get('id'))
        if blocked:
            raise HTTPException(429, 'Çok fazla test denemesi; 15 dakika sonra tekrar deneyin')
        if not conf['chat_id']:
            raise HTTPException(409, 'Önce sohbet kimliğini kaydedin')
        if not telegram.token_status(env_path)['token_set']:
            raise HTTPException(409, 'Önce bot anahtarını (token) kaydedin')
        ok, error = telegram.send_test(connect, env_path, sender)
        with connect() as db:
            db.execute('UPDATE telegram_settings SET last_test_at=now(),last_error=%s WHERE id', (error,))
            audit(db, request, 'telegram_test', user, {'ok': ok, 'error': error})
        if not ok:
            raise HTTPException(502, 'Telegram test mesajı gönderilemedi: ' + (error or 'bilinmeyen hata'))
        return {'status': 'sent', 'chat_id': conf['chat_id']}


def _iso(value):
    if value is None:
        return None
    try:
        return value.isoformat().replace('+00:00', 'Z')
    except AttributeError:
        return str(value)
