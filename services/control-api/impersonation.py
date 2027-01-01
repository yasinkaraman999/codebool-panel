"""Plesk "Müşteri olarak oturum aç" (log in as customer), security-reviewed.

* Who: a superadmin for any customer, a reseller for its own customers. Only
  enabled, non-deleted ``customer`` accounts can be entered; never an
  operator account, never from a legacy token, never nested.
* Session: a new ``sessions`` row for the customer with ``impersonator_id``,
  fixed 30 minute lifetime, no extension. The operator's own session is not
  revoked: its raw token moves to an HttpOnly cookie scoped to
  ``/browser/impersonation`` only, and comes back on stop.
* While impersonating, authenticate() refuses credential changes (password,
  2FA, user edits) and starting another impersonation (IMPERSONATION_DENY).
* Start and stop are audited with the operator as actor and the customer as
  target. The operator's account being disabled ends the session at once
  (authenticate joins the impersonator and requires it enabled).
"""
import os
import secrets

from fastapi import Depends, HTTPException, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from auth_2fa import safe_record
from identity import digest

SESSION = 'control_session'
RETURN = 'control_return'
RETURN_PATH = '/browser/impersonation'
LIFETIME = 30 * 60
# Paths an impersonated session may never call (prefix match, any method
# except GET where noted by the caller).
IMPERSONATION_DENY = ('/auth/password', '/auth/2fa', '/browser/2fa', '/auth/tokens',
                      '/browser/impersonation/start', '/users/')


def impersonation_denied(path, method):
    if method in ('GET', 'HEAD', 'OPTIONS'):
        return False
    return any(path.startswith(p) for p in IMPERSONATION_DENY)


class Start(BaseModel):
    model_config = ConfigDict(extra='forbid')
    user_id: str = Field(min_length=1, max_length=64)


def install_impersonation(app, connect, authenticate):
    secure = os.getenv('CONTROL_COOKIE_SECURE') == '1'

    @app.middleware('http')
    async def impersonation_trail(request, call_next):
        """Every change made from an impersonation session is audited with the
        operator as well as the customer (method, path and status only; never
        the body)."""
        response = await call_next(request)
        cookie = request.cookies.get(SESSION)
        if (cookie and request.method not in ('GET', 'HEAD', 'OPTIONS')
                and not request.url.path.startswith(RETURN_PATH)):
            try:
                with connect() as db:
                    row = db.execute(
                        'SELECT s.user_id,u.username,s.impersonator_id,iu.username AS operator'
                        ' FROM sessions s JOIN users u ON u.id=s.user_id'
                        ' JOIN users iu ON iu.id=s.impersonator_id'
                        ' WHERE s.token_hash=%s AND s.impersonator_id IS NOT NULL',
                        (digest(cookie),)).fetchone()
                    if row:
                        safe_record(db, request, 'impersonated_action', user_id=row['user_id'],
                                    username=row['username'],
                                    meta={'impersonated_by': row['operator'],
                                          'impersonator_id': row['impersonator_id'],
                                          'method': request.method,
                                          'path': request.url.path[:200],
                                          'status': response.status_code})
            except Exception:  # noqa: BLE001 - the trail must never break a request
                pass
        return response

    @app.post('/browser/impersonation/start')
    def start(body: Start, request: Request, user=Depends(authenticate)):
        if user.get('legacy') or user.get('impersonator_id'):
            raise HTTPException(403, 'Bu oturumdan müşteri oturumu açılamaz')
        if user['role'] not in ('superadmin', 'reseller'):
            raise HTTPException(403, 'Yetki yok')
        operator_token = request.cookies.get(SESSION)
        if not operator_token:
            raise HTTPException(400, 'Tarayıcı oturumu gerekli')
        with connect() as db:
            # A superadmin may also enter a reseller (Plesk "log in as reseller");
            # a reseller only its own customers. Never a superadmin account.
            roles = ('customer', 'reseller') if user['role'] == 'superadmin' else ('customer',)
            target = db.execute(
                'SELECT id,username,role,reseller_id FROM users WHERE id=%s AND role = ANY(%s)'
                ' AND enabled AND deleted_at IS NULL', (body.user_id, list(roles))).fetchone()
            if not target or (user['role'] == 'reseller' and target['reseller_id'] != user['id']):
                raise HTTPException(404, 'Müşteri bulunamadı')
            token = secrets.token_urlsafe(48)
            db.execute(
                "INSERT INTO sessions(token_hash,user_id,expires_at,mfa_state,impersonator_id)"
                " VALUES(%s,%s,now()+make_interval(secs => %s),'verified',%s)",
                (digest(token), target['id'], LIFETIME, user['id']))
            safe_record(db, request, 'impersonate_start', user=user,
                        meta={'customer_id': target['id'], 'customer': target['username'],
                              'role': target['role'], 'minutes': LIFETIME // 60})
        response = JSONResponse({'status': 'ok', 'username': target['username'],
                                 'expires_in': LIFETIME})
        response.set_cookie(SESSION, token, httponly=True, samesite='strict', max_age=LIFETIME,
                            secure=secure, path='/')
        response.set_cookie(RETURN, operator_token, httponly=True, samesite='strict',
                            max_age=LIFETIME + 300, secure=secure, path=RETURN_PATH)
        return response

    @app.post('/browser/impersonation/stop')
    def stop(request: Request):
        current = request.cookies.get(SESSION, '')
        returning = request.cookies.get(RETURN, '')
        restored = False
        with connect() as db:
            row = db.execute(
                'SELECT s.user_id,s.impersonator_id,u.username FROM sessions s'
                ' JOIN users u ON u.id=s.user_id WHERE s.token_hash=%s',
                (digest(current),)).fetchone() if current else None
            if not row or not row['impersonator_id']:
                raise HTTPException(400, 'Müşteri oturumu açık değil')
            db.execute('DELETE FROM sessions WHERE token_hash=%s', (digest(current),))
            operator = db.execute(
                'SELECT u.id,u.username FROM sessions s JOIN users u ON u.id=s.user_id'
                " WHERE s.token_hash=%s AND s.expires_at>now() AND u.enabled AND s.mfa_state='verified'"
                ' AND s.impersonator_id IS NULL', (digest(returning),)).fetchone() if returning else None
            restored = bool(operator and operator['id'] == row['impersonator_id'])
            actor = db.execute('SELECT * FROM users WHERE id=%s', (row['impersonator_id'],)).fetchone()
            safe_record(db, request, 'impersonate_stop', user=actor,
                        meta={'customer_id': row['user_id'], 'customer': row['username'],
                              'restored': restored})
        response = JSONResponse({'status': 'ok', 'restored': restored})
        response.delete_cookie(RETURN, path=RETURN_PATH)
        if restored:
            response.set_cookie(SESSION, returning, httponly=True, samesite='strict', max_age=28800,
                                secure=secure, path='/')
        else:
            response.delete_cookie(SESSION, path='/')
        return response
