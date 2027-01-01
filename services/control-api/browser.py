"""Same-origin browser surface. Bearer API and its authorization remain unchanged."""
from pathlib import Path
import hmac
import re
import logging
import os
import secrets
import time
from fastapi import Request
from fastapi.responses import FileResponse, JSONResponse, Response
from pydantic import BaseModel, ConfigDict, Field
from identity import digest

TIMING_LOG = logging.getLogger('control.timing')
SLOW_REQUEST_MS = float(os.getenv('CONTROL_SLOW_REQUEST_MS', '500') or 500)
SESSION = 'control_session'
CSRF = 'control_csrf'
ASSETS = Path(__file__).with_name('static')
I18N_NAME = re.compile(r'[a-z]{2}\.js')
ICON_FRAMES = 12


def icon_frame(number):
    """One frame of the tab icon (app.js uiIconPlay): the ring draws itself over a
    faint one, the tail comes last. The last frame is codebool-icon.svg."""
    part = min(1.0, (number + 1) / (ICON_FRAMES - 2))
    ring = round(100 * (1 - (1 - part) ** 2), 1)
    tail = min(1.0, max(0.0, (number + 3 - ICON_FRAMES) / 2))
    arc = 'd="M566 874.2A380 380 0 1 1 690 829.1" pathLength="100" fill="none" stroke="#E62923" stroke-width="150"'
    return ('<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 1100 1100">'
            '<rect width="1100" height="1100" rx="220" fill="#F2F2EF"/><g transform="translate(80 40) scale(.86)">'
            + ('<path %s stroke-opacity=".18"/>' % arc if ring < 100 else '')
            + '<path %s%s/>' % (arc, ' stroke-dasharray="%s 200"' % ring if ring < 100 else '')
            + ('<path d="M655 690L%s %s" stroke="#E62923" stroke-width="110"/>'
               % (round(655 + 135 * tail), round(690 + 260 * tail)) if tail else '')
            + '</g></svg>')


def install_browser(app, connect, login, logout, authenticate, Login, twofa=None, pending_seconds=1800):
    origins = set(os.getenv('CONTROL_BROWSER_ORIGINS', 'http://127.0.0.1:18880,http://localhost:18880').split(','))

    @app.middleware('http')
    async def browser_security(request, call_next):
        cookie = request.cookies.get(SESSION)
        # /ui/menu and /ui/counts are the role-scoped API contract; only
        # asset/browser paths are bound to the loopback browser origin.
        api_path = request.url.path in ('/ui/menu', '/ui/counts', '/ui/operations',
                                        '/ui/search', '/ui/operations/active')
        # Provider webhooks authenticate with an HMAC over the raw body, not a
        # cookie. They must bypass both the browser-origin host check and CSRF:
        # GitHub sends its own Host header and has no CSRF token.
        webhook_path = request.url.path.startswith('/webhooks/git/')
        browser_path = not webhook_path and (request.url.path == '/' or (
            not api_path and request.url.path.startswith(('/ui/', '/browser/'))))
        if (browser_path or (cookie and not webhook_path)) and request.headers.get('host') not in {origin.split('://', 1)[1] for origin in origins}:
            return JSONResponse({'detail': 'Untrusted browser host'}, status_code=400)
        browser_mutation = not webhook_path and (
            request.url.path in ('/browser/login', '/browser/password-reset/request',
                                 '/browser/password-reset/confirm')
            or (cookie and request.method not in ('GET', 'HEAD', 'OPTIONS')))
        if browser_mutation:
            csrf = request.cookies.get(CSRF, '')
            supplied = request.headers.get('x-csrf-token', '')
            if request.headers.get('origin') not in origins or not csrf or not hmac.compare_digest(csrf, supplied):
                return JSONResponse({'detail': 'Browser request verification failed'}, status_code=403)
        started = time.perf_counter()
        response = await call_next(request)
        elapsed_ms = (time.perf_counter() - started) * 1000
        # Handler time up to the response headers: visible in the browser's
        # network panel; slow calls are logged by route template (no ids,
        # no query values) so the journal never carries user data.
        response.headers['Server-Timing'] = 'app;dur=%.1f' % elapsed_ms
        if elapsed_ms >= SLOW_REQUEST_MS:
            route = request.scope.get('route')
            TIMING_LOG.warning('slow request %s %s %.0f ms', request.method,
                               getattr(route, 'path', 'unmatched'), elapsed_ms)
        if request.url.path.startswith(('/ui/brand/', '/ui/icon/')) and response.status_code < 400:
            # Content-addressed branding assets are immutable; the route sets
            # the same value. The tab icon frames repeat every few seconds.
            response.headers.setdefault(
                'Cache-Control', 'public, max-age=31536000, immutable')
        else:
            response.headers['Cache-Control'] = 'no-store'
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['Referrer-Policy'] = 'no-referrer'
        response.headers['Content-Security-Policy'] = "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
        if os.getenv('CONTROL_COOKIE_SECURE') == '1':
            # TLS-only origin (bootstrap sets this): browsers must never fall back to http.
            response.headers['Strict-Transport-Security'] = 'max-age=31536000'
        return response

    @app.get('/', include_in_schema=False)
    def index():
        return FileResponse(ASSETS / 'index.html')

    @app.get('/ui/{name}', include_in_schema=False)
    def asset(name: str):
        if name not in ('app.js', 'i18n.js', 'style.css', 'views.css', 'theme.css', 'skin-v2.css', 'mobile.css', 'invoice.css', 'share.css',
                        'codebool-logo.svg', 'codebool-icon.svg'):
            return JSONResponse({'detail': 'Not found'}, status_code=404)
        return FileResponse(ASSETS / name)

    @app.get('/ui/icon/{number}.svg', include_in_schema=False)
    def icon_asset(number: int):
        if not 0 <= number < ICON_FRAMES:
            return JSONResponse({'detail': 'Not found'}, status_code=404)
        return Response(icon_frame(number), media_type='image/svg+xml')

    @app.get('/ui/i18n/{name}', include_in_schema=False)
    def i18n_asset(name: str):
        # Translation dictionaries (static/i18n/<lang>.js, docs/i18n.md). Only a
        # two-letter code that has a reviewed file is servable; the regex keeps
        # every path segment inside static/i18n. Turkish is the source language
        # and has no dictionary.
        if not I18N_NAME.fullmatch(name):
            return JSONResponse({'detail': 'Not found'}, status_code=404)
        target = ASSETS / 'i18n' / name
        if not target.is_file():
            return JSONResponse({'detail': 'Not found'}, status_code=404)
        return FileResponse(target, media_type='text/javascript')

    @app.get('/ui/views/{name}', include_in_schema=False)
    def view_asset(name: str):
        # Only the reviewed domain-tab modules are servable; the lookup is an
        # explicit allow-list so no path segment can escape static/views.
        if name not in ('dns.js', 'ssl.js', 'mail.js', 'mail-ops.js', 'files.js', 'logs.js',
                        'stats.js', 'wordpress.js', 'operations.js',
                        'stats-page.js', 'settings.js', 'profile.js',
                        'extensions.js', 'git.js', 'brand.js',
                        'php.js', 'backups.js',
                        'site-type.js', 'wordpress-page.js', 'php-apps.js',
                        'docker-page.js', 'customers.js', 'resources.js',
                        'web-rules.js', 'redirects.js', 'sftp.js', 'dbremote.js', 'services.js', 'firewall.js', 'world.js', 'security-overview.js', 'commands.js', 'site-alerts.js', 'menu.js', 'resellers.js', 'updates.js',
                        'billing.js', 'billing-extra.js', 'notifications.js', 'uptime.js', 'addons.js', 'docker-plan.js', 'docker-board.js', 'docker-apps.js',
                        'docker-admin.js', 'docker-ui.js', 'help.js', 'file-browser.js', 'disk-usage.js', 'node-app.js', 'node-page.js',
                        'palette.js', 'tasks.js', 'table.js', 'panel-version.js'):
            return JSONResponse({'detail': 'Not found'}, status_code=404)
        target = ASSETS / 'views' / name
        if not target.is_file():
            return JSONResponse({'detail': 'Not found'}, status_code=404)
        return FileResponse(target)

    @app.get('/browser/session')
    def session(request: Request):
        stage = None
        username = None
        with connect() as db:
            setup = not bool(db.execute("SELECT 1 FROM users WHERE role='superadmin'").fetchone())
            cookie = request.cookies.get(SESSION)
            if cookie:
                row = db.execute(
                    "SELECT u.username, s.mfa_state FROM sessions s JOIN users u ON u.id=s.user_id "
                    "WHERE s.token_hash=%s AND s.expires_at>now() AND u.enabled",
                    (digest(cookie),)).fetchone()
                if row and row['mfa_state'] != 'verified':
                    stage, username = row['mfa_state'], row['username']
        payload = {'setup_required': setup}
        if stage:
            payload.update({'mfa_stage': stage, 'mfa_user': username})
        response = JSONResponse(payload)
        return set_csrf(response, request)

    def set_csrf(response, request):
        existing = request.cookies.get(CSRF, '')
        csrf = existing if len(existing) == 43 and all(c.isalnum() or c in '-_' for c in existing) else secrets.token_urlsafe(32)
        response.set_cookie(CSRF, csrf, httponly=False, samesite='strict', max_age=28800, secure=os.getenv('CONTROL_COOKIE_SECURE') == '1', path='/')
        return response

    def set_session(response, request, token, max_age=28800):
        # HTTP is permitted only over the documented loopback SSH tunnel. For a
        # future TLS origin set CONTROL_COOKIE_SECURE=1 before changing origins.
        response.set_cookie(SESSION, token, httponly=True, samesite='strict', max_age=max_age, secure=os.getenv('CONTROL_COOKIE_SECURE') == '1', path='/')
        # Same token, new lifetime: the CSRF cookie must not run out before the session.
        return set_csrf(response, request)

    @app.post('/browser/login')
    def browser_login(body: Login, request: Request):
        result = login(body, request)
        payload = {'user': result['user']}
        mfa = bool(result.get('mfa_required'))
        if mfa:
            payload.update({'mfa_required': True, 'mfa_stage': result['mfa_stage']})
        response = JSONResponse(payload)
        return set_session(response, request, result['access_token'], pending_seconds if mfa else 28800)

    if twofa is not None:
        class BrowserCode(BaseModel):
            model_config = ConfigDict(extra='forbid')
            code: str = Field(min_length=6, max_length=11)

        @app.post('/browser/2fa/verify')
        def browser_verify(body: BrowserCode, request: Request):
            result = twofa['verify'](request, body.code)
            return set_session(JSONResponse({'mfa_required': False}), request, result['access_token'])

        @app.post('/browser/2fa/recovery')
        def browser_recovery(body: BrowserCode, request: Request):
            result = twofa['recovery'](request, body.code)
            return set_session(JSONResponse({'mfa_required': False,
                                            'remaining_codes': result.get('remaining_codes')}), request,
                               result['access_token'])

        @app.post('/browser/2fa/confirm')
        def browser_confirm(body: BrowserCode, request: Request):
            result = twofa['confirm'](request, body.code)
            return set_session(JSONResponse({'recovery_codes': result['recovery_codes']}), request,
                               result['access_token'])

        class BrowserDisable(BaseModel):
            model_config = ConfigDict(extra='forbid')
            password: str = Field(min_length=1, max_length=256)
            code: str = Field(min_length=6, max_length=11)
            confirm: str = Field(min_length=1, max_length=64)

        @app.post('/browser/2fa/disable')
        def browser_disable(body: BrowserDisable, request: Request):
            from auth_2fa import DisableBody
            payload = DisableBody(password=body.password, code=body.code, confirm=body.confirm)
            result = twofa['disable'](request, payload)
            return set_session(JSONResponse({'mfa_required': False}), request, result['access_token'])

    @app.post('/browser/logout', status_code=204)
    def browser_logout(request: Request):
        # Revocation is idempotent, even for an expired/disabled account.
        with connect() as db:
            db.execute('DELETE FROM sessions WHERE token_hash=%s', (digest(request.cookies.get(SESSION, '')),))
        response = JSONResponse(None, status_code=204)
        response.delete_cookie(SESSION, path='/')
        return response
