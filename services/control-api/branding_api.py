"""White-label branding API (global brand + one brand per reseller).

Two scopes share one schema. ``global`` (reseller_id IS NULL) is the panel-wide
brand; a ``reseller`` row overrides it for that reseller and every customer
under it. Resolution is server-side only: the client never chooses a scope.

Security decisions, in order of importance:

* Text is *data*. The API rejects ``<``/``>`` and control characters, bounds
  every field and never stores HTML or CSS. There is no custom_css column by
  design (documented in ``docs/branding.md``); the UI escapes all values again.
* Assets are passive raster images only. SVG is rejected at both the declared
  Content-Type and the magic-byte sniff, so a stored file can never execute
  script in the panel origin. JPEG/PNG/WebP are accepted after a bounded read
  (512 KiB), a magic-byte check that must match the declared type and a header
  dimension parse. Pillow is not a runtime dependency, so the bytes are stored
  as-is; the allow-list is what makes that safe.
* Files live outside the database in ``CONTROL_BRAND_ROOT``
  (default ``/var/lib/cloudpanel-control/brand``), are content-addressed by
  sha256, written with ``O_EXCL|O_NOFOLLOW`` and served with a long immutable
  cache plus ``X-Content-Type-Options: nosniff``.
* Every mutation is CSRF-checked when a browser session cookie is present,
  role-scoped (superadmin for global, owner reseller for its own row) and
  written to ``branding_events``.
* ``GET /branding`` is the only unauthenticated read. It resolves the session
  cookie when present (login page has none) and returns public fields only: no
  file paths, hashes, actor ids or asset internals.

``install_branding`` is the whole wiring; it also registers a mail template
brand resolver so transactional mail uses the global brand name and support
address with the previous hardcoded values as fallback.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import struct
import time
from pathlib import Path
from typing import Optional
from uuid import UUID

from fastapi import Depends, File, Form, HTTPException, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse, Response
from pydantic import BaseModel, ConfigDict, Field

from identity import digest

BRAND_ROOT = '/var/lib/cloudpanel-control/brand'
MAX_ASSET_BYTES = 512 * 1024
MAX_ASSET_SIDE = 4096
ASSET_TYPES = {
    'image/png': 'png',
    'image/jpeg': 'jpg',
    'image/webp': 'webp',
}
EXT_MIME = {'png': 'image/png', 'jpg': 'image/jpeg', 'webp': 'image/webp'}
# WCAG 2.x contrast against white: the primary color is a button background
# with white label text, so 3:1 is the minimum accepted (large-text threshold).
MIN_CONTRAST = 3.0
CONTRAST_BASE = '#ffffff'
UUID_RE = re.compile(r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-'
                     r'[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$')
HEX_RE = re.compile(r'^#[0-9a-f]{6}$')
EMAIL_RE = re.compile(r'^[^@\s<>]{1,64}@[^@\s<>]{1,190}\.[A-Za-z]{2,24}$')
CONTROL_RE = re.compile(r'[\x00-\x1f\x7f]+')
FIELDS = ('brand_name', 'primary_color', 'accent_color', 'logo_asset_id',
          'favicon_asset_id', 'login_title', 'login_subtitle', 'footer_text',
          'support_email')

BRAND_DEFAULTS = {
    'brand_name': 'Codebool',
    'primary_color': '#2472df',
    'accent_color': '#2f8f74',
    'logo_asset_id': None,
    'favicon_asset_id': None,
    'login_title': 'Her şey yerli yerinde.',
    'login_subtitle': 'Sitelerinize ve ekibinize açılan kişisel çalışma '
                      'alanınıza giriş yapın.',
    'footer_text': 'Codebool',
    'support_email': None,
}


class StrictModel(BaseModel):
    model_config = ConfigDict(extra='forbid')


class BrandingIn(StrictModel):
    """Every field is optional; omitted fields keep the stored value."""
    brand_name: str | None = Field(default=None, max_length=60)
    primary_color: str | None = Field(default=None, max_length=7)
    accent_color: str | None = Field(default=None, max_length=7)
    logo_asset_id: str | None = Field(default=None, max_length=64)
    favicon_asset_id: str | None = Field(default=None, max_length=64)
    login_title: str | None = Field(default=None, max_length=120)
    login_subtitle: str | None = Field(default=None, max_length=240)
    footer_text: str | None = Field(default=None, max_length=160)
    support_email: str | None = Field(default=None, max_length=254)


# ------------------------------------------------------------------ text rules

def normalize_text(value, limit, field, required=False, allow_empty=False):
    """Fold whitespace, bound the length, refuse markup and C0 controls.

    Newline/tab are folded to a space (the fields are single-line); any other
    control character fails closed instead of being silently stored.
    """
    cleaned = str(value if value is not None else '')
    cleaned = cleaned.replace('\r\n', ' ').replace('\r', ' ')
    cleaned = cleaned.replace('\n', ' ').replace('\t', ' ')
    if any(ord(character) < 32 or ord(character) == 127 for character in cleaned):
        raise HTTPException(422, '%s kontrol karakteri içeremez.' % field)
    cleaned = re.sub(r' +', ' ', cleaned).strip()
    if not cleaned:
        if required and not allow_empty:
            raise HTTPException(422, '%s boş olamaz.' % field)
        return ''
    if '<' in cleaned or '>' in cleaned:
        raise HTTPException(422, '%s HTML içeremez.' % field)
    if len(cleaned) > limit:
        raise HTTPException(422, '%s en fazla %d karakter olabilir.' % (field, limit))
    return cleaned


def valid_email(value):
    return bool(value) and bool(EMAIL_RE.match(value)) and len(value) <= 254


# ----------------------------------------------------------------- colour rules

def _channel(value):
    value = value / 255.0
    return value / 12.92 if value <= 0.03928 else ((value + 0.055) / 1.055) ** 2.4


def relative_luminance(hex_color):
    text = hex_color.lstrip('#')
    red, green, blue = (int(text[index:index + 2], 16) for index in (0, 2, 4))
    return (0.2126 * _channel(red) + 0.7152 * _channel(green) +
            0.0722 * _channel(blue))


def contrast_ratio(first, second=CONTRAST_BASE):
    high, low = sorted((relative_luminance(first), relative_luminance(second)),
                       reverse=True)
    return (high + 0.05) / (low + 0.05)


def normalize_color(value, field):
    if value is None:
        raise HTTPException(422, '%s zorunludur.' % field)
    text = str(value).strip().lower()
    if not HEX_RE.match(text):
        raise HTTPException(422, '%s yalnızca #rrggbb biçiminde olabilir.' % field)
    if contrast_ratio(text) < MIN_CONTRAST:
        raise HTTPException(
            422, '%s beyaz metinle en az %.1f:1 kontrast sağlamalı.' %
            (field, MIN_CONTRAST))
    return text


# --------------------------------------------------------------- image sniffing

def sniff_image(payload):
    """Return the detected mime from magic bytes, or None for anything else.

    Only passive raster formats are recognised. An SVG (text or gzip) never
    matches, so the caller rejects it regardless of the declared Content-Type.
    """
    if len(payload) < 12:
        return None
    if payload[:8] == b'\x89PNG\r\n\x1a\n':
        return 'image/png'
    if payload[:3] == b'\xff\xd8\xff':
        return 'image/jpeg'
    if payload[:4] == b'RIFF' and payload[8:12] == b'WEBP':
        return 'image/webp'
    return None


def image_dimensions(payload, mime):
    """Parse width/height from the header only; never decode the payload."""
    try:
        if mime == 'image/png':
            if payload[:8] != b'\x89PNG\r\n\x1a\n' or payload[12:16] != b'IHDR':
                return None
            return struct.unpack('>II', payload[16:24])
        if mime == 'image/jpeg':
            index = 2
            total = len(payload)
            while index + 9 < total:
                if payload[index] != 0xFF:
                    index += 1
                    continue
                marker = payload[index + 1]
                if marker in (0xD8, 0xD9) or 0xD0 <= marker <= 0xD7 or marker == 0x01:
                    index += 2
                    continue
                length = struct.unpack('>H', payload[index + 2:index + 4])[0]
                if length < 2:
                    return None
                if 0xC0 <= marker <= 0xCF and marker not in (0xC4, 0xC8, 0xCC):
                    height, width = struct.unpack('>HH', payload[index + 5:index + 9])
                    return width, height
                index += 2 + length
            return None
        if mime == 'image/webp':
            chunk = payload[12:16]
            if chunk == b'VP8X':
                width = 1 + int.from_bytes(payload[24:27], 'little')
                height = 1 + int.from_bytes(payload[27:30], 'little')
                return width, height
            if chunk == b'VP8L':
                bits = int.from_bytes(payload[21:25], 'little')
                return (bits & 0x3FFF) + 1, ((bits >> 14) & 0x3FFF) + 1
            if chunk == b'VP8 ':
                if payload[23:26] != b'\x9d\x01\x2a':
                    return None
                width, height = struct.unpack('<HH', payload[26:30])
                return width & 0x3FFF, height & 0x3FFF
    except (struct.error, IndexError, ValueError):
        return None
    return None


def safe_filename(name, ext):
    """Reduce an uploaded filename to a single bounded path segment."""
    base = os.path.basename(str(name or '').replace('\\', '/'))
    base = CONTROL_RE.sub('', base).strip().strip('.')
    base = base[:110]
    if not base or base in ('.', '..') or '/' in base:
        base = 'logo.' + ext
    if '.' not in base:
        base = base + '.' + ext
    return base


# ----------------------------------------------------------------- payload view

def public_brand(row):
    data = row or BRAND_DEFAULTS
    return {
        'name': data.get('brand_name') or BRAND_DEFAULTS['brand_name'],
        'primary_color': data.get('primary_color') or BRAND_DEFAULTS['primary_color'],
        'accent_color': data.get('accent_color') or BRAND_DEFAULTS['accent_color'],
        'logo_url': asset_url(data.get('logo_asset_id')),
        'favicon_url': asset_url(data.get('favicon_asset_id')),
        'login_title': data.get('login_title') or BRAND_DEFAULTS['login_title'],
        'login_subtitle': (data.get('login_subtitle')
                           if data.get('login_subtitle') is not None
                           else BRAND_DEFAULTS['login_subtitle']),
        'footer_text': data.get('footer_text') or BRAND_DEFAULTS['footer_text'],
        'support_email': data.get('support_email'),
    }


def asset_url(asset_id):
    return '/ui/brand/' + str(asset_id) if asset_id else None


def _iso(value):
    return value.isoformat().replace('+00:00', 'Z') if value else None


def admin_brand(row):
    if not row:
        return None
    data = public_brand(row)
    data.update({
        'scope': row.get('scope'),
        'reseller_id': row.get('reseller_id'),
        'logo_asset_id': str(row['logo_asset_id']) if row.get('logo_asset_id') else None,
        'favicon_asset_id': (str(row['favicon_asset_id'])
                             if row.get('favicon_asset_id') else None),
        'updated_by': row.get('updated_by'),
        'updated_at': _iso(row.get('updated_at')),
    })
    return data


def admin_asset(row):
    return {
        'id': str(row['id']),
        'scope': row['scope'],
        'reseller_id': row.get('reseller_id'),
        'filename': row['filename'],
        'mime': row['mime'],
        'size': int(row['size']),
        'width': int(row['width']),
        'height': int(row['height']),
        'sha256': row['sha256'],
        'url': asset_url(row['id']),
        'created_at': _iso(row.get('created_at')),
    }


def require_csrf(request):
    """Same-origin double-submit check for browser cookie sessions.

    Bearer/API callers have no session cookie and are unauthenticated by
    ``authenticate`` before this helper runs its check.
    """
    if not request.cookies.get('control_session'):
        return
    cookie = request.cookies.get('control_csrf', '')
    supplied = request.headers.get('x-csrf-token', '')
    if not cookie or not supplied or not hmac.compare_digest(cookie, supplied):
        raise HTTPException(403, 'Tarayıcı isteği doğrulanamadı.')


def install_branding(app, connect, authenticate, superadmin, root=None,
                     max_bytes=MAX_ASSET_BYTES, mail=None):
    """Mount branding routes and the mail template brand resolver.

    ``connect`` is app.py's short-lived transaction factory, ``authenticate``
    the bearer/cookie dependency and ``superadmin`` the role guard. ``root``
    (asset directory) and ``mail`` (``mail_templates`` module) are injectable so
    the route matrix runs against a temp directory without touching prod paths.
    """
    asset_root = Path(root or os.getenv('CONTROL_BRAND_ROOT') or BRAND_ROOT)
    try:
        asset_root.mkdir(mode=0o700, parents=True, exist_ok=True)
    except OSError:
        # Uploads fail closed with 503 when the directory cannot be created.
        pass

    email_cache = {'at': 0.0, 'value': None}

    def now_iso(value):
        return _iso(value)

    # --------------------------------------------------------- resolution

    def global_row(db):
        return db.execute(
            "SELECT * FROM branding WHERE scope='global' AND reseller_id IS NULL"
        ).fetchone()

    def resolve(db, user):
        """Return (row, source). Reseller row first, then the global row."""
        if user:
            role = user.get('role')
            rid = None
            if role == 'reseller':
                rid = user.get('id')
            elif role == 'customer':
                rid = user.get('reseller_id')
            if rid:
                row = db.execute(
                    'SELECT * FROM branding WHERE scope=%s AND reseller_id=%s',
                    ('reseller', rid)).fetchone()
                if row:
                    return row, 'reseller'
        row = global_row(db)
        return (row, 'global') if row else (None, 'default')

    def soft_user(request):
        """Resolve a session cookie/bearer without raising for anonymous."""
        token = request.cookies.get('control_session')
        header = request.headers.get('authorization') or ''
        if not token and header.lower().startswith('bearer '):
            token = header.split(' ', 1)[1].strip()
        if not token:
            return None
        try:
            with connect() as db:
                return db.execute(
                    "SELECT u.* FROM sessions s JOIN users u ON u.id=s.user_id"
                    " LEFT JOIN users r ON r.id=u.reseller_id"
                    " WHERE s.token_hash=%s AND s.expires_at>now() AND u.enabled"
                    " AND s.mfa_state='verified'"
                    " AND (u.reseller_id IS NULL OR r.enabled)",
                    (digest(token),)).fetchone()
        except Exception:
            return None

    # ---------------------------------------------------------- validation

    def ensure_reseller(db, reseller_id):
        if not reseller_id or not UUID_RE.match(str(reseller_id)):
            if not reseller_id or not re.match(r'^[A-Za-z0-9._-]{1,64}$', str(reseller_id)):
                raise HTTPException(422, 'Bayi kimliği geçersiz.')
        row = db.execute(
            "SELECT id,username,role FROM users WHERE id=%s AND role='reseller'",
            (reseller_id,)).fetchone()
        if not row:
            raise HTTPException(404, 'Bayi bulunamadı.')
        return row

    def asset_for(db, asset_id, scope, reseller_id):
        if asset_id is None:
            return None
        if not UUID_RE.match(str(asset_id)):
            raise HTTPException(422, 'Görsel kimliği geçersiz.')
        row = db.execute('SELECT * FROM brand_assets WHERE id=%s',
                         (str(asset_id),)).fetchone()
        if not row:
            raise HTTPException(422, 'Görsel bulunamadı.')
        if row['scope'] != scope or row.get('reseller_id') != reseller_id:
            # Cross-scope references would leak another tenant's asset.
            raise HTTPException(422, 'Görsel bu markaya ait değil.')
        return row

    def merged(current, body):
        data = dict(BRAND_DEFAULTS)
        if current:
            data.update({key: current.get(key) for key in FIELDS})
        for field in FIELDS:
            if field in body.model_fields_set:
                data[field] = getattr(body, field)
        data['brand_name'] = normalize_text(data['brand_name'], 60, 'Marka adı',
                                            required=True)
        data['login_title'] = normalize_text(data['login_title'], 120,
                                             'Giriş başlığı', required=True)
        data['login_subtitle'] = normalize_text(data['login_subtitle'], 240,
                                                'Giriş açıklaması',
                                                allow_empty=True)
        data['footer_text'] = normalize_text(data['footer_text'], 160,
                                             'Alt bilgi', allow_empty=True)
        data['primary_color'] = normalize_color(data['primary_color'],
                                                'Ana renk')
        data['accent_color'] = normalize_color(data['accent_color'],
                                               'Vurgu rengi')
        email = data.get('support_email')
        email = None if email is None or str(email).strip() == '' else str(email).strip()
        if email is not None and not valid_email(email):
            raise HTTPException(422, 'Destek e-postası geçersiz.')
        data['support_email'] = email
        return data

    def write_audit(db, actor, scope, reseller_id, event, detail):
        try:
            db.execute(
                'INSERT INTO branding_events(scope,reseller_id,actor_id,event,detail)'
                ' VALUES(%s,%s,%s,%s,%s::jsonb)',
                (scope, reseller_id,
                 None if not actor or actor.get('legacy') else actor.get('id'),
                 event, json.dumps(detail, sort_keys=True)[:4096]))
        except Exception:
            # Auditing must not turn a successful write into a 500.
            pass

    def prune_orphans(db, scope, reseller_id):
        """Remove unreferenced scope assets older than the upload grace hour."""
        rows = db.execute(
            "SELECT id,stored_path FROM brand_assets"
            " WHERE scope=%s AND reseller_id IS NOT DISTINCT FROM %s"
            " AND created_at < now() - interval '1 hour'",
            (scope, reseller_id)).fetchall()
        if not rows:
            return
        current = db.execute(
            'SELECT logo_asset_id,favicon_asset_id FROM branding'
            ' WHERE scope=%s AND reseller_id IS NOT DISTINCT FROM %s',
            (scope, reseller_id)).fetchone() or {}
        referenced = {str(value) for value in
                      (current.get('logo_asset_id'), current.get('favicon_asset_id'))
                      if value}
        for row in rows:
            if str(row['id']) in referenced:
                continue
            db.execute('DELETE FROM brand_assets WHERE id=%s', (row['id'],))
            still = db.execute('SELECT 1 FROM brand_assets WHERE stored_path=%s LIMIT 1',
                               (row['stored_path'],)).fetchone()
            if not still:
                _unlink(asset_root / row['stored_path'])

    def write_branding(db, actor, reseller_id, body):
        scope = 'global' if reseller_id is None else 'reseller'
        current = db.execute(
            'SELECT * FROM branding WHERE scope=%s AND reseller_id IS NOT DISTINCT FROM %s',
            (scope, reseller_id)).fetchone()
        data = merged(current, body)
        asset_for(db, data.get('logo_asset_id'), scope, reseller_id)
        asset_for(db, data.get('favicon_asset_id'), scope, reseller_id)
        values = (data['brand_name'], data['primary_color'], data['accent_color'],
                  data['logo_asset_id'], data['favicon_asset_id'],
                  data['login_title'], data['login_subtitle'],
                  data['footer_text'], data['support_email'],
                  None if not actor or actor.get('legacy') else actor.get('id'))
        if current:
            row = db.execute(
                'UPDATE branding SET brand_name=%s,primary_color=%s,accent_color=%s,'
                ' logo_asset_id=%s,favicon_asset_id=%s,login_title=%s,'
                ' login_subtitle=%s,footer_text=%s,support_email=%s,'
                ' updated_by=%s,updated_at=now()'
                ' WHERE id=%s RETURNING *', (*values, current['id'])).fetchone()
        else:
            row = db.execute(
                'INSERT INTO branding(scope,reseller_id,brand_name,primary_color,'
                ' accent_color,logo_asset_id,favicon_asset_id,login_title,'
                ' login_subtitle,footer_text,support_email,updated_by)'
                ' VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING *',
                (scope, reseller_id, *values)).fetchone()
        changed = sorted(field for field in FIELDS
                         if current is None or str(current.get(field)) != str(data.get(field)))
        write_audit(db, actor, scope, reseller_id,
                    'branding.%s.updated' % scope,
                    {'fields': changed})
        prune_orphans(db, scope, reseller_id)
        if scope == 'global':
            email_cache['at'] = 0.0
        return row

    # ------------------------------------------------------------- routes

    @app.get('/branding')
    def branding_public(request: Request):
        user = soft_user(request)
        with connect() as db:
            row, source = resolve(db, user)
        return {'brand': public_brand(row), 'source': source,
                'version': now_iso((row or {}).get('updated_at'))}

    @app.get('/admin/branding')
    def branding_admin(user=Depends(authenticate)):
        superadmin(user)
        with connect() as db:
            global_brand = admin_brand(global_row(db))
            rows = db.execute(
                "SELECT id,username FROM users WHERE role='reseller' ORDER BY username"
            ).fetchall()
            brands = {str(row['reseller_id']): row for row in db.execute(
                "SELECT * FROM branding WHERE scope='reseller'").fetchall()}
            assets = db.execute(
                'SELECT * FROM brand_assets ORDER BY created_at DESC LIMIT 200'
            ).fetchall()
        return {
            'global': global_brand,
            'resellers': [{
                'reseller_id': row['id'], 'username': row['username'],
                'brand': admin_brand(brands.get(str(row['id']))),
            } for row in rows],
            'assets': [admin_asset(row) for row in assets],
            'defaults': public_brand(None),
            'limits': {'max_asset_bytes': max_bytes, 'max_side': MAX_ASSET_SIDE,
                       'mime': sorted(ASSET_TYPES), 'min_contrast': MIN_CONTRAST},
        }

    @app.get('/resellers/{reseller_id}/branding')
    def branding_reseller(reseller_id: str, user=Depends(authenticate)):
        with connect() as db:
            ensure_reseller(db, reseller_id)
            if user.get('role') != 'superadmin' and user.get('id') != reseller_id:
                raise HTTPException(403, 'Bu bayiye erişemezsiniz.')
            row = db.execute(
                'SELECT * FROM branding WHERE scope=%s AND reseller_id=%s',
                ('reseller', reseller_id)).fetchone()
            assets = db.execute(
                'SELECT * FROM brand_assets WHERE scope=%s AND reseller_id=%s'
                ' ORDER BY created_at DESC LIMIT 50',
                ('reseller', reseller_id)).fetchall()
        return {'brand': admin_brand(row) or public_brand(None),
                'defaults': public_brand(None),
                'assets': [admin_asset(asset) for asset in assets]}

    @app.put('/admin/branding')
    def branding_put_global(body: BrandingIn, request: Request,
                            user=Depends(authenticate)):
        require_csrf(request)
        superadmin(user)
        with connect() as db:
            row = write_branding(db, user, None, body)
        return admin_brand(row)

    @app.put('/resellers/{reseller_id}/branding')
    def branding_put_reseller(reseller_id: str, body: BrandingIn, request: Request,
                              user=Depends(authenticate)):
        require_csrf(request)
        with connect() as db:
            ensure_reseller(db, reseller_id)
            if user.get('role') != 'superadmin' and user.get('id') != reseller_id:
                raise HTTPException(403, 'Bu bayiye erişemezsiniz.')
            row = write_branding(db, user, reseller_id, body)
        return admin_brand(row)

    @app.post('/admin/branding/reset', status_code=204)
    def branding_reset_global(request: Request, user=Depends(authenticate)):
        require_csrf(request)
        superadmin(user)
        with connect() as db:
            db.execute(
                "DELETE FROM branding WHERE scope='global' AND reseller_id IS NULL")
            write_audit(db, user, 'global', None, 'branding.global.reset', {})
        email_cache['at'] = 0.0
        return Response(status_code=204)

    @app.post('/resellers/{reseller_id}/branding/reset', status_code=204)
    def branding_reset_reseller(reseller_id: str, request: Request,
                                user=Depends(authenticate)):
        require_csrf(request)
        with connect() as db:
            ensure_reseller(db, reseller_id)
            if user.get('role') != 'superadmin' and user.get('id') != reseller_id:
                raise HTTPException(403, 'Bu bayiye erişemezsiniz.')
            db.execute('DELETE FROM branding WHERE scope=%s AND reseller_id=%s',
                       ('reseller', reseller_id))
            write_audit(db, user, 'reseller', reseller_id,
                        'branding.reseller.reset', {})
        return Response(status_code=204)

    # ------------------------------------------------------------- assets

    def upload_scope(db, user, reseller_id):
        if user.get('role') == 'superadmin':
            if reseller_id in (None, ''):
                return 'global', None
            return 'reseller', ensure_reseller(db, reseller_id)['id']
        if user.get('role') == 'reseller':
            if reseller_id not in (None, '') and reseller_id != user.get('id'):
                raise HTTPException(403, 'Başka bir bayinin görselini yükleyemezsiniz.')
            return 'reseller', user.get('id')
        raise HTTPException(403, 'Marka görseli için bayi veya yönetici gerekir.')

    @app.post('/admin/branding/assets', status_code=201)
    async def branding_upload(request: Request, file: UploadFile = File(...),
                              reseller_id: Optional[str] = Form(default=None),
                              user=Depends(authenticate)):
        require_csrf(request)
        with connect() as db:
            scope, owner = upload_scope(db, user, reseller_id)
        declared = (file.content_type or '').split(';', 1)[0].strip().lower()
        if declared not in ASSET_TYPES:
            # SVG/X-icon/anything else is refused before a byte is stored.
            raise HTTPException(422, 'Yalnızca PNG, JPEG ve WebP yüklenebilir.')
        payload = await file.read(max_bytes + 1)
        if len(payload) > max_bytes:
            raise HTTPException(413, 'Görsel en fazla %d KB olabilir.' % (max_bytes // 1024))
        if not payload:
            raise HTTPException(422, 'Boş dosya yüklenemez.')
        detected = sniff_image(payload)
        if detected != declared:
            raise HTTPException(422, 'Dosya içeriği bildirilen türle eşleşmiyor.')
        size = image_dimensions(payload, detected)
        if not size or size[0] < 1 or size[1] < 1:
            raise HTTPException(422, 'Görsel boyutları okunamadı.')
        width, height = size
        if width > MAX_ASSET_SIDE or height > MAX_ASSET_SIDE:
            raise HTTPException(422, 'Görsel kenarı en fazla %d piksel olabilir.'
                                % MAX_ASSET_SIDE)
        ext = ASSET_TYPES[detected]
        sha = hashlib.sha256(payload).hexdigest()
        stored = '%s.%s' % (sha, ext)
        filename = safe_filename(file.filename, ext)
        destination = asset_root / stored
        try:
            _write_once(destination, payload)
        except OSError:
            raise HTTPException(503, 'Görsel diske yazılamadı.') from None
        with connect() as db:
            existing = db.execute(
                'SELECT * FROM brand_assets WHERE scope=%s'
                ' AND reseller_id IS NOT DISTINCT FROM %s AND sha256=%s',
                (scope, owner, sha)).fetchone()
            if existing:
                return JSONResponse(admin_asset(existing), status_code=200)
            row = db.execute(
                'INSERT INTO brand_assets(scope,reseller_id,filename,mime,size,'
                ' width,height,sha256,stored_path,created_by)'
                ' VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING *',
                (scope, owner, filename, detected, len(payload), width, height,
                 sha, stored,
                 None if user.get('legacy') else user.get('id'))).fetchone()
            write_audit(db, user, scope, owner, 'branding.asset.upload',
                        {'asset_id': str(row['id']), 'mime': detected,
                         'size': len(payload)})
        return JSONResponse(admin_asset(row), status_code=201)

    @app.delete('/admin/branding/assets/{asset_id}', status_code=204)
    def branding_delete(asset_id: str, request: Request,
                        user=Depends(authenticate)):
        require_csrf(request)
        if not UUID_RE.match(asset_id):
            raise HTTPException(404, 'Görsel bulunamadı.')
        with connect() as db:
            row = db.execute('SELECT * FROM brand_assets WHERE id=%s',
                             (asset_id,)).fetchone()
            if not row:
                raise HTTPException(404, 'Görsel bulunamadı.')
            if user.get('role') != 'superadmin' and row.get('reseller_id') != user.get('id'):
                raise HTTPException(403, 'Bu görseli silemezsiniz.')
            referenced = db.execute(
                'SELECT 1 FROM branding WHERE logo_asset_id=%s OR favicon_asset_id=%s'
                ' LIMIT 1', (asset_id, asset_id)).fetchone()
            if referenced:
                raise HTTPException(409, 'Görsel markada kullanılıyor; önce referansı kaldırın.')
            db.execute('DELETE FROM brand_assets WHERE id=%s', (asset_id,))
            write_audit(db, user, row['scope'], row.get('reseller_id'),
                        'branding.asset.delete', {'asset_id': asset_id})
            still = db.execute('SELECT 1 FROM brand_assets WHERE stored_path=%s LIMIT 1',
                               (row['stored_path'],)).fetchone()
        if not still:
            _unlink(asset_root / row['stored_path'])
        return Response(status_code=204)

    @app.get('/ui/brand/{asset_id}')
    def branding_asset(asset_id: str, request: Request):
        # Public: the login page renders the global logo before any session.
        if not UUID_RE.match(asset_id):
            raise HTTPException(404, 'Görsel bulunamadı.')
        with connect() as db:
            row = db.execute('SELECT * FROM brand_assets WHERE id=%s',
                             (asset_id,)).fetchone()
        if not row:
            raise HTTPException(404, 'Görsel bulunamadı.')
        path = _safe_asset_path(asset_root, row['stored_path'])
        if path is None:
            raise HTTPException(404, 'Görsel bulunamadı.')
        etag = '"%s"' % row['sha256']
        headers = {
            'Cache-Control': 'public, max-age=31536000, immutable',
            'X-Content-Type-Options': 'nosniff',
            'Content-Disposition': 'inline; filename="brand.%s"' % row['stored_path'].rsplit('.', 1)[-1],
            'ETag': etag,
        }
        if request.headers.get('if-none-match') == etag:
            return Response(status_code=304, headers=headers)
        return FileResponse(str(path), media_type=row['mime'], headers=headers)

    # ---------------------------------------------------------- mail brand

    def email_brand():
        cached = email_cache['value']
        if cached and time.monotonic() - email_cache['at'] < 30:
            return cached
        value = {'name': BRAND_DEFAULTS['brand_name'],
                 'support_email': BRAND_DEFAULTS['support_email']}
        try:
            with connect() as db:
                row = global_row(db)
            if row:
                value = {'name': row['brand_name'],
                         'support_email': row.get('support_email')}
        except Exception:
            pass
        email_cache['value'] = value
        email_cache['at'] = time.monotonic()
        return value

    mail_module = mail
    if mail_module is None:
        try:
            import mail_templates as mail_module  # noqa: PLC0415
        except Exception:
            mail_module = None
    if mail_module is not None and hasattr(mail_module, 'set_brand_resolver'):
        mail_module.set_brand_resolver(email_brand)

    return {'public_brand': public_brand, 'resolve': resolve,
            'email_brand': email_brand, 'admin_brand': admin_brand}


def _write_once(destination, payload):
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0)
    try:
        handle = os.open(str(destination), flags, 0o600)
    except FileExistsError:
        return  # content-addressed: identical bytes are already on disk
    try:
        with os.fdopen(handle, 'wb') as stream:
            stream.write(payload)
            stream.flush()
            os.fsync(stream.fileno())
    except BaseException:
        _unlink(destination)
        raise


def _safe_asset_path(root, stored_path):
    if not re.match(r'^[0-9a-f]{64}\.(png|jpg|webp)$', str(stored_path or '')):
        return None
    try:
        root = Path(root).resolve()
        target = (root / stored_path).resolve()
        if target.parent != root or not target.is_file():
            return None
        return target
    except OSError:
        return None


def _unlink(path):
    try:
        os.unlink(str(path))
    except OSError:
        pass


__all__ = ['install_branding', 'BRAND_DEFAULTS', 'ASSET_TYPES', 'MAX_ASSET_BYTES',
           'contrast_ratio', 'normalize_color', 'normalize_text', 'sniff_image',
           'image_dimensions', 'safe_filename', 'valid_email', 'public_brand']
