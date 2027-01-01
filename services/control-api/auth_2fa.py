"""Two-factor authentication (RFC 6238 TOTP), recovery codes, audit trail.

Design notes
------------
* Everything is standard library. TOTP uses hmac/hashlib/base64; the QR code
  is encoded locally (byte mode, EC level M, versions 1-10) so the browser can
  render an inline SVG without any third-party script or image source.
* Authenticator secrets are sealed with an HMAC-SHA256 counter-mode stream and
  an encrypt-then-MAC tag, keyed from ``/etc/cloudpanel-control/totp.key``
  (32 bytes, mode 0600). The database never holds a usable secret in clear.
* A login creates a session with ``mfa_state`` = ``pending`` (TOTP expected),
  ``enroll`` (policy requires 2FA but the user has no factor yet) or
  ``verified``. Only ``verified`` sessions pass the normal authenticate
  dependency, so a half-finished login cannot call the API.
* Every 2FA decision writes an ``auth_events`` row with IP and user agent. No
  code, secret, password or recovery code is ever written to the audit table,
  the application log or an HTTP error message.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import secrets
import struct
import time
from datetime import datetime, timezone
from pathlib import Path

from fastapi import Depends, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field

from browser import SESSION
from identity import digest, public_user, verify as verify_password

TOTP_STEP = 30
TOTP_DIGITS = 6
TOTP_WINDOW = 1
RECOVERY_COUNT = 10
MAX_FAILURES = 5
LOCK_MINUTES = 15
VERIFY_LIMIT = 10
VERIFY_WINDOW_MINUTES = 15
PENDING_SECONDS = 1800
SESSION_SECONDS = 28800
AUDIT_RETENTION_DAYS = 180
DEFAULT_KEY = '/etc/cloudpanel-control/totp.key'
ROLES = ('superadmin', 'reseller', 'customer')
MODES = ('off', 'optional', 'required')
_CODE = re.compile(r'^[0-9]{6}$')
_USER = re.compile(r'^[a-z0-9._-]{1,64}$')


# --------------------------------------------------------------------------
# Sealing (encrypt-then-MAC, stdlib only)
# --------------------------------------------------------------------------
def _key_bytes(path):
    p = Path(path)
    if p.is_symlink():
        raise RuntimeError('2FA key must not be a symlink')
    st = p.stat()
    mode = st.st_mode & 0o777
    # 0600 (owner-only) or 0640 root:controlapi are accepted. Group write,
    # any world bit, or an unreadable owner mode is refused.
    if mode & 0o007 or mode & 0o020 or not mode & 0o400:
        raise RuntimeError('2FA key permissions must be 0600 or 0640 root:controlapi')
    data = p.read_bytes()
    if len(data) != 32:
        raise RuntimeError('2FA key must contain 32 bytes')
    return data


def _keystream(key, nonce, length):
    out = bytearray()
    counter = 0
    while len(out) < length:
        out += hmac.new(key, b'stream' + nonce + counter.to_bytes(4, 'big'), hashlib.sha256).digest()
        counter += 1
    return bytes(out[:length])


def _b64(raw):
    return base64.urlsafe_b64encode(raw).decode()


def seal(plaintext, key):
    raw = plaintext.encode()
    nonce = os.urandom(16)
    cipher = bytes(a ^ b for a, b in zip(raw, _keystream(key, nonce, len(raw))))
    tag = hmac.new(key, b'tag' + nonce + cipher, hashlib.sha256).digest()[:16]
    return 'v1.%s.%s.%s' % (_b64(nonce), _b64(cipher), _b64(tag))


def unseal(token, key):
    try:
        version, nonce, cipher, tag = token.split('.')
        if version != 'v1':
            raise ValueError('unsupported')
        nonce = base64.urlsafe_b64decode(nonce)
        cipher = base64.urlsafe_b64decode(cipher)
        tag = base64.urlsafe_b64decode(tag)
    except Exception:
        raise ValueError('Malformed sealed secret') from None
    expected = hmac.new(key, b'tag' + nonce + cipher, hashlib.sha256).digest()[:16]
    if not hmac.compare_digest(expected, tag):
        raise ValueError('Sealed secret failed authentication')
    raw = bytes(a ^ b for a, b in zip(cipher, _keystream(key, nonce, len(cipher))))
    return raw.decode()


# --------------------------------------------------------------------------
# TOTP
# --------------------------------------------------------------------------
def random_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip('=')


def _b32(secret):
    padded = secret.upper() + '=' * (-len(secret) % 8)
    return base64.b32decode(padded)


def hotp(secret, counter, digits=TOTP_DIGITS):
    mac = hmac.new(_b32(secret), struct.pack('>Q', counter), hashlib.sha1).digest()
    offset = mac[-1] & 0x0F
    code = struct.unpack('>I', mac[offset:offset + 4])[0] & 0x7FFFFFFF
    return str(code % (10 ** digits)).zfill(digits)


def totp(secret, at=None, step=TOTP_STEP, digits=TOTP_DIGITS):
    moment = time.time() if at is None else at
    return hotp(secret, int(moment // step), digits)


def match_totp(secret, code, at=None, last_step=None, window=TOTP_WINDOW):
    """Return the accepted step, or None. Rejects code reuse for old steps."""
    normalized = (code or '').replace(' ', '')
    if not _CODE.match(normalized):
        return None
    moment = time.time() if at is None else at
    current = int(moment // TOTP_STEP)
    for delta in range(-window, window + 1):
        step = current + delta
        if step < 0:
            continue
        if hmac.compare_digest(hotp(secret, step), normalized):
            if last_step is not None and step <= last_step:
                return None
            return step
    return None


# --------------------------------------------------------------------------
# Recovery codes
# --------------------------------------------------------------------------
_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'


def normalize_recovery(code):
    return re.sub(r'[^A-Z0-9]', '', (code or '').upper())


def recovery_hash(user_id, code):
    normalized = normalize_recovery(code)
    return hashlib.sha256(('recovery:%s:%s' % (user_id, normalized)).encode()).hexdigest()


def new_recovery_codes(count=RECOVERY_COUNT):
    codes = []
    for _ in range(count):
        raw = ''.join(secrets.choice(_ALPHABET) for _ in range(10))
        codes.append(raw[:5] + '-' + raw[5:])
    return codes


# --------------------------------------------------------------------------
# QR encoder (ISO/IEC 18004, byte mode, EC level M, versions 1-10)
# --------------------------------------------------------------------------
_QR_BLOCKS = {
    1: (26, 10, [16]),
    2: (44, 16, [28]),
    3: (70, 26, [44]),
    4: (100, 18, [32, 32]),
    5: (134, 24, [43, 43]),
    6: (172, 16, [27, 27, 27, 27]),
    7: (196, 18, [31, 31, 31, 31]),
    8: (242, 22, [38, 38, 39, 39]),
    9: (292, 22, [36, 36, 36, 37, 37]),
    10: (346, 26, [43, 43, 43, 43, 44]),
}
_QR_ALIGN = {
    1: [], 2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30], 6: [6, 34],
    7: [6, 22, 38], 8: [6, 24, 42], 9: [6, 26, 46], 10: [6, 28, 50],
}
_QR_REMAINDER = {1: 0, 2: 7, 3: 7, 4: 7, 5: 7, 6: 7, 7: 0, 8: 0, 9: 0, 10: 0}


def _gf_tables():
    exp = [0] * 512
    log = [0] * 256
    value = 1
    for i in range(255):
        exp[i] = value
        log[value] = i
        value <<= 1
        if value & 0x100:
            value ^= 0x11D
    for i in range(255, 512):
        exp[i] = exp[i - 255]
    return exp, log


_GF_EXP, _GF_LOG = _gf_tables()


def _gf_mul(a, b):
    if a == 0 or b == 0:
        return 0
    return _GF_EXP[_GF_LOG[a] + _GF_LOG[b]]


def _rs_generator(ec):
    poly = [1]
    for i in range(ec):
        nxt = [0] * (len(poly) + 1)
        for j, coef in enumerate(poly):
            nxt[j] ^= coef
            nxt[j + 1] ^= _gf_mul(coef, _GF_EXP[i])
        poly = nxt
    return poly


def _rs_remainder(data, ec):
    gen = _rs_generator(ec)
    res = list(data) + [0] * ec
    for i in range(len(data)):
        coef = res[i]
        if coef:
            for j, g in enumerate(gen):
                res[i + j] ^= _gf_mul(g, coef)
    return res[len(data):]


def _qr_data_bits(payload, version):
    data, ec, sizes = _QR_BLOCKS[version]
    bits = []

    def push(value, width):
        for shift in range(width - 1, -1, -1):
            bits.append((value >> shift) & 1)

    push(0b0100, 4)
    push(len(payload), 8 if version <= 9 else 16)
    for byte in payload:
        push(byte, 8)
    capacity = sum(sizes) * 8
    push(0, min(4, capacity - len(bits)))
    while len(bits) % 8:
        bits.append(0)
    pad = 0xEC
    while len(bits) < capacity:
        push(pad, 8)
        pad = 0x11 if pad == 0xEC else 0xEC
    return bits, sizes, ec


def _qr_version(payload):
    for version in range(1, 11):
        _, _, sizes = _QR_BLOCKS[version]
        count_bits = 8 if version <= 9 else 16
        if 4 + count_bits + 8 * len(payload) <= sum(sizes) * 8:
            return version
    raise ValueError('QR payload too large')


def qr_matrix(text, force_mask=None):
    payload = text.encode('utf-8')
    version = _qr_version(payload)
    bits, sizes, ec = _qr_data_bits(payload, version)
    per_block = []
    cursor = 0
    for size in sizes:
        block = bits[cursor:cursor + size * 8]
        cursor += size * 8
        per_block.append([int(''.join(map(str, block[i:i + 8])), 2) for i in range(0, len(block), 8)])
    ecc = [_rs_remainder(block, ec) for block in per_block]
    interleaved = []
    for i in range(max(sizes)):
        for block in per_block:
            if i < len(block):
                interleaved.append(block[i])
    for i in range(ec):
        for block in ecc:
            interleaved.append(block[i])
    data_bits = []
    for byte in interleaved:
        for shift in range(7, -1, -1):
            data_bits.append((byte >> shift) & 1)
    data_bits.extend([0] * _QR_REMAINDER[version])

    size = 17 + 4 * version
    matrix = [[None] * size for _ in range(size)]

    def put(r, c, value):
        if 0 <= r < size and 0 <= c < size:
            matrix[r][c] = value

    for top, left in ((0, 0), (0, size - 7), (size - 7, 0)):
        for dr in range(-1, 8):
            for dc in range(-1, 8):
                r, c = top + dr, left + dc
                if not (0 <= r < size and 0 <= c < size):
                    continue
                inside = 0 <= dr <= 6 and 0 <= dc <= 6
                border = dr in (0, 6) or dc in (0, 6)
                core = 2 <= dr <= 4 and 2 <= dc <= 4
                put(r, c, 1 if inside and (border or core) else 0)
    for i in range(8, size - 8):
        put(6, i, 1 if i % 2 == 0 else 0)
        put(i, 6, 1 if i % 2 == 0 else 0)
    centers = _QR_ALIGN[version]
    for top in centers:
        for left in centers:
            if (top, left) in ((6, 6), (6, size - 7), (size - 7, 6)):
                continue
            for dr in range(-2, 3):
                for dc in range(-2, 3):
                    put(top + dr, left + dc,
                        1 if max(abs(dr), abs(dc)) != 1 else 0)
    put(size - 8, 8, 1)

    if version >= 7:
        rem = version
        for _ in range(12):
            rem = (rem << 1) ^ ((rem >> 11) * 0x1F25)
        vbits = version << 12 | rem
        for i in range(18):
            bit = (vbits >> i) & 1
            put(i // 3, size - 11 + i % 3, bit)
            put(size - 11 + i % 3, i // 3, bit)

    def apply_mask(mat, mask):
        for r in range(size):
            for c in range(size):
                if mat[r][c] is not None and base[r][c] is None:
                    invert = (
                        (r + c) % 2 == 0 if mask == 0 else
                        r % 2 == 0 if mask == 1 else
                        c % 3 == 0 if mask == 2 else
                        (r + c) % 3 == 0 if mask == 3 else
                        (r // 2 + c // 3) % 2 == 0 if mask == 4 else
                        (r * c) % 2 + (r * c) % 3 == 0 if mask == 5 else
                        ((r * c) % 2 + (r * c) % 3) % 2 == 0 if mask == 6 else
                        ((r + c) % 2 + (r * c) % 3) % 2 == 0
                    )
                    if invert:
                        mat[r][c] ^= 1

    def format_bits(mask):
        value = mask
        rem = value
        for _ in range(10):
            rem = (rem << 1) ^ ((rem >> 9) * 0x537)
        return (value << 10 | rem) ^ 0x5412

    def draw_format(mat, mask):
        bits15 = format_bits(mask)
        for i in range(6):
            mat[i][8] = (bits15 >> i) & 1
        mat[7][8] = (bits15 >> 6) & 1
        mat[8][8] = (bits15 >> 7) & 1
        mat[8][7] = (bits15 >> 8) & 1
        for i in range(9, 15):
            mat[8][14 - i] = (bits15 >> i) & 1
        for i in range(8):
            mat[8][size - 1 - i] = (bits15 >> i) & 1
        for i in range(8, 15):
            mat[size - 15 + i][8] = (bits15 >> i) & 1
        mat[size - 8][8] = 1

    # Reserve every format-information cell before data placement; otherwise
    # data bits would be consumed by cells that draw_format later overwrites.
    for i in range(9):
        if matrix[8][i] is None:
            matrix[8][i] = 0
        if matrix[i][8] is None:
            matrix[i][8] = 0
    for i in range(8):
        matrix[8][size - 1 - i] = 0
    for i in range(7):
        matrix[size - 1 - i][8] = 0

    base = [row[:] for row in matrix]
    index = 0
    upward = True
    col = size - 1
    while col > 0:
        if col == 6:
            col -= 1
        for k in range(size):
            r = size - 1 - k if upward else k
            for c in (col, col - 1):
                if base[r][c] is None:
                    matrix[r][c] = data_bits[index] if index < len(data_bits) else 0
                    index += 1
        upward = not upward
        col -= 2

    best, best_score = None, None
    for mask in ([force_mask] if force_mask is not None else range(8)):
        candidate = [row[:] for row in matrix]
        apply_mask(candidate, mask)
        draw_format(candidate, mask)
        score = _qr_penalty(candidate, size)
        if best_score is None or score < best_score:
            best, best_score = candidate, score
    return best


def _qr_penalty(matrix, size):
    score = 0
    for rows in (matrix, [[matrix[r][c] for r in range(size)] for c in range(size)]):
        for row in rows:
            run = 1
            for i in range(1, size):
                if row[i] == row[i - 1]:
                    run += 1
                else:
                    if run >= 5:
                        score += 3 + run - 5
                    run = 1
            if run >= 5:
                score += 3 + run - 5
            line = ''.join(str(v) for v in row)
            score += 40 * (line.count('10111010000') + line.count('00001011101'))
    for r in range(size - 1):
        for c in range(size - 1):
            if matrix[r][c] == matrix[r][c + 1] == matrix[r + 1][c] == matrix[r + 1][c + 1]:
                score += 3
    dark = sum(sum(row) for row in matrix)
    percent = dark * 100 // (size * size)
    score += 10 * (abs(percent - 50) // 5)
    return score


def qr_svg(text, border=4, pixels=232):
    matrix = qr_matrix(text)
    size = len(matrix)
    view = size + border * 2
    rects = ''.join(
        '<rect x="%d" y="%d" width="1" height="1"/>' % (c + border, r + border)
        for r, row in enumerate(matrix) for c, value in enumerate(row) if value
    )
    return ('<svg xmlns="http://www.w3.org/2000/svg" width="%d" height="%d" '
            'viewBox="0 0 %d %d" shape-rendering="crispEdges" role="img" '
            'aria-label="İki adımlı doğrulama QR kodu">'
            '<rect width="100%%" height="100%%" fill="#fff"/>'
            '<g fill="#0b0f14">%s</g></svg>') % (pixels, pixels, view, view, rects)


# --------------------------------------------------------------------------
# Policy / status
# --------------------------------------------------------------------------
def policy_mode(db, role):
    row = db.execute('SELECT mode FROM auth_policy WHERE role=%s', (role,)).fetchone()
    return row['mode'] if row else 'optional'


def totp_row(db, user_id):
    return db.execute('SELECT * FROM user_totp WHERE user_id=%s', (user_id,)).fetchone()


def recovery_remaining(db, user_id):
    return db.execute(
        'SELECT count(*)::int AS n FROM user_recovery_codes WHERE user_id=%s AND used_at IS NULL',
        (user_id,)).fetchone()['n']


def login_stage(db, user):
    """'verified' (no second step), 'pending' (TOTP) or 'enroll' (forced)."""
    mode = policy_mode(db, user['role'])
    if mode == 'off':
        return 'verified'
    row = totp_row(db, user['id'])
    if row and row['confirmed_at']:
        return 'pending'
    if mode == 'required':
        return 'enroll'
    return 'verified'


def _stage_for_user(db, user_id):
    row = db.execute('SELECT u.* FROM users u WHERE u.id=%s', (user_id,)).fetchone()
    return login_stage(db, row) if row else 'verified'


# --------------------------------------------------------------------------
# Audit
# --------------------------------------------------------------------------
def record(db, request, event, user=None, username=None, meta=None, user_id=None):
    if user:
        user_id = user_id or user.get('id')
        username = username or user.get('username')
        # "Log in as customer": every event carries the operator (impersonation.py).
        if user.get('impersonator_id'):
            meta = dict(meta or {})
            meta.setdefault('impersonated_by', user.get('impersonator_username') or user['impersonator_id'])
            meta.setdefault('impersonator_id', user['impersonator_id'])
    username = (username or 'unknown')[:64]
    if not re.match(r'^[A-Za-z0-9._-]{1,64}$', username):
        username = 'unknown'
    ip = None
    ua = None
    if request is not None:
        client = getattr(request, 'client', None)
        ip = (client.host if client else None) or None
        ua = (request.headers.get('user-agent') or '')[:300] or None
    db.execute(
        'INSERT INTO auth_events(user_id,username,type,ip,ua,meta) VALUES(%s,%s,%s,%s,%s,%s)',
        (user_id, username, event, ip, ua, _json(meta or {})))


def _json(value):
    import json
    return json.dumps(value, ensure_ascii=False, separators=(',', ':'))


def safe_record(db, request, event, **kwargs):
    # Audit must never turn an authentication failure into a 500.
    try:
        record(db, request, event, **kwargs)
    except Exception:
        pass


def prune_audit(db, days=AUDIT_RETENTION_DAYS):
    return db.execute(
        "DELETE FROM auth_events WHERE created_at < now() - make_interval(days => %s)",
        (days,)).rowcount


def query_audit(db, actor=None, event_type=None, start=None, end=None, page=1, limit=50):
    where, params = [], []
    if actor:
        where.append('actor ILIKE %s')
        params.append('%' + actor.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_') + '%')
    if event_type:
        where.append('type ILIKE %s')
        params.append(event_type.replace('\\', '\\\\').replace('%', '\\%').replace('_', '\\_') + '%')
    if start:
        where.append('created_at >= %s')
        params.append(start)
    if end:
        where.append('created_at <= %s')
        params.append(end)
    clause = ('WHERE ' + ' AND '.join(where)) if where else ''
    union = """
        SELECT 'auth'::text AS source, id::text AS id, user_id, username AS actor,
               type, ip, ua, created_at, meta
          FROM auth_events
        UNION ALL
        SELECT 'waf'::text, 'waf-' || id::text, NULL::text, NULL::text,
               'waf:' || mode, host, NULL::text, last_seen,
               jsonb_build_object('rule_id', rule_id, 'count', count)
          FROM waf_events
        UNION ALL
        SELECT 'mail'::text, 'mail-' || id::text, NULL::text, NULL::text,
               'mail:' || event, NULL::text, NULL::text, created_at,
               '{}'::jsonb
          FROM mail_events
    """
    total = db.execute('SELECT count(*)::int AS n FROM (%s) q %s' % (union, clause), params).fetchone()['n']
    rows = db.execute(
        'SELECT * FROM (%s) q %s ORDER BY created_at DESC, id DESC LIMIT %%s OFFSET %%s' % (union, clause),
        params + [limit, (page - 1) * limit]).fetchall()
    return total, rows


# --------------------------------------------------------------------------
# Core step-up operations (also called by the browser routes)
# --------------------------------------------------------------------------
def resolve_session(request, connect):
    token = None
    header = request.headers.get('authorization', '')
    if header.lower().startswith('bearer '):
        token = header[7:].strip()
    token = token or request.cookies.get(SESSION)
    if not token:
        raise _unauth()
    with connect() as db:
        row = db.execute(
            "SELECT u.*, s.mfa_state AS mfa_state, s.token_hash AS session_hash, "
            "s.impersonator_id AS impersonator_id "
            "FROM sessions s JOIN users u ON u.id=s.user_id "
            "LEFT JOIN users r ON r.id=u.reseller_id "
            "WHERE s.token_hash=%s AND s.expires_at>now() AND u.enabled "
            "AND (u.reseller_id IS NULL OR r.enabled)",
            (digest(token),)).fetchone()
        import panel_access
        if row and not panel_access.allowed(db, row, request):
            row = None
    if not row:
        raise _unauth()
    # 2FA is the customer's own credential: never from a "log in as customer"
    # session (impersonation.py).
    if row.get('impersonator_id') and getattr(request, 'method', 'POST') not in ('GET', 'HEAD'):
        raise HTTPException(403, 'Müşteri olarak görüntülerken bu işlem yapılamaz')
    return row


def _unauth():
    return HTTPException(401, 'Invalid authentication')


def _verified_only(user):
    if user.get('mfa_state') != 'verified':
        raise _unauth()


def _throttled(db, key):
    db.execute("DELETE FROM auth_limits WHERE window_at < now() - make_interval(mins => %s)",
               (VERIFY_WINDOW_MINUTES,))
    row = db.execute(
        'INSERT INTO auth_limits(key,attempts) VALUES(%s,1) '
        'ON CONFLICT(key) DO UPDATE SET attempts=auth_limits.attempts+1 RETURNING attempts',
        (key,)).fetchone()
    # The caller raises after this point; commit so the counter survives the
    # rollback that a raised HTTPException would otherwise cause.
    db.commit()
    return row['attempts'] > VERIFY_LIMIT


def _clear_throttle(db, key):
    db.execute('DELETE FROM auth_limits WHERE key=%s', (key,))


def _fail_factor(db, request, user, event='2fa_verify_failed'):
    # A lock that has run out starts a new round: MAX_FAILURES attempts again,
    # not one attempt per lock until the next success.
    row = db.execute(
        'UPDATE user_totp SET '
        'failure_count=CASE WHEN locked_until <= now() THEN 1 '
        'ELSE LEAST(failure_count+1,1000) END, '
        'locked_until=CASE WHEN locked_until <= now() THEN NULL '
        'WHEN failure_count+1 >= %s THEN now() + make_interval(mins => %s) '
        'ELSE locked_until END, updated_at=now() WHERE user_id=%s '
        'RETURNING failure_count, locked_until IS NOT NULL AS locked',
        (MAX_FAILURES, LOCK_MINUTES, user['id'])).fetchone()
    safe_record(db, request, event, user=user)
    if row and row['locked']:
        safe_record(db, request, '2fa_locked', user=user)
    # Persist the failure/lockout before the endpoint raises its generic error.
    db.commit()


def _rotate(db, user, old_hash):
    token = secrets.token_urlsafe(48)
    db.execute('DELETE FROM sessions WHERE token_hash=%s', (old_hash,))
    db.execute(
        "INSERT INTO sessions(token_hash,user_id,expires_at,mfa_state) "
        "VALUES(%s,%s,now()+make_interval(secs => %s),'verified')",
        (digest(token), user['id'], SESSION_SECONDS))
    return token


def verify_step_up(request, code, connect, key_path, user=None):
    user = user or resolve_session(request, connect)
    if user['mfa_state'] == 'enroll':
        raise HTTPException(409, 'Two-factor enrollment is required')
    if user['mfa_state'] != 'pending':
        raise HTTPException(409, 'No pending second step')
    normalized = (code or '').replace(' ', '')
    if not _CODE.match(normalized):
        raise HTTPException(401, 'Verification failed')
    with connect() as db:
        throttle_key = '2fa:%s:%s' % (user['id'], (request.client.host if request.client else '')[:45])
        if _throttled(db, throttle_key):
            safe_record(db, request, '2fa_throttled', user=user)
            raise HTTPException(429, 'Try again later')
        row = totp_row(db, user['id'])
        if not row or not row['confirmed_at']:
            raise HTTPException(401, 'Verification failed')
        if row['locked_until'] and db.execute(
                'SELECT locked_until > now() AS locked FROM user_totp WHERE user_id=%s',
                (user['id'],)).fetchone()['locked']:
            safe_record(db, request, '2fa_locked', user=user)
            raise HTTPException(429, 'Try again later')
        try:
            secret = unseal(row['secret'], _key_bytes(key_path))
        except (RuntimeError, ValueError, OSError):
            raise HTTPException(503, 'Second factor unavailable') from None
        step = match_totp(secret, normalized, last_step=row['last_step'])
        if step is None:
            previous = match_totp(secret, normalized, last_step=None)
            if previous is not None and row['last_step'] is not None and previous <= row['last_step']:
                safe_record(db, request, '2fa_replay_blocked', user=user)
            _fail_factor(db, request, user)
            raise HTTPException(401, 'Verification failed')
        db.execute(
            'UPDATE user_totp SET last_step=%s, last_used_at=now(), failure_count=0, '
            'locked_until=NULL, updated_at=now() WHERE user_id=%s', (step, user['id']))
        token = _rotate(db, user, user['session_hash'])
        _clear_throttle(db, throttle_key)
        safe_record(db, request, '2fa_verify_success', user=user)
    return {'access_token': token, 'token_type': 'bearer', 'expires_in': SESSION_SECONDS}


def recovery_step_up(request, code, connect, key_path, user=None):
    user = user or resolve_session(request, connect)
    if user['mfa_state'] != 'pending':
        raise HTTPException(409, 'No pending second step')
    normalized = normalize_recovery(code)
    if len(normalized) != 10:
        raise HTTPException(401, 'Verification failed')
    with connect() as db:
        throttle_key = '2fa:%s:%s' % (user['id'], (request.client.host if request.client else '')[:45])
        if _throttled(db, throttle_key):
            safe_record(db, request, '2fa_throttled', user=user)
            raise HTTPException(429, 'Try again later')
        candidates = db.execute(
            'SELECT id, code_hash FROM user_recovery_codes WHERE user_id=%s AND used_at IS NULL',
            (user['id'],)).fetchall()
        wanted = recovery_hash(user['id'], normalized)
        match = next((c for c in candidates if hmac.compare_digest(c['code_hash'], wanted)), None)
        if not match:
            _fail_factor(db, request, user, event='2fa_recovery_failed')
            raise HTTPException(401, 'Verification failed')
        used = db.execute(
            'UPDATE user_recovery_codes SET used_at=now() WHERE id=%s AND used_at IS NULL RETURNING id',
            (match['id'],)).fetchone()
        if not used:
            raise HTTPException(401, 'Verification failed')
        token = _rotate(db, user, user['session_hash'])
        _clear_throttle(db, throttle_key)
        remaining = recovery_remaining(db, user['id'])
        safe_record(db, request, '2fa_recovery_used', user=user,
                    meta={'remaining': remaining})
    return {'access_token': token, 'token_type': 'bearer', 'expires_in': SESSION_SECONDS,
            'remaining_codes': remaining}


def confirm_enrollment(request, code, connect, key_path, user=None):
    user = user or resolve_session(request, connect)
    normalized = (code or '').replace(' ', '')
    if not _CODE.match(normalized):
        raise HTTPException(401, 'Verification failed')
    with connect() as db:
        throttle_key = '2fa:%s:%s' % (user['id'], (request.client.host if request.client else '')[:45])
        if _throttled(db, throttle_key):
            safe_record(db, request, '2fa_throttled', user=user)
            raise HTTPException(429, 'Try again later')
        row = totp_row(db, user['id'])
        if not row:
            raise HTTPException(409, 'Start enrollment first')
        if row['confirmed_at']:
            raise HTTPException(409, 'Two-factor is already enabled')
        if row['locked_until'] and db.execute(
                'SELECT locked_until > now() AS locked FROM user_totp WHERE user_id=%s',
                (user['id'],)).fetchone()['locked']:
            raise HTTPException(429, 'Try again later')
        try:
            secret = unseal(row['secret'], _key_bytes(key_path))
        except (RuntimeError, ValueError, OSError):
            raise HTTPException(503, 'Second factor unavailable') from None
        step = match_totp(secret, normalized)
        if step is None:
            _fail_factor(db, request, user, event='2fa_confirm_failed')
            raise HTTPException(401, 'Verification failed')
        db.execute(
            'UPDATE user_totp SET confirmed_at=now(), last_step=%s, last_used_at=now(), '
            'failure_count=0, locked_until=NULL, updated_at=now() WHERE user_id=%s',
            (step, user['id']))
        codes = new_recovery_codes()
        db.execute('DELETE FROM user_recovery_codes WHERE user_id=%s', (user['id'],))
        for code_value in codes:
            db.execute(
                'INSERT INTO user_recovery_codes(user_id,code_hash) VALUES(%s,%s)',
                (user['id'], recovery_hash(user['id'], code_value)))
        token = _rotate(db, user, user['session_hash'])
        _clear_throttle(db, throttle_key)
        safe_record(db, request, '2fa_enabled', user=user)
    return {'access_token': token, 'token_type': 'bearer', 'expires_in': SESSION_SECONDS,
            'recovery_codes': codes}


def disable_factor(request, body, connect, key_path, user=None):
    user = user or resolve_session(request, connect)
    _verified_only(user)
    if (body.confirm or '').strip().lower() != user['username'].lower():
        raise HTTPException(422, 'Confirmation must match the username')
    with connect() as db:
        if policy_mode(db, user['role']) == 'required':
            raise HTTPException(409, 'Policy requires two-factor authentication')
        if not verify_password(user['password_hash'], body.password):
            raise HTTPException(401, 'Invalid authentication')
        row = totp_row(db, user['id'])
        if not row or not row['confirmed_at']:
            raise HTTPException(409, 'Two-factor is not enabled')
        if row['locked_until'] and db.execute(
                'SELECT locked_until > now() AS locked FROM user_totp WHERE user_id=%s',
                (user['id'],)).fetchone()['locked']:
            raise HTTPException(429, 'Try again later')
        try:
            secret = unseal(row['secret'], _key_bytes(key_path))
        except (RuntimeError, ValueError, OSError):
            raise HTTPException(503, 'Second factor unavailable') from None
        if match_totp(secret, body.code, last_step=None) is None:
            _fail_factor(db, request, user, event='2fa_disable_failed')
            raise HTTPException(401, 'Verification failed')
        db.execute('DELETE FROM user_totp WHERE user_id=%s', (user['id'],))
        db.execute('DELETE FROM user_recovery_codes WHERE user_id=%s', (user['id'],))
        db.execute("DELETE FROM sessions WHERE user_id=%s AND token_hash<>%s",
                   (user['id'], user['session_hash']))
        token = _rotate(db, user, user['session_hash'])
        safe_record(db, request, '2fa_disabled', user=user)
    return {'access_token': token, 'token_type': 'bearer', 'expires_in': SESSION_SECONDS}


# --------------------------------------------------------------------------
# HTTP surface
# --------------------------------------------------------------------------
class StrictModel(BaseModel):
    model_config = ConfigDict(extra='forbid')


class CodeBody(StrictModel):
    code: str = Field(min_length=6, max_length=11, repr=False)


class SetupBody(StrictModel):
    password: str | None = Field(default=None, max_length=256, repr=False)


class DisableBody(StrictModel):
    password: str = Field(min_length=1, max_length=256, repr=False)
    code: str = Field(min_length=6, max_length=11, repr=False)
    confirm: str = Field(min_length=1, max_length=64)


class PolicyBody(StrictModel):
    role: str
    mode: str


def begin_login(db, user, request, key_path):
    """Create the login session, or the short-lived second-step session."""
    stage = login_stage(db, user)
    token = secrets.token_urlsafe(48)
    db.execute("DELETE FROM sessions WHERE expires_at<=now()")
    db.execute("DELETE FROM sessions WHERE user_id=%s AND mfa_state<>'verified'", (user['id'],))
    seconds = SESSION_SECONDS if stage == 'verified' else PENDING_SECONDS
    db.execute(
        "INSERT INTO sessions(token_hash,user_id,expires_at,mfa_state) "
        "VALUES(%s,%s,now()+make_interval(secs => %s),%s)",
        (digest(token), user['id'], seconds, stage))
    if stage == 'verified':
        safe_record(db, request, 'login_success', user=user)
    else:
        safe_record(db, request, 'login_mfa_pending', user=user, meta={'stage': stage})
    return token, stage, seconds


def install_2fa(app, connect, key_path=None, prune_seconds=3600):
    key_path = key_path or os.getenv('CONTROL_2FA_KEY', DEFAULT_KEY)
    last_prune = {'at': 0.0}

    def partial(request: Request):
        return resolve_session(request, connect)

    def verified(request: Request):
        user = resolve_session(request, connect)
        _verified_only(user)
        return user

    def superadmin(request: Request):
        user = verified(request)
        if user['role'] != 'superadmin':
            raise HTTPException(403, 'Superadmin required')
        return user

    def _maybe_prune(db):
        if time.monotonic() - last_prune['at'] >= prune_seconds:
            try:
                prune_audit(db)
            except Exception:
                pass
            last_prune['at'] = time.monotonic()

    def _status(db, user):
        row = totp_row(db, user['id'])
        return {
            'enrolled': bool(row and row['confirmed_at']),
            'confirmed_at': row['confirmed_at'] if row else None,
            'last_used_at': row['last_used_at'] if row else None,
            'locked_until': row['locked_until'] if row else None,
            'remaining_codes': recovery_remaining(db, user['id']),
            'policy': policy_mode(db, user['role']),
            'required': policy_mode(db, user['role']) == 'required',
        }

    @app.get('/auth/2fa/status')
    def status(request: Request, user=Depends(partial)):
        with connect() as db:
            return _status(db, user)

    @app.post('/auth/2fa/setup')
    def setup(body: SetupBody, request: Request, user=Depends(partial)):
        with connect() as db:
            if user['mfa_state'] == 'pending':
                raise HTTPException(409, 'Finish the second step first')
            existing = totp_row(db, user['id'])
            if existing and existing['confirmed_at']:
                if not (body.password and verify_password(user['password_hash'], body.password)):
                    raise HTTPException(401, 'Invalid authentication')
                raise HTTPException(409, 'Two-factor is already enabled; disable it first')
            secret = random_secret()
            try:
                sealed = seal(secret, _key_bytes(key_path))
            except (RuntimeError, OSError, ValueError):
                raise HTTPException(503, 'Second factor unavailable') from None
            db.execute(
                'INSERT INTO user_totp(user_id,secret,failure_count) VALUES(%s,%s,0) '
                'ON CONFLICT (user_id) DO UPDATE SET secret=EXCLUDED.secret, confirmed_at=NULL, '
                'last_step=NULL, failure_count=0, locked_until=NULL, updated_at=now()',
                (user['id'], sealed))
            issuer = 'CloudPanel'
            label = '%s:%s' % (issuer, user['username'])
            from urllib.parse import quote
            uri = ('otpauth://totp/%s?secret=%s&issuer=%s&algorithm=SHA1&digits=%d&period=%d'
                   % (quote(label, safe=''), secret, quote(issuer, safe=''), TOTP_DIGITS, TOTP_STEP))
            safe_record(db, request, '2fa_setup_started', user=user)
            return {'secret': secret, 'uri': uri, 'qr_svg': qr_svg(uri),
                    'digits': TOTP_DIGITS, 'period': TOTP_STEP, 'expires_in': PENDING_SECONDS}

    @app.post('/auth/2fa/confirm')
    def confirm(body: CodeBody, request: Request, user=Depends(partial)):
        return confirm_enrollment(request, body.code, connect, key_path, user=user)

    @app.post('/auth/2fa/verify')
    def verify(body: CodeBody, request: Request, user=Depends(partial)):
        return verify_step_up(request, body.code, connect, key_path, user=user)

    @app.post('/auth/2fa/recovery')
    def recovery(body: CodeBody, request: Request, user=Depends(partial)):
        return recovery_step_up(request, body.code, connect, key_path, user=user)

    @app.post('/auth/2fa/disable')
    def disable(body: DisableBody, request: Request, user=Depends(verified)):
        return disable_factor(request, body, connect, key_path, user)

    @app.get('/admin/2fa/users')
    def admin_users(request: Request, user=Depends(superadmin)):
        with connect() as db:
            rows = db.execute(
                "SELECT u.id, u.username, u.role, u.enabled, t.confirmed_at, t.locked_until, "
                "t.failure_count, "
                "(SELECT count(*)::int FROM user_recovery_codes c "
                " WHERE c.user_id=u.id AND c.used_at IS NULL) AS remaining_codes "
                "FROM users u LEFT JOIN user_totp t ON t.user_id=u.id WHERE u.deleted_at IS NULL ORDER BY u.username").fetchall()
            policies = {r['role']: r['mode'] for r in db.execute('SELECT role, mode FROM auth_policy').fetchall()}
        return {'users': rows, 'policies': policies}

    @app.post('/admin/users/{user_id}/2fa/reset')
    def admin_reset(user_id: str, request: Request, user=Depends(superadmin)):
        with connect() as db:
            target = db.execute('SELECT * FROM users WHERE id=%s', (user_id,)).fetchone()
            if not target:
                raise HTTPException(404, 'User not found')
            if target['id'] == user['id']:
                raise HTTPException(409, 'Use the break-glass reset for your own account')
            db.execute('DELETE FROM user_totp WHERE user_id=%s', (user_id,))
            db.execute('DELETE FROM user_recovery_codes WHERE user_id=%s', (user_id,))
            db.execute('DELETE FROM sessions WHERE user_id=%s', (user_id,))
            safe_record(db, request, '2fa_admin_reset', user=user,
                        meta={'target': target['username'], 'target_role': target['role']})
        return {'status': 'reset'}

    @app.get('/admin/2fa/policy')
    def get_policy(request: Request, user=Depends(superadmin)):
        with connect() as db:
            return {'policies': [dict(r) for r in db.execute(
                'SELECT role, mode, updated_at FROM auth_policy ORDER BY role').fetchall()]}

    @app.put('/admin/2fa/policy')
    def set_policy(body: PolicyBody, request: Request, user=Depends(superadmin)):
        if body.role not in ROLES or body.mode not in MODES:
            raise HTTPException(422, 'Invalid policy')
        with connect() as db:
            if body.mode == 'required':
                confirmed = db.execute(
                    "SELECT count(*)::int AS n FROM user_totp t JOIN users u ON u.id=t.user_id "
                    "WHERE u.role=%s AND u.enabled AND t.confirmed_at IS NOT NULL",
                    (body.role,)).fetchone()['n']
                if not confirmed:
                    raise HTTPException(409, 'Enroll a user in this role before requiring 2FA')
                if body.role == user['role']:
                    own = totp_row(db, user['id'])
                    if not own or not own['confirmed_at']:
                        raise HTTPException(409, 'Enroll your own account before requiring 2FA')
            db.execute(
                'INSERT INTO auth_policy(role,mode) VALUES(%s,%s) '
                'ON CONFLICT (role) DO UPDATE SET mode=EXCLUDED.mode, updated_at=now()',
                (body.role, body.mode))
            if body.mode == 'required':
                # Existing password-only sessions must not survive the rollout.
                db.execute('DELETE FROM sessions WHERE user_id IN '
                           '(SELECT id FROM users WHERE role=%s)', (body.role,))
            policy = {r['role']: r['mode'] for r in db.execute('SELECT role, mode FROM auth_policy').fetchall()}
            safe_record(db, request, 'auth_policy_changed', user=user,
                        meta={'role': body.role, 'mode': body.mode})
        return {'policies': policy}

    @app.get('/admin/audit')
    def audit(request: Request, actor: str | None = None, type: str | None = None,
              from_: str | None = Query(default=None, alias='from'),
              to: str | None = None, page: int = 1, limit: int = 50,
              user=Depends(superadmin)):
        if actor and len(actor) > 64:
            raise HTTPException(422, 'Invalid filter')
        if type and len(type) > 64:
            raise HTTPException(422, 'Invalid filter')
        page = max(1, min(page, 100000))
        limit = max(1, min(limit, 200))
        start = _parse_date(from_, end=False)
        end = _parse_date(to, end=True)
        with connect() as db:
            _maybe_prune(db)
            total, rows = query_audit(db, actor, type, start, end, page, limit)
        pages = max(1, (total + limit - 1) // limit)
        return {'events': rows, 'page': page, 'pages': pages, 'total': total, 'limit': limit,
                'retention_days': AUDIT_RETENTION_DAYS}

    return {'verify': lambda request, code, user=None: verify_step_up(request, code, connect, key_path, user),
            'recovery': lambda request, code, user=None: recovery_step_up(request, code, connect, key_path, user),
            'confirm': lambda request, code, user=None: confirm_enrollment(request, code, connect, key_path, user),
            'disable': lambda request, body, user=None: disable_factor(request, body, connect, key_path, user),
            'status': lambda request, user=None: _status_db(connect, user or resolve_session(request, connect)),
            'key_path': key_path}


def _status_db(connect, user):
    with connect() as db:
        row = totp_row(db, user['id'])
        return {
            'enrolled': bool(row and row['confirmed_at']),
            'confirmed_at': row['confirmed_at'] if row else None,
            'last_used_at': row['last_used_at'] if row else None,
            'locked_until': row['locked_until'] if row else None,
            'remaining_codes': recovery_remaining(db, user['id']),
            'policy': policy_mode(db, user['role']),
            'required': policy_mode(db, user['role']) == 'required',
        }


def _parse_date(value, end=False):
    if not value:
        return None
    text = value.strip()
    if not text:
        return None
    try:
        if len(text) == 10:
            moment = datetime.strptime(text, '%Y-%m-%d')
            moment = moment.replace(tzinfo=timezone.utc)
            if end:
                moment = moment.replace(hour=23, minute=59, second=59)
        else:
            moment = datetime.fromisoformat(text.replace('Z', '+00:00'))
            if moment.tzinfo is None:
                moment = moment.replace(tzinfo=timezone.utc)
    except ValueError:
        raise HTTPException(422, 'Invalid date filter') from None
    return moment
