"""Jailed, per-domain file manager API (attacker-facing; deny by default).

The router only authorises and validates. Every filesystem touch happens in the
root-owned ``cloudpanel-files-helper`` over stdin JSON; the API never builds a
shell command, never accepts an absolute path or a root, and never trusts a
helper path for a second filesystem operation.

Security contract:

* Site visibility is the existing ``visible_site`` predicate (owner, its
  reseller, superadmin). An unknown, deleted or foreign domain is a flat 404.
* ``path`` is relative, NFC-normalised, component-validated (no ``.``/``..``,
  no absolute, no backslash, no NUL/C0, <= 255 bytes per component). The helper
  re-validates and opens every component with ``O_NOFOLLOW``.
* Known secret files (``.env*``, ``*.key``/``*.pem``/``*.p12``/``*.pfx``,
  ``wp-config*.php``, ``.htpasswd``, ``id_rsa*``, ``id_ed25519*``,
  ``.git-credentials``, ``.netrc``, ``.pgpass``, ``.npmrc``, ``auth.json``,
  ``*.kdbx``) are closed to a user who may only look: listed with
  ``secret: true``, never read or downloaded. Whoever may write works with them
  like with any other file; only a public share link of one is refused. The
  policy is documented in ``docs/security-hardening.md``.
* Customer sessions are read-only unless the subscription plan carries
  ``limits.file_manager_write = true``. Resellers and superadmins can write.
* All mutations require the browser CSRF token even though the browser
  middleware already enforces it, and are rate limited per user/domain/class.
* Every mutation writes an intent and a result row to ``subscription_events``
  before/after the helper call; an audit failure fails the request closed.
* Downloads and archives are spooled by the helper into a root-owned directory,
  copied with a per-request random name and deleted in the response background.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
import threading
import time
import unicodedata
from collections import deque
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace
from urllib.parse import quote

from fastapi import Depends, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.responses import FileResponse
from pydantic import BaseModel, ConfigDict, Field
from starlette.background import BackgroundTask
from starlette.concurrency import run_in_threadpool

HELPER = '/usr/local/sbin/cloudpanel-files-helper'
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'}
UUID_RE = re.compile(r'\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z')
SPOOL_RE = re.compile(r'\A[0-9a-f]{32}\.(?:bin|zip)\Z')
MAX_READ = 1 << 20
MAX_WRITE = 1 << 20
MAX_UPLOAD_FILE = 64 << 20
MAX_UPLOAD_TOTAL = 256 << 20
MAX_UPLOAD_FILES = 20
MAX_DOWNLOAD = 8 << 30
MAX_PATH = 4096
MAX_NAME = 255
DEFAULT_QUOTA_MB = 512
NATIVE = ('php', 'node', 'python', 'dotnet')                      # sites whose files the panel edits in place
# Chunked upload: 8 MiB chunks, 4 GiB per upload, 24 h session lifetime.
CHUNK_SIZE = 8 << 20
MAX_CHUNKED_UPLOAD = 4 << 30
MAX_STAGING_BYTES = 8 << 30
DISK_RESERVE = 1 << 30
# Unpacking, packing or copying a large tree; nginx waits 900 s for the panel.
LONG = 840
MAX_ACTIVE_UPLOADS = 8
UPLOAD_TTL = 24 * 3600
UPLOAD_ID_RE = re.compile(r'\A[0-9a-f]{32}\Z')
SHA256_RE = re.compile(r'\A[0-9a-f]{64}\Z')
TRASH_ID_RE = re.compile(r'\A[0-9a-f]{32}\Z')
TRASH_RETENTION_DAYS = 30
SEARCH_MAX_RESULTS = 200
SEARCH_MAX_QUERY = 128
TRANSFER_MAX_ITEMS = 5000                   # a whole listed folder
ALLOWED_MODES = frozenset({0o600, 0o640, 0o644, 0o660, 0o664,
                           0o700, 0o750, 0o755, 0o770, 0o775})
SECRET_NAMES = frozenset({
    '.env', '.htpasswd', '.my.cnf', '.git-credentials', '.netrc', '.pgpass',
    '.npmrc', 'auth.json', 'credentials', 'secrets', 'id_rsa', 'id_ed25519',
})
SECRET_SUFFIXES = ('.key', '.pem', '.p12', '.pfx', '.kdbx', '.jks', '.keystore',
                   '.secret')
# Prefix rules are shared with the root helper verbatim.
SECRET_PREFIXES = ('.env', 'wp-config', 'id_rsa', 'id_ed25519')
# No file type is refused unless the server's administrator names one
# (CLOUDPANEL_FILES_BLOCKED_EXT / _NAMES): every project has a .htaccess or .sh.
SESSION_COOKIE = 'control_session'
CSRF_COOKIE = 'control_csrf'

ERRORS = {
    'invalid': (422, 'Geçersiz dosya yolu veya adı.'),
    'not_found': (404, 'Dosya veya klasör bulunamadı.'),
    'exists': (409, 'Bu adda bir dosya veya klasör zaten var.'),
    'symlink': (403, 'Bağlantı (symlink) erişimi reddedildi.'),
    'wrong_owner': (403, 'Dosyanın sahipliği bu siteye ait değil.'),
    'read_only': (403, 'Bu alan salt okunur.'),
    'blocked': (403, 'Bu dosya türüne izin verilmiyor.'),
    'secret': (403, 'Bu dosya parola ya da anahtar içerir; yalnız dosyaları değiştirme yetkisi olanlar açabilir.'),
    'too_large': (413, 'Dosya boyutu izin verilen sınırı aşıyor.'),
    'too_deep': (413, 'İç içe klasör sayısı çok fazla (en çok 100).'),
    'disk_full': (507, 'Sunucunun diskinde yeterli boş yer yok.'),
    'zip_broken': (422, 'Arşiv açılamadı: dosya bozuk, eksik yüklenmiş ya da ZIP / TAR.GZ değil.'),
    'zip_password': (422, 'ZIP parola korumalı; parolasız hazırlayıp yeniden yükleyin.'),
    'zip_method': (422, 'ZIP bu sunucunun bilmediği bir yöntemle sıkıştırılmış; normal (Deflate) ZIP olarak hazırlayın.'),
    'zip_path': (422, 'Arşivin içinde klasörün dışına çıkan bir yol (..) var; bu arşiv açılmaz.'),
    'zip_entries': (413, 'Arşivde 300.000 dosyadan fazlası var; birkaç arşive bölün.'),
    'quota': (507, 'Disk kotası doldu: abonelik disk alanı yetersiz. '
                   'Yer açmak için dosya silin veya planı yükseltin.'),
    'conflict': (409, 'Dosya siz düzenlerken değişti; yeniden yükleyin.'),
    'recursive_required': (409, 'Klasörü silmek için özyinelemeli onay gerekir.'),
    'not_dir': (422, 'Yol bir klasör değil.'),
    'not_file': (422, 'Yol bir dosya değil.'),
    'not_ready': (409, 'Site dosya yönetimi için hazır değil.'),
    'race': (409, 'Dosya işlemi sırasında değişti; yeniden deneyin.'),
    'io': (502, 'Dosya işlemi tamamlanamadı.'),
    'internal': (503, 'Dosya yardımcısı yanıt vermedi.'),
}


class StrictModel(BaseModel):
    model_config = ConfigDict(extra='forbid')


class ContentBody(StrictModel):
    content: str = Field(max_length=2_000_000)
    mtime: int | None = Field(default=None, ge=0)


class MkdirBody(StrictModel):
    path: str = Field(default='', max_length=MAX_PATH)
    name: str = Field(min_length=1, max_length=MAX_NAME)
    mode: int | None = None


class RenameBody(StrictModel):
    path: str = Field(min_length=1, max_length=MAX_PATH)
    new_name: str = Field(min_length=1, max_length=MAX_NAME)
    overwrite: bool = False


class DeleteBody(StrictModel):
    path: str = Field(min_length=1, max_length=MAX_PATH)
    confirm: str = Field(min_length=1, max_length=MAX_NAME)
    recursive: bool = False
    # Trash is the default: permanent deletion only happens from the trash view.
    trash: bool = True


class UploadInitBody(StrictModel):
    path: str = Field(default='', max_length=MAX_PATH)
    filename: str = Field(min_length=1, max_length=MAX_NAME)
    size: int = Field(ge=0, le=MAX_CHUNKED_UPLOAD)
    sha256: str = Field(min_length=64, max_length=64)


class ExtractBody(StrictModel):
    path: str = Field(min_length=1, max_length=MAX_PATH)
    dest: str = Field(default='', max_length=MAX_PATH)          # '' = the root
    confirm: str = Field(min_length=1, max_length=MAX_NAME)
    overwrite: bool = False
    delete_archive: bool = False


class RestoreBody(StrictModel):
    # Optional typed confirmation; when present it must be the trash id.
    confirm: str | None = Field(default=None, min_length=1, max_length=64)


class ArchiveBody(StrictModel):
    path: str = Field(default='', max_length=MAX_PATH)
    paths: list[str] = Field(default_factory=list, max_length=TRANSFER_MAX_ITEMS)
    name: str | None = Field(default=None, max_length=120)
    # True: the zip is written into ``path`` as the site user (quota applies)
    # instead of being downloaded.
    save: bool = False


class ChmodBody(StrictModel):
    path: str = Field(min_length=1, max_length=MAX_PATH)
    mode: int
    # Optional typed confirmation; when supplied it must match the basename.
    confirm: str | None = Field(default=None, min_length=1, max_length=MAX_NAME)


class TouchBody(StrictModel):
    path: str = Field(default='', max_length=MAX_PATH)
    name: str = Field(min_length=1, max_length=MAX_NAME)


class TransferBody(StrictModel):
    # Source paths are scope-relative (same area as `dest`); no absolute paths.
    paths: list[str] = Field(min_length=1, max_length=TRANSFER_MAX_ITEMS)
    dest: str = Field(default='', max_length=MAX_PATH)
    overwrite: bool = False


class CopyBody(TransferBody):
    # Copy into the folder it already lives in: keep both, add "(kopya)".
    keep_both: bool = False


class SiteArea(StrictModel):
    domain_id: str = Field(min_length=1, max_length=64)
    area: str = Field(default='docroot', max_length=16)


class SiteTransferBody(CopyBody):
    source: SiteArea
    target: SiteArea
    mode: str = Field(pattern='^(copy|move)$')


class RateLimiter:
    """Small in-process sliding window; one panel process owns the API."""

    def __init__(self):
        self.lock = threading.Lock()
        self.events = {}

    def hit(self, key, limit, window=60.0):
        now = time.monotonic()
        with self.lock:
            bucket = self.events.get(key)
            if bucket is None or len(self.events) > 4096:
                if len(self.events) > 4096:
                    self.events.clear()
                bucket = deque()
                self.events[key] = bucket
            while bucket and now - bucket[0] > window:
                bucket.popleft()
            if len(bucket) >= limit:
                return False
            bucket.append(now)
            return True


def is_secret_name(name):
    value = unicodedata.normalize('NFC', str(name or '')).casefold()
    if not value:
        return False
    if value.startswith(SECRET_PREFIXES):
        return True
    if value in SECRET_NAMES:
        return True
    return value.endswith(SECRET_SUFFIXES)


def secret_policy():
    """The exact secret policy forwarded to the helper for defence in depth."""
    return {'secret_names': sorted(SECRET_NAMES),
            'secret_prefixes': list(SECRET_PREFIXES),
            'secret_suffixes': list(SECRET_SUFFIXES)}


def _safe_name(value):
    """Validate one path component (no separators) for request payloads."""
    if not isinstance(value, str):
        raise HTTPException(422, 'Geçersiz ad.')
    value = unicodedata.normalize('NFC', value)
    if not value or len(value.encode('utf-8', 'surrogatepass')) > MAX_NAME:
        raise HTTPException(422, 'Geçersiz ad.')
    if value in ('.', '..') or value.startswith('.cpfm-'):
        raise HTTPException(422, 'Geçersiz ad.')
    if '/' in value or '\\' in value:
        raise HTTPException(422, 'Ad dosya ayırıcı içeremez.')
    for char in value:
        if char == '\x00' or ord(char) < 32 or ord(char) == 127:
            raise HTTPException(422, 'Geçersiz ad.')
    return value


def split_path(value):
    """NFC-normalise and validate a relative path; return its components."""
    if not isinstance(value, str):
        raise HTTPException(422, 'Geçersiz dosya yolu.')
    value = unicodedata.normalize('NFC', value)
    if len(value) > MAX_PATH:
        raise HTTPException(422, 'Dosya yolu çok uzun.')
    if value == '':
        return ()
    if value.startswith('/') or '\\' in value:
        raise HTTPException(422, 'Dosya yolu göreli olmalı.')
    parts = value.split('/')
    for part in parts:
        if part in ('', '.', '..'):
            raise HTTPException(422, 'Dosya yolu geçersiz bileşen içeriyor.')
        _safe_name(part)
    return tuple(parts)


def path_value(value):
    parts = split_path(value)
    return '/'.join(parts)


def _no_secret(path, rule=None, message=None):
    """Refuse a secret file to a user who may only look (no rule = to everybody)."""
    if rule is not None and rule.get('writable'):
        return
    for part in split_path(path):
        if is_secret_name(part):
            raise HTTPException(403, message or ERRORS['secret'][1])


def _no_restricted(name, rule):
    lowered = unicodedata.normalize('NFC', str(name or '')).casefold()
    if lowered in rule.get('blocked_names', ()) or any(
            lowered.endswith(suffix) for suffix in rule.get('blocked_suffixes', ())):
        raise HTTPException(403, ERRORS['blocked'][1])


def _spool_path(value, root):
    if not isinstance(value, str) or not value:
        raise HTTPException(502, 'Dosya aktarımı hazırlanamadı.')
    path = Path(value)
    try:
        root_real = Path(root).resolve()
        if path.is_symlink():
            raise HTTPException(502, 'Dosya aktarımı hazırlanamadı.')
        parent_real = path.parent.resolve()
        if parent_real != root_real or not SPOOL_RE.match(path.name):
            raise HTTPException(502, 'Dosya aktarımı hazırlanamadı.')
        info = path.lstat()
    except HTTPException:
        raise
    except OSError:
        raise HTTPException(502, 'Dosya aktarımı hazırlanamadı.') from None
    if not stat.S_ISREG(info.st_mode):
        raise HTTPException(502, 'Dosya aktarımı hazırlanamadı.')
    return path


SPOOL_MAX_AGE = 3600
_SPOOL_LOCK = threading.Lock()
_SPOOL_LAST = [0.0]


def _sweep_spool(root, max_age=SPOOL_MAX_AGE, now=None):
    """Delete stale spool files; throttled because every request calls it.

    The helper unlinks its own partial output on failure, but an interrupted
    response or a killed worker can still leave a file behind. Retention is one
    hour by default and only exact spool names are touched.
    """
    moment = time.time() if now is None else now
    with _SPOOL_LOCK:
        if moment - _SPOOL_LAST[0] < 60 and max_age != 0:
            return 0
        _SPOOL_LAST[0] = moment
    removed = 0
    try:
        entries = os.scandir(root)
    except OSError:
        return 0
    with entries:
        for entry in entries:
            if not SPOOL_RE.match(entry.name):
                continue
            try:
                info = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            if not stat.S_ISREG(info.st_mode):
                continue
            if moment - info.st_mtime < max_age:
                continue
            try:
                os.unlink(entry.path)
                removed += 1
            except OSError:
                continue
    return removed


def _unlink_if_spool(value, root):
    """Best-effort cleanup for a helper-reported spool we refused to serve."""
    if not isinstance(value, str) or not value:
        return
    path = Path(value)
    if path.is_symlink() or not SPOOL_RE.match(path.name):
        return
    try:
        if path.parent.resolve() != Path(root).resolve():
            return
    except OSError:
        return
    _unlink(str(path))


def _disposition(name):
    base = os.path.basename(str(name or 'dosya'))[:180]
    base = ''.join(char for char in base if ord(char) >= 32 and char not in '"\\')
    base = base or 'dosya'
    ascii_name = (base.encode('ascii', 'replace').decode('ascii')
                  .replace('"', '_').replace('\\', '_')) or 'dosya'
    return "attachment; filename=\"%s\"; filename*=UTF-8''%s" % (
        ascii_name, quote(base, safe=''))


def _blocks():
    names, suffixes = set(), set()
    raw = os.environ.get('CLOUDPANEL_FILES_BLOCKED_EXT', '')
    for item in raw.split(','):
        item = item.strip().lower()
        if item.startswith('.'):
            suffixes.add(item)
    raw_names = os.environ.get('CLOUDPANEL_FILES_BLOCKED_NAMES', '')
    for item in raw_names.split(','):
        item = item.strip().lower()
        if item:
            names.add(item)
    return frozenset(names), tuple(sorted(suffixes))


def invoke_helper(action, payload, timeout=60):
    """One exact helper verb; JSON stdin, JSON stdout, no shell."""
    try:
        result = subprocess.run(
            ['/usr/bin/sudo', '-n', HELPER, action],
            input=json.dumps(payload, separators=(',', ':')).encode(),
            capture_output=True, timeout=timeout, check=False, env=ENV)
    except (OSError, subprocess.SubprocessError):
        raise HTTPException(503, 'Dosya yardımcısı kullanılamıyor.') from None
    if result.returncode:
        raise HTTPException(503, 'Dosya yardımcısı işlemi reddetti.')
    try:
        data = json.loads(result.stdout or b'{}')
    except (ValueError, TypeError):
        raise HTTPException(502, 'Dosya yardımcısı geçersiz yanıt verdi.') from None
    if not isinstance(data, dict):
        raise HTTPException(502, 'Dosya yardımcısı geçersiz yanıt verdi.')
    return data


def install_files(app, connect, authenticate, visible_site, helper=None,
                  load_domain=None, audit=None, policy=None, spool_dir=None,
                  incoming_dir=None, limit_reads=1200, limit_writes=1200,
                  limit_uploads=1200, pool=None):
    """Mount the file-manager surface. ``app.py`` wiring is intentionally out of
    scope; the reviewed installer adds ``install_files(...)`` when deploying."""
    call = helper or invoke_helper

    def pool_default(subscription_id):
        """Subscription disk pool (plan limit, kernel-accounted usage); ``None``
        when it cannot be read, which falls back to the legacy per-site number."""
        try:
            import quota
            with connect() as db:
                return quota.pool_state(db, str(subscription_id), ttl=3)
        except Exception:  # noqa: BLE001
            return None

    pool_of = pool or pool_default
    spool_root = Path(spool_dir or '/var/lib/cloudpanel-control/files-spool')
    incoming_root = Path(incoming_dir or '/var/lib/cloudpanel-control/files-incoming')
    _sweep_spool(spool_root, max_age=0)
    limiter = RateLimiter()

    def site_for(domain_id, user):
        # Defence in depth only: ownership is resolved from the database row,
        # never from the shape of the id. Legacy demo domains are UUID rows even
        # when their sites.id is a slug, so the lookup below is authoritative.
        key = str(domain_id or '')
        if not key or len(key) > 64 or any(ord(char) < 32 or ord(char) == 127
                                           for char in key):
            raise HTTPException(404, 'Alan adı bulunamadı')
        if load_domain is not None:
            row = load_domain(domain_id, user)
        else:
            with connect() as db:
                row = db.execute(
                    'SELECT d.id AS domain_id,d.hostname AS hostname,d.site_id AS site_id,'
                    ' d.docroot AS docroot,'
                    ' COALESCE(s.kind, CASE WHEN s.runtime LIKE %s THEN %s ELSE %s END) AS kind,'
                    ' s.state AS state,'
                    ' s.domain AS site_domain,'
                    ' s.owner_id AS owner_id,u.reseller_id AS reseller_id,'
                    ' s.subscription_id AS subscription_id,st.quota_mb AS quota_mb,'
                    ' sub.limits AS plan_limits'
                    ' FROM domains d JOIN sites s ON s.id=d.site_id'
                    ' LEFT JOIN users u ON u.id=s.owner_id'
                    ' LEFT JOIN site_storage st ON st.site_id=s.id'
                    ' LEFT JOIN subscriptions sub ON sub.id=s.subscription_id'
                    ' WHERE d.id::text=%s AND d.status <> %s',
                    ('php%', 'php', 'node', str(domain_id), 'deleted')).fetchone()
        if not row:
            raise HTTPException(404, 'Alan adı bulunamadı')
        site = {'id': row['site_id'], 'owner_id': row['owner_id'],
                'reseller_id': row['reseller_id']}
        if not visible_site(user, site):
            raise HTTPException(404, 'Alan adı bulunamadı')
        return row

    def policy_for(row, user):
        if policy is not None:
            return policy(row, user)
        limits = row.get('plan_limits') or {}
        try:
            plan_write = limits.get('file_manager_write') is True
        except AttributeError:
            plan_write = False
        writable = (user.get('role') in ('superadmin', 'reseller')
                    or (user.get('role') == 'customer' and plan_write))
        read_only = (row.get('kind') not in NATIVE or (row.get('kind') in NATIVE[1:] and is_legacy(row))
                     or row.get('state') != 'ready' or not writable)
        quota = row.get('quota_mb') or DEFAULT_QUOTA_MB
        try:
            quota = int(quota)
        except (TypeError, ValueError):
            quota = DEFAULT_QUOTA_MB
        if not 1 <= quota <= 1_000_000:
            quota = DEFAULT_QUOTA_MB
        shared = pool_of(row['subscription_id']) if row.get('subscription_id') else None
        if shared is not None:
            # The pool is the limit now (0 = unlimited); the per-site number is gone.
            quota = int(shared['limit_mb'])
        return {'read_only': read_only, 'writable': not read_only, 'quota_mb': quota,
                'pool': shared,
                'max_read': MAX_READ, 'max_write': MAX_WRITE,
                'max_upload_file': MAX_UPLOAD_FILE, 'max_upload_total': MAX_UPLOAD_TOTAL,
                'max_download': MAX_DOWNLOAD, 'max_files': MAX_UPLOAD_FILES,
                'blocked_names': _blocks()[0], 'blocked_suffixes': _blocks()[1]}

    def is_legacy(row):
        # Legacy rows (`php-demo`/`node-demo`) predate UUID site ids; the helper
        # resolves their jail from the site user that owns the domain docroot.
        return not UUID_RE.match(str(row.get('site_id') or ''))

    def describe(row, area):
        kind = row.get('kind')
        if kind == 'php' or (kind in NATIVE[1:] and not is_legacy(row)):
            if area not in ('docroot', 'storage'):
                raise HTTPException(422, 'Geçersiz alan.')
            root = area
        else:
            # Legacy container dossiers keep the classic htdocs layout; it is
            # still read-only because the helper derives read_only from `kind`.
            if area != 'docroot':
                raise HTTPException(422, 'Geçersiz alan.')
            root = 'docroot'
        return root

    def helper_payload(row, root, path, rule):
        payload = {'site_id': str(row['site_id']), 'kind': row.get('kind'),
                   'domain': row.get('site_domain') or row.get('hostname'),
                   'root': root, 'path': path, 'legacy': is_legacy(row),
                   'open_secrets': bool(rule.get('writable'))}
        shared = rule.get('pool')
        if shared is None:
            payload['quota_mb'] = rule['quota_mb']
        elif not shared.get('unlimited'):
            # The root helper checks writes against the whole subscription pool.
            payload['pool_limit_bytes'] = int(shared['limit_bytes'])
            payload['pool_used_bytes'] = int(shared['used_bytes'])
        return payload

    def ok(data, conflict_name=False):
        if data.get('status') == 'error':
            code = data.get('code') if data.get('code') in ERRORS else 'internal'
            status, message = ERRORS[code]
            if conflict_name and code == 'exists':
                # copy/move: the helper reports which target name collided.
                try:
                    name = _safe_name(data.get('message'))
                except HTTPException:
                    name = None
                if name:
                    raise HTTPException(status, {'code': 'exists', 'message':
                                                 '%s: %s' % (message, name),
                                                 'name': name})
            raise HTTPException(status, message)
        return data

    def call_ok(action, payload, timeout=60, conflict_name=False):
        if len(json.dumps(payload)) > 2 << 20:
            raise HTTPException(422, 'İstek çok büyük.')
        # Injected fakes take (action, payload); the default helper adds timeout.
        if helper is None:
            return ok(call(action, payload, timeout), conflict_name)
        return ok(call(action, payload), conflict_name)

    def audit_event(row, user, event, phase, detail):
        payload = dict(detail or {})
        payload['phase'] = phase
        raw = json.dumps(payload, ensure_ascii=True, separators=(',', ':'))
        if len(raw.encode('utf-8')) > 3800:
            payload = {'phase': phase, 'truncated': True}
            raw = json.dumps(payload, separators=(',', ':'))
        if audit is not None:
            audit(row, user, event, payload)
            return
        with connect() as db:
            db.execute(
                'INSERT INTO subscription_events(subscription_id,domain_id,actor_id,'
                ' event,detail) VALUES(%s,%s,%s,%s,%s::jsonb)',
                (row.get('subscription_id'), row.get('domain_id'),
                 (user or {}).get('id'), event, raw))

    def mutation(row, user, event, detail, action, final=None):
        """Run one audited mutation: intent, then exactly one result row.

        A failed helper call (denied by policy, helper error, timeout) must not
        leave only the intent row behind; the result row carries the reason so
        the audit trail is complete for rejected and failed attempts too.
        `final(result)` may add outcome fields (sizes, counts) to the single
        `ok` row; it must never write a second result row.
        """
        audit_event(row, user, event, 'intent', detail)
        try:
            result = action()
        except HTTPException as exc:
            audit_event(row, user, event, 'error',
                        {**detail, 'status': int(exc.status_code),
                         'reason': str(exc.detail)[:200]})
            raise
        except BaseException as exc:  # noqa: BLE001 - re-raised after auditing
            audit_event(row, user, event, 'error',
                        {**detail, 'error': type(exc).__name__})
            raise
        outcome = dict(detail)
        if final is not None:
            try:
                outcome.update(final(result) or {})
            except Exception:  # noqa: BLE001 - outcome metadata is optional
                pass
        audit_event(row, user, event, 'ok', outcome)
        return result

    def require_csrf(request):
        if not request.cookies.get(SESSION_COOKIE):
            return
        cookie = request.cookies.get(CSRF_COOKIE, '')
        supplied = request.headers.get('x-csrf-token', '')
        if not cookie or not supplied or not hmac.compare_digest(cookie, supplied):
            raise HTTPException(403, 'Tarayıcı isteği doğrulanamadı.')

    def rate(user, row, bucket, limit):
        who = (user or {}).get('id') or 'legacy'
        key = (who, row.get('domain_id'), bucket)
        if not limiter.hit(key, limit):
            raise HTTPException(429, 'İstek sınırına ulaşıldı; bir süre sonra deneyin.')

    def guard_mutation(request, user, row, rule, bucket='mutate', event=None):
        require_csrf(request)
        if rule['read_only']:
            if event:
                audit_event(row, user, event, 'denied', {'reason': 'read_only'})
            raise HTTPException(403, 'Bu alan salt okunur.')
        rate(user, row, bucket, limit_writes)

    # -- chunked upload state --------------------------------------------

    upload_root = incoming_root / '.uploads'
    _upload_lock = threading.Lock()
    _upload_last = [0.0]

    def trust_incoming():
        try:
            incoming_root.mkdir(mode=0o700, parents=True, exist_ok=True)
            info = incoming_root.lstat()
        except OSError:
            raise HTTPException(503, 'Yükleme alanı hazırlanamadı.') from None
        if (info.st_mode & 0o077 or incoming_root.is_symlink()
                or not stat.S_ISDIR(info.st_mode)):
            raise HTTPException(503, 'Yükleme alanı güvenli değil.')

    def trust_upload_root():
        trust_incoming()
        try:
            upload_root.mkdir(mode=0o700, exist_ok=True)
            info = upload_root.lstat()
        except OSError:
            raise HTTPException(503, 'Yükleme alanı hazırlanamadı.') from None
        if (info.st_mode & 0o077 or upload_root.is_symlink()
                or not stat.S_ISDIR(info.st_mode)):
            raise HTTPException(503, 'Yükleme alanı güvenli değil.')
        return upload_root

    def manifest_path(upload_id):
        return upload_root / (upload_id + '.json')

    def chunk_dir(upload_id):
        return upload_root / upload_id

    def purge_upload(upload_id):
        """Remove one session; never follows a symlink inside the API-owned root."""
        if not UPLOAD_ID_RE.match(str(upload_id or '')):
            return
        root = upload_root
        for path in (manifest_path(upload_id), chunk_dir(upload_id)):
            try:
                if path.is_symlink():
                    path.unlink()
                    continue
                if path.is_dir():
                    for child in path.iterdir():
                        if child.is_symlink() or child.is_file():
                            child.unlink()
                    path.rmdir()
                elif path.exists():
                    path.unlink()
            except OSError:
                continue

    def sweep_uploads(now=None):
        moment = time.time() if now is None else now
        with _upload_lock:
            if now is None and moment - _upload_last[0] < 60:
                return 0
            _upload_last[0] = moment
        removed = 0
        try:
            root = trust_upload_root()
            entries = list(root.iterdir())
        except (OSError, HTTPException):
            return 0
        for path in entries:
            name = path.name
            upload_id = name[:-5] if name.endswith('.json') else name
            if not UPLOAD_ID_RE.match(upload_id):
                continue
            try:
                info = path.lstat()
            except OSError:
                continue
            if moment - info.st_mtime < UPLOAD_TTL:
                continue
            purge_upload(upload_id)
            removed += 1
        return removed

    def write_manifest(upload_id, manifest):
        root = trust_upload_root()
        try:
            fd, temp = tempfile.mkstemp(prefix='m-', dir=str(root))
        except OSError:
            raise HTTPException(503, 'Yükleme alanı hazırlanamadı.') from None
        try:
            os.fchmod(fd, 0o600)
            data = json.dumps(manifest, ensure_ascii=True,
                              separators=(',', ':')).encode()
            _write_fd(fd, data)
            os.fsync(fd)
        except BaseException:
            os.close(fd)
            _unlink(temp)
            raise
        else:
            os.close(fd)
        try:
            os.replace(temp, manifest_path(upload_id))
        except OSError:
            _unlink(temp)
            raise HTTPException(503, 'Yükleme kaydı yazılamadı.') from None

    def load_upload(row, upload_id, allow_expired=False):
        key = str(upload_id or '')
        if not UPLOAD_ID_RE.match(key):
            raise HTTPException(404, 'Yükleme oturumu bulunamadı.')
        trust_upload_root()
        path = manifest_path(key)
        try:
            info = path.lstat()
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
                raise HTTPException(404, 'Yükleme oturumu bulunamadı.')
            if info.st_size > 64 << 10:
                raise HTTPException(404, 'Yükleme oturumu bulunamadı.')
            manifest = json.loads(path.read_text(encoding='utf-8'))
        except HTTPException:
            raise
        except (OSError, ValueError, UnicodeError):
            raise HTTPException(404, 'Yükleme oturumu bulunamadı.') from None
        if not isinstance(manifest, dict):
            raise HTTPException(404, 'Yükleme oturumu bulunamadı.')
        if (str(manifest.get('domain_id')) != str(row.get('domain_id'))
                or str(manifest.get('site_id')) != str(row.get('site_id'))):
            raise HTTPException(404, 'Yükleme oturumu bulunamadı.')
        try:
            size = int(manifest['size'])
            chunk_size = int(manifest['chunk_size'])
            expires = float(manifest['expires'])
        except (KeyError, TypeError, ValueError):
            raise HTTPException(404, 'Yükleme oturumu bulunamadı.') from None
        if (size < 0 or size > MAX_CHUNKED_UPLOAD
                or chunk_size != CHUNK_SIZE
                or not SHA256_RE.match(str(manifest.get('sha256') or ''))):
            raise HTTPException(404, 'Yükleme oturumu bulunamadı.')
        if expires < time.time():
            purge_upload(key)
            if not allow_expired:
                raise HTTPException(410, 'Yükleme oturumunun süresi doldu.')
        manifest['upload_id'] = key
        manifest['size'] = size
        manifest['chunk_size'] = chunk_size
        return manifest

    def received_chunks(upload_id):
        directory = chunk_dir(upload_id)
        received = {}
        try:
            entries = list(directory.iterdir())
        except OSError:
            return received
        for entry in entries:
            match = re.fullmatch(r'chunk-(\d{1,9})', entry.name)
            if not match:
                continue
            try:
                info = entry.lstat()
            except OSError:
                continue
            if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
                continue
            received[int(match.group(1))] = int(info.st_size)
        return received

    def staged_for_domain(row, now):
        """Declared bytes and session count for one site, bounded for disk."""
        active = 0
        staged = 0
        try:
            entries = list(trust_upload_root().iterdir())
        except (OSError, HTTPException):
            return active, staged
        for path in entries:
            if not path.name.endswith('.json'):
                continue
            try:
                manifest = json.loads(path.read_text(encoding='utf-8'))
                if str(manifest.get('domain_id')) != str(row.get('domain_id')):
                    continue
                if float(manifest.get('expires') or 0) < now:
                    continue
                staged += max(0, int(manifest.get('size') or 0))
                active += 1
            except (OSError, ValueError, TypeError, UnicodeError):
                continue
        return active, staged

    def expected_chunks(size):
        return 0 if size == 0 else (size + CHUNK_SIZE - 1) // CHUNK_SIZE

    def expected_chunk_len(size, index):
        return min(CHUNK_SIZE, size - index * CHUNK_SIZE)

    def content_download_url(domain_id, area, path):
        return ('/domains/%s/files/download?area=%s&path=%s'
                % (domain_id, area, quote(path, safe='')))

    # -- list -------------------------------------------------------------

    def docker_of(row):
        """The application that answers this address and where its files are."""
        try:
            with connect() as db:
                found = db.execute(
                    'SELECT a.name,a.data_dir,a.data_site=%s AS here FROM docker_apps a WHERE a.domain_id::text=%s',
                    (str(row['site_id']), str(row['domain_id']))).fetchone()
            return {'name': found['name'], 'dir': found['data_dir'] if found['here'] else None} if found else None
        except Exception:  # noqa: BLE001 - a hint only
            return None

    def docker_folders(row):
        """Folders of Docker applications and projects in this site's storage."""
        try:
            with connect() as db:
                found = db.execute(
                    'SELECT data_dir,min(name) AS name FROM ('
                    'SELECT data_dir,coalesce(stack,name) AS name FROM docker_apps WHERE data_site=%s'
                    ' UNION ALL SELECT data_dir,name FROM docker_stacks WHERE data_site=%s) f'
                    ' WHERE data_dir IS NOT NULL GROUP BY data_dir ORDER BY 2,1',
                    (str(row['site_id']), str(row['site_id']))).fetchall()
            return [{'name': item['name'], 'dir': item['data_dir']} for item in found]
        except Exception:  # noqa: BLE001 - a shortcut only
            return []

    @app.get('/domains/{domain_id}/files')
    def list_files(domain_id: str, path: str = Query('', max_length=MAX_PATH),
                   area: str = Query('docroot', max_length=16),
                   user=Depends(authenticate)):
        row = site_for(domain_id, user)
        root = describe(row, area)
        value = path_value(path)
        rule = policy_for(row, user)
        rate(user, row, 'read', limit_reads)
        data = call_ok('list', helper_payload(row, root, value, rule), 60)
        entries = []
        for item in (data.get('entries') or [])[:5000]:
            if not isinstance(item, dict):
                continue
            try:
                name = _safe_name(item.get('name'))
            except HTTPException:
                continue
            secret = not rule['writable'] and is_secret_name(name)
            kind = item.get('type')
            owner = item.get('owner') == 'site'
            entries.append({
                'name': name, 'type': kind if kind in ('file', 'dir', 'symlink', 'other') else 'other',
                'size': int(item.get('size') or 0),
                'mtime': int(item.get('mtime') or 0),
                'mode': int(item.get('mode') or 0),
                'mode_text': format(int(item.get('mode') or 0), '04o'),
                'owner_name': str(item.get('owner_name') or '')[:64],
                'secret': secret,
                'readable': (not secret and kind in ('file', 'dir') and owner),
                'symlink': kind == 'symlink',
            })
        parts = split_path(value)
        breadcrumb = [{'name': row.get('hostname') or 'Kök', 'path': ''}]
        for index, part in enumerate(parts):
            breadcrumb.append({'name': part, 'path': '/'.join(parts[:index + 1])})
        usage = data.get('usage') or {}
        shared = rule.get('pool')
        if shared is not None:
            usage_out = {'bytes': int(shared['used_bytes']),
                         'area_bytes': int(usage.get('bytes') or 0),
                         'files': int(usage.get('files') or 0),
                         'quota_mb': int(shared['limit_mb']),
                         'percent': float(shared['percent'] or 0.0),
                         'unlimited': bool(shared['unlimited']),
                         'pool': True, 'source': shared['source'],
                         'partial': bool(usage.get('partial'))}
        else:
            bytes_ = int(usage.get('bytes') or 0)
            quota = rule['quota_mb'] * 1024 * 1024
            usage_out = {'bytes': bytes_, 'files': int(usage.get('files') or 0),
                         'quota_mb': rule['quota_mb'],
                         'percent': round(bytes_ * 100.0 / quota, 2) if quota else 0.0,
                         'partial': bool(usage.get('partial'))}
        return {
            'domain_id': row.get('domain_id'), 'hostname': row.get('hostname'),
            'site_id': row.get('site_id'), 'kind': row.get('kind'), 'root': root,
            'path': value, 'breadcrumb': breadcrumb, 'entries': entries,
            'read_only': rule['read_only'], 'writable': rule['writable'],
            'usage': usage_out,
            'docker': docker_of(row), 'docker_folders': docker_folders(row),
            'truncated': bool(data.get('truncated')),
            'secret_policy': 'open' if rule['writable'] else 'blocked', 'blocked_names': sorted(rule['blocked_names']),
            'blocked_suffixes': list(rule['blocked_suffixes']),
            'limits': {'max_read': MAX_READ, 'max_write': MAX_WRITE,
                       'max_upload_file': rule['max_upload_file'],
                       'max_upload_total': rule['max_upload_total'],
                       'max_download': MAX_DOWNLOAD, 'max_files': rule['max_files'],
                       'chunk_size': CHUNK_SIZE,
                       'max_chunked_upload': MAX_CHUNKED_UPLOAD,
                       'trash_retention_days': TRASH_RETENTION_DAYS},
        }

    # -- text content -----------------------------------------------------

    @app.get('/domains/{domain_id}/files/content')
    def get_content(domain_id: str, path: str = Query(..., min_length=1, max_length=MAX_PATH),
                    area: str = Query('docroot', max_length=16),
                    user=Depends(authenticate)):
        row = site_for(domain_id, user)
        root = describe(row, area)
        value = path_value(path)
        rule = policy_for(row, user)
        _no_secret(value, rule)
        rate(user, row, 'read', limit_reads)
        data = call_ok('read', helper_payload(row, root, value, rule), 30)
        try:
            raw = base64.b64decode(data.get('data_b64') or '', validate=True)
        except (binascii.Error, ValueError):
            raise HTTPException(502, 'Dosya içeriği okunamadı.') from None
        if len(raw) > MAX_READ:
            raise HTTPException(413, ERRORS['too_large'][1])
        if b'\x00' in raw:
            raise HTTPException(415, {
                'code': 'binary', 'message': 'İkili dosya; indirerek açın.',
                'download': content_download_url(domain_id, area, value)})
        try:
            text = raw.decode('utf-8')
        except UnicodeDecodeError:
            raise HTTPException(415, {
                'code': 'binary', 'message': 'UTF-8 olmayan dosya; indirerek açın.',
                'download': content_download_url(domain_id, area, value)}) from None
        return {'path': value, 'size': len(raw), 'mtime': int(data.get('mtime') or 0),
                'encoding': 'utf-8', 'content': text}

    @app.put('/domains/{domain_id}/files/content')
    def put_content(domain_id: str, body: ContentBody, request: Request,
                    path: str = Query(..., min_length=1, max_length=MAX_PATH),
                    area: str = Query('docroot', max_length=16),
                    user=Depends(authenticate)):
        row = site_for(domain_id, user)
        root = describe(row, area)
        value = path_value(path)
        rule = policy_for(row, user)
        _no_secret(value, rule)
        _no_restricted(value.rsplit('/', 1)[-1], rule)
        guard_mutation(request, user, row, rule, event='files.write')
        try:
            data = body.content.encode('utf-8')
        except UnicodeEncodeError:
            raise HTTPException(422, 'Metin UTF-8 olarak kodlanamadı.') from None
        if len(data) > MAX_WRITE:
            raise HTTPException(413, ERRORS['too_large'][1])
        detail = {'path': value, 'size': len(data), 'root': root}
        payload = helper_payload(row, root, value, rule)
        payload.update({'data_b64': base64.b64encode(data).decode('ascii'),
                        'mtime': body.mtime})
        result = mutation(row, user, 'files.write', detail,
                          lambda: call_ok('write', payload, 30))
        return {'path': value, 'size': int(result.get('size') or len(data)),
                'backup': bool(result.get('backup')),
                'mtime': int(result.get('mtime') or time.time())}

    # -- download ---------------------------------------------------------

    @app.get('/domains/{domain_id}/files/download')
    def download(domain_id: str, path: str = Query(..., min_length=1, max_length=MAX_PATH),
                 area: str = Query('docroot', max_length=16),
                 user=Depends(authenticate)):
        row = site_for(domain_id, user)
        root = describe(row, area)
        value = path_value(path)
        rule = policy_for(row, user)
        _no_secret(value, rule)
        rate(user, row, 'read', limit_reads)
        _sweep_spool(spool_root)
        data = call_ok('download', helper_payload(row, root, value, rule), 300)
        try:
            spool = _spool_path(data.get('spool'), spool_root)
        except BaseException:
            _unlink_if_spool(data.get('spool'), spool_root)
            raise
        name = os.path.basename(str(data.get('name') or os.path.basename(value)))
        name = unicodedata.normalize('NFC', name)
        headers = {'Content-Disposition': _disposition(name),
                   'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'no-store'}
        return FileResponse(spool, media_type='application/octet-stream', headers=headers,
                            background=BackgroundTask(_unlink, str(spool)))

    # -- upload -----------------------------------------------------------

    @app.post('/domains/{domain_id}/files/upload')
    def upload(domain_id: str, request: Request,
               path: str = Form('', max_length=MAX_PATH),
               overwrite: bool = Form(False),
               files: list[UploadFile] = File(default=[], alias='file'),
               extra_files: list[UploadFile] = File(default=[], alias='files'),
               area: str = Form('docroot', max_length=16),
               user=Depends(authenticate)):
        row = site_for(domain_id, user)
        files = list(files or []) + list(extra_files or [])
        root = describe(row, area)
        value = path_value(path)
        rule = policy_for(row, user)
        guard_mutation(request, user, row, rule, 'upload', event='files.upload')
        rate(user, row, 'upload', limit_uploads)
        if not isinstance(files, list) or not files:
            raise HTTPException(422, 'En az bir dosya seçin.')
        if len(files) > rule['max_files']:
            raise HTTPException(422, 'Tek seferde en fazla %d dosya yüklenebilir.'
                                % rule['max_files'])
        prepared = []
        for item in files:
            raw = str(item.filename or '').replace('\\', '/').rsplit('/', 1)[-1]
            try:
                name = _safe_name(unicodedata.normalize('NFC', raw))
            except HTTPException:
                raise HTTPException(422, 'Geçersiz dosya adı.') from None
            lowered = name.casefold()
            if (lowered in rule['blocked_names']
                    or any(lowered.endswith(suffix) for suffix in rule['blocked_suffixes'])):
                raise HTTPException(422, '%s dosya türüne izin verilmiyor.' % name)
            prepared.append((item, name))
        try:
            incoming_root.mkdir(mode=0o700, parents=True, exist_ok=True)
            info = incoming_root.lstat()
        except OSError:
            raise HTTPException(503, 'Yükleme alanı hazırlanamadı.') from None
        if info.st_mode & 0o077 or incoming_root.is_symlink() or not stat.S_ISDIR(info.st_mode):
            raise HTTPException(503, 'Yükleme alanı güvenli değil.')
        uploaded = []
        total = 0
        for item, name in prepared:
            try:
                fd, temp_path = tempfile.mkstemp(prefix='up-', dir=str(incoming_root))
            except OSError:
                raise HTTPException(503, 'Yükleme alanı hazırlanamadı.') from None
            try:
                os.fchmod(fd, 0o600)
                size = 0
                try:
                    while True:
                        chunk = item.file.read(1 << 20)
                        if not chunk:
                            break
                        size += len(chunk)
                        total += len(chunk)
                        if size > rule['max_upload_file']:
                            raise HTTPException(413, ERRORS['too_large'][1])
                        if total > rule['max_upload_total']:
                            raise HTTPException(413, 'Toplam yükleme sınırı aşıldı.')
                        _write_fd(fd, chunk)
                    os.fsync(fd)
                finally:
                    os.close(fd)
                target = (value + '/' + name).strip('/')
                payload = helper_payload(row, root, value, rule)
                payload.update({'name': name, 'source': temp_path,
                                'overwrite': overwrite})
                result = mutation(row, user, 'files.upload',
                                  {'path': target, 'size': size},
                                  lambda: call_ok('upload', payload, 120))
                uploaded.append({'name': name, 'size': int(result.get('size') or size),
                                 'backup': bool(result.get('backup'))})
            finally:
                _unlink(temp_path)
        return {'path': value, 'uploaded': uploaded}

    # -- chunked upload ---------------------------------------------------

    @app.post('/domains/{domain_id}/files/upload/init')
    def upload_init(domain_id: str, body: UploadInitBody, request: Request,
                    area: str = Query('docroot', max_length=16),
                    user=Depends(authenticate)):
        row = site_for(domain_id, user)
        root = describe(row, area)
        rule = policy_for(row, user)
        guard_mutation(request, user, row, rule, 'upload', event='files.upload.init')
        rate(user, row, 'upload', limit_uploads)
        value = path_value(body.path)
        raw = str(body.filename or '').replace('\\', '/').rsplit('/', 1)[-1]
        name = _safe_name(unicodedata.normalize('NFC', raw))
        _no_restricted(name, rule)
        digest = str(body.sha256 or '').lower()
        if not SHA256_RE.match(digest):
            raise HTTPException(422, 'Geçersiz sağlama toplamı.')
        sweep_uploads()

        def create():
            trust_upload_root()
            active, staged = staged_for_domain(row, time.time())
            if active >= MAX_ACTIVE_UPLOADS:
                raise HTTPException(429, 'Bekleyen yükleme oturumu sınırına ulaşıldı.')
            # Known before an hour of uploading, not after it. The pieces, the
            # joined file and the site's copy exist side by side at the end.
            pool = rule.get('pool')
            if pool and not pool.get('unlimited') and \
                    int(pool['used_bytes']) + body.size > int(pool['limit_bytes']):
                raise HTTPException(*ERRORS['quota'])
            if shutil.disk_usage(incoming_root).free < 3 * body.size + DISK_RESERVE:
                raise HTTPException(*ERRORS['disk_full'])
            if staged + body.size > MAX_STAGING_BYTES:
                raise HTTPException(507, 'Bekleyen yükleme alanı doldu; önce bir yüklemeyi tamamlayın veya iptal edin.')
            upload_id = os.urandom(16).hex()
            try:
                os.mkdir(chunk_dir(upload_id), 0o700)
            except OSError:
                raise HTTPException(503, 'Yükleme alanı hazırlanamadı.') from None
            manifest = {'upload_id': upload_id, 'domain_id': str(row.get('domain_id')),
                        'site_id': str(row.get('site_id')), 'area': root,
                        'path': value, 'filename': name, 'size': body.size,
                        'sha256': digest, 'chunk_size': CHUNK_SIZE,
                        'created': int(time.time()),
                        'expires': int(time.time()) + UPLOAD_TTL,
                        'actor': (user or {}).get('id')}
            try:
                write_manifest(upload_id, manifest)
            except BaseException:
                purge_upload(upload_id)
                raise
            return manifest

        manifest = mutation(row, user, 'files.upload.init',
                            {'path': (value + '/' + name).strip('/'),
                             'size': body.size},
                            create,
                            final=lambda data: {'upload_id': data['upload_id']})
        return {'upload_id': manifest['upload_id'], 'chunk_size': CHUNK_SIZE,
                'chunks': expected_chunks(manifest['size']),
                'expires_at': manifest['expires'], 'received': [],
                'path': value, 'filename': name, 'size': manifest['size']}

    @app.put('/domains/{domain_id}/files/upload/{upload_id}/chunk')
    async def upload_chunk(domain_id: str, upload_id: str, request: Request,
                           index: int = Query(ge=0, le=1_000_000),
                           area: str = Query('docroot', max_length=16),
                           user=Depends(authenticate)):
        def admit():
            row = site_for(domain_id, user)
            describe(row, area)
            rule = policy_for(row, user)
            # A single upload issues many chunk requests; keep the write guard but
            # allow up to 600 chunks/min (about 4.8 GiB/min) instead of 20.
            guard_mutation(request, user, row, rule, 'upload-chunk',
                           event='files.upload.chunk')
            rate(user, row, 'upload-chunk', 600)
            return load_upload(row, upload_id)

        # This route is async (it streams the body): queries and disk flushes
        # go to a worker thread, or every chunk would stall the whole panel.
        manifest = await run_in_threadpool(admit)
        total = manifest['size']
        count = expected_chunks(total)
        if index >= count:
            raise HTTPException(422, 'Parça numarası aralık dışında.')
        expected = expected_chunk_len(total, index)
        supplied = request.headers.get('content-length')
        if supplied:
            try:
                if int(supplied) > expected:
                    raise HTTPException(413, 'Parça boyutu sınırı aşıldı.')
            except ValueError:
                raise HTTPException(422, 'Geçersiz içerik uzunluğu.') from None
        directory = chunk_dir(upload_id)
        try:
            info = directory.lstat()
        except OSError:
            raise HTTPException(404, 'Yükleme oturumu bulunamadı.') from None
        if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
            raise HTTPException(404, 'Yükleme oturumu bulunamadı.')
        try:
            fd, temp = tempfile.mkstemp(prefix='c-', dir=str(directory))
        except OSError:
            raise HTTPException(503, 'Yükleme alanı hazırlanamadı.') from None
        size = 0
        try:
            os.fchmod(fd, 0o600)
            try:
                async for piece in request.stream():
                    if not piece:
                        continue
                    size += len(piece)
                    if size > expected:
                        raise HTTPException(413, 'Parça boyutu sınırı aşıldı.')
                    _write_fd(fd, piece)
                if size != expected:
                    raise HTTPException(422, 'Parça boyutu bildirilen boyutla eşleşmiyor.')
                await run_in_threadpool(os.fsync, fd)
            finally:
                os.close(fd)
            try:
                os.replace(temp, directory / ('chunk-%d' % index))
            except OSError:
                raise HTTPException(503, 'Parça kaydedilemedi.') from None
        except BaseException:
            _unlink(temp)
            raise
        received = received_chunks(upload_id)
        return {'upload_id': upload_id, 'index': index, 'size': size,
                'received': sorted(received), 'chunks': count}

    @app.get('/domains/{domain_id}/files/upload/{upload_id}')
    def upload_status(domain_id: str, upload_id: str,
                      area: str = Query('docroot', max_length=16),
                      user=Depends(authenticate)):
        row = site_for(domain_id, user)
        describe(row, area)
        rule = policy_for(row, user)
        rate(user, row, 'read', limit_reads)
        manifest = load_upload(row, upload_id)
        received = received_chunks(upload_id)
        count = expected_chunks(manifest['size'])
        return {'upload_id': upload_id, 'filename': manifest.get('filename'),
                'size': manifest['size'], 'chunk_size': CHUNK_SIZE,
                'chunks': count, 'received': sorted(received),
                'missing': [index for index in range(count) if index not in received],
                'bytes_received': sum(received.values()),
                'expires_at': manifest['expires'],
                'sha256': manifest['sha256']}

    @app.post('/domains/{domain_id}/files/upload/{upload_id}/complete')
    def upload_complete(domain_id: str, upload_id: str, request: Request,
                        area: str = Query('docroot', max_length=16),
                        overwrite: bool = Query(False),
                        user=Depends(authenticate)):
        row = site_for(domain_id, user)
        describe(row, area)
        rule = policy_for(row, user)
        guard_mutation(request, user, row, rule, 'upload', event='files.upload.complete')
        rate(user, row, 'upload', limit_uploads)
        manifest = load_upload(row, upload_id)
        # The area chosen when the upload began, whatever this request says.
        root = describe(row, manifest.get('area') or area)
        total = manifest['size']
        count = expected_chunks(total)
        received = received_chunks(upload_id)
        missing = [index for index in range(count) if index not in received]
        if missing:
            raise HTTPException(409, {'code': 'missing_chunks',
                                      'upload_id': upload_id,
                                      'missing': missing[:100],
                                      'received': sorted(received)[:100]})
        for index in range(count):
            if received.get(index) != expected_chunk_len(total, index):
                raise HTTPException(409, {'code': 'invalid_chunk',
                                          'index': index})
        trust_incoming()
        try:
            fd, temp = tempfile.mkstemp(prefix='up-', dir=str(incoming_root))
        except OSError:
            raise HTTPException(503, 'Yükleme alanı hazırlanamadı.') from None
        digest = hashlib.sha256()
        try:
            os.fchmod(fd, 0o600)
            try:
                for index in range(count):
                    source = chunk_dir(upload_id) / ('chunk-%d' % index)
                    try:
                        src = os.open(source, os.O_RDONLY | os.O_NOFOLLOW
                                      | os.O_CLOEXEC)
                    except OSError:
                        raise HTTPException(409, {'code': 'invalid_chunk',
                                                  'index': index}) from None
                    try:
                        remaining = expected_chunk_len(total, index)
                        while remaining > 0:
                            piece = os.read(src, min(1 << 20, remaining))
                            if not piece:
                                raise HTTPException(409, {'code': 'invalid_chunk',
                                                          'index': index})
                            digest.update(piece)
                            _write_fd(fd, piece)
                            remaining -= len(piece)
                    finally:
                        os.close(src)
                os.fsync(fd)
            finally:
                os.close(fd)
            if not hmac.compare_digest(digest.hexdigest(), manifest['sha256']):
                purge_upload(upload_id)
                raise HTTPException(422, 'Sağlama toplamı eşleşmiyor; yükleme iptal edildi.')
            payload = helper_payload(row, root, manifest.get('path', ''), rule)
            payload.update({'name': manifest.get('filename'),
                            'source': temp, 'overwrite': bool(overwrite)})
            detail = {'path': ((manifest.get('path') or '') + '/'
                               + str(manifest.get('filename'))).strip('/'),
                      'size': total, 'upload_id': upload_id}
            result = mutation(row, user, 'files.upload.complete', detail,
                              lambda: call_ok('upload', payload, 600),
                              final=lambda data: {'size': int(data.get('size') or total)})
        except BaseException:
            _unlink(temp)
            raise
        _unlink(temp)
        purge_upload(upload_id)
        return {'upload_id': upload_id, 'path': manifest.get('path'),
                'name': manifest.get('filename'), 'size': total,
                'sha256': manifest['sha256'],
                'uploaded': int(result.get('size') or total),
                'backup': bool(result.get('backup'))}

    @app.delete('/domains/{domain_id}/files/upload/{upload_id}')
    def upload_abort(domain_id: str, upload_id: str, request: Request,
                     area: str = Query('docroot', max_length=16),
                     user=Depends(authenticate)):
        row = site_for(domain_id, user)
        describe(row, area)
        policy_for(row, user)
        # Abort must stay available after a site turns read-only.
        require_csrf(request)
        rate(user, row, 'upload', limit_uploads)
        manifest = load_upload(row, upload_id, allow_expired=True)
        mutation(row, user, 'files.upload.abort',
                 {'upload_id': upload_id, 'size': manifest.get('size')},
                 lambda: purge_upload(upload_id))
        return {'upload_id': upload_id, 'aborted': True}

    # -- zip extract ------------------------------------------------------

    @app.post('/domains/{domain_id}/files/extract')
    def extract(domain_id: str, body: ExtractBody, request: Request,
                area: str = Query('docroot', max_length=16),
                user=Depends(authenticate)):
        row = site_for(domain_id, user)
        root = describe(row, area)
        rule = policy_for(row, user)
        guard_mutation(request, user, row, rule, 'extract', event='files.extract')
        rate(user, row, 'archive', 60)
        value = path_value(body.path)
        dest = path_value(body.dest)
        for part in split_path(dest):
            _no_restricted(part, rule)
            if part.startswith('.cpfm-'):
                raise HTTPException(422, 'Geçersiz hedef klasör.')
        if body.confirm != value.rsplit('/', 1)[-1]:
            raise HTTPException(422, 'Onay metni arşiv adıyla birebir eşleşmeli.')
        payload = helper_payload(row, root, value, rule)
        payload.update({'dest': dest, 'overwrite': body.overwrite,
                        'delete_archive': body.delete_archive})
        detail = {'path': value, 'dest': dest,
                  'overwrite': body.overwrite,
                  'delete_archive': body.delete_archive}
        data = mutation(row, user, 'files.extract', detail,
                        lambda: call_ok('extract', payload, LONG),
                        final=lambda data: {'files': int(data.get('files') or 0),
                                            'bytes': int(data.get('bytes') or 0),
                                            'skipped': int(data.get('skipped') or 0)})
        return {'path': value, 'dest': dest,
                'files': int(data.get('files') or 0),
                'bytes': int(data.get('bytes') or 0),
                'skipped': int(data.get('skipped') or 0),
                'skipped_names': [str(name)[:200] for name in (data.get('skipped_names') or [])[:5]],
                'deleted_archive': bool(body.delete_archive)}

    # -- trash ------------------------------------------------------------

    @app.get('/domains/{domain_id}/files/trash')
    def trash_list(domain_id: str,
                   area: str = Query('docroot', max_length=16),
                   user=Depends(authenticate)):
        row = site_for(domain_id, user)
        root = describe(row, area)
        rule = policy_for(row, user)
        rate(user, row, 'read', limit_reads)
        data = call_ok('trash_list', helper_payload(row, root, '', rule), 60)
        items = []
        for item in (data.get('items') or [])[:5000]:
            if not isinstance(item, dict):
                continue
            trash_id = str(item.get('id') or '')
            if not TRASH_ID_RE.match(trash_id):
                continue
            try:
                original = path_value(item.get('path') or '')
            except HTTPException:
                continue
            if not original:
                continue
            try:
                ts = int(item.get('ts') or 0)
                size = int(item.get('size') or 0)
            except (TypeError, ValueError):
                continue
            kind = item.get('type')
            items.append({'id': trash_id, 'path': original,
                          'name': original.rsplit('/', 1)[-1],
                          'type': kind if kind in ('file', 'dir', 'symlink') else 'file',
                          'size': max(0, size), 'ts': max(0, ts),
                          'actor': str(item.get('actor') or '')[:80]})
        return {'items': items,
                'retention_days': int(data.get('retention_days')
                                      or TRASH_RETENTION_DAYS),
                'read_only': rule['read_only']}

    @app.post('/domains/{domain_id}/files/trash/{trash_id}/restore')
    def trash_restore(domain_id: str, trash_id: str, request: Request,
                      body: RestoreBody | None = None,
                      area: str = Query('docroot', max_length=16),
                      user=Depends(authenticate)):
        row = site_for(domain_id, user)
        root = describe(row, area)
        rule = policy_for(row, user)
        guard_mutation(request, user, row, rule, event='files.trash.restore')
        if not TRASH_ID_RE.match(str(trash_id or '')):
            raise HTTPException(404, 'Çöp kutusu öğesi bulunamadı.')
        if body is not None and body.confirm is not None \
                and body.confirm != trash_id:
            raise HTTPException(422, 'Onay metni öğe kimliğiyle eşleşmeli.')
        payload = helper_payload(row, root, '', rule)
        payload.update({'id': trash_id, **secret_policy()})
        data = mutation(row, user, 'files.trash.restore',
                        {'id': trash_id},
                        lambda: call_ok('trash_restore', payload, 60))
        return {'id': trash_id, 'path': path_value(data.get('path') or '')}

    @app.delete('/domains/{domain_id}/files/trash/{trash_id}')
    def trash_purge(domain_id: str, trash_id: str, request: Request,
                    confirm: str = Query(..., min_length=1, max_length=64),
                    area: str = Query('docroot', max_length=16),
                    user=Depends(authenticate)):
        row = site_for(domain_id, user)
        root = describe(row, area)
        rule = policy_for(row, user)
        guard_mutation(request, user, row, rule, event='files.trash.purge')
        if not TRASH_ID_RE.match(str(trash_id or '')):
            raise HTTPException(404, 'Çöp kutusu öğesi bulunamadı.')
        if confirm != trash_id:
            raise HTTPException(422, 'Onay metni öğe kimliğiyle eşleşmeli.')
        payload = helper_payload(row, root, '', rule)
        payload.update({'id': trash_id, **secret_policy()})
        mutation(row, user, 'files.trash.purge', {'id': trash_id},
                 lambda: call_ok('trash_purge', payload, LONG))
        return {'id': trash_id, 'purged': True}

    # -- search -----------------------------------------------------------

    @app.get('/domains/{domain_id}/files/search')
    def search(domain_id: str,
               q: str = Query(..., min_length=1, max_length=SEARCH_MAX_QUERY),
               type: str = Query('all', max_length=8),
               limit: int = Query(100, ge=1, le=SEARCH_MAX_RESULTS),
               area: str = Query('docroot', max_length=16),
               path: str = Query('', max_length=MAX_PATH),
               content: bool = Query(False),
               user=Depends(authenticate)):
        row = site_for(domain_id, user)
        root = describe(row, area)
        rule = policy_for(row, user)
        start = path_value(path)
        _no_secret(start, rule)
        if type not in ('all', 'file', 'dir'):
            raise HTTPException(422, 'Geçersiz arama türü.')
        value = str(q or '')
        if not value.strip() or any(ord(char) < 32 or ord(char) == 127
                                    for char in value):
            raise HTTPException(422, 'Geçersiz arama metni.')
        rate(user, row, 'read', limit_reads)
        payload = helper_payload(row, root, start, rule)
        payload.update({'q': value, 'type': type, 'limit': limit,
                        'max_results': SEARCH_MAX_RESULTS, **secret_policy()})
        if content:
            if len(value.strip()) < 2:
                raise HTTPException(422, 'Dosya içinde aramak için en az 2 karakter yazın.')
            rate(user, row, 'grep', 20)
            payload['content'] = True
        data = call_ok('search', payload, 30)
        results = []
        for item in (data.get('results') or [])[:SEARCH_MAX_RESULTS]:
            if not isinstance(item, dict):
                continue
            try:
                path = path_value(item.get('path') or '')
                name = _safe_name(item.get('name'))
            except HTTPException:
                continue
            kind = item.get('type')
            if kind not in ('file', 'dir'):
                continue
            results.append({'path': path, 'name': name, 'type': kind,
                            'size': int(item.get('size') or 0),
                            'mtime': int(item.get('mtime') or 0),
                            'secret': bool(item.get('secret')),
                            **({'line': int(item.get('line') or 0),
                                'text': str(item.get('text') or '')[:300],
                                'matches': int(item.get('matches') or 0)}
                               if content else {})})
        return {'query': value, 'type': type, 'path': start, 'content': content, 'results': results[:limit],
                'truncated': bool(data.get('truncated')),
                'scanned': int(data.get('scanned') or 0),
                'limit': limit}

    # -- mutations --------------------------------------------------------

    @app.post('/domains/{domain_id}/files/mkdir')
    def mkdir(domain_id: str, body: MkdirBody, request: Request,
              area: str = Query('docroot', max_length=16),
              user=Depends(authenticate)):
        row = site_for(domain_id, user)
        root = describe(row, area)
        rule = policy_for(row, user)
        guard_mutation(request, user, row, rule, event='files.mkdir')
        value = path_value(body.path)
        name = _safe_name(body.name)
        mode = 0o755 if body.mode is None else body.mode
        if mode not in ALLOWED_MODES:
            raise HTTPException(422, 'İzin değeri kısıtlı.')
        detail = {'path': (value + '/' + name).strip('/'), 'mode': mode}
        payload = helper_payload(row, root, '', rule)
        payload.update({'path': value, 'name': name, 'mode': mode})
        result = mutation(row, user, 'files.mkdir', detail,
                          lambda: call_ok('mkdir', payload, 30))
        return {'path': value, 'name': name, 'mode': int(result.get('mode') or mode)}

    @app.post('/domains/{domain_id}/files/rename')
    def rename(domain_id: str, body: RenameBody, request: Request,
               area: str = Query('docroot', max_length=16),
               user=Depends(authenticate)):
        row = site_for(domain_id, user)
        root = describe(row, area)
        rule = policy_for(row, user)
        guard_mutation(request, user, row, rule, event='files.rename')
        value = path_value(body.path)
        new_name = _safe_name(body.new_name)
        try:
            _no_restricted(new_name, rule)
        except HTTPException as exc:
            audit_event(row, user, 'files.rename', 'denied',
                        {'path': value, 'to': new_name,
                         'status': int(exc.status_code), 'reason': 'policy'})
            raise
        detail = {'path': value, 'to': new_name}
        payload = helper_payload(row, root, value, rule)
        payload.update({'new_name': new_name, 'overwrite': body.overwrite})
        mutation(row, user, 'files.rename', detail,
                 lambda: call_ok('rename', payload, 30))
        return {'path': value, 'name': new_name}

    # -- new empty file, directory size, copy / move ----------------------

    @app.post('/domains/{domain_id}/files/touch')
    def touch(domain_id: str, body: TouchBody, request: Request,
              area: str = Query('docroot', max_length=16),
              user=Depends(authenticate)):
        """Create one empty file; never overwrites (helper `upload`, empty source)."""
        row = site_for(domain_id, user)
        root = describe(row, area)
        rule = policy_for(row, user)
        guard_mutation(request, user, row, rule, event='files.touch')
        value = path_value(body.path)
        raw = str(body.name or '').replace('\\', '/').rsplit('/', 1)[-1]
        name = _safe_name(unicodedata.normalize('NFC', raw))
        target = (value + '/' + name).strip('/')
        try:
            _no_restricted(name, rule)
        except HTTPException as exc:
            audit_event(row, user, 'files.touch', 'denied',
                        {'path': target, 'status': int(exc.status_code),
                         'reason': 'policy'})
            raise
        trust_incoming()
        try:
            fd, temp_path = tempfile.mkstemp(prefix='up-', dir=str(incoming_root))
        except OSError:
            raise HTTPException(503, 'Yükleme alanı hazırlanamadı.') from None
        try:
            os.fchmod(fd, 0o600)
            os.close(fd)
            payload = helper_payload(row, root, value, rule)
            payload.update({'name': name, 'source': temp_path, 'overwrite': False})
            mutation(row, user, 'files.touch', {'path': target, 'size': 0},
                     lambda: call_ok('upload', payload, 30))
        finally:
            _unlink(temp_path)
        return {'path': value, 'name': name, 'size': 0}

    @app.get('/domains/{domain_id}/files/dirsize')
    def dirsize(domain_id: str, path: str = Query(..., min_length=1, max_length=MAX_PATH),
                area: str = Query('docroot', max_length=16),
                user=Depends(authenticate)):
        """Bounded directory size; `partial` when the helper hit its time/entry cap."""
        row = site_for(domain_id, user)
        root = describe(row, area)
        value = path_value(path)
        rule = policy_for(row, user)
        _no_secret(value, rule)
        rate(user, row, 'dirsize', 30)
        data = call_ok('usage', helper_payload(row, root, value, rule), 30)
        try:
            size = max(0, int(data.get('bytes') or 0))
            files = max(0, int(data.get('files') or 0))
        except (TypeError, ValueError):
            raise HTTPException(502, 'Dosya yardımcısı geçersiz yanıt verdi.') from None
        return {'path': value, 'bytes': size, 'files': files,
                'partial': bool(data.get('partial'))}

    def transfer(domain_id, body, request, area, user, action):
        """Shared copy/move front half; the helper holds the filesystem rules."""
        row = site_for(domain_id, user)
        root = describe(row, area)
        rule = policy_for(row, user)
        event = 'files.' + action
        guard_mutation(request, user, row, rule, event=event)
        rate(user, row, 'transfer', 120)
        dest = path_value(body.dest)
        sources = []
        try:
            for item in body.paths:
                value = path_value(item)
                if not value:
                    raise HTTPException(422, 'Kök dizin taşınamaz veya kopyalanamaz.')
                # Same screen as rename: the final name must be creatable.
                _no_restricted(value.rsplit('/', 1)[-1], rule)
                sources.append(value)
            parts = [split_path(value) for value in sources]
            if len(set(parts)) != len(parts):
                raise HTTPException(422, 'Aynı öğe birden fazla kez seçilmiş.')
            target, chosen = split_path(dest), set(parts)
            for mine in parts:
                if target[:len(mine)] == mine:
                    raise HTTPException(422, 'Klasör kendi içine taşınamaz veya kopyalanamaz.')
                if any(mine[:end] in chosen for end in range(1, len(mine))):
                    raise HTTPException(422, 'İç içe öğeler birlikte seçilemez.')
                if action == 'move' and mine[:-1] == target:
                    raise HTTPException(422, 'Öğe zaten bu klasörde.')
        except HTTPException as exc:
            audit_event(row, user, event, 'denied',
                        {'dest': dest, 'count': len(body.paths),
                         'status': int(exc.status_code), 'reason': 'policy'})
            raise
        payload = helper_payload(row, root, '', rule)
        payload.update({'paths': sources, 'dest': dest, 'overwrite': body.overwrite,
                        'blocked_names': sorted(rule['blocked_names']),
                        'blocked_suffixes': list(rule['blocked_suffixes']),
                        **secret_policy()})
        if action == 'copy':
            payload['keep_both'] = body.keep_both
        detail = {'dest': dest, 'count': len(sources), 'overwrite': body.overwrite,
                  'first': sources[0]}
        data = mutation(row, user, event, detail,
                        lambda: call_ok(action, payload, LONG, conflict_name=True),
                        final=lambda out: {'done': int(out.get('count') or 0),
                                           'skipped': int(out.get('skipped') or 0)})
        names = []
        for item in (data.get('names') or [])[:TRANSFER_MAX_ITEMS]:
            try:
                names.append(_safe_name(item))
            except HTTPException:
                continue
        return {'dest': dest, 'count': len(names), 'names': names,
                'skipped': int(data.get('skipped') or 0)}

    @app.post('/domains/{domain_id}/files/copy')
    def copy_items(domain_id: str, body: CopyBody, request: Request,
                   area: str = Query('docroot', max_length=16),
                   user=Depends(authenticate)):
        return transfer(domain_id, body, request, area, user, 'copy')

    @app.post('/domains/{domain_id}/files/move')
    def move_items(domain_id: str, body: TransferBody, request: Request,
                   area: str = Query('docroot', max_length=16),
                   user=Depends(authenticate)):
        return transfer(domain_id, body, request, area, user, 'move')

    @app.post('/files/transfer')
    def transfer_sites(body: SiteTransferBody, request: Request, user=Depends(authenticate)):
        """Copy or move between two sites (or two areas) of the server."""
        if user.get('role') != 'superadmin' or user.get('legacy'):
            raise HTTPException(403, 'Siteler arasında yalnız süper yönetici dosya taşıyabilir.')
        ends = []
        for end in (body.source, body.target):
            row = site_for(end.domain_id, user)
            rule = policy_for(row, user)
            ends.append((row, describe(row, end.area), rule))
        (from_row, from_root, from_rule), (row, root, rule) = ends
        if str(from_row['site_id']) == str(row['site_id']) and from_root == root:
            raise HTTPException(422, 'Aynı alan içinde normal yapıştırma kullanılır.')
        event = 'files.transfer'
        guard_mutation(request, user, row, rule, event=event)
        if body.mode == 'move' and from_rule['read_only']:
            raise HTTPException(403, 'Kaynak alan salt okunur; yalnız kopyalanabilir.')
        rate(user, row, 'transfer', 120)
        dest, sources = path_value(body.dest), [path_value(item) for item in body.paths]
        if not all(sources):
            raise HTTPException(422, 'Kök dizin taşınamaz veya kopyalanamaz.')
        payload = {
            'mode': body.mode, 'overwrite': body.overwrite, 'keep_both': body.keep_both,
            'source': {**helper_payload(from_row, from_root, '', from_rule), 'paths': sources,
                       'actor': str(user.get('id') or '')[:80], **secret_policy()},
            'target': {**helper_payload(row, root, '', rule), 'dest': dest}}
        detail = {'dest': dest, 'count': len(sources), 'mode': body.mode, 'first': sources[0],
                  'from': str(from_row.get('hostname'))}
        data = mutation(row, user, event, detail,
                        lambda: call_ok('transfer', payload, LONG, conflict_name=True),
                        final=lambda out: {'done': int(out.get('count') or 0), 'skipped': int(out.get('skipped') or 0)})
        if body.mode == 'move':
            audit_event(from_row, user, event, 'moved_out', {'count': len(sources), 'to': str(row.get('hostname'))})
        return {'dest': dest, 'count': int(data.get('count') or 0), 'skipped': int(data.get('skipped') or 0),
                'kept': len(data.get('kept') or [])}

    @app.post('/domains/{domain_id}/files/delete')
    def delete(domain_id: str, body: DeleteBody, request: Request,
               area: str = Query('docroot', max_length=16),
               user=Depends(authenticate)):
        row = site_for(domain_id, user)
        root = describe(row, area)
        rule = policy_for(row, user)
        guard_mutation(request, user, row, rule, event='files.delete')
        value = path_value(body.path)
        if not value:
            raise HTTPException(422, 'Kök dizin silinemez.')
        if body.confirm != value.rsplit('/', 1)[-1]:
            raise HTTPException(422, 'Onay metni dosya adıyla birebir eşleşmeli.')
        detail = {'path': value, 'recursive': body.recursive, 'trash': body.trash}
        payload = helper_payload(row, root, value, rule)
        payload.update({'recursive': body.recursive, 'trash': body.trash,
                        'actor': str((user or {}).get('id') or '')[:80]})
        result = mutation(row, user, 'files.delete', detail,
                          lambda: call_ok('delete', payload, LONG))
        trash_id = result.get('trash_id')
        return {'path': value, 'removed': int(result.get('removed') or 0),
                'trashed': isinstance(trash_id, str) and bool(TRASH_ID_RE.match(trash_id)),
                'trash_id': trash_id if isinstance(trash_id, str) else None}

    @app.post('/domains/{domain_id}/files/chmod')
    def chmod(domain_id: str, body: ChmodBody, request: Request,
              area: str = Query('docroot', max_length=16),
              user=Depends(authenticate)):
        if user.get('role') != 'superadmin':
            raise HTTPException(403, 'İzin değişikliği yalnızca sistem yöneticisine açıktır.')
        row = site_for(domain_id, user)
        root = describe(row, area)
        rule = policy_for(row, user)
        guard_mutation(request, user, row, rule, event='files.chmod')
        value = path_value(body.path)
        if body.mode not in ALLOWED_MODES:
            raise HTTPException(422, 'İzin değeri kısıtlı.')
        if body.confirm is not None and body.confirm != value.rsplit('/', 1)[-1]:
            raise HTTPException(422, 'Onay metni dosya adıyla birebir eşleşmeli.')
        detail = {'path': value, 'mode': body.mode}
        payload = helper_payload(row, root, value, rule)
        payload['mode'] = body.mode
        mutation(row, user, 'files.chmod', detail,
                 lambda: call_ok('chmod', payload, 30))
        return {'path': value, 'mode': body.mode}

    def save_archive(row, user, root, rule, value, spool, stem):
        """Place a built zip into the current folder through the helper's
        upload verb (site owner, quota, no overwrite): name.zip, then
        name-2.zip ... when taken."""
        trust_incoming()
        try:
            fd, temp = tempfile.mkstemp(prefix='up-', dir=str(incoming_root))
        except OSError:
            _unlink(str(spool))
            raise HTTPException(503, 'Arşiv alanı hazırlanamadı.') from None
        try:
            os.fchmod(fd, 0o600)
            with open(spool, 'rb') as src:
                while True:
                    piece = src.read(1 << 20)
                    if not piece:
                        break
                    _write_fd(fd, piece)
            os.fsync(fd)
            os.close(fd)
            fd = None
            _unlink(str(spool))
            listing = call_ok('list', helper_payload(row, root, value, rule), 60)
            taken = {str(item.get('name')) for item in (listing.get('entries') or [])
                     if isinstance(item, dict)}
            names = ['%s.zip' % stem] + ['%s-%d.zip' % (stem, n) for n in range(2, 1000)]
            free = [n for n in names if n not in taken][:5]
            for attempt, name in enumerate(free, 1):
                payload = helper_payload(row, root, value, rule)
                payload.update({'name': name, 'source': temp, 'overwrite': False})
                try:
                    result = mutation(row, user, 'files.archive.save',
                                      {'path': (value + '/' + name).strip('/')},
                                      lambda: call_ok('upload', payload, 600),
                                      final=lambda data: {'size': int(data.get('size') or 0)})
                except HTTPException as exc:
                    code = exc.detail.get('code') if isinstance(exc.detail, dict) else None
                    exists = code == 'exists' or exc.detail == ERRORS['exists'][1]
                    if exists and attempt < len(free):
                        continue  # lost a race for the name; take the next one
                    raise
                return {'saved': True, 'path': value, 'name': name,
                        'size': int(result.get('size') or 0)}
            raise HTTPException(409, 'Uygun bir arşiv adı bulunamadı.')
        finally:
            if fd is not None:
                os.close(fd)
            _unlink(temp)
            _unlink(str(spool))

    @app.post('/domains/{domain_id}/files/archive')
    def archive(domain_id: str, body: ArchiveBody, request: Request,
                area: str = Query('docroot', max_length=16),
                user=Depends(authenticate)):
        row = site_for(domain_id, user)
        root = describe(row, area)
        rule = policy_for(row, user)
        # Archive is a mutation of the download surface: it requires a writable
        # site (it holds the .env too) and the usual CSRF/rate guards.
        guard_mutation(request, user, row, rule, event='files.archive')
        rate(user, row, 'archive', 60)
        _sweep_spool(spool_root)
        value = path_value(body.path)
        selected = []
        try:
            for item in body.paths:
                parts = split_path(item)
                if len(parts) != 1:
                    raise HTTPException(422, 'Arşiv için yalnızca bu klasördeki adlar seçilebilir.')
                selected.append(parts[0])
        except HTTPException as exc:
            audit_event(row, user, 'files.archive', 'denied',
                        {'path': value, 'status': int(exc.status_code),
                         'reason': 'policy'})
            raise
        payload = helper_payload(row, root, value, rule)
        payload.update({'paths': selected,
                        'blocked_names': sorted(rule['blocked_names']),
                        'blocked_suffixes': list(rule['blocked_suffixes']),
                        **secret_policy()})
        detail = {'path': value, 'selected': len(selected)}
        data = mutation(row, user, 'files.archive', detail,
                        lambda: call_ok('archive', payload, LONG),
                        final=lambda data: {'entries': int(data.get('entries') or 0),
                                            'skipped': int(data.get('skipped') or 0)})
        try:
            spool = _spool_path(data.get('spool'), spool_root)
        except BaseException:
            _unlink_if_spool(data.get('spool'), spool_root)
            raise
        base = re.sub(r'(?i)\.zip$', '', unicodedata.normalize('NFC', body.name or ''))
        safe = re.sub(r'[^\w. ()-]+', '-', os.path.basename(base)).strip('.- ') or 'arsiv'
        if body.save:
            return save_archive(row, user, root, rule, value, spool, safe[:60])
        filename = '%s-%s.zip' % (safe[:60], datetime.now().strftime('%Y%m%d-%H%M%S'))
        headers = {'Content-Disposition': _disposition(filename),
                   'X-Content-Type-Options': 'nosniff', 'Cache-Control': 'no-store'}
        return FileResponse(spool, media_type='application/zip', headers=headers,
                            background=BackgroundTask(_unlink, str(spool)))

    import file_extras_api
    file_extras_api.install(app, connect, authenticate, SimpleNamespace(
        site_for=site_for, policy_for=policy_for, describe=describe,
        helper_payload=helper_payload, call_ok=call_ok, mutation=mutation,
        audit_event=audit_event, require_csrf=require_csrf, rate=rate,
        guard_mutation=guard_mutation, trust_incoming=trust_incoming,
        incoming_root=incoming_root, spool_root=spool_root, limit_uploads=limit_uploads))
    return {'site': site_for, 'policy': policy_for}


def _write_fd(fd, data):
    offset = 0
    while offset < len(data):
        written = os.write(fd, data[offset:])
        if written <= 0:
            raise HTTPException(502, 'Yükleme yazılamadı.')
        offset += written


def _unlink(path):
    try:
        os.unlink(path)
    except OSError:
        pass
