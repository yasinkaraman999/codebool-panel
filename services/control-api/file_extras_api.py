"""File manager extras: download from an address, expiring share links.

* Fetch: the panel downloads one http(s) file into its private staging folder
  and hands it to the root helper exactly like an upload (same ownership,
  quota and overwrite rules). Only public addresses are reachable: every
  redirect hop is resolved again and the connection goes to the checked IP.
* Share: a random token opens one file without a login until it expires or its
  download limit is reached. Only the token's hash is stored.

docs/files-manager.md has the user side.
"""
from __future__ import annotations

import hashlib
import html
import http.client
import ipaddress
import os
import re
import secrets
import shutil
import socket
import ssl
import tempfile
import threading
import time
import unicodedata
from email.message import Message
from urllib.parse import unquote, urljoin, urlsplit

from fastapi import Depends, HTTPException, Query, Request
from fastapi.responses import FileResponse, HTMLResponse
from pydantic import Field

import files_api
from files_api import (MAX_CHUNKED_UPLOAD, MAX_PATH, StrictModel, _disposition,
                       _no_restricted, _no_secret, _safe_name, _spool_path, _unlink,
                       _unlink_if_spool, _write_fd, path_value)

FETCH_MAX_BYTES = MAX_CHUNKED_UPLOAD
FETCH_SECONDS = 1800
FETCH_IDLE = 30
FETCH_HOPS = 5
FETCH_PER_DOMAIN = 2
FETCH_TOTAL = 5
FETCH_KEEP = 3600
DISK_RESERVE = 1 << 30
SHARE_MAX_HOURS = 720
SHARE_PER_DOMAIN = 100
SHARE_PARALLEL = 3
TOKEN_RE = re.compile(r'\A[A-Za-z0-9_-]{43}\Z')
SHARE_ID_RE = re.compile(r'\A[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}\Z')
NAT64 = ipaddress.ip_network('64:ff9b::/96')


class FetchError(Exception):
    """The message is shown to the user."""


class FetchBody(StrictModel):
    url: str = Field(min_length=8, max_length=2048)
    path: str = Field('', max_length=MAX_PATH)
    name: str = Field('', max_length=255)
    overwrite: bool = False


class ShareBody(StrictModel):
    path: str = Field(min_length=1, max_length=MAX_PATH)
    hours: int = Field(24, ge=1, le=SHARE_MAX_HOURS)
    max_downloads: int | None = Field(None, ge=1, le=10000)


# -- fetch ------------------------------------------------------------------

def is_public(address):
    ip = ipaddress.ip_address(address)
    if ip.version == 6:
        if ip in NAT64 or ip.sixtofour or ip.teredo:
            return False
        ip = ip.ipv4_mapped or ip
    return ip.is_global and not ip.is_multicast


def is_own(address):
    """True when this server itself answers the address."""
    family = socket.AF_INET6 if ':' in address else socket.AF_INET
    with socket.socket(family, socket.SOCK_DGRAM) as probe:
        try:
            probe.bind((address, 0))
            return True
        except OSError:
            return False


def resolve(host, port):
    """One checked address. A name with any private address is refused whole."""
    try:
        found = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        raise FetchError('Adres bulunamadı: %s' % host) from None
    addresses = list(dict.fromkeys(item[4][0] for item in found))
    if not addresses:
        raise FetchError('Adres bulunamadı: %s' % host)
    for address in addresses:
        if '%' in address or not is_public(address):
            raise FetchError('Bu adres sunucunun iç ağına çıkıyor; yalnızca internetteki '
                             'adreslerden indirilebilir.')
        # The firewall does not apply to the server talking to itself.
        if port not in (80, 443) and is_own(address):
            raise FetchError('Bu sunucunun kendi adresinden yalnızca 80 ve 443 portuyla '
                             'indirilebilir.')
    return sorted(addresses, key=lambda item: ':' in item)


def parse_url(value):
    value = str(value or '').strip()
    if any(ord(char) <= 32 or ord(char) == 127 for char in value):
        raise FetchError('Adreste boşluk olamaz.')
    try:
        parts = urlsplit(value)
        port = parts.port or (443 if parts.scheme == 'https' else 80)
        host = (parts.hostname or '').encode('idna').decode('ascii') \
            if ':' not in (parts.hostname or '') else parts.hostname
    except (ValueError, UnicodeError):
        raise FetchError('Adres geçersiz.') from None
    if parts.scheme not in ('http', 'https') or not host:
        raise FetchError('Adres http:// ya da https:// ile başlamalı.')
    if port == 25:
        raise FetchError('25 numaralı porttan indirilemez.')
    if parts.username or parts.password:
        raise FetchError('Adresin içine kullanıcı adı ya da parola yazılamaz.')
    target = parts.path or '/'
    if parts.query:
        target += '?' + parts.query
    target = ''.join(char if ord(char) < 128 else
                     ''.join('%%%02X' % byte for byte in char.encode('utf-8'))
                     for char in target)
    return parts.scheme, host, port, target


def _connect(scheme, host, port):
    last = None
    for address in resolve(host, port)[:4]:
        try:
            sock = socket.create_connection((address, port), timeout=FETCH_IDLE)
        except OSError as exc:
            last = exc
            continue
        if scheme == 'http':
            return sock
        try:
            return ssl.create_default_context().wrap_socket(sock, server_hostname=host)
        except ssl.SSLCertVerificationError:
            sock.close()
            raise FetchError('%s adresinin SSL sertifikası geçersiz.' % host) from None
        except OSError as exc:
            sock.close()
            last = exc
    raise FetchError('%s adresine bağlanılamadı.' % host) from last


def open_url(url):
    """Follow redirects by hand; return ``(connection, response, final url)``."""
    for _hop in range(FETCH_HOPS + 1):
        scheme, host, port, target = parse_url(url)
        conn = http.client.HTTPConnection(host, port, timeout=FETCH_IDLE)
        conn.default_port = 443 if scheme == 'https' else 80
        try:
            conn.sock = _connect(scheme, host, port)
            conn.request('GET', target, headers={
                'User-Agent': 'Mozilla/5.0 (compatible; file-fetch)',
                'Accept': '*/*', 'Accept-Encoding': 'identity'})
            response = conn.getresponse()
        except FetchError:
            conn.close()
            raise
        except (OSError, http.client.HTTPException, ValueError):
            conn.close()
            raise FetchError('%s yanıt vermedi.' % host) from None
        if response.status in (301, 302, 303, 307, 308) and response.getheader('Location'):
            url = urljoin(url, response.getheader('Location'))
            conn.close()
            continue
        if response.status != 200:
            conn.close()
            raise FetchError('Karşı sunucu dosyayı vermedi (HTTP %d).' % response.status)
        return conn, response, url
    raise FetchError('Adres çok fazla yönlendiriyor.')


def name_from(header, url):
    """File name offered by the server, else the last part of the address."""
    message = Message()
    # http.client decodes headers as latin-1; the bytes are usually UTF-8.
    raw = str(header or '')
    try:
        raw = raw.encode('latin-1').decode('utf-8')
    except (UnicodeEncodeError, UnicodeDecodeError):
        pass
    message['Content-Disposition'] = raw.replace('\r', ' ').replace('\n', ' ') or 'attachment'
    try:
        name = message.get_filename() or ''
    except (LookupError, ValueError):
        name = ''
    name = name or unquote(urlsplit(url).path)
    name = name.replace('\\', '/').rstrip('/').rsplit('/', 1)[-1]
    name = ''.join(char for char in unicodedata.normalize('NFC', name)
                   if ord(char) >= 32 and ord(char) != 127).strip()
    while len(name.encode('utf-8', 'ignore')) > 200:
        name = name[1:]
    return name if name not in ('', '.', '..') else 'indirilen-dosya'


# -- share ------------------------------------------------------------------

def token_hash(token):
    return hashlib.sha256(token.encode('ascii')).hexdigest()


class SpoolResponse(FileResponse):
    """Whole file only; the spool copy and the slot go even if the client leaves."""

    def __init__(self, path, done, **kwargs):
        super().__init__(path, **kwargs)
        self.done = done

    async def __call__(self, scope, receive, send):
        scope = {**scope, 'headers': [item for item in scope.get('headers') or []
                                      if item[0] not in (b'range', b'if-range')]}
        try:
            await super().__call__(scope, receive, send)
        finally:
            self.done()


PAGE = {
    'tr': {'title': 'Paylaşılan dosya', 'from': '%s size bir dosya gönderdi.', 'get': 'İndir',
           'until': 'Bağlantı %s (UTC) tarihine kadar açık.', 'gone': 'Bu bağlantı artık açık değil',
           'why': 'Süresi dolmuş, indirme hakkı bitmiş ya da dosya kaldırılmış olabilir. '
                  'Dosyayı gönderenden yeni bağlantı isteyin.',
           'busy': 'Şu an çok fazla indirme var', 'later': 'Bir dakika sonra yeniden deneyin.'},
    'en': {'title': 'Shared file', 'from': '%s sent you a file.', 'get': 'Download',
           'until': 'This link is open until %s (UTC).', 'gone': 'This link is no longer open',
           'why': 'It may have expired, reached its download limit, or the file was removed. '
                  'Ask the sender for a new link.',
           'busy': 'Too many downloads right now', 'later': 'Please try again in a minute.'},
}


def human_size(size):
    value = float(size)
    for unit in ('B', 'KB', 'MB', 'GB'):
        if value < 1024 or unit == 'GB':
            return ('%d %s' if unit == 'B' else '%.1f %s') % (value, unit)
        value /= 1024


def page(request, title, lines, link=None, status=200):
    first = request.headers.get('accept-language', 'tr').strip().lower()
    lang = 'tr' if first.startswith('tr') or not first else 'en'
    words = PAGE[lang]
    title = words.get(title, title)
    body = ''.join('<p>%s</p>' % html.escape(line) for line in lines(words))
    if link:
        body += '<a class="share-get" href="%s">%s</a>' % (html.escape(link), words['get'])
    return HTMLResponse(
        '<!doctype html><html lang="%s"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        '<meta name="color-scheme" content="light dark"><meta name="robots" content="noindex">'
        '<title>%s</title><link rel="stylesheet" href="/ui/share.css"></head>'
        '<body><main class="share"><h1>%s</h1>%s</main></body></html>'
        % (lang, html.escape(words['title']), html.escape(title), body),
        status_code=status, headers={'X-Robots-Tag': 'noindex', 'Cache-Control': 'no-store'})


def install(app, connect, authenticate, fm):
    jobs = {}
    lock = threading.Lock()
    slots = threading.BoundedSemaphore(SHARE_PARALLEL)
    visitors = files_api.RateLimiter()

    # One worker process owns the staging folder, so whatever a stopped
    # download left behind is garbage by the time the API starts again.
    try:
        for entry in os.scandir(fm.incoming_root):
            if re.fullmatch(r'up-[A-Za-z0-9_-]{6,64}', entry.name) \
                    and entry.is_file(follow_symlinks=False):
                _unlink(entry.path)
    except OSError:
        pass

    def entry_of(row, root, rule, path):
        """Type and size of one path, or None when it is missing."""
        data = fm.call_ok('stat', fm.helper_payload(row, root, path, rule), 20)
        return data if data.get('type') else None

    def target_name(value, rule):
        name = _safe_name(unicodedata.normalize('NFC', value))
        _no_restricted(name, rule)
        return name

    def check_target(row, root, rule, folder, name, overwrite):
        found = entry_of(row, root, rule, (folder + '/' + name).strip('/'))
        if found and (found.get('type') != 'file' or not overwrite):
            raise HTTPException(409, '%s zaten var. Başka ad yazın ya da üzerine yazmayı seçin.'
                                % name)

    def run(job, row, user, root, rule, body, folder):
        temp = None
        conn = None
        try:
            conn, response, final = open_url(body.url.strip())
            name = target_name(body.name.strip() or name_from(
                response.getheader('Content-Disposition'), final), rule)
            job['name'] = name
            if not body.name.strip():
                check_target(row, root, rule, folder, name, body.overwrite)
            limit = FETCH_MAX_BYTES
            pool = rule.get('pool')
            if pool and not pool.get('unlimited'):
                limit = min(limit, max(0, int(pool['limit_bytes']) - int(pool['used_bytes'])))
            total = response.length
            job['total'] = total
            too_big = 'Dosya sığmıyor: en fazla %s indirilebilir.' % human_size(limit)
            if total is not None and total > limit:
                raise FetchError(too_big)
            fm.trust_incoming()
            free = shutil.disk_usage(fm.incoming_root).free - DISK_RESERVE
            fd, temp = tempfile.mkstemp(prefix='up-', dir=str(fm.incoming_root))
            digest = hashlib.sha256()
            deadline = time.monotonic() + FETCH_SECONDS
            try:
                os.fchmod(fd, 0o600)
                while True:
                    if job['cancel']:
                        raise FetchError('İndirme iptal edildi.')
                    if time.monotonic() > deadline:
                        raise FetchError('İndirme 30 dakikada bitmedi, durduruldu.')
                    try:
                        chunk = response.read1(1 << 18)
                    except (OSError, http.client.HTTPException, ValueError):
                        raise FetchError('Bağlantı yarıda kesildi.') from None
                    if not chunk:
                        break
                    job['received'] += len(chunk)
                    if job['received'] > limit:
                        raise FetchError(too_big)
                    if job['received'] > free:
                        raise FetchError('Sunucuda yeterli boş disk yok.')
                    digest.update(chunk)
                    _write_fd(fd, chunk)
                if total is not None and job['received'] != total:
                    raise FetchError('Bağlantı yarıda kesildi.')
                os.fsync(fd)
            finally:
                os.close(fd)
            job['state'] = 'saving'
            # Rights, plan and usage may have changed while the file came in.
            row = fm.site_for(row['domain_id'], user)
            rule = fm.policy_for(row, user)
            if rule['read_only']:
                raise FetchError('Bu alan salt okunur.')
            payload = fm.helper_payload(row, root, folder, rule)
            payload.update({'name': name, 'source': temp, 'overwrite': body.overwrite})
            source = urlsplit(body.url.strip())
            fm.mutation(row, user, 'files.fetch',
                        {'path': (folder + '/' + name).strip('/'), 'size': job['received'],
                         'sha256': digest.hexdigest(),
                         # No query string: it may carry a signature or a key.
                         'from': '%s://%s%s' % (source.scheme, source.hostname, source.path[:300])},
                        lambda: fm.call_ok('upload', payload, 600))
            kind = (response.getheader('Content-Type') or '').split(';')[0].strip().lower()
            job['page'] = kind == 'text/html' and not re.search(r'\.x?html?\Z', name, re.I)
            job['state'] = 'done'
        except FetchError as exc:
            job.update(state='cancelled' if job['cancel'] else 'failed', error=str(exc))
        except HTTPException as exc:
            job.update(state='failed', error=str(exc.detail))
        except Exception as exc:  # noqa: BLE001 - the job must always end
            job.update(state='failed', error='İndirme tamamlanamadı (%s).' % type(exc).__name__)
        finally:
            if temp:
                _unlink(temp)
            if conn is not None:
                conn.close()
            job['ended'] = time.time()

    def view(job):
        return {key: job[key] for key in ('id', 'host', 'name', 'path', 'area', 'state',
                                          'received', 'total', 'error', 'page')}

    def job_of(domain_id, job_id, user):
        row = fm.site_for(domain_id, user)
        job = jobs.get(job_id)
        if not job or job['domain_id'] != str(row['domain_id']):
            raise HTTPException(404, 'İndirme bulunamadı; panel yeniden başlamış olabilir.')
        return row, job

    @app.post('/domains/{domain_id}/files/fetch', status_code=202)
    def fetch_start(domain_id: str, body: FetchBody, request: Request,
                    area: str = Query('docroot', max_length=16), user=Depends(authenticate)):
        row = fm.site_for(domain_id, user)
        root = fm.describe(row, area)
        rule = fm.policy_for(row, user)
        folder = path_value(body.path)
        fm.guard_mutation(request, user, row, rule, 'upload', event='files.fetch')
        fm.rate(user, row, 'upload', fm.limit_uploads)
        try:
            _scheme, host, _port, _target = parse_url(body.url)
        except FetchError as exc:
            raise HTTPException(422, str(exc)) from None
        if body.name.strip():
            check_target(row, root, rule, folder, target_name(body.name.strip(), rule),
                         body.overwrite)
        domain = str(row['domain_id'])
        with lock:
            now = time.time()
            for key in [key for key, job in jobs.items()
                        if job['ended'] and now - job['ended'] > FETCH_KEEP]:
                del jobs[key]
            active = [job for job in jobs.values() if not job['ended']]
            if len(active) >= FETCH_TOTAL \
                    or sum(job['domain_id'] == domain for job in active) >= FETCH_PER_DOMAIN:
                raise HTTPException(429, 'Süren indirmeler var; biri bitince yeniden deneyin.')
            job = {'id': secrets.token_hex(16), 'domain_id': domain, 'host': host,
                   'name': body.name.strip(), 'path': folder, 'area': area,
                   'state': 'running', 'received': 0, 'total': None, 'error': '',
                   'page': False, 'cancel': False, 'ended': None}
            jobs[job['id']] = job
        threading.Thread(target=run, args=(job, row, user, root, rule, body, folder),
                         name='file-fetch', daemon=True).start()
        return view(job)

    @app.get('/domains/{domain_id}/files/fetch/{job_id}')
    def fetch_status(domain_id: str, job_id: str, user=Depends(authenticate)):
        return view(job_of(domain_id, job_id, user)[1])

    @app.delete('/domains/{domain_id}/files/fetch/{job_id}')
    def fetch_cancel(domain_id: str, job_id: str, request: Request,
                     user=Depends(authenticate)):
        fm.require_csrf(request)
        _row, job = job_of(domain_id, job_id, user)
        job['cancel'] = True
        return view(job)

    # -- share links ------------------------------------------------------

    @app.get('/domains/{domain_id}/files/shares')
    def share_list(domain_id: str, user=Depends(authenticate)):
        row = fm.site_for(domain_id, user)
        with connect() as db:
            db.execute("DELETE FROM file_shares WHERE domain_id=%s"
                       " AND expires_at<now()-interval '7 days'", (str(row['domain_id']),))
            rows = db.execute(
                'SELECT s.id::text AS id,s.area,s.path,s.expires_at,s.max_downloads,s.downloads,'
                ' s.last_download_at,s.created_at,u.username AS created_by,'
                ' (s.expires_at>now() AND (s.max_downloads IS NULL'
                '  OR s.downloads<s.max_downloads)) AS open'
                ' FROM file_shares s LEFT JOIN users u ON u.id=s.created_by'
                ' WHERE s.domain_id=%s ORDER BY s.created_at DESC',
                (str(row['domain_id']),)).fetchall()
        return {'shares': rows}

    @app.post('/domains/{domain_id}/files/shares', status_code=201)
    def share_create(domain_id: str, body: ShareBody, request: Request,
                     area: str = Query('docroot', max_length=16), user=Depends(authenticate)):
        fm.require_csrf(request)
        row = fm.site_for(domain_id, user)
        root = fm.describe(row, area)
        rule = fm.policy_for(row, user)
        path = path_value(body.path)
        _no_secret(path, message='Parola ya da anahtar içeren dosya herkese açık bağlantıyla paylaşılmaz.')
        fm.rate(user, row, 'share', 30)
        found = entry_of(row, root, rule, path)
        if not found:
            raise HTTPException(404, 'Dosya bulunamadı.')
        if found.get('type') != 'file':
            raise HTTPException(422, 'Yalnızca dosya paylaşılır. Klasörü önce ziple.')
        token = secrets.token_urlsafe(32)
        with connect() as db:
            count = db.execute('SELECT count(*) AS n FROM file_shares WHERE domain_id=%s'
                               ' AND expires_at>now()', (str(row['domain_id']),)).fetchone()['n']
            if count >= SHARE_PER_DOMAIN:
                raise HTTPException(409, 'Bu alan adında çok fazla açık bağlantı var; '
                                         'kullanılmayanları kapatın.')
            share = db.execute(
                'INSERT INTO file_shares(token_hash,domain_id,area,path,max_downloads,created_by,'
                " expires_at) VALUES(%s,%s,%s,%s,%s,(SELECT id FROM users WHERE id=%s),"
                " now()+%s*interval '1 hour') RETURNING id::text AS id,expires_at",
                (token_hash(token), str(row['domain_id']), root, path, body.max_downloads,
                 str(user.get('id') or ''), body.hours)).fetchone()
        fm.audit_event(row, user, 'files.share', 'ok',
                       {'path': path, 'area': root, 'hours': body.hours, 'share': share['id']})
        return {'id': share['id'], 'expires_at': share['expires_at'], 'link': '/share/' + token}

    @app.delete('/domains/{domain_id}/files/shares/{share_id}')
    def share_delete(domain_id: str, share_id: str, request: Request,
                     user=Depends(authenticate)):
        fm.require_csrf(request)
        row = fm.site_for(domain_id, user)
        if not SHARE_ID_RE.match(share_id):
            raise HTTPException(404, 'Bağlantı bulunamadı.')
        with connect() as db:
            gone = db.execute('DELETE FROM file_shares WHERE id=%s AND domain_id=%s RETURNING path',
                              (share_id, str(row['domain_id']))).fetchone()
        if not gone:
            raise HTTPException(404, 'Bağlantı bulunamadı.')
        fm.audit_event(row, user, 'files.share.close', 'ok',
                       {'path': gone['path'], 'share': share_id})
        return {'status': 'ok'}

    # Everything that must still be true when a stranger opens the link.
    OPEN = (" FROM domains d JOIN sites st ON st.id=d.site_id"
            ' LEFT JOIN subscriptions sub ON sub.id=d.subscription_id'
            " WHERE d.id=s.domain_id AND d.status='active' AND st.state='ready'"
            " AND coalesce(sub.status,'active')='active'"
            ' AND NOT EXISTS (SELECT 1 FROM users u WHERE u.id=s.created_by'
            '   AND (NOT u.enabled OR u.deleted_at IS NOT NULL))'
            ' AND s.token_hash=%s AND s.expires_at>now()'
            ' AND (s.max_downloads IS NULL OR s.downloads<s.max_downloads)')
    ROOT = {'id': None, 'role': 'superadmin', 'reseller_id': None}

    def gone(request):
        return page(request, 'gone', lambda w: [w['why']], status=404)

    def visitor_limit(request, bucket, limit):
        host = request.client.host if request.client else ''
        return visitors.hit((bucket, host), limit)

    def locate(share):
        """Domain row, helper root and rule of a share."""
        row = fm.site_for(share['domain_id'], ROOT)
        root = fm.describe(row, share['area'])
        rule = fm.policy_for(row, ROOT)
        _no_secret(share['path'])
        return row, root, rule

    @app.get('/share/{token}', include_in_schema=False)
    def share_page(token: str, request: Request):
        if not TOKEN_RE.match(token) or not visitor_limit(request, 'page', 30):
            return gone(request)
        with connect() as db:
            share = db.execute(
                'SELECT s.domain_id::text AS domain_id,s.area,s.path,s.expires_at,h.hostname'
                ' FROM file_shares s JOIN domains h ON h.id=s.domain_id'
                ' WHERE EXISTS (SELECT 1' + OPEN + ')', (token_hash(token),)).fetchone()
        if not share:
            return gone(request)
        try:
            row, root, rule = locate(share)
            found = entry_of(row, root, rule, share['path'])
        except HTTPException:
            found = None
        if not found or found.get('type') != 'file':
            return gone(request)
        until = share['expires_at'].strftime('%d.%m.%Y %H:%M')
        return page(request, os.path.basename(share['path']),
                    lambda w: [w['from'] % share['hostname'], human_size(found.get('size') or 0),
                               w['until'] % until], link='/share/%s/file' % token)

    @app.get('/share/{token}/file', include_in_schema=False)
    def share_file(token: str, request: Request):
        if not TOKEN_RE.match(token) or not visitor_limit(request, 'file', 20):
            return gone(request)
        if not slots.acquire(blocking=False):
            return page(request, 'busy', lambda w: [w['later']], status=503)
        spool = None
        try:
            files_api._sweep_spool(fm.spool_root)
            with connect() as db:
                share = db.execute(
                    'UPDATE file_shares s SET downloads=s.downloads+1,last_download_at=now()'
                    + OPEN + ' RETURNING s.id::text AS id,s.domain_id::text AS domain_id,'
                    's.area,s.path', (token_hash(token),)).fetchone()
            if not share:
                slots.release()
                return gone(request)
            try:
                row, root, rule = locate(share)
                payload = fm.helper_payload(row, root, share['path'], rule)
                data = fm.call_ok('download', payload, 300)
                spool = data.get('spool')
                path = _spool_path(spool, fm.spool_root)
            except HTTPException:
                _unlink_if_spool(spool, fm.spool_root)
                # Nothing was sent, so the download is given back.
                with connect() as db:
                    db.execute('UPDATE file_shares SET downloads=greatest(downloads-1,0)'
                               ' WHERE id=%s', (share['id'],))
                slots.release()
                return gone(request)
        except BaseException:
            slots.release()
            raise

        def done():
            _unlink(str(path))
            slots.release()

        name = unicodedata.normalize('NFC', os.path.basename(share['path']))
        return SpoolResponse(path, done, media_type='application/octet-stream', headers={
            'Content-Disposition': _disposition(name), 'X-Content-Type-Options': 'nosniff',
            'X-Robots-Tag': 'noindex', 'Cache-Control': 'no-store'})
