"""Plesk-style site preview card for the subscription page.

The panel fetches ``GET /`` of one of *its own* domains and reports what a
visitor would get: status, title, description, redirect target, response time
and the TLS certificate. No screenshot (no headless browser on a 2 GB host).

SSRF stance: the connection always goes to 127.0.0.1:443 (our nginx), with the
hostname only as SNI and Host header, so a customer pointing a domain's DNS at
an internal address cannot steer the request anywhere else. Only hostnames
that exist in ``domains`` and are visible to the caller are ever fetched;
results are cached per domain for a few minutes.
"""
import html
import os
import subprocess
import re
import socket
import ssl
import threading
import time
from datetime import timezone

from fastapi import Depends, HTTPException, Query

UUID_RE = re.compile(r'\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z')
HOST_RE = re.compile(r'\A[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?\Z')
CACHE_SECONDS = 300
SHOT_DIR = '/var/lib/cloudpanel-shots'
SHOT_HELPER = '/usr/local/sbin/cloudpanel-shot'
SHOT_MIN_INTERVAL = 600
MAX_BODY = 256 * 1024
TIMEOUT = 6.0
TITLE_RE = re.compile(rb'<title[^>]*>(.*?)</title\s*>', re.I | re.S)
META_RE = re.compile(rb'<meta\s[^>]*>', re.I | re.S)
ATTR_RE = re.compile(rb'([a-zA-Z:-]+)\s*=\s*("([^"]*)"|\'([^\']*)\')', re.S)
CONTROL_RE = re.compile(r'[\x00-\x1f\x7f]+')


def _clean(raw, limit):
    if raw is None:
        return None
    text = raw.decode('utf-8', 'replace') if isinstance(raw, bytes) else str(raw)
    text = CONTROL_RE.sub(' ', html.unescape(text))
    text = ' '.join(text.split())
    return text[:limit] or None


def _meta(body, wanted):
    for tag in META_RE.findall(body):
        attrs = {}
        for match in ATTR_RE.finditer(tag):
            attrs[match.group(1).lower()] = match.group(3) if match.group(3) is not None else match.group(4)
        key = (attrs.get(b'name') or attrs.get(b'property') or b'').lower()
        if key in wanted and attrs.get(b'content'):
            return attrs[b'content']
    return None


def parse_response(raw):
    """Status, headers and page metadata from a raw HTTP/1.1 response."""
    head, _, body = raw.partition(b'\r\n\r\n')
    lines = head.split(b'\r\n')
    status = None
    if lines and lines[0].startswith(b'HTTP/'):
        parts = lines[0].split(b' ', 2)
        if len(parts) >= 2 and parts[1].isdigit():
            status = int(parts[1])
    headers = {}
    for line in lines[1:]:
        name, sep, value = line.partition(b':')
        if sep:
            headers[name.strip().lower().decode('latin-1')] = value.strip().decode('latin-1')
    ctype = headers.get('content-type', '')
    is_html = 'html' in ctype.lower() or b'<html' in body[:2048].lower()
    title = description = None
    if is_html:
        found = TITLE_RE.search(body)
        title = _clean(found.group(1), 200) if found else None
        description = _clean(_meta(body, (b'description', b'og:description')), 300)
        if not title:
            title = _clean(_meta(body, (b'og:title',)), 200)
    location = headers.get('location')
    return {'status': status, 'content_type': _clean(ctype, 100),
            'server': _clean(headers.get('server'), 60),
            'location': _clean(location, 300), 'title': title,
            'description': description}


def certificate_info(der, hostname):
    if not der:
        return None
    try:
        from cryptography import x509
        from cryptography.x509.oid import ExtensionOID, NameOID
        cert = x509.load_der_x509_certificate(der)
    except Exception:  # noqa: BLE001 - malformed peer cert is just "unknown"
        return None
    try:
        names = cert.extensions.get_extension_for_oid(
            ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value.get_values_for_type(x509.DNSName)
    except Exception:  # noqa: BLE001
        names = []
    host = hostname.lower()
    matches = any(n.lower() == host or (n.startswith('*.') and host.split('.', 1)[-1] == n[2:].lower()
                                       and host.count('.') == n.count('.'))
                  for n in names)
    issuer = cert.issuer.get_attributes_for_oid(NameOID.ORGANIZATION_NAME) or \
        cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)
    expires = cert.not_valid_after_utc if hasattr(cert, 'not_valid_after_utc') else \
        cert.not_valid_after.replace(tzinfo=timezone.utc)
    return {'issuer': _clean(issuer[0].value, 80) if issuer else None,
            'expires_at': expires.isoformat(),
            'days_left': int((expires.timestamp() - time.time()) // 86400),
            'matches_host': bool(matches)}


def fetch_preview(hostname, address='127.0.0.1', port=443, timeout=TIMEOUT):
    """GET / through our own nginx only; never resolves the hostname."""
    if not HOST_RE.match(hostname):
        raise ValueError('invalid hostname')
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE   # local hop; the cert is inspected, not trusted
    started = time.monotonic()
    deadline = started + timeout
    with socket.create_connection((address, port), timeout=timeout) as raw:
        with ctx.wrap_socket(raw, server_hostname=hostname) as tls:
            der = tls.getpeercert(binary_form=True)
            tls.sendall(('GET / HTTP/1.1\r\nHost: %s\r\nUser-Agent: KatmanPanel-Preview/1.0\r\n'
                         'Accept: text/html\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n'
                         % hostname).encode('ascii'))
            chunks, size, first = [], 0, None
            while size < MAX_BODY and time.monotonic() < deadline:
                tls.settimeout(max(0.1, deadline - time.monotonic()))
                try:
                    data = tls.recv(65536)
                except socket.timeout:
                    break
                if not data:
                    break
                if first is None:
                    first = time.monotonic()
                chunks.append(data)
                size += len(data)
    out = parse_response(b''.join(chunks)[:MAX_BODY])
    out['response_ms'] = int(((first or time.monotonic()) - started) * 1000)
    out['certificate'] = certificate_info(der, hostname)
    return out


def default_shot(domain_id):
    try:
        out = subprocess.run(['/usr/bin/sudo', '-n', SHOT_HELPER, 'shot', domain_id],
                             capture_output=True, timeout=90, check=False,
                             env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'})
    except Exception:  # noqa: BLE001
        return False
    return out.returncode == 0


def shot_path(domain_id):
    import site_preview as _self
    return os.path.join(_self.SHOT_DIR, str(domain_id) + '.png')


def shot_time(domain_id):
    try:
        return int(os.stat(shot_path(domain_id)).st_mtime)
    except OSError:
        return None


def install_preview(app, connect, authenticate, fetch=None):
    app.state.preview_fetch = fetch or fetch_preview
    app.state.preview_shot = default_shot
    last_shot = {}
    cache = {}
    lock = threading.Lock()

    def scope(user):
        if user.get('legacy') or user.get('role') == 'superadmin':
            return 'TRUE', ()
        if user.get('role') == 'reseller':
            return 'sub.reseller_id=%s', (user['id'],)
        return 'sub.owner_user_id=%s', (user['id'],)

    def load(user, domain_id):
        if not UUID_RE.match(str(domain_id)):
            raise HTTPException(404, 'Alan adı bulunamadı')
        where, params = scope(user)
        with connect() as db:
            row = db.execute(
                'SELECT d.id,d.hostname,d.kind,d.status'
                ' FROM domains d JOIN subscriptions sub ON sub.id=d.subscription_id'
                ' LEFT JOIN sites s ON s.id=d.site_id'
                " WHERE d.id=%s AND d.status<>'deleted' AND sub.status<>'deleted'"
                ' AND (' + where + ')', (str(domain_id), *params)).fetchone()
        if not row:
            raise HTTPException(404, 'Alan adı bulunamadı')
        return row

    @app.get('/domains/{domain_id}/preview.png')
    def domain_preview_png(domain_id: str, user=Depends(authenticate)):
        from fastapi.responses import FileResponse
        row = load(user, domain_id)
        path = shot_path(row['id'])
        if not os.path.isfile(path):
            raise HTTPException(404, 'Önizleme görüntüsü yok')
        return FileResponse(path, media_type='image/png',
                            headers={'Cache-Control': 'private, max-age=300',
                                     'X-Content-Type-Options': 'nosniff'})

    @app.post('/domains/{domain_id}/preview/shot')
    def domain_preview_shot(domain_id: str, user=Depends(authenticate)):
        row = load(user, domain_id)
        key = str(row['id'])
        now = time.time()
        with lock:
            if now - last_shot.get(key, 0) < SHOT_MIN_INTERVAL:
                raise HTTPException(429, 'Önizleme en çok 10 dakikada bir yenilenebilir')
            last_shot[key] = now
        ok = app.state.preview_shot(key)
        return {'status': 'ok' if ok else 'failed', 'shot_at': shot_time(key)}

    @app.get('/domains/{domain_id}/preview')
    def domain_preview(domain_id: str, refresh: bool = Query(False), user=Depends(authenticate)):
        row = load(user, domain_id)
        hostname = str(row['hostname']).lower()
        key = str(row['id'])
        now = time.time()
        with lock:
            hit = cache.get(key)
            if hit and not refresh and now - hit[0] < CACHE_SECONDS:
                return dict(hit[1], cached=True, shot_at=shot_time(key))
        try:
            data = app.state.preview_fetch(hostname)
            result = {'hostname': hostname, 'state': 'ok', 'url': 'https://' + hostname + '/', **data}
        except Exception:  # noqa: BLE001 - network faults are reported, not raised
            result = {'hostname': hostname, 'state': 'unreachable', 'url': 'https://' + hostname + '/'}
        result['checked_at'] = int(now)
        result['shot_at'] = shot_time(key)
        with lock:
            if len(cache) > 2000:
                cache.clear()
            cache[key] = (now, result)
        return dict(result, cached=False)
