"""Branding API: validation, assets, RBAC, resolution, cache headers, audit.

Runs against the shared throwaway PostgreSQL fixture (``pg_dsn``) and a bare
FastAPI app with ``install_branding``, because the module is intentionally not
wired into ``app.py`` yet. The auth dependency is a header-selected user read
from the real ``users`` table, so ``superadmin()`` still runs its real role
check.
"""
import hashlib
import json
import secrets
import struct
import zlib
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest
from fastapi import HTTPException, Request
from fastapi.testclient import TestClient
from fastapi import FastAPI

from branding_api import (
    MAX_ASSET_BYTES, install_branding, contrast_ratio, image_dimensions,
    normalize_color, normalize_text, safe_filename, sniff_image,
)
from database import connect as pg_connect
from identity import digest


# --------------------------------------------------------------- fixtures

class FakeMail:
    def __init__(self):
        self.resolver = None

    def set_brand_resolver(self, resolver):
        self.resolver = resolver


@pytest.fixture
def brand(pg_dsn, tmp_path):
    with pg_connect(pg_dsn) as db:
        ids = {'admin': str(uuid4()), 'r1': str(uuid4()),
               'r2': str(uuid4()), 'c1': str(uuid4())}
        db.execute("INSERT INTO users(id,username,password_hash,role,enabled)"
                   " VALUES(%s,'admin','x','superadmin',true)", (ids['admin'],))
        db.execute("INSERT INTO users(id,username,password_hash,role,enabled)"
                   " VALUES(%s,'r1','x','reseller',true)", (ids['r1'],))
        db.execute("INSERT INTO users(id,username,password_hash,role,enabled)"
                   " VALUES(%s,'r2','x','reseller',true)", (ids['r2'],))
        db.execute("INSERT INTO users(id,username,password_hash,role,enabled,reseller_id)"
                   " VALUES(%s,'c1','x','customer',true,%s)", (ids['c1'], ids['r1']))

    def connect():
        return pg_connect(pg_dsn)

    def authenticate(request: Request):
        name = request.headers.get('x-test-user') or 'admin'
        with connect() as db:
            row = db.execute('SELECT * FROM users WHERE username=%s',
                             (name,)).fetchone()
        if not row:
            raise HTTPException(401, 'Invalid authentication')
        return row

    def superadmin(user):
        if user['role'] != 'superadmin':
            raise HTTPException(403, 'Superadmin required')

    mail = FakeMail()
    app = FastAPI()
    install_branding(app, connect, authenticate, superadmin,
                     root=tmp_path, mail=mail)
    client = TestClient(app)

    def headers(name='admin'):
        return {'x-test-user': name}

    def cookie(user_key):
        token = secrets.token_urlsafe(32)
        with connect() as db:
            db.execute('INSERT INTO sessions(token_hash,user_id,expires_at)'
                       " VALUES(%s,%s,now()+interval '1 hour')",
                       (digest(token), ids[user_key]))
        client.cookies.set('control_session', token)
        return token

    yield SimpleNamespace(client=client, dsn=pg_dsn, ids=ids, root=tmp_path,
                          headers=headers, cookie=cookie, connect=connect,
                          mail=mail)


def png(width=4, height=4):
    raw = b''.join(b'\x00' + b'\x00\x00\x00' * width for _ in range(height))

    def chunk(tag, data):
        return (struct.pack('>I', len(data)) + tag + data +
                struct.pack('>I', zlib.crc32(tag + data) & 0xffffffff))

    return (b'\x89PNG\r\n\x1a\n' +
            chunk(b'IHDR', struct.pack('>IIBBBBB', width, height, 8, 2, 0, 0, 0)) +
            chunk(b'IDAT', zlib.compress(raw)) + chunk(b'IEND', b''))


def jpeg(width=3, height=2):
    return (b'\xff\xd8\xff\xe0' + struct.pack('>H', 16) +
            b'JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00' +
            b'\xff\xc0' + struct.pack('>H', 17) + b'\x08' +
            struct.pack('>HH', height, width) + b'\x03' +
            b'\x01\x11\x00\x02\x11\x01\x03\x11\x01' + b'\xff\xd9')


def webp(width=5, height=6):
    payload = (b'\x00\x00\x00\x00' + (width - 1).to_bytes(3, 'little') +
               (height - 1).to_bytes(3, 'little'))
    chunk = b'VP8X' + struct.pack('<I', len(payload)) + payload
    data = b'WEBP' + chunk
    return b'RIFF' + struct.pack('<I', len(data)) + data


def upload(client, body, name='logo.png', mime='image/png', user='admin',
           reseller_id=None):
    data = {'reseller_id': reseller_id} if reseller_id else {}
    return client.post('/admin/branding/assets', headers={'x-test-user': user},
                       files={'file': (name, body, mime)}, data=data)


# ------------------------------------------------------------- unit helpers

def test_contrast_accepts_default_theme_colors():
    assert contrast_ratio('#2472df') >= 3
    assert contrast_ratio('#2f8f74') >= 3
    assert contrast_ratio('#ffffff') == pytest.approx(1.0)


def test_contrast_rejects_pale_primary():
    with pytest.raises(HTTPException) as error:
        normalize_color('#f2f2f2', 'Ana renk')
    assert error.value.status_code == 422


def test_normalize_color_requires_hex():
    for value in ('red', '#12345', '#1234567', 'rgb(0,0,0)', None):
        with pytest.raises(HTTPException):
            normalize_color(value, 'Ana renk')
    assert normalize_color('#2472DF', 'Ana renk') == '#2472df'


def test_normalize_text_rejects_markup_and_controls():
    assert normalize_text('  Marka\n Adı  ', 60, 'Marka adı') == 'Marka Adı'
    with pytest.raises(HTTPException):
        normalize_text('<script>', 60, 'Marka adı')
    with pytest.raises(HTTPException):
        normalize_text('a\x00b', 60, 'Marka adı')
    with pytest.raises(HTTPException):
        normalize_text('x' * 61, 60, 'Marka adı')
    with pytest.raises(HTTPException):
        normalize_text('', 60, 'Marka adı', required=True)


def test_sniff_rejects_svg_and_unknown_formats():
    assert sniff_image(png()) == 'image/png'
    assert sniff_image(jpeg()) == 'image/jpeg'
    assert sniff_image(webp()) == 'image/webp'
    assert sniff_image(b'<svg xmlns="http://www.w3.org/2000/svg">') is None
    assert sniff_image(b'GIF89a' + b'\x00' * 20) is None
    assert sniff_image(b'') is None


def test_dimensions_parse_all_three_formats():
    assert image_dimensions(png(7, 9), 'image/png') == (7, 9)
    assert image_dimensions(jpeg(11, 13), 'image/jpeg') == (11, 13)
    assert image_dimensions(webp(15, 17), 'image/webp') == (15, 17)
    assert image_dimensions(b'not-an-image', 'image/png') is None


def test_safe_filename_strips_traversal():
    assert safe_filename('../../etc/passwd', 'png') == 'passwd.png'
    assert safe_filename('a/b/c.png', 'png') == 'c.png'
    assert safe_filename('..', 'png') == 'logo.png'
    assert safe_filename('', 'jpg') == 'logo.jpg'
    assert '/' not in safe_filename('x\\y\\z.webp', 'webp')


# ----------------------------------------------------------------- public

def test_public_brand_serves_global_defaults_without_session(brand):
    body = brand.client.get('/branding').json()
    assert body['source'] == 'global'
    assert body['brand']['name'] == 'Codebool'
    assert body['brand']['primary_color'] == '#2472df'
    assert body['brand']['logo_url'] is None


def test_public_payload_has_no_secrets_or_internals(brand):
    response = brand.client.get('/branding')
    text = response.text
    assert 'stored_path' not in text
    assert 'sha256' not in text
    assert 'updated_by' not in text
    assert set(response.json()['brand']) == {
        'name', 'primary_color', 'accent_color', 'logo_url', 'favicon_url',
        'login_title', 'login_subtitle', 'footer_text', 'support_email'}


def test_reseller_gets_own_brand_customer_inherits_it(brand):
    brand.client.put('/resellers/%s/branding' % brand.ids['r1'],
                     headers=brand.headers('r1'),
                     json={'brand_name': 'Bulut R1', 'primary_color': '#1f5fa8'})
    token = brand.cookie('r1')
    assert brand.client.get('/branding').json()['brand']['name'] == 'Bulut R1'
    assert brand.client.get('/branding').json()['source'] == 'reseller'
    brand.cookie('c1')
    body = brand.client.get('/branding').json()
    assert body['brand']['name'] == 'Bulut R1'
    assert body['source'] == 'reseller'
    brand.cookie('admin')
    assert brand.client.get('/branding').json()['brand']['name'] == 'Codebool'


def test_reseller_without_row_falls_back_to_global(brand):
    brand.cookie('r2')
    body = brand.client.get('/branding').json()
    assert body['source'] == 'global'
    assert body['brand']['name'] == 'Codebool'


def test_anon_never_sees_reseller_brand(brand):
    brand.client.put('/resellers/%s/branding' % brand.ids['r1'],
                     headers=brand.headers('r1'), json={'brand_name': 'Gizli R1'})
    brand.client.cookies.clear()
    assert brand.client.get('/branding').json()['brand']['name'] == 'Codebool'


def test_public_version_changes_after_update(brand):
    before = brand.client.get('/branding').json()['version']
    brand.client.put('/admin/branding', headers=brand.headers(), json={'brand_name': 'Yeni'})
    assert brand.client.get('/branding').json()['version'] != before


# --------------------------------------------------------------- admin read

def test_admin_branding_requires_superadmin(brand):
    assert brand.client.get('/admin/branding',
                            headers=brand.headers('r1')).status_code == 403
    assert brand.client.get('/admin/branding',
                            headers=brand.headers('c1')).status_code == 403


def test_admin_branding_lists_global_resellers_and_assets(brand):
    upload(brand.client, png())
    body = brand.client.get('/admin/branding', headers=brand.headers()).json()
    assert body['global']['scope'] == 'global'
    assert {row['reseller_id'] for row in body['resellers']} == {
        brand.ids['r1'], brand.ids['r2']}
    assert len(body['assets']) == 1
    assert body['limits']['max_asset_bytes'] == MAX_ASSET_BYTES
    assert body['limits']['mime'] == ['image/jpeg', 'image/png', 'image/webp']


def test_reseller_branding_read_is_owner_or_superadmin(brand):
    ok = brand.client.get('/resellers/%s/branding' % brand.ids['r1'],
                          headers=brand.headers('r1'))
    assert ok.status_code == 200 and ok.json()['brand']['name']
    deny = brand.client.get('/resellers/%s/branding' % brand.ids['r1'],
                            headers=brand.headers('r2'))
    assert deny.status_code == 403
    assert brand.client.get('/resellers/%s/branding' % brand.ids['r2'],
                            headers=brand.headers()).status_code == 200


def test_unknown_reseller_is_404(brand):
    missing = str(uuid4())
    assert brand.client.get('/resellers/%s/branding' % missing,
                            headers=brand.headers()).status_code == 404


# ------------------------------------------------------------- admin writes

def test_put_global_requires_superadmin(brand):
    assert brand.client.put('/admin/branding', headers=brand.headers('r1'),
                            json={'brand_name': 'x'}).status_code == 403
    assert brand.client.put('/admin/branding', headers=brand.headers(),
                            json={'brand_name': 'Global 2'}).status_code == 200


def test_put_own_brand_allowed_and_other_denied(brand):
    own = brand.client.put('/resellers/%s/branding' % brand.ids['r1'],
                           headers=brand.headers('r1'),
                           json={'brand_name': 'R1 Marka'})
    assert own.status_code == 200 and own.json()['name'] == 'R1 Marka'
    other = brand.client.put('/resellers/%s/branding' % brand.ids['r2'],
                             headers=brand.headers('r1'),
                             json={'brand_name': 'Saldırı'})
    assert other.status_code == 403
    by_admin = brand.client.put('/resellers/%s/branding' % brand.ids['r2'],
                                headers=brand.headers(),
                                json={'brand_name': 'R2 Marka'})
    assert by_admin.status_code == 200


def test_customer_cannot_write_branding(brand):
    assert brand.client.put('/resellers/%s/branding' % brand.ids['r1'],
                            headers=brand.headers('c1'),
                            json={'brand_name': 'Müşteri'}).status_code == 403


def test_put_invalid_colors_rejected(brand):
    for body in ({'primary_color': 'blue'}, {'accent_color': '#12345'},
                 {'primary_color': '#fafafa'}):
        response = brand.client.put('/admin/branding', headers=brand.headers(), json=body)
        assert response.status_code == 422, body


def test_put_text_limits_and_xss_rejected(brand):
    cases = ({'brand_name': 'x' * 61}, {'login_title': 'x' * 121},
             {'login_subtitle': 'x' * 241}, {'footer_text': 'x' * 161},
             {'brand_name': '<script>alert(1)</script>'},
             {'login_title': '<img src=x onerror=alert(1)>'},
             {'footer_text': 'a\x00b'}, {'brand_name': ''})
    for body in cases:
        response = brand.client.put('/admin/branding', headers=brand.headers(), json=body)
        assert response.status_code == 422, body


def test_put_invalid_support_email_rejected(brand):
    for value in ('not-an-email', 'a@b', 'a b@c.test', '<a@b.test>'):
        response = brand.client.put('/admin/branding', headers=brand.headers(),
                                    json={'support_email': value})
        assert response.status_code == 422, value


def test_put_support_email_null_and_empty_clear(brand):
    assert brand.client.put('/admin/branding', headers=brand.headers(),
                            json={'support_email': 'destek@ornek.test'}).status_code == 200
    assert brand.client.put('/admin/branding', headers=brand.headers(),
                            json={'support_email': None}).status_code == 200
    assert brand.client.get('/branding').json()['brand']['support_email'] is None


def test_partial_put_keeps_other_fields(brand):
    brand.client.put('/admin/branding', headers=brand.headers(),
                     json={'brand_name': 'Birinci', 'footer_text': 'Alt'})
    body = brand.client.put('/admin/branding', headers=brand.headers(),
                            json={'login_title': 'Yeni başlık'}).json()
    assert body['name'] == 'Birinci'
    assert body['footer_text'] == 'Alt'
    assert body['login_title'] == 'Yeni başlık'


def test_asset_reference_must_match_scope(brand):
    asset = upload(brand.client, png()).json()
    response = brand.client.put('/resellers/%s/branding' % brand.ids['r1'],
                                headers=brand.headers('r1'),
                                json={'logo_asset_id': asset['id']})
    assert response.status_code == 422
    assert brand.client.put('/admin/branding', headers=brand.headers(),
                            json={'logo_asset_id': asset['id']}).status_code == 200


def test_asset_reference_rejects_unknown_and_malformed(brand):
    for value in (str(uuid4()), 'not-a-uuid'):
        response = brand.client.put('/admin/branding', headers=brand.headers(),
                                    json={'favicon_asset_id': value})
        assert response.status_code == 422, value


def test_put_writes_audit_row(brand):
    brand.client.put('/resellers/%s/branding' % brand.ids['r1'],
                     headers=brand.headers('r1'),
                     json={'brand_name': 'Denetim', 'primary_color': '#1f5fa8'})
    with brand.connect() as db:
        row = db.execute("SELECT * FROM branding_events WHERE event='branding.reseller.updated'"
                         " ORDER BY id DESC LIMIT 1").fetchone()
    assert row and row['scope'] == 'reseller'
    assert row['reseller_id'] == brand.ids['r1']
    assert row['actor_id'] == brand.ids['r1']
    assert 'brand_name' in row['detail']['fields']


def test_csrf_required_for_cookie_sessions(brand):
    token = brand.cookie('r1')
    response = brand.client.put('/resellers/%s/branding' % brand.ids['r1'],
                                headers={'x-test-user': 'r1'},
                                json={'brand_name': 'CSRF'})
    assert response.status_code == 403
    brand.client.cookies.set('control_csrf', 'tok')
    ok = brand.client.put('/resellers/%s/branding' % brand.ids['r1'],
                          headers={'x-test-user': 'r1', 'x-csrf-token': 'tok'},
                          json={'brand_name': 'CSRF'})
    assert ok.status_code == 200
    assert token


# ------------------------------------------------------------------ assets

def test_upload_png_jpeg_webp(brand):
    for body, mime, ext in ((png(), 'image/png', 'png'),
                            (jpeg(), 'image/jpeg', 'jpg'),
                            (webp(), 'image/webp', 'webp')):
        response = upload(brand.client, body, 'x.' + ext, mime)
        assert response.status_code == 201, response.text
        payload = response.json()
        assert payload['mime'] == mime
        assert payload['url'] == '/ui/brand/' + payload['id']
        assert (brand.root / (payload['sha256'] + '.' + ext)).is_file()
        assert (brand.root / (payload['sha256'] + '.' + ext)).stat().st_mode & 0o077 == 0


def test_upload_svg_rejected_by_type_and_by_bytes(brand):
    svg = b'<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>'
    response = upload(brand.client, svg, 'logo.svg', 'image/svg+xml')
    assert response.status_code == 422
    disguised = upload(brand.client, svg, 'logo.png', 'image/png')
    assert disguised.status_code == 422


def test_upload_mismatched_magic_rejected(brand):
    assert upload(brand.client, jpeg(), 'a.png', 'image/png').status_code == 422
    assert upload(brand.client, b'GIF89a' + b'\x00' * 40, 'a.png', 'image/png').status_code == 422


def test_upload_size_limit(brand):
    large = png() + b'\x00' * (MAX_ASSET_BYTES + 10)
    assert upload(brand.client, large).status_code == 413


def test_upload_dimension_limit(brand):
    assert upload(brand.client, png(5000, 10)).status_code == 422
    assert upload(brand.client, png(10, 5000)).status_code == 422


def test_upload_empty_rejected(brand):
    assert upload(brand.client, b'').status_code == 422


def test_upload_dedupes_same_bytes_per_scope(brand):
    first = upload(brand.client, png()).json()
    second = upload(brand.client, png())
    assert second.status_code == 200
    assert second.json()['id'] == first['id']
    with brand.connect() as db:
        count = db.execute('SELECT count(*) AS n FROM brand_assets').fetchone()['n']
    assert count == 1


def test_upload_traversal_filename_is_stored_as_segment(brand):
    asset = upload(brand.client, png(), '../../etc/passwd.png').json()
    assert '/' not in asset['filename'] and '..' not in asset['filename']
    assert asset['filename'] == 'passwd.png'


def test_customer_cannot_upload(brand):
    assert upload(brand.client, png(), user='c1').status_code == 403


def test_reseller_uploads_to_own_scope_only(brand):
    own = upload(brand.client, png(), user='r1')
    assert own.status_code == 201 and own.json()['scope'] == 'reseller'
    assert own.json()['reseller_id'] == brand.ids['r1']
    foreign = upload(brand.client, png(), user='r1', reseller_id=brand.ids['r2'])
    assert foreign.status_code == 403


def test_reseller_cannot_delete_other_asset(brand):
    asset = upload(brand.client, png(), user='r2').json()
    response = brand.client.delete('/admin/branding/assets/' + asset['id'],
                                   headers=brand.headers('r1'))
    assert response.status_code == 403


def test_delete_referenced_asset_conflicts(brand):
    asset = upload(brand.client, png()).json()
    brand.client.put('/admin/branding', headers=brand.headers(),
                     json={'logo_asset_id': asset['id']})
    response = brand.client.delete('/admin/branding/assets/' + asset['id'],
                                   headers=brand.headers())
    assert response.status_code == 409
    brand.client.put('/admin/branding', headers=brand.headers(),
                     json={'logo_asset_id': None})
    assert brand.client.delete('/admin/branding/assets/' + asset['id'],
                               headers=brand.headers()).status_code == 204


def test_delete_unreferenced_asset_removes_file(brand):
    asset = upload(brand.client, png()).json()
    path = brand.root / (asset['sha256'] + '.png')
    assert path.is_file()
    assert brand.client.delete('/admin/branding/assets/' + asset['id'],
                               headers=brand.headers()).status_code == 204
    assert not path.exists()
    assert brand.client.delete('/admin/branding/assets/' + asset['id'],
                               headers=brand.headers()).status_code == 404


def test_delete_keeps_shared_file_when_another_row_references_it(brand):
    global_asset = upload(brand.client, png()).json()
    reseller_asset = upload(brand.client, png(), user='r1').json()
    assert global_asset['sha256'] == reseller_asset['sha256']
    path = brand.root / (global_asset['sha256'] + '.png')
    brand.client.delete('/admin/branding/assets/' + global_asset['id'],
                        headers=brand.headers())
    assert path.is_file()
    brand.client.delete('/admin/branding/assets/' + reseller_asset['id'],
                        headers=brand.headers('r1'))
    assert not path.exists()


def test_asset_route_cache_and_nosniff(brand):
    asset = upload(brand.client, png()).json()
    response = brand.client.get(asset['url'])
    assert response.status_code == 200
    assert response.headers['content-type'] == 'image/png'
    assert response.headers['cache-control'] == 'public, max-age=31536000, immutable'
    assert response.headers['x-content-type-options'] == 'nosniff'
    assert response.headers['content-disposition'].startswith('inline')
    assert response.content == png()


def test_asset_route_etag_304(brand):
    asset = upload(brand.client, png()).json()
    first = brand.client.get(asset['url'])
    etag = first.headers['ETag']
    cached = brand.client.get(asset['url'], headers={'if-none-match': etag})
    assert cached.status_code == 304
    assert cached.headers['cache-control'] == 'public, max-age=31536000, immutable'


def test_asset_route_rejects_unknown_and_malformed(brand):
    assert brand.client.get('/ui/brand/' + str(uuid4())).status_code == 404
    assert brand.client.get('/ui/brand/../../etc/passwd').status_code == 404
    assert brand.client.get('/ui/brand/not-a-uuid').status_code == 404


# ------------------------------------------------------------------- reset

def test_reset_global_restores_defaults(brand):
    brand.client.put('/admin/branding', headers=brand.headers(),
                     json={'brand_name': 'Geçici', 'primary_color': '#1f5fa8'})
    assert brand.client.post('/admin/branding/reset',
                             headers=brand.headers()).status_code == 204
    body = brand.client.get('/branding').json()
    assert body['brand']['name'] == 'Codebool'
    assert body['source'] == 'default'


def test_reset_reseller_returns_global_fallback(brand):
    brand.client.put('/resellers/%s/branding' % brand.ids['r1'],
                     headers=brand.headers('r1'), json={'brand_name': 'Silinecek'})
    assert brand.client.post('/resellers/%s/branding/reset' % brand.ids['r1'],
                             headers=brand.headers('r1')).status_code == 204
    brand.cookie('r1')
    body = brand.client.get('/branding').json()
    assert body['brand']['name'] == 'Codebool'
    assert body['source'] == 'global'


def test_reset_other_reseller_denied(brand):
    response = brand.client.post('/resellers/%s/branding/reset' % brand.ids['r2'],
                                 headers=brand.headers('r1'))
    assert response.status_code == 403


# ---------------------------------------------------------------- mail brand

def test_install_registers_mail_resolver(brand):
    assert brand.mail.resolver is not None
    brand.client.put('/admin/branding', headers=brand.headers(),
                     json={'brand_name': 'Posta Markası',
                           'support_email': 'destek@posta.test'})
    resolved = brand.mail.resolver()
    assert resolved['name'] == 'Posta Markası'
    assert resolved['support_email'] == 'destek@posta.test'
