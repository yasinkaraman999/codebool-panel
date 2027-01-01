"""Address download and expiring share links (real PostgreSQL, fake helper)."""
import http.server
import threading
import time

import pytest

import file_extras_api as extras
from database import connect
from test_files_api_db import D1, Helper, files_pg, pg_dsn  # noqa: F401


@pytest.mark.parametrize('address,ok', [
    ('8.8.8.8', True), ('2a00:1450:4001:80b::200e', True), ('127.0.0.1', False),
    ('10.1.2.3', False), ('169.254.169.254', False), ('100.64.0.1', False), ('0.0.0.0', False),
    ('::1', False), ('fd00::1', False), ('::ffff:127.0.0.1', False), ('::ffff:10.0.0.1', False),
    ('64:ff9b::7f00:1', False), ('2002:7f00:1::', False), ('224.0.0.1', False)])
def test_only_internet_addresses(address, ok):
    assert extras.is_public(address) is ok


@pytest.mark.parametrize('url', [
    'ftp://a.com/x', 'file:///etc/passwd', 'http://u:p@a.com/x', 'https:///x',
    'http://a.com:25/x', 'http://a.com/a b', 'http://a.com:99999/'])
def test_bad_urls(url):
    with pytest.raises(extras.FetchError):
        extras.parse_url(url)


def test_names():
    assert extras.name_from('attachment; filename="../../a.zip"', 'https://x/y') == 'a.zip'
    assert extras.name_from("attachment; filename*=UTF-8''%C3%B6rnek.zip", 'https://x/') == 'örnek.zip'
    assert extras.name_from(None, 'https://x/dir/dosya%20bir.tar.gz?t=1') == 'dosya bir.tar.gz'
    assert extras.name_from('', 'https://x/') == 'indirilen-dosya'


@pytest.fixture
def web(monkeypatch):
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == '/inside':
                self.send_response(302)
                self.send_header('Location', 'http://10.0.0.5/secret')
                self.end_headers()
                return
            if self.path == '/moved':
                self.send_response(302)
                self.send_header('Location', '/file.zip')
                self.end_headers()
                return
            body = b'x' * 1000
            self.send_response(200 if self.path != '/missing' else 404)
            self.send_header('Content-Length', str(2000 if self.path == '/cut' else 1000))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *_args):
            pass
    server = http.server.ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    # The test server is on loopback; every other private address stays blocked.
    real = extras.is_public
    monkeypatch.setattr(extras, 'is_public', lambda ip: ip == '127.0.0.1' or real(ip))
    monkeypatch.setattr(extras, 'is_own', lambda ip: False)
    yield 'http://127.0.0.1:%d' % server.server_port
    server.shutdown()


SUPER = {'x-super': '1'}


def finish(client, job):
    for _ in range(100):
        state = client.get('/domains/%s/files/fetch/%s' % (D1, job['id']), headers=SUPER).json()
        if state['state'] not in ('running', 'saving'):
            return state
        time.sleep(0.05)
    raise AssertionError('still running')


def start(client, url, **body):
    return client.post('/domains/%s/files/fetch' % D1, headers=SUPER,
                       json={'url': url, 'path': '', **body})


def test_fetch(files_pg, web, monkeypatch, tmp_path):
    client, dsn = files_pg
    calls = []
    plain = Helper.__call__

    def helper(self, action, payload):
        if action == 'stat':
            return {'status': 'ok', 'type': 'file' if payload['path'] == 'var.zip' else None, 'size': 5}
        if action == 'upload':
            with open(payload['source'], 'rb') as handle:
                calls.append((payload['name'], len(handle.read())))
            return {'status': 'ok', 'size': 1000, 'backup': False}
        return plain(self, action, payload)
    monkeypatch.setattr(Helper, '__call__', helper)

    assert finish(client, start(client, web + '/moved').json())['state'] == 'done'
    assert calls == [('file.zip', 1000)]
    for path, words in (('/inside', 'iç ağına'), ('/missing', 'HTTP 404'), ('/cut', 'yarıda')):
        state = finish(client, start(client, web + path).json())
        assert state['state'] == 'failed' and words in state['error'], state
    # Nothing is left in the staging folder, and nothing else was written.
    assert calls == [('file.zip', 1000)]
    assert not [p for p in (tmp_path / 'incoming').iterdir() if p.name.startswith('up-')]
    assert start(client, web + '/a', name='var.zip').status_code == 409
    assert start(client, 'http://user:pw@a.com/').status_code == 422
    # The plan does not let this customer write files.
    assert client.post('/domains/%s/files/fetch' % D1,
                       json={'url': web + '/a', 'path': ''}).status_code == 403
    with connect(dsn) as db:
        rows = db.execute("SELECT detail FROM subscription_events WHERE event='files.fetch'"
                          " AND detail->>'phase'='ok'").fetchall()
    assert len(rows) == 1 and rows[0]['detail']['from'].endswith('/moved')


def test_share(files_pg, monkeypatch, tmp_path):
    client, dsn = files_pg
    spool = tmp_path / 'spool' / ('a' * 32 + '.bin')
    exists = {'on': True}

    def helper(self, action, payload):
        if action == 'stat':
            if payload['path'] == 'dir':
                return {'status': 'ok', 'type': 'dir'}
            return {'status': 'ok', 'type': 'file' if exists['on'] else None, 'size': 2048}
        if action == 'download':
            if not exists['on']:
                return {'status': 'error', 'code': 'not_found'}
            spool.write_bytes(b'0123456789')
            return {'status': 'ok', 'spool': str(spool), 'size': 10, 'name': 'a.zip'}
        raise AssertionError(action)
    monkeypatch.setattr(Helper, '__call__', helper)
    base = '/domains/%s/files/shares' % D1

    assert client.post(base, json={'path': 'dir'}).status_code == 422
    assert client.post(base, json={'path': '.env'}).status_code == 403
    assert client.post(base, json={'path': 'a.zip', 'hours': 9999}).status_code == 422
    made = client.post(base, json={'path': 'a.zip', 'hours': 1, 'max_downloads': 2})
    assert made.status_code == 201, made.text
    link = made.json()['link']
    token = link.rsplit('/', 1)[1]
    with connect(dsn) as db:
        assert token not in str(db.execute('SELECT * FROM file_shares').fetchall())

    shown = client.get(link, headers={'accept-language': 'tr-TR'})
    assert shown.status_code == 200 and 'a.zip' in shown.text and '2.0 KB' in shown.text
    assert 'no-store' in shown.headers['cache-control'] and '<style' not in shown.text
    assert 'Download' in client.get(link, headers={'accept-language': 'en'}).text

    # Ranges would split one download into several, so the file comes whole.
    got = client.get(link + '/file', headers={'range': 'bytes=0-1'})
    assert got.status_code == 200 and got.content == b'0123456789'
    assert 'attachment' in got.headers['content-disposition'] and not spool.exists()

    # A file that is gone gives the download back.
    exists['on'] = False
    assert client.get(link + '/file').status_code == 404
    assert client.get(link).status_code == 404
    exists['on'] = True
    assert client.get(link + '/file').status_code == 200
    assert client.get(link + '/file').status_code == 404
    row = client.get(base).json()['shares'][0]
    assert row['downloads'] == 2 and row['open'] is False and row['created_by'] == 'owner'

    def fresh():
        return client.post(base, json={'path': 'a.zip'}).json()
    one = fresh()
    for change, back in (
            ("UPDATE users SET enabled=false WHERE id='u-owner'",
             "UPDATE users SET enabled=true WHERE id='u-owner'"),
            ("UPDATE subscriptions SET status='suspended',suspended_at=now()",
             "UPDATE subscriptions SET status='active',suspended_at=NULL")):
        with connect(dsn) as db:
            db.execute(change)
        assert client.get(one['link'] + '/file').status_code == 404
        with connect(dsn) as db:
            db.execute(back)
        assert client.get(one['link']).status_code == 200
    with connect(dsn) as db:
        db.execute("UPDATE file_shares SET expires_at=now()-interval '1 second' WHERE id=%s", (one['id'],))
    assert client.get(one['link']).status_code == 404
    two = fresh()
    assert client.delete(base + '/' + two['id']).status_code == 200
    assert client.get(two['link']).status_code == 404
    assert client.get('/share/kisa').status_code == 404
