"""Root log-reader helper: allow-list, parsing, redaction, cursor, caps."""
from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import os
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / 'ops' / 'cloudpanel-logreader'
SITE_ID = '11111111-2222-3333-4444-555555555555'
SITE_USER = 'ks111111112222333344'


def load_helper():
    loader = importlib.machinery.SourceFileLoader('cloudpanel_logreader', str(HELPER))
    spec = importlib.util.spec_from_loader('cloudpanel_logreader', loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


class Account:
    """Stand-in passwd entry owned by the test process."""

    def __init__(self, name, home):
        self.pw_name = name
        self.pw_uid = os.getuid()
        self.pw_gid = os.getgid()
        self.pw_dir = str(home)


def add_site(home_root, user, domain, content=''):
    """Create /home/<user>/{htdocs/<domain>,logs/nginx} and return the log."""
    (home_root / user / 'htdocs' / domain).mkdir(parents=True)
    (home_root / user / 'logs' / 'nginx').mkdir(parents=True)
    (home_root / user / 'logs' / 'php').mkdir(parents=True)
    log = home_root / user / 'logs' / 'nginx' / 'access.log'
    log.write_text(content)
    return log


@pytest.fixture
def site(tmp_path, monkeypatch):
    helper = load_helper()
    home = tmp_path / 'home'
    site_home = home / SITE_USER
    access = add_site(home, SITE_USER, 'example.test')
    error = site_home / 'logs' / 'nginx' / 'error.log'
    php = site_home / 'logs' / 'php' / 'error.log'
    error.write_text('')
    php.write_text('')
    accounts = {SITE_USER: Account(SITE_USER, site_home)}

    def getpwnam(name):
        if name not in accounts:
            raise KeyError(name)
        return accounts[name]

    monkeypatch.setattr(helper.pwd, 'getpwnam', getpwnam)
    conf = tmp_path / 'nginx'
    conf.mkdir()
    (conf / 'site.conf').write_text(
        'server {\n'
        '  server_name example.test www.example.test;\n'
        '  access_log %s main;\n'
        '  error_log %s;\n'
        '}\n' % (access, error))
    monkeypatch.setattr(helper, 'HOME_ROOT', str(home))
    monkeypatch.setattr(helper, 'NGINX_DIR', str(conf))
    monkeypatch.setattr(helper, 'FPM_GLOB', str(tmp_path / 'no-fpm' / '*.conf'))
    monkeypatch.setattr(helper, 'SPOOL_DIR', str(tmp_path / 'spool'))

    class NoDocker:
        returncode = 1
        stdout = b''

    monkeypatch.setattr(helper.subprocess, 'run',
                        lambda *args, **kwargs: NoDocker())
    return {'m': helper, 'access': access, 'error': error, 'php': php,
            'home': site_home, 'home_root': home, 'conf': conf, 'tmp': tmp_path,
            'accounts': accounts}


def payload(**extra):
    data = {'hostname': 'example.test', 'site_id': SITE_ID}
    data.update(extra)
    return data


def line(ip='1.2.3.4', path='/', status=200, size=10, ua='curl/8.5.0',
         when='21/Nov/2026:09:13:20 +0000'):
    return ('%s - - [%s] "GET %s HTTP/1.1" %d %d "-" "%s" "-"'
            % (ip, when, path, status, size, ua))


def test_sources_lists_available_files(site):
    site['access'].write_text(line() + '\n')
    result = site['m'].sources_response(payload())
    listed = {item['id']: item for item in result['sources']}
    assert listed['access']['available'] is True
    assert listed['error']['available'] is True
    assert listed['php']['available'] is True
    assert listed['app']['available'] is False
    assert listed['access']['size'] == len(line()) + 1


def test_sources_exposes_rotated_dates(site):
    (site['access'].parent / 'access.log-2026-11-20').write_text(line() + '\n')
    (site['access'].parent / 'access.log-2026-11-19').write_text(line() + '\n')
    result = site['m'].sources_response(payload())
    access = [item for item in result['sources'] if item['id'] == 'access'][0]
    assert access['rotated'][:2] == ['2026-11-20', '2026-11-19']


def test_access_entry_normalised(site):
    site['access'].write_text(line(path='/hello?x=1', status=404, size=99) + '\n')
    result = site['m'].read_response(payload(source='access'))
    entry = result['entries'][0]
    assert entry['status'] == 404
    assert entry['level'] == 'warn'
    assert entry['bytes'] == 99
    assert entry['url'] == '/hello'
    assert entry['ts'] == '2026-11-21T09:13:20Z'


def test_query_filter_is_case_insensitive(site):
    site['access'].write_text(line(path='/alpha') + '\n' + line(path='/beta') + '\n')
    result = site['m'].read_response(payload(source='access', q='BETA'))
    assert len(result['entries']) == 1
    assert '/beta' in result['entries'][0]['raw']


def test_level_filter_maps_status_class(site):
    site['access'].write_text(line(status=200) + '\n' + line(status=503) + '\n'
                              + line(status=302) + '\n')
    result = site['m'].read_response(payload(source='access', level='error'))
    assert len(result['entries']) == 1
    assert result['entries'][0]['status'] == 503


def test_line_cap_is_bounded(site):
    site['access'].write_text(''.join(line(path='/%d' % index) + '\n'
                                      for index in range(600)))
    result = site['m'].read_response(payload(source='access', lines=500))
    assert len(result['entries']) == 500
    assert result['truncated'] is True


def test_cursor_returns_older_window(site, monkeypatch):
    monkeypatch.setattr(site['m'], 'WINDOW', 260)
    for index in range(20):
        with site['access'].open('a') as handle:
            handle.write(line(path='/%d' % index) + '\n')
    first = site['m'].read_response(payload(source='access', lines=5))
    assert [entry['url'] for entry in first['entries']][-1] == '/19'
    assert first['cursor'] is not None
    older = site['m'].read_response(payload(source='access', lines=5,
                                            cursor=first['cursor']))
    assert older['entries']
    assert older['entries'][-1]['url'] != '/19'


def test_invalid_cursor_returns_error_object(site):
    result = site['m'].handle('read', payload(source='access', cursor='../etc'))
    assert result['status'] == 'error'
    assert result['code'] == 'cursor'


def test_domain_without_a_bound_docroot_is_rejected(site, tmp_path):
    # The vhost exists but no site home owns htdocs/<domain>: the (hostname,
    # site_id) pair is not bound to any account, so nothing is read.
    outside = tmp_path / 'outside.log'
    outside.write_text(line() + '\n')
    (site['conf'] / 'bad.conf').write_text(
        'server { server_name evil.test; access_log %s main; }\n' % outside)
    result = site['m'].handle('sources', {'hostname': 'evil.test',
                                          'site_id': SITE_ID})
    assert result['status'] == 'error'
    assert result['code'] == 'site'


def test_traversal_hostname_rejected(site):
    result = site['m'].handle('sources', {'hostname': '../etc/passwd',
                                          'site_id': SITE_ID})
    assert result['status'] == 'error'
    assert result['code'] == 'hostname'


def test_invalid_site_id_rejected(site):
    result = site['m'].handle('sources', {'hostname': 'example.test',
                                          'site_id': '../root'})
    assert result['status'] == 'error'
    assert result['code'] == 'site'


def test_error_log_level_and_timestamp(site):
    site['error'].write_text('2026/11/21 07:10:24 [error] 1#1: boom\n')
    entry = site['m'].read_response(payload(source='error'))['entries'][0]
    assert entry['level'] == 'error'
    assert entry['ts'] == '2026-11-21T07:10:24Z'


def test_php_fatal_normalises_to_error(site):
    site['php'].write_text('[21-Nov-2026 07:10:24 UTC] PHP Fatal error: nope\n')
    entry = site['m'].read_response(payload(source='php'))['entries'][0]
    assert entry['level'] == 'error'
    assert entry['ts'] == '2026-11-21T07:10:24Z'


def test_password_query_is_redacted(site):
    site['access'].write_text(line(path='/login?password=hunter2&next=/') + '\n')
    raw = site['m'].read_response(payload(source='access'))['entries'][0]['raw']
    assert 'hunter2' not in raw
    assert 'password=[redacted]' in raw


def test_authorization_header_is_redacted(site):
    site['error'].write_text(
        '2026/11/21 07:10:24 [error] upstream said Authorization: Bearer abcdefgh12345678\n')
    raw = site['m'].read_response(payload(source='error'))['entries'][0]['raw']
    assert 'abcdefgh12345678' not in raw
    assert '[redacted]' in raw


def test_cookie_headers_are_redacted(site):
    site['error'].write_text(
        '2026/11/21 07:10:24 [error] Cookie: session=supersecretvalue\n'
        '2026/11/21 07:10:25 [error] Set-Cookie: token=anothersecret\n')
    entries = site['m'].read_response(payload(source='error'))['entries']
    joined = ' '.join(entry['raw'] for entry in entries)
    assert 'supersecretvalue' not in joined
    assert 'anothersecret' not in joined


def test_tail_returns_cursor_and_new_bytes(site):
    site['access'].write_text(line(path='/one') + '\n')
    first = site['m'].tail_response(payload(source='access'))
    assert first['entries']
    cursor = first['cursor']
    assert cursor.count(':') == 1
    with site['access'].open('a') as handle:
        handle.write(line(path='/two') + '\n')
    second = site['m'].tail_response(payload(source='access', cursor=cursor))
    assert [entry['url'] for entry in second['entries']] == ['/two']


def test_tail_detects_rotation(site):
    site['access'].write_text(line(path='/one') + '\n')
    cursor = site['m'].tail_response(payload(source='access'))['cursor']
    inode, offset = cursor.split(':')
    forged = '%d:%s' % (int(inode) + 1, offset)
    result = site['m'].tail_response(payload(source='access', cursor=forged))
    assert result['rotated'] is True


def test_tail_detects_truncation(site):
    site['access'].write_text(line(path='/one') + '\n' * 4)
    cursor = site['m'].tail_response(payload(source='access'))['cursor']
    site['access'].write_text('')
    result = site['m'].tail_response(payload(source='access', cursor=cursor))
    assert result['rotated'] is True


def test_download_current_file_spools(site):
    site['access'].write_text(line() + '\n')
    result = site['m'].download_response(payload(source='access'))
    assert result['status'] == 'ok'
    assert result['size'] == len(line()) + 1
    assert Path(result['spool']).read_text() == line() + '\n'
    assert result['name'] == 'example.test-access.log'


def test_download_rotated_date(site):
    rotated = site['access'].parent / 'access.log-2026-11-20'
    rotated.write_text('old\n')
    result = site['m'].download_response(payload(source='access',
                                                 date='2026-11-20'))
    assert Path(result['spool']).read_text() == 'old\n'
    assert '2026-11-20' in result['name']


def test_download_invalid_date_rejected(site):
    result = site['m'].handle('download', payload(source='access',
                                                  date='../../etc'))
    assert result['status'] == 'error'
    assert result['code'] == 'date'


def test_download_gzip_is_decompressed(site):
    import gzip
    rotated = site['access'].parent / 'access.log-2026-11-19.gz'
    with gzip.open(rotated, 'wb') as handle:
        handle.write(b'zipped\n')
    result = site['m'].download_response(payload(source='access',
                                                 date='2026-11-19'))
    assert Path(result['spool']).read_text() == 'zipped\n'


def test_download_cap_enforced(site, monkeypatch):
    monkeypatch.setattr(site['m'], 'MAX_DOWNLOAD', 10)
    site['access'].write_text('x' * 50 + '\n')
    result = site['m'].handle('download', payload(source='access'))
    assert result['status'] == 'error'
    assert result['code'] == 'too_large'


def test_missing_source_returns_missing(site, tmp_path):
    (site['conf'] / 'site.conf').write_text(
        'server { server_name example.test; access_log %s main; }\n'
        % site['access'])
    site['error'].unlink()
    result = site['m'].handle('read', payload(source='error'))
    assert result['status'] == 'error'
    assert result['code'] == 'missing'


def test_long_line_is_truncated(site):
    site['access'].write_text('x' * 9000 + '\n')
    entry = site['m'].read_response(payload(source='access'))['entries'][0]
    assert entry['raw'].endswith('…[truncated]')
    assert len(entry['raw']) < 8300


def test_server_name_match_is_exact(site):
    other = _other_tenant(site)
    (site['conf'] / 'other.conf').write_text(
        'server { server_name notexample.test; access_log %s main; }\n' % other)
    assert site['m'].declared_paths('example.test')['access'].endswith(
        '/logs/nginx/access.log')
    # A substring match must not resolve another vhost's directives.
    assert site['m'].declared_paths('ample.test') == {}
    assert site['m'].declared_paths('example.test.evil') == {}
    assert site['m'].declared_paths('notexample.test')['access'] == str(other)


def test_docker_container_matching(monkeypatch, site):
    class Result:
        returncode = 0
        stdout = (b'cloudpanel-node-demo-app-1\tcloudpanel-node-demo\t\n'
                  b'other\totherproj\tx\n')

    monkeypatch.setattr(site['m'].subprocess, 'run',
                        lambda *args, **kwargs: Result())
    assert site['m'].docker_container('node-demo') == 'cloudpanel-node-demo-app-1'
    assert site['m'].docker_container('missing') is None


def test_paths_verb_does_not_expose_the_identity(site):
    result = site['m'].paths_response(payload())
    assert result['status'] == 'ok'
    assert '_identity' not in result['sources']
    assert 'log_kind' not in result['sources']['access']
    assert result['sources']['access']['path'].endswith(
        '/' + SITE_USER + '/logs/nginx/access.log')


def test_unknown_verb_rejected(site):
    result = site['m'].handle('delete', payload())
    assert result['status'] == 'error'
    assert result['code'] == 'verb'


def test_cli_reads_json_from_stdin(site, monkeypatch, capsys):
    site['access'].write_text(line() + '\n')
    monkeypatch.setattr('sys.stdin', __import__('io').StringIO(json.dumps(
        payload(source='access'))))
    assert site['m'].main(['helper', 'read']) == 0
    data = json.loads(capsys.readouterr().out)
    assert data['status'] == 'ok'
    assert data['entries']


# --------------------------------------------------------------------------
# Log format / parser coverage
# --------------------------------------------------------------------------

def test_combined_format_with_request_time(site):
    site['access'].write_text(
        '10.0.0.1 - - [21/Nov/2026:10:00:00 +0300] "POST /api?token=x HTTP/2.0" '
        '201 512 "https://ref.test/" "Mozilla/5.0" "-" 0.128\n')
    entry = site['m'].read_response(payload(source='access'))['entries'][0]
    assert entry['status'] == 201
    assert entry['bytes'] == 512
    assert entry['url'] == '/api'
    assert entry['ts'] == '2026-11-21T07:00:00Z'   # +0300 normalised to UTC
    assert 'token=[redacted]' in entry['raw']
    assert 'ref.test' in entry['raw']


def test_malformed_line_is_kept_as_plain_text(site):
    site['access'].write_text('this is not an access log line\n')
    entry = site['m'].read_response(payload(source='access'))['entries'][0]
    assert entry['level'] == 'info'
    assert entry['status'] is None
    assert entry['ts'] is None
    assert entry['raw'] == 'this is not an access log line'


def test_status_classes_map_to_levels(site):
    site['access'].write_text(
        line(status=204) + '\n' + line(status=304) + '\n'
        + line(status=401) + '\n' + line(status=500) + '\n')
    entries = site['m'].read_response(payload(source='access'))['entries']
    assert [entry['level'] for entry in entries] == ['info', 'info', 'warn', 'error']


def test_error_level_aliases(site):
    site['error'].write_text('2026/11/21 07:10:24 [crit] 1#1: disk\n')
    entry = site['m'].read_response(payload(source='error'))['entries'][0]
    assert entry['level'] == 'error'


def test_notice_level_normalises_to_info(site):
    site['error'].write_text('2026/11/21 07:10:24 [notice] 1#1: reload\n')
    entry = site['m'].read_response(payload(source='error'))['entries'][0]
    assert entry['level'] == 'info'


def test_docker_line_level_detection(site, monkeypatch):
    for body, expected in (('fatal: no db', 'error'), ('request failed', 'error'),
                           ('warning: slow', 'warn'), ('debug trace', 'debug'),
                           ('listening on 3000', 'info')):
        entry = site['m'].parse_docker(
            '2026-11-21T09:13:20.123456789Z ' + body)
        assert entry['level'] == expected, body


def test_docker_read_uses_app_source(site, monkeypatch):
    class Result:
        returncode = 0
        stdout = (b'2026-11-21T09:13:20.000000000Z listening\n'
                  b'2026-11-21T09:13:21.000000000Z error: boom\n')

    monkeypatch.setattr(site['m'].subprocess, 'run',
                        lambda *args, **kwargs: Result())
    sources = site['m'].discover('example.test', SITE_ID)
    sources['app'] = {'kind': 'docker', 'container': 'svc-1'}
    result = site['m'].read_response(payload(source='app'), sources=sources)
    assert [entry['level'] for entry in result['entries']] == ['info', 'error']


def test_json_style_secret_assignment_is_redacted(site):
    site['error'].write_text(
        '2026/11/21 07:10:24 [error] payload {"api_key":"sk_live_123456"}\n')
    raw = site['m'].read_response(payload(source='error'))['entries'][0]['raw']
    assert 'sk_live_123456' not in raw
    assert '[redacted]' in raw


def test_redact_is_idempotent(site):
    once = site['m'].redact('Cookie: a=b\npassword=secret')
    assert site['m'].redact(once) == once
    assert 'secret' not in once


# --------------------------------------------------------------------------
# Path discovery / allow-list
# --------------------------------------------------------------------------

def test_inline_server_block_directives_are_found(site):
    (site['conf'] / 'inline.conf').write_text(
        'server { server_name inline.test; access_log %s main; '
        'error_log %s; }\n' % (site['access'], site['error']))
    found = site['m'].declared_paths('inline.test')
    assert found['access'] == str(site['access'])
    assert found['error'] == str(site['error'])


def test_commented_directive_is_ignored(site):
    (site['conf'] / 'commented.conf').write_text(
        'server {\n'
        '  server_name commented.test;\n'
        '  # access_log /home/ks000/logs/nginx/access.log main;\n'
        '  access_log %s main;\n'
        '}\n' % site['access'])
    assert site['m'].declared_paths('commented.test')['access'] == \
        str(site['access'])


def test_non_canonical_vhost_path_is_rejected(site, tmp_path):
    # The canonical path is authoritative; a directive naming anything else is
    # a configuration error, never a file to read.
    outside = tmp_path / 'outside-access.log'
    outside.write_text('')
    (site['conf'] / 'other.conf').write_text(
        'server { server_name example.test www.example.test; '
        'access_log %s main; }\n' % outside)
    result = site['m'].handle('sources', payload())
    assert result['status'] == 'error'
    assert result['code'] == 'path'


def test_unexpected_filename_is_rejected(site):
    # Only the allow-listed names are ever composed; a file the tenant plants
    # next to the log cannot be named by any verb.
    (site['access'].parent / 'passwd').write_text('root:x:0:0\n')
    identity = site['m'].expected_site('example.test', SITE_ID)
    with pytest.raises(site['m'].ReaderError):
        site['m'].open_log(identity, 'nginx', 'passwd')
    with pytest.raises(site['m'].ReaderError):
        site['m'].open_log(identity, 'nginx', '../../../etc/hostname')


def test_php_source_is_the_canonical_file(site):
    site['php'].write_text('[21-Nov-2026 07:10:24 UTC] PHP Fatal error: x\n')
    entry = site['m'].read_response(payload(source='php'))['entries'][0]
    assert entry['level'] == 'error'


def test_mail_source_discovered_from_site_home(site):
    mail = site['home'] / 'logs' / 'mail'
    mail.mkdir()
    (mail / 'mail.log').write_text('delivered\n')
    found = site['m'].discover('example.test', SITE_ID)
    assert found['mail']['path'] == str(mail / 'mail.log')
    listed = {item['id']: item for item in
              site['m'].sources_response(payload())['sources']}
    assert listed['mail']['available'] is True


def test_rotated_listing_skips_non_dates(site):
    parent = site['access'].parent
    (parent / 'access.log-2026-11-20.gz').write_text('x')
    (parent / 'access.log-archive').write_text('x')
    access = [item for item in site['m'].sources_response(payload())['sources']
              if item['id'] == 'access'][0]
    assert access['rotated'] == ['2026-11-20']


# --------------------------------------------------------------------------
# Adversarial: a tenant that owns its logs directory cannot redirect the read
# --------------------------------------------------------------------------

OTHER_USER = 'ks999999998888777766'
OTHER_EXCERPT = 'node.demo.test 10.9.9.9 GET /secret'


def _other_tenant(site):
    log = add_site(site['home_root'], OTHER_USER, 'other.test',
                   OTHER_EXCERPT + '\n')
    site['accounts'][OTHER_USER] = Account(
        OTHER_USER, site['home_root'] / OTHER_USER)
    return log


def test_cross_tenant_symlink_is_refused(site):
    other = _other_tenant(site)
    site['access'].unlink()
    site['access'].symlink_to(other)
    result = site['m'].handle('read', payload(source='access'))
    assert result['status'] == 'error'
    assert result['code'] in ('path', 'missing')
    assert 'node.demo.test' not in json.dumps(result)
    paths = site['m'].handle('paths', payload())
    assert paths['sources']['access']['path'].endswith(
        '/' + SITE_USER + '/logs/nginx/access.log')


def test_symlinked_log_directory_is_refused(site):
    other = _other_tenant(site)
    nginx_dir = site['access'].parent
    moved = site['home'] / 'logs' / 'nginx-real'
    nginx_dir.rename(moved)
    nginx_dir.symlink_to(other.parent, target_is_directory=True)
    site['access'].unlink()
    site['access'].symlink_to(other)
    result = site['m'].handle('read', payload(source='access'))
    assert result['status'] == 'error'
    assert result['code'] in ('path', 'missing')
    assert 'node.demo.test' not in json.dumps(result)


def test_symlink_to_root_file_is_refused(site):
    site['access'].unlink()
    site['access'].symlink_to('/etc/hostname')
    read = site['m'].handle('read', payload(source='access'))
    assert read['status'] == 'error'
    download = site['m'].handle('download', payload(source='access'))
    assert download['status'] == 'error'
    assert 'spool' not in download


def test_dated_symlink_to_panel_secret_is_refused(site):
    target = site['access'].parent / ('access.log-2026-11-20.gz')
    target.symlink_to('/etc/cloudpanel-control/token')
    result = site['m'].handle('download', payload(source='access',
                                                  date='2026-11-20'))
    assert result['status'] == 'error'
    assert result['code'] in ('path', 'missing')


def test_symlinked_date_variant_is_refused(site):
    target = site['access'].parent / 'access.log-2026-11-19'
    target.symlink_to('/etc/hostname')
    result = site['m'].handle('download', payload(source='access',
                                                  date='2026-11-19'))
    assert result['status'] == 'error'
    assert result['code'] in ('path', 'missing')


def test_hardlinked_log_is_refused(site):
    outside = site['home'] / 'outside.log'
    outside.write_text('private\n')
    site['access'].unlink()
    site['access'].hardlink_to(outside)
    result = site['m'].handle('read', payload(source='access'))
    assert result['status'] == 'error'
    assert result['code'] == 'path'


def test_directory_in_place_of_log_is_refused(site):
    site['access'].unlink()
    site['access'].mkdir()
    result = site['m'].handle('read', payload(source='access'))
    assert result['status'] == 'error'
    assert result['code'] == 'path'


def test_world_writable_log_is_refused(site):
    site['access'].chmod(0o666)
    result = site['m'].handle('read', payload(source='access'))
    assert result['status'] == 'error'
    assert result['code'] == 'path'


def test_foreign_owner_is_refused(site):
    # Same fixtures, different expected uid: the helper must not care that the
    # path looks right, only that the account owns the bytes.
    accounts = site['accounts']
    original = accounts[SITE_USER].pw_uid
    accounts[SITE_USER].pw_uid = original + 4242
    result = site['m'].handle('read', payload(source='access'))
    assert result['status'] == 'error'
    assert result['code'] in ('site', 'path')


def test_replace_after_stat_cannot_redirect_the_read(site, monkeypatch):
    site['access'].write_text(line(path='/original') + '\n')
    helper = site['m']
    original_open = helper.open_log

    def swapping_open(identity, kind, name):
        fd, info = original_open(identity, kind, name)
        # The attacker swaps the name for a symlink after the check.
        target = site['access']
        target.unlink()
        target.symlink_to('/etc/hostname')
        return fd, info

    monkeypatch.setattr(helper, 'open_log', swapping_open)
    result = helper.handle('read', payload(source='access'))
    body = json.dumps(result)
    assert '/original' in body
    assert 'panel' not in body
    assert result['status'] == 'ok'


def test_payload_cannot_supply_a_path(site):
    result = site['m'].handle('read', payload(source='access',
                                              path='/etc/shadow'))
    assert result['status'] == 'ok'
    assert 'root:' not in json.dumps(result)


def test_uuid_site_without_account_fails_closed(site):
    result = site['m'].handle('read', {'hostname': 'example.test',
                                       'site_id': 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee',
                                       'source': 'access'})
    assert result['status'] == 'error'
    assert result['code'] == 'site'


# --------------------------------------------------------------------------
# Windows, cursors, tail
# --------------------------------------------------------------------------

def test_second_page_boundary_has_no_fragment(site, monkeypatch):
    monkeypatch.setattr(site['m'], 'WINDOW', 300)
    for index in range(30):
        with site['access'].open('a') as handle:
            handle.write(line(path='/page-%02d' % index) + '\n')
    first = site['m'].read_response(payload(source='access', lines=3))
    second = site['m'].read_response(payload(source='access', lines=3,
                                             cursor=first['cursor']))
    assert all(entry['status'] == 200 for entry in second['entries'])
    assert all(entry['url'].startswith('/page-') for entry in second['entries'])
    assert second['entries'][-1]['url'] != first['entries'][-1]['url']


def test_single_oversized_line_yields_no_cursor(site, monkeypatch):
    monkeypatch.setattr(site['m'], 'WINDOW', 64)
    site['access'].write_text('y' * 4096)
    result = site['m'].read_response(payload(source='access'))
    assert result['entries'] == []
    assert result['cursor'] is None


def test_tail_does_not_advance_over_partial_line(site):
    site['access'].write_text('partial without newline')
    first = site['m'].tail_response(payload(source='access'))
    assert first['entries'] == []
    with site['access'].open('a') as handle:
        handle.write('\n')
    second = site['m'].tail_response(payload(source='access',
                                             cursor=first['cursor']))
    assert [entry['raw'] for entry in second['entries']] == ['partial without newline']


def test_tail_applies_query_and_level(site):
    site['access'].write_text(line(path='/keep', status=500) + '\n'
                              + line(path='/keep', status=200) + '\n'
                              + line(path='/drop', status=500) + '\n')
    entries = site['m'].tail_response(payload(source='access', q='keep',
                                              level='error'))['entries']
    assert len(entries) == 1
    assert entries[0]['status'] == 500


def test_tail_rejects_malformed_cursor(site):
    result = site['m'].handle('tail', payload(source='access', cursor='1:2:3'))
    assert result['code'] == 'cursor'


# --------------------------------------------------------------------------
# Download spool
# --------------------------------------------------------------------------

def test_spool_directory_is_traversable_by_api_user(site, monkeypatch, tmp_path):
    spool = tmp_path / 'spool2'
    monkeypatch.setattr(site['m'], 'SPOOL_DIR', str(spool))
    monkeypatch.setattr(site['m'], '_spool_owner',
                        lambda: (__import__('os').getuid(),
                                 __import__('os').getgid()))
    path, size = site['m']._spool_copy(iter([b'abc']))
    assert size == 3
    assert Path(path).stat().st_mode & 0o777 == 0o600
    assert spool.stat().st_mode & 0o777 == 0o750


def test_spool_names_are_unique(site, tmp_path, monkeypatch):
    spool = tmp_path / 'spool3'
    monkeypatch.setattr(site['m'], 'SPOOL_DIR', str(spool))
    first, _ = site['m']._spool_copy(iter([b'a']))
    second, _ = site['m']._spool_copy(iter([b'b']))
    assert first != second


def test_download_missing_source_returns_missing(site):
    result = site['m'].handle('download', payload(source='access',
                                                  date='2026-01-01'))
    assert result['status'] == 'error'
    assert result['code'] == 'missing'


def test_missing_payload_object_is_rejected(site):
    assert site['m'].handle('read', None)['code'] == 'payload'
    assert site['m'].handle('read', [])['code'] == 'payload'


def test_unknown_source_is_rejected(site):
    assert site['m'].handle('read', payload(source='../../etc'))['code'] == 'source'


def test_access_log_off_in_a_location_is_skipped(site):
    (site['conf'] / 'off.conf').write_text(
        'server {\n'
        '  location ~* \\.(css|js)$ { access_log off; }\n'
        '  server_name off.test;\n'
        '  access_log %s main;\n'
        '  error_log %s;\n'
        '}\n' % (site['access'], site['error']))
    found = site['m'].declared_paths('off.test')
    assert found['access'] == str(site['access'])
    assert found['error'] == str(site['error'])


def test_vhost_without_file_logs_is_unavailable(site):
    (site['conf'] / 'nolocs.conf').write_text(
        'server { server_name nolocs.test; access_log off; error_log stderr; }\n')
    assert site['m'].declared_paths('nolocs.test') == {'access': None,
                                                       'error': None}


# --------------------------------------------------------------------------
# Redaction parser: brackets, quotes and encoded values must not swallow the
# rest of the line (and must not leave a secret behind).
# --------------------------------------------------------------------------

@pytest.mark.parametrize('text,kept,absent', [
    ('/login?password=SuperSecret123&api_key=AKIA123456&token=tok_abc&next=/x',
     ['api_key=[redacted]', 'token=[redacted]', 'next=/x'],
     ['SuperSecret123', 'AKIA123456', 'tok_abc']),
    ('/a?password=[redacted]&api_key=AKIA99', ['api_key=[redacted]'],
     ['AKIA99']),
    ('{"password": "hunter2", "user": "bob", "api_key":"AKIA1"}',
     ['"user": "bob"'], ['hunter2', 'AKIA1']),
    ('payload={password=\'pa,ss\',token=t}', ['token=[redacted]'], ['pa,ss']),
    ('GET /x?token=a]b&other=1', ['other=1'], ['a]b']),
    ('/x?password=p1;session=2&y=[z]', ['session=2', 'y=[z]'], ['p1']),
    ('body={\'secret\': \'a b\', \'n\': 1}', ["'n': 1"], ['a b']),
    ('form password="unterminated&next=1', ['next=1'], ['unterminated']),
])
def test_redaction_keeps_the_rest_of_the_line(site, text, kept, absent):
    result = site['m'].redact(text)
    assert '[redacted]' in result
    for fragment in kept:
        assert fragment in result, (text, result)
    for secret in absent:
        assert secret not in result, (text, result)


@pytest.mark.parametrize('text', [
    '/x?password=%41%42%43&next=1',
    '/x?token=abc%20def&next=1',
])
def test_redaction_handles_encoded_values(site, text):
    result = site['m'].redact(text)
    assert 'password=[redacted]' in result or 'token=[redacted]' in result
    assert 'next=1' in result


def test_redaction_is_stable_on_a_whole_access_line(site):
    raw = line(path='/go?password=s3cret&api_key=AKIA77&lang=tr', status=302)
    once = site['m'].redact(raw)
    assert once.count('[redacted]') == 2
    assert 'lang=tr' in once
    assert site['m'].redact(once) == once


def test_release_managed_docroot_is_readable(site, monkeypatch):
    # site_helper makes htdocs/<host> root:<site group> 0755 (release model).
    import os as _os
    helper = site['m']
    real = helper.os.lstat

    def fake(owner_gid):
        def lstat(path, *a, **k):
            info = real(path, *a, **k)
            if str(path).endswith('/htdocs/example.test'):
                values = list(info)
                values[4], values[5] = 0, owner_gid
                return _os.stat_result(values)
            return info
        return lstat
    monkeypatch.setattr(helper.os, 'lstat', fake(_os.getgid()))
    assert helper.handle('sources', {'hostname': 'example.test', 'site_id': SITE_ID})['status'] == 'ok'
    monkeypatch.setattr(helper.os, 'lstat', fake(_os.getgid() + 4242))
    result = helper.handle('sources', {'hostname': 'example.test', 'site_id': SITE_ID})
    assert result['status'] == 'error' and result['code'] == 'site'
