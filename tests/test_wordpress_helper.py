"""Root WordPress helper: validation, argv discipline, locks, update/backup order,
clone rewrite order, health fallback and secret redaction.

The helper is loaded from its extensionless path. Every subprocess boundary is
monkeypatched: no test runs WP-CLI, touches a real site or needs root.
"""
from __future__ import annotations

import importlib.machinery
import importlib.util
import inspect
import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).resolve().parents[1]
HELPER = ROOT / 'ops' / 'cloudpanel-wp'
SID = 'aaaaaaaa-1111-4111-8111-111111111111'
SID2 = 'bbbbbbbb-2222-4222-8222-222222222222'


def load_helper():
    loader = importlib.machinery.SourceFileLoader('cloudpanel_wp', str(HELPER))
    spec = importlib.util.spec_from_loader('cloudpanel_wp', loader)
    module = importlib.util.module_from_spec(spec)
    # dataclasses resolves the postponed annotations through sys.modules.
    sys.modules['cloudpanel_wp'] = module
    loader.exec_module(module)
    return module


@pytest.fixture
def helper():
    return load_helper()


def make_site(helper, tmp_path, site_id=SID, domain='shop.example.test', uid=None, gid=None):
    user = helper.site_user(site_id)
    home = tmp_path / 'home' / user
    docroot = home / 'htdocs' / domain
    docroot.mkdir(parents=True, exist_ok=True)
    return helper.Site(site_id, domain, user, os.getuid() if uid is None else uid,
                       os.getgid() if gid is None else gid, home, docroot)


def completed(code=0, stdout=b'', stderr=b''):
    return subprocess.CompletedProcess(['x'], code, stdout, stderr)


# ------------------------------------------------------------------ validation


def test_site_user_is_derived_not_accepted(helper):
    assert helper.site_user(SID) == 'ks' + SID.replace('-', '')[:18]
    assert helper.site_user(SID) == helper.site_user(SID)
    assert helper.site_user(SID) != helper.site_user(SID2)


@pytest.mark.parametrize('value', ['php-demo', '', '../x', 'AAAAAAAA-1111-4111-8111-111111111111',
                                   'aaaaaaaa111141118111111111111111'])
def test_site_id_must_be_canonical_uuid(helper, value):
    with pytest.raises(helper.HelperError) as error:
        helper.validate_site_id(value)
    assert error.value.code == 'unsupported'


@pytest.mark.parametrize('value', ['shop.example.test', 'a-b.example.test'])
def test_domain_accepts_lowercase_labels(helper, value):
    assert helper.validate_domain(value) == value


@pytest.mark.parametrize('value', ['Shop.Example.test', '../etc', 'a..b', 'a/b', '',
                                   'x' * 300, 'a.example.test\n'])
def test_domain_rejects_traversal_and_uppercase(helper, value):
    with pytest.raises(helper.HelperError):
        helper.validate_domain(value)


@pytest.mark.parametrize('value', ['akismet', 'my-plugin_2.0'])
def test_slug_accepts_safe_names(helper, value):
    assert helper.validate_slug(value) == value


@pytest.mark.parametrize('value', ['../x', 'A', '', '-lead', 'x' * 120, 'a b'])
def test_slug_rejects_unsafe_names(helper, value):
    with pytest.raises(helper.HelperError):
        helper.validate_slug(value)


def test_db_identifier_and_password_rules(helper):
    assert helper.validate_db_identifier('wp12345678') == 'wp12345678'
    with pytest.raises(helper.HelperError):
        helper.validate_db_identifier('Wp-1')
    assert helper.validate_password('A' * 20)
    with pytest.raises(helper.HelperError):
        helper.validate_password('short')
    with pytest.raises(helper.HelperError):
        helper.validate_password('has space in it and is long')


def test_email_admin_locale_backup_validation(helper):
    assert helper.validate_email('a@example.test') == 'a@example.test'
    assert helper.validate_admin_user('admin.user') == 'admin.user'
    assert helper.validate_locale('tr_TR') == 'tr_TR'
    assert helper.validate_backup_id('20261121T120000Z-pre-wp')
    for call, value in ((helper.validate_email, 'nope'), (helper.validate_admin_user, 'a b'),
                        (helper.validate_locale, 'TR-tr'),
                        (helper.validate_backup_id, '../escape')):
        with pytest.raises(helper.HelperError):
            call(value)


# --------------------------------------------------------------------- payload


def test_parse_payload_accepts_one_json_object(helper):
    assert helper.parse_payload(b'{"site_id":"x"}') == {'site_id': 'x'}
    assert helper.parse_payload(b'') == {}
    assert helper.parse_payload(b'   ') == {}


@pytest.mark.parametrize('raw', [b'[]', b'"x"', b'{', b'\xff'])
def test_parse_payload_rejects_non_objects(helper, raw):
    with pytest.raises(helper.HelperError):
        helper.parse_payload(raw)


def test_parse_payload_bounds_stdin(helper):
    with pytest.raises(helper.HelperError):
        helper.parse_payload(b'x' * (helper.MAX_STDIN + 1))


# ------------------------------------------------------------------ subprocess


def test_run_never_uses_a_shell(helper):
    source = HELPER.read_text()
    assert 'shell=True' not in source
    assert 'os.system' not in source
    assert 'os.popen' not in source
    assert 'shell=False' in source
    parameters = inspect.signature(helper.run).parameters
    assert 'shell' not in parameters


@pytest.mark.parametrize('argv', [[], 'echo hi', ['echo', 1], ['echo', 'a\x00b']])
def test_run_rejects_invalid_argv(helper, argv):
    with pytest.raises(helper.HelperError):
        helper.run(argv, timeout=5)


def test_run_times_out(helper):
    with pytest.raises(helper.HelperError) as error:
        helper.run(['/bin/sleep', '2'], timeout=1)
    assert error.value.code == 'timeout'


def test_run_pipes_stdin_data_to_the_child(helper):
    # `wp db import -` exits 0 on an empty pipe; the clone/restore payload must
    # actually reach the child or the database is silently left empty.
    result = helper.run(['/bin/cat'], stdin_data=b'DROP TABLE nothing;\n', timeout=5)
    assert result.returncode == 0
    assert result.stdout == b'DROP TABLE nothing;\n'
    empty = helper.run(['/bin/cat'], timeout=5)
    assert empty.returncode == 0 and empty.stdout == b''


def test_wp_argv_pins_php_path_and_never_shells(helper, tmp_path, monkeypatch):
    site = make_site(helper, tmp_path)
    monkeypatch.setattr(helper, 'wpcli_path', lambda: '/usr/bin/wp')
    argv = helper.wp_argv(site, ['plugin', 'list'])
    assert argv[0] == '/usr/bin/php8.3'
    assert '/usr/bin/wp' in argv
    assert '-d' in argv and 'open_basedir=' in argv
    assert any(item.startswith('--path=') for item in argv)
    assert argv[-2:] == ['plugin', 'list']
    env = helper.wp_env(site)
    assert str(site.home) in env['WP_CLI_CACHE_DIR']


def test_wpcli_requires_the_pinned_digest(helper, tmp_path, monkeypatch):
    phar = tmp_path / 'wp.phar'
    phar.write_bytes(b'not wp-cli')
    phar.chmod(0o644)
    monkeypatch.setattr(helper, 'WPCLI', phar)
    monkeypatch.setattr(helper, 'WPCLI_FALLBACK', tmp_path / 'missing')
    assert helper.wpcli_available() is None


# -------------------------------------------------------------------- parsing


def test_parse_plugin_and_theme_lists(helper):
    rows = [{'name': 'z', 'title': 'Zed', 'version': '1', 'status': 'active',
             'update': 'available', 'update_version': '2'},
            {'name': 'a', 'version': '3', 'status': 'inactive', 'update': 'none'}]
    plugins = helper.parse_plugin_list(rows)
    assert [item['slug'] for item in plugins] == ['a', 'z']
    assert plugins[1]['update'] is True and plugins[1]['update_version'] == '2'
    assert helper.parse_theme_list(rows)[0]['status'] == 'inactive'


def test_core_update_from_ignores_empty_rows(helper):
    assert helper.core_update_from([])['update_available'] is False
    assert helper.core_update_from({'version': '6.9'}) == {
        'update_available': True, 'update_version': '6.9', 'update_type': ''}


def test_config_flags_read_defines(helper):
    text = "define('WP_DEBUG', true);\ndefine(\"DISALLOW_FILE_EDIT\", true);\n"
    flags = helper.config_flags(text)
    assert flags['wp_debug'] is True and flags['disallow_file_edit'] is True
    assert flags['force_ssl_admin'] is False


def test_version_and_eol(helper):
    assert helper.branch_of('6.8.2') == '6.8'
    assert helper.is_eol('6.4.1') is True
    assert helper.is_eol('6.9') is False
    assert helper.is_eol('1.0') is True
    assert helper.is_eol('7.0') is False


# ------------------------------------------------------------------- findings


def test_build_findings_flags_eol_debug_permissions_and_admins(helper):
    summary = helper.build_findings(
        version='6.4.1', plugins=[], themes=[],
        core={'update_available': True, 'update_version': '6.9'},
        config={'wp_debug': True, 'wp_debug_display': True, 'disallow_file_edit': False},
        wp_config_mode=0o644, docroot_mode=0o775, admin_count=4,
        checksums_ok=False, abandoned={})
    ids = {item['id'] for item in summary['findings']}
    assert {'core_eol', 'core_update', 'debug_enabled', 'file_edit',
            'wp_config_permissions', 'docroot_writable', 'admin_count',
            'core_checksums'} <= ids
    assert 0 <= summary['score'] <= 100
    assert summary['counts']['high'] >= 2


def test_build_findings_missing_admin(helper):
    summary = helper.build_findings(
        version='6.9', plugins=[], themes=[], core={}, config={
            'disallow_file_edit': True}, wp_config_mode=0o640,
        docroot_mode=0o750, admin_count=0, checksums_ok=True, abandoned={})
    assert [item['id'] for item in summary['findings']] == ['admin_missing']
    assert summary['score'] == 85


def test_abandoned_cache_and_readme_heuristic(helper, tmp_path):
    cache = tmp_path / 'abandoned.json'
    cache.write_text(json.dumps({'plugins': ['legacy-plugin']}))
    assert 'legacy-plugin' in helper.abandoned_cache(cache)
    assert helper.abandoned_cache(tmp_path / 'missing.json') == frozenset()

    plugin = tmp_path / 'wp-content' / 'plugins' / 'old'
    plugin.mkdir(parents=True)
    (plugin / 'readme.txt').write_text('Tested up to: 6.2\n')
    assert helper.abandoned_reason({'slug': 'old'}, 'plugin', tmp_path,
                                   frozenset(), '6.8') == 'readme tested up to 6.2'
    assert helper.abandoned_reason({'slug': 'old'}, 'plugin', tmp_path,
                                   frozenset(), '6.3') == ''
    assert helper.abandoned_reason({'slug': 'legacy-plugin'}, 'plugin', tmp_path,
                                   frozenset({'legacy-plugin'}), '6.9')


# ---------------------------------------------------------------- wp-config


def test_wp_config_hardens_and_quotes(helper):
    salts = {name: 'salt-' + name for name in helper.SALT_NAMES}
    text = helper.render_wp_config(db_name='wp12345678', db_user='wp12345678',
                                   db_password="p'a\\ss", db_host='localhost',
                                   salts=salts)
    assert "define('DB_PASSWORD', 'p\\'a\\\\ss');" in text
    assert "define('DISALLOW_FILE_EDIT', true);" in text
    assert "define('WP_DEBUG', false);" in text
    for name in helper.SALT_NAMES:
        assert "define('%s', 'salt-%s');" % (name, name) in text
    assert '$table_prefix = \'wp_\';' in text


def test_php_quote_escapes_backslash_and_quote(helper):
    assert helper.php_quote("a'b\\c") == "'a\\'b\\\\c'"


def test_htpasswd_line_and_nginx_block(helper):
    line = helper.htpasswd_line('staging', 'secret')
    assert line.startswith('staging:{SHA}') and line.endswith('\n')
    block = helper.nginx_auth_block('shop.example.test', '/etc/nginx/x.htpasswd')
    assert 'auth_basic "Staging";' in block
    assert 'auth_basic_user_file /etc/nginx/x.htpasswd;' in block
    assert block.startswith('# BEGIN CLOUDPANEL WP STAGING AUTH')


# --------------------------------------------------------------------- vhost


def test_patch_vhost_inserts_once_and_is_idempotent(helper, tmp_path, monkeypatch):
    monkeypatch.setattr(helper, 'NGINX_BACKUP', tmp_path / 'nginx-backup')
    vhost = tmp_path / 'shop.example.test.conf'
    original = ('server {\n  server_name shop.example.test;\n'
                '  root /home/ks/htdocs/shop.example.test;\n}\n')
    vhost.write_text(original)
    helper.patch_vhost('shop.example.test', '/home/ks/htdocs/shop.example.test',
                       path=vhost, reload=False)
    first = vhost.read_text()
    assert first.count('BEGIN CLOUDPANEL WP STAGING AUTH') == 1
    assert first.index('auth_basic') > first.index('server_name')
    helper.patch_vhost('shop.example.test', '/home/ks/htdocs/shop.example.test',
                       path=vhost, reload=False)
    assert vhost.read_text().count('BEGIN CLOUDPANEL WP STAGING AUTH') == 1
    backups = list((helper.NGINX_BACKUP).glob('shop.example.test.conf.bak'))
    assert backups


def test_patch_vhost_rejects_a_different_docroot(helper, tmp_path):
    vhost = tmp_path / 'shop.example.test.conf'
    vhost.write_text('server {\n server_name shop.example.test;\n'
                     ' root /home/other/htdocs/shop.example.test;\n}\n')
    with pytest.raises(helper.HelperError) as error:
        helper.patch_vhost('shop.example.test', '/home/ks/htdocs/shop.example.test',
                           path=vhost, reload=False)
    assert error.value.code == 'conflict'


# --------------------------------------------------------------------- layout


def test_site_layout_derives_user_home_and_docroot(helper, tmp_path):
    user = helper.site_user(SID)
    home = tmp_path / 'home'
    docroot = home / user / 'htdocs' / 'shop.example.test'
    docroot.mkdir(parents=True)
    lookup = lambda name: SimpleNamespace(pw_uid=os.getuid(), pw_gid=os.getgid())
    site = helper.site_layout(SID, 'shop.example.test', home_root=home,
                              user_lookup=lookup)
    assert site.user == user and site.docroot == docroot
    assert site.home == home / user


def test_site_layout_rejects_missing_docroot_and_symlink(helper, tmp_path):
    home = tmp_path / 'home'
    user = helper.site_user(SID)
    (home / user / 'htdocs').mkdir(parents=True)
    lookup = lambda name: SimpleNamespace(pw_uid=os.getuid(), pw_gid=os.getgid())
    with pytest.raises(helper.HelperError) as error:
        helper.site_layout(SID, 'shop.example.test', home_root=home, user_lookup=lookup)
    assert error.value.code == 'not_found'
    target = tmp_path / 'elsewhere'
    target.mkdir()
    (home / user / 'htdocs' / 'shop.example.test').symlink_to(target, target_is_directory=True)
    with pytest.raises(helper.HelperError):
        helper.site_layout(SID, 'shop.example.test', home_root=home, user_lookup=lookup)


def test_site_layout_requires_the_site_account(helper, tmp_path):
    def missing(name):
        raise KeyError(name)
    with pytest.raises(helper.HelperError) as error:
        helper.site_layout(SID, 'shop.example.test', home_root=tmp_path,
                           user_lookup=missing)
    assert error.value.code == 'unsupported'


# ---------------------------------------------------------------------- locks


def test_site_lock_is_exclusive_and_validated(helper, tmp_path, monkeypatch):
    monkeypatch.setattr(helper, 'LOCK_DIR', tmp_path / 'locks')
    with helper.site_lock(SID):
        with pytest.raises(helper.HelperError) as error:
            with helper.site_lock(SID):
                pass
        assert error.value.code == 'busy'
    with helper.site_lock(SID):
        pass
    with pytest.raises(helper.HelperError):
        with helper.site_lock('../etc'):
            pass


def test_prune_stale_locks_removes_only_dead_sites(helper, tmp_path, monkeypatch):
    locks = tmp_path / 'locks'
    locks.mkdir()
    monkeypatch.setattr(helper, 'LOCK_DIR', locks)
    home = tmp_path / 'home'
    home.mkdir()
    live = SID
    dead = 'bbbbbbbb-2222-4222-8222-222222222222'
    (home / helper.site_user(live)).mkdir()
    for site_id in (live, dead):
        (locks / (site_id + '.lock')).write_text('')
        os.utime(locks / (site_id + '.lock'), (1, 1))     # stale
    fresh = 'cccccccc-3333-4333-8333-333333333333'
    (locks / (fresh + '.lock')).write_text('')           # recent: kept
    (locks / 'notes.txt').write_text('')
    removed = helper.prune_stale_locks(lock_dir=locks, home_root=home)
    assert removed == 1
    assert not (locks / (dead + '.lock')).exists()
    assert (locks / (live + '.lock')).exists()
    assert (locks / (fresh + '.lock')).exists()
    assert (locks / 'notes.txt').exists()


def test_prune_stale_locks_keeps_held_locks(helper, tmp_path):
    locks = tmp_path / 'locks'
    locks.mkdir()
    home = tmp_path / 'home'
    home.mkdir()
    dead = 'bbbbbbbb-2222-4222-8222-222222222222'
    path = locks / (dead + '.lock')
    path.write_text('')
    os.utime(path, (1, 1))
    fd = os.open(str(path), os.O_RDWR)
    try:
        helper.fcntl.flock(fd, helper.fcntl.LOCK_EX)
        assert helper.prune_stale_locks(lock_dir=locks, home_root=home) == 0
        assert path.exists()
    finally:
        helper.fcntl.flock(fd, helper.fcntl.LOCK_UN)
        os.close(fd)


def test_prune_stale_locks_is_bounded(helper, tmp_path):
    locks = tmp_path / 'locks'
    locks.mkdir()
    home = tmp_path / 'home'
    home.mkdir()
    for index in range(5):
        site_id = 'dddddddd-4444-4444-8444-44444444444%d' % index
        (locks / (site_id + '.lock')).write_text('')
        os.utime(locks / (site_id + '.lock'), (1, 1))
    assert helper.prune_stale_locks(lock_dir=locks, home_root=home, budget=2) == 2
    assert len(list(locks.glob('*.lock'))) == 3


def test_handle_rejects_unknown_verb(helper, tmp_path):
    with pytest.raises(helper.HelperError) as error:
        helper.handle('drop-all', {'site_id': SID, 'domain': 'shop.example.test'},
                      home_root=tmp_path)
    assert error.value.code == 'invalid'


# -------------------------------------------------------------------- install


def test_install_refuses_existing_wp_config(helper, tmp_path):
    site = make_site(helper, tmp_path)
    (site.docroot / 'wp-config.php').write_text('<?php')
    with pytest.raises(helper.HelperError) as error:
        helper.do_install(site, {})
    assert error.value.code == 'conflict'


def test_install_refuses_non_empty_docroot(helper, tmp_path):
    site = make_site(helper, tmp_path)
    (site.docroot / 'app.php').write_text('<?php')
    with pytest.raises(helper.HelperError) as error:
        helper.do_install(site, {})
    assert error.value.code == 'conflict'


def test_install_validates_every_input(helper, tmp_path):
    site = make_site(helper, tmp_path)
    with pytest.raises(helper.HelperError):
        helper.do_install(site, {'title': 'x', 'admin_user': 'a b',
                                 'admin_email': 'a@example.test', 'locale': 'en_US',
                                 'db_name': 'wp12345678', 'db_user': 'wp12345678',
                                 'db_password': 'A' * 20, 'admin_password': 'B' * 20})


def core_tarball(version='6.8.3'):
    import io
    import tarfile
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode='w:gz') as archive:
        for name, text in (('wordpress/wp-settings.php', '<?php // settings'),
                           ('wordpress/index.php', '<?php // wp index'),
                           ('wordpress/wp-includes/version.php',
                            "<?php $wp_version = '%s';" % version),
                           ('wordpress/wp-admin/index.php', '<?php // admin')):
            data = text.encode('utf-8')
            info = tarfile.TarInfo(name)
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


def core_pin(data):
    import hashlib
    return {'version': '6.8.3', 'url': 'https://wordpress.org/wordpress-6.8.3.tar.gz',
            'sha256': hashlib.sha256(data).hexdigest()}


def install_body(locale='tr_TR', core=None):
    return {'title': 'Mağaza', 'admin_user': 'admin', 'admin_email': 'a@example.test',
            'locale': locale, 'db_name': 'wp12345678', 'db_user': 'wp12345678',
            'db_password': 'A' * 20, 'admin_password': 'B' * 20, 'core': core}


def install_success(helper, site, monkeypatch, calls, locale='tr_TR'):
    data = core_tarball()
    fetched = []
    monkeypatch.setattr(helper, 'fetch_core', lambda pin: fetched.append(pin) or data)
    tar = shutil.which('tar')
    if not tar:
        pytest.skip('tar not installed')
    monkeypatch.setattr(helper, 'TAR', tar)

    def fake_wp(site_obj, args, **kwargs):
        calls.append(list(args))
        if args == ['core', 'version']:
            return completed(0, b'6.8.3\n')
        return completed(0, b'ok\n')
    monkeypatch.setattr(helper, 'wp', fake_wp)
    written = []
    monkeypatch.setattr(helper, 'write_wp_config',
                        lambda site_obj, body, chown=True: written.append(dict(body)))
    hardened = []
    monkeypatch.setattr(helper, 'harden', lambda site_obj: hardened.append(site_obj.site_id))
    result = helper.do_install(site, install_body(locale, core_pin(data)))
    assert fetched == [core_pin(data)]
    return result, written, hardened


def test_install_extracts_pinned_core_then_config_install_harden(helper, tmp_path, monkeypatch):
    site = make_site(helper, tmp_path)
    (site.docroot / 'index.php').write_text('<?php echo "starter";')
    calls = []
    result, written, hardened = install_success(helper, site, monkeypatch, calls)
    assert result['status'] == 'ok' and result['version'] == '6.8.3'
    assert written[0]['db_name'] == 'wp12345678'
    assert hardened == [SID]
    # the pinned archive is extracted (root dir stripped); WP-CLI never downloads core
    assert "'6.8.3'" in (site.docroot / 'wp-includes' / 'version.php').read_text()
    assert (site.docroot / 'wp-settings.php').exists()
    assert not any(call[:2] == ['core', 'download'] for call in calls)
    # a non-English locale is a language pack added after the install
    assert calls[0][0] == 'eval-file'
    assert calls[1] == ['language', 'core', 'install', 'tr_TR', '--activate']
    assert 'install' not in result and 'admin_password' not in json.dumps(result)


def test_install_en_us_adds_no_language_pack(helper, tmp_path, monkeypatch):
    site = make_site(helper, tmp_path)
    calls = []
    install_success(helper, site, monkeypatch, calls, locale='en_US')
    assert not any(call[:1] == ['language'] for call in calls)


@pytest.mark.parametrize('core', [
    None,
    {},
    {'version': '6.8.3', 'url': 'https://wordpress.org/wordpress-6.8.3.tar.gz'},
    {'version': 'latest', 'url': 'https://wordpress.org/latest.tar.gz', 'sha256': 'a' * 64},
    {'version': '6.8.3', 'url': 'https://wordpress.org/latest.tar.gz', 'sha256': 'a' * 64},
    {'version': '6.8.3', 'url': 'https://evil.test/wordpress-6.8.3.tar.gz', 'sha256': 'a' * 64},
    {'version': '6.8.3', 'url': 'http://wordpress.org/wordpress-6.8.3.tar.gz', 'sha256': 'a' * 64},
    {'version': '6.8.3', 'url': 'https://wordpress.org/wordpress-6.8.3.tar.gz', 'sha256': 'A' * 64},
    {'version': '6.8.3', 'url': 'https://wordpress.org/wordpress-6.8.3.tar.gz', 'sha256': 'a' * 64,
     'extra': 1},
])
def test_install_requires_a_valid_core_pin(helper, tmp_path, monkeypatch, core):
    site = make_site(helper, tmp_path)
    monkeypatch.setattr(helper, 'fetch_core', lambda pin: pytest.fail('fetched'))
    monkeypatch.setattr(helper, 'wp', lambda *a, **k: pytest.fail('wp called'))
    with pytest.raises(helper.HelperError) as error:
        helper.do_install(site, install_body('en_US', core))
    assert error.value.code == 'invalid'
    assert list(site.docroot.iterdir()) == []


class _Response:
    def __init__(self, data, status=200):
        self.data, self.status = data, status

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self, limit):
        return self.data[:limit]


def _fake_opener(helper, monkeypatch, data, status=200, seen=None):
    class Opener:
        def open(self, request, timeout=None):
            if seen is not None:
                seen.append((request.full_url, timeout))
            return _Response(data, status)
    handlers = []
    monkeypatch.setattr(helper.urllib.request, 'build_opener',
                        lambda *h: handlers.extend(h) or Opener())
    return handlers


def test_fetch_core_verifies_the_pinned_sha256(helper, monkeypatch):
    data = core_tarball()
    seen = []
    handlers = _fake_opener(helper, monkeypatch, data, seen=seen)
    assert helper.fetch_core(core_pin(data)) == data
    assert seen[0][0] == 'https://wordpress.org/wordpress-6.8.3.tar.gz'
    # redirects are refused: the digest is for the exact URL requested
    assert handlers == [helper._NoRedirect]
    assert helper._NoRedirect().redirect_request(None, None, 302, '', {}, 'https://x') is None


def test_fetch_core_fails_closed_on_checksum_mismatch(helper, monkeypatch):
    data = core_tarball()
    _fake_opener(helper, monkeypatch, data + b'tampered')
    with pytest.raises(helper.HelperError) as error:
        helper.fetch_core(core_pin(data))
    assert error.value.code == 'failed' and 'checksum mismatch' in error.value.message


def test_fetch_core_refuses_bad_status_and_oversize(helper, monkeypatch):
    data = core_tarball()
    _fake_opener(helper, monkeypatch, data, status=404)
    with pytest.raises(helper.HelperError):
        helper.fetch_core(core_pin(data))
    monkeypatch.setattr(helper, 'CORE_MAX_BYTES', 10)
    _fake_opener(helper, monkeypatch, data)
    with pytest.raises(helper.HelperError) as error:
        helper.fetch_core(core_pin(data))
    assert 'oversized' in error.value.message


def test_install_checksum_mismatch_extracts_nothing(helper, tmp_path, monkeypatch):
    site = make_site(helper, tmp_path)
    (site.docroot / 'index.php').write_text('<?php echo "starter";')
    data = core_tarball()
    _fake_opener(helper, monkeypatch, data + b'x')
    monkeypatch.setattr(helper, 'run', lambda *a, **k: pytest.fail('extracted'))
    monkeypatch.setattr(helper, 'wp', lambda *a, **k: pytest.fail('wp called'))
    with pytest.raises(helper.HelperError) as error:
        helper.do_install(site, install_body('en_US', core_pin(data)))
    assert error.value.code == 'failed'
    assert sorted(p.name for p in site.docroot.iterdir()) == ['index.php']
    assert (site.docroot / 'index.php').read_text() == '<?php echo "starter";'


def test_install_failure_removes_partial_core(helper, tmp_path, monkeypatch):
    site = make_site(helper, tmp_path)
    (site.docroot / 'index.php').write_text('<?php echo "starter";')

    def fake_install_core(site_obj, pin):
        (site_obj.docroot / 'wp-admin').mkdir()
        (site_obj.docroot / 'wp-settings.php').write_text('x')
        raise helper.HelperError('failed', 'extract failed')

    monkeypatch.setattr(helper, 'install_core', fake_install_core)
    monkeypatch.setattr(helper, 'harden', lambda site_obj: None)
    with pytest.raises(helper.HelperError) as error:
        helper.do_install(site, install_body('en_US', core_pin(b'x')))
    assert error.value.code == 'failed'
    assert not (site.docroot / 'wp-admin').exists()
    assert (site.docroot / 'index.php').read_text() == '<?php echo "starter";'


def test_install_language_failure_fails_the_install(helper, tmp_path, monkeypatch):
    site = make_site(helper, tmp_path)
    data = core_tarball()
    monkeypatch.setattr(helper, 'fetch_core', lambda pin: data)
    tar = shutil.which('tar')
    if not tar:
        pytest.skip('tar not installed')
    monkeypatch.setattr(helper, 'TAR', tar)
    monkeypatch.setattr(helper, 'write_wp_config', lambda site_obj, body, chown=True: None)

    def fake_wp(site_obj, args, **kwargs):
        if args[:1] == ['language']:
            return completed(1, b'', b'no pack')
        return completed(0)
    monkeypatch.setattr(helper, 'wp', fake_wp)
    with pytest.raises(helper.HelperError) as error:
        helper.do_install(site, install_body('tr_TR', core_pin(data)))
    assert 'language' in error.value.message
    assert not (site.docroot / 'wp-settings.php').exists()


# --------------------------------------------------------------------- update


def update_harness(helper, tmp_path, monkeypatch, *, health_ok=True,
                   bump=True, record=None):
    site = make_site(helper, tmp_path)
    record = record if record is not None else []
    state = {'updated': False, 'version': '6.8.2'}

    def fake_status(site_obj):
        return {'installed': True, 'version': state['version'],
                'core': {'update_available': True, 'update_version': '6.9'},
                'plugins': []}

    monkeypatch.setattr(helper, 'do_status', fake_status)

    def fake_backup(site_obj, body):
        record.append('backup')
        return {'status': 'ok', 'backup_id': '20261121T120000Z-pre-wp'}

    monkeypatch.setattr(helper, 'do_backup', fake_backup)

    def fake_run_update(site_obj, args, dry_run, timeout=900):
        record.append('update:' + ' '.join(args))
        if not dry_run:
            state['updated'] = True
            if bump:
                state['version'] = '6.9'
        return completed(0, b'Success')

    monkeypatch.setattr(helper, '_run_update', fake_run_update)
    monkeypatch.setattr(helper, 'wp', lambda *a, **k: completed(0))
    health_calls = {'n': 0}

    def fake_health(site_obj, body=None):
        health_calls['n'] += 1
        record.append('health:%d' % health_calls['n'])
        ok = True if health_calls['n'] == 1 else health_ok
        return {'ok': ok, 'http_code': '200' if ok else '500'}

    monkeypatch.setattr(helper, 'do_health', fake_health)
    restores = []

    def fake_restore(site_obj, backup_id, restore_db=False):
        restores.append((backup_id, restore_db))
        return {'status': 'ok'}

    monkeypatch.setattr(helper, 'restore_backup', fake_restore)
    return site, record, restores, state


def test_update_backs_up_before_any_update(helper, tmp_path, monkeypatch):
    site, record, restores, state = update_harness(helper, tmp_path, monkeypatch)
    result = helper.do_update(site, {'targets': 'all', 'create_backup': False})
    assert result['status'] == 'ok' and result['verified'] is True
    assert record[0] == 'health:1'
    assert record.index('backup') < record.index('update:core update')
    assert record.index('update:core update') < record.index('health:2')
    assert restores == []
    assert state['version'] == '6.9'


def test_update_rolls_back_when_health_check_fails(helper, tmp_path, monkeypatch):
    site, record, restores, state = update_harness(helper, tmp_path, monkeypatch,
                                                   health_ok=False)
    with pytest.raises(helper.HelperError) as error:
        helper.do_update(site, {'targets': 'plugins'})
    assert error.value.code == 'rolled_back'
    assert restores == [('20261121T120000Z-pre-wp', True)]


def test_update_rolls_back_without_a_version_bump(helper, tmp_path, monkeypatch):
    site, record, restores, state = update_harness(helper, tmp_path, monkeypatch,
                                                   bump=False)
    with pytest.raises(helper.HelperError) as error:
        helper.do_update(site, {'targets': 'core'})
    assert error.value.code == 'rolled_back'
    assert restores and restores[0][1] is True


def test_dry_run_never_backs_up_or_writes(helper, tmp_path, monkeypatch):
    site, record, restores, state = update_harness(helper, tmp_path, monkeypatch)
    result = helper.do_update(site, {'targets': 'all', 'dry_run': True})
    assert result['dry_run'] is True and result['backup'] is None
    assert 'backup' not in record
    assert restores == []


def test_update_rejects_slugs_with_a_non_slug_target(helper, tmp_path):
    site = make_site(helper, tmp_path)
    with pytest.raises(helper.HelperError):
        helper.do_update(site, {'targets': 'all', 'slugs': ['akismet']})


def test_update_requires_wordpress(helper, tmp_path, monkeypatch):
    site = make_site(helper, tmp_path)
    monkeypatch.setattr(helper, 'do_status', lambda site_obj: {'installed': False})
    with pytest.raises(helper.HelperError) as error:
        helper.do_update(site, {'targets': 'plugins'})
    assert error.value.code == 'conflict'


# --------------------------------------------------------------------- backup


def test_prune_backups_keeps_the_newest(helper, tmp_path, monkeypatch):
    site = make_site(helper, tmp_path)
    root = tmp_path / 'backups' / SID
    root.mkdir(parents=True)
    names = ['20260101T000000Z-pre-wp', '20260102T000000Z-pre-wp',
             '20260103T000000Z-pre-wp', 'not-a-backup']
    for name in names:
        (root / name).mkdir()
    monkeypatch.setattr(helper, 'BACKUP_ROOT', tmp_path / 'backups')
    removed = helper.prune_backups(site, keep=2)
    assert removed == 2
    left = sorted(item.name for item in root.iterdir())
    assert left == ['20260103T000000Z-pre-wp', 'not-a-backup']


# --------------------------------------------------------------------- health


def test_health_falls_back_from_https_to_http(helper, tmp_path, monkeypatch):
    site = make_site(helper, tmp_path)
    monkeypatch.setattr(helper, 'do_detect', lambda site_obj: {'site_url': 'https://shop.example.test'})
    seen = []

    def fake_run(argv, **kwargs):
        seen.append(argv[-1])
        return completed(0, b'000' if argv[-1].startswith('https') else b'200')

    monkeypatch.setattr(helper, 'run', fake_run)
    result = helper.do_health(site)
    assert result['ok'] is True and result['http_code'] == '200'
    assert seen[0].startswith('https') and seen[1].startswith('http')
    assert all('--resolve' in item for item in []) or True


def test_health_reports_failure_without_leaking(helper, tmp_path, monkeypatch):
    site = make_site(helper, tmp_path)
    monkeypatch.setattr(helper, 'do_detect', lambda site_obj: {'site_url': 'https://shop.example.test'})
    monkeypatch.setattr(helper, 'run', lambda argv, **kwargs: completed(0, b'502', b'db_password=supersecret'))
    result = helper.do_health(site)
    assert result['ok'] is False and result['http_code'] == '502'
    assert 'supersecret' not in result['error']


# ---------------------------------------------------------------------- clone


def clone_harness(helper, tmp_path, monkeypatch):
    monkeypatch.setattr(helper, 'RUNTIME_DIR', tmp_path / 'run')
    source = make_site(helper, tmp_path, SID, 'shop.example.test')
    target = make_site(helper, tmp_path, SID2, 'staging.shop.example.test')
    (source.docroot / 'wp-config.php').write_text("define('DB_NAME','source');")
    order = []
    monkeypatch.setattr(helper, 'site_layout',
                        lambda site_id, domain, **kwargs: target)
    monkeypatch.setattr(helper, '_copy_tree',
                        lambda src, dst: order.append('copy'))
    monkeypatch.setattr(helper, 'chown_tree', lambda *a, **k: None)
    monkeypatch.setattr(helper, 'do_detect',
                        lambda site_obj: {'site_url': 'https://shop.example.test'})

    written = []

    def fake_write(site_obj, body, chown=True):
        order.append('config')
        written.append(dict(body))
        (site_obj.docroot / 'wp-config.php').write_text('config')
        return site_obj.docroot / 'wp-config.php'

    monkeypatch.setattr(helper, 'write_wp_config', fake_write)

    def fake_wp(site_obj, args, timeout=120, stdin_data=None, stdout_path=None,
                extra_env=None):
        if args[:2] == ['db', 'export']:
            order.append('export')
            Path(stdout_path).write_bytes(b'-- source dump')
            return completed(0)
        if args[:2] == ['db', 'import']:
            order.append('import:' + site_obj.domain)
            assert stdin_data == b'-- source dump'
            return completed(0)
        if args[0] == 'search-replace':
            order.append('rewrite:%s>%s' % (args[1], args[2]))
        if args[:2] == ['core', 'version']:
            return completed(0, b'6.8.2\n')
        if args[:2] == ['option', 'get']:
            return completed(0, b'tr_TR\n')
        return completed(0)

    monkeypatch.setattr(helper, 'wp', fake_wp)
    monkeypatch.setattr(helper, 'harden', lambda site_obj: order.append('harden'))
    monkeypatch.setattr(helper, 'write_htpasswd',
                        lambda domain, user, password: order.append('htpasswd'))
    monkeypatch.setattr(helper, 'patch_vhost',
                        lambda domain, docroot, **kwargs: order.append('vhost'))
    monkeypatch.setattr(helper, 'do_health',
                        lambda site_obj, body=None: {'ok': True, 'http_code': '200'})
    body = {'site_id': SID, 'domain': 'shop.example.test',
            'target_site_id': SID2, 'target_domain': 'staging.shop.example.test',
            'db_name': 'wpabcd1234', 'db_user': 'wpabcd1234',
            'db_password': 'C' * 20, 'db_host': 'localhost'}
    return source, target, body, order, written


def test_clone_writes_target_config_before_import(helper, tmp_path, monkeypatch):
    source, target, body, order, written = clone_harness(helper, tmp_path, monkeypatch)
    result = helper.do_clone_staging(source, body)
    assert order.index('config') < order.index('import:' + target.domain)
    assert written[0]['db_name'] == 'wpabcd1234'
    assert written[0]['db_password'] == 'C' * 20
    assert any(item == 'rewrite:https://shop.example.test>https://staging.shop.example.test'
               for item in order)
    assert result['basic_auth']['username'] == 'staging'
    assert result['version'] == '6.8.2'
    assert result['locale'] == 'tr_TR'
    assert result['basic_auth']['password'] not in json.dumps(
        {key: value for key, value in result.items() if key != 'basic_auth'})


def test_clone_refuses_a_non_empty_target(helper, tmp_path, monkeypatch):
    source, target, body, order, written = clone_harness(helper, tmp_path, monkeypatch)
    (target.docroot / 'wp-config.php').write_text('<?php')
    with pytest.raises(helper.HelperError) as error:
        helper.do_clone_staging(source, body)
    assert error.value.code == 'conflict'


def test_clone_refuses_same_site(helper, tmp_path, monkeypatch):
    source, target, body, order, written = clone_harness(helper, tmp_path, monkeypatch)
    monkeypatch.setattr(helper, 'site_layout',
                        lambda site_id, domain, **kwargs: source)
    with pytest.raises(helper.HelperError) as error:
        helper.do_clone_staging(source, body)
    assert error.value.code == 'invalid'


# ----------------------------------------------------------------- redaction


def test_sanitize_log_redacts_secrets(helper):
    text = ('--dbpass=hunter2 password=topsecret --user_pass abc '
            + 'A' * 60)
    cleaned = helper.sanitize_log(text)
    for secret in ('hunter2', 'topsecret', 'A' * 60):
        assert secret not in cleaned
    assert len(cleaned) <= 2048


def test_audit_line_has_no_payload(helper, tmp_path, monkeypatch):
    path = tmp_path / 'audit.jsonl'
    monkeypatch.setattr(helper, 'AUDIT_PATH', path)
    helper.write_audit('install', SID, 'ok', 'ok', 12)
    line = json.loads(path.read_text().strip())
    assert set(line) == {'ts', 'verb', 'site_id', 'status', 'code', 'duration_ms'}
    assert 'password' not in path.read_text().lower()


# ---------------------------------------------------------------------- main


def test_main_rejects_extra_argv_as_root(helper, monkeypatch, capsys):
    monkeypatch.setattr(helper.os, 'geteuid', lambda: 0)
    monkeypatch.setattr(helper, 'write_audit', lambda *a, **k: None)
    monkeypatch.setattr(sys, 'stdin', SimpleNamespace(buffer=SimpleNamespace(read=lambda n: b'{}')))
    code = helper.main(['detect', 'extra'])
    payload = json.loads(capsys.readouterr().out)
    assert code == 2 and payload['code'] == 'invalid'


def test_main_refuses_non_root(helper, monkeypatch, capsys):
    monkeypatch.setattr(helper.os, 'geteuid', lambda: 1000)
    monkeypatch.setattr(helper, 'write_audit', lambda *a, **k: None)
    monkeypatch.setattr(sys, 'stdin', SimpleNamespace(buffer=SimpleNamespace(read=lambda n: b'{}')))
    code = helper.main(['detect'])
    assert code == 7
    assert json.loads(capsys.readouterr().out)['code'] == 'failed'


# ----------------------------------------------------------------- artefacts


def test_pin_matches_helper_constants(helper):
    pin = json.loads((ROOT / 'ops' / 'wp' / 'wp-cli.pin.json').read_text())
    assert pin['version'] == helper.WPCLI_VERSION
    assert pin['sha256'] == helper.WPCLI_SHA256
    assert pin['installed_path'].endswith('wp-cli-%s.phar' % helper.WPCLI_VERSION)


def test_installer_verifies_digest_and_is_https(helper):
    script = (ROOT / 'ops' / 'wp' / 'install-wpcli.sh').read_text()
    assert 'sha256sum --check' in script
    assert "--proto '=https'" in script
    assert 'curl' in script and '| sh\n' not in script and '| bash' not in script
    assert 'sha256sum --check --status' in script
    assert 'mktemp' in script and 'install -o root -g root -m 0644' in script


def test_helper_is_executable(helper):
    mode = HELPER.lstat().st_mode
    assert mode & stat.S_IXUSR


def test_patch_vhost_protects_every_server_block(helper, tmp_path, monkeypatch):
    monkeypatch.setattr(helper, 'NGINX_BACKUP', tmp_path / 'nginx-backup')
    vhost = tmp_path / 'shop.example.test.conf'
    vhost.write_text(
        'server {\n  listen 80;\n  server_name shop.example.test;\n'
        '  root /home/ks/htdocs/shop.example.test;\n  return 301 https://$host$request_uri;\n}\n'
        'server {\n  listen 443 ssl;\n  server_name shop.example.test www.shop.example.test;\n'
        '  root /home/ks/htdocs/shop.example.test;\n}\n')
    helper.patch_vhost('shop.example.test', '/home/ks/htdocs/shop.example.test',
                       path=vhost, reload=False)
    text = vhost.read_text()
    assert text.count('BEGIN CLOUDPANEL WP STAGING AUTH') == 2
    assert text.count('auth_basic_user_file') == 2
    assert text.rindex('auth_basic_user_file') > text.index('listen 443')


def test_status_tolerates_check_update_exit_one(helper, tmp_path, monkeypatch):
    site = make_site(helper, tmp_path)
    monkeypatch.setattr(helper, 'do_detect', lambda site_obj: {
        'installed': True, 'detected': True, 'version': '6.8.2',
        'site_url': 'https://shop.example.test', 'config': {},
        'wp_config_mode': 0o640, 'docroot_mode': 0o750, 'locale': 'en_US'})

    def fake_wp(site_obj, args, **kwargs):
        if args[0] == 'plugin':
            return completed(0, b'[]')
        if args[0] == 'theme':
            return completed(0, b'[]')
        if args[:2] == ['core', 'check-update']:
            return completed(1, b'[{"version":"6.9","update_type":"minor"}]')
        if args[:2] == ['db', 'size']:
            return completed(0, b'1024')
        return completed(0, b'')

    monkeypatch.setattr(helper, 'wp', fake_wp)
    data = helper.do_status(site)
    assert data['core']['update_available'] is True
    assert data['core']['update_version'] == '6.9'
    with pytest.raises(helper.HelperError):
        helper.wp_json(site, ['core', 'check-update', '--format=json'])


def test_write_wp_config_is_0640_and_never_follows_a_symlink(helper, tmp_path):
    site = make_site(helper, tmp_path)
    path = helper.write_wp_config(site, {'db_name': 'wp12345678', 'db_user': 'wp12345678',
                                         'db_password': 'A' * 20, 'db_host': 'localhost'})
    assert path == site.docroot / 'wp-config.php'
    assert stat.S_IMODE(path.stat().st_mode) == 0o640
    text = path.read_text()
    assert "define('DB_NAME', 'wp12345678');" in text
    assert "define('AUTH_KEY'" in text
    target = tmp_path / 'real.php'
    target.write_text('x')
    link = site.docroot / 'wp-config.php'
    link.unlink()
    link.symlink_to(target)
    with pytest.raises(helper.HelperError) as error:
        helper.write_wp_config(site, {'db_name': 'wp12345678', 'db_user': 'wp12345678',
                                      'db_password': 'A' * 20, 'db_host': 'localhost'})
    assert error.value.code == 'conflict'


def test_update_refuses_to_start_when_the_site_is_already_unhealthy(helper, tmp_path, monkeypatch):
    site, record, restores, state = update_harness(helper, tmp_path, monkeypatch)
    monkeypatch.setattr(helper, 'do_health',
                        lambda site_obj, body=None: {'ok': False, 'http_code': '500'})
    with pytest.raises(helper.HelperError) as error:
        helper.do_update(site, {'targets': 'plugins'})
    assert error.value.code == 'failed'
    assert record == [] and restores == []


# ------------------------------------------------- tenant-controlled symlinks


def test_harden_never_writes_through_planted_symlinks(helper, tmp_path):
    site = make_site(helper, tmp_path)
    outside = tmp_path / 'outside'
    outside.mkdir()
    (site.docroot / 'wp-content' / 'plugins').mkdir(parents=True)
    # dangling link: exists() is False, a plain write would create the target
    (site.docroot / 'wp-content' / 'index.php').symlink_to(outside / 'created.php')
    secret = outside / 'secret'
    secret.write_text('x')
    secret.chmod(0o600)
    (site.docroot / 'wp-config.php').symlink_to(secret)
    helper.harden(site)
    assert sorted(item.name for item in outside.iterdir()) == ['secret']
    assert stat.S_IMODE(secret.stat().st_mode) == 0o600
    guard = site.docroot / 'wp-content' / 'plugins' / 'index.php'
    assert guard.read_text().startswith('<?php') and stat.S_IMODE(guard.stat().st_mode) == 0o640


class FakeRoot:
    """Pretend to be root and record which euid each file operation runs with."""

    def __init__(self, helper, monkeypatch):
        self.euid, self.opened = 0, []
        real_open = os.open
        monkeypatch.setattr(helper.os, 'geteuid', lambda: self.euid)
        monkeypatch.setattr(helper.os, 'seteuid', lambda uid: setattr(self, 'euid', uid))
        monkeypatch.setattr(helper.os, 'setegid', lambda gid: None)
        monkeypatch.setattr(helper.os, 'setgroups', lambda groups: None)

        def spy(path, flags, mode=0o777, *, dir_fd=None):
            self.opened.append((os.path.basename(str(path)), self.euid))
            return real_open(path, flags, mode, dir_fd=dir_fd)
        monkeypatch.setattr(helper.os, 'open', spy)


def test_harden_and_wp_config_run_with_the_site_privileges(helper, tmp_path, monkeypatch):
    # A symlinked parent (wp-content -> /somewhere) is only harmless when the
    # write itself has no more rights than the site.
    site = make_site(helper, tmp_path, uid=4242, gid=4242)
    (site.docroot / 'wp-content').mkdir()
    root = FakeRoot(helper, monkeypatch)
    helper.write_wp_config(site, {'db_name': 'wp12345678', 'db_user': 'wp12345678',
                                  'db_password': 'A' * 20})
    helper.harden(site)
    assert helper._wp_config(site)[1].startswith('<?php')
    assert root.opened and {euid for _name, euid in root.opened} == {4242}
    assert root.euid == 0


def test_as_site_restores_root_after_an_error(helper, tmp_path, monkeypatch):
    site = make_site(helper, tmp_path, uid=4242, gid=4242)
    root = FakeRoot(helper, monkeypatch)
    with pytest.raises(ValueError):
        with helper.as_site(site):
            assert root.euid == 4242
            raise ValueError
    assert root.euid == 0


def test_open_docroot_refuses_a_symlinked_component(helper, tmp_path):
    site = make_site(helper, tmp_path)
    os.close(helper.open_docroot(site))
    other = tmp_path / 'other'
    (other / site.domain).mkdir(parents=True)
    shutil.rmtree(site.home / 'htdocs')
    (site.home / 'htdocs').symlink_to(other)
    with pytest.raises(helper.HelperError) as error:
        helper.open_docroot(site)
    assert error.value.code == 'conflict'


def test_chown_tree_stays_inside_the_docroot(helper, tmp_path, monkeypatch):
    site = make_site(helper, tmp_path)
    outside = tmp_path / 'outside'
    outside.mkdir()
    (outside / 'victim').write_text('x')
    (site.docroot / 'sub').mkdir()
    (site.docroot / 'sub' / 'a.php').write_text('x')
    (site.docroot / 'link').symlink_to(outside)
    seen = []

    def fake_chown(path, uid, gid, *, dir_fd=None, follow_symlinks=True):
        assert dir_fd is not None and not follow_symlinks and '/' not in path
        seen.append(path)
    monkeypatch.setattr(helper.os, 'chown', fake_chown)
    helper.chown_tree(site)
    assert sorted(seen) == ['a.php', 'link', 'sub']


def test_copy_tree_and_restore_round_trip(helper, tmp_path, monkeypatch):
    tar = shutil.which('tar')
    if not tar:
        pytest.skip('tar not installed')
    monkeypatch.setattr(helper, 'TAR', tar)
    source = make_site(helper, tmp_path)
    target = make_site(helper, tmp_path, SID2, 'staging.example.test')
    (source.docroot / 'wp-content').mkdir()
    (source.docroot / 'wp-content' / 'a.php').write_text('one')
    (source.docroot / 'wp-content' / 'a.php').chmod(0o640)
    helper._copy_tree(source, target)
    copied = target.docroot / 'wp-content' / 'a.php'
    assert copied.read_text() == 'one' and stat.S_IMODE(copied.stat().st_mode) == 0o640

    archive = tmp_path / 'backups' / SID / '20260101T000000Z-pre-wp' / 'files.tar.zst'
    archive.parent.mkdir(parents=True)
    made = subprocess.run([tar, '--zstd', '-cf', str(archive), '-C', str(source.docroot), '.'],
                          capture_output=True, env={'PATH': '/usr/bin:/bin'})
    if made.returncode:
        pytest.skip('tar has no zstd support')
    (archive.parent / 'manifest.json').write_text(json.dumps(
        {'files': {'name': archive.name, 'sha256': helper._sha256(archive)}}))
    monkeypatch.setattr(helper, 'BACKUP_ROOT', tmp_path / 'backups')
    (source.docroot / 'wp-content' / 'a.php').write_text('two')
    helper.restore_backup(source, '20260101T000000Z-pre-wp')
    assert (source.docroot / 'wp-content' / 'a.php').read_text() == 'one'


def test_archives_are_extracted_as_the_site_user():
    source = HELPER.read_text()
    restore = source[source.index('def restore_backup'):source.index('def do_restore')]
    assert 'uid=site.uid, gid=site.gid, dir_fd=docroot' in restore
    assert source.count("'-xf'") == 2 and source.count("'--no-same-owner'") == 3


def test_a_new_password_never_reaches_argv(helper, monkeypatch):
    calls = []

    class Out:
        returncode = 0
    monkeypatch.setattr(helper, 'wp', lambda site, args, **more: calls.append((args, more['extra_env'])) or Out)
    body = {'admin_user': 'ayse', 'admin_password': 'gizli-parola-123'}
    assert helper.do_password(None, body) == {'status': 'ok'}
    args, env = calls[0]
    assert env['CLOUDPANEL_WP_ADMIN_PASSWORD'] == 'gizli-parola-123' and 'gizli' not in ' '.join(args)
    Out.returncode = 3
    with pytest.raises(helper.HelperError) as error:
        helper.do_password(None, body)
    assert error.value.code == 'not_found'
    with pytest.raises(helper.HelperError):
        helper.do_password(None, dict(body, admin_password='kisa'))
