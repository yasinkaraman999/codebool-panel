"""Root-helper security tests: jail, symlinks, caps, atomic writes, archive.

The helper is a dash-named executable, so it is loaded with SourceFileLoader.
Every test runs as the current user with ``uid_override`` pointing at that
user; the production ownership path (``pwd.getpwnam``) is covered by the
argument-free ``site_user`` contract and one direct predicate test.
"""
import base64
import importlib.machinery
import importlib.util
import json
import os
import random
import stat
import types
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]
LOADER = importlib.machinery.SourceFileLoader(
    'cloudpanel_files_helper', str(ROOT / 'ops' / 'cloudpanel-files-helper'))
SPEC = importlib.util.spec_from_loader(LOADER.name, LOADER)
HELPER = importlib.util.module_from_spec(SPEC)
LOADER.exec_module(HELPER)

SITE = 'aaaaaaaa-1111-4111-8111-111111111111'
DOMAIN = 'example.com'


def _fresh(root, name='example.com'):
    return root / name


@pytest.fixture
def env(tmp_path):
    user = HELPER.site_user(SITE)
    home = tmp_path / 'home' / user
    doc = home / 'htdocs' / DOMAIN
    storage = home / 'storage'
    doc.mkdir(parents=True)
    storage.mkdir()
    (doc / 'sub').mkdir()
    (doc / 'index.php').write_text('<?php echo 1;')
    (doc / 'sub' / 'a.txt').write_text('abc')
    (storage / 'cache.txt').write_text('cache')
    os.symlink('/etc', doc / 'escape')
    os.symlink('/etc/passwd', doc / 'passwd-link')
    spool = tmp_path / 'spool'
    spool.mkdir(mode=0o700)
    incoming = tmp_path / 'incoming'
    incoming.mkdir(mode=0o700)
    release = tmp_path / 'releases' / SITE / 'r1'
    release.mkdir(parents=True)
    (release / 'app.js').write_text('console.log(1)')
    (tmp_path / 'releases' / SITE / 'state.json').write_text(
        json.dumps({'active': 'r1'}))
    jail = HELPER.FileJail(
        home_root=tmp_path / 'home',
        spool_root=spool, incoming_root=incoming,
        uid_override=os.getuid(), gid_override=os.getgid(),
        sudo_uid=os.getuid(), sudo_gid=os.getgid(),
        audit_log=tmp_path / 'audit.log')
    return {'jail': jail, 'tmp': tmp_path, 'home': home, 'doc': doc,
            'storage': storage, 'spool': spool, 'incoming': incoming,
            'release': release, 'user': user}


def request(env, root='docroot', **overrides):
    payload = {'site_id': SITE, 'kind': 'php', 'domain': DOMAIN,
               'root': root, 'path': '', 'quota_mb': 512}
    payload.update(overrides)
    return payload


def call(env, action, **overrides):
    return env['jail'].dispatch(action, request(env, **overrides))


def failure(env, action, **overrides):
    with pytest.raises(HELPER.Failure) as caught:
        call(env, action, **overrides)
    return caught.value.code


# -- identity and roots -----------------------------------------------------

def test_site_user_contract():
    assert HELPER.site_user(SITE) == 'ks' + SITE.replace('-', '')[:18]
    assert HELPER.site_user('not-a-uuid') == 'ksnotauuid'


def test_root_requires_valid_uuid(env):
    assert failure(env, 'list', site_id='../../etc') == 'invalid'
    assert failure(env, 'list', site_id=SITE.upper()) == 'invalid'


def test_root_rejects_invalid_domain(env):
    assert failure(env, 'list', domain='../example.com') == 'invalid'
    assert failure(env, 'list', domain='localhost') == 'invalid'
    assert failure(env, 'list', domain='Exa mple.com') == 'invalid'


def test_root_rejects_unknown_kind_and_root(env):
    assert failure(env, 'list', kind='perl') == 'invalid'
    assert failure(env, 'list', root='release') == 'invalid'
    assert failure(env, 'usage', root='..') == 'invalid'


def test_storage_root_is_separate(env):
    data = call(env, 'list', root='storage')
    assert [entry['name'] for entry in data['entries']] == ['cache.txt']
    assert data['root'] == 'storage'


def test_symlink_ancestor_htdocs_is_rejected(env):
    outside = env['tmp'] / 'outside-htdocs'
    (outside / DOMAIN).mkdir(parents=True)
    os.rename(env['home'] / 'htdocs', env['home'] / 'htdocs-real')
    os.symlink(outside, env['home'] / 'htdocs')
    assert failure(env, 'list') == 'symlink'


def test_wrong_owner_root_is_rejected(env):
    jail = env['jail']
    jail.uid_override = os.getuid() + 12345
    assert failure(env, 'list') == 'wrong_owner'
    jail.uid_override = os.getuid()


def test_owner_predicate_allows_site_and_root():
    assert HELPER._owner_ok(1000, 1000)
    assert HELPER._owner_ok(0, 1000)
    assert not HELPER._owner_ok(1001, 1000)


# -- path validation --------------------------------------------------------

BAD_PATHS = [
    '/etc/passwd', '..', '../etc', 'a/../../etc', 'a//b', './a', 'a/./b',
    'a\\..\\b', 'a\x00b', 'a\nb', 'a\rb', 'a\tb', 'x' * 256,
]


@pytest.mark.parametrize('path', BAD_PATHS)
def test_traversal_and_control_bytes_are_rejected(env, path):
    assert failure(env, 'read', path=path) == 'invalid'
    assert failure(env, 'write', path=path, data_b64='eA==') == 'invalid'
    assert failure(env, 'delete', path=path, recursive=False) == 'invalid'


def test_encoded_looking_names_are_literal(env):
    name = '%2e%2e%2fetc'
    (env['doc'] / name).write_text('literal')
    data = call(env, 'read', path=name)
    assert base64.b64decode(data['data_b64']) == b'literal'


def test_unicode_name_is_allowed(env):
    name = 'çok-özel.txt'
    (env['doc'] / name).write_text('türkçe')
    assert call(env, 'read', path=name)['size'] == 8


def test_fuzz_paths_never_escape(env):
    rng = random.Random(20261121)
    alphabet = 'abc./\\\x00\n %'
    for _ in range(80):
        value = ''.join(rng.choice(alphabet) for _ in range(rng.randint(0, 18)))
        try:
            parts = HELPER.split_rel(value)
        except HELPER.Failure:
            continue
        assert all(part not in ('', '.', '..') for part in parts)
        assert value == '' or not value.startswith('/')


# -- symlinks ---------------------------------------------------------------

def test_list_marks_symlink_without_following(env):
    data = call(env, 'list')
    links = {entry['name']: entry for entry in data['entries'] if entry['type'] == 'symlink'}
    assert links['escape']['type'] == 'symlink'
    assert links['passwd-link']['type'] == 'symlink'
    assert links['passwd-link']['size'] == len('/etc/passwd')


def test_symlink_component_is_rejected(env):
    assert failure(env, 'list', path='escape') == 'symlink'
    assert failure(env, 'read', path='escape/passwd') == 'symlink'
    assert failure(env, 'write', path='escape/passwd', data_b64='eA==') == 'symlink'


def test_symlink_final_is_rejected(env):
    assert failure(env, 'read', path='passwd-link') == 'symlink'
    assert failure(env, 'download', path='passwd-link') == 'symlink'


def test_symlink_delete_unlinks_link_not_target(env):
    target = env['tmp'] / 'outside.txt'
    target.write_text('keep')
    os.symlink(target, env['doc'] / 'link')
    assert call(env, 'delete', path='link')['removed'] == 1
    assert target.read_text() == 'keep'
    assert not (env['doc'] / 'link').exists()


def test_symlink_swap_after_listing_fails_closed(env):
    (env['doc'] / 'swap').mkdir()
    (env['doc'] / 'swap' / 'x').write_text('x')
    call(env, 'list')
    os.rename(env['doc'] / 'swap', env['doc'] / 'swap-real')
    os.symlink('/etc', env['doc'] / 'swap')
    assert failure(env, 'read', path='swap/passwd') == 'symlink'


# -- read -------------------------------------------------------------------

def test_read_text(env):
    data = call(env, 'read', path='sub/a.txt')
    assert base64.b64decode(data['data_b64']) == b'abc'
    assert data['size'] == 3


def test_read_missing(env):
    assert failure(env, 'read', path='nope.txt') == 'not_found'


def test_read_directory(env):
    assert failure(env, 'read', path='sub') == 'not_file'


def test_read_limit(env):
    big = env['doc'] / 'big.txt'
    big.write_bytes(b'a' * (HELPER.MAX_READ + 1))
    assert failure(env, 'read', path='big.txt') == 'too_large'
    big.write_bytes(b'a' * HELPER.MAX_READ)
    assert call(env, 'read', path='big.txt')['size'] == HELPER.MAX_READ


def test_read_max_bytes_cannot_exceed_cap(env):
    (env['doc'] / 'small.txt').write_text('x')
    data = call(env, 'read', path='small.txt', max_bytes=99999999)
    assert data['size'] == 1


# -- write ------------------------------------------------------------------

def test_write_atomic_and_no_execute(env):
    result = call(env, 'write', path='sub/new.sh', data_b64=base64.b64encode(b'echo x').decode())
    target = env['doc'] / 'sub' / 'new.sh'
    assert result['size'] == 6
    assert target.read_text() == 'echo x'
    assert stat.S_IMODE(target.stat().st_mode) == 0o644
    assert not (env['doc'] / 'sub' / 'new.sh.bak').exists()
    assert not list((env['doc'] / 'sub').glob('.cpfm-*'))


def test_write_backup_is_created_once(env):
    (env['doc'] / 'sub' / 'a.txt').write_text('one')
    call(env, 'write', path='sub/a.txt', data_b64=base64.b64encode(b'two').decode())
    call(env, 'write', path='sub/a.txt', data_b64=base64.b64encode(b'three').decode())
    assert (env['doc'] / 'sub' / 'a.txt').read_text() == 'three'
    assert (env['doc'] / 'sub' / '.a.txt.bak').read_text() == 'one'


def test_write_too_large(env):
    payload = base64.b64encode(b'a' * (HELPER.MAX_WRITE + 1)).decode()
    assert failure(env, 'write', path='sub/x', data_b64=payload) == 'too_large'


def test_write_requires_existing_dir(env):
    assert failure(env, 'write', path='missing/x', data_b64='eA==') == 'not_found'


def test_write_conflict_mtime(env):
    (env['doc'] / 'm.txt').write_text('a')
    assert failure(env, 'write', path='m.txt', data_b64='eA==', mtime=1) == 'conflict'


def test_write_quota(env):
    (env['doc'] / 'q.bin').write_bytes(b'a' * (900 * 1024))
    payload = base64.b64encode(b'b' * (200 * 1024)).decode()
    assert failure(env, 'write', path='sub/q2', data_b64=payload, quota_mb=1) == 'quota'


def test_write_invalid_base64(env):
    assert failure(env, 'write', path='sub/x', data_b64='***') == 'invalid'


# -- upload -----------------------------------------------------------------

def _upload(env, name='up.txt', content=b'uploaded', overwrite=False, path='sub'):
    source = env['incoming'] / ('up-' + name.replace('.', '') + 'x')
    source.write_bytes(content)
    return call(env, 'upload', path=path, name=name, source=str(source),
                overwrite=overwrite), source


def test_upload_copies_and_owns(env):
    result, source = _upload(env)
    target = env['doc'] / 'sub' / 'up.txt'
    assert result['size'] == 8
    assert target.read_bytes() == b'uploaded'
    assert stat.S_IMODE(target.stat().st_mode) == 0o644
    assert target.stat().st_uid == os.getuid()
    source.unlink()


def test_upload_existing_requires_overwrite(env):
    (env['doc'] / 'sub' / 'up.txt').write_text('old')
    source = env['incoming'] / 'up-existingx'
    source.write_text('new')
    assert failure(env, 'upload', path='sub', name='up.txt', source=str(source)) == 'exists'
    result = call(env, 'upload', path='sub', name='up.txt', source=str(source), overwrite=True)
    assert result['backup'] is True
    assert (env['doc'] / 'sub' / 'up.txt').read_text() == 'new'
    assert (env['doc'] / 'sub' / '.up.txt.bak').read_text() == 'old'


def test_upload_source_outside_incoming_is_rejected(env):
    outside = env['tmp'] / 'outside.txt'
    outside.write_text('x')
    assert failure(env, 'upload', path='sub', name='x.txt', source=str(outside)) == 'invalid'


def test_upload_symlink_source_is_rejected(env):
    outside = env['tmp'] / 'outside-upload.txt'
    outside.write_text('x')
    link = env['incoming'] / 'up-linkx'
    os.symlink(outside, link)
    assert failure(env, 'upload', path='sub', name='x.txt', source=str(link)) == 'invalid'


def test_upload_size_cap(env, monkeypatch):
    monkeypatch.setattr(HELPER, 'MAX_UPLOAD', 1024)
    source = env['incoming'] / 'up-bigbigx'
    source.write_bytes(b'a' * 2048)
    assert failure(env, 'upload', path='sub', name='big.bin',
                   source=str(source)) == 'too_large'


def test_upload_name_validation(env):
    source = env['incoming'] / 'up-namex'
    source.write_text('x')
    for name in ('../x', '/x', 'a/b', '.', '..', 'x' * 256):
        assert failure(env, 'upload', path='sub', name=name,
                       source=str(source)) == 'invalid'


# -- mkdir / rename / chmod / delete ---------------------------------------

def test_mkdir_creates_owned_dir(env):
    result = call(env, 'mkdir', path='sub', name='assets', mode=0o750)
    target = env['doc'] / 'sub' / 'assets'
    assert result['mode'] == 0o750
    assert target.is_dir()
    assert stat.S_IMODE(target.stat().st_mode) == 0o750
    assert target.stat().st_uid == os.getuid()


def test_mkdir_existing(env):
    assert failure(env, 'mkdir', path='sub', name='a.txt') == 'exists'


def test_mkdir_rejects_unsafe_mode(env):
    assert failure(env, 'mkdir', path='sub', name='x', mode=0o777) == 'invalid'
    assert failure(env, 'mkdir', path='sub', name='x', mode=0o000) == 'invalid'


def test_rename_and_overwrite(env):
    call(env, 'rename', path='sub/a.txt', new_name='b.txt')
    assert (env['doc'] / 'sub' / 'b.txt').read_text() == 'abc'
    (env['doc'] / 'sub' / 'c.txt').write_text('c')
    assert failure(env, 'rename', path='sub/b.txt', new_name='c.txt') == 'exists'
    call(env, 'rename', path='sub/b.txt', new_name='c.txt', overwrite=True)
    assert (env['doc'] / 'sub' / 'c.txt').read_text() == 'abc'


def test_rename_target_validation(env):
    assert failure(env, 'rename', path='sub/a.txt', new_name='../x') == 'invalid'
    assert failure(env, 'rename', path='missing', new_name='x') == 'not_found'


def test_chmod_restricted_modes(env):
    assert call(env, 'chmod', path='sub/a.txt', mode=0o600)['mode'] == 0o600
    assert stat.S_IMODE((env['doc'] / 'sub' / 'a.txt').stat().st_mode) == 0o600
    assert failure(env, 'chmod', path='sub/a.txt', mode=0o777) == 'invalid'
    assert failure(env, 'chmod', path='sub/a.txt', mode=0o4755) == 'invalid'


def test_chmod_symlink_rejected(env):
    assert failure(env, 'chmod', path='passwd-link', mode=0o600) == 'symlink'


def test_chmod_dir_requires_execute(env):
    assert failure(env, 'chmod', path='sub', mode=0o644) == 'invalid'


def test_delete_file_and_tree(env):
    assert call(env, 'delete', path='sub/a.txt')['removed'] == 1
    assert not (env['doc'] / 'sub' / 'a.txt').exists()
    (env['doc'] / 'tree' / 'deep').mkdir(parents=True)
    (env['doc'] / 'tree' / 'deep' / 'x').write_text('x')
    assert failure(env, 'delete', path='tree') == 'recursive_required'
    assert call(env, 'delete', path='tree', recursive=True)['removed'] >= 3


def test_delete_root_is_rejected(env):
    assert failure(env, 'delete', path='', recursive=True) == 'invalid'


def test_delete_wrong_owner(env):
    (env['doc'] / 'sub' / 'a.txt').write_text('x')
    env['jail'].uid_override = os.getuid() + 12345
    try:
        assert failure(env, 'delete', path='sub/a.txt') == 'wrong_owner'
    finally:
        env['jail'].uid_override = os.getuid()


# -- download / archive / usage --------------------------------------------

def test_download_spools_private_copy(env):
    data = call(env, 'download', path='index.php')
    spool = Path(data['spool'])
    try:
        assert spool.parent == env['spool']
        assert stat.S_IMODE(spool.stat().st_mode) == 0o600
        assert spool.read_text() == '<?php echo 1;'
        assert data['name'] == 'index.php'
    finally:
        spool.unlink()


def test_download_has_no_directory_mode(env):
    assert failure(env, 'download', path='sub') == 'not_file'


def test_archive_zip_content(env):
    data = call(env, 'archive', path='sub')
    try:
        with zipfile.ZipFile(data['spool']) as archive:
            assert archive.namelist() == ['a.txt']
            assert archive.read('a.txt') == b'abc'
    finally:
        os.unlink(data['spool'])


def test_archive_excludes_blocked_names(env):
    (env['doc'] / 'sub' / '.env').write_text('SECRET=1')
    (env['doc'] / 'sub' / 'run.sh').write_text('echo')
    data = call(env, 'archive', path='sub', blocked_names=['.env'],
                blocked_suffixes=['.sh'])
    try:
        with zipfile.ZipFile(data['spool']) as archive:
            assert archive.namelist() == ['a.txt']
    finally:
        os.unlink(data['spool'])
    assert data['skipped'] >= 2


def test_archive_entries_have_no_traversal(env):
    data = call(env, 'archive', path='')
    try:
        with zipfile.ZipFile(data['spool']) as archive:
            for name in archive.namelist():
                assert not name.startswith('/')
                assert '..' not in name.split('/')
                if name == 'escape':                   # the link, not what it leads to
                    assert archive.read(name) == b'/etc'
                assert not name.startswith('escape/')
    finally:
        os.unlink(data['spool'])


def test_archive_requires_dir(env):
    assert failure(env, 'archive', path='sub/a.txt') == 'not_dir'


def test_usage_counts_only_regular_files(env):
    (env['doc'] / 'sub' / 'big').write_bytes(b'x' * 100)
    data = call(env, 'usage')
    assert data['files'] >= 2
    assert data['bytes'] >= 100 + len('abc')


def test_list_reports_owner_account_name(env):
    import pwd
    data = call(env, 'list')
    mine = pwd.getpwuid(os.getuid()).pw_name
    owned = [entry for entry in data['entries'] if entry['owner'] == 'site']
    assert owned and all(entry['owner_name'] == mine for entry in owned)


def test_list_truncation_flag(env):
    data = call(env, 'list')
    assert data['truncated'] is False
    assert data['usage']['partial'] is False


def test_audit_log_records_mutations(env):
    call(env, 'mkdir', path='sub', name='audited')
    log = (env['tmp'] / 'audit.log').read_text().strip().splitlines()
    assert log and json.loads(log[-1])['action'] == 'mkdir'


def test_unknown_action(env):
    with pytest.raises(HELPER.Failure) as caught:
        env['jail'].dispatch('exec', request(env))
    assert caught.value.code == 'invalid'


def test_root_owned_sealed_directory_is_writable_by_panel(env):
    """PHP hardening seals docroot root:site 0755; the panel stays the writer."""
    if os.geteuid() != 0:
        import pytest
        pytest.skip('requires root to construct a root-owned directory')
    sealed = env['doc'] / 'sealed'
    sealed.mkdir()
    os.chown(sealed, 0, os.getgid())
    os.chmod(sealed, 0o755)
    assert call(env, 'mkdir', path='sealed', name='from-panel', mode=0o755)['name'] == 'from-panel'
    os.chmod(sealed, 0o1775)                                   # an SFTP or Node.js site
    assert call(env, 'mkdir', path='sealed', name='from-panel-2', mode=0o755)['name'] == 'from-panel-2'


@pytest.mark.parametrize('mode,gid,accepted', [
    (0o755, 1500, True), (0o1775, 1500, True), (0o1775, 1600, False), (0o777, 1500, False)])
def test_root_owned_directory_is_writable_only_for_the_site_itself(mode, gid, accepted):
    info = types.SimpleNamespace(st_uid=0, st_gid=gid, st_mode=stat.S_IFDIR | mode)
    check = lambda: HELPER.FileJail._check_dir_owner(None, info, {'uid': 1500, 'gid': 1500})  # noqa: E731
    if accepted:
        check()
    else:
        with pytest.raises(HELPER.Failure) as caught:
            check()
        assert caught.value.code == 'wrong_owner'


# -- secret policy: archive and rename --------------------------------------

def test_archive_never_includes_secret_files_at_any_depth(env):
    doc, sub = env['doc'], env['doc'] / 'sub'
    (doc / '.env').write_text('DB_PASS=root-secret')
    (doc / 'app.key').write_text('private')
    (doc / 'wp-config.php').write_text('<?php /* policy */')
    (sub / '.env').write_text('NESTED=1')
    (sub / 'nested.key').write_text('private')
    (sub / 'wp-config-local.php').write_text('<?php /* policy */')
    data = call(env, 'archive', path='')
    try:
        with zipfile.ZipFile(data['spool']) as archive:
            names = archive.namelist()
            for name in names:
                assert not HELPER.is_secret_name(name.rsplit('/', 1)[-1]), name
            assert 'index.php' in names and 'sub/a.txt' in names
    finally:
        os.unlink(data['spool'])
    assert data['skipped'] == 6


def test_who_may_write_works_with_secret_files(env):
    (env['doc'] / '.env').write_text('A=1')
    assert failure(env, 'read', path='.env') == 'secret'
    assert failure(env, 'write', path='.env', data_b64='') == 'secret'
    allowed = {'open_secrets': True}
    assert base64.b64decode(call(env, 'read', path='.env', **allowed)['data_b64']) == b'A=1'
    call(env, 'write', path='.env', data_b64=base64.b64encode(b'A=2').decode(), **allowed)
    assert (env['doc'] / '.env').read_text() == 'A=2' and (env['doc'] / '.env.bak').read_text() == 'A=1'
    call(env, 'rename', path='.env', new_name='.env.local', **allowed)
    assert (env['doc'] / '.env.local').exists()
    # The old text of a wp-config.php must not become a readable page.
    (env['doc'] / 'wp-config.php').write_text('old')
    call(env, 'write', path='wp-config.php', data_b64='', **allowed)
    assert (env['doc'] / '.wp-config.php.bak').exists() and not (env['doc'] / 'wp-config.php.bak').exists()


def test_archive_secret_policy_is_not_weakened_by_caller(env):
    (env['doc'] / 'app.key').write_text('private')
    data = call(env, 'archive', path='', secret_names=[], secret_prefixes=[],
                secret_suffixes=[])
    try:
        with zipfile.ZipFile(data['spool']) as archive:
            assert 'app.key' not in archive.namelist()
    finally:
        os.unlink(data['spool'])


def test_archive_rejects_secret_base_path(env):
    secret_dir = env['doc'] / '.env.d'
    secret_dir.mkdir()
    (secret_dir / 'leak.txt').write_text('x')
    assert failure(env, 'archive', path='.env.d') == 'secret'


def test_rename_screens_source_and_destination(env):
    (env['doc'] / '.env').write_text('SECRET=1')
    (env['doc'] / 'sub' / '.env').write_text('NESTED=1')
    assert failure(env, 'rename', path='.env', new_name='env.txt') == 'secret'
    assert failure(env, 'rename', path='sub/.env', new_name='env.txt') == 'secret'
    assert failure(env, 'rename', path='index.php', new_name='.env') == 'secret'
    assert failure(env, 'rename', path='index.php', new_name='app.key') == 'secret'
    assert (env['doc'] / '.env').read_text() == 'SECRET=1'


def test_read_and_download_reject_secret_names(env):
    (env['doc'] / '.env').write_text('SECRET=1')
    assert failure(env, 'read', path='.env') == 'secret'
    assert failure(env, 'download', path='.env') == 'secret'


# -- legacy slug sites ------------------------------------------------------

def _legacy_home(tmp_path, user, domain):
    home = tmp_path / 'legacy-home' / user
    doc = home / 'htdocs' / domain
    doc.mkdir(parents=True)
    (doc / 'index.php').write_text('<?php echo 1;')
    (home / 'storage').mkdir()
    return home, doc


def test_legacy_slug_resolves_docroot_and_storage(tmp_path):
    home, doc = _legacy_home(tmp_path, 'demophp', 'php.demo.test')
    jail = HELPER.FileJail(home_root=tmp_path / 'legacy-home',
                           spool_root=tmp_path, incoming_root=tmp_path,
                           uid_override=os.getuid(), gid_override=os.getgid(),
                           sudo_uid=os.getuid(), sudo_gid=os.getgid(),
                           audit_log=tmp_path / 'audit.log')
    base = {'site_id': 'php-demo', 'kind': 'php', 'domain': 'php.demo.test',
            'quota_mb': 512}
    listed = jail.dispatch('list', {**base, 'root': 'docroot', 'path': ''})
    assert [entry['name'] for entry in listed['entries']] == ['index.php']
    assert listed['read_only'] is False
    stored = jail.dispatch('list', {**base, 'root': 'storage', 'path': ''})
    assert stored['status'] == 'ok'


def test_legacy_container_site_is_read_only(tmp_path):
    _legacy_home(tmp_path, 'demonode', 'node.demo.test')
    jail = HELPER.FileJail(home_root=tmp_path / 'legacy-home',
                           spool_root=tmp_path, incoming_root=tmp_path,
                           uid_override=os.getuid(), gid_override=os.getgid(),
                           sudo_uid=os.getuid(), sudo_gid=os.getgid(),
                           audit_log=tmp_path / 'audit.log')
    payload = {'site_id': 'node-demo', 'kind': 'node', 'domain': 'node.demo.test',
               'root': 'docroot', 'path': ''}
    listed = jail.dispatch('list', payload)
    assert listed['read_only'] is True
    # Every action that writes looks at the same flag.
    for action, extra in (('mkdir', {'name': 'x', 'mode': 0o755}), ('archive', {'quota_mb': 512}), ('delete', {'path': 'index.php', 'trash': True}),
                          ('extract', {'path': 'arc.zip', 'dest': 'out'}), ('copy', {'paths': ['index.php'], 'dest': ''}),
                          ('move', {'paths': ['index.php'], 'dest': ''}), ('write', {'path': 'app.js', 'data_b64': 'eA=='})):
        with pytest.raises(HELPER.Failure) as caught:
            jail.dispatch(action, {**payload, **extra})
        assert caught.value.code == 'read_only', action


@pytest.mark.parametrize('kind', ['node', 'python', 'dotnet'])
def test_an_application_site_is_edited_in_place(env, kind):
    assert call(env, 'list', kind=kind)['read_only'] is False
    call(env, 'write', kind=kind, path='app.js', data_b64='eA==')
    assert (env['doc'] / 'app.js').read_text() == 'x'
    assert failure(env, 'list', kind=kind, root='release') == 'invalid'


def test_legacy_site_requires_one_matching_home(tmp_path):
    _legacy_home(tmp_path, 'demophp', 'php.demo.test')
    _legacy_home(tmp_path, 'otherphp', 'php.demo.test')
    jail = HELPER.FileJail(home_root=tmp_path / 'legacy-home',
                           spool_root=tmp_path, incoming_root=tmp_path,
                           uid_override=os.getuid(), gid_override=os.getgid(),
                           sudo_uid=os.getuid(), sudo_gid=os.getgid(),
                           audit_log=tmp_path / 'audit.log')
    with pytest.raises(HELPER.Failure) as caught:
        jail.dispatch('list', {'site_id': 'php-demo', 'kind': 'php',
                               'domain': 'php.demo.test', 'root': 'docroot',
                               'path': ''})
    assert caught.value.code == 'not_ready'


def test_legacy_slug_rejects_traversal_and_symlinked_docroot(tmp_path):
    home = tmp_path / 'legacy-home' / 'demophp'
    (home / 'htdocs').mkdir(parents=True)
    os.symlink('/etc', home / 'htdocs' / 'php.demo.test')
    jail = HELPER.FileJail(home_root=tmp_path / 'legacy-home',
                           spool_root=tmp_path, incoming_root=tmp_path,
                           uid_override=os.getuid(), gid_override=os.getgid(),
                           sudo_uid=os.getuid(), sudo_gid=os.getgid(),
                           audit_log=tmp_path / 'audit.log')
    with pytest.raises(HELPER.Failure) as caught:
        jail.dispatch('list', {'site_id': 'php-demo', 'kind': 'php',
                               'domain': 'php.demo.test', 'root': 'docroot',
                               'path': ''})
    assert caught.value.code == 'not_ready'
    assert failure({'jail': jail}, 'list', site_id='../../etc',
                   kind='php', domain='php.demo.test') == 'invalid'


# -- spool permissions and retention ---------------------------------------

def _spool_jail(tmp_path):
    spool = tmp_path / 'spool'
    spool.mkdir(mode=0o730)
    os.chmod(spool, 0o730)
    return spool, HELPER.FileJail(
        home_root=tmp_path, spool_root=spool, incoming_root=tmp_path,
        uid_override=os.getuid(), gid_override=os.getgid(),
        sudo_uid=os.getuid(), sudo_gid=os.getgid(),
        audit_log=tmp_path / 'audit.log')


def test_spool_trust_allows_group_unlink_but_not_other_write(tmp_path):
    spool, jail = _spool_jail(tmp_path)
    assert jail._trust_spool() == spool
    os.chmod(spool, 0o732)
    with pytest.raises(HELPER.Failure) as caught:
        jail._trust_spool()
    assert caught.value.code == 'internal'


def test_spool_retention_removes_only_old_random_names(tmp_path):
    spool, jail = _spool_jail(tmp_path)
    stale = spool / ('a' * 32 + '.zip')
    fresh = spool / ('b' * 32 + '.bin')
    other = spool / 'keep.txt'
    for path in (stale, fresh, other):
        path.write_bytes(b'x')
    old = HELPER.time.time() - HELPER.SPOOL_MAX_AGE - 60
    os.utime(stale, (old, old))
    os.utime(other, (old, old))
    jail._sweep_spool(spool)
    assert not stale.exists()
    assert fresh.exists() and other.exists()
