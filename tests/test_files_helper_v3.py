"""Root-helper v3: copy, move, directory size and scoped search (real FileJail)."""
import importlib.machinery
import importlib.util
import json
import os
import stat
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]
LOADER = importlib.machinery.SourceFileLoader(
    'cloudpanel_files_helper_v3', str(ROOT / 'ops' / 'cloudpanel-files-helper'))
SPEC = importlib.util.spec_from_loader(LOADER.name, LOADER)
HELPER = importlib.util.module_from_spec(SPEC)
LOADER.exec_module(HELPER)

SITE = 'aaaaaaaa-1111-4111-8111-111111111111'
DOMAIN = 'example.com'
POLICY = {'blocked_names': ['.htaccess', '.user.ini'],
          'blocked_suffixes': ['.phtml', '.phar', '.sh']}


@pytest.fixture
def env(tmp_path):
    user = HELPER.site_user(SITE)
    home = tmp_path / 'home' / user
    doc = home / 'htdocs' / DOMAIN
    doc.mkdir(parents=True)
    (home / 'storage').mkdir()
    (doc / 'src' / 'deep').mkdir(parents=True)
    (doc / 'dst').mkdir()
    (doc / 'src' / 'a.txt').write_text('alpha')
    (doc / 'src' / 'deep' / 'b.txt').write_text('bravo')
    (doc / 'src' / 'deep' / '.env').write_text('SECRET=1')
    (doc / 'src' / 'deep' / 'run.sh').write_text('#!/bin/sh')
    (doc / 'src' / 'deep' / 'tool.php').write_text('<?php')
    (doc / 'one.txt').write_text('one')
    (doc / '.env').write_text('top')
    (doc / '.htaccess').write_text('x')
    os.symlink('/etc', doc / 'escape')
    os.symlink('one.txt', doc / 'src' / 'link.txt')
    os.symlink('/etc/passwd', doc / 'src' / 'deep' / 'passwd-link')
    spool = tmp_path / 'spool'
    spool.mkdir(mode=0o700)
    incoming = tmp_path / 'incoming'
    incoming.mkdir(mode=0o700)
    jail = HELPER.FileJail(
        home_root=tmp_path / 'home',
        spool_root=spool, incoming_root=incoming,
        uid_override=os.getuid(), gid_override=os.getgid(),
        sudo_uid=os.getuid(), sudo_gid=os.getgid(),
        audit_log=tmp_path / 'audit.log')
    return {'jail': jail, 'doc': doc, 'tmp': tmp_path}


def request(**overrides):
    payload = {'site_id': SITE, 'kind': 'php', 'domain': DOMAIN, 'root': 'docroot',
               'path': '', 'quota_mb': 512, **POLICY}
    payload.update(overrides)
    return payload


def call(env, action, **overrides):
    return env['jail'].dispatch(action, request(**overrides))


def failure(env, action, **overrides):
    with pytest.raises(HELPER.Failure) as caught:
        call(env, action, **overrides)
    return caught.value


# -- copy -------------------------------------------------------------------

def test_copy_file_and_tree_keeps_links_skips_secrets_and_blocked(env):
    doc = env['doc']
    result = call(env, 'copy', paths=['src'], dest='dst')
    assert result['names'] == ['src'] and result['count'] == 1
    copied = doc / 'dst' / 'src'
    assert (copied / 'a.txt').read_text() == 'alpha'
    assert (copied / 'deep' / 'b.txt').read_text() == 'bravo'
    assert (copied / 'deep' / 'tool.php').exists()
    assert os.readlink(copied / 'link.txt') == 'one.txt'
    assert not (copied / 'deep' / '.env').exists()
    assert not (copied / 'deep' / 'run.sh').exists()
    assert os.readlink(copied / 'deep' / 'passwd-link') == '/etc/passwd'     # a link, not its content
    assert result['skipped'] == 2
    # source untouched, no temp leftovers
    assert (doc / 'src' / 'a.txt').exists()
    assert not [p for p in (doc / 'dst').iterdir() if p.name.startswith('.cpfm-')]
    info = os.lstat(copied / 'a.txt')
    assert stat.S_IMODE(info.st_mode) & 0o002 == 0


def test_copy_existing_target_conflicts_with_name(env):
    (env['doc'] / 'dst' / 'one.txt').write_text('keep')
    err = failure(env, 'copy', paths=['one.txt'], dest='dst')
    assert err.code == 'exists' and err.message == 'one.txt'
    assert (env['doc'] / 'dst' / 'one.txt').read_text() == 'keep'


def test_copy_overwrite_replaces_regular_files_only(env):
    (env['doc'] / 'dst' / 'one.txt').write_text('old')
    call(env, 'copy', paths=['one.txt'], dest='dst', overwrite=True)
    assert (env['doc'] / 'dst' / 'one.txt').read_text() == 'one'
    # a directory target is never merged or replaced
    (env['doc'] / 'dst' / 'src').mkdir()
    err = failure(env, 'copy', paths=['src'], dest='dst', overwrite=True)
    assert err.code == 'exists' and err.message == 'src'
    # nor a file over a directory
    (env['doc'] / 'dst' / 'folder').mkdir()
    (env['doc'] / 'folder').write_text('f')
    assert failure(env, 'copy', paths=['folder'], dest='dst',
                   overwrite=True).code == 'exists'


def test_copy_conflict_is_all_or_nothing(env):
    (env['doc'] / 'dst' / 'one.txt').write_text('keep')
    assert failure(env, 'copy', paths=['src/a.txt', 'one.txt'],
                   dest='dst').code == 'exists'
    assert not (env['doc'] / 'dst' / 'a.txt').exists()


def test_copy_keep_both_in_the_same_folder(env):
    first = call(env, 'copy', paths=['one.txt'], dest='', keep_both=True)
    second = call(env, 'copy', paths=['one.txt'], dest='', keep_both=True)
    assert first['names'] == ['one (kopya).txt']
    assert second['names'] == ['one (kopya 2).txt']
    assert (env['doc'] / 'one (kopya).txt').read_text() == 'one'
    tree = call(env, 'copy', paths=['src'], dest='', keep_both=True)
    assert tree['names'] == ['src (kopya)']


def test_copy_same_folder_without_keep_both_is_a_conflict_not_a_self_overwrite(env):
    err = failure(env, 'copy', paths=['one.txt'], dest='', overwrite=True)
    assert err.code == 'exists'
    assert (env['doc'] / 'one.txt').read_text() == 'one'


def test_copy_never_goes_into_itself(env):
    for dest in ('src', 'src/deep'):
        assert failure(env, 'copy', paths=['src'], dest=dest).code == 'invalid'


@pytest.mark.parametrize('paths,dest', [
    (['../x'], 'dst'), (['/etc/passwd'], 'dst'), (['one.txt'], '../x'),
    (['one.txt'], '/tmp'), (['a//b'], 'dst'), ([''], 'dst'), (['one.txt\x00'], 'dst'),
    (['.cpfm-trash'], 'dst'), (['one.txt'], '.cpfm-trash'),
])
def test_copy_and_move_reject_traversal(env, paths, dest):
    for action in ('copy', 'move'):
        assert failure(env, action, paths=paths, dest=dest).code == 'invalid'


@pytest.mark.parametrize('action', ['copy', 'move'])
def test_symlinks_are_never_followed(env, action):
    doc = env['doc']
    # symlink as the item: the link itself
    call(env, action, paths=['src/link.txt'], dest='dst')
    assert os.readlink(doc / 'dst' / 'link.txt') == 'one.txt'
    # symlink as an ancestor of the item
    assert failure(env, action, paths=['escape/passwd'], dest='dst').code == 'symlink'
    # symlink as the destination
    assert failure(env, action, paths=['one.txt'], dest='escape').code == 'symlink'
    assert failure(env, action, paths=['one.txt'],
                   dest='escape/sub').code == 'symlink'
    assert os.path.lexists(doc / 'escape') and not (Path('/etc') / 'one.txt').exists()


@pytest.mark.parametrize('action', ['copy', 'move'])
def test_secret_and_blocked_names_are_refused(env, action):
    assert failure(env, action, paths=['.env'], dest='dst').code == 'secret'
    assert failure(env, action, paths=['src/deep/.env'], dest='dst').code == 'secret'
    assert failure(env, action, paths=['one.txt'], dest='.env').code == 'secret'
    assert failure(env, action, paths=['.htaccess'], dest='dst').code == 'blocked'
    assert failure(env, action, paths=['src/deep/run.sh'], dest='dst').code == 'blocked'
    assert not (env['doc'] / 'dst' / '.htaccess').exists()


@pytest.mark.parametrize('action', ['copy', 'move'])
def test_duplicates_and_nesting_are_invalid(env, action):
    assert failure(env, action, paths=['one.txt', 'one.txt'],
                   dest='dst').code == 'invalid'
    assert failure(env, action, paths=['src', 'src/a.txt'],
                   dest='dst').code == 'invalid'
    assert failure(env, action, paths=[], dest='dst').code == 'invalid'
    assert failure(env, action, paths=['x%d' % i for i in range(5001)],
                   dest='dst').code == 'invalid'


@pytest.mark.parametrize('action', ['copy', 'move'])
def test_missing_source_or_destination(env, action):
    assert failure(env, action, paths=['nope'], dest='dst').code == 'not_found'
    assert failure(env, action, paths=['one.txt'], dest='nodir').code == 'not_found'
    assert failure(env, action, paths=['one.txt'], dest='src/a.txt').code == 'not_dir'


def test_copy_respects_the_site_quota(env):
    (env['doc'] / 'big.bin').write_bytes(b'x' * (2 << 20))
    err = failure(env, 'copy', paths=['big.bin'], dest='dst', quota_mb=1)
    assert err.code == 'quota'
    assert not (env['doc'] / 'dst' / 'big.bin').exists()


def test_copy_respects_the_subscription_pool(env):
    (env['doc'] / 'big.bin').write_bytes(b'x' * 1000)
    err = failure(env, 'copy', paths=['big.bin'], dest='dst', quota_mb=None,
                  pool_limit_bytes=10_000, pool_used_bytes=9_500)
    assert err.code == 'quota'
    call(env, 'copy', paths=['big.bin'], dest='dst', quota_mb=None,
         pool_limit_bytes=10_000, pool_used_bytes=8_000)
    assert (env['doc'] / 'dst' / 'big.bin').stat().st_size == 1000


def test_copy_tree_quota_counts_whole_tree_and_leaves_nothing_behind(env):
    (env['doc'] / 'src' / 'blob.bin').write_bytes(b'x' * (2 << 20))
    err = failure(env, 'copy', paths=['src'], dest='dst', quota_mb=1)
    assert err.code == 'quota'
    assert not (env['doc'] / 'dst' / 'src').exists()
    assert not [p for p in (env['doc'] / 'dst').iterdir()]


def test_copy_stops_at_the_plan_and_the_disk(env, monkeypatch):
    pool = {'pool_limit_bytes': 1000, 'pool_used_bytes': 995}
    assert failure(env, 'copy', paths=['src'], dest='dst', **pool).code == 'quota'
    (env['doc'] / 'src' / 'big').write_bytes(b'x' * (17 << 20))
    monkeypatch.setattr(HELPER, 'DISK_RESERVE', 1 << 60)
    assert failure(env, 'copy', paths=['src'], dest='dst').code == 'disk_full'
    assert not [p for p in (env['doc'] / 'dst').iterdir()]


def test_failed_tree_copy_cleans_the_temp_directory(env, monkeypatch):
    original = HELPER.FileJail._copy_file
    calls = []

    def boom(self, *args, **kwargs):
        calls.append(1)
        if len(calls) > 1:
            raise OSError(5, 'io')
        return original(self, *args, **kwargs)

    monkeypatch.setattr(HELPER.FileJail, '_copy_file', boom)
    with pytest.raises(OSError):
        call(env, 'copy', paths=['src'], dest='dst')
    assert not [p for p in (env['doc'] / 'dst').iterdir()]


def test_copy_result_files_belong_to_the_site_user_without_exec_surprises(env):
    (env['doc'] / 'tool').write_text('x')
    os.chmod(env['doc'] / 'tool', 0o4755)
    call(env, 'copy', paths=['tool'], dest='dst')
    mode = stat.S_IMODE(os.lstat(env['doc'] / 'dst' / 'tool').st_mode)
    assert mode == 0o755
    assert os.lstat(env['doc'] / 'dst' / 'tool').st_uid == os.getuid()


# -- move -------------------------------------------------------------------

def test_move_file_and_directory(env):
    doc = env['doc']
    result = call(env, 'move', paths=['one.txt', 'src'], dest='dst')
    assert result['names'] == ['one.txt', 'src']
    assert (doc / 'dst' / 'one.txt').read_text() == 'one'
    assert (doc / 'dst' / 'src' / 'deep' / 'b.txt').read_text() == 'bravo'
    assert not (doc / 'one.txt').exists() and not (doc / 'src').exists()
    # nothing was filtered out of a move: everything travelled
    assert os.path.lexists(doc / 'dst' / 'src' / 'link.txt')


def test_move_into_itself_and_same_folder_are_invalid(env):
    for dest in ('src', 'src/deep'):
        assert failure(env, 'move', paths=['src'], dest=dest).code == 'invalid'
    assert failure(env, 'move', paths=['one.txt'], dest='').code == 'invalid'
    assert (env['doc'] / 'src' / 'a.txt').exists()


def test_move_conflict_and_overwrite_rules(env):
    doc = env['doc']
    (doc / 'dst' / 'one.txt').write_text('old')
    err = failure(env, 'move', paths=['one.txt'], dest='dst')
    assert err.code == 'exists' and err.message == 'one.txt'
    assert (doc / 'one.txt').exists()
    call(env, 'move', paths=['one.txt'], dest='dst', overwrite=True)
    assert (doc / 'dst' / 'one.txt').read_text() == 'one'
    assert not (doc / 'one.txt').exists()
    # directories are never replaced
    (doc / 'dst' / 'src').mkdir()
    assert failure(env, 'move', paths=['src'], dest='dst',
                   overwrite=True).code == 'exists'
    assert (doc / 'src' / 'a.txt').exists()


def test_move_is_all_or_nothing_on_conflict(env):
    (env['doc'] / 'dst' / 'one.txt').write_text('keep')
    assert failure(env, 'move', paths=['src/a.txt', 'one.txt'],
                   dest='dst').code == 'exists'
    assert (env['doc'] / 'src' / 'a.txt').exists()


def test_move_two_sources_with_the_same_name_conflict(env):
    (env['doc'] / 'dst' / 'x').mkdir()
    (env['doc'] / 'one' ).mkdir()
    (env['doc'] / 'one' / 'a.txt').write_text('1')
    err = failure(env, 'move', paths=['src/a.txt', 'one/a.txt'], dest='dst')
    assert err.code == 'exists' and err.message == 'a.txt'
    assert (env['doc'] / 'src' / 'a.txt').exists()


def test_move_refuses_root_owned_foreign_files(env, monkeypatch):
    monkeypatch.setattr(HELPER, '_owner_ok', lambda value, uid, allow_root=True: False)
    assert failure(env, 'move', paths=['one.txt'], dest='dst').code in (
        'wrong_owner', 'not_ready')


def test_move_is_audited_without_paths_in_detail(env):
    call(env, 'move', paths=['one.txt'], dest='dst')
    line = json.loads((env['tmp'] / 'audit.log').read_text().splitlines()[-1])
    assert line['action'] == 'move' and line['detail']['count'] == 1


# -- directory size (usage with path) ---------------------------------------

def test_usage_with_a_path_measures_only_that_directory(env):
    whole = call(env, 'usage')
    sub = call(env, 'usage', path='src')
    assert sub['bytes'] < whole['bytes']
    assert sub['bytes'] >= len('alpha') + len('bravo')
    assert sub['partial'] is False
    # symlinks are not followed: /etc is not counted
    assert sub['bytes'] < 10_000


def test_usage_path_rejects_traversal_symlink_secret_and_missing(env):
    assert failure(env, 'usage', path='../x').code == 'invalid'
    assert failure(env, 'usage', path='escape').code == 'symlink'
    assert failure(env, 'usage', path='nope').code == 'not_found'
    assert failure(env, 'usage', path='src/a.txt').code == 'not_dir'
    assert failure(env, 'usage', path='.cpfm-trash').code == 'invalid'
    (env['doc'] / '.env.d').mkdir()
    assert failure(env, 'usage', path='.env.d').code == 'secret'


def test_usage_is_bounded_and_reports_partial(env, monkeypatch):
    for index in range(20):
        (env['doc'] / 'src' / ('f%d' % index)).write_text('x')
    monkeypatch.setattr(HELPER, 'MAX_SCAN_ENTRIES', 5)
    assert call(env, 'usage', path='src')['partial'] is True


# -- scoped search ----------------------------------------------------------

def test_search_can_start_below_the_root_and_keeps_root_relative_paths(env):
    found = call(env, 'search', q='txt', path='src')
    paths = sorted(item['path'] for item in found['results'])
    assert paths == ['src/a.txt', 'src/deep/b.txt']
    assert call(env, 'search', q='one')['results'][0]['path'] == 'one.txt'


def test_search_path_cannot_escape(env):
    assert failure(env, 'search', q='x', path='../x').code == 'invalid'
    assert failure(env, 'search', q='x', path='escape').code == 'symlink'
    assert failure(env, 'search', q='x', path='.cpfm-trash').code == 'invalid'


# -- between two sites (administrators) -------------------------------------

OTHER = 'bbbbbbbb-1111-4111-8111-111111111111'


def far(env, mode, paths, dest='', **extra):
    return env['jail'].dispatch('transfer', {
        'mode': mode, 'source': request(paths=paths),
        'target': request(site_id=OTHER, domain='other.example', root='storage', dest=dest), **extra})


@pytest.fixture
def other(env):
    storage = env['tmp'] / 'home' / HELPER.site_user(OTHER) / 'storage'
    storage.mkdir(parents=True)
    return storage


def test_transfer_copies_everything(env, other):
    assert far(env, 'copy', ['src'])['names'] == ['src']
    assert (other / 'src/deep/b.txt').read_text() == 'bravo' and (other / 'src/deep/.env').exists()
    assert os.readlink(other / 'src/link.txt') == 'one.txt'
    assert (env['doc'] / 'src/a.txt').exists()
    with pytest.raises(HELPER.Failure) as caught:
        far(env, 'copy', ['src'])
    assert caught.value.code == 'exists'


def test_transfer_move_keeps_the_original_when_something_was_left_out(env, other):
    os.mkfifo(env['doc'] / 'src' / 'pipe')
    out = far(env, 'move', ['one.txt', 'src'])
    assert out['kept'] == ['src'] and (env['doc'] / 'src').exists()          # it holds a pipe
    assert not (env['doc'] / 'one.txt').exists() and (other / 'one.txt').read_text() == 'one'
    assert len(call(env, 'trash_list')['items']) == 1                      # recoverable


def test_transfer_refuses_links_traversal_and_same_area(env, other):
    os.symlink('/etc', other / 'out')
    for paths, dest, code in ((['escape/passwd'], '', 'symlink'), (['../x'], '', 'invalid'), (['one.txt'], 'out', 'symlink'),
                              (['one.txt'], '../x', 'invalid')):
        with pytest.raises(HELPER.Failure) as caught:
            far(env, 'copy', paths, dest)
        assert caught.value.code == code
    with pytest.raises(HELPER.Failure):
        env['jail'].dispatch('transfer', {'mode': 'copy', 'source': request(paths=['one.txt']),
                                          'target': request(dest='dst')})


def test_container_owned_files_are_accepted_and_keep_their_owner():
    uid = HELPER.CONTAINER_IDS.start + 1000
    info = os.stat_result((0o100644, 0, 0, 1, uid, uid, 0, 0, 0, 0))
    assert HELPER._owner_ok(uid, 996) and not HELPER._owner_ok(1000, 996)
    assert HELPER.FileJail._keep_owner(info, {'uid': 996, 'gid': 996}) == (uid, uid)
    assert HELPER.FileJail._keep_owner(None, {'uid': 996, 'gid': 995}) == (996, 995)


def test_a_full_audit_log_is_rotated_not_silenced(env, monkeypatch):
    monkeypatch.setattr(HELPER, 'AUDIT_LIMIT', 10)
    log = env['tmp'] / 'audit.log'
    log.write_text('x' * 20)
    env['jail'].dispatch('mkdir', request(name='fresh', mode=0o755))
    assert 'mkdir' in log.read_text()
    assert (env['tmp'] / 'audit.log.1').read_text() == 'x' * 20
