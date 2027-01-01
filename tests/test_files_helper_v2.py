"""Root-helper v2: trash lifecycle, safe zip extraction, bounded search."""
import importlib.machinery
import importlib.util
import json
import gzip
import io
import tarfile
import os
import stat
import time
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]
LOADER = importlib.machinery.SourceFileLoader(
    'cloudpanel_files_helper_v2', str(ROOT / 'ops' / 'cloudpanel-files-helper'))
SPEC = importlib.util.spec_from_loader(LOADER.name, LOADER)
HELPER = importlib.util.module_from_spec(SPEC)
LOADER.exec_module(HELPER)

SITE = 'aaaaaaaa-1111-4111-8111-111111111111'
DOMAIN = 'example.com'
TRASH = '.cpfm-trash'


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
    (doc / 'secret.env').write_text('x')
    (storage / 'cache.txt').write_text('cache')
    os.symlink('/etc', doc / 'escape')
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


def make_zip(path, entries, compression=zipfile.ZIP_DEFLATED):
    with zipfile.ZipFile(path, 'w', compression) as archive:
        for name, content in entries:
            archive.writestr(name, content)
    return path


def zip_bytes(entries):
    import io
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, 'w', zipfile.ZIP_DEFLATED) as archive:
        for name, content in entries:
            archive.writestr(name, content)
    return buffer.getvalue()


# -- trash ------------------------------------------------------------------

def test_delete_moves_to_trash_and_hides_it(env):
    result = call(env, 'delete', path='sub/a.txt', trash=True, actor='u1')
    assert result['trash_id'] and len(result['trash_id']) == 32
    assert not (env['doc'] / 'sub' / 'a.txt').exists()
    assert (env['doc'] / TRASH / result['trash_id'] / 'payload').exists()
    listed = {entry['name'] for entry in call(env, 'list')['entries']}
    assert 'sub' in listed and TRASH not in listed


def test_trash_list_metadata(env):
    result = call(env, 'delete', path='sub/a.txt', trash=True, actor='u1')
    data = call(env, 'trash_list')
    assert data['retention_days'] == 30
    item = data['items'][0]
    assert item['id'] == result['trash_id']
    assert item['path'] == 'sub/a.txt'
    assert item['actor'] == 'u1'
    assert item['type'] == 'file'
    assert item['size'] == 3
    assert data['removed'] == 0


def test_trash_delete_directory_is_atomic(env):
    (env['doc'] / 'tree' / 'deep').mkdir(parents=True)
    (env['doc'] / 'tree' / 'deep' / 'x.txt').write_text('x')
    result = call(env, 'delete', path='tree', trash=True, recursive=True)
    assert not (env['doc'] / 'tree').exists()
    assert (env['doc'] / TRASH / result['trash_id'] / 'payload' / 'deep' / 'x.txt').exists()
    assert call(env, 'trash_list')['items'][0]['type'] == 'dir'


def test_trash_restore_roundtrip_file_and_dir(env):
    file_id = call(env, 'delete', path='sub/a.txt', trash=True)['trash_id']
    restored = call(env, 'trash_restore', id=file_id)
    assert restored['path'] == 'sub/a.txt'
    assert (env['doc'] / 'sub' / 'a.txt').read_text() == 'abc'
    (env['doc'] / 'tree').mkdir()
    (env['doc'] / 'tree' / 'y.txt').write_text('y')
    dir_id = call(env, 'delete', path='tree', trash=True, recursive=True)['trash_id']
    assert call(env, 'trash_restore', id=dir_id)['path'] == 'tree'
    assert (env['doc'] / 'tree' / 'y.txt').read_text() == 'y'


def test_trash_restore_refuses_existing_target(env):
    (env['doc'] / 'sub' / 'a.txt').write_text('new')
    trash_id = call(env, 'delete', path='sub/a.txt', trash=True)['trash_id']
    (env['doc'] / 'sub' / 'a.txt').write_text('present')
    assert failure(env, 'trash_restore', id=trash_id) == 'exists'


def test_trash_restore_rejects_tampered_traversal_meta(env):
    trash_id = call(env, 'delete', path='sub/a.txt', trash=True)['trash_id']
    meta = env['doc'] / TRASH / trash_id / 'meta.json'
    data = json.loads(meta.read_text())
    data['original'] = '../../etc/passwd'
    meta.write_text(json.dumps(data))
    assert failure(env, 'trash_restore', id=trash_id) == 'invalid'


def test_trash_restore_rejects_secret_meta_path(env):
    trash_id = call(env, 'delete', path='sub/a.txt', trash=True)['trash_id']
    meta = env['doc'] / TRASH / trash_id / 'meta.json'
    data = json.loads(meta.read_text())
    data['original'] = 'sub/.env'
    meta.write_text(json.dumps(data))
    assert failure(env, 'trash_restore', id=trash_id) == 'invalid'


def test_trash_restores_a_link_as_a_link(env):
    trash_id = call(env, 'delete', path='escape', trash=True)['trash_id']
    assert call(env, 'trash_list')['items'][0]['type'] == 'symlink'
    call(env, 'trash_restore', id=trash_id)
    assert os.readlink(env['doc'] / 'escape') == '/etc'


def test_trash_restore_missing_and_invalid_id(env):
    assert failure(env, 'trash_restore', id='f' * 32) == 'not_found'
    assert failure(env, 'trash_restore', id='../x') == 'invalid'


def test_trash_purge_removes_payload(env):
    trash_id = call(env, 'delete', path='sub/a.txt', trash=True)['trash_id']
    call(env, 'trash_purge', id=trash_id)
    assert not (env['doc'] / TRASH / trash_id).exists()
    assert call(env, 'trash_list')['items'] == []
    assert failure(env, 'trash_purge', id=trash_id) == 'not_found'


def test_trash_gc_removes_expired_only(env):
    old_id = call(env, 'delete', path='sub/a.txt', trash=True)['trash_id']
    fresh_id = call(env, 'delete', path='index.php', trash=True)['trash_id']
    meta = env['doc'] / TRASH / old_id / 'meta.json'
    data = json.loads(meta.read_text())
    data['ts'] = int(time.time()) - HELPER.TRASH_RETENTION - 10
    meta.write_text(json.dumps(data))
    listed = call(env, 'trash_list')
    assert [item['id'] for item in listed['items']] == [fresh_id]
    assert not (env['doc'] / TRASH / old_id).exists()


def test_trash_rejects_when_trash_dir_is_symlink(env):
    outside = env['tmp'] / 'outside-trash'
    outside.mkdir()
    os.symlink(outside, env['doc'] / TRASH)
    assert failure(env, 'delete', path='sub/a.txt', trash=True) == 'symlink'
    assert (env['doc'] / 'sub' / 'a.txt').exists()


def test_list_hides_internal_temp_files(env):
    (env['doc'] / '.cpfm-temp').write_text('x')
    (env['doc'] / '.cpfm-trash').mkdir()
    names = {entry['name'] for entry in call(env, 'list')['entries']}
    assert '.cpfm-temp' not in names and '.cpfm-trash' not in names


def test_permanent_delete_still_supported(env):
    assert call(env, 'delete', path='sub/a.txt')['removed'] == 1
    assert not (env['doc'] / 'sub' / 'a.txt').exists()
    assert not (env['doc'] / TRASH).exists()


# -- extract ----------------------------------------------------------------

def zip_with(path, entries):
    """Entries are (name, data[, mode of the Unix kind]) in this order."""
    with zipfile.ZipFile(path, 'w', zipfile.ZIP_DEFLATED) as archive:
        for name, data, *mode in entries:
            info = zipfile.ZipInfo(name)
            info.external_attr = (mode[0] if mode else stat.S_IFREG | 0o644) << 16
            archive.writestr(info, data)


LINK = stat.S_IFLNK | 0o777


def leftovers(env):
    return [p for p in env['doc'].rglob('.cpfm-extract-*')]


def test_extract_nested_and_modes(env):
    zip_with(env['doc'] / 'arc.zip', [('a/b.txt', 'hello'), ('c.txt', 'world'),
                                      ('artisan', 'run', stat.S_IFREG | 0o4777)])
    data = call(env, 'extract', path='arc.zip', dest='out', confirm='arc.zip')
    assert data['files'] == 3 and data['bytes'] == 13 and data['skipped'] == 0
    out = env['doc'] / 'out'
    assert (out / 'a' / 'b.txt').read_text() == 'hello'
    assert stat.S_IMODE((out / 'c.txt').stat().st_mode) == 0o644
    # A program stays one; never writable for others, never setuid.
    assert stat.S_IMODE((out / 'artisan').stat().st_mode) == 0o755
    assert not leftovers(env)


def test_extract_a_production_laravel_zip_where_it_lies(env):
    """The case the limits were in the way of: everything as it is, into the root."""
    doc = env['doc']
    zip_with(doc / 'site.zip',
             [('vendor/', '', stat.S_IFDIR | 0o755), ('.env', 'APP_KEY=1'), ('public/.htaccess', 'x'),
              ('public/index.php', '<?php'), ('storage/oauth-private.key', 'k'), ('vendor/tool.sh', 'sh'),
              ('storage/app/public/logo.png', 'png'), ('public/storage', '../storage/app/public', LINK)]
             + [('vendor/p%d/F%d.php' % (i // 50, i), '<?php') for i in range(6000)])
    data = call(env, 'extract', path='site.zip', dest='', overwrite=True, open_secrets=True)
    assert data['files'] == 6007 and data['skipped'] == 0
    assert (doc / '.env').read_text() == 'APP_KEY=1' and (doc / 'public/.htaccess').exists()
    assert os.readlink(doc / 'public/storage') == '../storage/app/public'
    assert (doc / 'public/storage/logo.png').read_text() == 'png'
    assert len(list((doc / 'vendor').rglob('*.php'))) == 6000 and not leftovers(env)
    # and it can be opened, changed, packed, copied and deleted again
    assert call(env, 'read', path='.env', open_secrets=True)['size'] == 9
    packed = call(env, 'archive', path='', open_secrets=True)
    with zipfile.ZipFile(packed['spool']) as archive:
        names = archive.namelist()
        assert '.env' in names and archive.read('public/storage') == b'../storage/app/public'
        assert stat.S_ISLNK(archive.getinfo('public/storage').external_attr >> 16)
    os.unlink(packed['spool'])
    copied = call(env, 'copy', paths=['vendor', 'public'], dest='sub', open_secrets=True)
    assert copied['skipped'] == 0 and os.path.islink(doc / 'sub/public/storage')
    call(env, 'delete', path='vendor', recursive=True)
    assert not (doc / 'vendor').exists()


def test_extract_delete_archive(env):
    zip_with(env['doc'] / 'arc.zip', [('a.txt', 'x')])
    assert call(env, 'extract', path='arc.zip', dest='out', delete_archive=True)['files'] == 1
    assert not (env['doc'] / 'arc.zip').exists()
    # a file of the ZIP's own name is not the ZIP
    zip_with(env['doc'] / 'arc.zip', [('arc.zip', 'inner')])
    call(env, 'extract', path='arc.zip', dest='', overwrite=True, delete_archive=True)
    assert (env['doc'] / 'arc.zip').read_text() == 'inner'


def test_extract_merges_into_folders_both_have(env):
    doc = env['doc']
    (doc / 'storage/app').mkdir(parents=True)
    (doc / 'storage/app/upload.jpg').write_text('of a visitor')
    (doc / 'storage/app/both.txt').write_text('old')
    zip_with(doc / 'arc.zip', [('storage/app/both.txt', 'new'), ('storage/new.txt', 'n')])
    data = call(env, 'extract', path='arc.zip', dest='')
    assert (doc / 'storage/app/both.txt').read_text() == 'old' and data['skipped'] == 1
    assert data['files'] == 1        # only what was really put in place
    assert data['skipped_names'] == ['storage/app/both.txt'] and (doc / 'storage/new.txt').exists()
    assert call(env, 'extract', path='arc.zip', dest='', overwrite=True)['skipped'] == 0
    assert (doc / 'storage/app/both.txt').read_text() == 'new'
    assert (doc / 'storage/app/upload.jpg').read_text() == 'of a visitor' and not leftovers(env)


def test_extract_over_a_link_a_file_and_a_folder(env):
    doc = env['doc']
    (doc / 'real').mkdir()
    (doc / 'public').mkdir()
    os.symlink(doc / 'real', doc / 'public/storage')      # absolute, leads into the site
    (doc / 'folder').mkdir()
    (doc / 'folder/keep.txt').write_text('k')
    (doc / 'file').write_text('f')
    outside = env['tmp'] / 'outside'
    outside.mkdir()
    os.symlink(outside, doc / 'away')
    zip_with(doc / 'arc.zip', [('public/storage/a.txt', 'a'), ('folder', 'a file'), ('file/b.txt', 'b'),
                               ('away/c.txt', 'c')])
    data = call(env, 'extract', path='arc.zip', dest='', overwrite=True)
    assert (doc / 'real/a.txt').read_text() == 'a' and os.path.islink(doc / 'public/storage')
    assert (doc / 'folder/keep.txt').exists() and data['skipped_names'] == ['folder']
    assert (doc / 'file/b.txt').read_text() == 'b'
    # A link that leaves the site is replaced, never written through.
    assert not list(outside.iterdir()) and (doc / 'away/c.txt').read_text() == 'c'
    assert not os.path.islink(doc / 'away') and not leftovers(env)


@pytest.mark.parametrize('name', ['../evil.txt', 'a/../../x', 'a\\..\\..\\x', '/../x'])
def test_extract_path_out_of_the_folder_is_refused(env, name):
    (env['doc'] / 'arc.zip').write_bytes(zip_bytes([('ok.txt', 'x'), (name, 'x')]))
    assert failure(env, 'extract', path='arc.zip', dest='out') == 'zip_path'
    assert not (env['doc'] / 'out').exists() and not leftovers(env)


@pytest.mark.parametrize('name,place', [('/etc/passwd', 'etc/passwd'), ('a\\b.txt', 'a/b.txt'),
                                        ('./x', 'x'), ('x/./y', 'x/y'), ('a//b', 'a/b')])
def test_extract_odd_names_land_inside(env, name, place):
    (env['doc'] / 'arc.zip').write_bytes(zip_bytes([(name, 'x')]))
    assert call(env, 'extract', path='arc.zip', dest='out')['files'] == 1
    assert (env['doc'] / 'out' / place).read_text() == 'x'


def test_extract_names_without_the_utf8_mark(env):
    raw = zip_bytes([('caXXYY.txt', 'mac'), ('kaZ.txt', 'win')])
    raw = raw.replace(b'caXXYY.txt', 'cağı.txt'.encode()).replace(b'kaZ.txt', 'kaş.txt'.encode('cp857'))
    (env['doc'] / 'arc.zip').write_bytes(raw)
    call(env, 'extract', path='arc.zip', dest='out')
    assert sorted(p.name for p in (env['doc'] / 'out').iterdir()) == ['cağı.txt', 'kaş.txt']


def test_extract_links_come_last_and_are_never_written_through(env):
    outside = env['tmp'] / 'outside'
    outside.mkdir()
    zip_with(env['doc'] / 'arc.zip', [('link', str(outside), LINK), ('link/evil.txt', 'x'),
                                      ('up', '../../..', LINK), ('up/evil.txt', 'x')])
    data = call(env, 'extract', path='arc.zip', dest='out')
    assert not list(outside.iterdir()) and (env['doc'] / 'out/link/evil.txt').read_text() == 'x'
    assert data['skipped'] == 2 and data['skipped_names'] == ['link', 'up']
    # and a second ZIP does not get through a link the first one left either
    zip_with(env['doc'] / 'one.zip', [('door', str(outside), LINK)])
    zip_with(env['doc'] / 'two.zip', [('door/evil.txt', 'x')])
    call(env, 'extract', path='one.zip', dest='')
    assert os.readlink(env['doc'] / 'door') == str(outside)
    assert call(env, 'extract', path='two.zip', dest='')['skipped_names'] == ['door']
    call(env, 'extract', path='two.zip', dest='', overwrite=True)
    assert not list(outside.iterdir())
    os.symlink(outside, env['doc'] / 'door2')
    assert failure(env, 'extract', path='two.zip', dest='door2') in ('symlink', 'not_dir')


def test_extract_says_why_a_zip_does_not_open(env, monkeypatch):
    path = env['doc'] / 'arc.zip'
    raw = bytearray(zip_bytes([('x.txt', 'x' * 100)]))
    central = raw.find(b'PK\x01\x02')
    locked = bytearray(raw)
    locked[6] |= 1
    locked[central + 8] |= 1
    odd = bytearray(raw)
    odd[8] = odd[central + 10] = 9                         # Deflate64
    broken = bytearray(raw)
    broken[40] ^= 0xff
    for data, code in ((locked, 'zip_password'), (odd, 'zip_method'), (broken, 'zip_broken'),
                       (raw[:60], 'zip_broken'), (b'Rar!', 'zip_broken')):
        path.write_bytes(bytes(data))
        assert failure(env, 'extract', path='arc.zip', dest='') == code
        assert not leftovers(env) and not (env['doc'] / 'x.txt').exists()
    monkeypatch.setattr(HELPER, 'MAX_ENTRIES', 2)
    zip_with(path, [('a', '1'), ('b', '2'), ('c', '3')])
    assert failure(env, 'extract', path='arc.zip', dest='') == 'zip_entries'


def test_extract_stops_at_the_plan_and_the_disk(env, monkeypatch):
    zip_with(env['doc'] / 'arc.zip', [('a.txt', 'x' * 5000)])
    pool = {'pool_limit_bytes': 10000, 'pool_used_bytes': 6000}
    assert failure(env, 'extract', path='arc.zip', dest='out', **pool) == 'quota'
    monkeypatch.setattr(HELPER, 'DISK_RESERVE', 1 << 60)
    assert failure(env, 'extract', path='arc.zip', dest='out') == 'disk_full'
    assert not (env['doc'] / 'out').exists()


def test_extract_twice_listed_name_and_panel_folders(env):
    (env['doc'] / 'arc.zip').write_bytes(zip_bytes([('a.txt', '1'), ('a.txt', '2'), ('.cpfm-trash/x', 'x')]))
    call(env, 'extract', path='arc.zip', dest='out')
    assert [p.name for p in (env['doc'] / 'out').iterdir()] == ['a.txt']
    assert (env['doc'] / 'out/a.txt').read_text() == '2'


def tar_with(path, entries, mode='w:gz'):
    """Entries are (name, data or link target[, tar type[, mode]])."""
    with tarfile.open(path, mode) as archive:
        for name, data, *more in entries:
            info = tarfile.TarInfo(name)
            info.type = more[0] if more else tarfile.REGTYPE
            info.mode = more[1] if len(more) > 1 else 0o644
            if info.type in (tarfile.SYMTYPE, tarfile.LNKTYPE):
                info.linkname, data = data, ''
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data.encode()))


@pytest.mark.parametrize('name,mode', [('site.tar.gz', 'w:gz'), ('site.tar', 'w'), ('odd.zip', 'w:gz')])
def test_extract_a_site_backup_of_another_panel(env, name, mode):
    doc, long = env['doc'], 'k' * 120 + '/' + 'u' * 60 + '.php'
    tar_with(doc / name, [('./ornek.com/', '', tarfile.DIRTYPE, 0o755),
                          ('./ornek.com/index.php', '<?php echo 1;'), ('./ornek.com/artisan', 'run', tarfile.REGTYPE, 0o4777),
                          ('./ornek.com/ikiz.php', './ornek.com/index.php', tarfile.LNKTYPE),
                          ('./ornek.com/storage', '../depo', tarfile.SYMTYPE),
                          ('./ornek.com/boru', '', tarfile.FIFOTYPE), ('./ornek.com/çığ.txt', 'x'),
                          ('./ornek.com/' + long, 'uzun')], mode)
    data = call(env, 'extract', path=name, dest='', open_secrets=True)
    out = doc / 'ornek.com'
    assert data['files'] == 6 and data['skipped_names'] == ['./ornek.com/boru']
    assert (out / 'index.php').read_text() == (out / 'ikiz.php').read_text() == '<?php echo 1;'
    assert stat.S_IMODE((out / 'artisan').stat().st_mode) == 0o755
    assert os.readlink(out / 'storage') == '../depo' and (out / 'çığ.txt').exists()
    assert (out / long).read_text() == 'uzun' and not leftovers(env)


def test_extract_refuses_a_bad_tar(env, monkeypatch):
    path = env['doc'] / 'arc.tar.gz'
    for name in ('../x.txt', 'a/../../x.txt'):
        tar_with(path, [(name, 'x')])
        assert failure(env, 'extract', path='arc.tar.gz', dest='') == 'zip_path'
    tar_with(path, [('a.txt', 'x' * 3000), ('b.txt', 'y')], 'w')
    whole = bytearray(path.read_bytes())
    damaged = bytearray(whole)
    damaged[512 + 3072 + 20] ^= 0xff                       # the second header
    tar_with(path, [('a.txt', 'x' * 3000), ('b.txt', 'y')])
    packed = path.read_bytes()
    huge = tarfile.TarInfo('h')
    huge.type, huge.size = tarfile.GNUTYPE_LONGNAME, 1 << 40
    for data in (damaged, whole[:1500], packed[:-30], gzip.compress(b'SELECT 1;' * 200),
                 huge.tobuf(tarfile.GNU_FORMAT) + b'\0' * 2048):
        path.write_bytes(bytes(data))
        assert failure(env, 'extract', path='arc.tar.gz', dest='') == 'zip_broken'
        assert not leftovers(env) and not (env['doc'] / 'a.txt').exists()
    monkeypatch.setattr(HELPER, 'MAX_ENTRIES', 2)
    tar_with(path, [('a', '1'), ('b', '2'), ('c', '3')])
    assert failure(env, 'extract', path='arc.tar.gz', dest='') == 'zip_entries'


def test_extract_rejects_symlink_archive(env):
    make_zip(env['tmp'] / 'real.zip', [('a.txt', 'x')])
    os.symlink(env['tmp'] / 'real.zip', env['doc'] / 'arc.zip')
    assert failure(env, 'extract', path='arc.zip', dest='out') == 'symlink'


def test_extract_dest_traversal(env):
    make_zip(env['doc'] / 'arc.zip', [('a.txt', 'x')])
    for dest in ('../out', '/tmp/x', 'a/../../x', 'x' * 300):
        assert failure(env, 'extract', path='arc.zip', dest=dest) == 'invalid'
    (env['doc'] / 'file').write_text('x')
    assert failure(env, 'extract', path='arc.zip', dest='file') == 'not_dir'


def test_extract_failure_leaves_the_folder_as_it_was(env, monkeypatch):
    (env['doc'] / 'a.txt').write_text('old')
    make_zip(env['doc'] / 'arc.zip', [('a.txt', 'a'), ('b.txt', 'b')])
    original, calls = HELPER.FileJail._extract_file, []

    def flaky(self, *args):
        calls.append(1)
        if len(calls) == 2:
            raise HELPER.Failure('io', 'boom')
        return original(self, *args)

    monkeypatch.setattr(HELPER.FileJail, '_extract_file', flaky)
    assert failure(env, 'extract', path='arc.zip', dest='', overwrite=True) == 'io'
    assert (env['doc'] / 'a.txt').read_text() == 'old' and not (env['doc'] / 'b.txt').exists()
    assert not leftovers(env)


def test_extract_clears_what_a_cut_off_run_left(env):
    old, young = env['doc'] / '.cpfm-extract-old', env['doc'] / '.cpfm-extract-young'
    for folder in (old, young):
        (folder / 'x').mkdir(parents=True)
    os.utime(old, (1, 1))
    make_zip(env['doc'] / 'arc.zip', [])
    data = call(env, 'extract', path='arc.zip', dest='')
    assert data['files'] == 0 and not old.exists() and young.exists()


def test_php_put_here_through_the_panel_is_noted_for_the_scan(env):
    known = env['tmp'] / 'malware' / 'known'
    known.parent.mkdir()
    env['jail'].known_root = known
    zip_with(env['doc'] / 'arc.zip', [('app/a.php', '<?php 1;'), ('app/b.txt', 'x')])
    call(env, 'extract', path='arc.zip', dest='sub')
    [note] = known.iterdir()
    data = json.loads(note.read_text())
    assert note.name.startswith(DOMAIN + '@') and stat.S_IMODE(note.stat().st_mode) == 0o600
    assert data['root'] == str(env['doc'] / 'sub') and list(data['files']) == ['app/a.php']
    assert data['files']['app/a.php'] == HELPER.hashlib.sha256(b'<?php 1;').hexdigest()


# -- search -----------------------------------------------------------------

def test_search_name_case_insensitive(env):
    data = call(env, 'search', q='A.TXT')
    assert [item['path'] for item in data['results']] == ['sub/a.txt']
    assert data['results'][0]['type'] == 'file'
    assert data['truncated'] is False


def test_search_type_filter(env):
    assert [item['path'] for item in call(env, 'search', q='sub', type='dir')['results']] == ['sub']
    assert call(env, 'search', q='sub', type='file')['results'] == []


def test_search_skips_symlinks_and_internal(env):
    os.symlink('/etc', env['doc'] / 'linkdir')
    (env['doc'] / TRASH).mkdir()
    (env['doc'] / TRASH / 'hidden.txt').write_text('x')
    paths = [item['path'] for item in call(env, 'search', q='hidden')['results']]
    assert paths == []
    paths = [item['path'] for item in call(env, 'search', q='linkdir')['results']]
    assert paths == []


def test_search_marks_secret(env):
    (env['doc'] / '.env').write_text('X=1')
    result = call(env, 'search', q='.env')['results']
    assert result and result[0]['secret'] is True


def test_search_does_not_scan_content(env):
    (env['doc'] / 'plain.txt').write_text('needle-in-content')
    assert call(env, 'search', q='needle-in-content')['results'] == []


def test_search_limit_and_truncated(env):
    for index in range(5):
        (env['doc'] / ('hit%d.txt' % index)).write_text('x')
    data = call(env, 'search', q='hit', limit=2)
    assert len(data['results']) == 2
    assert data['truncated'] is True


def test_search_depth_cap(env, monkeypatch):
    monkeypatch.setattr(HELPER, 'MAX_SEARCH_DEPTH', 1)
    (env['doc'] / 'a' / 'b').mkdir(parents=True)
    (env['doc'] / 'a' / 'b' / 'deep.txt').write_text('x')
    assert call(env, 'search', q='deep')['results'] == []


@pytest.mark.parametrize('overrides,code', [
    ({'q': ''}, 'invalid'), ({'q': '   '}, 'invalid'),
    ({'q': 'x' * 200}, 'invalid'), ({'q': 'a', 'type': 'other'}, 'invalid'),
])
def test_search_validation(env, overrides, code):
    assert failure(env, 'search', **overrides) == code


def test_search_limit_is_clamped(env):
    assert call(env, 'search', q='a', limit=0)['limit'] == 1
    assert call(env, 'search', q='a', limit=9999)['limit'] == HELPER.MAX_SEARCH_RESULTS


def test_search_result_paths_are_relative(env):
    for item in call(env, 'search', q='a.txt')['results']:
        assert not item['path'].startswith('/') and '..' not in item['path'].split('/')


def test_search_inside_files(env):
    doc = env['doc']
    (doc / 'config.php').write_text('<?php\n$x = 1;\n$host = "DB.example";\n$y = "db.EXAMPLE";\n')
    (doc / 'image.bin').write_bytes(b'\0\1db.example')
    (doc / '.env').write_text('HOST=db.example')
    (doc / 'big.txt').write_text('db.example' + 'x' * HELPER.MAX_CONTENT_FILE)
    (doc / 'long.js').write_text('a' * 5000 + 'db.example' + 'b' * 5000)
    os.symlink(doc / 'config.php', doc / 'link.php')
    os.mkfifo(doc / 'pipe')
    found = {item['path']: item for item in
             call(env, 'search', q='db.example', content=True)['results']}
    assert set(found) == {'config.php', 'long.js'}
    assert found['config.php']['line'] == 3 and found['config.php']['matches'] == 2
    assert found['config.php']['text'] == '$host = "DB.example";'
    assert 'db.example' in found['long.js']['text']
    assert len(found['long.js']['text']) <= HELPER.MAX_CONTENT_LINE + 1
    # The text is a plain string, never a pattern.
    assert call(env, 'search', q='db.*ple', content=True)['results'] == []
    assert failure(env, 'search', q='x', content='yes') == 'invalid'


def test_stat_reports_type_without_following_links(env):
    assert call(env, 'stat', path='sub/a.txt')['size'] == 3
    assert call(env, 'stat', path='sub')['type'] == 'dir'
    assert call(env, 'stat', path='escape')['type'] == 'other'
    assert call(env, 'stat', path='yok.txt')['type'] is None
    assert failure(env, 'stat', path='escape/passwd') in ('symlink', 'not_found', 'not_dir')


def test_upload_accepts_what_the_api_assembles():
    import sys
    sys.path.insert(0, str(ROOT / 'services' / 'control-api'))
    import files_api
    assert HELPER.MAX_UPLOAD >= files_api.MAX_CHUNKED_UPLOAD
