"""Full host disaster recovery (2026-12-13 drill): accounts artifact, owner
mapping, host restore fixes in backup_helper and ops/cloudpanel-dr-restore."""
import importlib.machinery
import importlib.util
import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest

ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT / 'services' / 'control-api'))
sys.path.insert(0, str(ROOT / 'services' / 'control-api' / 'tests'))

import backup_helper as bh  # noqa: E402
from backup_util import manifest_of, run, write_config, write_tree  # noqa: E402

DR = ROOT / 'ops' / 'cloudpanel-dr-restore'
SITE = 'ks0d30fdca553b4c75b6'


@pytest.fixture(autouse=True)
def backup_state(tmp_path_factory, monkeypatch):
    monkeypatch.setenv('CLOUDPANEL_BACKUP_STATE_DIR', str(tmp_path_factory.mktemp('backup-state')))


def load_dr():
    loader = importlib.machinery.SourceFileLoader('cloudpanel_dr_restore', str(DR))
    spec = importlib.util.spec_from_loader('cloudpanel_dr_restore', loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def fake_host(root):
    root = Path(root)
    (root / 'etc').mkdir(parents=True)
    (root / 'etc/passwd').write_text('\n'.join([
        'root:x:0:0:root:/root:/bin/bash',
        'clp:x:1000:1000::/home/clp:/usr/sbin/nologin',
        'katmanpanel:x:1001:1002::/home/katmanpanel:/usr/sbin/nologin',
        '%s:x:1002:1003::/home/%s:/usr/sbin/nologin' % (SITE, SITE),
        'operator:x:1500:1500::/home/operator:/bin/bash',
        'controlapi:x:996:996::/nonexistent:/usr/sbin/nologin',
        'vmail:x:5000:5000::/var/vmail:/usr/sbin/nologin']) + '\n')
    (root / 'etc/group').write_text('\n'.join([
        'root:x:0:', 'clp:x:1000:', 'katmanpanel:x:1002:', '%s:x:1003:' % SITE,
        'operator:x:1500:', 'controlapi:x:996:', 'vmail:x:5000:',
        'sftpusers:x:1600:%s' % SITE]) + '\n')
    (root / 'etc/shadow').write_text('\n'.join([
        'root:$6$secrethash$abc:19000::::::',
        'katmanpanel:!$6$lockedhash$def:19000::::::',
        '%s:!:19000::::::' % SITE,
        'operator:$6$operatorhash$ghi:19000::::::']) + '\n')
    for name in ('katmanpanel', SITE, 'operator'):
        for leaf in ('htdocs/example.test/deep', 'logs/nginx', 'logs/php', 'tmp'):
            (root / 'home' / name / leaf).mkdir(parents=True, exist_ok=True)
    data = root / 'home/clp/htdocs/app/data'
    data.mkdir(parents=True)
    with sqlite3.connect(data / 'db.sq3') as db:
        db.execute('CREATE TABLE site (domain_name TEXT, user TEXT)')
        db.execute("INSERT INTO site VALUES ('cp1.example.test', 'katmanpanel')")
        db.execute("INSERT INTO site VALUES ('kocaeli.test', ?)", (SITE,))
    return root


# --------------------------------------------------------------------------- accounts artifact

def test_collect_accounts_selects_site_users_only_and_never_hashes(tmp_path):
    data = bh.collect_accounts(fake_host(tmp_path / 'src'))
    names = [item['name'] for item in data['site_accounts']]
    assert names == ['katmanpanel', SITE]
    text = json.dumps(data)
    for secret in ('secrethash', 'lockedhash', 'operatorhash', '$6$'):
        assert secret not in text
    site = data['site_accounts'][1]
    assert (site['uid'], site['gid'], site['group']) == (1002, 1003, SITE)
    assert site['groups'] == ['sftpusers'] and site['locked'] is True
    paths = [entry['path'] for entry in site['dirs']]
    assert 'logs/nginx' in paths and 'tmp' in paths and 'htdocs' in paths
    assert not any(path.startswith('htdocs/') for path in paths)
    # Every host account is in the id table (names and ids only).
    assert {'name': 'controlapi', 'uid': 996} in data['users']
    assert {'name': 'vmail', 'gid': 5000} in data['groups']
    bh.validate_accounts(data)


@pytest.mark.parametrize('patch', [
    {'name': '../etc'}, {'home': '/root'}, {'uid': 0}, {'shell': '/tmp/x'},
    {'groups': ['bad name']}, {'dirs': [{'path': '../x', 'mode': '0755'}]},
    {'dirs': [{'path': 'logs', 'mode': 'rwx'}]}])
def test_validate_accounts_rejects_unsafe_entries(patch):
    account = {'name': SITE, 'uid': 1002, 'gid': 1003, 'group': SITE, 'home': '/home/' + SITE,
               'shell': '/usr/sbin/nologin', 'groups': [], 'dirs': []}
    account.update(patch)
    with pytest.raises(bh.BackupError):
        bh.validate_accounts({'schema': 1, 'users': [], 'groups': [], 'site_accounts': [account]})


def lookups(users, groups):
    def by(table, field, key):
        def lookup(value):
            for name, ident in table.items():
                if (name if key == 'name' else ident) == value:
                    return SimpleNamespace(**{field[0]: ident, field[1]: name})
            raise KeyError(value)
        return lookup
    return {'getpwnam': by(users, ('pw_uid', 'pw_name'), 'name'),
            'getgrnam': by(groups, ('gr_gid', 'gr_name'), 'name'),
            'getpwuid': by(users, ('pw_uid', 'pw_name'), 'id'),
            'getgrgid': by(groups, ('gr_gid', 'gr_name'), 'id')}


def test_ownership_maps_follow_names_not_numbers():
    data = {'users': [{'name': 'clp', 'uid': 1000}, {'name': 'katmanpanel', 'uid': 1001},
                      {'name': 'gone', 'uid': 1200}, {'name': SITE, 'uid': 1002}],
            'groups': [{'name': 'clp', 'gid': 1000}]}
    fake = lookups({'clp': 1001, 'katmanpanel': 1007, SITE: 1002}, {'clp': 1001})
    users, groups = bh.ownership_maps(data, fake['getpwnam'], fake['getgrnam'])
    assert users == {1000: 1001, 1001: 1007}
    assert groups == {1000: 1001}


def test_remap_owners_touches_listed_members_only(tmp_path, monkeypatch):
    (tmp_path / 'etc/nginx').mkdir(parents=True)
    (tmp_path / 'etc/nginx/a.conf').write_text('x')
    (tmp_path / 'etc/nginx/local.conf').write_text('y')
    uid, gid = os.getuid(), os.getgid()
    calls = []
    monkeypatch.setattr(bh.os, 'lchown', lambda path, u, g: calls.append((Path(path).name, u, g)))
    changed = bh.remap_owners(tmp_path, ['etc/nginx/', 'etc/nginx/a.conf', '../escape', 'missing'],
                              {uid: uid + 1}, {gid: gid + 1})
    assert changed == 2
    assert ('a.conf', uid + 1, gid + 1) in calls
    assert not any(name == 'local.conf' for name, _, _ in calls)


def test_restore_accounts_keeps_ids_when_free_and_creates_skeleton(tmp_path, monkeypatch):
    data = bh.collect_accounts(fake_host(tmp_path / 'src'))
    executor = bh.RecordingExecutor()
    # uid 1001 is taken locally (CloudPanel's clp on the new host).
    fake = lookups({'root': 0, 'clp': 1001}, {'root': 0, 'clp': 1001})
    monkeypatch.setattr(bh.os, 'lchown', lambda *args: None)
    report = bh.restore_accounts(data, executor=executor, jail=tmp_path / 'jail', **fake)
    calls = [call[1] for call in executor.calls]
    useradd = {argv[-1]: argv for argv in calls if argv[0] == 'useradd'}
    assert '-u' not in useradd['katmanpanel']           # 1001 taken -> new id
    assert useradd[SITE][useradd[SITE].index('-u') + 1] == '1002'
    assert ('groupadd', '-g', '1003', SITE) in calls
    assert ('usermod', '-L', SITE) in calls
    assert any(argv[:3] == ('usermod', '-a', '-G') and argv[-1] == SITE for argv in calls)
    assert report['renumbered'] == ['user:katmanpanel']
    assert (tmp_path / 'jail/home' / SITE / 'logs/nginx').is_dir()
    assert not (tmp_path / 'jail/home' / SITE / 'htdocs/example.test').exists()


def test_accounts_file_must_be_private_regular_file(tmp_path):
    path = tmp_path / 'accounts.json'
    path.write_text(json.dumps({'schema': 1, 'users': [], 'groups': [], 'site_accounts': []}))
    os.chmod(path, 0o600)
    assert bh.load_accounts_file(path)['schema'] == 1
    os.chmod(path, 0o666)
    with pytest.raises(bh.BackupError):
        bh.load_accounts_file(path)


# --------------------------------------------------------------------------- backup side

def make_run(tmp_path, executor=None):
    source = write_tree(tmp_path / 'src')
    fake_host(tmp_path / 'host')
    for name in ('etc/passwd', 'etc/group'):
        (source / name).write_text((tmp_path / 'host' / name).read_text())
    config = bh.load_config(write_config(tmp_path, source_root=source))
    return run(tmp_path, config, executor=executor)


def test_run_writes_accounts_artifact_and_names_in_tar(tmp_path):
    executor = bh.RecordingExecutor()
    result = make_run(tmp_path, executor)
    manifest = manifest_of(result)
    names = {item['name']: item for item in manifest['artifacts']}
    assert names['accounts.json.zst']['kind'] == 'accounts'
    assert names['accounts.json.zst']['content'] == 'config'
    assert manifest['tar_owners'] == 'names'
    tars = [call[1] for call in executor.calls if call[0] == 'pipeline' and call[1][0] == 'tar']
    assert tars and all('--numeric-owner' not in argv for argv in tars)


def test_secrets_and_configs_cover_the_drill_gaps():
    spec = bh._config_spec(lambda key: True)
    secrets = spec['secrets.tar.zst'][1]
    for path in ('etc/cloudpanel-control/totp.key', 'etc/opendkim/keys',
                 'var/lib/cloudpanel-local-network/ca/ca.crt',
                 'etc/cloudpanel-control/cloudflare-dns'):
        assert path in secrets
    assert 'var/lib/cloudpanel-site-journals' in spec['configs.tar.zst'][1]
    assert spec['accounts.json.zst'][0] == 'accounts'
    assert 'accounts' in bh.ARTIFACT_KEYS


def test_docker_images_are_recorded_with_digests():
    executor = bh.RecordingExecutor(content={'docker:stdout': (
        'node\t<none>\tsha256:116b\tsha256:aaa\n'
        'roundcube/roundcubemail\t1.7.6-apache-nonroot\t<none>\tsha256:bbb\n').encode()})
    images = bh.docker_images(executor)
    assert images[0]['ref'] == 'node@sha256:116b'
    assert images[1]['ref'] == 'roundcube/roundcubemail:1.7.6-apache-nonroot'
    assert executor.calls[0][1][:3] == ('docker', 'image', 'ls')


# --------------------------------------------------------------------------- restore side

def test_grants_become_replace_and_flush(tmp_path):
    source = tmp_path / 'grants.sql'
    source.write_bytes(b"-- dump\nINSERT INTO `global_priv` VALUES ('localhost','root','{}');\n")
    dest = tmp_path / 'out.sql'
    bh._grants_as_replace(source, dest)
    text = dest.read_text()
    assert 'REPLACE INTO `global_priv`' in text and 'INSERT INTO' not in text
    assert text.rstrip().endswith('FLUSH PRIVILEGES;')


def test_mariadb_restore_creates_database_and_replaces_grants(tmp_path):
    source = write_tree(tmp_path / 'src')
    artifacts = {'sites': False, 'docker_volumes': False, 'secrets': False, 'api_code': False,
                 'control_db': False, 'mariadb': True, 'sqlite': False, 'pdns': False,
                 'configs': False, 'accounts': False}
    config = bh.load_config(write_config(tmp_path, source_root=source, artifacts=artifacts))
    cnf = tmp_path / 'admin.cnf'
    cnf.write_text('[client]\n')
    config.raw['mariadb_cnf'] = str(cnf)
    result = run(tmp_path, config)
    manifest = manifest_of(result)
    names = [item['name'] for item in manifest['artifacts'] if item['status'] == 'ok']
    assert 'mariadb-appdb.sql.zst' in names
    executor = bh.RecordingExecutor(content={'extracted': b'INSERT INTO `db` VALUES (1);\n'})
    target_root = Path(result['path']).parents[1]
    # The recording executor never lists grant tables; add the artifact by hand.
    run_dir = Path(result['path'])
    grants = run_dir / 'mariadb-grants.sql.zst'
    grants.write_bytes(b'fake')
    manifest['artifacts'].append({'name': grants.name, 'kind': 'mariadb', 'source': 'mysql',
                                  'bytes': 4, 'sha256': bh.sha256_file(grants), 'status': 'ok',
                                  'encryption': None})
    payload = json.dumps(manifest).encode()
    (run_dir / 'manifest.json').write_bytes(payload)
    (run_dir / 'manifest.json.sha256').write_text(bh.hashlib.sha256(payload).hexdigest() + '\n')
    for name in ('mariadb-grants.sql.zst', 'mariadb-appdb.sql.zst'):
        out = bh.restore(target_root, {'run': result['snapshot'], 'artifact': name,
                                       'into': 'mariadb', 'apply': True, 'cnf': str(cnf),
                                       'confirm': result['run_id']}, executor=executor)
        assert out['status'] == 'restored'
    captures = [call[1] for call in executor.calls if call[0] == 'capture']
    assert any('CREATE DATABASE IF NOT EXISTS `appdb`' in argv for argv in captures)
    pipelines = [call for call in executor.calls if call[0] == 'pipeline']
    assert any(call[1][0] == 'cat' and call[2][-1] == 'mysql' for call in pipelines)


def test_host_restore_puts_sqlite_in_place(tmp_path):
    source = write_tree(tmp_path / 'src')
    db = source / 'home/clp/htdocs/app/data/db.sq3'
    db.parent.mkdir(parents=True)
    with sqlite3.connect(db) as handle:
        handle.execute('CREATE TABLE site (user TEXT)')
    artifacts = {'sites': False, 'docker_volumes': False, 'secrets': False, 'api_code': False,
                 'control_db': False, 'mariadb': False, 'sqlite': True, 'pdns': False,
                 'configs': False, 'accounts': False}
    config = bh.load_config(write_config(tmp_path, source_root=source, artifacts=artifacts))

    class SqliteExecutor(bh.RecordingExecutor):
        def capture(self, argv, *, stdin=None, timeout=None):
            if argv[0] == bh.SQLITE3 and str(argv[-1]).startswith('.backup'):
                Path(argv[-1].split("'")[1]).write_bytes(b'SQLite format 3\x00')
            return super().capture(argv, stdin=stdin, timeout=timeout)

    result = run(tmp_path, config, executor=SqliteExecutor())
    destination = tmp_path / 'new'
    (destination / 'home/clp/htdocs/app/data').mkdir(parents=True)
    (destination / 'home/clp/htdocs/app/data/db.sq3-wal').write_text('stale')
    out = bh.restore(Path(result['path']).parents[1], {
        'run': result['snapshot'], 'artifact': 'cloudpanel-db.sq3.zst', 'into': 'host',
        'destination': str(destination), 'apply': True, 'force': True,
        'confirm': result['run_id']}, executor=bh.RecordingExecutor(),
        preverified={'status': 'ok'})   # the recording executor has no sqlite3
    assert out['status'] == 'restored', out
    assert (destination / 'home/clp/htdocs/app/data/db.sq3').is_file()
    assert not (destination / 'home/clp/htdocs/app/data/db.sq3-wal').exists()
    assert not (destination / 'cloudpanel-db.sq3').exists()


def test_restore_rejects_unsafe_exclude(tmp_path):
    result = make_run(tmp_path)
    with pytest.raises(bh.BackupError):
        bh.restore(Path(result['path']).parents[1], {
            'run': result['snapshot'], 'artifact': 'configs.tar.zst', 'into': 'files',
            'destination': str(tmp_path / 'out'), 'apply': True, 'exclude': ['../etc'],
            'confirm': result['run_id']}, executor=bh.RecordingExecutor())


def test_new_runs_extract_by_owner_name(tmp_path):
    result = make_run(tmp_path)
    executor = bh.RecordingExecutor()
    bh.restore(Path(result['path']).parents[1], {
        'run': result['snapshot'], 'artifact': 'configs.tar.zst', 'into': 'files',
        'destination': str(tmp_path / 'out'), 'apply': True, 'exclude': ['etc/hosts'],
        'confirm': result['run_id']}, executor=executor)
    tar = [call[2] for call in executor.calls if call[0] == 'pipeline' and call[2][0] == 'tar']
    assert tar and '--same-owner' in tar[-1] and '--numeric-owner' not in tar[-1]
    assert '--exclude=etc/hosts' in tar[-1]


# --------------------------------------------------------------------------- DR script

def test_dr_rclone_is_read_only():
    dr = load_dr()
    assert dr.rclone_argv('/c', 'lsf', 'r:b/')[-2:] == ['lsf', 'r:b/']
    assert dr.rclone_argv('/c', 'copy', 'r:b/x', '/var/x')[-3] == 'copy'
    for verb in ('sync', 'delete', 'deletefile', 'move', 'purge', 'moveto', 'rmdirs'):
        with pytest.raises(dr.DrError):
            dr.rclone_argv('/c', verb, 'r:b/x')
    with pytest.raises(dr.DrError):
        dr.rclone_argv('/c', 'copy', '/var/x', 'r:b/x')       # never local -> remote
    text = DR.read_text().replace("for verb in ('ensure', 'sync')", '')      # cloudpanel-node, not rclone
    for verb in ('sync', 'delete', 'purge', 'moveto'):
        assert "'%s'" % verb not in text


def test_dr_remote_validation():
    dr = load_dr()
    assert dr.validate_remote('offsite:hosting/katman/cp1/') == 'offsite:hosting/katman/cp1'
    for bad in ('offsite', '-x:y', 'a:b/../c', 'a:b;rm', ''):
        with pytest.raises(dr.DrError):
            dr.validate_remote(bad)


def test_dr_chain_closure_includes_parents_and_artifact_bases():
    dr = load_dr()
    manifests = {
        '20261213T013046Z': {'type': 'full', 'artifacts': [{'name': 'a', 'level': 0}]},
        '20261213T013209Z': {'type': 'incremental', 'parent_run': '20261213T013046Z',
                             'artifacts': [{'name': 'a', 'level': 1, 'prev_run': '20261213T013046Z',
                                            'base_run': '20261213T013046Z'}]},
        '20261213T014422Z': {'type': 'incremental', 'parent_run': '20261213T013209Z',
                             'artifacts': [{'name': 'a', 'level': 2, 'prev_run': '20261213T013209Z',
                                            'base_run': '20261213T013046Z'}]},
    }
    assert dr.chain_runs(manifests, '20261213T014422Z') == sorted(manifests)
    assert dr.chain_runs(manifests, '20261213T013046Z') == ['20261213T013046Z']
    with pytest.raises(dr.DrError):
        dr.chain_runs({'20261213T014422Z': {'type': 'incremental', 'parent_run': 'bad'}},
                      '20261213T014422Z')


def test_dr_restore_groups_order():
    dr = load_dr()
    manifest = {'artifacts': [
        {'name': 'api.tar.zst', 'kind': 'tar', 'status': 'ok'},
        {'name': 'secrets.tar.zst', 'kind': 'tar', 'status': 'ok'},
        {'name': 'configs.tar.zst', 'kind': 'tar', 'status': 'ok'},
        {'name': 'mariadb-db1.sql.zst', 'kind': 'mariadb', 'status': 'ok'},
        {'name': 'mariadb-grants.sql.zst', 'kind': 'mariadb', 'status': 'ok'},
        {'name': 'control-db.dump.zst', 'kind': 'pg_dump', 'status': 'ok'},
        {'name': 'accounts.json.zst', 'kind': 'accounts', 'status': 'ok'},
        {'name': 'cloudpanel-db.sq3.zst', 'kind': 'sqlite', 'status': 'ok'},
        {'name': 'site-x.tar.zst', 'kind': 'tar', 'status': 'ok', 'level': 2},
        {'name': 'docker-volumes.tar.zst', 'kind': 'tar', 'status': 'skipped'}]}
    groups = dr.restore_groups(manifest)
    assert groups['mariadb'] == ['mariadb-grants.sql.zst', 'mariadb-db1.sql.zst']
    assert groups['configs'] == ['configs.tar.zst', 'secrets.tar.zst']
    assert groups['files'] == ['site-x.tar.zst']
    assert dr.restore_groups(manifest, with_api=True)['configs'][-1] == 'api.tar.zst'
    assert dr.STEPS.index('accounts') < dr.STEPS.index('files')
    assert dr.STEPS.index('mariadb') < dr.STEPS.index('configs')   # grants before the cnf swap


def test_dr_apply_requires_confirm_and_dry_run_writes_nothing(tmp_path, capsys):
    dr = load_dr()
    with pytest.raises(SystemExit):
        dr.parse_args(['--from', 'local', '--apply'])
    with pytest.raises(SystemExit):
        dr.parse_args(['--from', 'remote'])
    result = make_run(tmp_path)
    target_root = Path(result['path']).parents[1]
    before = sorted(str(path) for path in tmp_path.rglob('*'))
    code = dr.main(['--from', 'local', '--target-root', str(target_root), '--only', 'fetch',
                    '--only', 'accounts', '--only', 'configs'])
    out = capsys.readouterr().out
    assert code == 0
    assert result['run_id'] in out and 'DRY RUN' in out
    assert sorted(str(path) for path in tmp_path.rglob('*')) == before


def test_dr_cli_parses_and_is_installed():
    completed = subprocess.run([sys.executable, str(DR), '--help'], capture_output=True, text=True)
    assert completed.returncode == 0 and '--confirm' in completed.stdout
    deploy = (ROOT / 'ops' / 'deploy-control-api.sh').read_text()
    assert 'ops/cloudpanel-dr-restore /usr/local/sbin/cloudpanel-dr-restore' in deploy
    sudoers = (ROOT / 'services' / 'control-api' / 'sudoers').read_text()
    assert 'cloudpanel-dr-restore' not in sudoers
    release = (ROOT / 'services' / 'control-api' / 'release_helper.py').read_text()
    assert 'restore-runtime' not in release and "for verb in ('ensure', 'sync')" in DR.read_text()
