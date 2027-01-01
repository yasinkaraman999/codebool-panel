"""What fills the disk: the root measurement and who owns what (docs/disk-usage.md)."""
import importlib.machinery
import importlib.util
import json
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'services' / 'control-api'))
import disk_usage_api as api  # noqa: E402

loader = importlib.machinery.SourceFileLoader('disk_usage_test', str(ROOT / 'ops' / 'cloudpanel-disk-usage'))
helper = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
loader.exec_module(helper)

SITE, OTHER, SUB = '59f4f5a5-819b-45b8-9c9d-15e4d1b13673', '0d30fdca-553b-4c75-b666-37bfc1531607', '545d18f3-9d4c-4458-b6d8-e0bc93638168'
MB = 1 << 20


def fill(path, size):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(b'x' * size)


def child(node, name):
    return next(c for c in node[4] if c[0] == name)


def test_walk_counts_once_and_never_follows_links(tmp_path):
    root = tmp_path / 'disk'
    fill(root / 'a/big.bin', 11 * MB)
    fill(root / 'a/small/x', 10)
    os.link(root / 'a/big.bin', root / 'second-name.bin')
    fill(tmp_path / 'outside/secret.bin', 12 * MB)
    (root / 'a/link').symlink_to(tmp_path / 'outside')
    fill(root / 'mounted/copy.bin', 3 * MB)
    walk = helper.Walk(str(root), [str(root / 'mounted')])
    tree = walk.run()
    assert 11 * MB <= tree[1] < 11.5 * MB                       # hard link once, link and second mount never
    names = json.dumps(tree)
    assert 'secret' not in names and 'mounted' not in names and 'small' not in names
    assert [Path(p).name for _s, p in walk.top] in (['big.bin'], ['second-name.bin'])


def test_names_that_are_not_text_and_deep_trees(tmp_path, monkeypatch):
    root = tmp_path / 'disk'
    root.mkdir()
    assert json.dumps(helper.printable('a\udcff')) and '\udcff' not in helper.printable('a\udcff')
    monkeypatch.setattr(helper, 'MAX_DEPTH', 3)
    fill(root / 'a/b/c/d/e/x', 2 * MB)
    walk = helper.Walk(str(root))
    walk.run()
    assert walk.unread == 1


def test_mounts_reads_escaped_names(tmp_path):
    info = tmp_path / 'mountinfo'
    info.write_text('1 0 8:2 / / rw - ext4 a rw\n2 1 8:2 /x /srv/with\\040space rw - ext4 a rw\n3 1 0:5 / /run rw - tmpfs t rw\n'
                    '4 1 8:2 /home /home ro - ext4 a rw\n5 1 8:2 /root /root ro - ext4 a rw\n')
    assert helper.mounts('8:2', str(info)) == {'/srv/with space'}


def test_snapshot_is_written_for_the_panel_only(tmp_path):
    target = tmp_path / 'state/usage.json'
    helper.save({'a': 1}, str(target))
    assert json.loads(target.read_text()) == {'a': 1} and target.stat().st_mode & 0o777 == 0o640
    assert [p.name for p in target.parent.iterdir()] == ['usage.json']


def folder(name, size, *inside):
    return [name, size, 1, 1, list(inside)]


def snapshot():
    home, other = '/home/' + api.site_user(SITE), '/home/' + api.site_user(OTHER)
    return {'measured_at': 1, 'disk': {'total': 2000, 'used': 1010, 'free': 900}, 'files': [['/home/mysql/ib_logfile0', 100]],
            'tree': folder('/', 1000,
                           folder('home', 700,
                                  folder(home[6:], 200, folder('htdocs', 120), folder('logs', 30)),
                                  folder(other[6:], 50), folder('clp', 150),
                                  folder('mysql', 300, folder('db@002d1', 80), folder('mysql', 20), ['ib_logfile0', 100, 1, 0, []])),
                           folder('opt', 90, folder('cloudpanel-control', 30), folder('cloudpanel-control.pre-x', 40)),
                           folder('usr', 100),
                           folder('var', 60, folder('lib', 40, folder('katman-apps', 25, folder(SUB, 20)), folder('cloudpanel-dns', 5)),
                                  folder('vmail', 10, folder('ornek.com', 10))))}


def test_every_byte_has_one_owner():
    tree = api.Tree(snapshot())
    claimed = api.claims(tree, [{'id': SITE}], [{'site_id': SITE, 'name': 'db-1'}],
                         [{'site_id': SITE, 'domain': 'ornek.com'}], [{'id': SUB}])
    net = api.net_sizes(tree, claimed)
    assert sum(net.values()) == 1000 and min(net.values()) >= 0
    by = {}
    for path, owner in claimed.items():
        by[owner] = by.get(owner, 0) + net[path]
    assert by[('site', SITE, 'files')] == 170 and by[('site', SITE, 'logs')] == 30
    assert by[('site', SITE, 'databases')] == 80 and by[('site', SITE, 'mail')] == 10
    assert by[('subscription', SUB, 'apps')] == 20
    assert by[('server', 'orphan', '')] == 50                   # a home no site owns any more
    assert by[('server', 'cloudpanel', '')] == 150 and by[('server', 'database', '')] == 220
    assert by[('server', 'panel', '')] == 30 + 40 + 5 + 5       # old versions and own data too
    assert api.owner_of('/home/mysql/ib_logfile0', claimed) == '/home/mysql'


@pytest.mark.parametrize('name,folder_name', [('db-0d30fdca-1', 'db@002d0d30fdca@002d1'), ('a_b1', 'a_b1'), ('ş', '@015f')])
def test_mariadb_folder_names(name, folder_name):
    assert api.mariadb_folder(name) == folder_name


def test_broken_or_missing_snapshot_is_no_snapshot(tmp_path):
    assert api.load(str(tmp_path / 'none')) is None
    (tmp_path / 'x').write_text('{"tree": 1')
    assert api.load(str(tmp_path / 'x')) is None


def test_the_panel_only_starts_the_unit():
    sudoers = (ROOT / 'services/control-api/sudoers').read_text()
    assert '/usr/bin/systemctl ^--no-block start cloudpanel-disk-usage[.]service$' in sudoers
    assert 'NOPASSWD: /usr/local/sbin/cloudpanel-disk-usage' not in sudoers
    source = (ROOT / 'services/control-api/disk_usage_api.py').read_text()
    assert "'--no-block', 'start', UNIT]" in source and api.UNIT == 'cloudpanel-disk-usage.service'
    unit = (ROOT / 'ops/systemd/cloudpanel-disk-usage.service').read_text()
    assert 'ProtectSystem=strict' in unit and 'StateDirectory=cloudpanel-disk\n' in unit
