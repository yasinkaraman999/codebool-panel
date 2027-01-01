"""Root helper of subscription Docker applications (ops/cloudpanel-apps): containment."""
from __future__ import annotations

import importlib.machinery
import importlib.util
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'services' / 'control-api'))
VHOST = (ROOT / 'tests' / 'fixtures' / 'web-rules-vhost.conf').read_text()


def load(name):
    loader = importlib.machinery.SourceFileLoader(name.replace('-', '_') + '_test', str(ROOT / 'ops' / name))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    loader.exec_module(module)
    return module


ka, wr = load('cloudpanel-apps'), load('cloudpanel-web-rules')
APP = {'id': '11111111-2222-3333-4444-555555555555', 'sub': '99999999-2222-3333-4444-555555555555',
       'name': 'web', 'image': 'nginx:alpine', 'command': ['nginx', '--x'], 'env_keys': ['A'],
       'ports': [{'container': 80, 'host': 30001, 'proto': 'tcp', 'public': False}], 'volumes': ['/data'],
       'memory_mb': 128, 'cpu_millis': 500, 'restart': 'unless-stopped', 'state': 'ready',
       'desired': 'running', 'sub_status': 'active', 'project': 10001, 'net_index': 7, 'web_port': 80,
       'host': 'example.com'}


def test_container_is_always_contained():
    argv = ka.create_argv(ka.validate(dict(APP)), 'n', 'net', '/x.env', ['/data'], '/dev/sda')
    text = ' '.join(argv)
    for bad in ('--privileged', 'docker.sock', '--device ', '--pid ', ' host ', '--userns', 'unconfined', 'SYS_ADMIN'):
        assert bad not in text
    for need in ('--cap-drop ALL', 'no-new-privileges', '--memory 128m', '--memory-swap 128m', '--cpus 0.500',
                 '--pids-limit 512', '127.0.0.1:30001:80/tcp', '--device-write-bps /dev/sda:'):
        assert need in text
    assert argv[-3:] == ['nginx:alpine', 'nginx', '--x']      # options can only follow the image
    mounts = [argv[i + 1] for i, a in enumerate(argv) if a == '--mount']
    assert all(m.startswith('type=bind,source=/var/lib/katman-apps/%s/%s/' % (APP['sub'], APP['id'])) for m in mounts)


@pytest.mark.parametrize('change', [
    {'image': '--privileged'}, {'image': 'localhost:5000/x'}, {'image': '10.0.0.5/x'}, {'image': 'localhost/x'}, {'image': '0x7f.1/x'}, {'image': 'x y'},
    {'volumes': ['/a,source=/etc']}, {'volumes': ['/a:/b']}, {'volumes': ['/a/../b']}, {'volumes': ['/proc/x']},
    {'volumes': ['/']}, {'ports': [{'container': 80, 'host': 22, 'proto': 'tcp'}]}, {'name': '../x'},
    {'env_keys': ['A=B']}, {'memory_mb': 0}, {'restart': 'always --privileged'}, {'net_index': None}])
def test_unsafe_rows_are_refused(change):
    with pytest.raises(ka.AppError):
        ka.validate({**APP, **change})


@pytest.mark.parametrize('image', ['redis', 'redis:7-alpine', 'n8nio/n8n:latest', 'ghcr.io/a/b_c/d:1.0',
                                   'docker.n8n.io/n8nio/n8n', 'mcr.microsoft.com/dotnet/aspnet:8.0',
                                   'x@sha256:' + 'a' * 64])
def test_free_images_are_accepted(image):
    import docker_apps_api
    assert ka.parse_image(image)
    assert docker_apps_api.IMAGE_RE.pattern == ka.IMAGE_RE.pattern
    assert docker_apps_api.normalize_image('docker pull ' + image).startswith(image)


def test_internal_registry_is_refused(monkeypatch):
    monkeypatch.setattr(ka.socket, 'getaddrinfo', lambda *a, **k: [(0, 0, 0, '', ('10.1.2.3', 443))])
    with pytest.raises(ka.AppError):
        ka.check_registry('registry.example.com/x:1')


def test_firewall_blocks_private_ranges_and_host():
    text = ka.render_firewall([3, 7])
    assert 'iifname "kap3" oifname "kap3" accept' in text and 'iifname "kap3" oifname "kap7"' not in text
    forward, inbound = text.split('chain input')
    assert forward.index('oifname "kap7" accept') < forward.index('@private4 counter reject')
    assert 'tcp dport 25 counter reject' in forward
    assert inbound.index('dport { 80, 443, 465, 587, 993 } accept') < inbound.index('counter drop')
    assert len({ka.subnet(i) for i in range(1, 4095)}) == 4094 and len(ka.bridge_name(4094)) <= 15


def test_vhost_block_is_first_location_and_stable_with_web_rules():
    rules = wr.normalize({'ip_deny': ['203.0.113.7']})
    once = ka.render_vhost(wr, VHOST, 'example.com', 30001)
    assert once.count(ka.BLOCK_BEGIN) == 1 and ka.render_vhost(wr, once, 'example.com', 30001) == once
    both = wr.render_vhost(once, 'example.com', rules)
    assert ka.render_vhost(wr, both, 'example.com', 30001) == both
    assert wr.render_vhost(both, 'example.com', rules) == both
    other = wr.render_vhost(VHOST, 'example.com', rules)
    assert ka.render_vhost(wr, other, 'example.com', 30001) == both
    assert ka.render_vhost(wr, once, 'example.com', None) == VHOST
    start, end = wr.front_spans(both, 'example.com')[0]
    body = both[start:end]
    assert body.index('acme-challenge') < re.search(r'location(?! \^~ /\.katman| ~ \^/\(\?!)', body).start()


def test_an_address_of_type_docker_waits_for_its_application():
    rules = wr.normalize({'ip_deny': ['203.0.113.7']})
    waiting = ka.render_vhost(wr, VHOST, 'example.com', ka.WAITING)
    assert 'katman-pages/docker.conf' in waiting and 'proxy_pass http://127.0.0.1:0' not in waiting
    assert waiting.count(ka.BLOCK_BEGIN) == 1 and ka.render_vhost(wr, waiting, 'example.com', ka.WAITING) == waiting
    assert ka.render_vhost(wr, waiting, 'example.com', 30001) == ka.render_vhost(wr, VHOST, 'example.com', 30001)
    assert ka.render_vhost(wr, waiting, 'example.com', None) == VHOST
    assert ka.render_vhost(wr, wr.render_vhost(waiting, 'example.com', rules), 'example.com', None) == wr.render_vhost(VHOST, 'example.com', rules)
    # A Node.js, Python or .NET site has a location of that name itself.
    assert '@katman_app_down' not in ka.render_block(30001)


def test_env_keeps_stored_values_and_refuses_new_lines(tmp_path, monkeypatch):
    monkeypatch.setattr(ka, 'CONF', tmp_path)
    ka.write_private(ka.env_file(APP['id']), 'A=old=1\nGONE=x\n')
    assert ka.env_file(APP['id']).stat().st_mode & 0o777 == 0o600
    assert ka.merge_env(APP, {'A': None}) == {'A': 'old=1'}
    assert ka.merge_env(APP, {'A': 'new', 'EXTRA': 'x'}) == {'A': 'new'}
    with pytest.raises(ka.AppError):
        ka.merge_env(APP, {'A': 'x\nB=1'})


def test_image_volumes_never_become_anonymous():
    volumes, auto = ka.all_volumes(APP, {'Config': {'Volumes': {'/data': {}, '/var/lib/db/': {}}}})
    assert volumes == ['/data', '/var/lib/db'] and auto == ['/var/lib/db']


def test_output_is_bounded():
    code, tail = ka.bounded([sys.executable, '-c', 'print("x"*500000+"end")'], 20, limit=1000)
    assert code == 0 and len(tail) == 1000 and tail.endswith(b'end\n')


def test_sudoers_deploy_and_backup_wiring(monkeypatch):
    sudoers = (ROOT / 'services/control-api/sudoers').read_text()
    allowed = re.search(r'cloudpanel-apps \^\(([a-z|-]+)\) \[0-9a-f-\]\{36\}\$', sudoers).group(1).split('|')
    api = (ROOT / 'services/control-api/docker_apps_api.py').read_text()
    assert set(re.findall(r"call\('([a-z-]+)'", api)) | {'start', 'stop', 'restart'} == set(allowed)
    deploy = (ROOT / 'ops/deploy-control-api.sh').read_text()
    for name in ('ops/cloudpanel-apps|', 'docker_apps_api.py|', 'views/docker-apps.js|', 'views/docker-plan.js|', 'views/docker-board.js|', 'cloudpanel-apps-firewall.service'):
        assert name in deploy
    # The path rule accepts the folder; on a real host only root may look inside.
    quota = load('cloudpanel-quota')
    monkeypatch.setattr(quota.os, 'lstat', lambda path: (_ for _ in ()).throw(FileNotFoundError(path)))
    assert quota.checked_path('/var/lib/katman-apps/' + APP['sub']) is None


def test_ports_read_only_and_shared_limit(monkeypatch):
    monkeypatch.setattr(ka, 'outer_address', lambda: '203.0.113.5')
    app = {**APP, 'memory_mb': None, 'cpu_millis': None, 'opts': {'/data': {'ro': True}},
           'ports': [{'container': 80, 'host': 30001, 'outer': 8080, 'proto': 'tcp', 'public': True, 'fixed': True},
                     {'container': 81, 'host': 9100, 'proto': 'tcp', 'public': True, 'fixed': True}]}
    text = ' '.join(ka.create_argv(ka.validate(app), 'n', 'net', '/x.env', ['/data'], None))
    for need in ('203.0.113.5:8080:80/tcp', '127.0.0.1:30001:80/tcp', '0.0.0.0:9100:81/tcp', 'target=/data,readonly',
                 '--cgroup-parent kapp-999999992222.slice', '--pids-limit 512'):
        assert need in text
    assert '--memory' not in text and '0.0.0.0:30001' not in text
    for port in ({'host': 80}, {'host': 8080}, {'host': 3306}, {'host': 15000}, {'host': 25000},
                 {'host': 30001, 'outer': 443, 'public': True}, {'host': 30001, 'outer': 8080},
                 {'host': 30001, 'outer': 4190, 'public': True}, {'host': 30001, 'outer': 12000, 'public': True}):
        with pytest.raises(ka.AppError):
            ka.validate({**APP, 'ports': [{'container': 80, 'proto': 'tcp', 'public': False, **port}]})


def test_shared_slice_gets_what_the_pool_has_left(tmp_path, monkeypatch):
    calls = []
    monkeypatch.setattr(ka, 'SLICES', tmp_path / 'slices.json')
    monkeypatch.setattr(ka, 'run', lambda argv, **k: calls.append(argv) or subprocess.CompletedProcess(argv, 0, b'', b''))
    free = {**APP, 'memory_mb': None, 'cpu_millis': None, 'pool': 1024}
    ka.sync_slices([free, {**APP, 'pool': 1024, 'memory_mb': 256}])
    assert 'MemoryMax=768M' in calls[0] and 'MemorySwapMax=0' in calls[0] and calls[0][2] == 'kapp-999999992222.slice'
    ka.sync_slices([free, {**APP, 'pool': 1024, 'memory_mb': 256}])
    assert len(calls) == 1                                                  # unchanged: nothing to do
    ka.sync_slices([{**APP, 'pool': 1024}])
    assert [c[1] for c in calls[1:]] == ['stop', 'revert']


def test_port_and_folder_rules_are_the_same_everywhere():
    import compose_core
    import docker_apps_api as api
    egress = load('cloudpanel-egress')
    for name in ('PORT_BANDS', 'PORT_DENY', 'PORT_NEVER', 'PORT_RANGE'):
        assert getattr(ka, name) == getattr(api, name)
    assert egress.APP_PORTS == {p for p in range(65536) if ka.valid_host_port(p)}
    assert ka.REL_DENY == compose_core.REL_DENY and ka.REL_RE.pattern == compose_core.REL_RE.pattern


@pytest.mark.skipif(not shutil.which('node'), reason='node not installed')
def test_docker_run_command_is_parsed():
    view = ROOT / 'services/control-api/static/views/docker-ui.js'
    script = ("global.window={};global.N_=x=>x;require(%s);const r=window.KatmanDocker.parseRun("
              "'docker run -d --name My_App -p 127.0.0.1:8080:80 -e A=\"b c\" -eX=1 -v /srv:/data --memory=1g"
              " --privileged --network host nginx:alpine sh -c \"echo hi\"');console.log(JSON.stringify(r))"
              % json.dumps(str(view)))
    out = json.loads(subprocess.run(['node', '-e', script], capture_output=True, text=True, check=True).stdout)
    assert out['name'] == 'my-app' and out['image'] == 'nginx:alpine' and out['command'] == ['sh', '-c', 'echo hi']
    assert out['env'] == [{'key': 'A', 'value': 'b c'}, {'key': 'X', 'value': '1'}]
    assert out['ports'] == [{'container': 80, 'proto': 'tcp'}] and out['volumes'] == ['/data']
    assert out['memory_mb'] == 1024 and out['skipped'] == ['--privileged', '--network']


def test_images_of_deleted_apps_are_removed_but_shared_ones_stay(tmp_path, monkeypatch):
    monkeypatch.setattr(ka, 'STATE', tmp_path / 'state.json')
    monkeypatch.setattr(ka, 'RUN', tmp_path)
    other = {**APP, 'id': 'b', 'sub': 's2', 'image': 'redis:7'}
    monkeypatch.setattr(ka, 'load_all', lambda: [APP, other])
    removed = []
    monkeypatch.setattr(ka, 'docker', lambda *a, **k: removed.append(a[-1]) or subprocess.CompletedProcess(a, 0, b'', b''))
    pulled = {APP['image']: 'sha256:1', 'redis:7': 'sha256:2', 'panel:1': ''}
    for gone in (APP['id'], APP['sub']):
        ka.write_private(ka.STATE, json.dumps({'pulled': pulled}))
        removed.clear()
        ka.cleanup_images(gone)
        assert removed == [APP['image']] and ka.read_state()['pulled'] == {'redis:7': 'sha256:2'}


def test_private_image_is_not_lent_to_another_subscription(tmp_path, monkeypatch):
    for name, value in (('STATE', tmp_path / 's.json'), ('RUN', tmp_path), ('AUTH', tmp_path / 'auth')):
        monkeypatch.setattr(ka, name, value)
    ka.write_private(ka.STATE, json.dumps({'pulled': {'ghcr.io/a/b:1': 'x'}, 'private': {'ghcr.io/a/b:1': ['s1']}}))
    monkeypatch.setattr(ka, 'inspect_image', lambda image: {'Id': 'x'})
    monkeypatch.setattr(ka, 'check_registry', lambda image: None)

    def denied(*a, **k):
        raise ka.AppError('image', 'denied')
    monkeypatch.setattr(ka, 'image_size', denied)
    assert ka.ensure_image('ghcr.io/a/b:1', False, 's1') == {'Id': 'x'}
    with pytest.raises(ka.AppError):
        ka.ensure_image('ghcr.io/a/b:1', False, 's2')


def test_entrypoint_and_admin_ports(monkeypatch):
    argv = ka.create_argv(ka.validate({**APP, 'entrypoint': ['sh', '-c'], 'command': ['id']}), 'n', 'net', '/e', [])
    assert argv[argv.index('--entrypoint') + 1] == 'sh' and argv[-3:] == ['nginx:alpine', '-c', 'id']
    rows = [{'host': 'a.example', 'port': 9000}, {'host': 'b.example', 'port': 8443}]
    monkeypatch.setattr(ka, 'psql', lambda *a, **k: json.dumps(rows))
    monkeypatch.setattr(ka, 'admin_ports', lambda: {9000})
    monkeypatch.setattr(ka, 'load_all', lambda: [])
    assert ka.bindings() == {'a.example': 9000}          # never a port no container of the page publishes


def test_site_access_follows_the_subscription(tmp_path, monkeypatch):
    site = '11111111-2222-3333-4444-555555555555'
    monkeypatch.setattr(ka, 'ACCESS', tmp_path / 'site-access.json')
    monkeypatch.setattr(ka, 'CONF', tmp_path)
    monkeypatch.setattr(ka, 'lock', lambda *a, **k: __import__('contextlib').nullcontext())
    monkeypatch.setattr(ka, 'write_private', lambda path, text: path.write_text(text))
    rows = [{'site': site, 'ports': [{'host': 30001, 'proto': 'tcp'}, {'host': 30002, 'proto': 'udp'}]}]
    monkeypatch.setattr(ka, 'psql', lambda sql: json.dumps(rows))
    calls, code = [], [0]
    monkeypatch.setattr(ka, 'run', lambda argv, **k: calls.append(argv) or subprocess.CompletedProcess(argv, code[0], '', ''))
    ka.sync_access()
    assert json.loads(ka.ACCESS.read_text()) == {'ks111111112222333344': [30001]}
    ka.sync_access()
    assert len(calls) == 1                         # unchanged: the wall is not reloaded
    rows.clear()
    code[0] = 1
    with pytest.raises(ka.AppError):
        ka.sync_access()
    assert not ka.ACCESS.exists()                # retried by the next run


def test_waf_lifts_only_two_rules_for_application_addresses(tmp_path, monkeypatch):
    rule = ka.waf_rule(['b.example.com', 'a.example.com'])
    assert re.findall(r'ruleRemoveById=(\d+)', rule) == ['911100', '920420'] and 'ruleEngine' not in rule
    pattern = re.compile(re.search(r'@rx (\S+)"', rule).group(1))
    assert pattern.match('a.example.com:443') and pattern.match('b.example.com')
    assert not pattern.match('xa.example.com') and not pattern.match('aXexample.com')
    path = tmp_path / 'docker-apps.conf'
    monkeypatch.setattr(ka, 'WAF_HOSTS', path)

    class Rules:
        NGINX, ok = 'nginx', True

        class RulesError(Exception):
            pass

        @staticmethod
        def write_file(target, data, mode):
            target.write_bytes(data)

        @classmethod
        def run(cls, argv):
            if not cls.ok:
                raise cls.RulesError('bad')
    assert ka.sync_waf(Rules, ['a.example.com']) and not ka.sync_waf(Rules, ['a.example.com'])
    saved, Rules.ok = path.read_text(), False
    with pytest.raises(Rules.RulesError):
        ka.sync_waf(Rules, [])
    assert path.read_text() == saved
    deploy = (ROOT / 'ops/deploy-control-api.sh').read_text()
    assert 'docker-apps.conf ]] || install' in deploy
    assert 'docker-apps.conf' in (ROOT / 'ops/waf/global-before.conf').read_text()


def test_details_show_image_values_and_hide_entered_ones():
    meta = {'Config': {'Env': ['PATH=/bin', 'TZ=changed', 'PASS=s3cret'], 'Cmd': ['run']}, 'HostConfig': {},
            'Mounts': [{'Source': '/var/lib/katman-apps/x', 'Destination': '/data', 'RW': True}],
            'NetworkSettings': {'Networks': {'n': {'IPAddress': '10.0.0.2'}}}}
    out = ka.describe(meta, {'Config': {'Env': ['PATH=/bin', 'TZ=UTC']}})
    assert {e['key']: e['value'] for e in out['env']} == {'PATH': '/bin', 'TZ': None, 'PASS': None}
    assert 's3cret' not in str(out) and '/var/lib' not in str(out) and out['networks'][0]['ip'] == '10.0.0.2'
    assert all(e['value'] is None for e in ka.describe(meta)['env'])


def test_log_range_and_search(monkeypatch):
    seen = []
    monkeypatch.setattr(ka, 'bounded', lambda argv, timeout, keep=None: seen.append((argv, keep)) or (0, b'a\nb\nc\n'))
    assert ka.read_logs('x', {'lines': 2, 'since': '2026-12-01T00:00:00Z', 'search': 'Err'})['text'] == 'b\nc\n'
    argv, keep = seen[0]
    assert argv[argv.index('--tail') + 1] == 'all' and argv[argv.index('--since') + 1].startswith('2026') and keep == b'err'
    ka.read_logs('x', {'lines': 2})
    assert seen[1][0][-2:] == ['2', 'x'] and seen[1][1] is None
    for bad in ({'since': '--follow'}, {'until': 'now'}, {'search': 'a\nb'}, {'lines': 5000}):
        with pytest.raises(ka.AppError):
            ka.read_logs('x', bad)


def test_bounded_keeps_only_matching_lines():
    assert ka.bounded(['/bin/sh', '-c', 'echo One; echo two; echo ONE'], 5, keep=b'one')[1] == b'One\nONE\n'


# -- folders in the site's storage ------------------------------------------

STORED = {**APP, 'data_site': '77777777-2222-3333-4444-555555555555', 'data_dir': 'docker/web', 'folders': {}}


def test_storage_folder_names():
    app = ka.validate({**STORED, 'volumes': ['/app/data', '/app-data', '/x'], 'folders': {'/x': 'ayar/web'}})
    names = [ka.folder(app, path) for path in app['volumes']]
    assert names[0] == 'docker/web/app-data' and names[1].startswith('docker/web/app-data-') and names[2] == 'ayar/web'
    for bad in ('../x', '/etc', 'a/../b', 'sessions', 'tmp/x', '.hidden', 'docker', 'a//b', 'x\n', '-o'):
        with pytest.raises(ka.AppError):
            ka.validate({**STORED, 'folders': {'/data': bad}})
    import docker_apps_api
    assert docker_apps_api.REL_RE.pattern == ka.REL_RE.pattern and docker_apps_api.REL_DENY == ka.REL_DENY


@pytest.mark.parametrize('inner', [0, 1000, 65535])
def test_id_map_covers_every_container_user_once(inner):
    seen = {}
    for row in ka.id_map(996, 995, inner, 0).split():
        kind, disk, inside, count = row.split(':')
        if kind == 'u':
            for start in (0, int(count) - 1):
                seen[int(inside) + start] = int(disk) + start
    assert seen[inner] == 996 and {0, 65535} <= set(seen)
    assert all(disk >= ka.ID_BASE for inside, disk in seen.items() if inside != inner)
    assert load('cloudpanel-files-helper').CONTAINER_IDS.start == ka.ID_BASE


def test_storage_folder_is_opened_without_links(tmp_path, monkeypatch):
    import os
    import types
    monkeypatch.setattr(ka, 'HOME', tmp_path)
    monkeypatch.setattr(ka.pwd, 'getpwnam', lambda name: types.SimpleNamespace(pw_uid=os.getuid(), pw_gid=os.getgid()))
    storage = tmp_path / 'ks777777772222333344' / 'storage'
    storage.mkdir(parents=True)
    fd, _, _ = ka.open_folder(STORED['data_site'], 'docker/web/data')
    os.close(fd)
    assert (storage / 'docker/web/data').is_dir() and not ka.has_files(STORED['data_site'], 'docker/web/data')
    (tmp_path / 'secret').mkdir()
    (storage / 'link').symlink_to(tmp_path / 'secret')
    for rel in ('link', 'link/x'):
        with pytest.raises(ka.AppError):
            ka.open_folder(STORED['data_site'], rel)
    assert not list((tmp_path / 'secret').iterdir())
    # deleting an application removes its own folder only
    (storage / 'docker/web/data/f').write_text('x')
    (storage / 'docker/other').mkdir()
    monkeypatch.setattr(ka, 'load_all', lambda: [{**STORED, 'id': 'x', 'data_dir': 'docker/y', 'folders': {'/a': 'docker/web/data'}}])
    ka.remove_storage(STORED)
    assert (storage / 'docker/web/data/f').exists()                       # another application uses it
    monkeypatch.setattr(ka, 'load_all', lambda: [])
    ka.remove_storage(STORED)
    assert [p.name for p in (storage / 'docker').iterdir()] == ['other']
    # single files: created on request, never followed, never replaced
    ka.make_file(STORED['data_site'], 'ayar/nginx.conf', b'a')
    assert ka.look(STORED['data_site'], 'ayar/nginx.conf') == {'state': 'file', 'files': 1}
    (storage / 'ayar/link.conf').symlink_to(tmp_path / 'secret')
    for bad in ('ayar/link.conf', 'ayar/yok.conf', 'ayar', 'link/x'):
        with pytest.raises(ka.AppError):
            os.close(ka.open_file(STORED['data_site'], bad)[0])
    for bad in ('ayar/nginx.conf', 'ayar/link.conf', 'link/x', '../x'):
        with pytest.raises(ka.AppError):
            ka.make_file(STORED['data_site'], bad, b'b')
    assert (storage / 'ayar/nginx.conf').read_text() == 'a' and not list((tmp_path / 'secret').iterdir())
    assert ka.look(STORED['data_site'], 'yok/x')['state'] == 'new'
    assert ka.look(STORED['data_site'], 'ayar/link.conf')['state'] == 'error'


def test_mount_is_refused_without_the_id_map(tmp_path, monkeypatch):
    import os
    monkeypatch.setattr(ka, 'MOUNTS', tmp_path / 'data')
    monkeypatch.setattr(ka, 'open_folder', lambda *a, **k: (os.open(tmp_path, os.O_RDONLY), 996, 996))
    monkeypatch.setattr(ka, 'mount_options', lambda target: None)
    calls = []
    monkeypatch.setattr(ka, 'run', lambda argv, **k: calls.append(argv) or subprocess.CompletedProcess(argv, 0, b'', b''))
    place = {'site': STORED['data_site'], 'ids': [0, 0], 'folders': {'/data': 'docker/web/data'}}
    with pytest.raises(ka.AppError):
        ka.attach(APP['id'], place)
    assert 'nosuid,nodev,X-mount.idmap=u:996:0:1' in ' '.join(calls[0])
    assert not list((tmp_path / 'data' / APP['id']).iterdir())       # Docker cannot start on an empty stand-in


def test_empty_new_place_is_refused(tmp_path, monkeypatch):
    monkeypatch.setattr(ka, 'PLACES', tmp_path)
    ka.save_place(APP['id'], {'site': 'old', 'ids': [0, 0], 'folders': {'/data': 'docker/web/data'}})
    monkeypatch.setattr(ka, 'has_files', lambda site, rel: site == 'old')
    monkeypatch.setattr(ka, 'attach', lambda *a: pytest.fail('mounted'))
    with pytest.raises(ka.AppError, match='Yeni yer boş'):
        ka.prepare_storage(ka.validate(dict(STORED)), ['/data'], {})


def test_broken_copy_is_not_taken_for_data(tmp_path, monkeypatch):
    monkeypatch.setattr(ka, 'PLACES', tmp_path / 'p')
    (tmp_path / 'p').mkdir()
    for name in ('old', 'new'):
        (tmp_path / name).mkdir()
    (tmp_path / 'new' / 'half').write_text('x')
    monkeypatch.setattr(ka, 'run', lambda argv, **k: subprocess.CompletedProcess(argv, 1, b'', b'full'))
    assert 'full' in ka.copy_old(APP['id'], [(tmp_path / 'old', tmp_path / 'new')])
    ka.clear_unfinished(APP['id'], {'/data': tmp_path / 'new'})
    assert not list((tmp_path / 'new').iterdir()) and not ka.unfinished(APP['id']).exists()


def test_mounts_unit_runs_before_docker():
    unit = (ROOT / 'ops/systemd/cloudpanel-apps-mounts.service').read_text()
    assert 'Before=docker.service' in unit and 'cloudpanel-apps mounts' in unit
    assert 'enable cloudpanel-apps-mounts.service' in (ROOT / 'ops/deploy-control-api.sh').read_text()
