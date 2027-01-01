"""Root helper of the server-wide Docker page (ops/cloudpanel-docker-admin): containment."""
from __future__ import annotations

import importlib.machinery
import importlib.util
import re
import sys
from pathlib import Path

import pytest

pytest.importorskip('yaml')
ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'services' / 'control-api'))
loader = importlib.machinery.SourceFileLoader('docker_admin_test', str(ROOT / 'ops/cloudpanel-docker-admin'))
da = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
loader.exec_module(da)
Error = da.AppError


@pytest.fixture(autouse=True)
def paths(tmp_path, monkeypatch):
    base = tmp_path.resolve()
    for name in ('FILES', 'COMPOSE_DATA', 'ARCHIVES', 'PROJECTS', 'AUTH'):
        monkeypatch.setattr(da, name, base / name.lower())
    monkeypatch.setattr(da.ka, 'inspect', lambda name, size=False: None)
    monkeypatch.setattr(da, 'own_network', lambda name, create=False: name)


def argv(**change):
    return da.create_argv({'name': 'web', 'image': 'nginx:alpine', **change}, '/e')[2]


def test_plain_container_is_not_privileged():
    text = ' '.join(argv(ports=[{'host': 8080, 'container': 80}], command=['x', '--privileged'],
                         volumes=[{'type': 'folder', 'source': 'site', 'target': '/data'}]))
    options = text.split(' nginx:alpine ')[0]
    for bad in ('--privileged', 'docker.sock', '--device', '--pid ', '--cap-add', 'unconfined'):
        assert bad not in options
    assert '127.0.0.1:8080:80/tcp' in options and 'no-new-privileges' in options and 'katman.admin=1' in options


@pytest.mark.parametrize('change', [
    {'name': 'kapp-1'}, {'name': 'katman-x'}, {'name': 'cloudpanel-webmail'}, {'name': '--privileged'},
    {'image': '--privileged'}, {'restart': 'x'}, {'ports': [{'host': 30001, 'container': 80}]},
    {'volumes': [{'type': 'folder', 'source': '../etc', 'target': '/x'}]},
    {'volumes': [{'type': 'folder', 'source': '/etc', 'target': '/x'}]},
    {'volumes': [{'type': 'volume', 'source': '/etc', 'target': '/x'}]},
    {'volumes': [{'type': 'volume', 'source': 'kapp-seed-1', 'target': '/x'}]},
    {'volumes': [{'type': 'volume', 'source': 'a', 'target': '/x,readonly'}]},
    {'labels': {'katman.site': 'x'}}, {'command': 'sh'}])
def test_unsafe_create_is_refused(change):
    with pytest.raises(Error):
        argv(**change)


def test_symlink_inside_a_mounted_folder_is_refused():
    da.plain_folder(da.FILES, 'a')
    (da.FILES / 'a' / 'root').symlink_to('/')
    with pytest.raises(Error):
        da.plain_folder(da.FILES, 'a/root/etc')


@pytest.mark.parametrize('service', [
    {'env_file': '/etc/shadow'}, {'extends': {'file': '/etc/x', 'service': 'y'}}, {'build': '.'}, {'privileged': True},
    {'network_mode': 'host'}, {'pid': 'host'}, {'devices': ['/dev/sda']}, {'secrets': ['x']}, {'volumes_from': ['x']}])
def test_compose_keys_that_read_files_or_escape(service):
    with pytest.raises(Error):
        da.check_keys({'services': {'a': {'image': 'x', **service}}})
    for top in ('include', 'configs', 'secrets'):
        with pytest.raises(Error):
            da.check_keys({'services': {'a': {'image': 'x'}}, top: ['/etc/passwd']})


def project(service=None, **top):
    return {'services': {'a': {'image': 'nginx:1', **(service or {})}}, 'networks': {'default': {'name': 'p_default'}}, **top}


def test_normalised_project_gets_our_bridge_and_label():
    taken = {'Name': 'other', 'Options': {'com.docker.network.bridge.name': 'kapa1'}}
    data = da.check_project('p', project({'volumes': [{'type': 'bind', 'source': str(da.COMPOSE_DATA / 'p/db'), 'target': '/d'}]}), [taken])
    assert data['networks']['default']['driver_opts'] == {'com.docker.network.bridge.name': 'kapa2'}
    assert data['services']['a']['labels']['katman.admin'] == '1' and (da.COMPOSE_DATA / 'p/db').is_dir()


@pytest.mark.parametrize('service,top', [
    ({'volumes': [{'type': 'bind', 'source': '/etc', 'target': '/x'}]}, {}),
    ({'volumes': [{'type': 'bind', 'source': '/var/run/docker.sock', 'target': '/x'}]}, {}),
    ({'cap_add': ['SYS_ADMIN']}, {}), ({'cap_add': ['CAP_SYS_PTRACE']}, {}), ({'security_opt': ['seccomp:unconfined']}, {}),
    ({'container_name': 'cloudpanel-webmail'}, {}), ({'labels': {'katman.app': 'x'}}, {}),
    ({'ports': [{'target': 80, 'published': '32000'}]}, {}),
    ({}, {'volumes': {'v': {'driver_opts': {'type': 'none', 'o': 'bind', 'device': '/'}}}}),
    ({}, {'networks': {'n': {'external': True, 'name': 'cloudpanel-sites'}}}),
    ({}, {'networks': {'n': {'driver': 'macvlan'}}}), ({}, {'networks': {'n': {'driver_opts': {'x': 'y'}}}})])
def test_normalised_project_cannot_escape(service, top):
    with pytest.raises(Error):
        da.check_project('p', project(service, **top), [{'Name': 'cloudpanel-sites', 'Options': {}}])


def test_panel_containers_are_look_only(monkeypatch):
    for name, labels in (('/katman-1', {}), ('/x', {'katman.app': '1'}), ('/cloudpanel-webmail', {})):
        meta = {'Id': 'i', 'Name': name, 'Config': {'Labels': labels, 'Env': ['P=secret']}, 'HostConfig': {}}
        monkeypatch.setattr(da.ka, 'inspect', lambda *a, **k: meta)
        monkeypatch.setattr(da.ka, 'inspect_image', lambda *a, **k: None)
        for verb in (da.container_exec, da.container_remove, da.container_action, da.container_rename):
            with pytest.raises(Error):
                verb({'id': 'abc', 'action': 'stop', 'script': 'id', 'name': 'q', 'image': 'q'})
        assert 'secret' not in str(da.container_inspect({'id': 'abc'}))


def test_firewall_covers_the_admin_bridges():
    text = da.ka.render_firewall([])
    assert 'iifname "kapa1" oifname "kapa1" accept' in text and 'iifname "kapa1" oifname "kapa2"' not in text
    assert re.search(r'iifname != "kap\*" accept', text)


def test_api_verbs_exist_in_the_helper_and_deploy():
    import docker_admin_api as api
    assert set(api.READ) | set(api.SHOW) | set(api.QUICK) | set(api.SLOW) == set(da.VERBS)
    deploy = (ROOT / 'ops/deploy-control-api.sh').read_text()
    for name in ('ops/cloudpanel-docker-admin|', 'docker_admin_api.py|', 'compose_core.py|', 'docker_templates.py|',
                 'views/docker-admin.js|', 'views/docker-ui.js|'):
        assert name in deploy


def test_compose_file_of_a_subscription():
    from compose_core import ComposeError, parse, render
    services, warnings = parse('services:\n  web:\n    image: "nginx:${V:-1}"\n    depends_on: [db]\n    ports: ["8080:80"]\n'
                               '    environment: {A: "$P$$"}\n  db:\n    image: redis\n    mem_limit: 1g\n    healthcheck: {}\n', "P='q'")
    assert [s['name'] for s in services] == ['db', 'web'] and services[0]['memory_mb'] == 1024
    assert services[1]['image'] == 'nginx:1' and services[1]['env'] == [{'key': 'A', 'value': 'q$'}] and len(warnings) == 1
    rows = [{**s, 'env_keys': ['A'], 'memory_mb': 256, 'cpu_millis': 500} for s in services]
    assert parse(render(rows))[0][0]['env'] == [{'key': 'A', 'value': None}]          # no value = keep
    for bad in ('privileged: true', 'build: .', 'network_mode: host', 'volumes: ["/var/run/docker.sock:/x"]',
                'volumes: ["./a:/x", "./b:/x"]', 'env_file: other.env', 'environment: {A: "${NO}"}'):
        with pytest.raises(ComposeError):
            parse('services:\n  a:\n    image: x\n    ' + bad)


def test_compose_keeps_ports_mounts_and_read_only():
    from compose_core import ComposeError, parse, resolve
    text = ('services:\n  nginx:\n    image: nginx:alpine\n    container_name: simple-nginx\n    env_file: .env\n'
            '    ports: ["8080:80", "127.0.0.1:8443:443", "53/udp"]\n'
            '    volumes: ["./html:/usr/share/nginx/html:ro", "db:/data", "/cache"]\n')
    service = parse(text, 'A=1')[0][0]
    assert service['ports'] == [{'container': 80, 'proto': 'tcp', 'host': 8080, 'public': True},
                                {'container': 443, 'proto': 'tcp', 'host': 8443, 'public': False},
                                {'container': 53, 'proto': 'udp', 'host': None, 'public': False}]
    assert [(m['source'], m['target'], m['ro'], m['kind']) for m in service['mounts']] == [
        ('./html', '/usr/share/nginx/html', True, 'bind'), ('db', '/data', False, 'volume'), ('', '/cache', False, 'auto')]
    assert service['memory_mb'] is None and service['env'] == [{'key': 'A', 'value': '1'}]
    home = '/home/ksx/storage'
    assert resolve('./html', 'docker/web', home) == 'docker/web/html' == resolve(home + '/docker/web/html', '', home)
    assert resolve('../other/x', 'docker/web', home) == 'docker/other/x' and resolve('a/b', 'docker/web', home) == 'a/b'
    for bad in ('../../../x', '/etc', '~/x', './..', '../../tmp', '/home/ksx/storage2/x', '/home/ksx/storage/../../ksy/storage', '.', './.ssh/../../..'):
        with pytest.raises(ComposeError):
            resolve(bad, 'docker', home)


def test_port_conflict_is_one_sentence():
    for text in ('failed to bind host port 127.0.0.1:18080/tcp: address already in use',
                 'Bind for 0.0.0.0:18080 failed: port is already allocated'):
        assert '18080' in da.port_taken('Error: ' + text)
    assert da.port_taken('other') is None


def test_image_of_a_subscription_app_carries_no_password_or_owner(monkeypatch):
    calls, images = [], {'sha256:base': {'Config': {'Env': ['PATH=/bin']}}}
    meta = {'Id': 'i', 'Name': '/kapp-1', 'Image': 'sha256:base', 'HostConfig': {},
            'Config': {'Labels': {'katman.app': '1'}, 'Env': ['PATH=/bin', 'DB_PASSWORD=secret']}}
    monkeypatch.setattr(da.ka, 'inspect', lambda *a, **k: meta)
    monkeypatch.setattr(da.ka, 'inspect_image', images.get)
    monkeypatch.setattr(da.ka, 'free_mb', lambda: 9000)
    monkeypatch.setattr(da, 'docker', lambda *a, **k: calls.append(a))
    da.container_commit({'id': 'abc', 'image': 'copy:1'})
    assert calls == [('commit', '--change', 'LABEL katman.app= katman.sub=', '--change', 'ENV DB_PASSWORD=', 'i', 'copy:1')]
    images['copy:1'] = {'Id': 'x'}                       # an existing name is never replaced
    with pytest.raises(Error):
        da.container_commit({'id': 'abc', 'image': 'copy:1'})
    del images['copy:1']
    for name in ('/katman-1', '/cloudpanel-webmail'):
        meta.update(Name=name, Config={})
        with pytest.raises(Error):
            da.container_commit({'id': 'abc', 'image': 'copy:1'})
    assert len(calls) == 1
