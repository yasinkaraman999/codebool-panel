""".NET sites: versions side by side, reading a project, build and start lines,
what is refused (dotnet_rules.py, ops/cloudpanel-node, docs/dotnet-apps.md)."""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / 'services' / 'control-api'))
sys.path.insert(0, str(ROOT / 'tests'))

import dotnet_rules as rules  # noqa: E402
from test_python_helper import load, write  # noqa: E402

h = load('cloudpanel-node')
USER = 'ks67dff81be1ee40e190'
SITE = {'site': '67dff81b-e1ee-40e1-90c5-82bc65b13035', 'runtime': 'dotnet', 'user': USER, 'uid': 1010, 'gid': 1010,
        'domain': 'net.test', 'project': '/home/%s/htdocs/net.test' % USER, 'state': 'ready', 'active': True, 'enabled': True,
        'major': '10.0', 'folder': '', 'kind': 'dll', 'value': 'App.dll', 'auto': True, 'workers': 1, 'static': '', 'media': '',
        'manager': None, 'port': 3004, 'instances': 1, 'memory': 512, 'cpu': 500}
WEB = '<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><TargetFramework>%s</TargetFramework>%s</PropertyGroup>%s</Project>'


def ready(name, version, framework='Microsoft.AspNetCore.App'):
    return {name + '.dll': 'x', name + '.deps.json': '{}',
            name + '.runtimeconfig.json': json.dumps({'runtimeOptions': {'framework': {'name': framework, 'version': version}}})}


# -- versions -----------------------------------------------------------------

def test_every_version_since_6_is_offered_supported_or_not():
    row = lambda major, phase, kind='lts': {'channel-version': major, 'support-phase': phase, 'release-type': kind, 'eol-date': '2024-11-12',  # noqa: E731
                                            'latest-runtime': major + '.36', 'latest-sdk': major + '.428', 'latest-release-date': '2024-11-12'}
    data = {'releases-index': [row('12.0', 'preview'), row('10.0', 'active'), row('7.0', 'eol', 'sts'), row('6.0', 'eol'), row('5.0', 'eol'), row('3.1', 'eol')]}
    assert [(item['major'], item['lts']) for item in rules.parse_index(data)] == [('10.0', 'LTS'), ('7.0', None), ('6.0', 'LTS')]
    for bad in ('5.0', '6', '6.1', '10.0.1', '../6.0', None, 6, '6.0\n'):
        with pytest.raises(rules.NodeError):
            rules.check_version(bad)
    assert rules.check_version('7.0') == '7.0' and rules.check_version('sdk') == 'sdk'


def test_old_projects_run_on_the_oldest_version_installed():
    assert rules.serving('7.0', ['6.0', '10.0']) is None                       # never on another one by surprise
    assert rules.serving('3.1', ['10.0', '8.0']) == '8.0' and rules.serving('5.0', []) is None
    assert rules.app_environment(3004, '5.0')['DOTNET_ROLL_FORWARD'] == 'Major'
    assert 'DOTNET_ROLL_FORWARD' not in rules.app_environment(3004, '7.0')


def test_versions_live_side_by_side(tmp_path):
    """The install line, run for real with an archive like Microsoft's."""
    root = tmp_path / 'root'
    root.mkdir()

    def add(version, tools=None):
        make = tmp_path / ('make' + version)
        files = {'dotnet': '#!/bin/sh\n# ' + version, 'host/fxr/%s/libhostfxr.so' % version: '', 'shared/Microsoft.AspNetCore.App/%s/a' % version: '',
                 'shared/Microsoft.NETCore.App/%s/a' % version: ''}
        if tools:
            files.update({'sdk/%s/dotnet.dll' % tools: '', 'packs/p': tools})
        write(make, files)
        os.chmod(make / 'dotnet', 0o755)
        subprocess.run(['tar', '-czf', str(tmp_path / 'a.tar.gz'), '-C', str(make), '.'], check=True)
        line = rules.install_line({'url': rules.FILES + 'x', 'sha512': 'a' * 128}, bool(tools))
        assert line.index('sha512sum -c') < line.index('tar -xzf')
        line = line.replace('/tmp/dotnet.tar.gz', str(tmp_path / 'b.tar.gz'))
        line = line[:line.index('curl')] + 'cp %s %s; ' % (tmp_path / 'a.tar.gz', tmp_path / 'b.tar.gz') + line[line.index('tar -xzf'):]
        subprocess.run(['bash', '-c', line], check=True, cwd=root, capture_output=True)
        return (root / 'dotnet').read_text().split()[-1]

    assert add('6.0.36') == '6.0.36' and add('10.0.1') == '10.0.1'
    assert add('7.0.20') == '10.0.1'                                           # the starter stays the newest one
    assert set(rules.installed(str(root))) == {'6.0', '7.0', '10.0'} and rules.sdk(str(root)) is None
    add('11.0.1', '11.0.101')
    assert rules.sdk(str(root)) == '11.0.101'
    subprocess.run(['bash', '-c', rules.remove_line(['11.0.1'], True)], check=True, cwd=root)
    assert rules.sdk(str(root)) is None and set(rules.installed(str(root))) == {'6.0', '7.0', '10.0'}
    assert not (root / '.new').exists() and (root / 'dotnet').exists()


# -- reading a project --------------------------------------------------------

@pytest.mark.parametrize('version', ['3.1', '5.0', '6.0', '7.0', '8.0', '9.0', '10.0', '11.0'])
def test_the_project_says_its_version(tmp_path, version):
    base = write(tmp_path / 'ready', ready('App', version + '.0'))
    info = rules.describe(base, '')
    assert (info['wanted'], info['start'], info['source'], info['problem']) == (version, ['dll', 'App.dll'], None, None)
    text = ('netcoreapp' if version == '3.1' else 'net') + version
    base = write(tmp_path / 'source', {'Shop.csproj': WEB % (text, '', '')})
    info = rules.describe(base, '')
    assert (info['wanted'], info['source'], info['start'], info['installed']) == (version, 'Shop.csproj', None, False)


def test_what_cannot_run_here_is_named(tmp_path):
    cases = {
        'framework': {'Old.csproj': '<Project><PropertyGroup><OutputType>Exe</OutputType><TargetFrameworkVersion>v4.7.2</TargetFrameworkVersion></PropertyGroup></Project>'},
        'windows': dict(ready('Desk', '8.0.0', 'Microsoft.WindowsDesktop.App')),
        'wasm': {'Ui.csproj': WEB.replace('.Web"', '.BlazorWebAssembly"') % ('net8.0', '', '')}}
    for problem, files in cases.items():
        assert rules.describe(write(tmp_path / problem, files), '')['problem'] == problem and rules.PROBLEMS[problem]
    assert rules.describe(write(tmp_path / 'lib', {'Lib.csproj': '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>'}), '') is None
    assert rules.describe(write(tmp_path / 'broken', {'App.runtimeconfig.json': '[1', 'App.dll': 'x'}), '') is None


def test_what_the_panel_built_is_preferred(tmp_path):
    base = write(tmp_path, {'Shop.csproj': WEB % ('net7.0', '', '<ItemGroup><PackageReference Include="Serilog" Version="4.2.0" /></ItemGroup>')})
    write(tmp_path / '_publish', ready('Shop', '7.0.0'))
    info = rules.describe(base, '')
    assert info['start'] == ['dll', '_publish/Shop.dll'] and info['installed'] and info['needs'] == 1
    assert rules.work_folder('dll', '_publish/Shop.dll') == '/_publish' and rules.work_folder('dll', 'Shop.dll') == ''
    write(tmp_path, {'obj/project.assets.json': json.dumps({'libraries': {'Serilog/4.2.0': {'type': 'package'}, 'Other/1.0.0': {'type': 'package'}}})})
    assert [(item['name'], item['version'], item['wanted']) for item in rules.modules(base, '')] == [('Serilog', '4.2.0', '4.2.0'), ('Other', '1.0.0', None)]


# -- lines --------------------------------------------------------------------

def test_lines_quote_names_and_ignore_the_projects_own_sdk_choice():
    line, text = rules.shell_action('deploy', '', {'source': "A'b $(id).csproj", 'flags': ['PublishAot'], 'framework': 'net8.0'})
    assert "'A'\"'\"'b $(id).csproj'" in line and line.index('cd /tmp') < line.index('dotnet publish')
    assert '-p:PublishAot=false' in line and text.endswith('-f net8.0')
    assert rules.start_line('dll', "_publish/A'b.dll") == "exec dotnet './A'\"'\"'b.dll'"
    assert rules.shell_action('deploy', '', {'source': None})[0] == 'true'       # compiled files: nothing to build
    for action, value in (('add', 'Serilog; id'), ('add', '--source'), ('add', '../x'), ('remove', ''), ('script', 'x')):
        with pytest.raises(rules.NodeError):
            rules.shell_action(action, value, {'source': 'A.csproj'})
    for kind, value in (('dll', '../x.dll'), ('dll', 'a/b.dll'), ('dll', '.x.dll'), ('dll', 'x.exe'), ('exe', 'a/b'), ('exe', ''), ('sh', 'x')):
        with pytest.raises(rules.NodeError):
            rules.check_start(kind, value)


def test_a_new_build_replaces_only_its_own_files(tmp_path):
    out, new = tmp_path / 'site/_publish', tmp_path / 'publish'
    write(new, {'App.dll': '1', 'old.js': '1'})

    def swap():
        line = 'true' + rules.SWAP.replace('/tmp/publish', str(new)).replace('/tmp/files', str(tmp_path / 'files'))
        line = line if sys.platform != 'darwin' else line.replace('--remove-destination', '-f')
        subprocess.run(['bash', '-c', 'O=%s; %s' % (out, line)], check=True)
    swap()
    write(out, {'uploads/a.png': 'x', 'app.db': 'x'})
    (new / 'old.js').unlink()
    write(new, {'App.dll': '2'})
    swap()
    assert (out / 'App.dll').read_text() == '2' and not (out / 'old.js').exists()
    assert (out / 'uploads/a.png').exists() and (out / 'app.db').exists()


# -- the root helper ----------------------------------------------------------

@pytest.fixture
def host(monkeypatch):
    seen = {'info': None, 'have': {'6.0': 1, '10.0': 1}}
    monkeypatch.setattr(h, 'package', lambda site: seen['info'])
    monkeypatch.setattr(h, 'available', lambda runtime: seen['have'])
    return seen


def why(site):
    with pytest.raises(h.TaskError) as error:
        h.runnable(site)
    return str(error.value.args[-1])


def test_a_site_with_nothing_to_run_is_refused_with_the_reason(host):
    info = {'problem': None, 'start': ['dll', 'App.dll'], 'files': ['App.dll'], 'source': None}
    assert 'dosyalarınızı yükleyin' in why(SITE)
    host['info'] = dict(info, problem='framework')
    assert 'yalnız Windows' in why(SITE)
    host['info'] = dict(info, start=None, source='App.csproj')
    assert 'derlenmemiş' in why(SITE)
    host['info'] = dict(info, files=['Other.dll'])
    assert 'App.dll' in why(SITE)
    host['info'] = info
    assert '7.0' in why(dict(SITE, major='7.0'))
    h.runnable(SITE)
    h.runnable(dict(SITE, major='5.0'))                                         # on 6.0
    h.runnable(dict(SITE, runtime='node'))


def test_settings_read_from_the_project_cannot_leave_their_quotes():
    """The start file's name reaches SQL that root runs."""
    assert h.lit("a'; DROP TABLE x; --$v$") == "'a''; DROP TABLE x; --$v$'"
    source = (ROOT / 'ops' / 'cloudpanel-node').read_text()
    assert '$v$' not in source


def test_the_uptime_check_and_the_backup_know_dotnet_sites():
    collect = (ROOT / 'ops' / 'cloudpanel-metrics-collect').read_text()
    deploy = (ROOT / 'ops' / 'deploy-control-api.sh').read_text()
    assert 'site_dotnet_apps' in collect and 'site_node_apps,site_python_apps,site_dotnet_apps TO "cloudpanel-metrics"' in deploy
    assert deploy.count('dotnet_rules.py') == 6 and 'docker image inspect' not in deploy[:deploy.index('installed_files=(')]


def test_the_version_job_calls_itself_with_what_it_understands(monkeypatch, tmp_path, capsys):
    """systemd-run starts the helper again: both sides must agree on the arguments."""
    started, done = [], []
    monkeypatch.setattr(h, 'STATE', tmp_path)
    monkeypatch.setattr(h, 'state_dir', lambda: tmp_path)
    monkeypatch.setattr(h, 'releases', lambda runtime: [{'major': '7.0'}])
    monkeypatch.setattr(h, 'unit_active', lambda unit: False)
    monkeypatch.setattr(h, 'write', lambda path, data, *a: Path(path).write_bytes(data))
    monkeypatch.setattr(h, 'run', lambda argv, **k: started.append(argv))
    assert h.version_job({'runtime': 'dotnet', 'verb': 'install', 'major': '7.0'}) == {'status': 'ok'}
    monkeypatch.setattr(h.os, 'geteuid', lambda: 0)
    monkeypatch.setattr(h, 'version_exec', lambda *a: done.append(a) or {'status': 'ok'})
    argv = started[-1]
    assert h.main(argv[argv.index(h.SELF) + 1:]) == 0 and done == [('dotnet', 'install', '7.0')]
