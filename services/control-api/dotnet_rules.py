"""What a .NET application may look like (docs/dotnet-apps.md).

Pure checks and texts shared by the API (node_api.py) and the root helper
(ops/cloudpanel-node), like python_rules.py. The functions that read a project
(``describe``, ``modules``) are called with the site's own rights. Messages are
shown to the user as they are.

One ``dotnet`` folder holds every version side by side, as on a developer's
computer: the program itself picks the version its project was written for. So
nobody chooses a version for a site; the panel reads it from the project.
"""
from __future__ import annotations

import json
import os
import re
import shlex

from node_rules import NodeError, clean_command
from python_rules import read_text

ROOT = '/opt/katman-dotnet'
FILES = 'https://builds.dotnet.microsoft.com/dotnet/'
INDEX_URL = FILES + 'release-metadata/releases-index.json'
KINDS = ('dll', 'exe', 'command')
OLDEST = 6                                      # older ones need OpenSSL 1.1; their projects run on 6.0
SDK = 'sdk'                                     # in the place of a version: the build tools
OUT = '_publish'                                # what the panel built, in the project folder
SKIP = {'bin', 'obj', 'node_modules', 'wwwroot', 'packages', 'TestResults', OUT}

VERSION_RE = re.compile(r'\A(\d{1,2})\.0\Z')
FULL_RE = re.compile(r'\A(\d{1,2})\.0\.(\d{1,3})\Z')
SDK_RE = re.compile(r'\A(\d{1,2})\.0\.(\d{3})\Z')
HASH_RE = re.compile(r'\A[0-9a-f]{128}\Z')
NAME = r"(?!\.)[^/\\\x00-\x1f\x7f]{1,150}"
FILE_RE = {'dll': re.compile(r'\A(?:%s/)?%s\.dll\Z' % (OUT, NAME)), 'exe': re.compile(r'\A(?:%s/)?%s\Z' % (OUT, NAME))}
PACKAGE_RE = re.compile(r'\A([A-Za-z0-9_][A-Za-z0-9._-]{0,99})(?:@([0-9][A-Za-z0-9.+-]{0,60}))?\Z')


# -- versions ---------------------------------------------------------------

def order(version):
    return int(version.split('.')[0])


def check_version(version):
    """A version that can be installed, or SDK."""
    found = isinstance(version, str) and VERSION_RE.match(version)
    if version != SDK and (not found or int(found[1]) < OLDEST):
        raise NodeError('.NET sürümü geçersiz')
    return version


def names_in(folder):
    try:
        return os.listdir(folder)
    except OSError:
        return []


def installed(root=ROOT):
    """{'10.0': [(10, 0, 16), newest first]}"""
    out = {}
    for name in names_in(root + '/shared/Microsoft.AspNetCore.App'):
        found = FULL_RE.match(name)
        if found and os.path.isfile(root + '/dotnet'):
            out.setdefault(found[1] + '.0', []).append((int(found[1]), 0, int(found[2])))
    return {version: sorted(items, reverse=True) for version, items in out.items()}


def sdk(root=ROOT):
    """'11.0.101', or None while projects cannot be built here."""
    found = [name for name in names_in(root + '/sdk') if SDK_RE.match(name) and os.path.isfile('%s/sdk/%s/dotnet.dll' % (root, name))]
    return max(found, key=lambda name: [int(part) for part in name.split('.')], default=None)


def serving(wanted, have):
    """The installed version a project for ``wanted`` runs on, or None. Projects
    older than the oldest version offered run on the oldest one there is."""
    if not wanted:
        return None
    if order(wanted) >= OLDEST:
        return wanted if wanted in have else None
    return min(have, key=order, default=None)


def parse_index(data):
    """[{major, version, date, lts, ends, sdk}], newest first, no previews."""
    out = []
    for item in data['releases-index']:
        found = VERSION_RE.match(item['channel-version'])
        if found and int(found[1]) >= OLDEST and item['support-phase'] in ('active', 'maintenance', 'eol') \
                and FULL_RE.match(item['latest-runtime']) and SDK_RE.match(item['latest-sdk']):
            out.append({'major': item['channel-version'], 'version': item['latest-runtime'], 'date': item['latest-release-date'],
                        'lts': 'LTS' if item['release-type'] == 'lts' else None, 'ends': item.get('eol-date'), 'sdk': item['latest-sdk']})
    return sorted(out, key=lambda item: -order(item['major']))


def pick_asset(data, machine, tools=False):
    """{version, url, sha512} of the newest release of one version."""
    release = next(item for item in data['releases'] if item['release-version'] == data['latest-release'])
    part, name = (release['sdk'], 'dotnet-sdk') if tools else (release['aspnetcore-runtime'], 'aspnetcore-runtime')
    name = '%s-linux-%s.tar.gz' % (name, {'x86_64': 'x64', 'aarch64': 'arm64'}[machine])
    item = next(item for item in part['files'] if item['name'] == name)
    if not item['url'].startswith(FILES) or not HASH_RE.match(item['hash'].lower()) or not re.match(r'\A[0-9.]{5,12}\Z', part['version']):
        raise ValueError('unexpected download')
    return {'version': part['version'], 'url': item['url'], 'sha512': item['hash'].lower()}


SDK_PARTS = 'sdk sdk-manifests packs templates library-packs metadata dnx'


def install_line(item, tools=False):
    """Shell line for the locked user that owns the versions, in ROOT. Folders
    carry their version in the name, only the small ``dotnet`` starter is shared:
    it has to be the newest one."""
    line = ('set -e; rm -rf -- .new; mkdir .new; curl -fsSL --max-time 500 -o /tmp/dotnet.tar.gz %s;'
            ' echo "%s  /tmp/dotnet.tar.gz" | sha512sum -c --quiet; tar -xzf /tmp/dotnet.tar.gz -C .new; rm /tmp/dotnet.tar.gz;'
            ' DOTNET_NOLOGO=1 ./.new/dotnet --list-runtimes; cd .new; new=$(ls host/fxr);'
            ' for part in host/fxr/* shared/*/*; do mkdir -p "../${part%%/*}"; [ -e "../$part" ] || mv "$part" "../$part"; done;'
            ' if [ ! -e ../dotnet ] || [ "$(ls ../host/fxr | sort -V | tail -n 1)" = "$new" ]; then mv -f dotnet ../dotnet; fi;'
            % (shlex.quote(item['url']), item['sha512']))
    if tools:
        line += ' for part in %s; do rm -rf -- "../$part"; [ ! -e "$part" ] || mv "$part" "../$part"; done;' % SDK_PARTS
    return line + ' cd ..; rm -rf -- .new'


def remove_line(versions, tools=False):
    """versions: full numbers. The parts of the SDK have no number of their own."""
    parts = ['shared/*/%s host/fxr/%s' % (version, version) for version in versions]
    return 'rm -rf -- ' + ' '.join(parts + ([SDK_PARTS] if tools else []))


# -- settings ---------------------------------------------------------------

def check_start(kind, value, _instances=1):
    value = str(value or '').strip()
    if kind in FILE_RE:
        if not FILE_RE[kind].match(value):
            raise NodeError('Başlangıç dosyası Proje.dll gibi olmalı')
    elif kind == 'command':
        value = clean_command(value)
    else:
        raise NodeError('Başlatma şekli geçersiz')
    return value


def parse_package(text):
    """(name, version or None) of ``Serilog``, ``Serilog@4.2.0``."""
    found = PACKAGE_RE.match(str(text or '').strip())
    if not found:
        raise NodeError('Paket adı geçersiz. Örnek: Serilog ya da Serilog@4.2.0')
    return found[1], found[2]


def work_folder(kind, value):
    """Where the application runs, below the project folder: next to its own
    files, so it finds appsettings.json and wwwroot."""
    return '/' + OUT if kind != 'command' and value.startswith(OUT + '/') else ''


def start_line(kind, value):
    if kind == 'command':
        return value
    name = shlex.quote('./' + value.rsplit('/', 1)[-1])
    if kind == 'dll':
        return 'exec dotnet ' + name
    return 'chmod u+x %s; exec %s' % (name, name)           # an upload loses the right to run


def environment(home):
    """Same for the application and for jobs. MSBuild reads DefaultItemExcludes
    as a property: what was built last is no source of the next build."""
    return {'HOME': home, 'PATH': '%s:%s/.dotnet/tools:/usr/local/bin:/usr/bin:/bin' % (ROOT, home), 'DOTNET_ROOT': ROOT,
            'LANG': 'C.UTF-8', 'TERM': 'dumb', 'DOTNET_NOLOGO': '1', 'DOTNET_CLI_TELEMETRY_OPTOUT': '1',
            'DOTNET_GENERATE_ASPNET_CERTIFICATE': 'false', 'MSBUILDDISABLENODEREUSE': '1', 'NUGET_PACKAGES': '/tmp/nuget',
            'DefaultItemExcludes': OUT + '/**'}


def app_environment(port, wanted):
    """Set after the owner's own variables. nginx says which address and
    protocol the visitor used; only nginx can reach the application."""
    out = {'ASPNETCORE_URLS': 'http://127.0.0.1:%d' % port, 'ASPNETCORE_FORWARDEDHEADERS_ENABLED': 'true'}
    if wanted and order(wanted) < OLDEST:
        out['DOTNET_ROLL_FORWARD'] = 'Major'
    return out


RESERVED = ('PORT', 'ASPNETCORE_URLS', 'ASPNETCORE_HTTP_PORTS', 'ASPNETCORE_HTTPS_PORTS')

# Replaces the files of the last build and removes those it no longer has.
# Files the application made itself (uploads, app.db) are in neither list. A
# replaced file is a new file: the running application keeps its old one.
SWAP = (' && cd /tmp/publish && find . -type f | LC_ALL=C sort > /tmp/files && mkdir -p "$O"'
        ' && { [ ! -f "$O/.katman-files" ] || LC_ALL=C comm -23 "$O/.katman-files" /tmp/files | (cd "$O" && while IFS= read -r f; do rm -f -- "$f"; done); }'
        ' && cp -R --remove-destination . "$O/" && cp --remove-destination /tmp/files "$O/.katman-files"')


def shell_action(action, value='', info=None):
    """(shell line, text for the panel) of one job in the project folder.

    ``dotnet`` runs in /tmp: a global.json next to the project would ask for one
    exact SDK. Only ``command`` is the owner's own text.
    """
    info = info or {}
    if action == 'command':
        line = clean_command(value)
        return line, line
    if action not in ('install', 'deploy', 'add', 'update', 'remove'):
        raise NodeError('İşlem geçersiz')
    name, version = parse_package(value) if action in ('add', 'update', 'remove') else ('', None)
    if not info.get('source'):
        if action == 'deploy':
            return 'true', 'Hazır dosyalar; derleme gerekmiyor'
        raise NodeError('Bu klasörde proje dosyası (.csproj) yok; derlenmiş dosyaların paketleri değiştirilemez')
    ready = 'P="$PWD"/%s; O="$PWD"/%s; cd /tmp && ' % (shlex.quote(info['source']), OUT)
    if action == 'deploy':
        flags = ''.join(' -p:%s=false' % flag for flag in info.get('flags') or [])
        if info.get('framework'):
            flags += ' -f ' + info['framework']
        return (ready + 'dotnet publish "$P" -c Release -o /tmp/publish --nologo -v minimal -maxcpucount:1 -p:UseSharedCompilation=false'
                + flags + SWAP, 'dotnet publish -c Release' + flags)
    if action == 'install':
        return ready + 'dotnet restore "$P"', 'dotnet restore'
    if action == 'remove':
        return ready + 'dotnet remove "$P" package ' + name + ' && dotnet restore "$P"', 'dotnet remove package ' + name
    wanted = ' --version ' + version if version and action == 'add' else ''
    return ready + 'dotnet add "$P" package %s%s' % (name, wanted), 'dotnet add package ' + name + wanted


# -- reading a project (with the site's rights) -----------------------------

TARGET_RE = re.compile(r'\Anet(?:coreapp)?(\d{1,2})\.(\d)(-[a-z]\w*(?:[\d.]*))?\Z', re.I)
OLD_RE = re.compile(r'<TargetFrameworkVersion>\s*v[1-4]|<TargetFrameworks?>\s*net[1-4]\d{1,2}\s*<', re.I)
PROJECT_SUFFIX = ('.csproj', '.fsproj', '.vbproj')


def targets(text):
    """[(major, minor), text, is Windows only] of TargetFramework(s)."""
    out = []
    for block in re.findall(r'<TargetFrameworks?>([^<]{1,300})</TargetFrameworks?>', text):
        for part in block.split(';'):
            found = TARGET_RE.match(part.strip())
            if found:
                out.append(((int(found[1]), int(found[2])), part.strip(), (found[3] or '').lower().startswith('-windows')))
    return out


def project_file(base, relative, names):
    """What the project file in this folder says, or None without a program."""
    best = None
    for name in sorted(names):
        if not name.endswith(PROJECT_SUFFIX):
            continue
        text = read_text(base + relative + '/' + name)
        if 'Microsoft.NET.Test.Sdk' in text or re.search(r'<IsTestProject>\s*true', text, re.I):
            continue
        kind = re.search(r'\bSdk\s*=\s*"Microsoft\.NET\.Sdk\.(Web|Worker|BlazorWebAssembly)"', text)
        old = OLD_RE.search(text)
        if not (kind or old or re.search(r'<OutputType>\s*(?:Win)?Exe', text, re.I)):
            continue                                        # a library of the solution
        rank = 0 if kind and kind[1] == 'Web' else 1 if kind else 2
        if best is None or rank < best[0]:
            best = (rank, name, text, kind and kind[1], bool(old))
    if best is None:
        return None
    _, name, text, kind, old = best
    found, folder = targets(text), relative
    while not found and not old:                            # set for the whole solution
        found = targets(read_text(base + folder + '/Directory.Build.props'))
        if not folder:
            break
        folder = folder.rsplit('/', 1)[0]
    usable = sorted((item for item in found if not item[2]), reverse=True)
    problem = 'wasm' if kind == 'BlazorWebAssembly' else None
    if not usable and (found or old):
        problem = 'windows' if found else 'framework'
    flags = [flag for flag in ('PublishAot', 'PublishSingleFile') if re.search(r'<%s>\s*true' % flag, text, re.I)]
    if re.search(r'<SelfContained>\s*true|<RuntimeIdentifier>', text, re.I):
        flags.append('SelfContained')                       # the server has its own .NET
    return {'source': name, 'target': '%d.%d' % usable[0][0] if usable else None, 'problem': problem, 'flags': flags,
            'framework': usable[0][1] if usable and len(found) > 1 else None, 'text': text}


def is_program(path):
    """An ELF program, whatever its name."""
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK)
        with os.fdopen(fd, 'rb') as handle:
            head = handle.read(18)
    except OSError:
        return False
    return head[:4] == b'\x7fELF' and head[16:17] in (b'\x02', b'\x03')


def published(folder):
    """Programs among published files: [{kind, value, version, problem}], the
    one to start first."""
    names = set(names_in(folder)[:5000])
    web = re.search(r'arguments="\.[\\/]([^"\\/]{1,150}\.dll)', read_text(folder + '/web.config'))
    out = []
    for name in sorted(names):
        if not name.endswith('.runtimeconfig.json'):
            continue
        stem = name[:-len('.runtimeconfig.json')]
        try:
            options = json.loads(read_text(folder + '/' + name))['runtimeOptions']
            parts = options.get('frameworks') or [options['framework']] if 'includedFrameworks' not in options else []
            used = {item['name']: re.match(r'(\d{1,2})\.(\d)', item['version']) for item in parts}
            newest = max(((int(match[1]), int(match[2])) for match in used.values() if match), default=None)
        except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
            continue
        item = {'kind': 'dll', 'value': stem + '.dll', 'version': '%d.%d' % newest if newest else None, 'problem': None}
        if not parts:                                       # brings its own .NET
            item.update(kind='exe', value=stem)
            if stem not in names:
                if stem + '.exe' not in names:
                    continue
                item['problem'] = 'windows'
        elif item['value'] not in names:
            continue
        elif 'Microsoft.WindowsDesktop.App' in used:
            item['problem'] = 'windows'
        if FILE_RE[item['kind']].match(item['value']):
            out.append(((item['value'] != (web and web[1]), 'Microsoft.AspNetCore.App' not in used, stem + '.deps.json' not in names), item))
    if not out:                                             # everything in one file
        single = [name for name in sorted(names) if '.so' not in name and name != 'createdump' and FILE_RE['exe'].match(name)
                  and is_program(folder + '/' + name)]
        out = [((), {'kind': 'exe', 'value': name, 'version': None, 'problem': None}) for name in single]
        if not out and 'web.config' in names and any(name.endswith('.exe') for name in names):
            out = [((), {'kind': 'exe', 'value': '', 'version': None, 'problem': 'windows'})]
    return [item for _, item in sorted(out, key=lambda pair: pair[0])]


def describe(base, relative):
    """What the panel needs to know about one folder with a .NET program."""
    folder = base + relative
    try:
        names = os.listdir(folder)[:5000]
    except OSError:
        return None
    source = project_file(base, relative, names)
    ready = [dict(item, value=OUT + '/' + item['value']) for item in published(folder + '/' + OUT)] if source else []
    ready = ready or published(folder)
    if not source and not ready:
        return None
    first = next((item for item in ready if not item['problem']), None)
    source = source or {'source': None, 'target': None, 'problem': None, 'flags': [], 'framework': None, 'text': ''}
    return {'path': relative, 'name': (source['source'] or (ready[0]['value'] or '?')).rsplit('.', 1)[0].removeprefix(OUT + '/'),
            'source': source['source'], 'target': source['target'], 'flags': source['flags'], 'framework': source['framework'],
            'start': [first['kind'], first['value']] if first else None, 'wanted': first['version'] if first else source['target'],
            'problem': None if first else source['problem'] or (ready[0]['problem'] if ready else None),
            'files': [item['value'] for item in ready if not item['problem']][:40], 'installed': bool(first),
            'versions': {item['value']: item['version'] for item in ready[:40]},
            'needs': len(packages(source['text'])), 'uses': [], 'scripts': [], 'locks': []}


PROBLEMS = {
    'framework': 'Bu proje .NET Framework 4.x ile yazılmış; yalnız Windows’ta çalışır',
    'windows': 'Bu proje Windows için hazırlanmış; Linux sunucuda çalışmaz. linux-x64 ya da “taşınabilir” (portable) olarak yayınlayın',
    'wasm': 'Bu proje tarayıcıda çalışan Blazor WebAssembly; sunucuda çalışacak uygulaması yok'}


def packages(text):
    """{name: version text} of the PackageReference lines."""
    out = {}
    for tag, inner in re.findall(r'<PackageReference\b([^>]{0,400}?)(?:/>|>(.{0,2000}?)</PackageReference>)', text, re.S):
        values = dict(re.findall(r'(\w+)\s*=\s*"([^"]{0,200})"', tag))
        nested = re.search(r'<Version>\s*([^<]{1,60}?)\s*</Version>', inner)
        name = values.get('Include') or ''
        if PACKAGE_RE.match(name) and '@' not in name:
            out[name] = (values.get('Version') or (nested[1] if nested else ''))[:60]
    return out


def modules(base, relative):
    """Packages of the project, the wanted ones first; None without a source."""
    folder = base + relative
    source = project_file(base, relative, names_in(folder)[:5000])
    if source is None:
        return None
    wanted, have = {name.lower(): (name, spec) for name, spec in packages(source['text']).items()}, {}
    try:
        for key, item in json.loads(read_text(folder + '/obj/project.assets.json', 30_000_000))['libraries'].items():
            name, _, version = key.partition('/')
            if item.get('type') == 'package':
                have[name.lower()] = (name[:100], version[:40])
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        pass
    out = [{'name': name, 'version': have.get(key, (None, None))[1], 'wanted': spec, 'dev': False, 'about': ''}
           for key, (name, spec) in sorted(wanted.items())]
    return out + [{'name': name, 'version': version, 'wanted': None, 'dev': False, 'about': ''}
                  for key, (name, version) in sorted(have.items())[:800] if key not in wanted]
