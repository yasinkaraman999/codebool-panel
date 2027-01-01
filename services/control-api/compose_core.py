"""Compose file <-> applications of a subscription (docs/docker-apps.md).

A compose file is read as a description only: every service becomes one
ordinary ``docker_apps`` row with the same limits and isolation as any other.
What cannot be given (folders outside the site's storage, privileged mode,
builds ...) is an error or, when harmless, a warning. The file itself is kept
as written (root only, cloudpanel-apps ``stack``); ``render`` is for projects
saved before that: values appear empty and an empty value means "keep".
"""
from __future__ import annotations

import posixpath
import re
import shlex

import yaml

MAX_TEXT = 65536
FORBIDDEN = {
    'build': 'imaj derleme (build)', 'privileged': 'ayrıcalıklı mod (privileged)', 'devices': 'cihaz (devices)',
    'network_mode': 'network_mode', 'pid': 'pid', 'ipc': 'ipc', 'userns_mode': 'userns_mode',
    'volumes_from': 'volumes_from', 'extends': 'extends', 'env_file': 'env_file (yalnız .env olabilir; değerleri .env kutusuna yazın)',
    'secrets': 'secrets', 'configs': 'configs', 'cgroup_parent': 'cgroup_parent', 'security_opt': 'security_opt',
}
USED = {'image', 'command', 'entrypoint', 'environment', 'ports', 'expose', 'volumes', 'restart', 'depends_on',
        'mem_limit', 'cpus', 'deploy'}
SILENT = {'container_name', 'hostname', 'networks', 'labels', 'init', 'tty', 'stdin_open', 'logging', 'pull_policy',
          'platform', 'stop_grace_period', 'version'}


class ComposeError(ValueError):
    pass


def read_env(text):
    values = {}
    for line in (text or '').splitlines():
        match = re.match(r'\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*?)\s*\Z', line)
        if match:
            value = match.group(2)
            if len(value) > 1 and value[0] == value[-1] and value[0] in '"\'':
                value = value[1:-1]
            values[match.group(1)] = value
    return values


VARIABLE = re.compile(r'\$(?:(\$)|([A-Za-z_][A-Za-z0-9_]*)|\{([A-Za-z_][A-Za-z0-9_]*)(?:(:?[-?+])([^{}]*))?\}|)')


def interpolate(value, env):
    """`$X`, `${X}`, `${X:-y}`, `${X:?e}`, `${X:+y}` and `$$` as compose does."""
    if isinstance(value, dict):
        return {key: interpolate(item, env) for key, item in value.items()}
    if isinstance(value, list):
        return [interpolate(item, env) for item in value]
    if not isinstance(value, str) or '$' not in value:
        return value

    def fill(match):
        if match.group(1):
            return '$'
        name, how, other = match.group(2) or match.group(3), match.group(4) or '', match.group(5) or ''
        if not name:
            raise ComposeError('Tek başına “$” kullanılamaz; “$$” yazın')
        found = env.get(name)
        empty = found is None or (how.startswith(':') and found == '')
        if how.endswith('-'):
            return other if empty else found
        if how.endswith('+'):
            return '' if empty else other
        if empty:
            raise ComposeError('.env kutusunda değeri yok: ' + name)
        return found
    return VARIABLE.sub(fill, value)


def words(value, where):
    if value is None or value == '':
        return []
    if isinstance(value, list):
        return [str(item) for item in value]
    try:
        return shlex.split(str(value))
    except ValueError:
        raise ComposeError(where + ' okunamadı') from None


def scalar(value):
    if value is None:
        return None
    return {True: 'true', False: 'false'}[value] if isinstance(value, bool) else str(value)


def megabytes(value, name):
    match = re.match(r'\A(\d+(?:\.\d+)?)\s*([bkmg]?)b?\Z', str(value).strip().lower())
    if not match:
        raise ComposeError('%s: bellek sınırı okunamadı' % name)
    size = float(match.group(1)) * {'': 1 / 1048576, 'b': 1 / 1048576, 'k': 1 / 1024, 'm': 1, 'g': 1024}[match.group(2)]
    return max(64, int(round(size)))


def port_text(value, name):
    """`80`, `8080:80`, `127.0.0.1:8080:80`, each with an optional `/udp`."""
    text, _, proto = str(value).partition('/')
    address, _, rest = text.rpartition(':')
    host_address, _, host = address.rpartition(':')
    if not rest.isdigit() or (host and not host.isdigit()) or (not host and address):
        raise ComposeError('%s: port okunamadı (%s). Örnek: 8080:80' % (name, value))
    return port_entry(int(rest), proto or 'tcp', int(host) if host else None, host_address)


def port_entry(container, proto, host, address):
    local = address in ('localhost', '[::1]') or address.startswith('127.')
    return {'container': container, 'proto': proto, 'host': host, 'public': bool(host) and not local}


def ports(service, name):
    out = []
    for item in service.get('ports') or []:
        if isinstance(item, dict):
            host, target = str(item.get('published') or ''), str(item.get('target') or '')
            if not target.isdigit() or (host and not host.isdigit()):
                raise ComposeError('%s: port aralığı desteklenmiyor' % name)
            entry = port_entry(int(target), str(item.get('protocol') or 'tcp'), int(host) if host else None,
                               str(item.get('host_ip') or ''))
        elif isinstance(item, int) and item > 65535:
            raise ComposeError('%s: port satırını tırnak içine alın ("8080:80")' % name)     # YAML 1.1 base 60
        else:
            entry = port_text(item, name)
        if any((p['container'], p['proto']) == (entry['container'], entry['proto']) for p in out):
            raise ComposeError('%s: %d portu iki kez yazılmış' % (name, entry['container']))
        out.append(entry)
    for item in service.get('expose') or []:
        entry = {**port_text(item, name), 'host': None, 'public': False}
        if not any((p['container'], p['proto']) == (entry['container'], entry['proto']) for p in out):
            out.append(entry)
    return out


def mounts(service, name):
    """[{source, target, ro, kind}]; kind: bind (a path), volume (a name), auto."""
    out = []
    for item in service.get('volumes') or []:
        if isinstance(item, dict):
            if item.get('type') == 'tmpfs':
                continue
            source, target = str(item.get('source') or ''), str(item.get('target') or '')
            read_only = item.get('read_only') is True
        else:
            parts = str(item).split(':')
            source, target = (parts[0], parts[1]) if len(parts) > 1 else ('', parts[0])
            read_only = len(parts) > 2 and 'ro' in parts[2].split(',')
        if 'docker.sock' in source or 'docker.sock' in target:
            raise ComposeError('%s: docker.sock verilemez; sunucunun bütününü yönetme yetkisidir' % name)
        target = target.rstrip('/')
        if any(mount['target'] == target for mount in out):
            raise ComposeError('%s: %s iki kez bağlanmış' % (name, target))
        out.append({'source': source, 'target': target, 'ro': read_only,
                    'kind': 'auto' if not source else 'bind' if source[0] in './~' else 'volume'})
    return out


REL_RE = re.compile(r'\A[A-Za-z0-9_][A-Za-z0-9._-]{0,63}(?:/[A-Za-z0-9_][A-Za-z0-9._-]{0,63}){0,5}\Z')
REL_DENY = ('sessions', 'tmp', 'cache')


def resolve(source, base, storage):
    """Folder below the site's storage for a written path; ComposeError with a
    readable reason. `./x` starts at `base` (the project folder), `x/y` at the
    storage itself, an absolute path must lie inside `storage`."""
    if source[:1] == '~' or (source[:1] == '/' and source != storage and not source.startswith(storage + '/')):
        raise ComposeError('%s bağlanamaz: yalnız sitenin Depolama alanındaki klasörler bağlanır. '
                           'Örnek: ./%s' % (source, posixpath.basename(source.rstrip('/')) or 'veri'))
    if source[:1] == '/':
        rel = posixpath.normpath(source[len(storage):].lstrip('/') or '.')
    else:
        rel = posixpath.normpath(posixpath.join(base, source) if source[:1] == '.' else source)
    if rel == '..' or rel.startswith('../'):
        raise ComposeError('%s Depolama alanının dışına çıkıyor' % source)
    if rel == '.' or rel == 'docker':
        raise ComposeError('%s bağlanamaz: içinde başka uygulamaların dosyaları da var; bir alt klasör yazın' % source)
    if rel.split('/')[0] in REL_DENY:
        raise ComposeError('%s bağlanamaz: sitenin kendi oturum ve geçici dosyaları orada' % source)
    if not REL_RE.match(rel):
        raise ComposeError('%s: klasör adında harf, rakam, nokta, tire ve alt çizgi olabilir; nokta ile başlayamaz '
                           '(en çok 6 iç içe klasör)' % source)
    return rel


def looks_like_file(source, target):
    ending = re.compile(r'\.[A-Za-z0-9]{1,8}\Z')
    return bool(ending.search(source.rstrip('/')) and ending.search(target))


def parse(text, env_text=''):
    """([service dict, ...] in start order, [warning, ...])"""
    if len(text) > MAX_TEXT or len(env_text or '') > MAX_TEXT:
        raise ComposeError('Dosya çok büyük (en çok 64 KB)')
    if len(re.findall(r'(?:^|[\s\[,])\*\w', text)) > 30:       # nested aliases grow exponentially
        raise ComposeError('Dosyada çok fazla YAML takma adı (*) var')
    try:
        data = yaml.safe_load(text)
    except (yaml.YAMLError, RecursionError, ValueError) as error:
        mark = getattr(error, 'problem_mark', None)
        raise ComposeError('YAML okunamadı' + (' (satır %d)' % (mark.line + 1) if mark else '')) from None
    services = data.get('services') if isinstance(data, dict) else None
    if not isinstance(services, dict) or not services:
        raise ComposeError('Dosyada “services” bölümü yok')
    if len(services) > 20:
        raise ComposeError('En çok 20 servis eklenebilir')
    for key in ('include', 'secrets', 'configs'):
        if data.get(key):
            raise ComposeError('Desteklenmeyen bölüm: ' + key)
    variables, warnings, found = read_env(env_text), [], {}
    for name, raw in services.items():
        name = str(name)
        if not isinstance(raw, dict):
            raise ComposeError('%s servisi okunamadı' % name)
        try:
            service = interpolate(raw, variables)
        except RecursionError:
            raise ComposeError('YAML okunamadı') from None
        for key in service:
            if key == 'env_file' and service[key] in ('.env', './.env', ['.env'], ['./.env']):
                continue
            if key in FORBIDDEN and service[key]:
                raise ComposeError('%s: %s abonelikte kullanılamaz' % (name, FORBIDDEN[key]))
            if key not in USED and key not in SILENT and key not in FORBIDDEN and not str(key).startswith('x-'):
                warnings.append('%s: “%s” uygulanmadı' % (name, key))
        if not service.get('image'):
            raise ComposeError('%s: “image” yok' % name)
        env = service.get('environment') or {}
        if isinstance(env, list):
            pairs = [str(item).partition('=') for item in env]
            env = {key: (value if sep else None) for key, sep, value in pairs}
        if not isinstance(env, dict):
            raise ComposeError('%s: “environment” okunamadı' % name)
        if service.get('env_file'):
            env = {**variables, **env}
        deploy = service.get('deploy') if isinstance(service.get('deploy'), dict) else {}
        limits = ((deploy.get('resources') or {}).get('limits') or {})
        memory, cpus = service.get('mem_limit') or limits.get('memory'), service.get('cpus') or limits.get('cpus')
        try:
            cpu = int(float(cpus) * 1000) if cpus else None
        except ValueError:
            raise ComposeError('%s: CPU sınırı okunamadı' % name) from None
        restart = str(service.get('restart') if service.get('restart') is not None else 'unless-stopped')
        depends = service.get('depends_on') or []
        found[name] = {
            'name': name, 'image': str(service['image']),
            'command': words(service.get('command'), name + ': command'),
            'entrypoint': words(service.get('entrypoint'), name + ': entrypoint'),
            'env': [{'key': str(key), 'value': scalar(value)} for key, value in env.items()],
            'ports': ports(service, name), 'mounts': mounts(service, name),
            'container_name': str(service.get('container_name') or ''),
            'memory_mb': megabytes(memory, name) if memory else None, 'cpu_millis': cpu,
            'restart_policy': ('on-failure' if restart.startswith('on-failure')
                               else 'no' if restart in ('no', 'False') else 'unless-stopped'),
            'depends_on': [str(item) for item in depends],
        }
    order, visiting = [], set()

    def visit(name):
        if name in order:
            return
        if name in visiting:
            raise ComposeError('depends_on döngüsü: ' + name)
        if name not in found:
            raise ComposeError('depends_on bilinmeyen servis: ' + name)
        visiting.add(name)
        for item in found[name]['depends_on']:
            visit(item)
        order.append(name)
    for name in found:
        visit(name)
    return [found[name] for name in order], warnings


class _Dumper(yaml.SafeDumper):
    pass


_Dumper.add_representer(type(None), lambda dumper, _: dumper.represent_scalar('tag:yaml.org,2002:null', ''))


def render(rows):
    services = {}
    for row in rows:
        item = {'image': row['image'], 'restart': row['restart_policy']}
        for key in ('entrypoint', 'command'):
            if row[key]:
                item[key] = [part.replace('$', '$$') for part in row[key]]
        if row['env_keys']:
            item['environment'] = {key: None for key in row['env_keys']}
        if row['ports']:
            item['ports'] = [('%s%d:' % ('' if p.get('public') else '127.0.0.1:', p.get('outer') or p['host']) if p.get('fixed') else '') + str(p['container']) + ('/udp' if p['proto'] == 'udp' else '') for p in row['ports']]
        if row.get('volumes'):
            item['volumes'] = list(row['volumes'])
        if row['memory_mb']:
            item['mem_limit'] = '%dm' % row['memory_mb']
        if row['cpu_millis']:
            item['cpus'] = round(row['cpu_millis'] / 1000, 2)
        services[row['name']] = item
    return yaml.dump({'services': services}, Dumper=_Dumper, sort_keys=False, allow_unicode=True,
                     default_flow_style=False, width=1000)
