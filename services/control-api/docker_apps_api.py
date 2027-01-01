"""Docker applications of a subscription (docs/docker-apps.md).

Any public image may be used. This module checks who may do it and how much it
may take (plan limits, host capacity), stores the wanted state in
``docker_apps`` and asks the root helper ``cloudpanel-apps`` to build it; the
API never talks to Docker. Environment values pass through to the helper once
and are neither stored nor returned here.
"""
from __future__ import annotations

import ipaddress
import itertools
import json
import re
import subprocess
import time
import urllib.parse
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor

from fastapi import Depends, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field

from auth_2fa import safe_record
from compose_core import (ComposeError, REL_DENY, REL_RE, looks_like_file, parse as parse_compose,
                          render as render_compose, resolve)
from database import serialize
from dns_api import load_dns_config
from docker_access import diagnose
from docker_templates import CATEGORIES, TEMPLATES
from limits_core import limit_value, row_limits
from provisioning import admission_limits

HELPER = '/usr/local/sbin/cloudpanel-apps'
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'}
UUID_RE = re.compile(r'\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z')
NAME_RE = re.compile(r'\A[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?\Z')
KEY_RE = re.compile(r'\A[A-Za-z_][A-Za-z0-9_.-]{0,127}\Z')
MOUNT_RE = re.compile(r'\A(?:/[A-Za-z0-9._@+-]+){1,12}\Z')
MOUNT_DENY = ('/proc', '/sys', '/dev', '/run/secrets')
# Kept equal to the helper's rule (tests compare the two).
IMAGE_RE = re.compile(
    # Docker reads a first part with a dot (or localhost) as a registry address.
    r'\A(?:(?P<host>[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?\.[a-z]{2,63})/|(?!localhost/|[^/:@]*\.[^/:@]*/))'
    r'(?P<path>[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*(?:/[a-z0-9]+(?:(?:[._]|__|-+)[a-z0-9]+)*){0,5})'
    r'(?::(?P<tag>[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}))?(?:@(?P<digest>sha256:[0-9a-f]{64}))?\Z')
PORT_RANGE = (30000, 32767)
RESTART = ('unless-stopped', 'on-failure', 'no')
SPEC = ('image', 'command', 'entrypoint', 'env_keys', 'ports', 'volumes', 'memory_mb', 'cpu_millis',
        'restart_policy', 'domain_id', 'web_port', 'folders', 'data_site', 'data_dir',
        'mount_opts')
JSON_FIELDS = ('command', 'entrypoint', 'env_keys', 'ports', 'volumes', 'folders', 'mount_opts')
# Host ports a user may name; kept equal to ops/cloudpanel-apps (tests compare).
PORT_BANDS = ((1024, 10999), (30000, 65535))
PORT_NEVER = (1053, 4190, 5335)
PORT_DENY = (1053, 3306, 4190, 5335, 5432, 6379, 8080, 8081, 8443, 8888)
SHARED_RESERVE = (128, 100)     # admission count (MB, milliCPU) of an application without its own limit
FILES_JOIN = (" LEFT JOIN LATERAL (SELECT f.id AS files_domain_id,f.hostname AS files_hostname FROM domains f"
              " WHERE f.site_id=a.data_site AND f.status<>'deleted' AND f.kind<>'alias' LIMIT 1) f ON true")


class Strict(BaseModel):
    model_config = ConfigDict(extra='forbid')


class EnvIn(Strict):
    key: str = Field(min_length=1, max_length=128)
    value: str | None = Field(default=None, max_length=8192)  # None = keep


class PortIn(Strict):
    container: int = Field(ge=1, le=65535)
    proto: str = Field(default='tcp', pattern='^(tcp|udp)$')
    public: bool = False
    host: int | None = Field(default=None, ge=1, le=65535)     # None = the panel picks a closed one


class MountOpt(Strict):
    ro: bool = False
    bind: bool = True               # False: starts with the image's own files (a named volume)
    file: bool | None = None        # None = look at what is there


class AppIn(Strict):
    name: str = Field(min_length=1, max_length=32)
    image: str = Field(min_length=1, max_length=255)
    command: list[str] = Field(default_factory=list, max_length=64)
    entrypoint: list[str] = Field(default_factory=list, max_length=64)
    env: list[EnvIn] = Field(default_factory=list, max_length=100)
    ports: list[PortIn] = Field(default_factory=list, max_length=10)
    volumes: list[str] = Field(default_factory=list, max_length=10)
    # {container path: folder}; `./x` = in the application's own folder, `x/y` =
    # from the storage root; missing = a folder the panel names.
    folders: dict[str, str] = Field(default_factory=dict, max_length=10)
    files_domain: str | None = None     # whose storage holds the folders; None = keep
    mount_opts: dict[str, MountOpt] = Field(default_factory=dict, max_length=10)
    start_empty: bool = False           # accept a new place without the files of the old one
    memory_mb: int | None = Field(default=256, ge=64, le=16384)     # None = shares the plan's pool
    cpu_millis: int | None = Field(default=500, ge=100, le=8000)
    restart_policy: str = Field(default='unless-stopped')
    domain_id: str | None = None
    web_port: int | None = Field(default=None, ge=1, le=65535)
    template: str | None = Field(default=None, max_length=40)


class ExecIn(Strict):
    script: str = Field(min_length=1, max_length=8192)


class ComposeIn(Strict):
    name: str = Field(min_length=1, max_length=32)
    yaml: str = Field(min_length=1, max_length=65536)
    env: str = Field(default='', max_length=65536)
    domain_id: str | None = None        # bound to `domain_service`, templates only
    domain_service: str | None = Field(default=None, max_length=32)
    previous: str | None = Field(default=None, max_length=32)    # the project's name before a rename
    files_domain: str | None = None     # whose storage holds the project folder; None = keep
    start_empty: bool = False


class PreviewIn(Strict):
    """What a form or a compose file would do; nothing is changed."""
    app_id: str | None = None
    app: AppIn | None = None
    compose: ComposeIn | None = None


class PathIn(Strict):
    domain_id: str = Field(min_length=1, max_length=64)
    rel: str = Field(min_length=1, max_length=200)
    kind: str = Field(default='dir', pattern='^(dir|file)$')
    image: str | None = Field(default=None, max_length=255)     # given: copy the image's own content
    path: str = Field(default='', max_length=200)


class RegistryIn(Strict):
    host: str = Field(min_length=1, max_length=253)
    username: str = Field(min_length=1, max_length=128)
    password: str = Field(min_length=1, max_length=4096)


class HelperError(Exception):
    def __init__(self, data):
        super().__init__(data.get('message') or 'Docker işlemi tamamlanamadı')
        self.code = data.get('code') or 'internal'
        self.data = data


def invoke(verb, target, payload=None, timeout=1500):
    try:
        result = subprocess.run(['/usr/bin/sudo', '-n', HELPER, verb, *([target] if target else [])],
                                input=json.dumps(payload or {}).encode(), capture_output=True,
                                timeout=timeout, check=False, env=ENV)
        data = json.loads(result.stdout or b'{}')
    except (OSError, ValueError, subprocess.SubprocessError):
        data = {'status': 'error', 'code': 'helper_unavailable', 'message': 'Docker yardımcısına ulaşılamadı'}
    return data


HUB_CACHE = {}


def hub_search(query, page):
    """One page of Docker Hub's public search, kept for ten minutes."""
    key, now = (query, page), time.monotonic()
    hit = HUB_CACHE.get(key)
    if hit and hit[0] > now:
        return hit[1]
    url = 'https://hub.docker.com/v2/search/repositories/?' + urllib.parse.urlencode(
        {'query': query, 'page': page, 'page_size': 25})
    try:
        with urllib.request.urlopen(urllib.request.Request(url, headers={'User-Agent': 'panel'}), timeout=12) as answer:
            data = json.loads(answer.read(1048576))
    except (OSError, ValueError):
        raise HTTPException(502, 'Docker Hub aramasına ulaşılamadı; biraz sonra yeniden deneyin') from None
    out = {'total': int(data.get('count') or 0), 'results': [
        {'name': str(item.get('repo_name') or ''), 'description': str(item.get('short_description') or '')[:300],
         'stars': int(item.get('star_count') or 0), 'pulls': int(item.get('pull_count') or 0),
         'official': bool(item.get('is_official'))} for item in data.get('results') or []]}
    if len(HUB_CACHE) > 200:
        HUB_CACHE.clear()
    HUB_CACHE[key] = (now + 600, out)
    return out


def valid_mount(path):
    return (bool(MOUNT_RE.match(path)) and len(path) <= 200
            and not any(part in ('.', '..') for part in path.split('/'))
            and not any(path == deny or path.startswith(deny + '/') for deny in MOUNT_DENY))


def normalize_image(value):
    image = value.strip()
    for prefix in ('docker pull ', 'docker.io/library/', 'docker.io/'):
        if image.startswith(prefix):
            image = image[len(prefix):].strip()
    match = IMAGE_RE.match(image)
    if not match:
        raise HTTPException(422, 'İmaj adı geçersiz. Örnek: redis:7, n8nio/n8n, ghcr.io/ad/imaj:1.0')
    if not match.group('tag') and not match.group('digest'):
        image += ':latest'
    return image


def ram_error(limits, used, amount):
    """None when `amount` MB more fits the plan's Docker memory pool."""
    pool = limit_value(limits, 'max_docker_ram_mb')
    if pool is not None and amount is None:
        amount = 64                               # shares the rest; something must be left
    if pool is not None and used + amount > pool:
        return ('Docker RAM havuzu yetmiyor (havuz: %d MB, kullanılan: %d MB, istenen: %d MB). '
                'RAM sınırını düşürün ya da planı yükseltin.' % (pool, used, amount))
    return None


def reserved(db, exclude=None):
    """(ram_mb, cpu_millis) of every Docker application on the host."""
    row = db.execute('SELECT coalesce(sum(coalesce(memory_mb,%s)),0)::int AS ram,'
                     'coalesce(sum(coalesce(cpu_millis,%s)),0)::int AS cpu FROM docker_apps WHERE id<>%s',
                     (*SHARED_RESERVE, exclude or str(uuid.UUID(int=0)))).fetchone()
    return int(row['ram']), int(row['cpu'])


def listening_ports():
    """{(port, proto): True when it is open to the network, False when only inside}."""
    out = {}
    for table in ('tcp', 'tcp6', 'udp', 'udp6'):
        try:
            with open('/proc/net/' + table) as handle:
                lines = handle.readlines()[1:]
        except OSError:
            continue
        for line in lines:
            field = line.split()
            if not table.startswith('udp') and field[3] != '0A':
                continue
            address, _, port = field[1].rpartition(':')
            wide = not address.strip('0')
            if len(address) == 8 and not wide:
                wide = not ipaddress.ip_address(bytes.fromhex(address)[::-1]).is_private
            key = (int(port, 16), table[:3])
            out[key] = out.get(key, False) or wide
    return out


def match_services(services, rows):
    """({service name: its row}, [rows the file no longer has]). A service whose
    name changed in the file is still the same container: same image, else same
    server port. Otherwise it would be blocked by its own port."""
    left = {row['name']: row for row in rows}
    found = {item['name']: left.pop(item['name']) for item in services if item['name'] in left}
    repo = lambda image: re.sub(r'(:[^/:]+)?(@.*)?\Z', '', normalize_image(image))  # noqa: E731
    named = lambda ports: {(p.get('outer') or p['host'], p['proto']) for p in ports  # noqa: E731
                           if p['host'] and p.get('fixed', True)}
    for same in (lambda item, row: repo(item['image']) == repo(row['image']) and named(item['ports']) & named(row['ports']),
                 lambda item, row: repo(item['image']) == repo(row['image']),
                 lambda item, row: named(item['ports']) & named(row['ports'])):
        for item in services:
            if item['name'] in found:
                continue
            fits = [row for row in left.values() if same(item, row)]
            rivals = [other for other in services if other['name'] not in found and fits and same(other, fits[0])]
            if len(fits) == 1 and len(rivals) == 1:
                found[item['name']] = left.pop(fits[0]['name'])
    return found, list(left.values())


def port_keys(row):
    return {(p.get('outer') or p['host'], p['proto']) for p in row['ports'] if p['host']}


def allowed_port(port):
    return any(low <= port <= high for low, high in PORT_BANDS) and port not in PORT_DENY


def storage_path(site):
    return '/home/ks' + site.replace('-', '')[:18] + '/storage'


def install_docker_apps(app, connect, authenticate, helper=None, executor=None):
    pool = executor or ThreadPoolExecutor(max_workers=2, thread_name_prefix='docker-apps')
    app.state.docker_apps_helper = helper
    app.state.docker_apps_retry_seconds = 15

    def call(verb, target, payload=None, timeout=1500):
        data = (app.state.docker_apps_helper or invoke)(verb, target, payload, timeout)
        if not isinstance(data, dict) or data.get('status') != 'ok':
            raise HelperError(data if isinstance(data, dict) else {})
        return data

    def http(error):
        status = {'invalid': 422, 'not_found': 404, 'busy': 409, 'conflict': 409, 'start_failed': 409,
                  'helper_unavailable': 503, 'timeout': 504}.get(error.code, 502)
        return HTTPException(status, str(error)[:1500])

    def load_sub(db, user, subscription_id, write=False):
        from subscription_api import _scope
        if not UUID_RE.match(str(subscription_id)):
            raise HTTPException(404, 'Abonelik bulunamadı')
        where, params = _scope(user, 'sub')
        row = db.execute('SELECT sub.* FROM subscriptions sub WHERE sub.id=%s AND (' + where + ')',
                         (str(subscription_id), *params)).fetchone()
        if not row or row['status'] == 'deleted':
            raise HTTPException(404, 'Abonelik bulunamadı')
        if write:
            if user.get('legacy'):
                raise HTTPException(403, 'Yetki yok')
            if row['status'] != 'active':
                raise HTTPException(409, 'Abonelik askıda; önce etkinleştirin')
            if row['hosting_kind'] != 'standard':
                raise HTTPException(422, 'Bu barındırma türünde Docker uygulaması kurulamaz')
        return row

    def load_app(db, user, app_id, write=False):
        row = (db.execute('SELECT * FROM docker_apps WHERE id=%s', (app_id,)).fetchone()
               if UUID_RE.match(str(app_id)) else None)
        if not row:
            raise HTTPException(404, 'Uygulama bulunamadı')
        return row, load_sub(db, user, row['subscription_id'], write)

    app.state.docker_apps_listening = listening_ports

    def app_out(row, live=None):
        out = {key: row[key] for key in ('name', 'image', 'command', 'entrypoint', 'stack', 'env_keys', 'ports', 'volumes',
                                         'memory_mb', 'cpu_millis', 'restart_policy', 'web_port', 'state',
                                         'desired', 'detail', 'image_info', 'template', 'folders', 'data_dir', 'mount_opts')}
        out.update(id=str(row['id']), subscription_id=str(row['subscription_id']),
                   domain_id=str(row['domain_id']) if row['domain_id'] else None,
                   hostname=str(row['hostname']) if row.get('hostname') else None,
                   files_domain_id=str(row['files_domain_id']) if row.get('files_domain_id') else None,
                   files_hostname=str(row['files_hostname']) if row.get('files_hostname') else None,
                   files_root=storage_path(row['data_site']) if row.get('data_site') else None,
                   created_at=row['created_at'].isoformat(), live=live)
        return out

    def held_ports(db):
        """Ports of the administrator's containers and of Node.js sites; also
        while nothing listens there."""
        return {row['port'] for row in db.execute(
            'SELECT host_port AS port FROM docker_proxies UNION SELECT port FROM site_node_apps'
            ' UNION SELECT port FROM site_python_apps UNION SELECT port FROM site_dotnet_apps').fetchall()}

    def port_problem(db, sub, item, own_ids, own_ports, user, public_used):
        """(message, suggested port) for a host port the user named, or None."""
        others = db.execute('SELECT name,subscription_id,ports FROM docker_apps WHERE NOT id::text = ANY(%s)',
                            (own_ids,)).fetchall()
        taken = {(p['host'], p['proto']) for row in others for p in row['ports']}
        taken |= {(port, 'tcp') for port in held_ports(db)}
        taken |= {(p['outer'], p['proto']) for row in others for p in row['ports'] if p.get('outer')}
        heard = {key: wide for key, wide in app.state.docker_apps_listening().items() if key not in own_ports}
        # Open to the internet: only what is open there too can be in the way.
        busy = taken | {key for key, wide in heard.items() if wide or not item.public}
        fits = lambda port: allowed_port(port) or (  # noqa: E731
            item.public and port not in PORT_NEVER and any(low <= port <= high for low, high in PORT_BANDS))
        message = None
        if item.host < 1024:
            message = '1024 altındaki portlar sunucunun kendisine ayrılmıştır'
        elif 11000 <= item.host < 30000:
            message = '11000–29999 arasını siteler içeride kullanır'
        elif not fits(item.host) or (item.host, item.proto) in busy:
            mine = next((row['name'] for row in others if str(row['subscription_id']) == str(sub['id'])
                         and (item.host, item.proto) in port_keys(row)), None)
            message = ('Bu portu “%s” uygulamanız kullanıyor' % mine if mine
                       else 'Bu portu sunucuda başka bir program kullanıyor')
        if message:
            start = item.host if item.host >= 1024 else 8000 + item.host
            return message, next((port for port in [*range(start + 1, min(start + 500, 65536)), *range(8100, 10999)]
                                  if allowed_port(port) and (port, item.proto) not in busy
                                  and (port, item.proto) not in heard), None)
        if item.public and user['role'] != 'superadmin':
            limits = row_limits(sub)
            allowed = limit_value(limits, 'max_public_ports') if 'max_public_ports' in limits else 0
            if allowed is not None and public_used >= allowed:
                return ('Planınız portu internete açmaya izin vermiyor. Alan adı bağlayın ya da yalnız sunucu içinden '
                        'erişim için 127.0.0.1:%d:%d yazın' % (item.host, item.container)), None
        return None

    def pick_ports(db, sub, wanted, current, user, own_ids, own_ports, gone):
        """Host ports: the one the user named, else the former one, else a free one."""
        kept = {(p['container'], p['proto']): p for p in current}
        taken = {p['host'] for row in db.execute('SELECT ports FROM docker_apps').fetchall() for p in row['ports']}
        taken |= held_ports(db)
        taken |= {item.host for item in wanted if item.host}
        free = (port for port in range(PORT_RANGE[0], PORT_RANGE[1] + 1) if port not in taken)
        public_used = int(db.execute(
            "SELECT count(*)::int AS n FROM docker_apps a, jsonb_array_elements(a.ports) p WHERE a.subscription_id=%s"
            " AND NOT a.id::text = ANY(%s) AND (p->>'public')::boolean", (str(sub['id']), gone)).fetchone()['n'])
        out, seen = [], set()
        for item in wanted:
            key = (item.container, item.proto)
            if key in seen:
                raise HTTPException(422, 'Aynı port iki kez eklenmiş: %d/%s' % key)
            seen.add(key)
            old = kept.get(key)
            if item.host and any((p.get('outer') or p['host'], p['proto']) == (item.host, item.proto) for p in out):
                raise HTTPException(422, 'Sunucu portu iki kez yazılmış: %d' % item.host)
            same = old and (old.get('outer') or old['host']) == item.host and bool(old.get('public')) == item.public
            if item.host and not same:
                problem = port_problem(db, sub, item, own_ids, own_ports, user, public_used)
                if problem:
                    raise HTTPException(409, '%d: %s' % (item.host, problem[0])
                                        + (' (boş olan: %d)' % problem[1] if problem[1] else ''))
            elif item.public and not (old and old.get('public')) and user['role'] != 'superadmin':
                raise HTTPException(403, 'İnternete açmak için sunucu portunu da yazın (örnek: 8088)')
            public_used += item.public
            # The server uses this port inside: open it on the outer address only.
            outer = item.host if item.host and item.public and (
                not allowed_port(item.host) or (same and old.get('outer'))
                or (not same and (item.host, item.proto) in app.state.docker_apps_listening()
                    and (item.host, item.proto) not in own_ports)) else None
            inner = old['host'] if old and (old.get('outer') or not old.get('fixed')) else None
            host = item.host if item.host and not outer else inner or next(free, None)
            if host is None:
                raise HTTPException(409, 'Sunucuda boş uygulama portu kalmadı')
            out.append({'container': item.container, 'host': host, 'proto': item.proto, 'public': item.public,
                        **({'fixed': True} if item.host else {}), **({'outer': outer} if outer else {})})
        return out

    def free_ports(db, count=5):
        """A few host ports nobody uses right now, for the forms."""
        taken = {p.get(key) for row in db.execute('SELECT ports FROM docker_apps').fetchall()
                 for p in row['ports'] for key in ('host', 'outer')}
        taken |= held_ports(db)
        taken |= {port for port, _ in app.state.docker_apps_listening()}
        return list(itertools.islice((port for port in range(8082, PORT_BANDS[0][1] + 1)
                                      if allowed_port(port) and port not in taken), count))

    def look(sub, site, rels):
        """{rel: {state: new|dir|file|error, files, message}}"""
        if not rels:
            return {}
        rels = sorted(set(rels))
        items = call('paths', str(sub['id']), {'action': 'look', 'site': site, 'rels': rels}, timeout=30).get('items') or []
        return dict(zip(rels, items))

    def php_site(db, sub, where, value):
        found = db.execute("SELECT s.id FROM domains d JOIN sites s ON s.id=d.site_id WHERE d.subscription_id=%s"
                           " AND d.status<>'deleted' AND d.kind<>'alias' AND (s.runtime LIKE 'php%%' OR s.runtime IN ('node','python','dotnet')) AND " + where
                           + ' LIMIT 1', (str(sub['id']), value)).fetchone()
        return str(found['id']) if found and UUID_RE.match(str(found['id'])) else None

    def home_site(db, sub, files_domain, domain_id):
        """The site whose storage holds the files: named, else the bound one, else the main one."""
        if files_domain:
            site = php_site(db, sub, 'd.id=%s', files_domain) if UUID_RE.match(files_domain) else None
            if not site:
                raise HTTPException(422, 'Dosyalar yalnız bu abonelikteki bir PHP, Node.js ya da Python sitesinin Depolama alanında durabilir')
            return site
        return ((php_site(db, sub, 'd.id=%s', domain_id) if domain_id and UUID_RE.match(domain_id) else None)
                or php_site(db, sub, 'd.kind=%s', 'primary'))

    def storage(db, sub, body, row, domain_id, home=None):
        """(site, folder) that holds the persistent folders. It stays where it
        is until the user names another site: moving files is a manual step."""
        if home:
            site = home[0]
        elif row and row['data_site'] and not body.files_domain:
            return row['data_site'], row['data_dir']
        else:
            site = home_site(db, sub, body.files_domain, domain_id)
        if not site:
            return None, None                    # container-only subscription: the former private place
        if row and row['data_site'] == site:
            return site, row['data_dir']
        taken = {item['data_dir'] for item in db.execute(
            'SELECT data_dir FROM docker_apps WHERE data_site=%s AND id<>%s',
            (site, str(row['id']) if row else str(uuid.UUID(int=0)))).fetchall()}
        taken |= {item['data_dir'] for item in db.execute(
            'SELECT data_dir FROM docker_stacks WHERE data_site=%s', (site,)).fetchall()}
        wanted = home[1] if home else row['data_dir'] if row and row['data_dir'] else 'docker/' + body.name
        return site, next(name for name in [wanted, *('%s-%d' % (wanted, n) for n in range(2, 200))]
                          if name not in taken)

    def mount_plan(sub, body, volumes, site, base):
        """({path: storage folder}, {path: options}) of the folders the user named."""
        given = {path.strip().rstrip('/'): rel.strip() for path, rel in body.folders.items() if rel.strip()}
        given = {path: rel for path, rel in given.items() if path in volumes}
        wanted = {path.strip().rstrip('/'): opt for path, opt in body.mount_opts.items()}
        if given and not site:
            raise HTTPException(422, 'Klasör seçmek için abonelikte bir PHP sitesi olmalı')
        folders, opts = {}, {}
        for path, source in given.items():
            try:
                folders[path] = resolve(source, base, storage_path(site))
            except ComposeError as error:
                raise HTTPException(422, str(error)) from None
        unknown = [folders[path] for path in folders if path not in wanted or wanted[path].file is None]
        try:
            there = look(sub, site, unknown)
        except HelperError as error:
            raise http(error) from None
        for path in volumes:
            opt = wanted.get(path) or MountOpt(bind=path in folders)
            single = bool(opt.file)
            if path in folders and opt.file is None:
                found = there.get(folders[path]) or {}
                if found.get('state') == 'error':
                    raise HTTPException(422, found.get('message') or 'Klasör okunamadı')
                single = found.get('state') == 'file'
                if found.get('state') == 'new' and looks_like_file(given[path], path):
                    raise HTTPException(422, '“%s” dosyası yok; önce oluşturun' % folders[path])
            if path in folders:
                opts[path] = {'bind': opt.bind, 'ro': opt.ro, 'file': single}
            elif opt.ro:
                opts[path] = {'bind': False, 'ro': True, 'file': False}
        return folders, opts

    def left_files(sub, row, values):
        """Refuse to start on an empty new place while the files are in the old one."""
        if not row['data_site'] or (row['data_site'], row['data_dir'], row['folders']) == (
                values['data_site'], values['data_dir'], values['folders']):
            return
        try:
            left = call('paths', str(sub['id']), {'action': 'moved', 'app': str(row['id']), 'site': values['data_site'],
                                                  **{key: values[key] for key in ('data_dir', 'folders', 'volumes')}},
                        timeout=30).get('left') or []
        except HelperError as error:
            raise http(error) from None
        if left:
            raise HTTPException(409, {'code': 'empty_place', 'left': left, 'message':
                                      'Verileriniz eski yerde kaldı: %s. Yeni yer boş.' % ', '.join(old for old, _ in left)})

    def check(db, sub, body, user, row=None, home=None, own=None, gone=()):
        """Validated column values; raises an HTTP error with a readable reason."""
        if not NAME_RE.match(body.name):
            raise HTTPException(422, 'Ad yalnız küçük harf, rakam ve tire içerebilir (en çok 32 karakter)')
        if body.restart_policy not in RESTART:
            raise HTTPException(422, 'Yeniden başlatma seçeneği geçersiz')
        if any('\0' in part or len(part) > 4096 for part in [*body.command, *body.entrypoint]):
            raise HTTPException(422, 'Komut geçersiz')
        keys = [item.key for item in body.env]
        if len(set(keys)) != len(keys):
            raise HTTPException(422, 'Aynı ortam değişkeni iki kez eklenmiş')
        stored = set(row['env_keys']) if row else set()
        for item in body.env:
            if not KEY_RE.match(item.key):
                raise HTTPException(422, 'Ortam değişkeni adı geçersiz: ' + item.key[:60])
            if item.value is None and item.key not in stored:
                raise HTTPException(422, 'Ortam değişkeninin değeri yok: ' + item.key)
            if item.value is not None and re.search(r'[\r\n\0]', item.value):
                raise HTTPException(422, 'Ortam değişkeni tek satır olmalı: ' + item.key)
        volumes = [path.strip().rstrip('/') for path in body.volumes]
        if len(set(volumes)) != len(volumes) or not all(valid_mount(path) for path in volumes):
            raise HTTPException(422, 'Kalıcı klasör konteyner içindeki tam yol olmalı (örnek: /data)')
        ports = list(body.ports)
        domain_id = body.domain_id or None
        if domain_id:
            if not body.web_port:
                raise HTTPException(422, 'Alan adı bağlamak için uygulamanın web portunu girin')
            domain = (db.execute("SELECT id,kind,site_id FROM domains WHERE id=%s AND subscription_id=%s"
                                 " AND status<>'deleted'", (domain_id, str(sub['id']))).fetchone()
                      if UUID_RE.match(domain_id) else None)
            if not domain:
                raise HTTPException(404, 'Alan adı bulunamadı')
            if domain['kind'] == 'alias' or not domain['site_id']:
                raise HTTPException(422, 'Bu alan adının kendi sitesi yok; bir alt alan adı ekleyip onu seçin')
            if db.execute('SELECT 1 FROM docker_apps WHERE domain_id=%s AND id<>%s',
                          (domain_id, str(row['id']) if row else str(uuid.UUID(int=0)))).fetchone():
                raise HTTPException(409, 'Bu alan adı başka bir uygulamaya bağlı')
            if db.execute('SELECT 1 FROM docker_proxies WHERE domain_id=%s', (domain_id,)).fetchone():
                raise HTTPException(409, 'Bu alan adı sunucu yöneticisinin bir konteynerine bağlı')
        if body.web_port and not any(p.container == body.web_port and p.proto == 'tcp' for p in ports):
            ports.insert(0, PortIn(container=body.web_port))
        limits, own_id = row_limits(sub), str(row['id']) if row else str(uuid.UUID(int=0))
        used = int(db.execute('SELECT coalesce(sum(memory_mb),0)::int AS n FROM docker_apps'
                              ' WHERE subscription_id=%s AND id<>%s',
                              (str(sub['id']), own_id)).fetchone()['n'])
        # Lowering or keeping the size is always possible, also over the limit.
        had = (row['memory_mb'] or 0, row['cpu_millis'] or 0) if row else (0, 0)
        counts = lambda ram, cpu: (ram or SHARED_RESERVE[0], cpu or SHARED_RESERVE[1])  # noqa: E731
        if not row or (body.memory_mb or 0) > had[0] or (body.memory_mb is None and row['memory_mb'] is not None):
            message = ram_error(limits, used, body.memory_mb)
            if message:
                raise HTTPException(409, message)
        new_ram, new_cpu = counts(body.memory_mb, body.cpu_millis)
        old_ram, old_cpu = counts(row['memory_mb'], row['cpu_millis']) if row else (0, 0)
        if new_ram > old_ram or new_cpu > old_cpu:
            from subscription_api import host_reservation
            site_ram, site_cpu = host_reservation(db)
            site_ram, site_cpu = site_ram - old_ram, site_cpu - old_cpu
            max_ram, max_cpu = admission_limits()
            if site_ram + new_ram > max_ram or site_cpu + new_cpu > max_cpu:
                raise HTTPException(409, 'Sunucunun ayrılabilir RAM/CPU kapasitesi doldu')
        data_site, data_dir = storage(db, sub, body, row, domain_id, home)
        folders, opts = mount_plan(sub, body, volumes, data_site, data_dir)
        own_rows = own or ([row] if row else [])
        own_ports = {(p.get(key), p['proto']) for item in own_rows for p in item['ports'] for key in ('host', 'outer')}
        return {'folders': folders, 'mount_opts': opts, 'data_site': data_site, 'data_dir': data_dir, 'image': normalize_image(body.image), 'command': body.command,
                'entrypoint': body.entrypoint, 'env_keys': keys,
                'ports': pick_ports(db, sub, ports, row['ports'] if row else [], user,
                                    [own_id, *(str(item['id']) for item in own_rows)], own_ports,
                                    [own_id, *gone]), 'volumes': volumes,
                'memory_mb': body.memory_mb, 'cpu_millis': body.cpu_millis,
                'restart_policy': body.restart_policy, 'domain_id': domain_id, 'web_port': body.web_port}

    def column(key, value):
        return json.dumps(value) if key in JSON_FIELDS else value

    def network(db, subscription_id):
        if db.execute('SELECT 1 FROM docker_app_networks WHERE subscription_id=%s', (subscription_id,)).fetchone():
            return
        row = db.execute('SELECT n FROM generate_series(1,4094) n WHERE NOT EXISTS'
                         ' (SELECT 1 FROM docker_app_networks x WHERE x.net_index=n) ORDER BY n LIMIT 1').fetchone()
        if not row:
            raise HTTPException(409, 'Boş uygulama ağı kalmadı')
        db.execute('INSERT INTO docker_app_networks(subscription_id,net_index) VALUES(%s,%s)',
                   (subscription_id, row['n']))

    def deploy(app_id, subscription_id, payload):
        """Background part of create/edit/update; always leaves a final state."""
        try:
            import quota
            quota.apply_subscription(connect, subscription_id, reason='docker-app', retag=False)
            info = call('deploy', app_id, payload)
            info.pop('status', None)
            warning = info.pop('warning', None)
            with connect() as db:
                db.execute("UPDATE docker_apps SET state='ready',desired='running',detail=%s,image_info=%s,"
                           "previous=NULL,updated_at=now() WHERE id=%s", (warning, json.dumps(info), app_id))
            return True
        except Exception as error:  # noqa: BLE001 - reported on the row
            message = str(error)[:1500] if isinstance(error, HelperError) else 'Kurulum tamamlanamadı'
            with connect() as db:
                restore(db, app_id, message)
            return False

    def deploy_stack(jobs, subscription_id, release=()):
        """One after another in start order. A service that exits because its
        database is still being initialised gets two more tries."""
        # Free the ports that move to another service of the same project first.
        for app_id in release:
            try:
                call('stop', app_id, timeout=60)
            except HelperError:
                pass                            # the port conflict is reported by the deployment
        jobs = [(app_id, {**payload, 'was_running': True} if app_id in release else payload) for app_id, payload in jobs]
        failed = [job for job in jobs if not deploy(job[0], subscription_id, job[1])]
        left = set(release) - {app_id for app_id, _ in jobs}
        if failed and left:                     # nothing took the port over: the former service goes on
            for app_id in left:
                try:
                    call('start', app_id, timeout=60)
                except HelperError:
                    pass
        elif left:
            with connect() as db:
                db.execute("UPDATE docker_apps SET desired='stopped' WHERE id::text = ANY(%s)", (list(left),))
        for _ in range(2):
            if not failed or len(jobs) == 1:
                return
            time.sleep(app.state.docker_apps_retry_seconds)
            again = []
            for app_id, payload in failed:
                with connect() as db:
                    row = db.execute("UPDATE docker_apps SET state='deploying' WHERE id=%s AND state='failed'"
                                     ' RETURNING id', (app_id,)).fetchone()
                if row and not deploy(app_id, subscription_id, {}):
                    again.append((app_id, payload))
            failed = again

    def restore(db, app_id, message):
        """A failed change goes back to the settings the running container has."""
        row = db.execute('SELECT previous FROM docker_apps WHERE id=%s FOR UPDATE', (app_id,)).fetchone()
        if not row:
            return
        old = row['previous']
        if old:
            db.execute('UPDATE docker_apps SET name=coalesce(%s,name),' + ','.join(key + '=%s' for key in SPEC)
                       + ' WHERE id=%s', (old.get('name'), *(column(key, old.get(key, {} if key in ('folders', 'mount_opts') else None)) for key in SPEC), app_id))
            message = 'Değişiklik uygulanamadı, önceki ayarlara dönüldü. ' + message
        db.execute("UPDATE docker_apps SET state=%s,detail=%s,previous=NULL,updated_at=now() WHERE id=%s",
                   ('ready' if old else 'failed', message[:1800], app_id))

    def fetch(db, app_id):
        return db.execute('SELECT a.*,d.hostname,f.* FROM docker_apps a LEFT JOIN domains d ON d.id=a.domain_id'
                          + FILES_JOIN + ' WHERE a.id=%s', (app_id,)).fetchone()

    def idle(row):
        if row['state'] in ('deploying', 'removing'):
            raise HTTPException(409, 'Bu uygulamada bir işlem sürüyor; bitince yeniden deneyin')

    @app.get('/subscriptions/{subscription_id}/docker')
    def list_apps(subscription_id: str, user=Depends(authenticate)):
        with connect() as db:
            sub = load_sub(db, user, subscription_id)
            rows = db.execute('SELECT a.*,d.hostname,f.* FROM docker_apps a LEFT JOIN domains d ON d.id=a.domain_id'
                              + FILES_JOIN + ' WHERE a.subscription_id=%s ORDER BY a.created_at', (str(sub['id']),)).fetchall()
            domains = db.execute("SELECT d.id,d.hostname,d.kind,d.parent_domain_id,s.runtime,a.name AS app,p.container"
                                 " FROM domains d JOIN sites s ON s.id=d.site_id LEFT JOIN docker_apps a ON a.domain_id=d.id"
                                 " LEFT JOIN docker_proxies p ON p.domain_id=d.id WHERE d.subscription_id=%s"
                                 " AND d.status<>'deleted' AND d.kind<>'alias' ORDER BY d.hostname",
                                 (str(sub['id']),)).fetchall()
            free = free_ports(db)
        live, error = {}, None
        if rows:
            try:
                live = call('list', str(sub['id']), timeout=30).get('apps') or {}
            except HelperError as failure:
                error = str(failure)
        limits = row_limits(sub)
        return {'apps': [app_out(row, live.get(str(row['id']))) for row in rows], 'live_error': error,
                'domains': [{'id': str(d['id']), 'hostname': str(d['hostname']), 'kind': d['kind'], 'runtime': d['runtime'],
                             'used_by': d['app'] or d['container']} for d in domains],
                'server_ip': load_dns_config()['public_ip'], 'port_ranges': PORT_BANDS, 'free_ports': free,
                'limits': {'apps': limit_value(limits, 'max_containers'), 'apps_used': len(rows),
                           'ram_mb': limit_value(limits, 'max_docker_ram_mb'),
                           'ram_used_mb': sum(row['memory_mb'] or 0 for row in rows)},
                'can_edit': sub['status'] == 'active' and sub['hosting_kind'] == 'standard' and not user.get('legacy'),
                'can_public': user['role'] == 'superadmin' or limits.get('max_public_ports', 0) != 0, 'templates': TEMPLATES, 'categories': CATEGORIES}

    @app.get('/docker-apps/{app_id}/check')
    def check_access(app_id: str, user=Depends(authenticate)):
        with connect() as db:
            load_app(db, user, app_id)
            row = fetch(db, app_id)
        port = next((p['host'] for p in row['ports'] if p['container'] == row['web_port'] and p['proto'] == 'tcp'), None)
        return {'steps': diagnose(str(row['hostname']) if row['hostname'] else None, port, load_dns_config()['public_ip'])}

    def insert(db, sub, body, user, request, stack=None, home=None, own=None, gone=()):
        from subscription_api import enforce_count_limit
        enforce_count_limit(db, sub['id'], 'containers')
        values = check(db, sub, body, user, None, home, own, gone)
        if name_taken(db, sub, body.name):
            raise HTTPException(409, 'Bu adda bir uygulama zaten var: ' + body.name)
        network(db, str(sub['id']))
        app_id = str(uuid.uuid4())
        db.execute('INSERT INTO docker_apps(id,subscription_id,name,template,stack,created_by,' + ','.join(SPEC) + ')'
                   ' VALUES(' + ','.join(['%s'] * (6 + len(SPEC))) + ')',
                   (app_id, str(sub['id']), body.name, body.template, stack, user.get('id'),
                    *(column(key, values[key]) for key in SPEC)))
        safe_record(db, request, 'docker_app_create', user=user,
                    meta={'app_id': app_id, 'subscription_id': str(sub['id']), 'image': values['image']})
        return app_id

    def snapshot(row):
        return {key: str(row[key]) if key == 'domain_id' and row[key] else row[key] for key in SPEC}

    def name_taken(db, sub, name, app_id=None):
        # A rename that is still being applied may fall back to its old name.
        return db.execute("SELECT 1 FROM docker_apps WHERE subscription_id=%s AND (name=%s OR previous->>'name'=%s)"
                          ' AND id<>%s', (str(sub['id']), name, name, app_id or str(uuid.UUID(int=0)))).fetchone()

    def change(db, row, sub, body, user, request, skip_equal=False, home=None, own=None, gone=()):
        idle(row)
        if body.name != row['name']:
            if row['stack'] and own is None:
                raise HTTPException(422, 'Compose servisinin adı dosyasından gelir; burada değiştirilemez')
            if name_taken(db, sub, body.name, str(row['id'])):
                raise HTTPException(409, 'Bu adda bir uygulama zaten var: ' + body.name)
        values = check(db, sub, body, user, row, home, own, gone)
        if not body.start_empty:
            left_files(sub, row, values)
        if (skip_equal and row['state'] == 'ready' and values == snapshot(row) and body.name == row['name']
                and all(item.value is None for item in body.env)):
            return False
        previous = None if row['state'] == 'failed' else json.dumps({**snapshot(row), 'name': row['name']})
        db.execute("UPDATE docker_apps SET name=%s,state='deploying',detail=NULL,previous=%s,updated_at=now(),"
                   + ','.join(key + '=%s' for key in SPEC) + ' WHERE id=%s',
                   (body.name, previous, *(column(key, values[key]) for key in SPEC), row['id']))
        safe_record(db, request, 'docker_app_update', user=user,
                    meta={'app_id': str(row['id']), 'image': values['image'],
                          **({'renamed_from': row['name']} if body.name != row['name'] else {})})
        return True

    @app.post('/subscriptions/{subscription_id}/docker', status_code=202)
    def create_app(subscription_id: str, body: AppIn, request: Request, user=Depends(authenticate)):
        with connect() as db:
            serialize(db)
            sub = load_sub(db, user, subscription_id, write=True)
            app_id = insert(db, sub, body, user, request)
            row = fetch(db, app_id)
        pool.submit(deploy, app_id, str(sub['id']), {'env': {item.key: item.value for item in body.env}})
        return app_out(row)

    @app.put('/docker-apps/{app_id}', status_code=202)
    def update_app(app_id: str, body: AppIn, request: Request, user=Depends(authenticate)):
        with connect() as db:
            serialize(db)
            row, sub = load_app(db, user, app_id, write=True)
            change(db, row, sub, body, user, request)
            fresh = fetch(db, app_id)
        pool.submit(deploy, app_id, str(sub['id']), {'env': {item.key: item.value for item in body.env},
                                                     'start_empty': body.start_empty})
        return app_out(fresh)

    def stack_rows(db, sub, name):
        return db.execute('SELECT * FROM docker_apps WHERE subscription_id=%s AND stack=%s ORDER BY created_at,name',
                          (str(sub['id']), name)).fetchall()

    @app.get('/subscriptions/{subscription_id}/docker/compose/{name}')
    def read_compose(subscription_id: str, name: str, user=Depends(authenticate)):
        with connect() as db:
            sub = load_sub(db, user, subscription_id, write=True)
            rows = stack_rows(db, sub, name)
            place = db.execute(
                "SELECT d.id FROM docker_stacks k JOIN domains d ON d.site_id::text=k.data_site AND d.status<>'deleted'"
                " AND d.kind<>'alias' WHERE k.subscription_id=%s AND k.name=%s LIMIT 1", (str(sub['id']), name)).fetchone()
        if not rows:
            raise HTTPException(404, 'Compose projesi bulunamadı')
        try:
            kept = call('stack', str(sub['id']), {'action': 'get', 'name': name}, timeout=30)
        except HelperError as error:
            raise http(error) from None
        return {'name': name, 'yaml': kept.get('yaml') or render_compose(rows), 'env': kept.get('env') or '',
                'as_written': bool(kept.get('yaml')), 'files_domain': str(place['id']) if place else None}

    def project_home(db, sub, body):
        """(site, folder, stored) of a compose project; `./` in the file is this folder."""
        kept = db.execute('SELECT * FROM docker_stacks WHERE subscription_id=%s AND name=%s',
                          (str(sub['id']), body.name)).fetchone()
        site = kept['data_site'] if kept and not body.files_domain else home_site(db, sub, body.files_domain, body.domain_id)
        if not site:
            return None, None
        if kept and kept['data_site'] == site:
            return site, kept['data_dir']
        taken = {row['data_dir'] for row in db.execute(
            'SELECT data_dir FROM docker_apps WHERE data_site=%s AND NOT (subscription_id=%s AND stack IS NOT DISTINCT FROM %s)'
            ' UNION SELECT data_dir FROM docker_stacks WHERE data_site=%s AND NOT (subscription_id=%s AND name=%s)',
            (site, str(sub['id']), body.name, site, str(sub['id']), body.name)).fetchall()}
        wanted = 'docker/' + body.name
        return site, next(name for name in [wanted, *('%s-%d' % (wanted, n) for n in range(2, 200))] if name not in taken)

    def service_mounts(item, row, site, base):
        """Fields of AppIn for the mounts of one service."""
        folders, opts = {}, {}
        for mount in item['mounts']:
            path = mount['target']
            had = (row['folders'] or {}).get(path) if row else None
            if mount['kind'] == 'bind':
                folders[path] = mount['source']
                opts[path] = {'ro': mount['ro']}
                continue
            if mount['kind'] == 'volume' and site and not (row and path in row['volumes'] and not had):
                folders[path] = base + '/' + mount['source']        # an older project keeps its place
            elif had:
                folders[path] = had
            opts[path] = {'ro': mount['ro'], 'bind': False, 'file': False}
        return {'volumes': [mount['target'] for mount in item['mounts']], 'folders': folders, 'mount_opts': opts}

    def mount_rows(sub, site, base, mounts):
        """What each mount means, for the preview. mounts: [(source, target, ro, bind)]"""
        out = []
        for source, target, read_only, bind in mounts:
            item = {'source': source, 'target': target, 'ro': read_only, 'bind': bind, 'rel': None, 'file': False,
                    'state': 'auto', 'files': 0, 'message': None}
            if not valid_mount(target):
                item.update(state='error', message='Konteynerdeki yol / ile başlamalı (örnek: /data)')
            elif source and not site:
                item.update(state='error', message='Klasör bağlamak için abonelikte bir PHP sitesi olmalı')
            elif source:
                try:
                    item['rel'] = resolve(source, base, storage_path(site))
                    item['state'] = 'new'
                except ComposeError as error:
                    item.update(state='error', message=str(error))
            out.append(item)
        found = look(sub, site, [item['rel'] for item in out if item['rel']])
        for item in out:
            there = found.get(item['rel']) or {}
            if there.get('state') in ('dir', 'file', 'error'):
                item.update(state=there['state'], files=there.get('files') or 0, message=there.get('message'),
                            file=there['state'] == 'file')
            elif item['state'] == 'new' and item['bind'] and looks_like_file(item['source'], item['target']):
                item.update(state='missing', file=True)
        return out

    def port_rows(db, sub, user, ports, opened, rows, own):
        own_ids, own_ports = [str(row['id']) for row in own], {
            (p.get(key), p['proto']) for row in own for p in row['ports'] for key in ('host', 'outer')}
        kept = {(p['container'], p['proto']): p for p in rows}
        out = []
        for item in ports:
            port = PortIn(**{key: item[key] for key in ('container', 'proto', 'host', 'public')})
            old = kept.get((port.container, port.proto))
            same = old and (old.get('outer') or old['host']) == port.host and bool(old.get('public')) == port.public
            problem = None if not port.host or same else port_problem(db, sub, port, own_ids, own_ports, user, len(opened))
            opened.extend([1] if port.public else [])
            out.append({**item, 'message': problem[0] if problem else None, 'suggest': problem[1] if problem else None})
        return out

    @app.post('/subscriptions/{subscription_id}/docker/preview')
    def preview(subscription_id: str, body: PreviewIn, user=Depends(authenticate)):
        """What the panel understands from the form or the file, line by line."""
        services, warnings, error = [], [], None
        with connect() as db:
            sub = load_sub(db, user, subscription_id)
            limits = row_limits(sub)
            try:
                if body.compose:
                    file = body.compose
                    if file.previous and file.previous != file.name:
                        if stack_rows(db, sub, file.name):
                            raise HTTPException(409, 'Bu adda bir Compose projesi zaten var: ' + file.name)
                        file = file.model_copy(update={'name': file.previous})
                    own = stack_rows(db, sub, file.name)
                    if not NAME_RE.match(file.name):
                        raise HTTPException(422, 'Ad yalnız küçük harf, rakam ve tire içerebilir (en çok 32 karakter)')
                    site, base = project_home(db, sub, file)
                    try:
                        parsed, warnings = parse_compose(file.yaml, file.env)
                    except ComposeError as failure:
                        parsed, error = [], str(failure)
                    current, gone = match_services(parsed, own)
                    if not error:
                        warnings += ['“%s” artık dosyada yok; kaydedince silinsin mi diye sorulur' % row['name'] for row in gone]
                    for item in parsed:
                        row = current.get(item['name'])
                        fields = service_mounts(item, row, site, base)
                        services.append((item, row, [
                            (fields['folders'].get(mount['target'], ''), mount['target'], mount['ro'], mount['kind'] == 'bind')
                            for mount in item['mounts']]))
                elif body.app:
                    entry = body.app
                    row = fetch(db, body.app_id) if body.app_id and UUID_RE.match(body.app_id) else None
                    row = row if row and str(row['subscription_id']) == str(sub['id']) else None
                    own = [row] if row else []
                    if not NAME_RE.match(entry.name):
                        raise HTTPException(422, 'Ad yalnız küçük harf, rakam ve tire içerebilir (en çok 32 karakter)')
                    site, base = storage(db, sub, entry, row, entry.domain_id)
                    item = {'name': entry.name, 'image': entry.image, 'memory_mb': entry.memory_mb,
                            'cpu_millis': entry.cpu_millis, 'container_name': '',
                            'ports': [port.model_dump() for port in entry.ports]}
                    services.append((item, row, [
                        (entry.folders.get(path, ''), path, bool(entry.mount_opts.get(path) and entry.mount_opts[path].ro),
                         bool(entry.folders.get(path)) and (path not in entry.mount_opts or entry.mount_opts[path].bind))
                        for path in entry.volumes]))
                else:
                    raise HTTPException(422, 'Önizlenecek bir şey yok')
                # Public ports of the subscription outside this form count first.
                opened = [1 for row in db.execute('SELECT id,ports FROM docker_apps WHERE subscription_id=%s', (str(sub['id']),)).fetchall()
                          if row['id'] not in [mine['id'] for mine in own] for p in row['ports'] if p.get('public')]
                out = [{'name': item['name'], 'image': item['image'], 'memory_mb': item['memory_mb'],
                        'cpu_millis': item['cpu_millis'], 'container_name': item['container_name'],
                        'mounts': mount_rows(sub, site, base, mounts),
                        'ports': port_rows(db, sub, user, item['ports'], opened, row['ports'] if row else [], own),
                        'renamed_from': row['name'] if row and row['name'] != item['name'] else None}
                       for item, row, mounts in services]
            except HelperError as failure:
                raise http(failure) from None
            place = site and db.execute(
                "SELECT id,hostname FROM domains WHERE site_id::text=%s AND status<>'deleted' AND kind<>'alias' LIMIT 1",
                (site,)).fetchone()
            used = db.execute('SELECT coalesce(sum(memory_mb),0)::int AS n FROM docker_apps WHERE subscription_id=%s'
                              ' AND NOT id::text = ANY(%s)', (str(sub['id']), [str(row['id']) for row in own])).fetchone()['n']
        # The same port in two services of one file.
        seen = {}
        for service in out:
            for port in service['ports']:
                if port['host'] and seen.setdefault((port['host'], port['proto']), service['name']) != service['name']:
                    port['message'] = 'Bu port dosyada iki kez kullanılmış'
        pool = limit_value(limits, 'max_docker_ram_mb')
        return {'services': out, 'warnings': warnings, 'error': error,
                'project': {'dir': base, 'domain_id': str(place['id']), 'hostname': str(place['hostname']),
                            'path': storage_path(site) + '/' + base} if place else None,
                'free_mb': None if pool is None else max(0, pool - int(used)),
                'blocked': bool(error) or any(row['message'] or row.get('state') == 'missing'
                                              for service in out for row in [*service['mounts'], *service['ports']])}

    @app.post('/subscriptions/{subscription_id}/docker/paths')
    def make_path(subscription_id: str, body: PathIn, request: Request, user=Depends(authenticate)):
        """Create one folder or file in the storage, empty or with the image's own content."""
        with connect() as db:
            sub = load_sub(db, user, subscription_id, write=True)
            site = home_site(db, sub, body.domain_id, None)
            safe_record(db, request, 'docker_path_create', user=user, meta={'rel': body.rel, 'image': body.image})
        if not REL_RE.match(body.rel) or body.rel == 'docker' or body.rel.split('/')[0] in REL_DENY:
            raise HTTPException(422, 'Klasör adı geçersiz')
        payload = {'action': 'fill' if body.image else 'create', 'site': site, 'rel': body.rel, 'kind': body.kind}
        if body.image:
            payload.update(image=normalize_image(body.image), path=body.path)
        try:
            return {key: value for key, value in call('paths', str(sub['id']), payload, timeout=280).items() if key != 'status'}
        except HelperError as error:
            raise http(error) from None

    @app.get('/subscriptions/{subscription_id}/docker/image')
    def image_facts(subscription_id: str, image: str = Query(min_length=1, max_length=255), user=Depends(authenticate)):
        """Ports and folders the image declares, to fill the form."""
        with connect() as db:
            sub = load_sub(db, user, subscription_id)
        try:
            data = call('paths', str(sub['id']), {'action': 'image', 'image': normalize_image(image)}, timeout=60)
        except HelperError as error:
            raise http(error) from None
        return {'ports': data.get('ports') or [], 'volumes': data.get('volumes') or []}

    @app.post('/subscriptions/{subscription_id}/docker/compose', status_code=202)
    def save_compose(subscription_id: str, body: ComposeIn, request: Request, user=Depends(authenticate)):
        """Create the project or bring it in line with the file. Services that
        left the file are reported, never deleted here."""
        if not NAME_RE.match(body.name):
            raise HTTPException(422, 'Ad yalnız küçük harf, rakam ve tire içerebilir (en çok 32 karakter)')
        try:
            services, warnings = parse_compose(body.yaml, body.env)
        except ComposeError as error:
            raise HTTPException(422, str(error)) from None
        jobs = []
        with connect() as db:
            serialize(db)
            sub = load_sub(db, user, subscription_id, write=True)
            if body.previous and body.previous != body.name:
                if stack_rows(db, sub, body.name):
                    raise HTTPException(409, 'Bu adda bir Compose projesi zaten var: ' + body.name)
                # Only the name; files stay where they are.
                db.execute('DELETE FROM docker_stacks WHERE subscription_id=%s AND name=%s', (str(sub['id']), body.name))
                for table, column_name in (('docker_apps', 'stack'), ('docker_stacks', 'name')):
                    db.execute('UPDATE %s SET %s=%%s WHERE subscription_id=%%s AND %s=%%s' % (table, column_name, column_name),
                               (body.name, str(sub['id']), body.previous))
            own = stack_rows(db, sub, body.name)
            current, left = match_services(services, own)
            for row in left:
                idle(row)
            gone, wanted = [str(row['id']) for row in left], {}
            for item in services:
                for p in item['ports']:
                    if p['host'] and wanted.setdefault((p['host'], p['proto']), item['name']) != item['name']:
                        raise HTTPException(422, '%d portu dosyada iki serviste birden yazılmış' % p['host'])
            holder = {str(row['id']): name for name, row in current.items()}
            release = [str(row['id']) for row in own
                       if any(wanted.get(key, holder.get(str(row['id']))) != holder.get(str(row['id'])) for key in port_keys(row))]
            site, base = project_home(db, sub, body)
            if site:
                db.execute('INSERT INTO docker_stacks(subscription_id,name,data_site,data_dir) VALUES(%s,%s,%s,%s)'
                           ' ON CONFLICT (subscription_id,name) DO UPDATE SET data_site=excluded.data_site,'
                           'data_dir=excluded.data_dir', (str(sub['id']), body.name, site, base))
            for item in services:
                row = current.get(item['name'])
                tcp = [p['container'] for p in item['ports'] if p['proto'] == 'tcp']
                bound = body.domain_id if item['name'] == body.domain_service else None
                values = {key: item[key] for key in ('name', 'image', 'command', 'entrypoint', 'env', 'ports',
                                                     'memory_mb', 'cpu_millis', 'restart_policy')}
                places = service_mounts(item, row, site, base)
                if places['folders'] and not site:
                    raise HTTPException(422, item['name'] + ': klasör bağlamak için abonelikte bir PHP sitesi olmalı')
                try:
                    # `./` is the project folder here, not the service's own.
                    places['folders'] = {path: resolve(source, base, storage_path(site))
                                         for path, source in places['folders'].items()}
                except ComposeError as error:
                    raise HTTPException(422, '%s: %s' % (item['name'], error)) from None
                values.update(places, start_empty=body.start_empty,
                              web_port=row['web_port'] if row and row['web_port'] in tcp else tcp[0] if tcp else None,
                              domain_id=bound or (str(row['domain_id']) if row and row['domain_id'] else None))
                try:
                    entry = AppIn(**values)
                except ValueError:
                    raise HTTPException(422, item['name'] + ': değerler geçersiz (ad, port, bellek ya da CPU)') from None
                # Each service has its own place inside the project folder.
                home = (site, base + '/' + item['name']) if site and base else None
                try:
                    app_id = (str(row['id']) if row
                              else insert(db, sub, entry, user, request, body.name, home, own, gone))
                    if row and not change(db, row, sub, entry, user, request, skip_equal=True, home=home, own=own, gone=gone):
                        continue
                except HTTPException as error:
                    if isinstance(error.detail, dict):
                        raise
                    raise HTTPException(error.status_code, '%s: %s' % (item['name'], error.detail)) from None
                jobs.append((app_id, {'env': {e.key: e.value for e in entry.env}, 'start_empty': body.start_empty}))
            try:
                call('stack', str(sub['id']), {'action': 'put', 'name': body.name, 'yaml': body.yaml, 'env': body.env,
                                                    'previous': body.previous}, timeout=30)
            except HelperError as error:
                raise http(error) from None
        if jobs:
            pool.submit(deploy_stack, jobs, str(sub['id']), release)
        return {'changed': len(jobs), 'warnings': warnings,
                'orphans': [{'id': str(row['id']), 'name': row['name']} for row in left]}

    @app.get('/subscriptions/{subscription_id}/docker/compose/{name}/logs')
    def compose_logs(subscription_id: str, name: str, user=Depends(authenticate)):
        """The newest lines of every service in one stream: `service | time text`."""
        with connect() as db:
            rows = stack_rows(db, load_sub(db, user, subscription_id), name)
        if not rows:
            raise HTTPException(404, 'Compose projesi bulunamadı')
        width, lines = max(len(row['name']) for row in rows), []
        for row in rows:
            try:
                text = call('logs', str(row['id']), {'lines': 200}, timeout=30).get('text') or ''
            except HelperError as error:
                text = '' if error.code == 'not_found' else '- ' + str(error)
            lines += [(line.partition(' ')[0], '%s | %s' % (row['name'].ljust(width), line)) for line in text.splitlines()]
        return {'text': '\n'.join(line for _, line in sorted(lines, key=lambda item: item[0])[-400:])}

    @app.get('/docker-hub/search')
    def search_hub(q: str = Query(min_length=2, max_length=100), page: int = Query(default=1, ge=1, le=100),
                   user=Depends(authenticate)):
        return hub_search(q.strip().lower(), page)

    @app.get('/subscriptions/{subscription_id}/docker/registries')
    def list_registries(subscription_id: str, user=Depends(authenticate)):
        with connect() as db:
            sub = load_sub(db, user, subscription_id)
        try:
            return {'registries': call('registry', str(sub['id']), {'action': 'list'}, timeout=30)['registries']}
        except HelperError as error:
            raise http(error) from None

    @app.post('/subscriptions/{subscription_id}/docker/registries')
    def add_registry(subscription_id: str, body: RegistryIn, request: Request, user=Depends(authenticate)):
        host = body.host.strip().lower().removeprefix('https://').rstrip('/')
        if host != 'docker.io' and not re.match(r'\A[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?\.[a-z]{2,63}\Z', host):
            raise HTTPException(422, 'Depo adresi geçersiz (örnek: ghcr.io)')
        with connect() as db:
            sub = load_sub(db, user, subscription_id, write=True)
            safe_record(db, request, 'docker_registry_add', user=user,
                        meta={'subscription_id': str(sub['id']), 'host': host})
        try:
            return {'registries': call('registry', str(sub['id']), {
                'action': 'add', 'host': host, 'username': body.username.strip(),
                'password': body.password}, timeout=90)['registries']}
        except HelperError as error:
            raise http(error) from None

    @app.delete('/subscriptions/{subscription_id}/docker/registries/{host}')
    def remove_registry(subscription_id: str, host: str, request: Request, user=Depends(authenticate)):
        with connect() as db:
            sub = load_sub(db, user, subscription_id, write=True)
            safe_record(db, request, 'docker_registry_remove', user=user,
                        meta={'subscription_id': str(sub['id']), 'host': host[:253]})
        try:
            return {'registries': call('registry', str(sub['id']), {'action': 'remove', 'host': host},
                                       timeout=60)['registries']}
        except HelperError as error:
            raise http(error) from None

    @app.get('/subscriptions/{subscription_id}/docker/volumes')
    def list_volumes(subscription_id: str, user=Depends(authenticate)):
        with connect() as db:
            sub = load_sub(db, user, subscription_id)
        try:
            return {'volumes': call('volumes', str(sub['id']), timeout=120)['volumes']}
        except HelperError as error:
            raise http(error) from None

    @app.delete('/docker-apps/{app_id}/volumes/{folder}')
    def remove_volume(app_id: str, folder: str, request: Request, user=Depends(authenticate)):
        with connect() as db:
            row, _ = load_app(db, user, app_id, write=True)
            idle(row)
            safe_record(db, request, 'docker_volume_remove', user=user, meta={'app_id': app_id, 'dir': folder[:80]})
        try:
            call('volume-remove', app_id, {'dir': folder}, timeout=120)
        except HelperError as error:
            raise http(error) from None
        return {'status': 'deleted'}

    @app.post('/docker-apps/{app_id}/redeploy', status_code=202)
    def redeploy(app_id: str, request: Request, user=Depends(authenticate)):
        """Pull the tag again and recreate the container with the same settings."""
        with connect() as db:
            serialize(db)
            row, sub = load_app(db, user, app_id, write=True)
            idle(row)
            previous = None if row['state'] == 'failed' else json.dumps(snapshot(row))
            db.execute("UPDATE docker_apps SET state='deploying',detail=NULL,previous=%s,updated_at=now()"
                       ' WHERE id=%s', (previous, app_id))
            safe_record(db, request, 'docker_app_redeploy', user=user, meta={'app_id': app_id})
            fresh = fetch(db, app_id)
        pool.submit(deploy, app_id, str(sub['id']), {'pull': True})
        return app_out(fresh)

    @app.post('/docker-apps/{app_id}/{action}')
    def act(app_id: str, action: str, request: Request, user=Depends(authenticate)):
        if action not in ('start', 'stop', 'restart'):
            raise HTTPException(404, 'İşlem bulunamadı')
        with connect() as db:
            row, _ = load_app(db, user, app_id, write=True)
            idle(row)
        try:
            call(action, app_id, timeout=150)
        except HelperError as error:
            raise http(error) from None
        with connect() as db:
            db.execute('UPDATE docker_apps SET desired=%s,detail=NULL,updated_at=now() WHERE id=%s',
                       ('stopped' if action == 'stop' else 'running', app_id))
            safe_record(db, request, 'docker_app_' + action, user=user, meta={'app_id': app_id})
            return app_out(fetch(db, app_id))

    @app.delete('/docker-apps/{app_id}')
    def delete_app(app_id: str, request: Request, confirm: str = Query(min_length=1, max_length=32),
                   files: bool = Query(default=False), user=Depends(authenticate)):
        with connect() as db:
            serialize(db)
            row, _ = load_app(db, user, app_id)
            if user.get('legacy'):
                raise HTTPException(403, 'Yetki yok')
            idle(row)
            if confirm != row['name']:
                raise HTTPException(422, 'Onay için uygulama adını yazın')
            db.execute("UPDATE docker_apps SET state='removing' WHERE id=%s", (app_id,))
        try:
            call('remove', app_id, {'files': files}, timeout=300)
        except HelperError as error:
            with connect() as db:
                db.execute("UPDATE docker_apps SET state='failed',detail=%s WHERE id=%s",
                           ('Silme tamamlanamadı; yeniden deneyin. ' + str(error)[:500], app_id))
            raise http(error) from None
        with connect() as db:
            db.execute('DELETE FROM docker_apps WHERE id=%s', (app_id,))
            db.execute('DELETE FROM docker_stacks k WHERE subscription_id=%s AND NOT EXISTS (SELECT 1 FROM docker_apps a'
                       ' WHERE a.subscription_id=k.subscription_id AND a.stack=k.name)', (row['subscription_id'],))
            safe_record(db, request, 'docker_app_delete', user=user,
                        meta={'app_id': app_id, 'name': row['name'], 'files_deleted': files})
        return {'status': 'deleted'}

    @app.get('/docker-apps/{app_id}/logs')
    def app_logs(app_id: str, lines: int = Query(default=200, ge=1, le=1000),
                 since: str | None = Query(default=None, max_length=20),
                 until: str | None = Query(default=None, max_length=20),
                 search: str = Query(default='', max_length=200), user=Depends(authenticate)):
        with connect() as db:
            load_app(db, user, app_id)
        try:
            return {'text': call('logs', app_id, {
                'lines': lines, 'since': since, 'until': until, 'search': search}, timeout=40).get('text') or ''}
        except HelperError as error:
            raise http(error) from None

    @app.get('/docker-apps/{app_id}/inspect')
    def app_inspect(app_id: str, user=Depends(authenticate)):
        with connect() as db:
            load_app(db, user, app_id)
        try:
            return {'details': call('inspect', app_id, timeout=30).get('details')}
        except HelperError as error:
            raise http(error) from None

    @app.post('/docker-apps/{app_id}/console/run')
    def app_exec(app_id: str, body: ExecIn, request: Request, user=Depends(authenticate)):
        with connect() as db:
            row, _ = load_app(db, user, app_id, write=True)
            idle(row)
            # The command text may hold a secret; only the fact is recorded.
            safe_record(db, request, 'docker_app_exec', user=user, meta={'app_id': app_id})
        try:
            data = call('exec', app_id, {'script': body.script}, timeout=60)
        except HelperError as error:
            raise http(error) from None
        return {key: data.get(key) for key in ('text', 'exit_code', 'timed_out')}

    def destroy(subscription_id):
        """Everything Docker of one subscription (subscription delete)."""
        with connect() as db:
            if not db.execute('SELECT 1 FROM docker_app_networks WHERE subscription_id=%s',
                              (subscription_id,)).fetchone():
                return {'apps': 0}
            if db.execute("SELECT 1 FROM docker_apps WHERE subscription_id=%s AND state='deploying'",
                          (subscription_id,)).fetchone():
                raise HTTPException(409, 'Bir Docker uygulaması hâlâ kuruluyor; bitince yeniden deneyin')
        try:
            data = call('destroy-sub', subscription_id, timeout=600)
        except HelperError as error:
            raise http(error) from None
        with connect() as db:
            db.execute('DELETE FROM docker_apps WHERE subscription_id=%s', (subscription_id,))
            db.execute('DELETE FROM docker_stacks WHERE subscription_id=%s', (subscription_id,))
            db.execute('DELETE FROM docker_app_networks WHERE subscription_id=%s', (subscription_id,))
        return {'apps': data.get('removed', 0)}

    def recover():
        """After a restart nobody works on these rows any more."""
        with connect() as db:
            for row in db.execute("SELECT id FROM docker_apps WHERE state IN ('deploying','removing')").fetchall():
                restore(db, str(row['id']), 'Panel yeniden başladığı için işlem yarıda kaldı; yeniden deneyin.')

    app.state.docker_apps_destroy = destroy
    return recover
