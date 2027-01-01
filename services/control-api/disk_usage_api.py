"""What fills the disk: customers, subscriptions, system, other (superadmin, docs/disk-usage.md).

The root job ``cloudpanel-disk-usage`` measures; this module reads its snapshot
and says who owns what. Nothing here touches the file system it reports on: a
folder that is not in the snapshot does not exist for the panel.
"""
from __future__ import annotations

import json
import os
import re
import subprocess

from fastapi import Depends, HTTPException, Query

from quota import site_paths, site_user

STATE = '/var/lib/cloudpanel-disk/usage.json'
UNIT = 'cloudpanel-disk-usage.service'
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'}
MAX_CHILDREN = 200
# (key, label, what it is, panel page, paths). The deepest claimed folder
# decides who owns a file, whatever the order here.
SERVER = (
    ('os', 'İşletim sistemi ve programlar', 'Ubuntu, nginx, PHP sürümleri ve kurulu paketler.', '',
     ('/usr', '/boot', '/etc', '/opt', '/snap')),
    ('swap', 'Takas alanı (swap)', 'Bellek dolunca kullanılan ayrılmış alan; dosyaların boyu sabittir.', '',
     ('/swap.img', '/swapfile', '/home/.swap')),
    ('snap', 'Snap uygulamaları', 'Ubuntu\'nun snap ile kurduğu programlar ve indirdiği paketler.', '',
     ('/var/lib/snapd', '/var/snap')),
    ('cloudpanel', 'CloudPanel', 'CloudPanel programı ve kendi günlük yedekleri.', '', ('/home/clp',)),
    ('panel', 'Bu panel', 'Panelin programı, önceki sürümleri ve kendi verisi.', '',
     ('/home/katmanpanel', '/opt/cloudpanel-control', '/opt/katman-dbadmin', '/opt/cloudpanel-releases',
      '/opt/cloudpanel-sites', '/var/lib/katman-apps')),
    ('docker', 'Docker imajları ve konteynerler', 'Uygulamaların indirilen imajları; kalıcı dosyaları aboneliklerinde sayılır.',
     'docker', ('/var/lib/docker', '/var/lib/containerd')),
    ('backups', 'Yedekler', 'Bu sunucuda duran site, veritabanı ve posta yedekleri.', 'backups', ('/var/backups',)),
    ('database', 'Veritabanı sunucuları', 'MariaDB ve PostgreSQL\'in ortak dosyaları; müşteri veritabanları aboneliklerinde sayılır.',
     '', ('/home/mysql', '/var/lib/mysql', '/var/lib/postgresql')),
    ('mail', 'Posta servisi', 'Posta sunucusunun kendi dosyaları; kutular aboneliklerinde sayılır.', '',
     ('/var/vmail', '/var/spool', '/var/lib/rspamd', '/var/lib/dovecot')),
    ('logs', 'Sistem günlükleri', 'Sunucunun ve servislerin günlükleri.', '', ('/var/log',)),
    ('cache', 'Önbellek ve geçici dosyalar', 'Paket önbelleği ve geçici klasörler.', '', ('/var/cache', '/var/tmp', '/tmp')),
    ('admin', 'Yönetici klasörü (/root)', 'root kullanıcısının dosyaları.', '', ('/root',)),
    ('orphan', 'Sahipsiz klasörler', 'Hiçbir aboneliğe bağlı olmayan site, veritabanı ve posta klasörleri.', '', ()),
    ('other', 'Diğer', 'Yukarıdakilerin dışında kalanlar.', '', ('/',)),
)
PARTS = ('files', 'logs', 'databases', 'mail', 'apps')
UUID = r'[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}'
# Folders that belong to a site, database, mail domain or subscription by their place.
OWNED = re.compile(r'\A(/home/ks[0-9a-f]{18}|/opt/cloudpanel-(?:sites|releases)/' + UUID +
                   r'|/var/lib/katman-apps/' + UUID + r'|/var/vmail/[a-z0-9.-]+\.[a-z0-9-]+|/home/mysql/(?!mysql\Z|sys\Z|performance_schema\Z)[^/]+)\Z')
PANEL = re.compile(r'\A(/opt/cloudpanel-control\..+|/var/lib/(?:cloudpanel|katman)[a-z-]*)\Z')


def mariadb_folder(name):
    """MariaDB writes every character but letters, digits and _ as @ and four hex digits."""
    return ''.join(c if c.isascii() and (c.isalnum() or c == '_') else '@%04x' % ord(c) for c in name)


class Tree:
    """The snapshot, with every kept folder and file findable by its path."""

    def __init__(self, data):
        self.data, self.nodes = data, {}
        stack = [('', data['tree'])]
        while stack:
            parent, node = stack.pop()
            path = '/' if not parent else parent.rstrip('/') + '/' + node[0]
            self.nodes[path] = node
            stack.extend((path, child) for child in node[4])

    def size(self, path):
        node = self.nodes.get(path)
        return node[1] if node else 0

    def children(self, path):
        node = self.nodes.get(path)
        return [(path.rstrip('/') + '/' + child[0], child) for child in node[4]] if node else []


def claims(tree, sites, databases, mail_domains, subscriptions):
    """path -> (kind, owner id, part). Only folders the snapshot knows."""
    out = {path: ('server', key, '') for key, _l, _n, _p, paths in SERVER for path in paths}
    for parent in ('/opt', '/var/lib'):
        out.update((path, ('server', 'panel', '')) for path, _node in tree.children(parent) if PANEL.match(path))
    for parent in ('/home', '/home/mysql', '/opt/cloudpanel-sites', '/opt/cloudpanel-releases', '/var/vmail', '/var/lib/katman-apps'):
        out.update((path, ('server', 'orphan', '')) for path, node in tree.children(parent) if node[3] and OWNED.match(path))
    for site in sites:
        for path in site_paths(site['id']):
            out[path] = ('site', str(site['id']), 'files')
        out['/home/' + site_user(site['id']) + '/logs'] = ('site', str(site['id']), 'logs')
    for row in databases:
        out['/home/mysql/' + mariadb_folder(row['name'])] = ('site', str(row['site_id']), 'databases')
    for row in mail_domains:
        out['/var/vmail/' + row['domain']] = ('site', str(row['site_id']), 'mail')
    for row in subscriptions:
        out['/var/lib/katman-apps/' + str(row['id'])] = ('subscription', str(row['id']), 'apps')
    return {path: owner for path, owner in out.items() if path in tree.nodes}


def owner_of(path, claimed):
    while path not in claimed:
        path = path.rsplit('/', 1)[0] or '/'
    return path


def net_sizes(tree, claimed):
    """Size of every claimed folder without the claimed folders inside it, so
    that all of them together are exactly the measured disk."""
    net = {path: tree.size(path) for path in claimed}
    for path in claimed:
        if path != '/':
            net[owner_of(path.rsplit('/', 1)[0] or '/', claimed)] -= tree.size(path)
    return net


def load(path=STATE, cache={}):  # noqa: B006 - one parsed snapshot per process
    try:
        stamp = os.stat(path)
        key = (path, stamp.st_mtime_ns, stamp.st_ino)
        if cache.get('key') != key:
            with open(path) as handle:
                cache['tree'] = Tree(json.load(handle))
            cache['key'] = key
        return cache['tree']
    except (OSError, ValueError, KeyError, IndexError, TypeError):
        return None


def start_measuring():
    """Ask systemd for the reviewed unit; an already running one is left alone."""
    result = subprocess.run(['/usr/bin/sudo', '-n', '/usr/bin/systemctl', '--no-block', 'start', UNIT],
                            capture_output=True, timeout=30, check=False, env=ENV)
    return result.returncode == 0


def install_disk_usage(app, connect, authenticate, starter=None):
    starter = starter or start_measuring

    def admin(user=Depends(authenticate)):
        if user['role'] != 'superadmin' or user.get('legacy'):
            raise HTTPException(403, 'Superadmin required')
        return user

    def snapshot():
        tree = load(getattr(app.state, 'disk_usage_path', STATE))
        if not tree:
            raise HTTPException(503, 'Disk henüz ölçülmedi. “Şimdi ölç” ile başlatın.')
        return tree

    def rows():
        with connect() as db:
            sites = db.execute('SELECT id,domain,subscription_id,active_release FROM sites').fetchall()
            databases = db.execute('SELECT site_id,name FROM site_databases WHERE deleted_at IS NULL').fetchall()
            mail_domains = db.execute('SELECT site_id,domain FROM mail_domains WHERE site_id IS NOT NULL').fetchall()
            subscriptions = db.execute(
                "SELECT s.id,s.limits,s.owner_user_id,d.hostname,u.username,u.company,u.contact_name FROM subscriptions s"
                ' LEFT JOIN domains d ON d.id=s.primary_domain_id LEFT JOIN users u ON u.id=s.owner_user_id'
                " WHERE s.status<>'deleted' AND s.deleted_at IS NULL").fetchall()
        return sites, databases, mail_domains, subscriptions

    def names(sites, subscriptions):
        out = {('site', str(row['id'])): row['domain'] for row in sites}
        out.update({('subscription', str(row['id'])): row['hostname'] or '' for row in subscriptions})
        out.update({('server', key): label for key, label, _n, _p, _c in SERVER})
        return out

    @app.get('/admin/disk-usage')
    def overview(user=Depends(admin)):
        tree = snapshot()
        sites, databases, mail_domains, subscriptions = rows()
        claimed = claims(tree, sites, databases, mail_domains, subscriptions)
        net = net_sizes(tree, claimed)
        label = names(sites, subscriptions)
        known = {str(row['id']) for row in subscriptions}
        site_parts, app_bytes, server = {}, {}, {}
        for path, (kind, owner, part) in claimed.items():
            if kind == 'site':
                box = site_parts.setdefault(owner, dict.fromkeys(PARTS, 0))
                box[part] += net[path]
            elif kind == 'subscription':
                app_bytes[owner] = net[path]
            else:
                server.setdefault(owner, []).append({'path': path, 'bytes': net[path], 'folder': bool(tree.nodes[path][3])})
        subs = {str(row['id']): {
            'id': str(row['id']), 'name': row['hostname'] or '', 'limit_mb': int((row['limits'] or {}).get('max_disk_mb') or 0),
            'customer_id': row['owner_user_id'], 'customer': row['username'] or '',
            'company': row['company'] or row['contact_name'] or '',
            'parts': dict(dict.fromkeys(PARTS, 0), apps=app_bytes.get(str(row['id']), 0)), 'sites': []} for row in subscriptions}
        loose = []
        for row in sites:
            parts = site_parts.get(str(row['id']))
            if not parts:
                continue
            item = {'id': str(row['id']), 'name': row['domain'], 'parts': parts, 'bytes': sum(parts.values())}
            sub = subs.get(str(row['subscription_id'])) if str(row['subscription_id']) in known else None
            if sub:
                sub['sites'].append(item)
                for part in PARTS:
                    sub['parts'][part] += parts[part]
            elif item['bytes']:
                loose.append(item)
        for sub in subs.values():
            sub['bytes'] = sum(sub['parts'].values())
            sub['sites'].sort(key=lambda item: -item['bytes'])
        disk = tree.data['disk']
        buckets = []
        for key, name, note, page, _paths in SERVER:
            folders = sorted((f for f in server.get(key, []) if f['bytes']), key=lambda f: -f['bytes'])
            if folders:
                buckets.append({'key': key, 'name': name, 'note': note, 'page': page,
                                'bytes': sum(f['bytes'] for f in folders), 'folders': folders[:MAX_CHILDREN]})
        buckets.sort(key=lambda item: -item['bytes'])
        return {'measured_at': tree.data['measured_at'], 'disk': disk,
                'subscriptions': sorted(subs.values(), key=lambda item: -item['bytes']), 'loose_sites': loose,
                'customers_bytes': sum(s['bytes'] for s in subs.values()) + sum(i['bytes'] for i in loose),
                'server': buckets,
                # Deleted files still open, and what the file system keeps for itself.
                'unmeasured': max(0, disk['used'] - tree.size('/')),
                'files': [{'path': path, 'bytes': size, 'owner': label.get(claimed[owner_of(path, claimed)][:2], '')}
                          for path, size in tree.data['files']]}

    @app.get('/admin/disk-usage/folder')
    def folder(path: str = Query(..., min_length=1, max_length=4096), user=Depends(admin)):
        tree = snapshot()
        node = tree.nodes.get(path)
        if not node or not node[3]:
            raise HTTPException(404, 'Bu klasör son ölçümde yok ya da 1 MB\'tan küçük.')
        sites, databases, mail_domains, subscriptions = rows()
        claimed = claims(tree, sites, databases, mail_domains, subscriptions)
        label = names(sites, subscriptions)
        shown = tree.children(path)[:MAX_CHILDREN]
        return {'path': path, 'bytes': node[1], 'files': node[2], 'measured_at': tree.data['measured_at'],
                'owner': label.get(claimed[owner_of(path, claimed)][:2], ''),
                'rest': node[1] - sum(child[1] for _p, child in shown),
                'items': [{'path': where, 'name': child[0], 'bytes': child[1], 'files': child[2], 'folder': bool(child[3]),
                           'opens': bool(child[4]), 'owner': label.get(claimed[where][:2], '') if where in claimed else ''}
                          for where, child in shown]}

    @app.get('/admin/disk-usage/site/{domain_id}')
    def site_folders(domain_id: str, area: str = Query('docroot', max_length=16),
                     path: str = Query('', max_length=4096), user=Depends(admin)):
        """Folder sizes for the file manager's listing (its own areas and paths)."""
        tree = snapshot()
        with connect() as db:
            site = db.execute('SELECT s.id,s.domain,s.active_release FROM domains d JOIN sites s ON s.id=d.site_id'
                              ' WHERE d.id::text=%s', (domain_id,)).fetchone()
        if not site:
            raise HTTPException(404, 'Domain not found')
        home = '/home/' + site_user(site['id'])
        root = {'docroot': home + '/htdocs/' + site['domain'], 'storage': home + '/storage',
                'release': '/opt/cloudpanel-releases/%s/%s' % (site['id'], site['active_release'])}.get(area)
        if not root:
            raise HTTPException(422, 'Geçersiz alan.')
        where = root + ('/' + path.strip('/') if path.strip('/') else '')
        return {'measured_at': tree.data['measured_at'],
                'sizes': {child[0]: child[1] for _p, child in tree.children(where) if child[3]}}

    @app.post('/admin/disk-usage/measure', status_code=202)
    def measure(user=Depends(admin)):
        if not starter():
            raise HTTPException(502, 'Ölçüm başlatılamadı.')
        return {'started': True}
