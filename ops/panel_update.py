"""Self-update of the panel: find, verify, install, roll back (docs/panel-update.md).

Root side only. Used by ``cloudpanel-updates-helper`` (``panel-check``), by
``cloudpanel-update-runner panel`` (the job) and by the deploy script
(``python3 -I panel_update.py save-tree DIR``).

Trust: a release is whatever carries a valid signature of a key listed in
SIGNERS. The download address is not trusted, so it may change freely
(SOURCE_FILE holds another one, e.g. a mirror). Only versions above the installed
one are accepted, so an old signed release cannot be replayed as an update.

Way back: every finished deploy stores the tree it came from (INSTALLED). When
the new version does not install, does not start or takes sites down, that tree is
deployed again, and the control database is put back when its schema had moved.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import tarfile
import time
import traceback
import urllib.request
from pathlib import Path

for _candidate in ('/usr/local/lib/cloudpanel', str(Path(__file__).resolve().parents[1] / 'services' / 'control-api')):
    if (Path(_candidate) / 'panel_release.py').is_file():
        sys.path.insert(0, _candidate)
        break
from panel_release import newer, parse_manifest, parse_releases, version_key  # noqa: E402

SOURCE = 'https://github.com/yasinkaraman999/codebool-panel/releases/latest/download/'
SOURCE_FILE = Path('/etc/cloudpanel-control/update-source')
SIGNERS = Path('/usr/local/lib/cloudpanel/release-signers')
STATE = Path('/var/lib/katman-panel')
AVAILABLE = STATE / 'available.json'
INSTALLED = STATE / 'installed.tar.gz'
ROLLBACK = STATE / 'rollback.tar.gz'
WORK = STATE / 'work'
API = Path('/opt/cloudpanel-control/api')
DUMPS = Path('/var/lib/postgresql/control-migration')
DATABASE = 'cloudpanel_control'
HEALTH = 'http://127.0.0.1:18080/health'
TREE = ('ops', 'services', 'scripts', 'examples', 'LICENSE')
TREE_SKIP = {'.git', '.venv', 'tests', 'node_modules', '__pycache__', '.pytest_cache', '.ruff_cache'}
MIN_FREE = 1024 ** 3
DEPLOY_TIMEOUT = 2400
PANEL_STEPS = (('preflight', 'Ön kontrol'), ('signature', 'İmza kontrolü'), ('download', 'Paket indirme'),
               ('backup', 'Yedek alma'), ('install', 'Kurulum'), ('restart', 'Panelin yeniden başlaması'),
               ('verify', 'Son kontrol'))


class UpdateError(Exception):
    """Message for the user."""


# --------------------------------------------------------------- find, verify

def source_url():
    try:
        text = SOURCE_FILE.read_text().strip()
    except OSError:
        return SOURCE
    if not text.startswith(('https://', 'file:///')):
        raise UpdateError('Güncelleme adresi https:// ile başlamalı: ' + str(SOURCE_FILE))
    return text.rstrip('/') + '/'


def fetch(url, limit, timeout=60):
    request = urllib.request.Request(url, headers={'User-Agent': 'codebool-panel'})
    try:
        with urllib.request.urlopen(request, timeout=timeout) as answer:
            data = answer.read(limit + 1)
    except (OSError, ValueError) as error:
        raise UpdateError('İndirilemedi: %s (%s)' % (url.rsplit('/', 1)[-1], getattr(error, 'code', type(error).__name__))) from None
    if len(data) > limit:
        raise UpdateError('Beklenenden büyük dosya: ' + url.rsplit('/', 1)[-1])
    return data


def signed(text, signature, signers=None):
    """True when ``signature`` is a release signature of ``text`` by a known key."""
    WORK.mkdir(parents=True, exist_ok=True)
    path = WORK / ('release.json.sig.%d' % os.getpid())
    path.write_bytes(signature)
    try:
        done = subprocess.run(['/usr/bin/ssh-keygen', '-Y', 'verify', '-f', str(signers or SIGNERS), '-I', 'codebool-panel',
                               '-n', 'codebool-panel-update', '-s', str(path)], input=text, capture_output=True, timeout=30)
        return done.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False
    finally:
        path.unlink(missing_ok=True)


def latest():
    """The verified manifest of the newest release."""
    base = source_url()
    text, signature = fetch(base + 'release.json', 4 << 20), fetch(base + 'release.json.sig', 16384)
    if not signed(text, signature):
        raise UpdateError('İmza geçersiz: bu sürüm Codebool anahtarıyla imzalanmamış')
    try:
        return parse_manifest(text.decode('utf-8'))
    except ValueError as error:
        raise UpdateError('Sürüm bilgisi okunamadı: %s' % error) from None


def installed_version():
    return parse_releases((API / 'releases.json').read_text(encoding='utf-8'))[0]['version']


def write_public(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o755)
    temp = path.with_name(path.name + '.tmp')
    temp.write_text(json.dumps(data, ensure_ascii=False), encoding='utf-8')
    os.chmod(temp, 0o644)
    os.replace(temp, path)


def check():
    """Look for a release and store the answer for the API."""
    stamp = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
    try:
        manifest = latest()
    except UpdateError as error:
        try:      # keep what an earlier check found
            old = json.loads(AVAILABLE.read_text(encoding='utf-8'))
        except (OSError, ValueError):
            old = {}
        write_public(AVAILABLE, {**old, 'checked': stamp, 'ok': False, 'error': str(error)})
        return {'ok': False, 'error': 'check_failed', 'detail': str(error)}
    write_public(AVAILABLE, {'checked': stamp, 'ok': True, 'version': manifest['version'], 'releases': manifest['releases']})
    return {'ok': True, 'version': manifest['version'], 'new': version_key(manifest['version']) > version_key(installed_version())}


# ----------------------------------------------------------------- the trees

def unpack(package, target):
    """Plain files of one top folder only; returns that folder."""
    if target.exists():
        shutil.rmtree(target)
    target.mkdir(parents=True, mode=0o700)
    try:
        with tarfile.open(package) as tar:
            tar.extractall(target, filter='data')
    except (tarfile.TarError, OSError, EOFError) as error:
        raise UpdateError('Paket açılamadı: ' + type(error).__name__) from None
    found = list(target.iterdir())
    if len(found) != 1 or not (found[0] / 'ops' / 'deploy-control-api.sh').is_file():
        raise UpdateError('Paketin içeriği beklenen gibi değil')
    return found[0]


def save_tree(source):
    """Keep the deployed tree, so the next update can come back to it."""
    source = Path(source).resolve()
    version = parse_releases((source / 'services/control-api/releases.json').read_text(encoding='utf-8'))[0]['version']

    def keep(info):
        if TREE_SKIP & set(Path(info.name).parts) or not (info.isfile() or info.isdir()):
            return None
        info.uid = info.gid = 0
        info.uname = info.gname = ''
        info.mode = 0o755 if info.isdir() or info.mode & 0o100 else 0o644
        return info
    STATE.mkdir(parents=True, exist_ok=True)
    os.chmod(STATE, 0o755)
    temp = INSTALLED.with_name('installed.tmp')
    with tarfile.open(temp, 'w:gz', compresslevel=6) as tar:
        for name in TREE:
            if (source / name).exists():
                tar.add(source / name, 'codebool-panel-%s/%s' % (version, name), filter=keep)
    os.chmod(temp, 0o600)
    os.replace(temp, INSTALLED)
    return version


# ------------------------------------------------------------- the database

def postgres(program, *args, stdin=None):
    done = subprocess.run(['/usr/sbin/runuser', '-u', 'postgres', '--', program, *args], stdin=stdin or subprocess.DEVNULL,
                          capture_output=True, text=True, timeout=900, cwd='/')
    if done.returncode:
        raise UpdateError('%s: %s' % (program, (done.stderr or '').strip()[-300:]))
    return done.stdout


def sql(text, database='postgres'):
    return postgres('psql', '-X', '-At', '-v', 'ON_ERROR_STOP=1', '-d', database, '-c', text).strip()


def schema_state():
    return sql('SELECT count(*), max(version) FROM schema_migrations', DATABASE)


def restore_database(dump):
    """Put ``dump`` in place of the control database; the replaced one stays as *_failed."""
    fresh, failed = DATABASE + '_restore', DATABASE + '_failed'
    sql('DROP DATABASE IF EXISTS %s WITH (FORCE)' % fresh)
    sql('CREATE DATABASE %s TEMPLATE template0' % fresh)
    with open(dump, 'rb') as stream:
        postgres('pg_restore', '--exit-on-error', '-d', fresh, stdin=stream)
    # pg_dump leaves out the rights on the database itself.
    grants = sql("SELECT format('GRANT %%s ON DATABASE %s TO %%I;', a.privilege_type, r.rolname) FROM pg_database d, "
                 "aclexplode(d.datacl) a JOIN pg_roles r ON r.oid=a.grantee WHERE d.datname='%s'" % (fresh, DATABASE))
    sql('REVOKE ALL ON DATABASE %s FROM PUBLIC' % fresh)
    if grants:
        sql(grants)
    sql('DROP DATABASE IF EXISTS %s WITH (FORCE)' % failed)
    sql('ALTER DATABASE %s WITH ALLOW_CONNECTIONS false' % DATABASE)
    try:
        sql("SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname='%s'" % DATABASE)
        sql('ALTER DATABASE %s RENAME TO %s' % (DATABASE, failed))
    except Exception:
        sql('ALTER DATABASE %s WITH ALLOW_CONNECTIONS true' % DATABASE)
        raise
    sql('ALTER DATABASE %s RENAME TO %s' % (fresh, DATABASE))


# ----------------------------------------------------------------- the job

class PanelUpdater:
    """Steps of one update. ``tools`` is the runner module (site probes, units, prune)."""

    def __init__(self, job, tools, sleep=time.sleep):
        self.job, self.sh, self.tools, self.sleep = job, job.shell, tools, sleep
        self.summary = job.data['summary']
        self.manifest = self.tree = None
        self.before = {}
        self.started = time.time()

    # -- nothing on the server changes in these four
    def step_preflight(self):
        free = shutil.disk_usage('/').free
        if free < MIN_FREE:
            raise UpdateError('Diskte yer az: %.1f GB boş, en az 1 GB gerekli' % (free / 1024 ** 3))
        if not INSTALLED.is_file():
            raise UpdateError('Kurulu sürümün kopyası yok, bu yüzden geri dönüş mümkün değil. Paneli bir kez elle kurun (ops/deploy-control-api.sh).')
        self.summary['from'] = installed_version()
        return 'Kurulu sürüm ' + self.summary['from']

    def step_signature(self):
        self.manifest = latest()
        version = self.manifest['version']
        if version_key(version) <= version_key(self.summary['from']):
            raise UpdateError('Yeni sürüm yok: yayındaki %s, kurulu %s' % (version, self.summary['from']))
        self.summary['to'] = version
        fresh = newer(self.manifest['releases'], self.summary['from'])
        self.summary['release_reboot'] = any(release['reboot'] for release in fresh)
        return 'Sürüm %s, imza geçerli' % version

    def step_download(self):
        data = fetch(source_url() + self.manifest['file'], self.manifest['size'], 300)
        if len(data) != self.manifest['size'] or hashlib.sha256(data).hexdigest() != self.manifest['sha256']:
            raise UpdateError('İndirilen paket imzalı özetle uyuşmuyor')
        self.tree = unpack(io_file(WORK / 'package.tar.gz', data), WORK / 'new')
        shipped = parse_releases((self.tree / 'services/control-api/releases.json').read_text(encoding='utf-8'))[0]['version']
        if shipped != self.manifest['version']:
            raise UpdateError('Paketin içindeki sürüm farklı: ' + shipped)
        return '%.1f MB, içerik doğrulandı' % (len(data) / 1024 ** 2)

    def step_backup(self):
        shutil.copyfile(INSTALLED, ROLLBACK)
        os.chmod(ROLLBACK, 0o600)
        self.before = {'schema': schema_state(), 'sites': self.probe()}
        return 'Kurulu sürümün kopyası hazır; veritabanı kurulumun başında yedeklenir'

    # -- from here on a failure means going back
    def step_install(self):
        self.started = time.time()
        rc = self.deploy(self.tree)
        if rc:
            raise UpdateError('Kurulum betiği %d koduyla durdu' % rc)
        return self.summary['to'] + ' kuruldu'

    def step_restart(self):
        self.wait_panel(self.summary['to'])
        return 'Panel %s sürümüyle çalışıyor' % self.summary['to']

    def step_verify(self):
        rc, _ = self.sh.capture([self.tools.SYSTEMCTL, 'is-active', '--quiet', 'nginx'], 20)
        if rc:
            raise UpdateError('nginx çalışmıyor')
        for attempt in range(3):
            sites = self.probe()
            broken = self.tools.regressions(self.before['sites'], sites)
            if not broken:
                break
            self.sleep(10)
        self.summary['sites'] = sites
        if broken:
            raise UpdateError('Güncellemeden sonra açılmayan siteler: ' + ', '.join(broken[:10]))
        return '%d site denetlendi' % len(sites)

    def step_rollback(self):
        shell, control = self.sh, 'cloudpanel-control.service'
        tree = unpack(ROLLBACK, WORK / 'old')
        dump = self.newest_dump()
        if dump and schema_state() != self.before['schema']:
            shell.logged([self.tools.SYSTEMCTL, 'stop', control, 'cloudpanel-metrics.service'], 1100)
            restore_database(dump)
            shell.write_log('database restored from %s\n' % dump)
            self.summary['database_restored'] = True
        # The deploy copies files but removes none: a migration left by the failed
        # version would be applied again to the database that was just put back.
        known = {path.name for path in (tree / 'services/control-api/migrations').glob('*.sql')}
        for path in (API / 'migrations').glob('*.sql'):
            if path.name not in known:
                path.unlink()
                shell.write_log('removed migration %s\n' % path.name)
        rc = self.deploy(tree)
        if rc:
            shell.logged([self.tools.SYSTEMCTL, 'start', control], 120)
            raise UpdateError('Eski sürüm de kurulamadı (kod %d)' % rc)
        self.wait_panel(self.summary['from'])
        self.summary['rolled_back'] = True
        return 'Panel yeniden %s sürümünde' % self.summary['from']

    # -- parts
    def probe(self):
        return self.tools.probe_sites(self.sh, self.tools.site_hosts())

    def deploy(self, tree):
        # The tree is its own staging copy: the deploy script compares the two.
        env = {**self.tools.ENV, 'LC_ALL': 'C.UTF-8', 'LANG': 'C.UTF-8', 'CONTROL_API_STAGING_ROOT': str(tree)}
        return self.sh.logged(['/usr/bin/bash', str(tree / 'ops' / 'deploy-control-api.sh')], DEPLOY_TIMEOUT, env)[0]

    def newest_dump(self):
        """The dump this job's deploy took right after it stopped the panel."""
        dumps = [path for path in DUMPS.glob('pre-provisioning-*.dump') if path.stat().st_mtime >= self.started - 1]
        return min(dumps, key=lambda path: path.stat().st_mtime, default=None)

    def wait_panel(self, version, seconds=90):
        for _ in range(seconds // 2):
            rc, _out = self.sh.capture([self.tools.CURL, '-fsS', '-o', '/dev/null', '--max-time', '5', HEALTH], 10)
            if rc == 0:
                break
            self.sleep(2)
        else:
            raise UpdateError('Panel açılmadı')
        running = installed_version()
        if running != version:
            raise UpdateError('Beklenen sürüm %s, kurulu %s' % (version, running))

    def attempt(self, sid):
        self.job.begin(sid)
        try:
            detail = getattr(self, 'step_' + sid)()
        except Exception as error:  # noqa: BLE001 - every fault must reach the way back
            if not isinstance(error, UpdateError):
                self.sh.write_log(traceback.format_exc())
            self.job.end(sid, 'failed', str(error) if isinstance(error, UpdateError) else 'Beklenmeyen hata: ' + type(error).__name__)
            return False
        self.job.end(sid, 'ok', detail)
        return True

    def run(self):
        self.job.save()
        order, failed = [sid for sid, _name in PANEL_STEPS], None
        for sid in order:
            if failed:
                self.job.end(sid, 'skipped', '')
            elif not self.attempt(sid):
                failed = sid
        if failed and order.index(failed) >= order.index('install'):
            self.job.data['steps'].append({'id': 'rollback', 'name': 'Eski sürüme dönüş', 'state': 'pending',
                                           'started': None, 'finished': None, 'detail': ''})
            if not self.attempt('rollback'):
                self.summary['attention'] = ['Eski sürüme de dönülemedi. Sunucuya SSH ile bağlanıp /root yetkisiyle '
                                             '%s dosyasını açın ve içindeki ops/deploy-control-api.sh betiğini çalıştırın.' % ROLLBACK]
        elif failed:
            self.summary['unchanged'] = True
        if not failed and self.summary.get('release_reboot'):
            self.tools.REBOOT_FLAG.touch()     # every page shows it; gone after the restart
        self.summary['reboot_required'] = self.tools.REBOOT_FLAG.exists()
        shutil.rmtree(WORK, ignore_errors=True)
        self.job.finish('failed' if failed else 'ok', 1 if failed else 0)
        self.tools.prune(self.job.path.parent, self.sh.log_path.parent)
        return 1 if failed else 0


def io_file(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    os.chmod(path.parent, 0o700)
    path.write_bytes(data)
    return path


if __name__ == '__main__':
    if len(sys.argv) != 3 or sys.argv[1] != 'save-tree':
        sys.exit('usage: panel_update.py save-tree DIR')
    print('update copy: ' + save_tree(sys.argv[2]))
