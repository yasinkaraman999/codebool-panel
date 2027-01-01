#!/usr/bin/python3 -I
"""Root boundary: exact operation + UUID, DB data revalidated, root-only retry journal.
No paths, programs, templates, scripts, Docker configuration or ports from caller.
"""
from contextlib import contextmanager
import contextlib
import fcntl
import json
import os
from pathlib import Path
import pwd
import re
import secrets
import signal

import sqlite3
import stat
import subprocess
import sys
import time
from uuid import UUID

for _candidate in ('/usr/local/lib/cloudpanel',os.path.dirname(os.path.realpath(__file__))):
    if os.path.isfile(_candidate+'/site_pages.py'):
        sys.path.insert(0,_candidate)
        break
import site_pages  # noqa: E402

BASE = Path('/opt/cloudpanel-sites')
SSL_DIRECTORY = Path('/etc/nginx/ssl-certificates')
JOURNALS = Path('/var/lib/cloudpanel-site-journals')
# Release trees (release_helper.ROOT): one directory per site, removed with it.
RELEASES = Path('/opt/cloudpanel-releases')
LOCAL_NETWORK_STATE = Path('/var/lib/cloudpanel-local-network')
# Copies of files and databases that a restore took before it wrote.
RESTORE_SPOOL = Path('/var/lib/cloudpanel-restore')
CPDB = '/home/clp/htdocs/app/data/db.sq3'
ENV = {'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LANG':'C.UTF-8','HOME':'/root'}
STAGE = 'manifest'
# Journal stage of a site whose folders exist but whose first page is not there yet.
AWAITING_DEPLOYMENT = 'configured'
WAF_NGINX = '/usr/local/sbin/cloudpanel-waf-nginx'
# clpctl `site:add:*` only accepts `--siteUserPassword=` on argv (verified: no
# --password-stdin/--password-file); anything placed there lands in journald.
# The site account is locked (`passwd -l`) and its shell set to nologin right
# after provisioning, and panel access is SSH-key only, so no site password is
# generated or used. This fixed, non-secret placeholder only satisfies the CLI
# validator; it is never a credential and is revoked by the lock below.
LOCKED_SITE_PASSWORD = 'cloudpanel-locked-account'

def waf_gate(m):
    """Add the ModSecurity marker to every new vhost.

    Deploy runs the same idempotent patcher with --all for existing vhosts; this
    keeps a site created between deploys inside the same DetectionOnly default.
    """
    command([WAF_NGINX,'apply','--domain',m['domain']],90)

# Application ceiling per site (cloudpanel-node applies it): sites.container_ram_mb / container_cpu_millis
# (the plan's resource profile, migration 065). NULL keeps the profile default.
CONTAINER_DEFAULTS = {'micro': (128, 250), 'small': (256, 500)}
CONTAINER_KEYS = ('container_ram_mb', 'container_cpu_millis')

def container_limits(site):
    """``(memory MiB, milliCPU)`` for one site manifest."""
    ram,cpu=CONTAINER_DEFAULTS['small' if site.get('profile')=='small' else 'micro']
    ram=site.get('container_ram_mb') or ram
    cpu=site.get('container_cpu_millis') or cpu
    if type(ram) is not int or not 64<=ram<=4096 or type(cpu) is not int or not 100<=cpu<=4000:
        raise ValueError('Invalid container limits')
    return ram,cpu

def manifest_keys_ok(m, base):
    """Exact manifest key set: ``base``, optionally plus the container columns."""
    return set(m) in (set(base), set(base)|set(CONTAINER_KEYS))

def site_binding(m):
    """Identity part of a journal/DB manifest; resource limits are not identity.

    A plan change rewrites the container columns while the journal keeps the
    values of the last provision/deploy, so bindings compare everything else.
    """
    return {k:v for k,v in m.items() if k not in CONTAINER_KEYS} if isinstance(m,dict) else None

def command(args, timeout=150):
    process=subprocess.Popen(args,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,
                             stderr=subprocess.DEVNULL,env=ENV,cwd='/',start_new_session=True)
    try:
        output,_=process.communicate(timeout=timeout)
    except BaseException:
        os.killpg(process.pid,signal.SIGKILL)
        process.communicate()
        raise
    if process.returncode:raise RuntimeError('Operation failed')
    return output.decode()

def uuid(value):
    if not isinstance(value,str) or str(UUID(value)) != value:
        raise ValueError('Canonical UUID required')
    return value

def validate_args(args):
    if len(args)!=2 or args[0] not in {'provision-site','destroy-site','measure-site'}:
        raise ValueError('Unsupported operation')
    return uuid(args[1])

def validate_manifest(m, identifier):
    if not manifest_keys_ok(m, {'id','domain','kind','profile','owner_id'}) or m['id']!=identifier:
        raise ValueError('Invalid manifest')
    uuid(identifier); uuid(m['owner_id'])
    d=m['domain']
    if not isinstance(d,str) or len(d)>128 or d!=d.lower() or len(d.split('.'))<2:
        raise ValueError('Invalid domain')
    labels=d.split('.')
    if any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?',l) for l in labels) or labels[-1].isdigit():
        raise ValueError('Invalid domain')
    if labels[0] in {'www','mail','smtp','ftp','panel','admin','localhost'} or labels[-1] in {'localhost','local','internal','invalid','example'} or d in {'php.demo.test','node.demo.test','python.demo.test','dotnet.demo.test'}:
        raise ValueError('Reserved domain')
    if m['kind'] not in {'php','node','python','dotnet'} or m['profile'] not in {'micro','small'}:
        raise ValueError('Unsupported runtime')
    container_limits(m)
    return m

def trusted(path):
    for p in [path,*path.parents]:
        s=p.lstat()
        if stat.S_ISLNK(s.st_mode) or s.st_uid!=0 or s.st_mode & 0o022:
            raise RuntimeError('Untrusted root path')

def atomic(path, content, mode=0o600):
    trusted(path.parent)
    if path.exists() or path.is_symlink():
        trusted(path)
    temp=path.parent/('.tmp-'+secrets.token_hex(12))
    fd=os.open(temp,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,mode)
    os.fchmod(fd,mode)
    with os.fdopen(fd,'w') as f:
        f.write(content); f.flush(); os.fsync(f.fileno())
    os.replace(temp,path)

def harden_site_key(domain):
    """Force CloudPanel's generated site key to root 0600.

    `clpctl site:add:*` writes a self-signed key with the caller umask (0644 on
    this VM). This is the only post-issuance hook in the provisioning path, so
    every new or resumed site is hardened before its journal advances. Missing
    files are tolerated for resumed journals; unsafe files fail the job.
    """
    if not isinstance(domain, str) or not re.fullmatch(r'[a-z0-9](?:[a-z0-9.-]{0,126}[a-z0-9])?', domain):
        raise RuntimeError('Invalid site domain')
    key = SSL_DIRECTORY / (domain + '.key')
    try:
        fd = os.open(key, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return key
    except OSError:
        raise RuntimeError('Untrusted site key') from None
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or info.st_uid not in (0, os.geteuid()) or info.st_mode & 0o022):
            raise RuntimeError('Untrusted site key')
        os.fchmod(fd, 0o600)
    finally:
        os.close(fd)
    return key


def manifest(identifier):
    # UUID grammar makes the SQL literal safe; no app-supplied SQL or file paths.
    query="SELECT json_build_object('id',s.id,'domain',s.domain,'kind',s.kind,'profile',s.profile,'owner_id',s.owner_id,'container_ram_mb',s.container_ram_mb,'container_cpu_millis',s.container_cpu_millis) FROM sites s JOIN users u ON u.id=s.owner_id LEFT JOIN users r ON r.id=u.reseller_id WHERE s.id='"+identifier+"' AND s.state='provisioning' AND u.enabled AND (u.reseller_id IS NULL OR r.enabled) AND u.role='customer'"
    raw=command(['/usr/sbin/runuser','-u','postgres','--','/usr/bin/psql','-X','-A','-t','-v','ON_ERROR_STOP=1','-d','cloudpanel_control','-c',query],15)
    return validate_manifest(json.loads(raw),identifier)

def cp_site(domain):
    with sqlite3.connect('file:'+CPDB+'?mode=ro',uri=True) as db:
        db.row_factory=sqlite3.Row
        rows=db.execute('SELECT domain_name,user,root_directory,type,reverse_proxy_url FROM site WHERE domain_name IN (?,?)',(domain,'www.'+domain)).fetchall()
        return [dict(r) for r in rows]

def preflight(m,user,port):
    d=m['domain']
    if cp_site(d) or os.path.lexists('/home/'+user):
        raise RuntimeError('Existing site conflict')
    try: pwd.getpwnam(user)
    except KeyError: pass
    else: raise RuntimeError('Existing user conflict')
    # CloudPanel automatically creates www aliases. Check every configured name,
    # including external aliases, without evaluating nginx syntax as code.
    text=command(['/usr/sbin/nginx','-T'],20)
    for names in re.findall(r'\bserver_name\s+([^;]+);',text):
        if {d,'www.'+d} & set(names.split()):
            raise RuntimeError('Existing vhost conflict')
    for p in [Path('/etc/nginx/sites-enabled')/(d+'.conf'),BASE/m['id'],
              Path('/etc/systemd/system')/('cloudpanel-php-'+m['id']+'.service'),
              Path('/etc/systemd/system')/('cloudpanel-'+m['id']+'.slice')]:
        if os.path.lexists(p): raise RuntimeError('Existing path conflict')

def verify_site(m,user,port):
    rows=cp_site(m['domain'])
    if m['kind']!='php': port=app_port(m['id']) or port
    if len(rows)!=1 or rows[0]['user']!=user or rows[0]['root_directory']!=m['domain'] or rows[0]['type']!=('php' if m['kind']=='php' else 'reverse-proxy'):
        raise RuntimeError('Site ownership mismatch')
    if m['kind']!='php' and rows[0]['reverse_proxy_url']!='http://127.0.0.1:'+str(port):
        raise RuntimeError('Upstream mismatch')
    account=pwd.getpwnam(user)
    if account.pw_dir!='/home/'+user or account.pw_uid<1000:
        raise RuntimeError('Account mismatch')
    vhost=Path('/etc/nginx/sites-enabled')/(m['domain']+'.conf')
    trusted(vhost)
    content=vhost.read_text()
    if '/home/'+user+'/' not in content:
        raise RuntimeError('Vhost mismatch')
    return account

def php_source(m):
    return site_pages.starter_php(m['domain'],m['id'])

def ensure_site_ownership(m,user):
    """clpctl can leave the home tree root-owned; hand it to the site uid.

    The file manager refuses to write into a directory that is not owned by the
    site user, and the site process itself needs its own home/storage. Only the
    account's own home subtree is touched; /home and other users are never
    changed. Every component is opened O_NOFOLLOW as a directory.
    """
    account=pwd.getpwnam(user)
    fd=os.open('/home',os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        for component in [user,'htdocs',m['domain']]:
            nxt=os.open(component,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
            os.close(fd); fd=nxt
            info=os.fstat(fd)
            if not stat.S_ISDIR(info.st_mode):
                raise RuntimeError('Docroot ownership mismatch')
            if (info.st_uid,info.st_gid)!=(account.pw_uid,account.pw_gid):
                os.fchown(fd,account.pw_uid,account.pw_gid)
    finally:
        os.close(fd)
    storage=Path('/home')/user/'storage'
    if storage.is_dir() and not storage.is_symlink():
        os.chown(storage,account.pw_uid,account.pw_gid,follow_symlinks=False)

def starter_php(m,user,install=True):
    fd=os.open('/',os.O_RDONLY|os.O_DIRECTORY)
    try:
        for component in ['home',user,'htdocs',m['domain']]:
            nxt=os.open(component,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW,dir_fd=fd)
            os.close(fd); fd=nxt
        if not install:
            check=os.open('index.php',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK,dir_fd=fd)
            with os.fdopen(check,'r') as source:
                info=os.fstat(source.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022 or source.read(site_pages.STARTER_BYTES)!=php_source(m):
                    raise RuntimeError('Starter content drift; manual review required')
            return
        name='.starter-'+secrets.token_hex(12)
        out=os.open(name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o644,dir_fd=fd)
        os.fchmod(out,0o644)
        with os.fdopen(out,'w') as f:
            f.write(php_source(m))
            f.flush(); os.fsync(f.fileno())
        os.replace(name,'index.php',src_dir_fd=fd,dst_dir_fd=fd)
    finally: os.close(fd)

PHP_HARDENING = '/usr/local/sbin/cloudpanel-php-hardening'
PHP_VERSIONS = ('7.1','7.2','7.3','7.4','8.0','8.1','8.2','8.3','8.4','8.5')

def site_php_version(identifier):
    """Effective version written by the API/migration trigger, DB is truth."""
    uuid(identifier)
    query=("SELECT coalesce(p.php_version,'8.3') FROM sites s"
           " LEFT JOIN site_php_settings p ON p.site_id=s.id"
           " WHERE s.id='"+identifier+"'")
    raw=command(['/usr/sbin/runuser','-u','postgres','--','/usr/bin/psql','-X','-A','-t',
                 '-v','ON_ERROR_STOP=1','-d','cloudpanel_control','-c',query],15)
    version=raw.strip()
    if not version:
        # Deterministic default when the row/query is unavailable; every real
        # site has a settings row (the API/migration trigger writes one).
        return '8.3'
    if version not in PHP_VERSIONS:
        raise RuntimeError('Unsupported PHP version')
    if not Path('/etc/php/'+version+'/fpm/pool.d/default.conf').is_file():
        raise RuntimeError('PHP version is not installed')
    return version

def php_hardening_apply(identifier):
    """Re-derive pool/master/slice from the DB row; never accept limits here."""
    uuid(identifier)
    command([PHP_HARDENING,'apply',identifier],120)
    return True

def php_runtime(m,user):
    # clpctl created the per-site pool and assigned its loopback port. The M1
    # hardening helper owns the rest: pool policy, one private FPM master per
    # site, the cloudpanel-<id>.slice envelope and writable storage.
    version=site_php_version(m['id'])
    pool=Path('/etc/php/'+version+'/fpm/pool.d')/(m['domain']+'.conf')
    trusted(pool)
    text=pool.read_text()
    if not re.search(r'^user\s*=\s*'+user+r'\s*$',text,re.M):
        raise RuntimeError('Pool ownership mismatch')
    if not re.search(r'^listen\s*=\s*127\.0\.0\.1:\d+\s*$',text,re.M):
        raise RuntimeError('Pool listener mismatch')
    php_hardening_apply(m['id'])

def app_port(identifier):
    """Port of the site's application, None before it has one."""
    uuid(identifier)
    query=' UNION ALL '.join("SELECT port FROM site_%s_apps a JOIN sites s ON s.id=a.site_id AND s.kind='%s' WHERE s.id='%s'"%(kind,kind,identifier)
                             for kind in ('node','python','dotnet'))
    raw=command(['/usr/sbin/runuser','-u','postgres','--','/usr/bin/psql','-X','-A','-t','-v','ON_ERROR_STOP=1',
                 '-d','cloudpanel_control','-c',query],15).strip()
    return int(raw) if raw else None

def app_setup(m):
    """Folder, port, nginx and PM2 unit of an application site; its first page
    answers. A .NET site has none: nginx says 503 until a project is there."""
    command([NODE_HELPER,'setup',m['id']],240)
    want={'200','503'} if m['kind']=='dotnet' else {'200'}
    for _ in range(60):
        try:
            code=command(['/usr/bin/curl','--silent','--insecure','--noproxy','*','--max-time','2','--output','/dev/null','--write-out','%{http_code}',
                          '--resolve',m['domain']+':443:127.0.0.1','https://'+m['domain']+'/'],4)
            if code.strip() in want:return
            time.sleep(.5)
        except Exception: time.sleep(.5)
    raise RuntimeError('Application did not answer')

def verify_health(m,identifier):
    url='https://'+m['domain']+'/index.php'
    healthy=False
    for attempt in range(30):
        try:
            response=command(['/usr/bin/curl','--silent','--show-error','--fail','--insecure','--noproxy','*','--max-time','2','--resolve',m['domain']+':443:127.0.0.1',url],4)
            healthy='<meta name="katman-site" content="'+identifier+'">' in response
        except Exception:
            healthy=False
        if healthy:break
        time.sleep(.5)
    if not healthy:raise RuntimeError('Unexpected health response')

def lock_site_account(user):
    """Lock a site account: no password login, no interactive shell.

    Idempotent. The CLI only accepts the password on argv, so the account is
    created with a fixed, public placeholder and must be locked immediately.
    """
    command(['/usr/bin/passwd','-l',user],15)
    command(['/usr/sbin/usermod','-s','/usr/sbin/nologin',user],15)


@contextmanager
def locked_site_account(user):
    """Lock on entry and re-assert the lock on every exit path."""
    lock_site_account(user)
    try:
        yield
    finally:
        # A failure in the body must not be masked by a second lock attempt.
        in_flight=sys.exc_info()[0] is not None
        try:
            lock_site_account(user)
        except Exception:
            if not in_flight:
                raise


PHP_VERSIONS_TOOL='/usr/local/sbin/cloudpanel-php-versions'
NODE_HELPER='/usr/local/sbin/cloudpanel-node'

def ensure_php_version(version):
    if os.path.exists(PHP_VERSIONS_TOOL):
        subprocess.run([PHP_VERSIONS_TOOL,'ensure',version],capture_output=True,timeout=120,check=False)

def provision(identifier):
    global STAGE
    m=manifest(identifier)
    user='ks'+UUID(identifier).hex[:18]
    port=20000+UUID(identifier).int%10000
    for directory in [BASE,JOURNALS]:
        directory.mkdir(mode=0o700 if directory==JOURNALS else 0o755,exist_ok=True); trusted(directory)
        directory.chmod(0o700 if directory==JOURNALS else 0o755)
    journal=JOURNALS/(identifier+'.json')
    STAGE='journal'
    if journal.exists() or journal.is_symlink():
        trusted(journal); state=json.loads(journal.read_text())
        if site_binding(state.get('manifest'))!=site_binding(m) or state.get('stage') not in {'configured','ready'}:
            raise RuntimeError('Ambiguous partial CLI result; manual inspection required')
    else:
        STAGE='preflight'; preflight(m,user,port)
        atomic(journal,json.dumps({'manifest':m,'stage':'creating'}))
        STAGE='cloudpanel'
        php_version=site_php_version(identifier) if m['kind']=='php' else None
        args=['/usr/bin/clpctl','site:add:php' if m['kind']=='php' else 'site:add:reverse-proxy','--domainName='+m['domain'],'--siteUser='+user,'--siteUserPassword='+LOCKED_SITE_PASSWORD]
        args+=['--phpVersion='+php_version,'--vhostTemplate=Generic'] if m['kind']=='php' else ['--reverseProxyUrl=http://127.0.0.1:'+str(port)]
        if php_version:
            # Old PHP versions are parked while unused; CloudPanel reloads the
            # shared service when it adds the pool, so start it first.
            ensure_php_version(php_version)
        command(args)
        # The CLI created the account with the fixed public placeholder. Lock it
        # before any other fallible step can leave it usable; the context below
        # re-asserts the lock at the end and on every failure path.
        lock_site_account(user)
        atomic(journal,json.dumps({'manifest':m,'stage':'created'}))
        state={'manifest':m,'stage':'created'}
    with locked_site_account(user):
        STAGE='key-mode'; harden_site_key(m['domain'])
        STAGE='account'; verify_site(m,user,port); ensure_site_ownership(m,user)
        STAGE='waf-gate'; waf_gate(m)
        STAGE='starter'
        if state['stage']=='created':
            # Mark before publication. An interruption in initialization is
            # ambiguous and requires inspection instead of overwriting data.
            atomic(journal,json.dumps({'manifest':m,'stage':'installing'}))
            if m['kind']=='php':starter_php(m,user)
            atomic(journal,json.dumps({'manifest':m,'stage':AWAITING_DEPLOYMENT}))
        if m['kind']=='php':starter_php(m,user,install=False)
        STAGE='runtime'
        verify_site(m,user,port)
        if m['kind']=='php': php_runtime(m,user)
        else: app_setup(m)
        STAGE='health'
        command(['/usr/sbin/nginx','-t'],20)
        if m['kind']=='php': verify_health(m,identifier)
        atomic(journal,json.dumps({'manifest':m,'stage':'ready'}))
        return {'status':'ready','stage':'health','tls':'self-signed','dns':'manual','runtime':m['kind']}

def destroy_manifest(identifier):
    # The API marks the row 'deleting' first; that DB state is the authorization
    # (same trust model as provisioning). UUID grammar keeps the literal safe.
    query=("SELECT json_build_object('id',s.id,'domain',s.domain,'kind',s.kind,"
           "'profile',s.profile,'owner_id',s.owner_id) FROM sites s WHERE s.id='"
           +identifier+"' AND s.state='deleting'")
    raw=command(['/usr/sbin/runuser','-u','postgres','--','/usr/bin/psql','-X','-A','-t',
                 '-v','ON_ERROR_STOP=1','-d','cloudpanel_control','-c',query],15).strip()
    if not raw:
        raise RuntimeError('Site is not marked for deletion')
    m=json.loads(raw)
    if set(m)!={'id','domain','kind','profile','owner_id'} or m['id']!=identifier:
        raise ValueError('Invalid manifest')
    d=m['domain']
    if not isinstance(d,str) or not re.fullmatch(r'[a-z0-9.-]{3,128}',d) or '..' in d:
        raise ValueError('Invalid domain')
    return m

ACCOUNT_SETTLE_SECONDS = 10
SFTP_HELPER = Path('/usr/local/sbin/cloudpanel-sftp')
TASKS_HELPER = Path('/usr/local/sbin/cloudpanel-tasks')

def account_exists(user):
    try: pwd.getpwnam(user)
    except KeyError: return False
    return True

def destroy(identifier):
    """Remove everything a provisioned site owns on this host (no archive).

    CloudPanel site (vhost, PHP pool, certificates, Linux user and
    home), site tree, release trees, provisioning journal and local-network
    state. Every step is idempotent so a failed run can simply be repeated.
    """
    global STAGE
    m=destroy_manifest(identifier)
    domain=m['domain']; user='ks'+UUID(identifier).hex[:18]
    removed=[]
    STAGE='tasks'
    if TASKS_HELPER.exists():
        # Processes of the site's user (a running command or installation, queue workers).
        for unit in ('katman-run-','katman-cmd-'):
            with contextlib.suppress(RuntimeError):
                command(['/usr/bin/systemctl','stop',unit+user+'.service'],60)
            with contextlib.suppress(RuntimeError):         # it stays listed as failed otherwise
                command(['/usr/bin/systemctl','reset-failed',unit+user+'.service'],30)
        command(['/usr/bin/systemctl','start','cloudpanel-tasks-sync.service'],180)
    if m['kind']!='php' and Path(NODE_HELPER).exists():
        command(['/usr/bin/systemctl','start','cloudpanel-node-sync.service'],180)
    STAGE='sftp'
    # The site is no longer 'ready', so the sync closes its SFTP accounts. They
    # share the site's uid and group and would keep the group from going away.
    if SFTP_HELPER.exists():
        command(['/usr/bin/systemctl','start','cloudpanel-sftp-sync.service'],120)
    STAGE='cloudpanel'
    if cp_site(domain):
        command(['/usr/local/bin/clpctl','site:delete','--force','--domainName='+domain],300)
        if cp_site(domain):
            raise RuntimeError('Site deletion did not complete')
        removed.append('cloudpanel-site')
    STAGE='account'
    # `clpctl site:delete` removes the account itself and can return while its
    # own `userdel -rf` is still running: a second userdel then races it and
    # fails on the passwd lock (seen by the smoke test 2026-12-15). Give it a
    # moment, and accept a failed userdel when the account is gone anyway.
    deadline=time.monotonic()+ACCOUNT_SETTLE_SECONDS
    while account_exists(user) and time.monotonic()<deadline:
        time.sleep(.5)
    if account_exists(user):
        try: command(['/usr/sbin/userdel','-r',user],60)
        except RuntimeError:
            if account_exists(user): raise
        removed.append('user')
    STAGE='files'
    for target in (BASE/identifier, RELEASES/identifier,
                   LOCAL_NETWORK_STATE/(identifier+'.json'),
                   RESTORE_SPOOL/'safety'/identifier, RESTORE_SPOOL/'state'/(identifier+'.json')):
        if target.is_symlink():
            target.unlink(); removed.append(str(target)); continue
        if target.is_dir():
            trusted(target.parent); shutil_rmtree(target); removed.append(str(target))
        elif target.exists():
            target.unlink(); removed.append(str(target))
    for generation in LOCAL_NETWORK_STATE.glob(identifier+'-g*'):
        if generation.is_dir() and not generation.is_symlink():
            shutil_rmtree(generation); removed.append(str(generation))
    for extension in ('.crt','.key'):
        cert=SSL_DIRECTORY/(domain+extension)
        if cert.exists() and not cert.is_symlink():
            cert.unlink(); removed.append(str(cert))
    journal=JOURNALS/(identifier+'.json')
    with contextlib.suppress(OSError):
        journal.unlink()
    STAGE='nginx'
    command(['/usr/sbin/nginx','-t'],30)
    command(['/usr/bin/systemctl','reload','nginx'],30)
    return {'status':'ok','removed':removed}

def measure_manifest(identifier):
    """Site row + its database names + mail hostnames (read-only, any state)."""
    query=("SELECT json_build_object('domain',s.domain,"
           "'databases',coalesce((SELECT json_agg(sd.name) FROM site_databases sd"
           " WHERE sd.site_id=s.id AND sd.status<>'deleted'),'[]'::json),"
           "'mail',coalesce((SELECT json_agg(d.hostname::text) FROM domains d"
           " WHERE d.site_id=s.id AND d.status<>'deleted' AND d.mail_enabled),'[]'::json))"
           " FROM sites s WHERE s.id='"+identifier+"'")
    raw=command(['/usr/sbin/runuser','-u','postgres','--','/usr/bin/psql','-X','-A','-t',
                 '-v','ON_ERROR_STOP=1','-d','cloudpanel_control','-c',query],15).strip()
    if not raw:
        raise RuntimeError('Site not found')
    m=json.loads(raw)
    host=re.compile(r'[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?')
    if not isinstance(m.get('domain'),str) or not host.fullmatch(m['domain']) or '..' in m['domain']:
        raise ValueError('Invalid domain')
    dbs=[n for n in (m.get('databases') or []) if isinstance(n,str) and re.fullmatch(r'[a-z0-9_-]{1,64}',n)]
    mail=[h for h in (m.get('mail') or []) if isinstance(h,str) and host.fullmatch(h) and '..' not in h]
    return dbs, mail

def walk_bytes(root, deadline, budget):
    """Apparent size of regular files under root; never follows symlinks."""
    total=0
    if root.is_symlink() or not root.is_dir():
        return 0
    stack=[root]
    while stack and time.monotonic()<deadline and budget[0]>0:
        current=stack.pop()
        try:
            with os.scandir(current) as entries:
                for item in entries:
                    budget[0]-=1
                    if item.is_symlink():
                        continue
                    if item.is_dir(follow_symlinks=False):
                        stack.append(Path(item.path))
                    elif item.is_file(follow_symlinks=False):
                        total+=item.stat(follow_symlinks=False).st_size
        except OSError:
            continue
    if stack:
        budget[1]=True
    return total

def measure(identifier):
    """Disk used by one site: home + runtime tree, mail, MariaDB databases.

    Read-only. Every path is derived here from the canonical site id or from
    names revalidated above; the caller supplies nothing but the UUID."""
    dbs, mail=measure_manifest(identifier)
    user='ks'+UUID(identifier).hex[:18]
    deadline=time.monotonic()+60
    budget=[500000, False]
    web=logs=backups=0
    try:
        home=Path(pwd.getpwnam(user).pw_dir)
    except KeyError:
        home=None
    if home is not None and home.parent==Path('/home'):
        # logs/ and backups/ are reported apart (Plesk pie); walk_bytes never
        # follows symlinks, so the subtraction stays within the home tree.
        logs=walk_bytes(home/'logs', deadline, budget)
        backups=walk_bytes(home/'backups', deadline, budget)
        web+=max(0, walk_bytes(home, deadline, budget)-logs-backups)
    web+=walk_bytes(BASE/identifier, deadline, budget)
    mail_bytes=sum(walk_bytes(Path('/var/vmail')/h, deadline, budget) for h in mail)
    # MariaDB stores '-' in a database directory name as '@002d'.
    db_bytes=sum(walk_bytes(Path('/home/mysql')/n.replace('-','@002d'), deadline, budget) for n in dbs)
    return {'status':'ok','web':web,'logs':logs,'backups':backups,'mail':mail_bytes,
            'databases':db_bytes,'total':web+logs+backups+mail_bytes+db_bytes,
            'truncated':bool(budget[1] or budget[0]<=0)}

def shutil_rmtree(path):
    import shutil
    shutil.rmtree(path)

def main():
    try:
        identifier=validate_args(sys.argv[1:])
        verb=sys.argv[1]
        if os.geteuid()!=0: raise RuntimeError('Root required')
        trusted(Path(__file__).absolute())
        if verb=='measure-site':
            # Read-only: no global lock, so it never blocks provisioning.
            print(json.dumps(measure(identifier)))
            return 0
        fd=os.open('/run/lock/cloudpanel-demo-control.lock',os.O_WRONLY|os.O_CREAT|os.O_NOFOLLOW,0o600)
        if os.fstat(fd).st_uid!=0: raise RuntimeError('Untrusted lock')
        with os.fdopen(fd,'w') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            if verb=='provision-site': result=provision(identifier)
            else: result=destroy(identifier)
            print(json.dumps(result))
        return 0
    except Exception:
        print(json.dumps({'status':'failed','stage':STAGE}))
        return 1

if __name__=='__main__': sys.exit(main())
