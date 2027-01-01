#!/usr/bin/python3 -I
"""Root-only local DNS/TLS reconciler. Accepts a fixed operation and UUID only.

No imports from app/project source. Paths, addresses, records and extensions are
fixed here. Install this reviewed file root-owned before authorizing sudo.
"""
from contextlib import contextmanager
import fcntl
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import sqlite3
import ssl
import stat
import subprocess
import sys
import time
from uuid import UUID

BASE = Path('/var/lib/cloudpanel-local-network')
CA = BASE / 'ca'
PUBLIC_CA = Path('/etc/cloudpanel-control/local-ca.crt')
SECRET = Path('/etc/cloudpanel-local-network/api.key')
REVIEWED = Path('/etc/cloudpanel-local-network/certificate-cli-reviewed')
PROVISION = Path('/var/lib/cloudpanel-site-journals')
CPDB = '/home/clp/htdocs/app/data/db.sq3'
VM_IP = '10.20.55.12'
ENV = {'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LANG':'C.UTF-8','HOME':'/root'}
STAGE = 'validation'
HEALTH_PATHS = {'php':'/index.php','node':'/','python':'/','dotnet':'/'}
SSL_DIRECTORY = Path('/etc/nginx/ssl-certificates')
PROOF = {'dns_verified':False,'previous_tls_verified':False,'previous_fingerprint':None}


def canonical_uuid(value):
    if not isinstance(value, str) or str(UUID(value)) != value:
        raise ValueError('Canonical UUID required')
    return value


def domain(value):
    if not isinstance(value, str) or len(value) > 128 or not value.endswith('.test'):
        raise ValueError('Local test domain required')
    labels = value.split('.')
    if len(labels) < 2 or any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', x) for x in labels):
        raise ValueError('Invalid canonical domain')
    if labels[0] in {'www','mail','smtp','ftp','panel','admin','localhost'} or value in {'php.demo.test','node.demo.test','python.demo.test','dotnet.demo.test'}:
        raise ValueError('Reserved domain')
    return value


# Application ceiling per site (migration 065), same rule as site_helper:
# NULL columns keep the profile default.
CONTAINER_DEFAULTS = {'micro': (128, 250), 'small': (256, 500)}
CONTAINER_KEYS = ('container_ram_mb', 'container_cpu_millis')


def container_limits(m):
    ram, cpu = CONTAINER_DEFAULTS['small' if m.get('profile') == 'small' else 'micro']
    ram = m.get('container_ram_mb') or ram
    cpu = m.get('container_cpu_millis') or cpu
    if type(ram) is not int or not 64 <= ram <= 4096 or type(cpu) is not int or not 100 <= cpu <= 4000:
        raise ValueError('Invalid container limits')
    return ram, cpu


def site_binding(m):
    """Identity part of a manifest (site_helper.site_binding): a plan change
    rewrites the limits, never the identity a journal is bound to."""
    return {k:v for k,v in m.items() if k not in CONTAINER_KEYS} if isinstance(m,dict) else None


def validate_manifest(m, identifier):
    base = {'id','domain','owner_id','kind','profile','generation'}
    if set(m) not in (base, base | set(CONTAINER_KEYS)) or m['id'] != canonical_uuid(identifier):
        raise ValueError('Invalid manifest')
    canonical_uuid(m['owner_id']); domain(m['domain'])
    if m['kind'] not in {'php','node','python','dotnet'} or m['profile'] not in {'micro','small'}:
        raise ValueError('Invalid runtime')
    if type(m['generation']) is not int or not 1 <= m['generation'] <= 1000000:
        raise ValueError('Invalid certificate generation')
    container_limits(m)
    return m


def trusted(path, private=False, directory=False):
    """Reject special files, symlinks and writable/non-root ancestors before IO."""
    path = Path(path)
    for current in [path, *path.parents]:
        s = current.lstat()
        if s.st_uid != 0 or s.st_mode & 0o022 or stat.S_ISLNK(s.st_mode):
            raise RuntimeError('Untrusted path')
        if current != path or directory:
            if not stat.S_ISDIR(s.st_mode): raise RuntimeError('Directory required')
        elif not stat.S_ISREG(s.st_mode) or s.st_nlink != 1:
            raise RuntimeError('Single regular file required')
    if private and path.stat().st_mode & 0o077:
        raise RuntimeError('Private permissions required')
    return path


def read(path, private=True):
    path = trusted(path, private)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as f:
        s = os.fstat(f.fileno())
        if not stat.S_ISREG(s.st_mode) or s.st_uid != 0 or s.st_nlink != 1 or s.st_mode & (0o077 if private else 0o022):
            raise RuntimeError('Untrusted opened file')
        if s.st_size > 1024 * 1024: raise RuntimeError('File too large')
        return f.read()


def mkdir(path):
    trusted(path.parent, directory=True)
    path.mkdir(mode=0o700, exist_ok=True)
    trusted(path, private=True, directory=True)


def atomic(path, data, private=True):
    trusted(path.parent, private=private, directory=True)
    if os.path.lexists(path): trusted(path, private=private)
    tmp = path.parent / ('.tmp-' + secrets.token_hex(12))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600 if private else 0o644)
    try:
        with os.fdopen(fd, 'wb') as f:
            f.write(data if isinstance(data, bytes) else data.encode()); f.flush(); os.fsync(f.fileno())
        os.replace(tmp, path)
        dfd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try: os.fsync(dfd)
        finally: os.close(dfd)
    finally:
        if tmp.exists(): tmp.unlink()


def command(args, timeout=30):
    process = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, env=ENV, cwd='/', start_new_session=True)
    try: output, _ = process.communicate(timeout=timeout)
    except BaseException:
        os.killpg(process.pid, signal.SIGKILL); process.communicate(); raise
    if process.returncode: raise RuntimeError('Fixed command failed')
    return output


def manifest(identifier):
    canonical_uuid(identifier)
    query = ("SELECT json_build_object('id',s.id,'domain',s.domain,'owner_id',s.owner_id,'kind',s.kind,'profile',s.profile,'generation',n.desired_generation,'container_ram_mb',s.container_ram_mb,'container_cpu_millis',s.container_cpu_millis) "
             "FROM sites s JOIN site_network n ON n.site_id=s.id JOIN users u ON u.id=s.owner_id LEFT JOIN users r ON r.id=u.reseller_id "
             "WHERE s.id='" + identifier + "' AND s.state='ready' AND n.mode='local_test' AND u.enabled AND (u.reseller_id IS NULL OR r.enabled) AND u.role='customer'")
    raw = command(['/usr/sbin/runuser','-u','postgres','--','/usr/bin/psql','-X','-A','-t','-v','ON_ERROR_STOP=1','-d','cloudpanel_control','-c',query],15)
    return validate_manifest(json.loads(raw), identifier)


def verify_site(m, recovering=False):
    expected = {k:v for k,v in m.items() if k != 'generation'}
    journal = json.loads(read(PROVISION / (m['id'] + '.json')))
    if site_binding(journal.get('manifest')) != site_binding(expected):
        raise RuntimeError('Provision ownership mismatch')
    if journal.get('stage') not in {'ready','deployed'}:
        raise RuntimeError('Provision ownership mismatch')
    user = 'ks' + UUID(m['id']).hex[:18]
    with sqlite3.connect('file:' + CPDB + '?mode=ro', uri=True) as db:
        rows = db.execute('SELECT domain_name,user,root_directory,type FROM site WHERE domain_name IN (?,?)', (m['domain'],'www.'+m['domain'])).fetchall()
    if rows != [(m['domain'],user,m['domain'],'php' if m['kind']=='php' else 'reverse-proxy')]:
        raise RuntimeError('CloudPanel ownership mismatch')
    vhost = trusted(Path('/etc/nginx/sites-enabled') / (m['domain'] + '.conf'))
    text = vhost.read_text()
    if '/home/' + user + '/' not in text: raise RuntimeError('Vhost ownership mismatch')
    # A working directory (cloudpanel-web-rules) is a folder inside the expected root.
    plain=re.sub(r'(?m)^([ \t]*root[ \t]+[^;\s]+?)(/[^;\s]+);[ \t]*# katman-workdir \2[ \t]*$',r'\1;',text)
    roots=re.findall(r'^\s*root\s+([^;]+);',plain,re.M)
    active_directory=Path('/opt/cloudpanel-sites')/m['id']
    release_config=None
    expected_root='/home/'+user+'/htdocs/'+m['domain']
    if journal['stage']=='deployed':
        release_base=Path('/opt/cloudpanel-releases')/m['id']
        release_state=json.loads(read(release_base/'state.json'))
        active=canonical_uuid(release_state.get('active'))
        release=release_state.get('releases',{}).get(active)
        if not isinstance(release,dict) or not isinstance(release.get('config'),dict):
            raise RuntimeError('Active release ownership mismatch')
        active_directory=release_base/active
        trusted(active_directory,directory=True)
        if release_state.get('pending'): raise RuntimeError('Release activation is incomplete')
        expected_root=str(active_directory)
        release_config=release['config']
        health_path=release['config'].get('health_path')
        if not isinstance(health_path,str) or not re.fullmatch(r'/[A-Za-z0-9/_.-]{0,100}',health_path):
            raise RuntimeError('Invalid protected release health path')
    else:
        health_path=HEALTH_PATHS[m['kind']]
    allowed_roots={expected_root}
    if recovering: allowed_roots.add('/home/'+user+'/htdocs/'+m['domain'])
    if m['kind']=='php' and (not roots or any(root not in allowed_roots for root in roots)):
        raise RuntimeError('Application document root drift')
    if m['kind']=='php' and journal['stage']=='deployed' and not recovering:
        if 'location ~ /\\.(?!well-known(?:/|$)) { deny all; }' not in text:
            raise RuntimeError('Release dotfile guard missing')
    # An unmanaged extra vhost alias must not receive a certificate or DNS record.
    config = command(['/usr/sbin/nginx','-T'],20).decode()
    for name in (m['domain'], 'www.'+m['domain']):
        count = sum(name in group.split() for group in re.findall(r'\bserver_name\s+([^;]+);',config))
        owned_count=sum(name in group.split() for group in re.findall(r'\bserver_name\s+([^;]+);',text))
        if owned_count<1 or count!=owned_count:raise RuntimeError('Alias ownership conflict')
    return health_path


def activation_identity(m):
    provision=json.loads(read(PROVISION/(m['id']+'.json')))
    active=None
    if provision.get('stage')=='deployed':
        release=json.loads(read(Path('/opt/cloudpanel-releases')/m['id']/'state.json'))
        if release.get('pending'):raise RuntimeError('Release switch pending')
        active=canonical_uuid(release.get('active'))
    return {'site':m['id'],'active_release':active}


def overlaps(a, b):
    a, b = a.rstrip('.'), b.rstrip('.')
    return a == b or a.endswith('.'+b) or b.endswith('.'+a)


class PowerDNS:
    def __init__(self):
        self.key = read(SECRET).decode().strip()
        if not re.fullmatch(r'[0-9a-f]{64}', self.key): raise RuntimeError('Invalid API key')

    def request(self, method, suffix, body=None):
        # http.client connects directly; environment HTTP proxies are never used.
        connection = http.client.HTTPConnection('127.0.0.1',8081,timeout=5)
        try:
            payload = None if body is None else json.dumps(body).encode()
            connection.request(method, '/api/v1/servers/localhost/zones'+suffix, payload,
                               {'X-API-Key':self.key,'Content-Type':'application/json'})
            response = connection.getresponse()
            raw = response.read(1024*1024+1)
            if len(raw)>1024*1024 or response.status not in {200,201,204}: raise RuntimeError('DNS API failed')
            return json.loads(raw) if raw else None
        finally: connection.close()


def rrsets(m):
    d = m['domain']+'.'
    def rr(name, kind, content):
        return {'name':name,'type':kind,'ttl':60,'records':[{'content':content,'disabled':False}]}
    return [rr(d,'SOA','ns.'+d+' hostmaster.'+d+' 1 3600 600 86400 60'),
            rr(d,'NS','ns.'+d), rr(d,'A',VM_IP), rr('www.'+d,'CNAME',d), rr('ns.'+d,'A','127.0.0.1')]


def zone_matches(zone, m):
    if zone.get('account') != m['id'] or zone.get('kind') != 'Native' or zone.get('dnssec',False): return False
    def canonical(items):
        result = {}
        for rr in items:
            values=[]
            for r in rr.get('records',[]):
                if r.get('disabled',False): return None
                content=r['content']
                if rr['type']=='SOA':
                    parts=content.split()
                    if len(parts)!=7: return None
                    parts[2]='SERIAL'; content=' '.join(parts)
                values.append(content)
            key=(rr['name'],rr['type'])
            if key in result: return None
            result[key]=(rr['ttl'],sorted(values))
        return result
    return canonical(zone.get('rrsets',[])) == canonical(rrsets(m))


def reconcile_dns(api, m, state, save):
    zones = api.request('GET','')
    current = None
    for z in zones:
        if overlaps(z['name'], m['domain']):
            if z['name'] != m['domain']+'.': raise RuntimeError('Ancestor or child zone conflict')
            current = z
    if current:
        if state['stage'] == 'validated': raise RuntimeError('Unmanaged existing zone')
        zone = api.request('GET','/'+m['domain']+'.')
        if not zone_matches(zone,m): raise RuntimeError('Zone ownership or content drift')
    else:
        if state['stage'] not in {'validated','zone_creating'}: raise RuntimeError('Owned zone disappeared')
        state['stage']='zone_creating'; save()
        api.request('POST','',{'name':m['domain']+'.','kind':'Native','account':m['id'],
                             'masters':[],'nameservers':[],'rrsets':rrsets(m),'dnssec':False})
        if not zone_matches(api.request('GET','/'+m['domain']+'.'),m): raise RuntimeError('Zone verification failed')
    # Real authoritative UDP and TCP checks, bypassing local resolver configuration.
    for extra in ([],['+tcp']):
        answer = command(['/usr/bin/dig','@127.0.0.1','-p','1053',m['domain'],'A','+norecurse','+short',*extra],10).decode().strip()
        if answer != VM_IP: raise RuntimeError('Authoritative DNS verification failed')
    if state['stage'] in {'validated','zone_creating'}: state['stage']='dns_verified'; save()


def fingerprint(pem):
    return hashlib.sha256(ssl.PEM_cert_to_DER_cert(pem.decode())).hexdigest()


def served_fingerprint(d):
    context = ssl.create_default_context(cafile=str(CA/'ca.crt'))
    with socket.create_connection(('127.0.0.1',443),timeout=5) as tcp:
        with context.wrap_socket(tcp,server_hostname=d) as tls:
            return hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest()


def unverified_served_fingerprint(d):
    context=ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT);context.check_hostname=False;context.verify_mode=ssl.CERT_NONE
    with socket.create_connection(('127.0.0.1',443),timeout=5) as tcp:
        with context.wrap_socket(tcp,server_hostname=d) as tls:
            return hashlib.sha256(tls.getpeercert(binary_form=True)).hexdigest()


def wait_fingerprint(d,expected,verified=True):
    # systemctl reload acknowledges a signal before new nginx workers take over.
    # Verify fresh connections with a bounded retry budget, never accept old SNI.
    getter=served_fingerprint if verified else unverified_served_fingerprint
    for attempt in range(30):
        try:
            if getter(d)==expected:return
        except (OSError,ssl.SSLError):pass
        if attempt<29:time.sleep(.2)
    raise RuntimeError('Served certificate mismatch after reload')


def certificate(m, directory):
    mkdir(directory)
    leaf, key = directory/'leaf.crt', directory/'leaf.key'
    if leaf.exists():
        read(key); read(leaf)
    else:
        # A dedicated unfinished generation is never active. Resume only generated,
        # protected files; no app-controlled paths or symlink traversal is possible.
        if not key.exists():
            atomic(key, command(['/usr/bin/openssl','genpkey','-algorithm','RSA','-pkeyopt','rsa_keygen_bits:2048']))
        else: read(key)
        atomic(directory/'leaf.csr', command(['/usr/bin/openssl','req','-new','-key',str(key),'-subj','/CN='+m['domain']]))
        atomic(directory/'extensions.cnf', 'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature,keyEncipherment\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:'+m['domain']+',DNS:www.'+m['domain']+'\n')
        atomic(leaf, command(['/usr/bin/openssl','x509','-req','-in',str(directory/'leaf.csr'),'-CA',str(CA/'ca.crt'),'-CAkey',str(CA/'ca.key'),'-set_serial','0x'+secrets.token_hex(16),'-days','90','-sha256','-extfile',str(directory/'extensions.cnf')]))
    for name in (m['domain'],'www.'+m['domain']):
        command(['/usr/bin/openssl','verify','-CAfile',str(CA/'ca.crt'),'-purpose','sslserver','-verify_hostname',name,str(leaf)])
    pubkey = command(['/usr/bin/openssl','pkey','-in',str(key),'-pubout'])
    if pubkey != command(['/usr/bin/openssl','x509','-in',str(leaf),'-pubkey','-noout']): raise RuntimeError('Leaf key mismatch')
    if command(['/usr/bin/openssl','x509','-in',str(leaf),'-ext','subjectAltName','-noout']).decode().splitlines()[1].strip() != 'DNS:'+m['domain']+', DNS:www.'+m['domain']:
        raise RuntimeError('Unexpected SANs')
    constraints=command(['/usr/bin/openssl','x509','-in',str(leaf),'-ext','basicConstraints','-noout']).decode()
    eku=command(['/usr/bin/openssl','x509','-in',str(leaf),'-ext','extendedKeyUsage','-noout']).decode()
    if 'CA:FALSE' not in constraints or eku.splitlines()[1].strip()!='TLS Web Server Authentication':
        raise RuntimeError('Invalid leaf constraints')
    return leaf, key, fingerprint(read(leaf))


def tls_paths(m, text, allow_missing=False):
    """Only exact CloudPanel-managed filenames beneath root-controlled ancestry."""
    paths=[]
    for directive,suffix in [(b'ssl_certificate_key','key'),(b'ssl_certificate','crt')]:
        values=re.findall(rb'(?m)^\s*'+directive+rb'\s+([^;]+);',text)
        expected=SSL_DIRECTORY/(m['domain']+'.'+suffix)
        if not values or set(values)!={str(expected).encode()}:raise RuntimeError('Unexpected managed TLS path')
        trusted(expected.parent,directory=True)
        if os.path.lexists(expected):trusted(expected)
        elif not allow_missing:raise RuntimeError('Managed TLS file is missing')
        paths.append(expected)
    return paths


def harden_imported_key(m,allow_missing=False,reseal=False):
    vhost=Path('/etc/nginx/sites-enabled')/(m['domain']+'.conf')
    key,cert=tls_paths(m,read(vhost,private=False),allow_missing=allow_missing)
    if not os.path.lexists(key):return key,cert
    fd=os.open(key,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    try:
        info=os.fstat(fd)
        if info.st_uid!=0 or not stat.S_ISREG(info.st_mode) or info.st_nlink!=1:raise RuntimeError('Imported key ownership')
        os.fchmod(fd,0o600)
    finally:os.close(fd)
    raw=read(key)
    if reseal:
        # Revoke previously held descriptors from the inode CloudPanel will
        # overwrite. Old open FDs retain old bytes, never the next private key.
        atomic(key,raw)
    return key,cert


def imported_key(m, leaf):
    key,cert=harden_imported_key(m)
    expected=command(['/usr/bin/openssl','x509','-in',str(leaf),'-pubkey','-noout'])
    if command(['/usr/bin/openssl','pkey','-in',str(key),'-pubout'])!=expected:raise RuntimeError('Imported key mismatch')
    return key,cert


@contextmanager
def private_ssl_directory():
    # CloudPanel may replace a key with its own mode. Block tenant traversal for
    # the entire import, then harden the exact imported key before restoring the
    # original parent mode. A killed helper leaves a safe root-only directory.
    trusted(SSL_DIRECTORY,directory=True)
    fd=os.open(SSL_DIRECTORY,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    original=stat.S_IMODE(os.fstat(fd).st_mode)
    os.fchmod(fd,0o700)
    try:
        yield
    except BaseException:
        # Fail closed: recovery can still read via root; tenant traversal remains blocked.
        raise
    else:os.fchmod(fd,original)
    finally:os.close(fd)


def _install_certificate(m, leaf, key):
    """Preserve every non-TLS directive, including deployment dotfile guards."""
    vhost=Path('/etc/nginx/sites-enabled')/(m['domain']+'.conf')
    original=read(vhost,private=False)
    command(['/usr/bin/clpctl','site:install:certificate','--domainName='+m['domain'],'--privateKey='+str(key),'--certificate='+str(leaf)],120)
    imported=read(vhost,private=False)
    # Transplant only imported TLS directives into captured owned configuration.
    # This retains routing, fastcgi policy, exact PHP root and dotfile guards even
    # when CloudPanel renders a template from its original site record.
    patched=original
    for directive in (b'ssl_certificate_key',b'ssl_certificate'):
        pattern=rb'(?m)^(\s*'+directive+rb'\s+)[^;]+;'
        values=re.findall(rb'(?m)^\s*'+directive+rb'\s+([^;]+);',imported)
        if not values or len(set(values))!=1 or not re.search(pattern,original):
            raise RuntimeError('Certificate import directives missing')
        patched=re.sub(pattern,lambda match:match[1]+values[0]+b';',patched)
    tls_paths(m,patched)
    if patched!=imported:atomic(vhost,patched,private=False)
    imported_key(m,leaf)
    command(['/usr/sbin/nginx','-t'],20)
    command(['/usr/bin/systemctl','reload','nginx'],30)


def install_certificate(m,leaf,key):
    with private_ssl_directory():
        # A previous failed import may have an inconsistent or missing current
        # pair. Harden only present exact destinations; known snapshot/candidate
        # material is independently validated before replacing those files.
        harden_imported_key(m,allow_missing=True,reseal=True)
        try:_install_certificate(m,leaf,key)
        finally:harden_imported_key(m,allow_missing=True,reseal=True)


def snapshot_certificate(m, directory, refresh=False):
    metadata=directory/'previous.json'
    identity=activation_identity(m)
    if os.path.lexists(metadata):
        if json.loads(read(metadata))==identity:
            for name in ['previous.key','previous.crt','previous.vhost']:read(directory/name)
            return
        if not refresh:raise RuntimeError('Certificate snapshot belongs to an older application activation')
        verify_site(m)
        # No import/rollback is pending, and current activation was reverified.
        # Invalidate the old snapshot before replacing its protected components.
        trusted(metadata,private=True);metadata.unlink()
    vhost=read(Path('/etc/nginx/sites-enabled')/(m['domain']+'.conf'),private=False)
    key,cert=imported_key(m,tls_paths(m,vhost)[1])
    atomic(directory/'previous.key',read(key,private=False))
    atomic(directory/'previous.crt',read(cert,private=False))
    atomic(directory/'previous.vhost',vhost)
    atomic(metadata,json.dumps(identity))


def restore_certificate(m,directory):
    if json.loads(read(directory/'previous.json'))!=activation_identity(m):
        raise RuntimeError('Refuse stale application snapshot restoration')
    old_vhost=read(directory/'previous.vhost')
    tls_paths(m,old_vhost,allow_missing=True)
    old_key,old_cert=directory/'previous.key',directory/'previous.crt'
    read(old_key);read(old_cert)
    if command(['/usr/bin/openssl','pkey','-in',str(old_key),'-pubout'])!=command(['/usr/bin/openssl','x509','-in',str(old_cert),'-pubkey','-noout']):raise RuntimeError('Previous snapshot key mismatch')
    install_certificate(m,old_cert,old_key)
    atomic(Path('/etc/nginx/sites-enabled')/(m['domain']+'.conf'),old_vhost,private=False)
    imported_key(m,old_cert)
    command(['/usr/sbin/nginx','-t'],20)
    command(['/usr/bin/systemctl','reload','nginx'],30)
    verify_site(m)
    expected=fingerprint(read(old_cert))
    # Old generation may be CloudPanel self-signed. Verify its exact bytes via SNI
    # during rollback; public CA validity is checked for new candidates separately.
    wait_fingerprint(m['domain'],expected,verified=False)
    PROOF['previous_fingerprint']=expected
    try:
        PROOF['previous_tls_verified']=all(served_fingerprint(name)==expected for name in (m['domain'],'www.'+m['domain']))
    except (OSError,ssl.SSLError):PROOF['previous_tls_verified']=False


def health_probe(d, health_path):
    """The only HTTP check: local CA trust, loopback resolution, no proxy."""
    return command(['/usr/bin/curl','--silent','--show-error','--noproxy','*','--cacert',str(CA/'ca.crt'),'--max-time','10','--output','/dev/null','--write-out','%{http_code}','--resolve',d+':443:127.0.0.1','https://'+d+health_path],15).decode().strip()


def post_configure_health(m, health_path):
    # An application its owner stopped (a new .NET site too) answers 503 from nginx.
    if health_probe(m['domain'],health_path) not in ({'200'} if m['kind']=='php' else {'200','503'}):raise RuntimeError('Application health is not HTTP 200')
    return 'healthy'


def configure(identifier):
    global STAGE
    m=manifest(identifier)
    read(CA/'ca.key');read(CA/'ca.crt')
    if read(REVIEWED).strip()!=b'file-path-options-reviewed-v1':raise RuntimeError('Certificate CLI not reviewed')
    trusted(BASE,private=True,directory=True)
    path=BASE/(identifier+'.json');binding={k:v for k,v in m.items() if k!='generation'}
    if os.path.lexists(path):
        state=json.loads(read(path))
        if site_binding(state.get('manifest'))!=site_binding(binding) or state.get('stage') not in {'validated','zone_creating','dns_verified','certificate_generated','certificate_installing','rollback_pending','ready'}:
            raise RuntimeError('Journal ownership mismatch')
        if type(state.get('generation')) is not int or state['generation']>m['generation']:raise RuntimeError('Generation rollback refused')
        if state['generation']<m['generation']:
            if state['stage']!='ready':raise RuntimeError('Finish current generation first')
            state={**state,'generation':m['generation'],'stage':'dns_verified'}
    else:state={'manifest':binding,'generation':m['generation'],'stage':'validated'}
    def save():atomic(path,json.dumps(state,sort_keys=True))
    directory=BASE/(identifier+'-g'+str(m['generation']))
    recovering=state['stage'] in {'certificate_installing','rollback_pending'}
    health_path=verify_site(m,recovering=recovering)
    if recovering:
        # First restore the pre-import working generation. Snapshot activation is
        # independently rebound before any vhost rewrite, rejecting stale restores.
        STAGE='rollback';restore_certificate(m,directory)
        state['stage']='certificate_generated';save()
    save();STAGE='dns';reconcile_dns(PowerDNS(),m,state,save);PROOF['dns_verified']=True
    STAGE='certificate';leaf,key,expected=certificate(m,directory)
    if state.get('fingerprint') and state['stage'] in {'certificate_generated','ready'} and state['fingerprint']!=expected:
        raise RuntimeError('Certificate generation drift')
    state['fingerprint']=expected
    if state['stage']=='dns_verified':state['stage']='certificate_generated';save()
    try:
        try:active=served_fingerprint(m['domain'])==expected
        except (OSError,ssl.SSLError):active=False
        if not active:
            if state['stage']=='ready':raise RuntimeError('Installed certificate drift')
            verify_site(m)
            snapshot_certificate(m,directory,refresh=state['stage']=='certificate_generated')
            STAGE='certificate_install';state['stage']='certificate_installing';save()
            install_certificate(m,leaf,key)
        STAGE='tls_verify';imported_key(m,leaf)
        for name in (m['domain'],'www.'+m['domain']):
            wait_fingerprint(name,expected)
        verify_site(m)
        readiness=post_configure_health(m,health_path)
    except BaseException:
        if state['stage']=='certificate_installing':
            state['stage']='rollback_pending';save();STAGE='rollback'
            restore_certificate(m,directory)
            state['stage']='certificate_generated';save()
        raise
    state['stage']='ready';save()
    return {'status':'ready','dns':'local_test','tls':'local_ca','fingerprint':expected,'generation':m['generation'],'readiness':readiness,
            'expires':command(['/usr/bin/openssl','x509','-in',str(leaf),'-noout','-enddate']).decode().strip().removeprefix('notAfter=')}


def main():
    os.umask(0o077)
    try:
        if len(sys.argv)!=3 or sys.argv[1]!='configure-local-network': raise ValueError('Unsupported operation')
        identifier=canonical_uuid(sys.argv[2])
        if os.geteuid()!=0: raise RuntimeError('Root required')
        trusted(Path(__file__).absolute())
        lockpath=Path('/run/lock/cloudpanel-demo-control.lock')
        trusted(lockpath.parent.parent,directory=True)
        parent=lockpath.parent.lstat()
        # Ubuntu /run/lock is root-owned1777. Sticky semantics prevent tenants
        # replacing the shared root-owned lock; retain no-follow + FD checks.
        if parent.st_uid!=0 or not stat.S_ISDIR(parent.st_mode) or (parent.st_mode&0o022 and not parent.st_mode&stat.S_ISVTX):raise RuntimeError('Untrusted shared lock directory')
        fd=os.open(lockpath,os.O_WRONLY|os.O_CREAT|os.O_NOFOLLOW|os.O_NONBLOCK,0o600)
        with os.fdopen(fd,'w') as lock:
            s=os.fstat(lock.fileno())
            if s.st_uid!=0 or not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or s.st_mode & 0o077: raise RuntimeError('Untrusted lock')
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            print(json.dumps(configure(identifier)))
        return 0
    except Exception:
        print(json.dumps({'status':'failed','stage':STAGE,**PROOF})); return 1


if __name__=='__main__': sys.exit(main())
