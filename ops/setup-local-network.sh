#!/usr/bin/env bash
# Administrator runs this reviewed script from the reviewed source checkout.
# This does not grant sudo access, migrate the API DB, modify Mac DNS or trust CAs.
set -euo pipefail
set +x
umask 077
[[ $(id -u) == 0 && $# == 0 ]] || { echo 'Run as root without arguments' >&2; exit 1; }
source_dir=$(cd -- "$(dirname -- "$0")/.." && pwd)
# Listener. Development keeps the private loopback 127.0.0.1:1053 (.test via
# systemd-resolved). A public authoritative host sets
#   PDNS_LOCAL_ADDRESS=<public ip> PDNS_LOCAL_PORT=53 PDNS_SOA_NS=<ns1 host>
# (bootstrap-server.sh `dns` phase). Recursion never exists: this is the
# authoritative server only, AXFR and dynamic updates stay disabled.
export PDNS_LOCAL_ADDRESS=${PDNS_LOCAL_ADDRESS:-127.0.0.1}
export PDNS_LOCAL_PORT=${PDNS_LOCAL_PORT:-1053}
export PDNS_SOA_NS=${PDNS_SOA_NS:-}
[[ $PDNS_LOCAL_ADDRESS =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ && $PDNS_LOCAL_PORT =~ ^[0-9]{2,5}$ ]] \
  || { echo 'PDNS_LOCAL_ADDRESS / PDNS_LOCAL_PORT invalid' >&2; exit 1; }
[[ -z $PDNS_SOA_NS || $PDNS_SOA_NS =~ ^[a-z0-9.-]+$ ]] || { echo 'PDNS_SOA_NS invalid' >&2; exit 1; }
# This preflight owns only a new or previously managed private installation.
# Its persistent claim lets an interrupted package install resume without unmasking
# an unrelated administrator mask. A failure deliberately leaves pdns masked.
python3 - <<'PREFLIGHT'
import os, pathlib, stat, subprocess
claim=pathlib.Path('/etc/cloudpanel-local-network-install.claim')
marker=pathlib.Path('/etc/cloudpanel-local-network/managed-v1')
def trusted_file(path,content):
    for x in [path,*path.parents]:
        s=x.lstat()
        if s.st_uid!=0 or s.st_mode&0o022 or stat.S_ISLNK(s.st_mode):raise RuntimeError('Untrusted setup claim')
    s=path.stat()
    if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or s.st_mode&0o077 or path.read_bytes()!=content:raise RuntimeError('Invalid setup claim')
ours=claim.exists()
if ours:trusted_file(claim,b'private-pdns-install-v1\n')
managed=marker.exists()
if managed:trusted_file(marker,b'local-test-only-v1\n')
state=subprocess.run(['systemctl','is-enabled','pdns.service'],capture_output=True,text=True).stdout.strip()
if state.startswith('masked') and (not ours or state!='masked'):raise RuntimeError('Preexisting PowerDNS mask refused')
installed=subprocess.run(['dpkg-query','-W','-f=${db:Status-Status}','pdns-server'],capture_output=True,text=True).stdout.strip()=='installed'
if installed and not managed and not ours:raise RuntimeError('Unmanaged PowerDNS installation refused')
overrides=pathlib.Path('/etc/systemd/system/pdns.service.d')
if overrides.exists():
    for file in overrides.iterdir():
        if file.name!='local-network.conf' or not managed:raise RuntimeError('Unmanaged PowerDNS override refused')
if not ours:
    fd=os.open(claim,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'wb') as f:f.write(b'private-pdns-install-v1\n')
PREFLIGHT
systemctl stop pdns.service || true
systemctl mask pdns.service
if ! python3 - <<'PACKAGES'
import subprocess,sys
r=subprocess.run(['dpkg-query','-W','-f=${db:Status-Status}\n','pdns-server','pdns-backend-sqlite3','sqlite3','dnsutils'],capture_output=True,text=True)
sys.exit(0 if r.returncode==0 and r.stdout.splitlines()==['installed']*4 else 1)
PACKAGES
then
  apt-get update
  apt-get install -y --no-install-recommends pdns-server pdns-backend-sqlite3 sqlite3 dnsutils
fi
python3 - <<'PY'
import os, pathlib, re, secrets, sqlite3, stat, subprocess, tempfile
os.umask(0o077)

def checked(p, directory=False):
    p=pathlib.Path(p)
    for x in [p,*p.parents]:
        s=x.lstat()
        if s.st_uid!=0 or stat.S_ISLNK(s.st_mode) or s.st_mode&0o022: raise RuntimeError('Untrusted setup path')
        if x!=p or directory:
            if not stat.S_ISDIR(s.st_mode): raise RuntimeError('Directory required')
        elif not stat.S_ISREG(s.st_mode) or s.st_nlink!=1: raise RuntimeError('Regular file required')
    return p

def directory(p,mode=0o700):
    p=pathlib.Path(p); checked(p.parent,True)
    p.mkdir(mode=mode,exist_ok=True);checked(p,True)
    if p.stat().st_mode&0o077 and mode==0o700: raise RuntimeError('Private directory required')
    p.chmod(mode)
    return p

def write(p,data,mode=0o600):
    p=pathlib.Path(p);checked(p.parent,True)
    if os.path.lexists(p):checked(p)
    fd,tmp=tempfile.mkstemp(prefix='.setup-',dir=p.parent)
    try:
        with os.fdopen(fd,'wb') as f:
            os.fchmod(f.fileno(),mode); f.write(data if isinstance(data,bytes) else data.encode());f.flush();os.fsync(f.fileno())
        os.replace(tmp,p)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)

def cmd(args,input=None):
    return subprocess.run(args,input=input,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,check=True,timeout=60,start_new_session=True).stdout

config=directory('/etc/cloudpanel-local-network',0o710)
base=directory('/var/lib/cloudpanel-local-network')
ca=directory(base/'ca')
marker=config/'managed-v1'
if marker.exists():
    if checked(marker).read_text()!='local-test-only-v1\n':raise RuntimeError('Unmanaged configuration')
else:
    if any(config.iterdir()) or any(base.iterdir()):
        # ca was just created above; an empty fresh ca directory is expected.
        if list(config.iterdir()) or list(base.iterdir())!=[ca] or list(ca.iterdir()):raise RuntimeError('Existing state requires inspection')
    write(marker,'local-test-only-v1\n')
secret=config/'api.key'
if secret.exists():raw=checked(secret).read_bytes()
else:raw=(secrets.token_hex(32)+'\n').encode();write(secret,raw)
if secret.stat().st_mode&0o077:raise RuntimeError('API secret must be private')
if not re.fullmatch(rb'[0-9a-f]{64}\n',raw):raise RuntimeError('Invalid existing API secret')
hashed=cmd(['/usr/bin/pdnsutil','hash-password'],input=raw).decode().strip()
if not hashed or '\n' in hashed:raise RuntimeError('Invalid API key hash output')
# Use an isolated config-dir instead of inheriting distro launch/backend fragments.
pdns_config=directory(config/'pdns',0o750)
soa_ns=os.environ.get('PDNS_SOA_NS','')
soa_line=('default-soa-content='+soa_ns.rstrip('.')+'. hostmaster.@ 0 10800 3600 604800 3600\n') if soa_ns else ''
write(pdns_config/'pdns.conf','''launch=gsqlite3
gsqlite3-database=/var/lib/cloudpanel-local-dns/data/control.sqlite3
local-address='''+os.environ['PDNS_LOCAL_ADDRESS']+'''
local-port='''+os.environ['PDNS_LOCAL_PORT']+'''
version-string=anonymous
'''+soa_line+'''webserver=yes
webserver-address=127.0.0.1
webserver-port=8081
webserver-allow-from=127.0.0.1/32
api=yes
api-key='''+hashed+'''
primary=no
secondary=no
dnsupdate=no
disable-axfr=yes
receiver-threads=1
distributor-threads=1
max-cache-entries=1000
max-packet-cache-entries=1000
''',0o640)
# pdns receives only the password hash. It never receives the raw API key/CA key.
import grp,pwd
pdns_user=pwd.getpwnam('pdns');pdns_gid=grp.getgrnam('pdns').gr_gid
os.chown(pdns_config,0,pdns_gid);os.chown(pdns_config/'pdns.conf',0,pdns_gid)
# Root config parent is traversable only by pdns; raw key stays 0600.
os.chown(config,0,pdns_gid);os.chmod(config,0o710)
dns_parent=directory('/var/lib/cloudpanel-local-dns',0o750)
os.chown(dns_parent,0,pdns_gid)
data=dns_parent/'data'
if not os.path.lexists(data):
    data.mkdir(mode=0o700);os.chown(data,pdns_user.pw_uid,pdns_gid)
data_stat=data.lstat()
if not stat.S_ISDIR(data_stat.st_mode) or stat.S_ISLNK(data_stat.st_mode) or data_stat.st_uid!=pdns_user.pw_uid or data_stat.st_mode&0o077:raise RuntimeError('Untrusted DNS data directory')
database=data/'control.sqlite3'
if not os.path.lexists(database):
    candidates=[pathlib.Path(x) for x in cmd(['/usr/bin/dpkg','-L','pdns-backend-sqlite3']).decode().splitlines() if x=='/usr/share/pdns-backend-sqlite3/schema/schema.sqlite3.sql']
    if len(candidates)!=1:raise RuntimeError('Inspect installed SQLite schema path')
    schema=checked(candidates[0]).read_text()
    # Build in root-owned parent, never ask root SQLite to open daemon-owned data.
    fd,tmp=tempfile.mkstemp(prefix='.database-',dir=dns_parent);os.close(fd)
    try:
        with sqlite3.connect(tmp) as connection:connection.executescript(schema)
        os.chown(tmp,pdns_user.pw_uid,pdns_gid);os.chmod(tmp,0o600)
        os.replace(tmp,database)
    finally:
        if os.path.exists(tmp):os.unlink(tmp)
else:
    s=database.lstat()
    if not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or s.st_uid!=pdns_user.pw_uid or s.st_mode&0o077:raise RuntimeError('Untrusted existing DNS database')
if not (ca/'ca.key').exists():
    write(ca/'ca.key',cmd(['/usr/bin/openssl','genpkey','-algorithm','RSA','-pkeyopt','rsa_keygen_bits:3072']))
checked(ca/'ca.key')
if (ca/'ca.key').stat().st_mode&0o077:raise RuntimeError('CA private key permissions')
if not (ca/'ca.crt').exists():
    write(ca/'ca.crt',cmd(['/usr/bin/openssl','req','-new','-x509','-key',str(ca/'ca.key'),'-days','3650','-sha256','-subj','/CN=CloudPanel VM local test CA','-addext','basicConstraints=critical,CA:TRUE,pathlen:0','-addext','keyUsage=critical,keyCertSign,cRLSign']))
checked(ca/'ca.crt')
cmd(['/usr/bin/openssl','x509','-in',str(ca/'ca.crt'),'-checkend','604800','-noout'])
if cmd(['/usr/bin/openssl','pkey','-in',str(ca/'ca.key'),'-pubout'])!=cmd(['/usr/bin/openssl','x509','-in',str(ca/'ca.crt'),'-pubkey','-noout']):raise RuntimeError('CA key mismatch')
public=pathlib.Path('/etc/cloudpanel-control/local-ca.crt');checked(public.parent,True)
write(public,(ca/'ca.crt').read_bytes(),0o644)
unit_dir=directory('/etc/systemd/system/pdns.service.d',0o755)
write(unit_dir/'local-network.conf','''[Service]
MemoryMax=128M
MemoryHigh=96M
CPUQuota=25%
TasksMax=64
ExecStart=
ExecStart=/usr/sbin/pdns_server --guardian=no --daemon=no --write-pid=no --config-dir=/etc/cloudpanel-local-network/pdns
''',0o644)
PY
install -o root -g root -m 755 "$source_dir/services/control-api/local_network_helper.py" /usr/local/sbin/cloudpanel-local-network-helper
systemctl daemon-reload
systemctl unmask pdns.service
systemctl enable --now pdns.service
systemctl restart pdns.service
rm -- /etc/cloudpanel-local-network-install.claim
printf 'PowerDNS (authoritative only) installed on %s:%s.\n' "$PDNS_LOCAL_ADDRESS" "$PDNS_LOCAL_PORT"
