#!/usr/bin/python3 -I
"""Root release adapter: exact UUID → DB manifest → sealed snapshot → sandbox → switch.
No archive extraction, project execution, shell interpolation or tenant paths as root.
"""
import fcntl
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import pwd
import re
import shutil
import stat
import sys
import time
from uuid import UUID

API=Path('/opt/cloudpanel-control/api')
# Both modules are root-owned installation artifacts; API cannot write here.
for module in ['site_helper','deployment']:
    location=API/(module+'.py')
    for candidate in [location,*location.parents]:
        info=candidate.lstat()
        if stat.S_ISLNK(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022:raise RuntimeError('Untrusted helper module')
    spec=importlib.util.spec_from_file_location(module,location)
    loaded=importlib.util.module_from_spec(spec);spec.loader.exec_module(loaded)
    globals()[module]=loaded
s=site_helper;d=deployment
ROOT=Path('/opt/cloudpanel-releases')
SPOOL=Path('/var/lib/cloudpanel-control/sources')
STAGE='manifest'
SITE_ID=None


def safe_remove(directory):
    if not directory.exists():return
    s.trusted(directory)
    for parent,dirs,files in os.walk(directory,followlinks=False):
        for name in dirs+files:
            p=Path(parent)/name;s.trusted(p)
            info=p.lstat()
            if not (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)) or (stat.S_ISREG(info.st_mode) and info.st_nlink!=1):raise RuntimeError('Refuse changed retained files')
    shutil.rmtree(directory)


def config_policy(c,kind):
    fields={'repository','branch','build','install','start','health_path','upload_digest'}
    if not isinstance(c,dict) or not {'repository','branch','build','install','start','health_path'}<=set(c) or set(c)-fields:raise ValueError('Invalid config')
    if type(c['build']) is not bool or type(c['install']) is not bool or c['start'] not in {'server','npm'} or not re.fullmatch(r'/[A-Za-z0-9/_.-]{0,100}',c['health_path']):raise ValueError('Invalid runtime options')
    # These applications have no releases: cloudpanel-node runs them in their folder.
    if kind!='php':raise ValueError('Runs natively')
    if c['build'] or c['install'] or c['start']!='server':raise ValueError('PHP prebuilt only')
    if c['repository'] is not None:d.github_repo(c['repository'])
    d.branch_ref(c['branch'])
    return c


def manifest(identifier):
    s.uuid(identifier)
    query="SELECT json_build_object('release',r.id,'source',r.source,'digest',r.source_digest,'config',r.config,'target',r.target_id,'site',json_build_object('id',s.id,'domain',s.domain,'kind',s.kind,'profile',s.profile,'owner_id',s.owner_id,'container_ram_mb',s.container_ram_mb,'container_cpu_millis',s.container_cpu_millis)) FROM releases r JOIN sites s ON s.id=r.site_id JOIN users u ON u.id=s.owner_id LEFT JOIN users p ON p.id=u.reseller_id WHERE r.id='"+identifier+"' AND r.state='running' AND s.state='ready' AND u.enabled AND (u.reseller_id IS NULL OR p.enabled) AND u.role='customer'"
    m=json.loads(s.command(['/usr/sbin/runuser','-u','postgres','--','/usr/bin/psql','-X','-A','-t','-v','ON_ERROR_STOP=1','-d','cloudpanel_control','-c',query],15))
    if set(m)!={'release','source','digest','config','target','site'} or m['release']!=identifier or m['source'] not in {'zip','github','rollback'}:raise ValueError('Invalid manifest')
    s.validate_manifest(m['site'],m['site']['id'])
    m['config']=config_policy(json.loads(m['config']),m['site']['kind'])
    if m['source']=='rollback':s.uuid(m['target'])
    elif not re.fullmatch(r'[a-f0-9]{64}',m['digest'] or ''):raise ValueError('Source digest required')
    return m


def snapshot(m):
    path=SPOOL/(m['release']+'.json')
    # Open once: API-owned pathname never used again after snapshot validation.
    fd=os.open(path,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW)
    with os.fdopen(fd,'rb') as source:
        info=os.fstat(source.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=pwd.getpwnam('controlapi').pw_uid or info.st_nlink!=1 or info.st_size>d.MAX_ARTIFACT:raise RuntimeError('Invalid source file')
        raw=source.read(d.MAX_ARTIFACT+1)
    if hashlib.sha256(raw).hexdigest()!=m['digest']:raise RuntimeError('Source changed')
    return d.unpack_artifact(raw)


def seal(directory,entries):
    directory.mkdir(mode=0o755,exist_ok=False);s.trusted(directory)
    for name,data in entries:
        components=d.safe_path(name)
        parent=directory
        for component in components[:-1]:
            parent=parent/component
            parent.mkdir(mode=0o755,exist_ok=True);s.trusted(parent)
        fd=os.open(parent/components[-1],os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o644)
        with os.fdopen(fd,'wb') as f:f.write(data);f.flush();os.fsync(f.fileno())
        if '/.bin/' in '/'+name:os.chmod(parent/components[-1],0o755)


def health(m):
    domain=m['site']['domain'];url='https://'+domain+m['config']['health_path']
    for _ in range(15):
        try:
            code=s.command(['/usr/bin/curl','--silent','--insecure','--noproxy','*','--max-time','2','--output','/dev/null','--write-out','%{http_code}',
                '--resolve',domain+':443:127.0.0.1',url],4)
            if code=='200':return
        except Exception:pass
        time.sleep(.3)
    raise RuntimeError('Readiness failed')


def php_text(m,directory,user):
    vhost=Path('/etc/nginx/sites-enabled')/(m['site']['domain']+'.conf');s.trusted(vhost)
    original=vhost.read_text()
    # The site's working directory (cloudpanel-web-rules, e.g. /public) is kept.
    workdir=re.compile(r'(?m)^([ \t]*root[ \t]+[^;\s]+?)(/[^;\s]+);[ \t]*# katman-workdir \2[ \t]*$')
    found=workdir.search(original);plain=workdir.sub(r'\1;',original)
    served=str(directory)+(found[2] if found else '')
    if found and not Path(served).is_dir():raise RuntimeError('Release has no working directory '+found[2])
    matches=re.findall(r'(?m)^\s*root\s+([^;]+);',plain)
    allowed=['/home/'+user+'/htdocs/'+m['site']['domain'],str(ROOT/m['site']['id'])+'/']
    if not matches or any(not (x==allowed[0] or x.startswith(allowed[1])) for x in matches):raise RuntimeError('Unexpected document root')
    updated=re.sub(r'(?m)^(\s*root\s+)[^;]+;',lambda x:x[1]+served+';'+(' # katman-workdir '+found[2] if found else ''),plain)
    updated=re.sub(r'(?m)^(\s*disable_symlinks if_not_owner from=)/[^;]+;',lambda x:x[1]+(str(directory) if found else '$document_root')+';',updated)
    guard='  location ~ /\\.(?!well-known(?:/|$)) { deny all; }'
    if guard not in updated:
        updated=re.sub(r'(?m)^(\s*root\s+[^;]+;.*)$',lambda x:x[1]+'\n'+guard,updated)
    return original,updated


def install_php(m,text):
    vhost=Path('/etc/nginx/sites-enabled')/(m['site']['domain']+'.conf')
    s.atomic(vhost,text,0o644);s.command(['/usr/sbin/nginx','-t'],20);s.command(['/usr/bin/systemctl','reload','nginx'],20)
    # The pool's open_basedir follows the vhost root. Re-derive it from the
    # just-published vhost so a sealed release directory is readable and the
    # previous release path is not left allowed.
    s.php_hardening_apply(m['site']['id'])


def recover(m,state,journal):
    """Put the captured old vhost back; the attempted release goes."""
    global STAGE
    pending=state['pending'];site=m['site'];sitepath=ROOT/site['id']
    s.uuid(pending['release']);s.uuid(pending['target'])
    previous=pending['previous']
    if previous is not None:s.uuid(previous)
    STAGE='restore'
    vhost=Path('/etc/nginx/sites-enabled')/(site['domain']+'.conf');s.trusted(vhost)
    if vhost.read_text() not in {pending['old_vhost'],pending['new_vhost']}:raise RuntimeError('Foreign vhost; operator inspection required')
    install_php(m,pending['old_vhost'])
    old_config=state['releases'][previous]['config'] if previous else {'health_path':'/'}
    health({**m,'config':old_config})
    state['active']=previous;state.pop('pending')
    if pending['target']!=previous and pending['new_source']:
        state['releases'].pop(pending['target'],None)
    s.atomic(journal,json.dumps(state))
    if pending['new_source']:safe_remove(sitepath/pending['target'])
    return state


def tls_independent(text):
    # Local certificate imports preserve every application directive. Compare
    # committed application configuration independently of managed TLS filenames.
    return re.sub(r'(?m)^(\s*ssl_certificate(?:_key)?\s+)[^;]+;',lambda match:match[1]+'<managed-tls>;',text)


def deploy(identifier):
    global STAGE,SITE_ID
    m=manifest(identifier);site=m['site'];sid=site['id'];user='ks'+UUID(sid).hex[:18];port=20000+UUID(sid).int%10000
    SITE_ID=sid
    provision=s.JOURNALS/(sid+'.json');s.trusted(provision)
    provision_state=json.loads(provision.read_text())
    # Limits may have changed since: this deploy applies the current ones.
    if s.site_binding(provision_state.get('manifest'))!=s.site_binding(site) or provision_state.get('stage') not in {'configured','ready','deployed'}:raise RuntimeError('Provisioning binding mismatch')
    s.verify_site(site,user,port)
    ROOT.mkdir(mode=0o755,exist_ok=True);s.trusted(ROOT)
    sitepath=ROOT/sid;sitepath.mkdir(mode=0o700,exist_ok=True);s.trusted(sitepath)
    account=pwd.getpwnam(user)
    os.chown(sitepath,0,account.pw_gid);os.chmod(sitepath,0o750)
    journal=sitepath/'state.json'
    STAGE='journal'
    if journal.exists():
        s.trusted(journal);state=json.loads(journal.read_text())
        if state.get('pending'):
            interrupted=state['pending']['release']
            state=recover(m,state,journal)
            if interrupted==identifier:return {'status':'failed','stage':'restore','active_release':state['active'],'reconciled':True,'retained':list(state['releases']),'logs':'Interrupted activation restored the last verified application.'}
    else:state={'active':None,'releases':{}}
    last=state.get('last_activation')
    if state['active']==identifier or (m['source']=='rollback' and last and last['release']==identifier and state['active']==m['target']):
        active=state['active'];m['config']=state['releases'][active]['config']
        vhost=Path('/etc/nginx/sites-enabled')/(site['domain']+'.conf');s.trusted(vhost)
        if not last or tls_independent(vhost.read_text())!=tls_independent(last['new_vhost']):raise RuntimeError('Committed vhost drift')
        health(m)
        return {'status':'ready','stage':'ready','active_release':active,'retained':list(state['releases']),'logs':'Verified committed activation recovered after API restart.'}
    previous=state['active']
    if m['source']=='rollback':
        target=m['target']
        if target not in state['releases']:raise RuntimeError('Unknown sealed release')
        saved=state['releases'][target]
        if saved['config']!=m['config']:raise RuntimeError('Rollback config mismatch')
        directory=sitepath/target;s.trusted(directory)
        # Sealed immutable manifest contains every published regular file digest.
        for name,digest in saved['files'].items():
            p=directory/name;s.trusted(p)
            fd=os.open(p,os.O_RDONLY|os.O_NONBLOCK|os.O_NOFOLLOW)
            with os.fdopen(fd,'rb') as f:
                info=os.fstat(f.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_size>d.MAX_FILE or hashlib.sha256(f.read(d.MAX_FILE+1)).hexdigest()!=digest:raise RuntimeError('Release drift')
    else:
        target=identifier;STAGE='snapshot'
        source=sitepath/(identifier+'-source')
        if source.exists():safe_remove(source)
        if (sitepath/target).exists() and target not in state['releases']:safe_remove(sitepath/target)
        entries=snapshot(m);seal(source,entries)
        entries=[(n,b) for n,b in entries if not n.startswith('.katman-')]
        if 'index.php' not in dict(entries):raise RuntimeError('PHP root index.php required')
        directory=sitepath/target;seal(directory,entries)
        os.chown(directory,0,account.pw_gid);os.chmod(directory,0o750)
        os.chmod(source,0o700)
        state['releases'][target]={'config':m['config'],'files':{n:hashlib.sha256(b).hexdigest() for n,b in entries}}
    pending={'release':identifier,'target':target,'previous':previous,'new_source':m['source']!='rollback'}
    pending['old_vhost'],pending['new_vhost']=php_text(m,directory,user)
    state['pending']=pending;s.atomic(journal,json.dumps(state))
    try:
        STAGE='publish';install_php(m,pending['new_vhost'])
        STAGE='health';health(m)
        # Provision retries must never republish or demand starter content now.
        s.atomic(s.JOURNALS/(sid+'.json'),json.dumps({'manifest':site,'stage':'deployed'}))
        committed={**state,'active':target,'last_activation':pending};committed.pop('pending')
        s.atomic(journal,json.dumps(committed));state=committed
        retained=[target]+[x for x in reversed(state['releases']) if x!=target][:2]
        for old in list(state['releases']):
            if old not in retained:
                try:safe_remove(sitepath/old);del state['releases'][old]
                except Exception:pass
        try:s.atomic(journal,json.dumps(state))
        except Exception:pass
        return {'status':'ready','stage':'ready','active_release':target,'logs':'','retained':list(state['releases'])}
    except Exception:
        if 'pending' not in state:state['pending']=pending
        recover(m,state,journal)
        raise


def main():
    try:
        if os.geteuid()!=0 or len(sys.argv)!=3 or sys.argv[1]!='deploy-release':raise ValueError('Invalid operation')
        identifier=s.uuid(sys.argv[2]);s.trusted(Path(__file__).absolute())
        for path in [API/'site_helper.py',API/'deployment.py']:s.trusted(path)
        fd=os.open('/run/lock/cloudpanel-demo-control.lock',os.O_WRONLY|os.O_CREAT|os.O_NOFOLLOW,0o600)
        if os.fstat(fd).st_uid!=0:raise RuntimeError('Untrusted lock')
        with os.fdopen(fd,'w') as lock:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
            print(json.dumps(deploy(identifier)))
        return 0
    except Exception as error:
        detail=str(error)[:180] if type(error) in {RuntimeError,ValueError} else 'Deployment stopped; inspect the selected stage and source contract.'
        print(json.dumps({'status':'failed','stage':STAGE,'logs':'\n'+detail}));return 1
    finally:
        if SITE_ID is not None:
            try:
                sitepath=ROOT/SITE_ID
                safe_remove(sitepath/(identifier+'-source'))
                journal=sitepath/'state.json'
                state=json.loads(journal.read_text()) if journal.exists() else {}
                if identifier not in state.get('releases',{}) and not state.get('pending'):safe_remove(sitepath/identifier)
            except Exception:pass

if __name__=='__main__':sys.exit(main())
