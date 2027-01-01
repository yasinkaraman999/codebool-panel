#!/usr/bin/env python3
"""Bounded root-run live proof for the exact retained QA fixture audit only.
No real account/session credentials are reset; ephemeral QA token stays in memory.
"""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import runpy
import re
import secrets
import stat
import subprocess
import time
from uuid import uuid4
import httpx

AUDIT=Path('/var/lib/postgresql/control-migration/release-fixtures-22cc385aa2.json')
OUTPUT=Path('/var/lib/postgresql/control-migration/local-network-fixtures-22cc385aa2.json')
if os.geteuid()!=0:raise RuntimeError('Root required')
os.umask(0o077)
a=json.loads(AUDIT.read_text())
assert a['admin']['id']=='3215d80b-a017-47b1-9eb0-802ac89fb766'
assert a['reseller']['id']=='0db2b941-a06b-4c5a-977e-4e93a869c35e'
assert a['customer']['id']=='f9d9f8c8-0d39-43ba-84d9-1850498eaad7'
h=runpy.run_path('/usr/local/sbin/cloudpanel-local-network-helper')
for kind,expected in [('php','9fbf2992-230b-4d63-9093-9db2a51064fa'),('node','73641b33-a3d9-4ce1-9ebe-43c97ea6373c')]:
 assert a['sites'][kind]['id']==expected;h['domain'](a['sites'][kind]['domain'])
report=json.loads(OUTPUT.read_text()) if OUTPUT.exists() else {'source_audit':str(AUDIT),'sites':a['sites'],'checks':{}}

def save():
 if OUTPUT.exists():
  info=OUTPUT.lstat();assert info.st_uid==0 and stat.S_ISREG(info.st_mode) and info.st_nlink==1
 fd=os.open(OUTPUT,os.O_WRONLY|os.O_CREAT|os.O_TRUNC|os.O_NOFOLLOW,0o600)
 with os.fdopen(fd,'w') as f:json.dump(report,f,indent=2);f.flush();os.fsync(f.fileno())

def sql(query):
 p=subprocess.run(['/usr/sbin/runuser','-u','postgres','--','/usr/bin/psql','-X','-A','-t','-v','ON_ERROR_STOP=1','-d','cloudpanel_control'],input=query.encode(),stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=15)
 if p.returncode:raise RuntimeError('Fixture SQL failed')
 return p.stdout.decode().strip()

def rows(query):return json.loads(sql("SELECT coalesce(json_agg(t),'[]'::json) FROM ("+query+") t;"))
def quote(value):return "'"+str(value).replace("'","''")+"'"
def cmd(args):
 p=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=20)
 if p.returncode:raise RuntimeError('Fixture verification command failed')
 return p.stdout

def check(name,value=True):
 assert value,name
 report['checks'][name]=True;save();print('PASS',name,flush=True)

assert rows("SELECT id FROM users WHERE id="+quote(a['admin']['id'])+" AND username="+quote(a['admin']['username'])+" AND role='superadmin' AND enabled")
token=secrets.token_urlsafe(48);token_hash=hashlib.sha256(token.encode()).hexdigest()
sql("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES("+quote(token_hash)+','+quote(a['admin']['id'])+",now()+interval '30 minutes');")
client=httpx.Client(base_url='http://127.0.0.1:18080',headers={'Authorization':'Bearer '+token},trust_env=False,timeout=20)

def api(method,path,**kwargs):
 r=client.request(method,path,**kwargs)
 if not r.is_success:raise RuntimeError('Fixture API failed '+str(r.status_code)+' '+path)
 return r.json()

def settled(jid):
 for attempt in range(180):
  j=api('GET','/jobs/'+jid)
  if j['status'] in {'ready','failed','succeeded'}:return j
  time.sleep(.25)
 raise RuntimeError('Fixture job exceeded proof budget')

def network(sid):return api('GET','/sites/'+sid+'/local-network')['network']
def action(sid,suffix=''):
 row=api('POST','/sites/'+sid+'/local-network'+suffix,json={'request_id':str(uuid4())})
 report.setdefault('network_jobs',[]).append(row['id']);save()
 return settled(row['id'])

def body(domain):return cmd(['/usr/bin/curl','--disable','--silent','--show-error','--fail','--noproxy','*','--cacert',str(h['CA']/'ca.crt'),'--max-time','10','--resolve',domain+':443:127.0.0.1','https://'+domain+'/'])

def journal_write(path,raw):
 h['trusted'](path,private=True)
 fd=os.open(path,os.O_WRONLY|os.O_TRUNC|os.O_NOFOLLOW,0o600)
 with os.fdopen(fd,'wb') as f:f.write(raw);f.flush();os.fsync(f.fileno())

try:
 for kind in ['php','node']:
  site=a['sites'][kind];sid=site['id'];d=site['domain']
  if network(sid)['state']!='ready':
   job=action(sid,'/retry');assert job['status']=='ready',job['result']
  n=network(sid);report.setdefault('network',{})[kind]=n;save()
  for name in [d,'www.'+d]:
   assert h['served_fingerprint'](name)==n['fingerprint']
   if name.startswith('www.'):
    routing=cmd(['/usr/bin/curl','--disable','--silent','--show-error','--noproxy','*','--cacert',str(h['CA']/'ca.crt'),'--max-time','10','--resolve',name+':443:127.0.0.1','--output','/dev/null','--write-out','%{http_code}|%{redirect_url}','https://'+name+'/']).decode()
    if routing.startswith('301|'):
     assert routing=='301|https://'+d+'/'
     continue
    assert routing=='200|'
   content=body(name)
   assert (b'php-zip-v1' in content) if kind=='php' else (b'Getting Started' in content or b'<html' in content.lower())
  check(kind+'_apex_www_ca_sni_active_app')
  for tcp in [[],['+tcp']]:
   assert cmd(['/usr/bin/dig','@127.0.0.1','-p','1053',d,'A','+norecurse','+short',*tcp]).strip()==h['VM_IP'].encode()
   assert cmd(['/usr/bin/dig','@127.0.0.1','-p','1053','www.'+d,'CNAME','+norecurse','+short',*tcp]).strip()==(d+'.').encode()
  assert b'status: NXDOMAIN' in cmd(['/usr/bin/dig','@127.0.0.1','-p','1053','absent.'+d,'A','+norecurse','+comments'])
  check(kind+'_authoritative_udp_tcp_and_nxdomain')
  leaf=h['BASE']/(sid+'-g'+str(n['active_generation']))/'leaf.crt'
  wrong=subprocess.run(['/usr/bin/openssl','verify','-CAfile',str(h['CA']/'ca.crt'),'-verify_hostname','wrong.test',str(leaf)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
  assert wrong.returncode!=0
  wrong_ca=subprocess.run(['/usr/bin/curl','--disable','--silent','--fail','--noproxy','*','--cacert','/etc/ssl/certs/ca-certificates.crt','--resolve',d+':443:127.0.0.1','--max-time','5','--output','/dev/null','https://'+d+'/'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
  assert wrong_ca.returncode!=0
  check(kind+'_wrong_ca_and_hostname_rejected')
  key=Path('/etc/nginx/ssl-certificates')/(d+'.key');info=key.stat()
  assert info.st_uid==0 and stat.S_IMODE(info.st_mode)==0o600
  other=a['sites']['node' if kind=='php' else 'php']['id'];user='ks'+other.replace('-','')[:18]
  for private in [key,h['CA']/'ca.key']:
   assert subprocess.run(['/usr/sbin/runuser','-u',user,'--','/usr/bin/test','-r',str(private)],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode!=0
  check(kind+'_imported_key_and_ca_cross_uid_denied')

 # Real renewal failure: misconfigure only the exact fixture's protected health
 # path while leaving its root/content unchanged, then restore those bytes.
 if not report['checks'].get('failed_renewal_restored_previous_working_certificate'):
  site=a['sites']['php'];sid=site['id'];d=site['domain'];old=network(sid)
  key=Path('/etc/nginx/ssl-certificates')/(d+'.key');held=os.open(key,os.O_RDONLY);old_bytes=os.read(held,65536);old_inode=os.fstat(held).st_ino;os.lseek(held,0,0)
  journal=Path('/opt/cloudpanel-releases')/sid/'state.json';original=journal.read_bytes();changed=json.loads(original)
  vhost=Path('/etc/nginx/sites-enabled')/(d+'.conf');original_vhost=vhost.read_bytes()
  injected_vhost=re.sub(rb'(?m)^(\s*root\s+[^;]+;)',lambda match:match[1]+b'\n  location = /network_expected_failure { return 503; }',original_vhost)
  changed['releases'][changed['active']]['config']['health_path']='/network_expected_failure'
  try:
   with open('/run/lock/cloudpanel-demo-control.lock','a') as lock:
    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB);journal_write(journal,json.dumps(changed).encode())
    h['atomic'](vhost,injected_vhost,private=False);cmd(['/usr/sbin/nginx','-t']);cmd(['/usr/bin/systemctl','reload','nginx']);time.sleep(.5)
   failed=action(sid,'/renew');assert failed['status']=='failed'
   assert h['served_fingerprint'](d)==old['fingerprint']
   assert b'php-zip-v1' in body(d)
   assert network(sid)['tls_state']=='ready'
   check('failed_renewal_restored_previous_working_certificate')
  finally:
   with open('/run/lock/cloudpanel-demo-control.lock','a') as lock:
    fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB);journal_write(journal,original)
    h['atomic'](vhost,original_vhost,private=False);cmd(['/usr/sbin/nginx','-t']);cmd(['/usr/bin/systemctl','reload','nginx'])
    # Remove the exact injected fixture location from its rollback snapshot too.
    snapshot=h['BASE']/(sid+'-g'+str(old['desired_generation']+1))/'previous.vhost'
    if snapshot.exists():h['atomic'](snapshot,original_vhost)
  retried=action(sid,'/retry');assert retried['status']=='ready',retried['result']
  now=network(sid);assert now['active_generation']==old['active_generation']+1 and now['fingerprint']!=old['fingerprint']
  assert key.stat().st_ino!=old_inode and os.read(held,65536)==old_bytes;os.close(held)
  check('successful_retry_and_live_held_fd_stays_old_key')

 # Same-active PHP rollback exercises the real release helper after TLS import.
 if not report['checks'].get('php_rollback_preserves_current_tls_and_content'):
  sid=a['sites']['php']['id'];d=a['sites']['php']['domain'];before=network(sid)['fingerprint']
  active=next(s for s in api('GET','/sites')['sites'] if s['id']==sid)['active_release']
  row=api('POST','/sites/'+sid+'/rollback',json={'request_id':str(uuid4()),'release_id':active})
  report['tls_rollback_job']=row['id'];save();job=settled(row['id']);assert job['status']=='ready',job['result']
  assert h['served_fingerprint'](d)==before and b'php-zip-v1' in body(d)
  check('php_rollback_preserves_current_tls_and_content')

 # Automatic post-provision DNS/TLS fixture (retained for independent review).
 if 'automatic_site' not in report:
  all_sites=api('GET','/sites')['sites'];managed=[s for s in all_sites if s['kind']]
  assert sum(s['ram_mb'] for s in managed)+128<=512 and sum(s['cpu_millis'] for s in managed)+250<=1000
  rid=a['reseller']['id'];api('PUT','/resellers/'+rid+'/quota',json={'max_customers':1,'max_sites':3,'ram_mb':384,'cpu_millis':750})
  row=api('POST','/sites',json={'domain':'qa-network-22cc385aa2-auto.test','kind':'php','profile':'micro','owner_id':a['customer']['id'],'request_id':str(uuid4())})
  report['automatic_site']={'id':row['site_id'],'domain':'qa-network-22cc385aa2-auto.test','provision_job':row['id']};save()
 auto=report['automatic_site'];assert settled(auto['provision_job'])['status']=='ready'
 for attempt in range(180):
  if network(auto['id'])['state'] in {'ready','failed'}:break
  time.sleep(.25)
 assert network(auto['id'])['state']=='ready'
 assert auto['id'].encode() in body(auto['domain'])
 check('new_test_site_automatic_network_without_browser')
 for kind in ['php','node']:report['network'][kind]=network(a['sites'][kind]['id'])
 report['network']['automatic']=network(auto['id'])
 for kind,site in report['sites'].items():report.setdefault('active_releases',{})[kind]=next(s for s in api('GET','/sites')['sites'] if s['id']==site['id'])['active_release']
 for table,key in [('users','baseline_users'),('jobs','baseline_jobs')]:
  assert len(rows('SELECT id FROM '+table+' WHERE id IN ('+','.join(quote(x) for x in a[key])+')'))==len(a[key])
 check('all_original_users_and_jobs_preserved')
 report['ca_sha256']=h['fingerprint']((h['CA']/'ca.crt').read_bytes());save()
 print('LIVE_LOCAL_NETWORK_PROOF_PASS',OUTPUT,flush=True)
finally:
 client.close();sql('DELETE FROM sessions WHERE token_hash='+quote(token_hash)+' AND user_id='+quote(a['admin']['id'])+';')
