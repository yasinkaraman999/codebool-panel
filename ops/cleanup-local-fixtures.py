#!/usr/bin/env python3
"""Administrator-only exact audited cleanup after independent verification PASS.
Retains global CA, private DNS and all unrelated rows/resources. No CLI arguments.
"""
import datetime
import fcntl
import hashlib
import json
import os
from pathlib import Path
import pwd
import runpy
import shutil
import socket
import sqlite3
import stat
import subprocess
import sys
from uuid import UUID

if os.geteuid()!=0 or len(sys.argv)!=1:raise RuntimeError('Root without arguments required')
os.umask(0o077)
AUDIT=Path('/var/lib/postgresql/control-migration/release-fixtures-22cc385aa2.json')
NETWORK=Path('/var/lib/postgresql/control-migration/local-network-fixtures-22cc385aa2.json')
a=json.loads(AUDIT.read_text());n=json.loads(NETWORK.read_text())
SIDS=['9fbf2992-230b-4d63-9093-9db2a51064fa','73641b33-a3d9-4ce1-9ebe-43c97ea6373c','1a3f858e-3f67-465d-8727-0e892ec3713b']
QIDS=['3215d80b-a017-47b1-9eb0-802ac89fb766','0db2b941-a06b-4c5a-977e-4e93a869c35e','f9d9f8c8-0d39-43ba-84d9-1850498eaad7']
sites=[a['sites']['php'],a['sites']['node'],n['automatic_site']]
assert [x['id'] for x in sites]==SIDS
assert [a['admin']['id'],a['reseller']['id'],a['customer']['id']]==QIDS
assert all(n['checks'].get(x) for x in ['failed_renewal_restored_previous_working_certificate','successful_retry_and_live_held_fd_stays_old_key','php_rollback_preserves_current_tls_and_content','new_test_site_automatic_network_without_browser'])
h=runpy.run_path('/usr/local/sbin/cloudpanel-local-network-helper')
r=runpy.run_path('/usr/local/sbin/cloudpanel-release-helper')
for site in sites:h['canonical_uuid'](site['id']);h['domain'](site['domain'])

def cmd(args,timeout=30):
 p=subprocess.run(args,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=timeout)
 if p.returncode:raise RuntimeError('Cleanup command failed: '+args[0])
 return p.stdout

def sql(query):
 p=subprocess.run(['/usr/sbin/runuser','-u','postgres','--','psql','-XAt','-v','ON_ERROR_STOP=1','-d','cloudpanel_control'],input=query.encode(),stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=30)
 if p.returncode:raise RuntimeError('Cleanup database guard failed')
 return p.stdout.decode().strip()

def rows(query):return json.loads(sql("SELECT coalesce(json_agg(t),'[]'::json) FROM ("+query+") t;"))
def q(value):return "'"+str(value).replace("'","''")+"'"
def values(ids):return '('+','.join(q(x) for x in ids)+')'
def digest_rows(query):return hashlib.sha256(json.dumps(rows(query),sort_keys=True).encode()).hexdigest()

def safe_tree(directory):
 h['trusted'](directory,directory=True)
 for parent,dirs,files in os.walk(directory,followlinks=False):
  for name in dirs+files:
   path=Path(parent)/name;info=path.lstat()
   if info.st_uid!=0 or info.st_mode&0o022 or stat.S_ISLNK(info.st_mode):raise RuntimeError('Untrusted fixture tree')
   if stat.S_ISREG(info.st_mode):
    if info.st_nlink!=1:raise RuntimeError('Hard-linked fixture file')
   elif not stat.S_ISDIR(info.st_mode):raise RuntimeError('Special fixture file')

def dump(path):
 fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
 with os.fdopen(fd,'wb') as target:
  p=subprocess.run(['/usr/sbin/runuser','-u','postgres','--','pg_dump','-Fc','-d','cloudpanel_control'],stdout=target,stderr=subprocess.DEVNULL,timeout=60)
  if p.returncode:raise RuntimeError('Cleanup snapshot failed')

assert not rows("SELECT id FROM jobs WHERE status IN ('pending','running','queued','provisioning')")
# Reject dependency drift before stopping the API or touching infrastructure.
assert not rows('SELECT id FROM sites WHERE owner_id IN '+values(QIDS)+' AND id NOT IN '+values(SIDS))
assert not rows('SELECT id FROM users WHERE reseller_id='+q(QIDS[1])+' AND id<>'+q(QIDS[2]))
assert not rows('SELECT id FROM jobs WHERE actor_id IN '+values(QIDS)+' AND (site_id IS NULL OR site_id NOT IN '+values(SIDS)+')')
assert not rows('SELECT id FROM releases WHERE actor_id IN '+values(QIDS)+' AND site_id NOT IN '+values(SIDS))
for table,key in [('users','baseline_users'),('jobs','baseline_jobs')]:
 assert len(rows('SELECT id FROM '+table+' WHERE id IN '+values(a[key])))==len(a[key])

cmd(['/usr/bin/systemctl','stop','cloudpanel-control'])
try:
 with open('/run/lock/cloudpanel-demo-control.lock','a') as lock:
  info=os.fstat(lock.fileno());assert info.st_uid==0 and stat.S_ISREG(info.st_mode) and info.st_nlink==1
  fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
  assert not rows("SELECT id FROM jobs WHERE status IN ('pending','running','queued','provisioning')")
  outside_users=digest_rows('SELECT * FROM users WHERE id NOT IN '+values(QIDS)+' ORDER BY id')
  outside_jobs=digest_rows('SELECT * FROM jobs WHERE site_id IS NULL OR site_id NOT IN '+values(SIDS)+' ORDER BY id')
  outside_sites=digest_rows('SELECT * FROM sites WHERE id NOT IN '+values(SIDS)+' ORDER BY id')
  outside_releases=digest_rows('SELECT * FROM releases WHERE site_id NOT IN '+values(SIDS)+' ORDER BY id')
  stamp=datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
  backup=Path('/var/backups/cloudpanel-local-network')/('cleanup-'+stamp);backup.mkdir(mode=0o700)
  shutil.copy2(AUDIT,backup/'release-audit.json');shutil.copy2(NETWORK,backup/'network-audit.json');dump(backup/'before.dump')
  with sqlite3.connect('file:'+h['CPDB']+'?mode=ro',uri=True) as source,sqlite3.connect(backup/'cloudpanel.sqlite3') as target:source.backup(target)
  (backup/'cloudpanel.sqlite3').chmod(0o600)
  fixture_names={site['domain']+'.' for site in sites}
  outside_zones=[z for z in h['PowerDNS']().request('GET','') if z['name'] not in fixture_names]
  ca_fingerprint=h['fingerprint'](h['PUBLIC_CA'].read_bytes())
  checked=[];owned_jobs=[];owned_releases=[]
  for site in sites:
   sid=site['id'];db=rows('SELECT * FROM sites WHERE id='+q(sid));assert len(db)==1
   db=db[0];assert db['domain']==site['domain'] and db['owner_id']==QIDS[2] and db['kind'] in {'php','node'}
   manifest={k:db[k] for k in ['id','domain','owner_id','kind','profile']}
   network=rows('SELECT * FROM site_network WHERE site_id='+q(sid))[0]
   h['verify_site']({**manifest,'generation':network['desired_generation']})
   state=json.loads(h['read'](h['BASE']/(sid+'.json')))
   assert state['manifest']==manifest and state['stage']=='ready' and state['generation']==network['active_generation']
   pdns=h['PowerDNS']();zone=pdns.request('GET','/'+site['domain']+'.');assert h['zone_matches'](zone,manifest)
   owned_jobs.extend(row['id'] for row in rows('SELECT id FROM jobs WHERE site_id='+q(sid)))
   owned_releases.extend(row['id'] for row in rows('SELECT id FROM releases WHERE site_id='+q(sid)))
   artifacts=[]
   for directory in [Path('/opt/cloudpanel-releases')/sid,Path('/opt/cloudpanel-sites')/sid]:
    if directory.exists():safe_tree(directory);shutil.copytree(directory,backup/directory.parent.name/sid);artifacts.append(directory)
   for generation in range(1,state['generation']+1):
    directory=h['BASE']/(sid+'-g'+str(generation))
    if directory.exists():safe_tree(directory);shutil.copytree(directory,backup/directory.name);artifacts.append(directory)
   for path in [h['BASE']/(sid+'.json'),h['PROVISION']/(sid+'.json')]:
    h['read'](path);shutil.copy2(path,backup/(path.parent.name+'-'+path.name));artifacts.append(path)
   checked.append((site,manifest,state,artifacts))
  inventory={'site_ids':SIDS,'qa_ids':QIDS,'jobs':owned_jobs,'releases':owned_releases,'nonfixture_hashes':{'users':outside_users,'jobs':outside_jobs,'sites':outside_sites,'releases':outside_releases}}
  (backup/'exact-inventory.json').write_text(json.dumps(inventory,indent=2))
  print('PROTECTED_CLEANUP_SNAPSHOT',backup,flush=True)
  # All guards/snapshots passed before the first deletion.
  for site,manifest,state,artifacts in checked:
   sid=site['id'];user='ks'+UUID(sid).hex[:18]
   if manifest['kind']=='node':
    release_state=json.loads(h['read'](Path('/opt/cloudpanel-releases')/sid/'state.json'))
    directory=Path('/opt/cloudpanel-releases')/sid/release_state['active']
    name='katman-'+UUID(sid).hex
    current=r['inspect'](name);assert current
    r['verify_runtime'](current,manifest,20000+UUID(sid).int%10000,directory,release_state['releases'][release_state['active']]['config'])
    ids=cmd(['/usr/bin/docker','ps','-aq','--filter','label=katman.site='+sid]).decode().split()
    assert ids==[current['Id'][:12]] or ids==[current['Id']]
    assert r['inspect'](name+'-previous') is None
    cmd(['/usr/bin/docker','rm','-f',current['Id']],30)
   # No matching build container may be left outside root's verified policy.
   for release in rows('SELECT id FROM releases WHERE site_id='+q(sid)):
    assert not cmd(['/usr/bin/docker','ps','-aq','--filter','label=katman.build='+release['id']]).strip()
   cmd(['/usr/bin/clpctl','site:delete','--domainName='+site['domain'],'--force'],120)
   zone=h['PowerDNS']().request('GET','/'+site['domain']+'.');assert h['zone_matches'](zone,manifest)
   h['PowerDNS']().request('DELETE','/'+site['domain']+'.')
   for path in artifacts:
    if path.is_dir():safe_tree(path);shutil.rmtree(path)
    else:h['trusted'](path,private=True);path.unlink()
   assert not Path('/home',user).exists() and not Path('/etc/nginx/sites-enabled',site['domain']+'.conf').exists()
   try:pwd.getpwnam(user)
   except KeyError:pass
   else:raise RuntimeError('Fixture site account remains')
   for suffix in ['key','crt']:
    assert not (Path('/etc/nginx/ssl-certificates')/(site['domain']+'.'+suffix)).exists()
   print('REMOVED_EXACT_FIXTURE',sid,site['domain'],flush=True)
  # Break release foreign keys coherently, preserving unrelated history/identities.
  transaction="BEGIN; SELECT pg_advisory_xact_lock(74182001); "
  transaction+='UPDATE sites SET active_release=NULL WHERE id IN '+values(SIDS)+'; '
  transaction+='DELETE FROM jobs WHERE id IN '+values(owned_jobs)+'; '
  transaction+='UPDATE releases SET target_id=NULL WHERE site_id IN '+values(SIDS)+'; '
  transaction+='DELETE FROM releases WHERE site_id IN '+values(SIDS)+'; '
  transaction+='DELETE FROM site_network WHERE site_id IN '+values(SIDS)+'; '
  transaction+='DELETE FROM sites WHERE id IN '+values(SIDS)+'; '
  transaction+='DELETE FROM sessions WHERE user_id IN '+values(QIDS)+'; '
  transaction+='DELETE FROM reseller_quotas WHERE reseller_id='+q(QIDS[1])+'; '
  transaction+='DELETE FROM users WHERE id='+q(QIDS[2])+'; DELETE FROM users WHERE id='+q(QIDS[1])+'; DELETE FROM users WHERE id='+q(QIDS[0])+'; COMMIT;'
  sql(transaction)
  assert digest_rows('SELECT * FROM users ORDER BY id')==outside_users
  assert digest_rows('SELECT * FROM jobs ORDER BY id')==outside_jobs
  assert digest_rows('SELECT * FROM sites ORDER BY id')==outside_sites
  assert digest_rows('SELECT * FROM releases ORDER BY id')==outside_releases
  remaining_zones=h['PowerDNS']().request('GET','')
  assert not (fixture_names & {z['name'] for z in remaining_zones})
  assert remaining_zones==outside_zones
  assert h['fingerprint'](h['PUBLIC_CA'].read_bytes())==ca_fingerprint
  assert (h['CA']/'ca.key').exists() and h['PUBLIC_CA'].exists()
  for table,key in [('users','baseline_users'),('jobs','baseline_jobs')]:
   assert len(rows('SELECT id FROM '+table+' WHERE id IN '+values(a[key])))==len(a[key])
  print('NONFIXTURE_HASHES_UNCHANGED_ALL_BASELINES_PRESERVED',flush=True)
  print('REMAINING_MANAGED_RESERVATION',rows('SELECT coalesce(sum(ram_mb),0) AS ram_mb,coalesce(sum(cpu_millis),0) AS cpu_millis FROM sites WHERE kind IS NOT NULL'),flush=True)
  inventory['completed']=True;(backup/'exact-inventory.json').write_text(json.dumps(inventory,indent=2))
finally:
 cmd(['/usr/bin/systemctl','start','cloudpanel-control'])
print('EXACT_CLEANUP_COMPLETE_API_RESTARTED',flush=True)
