#!/usr/bin/env python3
"""Explicit live fixture proof, run as postgres. Keeps fixtures for independent QA.
Credentials remain in process memory; audit contains only exact IDs and public results.
No cleanup, reset, or use of any existing real account/session.
"""
import io
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import time
import urllib.request
from uuid import uuid4,UUID
import zipfile
import httpx
sys.path.insert(0,'/opt/cloudpanel-control/api')
from database import connect
from identity import PASSWORDS,digest

DSN='dbname=cloudpanel_control user=postgres host=/var/run/postgresql'
client=httpx.Client(base_url='http://127.0.0.1:18080',timeout=20,trust_env=False)
if len(sys.argv)==3 and sys.argv[1]=='--resume':
    audit_path=Path(sys.argv[2]);audit=json.loads(audit_path.read_text())
    with connect(DSN) as db:
        account=db.execute("SELECT id FROM users WHERE id=%s AND username=%s AND role='superadmin'",(audit['admin']['id'],audit['admin']['username'])).fetchone()
        if not account:raise RuntimeError('Exact fixture admin mismatch')
        token=secrets.token_urlsafe(48)
        db.execute("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES(%s,%s,now()+interval '1 hour')",(digest(token),account['id']))
else:
    tag=uuid4().hex[:10];password=secrets.token_urlsafe(30);admin_id=str(uuid4())
    audit={'tag':tag,'admin':{'id':admin_id,'username':'qa-release-admin-'+tag},'sites':{},'checks':{}}
    audit_path=Path('/var/lib/postgresql/control-migration')/('release-fixtures-'+tag+'.json')
    with connect(DSN) as db:
        audit['baseline_users']=[r['id'] for r in db.execute('SELECT id FROM users')]
        audit['baseline_jobs']=[r['id'] for r in db.execute('SELECT id FROM jobs')]
        db.execute("INSERT INTO users(id,username,password_hash,role) VALUES(%s,%s,%s,'superadmin')",(admin_id,audit['admin']['username'],PASSWORDS.hash(password)))
    response=client.post('/auth/login',json={'username':audit['admin']['username'],'password':password});response.raise_for_status();token=response.json()['access_token']
    del password
client.headers['Authorization']='Bearer '+token

def save():
    fd=os.open(audit_path,os.O_WRONLY|os.O_CREAT|os.O_TRUNC|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'w') as f:json.dump(audit,f,indent=2);f.flush();os.fsync(f.fileno())

def request(method,path,**kwargs):
    response=client.request(method,path,**kwargs)
    if not response.is_success:raise RuntimeError(str(response.status_code)+' '+response.text[:300])
    return response.json() if response.content else None

def settle(job_id):
    for _ in range(300):
        job=request('GET','/jobs/'+job_id)
        if job['status'] in {'ready','failed','succeeded'}:return job
        time.sleep(1)
    raise RuntimeError('Fixture job exceeded wait budget')

def zip_bytes(files):
    data=io.BytesIO()
    with zipfile.ZipFile(data,'w',zipfile.ZIP_DEFLATED) as z:
        for name,content in files.items():z.writestr(name,content)
    return data.getvalue()

def health(kind,path='/'):
    domain=audit['sites'][kind]['domain']
    return subprocess.check_output(['/usr/bin/curl','--disable','--silent','--insecure','--noproxy','*','--max-time','5','--resolve',domain+':443:127.0.0.1','https://'+domain+path],text=True)

def deploy(name,kind,files=None,**options):
    if name in audit['checks'] and (audit['checks'][name]['status']=='ready' or name=='node_failed_health'):return audit['checks'][name]
    options={'request_id':str(uuid4()),'source':'zip','health_path':'/',**options}
    data=b'' if options['source']=='github' else zip_bytes(files)
    result=request('POST','/sites/'+audit['sites'][kind]['id']+'/releases',content=data,headers={'X-Deployment-Options':json.dumps(options),'Content-Type':'application/zip'})
    audit.setdefault('attempts',[]).append({'name':name,**result});save()
    job=settle(result['id']);record={**result,'status':job['status'],'result':job['result']}
    audit['checks'][name]=record;save();print(name,job['status'],job['result'].get('stage'),flush=True)
    return record

save();print('Exact fixture audit:',audit_path,flush=True)
if 'reseller' not in audit:
    password=secrets.token_urlsafe(30)
    audit['reseller']=request('POST','/users',json={'username':'qa-release-reseller-'+audit['tag'],'password':password,'role':'reseller'})
    request('PUT','/resellers/'+audit['reseller']['id']+'/quota',json={'max_customers':1,'max_sites':2,'ram_mb':256,'cpu_millis':500})
    audit['customer']=request('POST','/users',json={'username':'qa-release-customer-'+audit['tag'],'password':password,'role':'customer','reseller_id':audit['reseller']['id']})
    del password;save()
for kind in ['php','node']:
    if kind not in audit['sites']:
        domain='qa-release-'+audit['tag']+'-'+kind+'.test'
        result=request('POST','/sites',json={'domain':domain,'kind':kind,'profile':'micro','owner_id':audit['customer']['id'],'request_id':str(uuid4())})
        audit['sites'][kind]={'id':result['site_id'],'domain':domain,'provision_job':result['id']};save()
        job=settle(result['id']);assert job['status']=='ready',job
        print('Provisioned',kind,result['site_id'],flush=True)

php=deploy('php_zip','php',{'index.php':'<?php header("Content-Type: application/json");echo json_encode(["fixture"=>"php-zip-v1"]);','.env':'FIXTURE_ONLY=private-value'})
assert php['status']=='ready',php
assert 'php-zip-v1' in health('php')
node_source=lambda version,status=200:'import http from "node:http";http.createServer((q,s)=>{s.writeHead('+str(status)+',{"content-type":"application/json"});s.end(JSON.stringify({fixture:"'+version+'"}));}).listen(3000,"0.0.0.0");\n'
node=deploy('node_zip','node',{'server.mjs':node_source('node-zip-v1')});assert node['status']=='ready',node
if not any(audit['checks'].get(k,{}).get('status')=='ready' for k in ['node_build','node_rollback','node_github']):assert 'node-zip-v1' in health('node')
if 'node_build' not in audit['checks'] or audit['checks']['node_build']['status']!='ready':
    metadata=json.load(urllib.request.urlopen('https://registry.npmjs.org/semver/7.6.3',timeout=10));dist=metadata['dist']
    package={'name':'katman-fixture','version':'1.0.0','dependencies':{'semver':'7.6.3'},'scripts':{'build':'node -e "if(require(\'semver\').valid(\'1.2.3\')!==\'1.2.3\')process.exit(1)"','start':'semver 1.2.3 && node server.mjs'}}
    lock={'name':'katman-fixture','version':'1.0.0','lockfileVersion':3,'packages':{'':{'name':'katman-fixture','version':'1.0.0','dependencies':package['dependencies']},'node_modules/semver':{'version':'7.6.3','resolved':dist['tarball'],'integrity':dist['integrity'],'bin':{'semver':'bin/semver.js'}}}}
    build=deploy('node_build','node',{'server.mjs':node_source('node-build-v2'),'package.json':json.dumps(package),'package-lock.json':json.dumps(lock)},install=True,build=True,start='npm')
    assert build['status']=='ready',build
if not any(audit['checks'].get(k,{}).get('status')=='ready' for k in ['node_rollback','node_github']):assert 'node-build-v2' in health('node')
failed=deploy('node_failed_health','node',{'server.mjs':node_source('unhealthy',503)})
assert failed['status']=='failed',failed
if not any(audit['checks'].get(k,{}).get('status')=='ready' for k in ['node_rollback','node_github']):assert 'node-build-v2' in health('node')
if 'node_rollback' not in audit['checks']:
    result=request('POST','/sites/'+audit['sites']['node']['id']+'/rollback',json={'request_id':str(uuid4()),'release_id':node['release_id']})
    job=settle(result['id']);assert job['status']=='ready',job
    audit['checks']['node_rollback']={**result,'status':job['status'],'result':job['result']};save();print('node_rollback ready',flush=True)
if audit['checks'].get('node_github',{}).get('status')!='ready':assert 'node-zip-v1' in health('node')
git=deploy('node_github','node',source='github',repository='https://github.com/heroku/node-js-getting-started',branch='main',install=True,start='npm')
assert git['status']=='ready',git
assert 'Getting Started' in health('node') or '<html' in health('node').lower()
# Baseline identifiers must still exist. No unrelated account/session mutation.
with connect(DSN) as db:
    assert db.execute('SELECT count(*) AS n FROM users WHERE id=ANY(%s)',(audit['baseline_users'],)).fetchone()['n']==len(audit['baseline_users'])
    assert db.execute('SELECT count(*) AS n FROM jobs WHERE id=ANY(%s)',(audit['baseline_jobs'],)).fetchone()['n']==len(audit['baseline_jobs'])
print('Live source/build/GitHub/failure/rollback checks PASS; fixtures retained for independent + DNS/TLS verification.',flush=True)
print(json.dumps({'audit':str(audit_path),'admin':audit['admin'],'reseller_id':audit['reseller']['id'],'customer_id':audit['customer']['id'],'sites':audit['sites']},indent=2),flush=True)
