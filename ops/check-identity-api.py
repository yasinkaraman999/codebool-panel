#!/usr/bin/python3
"""Run on VM as controlapi with its DB env. Throwaway credentials stay in memory."""
import json
from pathlib import Path
import secrets
import sys
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'services'/'control-api'))
from database import connect, serialize

BASE='http://127.0.0.1:18080'
operator=Path('/etc/cloudpanel-control/token').read_text().strip()
password=secrets.token_urlsafe(32)
prefix='smoke_'+secrets.token_hex(8)
ids=[]


def call(method,path,body=None,bearer=operator):
    headers={'Content-Type':'application/json'}
    if bearer: headers['Authorization']='Bearer '+bearer
    request=Request(BASE+path,method=method,headers=headers,data=json.dumps(body).encode() if body is not None else None)
    try:
        with urlopen(request,timeout=20) as response:
            return response.status,json.loads(response.read() or 'null')
    except HTTPError as error:
        return error.code,json.loads(error.read())


with connect() as db:
    previous=db.execute("SELECT owner_id FROM sites WHERE id='node-demo'").fetchone()['owner_id']
if previous is not None:
    raise SystemExit('Smoke requires unassigned demo Node; no ownership changed')
try:
    status,reseller=call('POST','/users',{'username':prefix+'_r','password':password,'role':'reseller'})
    assert status==201;ids.append(reseller['id'])
    assert call('PUT','/resellers/'+ids[0]+'/quota',{'max_customers':1,'max_sites':1,'ram_mb':256,'cpu_millis':500})[0]==200
    status,customer=call('POST','/users',{'username':prefix+'_c','password':password,'role':'customer','reseller_id':ids[0]})
    assert status==201;ids.append(customer['id'])
    assert call('PUT','/sites/node-demo/owner',{'owner_id':ids[1]})[0]==200
    status,session=call('POST','/auth/login',{'username':customer['username'],'password':password},None)
    assert status==200;bearer=session['access_token']
    assert call('GET','/auth/me',bearer=bearer)[1]['id']==ids[1]
    sites=call('GET','/sites',bearer=bearer)[1]
    assert len(sites['sites'])==1 and sites['sites'][0]['id']=='node-demo' and 'infrastructure' not in sites
    assert call('POST','/jobs',{'operation':'deploy'},bearer)[0]==403
    assert call('GET','/users',bearer=bearer)[0]==403
    status,job=call('POST','/jobs',{'operation':'restart-node'},bearer)
    assert status==202
    for _ in range(100):
        status,result=call('GET','/jobs/'+job['id'],bearer=bearer)
        if result['status'] in ('succeeded','failed'): break
        time.sleep(.2)
    assert result['status']=='succeeded'
    assert call('PATCH','/users/'+ids[0],{'enabled':False})[0]==200
    assert call('GET','/auth/me',bearer=bearer)[0]==401
    assert call('POST','/auth/login',{'username':customer['username'],'password':password},None)[0]==401
    print('PASS: live login/session, scoped inventory, forbidden global jobs/user management, owned restart, disabled reseller cascade')
finally:
    with connect() as db:
        serialize(db)
        db.execute("UPDATE sites SET owner_id=%s WHERE id='node-demo' AND owner_id=ANY(%s)",(previous,ids))
        db.execute('UPDATE jobs SET actor_id=NULL WHERE actor_id=ANY(%s)',(ids,))
        db.execute('DELETE FROM sessions WHERE user_id=ANY(%s)',(ids,))
        db.execute('DELETE FROM reseller_quotas WHERE reseller_id=ANY(%s)',(ids,))
        for identifier in reversed(ids): db.execute('DELETE FROM users WHERE id=%s',(identifier,))
    print('PASS: temporary smoke identities removed; demo ownership restored; job history retained')
