import io
import json
import time
import threading
from uuid import uuid4
import zipfile
import pytest
from fastapi.testclient import TestClient
from app import create_app
from database import connect
from test_identity import auth
import deployment
import release_api


def zipped(content='first'):
    output=io.BytesIO()
    # Fixed member timestamp: ZipInfo defaults to wall-clock time, which changes
    # the upload digest between two identical calls and turns a replay into a
    # spurious 409 "request ID reused with different deployment fields".
    info=zipfile.ZipInfo('index.php',date_time=(2024,1,1,0,0,0))
    with zipfile.ZipFile(output,'w') as z:z.writestr(info,'<?php echo '+json.dumps(content)+';')
    return output.getvalue()


def settled(c,h,jid):
    for _ in range(100):
        r=c.get('/jobs/'+jid,headers=h).json()
        if r['status'] in {'ready','failed'}:return r
        time.sleep(.02)
    pytest.fail('release did not settle')


def idle_site(dsn,sid,timeout=10):
    """Wait until provisioning is quiet: the post-provision local-network job
    exists and no job for the site is still active.

    Provisioning commits sites.state='ready' before flush_finished calls
    auto_network, so observing 'ready' alone does not prove the local network
    job has been enqueued yet; require the job row to exist as well.
    """
    deadline=time.monotonic()+timeout
    while time.monotonic()<deadline:
        with connect(dsn) as db:
            active=db.execute("SELECT count(*) AS n FROM jobs WHERE site_id=%s AND status IN ('pending','queued','running','provisioning')",(sid,)).fetchone()['n']
            network=db.execute("SELECT count(*) AS n FROM jobs WHERE site_id=%s AND operation IN ('configure-local-network','renew-local-network')",(sid,)).fetchone()['n']
        if network and not active:return
        time.sleep(.02)
    pytest.fail('site jobs did not settle')


def running_local_network(dsn,sid,timeout=10):
    """Return the site's local-network job once it is genuinely executing."""
    deadline=time.monotonic()+timeout
    while time.monotonic()<deadline:
        with connect(dsn) as db:
            row=db.execute("SELECT id,status FROM jobs WHERE site_id=%s AND operation='configure-local-network'",(sid,)).fetchone()
        if row and row['status']=='running':return row
        time.sleep(.02)
    pytest.fail('local network job did not start')


def test_scope_deploy_replay_failure_rollback(auth,tmp_path,monkeypatch):
    client,admin,login,user,password,dsn=auth
    r=user('release-r','reseller');other=user('release-other','reseller')
    client.put('/resellers/'+r['id']+'/quota',headers=admin,json={'max_customers':2,'max_sites':2,'ram_mb':256,'cpu_millis':500})
    customer=user('release-c','customer',r['id'])
    monkeypatch.setattr(deployment,'SPOOL',tmp_path)
    monkeypatch.setattr(release_api,'SPOOL',tmp_path)
    calls=[];retained=[]
    def helper(rid):
        calls.append(rid)
        with connect(dsn) as db:row=db.execute('SELECT * FROM releases WHERE id=%s',(rid,)).fetchone()
        if row['source']=='rollback':return {'status':'ready','stage':'ready','active_release':row['target_id'],'retained':retained}
        if len(calls)==2:return {'status':'failed','stage':'health','logs':'application returned 503'}
        retained.append(rid)
        return {'status':'ready','stage':'ready','active_release':rid,'retained':retained,'logs':'npm build complete'}
    c=TestClient(create_app(dsn=dsn,runner=lambda *a:{},provisioner=lambda sid:{'status':'ready'},releaser=helper,networker=lambda sid:{'status':'failed','stage':'helper'}))
    with c:
        data={'domain':'release.test','kind':'php','profile':'micro','owner_id':customer['id'],'request_id':str(uuid4())}
        new=c.post('/sites',headers=admin,json=data).json();settled(c,admin,new['id']);sid=new['site_id'];idle_site(dsn,sid)
        own=login('release-c');outsider=login('release-other');reseller=login('release-r')
        options={'request_id':str(uuid4()),'source':'zip'}
        h={**own,'X-Deployment-Options':json.dumps(options)}
        path='/sites/'+sid+'/releases'
        assert c.get(path,headers=outsider).status_code==404
        assert c.post(path,headers={**outsider,'X-Deployment-Options':json.dumps(options)},content=zipped()).status_code==404
        first=c.post(path,headers=h,content=zipped());assert first.status_code==202,first.text
        settled(c,own,first.json()['id'])
        replay=c.post(path,headers=h,content=zipped());assert replay.status_code==202 and replay.json()['replayed']
        assert c.post(path,headers=h,content=zipped('changed')).status_code==409
        history=c.get(path,headers=reseller).json();assert history['active_release']==first.json()['release_id'] and history['releases'][0]['logs']=='npm build complete'
        h['X-Deployment-Options']=json.dumps({**options,'request_id':str(uuid4())})
        second=c.post(path,headers=h,content=zipped('second')).json();assert settled(c,own,second['id'])['status']=='failed'
        assert c.get(path,headers=own).json()['active_release']==first.json()['release_id']
        rollback={'request_id':str(uuid4()),'release_id':first.json()['release_id']}
        assert c.post('/sites/'+sid+'/rollback',headers=outsider,json=rollback).status_code==404
        result=c.post('/sites/'+sid+'/rollback',headers=own,json=rollback);assert result.status_code==202,result.text
        assert settled(c,own,result.json()['id'])['status']=='ready'
        assert c.post('/sites/'+sid+'/rollback',headers=own,json=rollback).json()['replayed']
        assert list(tmp_path.iterdir())==[]
        client.patch('/users/'+r['id'],headers=admin,json={'enabled':False})
        assert c.get(path,headers=own).status_code==401


def test_one_ingest_and_site_serialization(auth,tmp_path,monkeypatch):
    client,admin,login,user,password,dsn=auth
    r=user('concurrent-r','reseller');client.put('/resellers/'+r['id']+'/quota',headers=admin,json={'max_customers':1,'max_sites':1,'ram_mb':128,'cpu_millis':250})
    customer=user('concurrent-c','customer',r['id'])
    monkeypatch.setattr(deployment,'SPOOL',tmp_path);monkeypatch.setattr(release_api,'SPOOL',tmp_path)
    gate=threading.Event()
    def helper(rid):gate.wait(3);return {'status':'failed','stage':'build'}
    with TestClient(create_app(dsn=dsn,runner=lambda *a:{},provisioner=lambda sid:{'status':'ready'},releaser=helper,networker=lambda sid:{'status':'failed','stage':'helper'})) as c:
        row=c.post('/sites',headers=admin,json={'domain':'serial.test','kind':'php','owner_id':customer['id'],'request_id':str(uuid4())}).json();settled(c,admin,row['id'])
        sid=row['site_id'];idle_site(dsn,sid)
        path='/sites/'+sid+'/releases';h={**admin,'X-Deployment-Options':json.dumps({'source':'zip','request_id':str(uuid4())})}
        first=c.post(path,headers=h,content=zipped());assert first.status_code==202
        h['X-Deployment-Options']=json.dumps({'source':'zip','request_id':str(uuid4())})
        assert c.post(path,headers=h,content=zipped()).status_code==429
        gate.set();assert settled(c,admin,first.json()['id'])['status']=='failed'
        assert c.get('/sites/'+sid+'/releases',headers=admin).status_code==200


def test_release_blocked_by_genuinely_concurrent_site_job(auth,tmp_path,monkeypatch):
    """An active job for the site must reject a deployment with 409, not a race."""
    client,admin,login,user,password,dsn=auth
    r=user('serial-r','reseller');client.put('/resellers/'+r['id']+'/quota',headers=admin,json={'max_customers':1,'max_sites':1,'ram_mb':128,'cpu_millis':250})
    customer=user('serial-c','customer',r['id'])
    monkeypatch.setattr(deployment,'SPOOL',tmp_path);monkeypatch.setattr(release_api,'SPOOL',tmp_path)
    gate=threading.Event()
    def networker(sid):gate.wait(15);return {'status':'failed','stage':'helper'}
    with TestClient(create_app(dsn=dsn,runner=lambda *a:{},provisioner=lambda sid:{'status':'ready'},releaser=lambda rid:{'status':'failed','stage':'build'},networker=networker)) as c:
        row=c.post('/sites',headers=admin,json={'domain':'serial-guard.test','kind':'php','owner_id':customer['id'],'request_id':str(uuid4())}).json();settled(c,admin,row['id'])
        sid=row['site_id'];net=running_local_network(dsn,sid)
        # A DNS/TLS housekeeping job must not block a deploy; retag the active
        # row as a real deploy job to exercise the concurrency guard.
        with connect(dsn) as db:
            db.execute("UPDATE jobs SET operation='deploy-release' WHERE id=%s",(net['id'],))
        path='/sites/'+sid+'/releases';h={**admin,'X-Deployment-Options':json.dumps({'source':'zip','request_id':str(uuid4())})}
        try:
            blocked=c.post(path,headers=h,content=zipped())
            assert blocked.status_code==409,blocked.text
            assert 'current job' in blocked.json()['detail']
            assert c.get(path,headers=admin).json()['releases']==[]
        finally:
            gate.set()
        assert settled(c,admin,net['id'])['status']=='failed'
        allowed=c.post(path,headers=h,content=zipped());assert allowed.status_code==202,allowed.text
        assert settled(c,admin,allowed.json()['id'])['status']=='failed'


def test_restart_reconciles_exact_release_and_cleans_spool(auth,tmp_path,monkeypatch):
    client,admin,login,user,password,dsn=auth
    reseller=user('recover-r','reseller')
    client.put('/resellers/'+reseller['id']+'/quota',headers=admin,json={'max_customers':1,'max_sites':1,'ram_mb':128,'cpu_millis':250})
    customer=user('recover-c','customer',reseller['id'])
    actor=client.get('/auth/me',headers=admin).json()['id']
    sid,old,rid,jid=[str(uuid4()) for _ in range(4)]
    config=json.dumps({'repository':None,'branch':'main','build':False,'install':False,'start':'server','health_path':'/'},sort_keys=True)
    with connect(dsn) as db:
        db.execute("INSERT INTO sites(id,domain,runtime,owner_id,ram_mb,cpu_millis,kind,profile,state) VALUES(%s,'recover.test','docker',%s,128,250,'php','micro','ready')",(sid,customer['id']))
        db.execute("INSERT INTO releases(id,site_id,actor_id,request_id,source,config,state,retained) VALUES(%s,%s,%s,%s,'zip',%s,'ready',true)",(old,sid,actor,str(uuid4()),config))
        db.execute('UPDATE sites SET active_release=%s WHERE id=%s',(old,sid))
        db.execute("INSERT INTO releases(id,site_id,actor_id,request_id,source,config,state) VALUES(%s,%s,%s,%s,'zip',%s,'running')",(rid,sid,actor,str(uuid4()),config))
        db.execute("INSERT INTO jobs(id,operation,status,actor_id,site_id,release_id) VALUES(%s,'deploy-release','running',%s,%s,%s)",(jid,actor,sid,rid))
    monkeypatch.setattr(release_api,'SPOOL',tmp_path)
    (tmp_path/(rid+'.json')).write_bytes(b'left after interrupted API')
    seen=[]
    def recover(identifier):
        seen.append(identifier)
        return {'status':'failed','stage':'restore','active_release':old,'reconciled':True,'retained':[old],'logs':'restored prior'}
    with TestClient(create_app(dsn=dsn,runner=lambda *a:{},releaser=recover)) as c:
        row=settled(c,admin,jid)
        assert row['status']=='failed' and row['result']['reconciled']
        assert seen==[rid] and not (tmp_path/(rid+'.json')).exists()
        assert c.get('/sites/'+sid+'/releases',headers=admin).json()['active_release']==old


def test_suspended_subscription_refuses_deploy_and_rollback(auth,tmp_path,monkeypatch):
    client,admin,login,user,password,dsn=auth
    reseller=user('suspended-r','reseller')
    client.put('/resellers/'+reseller['id']+'/quota',headers=admin,json={'max_customers':1,'max_sites':1,'ram_mb':128,'cpu_millis':250})
    customer=user('suspended-c','customer',reseller['id'])
    monkeypatch.setattr(deployment,'SPOOL',tmp_path);monkeypatch.setattr(release_api,'SPOOL',tmp_path)
    released=[]
    def helper(rid):
        released.append(rid);return {'status':'ready','stage':'ready','active_release':rid,'retained':[rid]}
    with TestClient(create_app(dsn=dsn,runner=lambda *a:{},provisioner=lambda sid:{'status':'ready'},releaser=helper,networker=lambda sid:{'status':'failed','stage':'helper'})) as c:
        new=c.post('/sites',headers=admin,json={'domain':'suspended.test','kind':'php','profile':'micro','owner_id':customer['id'],'request_id':str(uuid4())}).json()
        settled(c,admin,new['id']);sid=new['site_id'];idle_site(dsn,sid)
        own=login('suspended-c');path='/sites/'+sid
        def deploy(**options):
            source=options.get('source','zip')
            return c.post(path+'/releases',headers={**own,'X-Deployment-Options':json.dumps({'request_id':str(uuid4()),'source':source,**options})},content=zipped() if source=='zip' else b'')
        first=deploy();assert first.status_code==202,first.text
        settled(c,own,first.json()['id'])
        def state(value):
            with connect(dsn) as db:
                assert db.execute("UPDATE subscriptions SET status=%s,suspended_at=CASE WHEN %s='suspended' THEN now() END WHERE id=(SELECT subscription_id FROM sites WHERE id=%s) RETURNING id",(value,value,sid)).fetchone()
        def rollback():return c.post(path+'/rollback',headers=own,json={'request_id':str(uuid4()),'release_id':first.json()['release_id']})
        state('suspended')
        for refused in (deploy(),deploy(source='github',repository='https://github.com/example/app'),rollback()):
            assert refused.status_code==409 and refused.json()['detail']=='Abonelik askıda; önce aboneliği etkinleştirin',refused.text
        assert len(released)==1 and c.get(path+'/releases',headers=own).status_code==200
        state('active')
        assert rollback().status_code==202
