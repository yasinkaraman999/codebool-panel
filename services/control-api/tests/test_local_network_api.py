"""PostgreSQL tests use conftest's isolated *_test random-schema contract."""
import json
import time
from uuid import uuid4
from fastapi.testclient import TestClient
from app import create_app
from database import connect
from test_identity import auth


def fixture(auth,helper):
    client,admin,login,user,password,dsn=auth
    reseller=user('network-reseller','reseller');other=user('network-other','reseller')
    client.put('/resellers/'+reseller['id']+'/quota',headers=admin,json={'max_customers':2,'max_sites':3,'ram_mb':384,'cpu_millis':750})
    owner=user('network-customer','customer',reseller['id'])
    c=TestClient(create_app(dsn=dsn,runner=lambda *a:{},provisioner=lambda sid:{'status':'ready'},networker=helper))
    return c,admin,login,reseller,other,owner,dsn


def settle(c,headers,sid):
    for _ in range(200):
        jobs=[j for j in c.get('/jobs',headers=headers).json()['jobs'] if j['site_id']==sid]
        network=c.get('/sites/'+sid+'/local-network',headers=headers)
        done=network.status_code==200 and network.json()['network']['state'] not in {'pending','running'}
        if jobs and done and all(j['status'] not in {'pending','running','queued','provisioning'} for j in jobs):return jobs
        time.sleep(.02)
    raise AssertionError('Site jobs did not settle')


def success(sid,generation=1):
    return {'status':'ready','dns':'local_test','tls':'local_ca','fingerprint':'a'*64,'generation':generation,'expires':'Feb 15 01:02:03 2027 GMT'}


def create(c,h,owner,domain):
    row=c.post('/sites',headers=h,json={'domain':domain,'kind':'php','profile':'micro','owner_id':owner['id'],'request_id':str(uuid4())})
    assert row.status_code==202,row.text
    sid=row.json()['site_id'];settle(c,h,sid);return sid


def test_automatic_scope_replay_renew_failure_and_retry(auth):
    calls=[];fail=[False]
    def helper(sid):
        calls.append(sid)
        if fail[0]:return {'status':'failed','stage':'tls_verify','dns_verified':True,'previous_tls_verified':True,'previous_fingerprint':'a'*64}
        with connect(dsn) as db:g=db.execute('SELECT desired_generation FROM site_network WHERE site_id=%s',(sid,)).fetchone()['desired_generation']
        return success(sid,g)
    c,admin,login,reseller,other,owner,dsn=fixture(auth,helper)
    with c:
        sid=create(c,admin,owner,'network-auto.test');path='/sites/'+sid+'/local-network'
        assert len(calls)==1
        assert c.get(path,headers=admin).json()['network']['state']=='ready'
        customer=login('network-customer');outside=login('network-other');own=login('network-reseller')
        assert c.get(path,headers=outside).status_code==404
        assert c.post(path,headers=customer,json={'request_id':str(uuid4())}).status_code==403
        assert c.post(path,headers=outside,json={'request_id':str(uuid4())}).status_code==404
        request={'request_id':str(uuid4())}
        first=c.post(path,headers=own,json=request);assert first.status_code==202,first.text
        settle(c,admin,sid)
        replay=c.post(path,headers=own,json=request);assert replay.json()['replayed'] and replay.json()['id']==first.json()['id']
        assert c.post(path+'/renew',headers=own,json=request).status_code==409
        fail[0]=True
        renewed=c.post(path+'/renew',headers=own,json={'request_id':str(uuid4())});assert renewed.status_code==202,renewed.text
        settle(c,admin,sid)
        network=c.get(path,headers=customer).json()['network']
        assert network['state']=='failed' and network['tls_state']=='ready' and network['fingerprint']=='a'*64
        assert network['active_generation']==1 and network['desired_generation']==2
        fail[0]=False
        retried=c.post(path+'/retry',headers=own,json={'request_id':str(uuid4())});assert retried.status_code==202,retried.text
        settle(c,admin,sid)
        network=c.get(path,headers=admin).json()['network'];assert network['active_generation']==2 and network['state']=='ready'
        # Disable only this fixture's reseller; cross-parent scoping remains closed.
        assert c.patch('/users/'+reseller['id'],headers=admin,json={'enabled':False}).status_code==200
        assert c.get(path,headers=customer).status_code==401
        assert c.post(path,headers=admin,json={'request_id':str(uuid4())}).status_code==409


def test_external_domain_remains_pending_and_has_no_network_job(auth):
    calls=[]
    c,admin,login,reseller,other,owner,dsn=fixture(auth,lambda sid:calls.append(sid) or success(sid))
    with c:
        sid=create(c,admin,owner,'network-external.example.org');path='/sites/'+sid+'/local-network'
        assert c.get(path,headers=admin).json()['network']['state']=='pending_external'
        assert calls==[]
        assert c.post(path,headers=admin,json={'request_id':str(uuid4())}).status_code==409
        assert not [j for j in c.get('/jobs',headers=admin).json()['jobs'] if j['site_id']==sid and 'network' in j['operation']]


def test_network_job_blocks_deployment_and_disabled_owner(auth):
    import threading
    gate=threading.Event()
    def helper(sid):gate.wait(3);return {'status':'failed','stage':'dns'}
    c,admin,login,reseller,other,owner,dsn=fixture(auth,helper)
    with c:
        row=c.post('/sites',headers=admin,json={'domain':'network-serial.test','kind':'php','owner_id':owner['id'],'request_id':str(uuid4())}).json();sid=row['site_id'];path='/sites/'+sid+'/local-network'
        for _ in range(100):
            if c.get(path,headers=admin).status_code==200 and c.get(path,headers=admin).json()['network']['state']=='running':break
            time.sleep(.02)
        response=c.post(path,headers=admin,json={'request_id':str(uuid4())});assert response.status_code==409
        with connect(dsn) as db:
            # The shared unique index also rejects any independent second site job.
            assert db.execute("SELECT count(*) AS n FROM jobs WHERE site_id=%s AND status IN ('pending','running')",(sid,)).fetchone()['n']==1
        gate.set();settle(c,admin,sid)
        c.patch('/users/'+owner['id'],headers=admin,json={'enabled':False})
        assert c.post(path+'/retry',headers=admin,json={'request_id':str(uuid4())}).status_code==409


def test_internal_automatic_actor_and_eligible_scheduler_before_limit(auth):
    import local_network
    calls=[]
    c,admin,login,reseller,other,owner,dsn=fixture(auth,lambda sid:calls.append(sid) or success(sid))
    departed=auth[3]('network-departed','superadmin')
    auth[0].patch('/users/'+departed['id'],headers=admin,json={'enabled':False})
    ids=[]
    with connect(dsn) as db:
        for index,actor in enumerate([None,departed['id']]):
            sid=str(uuid4());ids.append(sid)
            db.execute("INSERT INTO sites(id,domain,runtime,owner_id,ram_mb,cpu_millis,kind,profile,state,actor_id) VALUES(%s,%s,'php-fpm',%s,128,250,'php','micro','ready',%s)",(sid,'network-legacy-'+str(index)+'.test',owner['id'],actor))
    with c:
        for sid in ids:settle(c,admin,sid)
        assert set(calls)==set(ids)
        with connect(dsn) as db:
            assert all(row['actor_id'] is None for row in db.execute("SELECT actor_id FROM jobs WHERE operation='configure-local-network'").fetchall())
            db.execute("UPDATE site_network SET expires=now()+interval '1 day',updated_at=now()")
            # Four earliest due sites belong to a disabled owner. They cannot use
            # the candidate slots ahead of eligible null/disabled-creator sites.
            blocked=str(uuid4())
            db.execute("INSERT INTO users(id,username,password_hash,role,reseller_id,enabled) VALUES(%s,'network-disabled','unused','customer',%s,false)",(blocked,reseller['id']))
            for index in range(4):
                sid=str(uuid4())
                db.execute("INSERT INTO sites(id,domain,runtime,owner_id,ram_mb,cpu_millis,kind,profile,state) VALUES(%s,%s,'php-fpm',%s,128,250,'php','micro','ready')",(sid,'network-blocked-'+str(index)+'.test',blocked))
                db.execute("INSERT INTO site_network(site_id,mode,state,tls_state,dns_state,expires,updated_at) VALUES(%s,'local_test','ready','ready','ready',now(),now()-interval '100 days')",(sid,))
            assert {row['site_id'] for row in local_network.due_sites(db)}==set(ids)


def test_transient_automatic_admission_gap_recovers_without_browser_or_restart(auth,monkeypatch):
    import local_network
    calls=[];failed=[False];original=local_network.admit
    def admission(db,user,*args,**kwargs):
        if user.get('internal') and not failed[0]:failed[0]=True;raise RuntimeError('Injected transient admission DB failure')
        return original(db,user,*args,**kwargs)
    monkeypatch.setattr(local_network,'admit',admission)
    c,admin,login,reseller,other,owner,dsn=fixture(auth,lambda sid:calls.append(sid) or success(sid))
    with c:
        response=c.post('/sites',headers=admin,json={'domain':'network-gap.test','kind':'php','owner_id':owner['id'],'request_id':str(uuid4())});assert response.status_code==202
        sid=response.json()['site_id']
        for _ in range(100):
            if failed[0]:break
            time.sleep(.01)
        assert failed[0] and calls==[]
        # This is the same bounded background scan, called without any browser
        # interaction or service restart; DB admission recovers on its next tick.
        c.app.state.local_network_tick();c.app.state.local_network_tick()
        settle(c,admin,sid)
        assert calls==[sid]
        with connect(dsn) as db:assert db.execute("SELECT count(*) AS n FROM jobs WHERE site_id=%s AND operation='configure-local-network'",(sid,)).fetchone()['n']==1
