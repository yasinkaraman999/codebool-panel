from concurrent.futures import ThreadPoolExecutor
import importlib.util
import json
from pathlib import Path
import time
from uuid import uuid4
import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from app import create_app, ProvisionFailure
from database import connect
from provisioning import PROFILES, SiteCreate, normalize_domain
from test_identity import auth

@pytest.mark.parametrize('domain',['http://safe.test','safe.test:80','safe.test/path','safe.test;id','../safe.test','safe..test','-bad.test','127.0.0.1','[::1]','*.safe.test','safe.test\n','safe.test.','safe.local','www.safe.test','panel.safe.test','php.demo.test','node.demo.test','python.demo.test','foo.123','a_b.test','x@safe.test','bad%20.test','xn--a.test'])
def test_domain_rejections(domain):
    with pytest.raises(ValueError): normalize_domain(domain)

@pytest.mark.parametrize('given,expected',[('App.TEST','app.test'),('bücher.test','xn--bcher-kva.test'),('faß.test','xn--fa-hia.test'),('xn--bcher-kva.test','xn--bcher-kva.test')])
def test_domains_normalized(given,expected):
    assert normalize_domain(given)==expected


def test_python_profile_has_php_node_shapes_and_values():
    assert PROFILES=={'php': {'micro': (128, 250), 'small': (256, 500)},
                      'node': {'micro': (128, 250), 'small': (256, 500)},
                      'python': {'micro': (128, 250), 'small': (256, 500)},
                      'dotnet': {'micro': (128, 250), 'small': (256, 500)}}


def site(**extra):
    return {**dict(domain='safe.test',kind='python',profile='micro',owner_id=uuid4(),request_id=uuid4()),**extra}


@pytest.mark.parametrize('profile',['micro','small'])
def test_python_kind_validates(profile):
    assert SiteCreate(**site(profile=profile)).kind=='python'


@pytest.mark.parametrize('option',[{'php_version':'8.3'},{'php_ini':'memory_limit=1G'},{'php_fpm_pool':'www'},{'vhost_template':'laravel'}])
def test_python_rejects_php_only_options(option):
    with pytest.raises(ValidationError): SiteCreate(**site(**option))


def setup(auth, provisioner=lambda identifier: {'status':'ready'}):
    client,admin,login,user,password,dsn=auth
    reseller=user('new-reseller','reseller')
    client.put('/resellers/'+reseller['id']+'/quota',headers=admin,json={'max_customers':2,'max_sites':2,'ram_mb':256,'cpu_millis':500})
    customer=user('new-customer','customer',reseller['id'])
    c=TestClient(create_app(dsn=dsn,runner=lambda *a:{},provisioner=provisioner))
    return c, admin, reseller, customer, login, dsn


def body(customer,domain='new.test',**extra):
    return dict(domain=domain,kind='php',profile='micro',owner_id=customer['id'],request_id=str(uuid4()),**extra)


def settled(c,headers,identifier):
    for _ in range(100):
        row=c.get('/jobs/'+identifier,headers=headers).json()
        if row['status'] in {'failed','ready'}: return row
        time.sleep(.01)
    pytest.fail('worker did not settle')


def test_admission_idempotency_scope_and_retry(auth):
    calls=[]
    def provision(identifier): calls.append(identifier); return {'status':'ready'}
    c,admin,reseller,customer,login,dsn=setup(auth,provision)
    with c:
        data=body(customer,'bücher.test')
        response=c.post('/sites',headers=admin,json=data)
        assert response.status_code==202,response.text
        row=response.json(); assert settled(c,admin,row['id'])['status']=='ready'
        assert c.post('/sites',headers=admin,json=data).json()['site_id']==row['site_id']
        assert len(calls)==1
        assert c.post('/sites',headers=admin,json={**data,'kind':'node'}).status_code==409
        assert c.post('/sites',headers=admin,json=body(customer,'xn--bcher-kva.test')).status_code==409
        customer_auth=login('new-customer'); reseller_auth=login('new-reseller')
        assert c.post('/sites',headers=customer_auth,json=body(customer,'customer.test')).status_code==403
        assert c.post('/sites/'+row['site_id']+'/retry',headers=customer_auth).status_code==403
        assert c.get('/jobs/'+row['id'],headers=reseller_auth).status_code==200
        assert c.post('/sites/'+row['site_id']+'/retry',headers=reseller_auth).status_code==409
        other=auth[3]('other-reseller','reseller'); other_auth=login('other-reseller')
        assert c.get('/jobs/'+row['id'],headers=other_auth).status_code==404
        assert c.post('/sites/'+row['site_id']+'/retry',headers=other_auth).status_code==404
        assert c.post('/sites',headers=other_auth,json=body(customer,'forbidden.test')).status_code==404
        assert c.put('/sites/'+row['site_id']+'/owner',headers=admin,json={'owner_id':None}).status_code==409
        with connect(dsn) as db:
            assert db.execute('SELECT domain,state FROM sites WHERE id=%s',(row['site_id'],)).fetchone()=={'domain':'xn--bcher-kva.test','state':'ready'}


def test_concurrent_duplicate_and_exact_quota(auth):
    c,admin,reseller,customer,login,dsn=setup(auth)
    with c:
        data=body(customer)
        with ThreadPoolExecutor(2) as pool:
            responses=list(pool.map(lambda _:c.post('/sites',headers=admin,json=data),range(2)))
        assert [r.status_code for r in responses]==[202,202]
        assert len({r.json()['site_id'] for r in responses})==1
        settled(c,admin,responses[0].json()['id'])
        with ThreadPoolExecutor(2) as pool:
            responses=list(pool.map(lambda i:c.post('/sites',headers=admin,json=body(customer,'quota'+str(i)+'.test')),range(2)))
        assert sorted(r.status_code for r in responses)==[202,409]
        quota=c.get('/resellers/'+reseller['id']+'/quota',headers=admin).json()
        assert quota['usage']['max_sites']==2 and quota['usage']['ram_mb']==256
        with connect(dsn) as db:
            assert db.execute("SELECT count(*) AS n FROM sites WHERE kind IS NOT NULL").fetchone()['n']==2
            assert db.execute("SELECT count(*) AS n FROM jobs WHERE operation='provision-site'").fetchone()['n']==2

@pytest.mark.parametrize('stage',['preflight','cloudpanel','account','starter','runtime','health','journal'])
def test_failure_reservation_and_same_job_retry(auth,stage):
    calls=[]
    def fail(identifier):
        calls.append(identifier)
        if len(calls)==1: raise ProvisionFailure(stage)
        return {'status':'ready'}
    c,admin,reseller,customer,login,dsn=setup(auth,fail)
    with c:
        response=c.post('/sites',headers=admin,json=body(customer)).json()
        failed=settled(c,admin,response['id'])
        assert failed['result']['stage']==stage
        assert c.get('/resellers/'+reseller['id']+'/quota',headers=admin).json()['usage']['max_sites']==1
        retry=c.post('/sites/'+response['site_id']+'/retry',headers=admin)
        assert retry.status_code==202 and retry.json()['id']==response['id']
        assert settled(c,admin,response['id'])['status']=='ready'
        assert calls==[response['site_id']]*2
        assert c.get('/resellers/'+reseller['id']+'/quota',headers=admin).json()['usage']['max_sites']==1


def test_disabled_owner_and_malformed_fields(auth):
    c,admin,reseller,customer,login,dsn=setup(auth)
    with c:
        for field in [{'port':1234},{'site_user':'root'},{'path':'/tmp'},{'kind':'shell'},{'profile':'large'}]:
            assert c.post('/sites',headers=admin,json={**body(customer),**field}).status_code==422
        c.patch('/users/'+customer['id'],headers=admin,json={'enabled':False})
        assert c.post('/sites',headers=admin,json=body(customer)).status_code==404


@pytest.mark.parametrize('kind,runtime',[('php','php-fpm'),('node','node'),('python','python'),('dotnet','dotnet')])
def test_admission_persists_runtime_per_kind(auth,kind,runtime):
    c,admin,reseller,customer,login,dsn=setup(auth)
    with c:
        response=c.post('/sites',headers=admin,json={**body(customer,'runtime.test'),'kind':kind})
        assert response.status_code==202,response.text
        settled(c,admin,response.json()['id'])
        with connect(dsn) as db:
            stored=db.execute('SELECT kind,profile,runtime,ram_mb,cpu_millis FROM sites WHERE id=%s',(response.json()['site_id'],)).fetchone()
        assert stored=={'kind':kind,'profile':'micro','runtime':runtime,'ram_mb':128,'cpu_millis':250}


def test_python_small_profile_and_php_only_options(auth):
    c,admin,reseller,customer,login,dsn=setup(auth)
    with c:
        for option in [{'php_version':'8.3'},{'php_ini':'memory_limit=1G'}]:
            assert c.post('/sites',headers=admin,json={**body(customer,'reject.test'),'kind':'python',**option}).status_code==422
        assert c.post('/sites',headers=admin,json={**body(customer,'reject.test'),'kind':'node','php_version':'8.3'}).status_code==422
        with connect(dsn) as db:
            assert db.execute('SELECT count(*) AS n FROM sites WHERE kind IS NOT NULL').fetchone()['n']==0
        small=c.post('/sites',headers=admin,json={**body(customer,'small.test'),'kind':'python','profile':'small'})
        assert small.status_code==202,small.text
        settled(c,admin,small.json()['id'])
        with connect(dsn) as db:
            assert db.execute('SELECT ram_mb,cpu_millis,runtime FROM sites WHERE id=%s',(small.json()['site_id'],)).fetchone()=={'ram_mb':256,'cpu_millis':500,'runtime':'python'}

spec=importlib.util.spec_from_file_location('site_helper',Path(__file__).parents[1]/'site_helper.py')
helper=importlib.util.module_from_spec(spec);spec.loader.exec_module(helper)

@pytest.mark.parametrize('args',[[],['provision-site'],['provision-site','../root'],['provision-site',str(uuid4()),'extra'],['status'],['provision-site','$(id)'],['provision-site','A'*36]])
def test_helper_exact_args(args):
    with pytest.raises(ValueError): helper.validate_args(args)


def test_manifest_no_client_identifiers():
    identifier=str(uuid4());m=dict(id=identifier,domain='safe.test',kind='node',profile='micro',owner_id=str(uuid4()))
    assert helper.validate_manifest(m,identifier)==m
    for field in [{'path':'/etc'},{'id':str(uuid4())},{'domain':'safe.test;id'},{'profile':'huge'},{'domain':'www.safe.test'},{'owner_id':'root'}]:
        with pytest.raises(ValueError): helper.validate_manifest({**m,**field},identifier)


def test_preflight_refuses_external_cloudpanel(monkeypatch):
    monkeypatch.setattr(helper,'cp_site',lambda _: [{'domain_name':'existing.test'}])
    monkeypatch.setattr(helper,'command',lambda *_:pytest.fail('must refuse before commands'))
    with pytest.raises(RuntimeError): helper.preflight({'domain':'existing.test'},'ks123',20000)


def test_journal_immutable_and_ambiguous_retry(tmp_path,monkeypatch):
    identifier=str(uuid4());m=dict(id=identifier,domain='safe.test',kind='node',profile='micro',owner_id=str(uuid4()))
    monkeypatch.setattr(helper,'BASE',tmp_path/'sites');monkeypatch.setattr(helper,'JOURNALS',tmp_path/'journals')
    monkeypatch.setattr(helper,'trusted',lambda _:None);monkeypatch.setattr(helper,'manifest',lambda _:m)
    (tmp_path/'journals').mkdir()
    path=tmp_path/'journals'/(identifier+'.json')
    monkeypatch.setattr(helper,'command',lambda *_:pytest.fail('must refuse before commands'))
    for state in [{'manifest':m,'stage':'creating'},{'manifest':m,'stage':'created'},{'manifest':m,'stage':'installing'},{'manifest':{**m,'domain':'changed.test'},'stage':'created'}]:
        path.write_text(json.dumps(state))
        with pytest.raises(RuntimeError):helper.provision(identifier)


def test_root_paths_reject_symlink_and_writable(tmp_path):
    f=tmp_path/'unsafe';f.write_text('x');f.chmod(0o666)
    with pytest.raises(RuntimeError):helper.trusted(f)
    link=tmp_path/'link';link.symlink_to(f)
    with pytest.raises(RuntimeError):helper.trusted(link)


def test_atomic_explicit_modes_under_service_umask(tmp_path,monkeypatch):
    import os
    monkeypatch.setattr(helper,'trusted',lambda _:None)
    old=os.umask(0o077)
    try:
        public=tmp_path/'server.mjs';private=tmp_path/'journal.json'
        helper.atomic(public,'starter',0o644);helper.atomic(private,'journal')
        assert public.stat().st_mode&0o777==0o644
        assert private.stat().st_mode&0o777==0o600
    finally:os.umask(old)

@pytest.mark.parametrize('phase',['initial','final'])
def test_worker_database_fault_reconciles_without_running_helper_twice(auth,monkeypatch,phase):
    import app as app_module
    import threading
    real=app_module.pg_connect
    faults={'remaining':3 if phase=='initial' else 0};calls=[]
    def provision(identifier):
        calls.append(identifier)
        if phase=='final':faults['remaining']=3
        return {'status':'ready'}
    def connect_fault(*args,**kwargs):
        if threading.current_thread().name.startswith('control-job') and faults['remaining']:
            faults['remaining']-=1
            raise RuntimeError('simulated database outage')
        return real(*args,**kwargs)
    c,admin,reseller,customer,login,dsn=setup(auth,provision)
    with c:
        monkeypatch.setattr(app_module,'pg_connect',connect_fault)
        row=c.post('/sites',headers=admin,json=body(customer)).json()
        # Exhaust bounded worker retries; a subsequent healthy GET flushes the
        # completed result. An initial DB fault never starts the root helper.
        time.sleep(1)
        result=settled(c,admin,row['id'])
        assert result['status']==('failed' if phase=='initial' else 'ready')
        assert len(calls)==(0 if phase=='initial' else 1)


def test_health_waits_for_expected_starter_after_async_reload(monkeypatch):
    identifier=str(uuid4());outputs=iter(['<html>initial page</html>',helper.site_pages.new_site('new.test','old-site'),helper.site_pages.new_site('new.test',identifier)]);calls=[]
    def request(args,timeout):calls.append(args);return next(outputs)
    monkeypatch.setattr(helper,'command',request);monkeypatch.setattr(helper.time,'sleep',lambda _:None)
    helper.verify_health({'domain':'new.test','kind':'php'},identifier)
    assert len(calls)==3
    assert calls[-1][-1]=='https://new.test/index.php'


def test_php_retry_preserves_user_edited_file(tmp_path,monkeypatch):
    import os
    user='kstest';domain='safe.test';directory=tmp_path/'home'/user/'htdocs'/domain
    directory.mkdir(parents=True);index=directory/'index.php';index.write_text('user edited application')
    real_open=os.open
    def redirected(path,*args,**kwargs):return real_open(str(tmp_path) if path=='/' else path,*args,**kwargs)
    monkeypatch.setattr(helper.os,'open',redirected)
    with pytest.raises(RuntimeError):helper.starter_php({'domain':domain,'id':str(uuid4())},user,install=False)
    assert index.read_text()=='user edited application'


def test_provision_command_timeout_terminates_process_group():
    import subprocess
    with pytest.raises(subprocess.TimeoutExpired):helper.command(['/bin/sleep','2'],timeout=.03)


def test_php_retry_refuses_fifo_without_blocking(tmp_path,monkeypatch):
    import os
    user='kstest';domain='safe.test';directory=tmp_path/'home'/user/'htdocs'/domain
    directory.mkdir(parents=True);os.mkfifo(directory/'index.php')
    real_open=os.open
    def redirected(path,*args,**kwargs):
        if path=='index.php':assert args[0]&os.O_NONBLOCK
        return real_open(str(tmp_path) if path=='/' else path,*args,**kwargs)
    monkeypatch.setattr(helper.os,'open',redirected)
    with pytest.raises(RuntimeError):helper.starter_php({'domain':domain,'id':str(uuid4())},user,install=False)
