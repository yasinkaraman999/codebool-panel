"""Real PostgreSQL isolation and transaction tests, never production data."""
from concurrent.futures import ThreadPoolExecutor
from uuid import uuid4
import secrets
import sqlite3
import pytest
from fastapi.testclient import TestClient
from app import create_app
from admin import bootstrap, import_jobs
from database import connect, migrate
from identity import digest, verify

@pytest.fixture
def auth(pg_dsn):
    password=secrets.token_urlsafe(24)
    with connect(pg_dsn) as db:
        bootstrap(db,'admin',password)
    with TestClient(create_app(dsn=pg_dsn, runner=lambda *a: {'ok':True})) as client:
        def login(name='admin',pw=password):
            response=client.post('/auth/login',json={'username':name,'password':pw})
            assert response.status_code==200
            return {'Authorization':'Bearer '+response.json()['access_token']}
        admin=login()
        def user(name,role,reseller=None,headers=None):
            body={'username':name,'password':password,'role':role,'reseller_id':reseller}
            response=client.post('/users',headers=headers or admin,json=body)
            assert response.status_code==201,response.text
            return response.json()
        yield client,admin,login,user,password,pg_dsn


def hierarchy(auth):
    client,admin,login,user,password,dsn=auth
    r1=user('r1','reseller');r2=user('r2','reseller')
    for r in [r1,r2]:
        assert client.put('/resellers/'+r['id']+'/quota',headers=admin,json={'max_customers':2,'max_sites':1,'ram_mb':256,'cpu_millis':500}).status_code==200
    c1=user('c1','customer',r1['id']);c2=user('c2','customer',r2['id'])
    assert client.put('/sites/node-demo/owner',headers=admin,json={'owner_id':c1['id']}).status_code==200
    return r1,r2,c1,c2


def test_sessions_hashes_revocation_and_expiry(auth):
    client,admin,login,user,password,dsn=auth
    with connect(dsn) as db:
        row=db.execute("SELECT * FROM users WHERE username='admin'").fetchone()
        assert row['password_hash'].startswith('$argon2id$') and verify(row['password_hash'],password)
        assert db.execute('SELECT token_hash FROM sessions').fetchone()['token_hash']==digest(admin['Authorization'][7:])
    assert client.get('/auth/me',headers=admin).status_code==200
    assert client.post('/auth/logout',headers=admin).status_code==204
    assert client.get('/auth/me',headers=admin).status_code==401
    admin=login()
    with connect(dsn) as db: db.execute("UPDATE sessions SET expires_at=now()-interval '1 second'")
    assert client.get('/auth/me',headers=admin).status_code==401


def test_generic_login_and_persistent_throttle(auth):
    client,admin,login,user,password,dsn=auth
    wrong=client.post('/auth/login',json={'username':'admin','password':'wrong'})
    missing=client.post('/auth/login',json={'username':'missing','password':'wrong'})
    assert wrong.status_code==missing.status_code==401 and wrong.json()==missing.json()
    for _ in range(10): response=client.post('/auth/login',json={'username':'missing','password':'wrong'})
    assert response.status_code==429
    with connect(dsn) as db: assert db.execute('SELECT max(attempts) AS n FROM login_limits').fetchone()['n']>10


def test_wrong_guesses_from_elsewhere_do_not_lock_out_the_owner(auth):
    client,admin,login,user,password,dsn=auth
    for _ in range(12):
        client.post('/auth/login',json={'username':'admin','password':'wrong'})
    assert client.post('/auth/login',json={'username':'admin','password':'wrong'}).status_code==429
    # Same account, another source address: its own counter, the right password works.
    other_ip = TestClient(client.app, client=('198.51.100.7', 1))
    assert other_ip.post('/auth/login',json={'username':'admin','password':password}).status_code==200


def test_role_and_tenant_isolation(auth):
    client,admin,login,user,password,dsn=auth
    r1,r2,c1,c2=hierarchy(auth)
    a=login('r1');b=login('r2');own=login('c1');other=login('c2')
    for h in [b,other]:
        assert client.get('/sites',headers=h).json()=={'sites':[]}
        assert client.get('/jobs',headers=h).json()=={'jobs':[]}
        assert client.post('/jobs',headers=h,json={'operation':'restart-node'}).status_code==403
    assert len(client.get('/sites',headers=own).json()['sites'])==1
    assert 'infrastructure' not in client.get('/sites',headers=a).json()
    assert [r['id'] for r in client.get('/users',headers=a).json()['users']]==[c1['id']]
    for h in [a,own]:
        for operation in ['deploy','reconcile']:
            assert client.post('/jobs',headers=h,json={'operation':operation}).status_code==403
        assert client.post('/jobs',headers=h,json={'operation':'set-node-quota','quota':'small'}).status_code==403
        assert client.put('/sites/php-demo/owner',headers=h,json={'owner_id':c1['id']}).status_code==403
        assert client.put('/resellers/'+r1['id']+'/quota',headers=h,json={'max_customers':99,'max_sites':99,'ram_mb':99,'cpu_millis':99}).status_code==403
        assert client.patch('/users/'+c2['id'],headers=h,json={'enabled':False}).status_code==404
    assert client.post('/users',headers=a,json={'username':'hacker','password':password,'role':'superadmin'}).status_code==403
    assert client.post('/users',headers=a,json={'username':'hacker','password':password,'role':'customer','reseller_id':r2['id']}).status_code==403
    assert client.patch('/users/'+c1['id'],headers=a,json={'role':'superadmin'}).status_code==422
    result=client.post('/jobs',headers=own,json={'operation':'restart-node'})
    assert result.status_code==202
    identifier=result.json()['id']
    assert client.get('/jobs/'+identifier,headers=a).status_code==200
    assert client.get('/jobs/'+identifier,headers=other).status_code==404
    globaljob=client.post('/jobs',headers=admin,json={'operation':'deploy'}).json()['id']
    assert client.get('/jobs/'+globaljob,headers=own).status_code==404


def test_disable_parent_revokes_descendants_and_password_change(auth):
    client,admin,login,user,password,dsn=auth
    r1,r2,c1,c2=hierarchy(auth)
    own=login('c1');reseller=login('r1')
    assert client.patch('/users/'+r1['id'],headers=admin,json={'enabled':False}).status_code==200
    for h in [own,reseller]: assert client.get('/auth/me',headers=h).status_code==401
    assert client.post('/auth/login',json={'username':'c1','password':password}).status_code==401
    client.patch('/users/'+r1['id'],headers=admin,json={'enabled':True})
    assert client.get('/auth/me',headers=own).status_code==401
    own=login('c1')
    client.patch('/users/'+c1['id'],headers=admin,json={'password':secrets.token_urlsafe(24)})
    assert client.get('/auth/me',headers=own).status_code==401
    assert client.post('/auth/login',json={'username':'c1','password':password}).status_code==401
    myid=client.get('/auth/me',headers=admin).json()['id']
    assert client.patch('/users/'+myid,headers=admin,json={'enabled':False}).status_code==409


def test_quota_transactions_and_rollback(auth):
    client,admin,login,user,password,dsn=auth
    r1,r2,c1,c2=hierarchy(auth)
    # Already at one reserved site: assignment must roll back on overflow.
    assert client.put('/sites/php-demo/owner',headers=admin,json={'owner_id':c1['id']}).status_code==409
    assert next(r for r in client.get('/sites',headers=admin).json()['sites'] if r['id']=='php-demo')['owner_id'] is None
    assert client.put('/resellers/'+r1['id']+'/quota',headers=admin,json={'max_customers':0,'max_sites':0,'ram_mb':0,'cpu_millis':0}).status_code==409
    a=login('r1')
    def attempt(i):
        return client.post('/users',headers=a,json={'username':'concurrent'+str(i),'password':password,'role':'customer','reseller_id':r1['id']}).status_code
    with ThreadPoolExecutor(max_workers=2) as pool: statuses=list(pool.map(attempt,range(2)))
    assert sorted(statuses)==[201,409]
    assert len(client.get('/users',headers=a).json()['users'])==2
    quota=client.get('/resellers/'+r1['id']+'/quota',headers=a).json()
    assert quota['limits']['max_customers']==2 and quota['usage']['max_customers']==2


def test_unauthorized_all_routes_and_legacy_default(auth,tmp_path):
    client,admin,login,user,password,dsn=auth
    for method,path,body in [('GET','/users',None),('GET','/jobs',None),('GET','/jobs/'+str(uuid4()),None),('GET','/sites',None),('POST','/jobs',{'operation':'deploy'}),('PATCH','/users/none',{'enabled':False}),('PUT','/sites/node-demo/owner',{}),('PUT','/resellers/no/quota',{'max_customers':0,'max_sites':0,'ram_mb':0,'cpu_millis':0})]:
        assert client.request(method,path,json=body).status_code==401
    token=tmp_path/'token';token.write_text('t'*48)
    with TestClient(create_app(token_file=token,dsn=dsn),client=('127.0.0.1',1)) as other:
        assert other.get('/sites',headers={'Authorization':'Bearer '+'t'*48}).status_code==401
    with TestClient(create_app(token_file=token,dsn=dsn,legacy_enabled=True),client=('192.0.2.1',1)) as other:
        assert other.get('/sites',headers={'Authorization':'Bearer '+'t'*48}).status_code==401


def test_migrations_import_preserve_ids_idempotency_and_backup(pg_dsn,tmp_path):
    path=tmp_path/'jobs.sqlite3';identifier=str(uuid4())
    with sqlite3.connect(path) as db:
        db.execute('CREATE TABLE jobs(id TEXT PRIMARY KEY,operation TEXT,quota TEXT,status TEXT,result TEXT,created_at TEXT,updated_at TEXT)')
        db.execute("INSERT INTO jobs VALUES(?, 'deploy',NULL,'succeeded','{\"ok\":true}','2026-01-01 00:00:00','2026-01-01 00:00:01')",(identifier,))
        db.execute("INSERT INTO jobs VALUES('interrupted','deploy',NULL,'running',NULL,'2026-01-01','2026-01-01')")
    with connect(pg_dsn) as db:
        migrate(db);count,backup=import_jobs(db,path);assert count==2
    with connect(pg_dsn) as db:
        migrate(db);assert import_jobs(db,path)[0]==0
        row=db.execute('SELECT * FROM jobs WHERE id=%s',(identifier,)).fetchone()
        assert row['status']=='succeeded' and row['result']=='{"ok":true}'
        assert db.execute("SELECT status FROM jobs WHERE id='interrupted'").fetchone()['status']=='failed'
    assert (tmp_path/'jobs.sqlite3.pre-postgres.backup').stat().st_mode&0o777==0o600
    with sqlite3.connect(path) as db: assert db.execute("SELECT status FROM jobs WHERE id='interrupted'").fetchone()[0]=='running'


def test_self_password_change_keeps_current_session_and_revokes_others(auth):
    client,admin,login,user,password,dsn=auth
    another=login()
    new_password=secrets.token_urlsafe(24)
    assert client.post('/auth/password',headers=admin,json={'current_password':'wrong','new_password':new_password}).status_code==401
    response=client.post('/auth/password',headers=admin,json={'current_password':password,'new_password':new_password})
    assert response.status_code==204
    # The current session survives (so the operator is not ejected mid-change);
    # every other session for the user is revoked.
    assert client.get('/auth/me',headers=admin).status_code==200
    assert client.get('/auth/me',headers=another).status_code==401
    assert client.post('/auth/login',json={'username':'admin','password':password}).status_code==401
    assert client.get('/auth/me',headers=login(pw=new_password)).status_code==200
    response=client.post('/auth/login',json={'username':'admin','password':'x'*300})
    assert response.status_code==422 and 'x'*300 not in response.text


def test_bootstrap_refuses_existing_superadmin(auth):
    client,admin,login,user,password,dsn=auth
    with pytest.raises(ValueError):
        with connect(dsn) as db: bootstrap(db,'second',password)


def test_snapshot_publish_failure_retries_safely(tmp_path,monkeypatch):
    import admin as admin_module
    source=tmp_path/'jobs.sqlite3';backup=tmp_path/'snapshot.sqlite3'
    with sqlite3.connect(source) as db:
        db.execute('CREATE TABLE jobs(id TEXT,operation TEXT,quota TEXT,status TEXT,result TEXT,created_at TEXT,updated_at TEXT)')
        db.execute("INSERT INTO jobs VALUES('keep','deploy',NULL,'succeeded',NULL,'2026-01-01','2026-01-01')")
    original=admin_module.os.link
    def failure(*args): raise OSError('simulated publication failure')
    monkeypatch.setattr(admin_module.os,'link',failure)
    with pytest.raises(OSError): admin_module.snapshot_sqlite(source,backup)
    assert not backup.exists()
    assert not list(tmp_path.glob('.sqlite-snapshot-*'))
    # An abandoned temporary file from abrupt termination is never treated as final.
    (tmp_path/'.sqlite-snapshot-abandoned').write_bytes(b'incomplete')
    monkeypatch.setattr(admin_module.os,'link',original)
    admin_module.snapshot_sqlite(source,backup)
    with sqlite3.connect(backup) as db: assert db.execute('SELECT id FROM jobs').fetchone()[0]=='keep'
    assert backup.stat().st_mode&0o777==0o600
    admin_module.snapshot_sqlite(source,backup)
