"""Real DB tests for browser authentication, CSRF and unchanged RBAC."""
import secrets
from fastapi.testclient import TestClient
from app import create_app
from admin import bootstrap
from database import connect


def test_browser_session_guards(pg_dsn):
    password=secrets.token_urlsafe(24)
    with connect(pg_dsn) as db:
        bootstrap(db,'admin',password)
    with TestClient(create_app(dsn=pg_dsn,runner=lambda *a:{'ok':True}),base_url='http://127.0.0.1:18880') as c:
        assert c.get('/').status_code==200
        assert "frame-ancestors 'none'" in c.get('/').headers['content-security-policy']
        assert c.get('/',headers={'Host':'attacker.invalid:18880'}).status_code==400
        # tab icon: cached frames, the last one is the finished icon, nothing beyond it
        frame=c.get('/ui/icon/11.svg')
        assert frame.headers['content-type']=='image/svg+xml' and 'immutable' in frame.headers['cache-control']
        assert 'dasharray' not in frame.text and 'L790 950' in frame.text and 'dasharray' in c.get('/ui/icon/0.svg').text
        assert c.get('/ui/icon/12.svg').status_code==404 and c.get('/ui/icon/x.svg').status_code==422
        assert c.get('/ui/icon/12.svg').headers['cache-control']=='no-store'
        assert c.get('/users').status_code==401
        assert c.get('/browser/session').json()=={'setup_required':False}
        body={'username':'admin','password':password}
        assert c.post('/browser/login',json=body).status_code==403
        h={'Origin':'http://127.0.0.1:18880','X-CSRF-Token':c.cookies['control_csrf']}
        assert c.post('/browser/login',json=body,headers={**h,'Origin':'http://evil.invalid'}).status_code==403
        r=c.post('/browser/login',json=body,headers=h)
        assert r.status_code==200 and 'access_token' not in r.json()
        assert 'HttpOnly' in r.headers['set-cookie'] and 'SameSite=strict' in r.headers['set-cookie']
        assert c.get('/auth/me').json()['role']=='superadmin'
        assert c.post('/users',json={}).status_code==403
        reseller=c.post('/users',json={'username':'reseller','password':password,'role':'reseller'},headers=h).json()
        assert c.post('/browser/logout',headers={**h,'X-CSRF-Token':'bad'}).status_code==403
        assert c.post('/browser/logout',headers=h).status_code==204
        assert c.get('/auth/me').status_code==401
        assert c.post('/browser/login',json={'username':'reseller','password':password},headers=h).status_code==200
        assert c.get('/users').json()=={'users':[]}
        assert c.post('/jobs',json={'operation':'deploy'},headers=h).status_code==403
        assert c.put('/sites/php-demo/owner',json={'owner_id':None},headers=h).status_code==403
        with connect(pg_dsn) as db:
            db.execute("UPDATE sessions SET expires_at=now()-interval '1 second'")
        assert c.get('/auth/me').status_code==401
        assert c.post('/browser/logout',headers=h).status_code==204


def test_legacy_token_never_works_as_browser_cookie(pg_dsn,tmp_path):
    token=secrets.token_urlsafe(48)
    path=tmp_path/'token';path.write_text(token)
    with TestClient(create_app(dsn=pg_dsn,token_file=path,legacy_enabled=True,runner=lambda *a:{}),base_url='http://127.0.0.1:18880',client=('127.0.0.1',50000)) as c:
        assert c.get('/auth/me',headers={'Authorization':'Bearer '+token}).status_code==200
        c.cookies.set('control_session',token)
        assert c.get('/auth/me').status_code==401
