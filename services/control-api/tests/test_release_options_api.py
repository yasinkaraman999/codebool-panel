"""What each kind of site may ask of a release; Node.js and Python have none here."""
import json
from uuid import uuid4

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
import release_api


class Result:
    def __init__(self,row=None):self.row=row
    def fetchone(self):return self.row
    def fetchall(self):return [] if self.row is None else [self.row]


class FakeDB:
    def __init__(self,site,release=None):self.site=site;self.release=release;self.writes=[]
    def execute(self,sql,params=None):
        if 'FROM users u LEFT JOIN users r' in sql:return Result({'enabled':True,'parent_enabled':True})
        if sql.startswith('SELECT count(*)'):return Result({'n':0})
        if sql.startswith('SELECT id,config FROM releases WHERE id=%s'):
            return Result(self.release)
        if sql.startswith('INSERT INTO'):
            self.writes.append((sql,params))
        return Result()
    def __enter__(self):return self
    def __exit__(self,*exc):return False


class Discard:
    def __init__(self):self.submitted=[]
    def submit(self,*args):self.submitted.append(args)


def client_for(kind,release=None,executor=None):
    site={'id':str(uuid4()),'kind':kind,'state':'ready','owner_id':'owner','active_release':None}
    app=FastAPI()
    release_api.install_releases(app,lambda:FakeDB(site,release),lambda: {'id':'actor'},
        lambda user,s:True,lambda db:[site],executor or Discard(),helper=lambda rid:{})
    return TestClient(app),site['id']


def deploy(kind,options):
    client,sid=client_for(kind)
    payload={'request_id':str(uuid4()),'source':'github','repository':'https://github.com/example/app',**options}
    return client.post('/sites/'+sid+'/releases',headers={'X-Deployment-Options':json.dumps(payload)},content=b'')


def retained(config):
    return {'id':str(uuid4()),'config':json.dumps(config)}


def rollback(kind,config):
    executor=Discard()
    client,sid=client_for(kind,retained(config),executor)
    body={'request_id':str(uuid4()),'release_id':str(uuid4())}
    return client.post('/sites/'+sid+'/rollback',json=body),executor


PLAIN={'repository':None,'branch':'main','build':False,'install':False,
       'start':'server','health_path':'/health'}


def test_php_prebuilt_only_message_unchanged():
    # Existing behaviour preserved byte-for-byte: php still cannot request build/install/start.
    for options in ({'build':True},{'install':True},{'start':'npm'}):
        r=deploy('php',options)
        assert r.status_code==422,(options,r.text)
        assert r.json()['detail']=='PHP accepts prebuilt source only'


def test_php_plain_still_passes_validation():
    r=deploy('php',{})
    assert r.status_code==202,r.text


def test_option_error_contract():
    plain={'build':False,'install':False,'start':'server'}
    assert release_api.option_error('node',{'build':True,'install':True,'start':'npm'}) is None
    assert release_api.option_error('php',plain) is None
    assert release_api.option_error('php',{**plain,'build':True})=='PHP accepts prebuilt source only'


@pytest.mark.parametrize('kind,name',[('node','Node.js'),('python','Python'),('dotnet','.NET')])
def test_applications_have_neither_deploy_nor_rollback_here(kind,name):
    assert deploy(kind,{}).status_code==409
    r,executor=rollback(kind,dict(PLAIN))
    assert r.status_code==409 and name+' siteleri' in r.json()['detail'],r.text
    assert executor.submitted==[]


def test_php_rollback_keeps_prebuilt_only_message():
    r,executor=rollback('php',{**PLAIN,'build':True})
    assert r.status_code==422,r.text
    assert r.json()['detail']=='PHP accepts prebuilt source only'
    assert executor.submitted==[]
