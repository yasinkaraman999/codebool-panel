"""Unprivileged integration functions for explicit local-test DNS/TLS jobs.

Routes/executor/migration belong to the main application integration. This module
never reads private material and never submits user-chosen privileged arguments.
"""
import hashlib
import json
import os
from pathlib import Path
import ssl
import stat
import subprocess
from uuid import UUID, uuid4, uuid5, NAMESPACE_URL
from fastapi import HTTPException, Depends
from fastapi.responses import Response
from pydantic import BaseModel, ConfigDict
import threading
import time
from datetime import datetime, timezone, timedelta
from database import serialize

PUBLIC_CA = Path('/etc/cloudpanel-control/local-ca.crt')


def identifier(value):
    value = str(value)
    if str(UUID(value)) != value:
        raise ValueError('Canonical UUID required')
    return value


def scoped_site(db, user, site_id, mutate=False):
    site_id = identifier(site_id)
    if user.get('legacy') or (mutate and user['role']=='customer'):
        raise HTTPException(403, 'Operation unavailable for this account')
    row = db.execute("SELECT s.*,u.reseller_id,u.enabled AS owner_enabled,(u.reseller_id IS NULL OR r.enabled) AS reseller_enabled FROM sites s LEFT JOIN users u ON u.id=s.owner_id LEFT JOIN users r ON r.id=u.reseller_id WHERE s.id=%s", (site_id,)).fetchone()
    if not row or (user['role']=='customer' and row['owner_id']!=user['id']) or (user['role']=='reseller' and row['reseller_id']!=user['id']):
        raise HTTPException(404, 'Site not found')
    if not row['kind']:
        raise HTTPException(404, 'Managed site not found')
    if not row['owner_enabled'] or not row['reseller_enabled']:
        raise HTTPException(409, 'Enabled owner and reseller required')
    return row


def admit(db, user, site_id, request_id, renew=False):
    """Call inside a transaction; returns existing/new durable job to enqueue.

    Integration schema contract is documented in docs/local-network.md. Successful
    replay MUST NOT enqueue the returned job a second time (created flag).
    """
    site_id, request_id = identifier(site_id), identifier(request_id)
    serialize(db)
    site = scoped_site(db,user,site_id,mutate=True)
    if site['state']!='ready': raise HTTPException(409,'Ready application required')
    if not site['domain'].endswith('.test'):
        raise HTTPException(409,'Local test mode requires a .test domain; external configuration is pending')
    operation='renew-local-network' if renew else 'configure-local-network'
    prior=db.execute('SELECT * FROM jobs WHERE actor_id IS NOT DISTINCT FROM %s AND request_id=%s',(user['id'],request_id)).fetchone()
    if prior:
        if prior['site_id']!=site_id or prior['operation']!=operation: raise HTTPException(409,'Request identifier conflict')
        return prior,False
    if db.execute("SELECT 1 FROM jobs WHERE site_id=%s AND status IN ('queued','running','pending','provisioning')",(site_id,)).fetchone():
        raise HTTPException(409,'Local network job is already active')
    if db.execute("SELECT count(*) AS n FROM jobs WHERE status IN ('queued','running','pending','provisioning')").fetchone()['n']>=4:
        raise HTTPException(409,'Job queue is full')
    current=db.execute('SELECT * FROM site_network WHERE site_id=%s',(site_id,)).fetchone()
    if renew and (not current or current['state']!='ready'): raise HTTPException(409,'Working local certificate required before renewal')
    if renew and current['desired_generation']>=1000000:raise HTTPException(409,'Generation limit reached')
    generation=(current['desired_generation']+1 if renew else current['desired_generation']) if current else 1
    if generation>1000000: raise HTTPException(409,'Generation limit reached')
    if current and current['mode']!='local_test': raise HTTPException(409,'Network mode conflict')
    db.execute("INSERT INTO site_network(site_id,mode,desired_generation,dns_state,tls_state) VALUES(%s,'local_test',%s,'pending','pending') ON CONFLICT(site_id) DO UPDATE SET desired_generation=EXCLUDED.desired_generation,state='pending',detail=NULL,updated_at=now()",(site_id,generation))
    job_id=str(uuid4())
    row=db.execute("INSERT INTO jobs(id,operation,status,actor_id,site_id,request_id) VALUES(%s,%s,'pending',%s,%s,%s) RETURNING *",(job_id,operation,user['id'],site_id,request_id)).fetchone()
    return row,True


def invoke(site_id):
    site_id=identifier(site_id)
    process=subprocess.run(['/usr/bin/sudo','-n','/usr/local/sbin/cloudpanel-local-network-helper','configure-local-network',site_id],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=1800,check=False)
    try: result=json.loads(process.stdout)
    except (ValueError,UnicodeError): result={'status':'failed','stage':'helper'}
    if process.returncode or result.get('status')!='ready':
        stage=result.get('stage')
        if stage not in {'validation','dns','certificate','certificate_install','tls_verify','rollback'}: stage='helper'
        return {'status':'failed','stage':stage,'dns_verified':result.get('dns_verified') is True,'previous_tls_verified':result.get('previous_tls_verified') is True,'previous_fingerprint':result.get('previous_fingerprint') if isinstance(result.get('previous_fingerprint'),str) else None}
    if not isinstance(result.get('fingerprint'),str) or len(result['fingerprint'])!=64: return {'status':'failed','stage':'helper'}
    return {k:result[k] for k in ('status','dns','tls','fingerprint','generation','expires')}


def public_ca(path=None):
    """Returns public certificate bytes + fingerprint only; no configurable API path."""
    path=Path(path or PUBLIC_CA)
    for current in [path,*path.parents]:
        s=current.lstat()
        if s.st_uid!=0 or stat.S_ISLNK(s.st_mode) or s.st_mode & 0o022: raise RuntimeError('Untrusted public CA path')
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        s=os.fstat(f.fileno())
        if s.st_uid!=0 or s.st_mode & 0o022 or not stat.S_ISREG(s.st_mode) or s.st_nlink!=1 or s.st_size>65536: raise RuntimeError('Invalid public CA file')
        pem=f.read()
    if pem.count(b'-----BEGIN CERTIFICATE-----')!=1 or b'PRIVATE KEY' in pem: raise RuntimeError('Invalid public CA certificate')
    der=ssl.PEM_cert_to_DER_cert(pem.decode('ascii'))
    return pem,{'issuer':'VM local test CA','sha256':hashlib.sha256(der).hexdigest(),'trust':'Explicit --cacert only; no system trust installation'}


class NetworkRequest(BaseModel):
    model_config=ConfigDict(extra='forbid')
    request_id:UUID


def due_sites(db):
    return db.execute("SELECT n.site_id FROM site_network n JOIN sites s ON s.id=n.site_id JOIN users u ON u.id=s.owner_id LEFT JOIN users r ON r.id=u.reseller_id WHERE n.mode='local_test' AND n.state='ready' AND n.expires<now()+interval '14 days' AND s.state='ready' AND u.enabled AND u.role='customer' AND (u.reseller_id IS NULL OR (r.enabled AND r.role='reseller')) AND NOT EXISTS(SELECT 1 FROM jobs j WHERE j.site_id=s.id AND j.status IN ('pending','queued','running','provisioning')) ORDER BY n.updated_at,n.expires LIMIT 4").fetchall()


def install_local_network(app,connect,authenticate,executor,helper=invoke):
    completed={};lock=threading.Lock();stop=threading.Event()
    def flush():
        with lock:
            for jid,(sid,report) in list(completed.items()):
                with connect() as db:
                    serialize(db)
                    if report['status']=='ready':
                        # OpenSSL ASN.1-style date output is accepted only after
                        # parsing into an aware timestamp in the unprivileged API.
                        expires=datetime.strptime(report['expires'],'%b %d %H:%M:%S %Y %Z').replace(tzinfo=timezone.utc)
                        db.execute("UPDATE site_network SET state='ready',dns_state='ready',tls_state='ready',active_generation=%s,fingerprint=%s,expires=%s,verified_at=now(),detail=NULL,updated_at=now() WHERE site_id=%s",(report['generation'],report['fingerprint'],expires,sid))
                    else:
                        detail='Local DNS/TLS stopped at '+report.get('stage','helper')+'. Retry the same generation; existing resources are preserved.'
                        db.execute("UPDATE site_network SET state='failed',dns_state=%s,tls_state=CASE WHEN %s AND fingerprint=%s THEN 'ready' ELSE 'failed' END,detail=%s,updated_at=now() WHERE site_id=%s",('ready' if report.get('dns_verified') else 'failed',report.get('previous_tls_verified') is True,report.get('previous_fingerprint'),detail,sid))
                    db.execute('UPDATE jobs SET status=%s,result=%s,updated_at=now() WHERE id=%s',(report['status'],json.dumps(report),jid))
                del completed[jid]
    def run(jid,sid):
        report={'status':'failed','stage':'database'}
        try:
            with connect() as db:
                db.execute("UPDATE jobs SET status='running',updated_at=now() WHERE id=%s",(jid,))
                db.execute("UPDATE site_network SET state='running',updated_at=now() WHERE site_id=%s",(sid,))
            report=helper(sid)
        except Exception:pass
        with lock:completed[jid]=(sid,report)
        for attempt in range(3):
            try:flush();break
            except Exception:time.sleep(.1*(attempt+1))
    def submit(db,user,sid,request_id,renew=False):
        row,created=admit(db,user,sid,request_id,renew)
        return row,created
    def auto(sid,renew=False):
        """Same executor and per-site DB guard; never calls a locked root helper."""
        with connect() as db:
            serialize(db)
            site=db.execute('SELECT * FROM sites WHERE id=%s',(sid,)).fetchone()
            if not site or not site['kind'] or site['state']!='ready':return
            if not site['domain'].endswith('.test'):
                db.execute("INSERT INTO site_network(site_id,mode,state,dns_state,tls_state) VALUES(%s,'external','pending_external','pending_external','pending_external') ON CONFLICT DO NOTHING",(sid,));return
            # Internal scheduling has no human actor and derives current enabled
            # ownership independently; historical creators grant no authority.
            user={'id':None,'role':'superadmin','internal':True}
            current=db.execute('SELECT * FROM site_network WHERE site_id=%s',(sid,)).fetchone()
            if not renew and current and current['state']=='ready':return
            generation=current['desired_generation']+1 if renew and current else 1
            rid=str(uuid5(NAMESPACE_URL,'cloudpanel-local-network:'+sid+':'+str(generation)))
            try:row,created=submit(db,user,sid,rid,renew)
            except HTTPException:return
        if created:executor.submit(run,row['id'],sid)
    def recover():
        with connect() as db:
            serialize(db)
            rows=db.execute("SELECT j.id,j.site_id FROM jobs j JOIN site_network n ON n.site_id=j.site_id WHERE j.operation IN ('configure-local-network','renew-local-network') AND n.state IN ('pending','running') AND NOT EXISTS(SELECT 1 FROM jobs newer WHERE newer.site_id=j.site_id AND newer.operation IN ('configure-local-network','renew-local-network') AND newer.created_at>j.created_at)").fetchall()
            for row in rows:db.execute("UPDATE jobs SET status='pending',updated_at=now() WHERE id=%s",(row['id'],))
        for row in rows:executor.submit(run,row['id'],row['site_id'])
        # Recover the commit gap after successful application provisioning.
        with connect() as db:
            candidates=db.execute("SELECT s.id FROM sites s LEFT JOIN site_network n ON n.site_id=s.id WHERE s.kind IS NOT NULL AND s.state='ready' AND (n.site_id IS NULL OR n.state='pending') AND NOT EXISTS(SELECT 1 FROM jobs j WHERE j.site_id=s.id AND j.operation IN ('configure-local-network','renew-local-network'))").fetchall()
        for row in candidates:auto(row['id'])
    def scan():
        # Repair the durable commit gap after provisioning even when admission
        # briefly lost its DB connection. Candidate state lives in PostgreSQL;
        # progress does not require a browser, in-memory handoff or restart.
        flush()
        with connect() as db:
            missing=db.execute("SELECT s.id FROM sites s LEFT JOIN site_network n ON n.site_id=s.id JOIN users u ON u.id=s.owner_id LEFT JOIN users r ON r.id=u.reseller_id WHERE s.kind IS NOT NULL AND s.state='ready' AND s.domain LIKE '%.test' AND u.enabled AND (u.reseller_id IS NULL OR r.enabled) AND (n.site_id IS NULL OR n.state='pending') AND NOT EXISTS(SELECT 1 FROM jobs j WHERE j.site_id=s.id AND (j.operation IN ('configure-local-network','renew-local-network') OR j.status IN ('pending','queued','running','provisioning'))) ORDER BY s.created_at LIMIT 4").fetchall()
            due=due_sites(db)
        for row in missing:
            try:auto(row['id'])
            except Exception:pass
        for row in due:
            try:auto(row['site_id'],renew=True)
            except Exception:pass
    def sweep():
        # One bounded scheduler admits into the same existing executor. Failed
        # operations require scoped retry; they cannot monopolize due slots.
        while not stop.wait(60):
            try:scan()
            except Exception:pass
    app.state.local_network_tick=scan
    @app.get('/sites/{site_id}/local-network')
    def status(site_id:UUID,user=Depends(authenticate)):
        flush()
        with connect() as db:
            site=scoped_site(db,user,str(site_id))
            row=db.execute('SELECT * FROM site_network WHERE site_id=%s',(str(site_id),)).fetchone()
        return {'network':row or {'mode':'local_test' if site['domain'].endswith('.test') else 'external','state':'pending' if site['domain'].endswith('.test') else 'pending_external'},'local_dns':'127.0.0.1:1053 on VM','ca_url':'/local-network/ca.crt','trust':'Explicit local CA; browsers are not automatically trusted'}
    def change(site_id,body,user,renew=False):
        flush()
        with connect() as db:row,created=submit(db,user,str(site_id),str(body.request_id),renew)
        if created:executor.submit(run,row['id'],str(site_id))
        return {'id':row['id'],'site_id':str(site_id),'status':row['status'],'replayed':not created}
    @app.post('/sites/{site_id}/local-network',status_code=202)
    def configure(site_id:UUID,body:NetworkRequest,user=Depends(authenticate)):return change(site_id,body,user)
    @app.post('/sites/{site_id}/local-network/retry',status_code=202)
    def retry(site_id:UUID,body:NetworkRequest,user=Depends(authenticate)):
        with connect() as db:
            scoped_site(db,user,str(site_id),mutate=True)
            row=db.execute('SELECT state FROM site_network WHERE site_id=%s',(str(site_id),)).fetchone()
            if not row or row['state']!='failed':raise HTTPException(409,'Failed local network operation required')
        return change(site_id,body,user)
    @app.post('/sites/{site_id}/local-network/renew',status_code=202)
    def renew(site_id:UUID,body:NetworkRequest,user=Depends(authenticate)):return change(site_id,body,user,True)
    @app.get('/local-network/ca.crt')
    def ca(user=Depends(authenticate)):
        try:pem,metadata=public_ca()
        except Exception:raise HTTPException(503,'Local CA is not configured') from None
        return Response(pem,media_type='application/x-pem-file',headers={'Content-Disposition':'attachment; filename="cloudpanel-local-ca.crt"','X-CA-SHA256':metadata['sha256']})
    def start():
        recover();thread=threading.Thread(target=sweep,name='local-cert-renewal',daemon=True);thread.start()
    return flush,auto,start,stop.set
