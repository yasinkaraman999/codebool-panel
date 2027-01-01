"""Ownership-scoped release orchestration; root adapter accepts only a release UUID."""
import base64
import asyncio
import json
import subprocess
import threading
import time
from uuid import UUID,uuid4
from fastapi import Depends,HTTPException,Request
from pydantic import BaseModel,ConfigDict,Field,field_validator
from typing import Literal
from deployment import github_repo,branch_ref,MAX_ZIP,zip_artifact,github_artifact,publish_artifact,SPOOL
from database import serialize
from psycopg.errors import UniqueViolation

STAGES={'queued','source','snapshot','build','publish','health','restore','ready','failed','manifest','database','journal'}


def invoke_release(identifier):
    result=subprocess.run(['/usr/bin/sudo','-n','/usr/local/sbin/cloudpanel-release-helper','deploy-release',identifier],
        capture_output=True,timeout=900,env={'PATH':'/usr/sbin:/usr/bin:/sbin:/bin','LANG':'C.UTF-8'})
    try:report=json.loads(result.stdout)
    except Exception:report={}
    return {'status':'ready' if result.returncode==0 and report.get('status')=='ready' else 'failed',
        'stage':report.get('stage') if report.get('stage') in STAGES else 'failed',
        'logs':str(report.get('logs',''))[:65536],
        'reconciled':report.get('reconciled') is True,
        'retained':[str(UUID(x)) for x in report.get('retained',[]) if isinstance(x,str)][:3],
        'active_release':report.get('active_release') if isinstance(report.get('active_release'),str) else None}


class DeploymentRequest(BaseModel):
    model_config=ConfigDict(extra='forbid')
    request_id:UUID
    source:Literal['zip','github']
    repository:str|None=None
    branch:str='main'
    build:bool=False
    install:bool=False
    start:Literal['server','npm']='server'
    health_path:str=Field(default='/',pattern=r'^/[A-Za-z0-9/_.-]{0,100}$')
    @field_validator('repository')
    @classmethod
    def repository_policy(cls,v):return github_repo(v) if v is not None else v
    @field_validator('branch')
    @classmethod
    def branch_policy(cls,v):return branch_ref(v)


class Rollback(BaseModel):
    model_config=ConfigDict(extra='forbid')
    request_id:UUID
    release_id:UUID


def option_error(kind,config):
    """Return an explicit 422 detail when a site kind cannot accept the requested options."""
    if kind=='php' and (config['build'] or config['install'] or config['start']!='server'):return 'PHP accepts prebuilt source only'
    return None


def install_releases(app,connect,authenticate,visible_site,site_rows,executor,helper=invoke_release):
    completed={};lock=threading.Lock();ingest=threading.BoundedSemaphore(1)
    def scope(db,site_id,user):
        site=next((s for s in site_rows(db) if s['id']==site_id and visible_site(user,s)),None)
        if not site or not site['kind'] or user.get('legacy'):raise HTTPException(404,'Deployable site not found')
        if site['kind']!='php':
            raise HTTPException(409,'%s siteleri kendi sekmesinden yönetilir'%{'node':'Node.js','python':'Python','dotnet':'.NET'}[site['kind']])
        owner=db.execute('SELECT u.enabled,(u.reseller_id IS NULL OR r.enabled) AS parent_enabled FROM users u LEFT JOIN users r ON r.id=u.reseller_id WHERE u.id=%s',(site['owner_id'],)).fetchone()
        if not owner or not owner['enabled'] or not owner['parent_enabled']:raise HTTPException(409,'Site owner is disabled')
        return site
    def flush():
        landed=[]
        with lock:
            for rid,(jid,sid,report) in list(completed.items()):
                with connect() as db:
                    serialize(db)
                    state=report['status']
                    db.execute('UPDATE releases SET state=%s,stage=%s,logs=%s WHERE id=%s',(state,report['stage'],report.get('logs','')[:65536],rid))
                    db.execute('UPDATE jobs SET status=%s,result=%s,updated_at=now() WHERE id=%s',(state,json.dumps(report),jid))
                    if state=='ready' or report.get('reconciled'):
                        db.execute('UPDATE sites SET active_release=%s WHERE id=%s',(report['active_release'],sid))
                        db.execute('UPDATE releases SET retained=(id=ANY(%s)) WHERE site_id=%s',(report.get('retained',[]),sid))
                        landed.append(sid)
                del completed[rid]
        # New release trees live outside the site home: tag them with the
        # subscription's disk project (never raises, retried by the quota tick).
        for sid in dict.fromkeys(landed):
            try:
                import quota
                quota.apply_site(connect,sid,reason='release')
            except Exception:pass
    def recover_startup():
        # Reinvoke only interrupted exact release jobs. Root journal decides whether
        # to report committed success, restore captured prior state, or fail closed.
        with connect() as db:
            serialize(db)
            rows=db.execute("SELECT r.id,j.id AS job_id,r.site_id FROM releases r JOIN jobs j ON j.release_id=r.id WHERE r.state IN ('pending','running') ORDER BY r.created_at").fetchall()
            for row in rows:
                db.execute("UPDATE releases SET state='running',stage='journal' WHERE id=%s",(row['id'],))
                db.execute("UPDATE jobs SET status='running',updated_at=now() WHERE id=%s",(row['job_id'],))
        def recover_job(row):
            try:report=helper(row['id'])
            except Exception:report={'status':'failed','stage':'journal','logs':'Recovery requires exact-site administrator inspection.'}
            finally:
                (SPOOL/(row['id']+'.json')).unlink(missing_ok=True)
            with lock:completed[row['id']]=(row['job_id'],row['site_id'],report)
            try:flush()
            except Exception:pass
        for row in rows:executor.submit(recover_job,row)

    def run(rid,jid,sid,source,config,raw,kind=None):
        report={'status':'failed','stage':'database','active_release':None}
        try:
            with connect() as db:
                db.execute("UPDATE releases SET state='running',stage='source' WHERE id=%s",(rid,))
                db.execute("UPDATE jobs SET status='running',updated_at=now() WHERE id=%s",(jid,))
            if source!='rollback':
                try:
                    artifact=zip_artifact(raw,kind=kind) if source=='zip' else github_artifact(config['repository'],config['branch'],kind=kind)
                    digest=publish_artifact(rid,artifact)
                    with connect() as db:db.execute("UPDATE releases SET source_digest=%s,stage='snapshot' WHERE id=%s",(digest,rid))
                except Exception as error:
                    report={'status':'failed','stage':'source','active_release':None,'logs':str(error)[:180] if type(error) is ValueError else 'Source archive could not be validated or fetched. Check ZIP contents, repository branch and limits.'}
                    return
            report=helper(rid)
        except Exception:
            pass
        finally:
            if source!='rollback':
                try:(SPOOL/(rid+'.json')).unlink(missing_ok=True)
                finally:ingest.release()
            with lock:completed[rid]=(jid,sid,report)
            for attempt in range(3):
                try:flush();break
                except Exception:time.sleep(.1*(attempt+1))
    def admission(db,site,user,request_id,source,config,target=None):
        previous=db.execute('SELECT r.*,j.id AS job_id FROM releases r JOIN jobs j ON j.release_id=r.id WHERE r.actor_id=%s AND r.request_id=%s',(user['id'],request_id)).fetchone()
        if previous:
            if (previous['site_id'],previous['source'],previous['config'],previous['target_id'])!=(site['id'],source,json.dumps(config,sort_keys=True),target):raise HTTPException(409,'Request ID reused with different deployment fields')
            return previous['id'],previous['job_id'],True
        if db.execute("SELECT 1 FROM subscriptions WHERE id=%s AND status='suspended'",(site.get('subscription_id'),)).fetchone():raise HTTPException(409,'Abonelik askıda; önce aboneliği etkinleştirin')
        if site['state']!='ready':raise HTTPException(409,'Site must be ready before deploying')
        if db.execute("SELECT 1 FROM jobs WHERE site_id=%s AND status IN ('pending','queued','running','provisioning') AND operation IN ('provision-site','deploy-release','rollback-release')",(site['id'],)).fetchone():raise HTTPException(409,'Wait for this site’s current job')
        if db.execute("SELECT count(*) AS n FROM jobs WHERE status IN ('pending','queued','running','provisioning')").fetchone()['n']>=4:raise HTTPException(429,'Job capacity exceeded')
        rid,jid=str(uuid4()),str(uuid4())
        db.execute('INSERT INTO releases(id,site_id,actor_id,request_id,source,config,target_id) VALUES(%s,%s,%s,%s,%s,%s,%s)',(rid,site['id'],user['id'],request_id,source,json.dumps(config,sort_keys=True),target))
        db.execute("INSERT INTO jobs(id,operation,status,actor_id,site_id,release_id) VALUES(%s,%s,'pending',%s,%s,%s)",(jid,'rollback-release' if source=='rollback' else 'deploy-release',user['id'],site['id'],rid))
        return rid,jid,False

    @app.post('/sites/{site_id}/releases',status_code=202)
    async def deploy(site_id:UUID,request:Request,user=Depends(authenticate)):
        # Raw ZIP body avoids multipart/base64 amplification. Options are bounded JSON header.
        flush()
        try:
            header=request.headers.get('X-Deployment-Options','')
            if len(header)>2048:raise ValueError()
            options=DeploymentRequest.model_validate_json(header)
        except Exception:raise HTTPException(422,'Invalid deployment options') from None
        config=options.model_dump(mode='json');config.pop('request_id');source=config.pop('source')
        if (source=='github')!=(config['repository'] is not None):raise HTTPException(422,'GitHub source requires a public repository')
        if not ingest.acquire(blocking=False):raise HTTPException(429,'One source upload or fetch is already active')
        submitted=False
        try:
            raw=bytearray()
            # Authorize before reading potentially large upload.
            with connect() as db:
                site=scope(db,str(site_id),user)
                detail=option_error(site['kind'],config)
                if detail:raise HTTPException(422,detail)
            try:
                async with asyncio.timeout(60):
                    async for chunk in request.stream():
                        if len(raw)+len(chunk)>MAX_ZIP:raise HTTPException(413,'ZIP exceeds 12 MiB')
                        raw.extend(chunk)
            except TimeoutError:raise HTTPException(408,'Source upload exceeded 60 seconds') from None
            if source=='zip' and not raw:raise HTTPException(422,'ZIP body required')
            if source=='github' and raw:raise HTTPException(422,'GitHub request must have an empty body')
            # Include upload digest in idempotency config; bytes never reach DB/logs.
            if source=='zip':
                import hashlib
                config['upload_digest']=hashlib.sha256(raw).hexdigest()
            # A DNS/TLS housekeeping job is not a deploy conflict but the
            # one-active-job index still serializes inserts. Wait for it to
            # drain instead of surfacing a spurious 409/503 to the caller.
            for attempt in range(40):
                try:
                    with connect() as db:
                        serialize(db);site=scope(db,str(site_id),user)
                        rid,jid,replayed=admission(db,site,user,str(options.request_id),source,config)
                    break
                except UniqueViolation:
                    if attempt==39:raise HTTPException(409,'Wait for this site’s current job') from None
                    time.sleep(.25)
            if not replayed:executor.submit(run,rid,jid,str(site_id),source,config,bytes(raw),site['kind'])
            submitted=not replayed
        finally:
            if not submitted:ingest.release()
        return {'id':jid,'release_id':rid,'status':'pending','replayed':replayed}

    @app.get('/sites/{site_id}/releases')
    def history(site_id:UUID,user=Depends(authenticate)):
        flush()
        with connect() as db:
            site=scope(db,str(site_id),user)
            rows=db.execute('SELECT id,source,target_id,state,stage,logs,retained,created_at FROM releases WHERE site_id=%s ORDER BY created_at DESC LIMIT 30',(str(site_id),)).fetchall()
        return {'active_release':site['active_release'],'releases':rows,'log_policy':'Build output is bounded and redacted. Do not print project secrets.'}

    @app.post('/sites/{site_id}/rollback',status_code=202)
    def rollback(site_id:UUID,body:Rollback,user=Depends(authenticate)):
        flush()
        with connect() as db:
            serialize(db);site=scope(db,str(site_id),user)
            target=db.execute("SELECT id,config FROM releases WHERE id=%s AND site_id=%s AND state='ready' AND retained AND source<>'rollback'",(str(body.release_id),str(site_id))).fetchone()
            if not target:raise HTTPException(404,'Verified release not found')
            config=json.loads(target['config'])
            # A retained release may predate current option policy (legacy config).
            # Re-apply the same kind gate as new deployments before re-running it.
            detail=option_error(site['kind'],config)
            if detail:raise HTTPException(422,detail)
            rid,jid,replayed=admission(db,site,user,str(body.request_id),'rollback',config,target['id'])
        if not replayed:executor.submit(run,rid,jid,str(site_id),'rollback',config,None,site['kind'])
        return {'id':jid,'release_id':rid,'status':'pending','replayed':replayed}
    return flush,recover_startup
