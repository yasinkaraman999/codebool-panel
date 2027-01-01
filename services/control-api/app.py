"""Private PostgreSQL identity/control API; fixed reviewed infrastructure operations."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal
from uuid import UUID, uuid4
import hmac
import json
import os
import subprocess
import threading
import time

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, model_validator, Field
from database import connect as pg_connect, serialize
from identity import PASSWORDS, verify, digest, public_user
from auth_2fa import PENDING_SECONDS, begin_login, install_2fa, prune_audit, safe_record
import secrets
from psycopg.errors import UniqueViolation
from browser import install_browser, SESSION
from provisioning import (SiteCreate, PROFILES, admission_limits, container_limits,
                          php_settings, reservation, subscription_profile)
from local_network import install_local_network, invoke as invoke_local_network
from release_api import install_releases, invoke_release
from db_api import install_databases, invoke_db_helper
from backup_api import install_backups
from monitoring_api import install_monitoring
from waf_api import install_waf
from waf_soak import install_waf_soak
from php_hardening import install_php_hardening
from php_hardening_core import defaults_for, site_user
from php_version_api import install_php_versions
from storage_api import install_storage
import quota
from mailer import install_mailer
from notifications_api import install_notifications
from mail_hosting_api import install_mail_hosting
from subscription_api import (default_suspend_apply, enforce_count_limit, ensure_default_subscription,
                              install_subscriptions, plan_profile, reseller_plan_keys)
from dns_api import install_dns
from ssl_api import install_domain_ssl
from web_rules_api import install_web_rules
from sftp_api import install_sftp
import panel_access
from host_api import install_host
from firewall_api import install_firewall
from disk_usage_api import install_disk_usage
from security_overview_api import install_security_overview
from site_commands_api import install_site_commands
from node_api import install_node
from site_type_api import install_site_type
from site_alerts_api import install_site_alerts
from uptime_api import install_uptime
from mail_domain_api import install_mail_domains
from mail_setup_api import install_mail_setup
from mail_ops_api import install_mail_ops
from customer_api import install_customers
from reseller_api import install_resellers
from billing_api import install_billing
from updates_api import install_updates
from panel_release_api import install_panel_release
from site_preview import install_preview
from impersonation import impersonation_denied, install_impersonation
from cron_api import install_cron
from files_api import install_files
from logs_api import install_logs
from stats_api import install_stats
from wordpress_api import install_wordpress
from php_apps_api import install_php_apps
from git_deploy_api import install_git_deploy
from branding_api import install_branding
from docker_admin_api import install_docker_admin
from docker_apps_api import install_docker_apps, reserved as docker_apps_reserved
from ui_api import install_ui
from preferences_api import install_preferences

Operation = Literal['reconcile', 'deploy', 'restart-node', 'set-node-quota']
Quota = Literal['micro', 'small']
HELPER = '/usr/local/sbin/cloudpanel-demo-helper'


class JobRequest(BaseModel):
    model_config = ConfigDict(extra='forbid')
    operation: Operation
    quota: Quota | None = None

    @model_validator(mode='after')
    def quota_matches_operation(self):
        if (self.operation == 'set-node-quota') != (self.quota is not None):
            raise ValueError('quota is required only for set-node-quota')
        return self


def invoke_helper(action, quota=None):
    args = ['/usr/bin/sudo', '-n', HELPER, action]
    if quota is not None:
        args.append(quota)
    # Outputs are intentionally never logged or returned: provisioner failures may
    # include credential-bearing third-party CLI diagnostics.
    result = subprocess.run(args, capture_output=True, timeout=180, check=False,
                            env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'})
    if result.returncode:
        raise RuntimeError('Infrastructure operation failed; inspect locally as administrator')
    return json.loads(result.stdout)


class StrictModel(BaseModel):
    model_config = ConfigDict(extra='forbid')


class Login(StrictModel):
    username: str = Field(min_length=1, max_length=64, pattern=r'^[A-Za-z0-9._-]+$')
    password: str = Field(min_length=1, max_length=256, repr=False)


class UserCreate(Login):
    password: str = Field(min_length=12, max_length=256, repr=False)
    role: Literal['superadmin', 'reseller', 'customer']
    reseller_id: str | None = None


class UserUpdate(StrictModel):
    enabled: bool | None = None
    password: str | None = Field(default=None, min_length=12, max_length=256, repr=False)


class PasswordChange(StrictModel):
    current_password: str = Field(min_length=1, max_length=256, repr=False)
    new_password: str = Field(min_length=12, max_length=256, repr=False)
    # Invalidate every other session. The caller keeps its own session so an
    # accidental change does not lock an operator out of the current tab.
    sign_out_others: bool = True


# Deny-list for the most common leaked passwords and product-specific guesses.
# This is a floor, not a strength meter: pydantic already enforces 12 chars.
WEAK_PASSWORDS = frozenset({
    'password1234', 'password12345', '123456789012', 'qwertyuiop12',
    'letmein12345', 'welcome12345', 'administrator', 'cloudpanel12',
    'cloudpanel123', 'changeme1234', 'passw0rd1234', 'adminadmin12',
})
PASSWORD_CHANGE_LIMIT = 5
PASSWORD_CHANGE_WINDOW = 15


class Limits(StrictModel):
    max_customers: int = Field(ge=0, le=10000)
    max_sites: int = Field(ge=0, le=10000)
    ram_mb: int = Field(ge=0, le=1000000)
    cpu_millis: int = Field(ge=0, le=1000000)


class Assignment(StrictModel):
    owner_id: str | None = None


def invoke_provisioner(identifier):
    result = subprocess.run(['/usr/bin/sudo', '-n', '/usr/local/sbin/cloudpanel-site-helper', 'provision-site', identifier],
                            capture_output=True, timeout=600, check=False,
                            env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'})
    try:
        report = json.loads(result.stdout)
    except Exception:
        report = {}
    if result.returncode or report.get('status') != 'ready':
        # Only reviewed static stage codes cross the root boundary.
        stage = report.get('stage')
        raise ProvisionFailure(stage if stage in {'preflight','cloudpanel','account','starter','runtime','health','journal','manifest'} else 'runtime')
    return report

class ProvisionFailure(Exception):
    pass


def create_app(token_file=None, state_dir=None, runner=invoke_helper, dsn=None, legacy_enabled=None, provisioner=invoke_provisioner, releaser=invoke_release, networker=invoke_local_network, database_helper=invoke_db_helper, backup_trigger=None, backup_disk_free=None, monitoring_fetch=None, monitoring_exporter=None, waf_helper=None, php_helper=None, storage_helper=None, mail_env_path=None, mail_helper=None, mail_hasher=None, twofa_key=None, site_dns_helper=None, alias_helper=None, ui_proc_root='/proc', ui_service_probe=None, backup_encryption=None, web_rules_helper=None, backup_config=None, smtp_secret_helper=None, telegram_env_path=None, telegram_secret_helper=None, telegram_sender=None):
    # state_dir remains in signature solely for callers migrating from v1.
    token_path = Path(token_file or os.getenv('CONTROL_TOKEN_FILE', '/etc/cloudpanel-control/token'))
    allow_legacy = legacy_enabled if legacy_enabled is not None else os.getenv('CONTROL_LEGACY_TOKEN', '0') == '1'
    token = ''
    executor = ThreadPoolExecutor(max_workers=1, thread_name_prefix='control-job')
    auth_slots = threading.BoundedSemaphore(2)

    def connect():
        return pg_connect(dsn)

    def audit_login(event, username, request):
        # Own connection so the audit survives the 401/429 that ends the request.
        try:
            with connect() as db:
                safe_record(db, request, event, username=username)
        except Exception:
            pass

    @asynccontextmanager
    async def lifespan(app):
        nonlocal token
        if allow_legacy:
            token = token_path.read_text().strip()
            if len(token) < 32:
                raise RuntimeError('A protected legacy token is required')
        with connect() as db:
            if not db.execute('SELECT 1 FROM schema_migrations WHERE version=1').fetchone():
                raise RuntimeError('Run migrations as database owner first')
            # Backup/verify rows are owned by `cloudpanel-backup drain`: a
            # restart must not fail queued work that the timer will execute.
            db.execute("UPDATE jobs SET status='failed', result=%s, updated_at=now() WHERE status IN ('queued','running','pending','provisioning') AND operation NOT IN ('backup-run','verify-backup','install-app')", (json.dumps({'error': 'Service restarted; inspect infrastructure state before retrying'}),))
            db.execute("UPDATE sites SET state='failed',detail='Service interrupted; inspect and retry the existing site' WHERE state IN ('pending','provisioning')")
            db.execute("UPDATE jobs SET status='failed',result=%s,updated_at=now() WHERE status IN ('pending','provisioning')", (json.dumps({'error': 'Service interrupted; existing reservation retained'}),))
        try:
            with connect() as db:
                prune_audit(db)
        except Exception:
            pass
        recover_releases()
        recover_databases()
        recover_backups()
        recover_docker_apps()
        recover_php_apps()
        start_network()
        try:getattr(app.state,'start_quota_loop',lambda:None)()
        except Exception:pass
        try:getattr(app.state,'start_dbweb_sweeper',lambda:None)()
        except Exception:pass
        # Real systems only: tests run without the root helper.
        if os.path.exists('/usr/local/sbin/cloudpanel-updates-helper') and os.getenv('INVOCATION_ID'):
            try:getattr(app.state,'warm_updates',lambda:None)()
            except Exception:pass
        try:
            yield
        finally:
            try:getattr(app.state,'stop_quota_loop',lambda:None)()
            except Exception:pass
            try:getattr(app.state,'stop_dbweb_sweeper',lambda:None)()
            except Exception:pass
            stop_network()
            executor.shutdown(wait=True)

    app = FastAPI(title='Private CloudPanel control API', lifespan=lifespan,
                  docs_url=None, redoc_url=None, openapi_url=None)
    @app.exception_handler(RequestValidationError)
    async def validation_error(request, error):
        # Pydantic's default errors can echo credential inputs.
        return JSONResponse(status_code=422, content={'detail': 'Alan adı, müşteri ve profili kontrol edin. URL, IP, port, yol, www ve ayrılmış adlar kabul edilmez.' if request.url.path=='/sites' else 'Invalid request fields'})

    security = HTTPBearer(auto_error=False)

    def unauthenticated():
        return HTTPException(401, 'Invalid authentication', headers={'WWW-Authenticate': 'Bearer'})

    def authenticate(request: Request, credentials: HTTPAuthorizationCredentials | None = Depends(security)):
        bearer = credentials.credentials if credentials and credentials.scheme.lower() == 'bearer' else request.cookies.get(SESSION)
        if not bearer:
            raise unauthenticated()
        if credentials is not None and credentials.scheme.lower() == 'bearer' and allow_legacy and request.client.host in ('127.0.0.1', '::1') and hmac.compare_digest(bearer.encode(), token.encode()):
            return {'id': None, 'role': 'superadmin', 'reseller_id': None, 'legacy': True}
        with connect() as db:
            # An impersonation session dies with its operator: the operator
            # must still exist and be enabled (migration 040).
            user = db.execute("SELECT u.*, s.mfa_state AS session_mfa, s.impersonator_id, s.expires_at AS session_expires_at, iu.username AS impersonator_username FROM sessions s JOIN users u ON u.id=s.user_id LEFT JOIN users r ON r.id=u.reseller_id LEFT JOIN users iu ON iu.id=s.impersonator_id WHERE s.token_hash=%s AND s.expires_at>now() AND u.enabled AND (u.reseller_id IS NULL OR r.enabled) AND (s.impersonator_id IS NULL OR (iu.enabled AND iu.deleted_at IS NULL))", (digest(bearer),)).fetchone()
            if user and not panel_access.allowed(db, user, request):
                user = None
        if not user:
            raise unauthenticated()
        # A password-only session never passes the second step by omission.
        if user.get('session_mfa', 'verified') != 'verified':
            raise unauthenticated()
        if user.get('impersonator_id') and impersonation_denied(request.url.path, request.method):
            raise HTTPException(403, 'Müşteri olarak görüntülerken bu işlem yapılamaz')
        return user

    def superadmin(user):
        if user['role'] != 'superadmin':
            raise HTTPException(403, 'Superadmin required')

    def visible_site(user, site):
        if user['role'] == 'superadmin':
            return True
        if user['role'] == 'customer':
            return site['owner_id'] == user['id']
        return site.get('reseller_id') == user['id']

    def site_rows(db):
        return db.execute(
            'SELECT s.*,u.reseller_id,n.mode AS network_mode,n.state AS network_state,n.dns_state,n.tls_state,'
            'n.detail AS network_detail,n.expires AS tls_expires,n.fingerprint AS tls_fingerprint,'
            'p.max_children AS php_max_children,p.memory_limit_mb AS php_memory_limit_mb,'
            'p.max_requests AS php_max_requests,p.max_execution_time AS php_max_execution_time,'
            'p.request_terminate_timeout AS php_request_terminate_timeout,'
            'p.upload_max_filesize_mb AS php_upload_max_filesize_mb,p.post_max_size_mb AS php_post_max_size_mb,'
            'p.tasks_max AS php_tasks_max,p.cpu_millis AS php_cpu_millis,p.memory_max_mb AS php_memory_max_mb,'
            'p.composer_enabled AS php_composer_enabled,p.composer_scripts AS php_composer_scripts,'
            'st.bytes AS storage_bytes,st.files AS storage_files,st.quota_mb AS storage_quota_mb,'
            'st.measured_at AS storage_measured_at,'
            ' d.hostname AS public_dns_hostname,d.status AS public_dns_status,'
            ' d.last_error AS public_dns_error,d.record_id AS public_dns_record_id '
            'FROM sites s LEFT JOIN users u ON u.id=s.owner_id '
            'LEFT JOIN site_network n ON n.site_id=s.id '
            'LEFT JOIN site_php_settings p ON p.site_id=s.id '
            'LEFT JOIN site_storage st ON st.site_id=s.id '
            'LEFT JOIN site_dns d ON d.site_id=s.id ORDER BY s.id').fetchall()

    def usage(db, reseller_id):
        return dict(db.execute('SELECT count(*)::int AS max_sites,coalesce(sum(s.ram_mb),0)::int AS ram_mb,coalesce(sum(s.cpu_millis),0)::int AS cpu_millis FROM sites s JOIN users u ON u.id=s.owner_id WHERE u.reseller_id=%s', (reseller_id,)).fetchone(), max_customers=db.execute('SELECT count(*) AS n FROM users WHERE reseller_id=%s AND deleted_at IS NULL', (reseller_id,)).fetchone()['n'])

    def check_limits(db, reseller_id):
        if reseller_id is None:
            # A customer owned directly by the administrator has no reseller
            # quota; only the host admission envelope applies.
            return
        limits = db.execute('SELECT * FROM reseller_quotas WHERE reseller_id=%s', (reseller_id,)).fetchone()
        if not limits or any(v > limits[k] for k,v in usage(db,reseller_id).items()):
            raise HTTPException(409, 'Reseller quota exceeded')

    def admit_site(db, owner, domain, kind, profile, actor_id,
                   subscription_id=None, request_id=None):
        # Shared admission for POST /sites and the subscription domain routes.
        # The caller owns the transaction and serialization; the helper is only
        # scheduled after that transaction commits.
        request_id = request_id or str(uuid4())
        host = db.execute('SELECT coalesce(sum(ram_mb),0) AS ram,'
                          'coalesce(sum(cpu_millis),0) AS cpu FROM sites'
                          ' WHERE kind IS NOT NULL').fetchone()
        # The subscription's resource profile snapshot (plan values, migration
        # 065); a site without a subscription keeps the fixed profile template.
        values = subscription_profile(db, subscription_id, profile)
        requested = reservation(values)
        docker_ram, docker_cpu = docker_apps_reserved(db)
        host = {'ram': host['ram'] + docker_ram, 'cpu': host['cpu'] + docker_cpu}
        ram_limit, cpu_limit = admission_limits()
        if host['ram'] + requested[0] > ram_limit or host['cpu'] + requested[1] > cpu_limit:
            raise HTTPException(409, 'Host reservation capacity exceeded (%d MiB / %d milliCPU for new sites)'
                                % (ram_limit, cpu_limit))
        site_id, job_id = str(uuid4()), str(uuid4())
        ram, cpu = requested
        db.execute("INSERT INTO sites(id,domain,runtime,owner_id,ram_mb,cpu_millis,kind,profile,state,request_id,actor_id,subscription_id) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,'pending',%s,%s,%s)",
                   (site_id,domain,'php-fpm' if kind=='php' else kind,owner['id'],ram,cpu,kind,profile,request_id,actor_id,subscription_id))
        if kind!='php' and subscription_id is not None:
            # cloudpanel-node sizes the application from these columns (NULL = profile default).
            db.execute('UPDATE sites SET container_ram_mb=%s,container_cpu_millis=%s WHERE id=%s',
                       (*container_limits(values),site_id))
        if kind=='php':
            policy=php_settings(values)
            db.execute("INSERT INTO site_php_settings(site_id,max_children,memory_limit_mb,max_requests,max_execution_time,request_terminate_timeout,upload_max_filesize_mb,post_max_size_mb,tasks_max,cpu_millis,memory_max_mb) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                       (site_id,policy['max_children'],policy['memory_limit_mb'],policy['max_requests'],policy['max_execution_time'],policy['request_terminate_timeout'],policy['upload_max_filesize_mb'],policy['post_max_size_mb'],policy['tasks_max'],policy['cpu_millis'],policy['memory_max_mb']))
        # The disk limit is the subscription pool (quota.py); the per-site column
        # keeps its schema default and is no longer derived from the profile.
        db.execute("INSERT INTO site_storage(site_id,path) VALUES(%s,%s)",
                   (site_id,'/home/'+site_user(site_id)+'/storage'))
        if subscription_id is None:
            # Compatibility: an existing /sites caller gets a default subscription
            # and primary domain, so no runtime is orphaned after migration 021.
            subscription_id = ensure_default_subscription(db, owner, site_id, domain, actor_id, kind)
        if kind != 'php' and subscription_id:
            # max_apps (migration 067): the new row is already counted, so 0 more.
            enforce_count_limit(db, subscription_id, 'apps', amount=0)
        check_limits(db, owner['reseller_id'])
        db.execute("INSERT INTO jobs(id,operation,status,actor_id,site_id) VALUES(%s,'provision-site','pending',%s,%s)", (job_id,actor_id,site_id))
        return site_id, job_id

    @app.get('/health')
    def health():
        return {'status':'ok','service':'cloudpanel-control-dev'}

    @app.post('/auth/login')
    def login(body: Login, request: Request):
        # Only FAILED attempts count, keyed per source IP and per user+IP: an
        # attacker can no longer lock a user out from elsewhere by guessing
        # wrong (the account owner's own IP has its own counter). The check
        # runs before an Argon2 slot is taken, so a throttled source cannot
        # keep the two slots busy. The DB throttle survives restarts.
        username = body.username.lower()
        ip_key = digest('ip:'+request.client.host)
        pair_key = digest('user:'+username+'|ip:'+request.client.host)
        with connect() as db:
            db.execute("DELETE FROM login_limits WHERE window_at<now()-interval '15 minutes'")
            counts = {row['key']: row['attempts'] for row in db.execute(
                'SELECT key,attempts FROM login_limits WHERE key = ANY(%s)',
                ([ip_key, pair_key],)).fetchall()}
        if counts.get(pair_key, 0) >= 10 or counts.get(ip_key, 0) >= 50:
            audit_login('login_blocked', username, request)
            raise HTTPException(429, 'Try again later')

        def count_failure():
            with connect() as db:
                serialize(db)
                for key in sorted([ip_key, pair_key]):
                    db.execute('INSERT INTO login_limits(key,attempts) VALUES(%s,1) ON CONFLICT(key)'
                               ' DO UPDATE SET attempts=login_limits.attempts+1', (key,))

        # Two concurrent Argon2 operations bound memory.
        if not auth_slots.acquire(blocking=False):
            raise HTTPException(429, 'Try again later')
        try:
            with connect() as db:
                user = db.execute('SELECT u.*,r.enabled AS parent_enabled FROM users u LEFT JOIN users r ON r.id=u.reseller_id WHERE u.username=%s', (username,)).fetchone()
                valid = verify(user['password_hash'] if user else None, body.password)
                if not valid or not user['enabled'] or (user['reseller_id'] and not user['parent_enabled']):
                    audit_login('login_failed', username, request)
                    count_failure()
                    raise unauthenticated()
                serialize(db)
                # Recheck lifecycle after potentially expensive hash verification.
                current = db.execute('SELECT u.enabled,u.password_hash,r.enabled AS parent_enabled FROM users u LEFT JOIN users r ON r.id=u.reseller_id WHERE u.id=%s', (user['id'],)).fetchone()
                if current['password_hash'] != user['password_hash'] or not current['enabled'] or (user['reseller_id'] and not current['parent_enabled']):
                    audit_login('login_failed', username, request)
                    raise unauthenticated()
                db.execute('DELETE FROM login_limits WHERE key=%s', (pair_key,))
                panel_access.refuse_login(db, user, request)
                session, stage, seconds = begin_login(db, user, request, twofa_key)
                if PASSWORDS.check_needs_rehash(user['password_hash']):
                    db.execute('UPDATE users SET password_hash=%s WHERE id=%s', (PASSWORDS.hash(body.password),user['id']))
            result = {'access_token':session,'token_type':'bearer','expires_in':seconds,'user':public_user(user)}
            if stage != 'verified':
                result.update({'mfa_required':True,'mfa_stage':stage})
            return result
        finally:
            auth_slots.release()

    @app.get('/auth/me')
    def me(user=Depends(authenticate)):
        if user.get('legacy'):
            return {'role':'superadmin','legacy':True}
        out=public_user(user)
        if user.get('impersonator_id'):
            expires=user.get('session_expires_at')
            out['impersonation']={'by':user.get('impersonator_username'),'expires_at':expires.isoformat() if expires else None}
        return out

    @app.post('/auth/logout', status_code=204)
    def logout(request: Request,user=Depends(authenticate), credentials=Depends(security)):
        if user.get('legacy'):
            raise HTTPException(400, 'Disable legacy compatibility in service configuration')
        with connect() as db:
            db.execute('DELETE FROM sessions WHERE token_hash=%s', (digest(credentials.credentials if credentials else request.cookies.get(SESSION, '')),))

    @app.post('/auth/password', status_code=204)
    def change_password(body: PasswordChange, request: Request,
                        user=Depends(authenticate)):
        if user.get('legacy'):
            raise HTTPException(400,'A user session is required')
        # Durable throttle: the counter survives a service restart, unlike an
        # in-process dict. Ten wrong guesses plus five changes per window is
        # enough for a human and useless for a password oracle.
        with connect() as db:
            serialize(db)
            db.execute("DELETE FROM login_limits WHERE window_at<now()-make_interval(mins => %s)",
                       (PASSWORD_CHANGE_WINDOW,))
            row = db.execute(
                'INSERT INTO login_limits(key,attempts) VALUES(%s,1)'
                ' ON CONFLICT (key) DO UPDATE SET attempts=login_limits.attempts+1'
                ' RETURNING attempts',
                (digest('pwchange:'+str(user['id'])),)).fetchone()
        if row['attempts'] > PASSWORD_CHANGE_LIMIT:
            with connect() as db:
                safe_record(db, request, 'password_change_throttled', user=user)
            raise HTTPException(429, 'Too many password attempts')
        if not verify(user['password_hash'], body.current_password):
            with connect() as db:
                safe_record(db, request, 'password_change_failed', user=user,
                            meta={'reason': 'current_password'})
            raise unauthenticated()
        candidate = body.new_password
        if (candidate == body.current_password
                or candidate.lower() in WEAK_PASSWORDS
                or user['username'].lower() in candidate.lower()):
            with connect() as db:
                safe_record(db, request, 'password_change_failed', user=user,
                            meta={'reason': 'weak'})
            raise HTTPException(422, 'Parola çok zayıf: kullanıcı adını içermemeli ve yaygın bir parola olmamalı')
        encoded = PASSWORDS.hash(candidate)
        bearer = request.headers.get('authorization') or ''
        token = bearer.split(' ', 1)[1].strip() if bearer.lower().startswith('bearer ') else ''
        token = token or request.cookies.get(SESSION, '')
        with connect() as db:
            serialize(db)
            current = db.execute('SELECT password_hash FROM users WHERE id=%s',
                                 (user['id'],)).fetchone()
            if not current or current['password_hash'] != user['password_hash']:
                raise unauthenticated()
            db.execute('UPDATE users SET password_hash=%s WHERE id=%s',
                       (encoded, user['id']))
            revoked = 0
            if body.sign_out_others:
                revoked = db.execute(
                    'DELETE FROM sessions WHERE user_id=%s AND token_hash<>%s',
                    (user['id'], digest(token) if token else '')).rowcount
        with connect() as db:
            safe_record(db, request, 'password_change', user=user,
                        meta={'sessions_revoked': int(revoked or 0),
                              'sign_out_others': bool(body.sign_out_others)})

    @app.get('/users')
    def users(user=Depends(authenticate)):
        if user['role']=='customer':
            raise HTTPException(403,'User management unavailable')
        with connect() as db:
            rows = db.execute('SELECT * FROM users WHERE deleted_at IS NULL AND (%s OR reseller_id=%s) ORDER BY username LIMIT 1000', (user['role']=='superadmin',user['id'])).fetchall()
        return {'users':[public_user(r) for r in rows]}

    @app.post('/users', status_code=201)
    def create_user(body:UserCreate,user=Depends(authenticate)):
        if user['role']=='customer' or (user['role']=='reseller' and (body.role!='customer' or body.reseller_id!=user['id'])):
            raise HTTPException(403,'User management unavailable')
        if body.reseller_id == '':
            body.reseller_id = None
        if body.role!='customer' and body.reseller_id is not None:
            raise HTTPException(422,'Only customers can belong to a reseller')
        # Plesk-style: a superadmin may own customers directly (no reseller);
        # a reseller always creates its own customers (checked above).
        encoded=PASSWORDS.hash(body.password)
        try:
            with connect() as db:
                serialize(db)
                if body.reseller_id:
                    parent=db.execute("SELECT * FROM users WHERE id=%s AND role='reseller' AND enabled AND deleted_at IS NULL", (body.reseller_id,)).fetchone()
                    if not parent:
                        raise HTTPException(404,'Reseller not found')
                row=db.execute('INSERT INTO users(id,username,password_hash,role,reseller_id) VALUES(%s,%s,%s,%s,%s) RETURNING *', (str(uuid4()),body.username.lower(),encoded,body.role,body.reseller_id)).fetchone()
                if body.role=='reseller':
                    db.execute('INSERT INTO reseller_quotas VALUES(%s,0,0,0,0)',(row['id'],))
                if body.reseller_id:
                    check_limits(db,body.reseller_id)
            return public_user(row)
        except UniqueViolation:
            raise HTTPException(409,'Bu kullanıcı adı zaten kullanılıyor.') from None

    @app.patch('/users/{user_id}')
    def update_user(user_id:str,body:UserUpdate,user=Depends(authenticate)):
        encoded=PASSWORDS.hash(body.password) if body.password else None
        with connect() as db:
            serialize(db)
            target=db.execute('SELECT * FROM users WHERE id=%s',(user_id,)).fetchone()
            if not target or (user['role']!='superadmin' and not (user['role']=='reseller' and target['role']=='customer' and target['reseller_id']==user['id'])):
                raise HTTPException(404,'User not found')
            if body.enabled is False and target['role']=='superadmin' and target['enabled']:
                if target['id']==user['id'] or db.execute("SELECT count(*) AS n FROM users WHERE role='superadmin' AND enabled").fetchone()['n']<=1:
                    raise HTTPException(409,'Cannot disable self or last superadmin')
            if body.enabled is not None:
                db.execute('UPDATE users SET enabled=%s WHERE id=%s',(body.enabled,user_id))
            if encoded:
                db.execute('UPDATE users SET password_hash=%s WHERE id=%s',(encoded,user_id))
            if encoded or body.enabled is False:
                db.execute('DELETE FROM sessions WHERE user_id=%s OR user_id IN (SELECT id FROM users WHERE reseller_id=%s)',(user_id,user_id))
            return public_user(db.execute('SELECT * FROM users WHERE id=%s',(user_id,)).fetchone())

    @app.get('/resellers/{reseller_id}/quota')
    def get_quota(reseller_id:str,user=Depends(authenticate)):
        if user['role']!='superadmin' and not(user['role']=='reseller' and user['id']==reseller_id):
            raise HTTPException(404,'Reseller not found')
        with connect() as db:
            row=db.execute('SELECT * FROM reseller_quotas WHERE reseller_id=%s',(reseller_id,)).fetchone()
            if not row: raise HTTPException(404,'Reseller not found')
            return {'limits':row,'usage':usage(db,reseller_id)}

    @app.put('/resellers/{reseller_id}/quota')
    def set_quota(reseller_id:str,body:Limits,user=Depends(authenticate)):
        superadmin(user)
        with connect() as db:
            serialize(db)
            if not db.execute('SELECT 1 FROM reseller_quotas WHERE reseller_id=%s',(reseller_id,)).fetchone():
                raise HTTPException(404,'Reseller not found')
            db.execute('UPDATE reseller_quotas SET max_customers=%s,max_sites=%s,ram_mb=%s,cpu_millis=%s WHERE reseller_id=%s',(*body.model_dump().values(),reseller_id))
            check_limits(db,reseller_id)
        return {'status':'updated'}

    @app.put('/sites/{site_id}/owner')
    def assign(site_id:str,body:Assignment,user=Depends(authenticate)):
        superadmin(user)
        with connect() as db:
            serialize(db)
            if db.execute("SELECT 1 FROM jobs WHERE status IN ('queued','running','pending','provisioning')").fetchone():
                raise HTTPException(409,'Wait for infrastructure jobs before changing ownership')
            current_site=db.execute('SELECT kind FROM sites WHERE id=%s',(site_id,)).fetchone()
            if current_site and current_site['kind']:
                raise HTTPException(409,'New site ownership is immutable in this milestone')
            if body.owner_id:
                owner=db.execute("SELECT u.* FROM users u LEFT JOIN users r ON r.id=u.reseller_id WHERE u.id=%s AND u.role='customer' AND u.enabled AND (u.reseller_id IS NULL OR r.enabled)",(body.owner_id,)).fetchone()
                if not owner: raise HTTPException(404,'Active customer not found')
            if not db.execute('UPDATE sites SET owner_id=%s WHERE id=%s RETURNING id',(body.owner_id,site_id)).fetchone():
                raise HTTPException(404,'Site not found')
            if body.owner_id: check_limits(db,owner['reseller_id'])
        return {'status':'updated'}

    @app.get('/sites')
    def sites(infrastructure:bool=False,user=Depends(authenticate)):
        settle_releases()
        flush_network()
        flush_finished()
        with connect() as db:
            rows=[r for r in site_rows(db) if visible_site(user,r)]
        # Never return global helper inventory to a scoped principal.
        response={'sites':rows}
        # Opt-in: the demo inventory spawns a root helper and docker, and the
        # panel polls this route on every refresh without using it.
        if infrastructure and user['role']=='superadmin':
            try: response['infrastructure']=runner('status')
            except Exception: raise HTTPException(503,'Infrastructure status unavailable') from None
        return response

    finished_provisions = {}
    finished_lock = threading.Lock()

    def flush_finished():
        # A helper has already exited before entering this map. Database outages
        # must never make an active helper retryable. Reads reconcile after recovery.
        completed_sites=[];suspended=False
        with finished_lock:
            for job_id, (site_id,state,detail,result) in list(finished_provisions.items()):
                with connect() as db:
                    serialize(db)
                    db.execute('UPDATE sites SET state=%s,detail=%s WHERE id=%s', (state,detail,site_id))
                    db.execute('UPDATE jobs SET status=%s,result=%s,updated_at=now() WHERE id=%s', (state,json.dumps(result),job_id))
                    # The subscription may have been suspended while this job ran.
                    rows=db.execute("UPDATE domains d SET status=CASE WHEN %s<>'ready' THEN 'failed' WHEN EXISTS(SELECT 1 FROM subscriptions sub WHERE sub.id=d.subscription_id AND sub.status='suspended') THEN 'suspended' ELSE 'active' END,updated_at=now() WHERE d.site_id=%s AND d.status NOT IN ('deleted','suspended') RETURNING d.status", (state, site_id)).fetchall()
                    suspended=suspended or any(row['status']=='suspended' for row in rows)
                del finished_provisions[job_id]
                if state=='ready':completed_sites.append(site_id)
        if suspended:
            try:(getattr(app.state,'suspend_apply',None) or default_suspend_apply)()
            except Exception:pass
        for site_id in completed_sites:
            try:auto_network(site_id)
            except Exception:pass
            # Tag the new trees with the subscription's disk project and set its
            # limit. Never fails a provisioning: errors are stored and retried.
            try:quota.apply_site(connect,site_id,reason='site-ready')
            except Exception:pass

    def run_provision(job_id, site_id):
        state,detail,result = 'failed','Database unavailable before provisioning; reservation retained.',{'stage':'database'}
        try:
            started = False
            for attempt in range(3):
                try:
                    with connect() as db:
                        db.execute("UPDATE jobs SET status='provisioning',updated_at=now() WHERE id=%s", (job_id,))
                        db.execute("UPDATE sites SET state='provisioning',detail=NULL WHERE id=%s", (site_id,))
                    started = True
                    break
                except Exception:
                    time.sleep(.1*(attempt+1))
            if started:
                try:
                    result = provisioner(site_id)
                    state,detail = 'ready',None
                except Exception as error:
                    stage = str(error) if isinstance(error, ProvisionFailure) else 'runtime'
                    detail = 'Provisioning stopped at '+stage+'; reservation retained. Administrator inspection may be required.'
                    result = {'error':detail,'stage':stage}
        finally:
            with finished_lock:
                finished_provisions[job_id]=(site_id,state,detail,result)
            for attempt in range(3):
                try:
                    flush_finished()
                    break
                except Exception:
                    time.sleep(.1*(attempt+1))

    @app.post('/sites', status_code=202)
    def create_site(body: SiteCreate, user=Depends(authenticate)):
        if user['role'] == 'customer' or user.get('legacy'):
            raise HTTPException(403, 'Site creation requires an administrator or reseller user session')
        owner_id, request_id = str(body.owner_id), str(body.request_id)
        try:
            with connect() as db:
                serialize(db)
                owner = db.execute("SELECT u.* FROM users u LEFT JOIN users r ON r.id=u.reseller_id WHERE u.id=%s AND u.role='customer' AND u.enabled AND (u.reseller_id IS NULL OR r.enabled)", (owner_id,)).fetchone()
                if not owner or (user['role']=='reseller' and owner['reseller_id'] != user['id']):
                    raise HTTPException(404, 'Active customer not found')
                prior = db.execute('SELECT * FROM sites WHERE actor_id=%s AND request_id=%s', (user['id'], request_id)).fetchone()
                if prior:
                    if (prior['domain'],prior['kind'],prior['profile'],prior['owner_id']) != (body.domain,body.kind,body.profile,owner_id):
                        raise HTTPException(409, 'Request ID was already used for different site fields')
                    job = db.execute("SELECT id,status FROM jobs WHERE site_id=%s AND operation='provision-site'", (prior['id'],)).fetchone()
                    return {'site_id':prior['id'], **job, 'replayed':True}
                if user['role']=='reseller':
                    # This path sells the default 'micro' subscription; the runtime
                    # profile must also come from a plan open to the reseller.
                    allowed=reseller_plan_keys(db,user['id'])
                    if 'micro' not in allowed or body.profile not in {plan_profile(db,key) for key in allowed}:
                        raise HTTPException(403, 'Bu servis planı bayiniz için açık değil.')
                if db.execute("SELECT count(*) AS n FROM jobs WHERE status IN ('queued','running','pending','provisioning')").fetchone()['n'] >= 4:
                    raise HTTPException(429, 'At most four outstanding jobs are allowed')
                site_id, job_id = admit_site(db, owner, body.domain, body.kind,
                                             body.profile, user['id'],
                                             request_id=request_id)
            executor.submit(run_provision, job_id, site_id)
            return {'site_id':site_id,'id':job_id,'status':'pending','url':'/jobs/'+job_id}
        except UniqueViolation:
            raise HTTPException(409, 'Domain is already reserved') from None

    @app.post('/sites/{site_id}/retry', status_code=202)
    def retry_site(site_id:UUID, user=Depends(authenticate)):
        settle_releases()
        flush_network()
        flush_finished()
        if user['role']=='customer':
            raise HTTPException(403, 'Site creation requires administrator or reseller')
        with connect() as db:
            serialize(db)
            site = next((s for s in site_rows(db) if s['id']==str(site_id) and visible_site(user,s)), None)
            if not site or not site['kind']:
                raise HTTPException(404, 'Site not found')
            owner = db.execute('SELECT u.enabled,(u.reseller_id IS NULL OR r.enabled) AS parent_enabled FROM users u LEFT JOIN users r ON r.id=u.reseller_id WHERE u.id=%s', (site['owner_id'],)).fetchone()
            if not owner or not owner['enabled'] or not owner['parent_enabled']:
                raise HTTPException(409, 'Site owner is disabled')
            if site['state']!='failed':
                raise HTTPException(409, 'Only a failed site can be retried')
            if db.execute("SELECT 1 FROM subscriptions WHERE id=%s AND status='suspended'", (site['subscription_id'],)).fetchone():
                raise HTTPException(409, 'Abonelik askıda; önce aboneliği etkinleştirin')
            if db.execute("SELECT count(*) AS n FROM jobs WHERE status IN ('queued','running','pending','provisioning')").fetchone()['n']>=4:
                raise HTTPException(429, 'At most four outstanding jobs are allowed')
            job = db.execute("UPDATE jobs SET status='pending',result=NULL,updated_at=now() WHERE site_id=%s AND operation='provision-site' RETURNING id", (str(site_id),)).fetchone()
            db.execute("UPDATE sites SET state='pending',detail=NULL WHERE id=%s", (str(site_id),))
        executor.submit(run_provision, job['id'], str(site_id))
        return {'site_id':str(site_id),'id':job['id'],'status':'pending'}

    def run_job(identifier,body):
        with connect() as db:
            db.execute("UPDATE jobs SET status='running',updated_at=now() WHERE id=%s",(identifier,))
        try:
            result=runner(body.operation,body.quota); status='succeeded'
        except Exception:
            result={'error':'Infrastructure operation failed; inspect locally as administrator before retrying'}; status='failed'
        with connect() as db:
            db.execute('UPDATE jobs SET status=%s,result=%s,updated_at=now() WHERE id=%s',(status,json.dumps(result),identifier))

    @app.post('/jobs',status_code=202)
    def submit(body:JobRequest,user=Depends(authenticate)):
        with connect() as db:
            serialize(db)
            if user['role']!='superadmin':
                node=next((r for r in site_rows(db) if r['id']=='node-demo'), None)
                if node is None or not visible_site(user,node) or body.operation!='restart-node':
                    raise HTTPException(403,'Operation requires superadmin or owned Node restart')
            if db.execute("SELECT count(*) AS n FROM jobs WHERE status IN ('queued','running','pending','provisioning')").fetchone()['n']>=4:
                raise HTTPException(429,'At most four outstanding jobs are allowed')
            identifier=str(uuid4())
            site_id='node-demo' if body.operation in ('restart-node','set-node-quota') else None
            db.execute("INSERT INTO jobs(id,operation,quota,status,actor_id,site_id) VALUES(%s,%s,%s,'queued',%s,%s)",(identifier,body.operation,body.quota,user['id'],site_id))
        executor.submit(run_job,identifier,body)
        return {'id':identifier,'status':'queued','url':'/jobs/'+identifier}

    @app.get('/jobs')
    def jobs(user=Depends(authenticate)):
        settle_releases()
        flush_network()
        flush_finished()
        with connect() as db:
            owned=[r['id'] for r in site_rows(db) if visible_site(user,r)]
            rows=db.execute('SELECT * FROM jobs WHERE (%s OR site_id=ANY(%s)) ORDER BY created_at DESC LIMIT 100',(user['role']=='superadmin',owned)).fetchall()
        for row in rows: row['result']=json.loads(row['result']) if row['result'] else None
        return {'jobs':rows}

    @app.get('/jobs/{job_id}')
    def job(job_id:UUID,user=Depends(authenticate)):
        settle_releases()
        flush_network()
        flush_finished()
        with connect() as db:
            row=db.execute('SELECT * FROM jobs WHERE id=%s',(str(job_id),)).fetchone()
            owned=[r['id'] for r in site_rows(db) if visible_site(user,r)]
        if not row or (user['role']!='superadmin' and row['site_id'] not in owned):
            raise HTTPException(404,'Job not found')
        row['result']=json.loads(row['result']) if row['result'] else None
        return row
    flush_releases,recover_releases = install_releases(app,connect,authenticate,visible_site,site_rows,executor,releaser)
    flush_network,auto_network,start_network,stop_network = install_local_network(app,connect,authenticate,executor,networker)
    recover_databases = install_databases(app,connect,authenticate,executor,database_helper)
    recover_backups = install_backups(app, connect, authenticate, executor, trigger=backup_trigger, disk_free=backup_disk_free, encryption_runner=backup_encryption, config_runner=backup_config)

    def settle_releases():
        flush_releases()
    install_monitoring(app, connect, authenticate, superadmin,
                       exporter_url=monitoring_exporter, fetch=monitoring_fetch)
    install_waf(app, connect, authenticate, superadmin, site_rows, helper=waf_helper)
    install_waf_soak(app, connect, authenticate, superadmin)
    install_php_hardening(app, connect, authenticate, superadmin, visible_site, helper=php_helper)
    # Per-site PHP version selection is an extension of the hardening surface:
    # the POST switch route and the superadmin version matrix share the same
    # root helper and write the same site_php_settings row.
    install_php_versions(app, connect, authenticate, superadmin, visible_site)
    install_storage(app, connect, authenticate, visible_site, helper=storage_helper)
    install_mailer(app, connect, authenticate, superadmin, env_path=mail_env_path)
    from auth_2fa import record as audit_record
    install_notifications(app, connect, authenticate, superadmin, env_path=mail_env_path,
                          secret_helper=smtp_secret_helper, weak_passwords=WEAK_PASSWORDS,
                          record=audit_record)
    from telegram_api import install_telegram
    install_telegram(app, connect, authenticate, superadmin, env_path=telegram_env_path,
                     secret_helper=telegram_secret_helper, sender=telegram_sender,
                     record=audit_record)
    install_mail_hosting(app, connect, authenticate, superadmin, helper=mail_helper, hasher=mail_hasher)
    from site_dns_api import install_site_dns
    install_site_dns(app, connect, authenticate, visible_site, helper=site_dns_helper)
    install_subscriptions(app, connect, authenticate, superadmin, admit_site,
                          lambda job_id, site_id: executor.submit(
                              run_provision, job_id, site_id),
                          alias_helper=alias_helper)
    # Per-domain tabs. Each router enforces its own subscription-scoped RBAC
    # and reaches root through an exact-verb helper; the API never gets root.
    install_dns(app, connect, authenticate)
    install_domain_ssl(app, connect, authenticate, visible_site)
    install_web_rules(app, connect, authenticate, web_rules_helper)
    install_sftp(app, connect, authenticate)
    panel_access.install_panel_access(app, connect, authenticate)
    install_host(app, connect, authenticate)
    install_firewall(app, connect, authenticate)
    install_disk_usage(app, connect, authenticate)
    install_security_overview(app, connect, authenticate)
    install_site_commands(app, connect, authenticate)
    install_node(app, connect, authenticate)
    install_site_type(app, connect, authenticate)
    install_site_alerts(app, connect, authenticate)
    install_uptime(app, connect, authenticate, superadmin, visible_site)
    install_mail_domains(app, connect, authenticate, helper=mail_helper,
                         hasher=mail_hasher)
    install_mail_setup(app, connect)
    # Mailbox restore (merge-only), queue, delivery log and RBL status.
    install_mail_ops(app, connect, authenticate, superadmin, helper=mail_helper,
                     executor=executor)
    install_customers(app, connect, authenticate, superadmin)
    install_resellers(app, connect, authenticate, superadmin)
    # Billing: invoices, manual payments and the suspend/resume loop.
    install_billing(app, connect, authenticate, superadmin)
    install_updates(app, connect, authenticate, superadmin)
    install_panel_release(app, authenticate, superadmin)
    install_preview(app, connect, authenticate)
    install_impersonation(app, connect, authenticate)
    install_cron(app, connect, authenticate)
    install_files(app, connect, authenticate, visible_site)
    install_logs(app, connect, authenticate, visible_site)
    install_stats(app, connect, authenticate, superadmin)
    install_ui(app, connect, authenticate, superadmin,
               fetch=monitoring_fetch, exporter_url=monitoring_exporter,
               proc_root=ui_proc_root, service_probe=ui_service_probe)
    # Self-scoped UI preferences (theme, language, page size, landing page).
    install_preferences(app, connect, authenticate)
    install_wordpress(app, connect, authenticate, visible_site)
    recover_php_apps = install_php_apps(app, connect, authenticate, database_helper=database_helper)
    # Git deployment keeps its secrets in 0600 files and reaches root through a
    # reviewed exact-verb helper.
    install_git_deploy(app, connect, authenticate, visible_site, executor=executor)
    # White-label branding (public /branding + audited settings/assets) and the
    # per-site Docker control router. Both reach root only through reviewed
    # exact-verb helpers and keep their own RBAC.
    install_branding(app, connect, authenticate, superadmin)
    recover_docker_apps = install_docker_apps(app, connect, authenticate)
    install_docker_admin(app, connect, authenticate)
    twofa = install_2fa(app, connect, key_path=twofa_key)
    install_browser(app, connect, login, logout, authenticate, Login, twofa=twofa,
                    pending_seconds=PENDING_SECONDS)
    return app


app=create_app()
