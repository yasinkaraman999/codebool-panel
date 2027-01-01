"""Per-domain TLS management API: status, reissue, HSTS, redirect and ACME.

The API is a validating front end over the root-owned
``cloudpanel-domain-ssl`` helper. It never parses certificates or touches
nginx itself; every mutation goes through the helper's exact-argv verbs with a
JSON payload on stdin. This module only:

* resolves a ``domains`` row (and its alias target) and checks visibility,
* enforces RBAC: superadmin edits everything, a reseller edits its own
  customers' domains, a customer has read-only access (M1),
* requires typed confirmation for a certificate reissue,
* returns helper codes as 404/409/422/502 without echoing helper stderr,
* keeps an in-process job registry so a slow reissue/ACME request is polled.

No key material, private path list or ACME credential is ever returned.
"""
from __future__ import annotations

import json
import re
import subprocess
import threading
import uuid
from concurrent.futures import ThreadPoolExecutor

from fastapi import Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field

HELPER = '/usr/local/sbin/cloudpanel-domain-ssl'
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'}
UUID_RE = re.compile(r'\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z')
MAX_AGE_CEILING = 63072000
PRELOAD_MIN_AGE = 31536000
JOB_LIMIT = 200

DOMAIN_SQL = (
    'SELECT d.id,d.hostname,d.kind,d.parent_domain_id,d.site_id,d.status,'
    ' d.dns_mode,d.dns_credential,'
    ' d.ssl_enabled,sub.owner_user_id,sub.reseller_id,'
    ' u.reseller_id AS owner_reseller,p.hostname AS parent_hostname'
    ' FROM domains d JOIN subscriptions sub ON sub.id=d.subscription_id'
    ' LEFT JOIN domains p ON p.id=d.parent_domain_id'
    ' LEFT JOIN users u ON u.id=sub.owner_user_id'
    ' WHERE d.id=%s AND d.status<>\'deleted\'')
ALIAS_SQL = (
    'SELECT id,hostname FROM domains WHERE parent_domain_id=%s'
    ' AND kind=\'alias\' AND status<>\'deleted\' ORDER BY hostname')


class StrictModel(BaseModel):
    model_config = ConfigDict(extra='forbid')


class ReissueRequest(StrictModel):
    include_aliases: bool = True
    # Typed confirmation: repeat the domain hostname.
    confirm: str = Field(min_length=1, max_length=253)


class HstsRequest(StrictModel):
    enabled: bool
    max_age: int = Field(default=31536000, ge=0, le=MAX_AGE_CEILING)
    include_subdomains: bool = False
    preload: bool = False


class ForceHttpsRequest(StrictModel):
    enabled: bool


class LetsEncryptRequest(StrictModel):
    email: str = Field(min_length=3, max_length=254, pattern=r'^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$')
    include_aliases: bool = False
    confirm: str = Field(min_length=1, max_length=253)


def invoke_helper(action, payload, timeout=120):
    """One exact verb; JSON on stdin, one JSON object on stdout."""
    try:
        result = subprocess.run(
            ['/usr/bin/sudo', '-n', HELPER, action],
            input=json.dumps(payload).encode(), capture_output=True,
            timeout=timeout, check=False, env=ENV)
    except (OSError, subprocess.SubprocessError):
        raise RuntimeError('domain SSL helper unavailable') from None
    try:
        data = json.loads(result.stdout or b'{}')
    except (ValueError, TypeError):
        raise RuntimeError('domain SSL helper returned an invalid payload') from None
    if not isinstance(data, dict):
        raise RuntimeError('domain SSL helper returned an invalid payload')
    return data


def raise_for_helper(data):
    if data.get('status') == 'ok':
        return
    code = data.get('code')
    message = str(data.get('message') or 'TLS operation failed')[:300]
    if code in ('vhost_missing',):
        raise HTTPException(404, message)
    if code in ('busy', 'use_letsencrypt', 'imported_certificate'):
        raise HTTPException(409, message)
    if code in ('invalid_request', 'invalid_email', 'invalid_max_age',
                'invalid_preload', 'sans_limit', 'hsts_unmanaged',
                'force_https_unmanaged', 'no_tls_vhost', 'no_http_vhost', 'single_label',
                'private_name', 'dns_missing', 'dns_elsewhere', 'cloudflare_origin',
                'cert_missing', 'cert_unreadable', 'invalid_key', 'key_encrypted', 'key_mismatch',
                'invalid_certificate', 'certificate_expired', 'certificate_name'):
        raise HTTPException(422, message)
    if code in ('acme_unavailable', 'helper_missing'):
        raise HTTPException(503, message)
    raise HTTPException(502, message)


class JobRegistry:
    """Small in-process registry: no migration, cleared on restart."""

    def __init__(self, limit=JOB_LIMIT):
        self.limit = limit
        self.rows = {}
        self.order = []
        self.lock = threading.Lock()

    def create(self, domain_id, action):
        job_id = str(uuid.uuid4())
        with self.lock:
            self.rows[job_id] = {'id': job_id, 'domain_id': domain_id,
                                 'action': action, 'status': 'queued',
                                 'created_at': _stamp(), 'started_at': None,
                                 'finished_at': None, 'result': None,
                                 'error': None}
            self.order.append(job_id)
            while len(self.order) > self.limit:
                self.rows.pop(self.order.pop(0), None)
        return job_id

    def start(self, job_id):
        with self.lock:
            row = self.rows.get(job_id)
            if row:
                row['status'] = 'running'
                row['started_at'] = _stamp()

    def finish(self, job_id, *, result=None, error=None):
        with self.lock:
            row = self.rows.get(job_id)
            if row:
                row['status'] = 'failed' if error else 'succeeded'
                row['finished_at'] = _stamp()
                row['result'] = result
                row['error'] = error

    def get(self, job_id):
        with self.lock:
            row = self.rows.get(job_id)
            return dict(row) if row else None


def _stamp():
    from datetime import UTC, datetime
    return datetime.now(UTC).isoformat()


class UploadRequest(StrictModel):
    private_key: str = Field(min_length=1, max_length=20000, repr=False)
    certificate: str = Field(min_length=1, max_length=60000)


def install_domain_ssl(app, connect, authenticate, visible_site=None,
                       helper=None, executor=None, jobs=None):
    call = helper or invoke_helper
    registry = jobs or JobRegistry()
    pool = executor or ThreadPoolExecutor(max_workers=1,
                                          thread_name_prefix='domain-ssl')

    def call_helper(action, payload, timeout=120):
        try:
            data = call(action, payload)
        except HTTPException:
            raise
        except Exception:  # noqa: BLE001 - helper failures are opaque
            raise HTTPException(
                503, 'TLS helper failed; an administrator must inspect the server') from None
        if not isinstance(data, dict):
            raise HTTPException(503, 'TLS helper returned an invalid payload')
        return data

    def fetch(db, domain_id):
        if not UUID_RE.match(str(domain_id)):
            raise HTTPException(404, 'Domain not found')
        return db.execute(DOMAIN_SQL, (str(domain_id),)).fetchone()

    def can_view(user, row):
        if not row:
            return False
        if user['role'] == 'superadmin':
            return True
        if user['role'] == 'customer':
            return row['owner_user_id'] == user['id']
        return row['reseller_id'] == user['id'] or row['owner_reseller'] == user['id']

    def can_edit(user, row):
        return can_view(user, row) and user['role'] in ('superadmin', 'reseller')

    def resolve(db, row):
        """Follow alias parents until the row that owns the certificate."""
        current = row
        seen = set()
        while current and current['kind'] == 'alias' and current['parent_domain_id']:
            if current['id'] in seen:
                break
            seen.add(current['id'])
            current = fetch(db, current['parent_domain_id'])
        return current or row

    def aliases_for(db, root):
        rows = db.execute(ALIAS_SQL, (root['id'],)).fetchall()
        return [{'id': str(item['id']), 'hostname': item['hostname']}
                for item in rows]

    def dns_fields(root, payload):
        """HTTP-01 first; DNS-01 needs to know the zone's provider."""
        mode = root.get('dns_mode') if hasattr(root, 'get') else None
        if mode:
            payload['dns_mode'] = mode
            if root.get('dns_credential'):
                payload['dns_credential'] = root['dns_credential']
        return payload

    def load(db, user, domain_id):
        row = fetch(db, domain_id)
        if not can_view(user, row):
            raise HTTPException(404, 'Domain not found')
        return row, resolve(db, row)

    def compose(db, user, row, root):
        editable = can_edit(user, row)
        base = {
            'domain_id': row['id'],
            'hostname': row['hostname'],
            'kind': row['kind'],
            'status': row['status'],
            'ssl_enabled': bool(row['ssl_enabled']),
            'target': {'domain_id': root['id'], 'hostname': root['hostname'],
                       'kind': root['kind']},
            'alias_of': root['hostname'] if row['id'] != root['id'] else None,
            'role': user['role'],
            'editable': editable,
            'available': False,
            'error': None,
            'source': None,
            'issuer': None,
            'subject': None,
            'not_before': None,
            'not_after': None,
            'days_left': None,
            'sans': [],
            'key_mode': None,
            'key_matches': False,
            'chain_valid': False,
            'chain_error': None,
            'vhosts': [],
            'hsts': {'enabled': False, 'max_age': None, 'include_subdomains': False,
                     'preload': False, 'vhosts': 0, 'unmanaged': False},
            'force_https': {'enabled': False, 'vhosts': 0, 'unmanaged': False,
                            'verification': None},
            'letsencrypt': {'eligible': False, 'reason': None, 'detail': None},
        }
        aliases = aliases_for(db, root)
        data = call_helper('status', dns_fields(root, {'domain': root['hostname']}))
        if data.get('status') == 'ok':
            for key in ('available', 'source', 'issuer', 'subject', 'not_before',
                        'not_after', 'days_left', 'sans', 'key_mode',
                        'key_matches', 'chain_valid', 'chain_error', 'vhosts',
                        'hsts', 'force_https', 'letsencrypt', 'reason'):
                if key in data:
                    base[key] = data[key]
        else:
            base['error'] = str(data.get('code') or 'status_unavailable')[:120]
            base['error_detail'] = str(data.get('message') or '')[:300]
        if base.get('hsts') is None:
            base['hsts'] = {'enabled': False, 'max_age': None,
                            'include_subdomains': False, 'preload': False,
                            'vhosts': 0, 'unmanaged': False}
        if base.get('force_https') is None:
            base['force_https'] = {'enabled': False, 'vhosts': 0,
                                   'unmanaged': False, 'verification': None}
        covered = {str(value).lower() for value in base.get('sans') or []}
        base['aliases'] = [dict(item, covered=item['hostname'].lower() in covered)
                           for item in aliases]
        base['alias_sans_missing'] = [item['hostname'] for item in base['aliases']
                                      if not item['covered']]
        return base

    def run_job(job_id, action, payload):
        registry.start(job_id)
        try:
            data = call_helper(action, payload)
            raise_for_helper(data)
            registry.finish(job_id, result=data)
        except HTTPException as error:
            registry.finish(job_id, error={'status_code': error.status_code,
                                           'detail': str(error.detail)[:300]})
        except Exception:  # noqa: BLE001 - never leak internals into a job row
            registry.finish(job_id, error={'status_code': 502,
                                           'detail': 'TLS operation failed'})

    def submit(domain_id, action, payload):
        job_id = registry.create(domain_id, action)
        pool.submit(run_job, job_id, action, payload)
        return job_id

    def job_result(job):
        data = dict(job)
        if data['status'] in ('succeeded', 'failed'):
            data['done'] = True
        else:
            data['done'] = False
        if data['error']:
            data['status_code'] = data['error'].get('status_code')
            data['detail'] = data['error'].get('detail')
        data.pop('error', None)
        return data

    @app.get('/domains/{domain_id}/ssl')
    def get_ssl(domain_id: str, user=Depends(authenticate)):
        with connect() as db:
            row, root = load(db, user, domain_id)
            return compose(db, user, row, root)

    @app.get('/domains/{domain_id}/ssl/hsts')
    def get_hsts(domain_id: str, user=Depends(authenticate)):
        with connect() as db:
            row, root = load(db, user, domain_id)
            data = compose(db, user, row, root)
        return {'domain_id': data['domain_id'], 'editable': data['editable'],
                'hsts': data['hsts']}

    @app.post('/domains/{domain_id}/ssl/hsts')
    def set_hsts(domain_id: str, body: HstsRequest, user=Depends(authenticate)):
        if body.preload and (not body.include_subdomains
                             or body.max_age < PRELOAD_MIN_AGE):
            raise HTTPException(
                422, 'preload needs includeSubDomains and a one-year max_age')
        with connect() as db:
            row, root = load(db, user, domain_id)
        if not can_edit(user, row):
            raise HTTPException(403, 'Editing TLS requires an administrator')
        data = call_helper('hsts', {
            'domain': root['hostname'], 'enabled': body.enabled,
            'max_age': body.max_age,
            'include_subdomains': body.include_subdomains,
            'preload': body.preload})
        raise_for_helper(data)
        with connect() as db:
            return compose(db, user, row, root)

    @app.get('/domains/{domain_id}/ssl/force-https')
    def get_force_https(domain_id: str, user=Depends(authenticate)):
        with connect() as db:
            row, root = load(db, user, domain_id)
            data = compose(db, user, row, root)
        return {'domain_id': data['domain_id'], 'editable': data['editable'],
                'force_https': data['force_https']}

    @app.post('/domains/{domain_id}/ssl/force-https')
    def set_force_https(domain_id: str, body: ForceHttpsRequest,
                        user=Depends(authenticate)):
        with connect() as db:
            row, root = load(db, user, domain_id)
        if not can_edit(user, row):
            raise HTTPException(403, 'Editing TLS requires an administrator')
        data = call_helper('force-https', {'domain': root['hostname'],
                                           'enabled': body.enabled})
        raise_for_helper(data)
        with connect() as db:
            payload = compose(db, user, row, root)
        payload['force_https']['changed'] = data.get('changed', False)
        payload['force_https']['verification'] = data.get('verification')
        return payload

    @app.post('/domains/{domain_id}/ssl/reissue', status_code=202)
    def reissue_ssl(domain_id: str, body: ReissueRequest,
                    user=Depends(authenticate)):
        with connect() as db:
            row, root = load(db, user, domain_id)
            if not can_edit(user, row):
                raise HTTPException(403, 'Reissuing a certificate requires an administrator')
            if str(body.confirm).strip().lower().rstrip('.') != row['hostname'].lower():
                raise HTTPException(422, 'Confirmation must match the domain name')
            requested = [item['hostname'] for item in aliases_for(db, root)] \
                if body.include_aliases else []
        job_id = submit(row['id'], 'reissue', {
            'domain': root['hostname'], 'include_aliases': body.include_aliases,
            'aliases': requested})
        return {'domain_id': row['id'], 'job_id': job_id, 'status': 'queued',
                'include_aliases': body.include_aliases}

    @app.post('/domains/{domain_id}/ssl/upload')
    def upload_ssl(domain_id: str, body: UploadRequest, user=Depends(authenticate)):
        with connect() as db:
            row, root = load(db, user, domain_id)
        if not can_edit(user, row):
            raise HTTPException(403, 'Installing a certificate requires an administrator')
        data = call_helper('upload', {'domain': root['hostname'],
                                      'private_key': body.private_key,
                                      'certificate': body.certificate})
        raise_for_helper(data)
        with connect() as db:
            payload = compose(db, user, row, root)
        payload['uploaded'] = {'trusted': bool(data.get('trusted'))}
        return payload

    @app.post('/domains/{domain_id}/ssl/letsencrypt', status_code=202)
    def issue_letsencrypt(domain_id: str, body: LetsEncryptRequest,
                          user=Depends(authenticate)):
        with connect() as db:
            row, root = load(db, user, domain_id)
            if not can_edit(user, row):
                raise HTTPException(403, 'Issuing a certificate requires an administrator')
            if str(body.confirm).strip().lower().rstrip('.') != row['hostname'].lower():
                raise HTTPException(422, 'Confirmation must match the domain name')
            requested = [item['hostname'] for item in aliases_for(db, root)] \
                if body.include_aliases else []
        # Refuse an ineligible name before a job exists so the operator gets a
        # synchronous, explanatory 422 instead of a failed background job.
        current = call_helper('status', dns_fields(root, {'domain': root['hostname']}))
        eligibility = (current.get('letsencrypt') or {}) if isinstance(current, dict) else {}
        if not eligibility.get('eligible'):
            reason = str(eligibility.get('detail')
                         or 'The hostname is not eligible for a public certificate.')
            raise HTTPException(422, reason[:300])
        job_id = submit(row['id'], 'letsencrypt', dns_fields(root, {
            'domain': root['hostname'], 'email': body.email,
            'aliases': requested}))
        return {'domain_id': row['id'], 'job_id': job_id, 'status': 'queued'}

    @app.get('/domains/{domain_id}/ssl/jobs/{job_id}')
    def get_ssl_job(domain_id: str, job_id: str,
                    user=Depends(authenticate)):
        with connect() as db:
            row, _root = load(db, user, domain_id)
        if not UUID_RE.match(str(job_id)):
            raise HTTPException(404, 'Job not found')
        job = registry.get(job_id)
        if not job or job['domain_id'] != row['id']:
            raise HTTPException(404, 'Job not found')
        return job_result(job)

    return call_helper
