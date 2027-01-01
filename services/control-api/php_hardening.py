"""Per-site PHP security/resource envelope (M1).

The database row is the source of truth; the root helper re-reads it and owns
the pool, the per-site FPM master and the systemd slice. The browser never sees
command output, only validated fields from this module.
"""
from __future__ import annotations

import json
import os
import subprocess
from datetime import datetime

from pydantic import BaseModel, ConfigDict, Field

from php_hardening_core import (
    BOOL_FIELDS, INT_FIELDS, defaults_for, settings_from_row, validate_override,
)
try:  # Deployment keeps an explicit module list; stay bootable until it is extended.
    from php_version_api import install_php_versions, php_version_view
except ImportError:  # pragma: no cover - only on an older deployment tree
    install_php_versions = None
    php_version_view = None

HELPER = '/usr/local/sbin/cloudpanel-php-hardening'
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'}
DEFAULT_STORAGE_QUOTA_MB = {'micro': 512, 'small': 2048}


def invoke_php_helper(verb, site_id=None, timeout=120):
    args = ['/usr/bin/sudo', '-n', HELPER, verb]
    if site_id is not None:
        args.append(site_id)
    result = subprocess.run(args, capture_output=True, timeout=timeout, check=False, env=ENV)
    if result.returncode:
        raise RuntimeError('PHP hardening helper failed')
    try:
        payload = json.loads(result.stdout)
    except (ValueError, TypeError):
        raise RuntimeError('PHP hardening helper returned invalid JSON') from None
    if not isinstance(payload, dict) or payload.get('status') == 'failed':
        raise RuntimeError('PHP hardening helper reported failure')
    return payload


def _iso(value):
    if isinstance(value, datetime):
        return (value if value.tzinfo else value.replace(tzinfo=None)).isoformat()
    return value


class Override(BaseModel):
    model_config = ConfigDict(extra='forbid')
    max_children: int | None = Field(default=None, ge=1, le=32)
    memory_limit_mb: int | None = Field(default=None, ge=64, le=2048)
    max_requests: int | None = Field(default=None, ge=50, le=100000)
    max_execution_time: int | None = Field(default=None, ge=5, le=600)
    request_terminate_timeout: int | None = Field(default=None, ge=5, le=900)
    upload_max_filesize_mb: int | None = Field(default=None, ge=1, le=512)
    post_max_size_mb: int | None = Field(default=None, ge=1, le=1024)
    tasks_max: int | None = Field(default=None, ge=4, le=512)
    cpu_millis: int | None = Field(default=None, ge=50, le=1000)
    memory_max_mb: int | None = Field(default=None, ge=128, le=4096)
    composer_enabled: bool | None = None
    composer_scripts: bool | None = None
    version: str | None = Field(default=None, max_length=64)


def install_php_hardening(app, connect, authenticate, superadmin, visible_site, helper=None):
    from fastapi import Depends, HTTPException

    call = helper or invoke_php_helper
    # Version selection shares the same root helper but keeps its own routes
    # and RBAC; the existing GET payload is extended in place below.
    if install_php_versions is not None:
        install_php_versions(app, connect, authenticate, superadmin, visible_site,
                             helper=call)

    def load(db, site_id):
        return db.execute(
            'SELECT s.id,s.domain,s.kind,s.profile,s.state,s.owner_id,u.reseller_id,'
            ' s.subscription_id,'
            ' p.max_children,p.memory_limit_mb,p.max_requests,p.max_execution_time,'
            ' p.request_terminate_timeout,p.upload_max_filesize_mb,p.post_max_size_mb,'
            ' p.tasks_max,p.cpu_millis,p.memory_max_mb,p.composer_enabled,p.composer_scripts,'
            ' p.overridden_by,p.updated_at,'
            ' st.bytes AS storage_bytes,st.files AS storage_files,st.quota_mb AS storage_quota_mb,'
            ' st.measured_at AS storage_measured_at'
            ' FROM sites s LEFT JOIN users u ON u.id=s.owner_id'
            ' LEFT JOIN site_php_settings p ON p.site_id=s.id'
            ' LEFT JOIN site_storage st ON st.site_id=s.id WHERE s.id=%s', (site_id,)).fetchone()

    def authorized(db, user, site_id):
        row = load(db, site_id)
        if not row or row['kind'] != 'php' or not visible_site(user, row):
            raise HTTPException(404, 'PHP sitesi bulunamadı')
        return row

    @app.get('/sites/{site_id}/php')
    def get_php(site_id: str, user=Depends(authenticate)):
        with connect() as db:
            row = authorized(db, user, site_id)
            versions = php_version_view(db, row, user) if php_version_view else {}
            # "Defaults" = the subscription's plan resource profile (migration 065).
            try:
                from provisioning import php_settings, subscription_profile
                plan_defaults = php_settings(subscription_profile(
                    db, row.get('subscription_id'), row['profile'] or 'micro'))
            except Exception:  # noqa: BLE001 - older schema: template defaults
                plan_defaults = None
        profile = row['profile'] or 'micro'
        current = settings_from_row(profile, row)
        pool = None
        if row.get('subscription_id'):
            try:
                import quota
                with connect() as db:
                    pool = quota.pool_state(db, str(row['subscription_id']))
            except Exception:  # noqa: BLE001 - fall back to the legacy numbers
                pool = None
        storage_bytes = int(row['storage_bytes'] or 0)
        payload = {
            'site_id': row['id'],
            'domain': row['domain'],
            'profile': profile,
            'state': row['state'],
            'settings': current,
            'defaults': {**defaults_for(profile), **(plan_defaults or {})},
            'overridden': bool(row['overridden_by']),
            'version': _iso(row['updated_at']),
            'editable': user['role'] == 'superadmin' and row['state'] == 'ready',
            'storage': {
                'path': f"/home/ks{row['id'].replace('-', '')[:18]}/storage",
                'bytes': storage_bytes,
                'files': int(row['storage_files'] or 0),
                # The limit is the subscription pool; only a site without one
                # falls back to the legacy per-site number.
                'quota_mb': (int(pool['limit_mb']) if pool is not None
                             else int(row['storage_quota_mb'] or DEFAULT_STORAGE_QUOTA_MB[profile])),
                'pool': pool,
                'measured_at': _iso(row['storage_measured_at']),
            },
            'live': None,
            'composer': None,
        }
        payload.update(versions)
        for key, verb in (('live', 'show'), ('composer', 'composer-status')):
            try:
                payload[key] = call(verb, row['id'])
            except Exception:
                payload[key] = None
        return payload

    @app.put('/sites/{site_id}/php')
    def put_php(site_id: str, body: Override, user=Depends(authenticate)):
        superadmin(user)
        patch = {key: value for key, value in body.model_dump().items()
                 if value is not None and key != 'version'}
        if not patch:
            raise HTTPException(422, 'En az bir ayar gerekli')
        with connect() as db:
            row = load(db, site_id)
            if not row or row['kind'] != 'php':
                raise HTTPException(404, 'PHP sitesi bulunamadı')
            if row['state'] != 'ready':
                raise HTTPException(409, 'Site hazır değil')
            if body.version and str(body.version) != str(_iso(row['updated_at'])):
                raise HTTPException(409, 'Ayar başka bir oturumda değişti; yenileyin')
            busy = db.execute(
                "SELECT 1 FROM jobs WHERE site_id=%s AND status IN ('queued','running','pending','provisioning')",
                (site_id,)).fetchone()
            if busy:
                raise HTTPException(409, 'Site işlemi sürerken ayar değiştirilemez')
            profile = row['profile'] or 'micro'
            current = settings_from_row(profile, row)
            try:
                merged = validate_override(profile, current, patch)
            except ValueError as error:
                raise HTTPException(422, str(error)) from None
            db.execute(
                'INSERT INTO site_php_settings(site_id,max_children,memory_limit_mb,max_requests,'
                'max_execution_time,request_terminate_timeout,upload_max_filesize_mb,post_max_size_mb,'
                'tasks_max,cpu_millis,memory_max_mb,composer_enabled,composer_scripts,overridden_by,updated_at)'
                ' VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,now())'
                ' ON CONFLICT (site_id) DO UPDATE SET max_children=EXCLUDED.max_children,'
                ' memory_limit_mb=EXCLUDED.memory_limit_mb,max_requests=EXCLUDED.max_requests,'
                ' max_execution_time=EXCLUDED.max_execution_time,'
                ' request_terminate_timeout=EXCLUDED.request_terminate_timeout,'
                ' upload_max_filesize_mb=EXCLUDED.upload_max_filesize_mb,post_max_size_mb=EXCLUDED.post_max_size_mb,'
                ' tasks_max=EXCLUDED.tasks_max,cpu_millis=EXCLUDED.cpu_millis,memory_max_mb=EXCLUDED.memory_max_mb,'
                ' composer_enabled=EXCLUDED.composer_enabled,composer_scripts=EXCLUDED.composer_scripts,'
                ' overridden_by=EXCLUDED.overridden_by,updated_at=now()',
                (site_id, merged['max_children'], merged['memory_limit_mb'], merged['max_requests'],
                 merged['max_execution_time'], merged['request_terminate_timeout'],
                 merged['upload_max_filesize_mb'], merged['post_max_size_mb'], merged['tasks_max'],
                 merged['cpu_millis'], merged['memory_max_mb'], merged['composer_enabled'],
                 merged['composer_scripts'], user.get('id')))
        try:
            call('apply', site_id)
        except Exception:
            # Roll the row back so the DB and the live pool never disagree.
            with connect() as db:
                db.execute(
                    'UPDATE site_php_settings SET max_children=%s,memory_limit_mb=%s,max_requests=%s,'
                    'max_execution_time=%s,request_terminate_timeout=%s,upload_max_filesize_mb=%s,'
                    'post_max_size_mb=%s,tasks_max=%s,cpu_millis=%s,memory_max_mb=%s,'
                    'composer_enabled=%s,composer_scripts=%s,updated_at=now() WHERE site_id=%s',
                    (current['max_children'], current['memory_limit_mb'], current['max_requests'],
                     current['max_execution_time'], current['request_terminate_timeout'],
                     current['upload_max_filesize_mb'], current['post_max_size_mb'],
                     current['tasks_max'], current['cpu_millis'], current['memory_max_mb'],
                     current['composer_enabled'], current['composer_scripts'], site_id))
            try:
                call('apply', site_id)
            except Exception:
                pass
            raise HTTPException(502, 'Sınırlar uygulanamadı; önceki ayarlar korundu') from None
        with connect() as db:
            updated = load(db, site_id)
        return {'status': 'updated', 'settings': settings_from_row(profile, updated),
                'version': _iso(updated['updated_at'])}
