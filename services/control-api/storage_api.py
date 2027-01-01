"""Writable per-site storage accounting (``/home/<user>/storage``).

The disk *limit* is the subscription pool (``quota.pool_state``: plan
``max_disk_mb``, usage of every tagged site tree); the per-site numbers here are
only the breakdown of what this site's ``storage/`` holds. Sites without a
subscription keep the legacy per-site default.

The root helper walks the directory without following symlinks and returns a
bounded byte/file count. The API validates the numbers, caches them in
``site_storage`` so the site list stays cheap, and never exposes absolute paths
to a principal that cannot see the site.
"""
from __future__ import annotations

from datetime import datetime

import quota
from php_hardening import invoke_php_helper

MAX_BYTES = 1 << 60
DEFAULT_QUOTA_MB = {'micro': 512, 'small': 2048}


def _iso(value):
    return value.isoformat() if isinstance(value, datetime) else value


def install_storage(app, connect, authenticate, visible_site, helper=None):
    from fastapi import Depends, HTTPException

    call = helper or invoke_php_helper

    def site(db, user, site_id):
        row = db.execute(
            'SELECT s.id,s.domain,s.kind,s.profile,s.state,s.subscription_id,'
            ' s.owner_id,u.reseller_id,'  # visible_site() decides on these two
            ' st.bytes,st.files,st.quota_mb,st.measured_at'
            ' FROM sites s LEFT JOIN users u ON u.id=s.owner_id'
            ' LEFT JOIN site_storage st ON st.site_id=s.id WHERE s.id=%s', (site_id,)).fetchone()
        if not row or row['kind'] != 'php' or not visible_site(user, row):
            raise HTTPException(404, 'PHP sitesi bulunamadı')
        return row

    def measure(db, row):
        try:
            payload = call('storage', row['id'])
        except Exception:
            raise HTTPException(502, 'Depolama ölçümü alınamadı') from None
        size = payload.get('bytes')
        files = payload.get('files')
        if not isinstance(size, int) or isinstance(size, bool) or not 0 <= size <= MAX_BYTES:
            raise HTTPException(502, 'Depolama ölçümü geçersiz')
        if not isinstance(files, int) or isinstance(files, bool) or not 0 <= files <= MAX_BYTES:
            raise HTTPException(502, 'Depolama ölçümü geçersiz')
        # quota_mb is not derived from the profile any more: the limit is the
        # subscription pool, the column keeps its schema default.
        updated = db.execute(
            'INSERT INTO site_storage(site_id,path,bytes,files,measured_at,updated_at)'
            ' VALUES(%s,%s,%s,%s,now(),now())'
            ' ON CONFLICT (site_id) DO UPDATE SET bytes=EXCLUDED.bytes,files=EXCLUDED.files,'
            ' measured_at=now(),updated_at=now()'
            ' RETURNING bytes,files,quota_mb,measured_at',
            (row['id'], f"/home/ks{row['id'].replace('-', '')[:18]}/storage", size, files)).fetchone()
        return updated

    def pool_for(db, row):
        if not row.get('subscription_id'):
            return None
        try:
            return quota.pool_state(db, str(row['subscription_id']))
        except Exception:  # noqa: BLE001 - the legacy numbers are a safe fallback
            return None

    def payload(row, measured=None, pool=None):
        bytes_ = int((measured or row)['bytes'] or 0)
        if pool is not None:
            # The limit and the percentage are the subscription pool's.
            quota_mb = int(pool['limit_mb'])
            percent = float(pool['percent'] or 0.0)
        else:
            quota_mb = int((measured or row)['quota_mb'] or DEFAULT_QUOTA_MB['micro'])
            percent = round(bytes_ * 100.0 / (quota_mb * 1024 * 1024), 2) if quota_mb else 0.0
        return {
            'site_id': row['id'],
            'path': f"/home/ks{row['id'].replace('-', '')[:18]}/storage",
            'bytes': bytes_,
            'files': int((measured or row)['files'] or 0),
            'quota_mb': quota_mb,
            'used_percent': percent,
            'pool': pool,
            'measured_at': _iso((measured or row)['measured_at']),
        }

    @app.get('/sites/{site_id}/storage')
    def get_storage(site_id: str, user=Depends(authenticate)):
        with connect() as db:
            row = site(db, user, site_id)
            pool = pool_for(db, row)
            current = payload(row, pool=pool)
            # Cache is fresh for a minute; explicit measure forces a walk.
            if not row['measured_at'] or (datetime.now(row['measured_at'].tzinfo) - row['measured_at']).total_seconds() > 60:
                measured = measure(db, row)
                current = payload(row, measured, pool)
        return current

    @app.post('/sites/{site_id}/storage/measure')
    def measure_storage(site_id: str, user=Depends(authenticate)):
        with connect() as db:
            row = site(db, user, site_id)
            measured = measure(db, row)
            pool = pool_for(db, row)
        return payload(row, measured, pool)
