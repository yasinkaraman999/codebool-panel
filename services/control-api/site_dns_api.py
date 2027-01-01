"""Opt-in public DNS for a site: a managed Cloudflare CNAME to the tunnel.

The API is a thin, validating front end. Every write goes through the
root-owned ``cloudpanel-site-dns`` helper, which owns the Cloudflare token,
re-validates the hostname and writes the ``site_dns`` row. This module only:

* checks the caller can see the site (owner, its reseller, or superadmin),
* performs the same single-label/protected-name validation for a fast 422,
* requires typed confirmation for both enable and disable,
* maps helper failure codes to 409/422/502 without echoing helper stderr.

No token, Cloudflare response body or record content is returned to the
browser. ``url`` is composed from the validated hostname only.
"""
from __future__ import annotations

import json
import os
import re
import subprocess

from fastapi import Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field

HELPER = '/usr/local/sbin/cloudpanel-site-dns'
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'}
DEFAULT_ZONES = ('acmehost.example',)
PROTECTED = frozenset({'mail', 'webmail', 'autoconfig', 'autodiscover', 'cptest'})
LABEL_RE = re.compile(r'\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z')
UUID_RE = re.compile(r'\A[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\Z')


class StrictModel(BaseModel):
    model_config = ConfigDict(extra='forbid')


class PublicDnsRequest(StrictModel):
    enabled: bool
    # Optional override; defaults to the site domain when it is already a
    # single label under an allowed zone.
    hostname: str | None = Field(default=None, max_length=253)
    # Typed confirmation: repeat the effective hostname.
    confirm: str = Field(min_length=1, max_length=253)


def zones():
    raw = os.environ.get('CLOUDPANEL_SITE_DNS_ZONES', '')
    values = tuple(part.strip().lower() for part in raw.split(',') if part.strip())
    return values or DEFAULT_ZONES


def normalize_hostname(value):
    name = str(value or '').strip().lower().rstrip('.')
    if not name:
        raise HTTPException(422, 'Hostname required')
    try:
        name = name.encode('idna').decode('ascii').lower()
    except UnicodeError:
        raise HTTPException(422, 'Invalid hostname') from None
    if name != str(value or '').strip().lower().rstrip('.'):
        raise HTTPException(422, 'Hostname must be lowercase ASCII')
    return name


def validate_hostname(value, allowed=None):
    """Return (hostname, zone) for one single label under an allowed zone."""
    name = normalize_hostname(value)
    if '*' in name or '_' in name:
        raise HTTPException(422, 'Wildcard and service labels are not supported')
    allowed_zones = allowed or zones()
    if name in allowed_zones:
        raise HTTPException(422, 'The zone apex cannot be used')
    zone = next((z for z in allowed_zones if name.endswith('.' + z)), None)
    if zone is None:
        raise HTTPException(422, 'Hostname is outside the allowed zones')
    label = name[:-len(zone) - 1]
    if '.' in label:
        raise HTTPException(422, 'Only single-level names are supported')
    if label in PROTECTED:
        raise HTTPException(422, 'This service name is protected')
    if not LABEL_RE.match(label):
        raise HTTPException(422, 'Invalid DNS label')
    return name, zone


def invoke_helper(action, payload, timeout=60):
    """One exact helper verb; JSON payload on stdin, JSON result on stdout."""
    try:
        result = subprocess.run(
            ['/usr/bin/sudo', '-n', HELPER, action],
            input=json.dumps(payload).encode(), capture_output=True,
            timeout=timeout, check=False, env=ENV)
    except (OSError, subprocess.SubprocessError):
        raise RuntimeError('public DNS helper unavailable') from None
    try:
        data = json.loads(result.stdout or b'{}')
    except (ValueError, TypeError):
        raise RuntimeError('public DNS helper returned an invalid payload') from None
    if not isinstance(data, dict):
        raise RuntimeError('public DNS helper returned an invalid payload')
    return data


def raise_for_helper(data):
    if data.get('status') != 'failed':
        return
    code = data.get('code')
    message = str(data.get('message') or 'Public DNS operation failed')[:300]
    if code in ('taken', 'conflict'):
        raise HTTPException(409, message)
    if code in ('not_ready', 'vhost'):
        raise HTTPException(409, message)
    if code in ('not_found', 'site'):
        raise HTTPException(404, message)
    if code in ('invalid', 'apex', 'protected', 'confirm'):
        raise HTTPException(422, message)
    raise HTTPException(502, message)


def install_site_dns(app, connect, authenticate, visible_site, helper=None):
    call = helper or invoke_helper

    def call_helper(action, payload):
        try:
            data = call(action, payload)
        except HTTPException:
            raise
        except Exception:  # noqa: BLE001 - helper failures are opaque
            raise HTTPException(
                503, 'Public DNS helper failed; an administrator must inspect the server') from None
        if not isinstance(data, dict):
            raise HTTPException(503, 'Public DNS helper returned an invalid payload')
        return data

    def load(db, user, site_id):
        if not UUID_RE.match(str(site_id)):
            raise HTTPException(404, 'Site not found')
        row = db.execute(
            'SELECT s.id,s.domain,s.kind,s.state,s.owner_id,u.reseller_id,'
            ' d.hostname AS dns_hostname,d.record_id AS dns_record_id,'
            ' d.target AS dns_target,d.status AS dns_status,'
            ' d.last_error AS dns_error,d.created_at AS dns_created_at,'
            ' d.updated_at AS dns_updated_at'
            ' FROM sites s LEFT JOIN users u ON u.id=s.owner_id'
            ' LEFT JOIN site_dns d ON d.site_id=s.id WHERE s.id=%s', (str(site_id),)).fetchone()
        if not row or not row['kind'] or not visible_site(user, row):
            raise HTTPException(404, 'Site not found')
        return row

    def payload(row, live=None):
        data = {
            'site_id': row['id'],
            'domain': row['domain'],
            'enabled': row['dns_status'] == 'enabled',
            'hostname': row['dns_hostname'],
            'target': row['dns_target'],
            'record_id': row['dns_record_id'],
            'status': row['dns_status'] or 'disabled',
            'error': row['dns_error'],
            'created_at': row['dns_created_at'],
            'updated_at': row['dns_updated_at'],
            'url': 'https://' + row['dns_hostname'] if row['dns_status'] == 'enabled'
                   and row['dns_hostname'] else None,
            'tls': 'universal_ssl' if row['dns_status'] == 'enabled' else None,
            'role': None,
        }
        if live:
            data['status'] = live.get('status') or data['status']
            data['live'] = True
        return data

    @app.get('/sites/{site_id}/public-dns')
    def get_public_dns(site_id: str, user=Depends(authenticate)):
        with connect() as db:
            row = load(db, user, site_id)
        data = payload(row)
        data['role'] = user['role']
        # Default suggestion: the site domain when it is already valid.
        suggestion = None
        try:
            suggestion = validate_hostname(row['domain'])[0]
        except HTTPException:
            suggestion = None
        data['suggested_hostname'] = suggestion
        data['editable'] = row['state'] == 'ready'
        return data

    @app.post('/sites/{site_id}/public-dns')
    def set_public_dns(site_id: str, body: PublicDnsRequest,
                       user=Depends(authenticate)):
        with connect() as db:
            row = load(db, user, site_id)
        if row['state'] != 'ready':
            raise HTTPException(409, 'Site must be ready before public DNS')

        if body.enabled:
            hostname, zone = validate_hostname(body.hostname or row['domain'])
            if user['role'] != 'superadmin':
                # Everyone is free inside their own domain, never inside someone
                # else's: the zone must be a live domain of the site owner.
                with connect() as db:
                    own = db.execute(
                        "SELECT 1 FROM domains d JOIN subscriptions s ON s.id=d.subscription_id"
                        " WHERE lower(d.hostname::text)=%s AND s.owner_user_id=%s"
                        " AND s.status<>'deleted' AND d.status<>'deleted'",
                        (zone, row['owner_id'])).fetchone()
                if not own:
                    raise HTTPException(403, 'Bu alan adı size ait değil; yalnızca kendi alan '
                                             'adlarınızın altında ad açabilirsiniz.')
            if body.confirm.strip().lower().rstrip('.') != hostname:
                raise HTTPException(422, 'Confirmation must match the hostname')
            if row['dns_hostname'] and row['dns_hostname'] != hostname \
                    and row['dns_status'] == 'enabled':
                raise HTTPException(409, 'Disable the current public DNS before changing it')
            with connect() as db:
                taken = db.execute(
                    'SELECT 1 FROM site_dns WHERE hostname=%s AND site_id<>%s',
                    (hostname, row['id'])).fetchone()
            if taken:
                raise HTTPException(409, 'Hostname is already assigned to another site')
            data = call_helper('create', {'site_id': row['id'],
                                          'hostname': hostname})
            raise_for_helper(data)
        else:
            current = row['dns_hostname']
            if not current:
                return {'site_id': row['id'], 'enabled': False,
                        'status': 'disabled', 'hostname': None}
            if body.confirm.strip().lower().rstrip('.') != current:
                raise HTTPException(422, 'Confirmation must match the hostname')
            data = call_helper('delete', {'site_id': row['id']})
            raise_for_helper(data)

        with connect() as db:
            refreshed = load(db, user, site_id)
        return payload(refreshed)

    @app.post('/sites/{site_id}/public-dns/status')
    def refresh_public_dns(site_id: str, user=Depends(authenticate)):
        with connect() as db:
            row = load(db, user, site_id)
        if not row['dns_hostname']:
            return {'site_id': row['id'], 'enabled': False, 'status': 'disabled'}
        data = call_helper('status', {'site_id': row['id']})
        raise_for_helper(data)
        with connect() as db:
            refreshed = load(db, user, site_id)
        return payload(refreshed, live=data)

    @app.post('/admin/public-dns/reconcile')
    def reconcile_public_dns(user=Depends(authenticate)):
        if user['role'] != 'superadmin':
            raise HTTPException(403, 'Superadmin required')
        data = call_helper('reconcile', {})
        if data.get('status') == 'ok':
            return data
        return {'status': data.get('status'), 'report': data}

    return call_helper
