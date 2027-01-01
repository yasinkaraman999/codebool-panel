"""Superadmin ModSecurity / OWASP CRS control surface.

The API never reads or writes nginx files. Every mode change goes through the
root-owned `cloudpanel-waf-nginx` helper, which writes a single managed block,
runs `nginx -t` and rolls back on failure. This module only:

* asks the helper for status (mode, CRS version, parsed audit events),
* upserts incremental events into `waf_events`,
* toggles `sites.waf_disabled` and asks the helper for the matching site mode.

Typed confirmation is required for global mode changes. Unsafe transitions
return 409: activating when the module is not loaded, changing mode while another
transition holds the advisory lock, or enabling a site while the global engine
is off.
"""
from __future__ import annotations

import json
import logging
import subprocess
from typing import Literal
from uuid import UUID

from fastapi import Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field

HELPER = '/usr/local/sbin/cloudpanel-waf-nginx'
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'}
WAF_LOCK_KEY = 74182013
EVENT_LIMIT = 500
TOP_RULES = 10

log = logging.getLogger('cloudpanel.waf')


class StrictModel(BaseModel):
    model_config = ConfigDict(extra='forbid')


class ModeChange(StrictModel):
    mode: Literal['off', 'detection', 'active']
    # Typed confirmation: the caller must repeat the mode string.
    confirm: str = Field(min_length=1, max_length=16)


class SiteToggle(StrictModel):
    enabled: bool


def invoke_helper(*args, timeout=60):
    """Run one exact helper verb. Never return helper stderr to the client."""
    result = subprocess.run(['/usr/bin/sudo', '-n', HELPER, *args],
                            stdin=subprocess.DEVNULL, capture_output=True,
                            timeout=timeout, check=False, env=ENV)
    if result.returncode:
        raise RuntimeError('WAF helper failed')
    try:
        return json.loads(result.stdout or b'{}')
    except (ValueError, TypeError):
        # `set-mode` prints a single word (`changed`/`unchanged`) for humans;
        # every other verb must return JSON. Normalise that one verb so the
        # API contract stays JSON without changing the operator-facing CLI.
        text = (result.stdout or b'').decode('utf-8', 'replace').strip()
        if args and args[0] == 'set-mode' and text in ('changed', 'unchanged'):
            return {'status': text}
        raise RuntimeError('WAF helper returned an invalid payload') from None


def _event(value):
    """Validate one helper event before it reaches SQL."""
    if not isinstance(value, dict):
        return None
    mode = value.get('mode')
    rule = str(value.get('rule_id', ''))
    uri = str(value.get('uri', ''))[:2048]
    host = str(value.get('host', ''))[:253].lower()
    try:
        count = max(0, int(value.get('count', 0)))
    except (TypeError, ValueError):
        return None
    last_seen = value.get('last_seen')
    if mode not in ('off', 'detection', 'active'):
        return None
    if not rule.isdigit() or not 1 <= len(rule) <= 10:
        return None
    if not uri or not host:
        return None
    if not isinstance(last_seen, str) or len(last_seen) > 64:
        return None
    return mode, rule, uri, host, count, last_seen


def restored_mode(status, domain):
    """Mode a disabled site returns to: its own one, else the global one."""
    for entry in status.get('sites') or []:
        if entry.get('domain') == domain and entry.get('configured') in ('detection', 'active'):
            return entry['configured']
    return status.get('mode') if status.get('mode') in ('detection', 'active') else None


def install_waf(app, connect, authenticate, superadmin, site_rows, helper=None):
    helper = helper or invoke_helper

    def status_payload(include_events=False):
        try:
            payload = helper(*(('status', '--json', '--events') if include_events
                               else ('status', '--json')))
        except Exception:
            return {
                'mode': 'unknown',
                'crs_version': None,
                'module': {'loaded': None, 'file': None, 'enabled_conf': None},
                'sites': [],
                'events': [],
            }
        if not isinstance(payload, dict):
            raise HTTPException(503, 'WAF status unavailable')
        return payload

    app.state.waf_mode = lambda: status_payload().get('mode') or 'unknown'

    def store_events(db, events):
        stored = 0
        for raw in (events or [])[:EVENT_LIMIT]:
            item = _event(raw)
            if item is None:
                continue
            db.execute(
                'INSERT INTO waf_events(mode,rule_id,uri,host,count,last_seen)'
                ' VALUES(%s,%s,%s,%s,%s,%s)'
                ' ON CONFLICT (mode,rule_id,uri,host) DO UPDATE SET'
                ' count=waf_events.count+EXCLUDED.count,'
                ' last_seen=GREATEST(waf_events.last_seen,EXCLUDED.last_seen)',
                item)
            stored += 1
        return stored

    def counts(db):
        total = db.execute(
            'SELECT coalesce(sum(count),0)::bigint AS total,'
            ' max(last_seen) AS last_seen FROM waf_events').fetchone()
        rules = db.execute(
            'SELECT mode,rule_id,host,uri,count,last_seen FROM waf_events'
            ' ORDER BY count DESC,last_seen DESC LIMIT %s', (TOP_RULES,)).fetchall()
        return {
            'total': int(total['total'] or 0),
            'last_seen': total['last_seen'].isoformat().replace('+00:00', 'Z')
            if total['last_seen'] else None,
            'rules': [{
                'mode': row['mode'],
                'rule_id': row['rule_id'],
                'host': row['host'],
                'uri': row['uri'],
                'count': int(row['count']),
                'last_seen': row['last_seen'].isoformat().replace('+00:00', 'Z'),
            } for row in rules],
        }

    @app.get('/admin/waf')
    def waf_overview(user=Depends(authenticate)):
        superadmin(user)
        payload = status_payload(True)
        with connect() as db:
            store_events(db, payload.get('events'))
            data = counts(db)
            sites = db.execute(
                'SELECT s.id,s.domain,s.kind,s.state,s.waf_disabled'
                ' FROM sites s ORDER BY s.domain').fetchall()
        return {
            'mode': payload.get('mode') or 'unknown',
            'crs_version': payload.get('crs_version'),
            'module': payload.get('module') or {'loaded': None},
            'counts': data,
            'sites': [{
                'id': row['id'],
                'domain': row['domain'],
                'kind': row['kind'],
                'state': row['state'],
                'waf_disabled': bool(row['waf_disabled']),
            } for row in sites],
        }

    @app.post('/admin/waf/mode')
    def set_mode(body: ModeChange, user=Depends(authenticate)):
        superadmin(user)
        if body.confirm != body.mode:
            raise HTTPException(422, 'Type the mode name to confirm')
        payload = status_payload()
        if body.mode == 'active' and not (payload.get('module') or {}).get('loaded'):
            raise HTTPException(409, 'WAF module is not loaded; build it before activating')
        with connect() as db:
            locked = db.execute('SELECT pg_try_advisory_xact_lock(%s) AS ok',
                                (WAF_LOCK_KEY,)).fetchone()['ok']
            if not locked:
                raise HTTPException(409, 'Another WAF transition is in progress')
            try:
                result = helper('set-mode', '--global', body.mode)
            except Exception:
                raise HTTPException(503, 'WAF mode change failed; configuration rolled back') from None
        log.info('waf.mode user=%s mode=%s', user.get('id'), body.mode)
        return {'status': 'changed', 'mode': body.mode, 'helper': result}

    @app.post('/admin/sites/{site_id}/waf')
    def set_site_waf(site_id: UUID, body: SiteToggle, user=Depends(authenticate)):
        with connect() as db:
            site = next((row for row in site_rows(db) if row['id'] == str(site_id)), None)
            if not site:
                raise HTTPException(404, 'Site not found')
            if user['role'] == 'superadmin':
                allowed = True
            elif user['role'] == 'reseller' and site.get('reseller_id') == user['id']:
                allowed = True
            else:
                allowed = False
            if not allowed:
                raise HTTPException(403, 'WAF changes require a superadmin or the owning reseller')
            if not site.get('kind') or site.get('state') != 'ready':
                raise HTTPException(409, 'Site must be ready before changing WAF mode')
            if db.execute("SELECT 1 FROM jobs WHERE site_id=%s AND status IN"
                          " ('queued','running','pending','provisioning')",
                          (str(site_id),)).fetchone():
                raise HTTPException(409, 'Wait for the running site job before changing WAF mode')
            requested_disabled = not body.enabled
            status = status_payload()
            if body.enabled and status.get('mode') == 'off':
                raise HTTPException(409, 'Global WAF engine is off; enable it before site blocking')
            if bool(site['waf_disabled']) == requested_disabled:
                return {'status': 'unchanged', 'site_id': str(site_id),
                        'waf_disabled': requested_disabled}
            mode = 'off' if requested_disabled else restored_mode(status, site['domain'])
            if mode is None:
                raise HTTPException(503, 'WAF status unavailable')
            try:
                helper('set-mode', '--domain', site['domain'], '--mode', mode)
            except Exception:
                raise HTTPException(503, 'Site WAF change failed; configuration rolled back') from None
            db.execute('UPDATE sites SET waf_disabled=%s WHERE id=%s',
                       (requested_disabled, str(site_id)))
        log.info('waf.site user=%s site=%s disabled=%s', user.get('id'),
                 str(site_id), requested_disabled)
        return {'status': 'changed', 'site_id': str(site_id),
                'waf_disabled': requested_disabled, 'mode': mode}
