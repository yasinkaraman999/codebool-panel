"""Services of the server (superadmin, docs/server-services.md).

Everything on the host is done by the root helper ``cloudpanel-hostctl``.
"""
from __future__ import annotations

import json
import subprocess
from typing import Literal

from fastapi import Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict

from auth_2fa import safe_record

HELPER = '/usr/local/sbin/cloudpanel-hostctl'
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'}


class Strict(BaseModel):
    model_config = ConfigDict(extra='forbid')


class Action(Strict):
    action: Literal['restart', 'reload', 'start']


def invoke(verb, payload=None):
    try:
        out = subprocess.run(['/usr/bin/sudo', '-n', HELPER, verb], input=json.dumps(payload or {}).encode(),
                             capture_output=True, timeout=170, check=False, env=ENV)
        data = json.loads(out.stdout or b'{}')
    except (OSError, ValueError, subprocess.SubprocessError):
        data = None
    return data if isinstance(data, dict) else {'status': 'error', 'code': 'helper_unavailable'}


def install_host(app, connect, authenticate, helper=None):
    app.state.host_helper = helper

    def superadmin(user=Depends(authenticate)):
        if user['role'] != 'superadmin' or user.get('legacy'):
            raise HTTPException(403, 'Superadmin required')
        return user

    def call(verb, payload=None):
        out = (app.state.host_helper or invoke)(verb, payload)
        if out.get('status') != 'ok':
            known = out.get('code') in ('invalid', 'config', 'failed')
            raise HTTPException(422 if out.get('code') == 'invalid' else 409 if known else 502,
                                out.get('message') if known else 'Sunucu durumu okunamadı')
        return out

    def record(request, user, event, meta):
        with connect() as db:
            safe_record(db, request, event, user=user, meta=meta)

    @app.get('/admin/host/services')
    def services(user=Depends(superadmin)):
        return {'services': call('services')['services']}

    @app.post('/admin/host/services/{key}')
    def act(key: str, body: Action, request: Request, user=Depends(superadmin)):
        out = call('act', {'service': key[:40], 'action': body.action})
        record(request, user, 'service_action', {'service': key[:40], 'action': body.action})
        return {'detached': bool(out.get('detached'))}

    @app.get('/admin/host/services/{key}/log')
    def log(key: str, user=Depends(superadmin)):
        return {'log': call('log', {'service': key[:40]})['log']}
