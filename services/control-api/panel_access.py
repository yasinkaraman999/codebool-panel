"""The panel opened only from chosen addresses (docs/panel-access.md).

``scope`` is ``off``, ``admin`` (superadmin accounts only; customers sign in
from anywhere) or ``all``. The check runs at login and on every request, so a
stolen session cookie is useless elsewhere too. The server itself is never
locked out; ``cloudpanel-panel-access off`` switches the rule off over SSH.
"""
from __future__ import annotations

import ipaddress
import json
from typing import Literal

from fastapi import Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from auth_2fa import safe_record

BLOCKED = 'Bu hesap yalnız izinli adreslerden kullanılabilir. Bağlandığınız adres: %s'
MAX_ADDRESSES = 50


class Address(BaseModel):
    model_config = ConfigDict(extra='forbid')
    address: str = Field(min_length=2, max_length=50)
    note: str = Field(default='', max_length=60)


class AccessBody(BaseModel):
    model_config = ConfigDict(extra='forbid')
    scope: Literal['off', 'admin', 'all']
    addresses: list[Address] = Field(default_factory=list, max_length=MAX_ADDRESSES)


def client_ip(request):
    return request.client.host if request.client else ''


def parse_ip(value):
    try:
        address = ipaddress.ip_address(str(value or ''))
    except ValueError:
        return None
    return getattr(address, 'ipv4_mapped', None) or address


def inside(value, addresses):
    ip = parse_ip(value)
    return ip is not None and any(ip in ipaddress.ip_network(item['address']) for item in addresses)


def read(db):
    row = db.execute('SELECT scope,addresses FROM panel_access WHERE id').fetchone()
    return row or {'scope': 'off', 'addresses': []}


def allowed(db, user, request):
    rule = read(db)
    # "Log in as customer" is still the administrator at the keyboard.
    admin = user['role'] == 'superadmin' or user.get('impersonator_id')
    if rule['scope'] == 'off' or (rule['scope'] == 'admin' and not admin):
        return True
    ip = parse_ip(client_ip(request))
    return bool(ip and ip.is_loopback) or inside(client_ip(request), rule['addresses'])


def refuse_login(db, user, request):
    """After a correct password: a refused address is worth a notification."""
    if allowed(db, user, request):
        return
    safe_record(db, request, 'login_address_blocked', user=user)
    db.commit()
    raise HTTPException(403, BLOCKED % client_ip(request))


def clean(items):
    out = []
    for item in items:
        try:
            network = ipaddress.ip_network(item.address.strip(), strict=False)
        except ValueError:
            raise HTTPException(422, 'Geçersiz adres: ' + item.address.strip()) from None
        if network.prefixlen < (8 if network.version == 4 else 16):
            raise HTTPException(422, 'Aralık çok geniş: ' + str(network))
        text = str(network.network_address) if network.num_addresses == 1 else str(network)
        if text not in [entry['address'] for entry in out]:
            out.append({'address': text, 'note': ' '.join(item.note.split())})
    return out


def install_panel_access(app, connect, authenticate):
    def superadmin(user=Depends(authenticate)):
        if user['role'] != 'superadmin' or user.get('legacy'):
            raise HTTPException(403, 'Superadmin required')
        return user

    @app.get('/admin/panel-access')
    def show(request: Request, user=Depends(superadmin)):
        with connect() as db:
            rule = read(db)
        return {'scope': rule['scope'], 'addresses': rule['addresses'], 'your_ip': client_ip(request)}

    @app.put('/admin/panel-access')
    def save(body: AccessBody, request: Request, user=Depends(superadmin)):
        addresses = clean(body.addresses)
        if body.scope != 'off' and not inside(client_ip(request), addresses):
            raise HTTPException(422, 'Şu an bağlandığınız adres (%s) listede yok; kaydedilirse panele giremezsiniz'
                                % client_ip(request))
        with connect() as db:
            db.execute('UPDATE panel_access SET scope=%s,addresses=%s::jsonb,updated_at=now() WHERE id',
                       (body.scope, json.dumps(addresses, ensure_ascii=False)))
            safe_record(db, request, 'panel_access_changed', user=user,
                        meta={'scope': body.scope, 'addresses': [item['address'] for item in addresses]})
        return {'scope': body.scope, 'addresses': addresses, 'your_ip': client_ip(request)}
