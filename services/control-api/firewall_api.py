"""Server firewall: ports, blocked addresses, automatic protection, log (superadmin, docs/firewall.md).

Everything on the host is done by the root helper ``cloudpanel-firewall``;
blocked addresses are kept in ``ip_blocks`` and loaded by the same helper.
Attackers are found by the root job ``cloudpanel-guard``; its settings and what
it caught are tables, so nothing here has to talk to it.
"""
from __future__ import annotations

import ipaddress
import json
import re
import subprocess
from typing import List, Literal  # noqa: UP035

from fastapi import Depends, HTTPException, Query, Request
from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict, Field

import firewall_rules
import panel_access
from auth_2fa import safe_record
from web_rules_api import UUID_RE

HELPER = '/usr/local/sbin/cloudpanel-firewall'
CLOUDFLARE = '/usr/local/share/cloudpanel/cloudflare-ips.txt'
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'}
MAX_BLOCKS = 500
MAX_SAFE = 200
MAX_CLOSED = 200
OWNER_RE = re.compile(r'\A(site|app|box):[A-Za-z0-9_.?-]{1,80}\Z')
# helper code -> HTTP status; anything else is a fault of ours, not of the request.
KNOWN = {'invalid': 422, 'risky': 409, 'conflict': 409, 'pending': 409, 'missing': 404, 'busy': 409, 'failed': 409}
EVENTS = ('firewall_rule_added', 'firewall_rule_changed', 'firewall_rule_removed', 'firewall_rule_undone',
          'ip_blocked', 'ip_unblocked', 'firewall_countries_changed', 'firewall_lists_changed', 'firewall_guard_changed', 'firewall_sites_changed', 'firewall_safe_added', 'firewall_safe_removed',
          'outbound_closed', 'outbound_opened', 'outbound_accepted', 'outbound_unaccepted')


class Strict(BaseModel):
    model_config = ConfigDict(extra='forbid')


class Rule(Strict):
    action: Literal['allow', 'deny'] = 'allow'
    direction: Literal['in', 'out'] = 'in'
    proto: Literal['tcp', 'udp', 'any'] = 'tcp'
    port: str = Field(default='', max_length=120)
    source: str = Field(default='', max_length=50)
    note: str = Field(default='', max_length=80)
    # The administrator has read that this opens a database to everyone.
    accept_risk: bool = False


class Token(Strict):
    token: str = Field(min_length=8, max_length=40)


class Blocks(Strict):
    addresses: list[str] = Field(min_length=1, max_length=200)
    note: str = Field(default='', max_length=120)
    hours: int | None = Field(default=None, ge=1, le=8760)


class Ids(Strict):
    ids: list[str] = Field(min_length=1, max_length=MAX_BLOCKS)


class Unban(Strict):
    jail: str = Field(min_length=1, max_length=41)
    ip: str = Field(min_length=2, max_length=45)


class Lookup(Strict):
    ip: str = Field(min_length=2, max_length=45)


class Guard(Strict):
    mode: Literal['off', 'observe', 'block'] | None = None
    rules: dict | None = None


class Sites(Strict):
    ids: list[str] = Field(min_length=1, max_length=1000)
    # None: whatever is chosen for all sites.
    mode: Literal['off', 'observe', 'block'] | None = None
    rules_off: list[str] = Field(default=[], max_length=10)
    # The country rule is not applied to these sites.
    country_off: bool = False


class Countries(Strict):
    mode: Literal['off', 'deny', 'allow'] = 'off'
    list: List[str] = Field(default=[], max_length=249)         # noqa: UP006 - the field hides the builtin
    web: bool = True
    ports: bool = False


class Lists(Strict):
    lists: list[Literal[firewall_rules.LISTS]] = Field(default=[], max_length=len(firewall_rules.LISTS))


class Safe(Strict):
    address: str = Field(min_length=2, max_length=50)
    note: str = Field(default='', max_length=120)


class Accept(Strict):
    accepted: bool


class Close(Strict):
    address: str = Field(min_length=2, max_length=50)
    # None: every site and application.
    owner: str | None = Field(default=None, max_length=90)
    note: str = Field(default='', max_length=120)


# Automatic blocks that nothing asks for any more: the site no longer blocks, or
# the address was put on the safe list.
TIDY = """
DELETE FROM ip_blocks b WHERE b.rule IS NOT NULL AND (
  EXISTS (SELECT 1 FROM firewall_allow a WHERE a.address && b.address)
  OR NOT EXISTS (SELECT 1 FROM firewall_findings f LEFT JOIN firewall_sites s ON s.domain_id=f.domain_id
       WHERE f.address=b.address AND f.action='blocked' AND f.until > now() AND f.released_at IS NULL
         AND coalesce(s.mode,(SELECT mode FROM firewall_settings))='block'))
RETURNING address
"""
FINDINGS = ('SELECT f.id,f.address::text,f.country,f.rule,f.hostname,f.detail,f.action,f.level,f.until,f.hits,f.last_at,f.created_at,f.released_at'
            ' FROM firewall_findings f')
RELEASE = 'UPDATE firewall_findings SET released_at=now() WHERE released_at IS NULL AND until > now() AND address <<= ANY(%s::cidr[])'


def invoke(verb, payload=None):
    try:
        out = subprocess.run(['/usr/bin/sudo', '-n', HELPER, verb], input=json.dumps(payload or {}).encode(),
                             capture_output=True, timeout=120, check=False, env=ENV)
        data = json.loads(out.stdout or b'{}')
    except (OSError, ValueError, subprocess.SubprocessError):
        data = None
    return data if isinstance(data, dict) else {'status': 'error', 'code': 'helper_unavailable'}


def site_rules(host):
    """Write the site's nginx rules again (cloudpanel-web-rules)."""
    try:
        out = subprocess.run(['/usr/bin/sudo', '-n', '/usr/local/sbin/cloudpanel-web-rules', 'apply'], input=json.dumps({'domain': host}).encode(),
                             capture_output=True, timeout=90, check=False, env=ENV)
        return json.loads(out.stdout or b'{}').get('status') == 'ok'
    except (OSError, ValueError, subprocess.SubprocessError):
        return False


def cloudflare():
    try:
        with open(CLOUDFLARE, encoding='ascii') as handle:
            lines = [line.split('#', 1)[0].strip() for line in handle]
        return [ipaddress.ip_network(line) for line in lines if line]
    except (OSError, ValueError):
        return []


def refusal(text, mine, admins, edges, own):
    """(network, '') or (None, why it must not be blocked)."""
    try:
        net = ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None, 'Adres geçersiz'
    if net.prefixlen < (16 if net.version == 4 else 32):
        return None, 'Aralık çok geniş; en çok /16 (IPv6 için /32) engellenebilir'
    if not net.is_global or net.is_multicast or any(ip in net for ip in own):
        return None, 'Sunucunun kendisi ya da iç ağ engellenemez'
    if mine and mine in net:
        return None, 'Bu sizin adresiniz; engellerseniz panele giremezsiniz'
    if any(ip in net for ip in admins):
        return None, 'Bu adresten son 14 günde yönetici girişi yapılmış; engellemek sizi dışarıda bırakabilir'
    if any(net.version == edge.version and net.overlaps(edge) for edge in edges):
        return None, 'Bu adres Cloudflare’e ait; engellenirse Cloudflare arkasındaki siteler açılmaz'
    return net, ''


def install_firewall(app, connect, authenticate, helper=None):
    app.state.firewall_helper = helper
    app.state.firewall_site_rules = None

    def apply_site(host):
        return (app.state.firewall_site_rules or site_rules)(host)

    def superadmin(user=Depends(authenticate)):
        if user['role'] != 'superadmin' or user.get('legacy'):
            raise HTTPException(403, 'Superadmin required')
        return user

    def call(verb, payload=None):
        out = (app.state.firewall_helper or invoke)(verb, payload)
        if out.get('status') != 'ok':
            code = KNOWN.get(out.get('code'))
            raise HTTPException(code or 502, out.get('message') if code else 'Güvenlik duvarı yanıt vermedi')
        return out

    def record(request, user, event, meta):
        with connect() as db:
            safe_record(db, request, event, user=user, meta=meta)

    def country_rule(stored):
        try:
            return firewall_rules.clean_countries(stored)
        except ValueError:
            return firewall_rules.clean_countries({})

    def rule_body(body, user):
        return {**body.model_dump(), 'actor': user['username']}

    @app.get('/admin/firewall')
    def overview(request: Request, user=Depends(superadmin)):
        live = call('status')
        with connect() as db:
            blocks = db.execute('SELECT id::text,address::text,note,expires_at,created_by,created_at,rule FROM ip_blocks'
                                ' ORDER BY created_at DESC').fetchall()
            row = db.execute('SELECT countries,lists FROM firewall_settings').fetchone()
            visitors = db.execute("SELECT country,count(DISTINCT visitor)::int AS n FROM domain_visitors WHERE country<>'' AND day > current_date-30"
                                  ' GROUP BY country ORDER BY n DESC').fetchall()
        live.pop('status')
        return {**live, 'blocks_loaded': live['blocks_loaded'] or not blocks, 'blocks': blocks,
                'your_ip': panel_access.client_ip(request),
                'countries': country_rule(row['countries']), 'lists_on': row['lists'], 'visitors': visitors, 'codes': firewall_rules.COUNTRY_CODES}

    @app.get('/admin/firewall/log')
    def log(user=Depends(superadmin)):
        live = call('log')
        with connect() as db:
            events = db.execute(
                "SELECT type,username,meta,created_at FROM auth_events WHERE type=ANY(%s) AND created_at > now()-interval '30 days'"
                ' ORDER BY created_at DESC LIMIT 100', (list(EVENTS),)).fetchall()
            caught = db.execute("SELECT country,count(DISTINCT address)::int AS n FROM firewall_findings WHERE created_at > now()-interval '24 hours'"
                                " AND released_at IS NULL AND country<>'' GROUP BY country").fetchall()
        live.pop('status')
        return {**live, 'events': events, 'caught': caught}

    @app.post('/admin/firewall/lookup')
    def lookup(body: Lookup, request: Request, user=Depends(superadmin)):
        out = call('lookup', {'ip': body.ip.strip()})
        ip = panel_access.parse_ip(out['ip'])
        with connect() as db:
            blocks = db.execute('SELECT id::text,address::text,note,expires_at,created_at,rule FROM ip_blocks'
                                ' WHERE %s::inet <<= address', (out['ip'],)).fetchall()
            caught = db.execute(FINDINGS + ' WHERE %s::inet <<= f.address ORDER BY f.id DESC LIMIT 10', (out['ip'],)).fetchall()
            safe = db.execute('SELECT 1 FROM firewall_allow WHERE %s::inet <<= address LIMIT 1', (out['ip'],)).fetchone()
            sites = db.execute(
                "SELECT DISTINCT d.id::text,d.hostname FROM domain_web_rules r JOIN domains d ON d.id=r.domain_id AND d.status<>'deleted'"
                ' CROSS JOIN LATERAL jsonb_array_elements_text(r.ip_deny) AS denied(address)'
                ' WHERE %s::inet <<= denied.address::inet ORDER BY d.hostname LIMIT 50', (out['ip'],)).fetchall()
            rule = panel_access.read(db)
        out.pop('status')
        return {**out, 'blocks': blocks, 'sites': sites, 'caught': caught, 'safe': bool(safe),
                'panel': rule['scope'] if rule['scope'] != 'off' and not panel_access.inside(out['ip'], rule['addresses']) else '',
                'yours': ip == panel_access.parse_ip(panel_access.client_ip(request))}

    @app.post('/admin/firewall/rules', status_code=201)
    def add_rule(body: Rule, request: Request, user=Depends(superadmin)):
        out = call('rule-add', rule_body(body, user))
        record(request, user, 'firewall_rule_added', {'rule': out['text'], 'action': body.action, 'direction': body.direction})
        return {'pending': out['pending'], 'text': out['text']}

    @app.put('/admin/firewall/rules/{rule_id}')
    def edit_rule(rule_id: str, body: Rule, request: Request, user=Depends(superadmin)):
        out = call('rule-edit', {**rule_body(body, user), 'id': rule_id[:12]})
        record(request, user, 'firewall_rule_changed', {'rule': out['text'], 'action': body.action, 'direction': body.direction})
        return {'pending': out['pending'], 'text': out['text']}

    @app.delete('/admin/firewall/rules/{rule_id}')
    def delete_rule(rule_id: str, request: Request, user=Depends(superadmin)):
        out = call('rule-delete', {'id': rule_id[:12], 'actor': user['username']})
        record(request, user, 'firewall_rule_removed', {'rule': out['text']})
        return {'pending': out['pending'], 'text': out['text']}

    @app.post('/admin/firewall/confirm')
    def confirm(body: Token, user=Depends(superadmin)):
        return {'text': call('confirm', {'token': body.token})['text']}

    @app.post('/admin/firewall/undo')
    def undo(body: Token, user=Depends(superadmin)):
        return {'text': call('undo', {'token': body.token})['text']}

    @app.post('/admin/firewall/blocks')
    def block(body: Blocks, request: Request, user=Depends(superadmin)):
        mine, edges, added, skipped = panel_access.parse_ip(panel_access.client_ip(request)), cloudflare(), [], []
        note = ' '.join(body.note.split())
        own = [ip for ip in map(panel_access.parse_ip, call('status')['own']) if ip]
        with connect() as db:
            used = db.execute(
                "SELECT ip FROM auth_events WHERE type IN ('ssh_login','login_success','2fa_verify_success')"
                " AND created_at > now()-interval '14 days' AND ip IS NOT NULL"
                " AND (type='ssh_login' OR user_id IN (SELECT id FROM users WHERE role='superadmin')) GROUP BY ip").fetchall()
            admins = [ip for ip in (panel_access.parse_ip(row['ip']) for row in used) if ip]
            total = db.execute('SELECT count(*)::int AS n FROM ip_blocks WHERE rule IS NULL').fetchone()['n']
            for text in dict.fromkeys(item.strip()[:50] for item in body.addresses if item.strip()):
                net, why = refusal(text, mine, admins, edges, own)
                if net and total + len(added) >= MAX_BLOCKS:
                    net, why = None, 'En çok %d adres engellenebilir' % MAX_BLOCKS
                if net and not db.execute(
                        'INSERT INTO ip_blocks(address,note,expires_at,created_by) VALUES(%s::cidr,%s,'
                        'CASE WHEN %s::int IS NULL THEN NULL ELSE now()+make_interval(hours => %s::int) END,%s)'
                        # An automatic block becomes the operator's own, with its time.
                        ' ON CONFLICT (address) DO UPDATE SET note=excluded.note,expires_at=excluded.expires_at,created_by=excluded.created_by,rule=NULL'
                        ' WHERE ip_blocks.rule IS NOT NULL RETURNING id',
                        (str(net), note, body.hours, body.hours, user['username'])).fetchone():
                    net, why = None, 'Bu adres zaten engelli'
                if net:
                    added.append(str(net))
                else:
                    skipped.append({'address': text, 'reason': why})
        if not added:
            raise HTTPException(422, skipped[0]['address'] + ': ' + skipped[0]['reason'] if skipped else 'Adres yazın')
        call('block-sync')
        record(request, user, 'ip_blocked', {'address': ', '.join(added[:10]), 'count': len(added), 'hours': body.hours, 'note': note})
        return {'added': added, 'skipped': skipped}

    @app.post('/admin/firewall/blocks/remove')
    def unblock(body: Ids, request: Request, user=Depends(superadmin)):
        ids = [item for item in body.ids if UUID_RE.match(item)]
        with connect() as db:
            rows = db.execute('DELETE FROM ip_blocks WHERE id=ANY(%s::uuid[]) RETURNING address::text AS address', (ids,)).fetchall()
            db.execute(RELEASE, ([row['address'] for row in rows],))
        if not rows:
            raise HTTPException(404, 'Kayıt bulunamadı')
        call('block-sync')
        record(request, user, 'ip_unblocked', {'address': ', '.join(row['address'] for row in rows[:10]), 'count': len(rows)})
        return {'removed': len(rows)}

    @app.post('/admin/firewall/unban')
    def unban(body: Unban, request: Request, user=Depends(superadmin)):
        call('unban', {'jail': body.jail, 'ip': body.ip})
        record(request, user, 'ip_unblocked', {'address': body.ip, 'jail': body.jail})
        return {'status': 'ok'}

    # -- automatic protection ----------------------------------------------

    def settle(db):
        """Drop automatic blocks that lost their reason; True when one was dropped."""
        return bool(db.execute(TIDY).fetchall())

    @app.get('/admin/firewall/guard')
    def guard(user=Depends(superadmin)):
        with connect() as db:
            row = db.execute('SELECT mode,rules,last_run FROM firewall_settings').fetchone()
            sites = db.execute(
                "SELECT d.id::text,d.hostname,s.mode,coalesce(s.rules_off,'{}') AS rules_off,coalesce(s.country_off,false) AS country_off,count(f.address)::int AS caught FROM domains d"
                " JOIN subscriptions sub ON sub.id=d.subscription_id AND sub.status='active' LEFT JOIN firewall_sites s ON s.domain_id=d.id"
                " LEFT JOIN (SELECT DISTINCT domain_id,address FROM firewall_findings WHERE created_at > now()-interval '7 days' AND released_at IS NULL) f"
                " ON f.domain_id=d.id WHERE d.status<>'deleted' AND d.site_id IS NOT NULL"
                ' GROUP BY d.id,d.hostname,s.mode,s.rules_off,s.country_off ORDER BY d.hostname').fetchall()
            safe = db.execute('SELECT id::text,address::text,note,created_by,created_at FROM firewall_allow ORDER BY created_at DESC').fetchall()
            found = db.execute(FINDINGS + " WHERE f.created_at > now()-interval '7 days' ORDER BY f.id DESC LIMIT 200").fetchall()
            counts = db.execute('SELECT rule,action,count(DISTINCT address)::int AS n FROM firewall_findings'
                                " WHERE created_at > now()-interval '7 days' AND released_at IS NULL GROUP BY rule,action").fetchall()
            total = db.execute('SELECT count(DISTINCT address)::int AS n FROM firewall_findings'
                               " WHERE created_at > now()-interval '7 days' AND released_at IS NULL").fetchone()['n']
        try:
            rules = firewall_rules.clean_rules(row['rules'])
        except ValueError:                  # what the job does as well
            rules = firewall_rules.defaults()
        return {'mode': row['mode'], 'last_run': row['last_run'], 'rules': rules, 'defaults': firewall_rules.defaults(),
                'fields': firewall_rules.FIELDS, 'sites': sites, 'safe': safe, 'found': found, 'counts': counts, 'total': total}

    @app.put('/admin/firewall/guard')
    def change_guard(body: Guard, request: Request, user=Depends(superadmin)):
        try:
            rules = None if body.rules is None else firewall_rules.changes(firewall_rules.clean_rules(body.rules))
        except ValueError as error:
            raise HTTPException(422, str(error)) from None
        with connect() as db:
            db.execute('UPDATE firewall_settings SET mode=coalesce(%s,mode),rules=coalesce(%s,rules),updated_by=%s,updated_at=now()',
                       (body.mode, None if rules is None else Jsonb(rules), user['username']))
            dropped = settle(db)
        if dropped:
            call('block-sync')
        record(request, user, 'firewall_guard_changed', {'mode': body.mode, 'rules': rules})
        return {'status': 'ok'}

    @app.put('/admin/firewall/sites')
    def change_sites(body: Sites, request: Request, user=Depends(superadmin)):
        ids = [item for item in body.ids if UUID_RE.match(item)]
        if set(body.rules_off) - set(firewall_rules.RULES):
            raise HTTPException(422, 'Dedektör ayarı geçersiz')
        off = [rule for rule in firewall_rules.RULES if rule in body.rules_off]
        with connect() as db:
            before = {row['id'] for row in db.execute('SELECT domain_id::text AS id FROM firewall_sites WHERE country_off AND domain_id=ANY(%s::uuid[])', (ids,)).fetchall()}
            rows = db.execute(
                "INSERT INTO firewall_sites(domain_id,mode,rules_off,country_off) SELECT id,%s,%s,%s FROM domains WHERE id=ANY(%s::uuid[]) AND status<>'deleted'"
                ' ON CONFLICT (domain_id) DO UPDATE SET mode=excluded.mode,rules_off=excluded.rules_off,country_off=excluded.country_off'
                ' RETURNING domain_id::text AS id,(SELECT hostname::text FROM domains WHERE id=domain_id) AS hostname', (body.mode, off, body.country_off, ids)).fetchall()
            dropped = settle(db)
        if not rows:
            raise HTTPException(404, 'Kayıt bulunamadı')
        if dropped:
            call('block-sync')
        moved = [row['hostname'] for row in rows if (row['id'] in before) != body.country_off]
        failed = [host for host in moved if not apply_site(host)]
        record(request, user, 'firewall_sites_changed', {'sites': [row['hostname'] for row in rows[:10]], 'count': len(rows), 'mode': body.mode, 'off': off, 'country_off': body.country_off})
        if failed:
            raise HTTPException(502, 'Ayar kaydedildi ama şu sitelere uygulanamadı, birazdan yeniden denenecek: ' + ', '.join(failed[:5]))
        return {'changed': len(rows)}

    @app.post('/admin/firewall/safe', status_code=201)
    def add_safe(body: Safe, request: Request, user=Depends(superadmin)):
        try:
            net = ipaddress.ip_network(body.address.strip(), strict=False)
        except ValueError:
            raise HTTPException(422, 'Adres geçersiz') from None
        if net.prefixlen < (8 if net.version == 4 else 20):
            raise HTTPException(422, 'Aralık çok geniş; en çok /8 (IPv6 için /20) yazılabilir')
        with connect() as db:
            if db.execute('SELECT count(*)::int AS n FROM firewall_allow').fetchone()['n'] >= MAX_SAFE:
                raise HTTPException(409, 'En çok %d güvenli adres yazılabilir' % MAX_SAFE)
            if not db.execute('INSERT INTO firewall_allow(address,note,created_by) VALUES(%s::cidr,%s,%s) ON CONFLICT DO NOTHING RETURNING id',
                              (str(net), ' '.join(body.note.split()), user['username'])).fetchone():
                raise HTTPException(409, 'Bu adres zaten güvenli listede')
            db.execute(RELEASE, ([str(net)],))
            settle(db)
        call('block-sync')
        record(request, user, 'firewall_safe_added', {'address': str(net), 'note': body.note})
        return {'address': str(net)}

    @app.delete('/admin/firewall/safe/{safe_id}')
    def remove_safe(safe_id: str, request: Request, user=Depends(superadmin)):
        with connect() as db:
            row = db.execute('DELETE FROM firewall_allow WHERE id=%s::uuid RETURNING address::text AS address', (safe_id,)).fetchone() \
                if UUID_RE.match(safe_id) else None
        if not row:
            raise HTTPException(404, 'Kayıt bulunamadı')
        call('block-sync')
        record(request, user, 'firewall_safe_removed', {'address': row['address']})
        return {'status': 'ok'}

    # -- countries and ready lists ------------------------------------------

    @app.put('/admin/firewall/countries')
    def change_countries(body: Countries, request: Request, user=Depends(superadmin)):
        try:
            rule = firewall_rules.clean_countries(body.model_dump())
        except ValueError as error:
            raise HTTPException(422, str(error)) from None
        if rule['mode'] != 'off':
            # Their own address may change tomorrow, their country will not.
            mine = panel_access.client_ip(request) or ''
            code = call('countries', {'ips': [mine]})['countries'].get(mine, '')
            if code and firewall_rules.country_refused(rule, code):
                raise HTTPException(422, 'Şu an bağlandığınız ülke (%s) bu kuralla engellenir; önce kuralı buna göre değiştirin' % code)
        with connect() as db:
            db.execute('UPDATE firewall_settings SET countries=%s,updated_by=%s,updated_at=now()', (Jsonb(rule), user['username']))
        call('block-sync')
        record(request, user, 'firewall_countries_changed', rule)
        return rule

    @app.put('/admin/firewall/lists')
    def change_lists(body: Lists, request: Request, user=Depends(superadmin)):
        chosen = [key for key in firewall_rules.LISTS if key in body.lists]
        with connect() as db:
            db.execute('UPDATE firewall_settings SET lists=%s,updated_by=%s,updated_at=now()', (chosen, user['username']))
        call('block-sync')
        record(request, user, 'firewall_lists_changed', {'lists': chosen})
        return {'lists': chosen}

    # -- outgoing connections (written by the root job cloudpanel-outbound) ---

    def owners(db):
        """{owner: what the panel calls it}; a container without a name of ours keeps its own."""
        rows = db.execute("SELECT 'site:'||s.id AS owner,s.domain AS name,'site' AS kind,d.id::text AS link FROM sites s"
                          " LEFT JOIN domains d ON d.site_id=s.id AND d.status<>'deleted' AND d.hostname=s.domain"
                          " UNION ALL SELECT 'app:'||a.id,a.name,'app',a.subscription_id::text FROM docker_apps a").fetchall()
        return {row['owner']: {'name': row['name'], 'kind': row['kind'], 'link': row['link']} for row in rows}

    def named(owner, names):
        return names.get(owner) or {'name': owner.split(':', 1)[1], 'kind': 'box', 'link': None}

    @app.get('/admin/firewall/outbound')
    def outbound(days: int = Query(1, ge=1, le=30), user=Depends(superadmin)):
        with connect() as db:
            names = owners(db)
            rows = db.execute(
                'SELECT owner,count(DISTINCT address) FILTER (WHERE port<>0)::int AS addresses,bool_or(port=0) AS more,sum(tries)::bigint AS tries,'
                'sum(refused)::bigint AS refused,sum(bytes)::bigint AS bytes,max(last_at) AS last_at FROM outbound_daily'
                ' WHERE day > current_date-%s GROUP BY owner ORDER BY tries DESC', (days,)).fetchall()
            found = db.execute('SELECT id,owner,rule,detail,created_at,last_at,accepted_at,accepted_by FROM outbound_findings'
                               " WHERE last_at > now()-interval '7 days' OR accepted_at IS NOT NULL ORDER BY last_at DESC LIMIT 100").fetchall()
            closed = db.execute('SELECT id::text,owner,address::text,note,created_by,created_at FROM outbound_closed ORDER BY created_at DESC').fetchall()
            run = db.execute('SELECT outbound_run FROM firewall_settings').fetchone()['outbound_run']
        return {'last_run': run, 'owners': [{**row, **named(row['owner'], names)} for row in rows],
                'found': [{**row, **named(row['owner'], names)} for row in found],
                'closed': [{**row, 'name': named(row['owner'], names)['name'] if row['owner'] else None} for row in closed],
                'choices': sorted(({'owner': owner, 'name': item['name'], 'kind': item['kind']} for owner, item in names.items()), key=lambda x: (x['kind'], x['name']))}

    @app.get('/admin/firewall/outbound/places')
    def outbound_places(owner: str = Query(max_length=90), days: int = Query(1, ge=1, le=30), user=Depends(superadmin)):
        with connect() as db:
            rows = db.execute(
                'SELECT host(address) AS address,port,proto,max(country) AS country,max(name) AS name,sum(tries)::bigint AS tries,sum(refused)::bigint AS refused,'
                'sum(bytes)::bigint AS bytes,min(first_at) AS first_at,max(last_at) AS last_at FROM outbound_daily WHERE owner=%s AND day > current_date-%s'
                ' GROUP BY address,port,proto ORDER BY sum(refused)>0 DESC,sum(tries) DESC,sum(bytes) DESC LIMIT 300', (owner, days)).fetchall()
            return {'owner': owner, **named(owner, owners(db)), 'places': rows}

    @app.post('/admin/firewall/outbound/closed', status_code=201)
    def close_outbound(body: Close, request: Request, user=Depends(superadmin)):
        try:
            net = ipaddress.ip_network(body.address.strip(), strict=False)
        except ValueError:
            raise HTTPException(422, 'Adres geçersiz') from None
        if net.prefixlen < (16 if net.version == 4 else 32):
            raise HTTPException(422, 'Aralık çok geniş; en çok /16 (IPv6 için /32) kapatılabilir')
        if not net.is_global or net.is_multicast:
            raise HTTPException(422, 'İç ağ adresleri zaten kapalıdır')
        if body.owner is not None and not OWNER_RE.match(body.owner):
            raise HTTPException(422, 'Site ya da uygulama geçersiz')
        with connect() as db:
            name = named(body.owner, owners(db))['name'] if body.owner else None
            if db.execute('SELECT count(*)::int AS n FROM outbound_closed').fetchone()['n'] >= MAX_CLOSED:
                raise HTTPException(409, 'En çok %d hedef kapatılabilir' % MAX_CLOSED)
            row = db.execute('INSERT INTO outbound_closed(owner,address,note,created_by) VALUES(%s,%s::cidr,%s,%s) ON CONFLICT DO NOTHING RETURNING id::text',
                             (body.owner, str(net), ' '.join(body.note.split()), user['username'])).fetchone()
        if not row:
            raise HTTPException(409, 'Bu hedef zaten kapalı')
        call('outbound-apply')
        record(request, user, 'outbound_closed', {'address': str(net), 'name': name})
        return row

    @app.delete('/admin/firewall/outbound/closed/{closed_id}')
    def open_outbound(closed_id: str, request: Request, user=Depends(superadmin)):
        if not UUID_RE.match(closed_id):
            raise HTTPException(404, 'Kayıt bulunamadı')
        with connect() as db:
            row = db.execute('DELETE FROM outbound_closed WHERE id=%s RETURNING owner,address::text', (closed_id,)).fetchone()
            name = named(row['owner'], owners(db))['name'] if row and row['owner'] else None
        if not row:
            raise HTTPException(404, 'Kayıt bulunamadı')
        call('outbound-apply')
        record(request, user, 'outbound_opened', {'address': row['address'], 'name': name})
        return {'status': 'ok'}

    @app.put('/admin/firewall/outbound/findings/{finding_id}')
    def accept_outbound(finding_id: int, body: Accept, request: Request, user=Depends(superadmin)):
        with connect() as db:
            row = db.execute('UPDATE outbound_findings SET accepted_at=CASE WHEN %s THEN now() END,accepted_by=CASE WHEN %s THEN %s END'
                             ' WHERE id=%s RETURNING owner,rule,target', (body.accepted, body.accepted, user['username'], finding_id)).fetchone()
            name = named(row['owner'], owners(db))['name'] if row else ''
        if not row:
            raise HTTPException(404, 'Kayıt bulunamadı')
        record(request, user, 'outbound_accepted' if body.accepted else 'outbound_unaccepted', {'name': name, 'out_rule': row['rule'], 'target': row['target']})
        return {'status': 'ok'}
