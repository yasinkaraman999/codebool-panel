"""Superadmin WAF soak dashboard and exception lifecycle (M1).

The router is intentionally not wired into ``app.py``; the owner of that file
registers it with ``install_waf_soak(app, connect, authenticate, superadmin)``.

Boundaries:

* Parsing and nginx writes happen in the root-owned
  ``/usr/local/sbin/cloudpanel-waf-soak`` helper. This module only asks for the
  read-only ``summary`` and hands ``apply-exceptions`` a JSON snapshot.
* Exception rows live in PostgreSQL, are always expiring and are scoped to one
  host plus one URI regex. A rule is never disabled globally.
* The audit trail is both a ``waf_soak_audit`` row and a log line; no helper
  output, reason text or hostname is echoed with credentials.
* The rendered file knows no clock: an exception stops at ``expires_at`` only
  because a background check re-renders the file without it
  (``CONTROL_WAF_EXPIRY=thread``, every minute).
* The alert hook writes ``waf_fp_spike`` into the existing ``alerts`` table with
  a one-hour dedup window so a noisy rule cannot flood notifications.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import subprocess
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Optional
from uuid import UUID

from fastapi import Depends, HTTPException
from pydantic import BaseModel, ConfigDict, Field

HELPER = '/usr/local/sbin/cloudpanel-waf-soak'
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'}
FP_RULE = 'waf_fp_spike'
FP_RATIO = 0.35
FP_MIN_SAMPLE = 50
FP_COOLDOWN = 3600
FP_QUIET_HOURS = 24
INGEST_LIMIT = 2000
EXCEPTION_LIMIT = 100
EXCEPTION_MAX_DAYS = 180
EXPIRY_SECONDS = 60
RULE_BASE = 900700
PROTECTED_RULES = {'949110', '949100', '901001', '901002'}

DOMAIN = re.compile(r'\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?'
                    r'(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+\Z')
PATH_FORBIDDEN = re.compile(r'[\x00-\x1f\x7f"\\;\s]')

log = logging.getLogger('cloudpanel.waf.soak')


class StrictModel(BaseModel):
    model_config = ConfigDict(extra='forbid')


class ExceptionCreate(StrictModel):
    host: str = Field(min_length=3, max_length=253)
    path_regex: str = Field(min_length=1, max_length=200)
    rule_id: Optional[str] = Field(default=None, max_length=10)
    reason: str = Field(min_length=8, max_length=300)
    expires_at: datetime
    # Typed confirmation: repeat the host name.
    confirm: str = Field(min_length=1, max_length=253)


def _iso(value):
    if value is None:
        return None
    if isinstance(value, str):
        value = datetime.fromisoformat(value.replace('Z', '+00:00'))
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc).isoformat().replace('+00:00', 'Z')


def _now(clock):
    value = clock() if callable(clock) else clock
    if value is None:
        value = datetime.now(timezone.utc)
    if isinstance(value, str):
        value = datetime.fromisoformat(value.replace('Z', '+00:00'))
    if value.tzinfo is None:
        value = value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def invoke_helper(*args, payload=None, timeout=60):
    """Run one exact helper verb. Root owns parsing and nginx writes."""
    kwargs = {'capture_output': True, 'timeout': timeout, 'check': False,
              'env': ENV}
    if payload is None:
        # No payload means the helper must not wait on the API's stdin.
        kwargs['stdin'] = subprocess.DEVNULL
    else:
        kwargs['input'] = payload
    result = subprocess.run(['/usr/bin/sudo', '-n', HELPER, *args], **kwargs)
    if result.returncode:
        raise RuntimeError('WAF soak helper failed')
    try:
        return json.loads(result.stdout or b'{}')
    except (ValueError, TypeError):
        raise RuntimeError('WAF soak helper returned an invalid payload') from None


def record_audit(db, actor, action, exception_id=None, detail=None):
    """Append one audit row. The trail is append-only, even after a delete."""
    db.execute(
        'INSERT INTO waf_soak_audit(actor,action,exception_id,detail)'
        ' VALUES(%s,%s,%s,%s::jsonb)',
        (actor, action, exception_id, json.dumps(detail or {}, ensure_ascii=False)))


# --------------------------------------------------------------- validation

def validate_host(value):
    host = str(value or '').strip().lower().rstrip('.')
    if not DOMAIN.match(host):
        raise ValueError('Geçersiz ana makine adı')
    return host


def validate_path_regex(value):
    pattern = str(value or '').strip()
    if not 1 <= len(pattern) <= 200:
        raise ValueError('Yol düzeni 1-200 karakter olmalı')
    if PATH_FORBIDDEN.search(pattern):
        raise ValueError('Yol düzeninde yasaklı karakter var')
    if '(?' in pattern:
        raise ValueError('Yol düzeninde ileri düzey grup kullanılamaz')
    if not pattern.startswith('^'):
        pattern = '^' + pattern
    try:
        compiled = re.compile(pattern)
    except re.error as exc:
        raise ValueError('Yol düzeni derlenemedi: %s' % exc) from None
    if compiled.match('/') and compiled.match('/x') and compiled.match('/x/y'):
        raise ValueError('Yol düzeni tüm yolları kapsıyor; daha dar bir yol verin')
    return pattern


def validate_rule_id(value):
    if value in (None, ''):
        return None
    text = str(value).strip()
    if not text.isdigit() or not 1 <= len(text) <= 10:
        raise ValueError('Kural kimliği sayı olmalı')
    if text in PROTECTED_RULES:
        raise ValueError('Bu kural devre dışı bırakılamaz')
    if RULE_BASE <= int(text) < RULE_BASE + 100:
        raise ValueError('Bu kural aralığı soak aracına ayrılmıştır')
    return text


def validate_exception(body, now=None):
    """Return the row to store. Raises ValueError with a Turkish message."""
    now = _now(now)
    host = validate_host(body.get('host'))
    if str(body.get('confirm') or '') != host:
        raise ValueError('Onay için ana makine adını birebir yazın')
    path_regex = validate_path_regex(body.get('path_regex'))
    rule_id = validate_rule_id(body.get('rule_id'))
    reason = str(body.get('reason') or '').strip()
    if not 8 <= len(reason) <= 300:
        raise ValueError('Gerekçe 8-300 karakter olmalı')
    expires = _now(body.get('expires_at'))
    if expires <= now:
        raise ValueError('Son kullanma tarihi gelecekte olmalı')
    if expires > now + timedelta(days=EXCEPTION_MAX_DAYS):
        raise ValueError('Son kullanma tarihi en fazla %d gün sonra olabilir'
                         % EXCEPTION_MAX_DAYS)
    return {'host': host, 'path_regex': path_regex, 'rule_id': rule_id,
            'reason': reason, 'expires_at': expires}


def exception_row(row):
    expires = row['expires_at']
    if not isinstance(expires, datetime):
        expires = _now(expires)
    return {
        'id': str(row['id']),
        'host': row['host'],
        'path_regex': row['path_regex'],
        'rule_id': row.get('rule_id'),
        'reason': row['reason'],
        'created_by': row.get('created_by'),
        'created_at': _iso(row.get('created_at')),
        'expires_at': _iso(expires),
        'active': bool(row.get('active', True)),
        'expired': expires <= datetime.now(timezone.utc),
    }


# ------------------------------------------------------------------- alerts

def spike_fingerprint(scope, host=''):
    return hashlib.sha256(('%s|%s|%s' % (FP_RULE, scope, host)).encode()).hexdigest()[:16]


def spike_candidate(payload, ratio=FP_RATIO, min_sample=FP_MIN_SAMPLE):
    """Return a spike dict when blocked/total is above the threshold."""
    totals = (payload or {}).get('totals') or {}
    try:
        total = int(totals.get('requests') or 0)
        blocked = int(totals.get('blocked') or 0)
    except (TypeError, ValueError):
        return None
    if total < min_sample or blocked <= 0:
        return None
    if blocked / total <= ratio:
        return None
    return {'scope': 'global', 'host': None, 'requests': total, 'blocked': blocked,
            'ratio': round(blocked / total, 4), 'threshold': ratio}


def dedup_decision(last_seen, now, cooldown=FP_COOLDOWN):
    if last_seen is None:
        return 'open'
    if not isinstance(last_seen, datetime):
        last_seen = _now(last_seen)
    if last_seen.tzinfo is None:
        last_seen = last_seen.replace(tzinfo=timezone.utc)
    return 'deduped' if (now - last_seen).total_seconds() < cooldown else 'repeat'


def maybe_alert(db, payload, now=None, ratio=FP_RATIO, min_sample=FP_MIN_SAMPLE,
                cooldown=FP_COOLDOWN):
    """Create/refresh one ``waf_fp_spike`` alert. Never raises by design."""
    now = _now(now)
    candidate = spike_candidate(payload, ratio=ratio, min_sample=min_sample)
    if candidate is None:
        return None
    fingerprint = spike_fingerprint(candidate['scope'], candidate['host'] or '')
    summary = 'WAF yanlış pozitif artışı: %d/%d engellendi (%.0f%%)' % (
        candidate['blocked'], candidate['requests'], candidate['ratio'] * 100)
    try:
        row = db.execute(
            "SELECT id,last_seen FROM alerts WHERE fingerprint=%s"
            " AND status<>'resolved' ORDER BY opened_at DESC LIMIT 1",
            (fingerprint,)).fetchone()
        if row:
            decision = dedup_decision(row['last_seen'], now, cooldown)
            if decision == 'deduped':
                db.execute('UPDATE alerts SET last_seen=%s,value=%s WHERE id=%s',
                           (now, candidate['ratio'], row['id']))
                return {'action': 'deduped', 'alert_id': str(row['id'])}
            db.execute('UPDATE alerts SET last_seen=%s,value=%s,'
                       'repeat_count=repeat_count+1 WHERE id=%s',
                       (now, candidate['ratio'], row['id']))
            return {'action': 'repeat', 'alert_id': str(row['id'])}
        detail = json.dumps({k: candidate[k] for k in
                             ('requests', 'blocked', 'ratio', 'threshold')})
        row = db.execute(
            'INSERT INTO alerts(fingerprint,rule,severity,scope,summary,detail,'
            'value,threshold,first_seen,last_seen,opened_at)'
            " VALUES(%s,%s,'warning',%s,%s,%s::jsonb,%s,%s,%s,%s,%s)",
            (fingerprint, FP_RULE, candidate['scope'], summary[:300], detail,
             candidate['ratio'], candidate['threshold'], now, now, now))
        record_audit(db, None, 'alert', None,
                     {'fingerprint': fingerprint, 'summary': summary[:200]})
        return {'action': 'opened', 'fingerprint': fingerprint}
    except Exception:
        log.warning('waf.soak alert hook failed')
        return None


# ------------------------------------------------------------------ ingest

def _rule_row(item):
    if not isinstance(item, dict):
        return None
    try:
        hits = int(item.get('hits', 0))
        blocked = int(item.get('blocked', 0))
        severity = max(0, min(7, int(item.get('severity', 0))))
    except (TypeError, ValueError):
        return None
    bucket = item.get('bucket_start')
    seen = item.get('last_seen')
    rule_id = str(item.get('rule_id', ''))
    host = str(item.get('host', ''))[:253].lower()
    path = str(item.get('path', ''))[:1024]
    if not bucket or not seen or not host or not path:
        return None
    if not rule_id.isdigit() or not 1 <= len(rule_id) <= 10:
        return None
    if hits < 0 or blocked < 0 or blocked > hits:
        return None
    return bucket, host, rule_id, path, hits, blocked, severity, seen


def ingest_summary(db, payload):
    """Idempotent upsert: the unique key uses the ten-minute bucket."""
    rules = payload.get('rules') if isinstance(payload, dict) else None
    stored = 0
    for item in (rules or [])[:INGEST_LIMIT]:
        row = _rule_row(item)
        if row is None:
            continue
        db.execute(
            'INSERT INTO waf_rule_hits(bucket_start,host,rule_id,path,hits,blocked,'
            'severity,last_seen) VALUES(%s,%s,%s,%s,%s,%s,%s,%s)'
            ' ON CONFLICT (bucket_start,host,rule_id,path) DO UPDATE SET'
            ' hits=GREATEST(waf_rule_hits.hits,EXCLUDED.hits),'
            ' blocked=GREATEST(waf_rule_hits.blocked,EXCLUDED.blocked),'
            ' severity=GREATEST(waf_rule_hits.severity,EXCLUDED.severity),'
            ' last_seen=GREATEST(waf_rule_hits.last_seen,EXCLUDED.last_seen)',
            row)
        stored += 1
    state = payload.get('state') or {}
    try:
        offset = max(0, int(state.get('offset') or 0))
        inode = int(state.get('inode') or 0) or None
    except (TypeError, ValueError):
        offset, inode = 0, None
    db.execute(
        'INSERT INTO waf_soak_state(id,"offset",inode,rotated_at,updated_at)'
        ' VALUES(1,%s,%s,%s,now()) ON CONFLICT (id) DO UPDATE SET'
        ' "offset"=EXCLUDED."offset",inode=EXCLUDED.inode,'
        ' rotated_at=COALESCE(EXCLUDED.rotated_at,waf_soak_state.rotated_at),'
        ' updated_at=now()',
        (offset, inode, _now(state.get('rotated_at')) if state.get('rotated_at') else None))
    return stored


def _overview(db, payload):
    top = db.execute(
        'SELECT rule_id,sum(hits)::bigint AS hits,sum(blocked)::bigint AS blocked,'
        ' max(severity) AS severity,max(last_seen) AS last_seen'
        ' FROM waf_rule_hits WHERE bucket_start >= now() - interval \'24 hours\''
        ' GROUP BY rule_id ORDER BY hits DESC,rule_id LIMIT 10').fetchall()
    totals = db.execute(
        'SELECT coalesce(sum(hits),0)::bigint AS hits,'
        ' coalesce(sum(blocked),0)::bigint AS blocked'
        ' FROM waf_rule_hits WHERE bucket_start >= now() - interval \'24 hours\''
    ).fetchone()
    exceptions = db.execute(
        'SELECT id,host,path_regex,rule_id,reason,created_by,created_at,'
        ' expires_at,active FROM waf_exceptions WHERE active'
        ' ORDER BY expires_at,host,path_regex').fetchall()
    summary = (payload or {}).get('totals') or {}
    return {
        'generated_at': (payload or {}).get('generated_at'),
        'window': (payload or {}).get('window') or {},
        'state': (payload or {}).get('state') or {},
        'summary': {
            'requests': int(summary.get('requests') or 0),
            'blocked': int(summary.get('blocked') or 0),
            'logged': int(summary.get('logged') or 0),
            'block_ratio': round(int(summary.get('blocked') or 0) /
                                 max(1, int(summary.get('requests') or 0)), 4),
        },
        'totals_24h': {'hits': int(totals['hits'] or 0),
                       'blocked': int(totals['blocked'] or 0)},
        'top_rules': [{
            'rule_id': row['rule_id'],
            'hits': int(row['hits']),
            'blocked': int(row['blocked']),
            'severity': int(row['severity'] or 0),
            'last_seen': _iso(row['last_seen']),
        } for row in top],
        'candidates': (payload or {}).get('candidates') or [],
        'exceptions': [exception_row(row) for row in exceptions],
    }


def _active_rows(db):
    rows = db.execute(
        'SELECT id,host,path_regex,rule_id,reason,created_by,created_at,'
        ' expires_at,active FROM waf_exceptions'
        ' WHERE active AND expires_at > now() ORDER BY host,path_regex,rule_id'
    ).fetchall()
    return [{
        'id': str(row['id']), 'host': row['host'], 'path_regex': row['path_regex'],
        'rule_id': row.get('rule_id'), 'reason': row['reason'],
        'created_by': row.get('created_by'), 'expires_at': _iso(row['expires_at']),
        'active': True,
    } for row in rows]


def _apply(helper, rows):
    payload = json.dumps({'exceptions': rows}, ensure_ascii=False).encode('utf-8')
    return helper('apply-exceptions', payload=payload)


def resolve_quiet_spikes(db):
    """Close spike alerts not seen for FP_QUIET_HOURS. The metrics engine does
    not own this rule, and an alert left open would swallow the next spike."""
    return len(db.execute(
        "UPDATE alerts SET status='resolved',resolved_at=now() WHERE rule=%s"
        " AND status<>'resolved' AND last_seen < now()-make_interval(hours => %s)"
        ' RETURNING id', (FP_RULE, FP_QUIET_HOURS)).fetchall())


def install_waf_soak(app, connect, authenticate, superadmin, helper=None, clock=None):
    helper = helper or invoke_helper
    clock = clock or (lambda: datetime.now(timezone.utc))
    # Reading the active rows and writing the file must not interleave: an
    # older snapshot would silently drop a newer exception.
    apply_lock = threading.Lock()

    def apply_active():
        with apply_lock:
            with connect() as db:
                rows = _active_rows(db)
            return _apply(helper, rows)

    def expire_exceptions():
        """Take expired exceptions out of nginx, then close their rows.

        The rows stay active until the file was written, so a failed attempt
        is repeated on the next tick.
        """
        with connect() as db:
            expired = [str(row['id']) for row in db.execute(
                'SELECT id FROM waf_exceptions WHERE active AND expires_at <= now()'
            ).fetchall()]
        if not expired:
            return 0
        applied = apply_active()
        with connect() as db:
            db.execute('UPDATE waf_exceptions SET active=false,deactivated_at=now()'
                       ' WHERE active AND id=ANY(%s::uuid[])', (expired,))
            for exception_id in expired:
                record_audit(db, None, 'apply', exception_id,
                             {'action': 'expire', 'helper': applied})
        log.info('waf.soak.exception.expire count=%d', len(expired))
        return len(expired)

    app.state.expire_waf_exceptions = expire_exceptions

    def expiry_loop():
        while True:
            time.sleep(EXPIRY_SECONDS)
            try:
                expire_exceptions()
            except Exception:  # noqa: BLE001 - retried on the next tick
                log.warning('waf.soak expiry check failed', exc_info=True)
            try:
                with connect() as db:
                    resolve_quiet_spikes(db)
            except Exception:  # noqa: BLE001 - retried on the next tick
                log.warning('waf.soak spike cleanup failed', exc_info=True)

    # Without the root helper (development, tests) there is nothing to apply.
    if os.environ.get('CONTROL_WAF_EXPIRY', 'thread') == 'thread' and os.path.exists(HELPER):
        threading.Thread(target=expiry_loop, name='waf-expiry', daemon=True).start()

    def read_summary():
        try:
            payload = helper('summary')
        except Exception:
            return None
        if not isinstance(payload, dict) or payload.get('version') != 1:
            return None
        return payload

    @app.get('/admin/waf/soak')
    def waf_soak(user=Depends(authenticate)):
        superadmin(user)
        payload = read_summary()
        with connect() as db:
            if payload is not None:
                try:
                    ingest_summary(db, payload)
                except Exception:
                    log.warning('waf.soak ingest failed')
            view = _overview(db, payload)
            alert = maybe_alert(db, payload, now=_now(clock)) if payload else None
        return {'soak': view, 'alert': alert}

    @app.post('/admin/waf/exceptions', status_code=201)
    def create_exception(body: ExceptionCreate, user=Depends(authenticate)):
        superadmin(user)
        try:
            values = validate_exception(body.model_dump(), now=_now(clock))
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from None
        with connect() as db:
            count = db.execute(
                "SELECT count(*)::int AS n FROM waf_exceptions"
                " WHERE active AND expires_at > now()").fetchone()['n']
            if int(count) >= EXCEPTION_LIMIT:
                raise HTTPException(409, 'Etkin istisna sınırına ulaşıldı')
            row = db.execute(
                'INSERT INTO waf_exceptions(host,path_regex,rule_id,reason,'
                'created_by,expires_at) VALUES(%s,%s,%s,%s,%s,%s)'
                ' RETURNING id,host,path_regex,rule_id,reason,created_by,'
                ' created_at,expires_at,active',
                (values['host'], values['path_regex'], values['rule_id'],
                 values['reason'], user.get('id'), values['expires_at'])).fetchone()
            db.execute(
                "INSERT INTO waf_soak_audit(actor,action,exception_id,detail)"
                " VALUES(%s,'create',%s,%s::jsonb)",
                (user.get('id'), str(row['id']),
                 json.dumps({'host': values['host'],
                             'path_regex': values['path_regex'],
                             'rule_id': values['rule_id'],
                             'expires_at': _iso(values['expires_at'])})))
        log.info('waf.soak.exception.create user=%s host=%s rule=%s',
                 user.get('id'), values['host'], values['rule_id'])
        try:
            applied = apply_active()
        except Exception:
            with connect() as db:
                db.execute('UPDATE waf_exceptions SET active=false,'
                           ' deactivated_at=now() WHERE id=%s', (str(row['id']),))
            raise HTTPException(503, 'İstisna yazıldı ancak yapılandırma uygulanamadı;'
                                     ' kayıt geri alındı') from None
        with connect() as db:
            try:
                record_audit(db, user.get('id'), 'apply', str(row['id']),
                             {'action': 'create', 'helper': applied})
            except Exception:
                log.warning('waf.soak apply audit failed')
        return exception_row(row)

    @app.delete('/admin/waf/exceptions/{exception_id}', status_code=200)
    def delete_exception(exception_id: UUID, user=Depends(authenticate)):
        superadmin(user)
        with connect() as db:
            row = db.execute(
                'SELECT id,host,path_regex,rule_id,reason,created_by,created_at,'
                ' expires_at,active FROM waf_exceptions WHERE id=%s',
                (str(exception_id),)).fetchone()
            if row is None:
                raise HTTPException(404, 'İstisna bulunamadı')
            db.execute('UPDATE waf_exceptions SET active=false,deactivated_at=now()'
                       ' WHERE id=%s', (str(exception_id),))
            db.execute(
                "INSERT INTO waf_soak_audit(actor,action,exception_id,detail)"
                " VALUES(%s,'delete',%s,%s::jsonb)",
                (user.get('id'), str(exception_id),
                 json.dumps({'host': row['host'], 'rule_id': row.get('rule_id')})))
        log.info('waf.soak.exception.delete user=%s id=%s',
                 user.get('id'), str(exception_id))
        try:
            applied = apply_active()
        except Exception:
            with connect() as db:
                db.execute('UPDATE waf_exceptions SET active=true,'
                           ' deactivated_at=NULL WHERE id=%s', (str(exception_id),))
            raise HTTPException(503, 'İstisna silinemedi; yapılandırma geri alındı') from None
        with connect() as db:
            try:
                record_audit(db, user.get('id'), 'apply', str(exception_id),
                             {'action': 'delete', 'helper': applied})
            except Exception:
                log.warning('waf.soak apply audit failed')
        return {'status': 'deleted', 'id': str(exception_id)}
