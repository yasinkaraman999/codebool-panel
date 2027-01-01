"""Migration 019 and static/UI guardrails for 2FA and the audit viewer."""
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import psycopg
import pytest

from database import connect

ROOT = Path(__file__).resolve().parents[3]
API = ROOT / 'services' / 'control-api'


def test_migration_19_tables_columns_and_constraints(pg_dsn):
    with connect(pg_dsn) as db:
        assert db.execute('SELECT max(version) AS v FROM schema_migrations').fetchone()['v'] >= 19
        tables = {r['t'] for r in db.execute(
            "SELECT tablename AS t FROM pg_tables WHERE schemaname=current_schema()").fetchall()}
        assert {'auth_policy', 'user_totp', 'user_recovery_codes', 'auth_events', 'auth_limits'} <= tables
        columns = {r['c'] for r in db.execute(
            "SELECT column_name AS c FROM information_schema.columns "
            "WHERE table_schema=current_schema() AND table_name='user_totp'").fetchall()}
        assert {'user_id', 'secret', 'confirmed_at', 'last_used_at', 'last_step',
                'failure_count', 'locked_until'} <= columns
        assert 'mfa_state' in {r['c'] for r in db.execute(
            "SELECT column_name AS c FROM information_schema.columns "
            "WHERE table_schema=current_schema() AND table_name='sessions'").fetchall()}
        indexes = {r['i'] for r in db.execute(
            "SELECT indexname AS i FROM pg_indexes WHERE schemaname=current_schema()").fetchall()}
        assert {'auth_events_created', 'auth_events_actor', 'auth_events_type',
                'auth_events_user', 'user_recovery_unused', 'sessions_mfa'} <= indexes
        defaults = {r['role']: r['mode'] for r in db.execute('SELECT role, mode FROM auth_policy').fetchall()}
        assert defaults == {'superadmin': 'optional', 'reseller': 'optional', 'customer': 'optional'}


def test_plaintext_secret_and_bad_events_rejected(pg_dsn):
    from uuid import uuid4
    user_id = str(uuid4())
    with connect(pg_dsn) as db:
        db.execute("INSERT INTO users(id,username,password_hash,role) VALUES(%s,'guard',%s,'reseller')",
                   (user_id, 'x' * 20))
    for secret in ('JBSWY3DPEHPK3PXP', 'v1.too-short'):
        with pytest.raises(psycopg.errors.CheckViolation):
            with connect(pg_dsn) as db:
                db.execute('INSERT INTO user_totp(user_id,secret) VALUES(%s,%s)', (user_id, secret))
    with pytest.raises(psycopg.errors.CheckViolation):
        with connect(pg_dsn) as db:
            db.execute("INSERT INTO auth_events(username,type) VALUES('guard','Bad Type!')")
    with pytest.raises(psycopg.errors.CheckViolation):
        with connect(pg_dsn) as db:
            db.execute("INSERT INTO auth_policy(role,mode) VALUES('nobody','required')")
    with connect(pg_dsn) as db:
        db.execute("INSERT INTO sessions(token_hash,user_id,expires_at) VALUES('h',%s,now()+interval '1 hour')",
                   (user_id,))
        assert db.execute('SELECT mfa_state FROM sessions WHERE token_hash=%s', ('h',)).fetchone()['mfa_state'] == 'verified'
        db.execute("INSERT INTO user_totp(user_id,secret) VALUES(%s,'v1.AAAA.BBBB.CCCC')", (user_id,))
        db.execute('DELETE FROM sessions WHERE user_id=%s', (user_id,))
        db.execute('DELETE FROM users WHERE id=%s', (user_id,))
        assert db.execute('SELECT count(*)::int AS n FROM user_totp').fetchone()['n'] == 0


def test_ui_static_and_node_check():
    js = (API / 'static' / 'app.js').read_text()
    for needle in ('/auth/2fa/setup', '/browser/2fa/verify', '/browser/2fa/recovery',
                   '/browser/2fa/confirm', '/browser/2fa/disable', '/admin/audit',
                   '/admin/users/', 'Kurtarma kodu', 'İki adımlı doğrulama',
                   'Denetim kaydı', 'data-twofa-reset', 'qr-box',
                   'Oturum süresi doldu, yeniden giriş yapın', 'mfaExpired',
                   'mfa-relogin'):
        assert needle in js
    # An expired second-step session offers a way back to login instead of the
    # generic error screen; a wrong code keeps the MFA view (the session is
    # asked first, behaviour in test_ui_session_guards.py).
    assert 'if(await sessionAlive())throw' in js
    assert 'if(mfaStage)mfaExpired();else if(me)leaveSession(errors[401])' in js
    # Web storage is chrome state only: no secret, token or factor material may
    # ever be persisted, so the key set is pinned rather than banned outright.
    assert set(re.findall(r"localStorage\.(?:get|set)Item\('([^']+)'", js)) <= {
        'clp_nav_collapsed', 'clp_nav_groups', 'clp_theme'}
    assert 'sessionStorage' not in js
    node = shutil.which('node')
    if node:
        subprocess.run([node, '--check', str(API / 'static' / 'app.js')], check=True)


def test_breakglass_command_and_sudoers():
    script = ROOT / 'ops' / 'cloudpanel-2fa-reset'
    text = script.read_text()
    assert script.stat().st_mode & 0o111
    assert '2fa_breakglass_reset' in text and 'user_totp' in text
    assert 'id -u' in text and 'ON_ERROR_STOP' in text
    sudoers = (API / 'sudoers').read_text()
    assert '/usr/local/sbin/cloudpanel-2fa-reset ^[a-z0-9._-]{1,64}$' in sudoers


def test_docs_cover_policy_recovery_and_breakglass():
    doc = (ROOT / 'docs' / 'auth-2fa.md').read_text()
    for needle in ('required', 'cloudpanel-2fa-reset', '180', 'kurtarma', 'Kilit'):
        assert needle.lower() in doc.lower()
