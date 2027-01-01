"""Notification e-mails without a database: templates, types, helper, static wiring."""
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

import mail_templates
import notifications as notify

SERVICE = Path(__file__).resolve().parents[1]
ROOT = SERVICE.parents[1]
STATIC = SERVICE / 'static'
HELPER = ROOT / 'ops' / 'cloudpanel-smtp-secret'
JS = (STATIC / 'views' / 'notifications.js').read_text(encoding='utf-8')
APP_JS = (STATIC / 'app.js').read_text(encoding='utf-8')
API = (SERVICE / 'notifications_api.py').read_text(encoding='utf-8')
MIGRATION = ''.join((SERVICE / 'migrations' / name).read_text(encoding='utf-8')
                    for name in ('056_notifications.sql', '086_panel_access_logins.sql'))

HOSTILE = '<script>alert(1)</script>"\'&\r\nBcc: x@evil.test'


def test_every_type_has_a_template_and_preview():
    for key, spec in notify.TYPES.items():
        assert spec[0] in ('customer', 'operator')
        assert spec[1] in mail_templates.TEMPLATES, key
        rendered = notify.preview(key)
        assert rendered['subject'] and rendered['text'] and rendered['html'].startswith('<!doctype html>')
        assert '\n' not in rendered['subject'] and '\r' not in rendered['subject']


def test_defaults_match_owner_requirements():
    customer = {k for k, s in notify.TYPES.items() if s[0] == 'customer'}
    assert customer == {'welcome', 'password_reset', 'invoice_new', 'invoice_due', 'payment_received',
                        'invoice_overdue', 'suspended', 'resumed', 'quota_warning', 'site_alert'}
    assert all(notify.TYPES[k][4] for k in customer)
    on = {k for k, s in notify.TYPES.items() if s[0] == 'operator' and s[4]}
    off = {k for k, s in notify.TYPES.items() if s[0] == 'operator' and not s[4]}
    assert on == {'op_backup', 'op_disk', 'op_critical', 'op_daily_digest', 'op_login', 'op_ssh_login'}
    assert off == {'op_new_customer', 'op_payment', 'op_warning_digest'}
    for key, spec in notify.TYPES.items():  # migration seeds the same defaults
        assert "('%s'," % key in MIGRATION
        line = next(l for l in MIGRATION.splitlines() if "('%s'," % key in l)
        assert ('true' if spec[4] else 'false') in line, key


@pytest.mark.parametrize('name', sorted(set(spec[1] for spec in notify.TYPES.values())))
def test_templates_escape_every_value(name):
    context = {key: HOSTILE for key in ('username', 'name', 'number', 'total_text', 'due_text', 'period_text',
                                        'hostname', 'payment_info', 'amount_text', 'paid_text', 'balance_text',
                                        'reason', 'summary', 'domain', 'used_text', 'limit_text', 'customer',
                                        'method', 'contact_name', 'company', 'email', 'date', 'opened_text')}
    context.update({'rows': [(HOSTILE, HOSTILE)], 'alert': {'summary': HOSTILE, 'rule': HOSTILE},
                    'alerts': [{'summary': HOSTILE}], 'run': {'error_detail': HOSTILE},
                    'reset_url': 'javascript:alert(1)', 'set_password_url': 'http://evil.test/x',
                    'panel_url': 'https://ok.example.com/"><script>'})
    rendered = mail_templates.render(name, context)
    assert '<script>' not in rendered['html']
    assert 'javascript:' not in rendered['html'] and 'javascript:' not in rendered['text']
    assert 'http://evil.test' not in rendered['html']
    assert '\r' not in rendered['subject'] and '\n' not in rendered['subject']


def test_safe_url_only_accepts_plain_https():
    assert mail_templates.safe_url('https://cp1.example.com/#reset=abc_DEF-1')
    for bad in ('http://x.test', 'javascript:alert(1)', 'https://x.test/"onmouseover=1',
                'https://x.test/\nBcc', 'https://x.test/<a>', '', None, 'https://' + 'a' * 700):
        assert mail_templates.safe_url(bad) is None, bad


def test_reset_and_welcome_mails_never_carry_a_password():
    welcome = mail_templates.render('welcome', {'username': 'ali', 'set_password_url': 'https://p.test/#reset=T0k3n',
                                                'hours': 72})
    assert 'Parolamı belirle' in welcome['html'] and 'https://p.test/#reset=T0k3n' in welcome['text']
    assert 'Parola:' not in welcome['text']
    reset = mail_templates.render('password_reset', {'username': 'ali', 'reset_url': 'https://p.test/#reset=T0k3n',
                                                     'minutes': 30})
    assert '30 dakika' in reset['text']


class FakeDB:
    """Just enough of a psycopg connection for send_allowed/type_states."""

    def __init__(self, states):
        self.states = states

    def transaction(self):
        class Tx:
            def __enter__(self_inner):
                return self_inner

            def __exit__(self_inner, *exc):
                return False
        return Tx()

    def execute(self, sql, params=()):
        rows = [{'key': k, 'enabled': v} for k, v in self.states.items()]

        class Result:
            def fetchall(self_inner):
                return rows

            def fetchone(self_inner):
                return None
        return Result()


def test_send_time_check_cancels_disabled_types_and_expired_links():
    on = FakeDB({'invoice_new': True, 'op_critical': True})
    off = FakeDB({'invoice_new': False, 'op_critical': False})
    assert notify.send_allowed(on, {'payload_json': {'type': 'invoice_new'}}) is None
    assert notify.send_allowed(off, {'payload_json': {'type': 'invoice_new'}}) == 'type_disabled'
    # Legacy rows without a type fall back to the template mapping.
    assert notify.send_allowed(off, {'template': 'alert_critical', 'payload_json': {}}) == 'type_disabled'
    assert notify.send_allowed(off, {'template': 'test_mail', 'payload_json': {}}) is None
    expired = {'payload_json': json.dumps({'type': 'invoice_new', 'expires_at': '2000-01-01T00:00:00+00:00'})}
    assert notify.send_allowed(on, expired) == 'link_expired'


def test_token_hash_is_sha256_and_not_reversible():
    hashed = notify.token_hash('abc')
    assert re.match(r'^[0-9a-f]{64}$', hashed) and 'abc' not in hashed


# ------------------------------------------------------------- root helper

def run_helper(tmp_path, verb, payload=None):
    env = dict(os.environ, CLOUDPANEL_SMTP_ENV_PATH=str(tmp_path / 'smtp.env'),
               CLOUDPANEL_SMTP_ENV_OWNER='nobody-such-user')
    data = '' if payload is None else (payload if isinstance(payload, str) else json.dumps(payload))
    return subprocess.run([sys.executable, str(HELPER), verb], input=data, capture_output=True,
                          text=True, env=env, timeout=20)


def test_helper_sets_password_atomically_and_keeps_other_keys(tmp_path):
    env = tmp_path / 'smtp.env'
    env.write_text('SMTP_USER=info@example.test\nSMTP_PASSWORD=old\nSMTP_HOST=x\n')
    env.chmod(0o600)
    secret = 'abcd efgh ijkl mnop'
    result = run_helper(tmp_path, 'set', {'password': secret})
    assert result.returncode == 0
    assert json.loads(result.stdout) == {'password_set': True}
    assert secret not in result.stdout and secret not in result.stderr
    text = env.read_text()
    assert 'SMTP_USER=info@example.test' in text and 'SMTP_HOST=x' in text
    assert text.count('SMTP_PASSWORD=') == 1 and ('SMTP_PASSWORD=' + secret) in text
    assert (env.stat().st_mode & 0o777) == 0o600
    assert not [p for p in tmp_path.iterdir() if p.name.startswith('.smtp.env.')]
    import mailer
    assert mailer.load_smtp_env(env)['SMTP_PASSWORD'] == secret


def test_helper_clear_and_rejections(tmp_path):
    env = tmp_path / 'smtp.env'
    env.write_text('SMTP_USER=a\nSMTP_PASSWORD=old\n')
    env.chmod(0o600)
    for bad in ('not json', {'password': ''}, {'password': 'a\nSMTP_USER=x'}, {'password': ' lead'},
                {'password': '"quoted"'}, {'password': 'x', 'extra': 1}, {'password': 'x' * 600}):
        result = run_helper(tmp_path, 'set', bad)
        assert result.returncode != 0 and 'error' in json.loads(result.stdout)
        assert 'old' in env.read_text()
    assert run_helper(tmp_path, 'nope').returncode == 2
    cleared = run_helper(tmp_path, 'clear')
    assert json.loads(cleared.stdout) == {'password_set': False}
    assert 'SMTP_PASSWORD' not in env.read_text() and 'SMTP_USER=a' in env.read_text()


# ------------------------------------------------------------------ static

def test_sudoers_and_deploy_wire_the_helper_with_exact_verbs():
    sudoers = (SERVICE / 'sudoers').read_text()
    assert 'controlapi ALL=(root) NOPASSWD: /usr/local/sbin/cloudpanel-smtp-secret ^set$' in sudoers
    assert 'controlapi ALL=(root) NOPASSWD: /usr/local/sbin/cloudpanel-smtp-secret ^clear$' in sudoers
    assert 'cloudpanel-smtp-secret *' not in sudoers
    deploy = (ROOT / 'ops' / 'deploy-control-api.sh').read_text()
    assert 'ops/cloudpanel-smtp-secret /usr/local/sbin/cloudpanel-smtp-secret' in deploy
    for name in ('notifications.py', 'notifications_api.py'):
        assert 'services/control-api/' + name in deploy
    assert 'static/views/notifications.js' in deploy
    assert 'notification_settings, notification_types, password_reset_tokens TO controlapi' in deploy


def test_password_travels_on_stdin_and_is_never_returned():
    assert "input=data" in API and "[SECRET_HELPER, verb]" in API.replace("'/usr/bin/sudo', '-n', ", '')
    assert "repr=False" in API
    assert "return {'password_set': True}" in API
    assert 'log.' not in API.split('def put_password')[1].split('def delete_password')[0]
    # The UI never pre-fills the password field and only shows password_set.
    assert 'name="password" maxlength="512" autocomplete="new-password"' in JS
    assert 'value="' + "' + esc(s.password" not in JS
    assert 'password' not in MIGRATION.split('CREATE TABLE IF NOT EXISTS notification_settings')[1].split(');')[0]


def test_view_is_registered_served_and_csp_clean():
    index = (STATIC / 'index.html').read_text()
    browser = (SERVICE / 'browser.py').read_text()
    assert '/ui/views/notifications.js' in index and "'notifications.js'" in browser
    assert "register('email-notifications'" in JS
    assert "{key:'email-notifications',label:'E-posta Bildirimleri',roles:['superadmin']}" in APP_JS
    for banned in (' style="', ' onclick=', ' onsubmit=', 'sessionStorage', 'eval(', '${'):
        assert banned not in JS, banned
    for tab in ('SMTP', 'Müşteri e-postaları', 'Operatör e-postaları', 'Gönderim kaydı', 'Test e-postası gönder'):
        assert tab in JS


def test_reset_flow_is_csrf_protected_and_uses_the_fragment():
    browser = (SERVICE / 'browser.py').read_text()
    assert "'/browser/password-reset/request'" in browser and "'/browser/password-reset/confirm'" in browser
    assert "h.startsWith('#reset=')" in APP_JS and 'history.replaceState' in APP_JS
    assert 'Şifremi unuttum' in APP_JS
    assert "'/#reset=' + token" in (SERVICE / 'notifications.py').read_text()


def test_js_parses():
    node = shutil.which('node')
    if not node:
        pytest.skip('node not installed')
    for name in ('views/notifications.js', 'app.js', 'views/settings.js'):
        result = subprocess.run([node, '--check', str(STATIC / name)], capture_output=True, text=True)
        assert result.returncode == 0, result.stderr
