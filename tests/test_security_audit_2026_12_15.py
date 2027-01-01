"""Regression pins for the 2026-12-15 security audit fixes."""
from pathlib import Path

ROOT = Path(__file__).parents[1]
API = ROOT / 'services' / 'control-api'


def test_preview_browser_cannot_reach_loopback():
    text = (ROOT / 'ops' / 'cloudpanel-shot.py').read_text()
    assert "'IPAddressAllow=localhost'" not in text
    assert "--host-resolver-rules=MAP * " in text


def test_csrf_cookie_is_secure_and_hsts_is_sent_on_tls_origins():
    text = (API / 'browser.py').read_text()
    csrf_line = next(line for line in text.splitlines() if 'set_cookie(CSRF' in line)
    assert "secure=os.getenv('CONTROL_COOKIE_SECURE') == '1'" in csrf_line
    assert "Strict-Transport-Security" in text


def test_login_counts_failures_per_user_and_ip():
    text = (API / 'app.py').read_text()
    assert "digest('user:'+username+'|ip:'+request.client.host)" in text
    # the throttle check happens before an Argon2 slot is taken
    assert text.index("raise HTTPException(429, 'Try again later')") < text.index('auth_slots.acquire')


def test_jobs_submit_has_no_bare_next():
    text = (API / 'app.py').read_text()
    assert "next(r for r in site_rows(db) if r['id']=='node-demo')" not in text
