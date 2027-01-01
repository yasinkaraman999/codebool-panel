"""Static guarantees for the Mail tab extras UI."""
from __future__ import annotations

import re
import subprocess
from pathlib import Path
import shutil

import pytest

ROOT = Path(__file__).resolve().parents[1]
MAIL_JS = ROOT / 'services' / 'control-api' / 'static' / 'views' / 'mail.js'


def text():
    return MAIL_JS.read_text()


def test_file_exists_and_is_javascript():
    assert MAIL_JS.is_file()
    if shutil.which('node') is None:
        pytest.skip('node is not installed (panel hosts run Node only in containers)')
    result = subprocess.run(['node', '--check', str(MAIL_JS)],
                            capture_output=True, text=True, timeout=30)
    assert result.returncode == 0, result.stderr


def test_extras_endpoints_are_wired():
    body = text()
    for suffix in ("'/forwarders'", "'/autoresponders'", "'/webmail'",
                   "'/spam'", "'/quota'", "'/dkim/selectors'",
                   "'/dkim/rotate'"):
        assert suffix in body, suffix


def test_sections_are_rendered():
    body = text()
    for title in ('Yönlendirmeler', 'Otomatik yanıtlar',
                  'Webmail (Roundcube)', 'Spam ve virüs (Rspamd)',
                  'DKIM rotasyonu', 'Kota raporu'):
        assert title in body, title


def test_forwarder_form_accepts_multiple_destinations():
    body = text()
    assert "split(/[,\\n;]+/)" in body
    assert 'keep_copy' in body
    assert "'/forwarders'" in body


def test_autoresponder_form_has_dates_and_interval():
    body = text()
    assert 'interval_days' in body
    assert 'starts_at' in body and 'ends_at' in body
    assert "'/autoresponder'" in body


def test_webmail_and_spam_have_admin_toggles():
    body = text()
    assert 'global_scope: true' in body
    assert 'Genel webmail' in body and 'Genel spam' in body
    assert 'ClamAV' in body


def test_dkim_wizard_has_stage_verify_activate_cleanup():
    body = text()
    for action in ('stage', 'verify', 'activate', 'cleanup'):
        assert "'" + action + "'" in body, action
    assert 'doğrulamasından' in body
    assert 'TXT kopyala' in body


def test_quota_table_shows_over_quota():
    body = text()
    assert 'over_quota' in body
    assert 'top_consumers' in body or 'Kota raporu' in body


def test_no_innerhtml_or_eval():
    body = text()
    assert 'innerHTML' not in body
    assert 'eval(' not in body
    assert 'document.write' not in body


def test_no_password_persistence():
    body = text()
    assert 'localStorage.setItem' not in body
    assert 'state.secret.password' in body
    assert 'sessionStorage' not in body


def test_extras_are_best_effort_on_error():
    body = text()
    assert 'state.extras[item[0]] = null' in body
    assert ".catch(function () {" in body


def test_no_secrets_or_private_keys():
    body = text()
    assert 'BEGIN RSA PRIVATE KEY' not in body
    assert not re.search(r'(?i)(ghp_|sk-[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16})',
                         body)
