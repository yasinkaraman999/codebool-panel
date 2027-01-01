"""Mail UI wiring: superadmin-only Turkish "E-posta" tab and safe controls."""
import shutil
import subprocess
from pathlib import Path

import pytest

SERVICE_DIR = Path(__file__).resolve().parents[1]
APP_JS = SERVICE_DIR / 'static' / 'app.js'


def test_mail_tab_is_superadmin_only():
    text = APP_JS.read_text()
    assert "names.mail=N_('E-posta'" in text
    # Customers see a limited subscription mail page; the server panel and its
    # bindings are superadmin-only.
    assert "if(me.role!=='superadmin'&&(tab==='mail'||tab==='backups'))" in text
    assert "if(tab==='mail'&&admin)html+=mailPanel();" in text
    assert "if(tab==='mail'&&admin)bindMailActions();" in text


def test_turkish_mail_copy_is_present():
    text = APP_JS.read_text()
    for phrase in ('SMTP gönderimi ve kuyruk', 'SMTP sunucusu', 'Gönderen adresi',
                   'Test e-postası gönder', 'Son hata', 'Gönderim kuyruğu',
                   'Tekrar dene', 'Uyarı tercihleri',
                   'Kritik uyarıları e-posta ile gönder', 'Saatlik uyarı özeti',
                   'Yedek hataları', 'WAF yanlış pozitif artışı',
                   'Canlı gönderim', 'etkinleştir',
                   'Parola yalnızca sunucudaki 0600 dosyada tutulur'):
        assert phrase in text, phrase


def test_mail_panel_uses_admin_endpoints_and_never_accepts_a_password():
    text = APP_JS.read_text()
    start = text.index('function mailBody()')
    end = text.index('async function loadMail()')
    panel = text[start:end]
    for endpoint in ('/admin/mail/settings', '/admin/mail/outbox', '/admin/mail/events',
                     '/admin/mail/preferences', '/admin/mail/health'):
        assert endpoint in text
    assert 'type="password"' not in panel
    assert 'formgrid' in panel and 'tablewrap' in panel
    assert 'data-mail-retry' in panel


def test_mail_errors_are_surfaced_in_turkish():
    text = APP_JS.read_text()
    assert 'mailStatuses' in text
    assert "failed:N_('Başarısız'" in text
    assert "'E-posta işlemi tamamlanamadı.'" in text


def test_node_syntax_check():
    node = shutil.which('node')
    if not node:
        pytest.skip('node is not installed')
    result = subprocess.run([node, '--check', str(APP_JS)], capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
