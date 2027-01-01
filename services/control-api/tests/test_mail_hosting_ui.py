"""Mail hosting UI: superadmin Mail tab extension, Turkish copy, safe markup."""
import shutil
import subprocess
from pathlib import Path

import pytest

SERVICE_DIR = Path(__file__).resolve().parents[1]
APP_JS = SERVICE_DIR / 'static' / 'app.js'
STYLE = SERVICE_DIR / 'static' / 'style.css'


def text():
    return APP_JS.read_text()


def test_hosting_panel_is_part_of_the_mail_tab():
    js = text()
    assert 'function mailHostingShell' in js
    assert 'function hostingBody' in js
    assert 'function loadMailHosting' in js
    assert 'function bindHostingEvents' in js
    assert '${mailBody()}${mailHostingShell()}' in js
    assert 'loadMailHosting()' in js


def test_hosting_endpoints_are_wired():
    js = text()
    for endpoint in ('/admin/mail/hosting/settings', '/admin/mail/status',
                     '/admin/mail/usage', '/admin/mail/domains',
                     '/admin/mail/services/', '/admin/mail/dns/',
                     '/admin/mail/mailboxes', '/admin/mail/aliases'):
        assert endpoint in js, endpoint


def test_big_service_switches_require_typed_confirmation():
    js = text()
    assert 'data-hosting-service' in js
    assert 'role="switch"' in js
    assert 'hosting-service-confirm' in js
    assert "hostingPending.on?'etkinleştir':'kapat'" in js
    assert "'/admin/mail/services/'+encodeURIComponent(pending.service)" in js
    assert 'hostingServices=uiLazyT({stack:' in js
    for service in ('postfix', 'dovecot', 'opendkim'):
        assert service + ":'" in js


def test_mode_banner_explains_dev_and_public_limits():
    js = text()
    assert 'Geliştirme modu' in js and 'Genel mod' in js
    assert '127.0.0.1' in js and 'relay' in js
    assert 'statik' in js and '25/465/587' in js
    assert 'hosting-mode-note' not in js
    assert 'hostingModeNote' in js


def test_domain_cards_mailboxes_aliases_and_quota_bars():
    js = text()
    assert 'hosting-domain' in js
    assert 'hostingMailboxRows' in js and 'hostingAliasRows' in js
    assert 'quota-bar' in js and '<progress' in js
    assert 'Kota kullanımı' in js
    assert 'hosting-mailbox-' in js and 'hosting-alias-' in js


def test_dns_and_dkim_copy_blocks():
    js = text()
    assert 'data-hosting-dkim' in js
    assert 'data-hosting-dns' in js
    assert 'data-hosting-copy' in js
    assert 'navigator.clipboard.writeText(record.value)' in js
    assert 'MX / SPF / DKIM / DMARC' in js


def test_turkish_copy_and_last_errors():
    js = text()
    for phrase in ('POSTA BARINDIRMA', 'Postfix · Dovecot · OpenDKIM',
                   'Posta yığını', 'Son hata', 'Alan adı ekle',
                   'Posta kutusu ekle', 'Takma ad ekle', 'DKIM üret',
                   'TEK SEFERLİK PAROLA', 'Onay metni servis işlemiyle birebir eşleşmeli.'):
        assert phrase in js, phrase
    assert 'Gerçek:' in js and 'İstenen:' in js


def test_delete_actions_require_typed_confirmation():
    js = text()
    assert "requireText:domain,requireLabel:N_('Onaylamak için alan adını yazın:'" in js
    assert "requireText:local,requireLabel:N_('Onaylamak için yerel bölümü yazın:'" in js
    assert "'DELETE',{confirm:value}" in js


def test_password_input_only_in_hosting_forms():
    js = text()
    start = js.index('function mailBody()')
    end = js.index('async function loadMail()')
    assert 'type="password"' not in js[start:end]
    hosting = js[js.index('function hostingDomainCard'):js.index('function hostingBody')]
    assert 'type="password"' in hosting
    assert 'autocomplete="new-password"' in hosting


def test_style_has_hosting_classes():
    css = STYLE.read_text()
    for selector in ('.hosting-grid', '.hosting-service', '.hosting-switch',
                     '.quota-bar', '.hosting-domain', '.dns-block'):
        assert selector in css, selector


def test_node_syntax_check():
    node = shutil.which('node')
    if not node:
        pytest.skip('node is not installed')
    result = subprocess.run([node, '--check', str(APP_JS)],
                            capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
