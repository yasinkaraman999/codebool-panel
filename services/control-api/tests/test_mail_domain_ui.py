"""Per-domain Mail tab view: standalone module, Turkish copy, XSS-safe rendering."""
import shutil
import subprocess
from pathlib import Path

SERVICE_DIR = Path(__file__).resolve().parents[1]
VIEW = SERVICE_DIR / 'static' / 'views' / 'mail.js'


def text():
    return VIEW.read_text(encoding='utf-8')


def test_view_file_is_standalone_and_registers():
    js = text()
    assert "window.KatmanDomainTabs.register('mail'" in js
    assert 'window.KatmanViews.mail' in js
    assert "key: 'mail'" in js
    assert 'mount: function (element)' in js
    assert 'refresh: refresh' in js


def test_view_uses_domain_scoped_endpoints():
    js = text()
    assert "'/domains/' + encodeURIComponent(domainId) + '/mail'" in js
    for suffix in ("''", "'/enable'", "'/disable'", "'/mailboxes'",
                   "'/aliases'", "'/password'"):
        assert "call('" in js or 'call(' in js
        assert suffix in js, suffix
    assert "'GET'" in js and "'POST'" in js and "'PATCH'" in js and "'DELETE'" in js


def test_status_card_has_quota_bars_and_badges():
    js = text()
    for phrase in ('mail-status-card', 'mail-quota-bar', 'progress',
                   'DKIM hazır', 'DKIM anahtarı yok', 'Posta etkin',
                   'Posta kapalı', 'Yığın açık', 'Yığın kapalı'):
        assert phrase in js, phrase
    assert "node('progress'" in js


def test_mailbox_table_add_edit_delete_and_reset():
    js = text()
    for phrase in ('Posta kutusu ekle', 'Posta kutuları', 'Parola sıfırla',
                   'Kota', 'Devre dışı', 'Etkinleştir', 'Sil',
                   'mail-mailbox-row', 'data-mail-form'):
        assert phrase in js, phrase
    assert "requireText: item.local_part" in js
    assert "requireLabel: N_('Onaylamak için yerel bölümü yazın:')" in js
    assert "label: N_('Yeni kota (MB):'), value: String(item.quota_mb)" in js
    assert 'window.prompt' not in js


def test_alias_section_and_typed_delete():
    js = text()
    assert 'Takma ad ekle' in js and 'Takma adlar' in js
    assert "requireText: item.source_local" in js
    assert "requireLabel: N_('Onaylamak için kaynak adı yazın:')" in js
    assert "'/aliases/' + encodeURIComponent(item.id)" in js


def test_dns_copy_blocks_and_dkim_badge():
    js = text()
    assert 'Bu değerleri kopyalayıp DNS sağlayıcınıza ekleyin.' in js
    assert 'mail-dns-block' in js and 'mail-dns-type' in js
    assert 'navigator.clipboard.writeText' in js
    assert "'Kopyala'" in js
    assert 'record.copy || record.value' in js


def test_one_time_password_is_ephemeral_and_never_stored():
    js = text()
    assert 'TEK SEFERLİK PAROLA' in js
    assert 'Bu parola bir daha gösterilmeyecek' in js
    assert "state.secret = null" in js
    assert 'localStorage.setItem' not in js
    assert 'sessionStorage' not in js
    assert "type: 'password'" in js
    assert "autocomplete: 'new-password'" in js


def test_stack_banner_links_to_admin_services():
    js = text()
    assert 'Posta yığını kapalı' in js
    assert "href: '#server/mail'" in js
    assert 'Sunucu → Mail Servisleri' in js


def test_view_is_xss_safe_dom_only():
    js = text()
    assert 'innerHTML' not in js
    assert 'insertAdjacentHTML' not in js
    assert 'outerHTML' not in js
    assert 'document.write' not in js
    assert 'createElement' in js and 'textContent' in js
    assert 'onclick:' not in js
    assert 'addEventListener' in js


def test_turkish_copy_and_read_only_state():
    js = text()
    for phrase in ('Mail', 'Alan adı', 'Salt okunur', 'Yenile',
                   'İşlem tamamlanamadı', 'Panoya kopyalandı'):
        assert phrase in js, phrase


def test_node_syntax_check():
    node = shutil.which('node')
    if not node:
        return
    result = subprocess.run([node, '--check', str(VIEW)],
                            capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr
