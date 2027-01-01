"""Static contract for the standalone DNS tab module (static/views/dns.js)."""
import re
import shutil
import subprocess
from pathlib import Path

import pytest

SERVICE_DIR = Path(__file__).resolve().parents[1]
DNS_JS = SERVICE_DIR / 'static' / 'views' / 'dns.js'


@pytest.fixture(scope='module')
def source():
    return DNS_JS.read_text()


def test_module_file_exists_and_has_no_import_side_effects():
    text = DNS_JS.read_text()
    assert text.startswith('/* Katman')
    assert 'KatmanDomainTabs' in text
    assert 'export ' not in text and 'import ' not in text


def test_node_syntax_check():
    node = shutil.which('node')
    if not node:
        pytest.skip('node is not installed')
    result = subprocess.run([node, '--check', str(DNS_JS)],
                            capture_output=True, text=True)
    assert result.returncode == 0, result.stderr


def test_registers_with_domain_tab_registry(source):
    assert "window.KatmanDomainTabs.register('dns'" in source
    assert "typeof window.KatmanDomainTabs.register === 'function'" in source


def test_falls_back_to_katman_views(source):
    assert 'window.KatmanViews = window.KatmanViews || {}' in source
    assert 'window.KatmanViews.dns = view' in source


def test_exposes_label_and_render_contract(source):
    assert "key: 'dns'" in source
    assert "label: 'DNS'" in source
    assert 'render: function (element, ctx)' in source


def test_never_writes_html_from_values(source):
    for banned in ('innerHTML', 'outerHTML', 'insertAdjacentHTML', 'document.write',
                   'eval(', 'new Function'):
        assert banned not in source, banned


def test_uses_dom_text_nodes_for_record_values(source):
    assert 'textContent' in source
    assert "node('code', { text: record.content })" in source
    assert re.search(r"text: record\.content", source)
    assert 'replaceChildren' in source


def test_turkish_labels_are_present(source):
    for phrase in ('DNS yönetimi', 'Kayıt ekle', 'Şablon', 'Bölge', 'Seri',
                   'Ad', 'Tür', 'İçerik', 'Öncelik', 'İşlemler', 'Düzenle',
                   'Sil', 'Kaydet', 'Vazgeç', 'Yenile', 'Yükleniyor…',
                   'Henüz DNS kaydı yok.', 'Salt okunur',
                   'Mevcut kayıtların üzerine yaz', 'Onay'):
        assert phrase in source, phrase


def test_table_columns_match_api_contract(source):
    for column in ("'Ad'", "'Tür'", "'TTL'", "'İçerik'", "'Öncelik'", "'İşlemler'"):
        assert column in source


def test_supported_record_types_are_offered(source):
    assert "var TYPES = ['A', 'AAAA', 'CNAME', 'MX', 'TXT', 'SRV', 'CAA'];" in source
    for item in ("A: 'A'", "AAAA: 'AAAA'", "CNAME: 'CNAME'", "MX: 'MX'",
                 "TXT: 'TXT'", "SRV: 'SRV'", "CAA: 'CAA'"):
        assert item in source


def test_add_record_modal_has_type_dependent_priority(source):
    assert "if (type === 'MX')" in source
    assert "} else if (type === 'SRV')" in source
    assert 'priorityInput' in source


def test_delete_requires_typed_confirmation(source):
    assert 'placehold' in source or 'placeholder' in source
    assert 'Silmek için kayıt adını tekrar yazın' in source
    assert "'?confirm='" in source
    assert 'Onay adı kayıt adıyla eşleşmiyor.' in source


def test_edit_actions_use_patch_and_encoded_ids(source):
    assert "call('PATCH', '/records/' + encodeURIComponent(record.id)" in source
    assert "call('DELETE', '/records/' + encodeURIComponent(record.id)" in source


def test_template_preview_is_dry_run_then_confirmed_apply(source):
    assert 'dry_run: true' in source
    assert 'dry_run: false' in source
    assert 'confirm: confirmInput.value.trim()' in source
    preview = source.index("previewButton.addEventListener")
    apply = source.index("applyButton.addEventListener")
    assert preview < apply


def test_template_shows_diff_actions(source):
    for action in ("create: N_('Eklenecek')", "update: N_('Güncellenecek')",
                   "skip: N_('Atlanacak')", "conflict: N_('Çakışma')"):
        assert action in source


def test_warning_banners_are_mapped(source):
    for code in ("zone_missing", "apex_cname", "cname_conflict",
                 "duplicate_record", "managed_ns"):
        assert code in source
    assert "t('Uyarı:') + ' '" in source


def test_loading_and_empty_states(source):
    assert "dns-loading" in source and "text: t('Yükleniyor…')" in source
    assert "class: 'dns-empty'" in source


def test_modal_is_accessible_and_closes_on_escape(source):
    assert "role: 'dialog'" in source
    assert "'aria-modal': 'true'" in source
    assert "event.key === 'Escape'" in source
    assert "class: 'dns-overlay'" in source


def test_api_base_path_is_per_domain(source):
    assert "return '/domains/' + encodeURIComponent(domainId) + '/dns' + (suffix || '');" \
        in source


def test_uses_bearer_session_without_leaking_it(source):
    assert "localStorage.getItem('katman_token')" in source
    assert "Authorization = 'Bearer ' + token" in source
    assert 'console.log' not in source


def test_error_messages_are_turkish(source):
    for phrase in ('Bu hesap DNS kayıtlarını düzenleyemez.',
                   'Kayıt bulunamadı. Listeyi yenileyin.',
                   'İşlem çakışma nedeniyle tamamlanamadı.',
                   'Girilen değer geçersiz.'):
        assert phrase in source


def test_readonly_customers_do_not_get_edit_buttons(source):
    assert 'var canEdit = state.data && state.data.capabilities' in source
    assert 'canEdit && record.editable' in source


def test_template_never_sends_ns_or_soa(source):
    template = source[source.index('function templateModal'):source.index('function modal(')]
    assert "type: 'NS'" not in template and "type: 'SOA'" not in template
    assert "'NS'" not in template and "'SOA'" not in template
