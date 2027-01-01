"""Static contract checks for the SSL view, sudoers surface and docs.

The view must be a standalone DOM-only module (no innerHTML), register as a
domain tab with a Turkish label, and the sudoers grant must stay one anchored
line per verb with all input on stdin.
"""
import re
from pathlib import Path

ROOT = Path(__file__).parents[3]
VIEW = ROOT / 'services/control-api/static/views/ssl.js'
HELPER = ROOT / 'ops/cloudpanel-domain-ssl'
SUDOERS = ROOT / 'services/control-api/sudoers'
DOCS = ROOT / 'docs/control-api.md'


def view_text():
    return VIEW.read_text()


def test_view_file_exists_under_domain_views():
    assert VIEW.is_file()
    assert VIEW.parent.name == 'views'


def test_view_registers_as_a_standalone_domain_tab():
    text = view_text()
    assert "window.KatmanDomainTabs.register('ssl'" in text
    assert 'window.KatmanViews.ssl = view' in text
    assert "key: 'ssl'" in text and "label: 'SSL'" in text


def test_view_is_dom_only_and_never_writes_html_strings():
    text = view_text()
    for forbidden in ('innerHTML', 'outerHTML', 'insertAdjacentHTML',
                      'document.write', 'eval(', 'new Function'):
        assert forbidden not in text, forbidden
    assert 'textContent' in text
    assert 'createElement' in text
    assert 'replaceChildren' in text


def test_view_labels_are_turkish():
    text = view_text()
    for label in ('Sertifika durumu', 'Sertifikayı yeniden ver', 'HSTS',
                  'HTTPS’e zorla', "Let's Encrypt", 'Kapsanan adlar (SAN)',
                  'Salt okunur', 'Sertifika durumu yükleniyor…'):
        assert label in text, label


def test_view_covers_loading_error_and_busy_states():
    text = view_text()
    assert "class: 'ssl-loading'" in text
    assert 'ssl-spinner' in text
    assert "role: 'alert'" in text
    assert "role: 'status'" in text
    assert 'ssl-busy' in text


def test_view_uses_the_documented_endpoints():
    text = view_text()
    assert "'/domains/' + encodeURIComponent(domainId) + '/ssl'" in text
    assert "'/reissue'" in text and "'/hsts'" in text
    assert "'/force-https'" in text and "'/letsencrypt'" in text
    assert "'/jobs/'" in text


def test_view_typed_confirmation_and_polling():
    text = view_text()
    assert 'Onay metni alan adıyla birebir eşleşmeli.' in text
    assert 'confirm:' in text
    assert 'setTimeout' in text
    assert 'include_aliases' in text


def test_view_renders_expiry_progress_and_alias_coverage():
    text = view_text()
    assert 'role: \'progressbar\'' in text
    assert 'ssl-progress-fill' in text
    assert 'alias_sans_missing' in text
    assert 'covered' in text
    assert 'days_left' in text


def test_view_readonly_guard_disables_writes():
    text = view_text()
    assert 'editable' in text
    assert 'disabled: readOnly()' in text


def test_helper_wrapper_is_isolated_and_has_no_shell():
    text = HELPER.read_text()
    assert text.startswith('#!/usr/bin/python3 -I\n')
    assert 'shell=True' not in text
    assert 'os.system' not in text
    assert 'subprocess.run(' in text


def test_helper_has_safety_mechanics():
    text = HELPER.read_text()
    for needle in ('fcntl.flock', 'LOCK_EX',
                   '0o600', '0o644', 'transaction.rollback()', 'nginx_test(', 'nginx_reload(',
                   'def apply_hsts', 'def apply_force_https',
                   'BEGIN CLOUDPANEL HSTS', 'BEGIN CLOUDPANEL FORCE-HTTPS',
                   '/var/backups/cloudpanel-domain-ssl', 'nginx -t'):
        assert needle in text, needle


def test_sudoers_grants_one_anchored_line_per_verb():
    text = SUDOERS.read_text()
    for verb in ('status', 'reissue', 'hsts', 'force-https', 'letsencrypt'):
        line = ('controlapi ALL=(root) NOPASSWD: '
                '/usr/local/sbin/cloudpanel-domain-ssl ^' + verb + '$')
        assert line in text, verb
        assert text.count('/usr/local/sbin/cloudpanel-domain-ssl ^' + verb) == 1
    assert '/usr/local/sbin/cloudpanel-domain-ssl ^.*' not in text
    assert '/usr/local/sbin/cloudpanel-domain-ssl *' not in text


def test_docs_describe_rbac_rollback_and_eligibility():
    text = DOCS.read_text()
    assert 'cloudpanel-domain-ssl' in text
    assert '/domains/{id}/ssl' in text
    assert 'rollback' in text or 'geri yükler' in text
    assert '422' in text and 'cfargotunnel' in text
    assert 'customer yalnız okuma' in text
    assert re.search(r'HSTS', text) and re.search(r'force-https', text)
