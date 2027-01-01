"""Turkish mail templates: rendering, escaping and safe degradation."""
import mail_templates

ALL = ('alert_critical', 'alert_warning_digest', 'backup_failed', 'backup_stale',
       'waf_fp_spike', 'test_mail', 'account_invite')


def test_every_template_renders_plain_and_html():
    context = {
        'alert': {'rule': 'disk_used', 'severity': 'critical', 'scope': 'host',
                  'summary': 'Disk %92 dolu', 'value': 92, 'threshold': 85,
                  'opened_at': '2026-11-20T10:00:00Z', 'last_seen': '2026-11-20T10:00:00Z'},
        'alerts': [{'rule': 'disk_used', 'severity': 'warning', 'scope': 'host',
                    'summary': 'Disk %80 dolu', 'domain': 'sunucu'}],
        'run': {'id': 'r1', 'error_code': 'dump_failed', 'started_at': 'x', 'finished_at': 'y'},
        'hours': 30, 'last_success': '2026-11-18T00:00:00Z',
        'requests': 100, 'blocked': 60, 'ratio': 0.6, 'host': 'app.test',
        'sent_at': '2026-11-20T10:00:00Z', 'username': 'owner', 'role': 'Bayi',
        'invite_url': 'https://panel.test/invite/abc', 'expires': '24 saat',
    }
    for name in ALL:
        rendered = mail_templates.render(name, context)
        assert rendered['subject'] and '\n' not in rendered['subject']
        assert 'Codebool' in rendered['text']
        assert '<!doctype html>' in rendered['html']
        assert 'CODEBOOL' in rendered['html']


def test_html_variables_are_escaped():
    rendered = mail_templates.render('alert_critical', {'alert': {
        'summary': '<script>alert(1)</script>', 'rule': '" onmouseover="x',
        'scope': 'host', 'domain': '<img src=x onerror=alert(1)>'}})
    assert '<script>' not in rendered['html']
    assert '&lt;script&gt;' in rendered['html']
    assert '<img' not in rendered['html']
    assert '&lt;img' in rendered['html']


def test_crlf_in_variables_cannot_inject_headers_or_rows():
    rendered = mail_templates.render('alert_critical', {'alert': {
        'summary': 'ok\r\nBcc: attacker@example.test', 'rule': 'x\r\nX-Evil: 1'}})
    assert 'Bcc:' in rendered['text']  # neutralised to a single line, not a header
    assert '\r' not in rendered['text']
    assert rendered['html'].count('<tr>') <= 8


def test_backup_error_codes_map_to_turkish():
    assert mail_templates.backup_error_text('insufficient_space') == 'disk alanı yetersiz'
    assert mail_templates.backup_error_text('verify_failed') == 'doğrulama başarısız'
    assert mail_templates.backup_error_text('nope') == 'bilinmeyen hata'


def test_warning_digest_counts_alerts():
    rendered = mail_templates.render('alert_warning_digest', {'alerts': [
        {'rule': 'disk_used', 'summary': 'a'}, {'rule': 'load1', 'summary': 'b'}]})
    assert '2 açık uyarı' in rendered['subject']
    assert 'Uyarı sayısı: 2' in rendered['text']


def test_account_invite_rejects_non_https_link():
    rendered = mail_templates.render('account_invite', {
        'username': 'owner', 'role': 'Müşteri', 'invite_url': 'javascript:alert(1)'})
    assert 'javascript:' not in rendered['text']
    assert 'Yöneticinizden giriş adresini isteyin.' in rendered['text']


def test_missing_values_degrade_to_dash_not_error():
    for name in ALL:
        rendered = mail_templates.render(name, {})
        assert rendered['subject']
        assert 'None' not in rendered['text']


def test_unknown_template_is_rejected():
    try:
        mail_templates.render('nope', {})
    except ValueError as exc:
        assert str(exc) == 'unknown_template'
    else:
        raise AssertionError('expected ValueError')
