"""Payment notice PDF: pure builder (invoice_pdf.build_pdf) and the
GET /billing/invoices/{id}/pdf endpoint scope (same as /print).

The builder tests need fpdf2 and the DejaVu fonts (Ubuntu fonts-dejavu-core,
or CONTROL_PDF_FONT_DIR); they skip without them. The endpoint tests need
CONTROL_TEST_DATABASE_URL (pg_dsn) and accept 503 when the PDF stack is
missing, but scope (404) is always enforced.
"""
import pytest

import invoice_pdf
from test_billing_api import DAY0, bill, make_sub  # noqa: F401  (bill is a fixture)

NUMBER = 'CB-2026-000042'


def sample(**over):
    inv = {
        'id': 'a1b2', 'number': NUMBER, 'currency': 'TRY', 'status': 'unpaid',
        'issued_at': '2026-12-01', 'due_at': '2026-12-08', 'period_start': '2026-12-08',
        'period_end': '2027-01-08', 'subtotal': '100.00', 'tax_name': 'KDV %20', 'tax_rate': '20.00',
        'tax_amount': '20.00', 'total': '120.00', 'paid_amount': '20.00', 'balance': '100.00',
        'notes': 'Not: ğüşiöç İĞÜŞÖÇ ı', 'primary_hostname': 'örnek.example.test',
        'seller': {'company_name': 'Codebool Bilişim', 'company_address': 'Kocaeli',
                   'payment_info': 'IBAN TR00 0000\nBanka', 'invoice_note': 'Teşekkürler'},
        'buyer': {'company': 'Çağrı Ltd', 'contact_name': 'Ayşe', 'email': 'a@example.test'},
        'lines': [{'description': 'Barındırma · yıllık ' * 12, 'quantity': '1.00',
                   'unit_price': '100.00', 'amount': '100.00'}],
        'payments': [{'paid_at': '2026-12-02', 'method_label': 'Havale/EFT', 'reference': 'R1',
                      'amount': '20.00'}],
    }
    inv.update(over)
    return inv


needs_pdf = pytest.mark.skipif(not invoice_pdf.available(),
                               reason='fpdf2 or DejaVu fonts missing (pip install fpdf2; fonts-dejavu-core)')


def utf16(text):
    return text.encode('utf-16-be').hex().encode()


def test_disclaimer_matches_print_page():
    import billing_api
    assert invoice_pdf.DISCLAIMER_TR == billing_api.DISCLAIMER_TR == 'Bu belge fatura yerine geçmez.'
    assert invoice_pdf.DISCLAIMER_EN == billing_api.DISCLAIMER_EN == 'This document is not an invoice.'
    assert invoice_pdf.TITLE == 'ÖDEME BİLDİRİMİ'
    assert invoice_pdf.tr_upper('Ödeme bilgileri') == 'ÖDEME BİLGİLERİ'


def test_missing_fonts_raise_pdf_unavailable(monkeypatch):
    pytest.importorskip('fpdf')
    monkeypatch.setattr(invoice_pdf, 'font_dir', lambda: None)
    with pytest.raises(invoice_pdf.PdfUnavailable) as err:
        invoice_pdf.build_pdf(sample())
    assert 'fonts-dejavu-core' in str(err.value)


@needs_pdf
def test_build_pdf_renders_turkish_notice():
    data = invoice_pdf.build_pdf(sample())
    assert data.startswith(b'%PDF-') and data.rstrip().endswith(b'%%EOF')
    assert len(data) > 2000
    # Text in the page is subset-glyph encoded; the document metadata carries
    # the title and the disclaimer as UTF-16 strings.
    lower = data.lower()
    assert utf16('ÖDEME BİLDİRİMİ ' + NUMBER) in lower
    assert utf16(invoice_pdf.DISCLAIMER_TR) in lower
    assert b'/FontFile2' in data and b'DejaVuSans' in data  # embedded TTF: Turkish glyphs render


@needs_pdf
def test_build_pdf_handles_draft_and_empty_parts():
    data = invoice_pdf.build_pdf(sample(number=None, status='draft', lines=[], payments=[],
                                        seller={}, buyer={}, notes=None, period_start=None,
                                        tax_name=None))
    assert data.startswith(b'%PDF-')
    assert utf16('Taslak bildirim') in data.lower()


# ------------------------------------------------------------- endpoint
def test_pdf_endpoint_scope_matches_print(bill):  # noqa: F811
    client, headers, dsn, clock, applier, app = bill
    sid = make_sub(dsn, 'u-c1', 'u-r1', 'pdf-notice.example.test')
    inv = client.post('/billing/invoices', headers=headers['root'], json={
        'subscription_id': sid, 'due_at': DAY0.isoformat(),
        'lines': [{'description': 'Kurulum ğüş', 'unit_price': '50'}]}).json()
    url = '/billing/invoices/%s/pdf' % inv['id']
    for who in ('root', 'r1', 'c1'):
        r = client.get(url, headers=headers[who])
        assert r.status_code in (200, 503), (who, r.status_code, r.text)
        if r.status_code == 200:
            assert r.headers['content-type'] == 'application/pdf'
            assert r.headers['content-disposition'] == 'attachment; filename="%s.pdf"' % inv['number']
            assert r.content.startswith(b'%PDF-')
        else:
            assert 'PDF' in r.json()['detail']
    for who in ('r2', 'c2'):
        assert client.get(url, headers=headers[who]).status_code == 404, who
    assert client.get(url).status_code == 401
    draft = client.post('/billing/invoices', headers=headers['root'], json={
        'subscription_id': sid, 'issue': False, 'lines': [{'description': 'x', 'unit_price': '1'}]}).json()
    assert client.get('/billing/invoices/%s/pdf' % draft['id'], headers=headers['c1']).status_code == 404
    r = client.get('/billing/invoices/%s/pdf' % draft['id'], headers=headers['root'])
    if r.status_code == 200:
        assert r.headers['content-disposition'] == 'attachment; filename="taslak-%s.pdf"' % draft['id']


def test_pdf_endpoint_503_without_pdf_stack(bill, monkeypatch):  # noqa: F811
    pytest.importorskip('fpdf')
    client, headers, dsn, clock, applier, app = bill
    sid = make_sub(dsn, 'u-c1', 'u-r1', 'pdf-503.example.test')
    inv = client.post('/billing/invoices', headers=headers['root'], json={
        'subscription_id': sid, 'lines': [{'description': 'x', 'unit_price': '1'}]}).json()
    monkeypatch.setattr(invoice_pdf, 'font_dir', lambda: None)
    r = client.get('/billing/invoices/%s/pdf' % inv['id'], headers=headers['c1'])
    assert r.status_code == 503
    assert 'fonts-dejavu-core' in r.json()['detail']
