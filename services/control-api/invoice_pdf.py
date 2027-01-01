"""Payment notice as PDF (GET /billing/invoices/{id}/pdf).

The panel's documents are payment notices / debt records, not invoices; the
accountant issues the official invoice separately (user decision 2026-12-17).
Every page therefore carries "Bu belge fatura yerine geçmez." at the top and
the bottom.

build_pdf() is a pure function over the dict billing_api.invoice_detail()
returns, so it is unit-testable without a database. fpdf2 (pure Python) is
imported lazily: without it, or without the DejaVu TTF fonts (Ubuntu package
fonts-dejavu-core) that carry the Turkish glyphs, PdfUnavailable is raised and
the endpoint answers 503.
"""
from __future__ import annotations

import os
from datetime import date
from pathlib import Path

import billing_core as core

DISCLAIMER_TR = 'Bu belge fatura yerine geçmez.'
DISCLAIMER_EN = 'This document is not an invoice.'
TITLE = 'ÖDEME BİLDİRİMİ'
STATUS_LABELS = {'draft': 'Taslak', 'unpaid': 'Ödenmedi', 'paid': 'Ödendi', 'cancelled': 'İptal'}
FONT_FILES = ('DejaVuSans.ttf', 'DejaVuSans-Bold.ttf')
DEFAULT_FONT_DIR = '/usr/share/fonts/truetype/dejavu'

INK = (29, 36, 51)
MUTED = (107, 115, 133)
RULE = (217, 222, 231)
SHADE = (246, 247, 249)


class PdfUnavailable(RuntimeError):
    """fpdf2 or the DejaVu fonts are missing; the message is user-facing (TR)."""


def font_dir():
    """First directory holding both DejaVu files, else None.
    CONTROL_PDF_FONT_DIR overrides the Ubuntu path (tests, other distros)."""
    for candidate in (os.environ.get('CONTROL_PDF_FONT_DIR'), DEFAULT_FONT_DIR):
        if candidate and all((Path(candidate) / name).is_file() for name in FONT_FILES):
            return Path(candidate)
    return None


def available():
    try:
        import fpdf  # noqa: F401
    except ImportError:
        return False
    return font_dir() is not None


def _d(value):
    if not value:
        return '-'
    try:
        return date.fromisoformat(str(value)[:10]).strftime('%d.%m.%Y')
    except ValueError:
        return str(value)


def _s(value):
    return '' if value is None else str(value).replace('\r', '')


def tr_upper(text):
    """Turkish upper case: i -> İ, ı -> I (str.upper() maps i to I)."""
    return text.replace('i', 'İ').replace('ı', 'I').upper()


def tax_label(inv):
    name = inv.get('tax_name') or 'Vergi'
    if inv.get('tax_name') and '%' not in inv['tax_name'] and inv.get('tax_rate') is not None:
        name += ' (%%%s)' % inv['tax_rate']
    return name


def build_pdf(inv):
    """Render one payment notice (invoice_detail() dict) to PDF bytes."""
    try:
        from fpdf import FPDF
        from fpdf.enums import XPos, YPos
        from fpdf.fonts import FontFace
    except ImportError as exc:
        raise PdfUnavailable('PDF oluşturucu (fpdf2) kurulu değil.') from exc
    fonts = font_dir()
    if fonts is None:
        raise PdfUnavailable('PDF yazı tipi bulunamadı (fonts-dejavu-core paketi gerekli).')

    cur = inv.get('currency') or ''
    fm = lambda v: core.format_money(v or 0, cur)  # noqa: E731
    seller, buyer = inv.get('seller') or {}, inv.get('buyer') or {}
    number = inv.get('number') or 'Taslak bildirim'
    disclaimer = '%s · %s' % (DISCLAIMER_TR, DISCLAIMER_EN)

    class Notice(FPDF):
        def footer(self):
            self.set_y(-14)
            self.set_font('DejaVu', '', 7.5)
            self.set_text_color(*MUTED)
            self.cell(0, 4, '%s   %s / {nb}' % (disclaimer, self.page_no()), align='C')

    pdf = Notice(orientation='P', unit='mm', format='A4')
    pdf.set_margins(16, 16, 16)
    pdf.set_auto_page_break(True, margin=20)
    pdf.add_font('DejaVu', '', str(fonts / FONT_FILES[0]))
    pdf.add_font('DejaVu', 'B', str(fonts / FONT_FILES[1]))
    pdf.set_title('%s %s' % (TITLE, number))
    pdf.set_subject(disclaimer)
    pdf.set_creator('Codebool Katman')
    pdf.alias_nb_pages()
    pdf.add_page()
    width = pdf.epw
    nl = dict(new_x=XPos.LMARGIN, new_y=YPos.NEXT)

    def banner():
        pdf.set_font('DejaVu', 'B', 8.5)
        pdf.set_text_color(*INK)
        pdf.set_fill_color(*SHADE)
        pdf.set_draw_color(*RULE)
        pdf.cell(width, 7, disclaimer, border=1, align='C', fill=True, **nl)

    def heading(text):
        pdf.set_font('DejaVu', 'B', 8)
        pdf.set_text_color(*MUTED)
        pdf.cell(width, 5, tr_upper(text), **nl)
        pdf.set_text_color(*INK)

    banner()
    pdf.ln(5)

    # Header: seller (left) and notice meta (right).
    top = pdf.get_y()
    left_w, right_w = width * 0.55, width * 0.45
    pdf.set_font('DejaVu', 'B', 15)
    pdf.set_text_color(*INK)
    pdf.multi_cell(left_w, 7, _s(seller.get('company_name')) or 'Ödeme bildirimi', **nl)
    pdf.set_font('DejaVu', '', 9)
    pdf.set_text_color(*MUTED)
    seller_lines = [_s(seller.get('company_address'))]
    if seller.get('tax_office'):
        seller_lines.append('Vergi dairesi: %s' % _s(seller['tax_office']))
    if seller.get('tax_number'):
        seller_lines.append('Vergi no: %s' % _s(seller['tax_number']))
    text = '\n'.join(v for v in seller_lines if v)
    if text:
        pdf.multi_cell(left_w, 4.6, text, **nl)
    left_bottom = pdf.get_y()

    meta = [('No', number), ('Tarih', _d(inv.get('issued_at'))), ('Son ödeme', _d(inv.get('due_at')))]
    if inv.get('period_start'):
        meta.append(('Dönem', '%s - %s' % (_d(inv.get('period_start')), _d(inv.get('period_end')))))
    meta.append(('Durum', STATUS_LABELS.get(inv.get('status'), _s(inv.get('status')))))
    x = pdf.l_margin + left_w
    pdf.set_xy(x, top)
    pdf.set_font('DejaVu', 'B', 14)
    pdf.set_text_color(*INK)
    pdf.cell(right_w, 7, TITLE, align='R', new_x=XPos.LEFT, new_y=YPos.NEXT)
    for label, value in meta:
        pdf.set_x(x)
        pdf.set_font('DejaVu', '', 9)
        pdf.set_text_color(*MUTED)
        pdf.cell(right_w * 0.4, 5, label, align='R')
        pdf.set_font('DejaVu', 'B' if label in ('No', 'Durum') else '', 9)
        pdf.set_text_color(*INK)
        pdf.cell(right_w * 0.6, 5, value, align='R', new_x=XPos.LMARGIN, new_y=YPos.NEXT)
    pdf.set_y(max(left_bottom, pdf.get_y()) + 3)
    pdf.set_draw_color(*INK)
    pdf.set_line_width(0.5)
    pdf.line(pdf.l_margin, pdf.get_y(), pdf.l_margin + width, pdf.get_y())
    pdf.set_line_width(0.2)
    pdf.ln(5)

    # Buyer.
    heading('Sayın')
    pdf.set_font('DejaVu', 'B', 10)
    pdf.multi_cell(width, 5, _s(buyer.get('company') or buyer.get('contact_name') or buyer.get('username')) or '-', **nl)
    pdf.set_font('DejaVu', '', 9)
    buyer_lines = [buyer.get('contact_name') if buyer.get('company') else '', buyer.get('email'),
                   buyer.get('phone'), inv.get('primary_hostname')]
    text = '\n'.join(_s(v) for v in buyer_lines if v)
    if text:
        pdf.multi_cell(width, 4.6, text, **nl)
    pdf.ln(5)

    def table(head, rows, widths, aligns):
        pdf.set_draw_color(*RULE)
        pdf.set_font('DejaVu', '', 9)
        with pdf.table(col_widths=widths, text_align=aligns, line_height=5.5, first_row_as_headings=True,
                       headings_style=FontFace(emphasis='BOLD', color=MUTED, size_pt=8),
                       borders_layout='HORIZONTAL_LINES', padding=1.2) as tbl:
            header = tbl.row()
            for cell in head:
                header.cell(cell)
            for row in rows:
                line = tbl.row()
                for cell in row:
                    line.cell(_s(cell))
        pdf.ln(3)

    table(('Açıklama', 'Miktar', 'Birim fiyat', 'Tutar'),
          [(line.get('description'), line.get('quantity'), fm(line.get('unit_price')), fm(line.get('amount')))
           for line in inv.get('lines') or []] or [('-', '', '', '')],
          (52, 12, 18, 18), ('LEFT', 'RIGHT', 'RIGHT', 'RIGHT'))

    # Totals, right-aligned block.
    totals = [('Ara toplam', fm(inv.get('subtotal')), False), (tax_label(inv), fm(inv.get('tax_amount')), False),
              ('Genel toplam', fm(inv.get('total')), True), ('Ödenen', fm(inv.get('paid_amount')), False),
              ('Kalan', fm(inv.get('balance')), False)]
    label_w, value_w = 45, 40
    for label, value, grand in totals:
        pdf.set_x(pdf.l_margin + width - label_w - value_w)
        if grand:
            pdf.set_draw_color(*INK)
            y = pdf.get_y()
            pdf.line(pdf.get_x(), y, pdf.l_margin + width, y)
        pdf.set_font('DejaVu', 'B' if grand else '', 11 if grand else 9.5)
        pdf.cell(label_w, 6.5 if grand else 5.5, label)
        pdf.cell(value_w, 6.5 if grand else 5.5, value, align='R', **nl)
    pdf.ln(5)

    if inv.get('payments'):
        heading('Ödemeler')
        table(('Tarih', 'Yöntem', 'Referans', 'Tutar'),
              [(_d(p.get('paid_at')), p.get('method_label') or p.get('method'), p.get('reference') or '',
                fm(p.get('amount'))) for p in inv['payments']],
              (20, 24, 36, 20), ('LEFT', 'LEFT', 'LEFT', 'RIGHT'))

    def boxed(title, body):
        heading(title)
        pdf.set_font('DejaVu', '', 9)
        pdf.set_draw_color(*RULE)
        pdf.multi_cell(width, 4.8, body, border=1, padding=2.5, **nl)
        pdf.ln(4)

    if seller.get('payment_info') and inv.get('status') == 'unpaid':
        boxed('Ödeme bilgileri', _s(seller['payment_info']) +
              ('\nAçıklamaya bildirim numarasını (%s) yazın.' % inv['number'] if inv.get('number') else ''))
    if inv.get('notes'):
        boxed('Not', _s(inv['notes']))
    if seller.get('invoice_note'):
        pdf.set_font('DejaVu', '', 8)
        pdf.set_text_color(*MUTED)
        pdf.multi_cell(width, 4.2, _s(seller['invoice_note']), **nl)
        pdf.set_text_color(*INK)
        pdf.ln(4)

    banner()
    return bytes(pdf.output())
