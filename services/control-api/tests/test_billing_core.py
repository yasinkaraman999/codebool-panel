"""Pure billing rules: money rounding, tax on top, numbering, period math."""
from datetime import date
from decimal import Decimal

import pytest

import billing_core as core


@pytest.mark.parametrize('value,expected', [
    ('10', '10.00'), (10, '10.00'), ('0.005', '0.01'), ('0.004', '0.00'),
    ('2.675', '2.68'), (2.675, '2.68'), (0.1, '0.10'), ('1,5', '1.50'),
    (Decimal('99.995'), '100.00'), ('-0.005', '-0.01'),
])
def test_money_rounds_half_up_to_cents(value, expected):
    assert core.money(value) == Decimal(expected)


@pytest.mark.parametrize('bad', ['abc', '', 'NaN', 'Infinity', None, '1e20'])
def test_money_rejects_garbage(bad):
    with pytest.raises(ValueError):
        core.money(bad)


@pytest.mark.parametrize('subtotal,rate,tax', [
    ('100.00', 20, '20.00'), ('99.99', 20, '20.00'), ('0.05', 10, '0.01'),
    ('0.02', 20, '0.00'), ('0.03', 20, '0.01'), ('1234.56', 18, '222.22'),
    ('100', 0, '0.00'), ('19.99', '8.5', '1.70'),
])
def test_tax_is_rounded_half_up(subtotal, rate, tax):
    assert core.tax_amount(subtotal, rate) == Decimal(tax)


def test_totals_round_each_line_then_add_tax_on_top():
    amounts, subtotal, tax, total = core.totals([(3, '33.33'), (1, '0.01')], 20)
    assert amounts == [Decimal('99.99'), Decimal('0.01')]
    assert (subtotal, tax, total) == (Decimal('100.00'), Decimal('20.00'), Decimal('120.00'))
    amounts, subtotal, tax, total = core.totals([('1.5', '9.99')], 20)
    assert amounts == [Decimal('14.99')]  # 14.985 -> 14.99
    assert tax == Decimal('3.00') and total == Decimal('17.99')


def test_invoice_number_format():
    assert core.format_number('CB', 2026, 1) == 'CB-2026-000001'
    assert core.format_number('KT9', 2027, 123456) == 'KT9-2027-123456'
    assert core.format_number('CB', 2026, 1234567) == 'CB-2026-1234567'
    for bad in ('cb', '', 'TOO-LONG', 'ABCDEFGHI'):
        with pytest.raises(ValueError):
            core.format_number(bad, 2026, 1)


@pytest.mark.parametrize('start,anchor,expected', [
    (date(2026, 1, 31), None, date(2026, 2, 28)),
    (date(2028, 1, 31), None, date(2028, 2, 29)),
    (date(2026, 2, 28), 31, date(2026, 3, 31)),
    (date(2026, 4, 30), 31, date(2026, 5, 31)),
    (date(2026, 3, 31), 31, date(2026, 4, 30)),
    (date(2026, 12, 15), None, date(2027, 1, 15)),
    (date(2026, 11, 30), 30, date(2026, 12, 30)),
])
def test_monthly_period_clamps_and_returns_to_anchor(start, anchor, expected):
    assert core.add_period(start, 'monthly', anchor) == expected


def test_monthly_chain_from_jan_31_does_not_drift():
    current, seen = date(2026, 1, 31), []
    for _ in range(4):
        current = core.add_period(current, 'monthly', 31)
        seen.append(current)
    assert seen == [date(2026, 2, 28), date(2026, 3, 31), date(2026, 4, 30), date(2026, 5, 31)]


def test_yearly_feb_29():
    assert core.add_period(date(2028, 2, 29), 'yearly', 29) == date(2029, 2, 28)
    assert core.add_period(date(2031, 2, 28), 'yearly', 29) == date(2032, 2, 29)
    assert core.add_period(date(2026, 6, 15), 'yearly') == date(2027, 6, 15)
    with pytest.raises(ValueError):
        core.add_period(date(2026, 1, 1), 'weekly')


def test_issue_warn_suspend_dates_and_states():
    due = date(2026, 12, 20)
    assert core.issue_date(due, 7) == date(2026, 12, 13)
    assert core.should_issue(due, date(2026, 12, 13), 7)
    assert not core.should_issue(due, date(2026, 12, 12), 7)
    assert not core.should_issue(None, date(2026, 12, 12), 7)
    state = lambda today: core.invoice_state('unpaid', due, today, 3, 7)  # noqa: E731
    assert state(date(2026, 12, 19)) == 'open'
    assert state(date(2026, 12, 20)) == 'due'
    assert state(date(2026, 12, 22)) == 'due'
    assert state(date(2026, 12, 23)) == 'warned'
    assert state(date(2026, 12, 26)) == 'warned'
    assert state(date(2026, 12, 27)) == 'suspend'
    for status in ('paid', 'cancelled', 'draft'):
        assert core.invoice_state(status, due, date(2027, 1, 30), 3, 7) == status
    assert core.is_overdue('unpaid', due, date(2026, 12, 21))
    assert not core.is_overdue('unpaid', due, due)
    assert not core.is_overdue('paid', due, date(2027, 1, 1))


def test_next_period_and_paid_until():
    assert core.next_period_start(date(2026, 1, 1), None) == date(2026, 1, 1)
    assert core.next_period_start(date(2026, 1, 1), date(2026, 2, 1)) == date(2026, 2, 1)
    assert core.next_period_start(date(2026, 6, 1), date(2026, 2, 1)) == date(2026, 6, 1)
    assert core.next_period_start(None, None) is None
    assert core.paid_until(date(2026, 1, 1), []) == date(2026, 1, 1)
    assert core.paid_until(date(2026, 1, 1), [date(2026, 2, 1), date(2026, 3, 1)]) == date(2026, 3, 1)
    assert core.paid_until(None, []) is None


def test_effective_price_and_display():
    assert core.effective_price('49.90', '100') == (Decimal('49.90'), 'override')
    assert core.effective_price(None, '100') == (Decimal('100.00'), 'plan')
    assert core.effective_price(None, None) == (None, None)
    assert core.effective_price(0, '100') == (Decimal('0.00'), 'override')
    assert core.format_money('1234567.5', 'TRY') == '1.234.567,50 TRY'
    assert core.format_money('0.5', 'USD') == '0,50 USD'
    text = core.renewal_description('Micro', 'a.example', 'monthly', date(2026, 1, 31), date(2026, 2, 28))
    assert text == 'Micro barındırma (aylık) - a.example - 31.01.2026 / 27.02.2026'


# ------------------------------------------- credit, refunds, proration (069)
@pytest.mark.parametrize('amount,remaining,applied,excess', [
    ('120', '120', '120.00', '0.00'), ('150', '120', '120.00', '30.00'),
    ('50', '120', '50.00', '0.00'), ('70.01', '70', '70.00', '0.01'),
    ('10', '0', '0.00', '10.00'), ('10', '-5', '0.00', '10.00'),
])
def test_split_payment_sends_the_excess_to_the_balance(amount, remaining, applied, excess):
    assert core.split_payment(amount, remaining) == (Decimal(applied), Decimal(excess))


@pytest.mark.parametrize('balance,remaining,expected', [
    ('30', '120', '30.00'), ('200', '120', '120.00'), ('0', '120', '0.00'),
    ('-5', '120', '0.00'), ('30', '0', '0.00'),
])
def test_credit_to_apply_is_capped(balance, remaining, expected):
    assert core.credit_to_apply(balance, remaining) == Decimal(expected)


def test_refundable_excludes_overpayment_and_earlier_refunds():
    assert core.refundable('150', '30', '0') == Decimal('120.00')
    assert core.refundable('150', '30', '100') == Decimal('20.00')
    assert core.refundable('100', '0', '100') == Decimal('0.00')
    assert core.refundable('100', '0', '120') == Decimal('0.00')


def test_proration_upgrade_half_month():
    # 30-day period, 15 days left: half of the 100 difference.
    periods = [(date(2026, 4, 1), date(2026, 5, 1))]
    assert core.proration_amount('100', '200', periods, date(2026, 4, 16)) == Decimal('50.00')


def test_proration_downgrade_is_negative_and_day_based():
    periods = [(date(2026, 1, 31), date(2026, 2, 28))]  # 28 days
    # 10 days left of 28: -50 * 10/28 = -17.857.. -> -17.86 (half up on magnitude)
    assert core.proration_amount('150', '100', periods, date(2026, 2, 18)) == Decimal('-17.86')


def test_proration_rounds_half_up_once():
    periods = [(date(2026, 1, 1), date(2026, 1, 9))]  # 8 days, 1 day left
    # 0.04 * 1/8 = 0.005 -> 0.01
    assert core.proration_amount('10.00', '10.04', periods, date(2026, 1, 8)) == Decimal('0.01')


def test_proration_zero_cases():
    periods = [(date(2026, 4, 1), date(2026, 5, 1))]
    assert core.proration_amount('100', '100', periods, date(2026, 4, 10)) == Decimal('0.00')
    assert core.proration_amount('100', '200', [], date(2026, 4, 10)) == Decimal('0.00')
    # Period already over.
    assert core.proration_amount('100', '200', periods, date(2026, 5, 1)) == Decimal('0.00')


def test_proration_counts_a_future_billed_period_in_full():
    periods = [(date(2026, 4, 1), date(2026, 5, 1)), (date(2026, 5, 1), date(2026, 5, 31))]
    # 15/30 of the current period plus the whole next one: 50 + 100.
    assert core.proration_amount('100', '200', periods, date(2026, 4, 16)) == Decimal('150.00')
    assert core.proration_window(periods, date(2026, 4, 16)) == (date(2026, 4, 16), date(2026, 5, 31))
    assert core.proration_window([], date(2026, 4, 16)) == (None, None)


def test_proration_description():
    text = core.proration_description('Mikro', 'Küçük', date(2026, 4, 16), date(2026, 5, 1))
    assert text == 'Plan farkı (Mikro → Küçük), 16.04.2026 – 30.04.2026'


def test_sort_clause_whitelist_and_tiebreak():
    assert core.sort_clause(None, None) == 'i.created_at DESC,i.number DESC,i.id'
    assert core.sort_clause('total', 'desc') == 'i.total DESC NULLS LAST,i.created_at DESC,i.id'
    assert core.sort_clause('due_at', 'asc').startswith('i.due_at ASC')
    assert core.sort_clause('number', None).startswith('i.number ASC')
    for bad in (('total; DROP', 'asc'), ('customer', 'asc'), ('total', 'sideways')):
        with pytest.raises(ValueError):
            core.sort_clause(*bad)


def test_period_key():
    assert core.period_key(date(2026, 3, 9), 'month') == '2026-03'
    assert core.period_key(date(2026, 3, 9), 'year') == '2026'
    with pytest.raises(ValueError):
        core.period_key(date(2026, 3, 9), 'week')


def test_csv_turkish_excel_format():
    assert core.csv_decimal('1234.5') == '1234,50'
    assert core.csv_decimal(Decimal('-0.5')) == '-0,50'
    assert core.csv_decimal(None) == ''
    assert core.csv_text('=HYPERLINK("x")') == '\'=HYPERLINK("x")'
    assert core.csv_text('-1+2') == "'-1+2"
    assert core.csv_text('a\nb') == 'a b'
    doc = core.csv_document(('A', 'B'), [('x;y', '1,50'), ('say "hi"', '')])
    assert doc.startswith('\ufeffA;B\r\n')
    assert '"x;y";1,50\r\n' in doc and '"say ""hi""";\r\n' in doc


def test_method_labels_include_credit_but_payment_methods_do_not():
    assert core.METHOD_LABELS['credit'] == 'Bakiyeden düşülen'
    assert 'credit' not in core.PAYMENT_METHODS


def test_current_period_start_skips_only_ended_periods():
    start = date(2027, 1, 31)
    assert core.current_period_start(start, 'monthly', 31, date(2027, 2, 27)) == start
    assert core.current_period_start(start, 'monthly', 31, date(2027, 2, 28)) == date(2027, 2, 28)
    assert core.current_period_start(start, 'monthly', 31, date(2027, 4, 1)) == date(2027, 3, 31)
    assert core.current_period_start(start, 'yearly', 31, date(2027, 12, 1)) == start
