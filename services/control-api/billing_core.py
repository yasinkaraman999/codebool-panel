"""Pure billing rules: money, tax, invoice numbers, periods and due states.

No database, no FastAPI: everything here is deterministic so the rules that
decide what a customer pays and when a subscription is suspended can be unit
tested in isolation (tests/test_billing_core.py).

Money is ``Decimal`` rounded ROUND_HALF_UP to two places at every stored
boundary (line amount, subtotal, tax, total). Tax is added on top of the
subtotal: ``tax = round(subtotal * rate / 100)``, ``total = subtotal + tax``.
"""
from __future__ import annotations

import calendar
import re
from datetime import date, timedelta
from decimal import ROUND_HALF_UP, Decimal, InvalidOperation

CENT = Decimal('0.01')
MAX_AMOUNT = Decimal('999999999999.99')
PERIODS = ('monthly', 'yearly')
PAYMENT_METHODS = {'bank_transfer': 'Havale / EFT', 'cash': 'Nakit',
                   'card': 'Kredi kartı', 'other': 'Diğer'}
CURRENCY_RE = re.compile(r'^[A-Z]{3}$')
PREFIX_RE = re.compile(r'^[A-Z0-9]{1,8}$')


def money(value) -> Decimal:
    """Parse and round to cents (ROUND_HALF_UP). Floats go through str() so
    0.1 stays 0.10 and never 0.1000000000000000055."""
    if isinstance(value, Decimal):
        number = value
    elif isinstance(value, float):
        number = Decimal(repr(value))
    else:
        try:
            number = Decimal(str(value).strip().replace(',', '.'))
        except (InvalidOperation, AttributeError):
            raise ValueError('invalid amount') from None
    if not number.is_finite():
        raise ValueError('invalid amount')
    rounded = number.quantize(CENT, rounding=ROUND_HALF_UP)
    if abs(rounded) > MAX_AMOUNT:
        raise ValueError('amount out of range')
    return rounded


def tax_amount(subtotal, rate) -> Decimal:
    return money(money(subtotal) * Decimal(str(rate)) / Decimal(100))


def line_amount(quantity, unit_price) -> Decimal:
    return money(Decimal(str(quantity)) * money(unit_price))


def totals(lines, rate):
    """``lines``: iterable of (quantity, unit_price). Returns
    (rounded line amounts, subtotal, tax, total)."""
    amounts = [line_amount(qty, price) for qty, price in lines]
    subtotal = money(sum(amounts, Decimal(0)))
    tax = tax_amount(subtotal, rate)
    return amounts, subtotal, tax, money(subtotal + tax)


def format_number(prefix, year, sequence):
    if not PREFIX_RE.match(prefix or ''):
        raise ValueError('invalid invoice prefix')
    return '%s-%04d-%06d' % (prefix, int(year), int(sequence))


def add_months(start: date, months: int, anchor_day: int | None = None) -> date:
    """Calendar month step that clamps to the month's last day and returns to
    the anchor day when the month allows it (Jan 31 -> Feb 28 -> Mar 31)."""
    day = anchor_day or start.day
    index = start.month - 1 + months
    year, month = start.year + index // 12, index % 12 + 1
    return date(year, month, min(day, calendar.monthrange(year, month)[1]))


def add_period(start: date, period: str, anchor_day: int | None = None) -> date:
    if period == 'monthly':
        return add_months(start, 1, anchor_day)
    if period == 'yearly':
        # Feb 29 -> Feb 28 in a common year, back to Feb 29 in the next leap
        # year when the anchor is 29.
        return add_months(start, 12, anchor_day)
    raise ValueError('unknown period')


def next_period_start(billing_start: date | None, last_period_end: date | None):
    """The first not-yet-invoiced period starts where the latest renewal
    invoice (paid, unpaid or cancelled) ended, never before billing_start."""
    candidates = [d for d in (billing_start, last_period_end) if d]
    return max(candidates) if candidates else None


def current_period_start(start: date, period: str, anchor_day: int | None, today: date) -> date:
    """``start`` moved past every whole period that has already ended."""
    anchor_day = anchor_day or start.day
    while (end := add_period(start, period, anchor_day)) <= today:
        start = end
    return start


def issue_date(period_start: date, issue_days_before: int) -> date:
    return period_start - timedelta(days=int(issue_days_before))


def should_issue(period_start: date | None, today: date, issue_days_before: int) -> bool:
    return period_start is not None and issue_date(period_start, issue_days_before) <= today


def warn_date(due: date, warn_days: int) -> date:
    return due + timedelta(days=int(warn_days))


def suspend_date(due: date, suspend_days: int) -> date:
    return due + timedelta(days=int(suspend_days))


def invoice_state(status, due, today, warn_days, suspend_days):
    """Display/decision state of an invoice:
    draft | paid | cancelled | open (not yet due) | due (due today or late,
    before the warning day) | warned | suspend (past the suspension day)."""
    if status in ('draft', 'paid', 'cancelled'):
        return status
    if due is None or today < due:
        return 'open'
    if today >= suspend_date(due, suspend_days):
        return 'suspend'
    if today >= warn_date(due, warn_days):
        return 'warned'
    return 'due'


def is_overdue(status, due, today):
    return status == 'unpaid' and due is not None and today > due


def paid_until(billing_start: date | None, paid_period_ends):
    """Derived coverage end: greatest(billing_start, latest paid period end)."""
    values = [d for d in [billing_start, *paid_period_ends] if d]
    return max(values) if values else None


def effective_price(override, plan_price):
    """(amount, source) for a subscription: an override beats the plan price."""
    if override is not None:
        return money(override), 'override'
    if plan_price is not None:
        return money(plan_price), 'plan'
    return None, None


def period_label(period):
    return {'monthly': 'Aylık', 'yearly': 'Yıllık'}.get(period, period or '')


def renewal_description(plan_name, hostname, period, start: date, end: date):
    last = end - timedelta(days=1)
    return ('%s barındırma (%s) - %s - %s / %s'
            % (plan_name, period_label(period).lower(), hostname or '-',
               start.strftime('%d.%m.%Y'), last.strftime('%d.%m.%Y')))[:300]


def format_money(amount, currency):
    """Turkish grouping for display: 1.234,56 TRY."""
    value = money(amount)
    sign = '-' if value < 0 else ''
    whole, cents = ('%.2f' % abs(value)).split('.')
    groups = []
    while whole:
        groups.insert(0, whole[-3:])
        whole = whole[:-3]
    return '%s%s,%s %s' % (sign, '.'.join(groups) or '0', cents, currency)


# ------------------------------------------- credit, refunds, proration
CREDIT_KINDS = ('overpayment', 'refund', 'applied', 'manual_adjust', 'proration_credit')
REFUND_DESTINATIONS = ('balance', 'customer')
# Display labels of payment methods, the internal 'credit' (balance applied to
# a notice) included; PAYMENT_METHODS stays the list a person may pick.
METHOD_LABELS = {**PAYMENT_METHODS, 'credit': 'Bakiyeden düşülen'}


def split_payment(amount, remaining):
    """(applied to the notice, excess to the balance) for a payment of
    ``amount`` against ``remaining``. A notice never takes more than it owes."""
    amount, remaining = money(amount), max(money(remaining), Decimal('0.00'))
    applied = min(amount, remaining)
    return applied, money(amount - applied)


def credit_to_apply(balance, remaining):
    """How much of a positive balance a new notice takes: never more than the
    balance or the amount still open, never negative."""
    balance, remaining = money(balance), money(remaining)
    if balance <= 0 or remaining <= 0:
        return Decimal('0.00')
    return min(balance, remaining)


def refundable(amount, credited, refunded):
    """What may still be refunded on a payment: the part that went to the
    notice (amount - credited) minus earlier refunds of any destination. The
    overpayment part lives in the balance and is paid out from there."""
    return max(money(money(amount) - money(credited) - money(refunded)), Decimal('0.00'))


def proration_amount(old_price, new_price, periods, today: date) -> Decimal:
    """Price difference for the rest of the billed periods, day-count based.

    ``periods``: (start, end) of the renewal periods billed at the old price
    that have not ended yet (end exclusive). For each period the difference is
    ``(new - old) * remaining_days / period_days`` where remaining days count
    from ``today`` (or the period start when the period lies ahead). Positive:
    the customer owes it (upgrade); negative: a credit (downgrade). Summed
    exactly, rounded once ROUND_HALF_UP to cents. Before tax."""
    diff = money(new_price) - money(old_price)
    return prorate([(diff, start, end) for start, end in periods or ()], today)


def prorate(items, today: date) -> Decimal:
    """Sum of ``price * remaining_days / period_days`` over (price, start, end)
    items, rounded once (see proration_amount)."""
    total = Decimal(0)
    for price, start, end in items:
        days = (end - start).days
        if days <= 0:
            continue
        remaining = max(0, min(days, (end - max(start, today)).days))
        total += price * Decimal(remaining) / Decimal(days)
    return money(total)


def proration_window(periods, today: date):
    """(first day, end exclusive) covered by a proration, or (None, None)."""
    live = [(s, e) for s, e in periods or () if e > today and e > s]
    if not live:
        return None, None
    return max(today, min(s for s, _ in live)), max(e for _, e in live)


def proration_description(old_name, new_name, start: date, end: date):
    last = end - timedelta(days=1)
    return ('Plan farkı (%s → %s), %s – %s' % (old_name or '-', new_name or '-',
                                              start.strftime('%d.%m.%Y'),
                                              last.strftime('%d.%m.%Y')))[:300]


# ------------------------------------------------------------- reports
REPORT_GROUPS = ('month', 'year')
INVOICE_SORTS = {'issued_at': 'i.issued_at', 'due_at': 'i.due_at', 'total': 'i.total',
                 'status': 'i.status', 'number': 'i.number'}


def sort_clause(sort, direction):
    """Whitelisted ORDER BY for the notice list with a stable tiebreak; an
    unknown key raises ValueError (the API answers 422)."""
    if not sort:
        return 'i.created_at DESC,i.number DESC,i.id'
    column = INVOICE_SORTS.get(sort)
    if not column or direction not in (None, '', 'asc', 'desc'):
        raise ValueError('invalid sort')
    order = 'DESC' if direction == 'desc' else 'ASC'
    return '%s %s NULLS LAST,i.created_at DESC,i.id' % (column, order)


def period_key(value: date, group: str) -> str:
    if group == 'year':
        return '%04d' % value.year
    if group == 'month':
        return '%04d-%02d' % (value.year, value.month)
    raise ValueError('invalid group')


def csv_decimal(value) -> str:
    """Turkish Excel: comma decimal, no grouping (1234,56; -0,50)."""
    if value is None or value == '':
        return ''
    return str(money(value)).replace('.', ',')


_FORMULA_START = ('=', '+', '-', '@', '\t', '\r')


def csv_text(value) -> str:
    """A text cell that a spreadsheet will not run as a formula."""
    text = '' if value is None else str(value)
    text = text.replace('\r\n', ' ').replace('\n', ' ').replace('\r', ' ')
    if text.startswith(_FORMULA_START):
        text = "'" + text
    return text


def csv_document(header, rows) -> str:
    """UTF-8 (BOM added by the caller's encoding), ';' separated, every cell
    quoted when it holds ';', '"' or a newline. Cells are already strings:
    numbers through csv_decimal, text through csv_text."""
    def cell(value):
        text = '' if value is None else str(value)
        if any(ch in text for ch in ';"\n\r'):
            return '"' + text.replace('"', '""') + '"'
        return text
    lines = [';'.join(cell(c) for c in header)]
    lines.extend(';'.join(cell(c) for c in row) for row in rows)
    return '\ufeff' + '\r\n'.join(lines) + '\r\n'
