"""Billing: prices, invoices, manual payments and automatic suspension.

Superadmin manages settings, currencies, tax rates, plan prices, invoices and
payments. A reseller reads the invoices of its own customers; a customer reads
its own invoices and gets an unpaid/overdue summary for the dashboard banner.

The billing loop (``CONTROL_BILLING_CHECK=thread``, every 15 minutes) is the
only automatic writer. For subscriptions with ``billing_enabled``:

0. settle zero-total notices; move past the periods that ended during a
   suspension not caused by payment,
1. issue the next renewal invoice ``issue_days_before`` the period start,
2. ``warn_days`` after the due date mark the invoice warned (panel-only: an
   event plus the customer banner; the e-mail mailer is paused),
3. ``suspend_days`` after the due date suspend the subscription with
   ``suspend_source='billing'``,
4. resume a subscription it suspended once no invoice is past the suspension
   day (also right after the payment that settles it).

Manual and traffic suspensions are never resumed here. Every step runs under
``serialize(db)`` and re-checks its condition in SQL, so running it twice (or
concurrently) changes nothing the second time. Rules: billing_core.py; design:
docs/billing.md.
"""
from __future__ import annotations

import json
import logging
import os
import re
import threading
import time
from datetime import date, datetime, timezone
from types import SimpleNamespace
from decimal import Decimal
from html import escape
from typing import Literal

from fastapi import Depends, HTTPException, Query
from fastapi.responses import HTMLResponse, Response
from psycopg.errors import UniqueViolation
from pydantic import BaseModel, ConfigDict, Field

import billing_core as core
import billing_ledger as ledger
from database import serialize
import notifications as notify
from subscription_api import (UUID_RE, _scope, default_suspend_apply, resume_rows,
                              suspend_rows)

log = logging.getLogger(__name__)
LOOP_SECONDS = 900
MAX_CATCH_UP = 12
INVOICE_STATUSES = ('draft', 'unpaid', 'paid', 'cancelled')


def today_local():
    try:
        from zoneinfo import ZoneInfo
        return datetime.now(ZoneInfo(os.environ.get('CONTROL_BILLING_TZ', 'Europe/Istanbul'))).date()
    except Exception:  # noqa: BLE001 - missing tzdata falls back to UTC
        return datetime.now(timezone.utc).date()


def _iso(value):
    return value.isoformat() if hasattr(value, 'isoformat') else value


def _m(value):
    return None if value is None else str(core.money(value))


class StrictModel(BaseModel):
    model_config = ConfigDict(extra='forbid')


Money = Decimal


class SettingsIn(StrictModel):
    company_name: str = Field(default='', max_length=160)
    company_address: str = Field(default='', max_length=500)
    tax_office: str = Field(default='', max_length=80)
    tax_number: str = Field(default='', max_length=40)
    payment_info: str = Field(default='', max_length=1000)
    invoice_note: str = Field(default='', max_length=500)
    invoice_prefix: str = Field(default='CB', pattern=r'^[A-Z0-9]{1,8}$')
    issue_days_before: int = Field(default=7, ge=0, le=60)
    warn_days: int = Field(default=3, ge=0, le=60)
    suspend_days: int = Field(default=7, ge=1, le=120)
    default_currency: str = Field(default='TRY', pattern=r'^[A-Z]{3}$')
    default_tax_rate_id: int | None = None
    # Admin alert after N days of a billing suspension (0 = off); never deletes.
    long_suspension_days: int = Field(default=30, ge=0, le=365)


class CurrencyIn(StrictModel):
    code: str = Field(pattern=r'^[A-Z]{3}$')
    name: str = Field(min_length=1, max_length=40)
    symbol: str = Field(default='', max_length=4)
    enabled: bool = True


class CurrencyPatch(StrictModel):
    name: str | None = Field(default=None, min_length=1, max_length=40)
    symbol: str | None = Field(default=None, max_length=4)
    enabled: bool | None = None
    sort: int | None = Field(default=None, ge=0, le=1000)


class TaxRateIn(StrictModel):
    name: str = Field(min_length=1, max_length=60)
    rate: Money = Field(ge=0, le=100, max_digits=5, decimal_places=2)
    is_default: bool = False
    active: bool = True


class TaxRatePatch(StrictModel):
    name: str | None = Field(default=None, min_length=1, max_length=60)
    rate: Money | None = Field(default=None, ge=0, le=100, max_digits=5, decimal_places=2)
    is_default: bool | None = None
    active: bool | None = None


class PriceIn(StrictModel):
    currency: str = Field(pattern=r'^[A-Z]{3}$')
    period: Literal['monthly', 'yearly']
    amount: Money | None = Field(default=None, ge=0, max_digits=14, decimal_places=2)


class PlanPricesIn(StrictModel):
    prices: list[PriceIn] = Field(max_length=60)


class SubscriptionBillingPatch(StrictModel):
    billing_enabled: bool | None = None
    currency: str | None = Field(default=None, pattern=r'^[A-Z]{3}$')
    period: Literal['monthly', 'yearly'] | None = None
    # Explicit null clears the override (the plan price applies again).
    price_override: Money | None = Field(default=None, ge=0, max_digits=14, decimal_places=2)
    # Explicit null falls back to the default tax rate.
    tax_rate_id: int | None = None
    first_due_date: date | None = None


class LineIn(StrictModel):
    description: str = Field(min_length=1, max_length=300)
    quantity: Money = Field(default=Decimal(1), gt=0, max_digits=12, decimal_places=2)
    unit_price: Money = Field(ge=0, max_digits=14, decimal_places=2)


class InvoiceIn(StrictModel):
    subscription_id: str | None = Field(default=None, max_length=36)
    customer_id: str | None = Field(default=None, max_length=64)
    currency: str | None = Field(default=None, pattern=r'^[A-Z]{3}$')
    tax_rate_id: int | None = None
    due_at: date | None = None
    lines: list[LineIn] = Field(min_length=1, max_length=50)
    notes: str = Field(default='', max_length=1000)
    issue: bool = True


class InvoicePatch(StrictModel):
    due_at: date | None = None
    notes: str | None = Field(default=None, max_length=1000)


class PaymentIn(StrictModel):
    amount: Money = Field(gt=0, max_digits=14, decimal_places=2)
    method: Literal['bank_transfer', 'cash', 'card', 'other'] = 'bank_transfer'
    reference: str = Field(default='', max_length=120)
    paid_at: datetime | date | None = None
    note: str = Field(default='', max_length=500)


# ----------------------------------------------------------------- helpers
def load_settings(db):
    row = db.execute('SELECT * FROM billing_settings WHERE id=1').fetchone()
    if not row:
        db.execute('INSERT INTO billing_settings(id) VALUES(1) ON CONFLICT (id) DO NOTHING')
        row = db.execute('SELECT * FROM billing_settings WHERE id=1').fetchone()
    return row


def settings_out(row):
    keys = ('company_name', 'company_address', 'tax_office', 'tax_number', 'payment_info',
            'invoice_note', 'invoice_prefix', 'issue_days_before', 'warn_days', 'suspend_days',
            'default_currency', 'default_tax_rate_id', 'long_suspension_days')
    return {key: row[key] for key in keys} | {'updated_at': _iso(row.get('updated_at'))}


def currency_rows(db, enabled_only=False):
    return db.execute('SELECT * FROM billing_currencies' + (' WHERE enabled' if enabled_only else '')
                      + ' ORDER BY sort, code').fetchall()


def currency_out(row):
    return {'code': row['code'], 'name': row['name'], 'symbol': row['symbol'],
            'enabled': row['enabled'], 'sort': row['sort']}


def tax_out(row):
    return {'id': row['id'], 'name': row['name'], 'rate': _m(row['rate']),
            'is_default': row['is_default'], 'active': row['active']}


def require_currency(db, code):
    row = db.execute('SELECT * FROM billing_currencies WHERE code=%s', (code,)).fetchone()
    if not row or not row['enabled']:
        raise HTTPException(422, 'Para birimi etkin değil: ' + str(code))
    return row


def tax_for(db, tax_rate_id, settings):
    """(id, name, rate) for an explicit rate, else the default, else none."""
    for candidate in (tax_rate_id, settings.get('default_tax_rate_id')):
        if candidate is None:
            continue
        row = db.execute('SELECT * FROM billing_tax_rates WHERE id=%s', (candidate,)).fetchone()
        if row:
            return row['id'], row['name'], core.money(row['rate'])
    row = db.execute('SELECT * FROM billing_tax_rates WHERE is_default').fetchone()
    if row:
        return row['id'], row['name'], core.money(row['rate'])
    return None, '', Decimal('0.00')


def addon_lines(db, subscription_id, currency, period):
    """Recurring invoice lines of the priced add-ons of a subscription:
    ([{'description','quantity','unit_price','amount'}], skipped add-on keys).
    The add-on price is monthly; a yearly period bills 12 months. An add-on
    priced in another currency is skipped (no conversion) and reported."""
    rows = db.execute(
        'SELECT a.key,a.name,a.price,a.currency,sa.quantity FROM subscription_addons sa'
        ' JOIN service_addons a ON a.key=sa.addon_key WHERE sa.subscription_id=%s'
        ' AND a.price IS NOT NULL ORDER BY a.name', (str(subscription_id),)).fetchall()
    months = 12 if period == 'yearly' else 1
    out, skipped = [], []
    for row in rows:
        if row['currency'] != currency:
            skipped.append(row['key'])
            continue
        unit = core.money(Decimal(row['price']) * months)
        out.append({'addon_key': row['key'],
                    'description': ('Ek paket: %s (%s)' % (row['name'], core.period_label(period).lower()))[:300],
                    'quantity': int(row['quantity']), 'unit_price': unit,
                    'amount': core.line_amount(row['quantity'], unit)})
    return out, skipped


def plan_price(db, plan_key, currency, period, seller_id=None):
    """The plan's price; for a reseller-billed subscription (seller_id) the
    reseller's own price, with no fallback to the panel's price."""
    if seller_id:
        row = db.execute('SELECT amount FROM billing_reseller_prices WHERE reseller_id=%s'
                         ' AND plan_key=%s AND currency=%s AND period=%s',
                         (seller_id, plan_key, currency, period)).fetchone()
        return row['amount'] if row else None
    row = db.execute('SELECT amount FROM billing_plan_prices WHERE plan_key=%s AND currency=%s'
                     ' AND period=%s', (plan_key, currency, period)).fetchone()
    return row['amount'] if row else None


def used_sequence(db, prefix, year):
    """Highest sequence already used by ``prefix-year-``, whoever issued it: a
    prefix can come back to a counter that never saw its numbers."""
    return db.execute("SELECT coalesce(max(split_part(number,'-',3)::bigint),0)::int AS n FROM invoices"
                      ' WHERE number LIKE %s', ('%s-%04d-%%' % (prefix, int(year)),)).fetchone()['n']


def allocate_number(db, prefix, year, seller_id=None):
    used = used_sequence(db, prefix, year)
    if seller_id:
        # A reseller's own yearly sequence under its own (unique) prefix.
        db.execute('INSERT INTO billing_reseller_counters(reseller_id,year,last) VALUES(%s,%s,0)'
                   ' ON CONFLICT (reseller_id,year) DO NOTHING', (seller_id, year))
        sequence = db.execute('UPDATE billing_reseller_counters SET last=greatest(last,%s)+1'
                              ' WHERE reseller_id=%s AND year=%s RETURNING last',
                              (used, seller_id, year)).fetchone()['last']
        return core.format_number(prefix, year, sequence)
    db.execute('INSERT INTO billing_invoice_counters(year,last) VALUES(%s,0)'
               ' ON CONFLICT (year) DO NOTHING', (year,))
    sequence = db.execute('UPDATE billing_invoice_counters SET last=greatest(last,%s)+1 WHERE year=%s'
                          ' RETURNING last', (used, year)).fetchone()['last']
    return core.format_number(prefix, year, sequence)


def seller_snapshot(settings):
    return {key: settings[key] for key in ('company_name', 'company_address', 'tax_office',
                                           'tax_number', 'payment_info', 'invoice_note')}


SELLER_KEYS = ('company_name', 'company_address', 'tax_office', 'tax_number', 'payment_info',
               'invoice_note')


def reseller_settings_row(db, reseller_id):
    if not reseller_id:
        return None
    return db.execute('SELECT * FROM billing_reseller_settings WHERE reseller_id=%s',
                      (reseller_id,)).fetchone()


def billing_seller(db, reseller_id):
    """The reseller id when that reseller bills its own customers (switch on
    and a prefix set), else None: the panel bills."""
    row = reseller_settings_row(db, reseller_id)
    return reseller_id if row and row['enabled'] and row['invoice_prefix'] else None


def seller_settings(db, settings, seller_id):
    """Billing settings as one seller sees them: the panel's settings, or for
    a reseller its own seller details, prefix and warn/suspend days (NULL =
    the panel's). ``panel`` keeps the panel's own row."""
    panel = settings.get('panel') or settings
    merged = dict(panel)
    merged['panel'], merged['seller_id'] = panel, None
    row = reseller_settings_row(db, seller_id) if seller_id else None
    if not row:
        return merged
    for key in SELLER_KEYS:
        merged[key] = row[key] or ''
    merged['invoice_prefix'] = row['invoice_prefix'] or panel['invoice_prefix']
    if row['warn_days'] is not None:
        merged['warn_days'] = row['warn_days']
    if row['suspend_days'] is not None:
        merged['suspend_days'] = row['suspend_days']
    merged['warn_days'] = min(merged['warn_days'], merged['suspend_days'])
    merged['seller_id'] = seller_id
    return merged


def can_bill(db, user, seller_id):
    """Superadmin bills everything; a reseller only notices it issues itself
    (seller_id = the reseller, with its billing switch on)."""
    if user['role'] == 'superadmin':
        return True
    return (user['role'] == 'reseller' and bool(seller_id) and seller_id == user['id']
            and billing_seller(db, user['id']) == user['id'])


def require_biller(db, user, seller_id):
    if not can_bill(db, user, seller_id):
        raise HTTPException(403, 'Bu işlem için yetkiniz yok')


def require_staff(user):
    if user['role'] not in ('superadmin', 'reseller'):
        raise HTTPException(403, 'Bu işlem için yetkiniz yok')


def buyer_snapshot(db, customer_id):
    row = db.execute('SELECT username,contact_name,company,email,phone FROM users WHERE id=%s',
                     (customer_id,)).fetchone() if customer_id else None
    return {key: (row or {}).get(key) or '' for key in
            ('username', 'contact_name', 'company', 'email', 'phone')}


def audit(db, actor_id, event, subscription_id=None, detail=None):
    db.execute('INSERT INTO subscription_events(subscription_id,actor_id,event,detail)'
               ' VALUES(%s,%s,%s,%s)',
               (str(subscription_id) if subscription_id else None, actor_id, event,
                json.dumps(detail or {}, default=str)))


def create_invoice(db, settings, today, *, kind, customer_id, reseller_id, currency, tax,
                   lines, due_at, subscription_id=None, period=None, period_start=None,
                   period_end=None, notes='', actor_id=None, issue=True):
    """Insert an invoice with its lines; ``lines`` = [(description, qty, unit_price)]."""
    tax_id, tax_name, tax_rate = tax
    amounts, subtotal, tax_value, total = core.totals([(q, p) for _, q, p in lines], tax_rate)
    # ``settings`` comes from seller_settings(): the panel or a reseller.
    seller_id = settings.get('seller_id')
    number = allocate_number(db, settings['invoice_prefix'], today.year, seller_id) if issue else None
    row = db.execute(
        'INSERT INTO invoices(seller_id,number,kind,subscription_id,customer_id,reseller_id,currency,'
        ' subtotal,tax_name,tax_rate,tax_amount,total,status,period,period_start,period_end,'
        ' issued_at,due_at,notes,seller,buyer,created_by)'
        ' VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING *',
        (seller_id, number, kind, str(subscription_id) if subscription_id else None, customer_id,
         reseller_id, currency, subtotal, tax_name, tax_rate, tax_value, total,
         'unpaid' if issue else 'draft', period, period_start, period_end,
         datetime.now(timezone.utc) if issue else None, due_at, notes or '',
         json.dumps(seller_snapshot(settings)), json.dumps(buyer_snapshot(db, customer_id)),
         actor_id)).fetchone()
    for position, ((description, quantity, unit_price), amount) in enumerate(zip(lines, amounts)):
        db.execute('INSERT INTO invoice_lines(invoice_id,position,description,quantity,'
                   ' unit_price,amount) VALUES(%s,%s,%s,%s,%s,%s)',
                   (row['id'], position, description, core.money(quantity),
                    core.money(unit_price), amount))
    audit(db, actor_id, 'billing.invoice-issue' if issue else 'billing.invoice-draft',
          subscription_id, {'invoice_id': str(row['id']), 'number': number,
                            'total': str(total), 'currency': currency, 'kind': kind})
    if issue:
        # Balance first: a notice fully covered by credit is paid at once and
        # notify.invoice_issued then skips it (it only mails unpaid notices).
        row['credit_applied'] = apply_balance(db, row, settings, today, actor_id)
        notify.invoice_issued(db, row['id'])
    return row


def apply_balance(db, invoice, settings, today, actor_id=None):
    """Apply the customer's balance in the notice's currency to a just-issued
    notice: a 'credit' payment row plus a negative 'applied' ledger entry. A
    notice fully covered is paid at once through settle_if_paid (paid_until,
    resume), exactly like a normal full payment. A zero-total notice owes
    nothing and is settled the same way, without a payment."""
    out = {'applied': '0.00', 'paid': False, 'resumed': False}
    if invoice.get('status') != 'unpaid':
        return out
    remaining = core.money(invoice['total']) - paid_sum(db, invoice['id'])
    if remaining <= 0:
        out['paid'], out['resumed'] = settle_if_paid(db, invoice, settings, today, actor_id)
        return out
    if not invoice.get('customer_id'):
        return out
    amount = core.credit_to_apply(ledger.balance(db, invoice['customer_id'], invoice['currency']),
                                  remaining)
    if amount <= 0:
        return out
    payment = db.execute(
        'INSERT INTO payments(invoice_id,amount,currency,method,reference,note,recorded_by)'
        " VALUES(%s,%s,%s,'credit','',%s,%s) RETURNING id",
        (str(invoice['id']), amount, invoice['currency'], 'Bakiyeden düşüldü', actor_id)).fetchone()
    ledger.add_entry(db, invoice['customer_id'], invoice['currency'], -amount, 'applied',
                     invoice_id=invoice['id'], payment_id=payment['id'],
                     subscription_id=invoice.get('subscription_id'),
                     note=('Ödeme bildirimi ' + (invoice.get('number') or ''))[:500], actor_id=actor_id)
    audit(db, actor_id, 'billing.credit-applied', invoice.get('subscription_id'),
          {'invoice_id': str(invoice['id']), 'number': invoice.get('number'),
           'amount': str(amount), 'currency': invoice['currency']})
    paid, resumed = settle_if_paid(db, invoice, settings, today, actor_id)
    return {'applied': str(amount), 'paid': paid, 'resumed': resumed}


def settle_if_paid(db, invoice, settings, today, actor_id=None):
    """Mark an unpaid notice paid once its paid sum reaches the total, move
    paid_until and resume a billing suspension. Returns (paid, resumed)."""
    if paid_sum(db, invoice['id']) < core.money(invoice['total']):
        return False, False
    if not db.execute("UPDATE invoices SET status='paid',paid_at=coalesce((SELECT max(paid_at)"
                      ' FROM payments WHERE invoice_id=%s),now()),updated_at=now()'
                      " WHERE id=%s AND status='unpaid' RETURNING id",
                      (str(invoice['id']), str(invoice['id']))).fetchone():
        return False, False
    audit(db, actor_id, 'billing.invoice-paid', invoice.get('subscription_id'),
          {'invoice_id': str(invoice['id']), 'number': invoice.get('number')})
    ledger.sync_proration_credit(db, invoice['id'], actor_id)
    resumed = False
    if invoice.get('subscription_id'):
        recompute_paid_until(db, invoice['subscription_id'])
        resumed = resume_if_settled(db, invoice['subscription_id'], settings, today, actor_id)
    return True, resumed


def unsettle_if_short(db, invoice, actor_id=None):
    """A paid notice whose paid sum fell below the total (payment deleted,
    refund to the customer) is unpaid again; paid_until is recomputed and a
    downgrade credit it gave is taken back (409 when that is already spent)."""
    if invoice['status'] != 'paid' or paid_sum(db, invoice['id']) >= core.money(invoice['total']):
        return False
    db.execute("UPDATE invoices SET status='unpaid',paid_at=NULL,updated_at=now() WHERE id=%s",
               (str(invoice['id']),))
    ledger.sync_proration_credit(db, invoice['id'], actor_id)
    if invoice.get('subscription_id'):
        recompute_paid_until(db, invoice['subscription_id'])
    return True


def recompute_paid_until(db, subscription_id):
    db.execute(
        "UPDATE subscriptions s SET paid_until=(SELECT GREATEST(s.billing_start, max(i.period_end))"
        " FROM invoices i WHERE i.subscription_id=s.id AND i.kind='renewal' AND i.status='paid')"
        ' WHERE s.id=%s', (str(subscription_id),))


def last_period_end(db, subscription_id):
    return db.execute("SELECT max(period_end) AS e FROM invoices WHERE subscription_id=%s"
                      " AND kind='renewal'", (str(subscription_id),)).fetchone()['e']


def skip_past_periods(db, sub, today, since=None, actor_id=None):
    """Billing goes on with the current period: periods that ended while
    billing was off are not asked for afterwards. ``since``: the first day of a
    suspension not caused by payment; only periods that start in it are skipped."""
    start = core.next_period_start(sub['billing_start'], last_period_end(db, sub['id']))
    if start is None or (since and start < since):
        return
    current = core.current_period_start(start, sub['billing_period'] or 'monthly',
                                        sub['billing_anchor_day'], today)
    if current == start:
        return
    db.execute('UPDATE subscriptions SET billing_start=%s,updated_at=now() WHERE id=%s',
               (current, str(sub['id'])))
    recompute_paid_until(db, sub['id'])
    audit(db, actor_id, 'billing.period-skip', sub['id'],
          {'from': start.isoformat(), 'to': current.isoformat()})


def paid_sum(db, invoice_id):
    """Paid on the notice: payments minus their overpayment part minus refunds
    returned to the customer (SQL billing_invoice_paid, migration 069)."""
    return core.money(db.execute('SELECT billing_invoice_paid(%s) AS s',
                                 (str(invoice_id),)).fetchone()['s'])


def resume_if_settled(db, subscription_id, settings, today, actor_id=None):
    """Resume a billing suspension once no invoice is past the suspension day
    (or billing was turned off). Manual/traffic suspensions are untouched."""
    row = db.execute(
        "SELECT s.id FROM subscriptions s WHERE s.id=%s AND s.status='suspended'"
        " AND s.suspend_source='billing' AND (NOT s.billing_enabled OR NOT EXISTS ("
        "  SELECT 1 FROM invoices i LEFT JOIN billing_reseller_settings rbs ON rbs.reseller_id=i.seller_id"
        "  WHERE i.subscription_id=s.id AND i.status='unpaid' AND i.total>0"
        "  AND i.due_at + coalesce(rbs.suspend_days,%s) <= %s))",
        (str(subscription_id), (settings.get('panel') or settings)['suspend_days'], today)).fetchone()
    if not row or not resume_rows(db, subscription_id):
        return False
    audit(db, actor_id, 'billing.resume', subscription_id, {})
    return True


# -------------------------------------------------------------- the router
def install_billing(app, connect, authenticate, superadmin):
    def apply_suspension():
        return (getattr(app.state, 'suspend_apply', None) or default_suspend_apply)()

    def now_date():
        hook = getattr(app.state, 'billing_today', None)
        return hook() if hook else today_local()

    def invoice_scope(user, alias='i'):
        if user['role'] == 'superadmin' or user.get('legacy'):
            return 'TRUE', ()
        if user['role'] == 'reseller':
            # A reseller billing its own customers also sees its own drafts.
            return ('(%s.reseller_id=%%s OR %s.customer_id IN (SELECT id FROM users WHERE'
                    " reseller_id=%%s)) AND (%s.status<>'draft' OR %s.seller_id=%%s)"
                    % (alias, alias, alias, alias), (user['id'], user['id'], user['id']))
        return "%s.customer_id=%%s AND %s.status<>'draft'" % (alias, alias), (user['id'],)

    def load_sub(db, user, subscription_id, lock=False):
        if not UUID_RE.match(str(subscription_id)):
            raise HTTPException(404, 'Subscription not found')
        where, params = _scope(user, 'sub')
        row = db.execute(
            'SELECT sub.*,p.name AS plan_name,d.hostname AS primary_hostname,'
            ' u.username AS owner_username,u.reseller_id AS owner_reseller'
            ' FROM subscriptions sub LEFT JOIN service_plans p ON p.key=sub.plan_key'
            ' LEFT JOIN domains d ON d.id=sub.primary_domain_id'
            ' LEFT JOIN users u ON u.id=sub.owner_user_id'
            ' WHERE sub.id=%s AND (' + where + ')' + (' FOR UPDATE OF sub' if lock else ''),
            (str(subscription_id), *params)).fetchone()
        if not row or row['status'] == 'deleted':
            raise HTTPException(404, 'Subscription not found')
        return row

    INVOICE_SELECT = (
        'SELECT i.*,u.username AS customer_username,d.hostname AS primary_hostname,'
        ' billing_invoice_paid(i.id) AS paid_amount,'
        " coalesce((SELECT sum(p.amount) FROM payments p WHERE p.invoice_id=i.id AND p.method='credit'),0)"
        ' AS credit_applied,rbs.warn_days AS seller_warn_days,rbs.suspend_days AS seller_suspend_days'
        ' FROM invoices i LEFT JOIN users u ON u.id=i.customer_id'
        ' LEFT JOIN subscriptions sub ON sub.id=i.subscription_id'
        ' LEFT JOIN domains d ON d.id=sub.primary_domain_id'
        ' LEFT JOIN billing_reseller_settings rbs ON rbs.reseller_id=i.seller_id')

    def invoice_out(row, settings, today):
        paid = core.money(row.get('paid_amount') or 0)
        # A reseller-issued notice follows that reseller's warn/suspend days.
        warn_days = row.get('seller_warn_days')
        suspend_days = row.get('seller_suspend_days')
        suspend_days = settings['suspend_days'] if suspend_days is None else suspend_days
        warn_days = min(settings['warn_days'] if warn_days is None else warn_days, suspend_days)
        return {
            'id': str(row['id']), 'number': row['number'], 'kind': row['kind'],
            'subscription_id': str(row['subscription_id']) if row['subscription_id'] else None,
            'customer_id': row['customer_id'], 'reseller_id': row['reseller_id'],
            'customer_username': row.get('customer_username'),
            'primary_hostname': str(row['primary_hostname']) if row.get('primary_hostname') else None,
            'currency': row['currency'], 'subtotal': _m(row['subtotal']),
            'tax_name': row['tax_name'], 'tax_rate': _m(row['tax_rate']),
            'tax_amount': _m(row['tax_amount']), 'total': _m(row['total']),
            'paid_amount': _m(paid), 'balance': _m(max(core.money(row['total']) - paid, Decimal(0))),
            'status': row['status'],
            'state': core.invoice_state(row['status'], row['due_at'], today, warn_days, suspend_days),
            'seller_id': row.get('seller_id'),
            'credit_applied': _m(row.get('credit_applied') or 0),
            'period': row['period'], 'period_start': _iso(row['period_start']),
            'period_end': _iso(row['period_end']), 'issued_at': _iso(row['issued_at']),
            'due_at': _iso(row['due_at']), 'paid_at': _iso(row['paid_at']),
            'warned_at': _iso(row['warned_at']), 'cancelled_at': _iso(row['cancelled_at']),
            'notes': row['notes'], 'created_at': _iso(row['created_at']),
        }

    def load_invoice(db, user, invoice_id, lock=False):
        if not UUID_RE.match(str(invoice_id)):
            raise HTTPException(404, 'Invoice not found')
        where, params = invoice_scope(user)
        if lock:
            db.execute('SELECT id FROM invoices WHERE id=%s FOR UPDATE', (str(invoice_id),))
        row = db.execute(INVOICE_SELECT + ' WHERE i.id=%s AND (' + where + ')',
                         (str(invoice_id), *params)).fetchone()
        if not row:
            raise HTTPException(404, 'Invoice not found')
        return row

    def invoice_detail(db, row, settings, today):
        out = invoice_out(row, settings, today)
        out['lines'] = [{'description': line['description'], 'quantity': _m(line['quantity']),
                         'unit_price': _m(line['unit_price']), 'amount': _m(line['amount'])}
                        for line in db.execute('SELECT * FROM invoice_lines WHERE invoice_id=%s'
                                               ' ORDER BY position,id', (row['id'],)).fetchall()]
        out['payments'] = [{'id': str(p['id']), 'amount': _m(p['amount']), 'currency': p['currency'],
                            'method': p['method'],
                            'method_label': core.METHOD_LABELS.get(p['method'], p['method']),
                            'reference': p['reference'], 'note': p['note'],
                            'paid_at': _iso(p['paid_at']), 'recorded_by': p['recorded_by_name'],
                            # Overpayment part sent to the balance; what may still be refunded.
                            'credited': _m(p['credited']), 'refunded': _m(p['refunded']),
                            'refundable': _m(core.refundable(p['amount'], p['credited'], p['refunded'])
                                             if p['method'] != 'credit' else 0)}
                           for p in db.execute(
                               'SELECT p.*,u.username AS recorded_by_name,'
                               ' (SELECT coalesce(sum(r.amount),0) FROM payment_refunds r'
                               '  WHERE r.payment_id=p.id) AS refunded FROM payments p'
                               ' LEFT JOIN users u ON u.id=p.recorded_by WHERE p.invoice_id=%s'
                               ' ORDER BY p.paid_at,p.created_at', (row['id'],)).fetchall()]
        out['refunds'] = [{'id': str(r['id']), 'payment_id': str(r['payment_id']),
                           'amount': _m(r['amount']), 'currency': r['currency'],
                           'destination': r['destination'],
                           'destination_label': ledger.DESTINATION_LABELS.get(r['destination'], r['destination']),
                           'method': r['method'],
                           'method_label': core.METHOD_LABELS.get(r['method'], r['method']),
                           'reference': r['reference'], 'note': r['note'],
                           'refunded_at': _iso(r['refunded_at']), 'recorded_by': r['recorded_by_name']}
                          for r in db.execute(
                              'SELECT r.*,u.username AS recorded_by_name FROM payment_refunds r'
                              ' LEFT JOIN users u ON u.id=r.recorded_by WHERE r.invoice_id=%s'
                              ' ORDER BY r.refunded_at,r.created_at', (row['id'],)).fetchall()]
        out['seller'] = row['seller'] or {}
        out['buyer'] = row['buyer'] or {}
        return out

    def billing_view(db, sub, settings, today):
        # Reseller-billed subscription: the reseller's prices (no fallback).
        seller_id = billing_seller(db, sub['reseller_id'] or sub.get('owner_reseller'))
        currency = sub['billing_currency'] or settings['default_currency']
        period = sub['billing_period'] or 'monthly'
        base = plan_price(db, sub['plan_key'], currency, period, seller_id)
        price, source = core.effective_price(sub['billing_price'], base)
        tax_id, tax_name, tax_rate = tax_for(db, sub['billing_tax_rate_id'], settings)
        start = core.next_period_start(sub['billing_start'], last_period_end(db, sub['id']))
        addons, skipped = addon_lines(db, sub['id'], currency, period)
        addons_amount = core.money(sum((item['amount'] for item in addons), Decimal(0)))
        subtotal = core.money(price + addons_amount) if price is not None else None
        tax_value = core.tax_amount(subtotal, tax_rate) if price is not None else None
        return {
            'subscription_id': str(sub['id']), 'billing_enabled': bool(sub['billing_enabled']),
            'seller_id': seller_id, 'billed_by': 'reseller' if seller_id else 'panel',
            'status': sub['status'], 'suspend_source': sub.get('suspend_source'),
            'suspend_reason': sub.get('suspend_reason'),
            'plan_key': sub['plan_key'], 'plan_name': sub.get('plan_name'),
            'primary_hostname': str(sub['primary_hostname']) if sub.get('primary_hostname') else None,
            'currency': currency, 'period': period, 'currency_set': sub['billing_currency'],
            'period_set': sub['billing_period'],
            'plan_price': _m(base), 'price_override': _m(sub['billing_price']),
            'price': _m(price), 'price_source': source,
            'tax_rate_id': sub['billing_tax_rate_id'], 'effective_tax_rate_id': tax_id,
            'tax_name': tax_name, 'tax_rate': _m(tax_rate), 'tax_amount': _m(tax_value),
            'total': _m(subtotal + tax_value) if price is not None else None,
            # Add-on packages (migration 067): monthly price x quantity (x12 for
            # yearly); only add-ons priced in the subscription's currency are billed.
            'addons': [{**item, 'unit_price': _m(item['unit_price']), 'amount': _m(item['amount'])}
                       for item in addons],
            'addons_amount': _m(addons_amount), 'addons_skipped': skipped,
            'subtotal': _m(subtotal),
            'first_due_date': _iso(sub['billing_start']), 'paid_until': _iso(sub['paid_until']),
            'next_period_start': _iso(start),
            'next_period_end': _iso(core.add_period(start, period, sub['billing_anchor_day'])) if start else None,
            'next_invoice_date': _iso(core.issue_date(start, settings['issue_days_before'])) if start else None,
        }

    def summary_totals(rows, today):
        out = {}
        for row in rows:
            if row['status'] != 'unpaid':
                continue
            entry = out.setdefault(row['currency'], {'currency': row['currency'], 'unpaid': Decimal(0),
                                                     'overdue': Decimal(0), 'count': 0,
                                                     'overdue_count': 0})
            balance = core.money(row['total']) - core.money(row['paid_amount'] or 0)
            entry['unpaid'] += balance
            entry['count'] += 1
            if core.is_overdue(row['status'], row['due_at'], today):
                entry['overdue'] += balance
                entry['overdue_count'] += 1
        return [{**value, 'unpaid': _m(value['unpaid']), 'overdue': _m(value['overdue'])}
                for value in sorted(out.values(), key=lambda v: v['currency'])]

    # -------------------------------------------------------- the loop body
    def issue_renewal(subscription_id, today, actor_id=None, force=False):
        """Issue the next renewal invoice of one subscription in its own
        transaction. Returns (invoice row | None, reason)."""
        with connect() as db:
            serialize(db)
            settings = load_settings(db)
            sub = db.execute(
                'SELECT sub.*,p.name AS plan_name,d.hostname AS primary_hostname,'
                ' u.reseller_id AS owner_reseller FROM subscriptions sub'
                ' LEFT JOIN service_plans p ON p.key=sub.plan_key'
                ' LEFT JOIN domains d ON d.id=sub.primary_domain_id'
                ' LEFT JOIN users u ON u.id=sub.owner_user_id WHERE sub.id=%s FOR UPDATE OF sub',
                (str(subscription_id),)).fetchone()
            if not sub or not sub['billing_enabled'] or sub['status'] == 'deleted':
                return None, 'disabled'
            if sub['status'] != 'active' and not force:
                return None, 'inactive'
            view = billing_view(db, sub, settings, today)
            start = date.fromisoformat(view['next_period_start']) if view['next_period_start'] else None
            if start is None:
                return None, 'no-start'
            if not force and not core.should_issue(start, today, settings['issue_days_before']):
                return None, 'not-yet'
            if view['price'] is None:
                return None, 'no-price'
            end = core.add_period(start, view['period'], sub['billing_anchor_day'])
            lines = [(core.renewal_description(sub.get('plan_name') or sub['plan_key'],
                                               view['primary_hostname'], view['period'], start, end),
                      Decimal(1), Decimal(view['price']))]
            for item in addon_lines(db, sub['id'], view['currency'], view['period'])[0]:
                lines.append((item['description'], Decimal(item['quantity']), item['unit_price']))
            try:
                with db.transaction():
                    invoice = create_invoice(
                        db, seller_settings(db, settings, view['seller_id']), today, kind='renewal',
                        customer_id=sub['owner_user_id'],
                        reseller_id=sub['reseller_id'] or sub.get('owner_reseller'),
                        currency=view['currency'], tax=tax_for(db, sub['billing_tax_rate_id'], settings),
                        lines=lines, due_at=max(start, today), subscription_id=sub['id'],
                        period=view['period'], period_start=start, period_end=end, actor_id=actor_id)
            except UniqueViolation as exc:
                if exc.diag.constraint_name != 'invoices_one_renewal':
                    raise
                return None, 'exists'
            return invoice, 'issued'

    def record_issue_failure(subscription_id, error):
        """One subscription's failure: log + at most one event a day."""
        log.error('renewal notice failed for %s: %s', subscription_id, error, exc_info=error)
        try:
            with connect() as db:
                if not db.execute("SELECT 1 FROM subscription_events WHERE subscription_id=%s"
                                  " AND event='billing.issue-failed'"
                                  " AND created_at > now()-interval '1 day' LIMIT 1",
                                  (str(subscription_id),)).fetchone():
                    audit(db, None, 'billing.issue-failed', subscription_id,
                          {'error': error.__class__.__name__})
        except Exception:  # noqa: BLE001 - the log line above stays
            log.warning('issue failure could not be recorded', exc_info=True)

    def run_billing(today=None):
        today = today or now_date()
        result = {'today': today.isoformat(), 'issued': [], 'warned': [], 'suspended': [],
                  'resumed': [], 'skipped': {}, 'failed': {}}
        changed = False
        with connect() as db:
            serialize(db)
            settings = load_settings(db)
            # Notices with nothing to pay that were left unpaid by older versions.
            for row in db.execute("SELECT * FROM invoices WHERE status='unpaid' AND total=0"
                                  ' ORDER BY due_at,number').fetchall():
                if settle_if_paid(db, row, settings, today)[1]:
                    result['resumed'].append(str(row['subscription_id']))
                    changed = True
            # Suspended for another reason than payment, nothing past its
            # suspension day: months without service are not billed on resume.
            for row in db.execute(
                    'SELECT s.*,(s.suspended_at AT TIME ZONE %s)::date AS since FROM subscriptions s'
                    " WHERE s.billing_enabled AND s.status='suspended'"
                    " AND s.suspend_source IS DISTINCT FROM 'billing' AND s.suspended_at IS NOT NULL"
                    ' AND NOT EXISTS (SELECT 1 FROM invoices i LEFT JOIN billing_reseller_settings rbs'
                    '  ON rbs.reseller_id=i.seller_id'
                    "  WHERE i.subscription_id=s.id AND i.status='unpaid' AND i.total>0"
                    '  AND i.due_at + coalesce(rbs.suspend_days,%s) <= %s) FOR UPDATE OF s',
                    (ledger.TZ, settings['suspend_days'], today)).fetchall():
                skip_past_periods(db, row, today, since=row['since'])
        with connect() as db:
            candidates = [row['id'] for row in db.execute(
                "SELECT id FROM subscriptions WHERE billing_enabled AND status='active'"
                ' AND billing_start IS NOT NULL ORDER BY created_at').fetchall()]
        for subscription_id in candidates:
            for _ in range(MAX_CATCH_UP):
                try:
                    invoice, reason = issue_renewal(subscription_id, today)
                except Exception as exc:  # noqa: BLE001 - the others still get their notice
                    result['failed'][str(subscription_id)] = exc.__class__.__name__
                    record_issue_failure(subscription_id, exc)
                    break
                if not invoice:
                    if reason not in ('not-yet', 'inactive', 'disabled'):
                        result['skipped'][str(subscription_id)] = reason
                    break
                result['issued'].append(invoice['number'])
        with connect() as db:
            serialize(db)
            settings = load_settings(db)
            for row in db.execute(
                    "SELECT i.id,i.number,i.subscription_id,i.due_at,"
                    ' coalesce(rbs.suspend_days,%s) AS suspend_days FROM invoices i'
                    ' LEFT JOIN subscriptions s ON s.id=i.subscription_id'
                    ' LEFT JOIN billing_reseller_settings rbs ON rbs.reseller_id=i.seller_id'
                    " WHERE i.status='unpaid' AND i.warned_at IS NULL"
                    ' AND i.due_at + least(coalesce(rbs.warn_days,%s),coalesce(rbs.suspend_days,%s)) <= %s'
                    " AND (i.subscription_id IS NULL OR (s.billing_enabled AND s.status<>'deleted'))",
                    (settings['suspend_days'], settings['warn_days'], settings['suspend_days'],
                     today)).fetchall():
                if db.execute('UPDATE invoices SET warned_at=now(),updated_at=now()'
                              ' WHERE id=%s AND warned_at IS NULL RETURNING id',
                              (row['id'],)).fetchone():
                    audit(db, None, 'billing.invoice-warn', row['subscription_id'],
                          {'invoice_id': str(row['id']), 'number': row['number'],
                           'due_at': row['due_at'].isoformat()})
                    result['warned'].append(row['number'])
                    notify.invoice_overdue(db, row['id'], row['suspend_days'])
            for row in db.execute(
                    "SELECT DISTINCT ON (s.id) s.id AS subscription_id,i.id,i.number"
                    ' FROM invoices i JOIN subscriptions s ON s.id=i.subscription_id'
                    ' LEFT JOIN billing_reseller_settings rbs ON rbs.reseller_id=i.seller_id'
                    " WHERE i.status='unpaid' AND i.total>0"
                    ' AND i.due_at + coalesce(rbs.suspend_days,%s) <= %s'
                    ' AND s.billing_enabled'
                    " AND s.status='active' ORDER BY s.id,i.due_at,i.number",
                    (settings['suspend_days'], today)).fetchall():
                if suspend_rows(db, row['subscription_id'], 'billing',
                                ('Ödenmemiş ödeme bildirimi: ' + row['number'])[:200]):
                    audit(db, None, 'billing.suspend', row['subscription_id'],
                          {'invoice_id': str(row['id']), 'number': row['number']})
                    result['suspended'].append(str(row['subscription_id']))
                    changed = True
            for row in db.execute("SELECT id FROM subscriptions WHERE status='suspended'"
                                  " AND suspend_source='billing'").fetchall():
                if resume_if_settled(db, row['id'], settings, today):
                    result['resumed'].append(str(row['id']))
                    changed = True
            # Admin alert for long billing suspensions (never deletes anything).
            result['long_suspended'] = ledger.long_suspension_alerts(
                db, today, settings.get('long_suspension_days') or 0)
            ledger.issue_failure_alerts(db, result['failed'])
        if changed:
            result['web_enforced'] = apply_suspension()
        return result

    app.state.billing_run = run_billing
    app.state.billing_issue = issue_renewal

    # Credit balance, refunds, proration hook, reports, reseller billing
    # (billing_ledger.py, migration 069).
    ledger.install(app, connect, authenticate, superadmin, SimpleNamespace(
        UUID_RE=UUID_RE, INVOICE_SELECT=INVOICE_SELECT, STATUS_LABELS=STATUS_LABELS,
        now_date=now_date, invoice_scope=invoice_scope, load_invoice=load_invoice,
        invoice_out=invoice_out, invoice_detail=invoice_detail, load_settings=load_settings,
        audit=audit, can_bill=can_bill, require_biller=require_biller, billing_seller=billing_seller,
        seller_settings=seller_settings, reseller_settings_row=reseller_settings_row,
        plan_price=plan_price, tax_for=tax_for, create_invoice=create_invoice,
        require_currency=require_currency, currency_out=currency_out, currency_rows=currency_rows,
        unsettle_if_short=unsettle_if_short))

    def billing_loop():
        while True:
            time.sleep(LOOP_SECONDS)
            try:
                run_billing()
            except Exception:  # noqa: BLE001 - retried on the next tick
                log.warning('billing check failed', exc_info=True)

    if os.environ.get('CONTROL_BILLING_CHECK', 'thread') == 'thread':
        threading.Thread(target=billing_loop, name='billing-check', daemon=True).start()

    # ------------------------------------------------------------ settings
    @app.get('/billing/settings')
    def get_settings(user=Depends(authenticate)):
        superadmin(user)
        with connect() as db:
            settings = load_settings(db)
            return {'settings': settings_out(settings),
                    'currencies': [currency_out(r) for r in currency_rows(db)],
                    'tax_rates': [tax_out(r) for r in db.execute(
                        'SELECT * FROM billing_tax_rates ORDER BY rate DESC,id').fetchall()],
                    'payment_methods': core.PAYMENT_METHODS}

    @app.put('/billing/settings')
    def put_settings(body: SettingsIn, user=Depends(authenticate)):
        superadmin(user)
        if body.warn_days > body.suspend_days:
            raise HTTPException(422, 'Uyarı günü askıya alma gününden büyük olamaz')
        with connect() as db:
            serialize(db)
            require_currency(db, body.default_currency)
            if body.default_tax_rate_id is not None and not db.execute(
                    'SELECT 1 FROM billing_tax_rates WHERE id=%s AND active',
                    (body.default_tax_rate_id,)).fetchone():
                raise HTTPException(422, 'Vergi oranı bulunamadı')
            if db.execute('SELECT 1 FROM billing_reseller_settings WHERE invoice_prefix=%s',
                          (body.invoice_prefix,)).fetchone():
                raise HTTPException(409, 'Bu önek bir bayinin ödeme bildirimlerinde kullanılıyor')
            data = body.model_dump()
            row = db.execute(
                'UPDATE billing_settings SET ' + ','.join(k + '=%s' for k in data) +
                ',updated_at=now() WHERE id=1 RETURNING *', tuple(data.values())).fetchone()
            if body.default_tax_rate_id is not None:
                set_default_tax(db, body.default_tax_rate_id)
            audit(db, user.get('id'), 'billing.settings', None,
                  {k: v for k, v in data.items() if k in ('invoice_prefix', 'issue_days_before',
                                                          'warn_days', 'suspend_days',
                                                          'default_currency',
                                                          'long_suspension_days')})
            return {'settings': settings_out(row)}

    # ---------------------------------------------------------- currencies
    @app.get('/billing/currencies')
    def list_currencies(user=Depends(authenticate)):
        with connect() as db:
            return {'currencies': [currency_out(r) for r in currency_rows(
                db, enabled_only=user['role'] != 'superadmin')],
                'default': load_settings(db)['default_currency']}

    @app.post('/billing/currencies', status_code=201)
    def add_currency(body: CurrencyIn, user=Depends(authenticate)):
        superadmin(user)
        with connect() as db:
            serialize(db)
            try:
                row = db.execute('INSERT INTO billing_currencies(code,name,symbol,enabled)'
                                 ' VALUES(%s,%s,%s,%s) RETURNING *',
                                 (body.code, body.name, body.symbol, body.enabled)).fetchone()
            except UniqueViolation:
                raise HTTPException(409, 'Para birimi zaten var') from None
            audit(db, user.get('id'), 'billing.currency', None, {'code': body.code, 'action': 'add'})
            return currency_out(row)

    @app.patch('/billing/currencies/{code}')
    def patch_currency(code: str, body: CurrencyPatch, user=Depends(authenticate)):
        superadmin(user)
        with connect() as db:
            serialize(db)
            current = db.execute('SELECT * FROM billing_currencies WHERE code=%s', (code,)).fetchone()
            if not current:
                raise HTTPException(404, 'Para birimi bulunamadı')
            data = body.model_dump(exclude_unset=True)
            if data.get('enabled') is False and load_settings(db)['default_currency'] == code:
                raise HTTPException(409, 'Varsayılan para birimi kapatılamaz')
            if data:
                current = db.execute(
                    'UPDATE billing_currencies SET ' + ','.join(k + '=%s' for k in data) +
                    ',updated_at=now() WHERE code=%s RETURNING *', (*data.values(), code)).fetchone()
                audit(db, user.get('id'), 'billing.currency', None, {'code': code, **data})
            return currency_out(current)

    # ----------------------------------------------------------- tax rates
    @app.get('/billing/tax-rates')
    def list_tax_rates(user=Depends(authenticate)):
        with connect() as db:
            return {'tax_rates': [tax_out(r) for r in db.execute(
                'SELECT * FROM billing_tax_rates ORDER BY rate DESC,id').fetchall()]}

    def set_default_tax(db, tax_id):
        # Two statements: the partial unique index is checked row by row.
        db.execute('UPDATE billing_tax_rates SET is_default=false WHERE is_default AND id<>%s', (tax_id,))
        db.execute('UPDATE billing_tax_rates SET is_default=true WHERE id=%s', (tax_id,))
        db.execute('UPDATE billing_settings SET default_tax_rate_id=%s,updated_at=now() WHERE id=1',
                   (tax_id,))

    @app.post('/billing/tax-rates', status_code=201)
    def add_tax_rate(body: TaxRateIn, user=Depends(authenticate)):
        superadmin(user)
        if body.is_default and not body.active:
            raise HTTPException(422, 'Varsayılan oran etkin olmalı')
        with connect() as db:
            serialize(db)
            if body.is_default:
                db.execute('UPDATE billing_tax_rates SET is_default=false WHERE is_default')
            row = db.execute('INSERT INTO billing_tax_rates(name,rate,is_default,active)'
                             ' VALUES(%s,%s,%s,%s) RETURNING *',
                             (body.name, core.money(body.rate), body.is_default, body.active)).fetchone()
            if body.is_default:
                set_default_tax(db, row['id'])
            audit(db, user.get('id'), 'billing.tax-rate', None,
                  {'id': row['id'], 'name': body.name, 'rate': str(body.rate), 'action': 'add'})
            return tax_out(row)

    @app.patch('/billing/tax-rates/{tax_id}')
    def patch_tax_rate(tax_id: int, body: TaxRatePatch, user=Depends(authenticate)):
        superadmin(user)
        with connect() as db:
            serialize(db)
            current = db.execute('SELECT * FROM billing_tax_rates WHERE id=%s', (tax_id,)).fetchone()
            if not current:
                raise HTTPException(404, 'Vergi oranı bulunamadı')
            data = body.model_dump(exclude_unset=True)
            if data.get('is_default') is False and current['is_default']:
                raise HTTPException(409, 'Başka bir oranı varsayılan yaparak değiştirin')
            if data.get('active') is False and (current['is_default'] or data.get('is_default')):
                raise HTTPException(409, 'Varsayılan oran pasifleştirilemez')
            if data.get('is_default'):
                db.execute('UPDATE billing_tax_rates SET is_default=false WHERE is_default AND id<>%s',
                           (tax_id,))
            if 'rate' in data:
                data['rate'] = core.money(data['rate'])
            if data:
                current = db.execute(
                    'UPDATE billing_tax_rates SET ' + ','.join(k + '=%s' for k in data) +
                    ' WHERE id=%s RETURNING *', (*data.values(), tax_id)).fetchone()
            if data.get('is_default'):
                set_default_tax(db, tax_id)
            audit(db, user.get('id'), 'billing.tax-rate', None, {'id': tax_id, **data})
            return tax_out(current)

    @app.delete('/billing/tax-rates/{tax_id}', status_code=204)
    def delete_tax_rate(tax_id: int, user=Depends(authenticate)):
        superadmin(user)
        with connect() as db:
            serialize(db)
            current = db.execute('SELECT * FROM billing_tax_rates WHERE id=%s', (tax_id,)).fetchone()
            if not current:
                raise HTTPException(404, 'Vergi oranı bulunamadı')
            if current['is_default']:
                raise HTTPException(409, 'Varsayılan oran silinemez')
            # Issued invoices keep their own name/rate snapshot.
            db.execute('DELETE FROM billing_tax_rates WHERE id=%s', (tax_id,))
            audit(db, user.get('id'), 'billing.tax-rate', None, {'id': tax_id, 'action': 'delete'})

    # ---------------------------------------------------------- plan prices
    @app.get('/billing/plan-prices')
    def list_plan_prices(plan_key: str | None = Query(default=None, max_length=41),
                         user=Depends(authenticate)):
        if user['role'] not in ('superadmin', 'reseller'):
            raise HTTPException(403, 'Plan prices require an administrator or reseller')
        with connect() as db:
            rows = db.execute('SELECT * FROM billing_plan_prices WHERE (%s::text IS NULL OR plan_key=%s)'
                              ' ORDER BY plan_key,currency,period', (plan_key, plan_key)).fetchall()
            return {'prices': [{'plan_key': r['plan_key'], 'currency': r['currency'],
                                'period': r['period'], 'amount': _m(r['amount'])} for r in rows],
                    'currencies': [currency_out(r) for r in currency_rows(db, enabled_only=True)]}

    @app.put('/billing/plan-prices/{plan_key}')
    def put_plan_prices(plan_key: str, body: PlanPricesIn, user=Depends(authenticate)):
        superadmin(user)
        with connect() as db:
            serialize(db)
            if not db.execute('SELECT 1 FROM service_plans WHERE key=%s', (plan_key,)).fetchone():
                raise HTTPException(404, 'Plan not found')
            for price in body.prices:
                if price.amount is None:
                    db.execute('DELETE FROM billing_plan_prices WHERE plan_key=%s AND currency=%s'
                               ' AND period=%s', (plan_key, price.currency, price.period))
                    continue
                if not db.execute('SELECT 1 FROM billing_currencies WHERE code=%s',
                                  (price.currency,)).fetchone():
                    raise HTTPException(422, 'Bilinmeyen para birimi: ' + price.currency)
                db.execute('INSERT INTO billing_plan_prices(plan_key,currency,period,amount)'
                           ' VALUES(%s,%s,%s,%s) ON CONFLICT (plan_key,currency,period)'
                           ' DO UPDATE SET amount=EXCLUDED.amount,updated_at=now()',
                           (plan_key, price.currency, price.period, core.money(price.amount)))
            audit(db, user.get('id'), 'billing.plan-prices', None,
                  {'plan_key': plan_key, 'prices': [p.model_dump(mode='json') for p in body.prices][:20]})
            rows = db.execute('SELECT * FROM billing_plan_prices WHERE plan_key=%s'
                              ' ORDER BY currency,period', (plan_key,)).fetchall()
        return {'prices': [{'plan_key': r['plan_key'], 'currency': r['currency'],
                            'period': r['period'], 'amount': _m(r['amount'])} for r in rows]}

    # ------------------------------------------------- subscription billing
    @app.get('/billing/subscriptions/{subscription_id}')
    def get_subscription_billing(subscription_id: str, user=Depends(authenticate)):
        today = now_date()
        with connect() as db:
            sub = load_sub(db, user, subscription_id)
            settings = load_settings(db)
            out = billing_view(db, sub, settings, today)
            where, params = invoice_scope(user)
            rows = db.execute(INVOICE_SELECT + ' WHERE i.subscription_id=%s AND (' + where + ')'
                              ' ORDER BY i.created_at DESC LIMIT 50',
                              (str(sub['id']), *params)).fetchall()
            out['invoices'] = [invoice_out(r, settings, today) for r in rows]
            out['totals'] = summary_totals(rows, today)
            seller = seller_settings(db, settings, out['seller_id'])
            out['settings'] = {'issue_days_before': settings['issue_days_before'],
                               'warn_days': seller['warn_days'],
                               'suspend_days': seller['suspend_days']}
            # Customer balance per currency (billing_ledger) and whether the
            # caller may change billing here (superadmin, or the billing reseller).
            out['credit'] = ledger.balances(db, sub['owner_user_id'])
            out['customer_id'] = sub['owner_user_id']
            out['can_bill'] = can_bill(db, user, out['seller_id'])
            return out

    @app.patch('/billing/subscriptions/{subscription_id}')
    def patch_subscription_billing(subscription_id: str, body: SubscriptionBillingPatch,
                                   user=Depends(authenticate)):
        require_staff(user)
        fields = body.model_fields_set
        today = now_date()
        with connect() as db:
            serialize(db)
            sub = load_sub(db, user, subscription_id, lock=True)
            require_biller(db, user, billing_seller(db, sub['reseller_id'] or sub.get('owner_reseller')))
            settings = load_settings(db)
            updates = {}
            if 'currency' in fields:
                if body.currency is not None:
                    require_currency(db, body.currency)
                updates['billing_currency'] = body.currency
            if 'period' in fields:
                updates['billing_period'] = body.period
            if 'price_override' in fields:
                updates['billing_price'] = (core.money(body.price_override)
                                            if body.price_override is not None else None)
            if 'tax_rate_id' in fields:
                if body.tax_rate_id is not None and not db.execute(
                        'SELECT 1 FROM billing_tax_rates WHERE id=%s AND active',
                        (body.tax_rate_id,)).fetchone():
                    raise HTTPException(422, 'Vergi oranı bulunamadı')
                updates['billing_tax_rate_id'] = body.tax_rate_id
            # The form always sends the date; the same date changes nothing (the
            # anchor day may differ from it, e.g. 31 with a period starting Feb 28).
            if body.first_due_date is not None and body.first_due_date != sub['billing_start']:
                billed_to = last_period_end(db, sub['id'])
                if billed_to and body.first_due_date < billed_to:
                    # Moving only the anchor would make the next period longer
                    # or shorter than the price it is billed at.
                    raise HTTPException(422, 'Bildirimi oluşturulmuş dönem %s tarihinde bitiyor;'
                                             ' ilk vade tarihi bundan önce olamaz'
                                             % billed_to.strftime('%d.%m.%Y'))
                updates['billing_start'] = body.first_due_date
                updates['billing_anchor_day'] = body.first_due_date.day
            if 'billing_enabled' in fields and body.billing_enabled is not None:
                updates['billing_enabled'] = body.billing_enabled
                if body.billing_enabled:
                    if not (updates.get('billing_start') or sub['billing_start']):
                        raise HTTPException(422, 'Ödeme takibini açmak için ilk vade tarihi gerekli')
                    updates.setdefault('billing_currency', sub['billing_currency']
                                       or settings['default_currency'])
                    updates.setdefault('billing_period', sub['billing_period'] or 'monthly')
                    require_currency(db, updates['billing_currency'])
            if updates:
                db.execute('UPDATE subscriptions SET ' + ','.join(k + '=%s' for k in updates) +
                           ',updated_at=now() WHERE id=%s', (*updates.values(), str(sub['id'])))
                recompute_paid_until(db, sub['id'])
                audit(db, user.get('id'), 'billing.subscription', sub['id'],
                      {k: (str(v) if v is not None else None) for k, v in updates.items()})
                if updates.get('billing_enabled') and not sub['billing_enabled'] \
                        and 'billing_start' not in updates:
                    skip_past_periods(db, load_sub(db, user, subscription_id), today,
                                      actor_id=user.get('id'))
            resumed = resume_if_settled(db, sub['id'], settings, today, user.get('id'))
            sub = load_sub(db, user, subscription_id)
            out = billing_view(db, sub, settings, today)
        if resumed:
            out['resumed'] = True
            out['web_enforced'] = apply_suspension()
        return out

    @app.post('/billing/subscriptions/{subscription_id}/invoice', status_code=201)
    def issue_now(subscription_id: str, user=Depends(authenticate)):
        require_staff(user)
        today = now_date()
        with connect() as db:
            sub = load_sub(db, user, subscription_id)
            require_biller(db, user, billing_seller(db, sub['reseller_id'] or sub.get('owner_reseller')))
        invoice, reason = issue_renewal(subscription_id, today, actor_id=user.get('id'), force=True)
        if not invoice:
            messages = {'disabled': 'Bu abonelikte ödeme takibi kapalı',
                        'no-start': 'İlk vade tarihi tanımlı değil',
                        'no-price': 'Plan için bu para birimi ve dönemde fiyat yok; fiyat girin',
                        'exists': 'Bu dönemin ödeme bildirimi zaten oluşturulmuş'}
            raise HTTPException(409, messages.get(reason, 'Ödeme bildirimi oluşturulamadı'))
        with connect() as db:
            settings = load_settings(db)
            out = invoice_detail(db, load_invoice(db, user, invoice['id']), settings, today)
        if (invoice.get('credit_applied') or {}).get('resumed'):
            out['web_enforced'] = apply_suspension()
        return out

    # ------------------------------------------------------------ invoices
    @app.get('/billing/invoices')
    def list_invoices(status: str | None = Query(default=None, max_length=16),
                      customer: str | None = Query(default=None, max_length=64),
                      subscription: str | None = Query(default=None, max_length=36),
                      q: str | None = Query(default=None, max_length=64),
                      page: int = Query(default=1, ge=1),
                      page_size: int = Query(default=25, ge=1, le=100),
                      sort: str | None = Query(default=None, max_length=16),
                      direction: str | None = Query(default=None, alias='dir', max_length=4),
                      user=Depends(authenticate)):
        today = now_date()
        try:
            order = core.sort_clause(sort, direction)  # whitelist + stable tiebreak
        except ValueError:
            raise HTTPException(422, 'Geçersiz sıralama') from None
        where, params = invoice_scope(user)
        clauses, values = [where], list(params)
        if status:
            if status == 'overdue':
                clauses.append("i.status='unpaid' AND i.due_at < %s")
                values.append(today)
            elif status in INVOICE_STATUSES:
                clauses.append('i.status=%s')
                values.append(status)
            else:
                raise HTTPException(422, 'Bilinmeyen bildirim durumu')
        if customer:
            clauses.append('i.customer_id=%s')
            values.append(customer)
        if subscription:
            if not UUID_RE.match(subscription):
                raise HTTPException(422, 'Geçersiz abonelik')
            clauses.append('i.subscription_id=%s')
            values.append(subscription)
        if q:
            clauses.append('(i.number ILIKE %s OR u.username ILIKE %s OR d.hostname::text ILIKE %s)')
            values.extend(['%' + q + '%'] * 3)
        where_sql = ' AND '.join('(' + c + ')' for c in clauses)
        with connect() as db:
            settings = load_settings(db)
            total = db.execute('SELECT count(*)::int AS n FROM (' + INVOICE_SELECT + ' WHERE ' +
                               where_sql + ') x', values).fetchone()['n']
            rows = db.execute(INVOICE_SELECT + ' WHERE ' + where_sql +
                              ' ORDER BY ' + order + ' LIMIT %s OFFSET %s',
                              (*values, page_size, (page - 1) * page_size)).fetchall()
            scope_rows = db.execute(INVOICE_SELECT + " WHERE i.status='unpaid' AND (" + where + ')',
                                    params).fetchall()
            return {'invoices': [invoice_out(r, settings, today) for r in rows],
                    'totals': summary_totals(scope_rows, today),
                    'page': page, 'page_size': page_size, 'total': total,
                    'pages': max(1, (total + page_size - 1) // page_size)}

    @app.post('/billing/invoices', status_code=201)
    def create_manual_invoice(body: InvoiceIn, user=Depends(authenticate)):
        require_staff(user)
        today = now_date()
        with connect() as db:
            serialize(db)
            settings = load_settings(db)
            sub = None
            customer_id, reseller_id = body.customer_id, None
            if body.subscription_id:
                sub = load_sub(db, user, body.subscription_id)
                customer_id = sub['owner_user_id']
                reseller_id = sub['reseller_id'] or sub.get('owner_reseller')
            elif customer_id:
                owner = db.execute("SELECT id,reseller_id FROM users WHERE id=%s AND role='customer'"
                                   ' AND deleted_at IS NULL', (customer_id,)).fetchone()
                if not owner:
                    raise HTTPException(422, 'Müşteri bulunamadı')
                reseller_id = owner['reseller_id']
            else:
                raise HTTPException(422, 'Abonelik veya müşteri seçin')
            seller_id = billing_seller(db, reseller_id)
            require_biller(db, user, seller_id)
            currency = body.currency or (sub and sub['billing_currency']) or settings['default_currency']
            require_currency(db, currency)
            tax_id = body.tax_rate_id if body.tax_rate_id is not None else (sub and sub['billing_tax_rate_id'])
            if body.tax_rate_id is not None and not db.execute(
                    'SELECT 1 FROM billing_tax_rates WHERE id=%s', (body.tax_rate_id,)).fetchone():
                raise HTTPException(422, 'Vergi oranı bulunamadı')
            invoice = create_invoice(
                db, seller_settings(db, settings, seller_id), today, kind='manual',
                customer_id=customer_id, reseller_id=reseller_id,
                currency=currency, tax=tax_for(db, tax_id, settings),
                lines=[(line.description, line.quantity, line.unit_price) for line in body.lines],
                due_at=body.due_at or today, subscription_id=sub['id'] if sub else None,
                notes=body.notes, actor_id=user.get('id'), issue=body.issue)
            out = invoice_detail(db, load_invoice(db, user, invoice['id']), settings, today)
        if (invoice.get('credit_applied') or {}).get('resumed'):
            out['web_enforced'] = apply_suspension()
        return out

    @app.get('/billing/invoices/{invoice_id}')
    def get_invoice(invoice_id: str, user=Depends(authenticate)):
        today = now_date()
        with connect() as db:
            settings = load_settings(db)
            return invoice_detail(db, load_invoice(db, user, invoice_id), settings, today)

    @app.patch('/billing/invoices/{invoice_id}')
    def patch_invoice(invoice_id: str, body: InvoicePatch, user=Depends(authenticate)):
        require_staff(user)
        today = now_date()
        resumed = False
        with connect() as db:
            serialize(db)
            settings = load_settings(db)
            row = load_invoice(db, user, invoice_id, lock=True)
            require_biller(db, user, row['seller_id'])
            if row['status'] not in ('draft', 'unpaid'):
                raise HTTPException(409, 'Yalnız taslak veya ödenmemiş bildirim değiştirilebilir')
            data = body.model_dump(exclude_unset=True)
            if data.get('due_at') is None:
                data.pop('due_at', None)
            if data.get('notes') is None:
                data.pop('notes', None)
            if data:
                extra = ''
                warn_days = seller_settings(db, settings, row['seller_id'])['warn_days']
                if 'due_at' in data and core.warn_date(data['due_at'], warn_days) > today:
                    extra = ',warned_at=NULL'
                db.execute('UPDATE invoices SET ' + ','.join(k + '=%s' for k in data) + extra +
                           ',updated_at=now() WHERE id=%s', (*data.values(), str(row['id'])))
                audit(db, user.get('id'), 'billing.invoice-update', row['subscription_id'],
                      {'invoice_id': str(row['id']), 'number': row['number'],
                       **{k: str(v) for k, v in data.items() if k == 'due_at'}})
                if row['subscription_id']:
                    resumed = resume_if_settled(db, row['subscription_id'], settings, today,
                                                user.get('id'))
            out = invoice_detail(db, load_invoice(db, user, invoice_id), settings, today)
        if resumed:
            out['web_enforced'] = apply_suspension()
        return out

    @app.post('/billing/invoices/{invoice_id}/issue')
    def issue_draft(invoice_id: str, user=Depends(authenticate)):
        require_staff(user)
        today = now_date()
        with connect() as db:
            serialize(db)
            settings = load_settings(db)
            row = load_invoice(db, user, invoice_id, lock=True)
            require_biller(db, user, row['seller_id'])
            if row['status'] != 'draft':
                raise HTTPException(409, 'Bildirim taslak değil')
            # A draft of a reseller that no longer bills is issued by the panel.
            seller = seller_settings(db, settings, billing_seller(db, row['seller_id']))
            number = allocate_number(db, seller['invoice_prefix'], today.year, seller['seller_id'])
            db.execute("UPDATE invoices SET status='unpaid',number=%s,issued_at=now(),"
                       'due_at=GREATEST(coalesce(due_at,%s),%s),seller=%s,seller_id=%s,updated_at=now()'
                       ' WHERE id=%s',
                       (number, today, today, json.dumps(seller_snapshot(seller)), seller['seller_id'],
                        str(row['id'])))
            audit(db, user.get('id'), 'billing.invoice-issue', row['subscription_id'],
                  {'invoice_id': str(row['id']), 'number': number})
            issued = db.execute('SELECT * FROM invoices WHERE id=%s', (str(row['id']),)).fetchone()
            credit = apply_balance(db, issued, seller, today, user.get('id'))
            notify.invoice_issued(db, row['id'])
            out = invoice_detail(db, load_invoice(db, user, invoice_id), settings, today)
        if credit.get('resumed'):
            out['web_enforced'] = apply_suspension()
        return out

    @app.delete('/billing/invoices/{invoice_id}', status_code=204)
    def delete_draft(invoice_id: str, user=Depends(authenticate)):
        require_staff(user)
        with connect() as db:
            serialize(db)
            row = load_invoice(db, user, invoice_id, lock=True)
            require_biller(db, user, row['seller_id'])
            if row['status'] != 'draft':
                raise HTTPException(409, 'Yalnız taslak bildirim silinebilir; oluşturulmuş bildirimi iptal edin')
            db.execute('DELETE FROM invoices WHERE id=%s', (str(row['id']),))
            audit(db, user.get('id'), 'billing.invoice-delete', row['subscription_id'],
                  {'invoice_id': str(row['id'])})

    @app.post('/billing/invoices/{invoice_id}/cancel')
    def cancel_invoice(invoice_id: str, user=Depends(authenticate)):
        require_staff(user)
        today = now_date()
        resumed = False
        with connect() as db:
            serialize(db)
            settings = load_settings(db)
            row = load_invoice(db, user, invoice_id, lock=True)
            require_biller(db, user, row['seller_id'])
            if row['status'] != 'unpaid':
                raise HTTPException(409, 'Yalnız ödenmemiş bildirim iptal edilebilir')
            if paid_sum(db, row['id']) > 0:
                raise HTTPException(409, 'Bildirimde ödeme var; önce ödemeleri silin')
            db.execute("UPDATE invoices SET status='cancelled',cancelled_at=now(),updated_at=now()"
                       ' WHERE id=%s', (str(row['id']),))
            audit(db, user.get('id'), 'billing.invoice-cancel', row['subscription_id'],
                  {'invoice_id': str(row['id']), 'number': row['number']})
            if row['subscription_id']:
                resumed = resume_if_settled(db, row['subscription_id'], settings, today, user.get('id'))
            out = invoice_detail(db, load_invoice(db, user, invoice_id), settings, today)
        if resumed:
            out['web_enforced'] = apply_suspension()
        return out

    @app.post('/billing/invoices/{invoice_id}/payments', status_code=201)
    def record_payment(invoice_id: str, body: PaymentIn, user=Depends(authenticate)):
        require_staff(user)
        today = now_date()
        resumed = False
        with connect() as db:
            serialize(db)
            settings = load_settings(db)
            row = load_invoice(db, user, invoice_id, lock=True)
            require_biller(db, user, row['seller_id'])
            if row['status'] != 'unpaid':
                raise HTTPException(409, 'Yalnız ödenmemiş bildirime ödeme kaydedilir')
            amount = core.money(body.amount)
            remaining = core.money(row['total']) - paid_sum(db, row['id'])
            # Overpayment: the notice takes what it still owes, the excess goes
            # to the customer's balance (payments.credited + an 'overpayment' entry).
            applied, excess = core.split_payment(amount, remaining)
            if excess > 0 and not row['customer_id']:
                raise HTTPException(422, 'Ödeme kalan tutarı (%s) aşamaz: bildirimin müşterisi yok,'
                                    ' fazlası bakiyeye aktarılamaz'
                                    % core.format_money(remaining, row['currency']))
            paid_at = body.paid_at or datetime.now(timezone.utc)
            if isinstance(paid_at, date) and not isinstance(paid_at, datetime):
                paid_at = datetime(paid_at.year, paid_at.month, paid_at.day, 12, tzinfo=timezone.utc)
            payment = db.execute(
                'INSERT INTO payments(invoice_id,amount,credited,currency,method,reference,note,paid_at,'
                ' recorded_by) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id',
                (str(row['id']), amount, excess, row['currency'], body.method, body.reference, body.note,
                 paid_at, user.get('id'))).fetchone()
            if excess > 0:
                ledger.add_entry(db, row['customer_id'], row['currency'], excess, 'overpayment',
                                 invoice_id=row['id'], payment_id=payment['id'],
                                 subscription_id=row['subscription_id'],
                                 note=('Fazla ödeme: ' + (row['number'] or ''))[:500],
                                 actor_id=user.get('id'))
            audit(db, user.get('id'), 'billing.payment', row['subscription_id'],
                  {'invoice_id': str(row['id']), 'number': row['number'], 'payment_id': str(payment['id']),
                   'amount': str(amount), 'credited': str(excess), 'currency': row['currency'],
                   'method': body.method})
            notify.payment_recorded(db, payment['id'])
            _, resumed = settle_if_paid(db, row, settings, today, user.get('id'))
            out = invoice_detail(db, load_invoice(db, user, invoice_id), settings, today)
        out['resumed'] = resumed
        out['credited'] = _m(excess)
        if resumed:
            out['web_enforced'] = apply_suspension()
        return out

    @app.delete('/billing/payments/{payment_id}', status_code=204)
    def delete_payment(payment_id: str, user=Depends(authenticate)):
        require_staff(user)
        if not UUID_RE.match(payment_id):
            raise HTTPException(404, 'Ödeme bulunamadı')
        with connect() as db:
            serialize(db)
            payment = db.execute('SELECT * FROM payments WHERE id=%s', (payment_id,)).fetchone()
            if not payment:
                raise HTTPException(404, 'Ödeme bulunamadı')
            row = load_invoice(db, user, payment['invoice_id'], lock=True)
            require_biller(db, user, row['seller_id'])
            if row['status'] == 'cancelled':
                raise HTTPException(409, 'İptal edilmiş bildirimin ödemesi silinemez')
            if db.execute('SELECT 1 FROM payment_refunds WHERE payment_id=%s LIMIT 1',
                          (payment_id,)).fetchone():
                raise HTTPException(409, 'Bu ödemenin iadesi kayıtlı; ödeme silinemez')
            customer, currency = row['customer_id'], payment['currency']
            credited = core.money(payment['credited'] or 0)
            if credited > 0 and customer:
                # Take the overpayment back off the balance; refuse if it is spent.
                if ledger.balance(db, customer, currency) < credited:
                    raise HTTPException(409, 'Bu ödemenin fazlası bakiyeden kullanılmış; ödeme silinemez')
                ledger.add_entry(db, customer, currency, -credited, 'overpayment', invoice_id=row['id'],
                                 payment_id=payment_id, subscription_id=row['subscription_id'],
                                 note='Fazla ödeme geri alındı (ödeme silindi)', actor_id=user.get('id'))
            if payment['method'] == 'credit' and customer:
                # Undo a balance application: the amount returns to the balance.
                ledger.add_entry(db, customer, currency, payment['amount'], 'applied', invoice_id=row['id'],
                                 payment_id=payment_id, subscription_id=row['subscription_id'],
                                 note='Bakiye kullanımı geri alındı (ödeme silindi)', actor_id=user.get('id'))
            db.execute('DELETE FROM payments WHERE id=%s', (payment_id,))
            unsettle_if_short(db, row, user.get('id'))
            audit(db, user.get('id'), 'billing.payment-delete', row['subscription_id'],
                  {'invoice_id': str(row['id']), 'number': row['number'], 'payment_id': payment_id,
                   'amount': str(payment['amount'])})

    # --------------------------------------------------- customer summary
    @app.get('/billing/summary')
    def billing_summary(user=Depends(authenticate)):
        today = now_date()
        where, params = invoice_scope(user)
        sub_where, sub_params = _scope(user, 'sub')
        with connect() as db:
            settings = load_settings(db)
            rows = db.execute(INVOICE_SELECT + " WHERE i.status='unpaid' AND (" + where + ')'
                              ' ORDER BY i.due_at,i.number', params).fetchall()
            suspended = db.execute(
                'SELECT sub.id,d.hostname FROM subscriptions sub'
                ' LEFT JOIN domains d ON d.id=sub.primary_domain_id'
                " WHERE sub.status='suspended' AND sub.suspend_source='billing' AND ("
                + sub_where + ')', sub_params).fetchall()
            # A customer of a reseller that bills itself sees that reseller's
            # payment details and days, and its own balance.
            seller, credit = settings, []
            if user['role'] == 'customer':
                owner = db.execute('SELECT reseller_id FROM users WHERE id=%s', (user['id'],)).fetchone()
                seller = seller_settings(db, settings, billing_seller(db, (owner or {}).get('reseller_id')))
                credit = ledger.balances(db, user['id'])
        invoices = [invoice_out(r, settings, today) for r in rows]
        states = {inv['state'] for inv in invoices}
        return {
            'invoices': invoices[:20], 'count': len(invoices),
            'totals': summary_totals(rows, today),
            'overdue': any(core.is_overdue('unpaid', r['due_at'], today) for r in rows),
            'warned': bool(states & {'warned', 'suspend'}),
            'next_due': invoices[0]['due_at'] if invoices else None,
            'suspended': [{'id': str(r['id']), 'hostname': str(r['hostname']) if r['hostname'] else None}
                          for r in suspended],
            'suspend_days': seller['suspend_days'], 'warn_days': seller['warn_days'],
            'seller': {'company_name': seller['company_name'],
                       'payment_info': seller['payment_info']},
            'credit': credit,
        }

    @app.post('/billing/run')
    def run_now(user=Depends(authenticate)):
        superadmin(user)
        return run_billing()

    # ------------------------------------------------------- print page
    @app.get('/billing/invoices/{invoice_id}/print', include_in_schema=False)
    def print_invoice(invoice_id: str, user=Depends(authenticate)):
        today = now_date()
        with connect() as db:
            settings = load_settings(db)
            data = invoice_detail(db, load_invoice(db, user, invoice_id), settings, today)
        return HTMLResponse(render_invoice_html(data))

    # Same scope as the print page (load_invoice: customer/reseller own
    # scope, drafts superadmin-only). invoice_pdf imports fpdf2 lazily.
    @app.get('/billing/invoices/{invoice_id}/pdf', include_in_schema=False)
    def invoice_pdf_download(invoice_id: str, user=Depends(authenticate)):
        import invoice_pdf
        today = now_date()
        with connect() as db:
            settings = load_settings(db)
            data = invoice_detail(db, load_invoice(db, user, invoice_id), settings, today)
        try:
            body = invoice_pdf.build_pdf(data)
        except invoice_pdf.PdfUnavailable as exc:
            raise HTTPException(503, 'PDF şu anda oluşturulamıyor: %s Yazdır sayfasını kullanın.' % exc)
        name = re.sub(r'[^A-Za-z0-9._-]', '_', data.get('number') or 'taslak-' + str(data['id']))
        return Response(body, media_type='application/pdf', headers={
            'Content-Disposition': 'attachment; filename="%s.pdf"' % name,
            'Cache-Control': 'no-store'})


DISCLAIMER_TR = 'Bu belge fatura yerine geçmez.'
DISCLAIMER_EN = 'This document is not an invoice.'
STATUS_LABELS = {'draft': 'Taslak', 'unpaid': 'Ödenmedi', 'paid': 'Ödendi', 'cancelled': 'İptal'}


def _d(value):
    if not value:
        return '-'
    try:
        return date.fromisoformat(str(value)[:10]).strftime('%d.%m.%Y')
    except ValueError:
        return str(value)


def render_invoice_html(inv):
    """Print-ready payment notice (not an invoice; the accountant issues that
    separately): no script, no inline style or handler; the page
    stylesheet (/ui/invoice.css) carries the print rules (CSP style-src 'self')."""
    e = lambda v: escape('' if v is None else str(v))  # noqa: E731
    cur = inv['currency']
    seller, buyer = inv.get('seller') or {}, inv.get('buyer') or {}
    fm = lambda v: e(core.format_money(v or 0, cur))  # noqa: E731
    lines = ''.join(
        '<tr><td>%s</td><td class="num">%s</td><td class="num">%s</td><td class="num">%s</td></tr>'
        % (e(line['description']), e(line['quantity']), fm(line['unit_price']), fm(line['amount']))
        for line in inv['lines'])
    payments = ''.join(
        '<tr><td>%s</td><td>%s</td><td>%s</td><td class="num">%s</td></tr>'
        % (e(_d(p['paid_at'])), e(p['method_label']), e(p['reference']), fm(p['amount']))
        for p in inv['payments'])
    seller_lines = '<br>'.join(e(v) for v in (
        seller.get('company_address'),
        ('Vergi dairesi: %s' % seller['tax_office']) if seller.get('tax_office') else '',
        ('Vergi no: %s' % seller['tax_number']) if seller.get('tax_number') else '') if v)
    buyer_name = buyer.get('company') or buyer.get('contact_name') or buyer.get('username') or ''
    buyer_lines = '<br>'.join(e(v) for v in (
        buyer.get('contact_name') if buyer.get('company') else '', buyer.get('email'),
        buyer.get('phone'), inv.get('primary_hostname')) if v)
    period = ('<p><span>Dönem</span> %s - %s</p>' % (e(_d(inv['period_start'])), e(_d(inv['period_end'])))
              if inv.get('period_start') else '')
    title = inv['number'] or 'Taslak bildirim'
    return (
        '<!doctype html><html lang="tr"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        '<title>%(title)s</title><link rel="stylesheet" href="/ui/invoice.css"></head><body>'
        '<p class="inv-hint">Yazdırmak veya PDF olarak kaydetmek için tarayıcının Yazdır komutunu'
        ' kullanın (Ctrl+P / ⌘P).</p>'
        '<main class="inv"><p class="inv-disclaimer">%(disclaimer)s</p><header class="inv-head"><div><h1>%(company)s</h1><p>%(seller_lines)s</p></div>'
        '<div class="inv-meta"><h2>ÖDEME BİLDİRİMİ</h2><p><span>No</span> %(number)s</p>'
        '<p><span>Tarih</span> %(issued)s</p><p><span>Son ödeme</span> %(due)s</p>%(period)s'
        '<p class="inv-status inv-%(status)s">%(status_label)s</p></div></header>'
        '<section class="inv-parties"><div><h3>Sayın</h3><p><strong>%(buyer_name)s</strong><br>%(buyer_lines)s</p></div></section>'
        '<table class="inv-lines"><thead><tr><th>Açıklama</th><th class="num">Miktar</th>'
        '<th class="num">Birim fiyat</th><th class="num">Tutar</th></tr></thead><tbody>%(lines)s</tbody></table>'
        '<table class="inv-totals"><tr><th>Ara toplam</th><td class="num">%(subtotal)s</td></tr>'
        '<tr><th>%(tax_name)s</th><td class="num">%(tax)s</td></tr>'
        '<tr class="inv-grand"><th>Genel toplam</th><td class="num">%(total)s</td></tr>'
        '<tr><th>Ödenen</th><td class="num">%(paid)s</td></tr>'
        '<tr><th>Kalan</th><td class="num">%(balance)s</td></tr></table>'
        '%(payments)s%(pay_info)s%(notes)s%(footer)s<p class="inv-disclaimer">%(disclaimer)s</p></main></body></html>'
    ) % {
        'title': e(title), 'company': e(seller.get('company_name') or 'Ödeme bildirimi'),
        'disclaimer': e(DISCLAIMER_TR) + ' · ' + e(DISCLAIMER_EN),
        'seller_lines': seller_lines, 'number': e(title), 'issued': e(_d(inv['issued_at'])),
        'due': e(_d(inv['due_at'])), 'period': period, 'status': e(inv['status']),
        'status_label': e(STATUS_LABELS.get(inv['status'], inv['status'])),
        'buyer_name': e(buyer_name), 'buyer_lines': buyer_lines, 'lines': lines,
        'subtotal': fm(inv['subtotal']),
        'tax_name': e(inv['tax_name'] or 'Vergi') + (' (%%%s)' % e(inv['tax_rate']) if inv['tax_name'] and '%' not in inv['tax_name'] else ''),
        'tax': fm(inv['tax_amount']), 'total': fm(inv['total']), 'paid': fm(inv['paid_amount']),
        'balance': fm(inv['balance']),
        'payments': ('<h3>Ödemeler</h3><table class="inv-lines"><thead><tr><th>Tarih</th><th>Yöntem</th>'
                     '<th>Referans</th><th class="num">Tutar</th></tr></thead><tbody>%s</tbody></table>' % payments)
        if payments else '',
        'pay_info': ('<section class="inv-pay"><h3>Ödeme bilgileri</h3><p>%s</p></section>'
                     % e(seller.get('payment_info')).replace('\n', '<br>'))
        if seller.get('payment_info') and inv['status'] == 'unpaid' else '',
        'notes': '<section class="inv-notes"><p>%s</p></section>' % e(inv['notes']).replace('\n', '<br>')
        if inv.get('notes') else '',
        'footer': '<footer class="inv-foot">%s</footer>' % e(seller.get('invoice_note')).replace('\n', '<br>')
        if seller.get('invoice_note') else '',
    }
