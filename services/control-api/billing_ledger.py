"""Payment notices, part 2: credit balance, refunds, proration, reports,
reseller billing settings and the long-suspension alert (migration 069,
docs/billing.md).

The notice core (issue, pay, suspend, resume) stays in billing_api.py; this
module adds its own routes through ``install`` and receives the core helpers
in ``ctx`` so there is no import cycle. Pure rules live in billing_core.py.

Credit balance: an append-only ledger (billing_credit_entries) per customer
and currency; balance = sum(amount). Writers here keep it >= 0.
"""
from __future__ import annotations

import hashlib
import json
import os
from datetime import date, datetime, timezone
from decimal import Decimal
from typing import Literal

from fastapi import Depends, HTTPException, Query
from fastapi.responses import Response
from psycopg.errors import UniqueViolation
from pydantic import BaseModel, ConfigDict, Field

import billing_core as core
from database import serialize

LONG_RULE = 'billing_long_suspension'
ISSUE_RULE = 'billing_issue_failed'
TZ = os.environ.get('CONTROL_BILLING_TZ', 'Europe/Istanbul')
CSV_LIMIT = 50000
CREDIT_LABELS = {'overpayment': 'Fazla ödeme', 'refund': 'İade', 'applied': 'Bildirime uygulandı',
                 'manual_adjust': 'Elle düzeltme', 'proration_credit': 'Plan farkı alacağı'}
DESTINATION_LABELS = {'balance': 'Bakiyeye aktarıldı', 'customer': 'Müşteriye iade edildi'}


def _iso(value):
    return value.isoformat() if hasattr(value, 'isoformat') else value


def _m(value):
    return None if value is None else str(core.money(value))


# ------------------------------------------------------------ the ledger
def balance(db, customer_id, currency) -> Decimal:
    if not customer_id:
        return Decimal('0.00')
    row = db.execute('SELECT coalesce(sum(amount),0) AS s FROM billing_credit_entries'
                     ' WHERE customer_id=%s AND currency=%s', (customer_id, currency)).fetchone()
    return core.money(row['s'])


def balances(db, customer_id):
    """[{currency, amount}] with a non-zero balance, by currency code."""
    if not customer_id:
        return []
    rows = db.execute('SELECT currency,sum(amount) AS s FROM billing_credit_entries'
                      ' WHERE customer_id=%s GROUP BY currency HAVING sum(amount)<>0'
                      ' ORDER BY currency', (customer_id,)).fetchall()
    return [{'currency': r['currency'], 'amount': _m(r['s'])} for r in rows]


def entries(db, customer_id, limit=200):
    rows = db.execute(
        'SELECT e.*,i.number AS invoice_number,u.username AS actor_name FROM billing_credit_entries e'
        ' LEFT JOIN invoices i ON i.id=e.invoice_id LEFT JOIN users u ON u.id=e.actor_id'
        ' WHERE e.customer_id=%s ORDER BY e.created_at DESC,e.id DESC LIMIT %s',
        (customer_id, limit)).fetchall()
    return [{'id': r['id'], 'currency': r['currency'], 'amount': _m(r['amount']), 'kind': r['kind'],
             'kind_label': CREDIT_LABELS.get(r['kind'], r['kind']),
             'invoice_id': str(r['invoice_id']) if r['invoice_id'] else None,
             'invoice_number': r['invoice_number'],
             'payment_id': str(r['payment_id']) if r['payment_id'] else None,
             'subscription_id': str(r['subscription_id']) if r['subscription_id'] else None,
             'note': r['note'], 'actor': r['actor_name'], 'created_at': _iso(r['created_at'])}
            for r in rows]


def add_entry(db, customer_id, currency, amount, kind, *, invoice_id=None, payment_id=None,
              refund_id=None, subscription_id=None, note='', actor_id=None):
    amount = core.money(amount)
    if kind not in core.CREDIT_KINDS or amount == 0:
        raise ValueError('invalid credit entry')
    return db.execute(
        'INSERT INTO billing_credit_entries(customer_id,currency,amount,kind,invoice_id,payment_id,'
        ' refund_id,subscription_id,note,actor_id) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id',
        (customer_id, currency, amount, kind, str(invoice_id) if invoice_id else None,
         str(payment_id) if payment_id else None, str(refund_id) if refund_id else None,
         str(subscription_id) if subscription_id else None, (note or '')[:500], actor_id)).fetchone()['id']


# ---------------------------------------- plan difference inside a period
def charged_slices(db, period_invoice):
    """[(source notice id, price)] making up the plan price asked for a billed
    period: the renewal notice's plan line, then one slice per upgrade notice,
    each less what later downgrades gave back (migration 077)."""
    slices = {period_invoice['id']: core.money(period_invoice['line_price'] or 0)}
    for row in db.execute('SELECT source_invoice_id,price_delta FROM billing_plan_adjustments'
                          ' WHERE period_invoice_id=%s ORDER BY id', (period_invoice['id'],)).fetchall():
        source = row['source_invoice_id']
        slices[source] = slices.get(source, Decimal(0)) + row['price_delta']
    return [(source, price) for source, price in slices.items() if price > 0]


def sync_proration_credit(db, invoice_id, actor_id=None):
    """Downgrade credit taken from a notice is on the balance only while that
    notice is paid: added when it is paid, taken back when it is unpaid again.
    Returns the balance change."""
    inv = db.execute('SELECT id,status,customer_id,currency,subscription_id,number FROM invoices'
                     ' WHERE id=%s', (str(invoice_id),)).fetchone()
    if not inv or not inv['customer_id']:
        return Decimal('0.00')
    due = db.execute('SELECT coalesce(sum(credit),0) AS s FROM billing_plan_adjustments'
                     ' WHERE source_invoice_id=%s', (inv['id'],)).fetchone()['s']
    given = db.execute("SELECT coalesce(sum(amount),0) AS s FROM billing_credit_entries"
                       " WHERE invoice_id=%s AND kind='proration_credit'", (inv['id'],)).fetchone()['s']
    change = core.money((due if inv['status'] == 'paid' else 0) - given)
    if change == 0:
        return change
    if change < 0 and balance(db, inv['customer_id'], inv['currency']) < -change:
        raise HTTPException(409, 'Bu bildirimden verilen plan farkı alacağı bakiyeden kullanılmış;'
                                 ' bildirim yeniden ödenmemiş yapılamaz')
    add_entry(db, inv['customer_id'], inv['currency'], change, 'proration_credit', invoice_id=inv['id'],
              subscription_id=inv['subscription_id'], actor_id=actor_id,
              note=('Plan farkı alacağı: ' if change > 0 else 'Plan farkı alacağı geri alındı: ')
              + (inv['number'] or ''))
    return change


# ------------------------------------------------- long-suspension alert
def alert_fingerprint(rule, subscription_id):
    return hashlib.sha256((rule + ':' + str(subscription_id)).encode()).hexdigest()[:16]


def _alert_site(db, subscription_id):
    row = db.execute('SELECT d.site_id FROM subscriptions s JOIN domains d ON d.id=s.primary_domain_id'
                     ' WHERE s.id=%s', (str(subscription_id),)).fetchone()
    if row and row['site_id']:
        return row['site_id']
    row = db.execute('SELECT id FROM sites WHERE subscription_id=%s ORDER BY created_at LIMIT 1',
                     (str(subscription_id),)).fetchone()
    return row['id'] if row else None


def long_suspension_alerts(db, today: date, days: int):
    """Open/refresh an admin alert for every subscription suspended for
    billing for at least ``days`` days; resolve the rest (suspension ended,
    subscription deleted, or the setting is 0). Writes alerts rows only; never
    deletes or changes a subscription. The alerts table has no per-user scope,
    so the alert is for the administrators (resellers are not notified).
    Returns the subscription ids with an open alert."""
    days = int(days or 0)
    keep = {}
    if days > 0:
        for row in db.execute(
                "SELECT s.id,s.suspended_at,d.hostname FROM subscriptions s"
                ' LEFT JOIN domains d ON d.id=s.primary_domain_id'
                " WHERE s.status='suspended' AND s.suspend_source='billing'"
                ' AND s.suspended_at IS NOT NULL').fetchall():
            since = (row['suspended_at'].astimezone(timezone.utc).date()
                     if isinstance(row['suspended_at'], datetime) else row['suspended_at'])
            age = (today - since).days
            if age >= days:
                keep[str(row['id'])] = (age, str(row['hostname']) if row['hostname'] else str(row['id'])[:8])
    for sid, (age, host) in keep.items():
        keep[sid] = {'summary': 'Ödenmediği için %d gündür askıda: %s — silinmeye aday' % (age, host),
                     'detail': {'subscription_id': sid, 'days': age, 'threshold_days': days},
                     'value': age, 'threshold': days, 'site_id': _alert_site(db, sid)}
    return _sync_alerts(db, LONG_RULE, keep)


def issue_failure_alerts(db, failed):
    """One admin alert per subscription whose notice could not be created in
    this run ({id: error class}); resolved by the first run that succeeds."""
    keep = {}
    for sid, error in failed.items():
        row = db.execute('SELECT d.hostname FROM subscriptions s LEFT JOIN domains d'
                         ' ON d.id=s.primary_domain_id WHERE s.id=%s', (sid,)).fetchone()
        host = str(row['hostname']) if row and row['hostname'] else sid[:8]
        keep[sid] = {'summary': 'Ödeme bildirimi oluşturulamadı: %s (%s)' % (host, error),
                     'detail': {'subscription_id': sid, 'error': error},
                     'value': 1, 'threshold': 0, 'site_id': None}
    return _sync_alerts(db, ISSUE_RULE, keep)


def _sync_alerts(db, rule, keep):
    """Make the open alerts of ``rule`` match ``keep`` ({subscription id: row})."""
    for row in db.execute("SELECT id,detail FROM alerts WHERE rule=%s AND status<>'resolved'",
                          (rule,)).fetchall():
        if str((row['detail'] or {}).get('subscription_id') or '') not in keep:
            db.execute("UPDATE alerts SET status='resolved',resolved_at=now(),last_seen=now()"
                       ' WHERE id=%s', (row['id'],))
    for sid, item in keep.items():
        fingerprint = alert_fingerprint(rule, sid)
        summary, detail, site_id = item['summary'][:300], json.dumps(item['detail']), item['site_id']
        current = db.execute("SELECT id FROM alerts WHERE fingerprint=%s AND status<>'resolved'",
                             (fingerprint,)).fetchone()
        if current:
            db.execute('UPDATE alerts SET summary=%s,detail=%s::jsonb,value=%s,threshold=%s,'
                       'last_seen=now() WHERE id=%s',
                       (summary, detail, item['value'], item['threshold'], current['id']))
        else:
            db.execute('INSERT INTO alerts(fingerprint,rule,severity,scope,site_id,summary,detail,'
                       'value,threshold) VALUES(%s,%s,%s,%s,%s,%s,%s::jsonb,%s,%s)',
                       (fingerprint, rule, 'warning', 'site' if site_id else 'global', site_id,
                        summary, detail, item['value'], item['threshold']))
    return list(keep)


# ---------------------------------------------------------------- models
class StrictModel(BaseModel):
    model_config = ConfigDict(extra='forbid')


class CreditAdjustIn(StrictModel):
    currency: str = Field(pattern=r'^[A-Z]{3}$')
    amount: Decimal = Field(max_digits=14, decimal_places=2)
    note: str = Field(min_length=1, max_length=500)
    # True: the balance was paid back to the customer (counts as a refund in
    # the collections report); the amount is taken off the balance.
    payout: bool = False


class RefundIn(StrictModel):
    amount: Decimal = Field(gt=0, max_digits=14, decimal_places=2)
    destination: Literal['balance', 'customer']
    method: Literal['bank_transfer', 'cash', 'card', 'other'] = 'bank_transfer'
    reference: str = Field(default='', max_length=120)
    note: str = Field(default='', max_length=500)
    refunded_at: datetime | date | None = None


class ResellerBillingIn(StrictModel):
    enabled: bool | None = None
    company_name: str = Field(default='', max_length=160)
    company_address: str = Field(default='', max_length=500)
    tax_office: str = Field(default='', max_length=80)
    tax_number: str = Field(default='', max_length=40)
    payment_info: str = Field(default='', max_length=1000)
    invoice_note: str = Field(default='', max_length=500)
    invoice_prefix: str | None = Field(default=None, pattern=r'^[A-Z0-9]{1,8}$')
    warn_days: int | None = Field(default=None, ge=0, le=60)
    suspend_days: int | None = Field(default=None, ge=1, le=120)


class PriceIn(StrictModel):
    currency: str = Field(pattern=r'^[A-Z]{3}$')
    period: Literal['monthly', 'yearly']
    amount: Decimal | None = Field(default=None, ge=0, max_digits=14, decimal_places=2)


class PricesIn(StrictModel):
    prices: list[PriceIn] = Field(max_length=60)


def _stamp(value):
    value = value or datetime.now(timezone.utc)
    if isinstance(value, date) and not isinstance(value, datetime):
        value = datetime(value.year, value.month, value.day, 12, tzinfo=timezone.utc)
    return value


def _date_range(start, end, today):
    start = start or date(today.year, 1, 1)
    end = end or today
    if end < start:
        raise HTTPException(422, 'Bitiş tarihi başlangıçtan önce olamaz')
    if (end - start).days > 3660:
        raise HTTPException(422, 'Tarih aralığı en çok 10 yıl olabilir')
    return start, end


# ---------------------------------------------------------------- routes
def install(app, connect, authenticate, superadmin, ctx):
    """``ctx``: SimpleNamespace of billing_api helpers (see install_billing)."""

    def staff(user):
        if user['role'] not in ('superadmin', 'reseller'):
            raise HTTPException(403, 'Bu işlem için yetkiniz yok')

    def load_customer(db, user, customer_id):
        if not customer_id or len(customer_id) > 64:
            raise HTTPException(404, 'Müşteri bulunamadı')
        row = db.execute("SELECT id,username,reseller_id FROM users WHERE id=%s AND role='customer'",
                         (customer_id,)).fetchone()
        visible = row and (user['role'] == 'superadmin'
                           or (user['role'] == 'reseller' and row['reseller_id'] == user['id'])
                           or (user['role'] == 'customer' and row['id'] == user['id']))
        if not visible:
            raise HTTPException(404, 'Müşteri bulunamadı')
        return row

    def credit_payload(db, user, row):
        return {'customer_id': row['id'], 'username': row['username'],
                'balances': balances(db, row['id']), 'entries': entries(db, row['id']),
                'can_adjust': ctx.can_bill(db, user, ctx.billing_seller(db, row['reseller_id']))}

    # ----------------------------------------------------------- balance
    @app.get('/billing/customers/{customer_id}/credit')
    def get_credit(customer_id: str, user=Depends(authenticate)):
        with connect() as db:
            return credit_payload(db, user, load_customer(db, user, customer_id))

    @app.post('/billing/customers/{customer_id}/credit', status_code=201)
    def adjust_credit(customer_id: str, body: CreditAdjustIn, user=Depends(authenticate)):
        staff(user)
        with connect() as db:
            serialize(db)
            row = load_customer(db, user, customer_id)
            ctx.require_biller(db, user, ctx.billing_seller(db, row['reseller_id']))
            ctx.require_currency(db, body.currency)
            amount = core.money(body.amount)
            if amount == 0:
                raise HTTPException(422, 'Tutar sıfır olamaz')
            if body.payout:
                amount = -abs(amount)
            current = balance(db, row['id'], body.currency)
            if current + amount < 0:
                raise HTTPException(422, 'Bakiye eksiye düşemez (mevcut: %s)'
                                    % core.format_money(current, body.currency))
            kind = 'refund' if body.payout else 'manual_adjust'
            add_entry(db, row['id'], body.currency, amount, kind, note=body.note.strip(),
                      actor_id=user.get('id'))
            ctx.audit(db, user.get('id'), 'billing.credit-' + ('payout' if body.payout else 'adjust'), None,
                      {'customer_id': row['id'], 'amount': str(amount), 'currency': body.currency})
            return credit_payload(db, user, row)

    # ----------------------------------------------------------- refunds
    @app.post('/billing/payments/{payment_id}/refunds', status_code=201)
    def record_refund(payment_id: str, body: RefundIn, user=Depends(authenticate)):
        staff(user)
        if not ctx.UUID_RE.match(payment_id):
            raise HTTPException(404, 'Ödeme bulunamadı')
        today = ctx.now_date()
        with connect() as db:
            serialize(db)
            payment = db.execute('SELECT * FROM payments WHERE id=%s', (payment_id,)).fetchone()
            if not payment:
                raise HTTPException(404, 'Ödeme bulunamadı')
            row = ctx.load_invoice(db, user, payment['invoice_id'], lock=True)
            ctx.require_biller(db, user, row['seller_id'])
            if row['status'] not in ('unpaid', 'paid'):
                raise HTTPException(409, 'Bu bildirimde iade kaydedilemez')
            if payment['method'] == 'credit':
                raise HTTPException(422, 'Bakiyeden düşülen tutar iade edilmez; geri almak için'
                                         ' bu ödeme satırını silin (tutar bakiyeye döner)')
            if body.destination == 'balance' and not row['customer_id']:
                raise HTTPException(422, 'Bildirimin müşterisi yok; bakiyeye aktarılamaz')
            refunded = db.execute('SELECT coalesce(sum(amount),0) AS s FROM payment_refunds'
                                  ' WHERE payment_id=%s', (payment_id,)).fetchone()['s']
            limit = core.refundable(payment['amount'], payment['credited'], refunded)
            amount = core.money(body.amount)
            if amount > limit:
                raise HTTPException(422, 'İade tutarı iade edilebilir tutarı (%s) aşamaz'
                                    % core.format_money(limit, payment['currency']))
            refund = db.execute(
                'INSERT INTO payment_refunds(payment_id,invoice_id,amount,currency,destination,method,'
                ' reference,note,refunded_at,recorded_by) VALUES(%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)'
                ' RETURNING id', (payment_id, str(row['id']), amount, payment['currency'],
                                  body.destination, body.method, body.reference, body.note,
                                  _stamp(body.refunded_at), user.get('id'))).fetchone()
            if body.destination == 'balance':
                add_entry(db, row['customer_id'], payment['currency'], amount, 'refund',
                          invoice_id=row['id'], payment_id=payment_id, refund_id=refund['id'],
                          subscription_id=row['subscription_id'],
                          note=(body.note or 'İade: ' + (row['number'] or ''))[:500],
                          actor_id=user.get('id'))
            ctx.audit(db, user.get('id'), 'billing.refund', row['subscription_id'],
                      {'invoice_id': str(row['id']), 'number': row['number'], 'payment_id': payment_id,
                       'refund_id': str(refund['id']), 'amount': str(amount),
                       'destination': body.destination})
            unpaid_again = body.destination == 'customer' and ctx.unsettle_if_short(db, row, user.get('id'))
            settings = ctx.load_settings(db)
            out = ctx.invoice_detail(db, ctx.load_invoice(db, user, row['id']), settings, today)
        out['unpaid_again'] = bool(unpaid_again)
        return out

    # ------------------------------------------------------- proration hook
    def plan_change(db, subscription_id, old_plan, new_plan, actor=None):
        """Called by PATCH /subscriptions/{id} inside its transaction after the
        plan changed. Upgrade: a notice for the difference over the rest of the
        billed periods; downgrade: the difference (tax included) as balance,
        once the notice it comes from is paid. The old price, the currency and
        the period length are those of the notices already issued, not today's
        billing settings.
        Returns a dict for the API response; never raises for billing reasons."""
        actor_id = (actor or {}).get('id')
        today = ctx.now_date()
        sub = db.execute(
            'SELECT sub.*,u.reseller_id AS owner_reseller,po.name AS old_name,pn.name AS new_name'
            ' FROM subscriptions sub LEFT JOIN users u ON u.id=sub.owner_user_id'
            ' LEFT JOIN service_plans po ON po.key=%s LEFT JOIN service_plans pn ON pn.key=%s'
            ' WHERE sub.id=%s', (old_plan, new_plan, str(subscription_id))).fetchone()
        if not sub or not sub['billing_enabled']:
            return {'status': 'skipped', 'reason': 'disabled'}
        if sub['billing_price'] is not None:
            return {'status': 'skipped', 'reason': 'override',
                    'message': 'Aboneliğin özel fiyatı var; plan farkı otomatik hesaplanmadı.'
                               ' Gerekirse elle ödeme bildirimi oluşturun veya bakiyeyi düzeltin.'}
        settings = ctx.load_settings(db)
        reseller_id = sub['reseller_id'] or sub.get('owner_reseller')
        seller_id = ctx.billing_seller(db, reseller_id)
        periods = db.execute(
            'SELECT i.id,i.currency,i.period,i.period_start,i.period_end,i.seller_id,'
            ' (SELECT l.amount FROM invoice_lines l WHERE l.invoice_id=i.id'
            '   ORDER BY l.position,l.id LIMIT 1) AS line_price'
            " FROM invoices i WHERE i.subscription_id=%s AND i.kind='renewal'"
            " AND i.status IN ('paid','unpaid') AND i.period_end > %s ORDER BY i.period_start",
            (str(subscription_id), today)).fetchall()
        if not periods:
            return {'status': 'skipped', 'reason': 'no-period'}
        # charges: currency -> [(period notice, extra price)];
        # credits: notice that was charged -> [(period notice, price given back)].
        charges, credits = {}, {}
        for row in periods:
            new_price = ctx.plan_price(db, new_plan, row['currency'], row['period'], row['seller_id'])
            if new_price is None:
                return {'status': 'skipped', 'reason': 'no-price',
                        'message': 'Yeni plan için %s / %s fiyatı yok; plan farkı hesaplanmadı.'
                                   % (row['currency'], core.period_label(row['period']).lower())}
            slices = charged_slices(db, row)
            diff = core.money(new_price) - sum((price for _, price in slices), Decimal(0))
            if diff > 0:
                charges.setdefault(row['currency'], []).append((row, diff))
            for source, price in reversed(slices):  # the latest upgrade first
                back = min(price, -diff)
                if back <= 0:
                    break
                credits.setdefault(source, []).append((row, back))
                diff += back
        if credits and not sub['owner_user_id']:
            return {'status': 'skipped', 'reason': 'no-customer'}

        def amount_of(items):
            return core.prorate([(price, r['period_start'], r['period_end']) for r, price in items], today)

        def adjust(row, source, delta, credit=Decimal(0)):
            db.execute('INSERT INTO billing_plan_adjustments(period_invoice_id,source_invoice_id,'
                       'price_delta,credit) VALUES(%s,%s,%s,%s)', (row['id'], source, delta, credit))

        results = []
        for currency, items in charges.items():
            amount = amount_of(items)
            if amount <= 0:
                continue
            start, end = core.proration_window(
                [(r['period_start'], r['period_end']) for r, _ in items], today)
            invoice = ctx.create_invoice(
                db, ctx.seller_settings(db, settings, seller_id), today, kind='manual',
                customer_id=sub['owner_user_id'], reseller_id=reseller_id, currency=currency,
                tax=ctx.tax_for(db, sub['billing_tax_rate_id'], settings),
                lines=[(core.proration_description(sub.get('old_name') or old_plan,
                                                   sub.get('new_name') or new_plan, start, end),
                        Decimal(1), amount)], due_at=today,
                subscription_id=sub['id'], notes='Plan değişikliği farkı', actor_id=actor_id)
            for row, diff in items:
                adjust(row, invoice['id'], diff)
            results.append({'status': 'invoiced', 'invoice_id': str(invoice['id']),
                            'number': invoice['number'], 'amount': _m(amount),
                            'total': _m(invoice['total']), 'currency': currency,
                            'credit_applied': (invoice.get('credit_applied') or {}).get('applied')})
        given, pending = {}, {}
        for source, items in credits.items():
            notice = db.execute('SELECT currency,tax_rate,status FROM invoices WHERE id=%s',
                                (source,)).fetchone()
            credit = amount_of(items)
            credit = core.money(credit + core.tax_amount(credit, notice['tax_rate']))
            for position, (row, back) in enumerate(items):
                adjust(row, source, -back, credit if position == 0 else Decimal(0))
            sync_proration_credit(db, source, actor_id)
            # A cancelled upgrade notice was never paid: nothing to give back.
            if credit > 0 and notice['status'] != 'cancelled':
                target = given if notice['status'] == 'paid' else pending
                target[notice['currency']] = target.get(notice['currency'], Decimal(0)) + credit
        results += [{'status': 'credited', 'amount': _m(v), 'currency': c} for c, v in given.items()]
        results += [{'status': 'pending', 'amount': _m(v), 'currency': c,
                     'message': 'Plan farkı alacağı (%s), ödenmemiş bildirim ödenince bakiyeye eklenecek.'
                                % core.format_money(v, c)} for c, v in pending.items()]
        if not results:
            return {'status': 'skipped', 'reason': 'zero'}
        result = results[0] if len(results) == 1 else {**results[0], 'others': results[1:]}
        ctx.audit(db, actor_id, 'billing.proration', sub['id'],
                  {'old_plan': old_plan, 'new_plan': new_plan, **result})
        return result

    def plan_change_safe(db, subscription_id, old_plan, new_plan, actor=None):
        try:
            with db.transaction():
                return plan_change(db, subscription_id, old_plan, new_plan, actor)
        except Exception as exc:  # noqa: BLE001 - a plan change never fails on billing
            return {'status': 'error', 'message': 'Plan farkı hesaplanamadı: ' + exc.__class__.__name__}

    app.state.billing_plan_change = plan_change_safe

    # ----------------------------------------------------------- reports
    def report_scope(user):
        if user['role'] == 'superadmin':
            return 'TRUE', (), 'TRUE', ()
        if user['role'] == 'reseller':
            where, params = ctx.invoice_scope(user)
            return where, params, 'u.reseller_id=%s', (user['id'],)
        raise HTTPException(403, 'Raporlar yönetici ve bayi içindir')

    @app.get('/billing/reports/collections')
    def collections(start: date | None = Query(default=None, alias='from'),
                    end: date | None = Query(default=None, alias='to'),
                    group: str = Query(default='month', max_length=8),
                    currency: str | None = Query(default=None, pattern=r'^[A-Z]{3}$'),
                    user=Depends(authenticate)):
        where, params, cwhere, cparams = report_scope(user)
        if group not in core.REPORT_GROUPS:
            raise HTTPException(422, 'Gruplama ay veya yıl olmalı')
        today = ctx.now_date()
        start, end = _date_range(start, end, today)
        fmt = 'YYYY-MM' if group == 'month' else 'YYYY'
        cur = (currency, currency)
        buckets = {}

        def bucket(period, code):
            return buckets.setdefault((period, code), {
                'period': period, 'currency': code, 'issued': Decimal(0), 'count': 0,
                'outstanding': Decimal(0), 'overdue_count': 0, 'received': Decimal(0),
                'refunded': Decimal(0)})

        def pkey(column):
            return "to_char(date_trunc('%s',(%s AT TIME ZONE %%s)),'%s')" % (group, column, fmt)

        with connect() as db:
            for r in db.execute(
                    'SELECT ' + pkey('i.issued_at') + ' AS period,i.currency,sum(i.total) AS issued,'
                    'count(*)::int AS n,'
                    " sum(CASE WHEN i.status='unpaid' THEN greatest(i.total-billing_invoice_paid(i.id),0)"
                    ' ELSE 0 END) AS outstanding,'
                    " (count(*) FILTER (WHERE i.status='unpaid' AND i.due_at < %s))::int AS overdue"
                    " FROM invoices i WHERE i.status IN ('unpaid','paid')"
                    ' AND (i.issued_at AT TIME ZONE %s)::date BETWEEN %s AND %s'
                    ' AND (%s::text IS NULL OR i.currency=%s) AND (' + where + ') GROUP BY 1,2',
                    (TZ, today, TZ, start, end, *cur, *params)).fetchall():
                b = bucket(r['period'], r['currency'])
                b['issued'] += r['issued']
                b['count'] += r['n']
                b['outstanding'] += r['outstanding']
                b['overdue_count'] += r['overdue']
            for r in db.execute(
                    'SELECT ' + pkey('p.paid_at') + ' AS period,p.currency,sum(p.amount) AS s'
                    ' FROM payments p JOIN invoices i ON i.id=p.invoice_id'
                    " WHERE p.method<>'credit' AND (p.paid_at AT TIME ZONE %s)::date BETWEEN %s AND %s"
                    ' AND (%s::text IS NULL OR p.currency=%s) AND (' + where + ') GROUP BY 1,2',
                    (TZ, TZ, start, end, *cur, *params)).fetchall():
                bucket(r['period'], r['currency'])['received'] += r['s']
            for r in db.execute(
                    'SELECT ' + pkey('r.refunded_at') + ' AS period,r.currency,sum(r.amount) AS s'
                    ' FROM payment_refunds r JOIN invoices i ON i.id=r.invoice_id'
                    " WHERE r.destination='customer'"
                    ' AND (r.refunded_at AT TIME ZONE %s)::date BETWEEN %s AND %s'
                    ' AND (%s::text IS NULL OR r.currency=%s) AND (' + where + ') GROUP BY 1,2',
                    (TZ, TZ, start, end, *cur, *params)).fetchall():
                bucket(r['period'], r['currency'])['refunded'] += r['s']
            for r in db.execute(
                    'SELECT ' + pkey('e.created_at') + ' AS period,e.currency,sum(-e.amount) AS s'
                    ' FROM billing_credit_entries e JOIN users u ON u.id=e.customer_id'
                    " WHERE e.kind='refund' AND e.amount<0"
                    ' AND (e.created_at AT TIME ZONE %s)::date BETWEEN %s AND %s'
                    ' AND (%s::text IS NULL OR e.currency=%s) AND (' + cwhere + ') GROUP BY 1,2',
                    (TZ, TZ, start, end, *cur, *cparams)).fetchall():
                bucket(r['period'], r['currency'])['refunded'] += r['s']
        rows, totals = [], {}
        for key in sorted(buckets):
            b = buckets[key]
            t = totals.setdefault(b['currency'], {
                'currency': b['currency'], 'issued': Decimal(0), 'count': 0, 'outstanding': Decimal(0),
                'overdue_count': 0, 'received': Decimal(0), 'refunded': Decimal(0)})
            for field in ('issued', 'count', 'outstanding', 'overdue_count', 'received', 'refunded'):
                t[field] += b[field]
            rows.append(b)

        def out(item):
            return {**item, 'issued': _m(item['issued']), 'outstanding': _m(item['outstanding']),
                    'received': _m(item['received']), 'refunded': _m(item['refunded']),
                    'collected': _m(item['received'] - item['refunded'])}
        return {'from': start.isoformat(), 'to': end.isoformat(), 'group': group,
                'currency': currency, 'rows': [out(r) for r in rows],
                'totals': [out(totals[k]) for k in sorted(totals)]}

    def csv_response(name, header, rows):
        body = core.csv_document(header, rows).encode('utf-8')
        return Response(body, media_type='text/csv; charset=utf-8',
                        headers={'Content-Disposition': 'attachment; filename="%s"' % name})

    def local_day(value):
        if value is None:
            return ''
        if isinstance(value, datetime):
            try:
                from zoneinfo import ZoneInfo
                value = value.astimezone(ZoneInfo(TZ))
            except Exception:  # noqa: BLE001 - missing tzdata: UTC
                pass
            value = value.date()
        return value.strftime('%d.%m.%Y')

    @app.get('/billing/reports/payments.csv', include_in_schema=False)
    def payments_csv(start: date | None = Query(default=None, alias='from'),
                     end: date | None = Query(default=None, alias='to'),
                     user=Depends(authenticate)):
        where, params, cwhere, cparams = report_scope(user)
        start, end = _date_range(start, end, ctx.now_date())
        base = (' FROM invoices i LEFT JOIN users u ON u.id=i.customer_id'
                ' LEFT JOIN subscriptions sub ON sub.id=i.subscription_id'
                ' LEFT JOIN domains d ON d.id=sub.primary_domain_id')
        with connect() as db:
            pays = db.execute(
                'SELECT p.paid_at AS at,p.method,p.reference,p.note,p.amount,p.currency,i.number,'
                'u.username,d.hostname' + base + ' JOIN payments p ON p.invoice_id=i.id'
                ' WHERE (p.paid_at AT TIME ZONE %s)::date BETWEEN %s AND %s AND (' + where + ')'
                ' ORDER BY p.paid_at,p.id LIMIT %s', (TZ, start, end, *params, CSV_LIMIT)).fetchall()
            refunds = db.execute(
                'SELECT r.refunded_at AS at,r.method,r.reference,r.note,r.amount,r.currency,r.destination,'
                'i.number,u.username,d.hostname' + base + ' JOIN payment_refunds r ON r.invoice_id=i.id'
                ' WHERE (r.refunded_at AT TIME ZONE %s)::date BETWEEN %s AND %s AND (' + where + ')'
                ' ORDER BY r.refunded_at,r.id LIMIT %s', (TZ, start, end, *params, CSV_LIMIT)).fetchall()
            payouts = db.execute(
                'SELECT e.created_at AS at,e.note,e.amount,e.currency,u.username'
                ' FROM billing_credit_entries e JOIN users u ON u.id=e.customer_id'
                " WHERE e.kind='refund' AND e.amount<0 AND (e.created_at AT TIME ZONE %s)::date"
                ' BETWEEN %s AND %s AND (' + cwhere + ') ORDER BY e.created_at,e.id LIMIT %s',
                (TZ, start, end, *cparams, CSV_LIMIT)).fetchall()
        items = []
        for p in pays:
            credit = p['method'] == 'credit'
            items.append((p['at'], 'Bakiyeden düşülen' if credit else 'Ödeme', p['number'], p['username'],
                          p['hostname'], core.METHOD_LABELS.get(p['method'], p['method']), p['reference'],
                          p['amount'], Decimal(0) if credit else p['amount'], p['currency'], p['note']))
        for r in refunds:
            to_customer = r['destination'] == 'customer'
            items.append((r['at'], 'İade (müşteriye)' if to_customer else 'İade (bakiyeye)', r['number'],
                          r['username'], r['hostname'], core.METHOD_LABELS.get(r['method'], r['method']),
                          r['reference'], r['amount'], -r['amount'] if to_customer else Decimal(0),
                          r['currency'], r['note']))
        for e in payouts:
            items.append((e['at'], 'Bakiyeden iade', '', e['username'], '', '', '', -e['amount'],
                          e['amount'], e['currency'], e['note']))
        items.sort(key=lambda item: item[0])
        rows = [(local_day(at), kind, core.csv_text(number), core.csv_text(username), core.csv_text(host),
                 core.csv_text(method), core.csv_text(reference), core.csv_decimal(amount),
                 core.csv_decimal(effect), currency, core.csv_text(note))
                for at, kind, number, username, host, method, reference, amount, effect, currency, note
                in items[:CSV_LIMIT]]
        header = ('Tarih', 'Tür', 'Bildirim no', 'Müşteri', 'Hizmet', 'Yöntem', 'Referans', 'Tutar',
                  'Tahsilat etkisi', 'Para birimi', 'Not')
        return csv_response('odemeler-%s-%s.csv' % (start.isoformat(), end.isoformat()), header, rows)

    @app.get('/billing/invoices.csv', include_in_schema=False)
    def invoices_csv(status: str | None = Query(default=None, max_length=16),
                     start: date | None = Query(default=None, alias='from'),
                     end: date | None = Query(default=None, alias='to'),
                     user=Depends(authenticate)):
        where, params, _, _ = report_scope(user)
        today = ctx.now_date()
        start, end = _date_range(start, end, today)
        clauses, values = [where, '(i.issued_at AT TIME ZONE %s)::date BETWEEN %s AND %s'], [*params, TZ, start, end]
        if status == 'overdue':
            clauses.append("i.status='unpaid' AND i.due_at < %s")
            values.append(today)
        elif status in ('unpaid', 'paid', 'cancelled'):
            clauses.append('i.status=%s')
            values.append(status)
        elif status:
            raise HTTPException(422, 'Bilinmeyen bildirim durumu')
        with connect() as db:
            settings = ctx.load_settings(db)
            found = db.execute(ctx.INVOICE_SELECT + ' WHERE ' + ' AND '.join('(' + c + ')' for c in clauses)
                               + ' ORDER BY i.issued_at,i.number LIMIT %s', (*values, CSV_LIMIT)).fetchall()
            rows = []
            for r in found:
                inv = ctx.invoice_out(r, settings, today)
                rows.append((core.csv_text(inv['number']), 'Dönem' if inv['kind'] == 'renewal' else 'Manuel',
                             core.csv_text(inv['customer_username']), core.csv_text(inv['primary_hostname']),
                             local_day(r['issued_at']), local_day(r['due_at']), local_day(r['period_start']),
                             local_day(r['period_end']), ctx.STATUS_LABELS.get(inv['status'], inv['status']),
                             core.csv_decimal(inv['subtotal']), core.csv_decimal(inv['tax_amount']),
                             core.csv_decimal(inv['total']), core.csv_decimal(inv['credit_applied']),
                             core.csv_decimal(inv['paid_amount']), core.csv_decimal(inv['balance']),
                             inv['currency']))
        header = ('Bildirim no', 'Tür', 'Müşteri', 'Hizmet', 'Düzenleme', 'Son ödeme', 'Dönem başı',
                  'Dönem sonu', 'Durum', 'Ara toplam', 'Vergi', 'Toplam', 'Bakiyeden düşülen', 'Ödenen',
                  'Kalan', 'Para birimi')
        return csv_response('odeme-bildirimleri-%s-%s.csv' % (start.isoformat(), end.isoformat()),
                            header, rows)

    # -------------------------------------------------- reseller billing
    def reseller_row(db, user, reseller_id):
        if user['role'] == 'reseller' and reseller_id == user['id']:
            pass
        elif user['role'] != 'superadmin':
            raise HTTPException(403, 'Bu işlem için yetkiniz yok')
        row = db.execute("SELECT id,username,company FROM users WHERE id=%s AND role='reseller'",
                         (reseller_id,)).fetchone()
        if not row:
            raise HTTPException(404, 'Bayi bulunamadı')
        return row

    def reseller_payload(db, user, reseller):
        from subscription_api import reseller_plan_keys
        settings = ctx.load_settings(db)
        row = ctx.reseller_settings_row(db, reseller['id']) or {}
        keys = sorted(reseller_plan_keys(db, reseller['id']))
        plans = db.execute('SELECT key,name FROM service_plans WHERE key = ANY(%s) ORDER BY name',
                           (keys,)).fetchall()
        prices = db.execute('SELECT * FROM billing_reseller_prices WHERE reseller_id=%s'
                            ' ORDER BY plan_key,currency,period', (reseller['id'],)).fetchall()
        fields = ('company_name', 'company_address', 'tax_office', 'tax_number', 'payment_info',
                  'invoice_note')
        return {
            'reseller_id': reseller['id'], 'username': reseller['username'],
            'settings': {**{k: row.get(k) or '' for k in fields},
                         'enabled': bool(row.get('enabled')), 'invoice_prefix': row.get('invoice_prefix'),
                         'warn_days': row.get('warn_days'), 'suspend_days': row.get('suspend_days')},
            'panel': {'warn_days': settings['warn_days'], 'suspend_days': settings['suspend_days'],
                      'issue_days_before': settings['issue_days_before'],
                      'invoice_prefix': settings['invoice_prefix']},
            'plans': [{'key': p['key'], 'name': p['name']} for p in plans],
            'prices': [{'plan_key': p['plan_key'], 'currency': p['currency'], 'period': p['period'],
                        'amount': _m(p['amount'])} for p in prices],
            'currencies': [ctx.currency_out(c) for c in ctx.currency_rows(db, enabled_only=True)],
            'can_toggle': user['role'] == 'superadmin',
        }

    @app.get('/billing/resellers')
    def list_reseller_billing(user=Depends(authenticate)):
        superadmin(user)
        with connect() as db:
            rows = db.execute(
                "SELECT u.id,u.username,u.company,coalesce(r.enabled,false) AS enabled,r.invoice_prefix,"
                "r.company_name FROM users u LEFT JOIN billing_reseller_settings r ON r.reseller_id=u.id"
                " WHERE u.role='reseller' AND u.deleted_at IS NULL ORDER BY u.username").fetchall()
        return {'resellers': [{'id': r['id'], 'username': r['username'],
                               'company_name': r['company_name'] or r['company'] or '',
                               'enabled': r['enabled'], 'invoice_prefix': r['invoice_prefix']}
                              for r in rows]}

    @app.get('/billing/resellers/{reseller_id}/settings')
    def get_reseller_billing(reseller_id: str, user=Depends(authenticate)):
        with connect() as db:
            return reseller_payload(db, user, reseller_row(db, user, reseller_id))

    @app.put('/billing/resellers/{reseller_id}/settings')
    def put_reseller_billing(reseller_id: str, body: ResellerBillingIn, user=Depends(authenticate)):
        with connect() as db:
            serialize(db)
            reseller = reseller_row(db, user, reseller_id)
            settings = ctx.load_settings(db)
            current = ctx.reseller_settings_row(db, reseller_id) or {}
            enabled = bool(current.get('enabled'))
            if body.enabled is not None and body.enabled != enabled:
                if user['role'] != 'superadmin':
                    raise HTTPException(403, 'Bayi ödeme takibi anahtarını yalnız süper yönetici değiştirir')
                enabled = body.enabled
            if enabled and not body.invoice_prefix:
                raise HTTPException(422, 'Bayi ödeme takibi için numara öneki gerekli')
            if body.invoice_prefix and body.invoice_prefix == settings['invoice_prefix']:
                raise HTTPException(409, 'Önek panelin önekiyle aynı olamaz')
            warn = settings['warn_days'] if body.warn_days is None else body.warn_days
            suspend = settings['suspend_days'] if body.suspend_days is None else body.suspend_days
            if warn > suspend:
                raise HTTPException(422, 'Uyarı günü askıya alma gününden büyük olamaz')
            data = body.model_dump(exclude={'enabled'})
            data['enabled'] = enabled
            try:
                with db.transaction():
                    db.execute(
                        'INSERT INTO billing_reseller_settings(reseller_id,' + ','.join(data) + ')'
                        ' VALUES(%s,' + ','.join(['%s'] * len(data)) + ')'
                        ' ON CONFLICT (reseller_id) DO UPDATE SET '
                        + ','.join(k + '=EXCLUDED.' + k for k in data) + ',updated_at=now()',
                        (reseller_id, *data.values()))
            except UniqueViolation:
                raise HTTPException(409, 'Bu önek başka bir bayi tarafından kullanılıyor') from None
            ctx.audit(db, user.get('id'), 'billing.reseller-settings', None,
                      {'reseller_id': reseller_id, 'enabled': enabled, 'invoice_prefix': body.invoice_prefix,
                       'warn_days': body.warn_days, 'suspend_days': body.suspend_days})
            return reseller_payload(db, user, reseller)

    @app.put('/billing/resellers/{reseller_id}/prices/{plan_key}')
    def put_reseller_prices(reseller_id: str, plan_key: str, body: PricesIn, user=Depends(authenticate)):
        from subscription_api import reseller_plan_keys
        with connect() as db:
            serialize(db)
            reseller = reseller_row(db, user, reseller_id)
            if plan_key not in reseller_plan_keys(db, reseller_id):
                raise HTTPException(404, 'Plan bulunamadı')
            for price in body.prices:
                if price.amount is None:
                    db.execute('DELETE FROM billing_reseller_prices WHERE reseller_id=%s AND plan_key=%s'
                               ' AND currency=%s AND period=%s',
                               (reseller_id, plan_key, price.currency, price.period))
                    continue
                ctx.require_currency(db, price.currency)
                db.execute('INSERT INTO billing_reseller_prices(reseller_id,plan_key,currency,period,amount)'
                           ' VALUES(%s,%s,%s,%s,%s) ON CONFLICT (reseller_id,plan_key,currency,period)'
                           ' DO UPDATE SET amount=EXCLUDED.amount,updated_at=now()',
                           (reseller_id, plan_key, price.currency, price.period, core.money(price.amount)))
            ctx.audit(db, user.get('id'), 'billing.reseller-prices', None,
                      {'reseller_id': reseller_id, 'plan_key': plan_key,
                       'prices': [p.model_dump(mode='json') for p in body.prices][:20]})
            return reseller_payload(db, user, reseller)
