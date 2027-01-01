"""Billing API and loop against a real PostgreSQL schema (CONTROL_TEST_DATABASE_URL).

Covers: tax/numbering through the API, the loop issue -> warn -> suspend ->
payment -> auto-resume, manual and traffic suspensions never auto-resumed,
billing_enabled=false never suspended, idempotency (sequential and concurrent
runs issue one invoice), and role scope (customer own, reseller own customers,
customer cannot record payments).
"""
import json
import threading
from datetime import date, timedelta
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient

from app import create_app
from database import connect
from identity import PASSWORDS
import billing_api
from subscription_api import suspend_rows

PW = 'CorrectHorseBatteryStaple'
DAY0 = date(2026, 12, 13)


class Clock:
    def __init__(self, today):
        self.today = today

    def __call__(self):
        return self.today


class Applier:
    def __init__(self):
        self.calls = 0

    def __call__(self):
        self.calls += 1
        return True


def make_sub(dsn, owner, reseller, hostname):
    with connect(dsn) as db:
        sid = str(uuid4())
        limits = db.execute("SELECT limits FROM service_plans WHERE key='micro'").fetchone()['limits']
        db.execute("INSERT INTO subscriptions(id,owner_user_id,reseller_id,plan_key,limits,hosting_kind)"
                   " VALUES(%s,%s,%s,'micro',%s,'dns_only')", (sid, owner, reseller, json.dumps(limits)))
        did = db.execute("INSERT INTO domains(subscription_id,hostname,kind,status)"
                         " VALUES(%s,%s,'primary','active') RETURNING id", (sid, hostname)).fetchone()['id']
        db.execute('UPDATE subscriptions SET primary_domain_id=%s WHERE id=%s', (did, sid))
    return sid


def sub_row(dsn, sid):
    with connect(dsn) as db:
        row = db.execute('SELECT * FROM subscriptions WHERE id=%s', (sid,)).fetchone()
        row['domain_status'] = db.execute(
            "SELECT status FROM domains WHERE subscription_id=%s AND kind='primary'", (sid,)).fetchone()['status']
        return row


@pytest.fixture
def bill(pg_dsn):
    clock, applier = Clock(DAY0), Applier()
    app = create_app(dsn=pg_dsn, runner=lambda *a: {'ok': True},
                     provisioner=lambda sid: {'status': 'ready'})
    app.state.billing_today = clock
    app.state.suspend_apply = applier
    with TestClient(app) as client:
        encoded = PASSWORDS.hash(PW)
        with connect(pg_dsn) as db:
            db.execute("INSERT INTO users(id,username,password_hash,role) VALUES"
                       "('u-root','root',%s,'superadmin')", (encoded,))
            db.execute("INSERT INTO users(id,username,password_hash,role) VALUES"
                       "('u-r1','r1',%s,'reseller'),('u-r2','r2',%s,'reseller')", (encoded, encoded))
            db.execute("INSERT INTO users(id,username,password_hash,role,reseller_id,company) VALUES"
                       "('u-c1','c1',%s,'customer','u-r1','C1 Ltd'),"
                       "('u-c2','c2',%s,'customer','u-r2',NULL)", (encoded, encoded))

        def login(name):
            response = client.post('/auth/login', json={'username': name, 'password': PW})
            assert response.status_code == 200, response.text
            return {'Authorization': 'Bearer ' + response.json()['access_token']}

        headers = {name: login(name) for name in ('root', 'r1', 'r2', 'c1', 'c2')}
        root = headers['root']
        r = client.put('/billing/plan-prices/micro', headers=root, json={'prices': [
            {'currency': 'TRY', 'period': 'monthly', 'amount': '100.00'},
            {'currency': 'TRY', 'period': 'yearly', 'amount': '1000'}]})
        assert r.status_code == 200, r.text
        r = client.put('/billing/settings', headers=root, json={
            'company_name': 'Codebool Test', 'payment_info': 'TR00 0000 0000 0000\nTest Bank',
            'invoice_prefix': 'CB', 'issue_days_before': 7, 'warn_days': 3, 'suspend_days': 7,
            'default_currency': 'TRY', 'default_tax_rate_id': None})
        assert r.status_code == 200, r.text
        yield client, headers, pg_dsn, clock, applier, app


def enable(client, headers, sid, first_due, **extra):
    r = client.patch('/billing/subscriptions/' + sid, headers=headers['root'],
                     json={'billing_enabled': True, 'first_due_date': first_due.isoformat(), **extra})
    assert r.status_code == 200, r.text
    return r.json()


def invoices(client, headers, who='root', **params):
    query = '&'.join('%s=%s' % kv for kv in params.items())
    r = client.get('/billing/invoices' + ('?' + query if query else ''), headers=headers[who])
    assert r.status_code == 200, r.text
    return r.json()


def pay(client, headers, invoice_id, amount, who='root'):
    return client.post('/billing/invoices/%s/payments' % invoice_id, headers=headers[who],
                       json={'amount': amount, 'method': 'bank_transfer', 'reference': 'DEK-1',
                             'paid_at': DAY0.isoformat()})


# ---------------------------------------------------------------- the loop
def test_existing_subscriptions_are_not_billed(bill):
    client, headers, dsn, clock, applier, app = bill
    sid = make_sub(dsn, 'u-c1', 'u-r1', 'old.example.test')
    assert sub_row(dsn, sid)['billing_enabled'] is False
    clock.today = DAY0 + timedelta(days=400)
    result = app.state.billing_run()
    assert result['issued'] == [] and result['suspended'] == []
    assert sub_row(dsn, sid)['status'] == 'active'


def test_full_cycle_issue_warn_suspend_pay_resume(bill):
    client, headers, dsn, clock, applier, app = bill
    sid = make_sub(dsn, 'u-c1', 'u-r1', 'cycle.example.test')
    due = DAY0 + timedelta(days=10)
    view = enable(client, headers, sid, due)
    assert view['price'] == '100.00' and view['tax_amount'] == '20.00' and view['total'] == '120.00'
    assert view['next_invoice_date'] == (due - timedelta(days=7)).isoformat()

    assert app.state.billing_run()['issued'] == []  # 10 days ahead, issue window is 7
    clock.today = due - timedelta(days=7)
    first = app.state.billing_run()
    assert first['issued'] == ['CB-2026-000001']
    assert app.state.billing_run()['issued'] == []  # idempotent
    inv = invoices(client, headers)['invoices'][0]
    assert (inv['subtotal'], inv['tax_amount'], inv['total']) == ('100.00', '20.00', '120.00')
    assert inv['tax_name'] == 'KDV %20' and inv['due_at'] == due.isoformat()
    assert inv['period_start'] == due.isoformat() and inv['period_end'] == '2027-01-23'
    assert inv['state'] == 'open' and inv['kind'] == 'renewal'

    clock.today = due + timedelta(days=2)
    assert app.state.billing_run()['warned'] == []
    clock.today = due + timedelta(days=3)
    assert app.state.billing_run()['warned'] == ['CB-2026-000001']
    assert app.state.billing_run()['warned'] == []
    summary = client.get('/billing/summary', headers=headers['c1']).json()
    assert summary['count'] == 1 and summary['warned'] and summary['overdue']
    assert summary['seller']['payment_info'].startswith('TR00')
    assert summary['totals'][0] == {'currency': 'TRY', 'unpaid': '120.00', 'overdue': '120.00',
                                    'count': 1, 'overdue_count': 1}

    clock.today = due + timedelta(days=6)
    assert app.state.billing_run()['suspended'] == []
    clock.today = due + timedelta(days=7)
    calls = applier.calls
    result = app.state.billing_run()
    assert result['suspended'] == [sid] and applier.calls == calls + 1
    row = sub_row(dsn, sid)
    assert row['status'] == 'suspended' and row['suspend_source'] == 'billing'
    assert row['suspend_reason'] == 'Ödenmemiş ödeme bildirimi: CB-2026-000001'
    assert row['domain_status'] == 'suspended'
    assert app.state.billing_run()['suspended'] == []
    summary = client.get('/billing/summary', headers=headers['c1']).json()
    assert summary['suspended'][0]['hostname'] == 'cycle.example.test'

    # Partial payment keeps it unpaid and suspended.
    r = pay(client, headers, inv['id'], '50.00')
    assert r.status_code == 201, r.text
    assert r.json()['status'] == 'unpaid' and r.json()['balance'] == '70.00'
    assert r.json()['resumed'] is False
    # 0.01 over the balance: accepted since 069, the excess goes to the balance.
    r = pay(client, headers, inv['id'], '70.01')
    assert r.status_code == 201 and r.json()['status'] == 'paid' and r.json()['resumed'] is True
    assert r.json()['credited'] == '0.01' and r.json()['balance'] == '0.00'
    row = sub_row(dsn, sid)
    assert row['status'] == 'active' and row['suspend_source'] is None and row['suspend_reason'] is None
    assert row['domain_status'] == 'active'
    assert row['paid_until'] == date(2027, 1, 23)
    assert pay(client, headers, inv['id'], '1').status_code == 409
    with connect(dsn) as db:
        events = [r['event'] for r in db.execute(
            'SELECT event FROM subscription_events WHERE subscription_id=%s ORDER BY id', (sid,))]
    for event in ('billing.subscription', 'billing.invoice-issue', 'billing.invoice-warn',
                  'billing.suspend', 'billing.payment', 'billing.invoice-paid', 'billing.resume'):
        assert event in events, event

    # Next period: issued 7 days before 2027-01-23; the counter is per year.
    clock.today = date(2027, 1, 16)
    assert app.state.billing_run()['issued'] == ['CB-2027-000001']


def test_payment_delete_reverts_paid_state(bill):
    client, headers, dsn, clock, applier, app = bill
    sid = make_sub(dsn, 'u-c1', 'u-r1', 'revert.example.test')
    enable(client, headers, sid, DAY0)
    app.state.billing_run()
    inv = invoices(client, headers)['invoices'][0]
    assert pay(client, headers, inv['id'], inv['total']).json()['status'] == 'paid'
    assert sub_row(dsn, sid)['paid_until'] == date(2027, 1, 13)
    payment = client.get('/billing/invoices/' + inv['id'], headers=headers['root']).json()['payments'][0]
    assert client.delete('/billing/payments/' + payment['id'], headers=headers['c1']).status_code == 403
    assert client.delete('/billing/payments/' + payment['id'], headers=headers['root']).status_code == 204
    again = client.get('/billing/invoices/' + inv['id'], headers=headers['root']).json()
    assert again['status'] == 'unpaid' and again['paid_amount'] == '0.00'
    assert sub_row(dsn, sid)['paid_until'] == DAY0


def test_manual_and_traffic_suspensions_are_never_auto_resumed(bill):
    client, headers, dsn, clock, applier, app = bill
    manual = make_sub(dsn, 'u-c1', 'u-r1', 'manual.example.test')
    traffic = make_sub(dsn, 'u-c1', 'u-r1', 'traffic.example.test')
    for sid in (manual, traffic):
        enable(client, headers, sid, DAY0)
    app.state.billing_run()
    r = client.post('/subscriptions/%s/suspend' % manual, headers=headers['root'])
    assert r.status_code == 200, r.text
    with connect(dsn) as db:
        assert suspend_rows(db, traffic, 'traffic', 'Aylık trafik kotası aşıldı')
    assert sub_row(dsn, manual)['suspend_source'] == 'manual'
    clock.today = DAY0 + timedelta(days=30)
    result = app.state.billing_run()
    assert result['suspended'] == [] and result['resumed'] == []
    for sid in (manual, traffic):
        inv = invoices(client, headers, subscription=sid)['invoices'][0]
        r = pay(client, headers, inv['id'], inv['total'])
        assert r.json()['status'] == 'paid' and r.json()['resumed'] is False
    app.state.billing_run()
    assert sub_row(dsn, manual)['status'] == 'suspended'
    assert sub_row(dsn, manual)['suspend_source'] == 'manual'
    assert sub_row(dsn, traffic)['status'] == 'suspended'
    assert sub_row(dsn, traffic)['suspend_source'] == 'traffic'
    # The administrator's own resume clears the source.
    assert client.post('/subscriptions/%s/resume' % manual, headers=headers['root']).status_code == 200
    assert sub_row(dsn, manual)['suspend_source'] is None


def test_billing_disabled_is_never_warned_or_suspended(bill):
    client, headers, dsn, clock, applier, app = bill
    sid = make_sub(dsn, 'u-c1', 'u-r1', 'off.example.test')
    r = client.post('/billing/invoices', headers=headers['root'], json={
        'subscription_id': sid, 'due_at': DAY0.isoformat(),
        'lines': [{'description': 'Kurulum', 'quantity': '1', 'unit_price': '10'}]})
    assert r.status_code == 201, r.text
    clock.today = DAY0 + timedelta(days=60)
    result = app.state.billing_run()
    assert result['warned'] == [] and result['suspended'] == []
    assert sub_row(dsn, sid)['status'] == 'active'


def test_turning_billing_off_resumes_a_billing_suspension(bill):
    client, headers, dsn, clock, applier, app = bill
    sid = make_sub(dsn, 'u-c1', 'u-r1', 'turnoff.example.test')
    enable(client, headers, sid, DAY0)
    app.state.billing_run()
    clock.today = DAY0 + timedelta(days=7)
    assert app.state.billing_run()['suspended'] == [sid]
    r = client.patch('/billing/subscriptions/' + sid, headers=headers['root'],
                     json={'billing_enabled': False})
    assert r.status_code == 200 and r.json()['resumed'] is True
    assert sub_row(dsn, sid)['status'] == 'active'


def test_cancel_and_due_date_change_lift_suspension(bill):
    client, headers, dsn, clock, applier, app = bill
    a = make_sub(dsn, 'u-c1', 'u-r1', 'cancel.example.test')
    b = make_sub(dsn, 'u-c1', 'u-r1', 'extend.example.test')
    enable(client, headers, a, DAY0)
    enable(client, headers, b, DAY0)
    app.state.billing_run()
    clock.today = DAY0 + timedelta(days=8)
    assert sorted(app.state.billing_run()['suspended']) == sorted([a, b])
    inv_a = invoices(client, headers, subscription=a)['invoices'][0]
    r = client.post('/billing/invoices/%s/cancel' % inv_a['id'], headers=headers['root'])
    assert r.status_code == 200 and r.json()['status'] == 'cancelled'
    assert sub_row(dsn, a)['status'] == 'active'
    # A cancelled period is never re-issued.
    assert app.state.billing_run()['issued'] == []
    inv_b = invoices(client, headers, subscription=b)['invoices'][0]
    r = client.patch('/billing/invoices/' + inv_b['id'], headers=headers['root'],
                     json={'due_at': (clock.today + timedelta(days=5)).isoformat()})
    assert r.status_code == 200 and r.json()['warned_at'] is None
    assert sub_row(dsn, b)['status'] == 'active'


def test_concurrent_runs_issue_one_invoice(bill):
    client, headers, dsn, clock, applier, app = bill
    sid = make_sub(dsn, 'u-c1', 'u-r1', 'race.example.test')
    enable(client, headers, sid, DAY0)
    errors = []

    def run():
        try:
            app.state.billing_run()
        except Exception as exc:  # pragma: no cover - surfaced below
            errors.append(exc)

    threads = [threading.Thread(target=run) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors
    assert invoices(client, headers, subscription=sid)['total'] == 1


def test_catch_up_and_yearly_period(bill):
    client, headers, dsn, clock, applier, app = bill
    sid = make_sub(dsn, 'u-c1', 'u-r1', 'yearly.example.test')
    enable(client, headers, sid, date(2028, 2, 29), period='yearly')
    clock.today = date(2028, 2, 25)
    assert len(app.state.billing_run()['issued']) == 1
    inv = invoices(client, headers, subscription=sid)['invoices'][0]
    assert inv['period_end'] == '2029-02-28' and inv['total'] == '1200.00'
    # Monthly catch-up: a first due date in the past issues every missed period
    # once, due today, never twice.
    late = make_sub(dsn, 'u-c1', 'u-r1', 'late.example.test')
    enable(client, headers, late, date(2028, 1, 31))
    result = app.state.billing_run()
    assert len(result['issued']) == 2
    rows = sorted(invoices(client, headers, subscription=late)['invoices'], key=lambda i: i['period_start'])
    assert [(i['period_start'], i['period_end']) for i in rows] == [
        ('2028-01-31', '2028-02-29'), ('2028-02-29', '2028-03-31')]
    assert rows[0]['due_at'] == '2028-02-25'
    assert app.state.billing_run()['issued'] == []


def test_zero_total_notice_is_settled_and_never_suspends(bill):
    client, headers, dsn, clock, applier, app = bill
    sid = make_sub(dsn, 'u-c1', 'u-r1', 'free.example.test')
    enable(client, headers, sid, DAY0, price_override='0')
    assert len(app.state.billing_run()['issued']) == 1
    inv = invoices(client, headers, subscription=sid)['invoices'][0]
    assert inv['total'] == '0.00' and inv['status'] == 'paid'
    assert sub_row(dsn, sid)['paid_until'] == date(2027, 1, 13)
    # A notice left unpaid by an older version, its subscription already suspended.
    with connect(dsn) as db:
        db.execute("UPDATE invoices SET status='unpaid',paid_at=NULL WHERE id=%s", (inv['id'],))
        suspend_rows(db, sid, 'billing', 'x')
    clock.today = DAY0 + timedelta(days=9)
    result = app.state.billing_run()
    assert result['resumed'] == [sid] and result['warned'] == [] and result['suspended'] == []
    assert sub_row(dsn, sid)['status'] == 'active'
    assert invoices(client, headers, subscription=sid)['invoices'][0]['status'] == 'paid'


def test_months_without_billing_are_not_asked_for_later(bill):
    client, headers, dsn, clock, applier, app = bill
    root = headers['root']
    sid = make_sub(dsn, 'u-c1', 'u-r1', 'pause.example.test')
    enable(client, headers, sid, DAY0)
    app.state.billing_run()
    inv = invoices(client, headers, subscription=sid)['invoices'][0]
    pay(client, headers, inv['id'], inv['total'])
    client.patch('/billing/subscriptions/' + sid, headers=root, json={'billing_enabled': False})
    clock.today = date(2027, 5, 20)
    # The form sends the unchanged first due date along.
    r = client.patch('/billing/subscriptions/' + sid, headers=root, json={
        'billing_enabled': True, 'first_due_date': DAY0.isoformat()})
    assert r.status_code == 200 and r.json()['next_period_start'] == '2027-05-13'
    app.state.billing_run()
    starts = sorted(i['period_start'] for i in invoices(client, headers, subscription=sid)['invoices'])
    assert starts == ['2026-12-13', '2027-05-13']


def test_only_a_suspension_unrelated_to_payment_skips_periods(bill):
    client, headers, dsn, clock, applier, app = bill
    root = headers['root']
    manual = make_sub(dsn, 'u-c1', 'u-r1', 'pause-manual.example.test')
    owing = make_sub(dsn, 'u-c1', 'u-r1', 'pause-owing.example.test')
    for sid in (manual, owing):
        enable(client, headers, sid, DAY0)
    app.state.billing_run()
    for inv in invoices(client, headers, subscription=manual)['invoices']:
        pay(client, headers, inv['id'], inv['total'])
    with connect(dsn) as db:
        suspend_rows(db, manual, 'manual', 'bakım')
    clock.today = DAY0 + timedelta(days=7)
    assert app.state.billing_run()['suspended'] == [owing]
    with connect(dsn) as db:
        db.execute("UPDATE subscriptions SET suspended_at='2026-12-20 10:00+00' WHERE id = ANY(%s::uuid[])",
                   ([manual, owing],))
    clock.today = date(2027, 3, 20)
    app.state.billing_run()
    assert client.patch('/subscriptions/' + manual, headers=root,
                        json={'status': 'active'}).status_code == 200
    for inv in invoices(client, headers, subscription=owing, status='unpaid')['invoices']:
        pay(client, headers, inv['id'], inv['total'])
    app.state.billing_run()

    def starts(sid):
        return sorted(i['period_start'] for i in invoices(client, headers, subscription=sid)['invoices'])
    assert starts(manual) == ['2026-12-13', '2027-03-13']
    assert starts(owing) == ['2026-12-13', '2027-01-13', '2027-02-13', '2027-03-13']


def test_first_due_date_cannot_cut_or_stretch_a_billed_period(bill):
    client, headers, dsn, clock, applier, app = bill
    root = headers['root']
    sid = make_sub(dsn, 'u-c1', 'u-r1', 'anchor.example.test')
    enable(client, headers, sid, DAY0)
    app.state.billing_run()  # billed to 2027-01-13
    for early in ('2026-12-30', '2027-01-12'):
        r = client.patch('/billing/subscriptions/' + sid, headers=root, json={'first_due_date': early})
        assert r.status_code == 422 and '13.01.2027' in r.json()['detail']
    r = client.patch('/billing/subscriptions/' + sid, headers=root, json={'first_due_date': '2027-01-30'})
    assert r.status_code == 200
    assert (r.json()['next_period_start'], r.json()['next_period_end']) == ('2027-01-30', '2027-02-28')


def test_one_failing_subscription_does_not_stop_the_others(bill, monkeypatch):
    client, headers, dsn, clock, applier, app = bill
    bad = make_sub(dsn, 'u-c1', 'u-r1', 'bad.example.test')
    good = make_sub(dsn, 'u-c1', 'u-r1', 'good.example.test')
    for sid in (bad, good):
        enable(client, headers, sid, DAY0)
    original = billing_api.create_invoice

    def create(db, *args, **kwargs):
        if str(kwargs['subscription_id']) == bad:
            raise RuntimeError('boom')
        return original(db, *args, **kwargs)
    monkeypatch.setattr(billing_api, 'create_invoice', create)
    for _ in range(2):
        assert app.state.billing_run()['failed'] == {bad: 'RuntimeError'}
    assert invoices(client, headers, subscription=good)['total'] == 1
    with connect(dsn) as db:
        assert db.execute("SELECT count(*) AS n FROM subscription_events WHERE subscription_id=%s"
                          " AND event='billing.issue-failed'", (bad,)).fetchone()['n'] == 1
        alerts = db.execute("SELECT status,scope,site_id,summary FROM alerts"
                            " WHERE rule='billing_issue_failed'").fetchall()
        assert len(alerts) == 1 and alerts[0]['status'] == 'open' and alerts[0]['scope'] == 'global'
        assert alerts[0]['site_id'] is None and 'RuntimeError' in alerts[0]['summary']
    monkeypatch.setattr(billing_api, 'create_invoice', original)
    assert app.state.billing_run()['failed'] == {}
    with connect(dsn) as db:
        assert db.execute("SELECT status FROM alerts WHERE rule='billing_issue_failed'").fetchone()['status'] == 'resolved'


# ------------------------------------------------------- manual + numbering
def test_manual_invoice_math_numbering_and_print(bill):
    client, headers, dsn, clock, applier, app = bill
    sid = make_sub(dsn, 'u-c1', 'u-r1', 'manual-inv.example.test')
    r = client.post('/billing/invoices', headers=headers['root'], json={
        'subscription_id': sid, 'due_at': DAY0.isoformat(), 'notes': 'Not <b>',
        'lines': [{'description': 'Kurulum <script>', 'quantity': '3', 'unit_price': '33.33'},
                  {'description': 'Ek', 'quantity': '1', 'unit_price': '0.01'}]})
    assert r.status_code == 201, r.text
    inv = r.json()
    assert inv['number'] == 'CB-2026-000001'
    assert (inv['subtotal'], inv['tax_amount'], inv['total']) == ('100.00', '20.00', '120.00')
    assert inv['customer_id'] == 'u-c1' and inv['reseller_id'] == 'u-r1'
    assert inv['buyer']['company'] == 'C1 Ltd' and inv['seller']['company_name'] == 'Codebool Test'
    zero = client.get('/billing/tax-rates', headers=headers['root']).json()['tax_rates']
    zero_id = next(t['id'] for t in zero if t['rate'] == '0.00')
    draft = client.post('/billing/invoices', headers=headers['root'], json={
        'customer_id': 'u-c2', 'tax_rate_id': zero_id, 'issue': False,
        'lines': [{'description': 'Danışmanlık', 'unit_price': '50'}]}).json()
    assert draft['number'] is None and draft['status'] == 'draft' and draft['total'] == '50.00'
    assert client.get('/billing/invoices/' + draft['id'], headers=headers['c2']).status_code == 404
    s = client.put('/billing/settings', headers=headers['root'], json={
        'invoice_prefix': 'KT', 'default_currency': 'TRY'})
    assert s.status_code == 200
    issued = client.post('/billing/invoices/%s/issue' % draft['id'], headers=headers['root']).json()
    assert issued['number'] == 'KT-2026-000002' and issued['status'] == 'unpaid'
    page = client.get('/billing/invoices/%s/print' % inv['id'], headers=headers['c1'])
    assert page.status_code == 200 and 'CB-2026-000001' in page.text
    assert '<script' not in page.text and 'style=' not in page.text and ' on' + 'click' not in page.text
    assert '&lt;script&gt;' in page.text and '/ui/invoice.css' in page.text
    assert 'KDV %20' in page.text and '120,00 TRY' in page.text
    assert client.get('/billing/invoices/%s/print' % inv['id'], headers=headers['c2']).status_code == 404
    bad = client.post('/billing/invoices', headers=headers['root'], json={
        'subscription_id': sid, 'lines': [{'description': 'x', 'unit_price': '1.005'}]})
    assert bad.status_code == 422


def test_currency_and_tax_settings(bill):
    client, headers, dsn, clock, applier, app = bill
    root = headers['root']
    assert client.patch('/billing/currencies/TRY', headers=root, json={'enabled': False}).status_code == 409
    sid = make_sub(dsn, 'u-c1', 'u-r1', 'usd.example.test')
    r = client.patch('/billing/subscriptions/' + sid, headers=root, json={'currency': 'USD'})
    assert r.status_code == 422  # disabled currency
    assert client.patch('/billing/currencies/USD', headers=root, json={'enabled': True}).status_code == 200
    view = enable(client, headers, sid, DAY0, currency='USD')
    assert view['price'] is None  # no USD price yet: nothing is issued
    assert app.state.billing_run()['skipped'] == {sid: 'no-price'}
    view = client.patch('/billing/subscriptions/' + sid, headers=root, json={'price_override': '9.99'}).json()
    assert view['price'] == '9.99' and view['price_source'] == 'override'
    assert view['tax_amount'] == '2.00' and view['total'] == '11.99'
    new = client.post('/billing/tax-rates', headers=root, json={'name': 'VAT', 'rate': '10', 'is_default': True})
    assert new.status_code == 201
    rates = client.get('/billing/tax-rates', headers=root).json()['tax_rates']
    assert [t['name'] for t in rates if t['is_default']] == ['VAT']
    assert client.get('/billing/settings', headers=root).json()['settings']['default_tax_rate_id'] == new.json()['id']
    assert client.delete('/billing/tax-rates/%s' % new.json()['id'], headers=root).status_code == 409
    view = client.get('/billing/subscriptions/' + sid, headers=root).json()
    assert view['tax_name'] == 'VAT' and view['tax_amount'] == '1.00'
    assert client.patch('/billing/subscriptions/' + sid, headers=root,
                        json={'price_override': None}).json()['price_source'] is None
    assert client.post('/billing/currencies', headers=root,
                       json={'code': 'GBP', 'name': 'Sterlin', 'symbol': '£'}).status_code == 201
    assert client.post('/billing/currencies', headers=root,
                       json={'code': 'GBP', 'name': 'Sterlin'}).status_code == 409
    assert client.put('/billing/settings', headers=root, json={
        'warn_days': 9, 'suspend_days': 7, 'default_currency': 'TRY'}).status_code == 422


# ----------------------------------------------------------------- scope
def test_scope_customer_reseller_and_mutations(bill):
    client, headers, dsn, clock, applier, app = bill
    s1 = make_sub(dsn, 'u-c1', 'u-r1', 'scope1.example.test')
    s2 = make_sub(dsn, 'u-c2', 'u-r2', 'scope2.example.test')
    enable(client, headers, s1, DAY0)
    enable(client, headers, s2, DAY0)
    app.state.billing_run()
    all_ids = {i['subscription_id'] for i in invoices(client, headers)['invoices']}
    assert all_ids == {s1, s2}
    assert {i['subscription_id'] for i in invoices(client, headers, 'c1')['invoices']} == {s1}
    assert {i['subscription_id'] for i in invoices(client, headers, 'c2')['invoices']} == {s2}
    assert {i['subscription_id'] for i in invoices(client, headers, 'r1')['invoices']} == {s1}
    assert {i['subscription_id'] for i in invoices(client, headers, 'r2')['invoices']} == {s2}
    inv1 = invoices(client, headers, 'c1')['invoices'][0]
    assert client.get('/billing/invoices/' + inv1['id'], headers=headers['c2']).status_code == 404
    assert client.get('/billing/invoices/' + inv1['id'], headers=headers['r2']).status_code == 404
    assert client.get('/billing/invoices/' + inv1['id'], headers=headers['r1']).status_code == 200
    assert client.get('/billing/subscriptions/' + s1, headers=headers['c1']).status_code == 200
    assert client.get('/billing/subscriptions/' + s1, headers=headers['c2']).status_code == 404
    assert client.get('/billing/subscriptions/' + s1, headers=headers['r2']).status_code == 404
    for who in ('c1', 'r1'):
        assert pay(client, headers, inv1['id'], '1', who=who).status_code == 403
        assert client.post('/billing/invoices/%s/cancel' % inv1['id'], headers=headers[who]).status_code == 403
        assert client.patch('/billing/subscriptions/' + s1, headers=headers[who],
                            json={'billing_enabled': False}).status_code == 403
        assert client.post('/billing/run', headers=headers[who]).status_code == 403
        assert client.get('/billing/settings', headers=headers[who]).status_code == 403
        assert client.put('/billing/plan-prices/micro', headers=headers[who],
                          json={'prices': []}).status_code == 403
    assert client.get('/billing/plan-prices', headers=headers['c1']).status_code == 403
    assert client.get('/billing/summary', headers=headers['c2']).json()['count'] == 1
    assert client.get('/billing/summary', headers=headers['r1']).json()['count'] == 1
    assert client.post('/billing/run', headers=headers['root']).status_code == 200
