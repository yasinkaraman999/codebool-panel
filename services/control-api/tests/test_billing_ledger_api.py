"""Payment notices part 2 (migration 069) against a real PostgreSQL schema.

Covers: overpayment to balance and automatic application to the next notice
(partial and full), refunds (to the customer reopens the notice and moves
paid_until back; to the balance leaves it paid), manual balance adjustment
and payout, proration on plan change (upgrade notice, downgrade credit,
override skipped), reseller billing (own prefix/counter, seller snapshot,
prices, warn/suspend days, scope), collections report and CSV exports,
server-side sorting, and the long-suspension admin alert.
"""
from datetime import date, timedelta

from database import connect
from test_billing_api import DAY0, bill, enable, invoices, make_sub, pay, sub_row  # noqa: F401

ROOT_ONLY = 'Bu işlem için yetkiniz yok'


def credit(client, headers, customer='u-c1', who='root'):
    r = client.get('/billing/customers/%s/credit' % customer, headers=headers[who])
    assert r.status_code == 200, r.text
    return {b['currency']: b['amount'] for b in r.json()['balances']}, r.json()


def adjust(client, headers, amount, note='düzeltme', customer='u-c1', who='root', **extra):
    return client.post('/billing/customers/%s/credit' % customer, headers=headers[who],
                       json={'currency': 'TRY', 'amount': amount, 'note': note, **extra})


def detail(client, headers, invoice_id, who='root'):
    r = client.get('/billing/invoices/' + invoice_id, headers=headers[who])
    assert r.status_code == 200, r.text
    return r.json()


def refund(client, headers, payment_id, amount, destination, who='root'):
    return client.post('/billing/payments/%s/refunds' % payment_id, headers=headers[who],
                       json={'amount': amount, 'destination': destination, 'method': 'bank_transfer',
                             'reference': 'IADE-1', 'note': 'test'})


# ------------------------------------------------------------ overpayment
def test_overpayment_goes_to_balance_and_is_applied_to_the_next_notice(bill):
    client, headers, dsn, clock, applier, app = bill
    sid = make_sub(dsn, 'u-c1', 'u-r1', 'over.example.test')
    enable(client, headers, sid, DAY0)
    app.state.billing_run()
    inv = invoices(client, headers, subscription=sid)['invoices'][0]
    r = pay(client, headers, inv['id'], '150')
    assert r.status_code == 201, r.text
    body = r.json()
    assert body['status'] == 'paid' and body['credited'] == '30.00' and body['paid_amount'] == '120.00'
    assert body['payments'][0]['credited'] == '30.00' and body['payments'][0]['refundable'] == '120.00'
    balances, data = credit(client, headers)
    assert balances == {'TRY': '30.00'} and data['entries'][0]['kind'] == 'overpayment'
    assert credit(client, headers, who='c1')[0] == {'TRY': '30.00'}  # customer reads own
    assert client.get('/billing/customers/u-c1/credit', headers=headers['c2']).status_code == 404
    assert client.get('/billing/customers/u-c1/credit', headers=headers['r2']).status_code == 404
    assert client.get('/billing/summary', headers=headers['c1']).json()['credit'] == [
        {'currency': 'TRY', 'amount': '30.00'}]

    # Next period: the 30 is applied automatically, the rest stays open.
    clock.today = date(2027, 1, 6)
    assert len(app.state.billing_run()['issued']) == 1
    nxt = [i for i in invoices(client, headers, subscription=sid)['invoices'] if i['id'] != inv['id']][0]
    assert nxt['credit_applied'] == '30.00' and nxt['paid_amount'] == '30.00'
    assert nxt['balance'] == '90.00' and nxt['status'] == 'unpaid'
    full = detail(client, headers, nxt['id'])
    assert full['payments'][0]['method'] == 'credit'
    assert full['payments'][0]['method_label'] == 'Bakiyeden düşülen'
    assert credit(client, headers)[0] == {}
    # Credit payments are not refundable; deleting one returns it to the balance.
    assert refund(client, headers, full['payments'][0]['id'], '10', 'balance').status_code == 422
    assert client.delete('/billing/payments/' + full['payments'][0]['id'],
                         headers=headers['root']).status_code == 204
    assert credit(client, headers)[0] == {'TRY': '30.00'}
    # The overpayment of a payment cannot be deleted once it was spent.
    adjust(client, headers, '-30.00')
    first_payment = detail(client, headers, inv['id'])['payments'][0]['id']
    r = client.delete('/billing/payments/' + first_payment, headers=headers['root'])
    assert r.status_code == 409


def test_balance_fully_covers_a_renewal(bill):
    client, headers, dsn, clock, applier, app = bill
    sid = make_sub(dsn, 'u-c1', 'u-r1', 'covered.example.test')
    due = DAY0 + timedelta(days=5)
    enable(client, headers, sid, due)
    assert adjust(client, headers, '200').status_code == 201
    result = app.state.billing_run()
    assert len(result['issued']) == 1
    inv = invoices(client, headers, subscription=sid)['invoices'][0]
    assert inv['status'] == 'paid' and inv['credit_applied'] == '120.00'
    assert sub_row(dsn, sid)['paid_until'] == date(2027, 1, 18)
    assert credit(client, headers)[0] == {'TRY': '80.00'}
    # A manual notice takes the rest; partially covered stays unpaid.
    r = client.post('/billing/invoices', headers=headers['root'], json={
        'subscription_id': sid, 'lines': [{'description': 'Ek iş', 'unit_price': '100'}]})
    assert r.status_code == 201, r.text
    assert r.json()['credit_applied'] == '80.00' and r.json()['balance'] == '40.00'
    assert r.json()['status'] == 'unpaid'


# ------------------------------------------------------- manual + payout
def test_manual_adjustment_and_payout(bill):
    client, headers, dsn, clock, applier, app = bill
    assert adjust(client, headers, '50').status_code == 201
    r = adjust(client, headers, '20', note='Havale ile iade', payout=True)
    assert r.status_code == 201
    assert {b['currency']: b['amount'] for b in r.json()['balances']} == {'TRY': '30.00'}
    assert r.json()['entries'][0]['kind'] == 'refund' and r.json()['entries'][0]['amount'] == '-20.00'
    assert adjust(client, headers, '-31').status_code == 422  # never below zero
    assert adjust(client, headers, '0').status_code == 422
    assert client.post('/billing/customers/u-c1/credit', headers=headers['root'],
                       json={'currency': 'TRY', 'amount': '5', 'note': ''}).status_code == 422
    assert adjust(client, headers, '5', who='c1').status_code == 403
    assert adjust(client, headers, '5', who='r1').status_code == 403  # r1 does not bill
    assert adjust(client, headers, '5', who='r2').status_code == 404  # not its customer


# ---------------------------------------------------------------- refunds
def test_refund_to_customer_reopens_the_notice_and_to_balance_does_not(bill):
    client, headers, dsn, clock, applier, app = bill
    sid = make_sub(dsn, 'u-c1', 'u-r1', 'refund.example.test')
    enable(client, headers, sid, DAY0)
    app.state.billing_run()
    inv = invoices(client, headers, subscription=sid)['invoices'][0]
    assert pay(client, headers, inv['id'], '120').json()['status'] == 'paid'
    assert sub_row(dsn, sid)['paid_until'] == date(2027, 1, 13)
    payment = detail(client, headers, inv['id'])['payments'][0]['id']
    for who in ('c1', 'r1'):
        assert refund(client, headers, payment, '1', 'customer', who=who).status_code == 403
    r = refund(client, headers, payment, '20', 'customer')
    assert r.status_code == 201, r.text
    body = r.json()
    assert body['unpaid_again'] is True and body['status'] == 'unpaid'
    assert body['paid_amount'] == '100.00' and body['balance'] == '20.00'
    assert body['refunds'][0]['destination'] == 'customer' and body['refunds'][0]['amount'] == '20.00'
    assert sub_row(dsn, sid)['paid_until'] == DAY0
    assert refund(client, headers, payment, '100.01', 'balance').status_code == 422
    r = refund(client, headers, payment, '50', 'balance')
    assert r.status_code == 201 and r.json()['paid_amount'] == '100.00'
    assert r.json()['payments'][0]['refundable'] == '50.00'
    assert credit(client, headers)[0] == {'TRY': '50.00'}
    # A payment with refunds cannot be deleted.
    assert client.delete('/billing/payments/' + payment, headers=headers['root']).status_code == 409
    # Paying the reopened rest settles it again and paid_until moves forward.
    assert pay(client, headers, inv['id'], '20').json()['status'] == 'paid'
    assert sub_row(dsn, sid)['paid_until'] == date(2027, 1, 13)
    with connect(dsn) as db:
        events = {r['event'] for r in db.execute(
            'SELECT event FROM subscription_events WHERE subscription_id=%s', (sid,))}
    assert 'billing.refund' in events


# --------------------------------------------------------------- proration
def test_proration_upgrade_downgrade_and_override(bill):
    client, headers, dsn, clock, applier, app = bill
    root = headers['root']
    assert client.put('/billing/plan-prices/small', headers=root, json={'prices': [
        {'currency': 'TRY', 'period': 'monthly', 'amount': '200'}]}).status_code == 200
    sid = make_sub(dsn, 'u-c1', 'u-r1', 'prorate.example.test')
    enable(client, headers, sid, DAY0)  # period 2026-12-13 .. 2027-01-13 (31 days)
    app.state.billing_run()
    inv = invoices(client, headers, subscription=sid)['invoices'][0]
    pay(client, headers, inv['id'], inv['total'])
    clock.today = date(2026, 12, 29)  # 15 of 31 days left
    r = client.patch('/subscriptions/' + sid, headers=root, json={'plan_key': 'small'})
    assert r.status_code == 200, r.text
    pro = r.json()['proration']
    # 100 * 15/31 = 48.387 -> 48.39; tax 20 % -> 9.68.
    assert pro['status'] == 'invoiced' and pro['amount'] == '48.39' and pro['total'] == '58.07'
    notice = detail(client, headers, pro['invoice_id'])
    assert notice['lines'][0]['description'] == 'Plan farkı (Micro → Small), 29.12.2026 – 12.01.2027'
    assert notice['kind'] == 'manual' and notice['subscription_id'] == sid
    assert pay(client, headers, notice['id'], notice['total']).json()['status'] == 'paid'
    r = client.patch('/subscriptions/' + sid, headers=root, json={'plan_key': 'micro'})
    assert r.status_code == 200, r.text
    assert r.json()['proration'] == {'status': 'credited', 'amount': '58.07', 'currency': 'TRY'}
    assert credit(client, headers)[0] == {'TRY': '58.07'}
    # A custom price: no automatic proration, and the response says so.
    client.patch('/billing/subscriptions/' + sid, headers=root, json={'price_override': '150'})
    r = client.patch('/subscriptions/' + sid, headers=root, json={'plan_key': 'small'})
    assert r.status_code == 200
    assert r.json()['proration']['status'] == 'skipped' and r.json()['proration']['reason'] == 'override'
    # Billing off: nothing.
    off = make_sub(dsn, 'u-c1', 'u-r1', 'prorate-off.example.test')
    r = client.patch('/subscriptions/' + off, headers=root, json={'plan_key': 'small'})
    assert r.json()['proration'] == {'status': 'skipped', 'reason': 'disabled'}


def set_plan(client, headers, sid, plan):
    r = client.patch('/subscriptions/' + sid, headers=headers['root'], json={'plan_key': plan})
    assert r.status_code == 200, r.text
    return r.json()['proration']


def small_prices(client, headers, monthly='200', yearly='2000'):
    assert client.put('/billing/plan-prices/small', headers=headers['root'], json={'prices': [
        {'currency': 'TRY', 'period': 'monthly', 'amount': monthly},
        {'currency': 'TRY', 'period': 'yearly', 'amount': yearly}]}).status_code == 200


def test_proration_uses_what_was_invoiced_not_todays_settings(bill):
    client, headers, dsn, clock, applier, app = bill
    root = headers['root']
    small_prices(client, headers)
    sid = make_sub(dsn, 'u-c1', 'u-r1', 'invoiced.example.test')
    enable(client, headers, sid, DAY0)
    app.state.billing_run()
    # The open period stays monthly at 100 TRY whatever is chosen for the next one.
    r = client.patch('/billing/subscriptions/' + sid, headers=root, json={'period': 'yearly'})
    assert r.status_code == 200
    client.put('/billing/plan-prices/micro', headers=root, json={'prices': [
        {'currency': 'TRY', 'period': 'monthly', 'amount': '150'}]})
    clock.today = date(2026, 12, 23)  # 21 of 31 days left
    pro = set_plan(client, headers, sid, 'small')
    assert pro['status'] == 'invoiced' and pro['amount'] == '67.74' and pro['currency'] == 'TRY'


def test_downgrade_credit_waits_for_payment_and_is_taken_back(bill):
    client, headers, dsn, clock, applier, app = bill
    root = headers['root']
    small_prices(client, headers)
    sid = make_sub(dsn, 'u-c1', 'u-r1', 'unpaid-down.example.test')
    enable(client, headers, sid, DAY0)
    app.state.billing_run()
    inv = invoices(client, headers, subscription=sid)['invoices'][0]
    clock.today = date(2026, 12, 29)  # 15 of 31 days left
    up = set_plan(client, headers, sid, 'small')
    assert up['total'] == '58.07'
    # The upgrade notice is unpaid: no credit yet, and none after cancelling it.
    down = set_plan(client, headers, sid, 'micro')
    assert down['status'] == 'pending' and down['amount'] == '58.07' and down['message']
    assert credit(client, headers)[0] == {}
    assert client.post('/billing/invoices/%s/cancel' % up['invoice_id'], headers=root).status_code == 200
    assert credit(client, headers)[0] == {}

    # Paid upgrade, then downgrade: the credit follows the payment of that notice.
    up = set_plan(client, headers, sid, 'small')
    assert set_plan(client, headers, sid, 'micro')['status'] == 'pending'
    assert pay(client, headers, up['invoice_id'], up['total']).json()['status'] == 'paid'
    assert credit(client, headers)[0] == {'TRY': '58.07'}
    payment = detail(client, headers, up['invoice_id'])['payments'][0]['id']
    assert client.delete('/billing/payments/' + payment, headers=root).status_code == 204
    assert credit(client, headers)[0] == {}
    assert pay(client, headers, up['invoice_id'], up['total']).status_code == 201
    payment = detail(client, headers, up['invoice_id'])['payments'][0]['id']
    # Spent credit: the notice cannot become unpaid again.
    assert adjust(client, headers, '-58.07').status_code == 201
    assert client.delete('/billing/payments/' + payment, headers=root).status_code == 409
    assert refund(client, headers, payment, '58.07', 'customer').status_code == 409
    assert detail(client, headers, up['invoice_id'])['status'] == 'paid'
    # The renewal itself was never touched.
    assert detail(client, headers, inv['id'])['status'] == 'unpaid'


def test_reused_prefix_continues_after_its_highest_number(bill):
    client, headers, dsn, clock, applier, app = bill
    root = headers['root']
    base = {'company_name': 'Bayi', 'enabled': True}

    def use(reseller, prefix):
        r = client.put('/billing/resellers/%s/settings' % reseller, headers=root,
                       json={**base, 'invoice_prefix': prefix})
        assert r.status_code == 200, r.text

    def notice(customer):
        r = client.post('/billing/invoices', headers=root, json={
            'customer_id': customer, 'lines': [{'description': 'x', 'unit_price': '1'}]})
        assert r.status_code == 201, r.text
        return r.json()['number']

    use('u-r1', 'AB')
    assert [notice('u-c1'), notice('u-c1')] == ['AB-2026-000001', 'AB-2026-000002']
    use('u-r1', 'XY')
    use('u-r2', 'AB')
    assert [notice('u-c2'), notice('u-c2')] == ['AB-2026-000003', 'AB-2026-000004']


# ------------------------------------------------------- reseller billing
def test_reseller_bills_its_own_customers(bill):
    client, headers, dsn, clock, applier, app = bill
    root, r1, r2 = headers['root'], headers['r1'], headers['r2']
    base = {'company_name': 'Bayi Bir Ltd', 'payment_info': 'TR11 1111', 'invoice_prefix': 'R1'}
    assert client.put('/billing/resellers/u-r1/settings', headers=root,
                      json={**base, 'invoice_prefix': 'CB', 'enabled': True}).status_code == 409
    assert client.put('/billing/resellers/u-r1/settings', headers=root,
                      json={**base, 'invoice_prefix': None, 'enabled': True}).status_code == 422
    assert client.put('/billing/resellers/u-r1/settings', headers=r1,
                      json={**base, 'enabled': True}).status_code == 403  # switch is admin-only
    r = client.put('/billing/resellers/u-r1/settings', headers=root, json={**base, 'enabled': True})
    assert r.status_code == 200 and r.json()['settings']['enabled'] is True
    assert client.put('/billing/resellers/u-r2/settings', headers=root,
                      json={'invoice_prefix': 'R1'}).status_code == 409  # prefix taken
    assert client.get('/billing/resellers/u-r1/settings', headers=r2).status_code == 403
    assert client.get('/billing/resellers', headers=r1).status_code == 403
    r = client.put('/billing/resellers/u-r1/settings', headers=r1,
                   json={**base, 'company_name': 'Bayi Bir AŞ', 'suspend_days': 2, 'warn_days': 1})
    assert r.status_code == 200 and r.json()['settings']['enabled'] is True
    assert client.put('/billing/settings', headers=root, json={
        'invoice_prefix': 'R1', 'default_currency': 'TRY'}).status_code == 409
    assert client.put('/billing/resellers/u-r1/prices/micro', headers=r1, json={'prices': [
        {'currency': 'TRY', 'period': 'monthly', 'amount': '80'}]}).status_code == 200
    assert client.put('/billing/resellers/u-r1/prices/legacy', headers=r1,
                      json={'prices': []}).status_code == 404
    for path, method in (('/billing/settings', 'get'), ('/billing/run', 'post')):
        assert getattr(client, method)(path, headers=r1).status_code == 403
    assert client.put('/billing/plan-prices/micro', headers=r1, json={'prices': []}).status_code == 403
    assert client.post('/billing/currencies', headers=r1,
                       json={'code': 'GBP', 'name': 'x'}).status_code == 403

    s1 = make_sub(dsn, 'u-c1', 'u-r1', 'bayi.example.test')
    s2 = make_sub(dsn, 'u-c2', 'u-r2', 'panel.example.test')
    r = client.patch('/billing/subscriptions/' + s1, headers=r1,
                     json={'billing_enabled': True, 'first_due_date': DAY0.isoformat()})
    assert r.status_code == 200, r.text
    assert r.json()['price'] == '80.00' and r.json()['billed_by'] == 'reseller'
    assert client.patch('/billing/subscriptions/' + s2, headers=r2,
                        json={'billing_enabled': True}).status_code == 403  # r2 does not bill
    enable(client, headers, s2, DAY0)
    app.state.billing_run()
    mine = invoices(client, headers, 'r1')['invoices']
    assert [i['number'] for i in mine] == ['R1-2026-000001']
    assert mine[0]['seller_id'] == 'u-r1' and mine[0]['total'] == '96.00'
    assert detail(client, headers, mine[0]['id'], 'c1')['seller']['company_name'] == 'Bayi Bir AŞ'
    theirs = invoices(client, headers, subscription=s2)['invoices'][0]
    assert theirs['number'] == 'CB-2026-000001' and theirs['seller_id'] is None
    assert client.get('/billing/summary', headers=headers['c1']).json()['seller']['payment_info'] == 'TR11 1111'
    # r1 records payments on its own notices only.
    assert pay(client, headers, theirs['id'], '1', who='r1').status_code == 404
    assert pay(client, headers, theirs['id'], '1', who='r2').status_code == 403
    # r1 draft + issue uses its own counter.
    r = client.post('/billing/invoices', headers=r1, json={
        'subscription_id': s1, 'issue': False, 'lines': [{'description': 'Kurulum', 'unit_price': '10'}]})
    assert r.status_code == 201, r.text
    assert any(i['id'] == r.json()['id'] for i in invoices(client, headers, 'r1', status='draft')['invoices'])
    issued = client.post('/billing/invoices/%s/issue' % r.json()['id'], headers=r1)
    assert issued.status_code == 200 and issued.json()['number'] == 'R1-2026-000002'
    assert client.post('/billing/invoices', headers=r1, json={
        'subscription_id': s2, 'lines': [{'description': 'x', 'unit_price': '1'}]}).status_code == 404
    # Reseller days: suspend 2 days after due for R1 notices, 7 for the panel's.
    clock.today = DAY0 + timedelta(days=2)
    result = app.state.billing_run()
    assert result['suspended'] == [s1]
    r = pay(client, headers, issued.json()['id'], '12', who='r1')
    assert r.status_code == 201 and r.json()['status'] == 'paid' and r.json()['resumed'] is False
    r = pay(client, headers, mine[0]['id'], '96', who='r1')
    assert r.status_code == 201 and r.json()['status'] == 'paid' and r.json()['resumed'] is True
    # Turning the switch off: r1 no longer manages, the panel bills again.
    client.put('/billing/resellers/u-r1/settings', headers=root, json={**base, 'enabled': False})
    assert pay(client, headers, issued.json()['id'], '1', who='r1').status_code == 403
    assert client.get('/billing/subscriptions/' + s1, headers=root).json()['billed_by'] == 'panel'


# ----------------------------------------------------- reports + exports
def test_collections_report_and_csv(bill):
    client, headers, dsn, clock, applier, app = bill
    root = headers['root']
    s1 = make_sub(dsn, 'u-c1', 'u-r1', 'report1.example.test')
    s2 = make_sub(dsn, 'u-c2', 'u-r2', 'report2.example.test')
    enable(client, headers, s1, DAY0)
    enable(client, headers, s2, DAY0)
    app.state.billing_run()
    i1 = invoices(client, headers, subscription=s1)['invoices'][0]
    r = client.post('/billing/invoices/%s/payments' % i1['id'], headers=root,
                    json={'amount': '150', 'method': 'cash', 'reference': '=cmd'})
    assert r.status_code == 201
    payment = r.json()['payments'][0]['id']
    assert refund(client, headers, payment, '20', 'customer').status_code == 201
    assert adjust(client, headers, '10', payout=True).status_code == 201  # from the 30 overpayment
    today = date.today()
    q = '?from=%s&to=%s' % ((today - timedelta(days=300)).isoformat(), (today + timedelta(days=300)).isoformat())
    r = client.get('/billing/reports/collections' + q + '&group=year', headers=root)
    assert r.status_code == 200, r.text
    total = r.json()['totals'][0]
    assert total['currency'] == 'TRY' and total['issued'] == '240.00' and total['count'] == 2
    assert total['received'] == '150.00' and total['refunded'] == '30.00' and total['collected'] == '120.00'
    assert total['outstanding'] == '140.00'  # 20 reopened on i1 + 120 on i2
    mine = client.get('/billing/reports/collections' + q, headers=headers['r2']).json()['totals'][0]
    assert mine['issued'] == '120.00' and mine['received'] == '0.00'
    assert client.get('/billing/reports/collections' + q, headers=headers['c1']).status_code == 403
    assert client.get('/billing/reports/collections?group=week', headers=root).status_code == 422
    assert client.get('/billing/reports/collections?from=2026-05-01&to=2026-01-01',
                      headers=root).status_code == 422
    csv = client.get('/billing/reports/payments.csv' + q, headers=root)
    assert csv.status_code == 200 and csv.headers['content-type'].startswith('text/csv')
    text = csv.content.decode('utf-8')
    assert text.startswith('\ufeffTarih;Tür;Bildirim no;') and '150,00' in text and '-20,00' in text
    assert "'=cmd" in text and 'Bakiyeden iade' in text
    inv_csv = client.get('/billing/invoices.csv' + q + '&status=unpaid', headers=headers['r2'])
    assert inv_csv.status_code == 200
    lines = inv_csv.content.decode('utf-8').strip().split('\r\n')
    assert len(lines) == 2 and 'report2.example.test' in lines[1] and '120,00' in lines[1]
    assert client.get('/billing/invoices.csv', headers=headers['c1']).status_code == 403


def test_invoice_list_sorting(bill):
    client, headers, dsn, clock, applier, app = bill
    for name, price in (('a', '30'), ('b', '10'), ('c', '20')):
        sid = make_sub(dsn, 'u-c1', 'u-r1', name + '.sort.example.test')
        client.post('/billing/invoices', headers=headers['root'], json={
            'subscription_id': sid, 'lines': [{'description': name, 'unit_price': price}]})
    totals = [i['total'] for i in invoices(client, headers, sort='total', dir='desc')['invoices']]
    assert totals == ['36.00', '24.00', '12.00']
    totals = [i['total'] for i in invoices(client, headers, sort='total', dir='asc')['invoices']]
    assert totals == ['12.00', '24.00', '36.00']
    numbers = [i['number'] for i in invoices(client, headers, sort='number')['invoices']]
    assert numbers == sorted(numbers)
    for bad in ('sort=total;drop', 'sort=customer_username', 'sort=total&dir=up'):
        assert client.get('/billing/invoices?' + bad, headers=headers['root']).status_code == 422


# ------------------------------------------------------ long suspension
def test_long_suspension_alert_opens_once_and_resolves(bill):
    client, headers, dsn, clock, applier, app = bill
    sid = make_sub(dsn, 'u-c1', 'u-r1', 'long.example.test')
    enable(client, headers, sid, DAY0)
    app.state.billing_run()
    clock.today = DAY0 + timedelta(days=7)
    assert app.state.billing_run()['suspended'] == [sid]
    with connect(dsn) as db:
        db.execute("UPDATE subscriptions SET suspended_at='2026-12-20 10:00+00' WHERE id=%s", (sid,))

    def open_alerts():
        with connect(dsn) as db:
            return db.execute("SELECT * FROM alerts WHERE rule='billing_long_suspension'"
                              " AND status<>'resolved'").fetchall()
    clock.today = date(2027, 1, 18)  # 29 days
    assert app.state.billing_run()['long_suspended'] == [] and open_alerts() == []
    clock.today = date(2027, 1, 19)  # 30 days
    assert app.state.billing_run()['long_suspended'] == [sid]
    app.state.billing_run()
    rows = open_alerts()
    assert len(rows) == 1 and rows[0]['severity'] == 'warning'
    assert rows[0]['summary'] == 'Ödenmediği için 30 gündür askıda: long.example.test — silinmeye aday'
    assert sub_row(dsn, sid)['status'] == 'suspended'  # never deleted or changed
    # 0 = off: the alert resolves.
    client.put('/billing/settings', headers=headers['root'], json={
        'default_currency': 'TRY', 'long_suspension_days': 0})
    app.state.billing_run()
    assert open_alerts() == []
    client.put('/billing/settings', headers=headers['root'], json={'default_currency': 'TRY'})
    app.state.billing_run()
    assert len(open_alerts()) == 1
    # Paying ends the suspension; the alert resolves.
    for inv in invoices(client, headers, subscription=sid, status='unpaid')['invoices']:
        pay(client, headers, inv['id'], inv['balance'])
    assert sub_row(dsn, sid)['status'] == 'active'
    app.state.billing_run()
    assert open_alerts() == []
