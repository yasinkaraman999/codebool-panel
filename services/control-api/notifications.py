"""Configurable notification e-mails: types, toggles, emit and state scans.

Two producers feed the platform mailer (mailer.py):

* event hooks call :func:`emit_customer` / :func:`emit_operator` inside the
  transaction that records the event (invoice issued, payment recorded,
  subscription suspended/resumed, password reset). The insert runs in a
  savepoint, so a mail problem can never roll back the business change;
* :func:`scan` runs on the mailer timer (every 30 s) and turns durable state
  into mail: due-date reminders, quota warnings, site alerts, welcome mails,
  new-customer notices and the operator's daily digest.

Every mail carries a stable idempotency key (``mail_outbox`` has a UNIQUE
index on it), so retries, restarts and overlapping timer runs never send the
same event twice. The master switch (``mail_settings.enabled``) and the
per-type switch (``notification_types``) are checked when a mail is queued and
again by the mailer right before delivery (:func:`send_allowed`).
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import secrets
from datetime import date, datetime, timedelta, timezone

import mail_templates

log = logging.getLogger('cloudpanel.notify')

RESET_MINUTES = 30
WELCOME_HOURS = 72
ALERT_WINDOW = timedelta(hours=1)
WELCOME_WINDOW = timedelta(hours=24)
TZ_NAME = os.environ.get('CONTROL_BILLING_TZ', 'Europe/Istanbul')

# key -> (audience, template, label, description, default)
TYPES = {
    'welcome': ('customer', 'welcome', 'Hoş geldin ve panel girişi',
                'Yeni müşteriye kullanıcı adı ve tek kullanımlık "parolamı belirle" bağlantısı (parola gönderilmez).', True),
    'password_reset': ('customer', 'password_reset', 'Şifre sıfırlama',
                       'Giriş ekranındaki "Şifremi unuttum" isteğine 30 dakika geçerli bağlantı. Kapalıysa sıfırlama e-postası gönderilmez.', True),
    'invoice_new': ('customer', 'invoice_new', 'Yeni ödeme bildirimi', 'Ödeme bildirimi oluşturulduğunda.', True),
    'invoice_due': ('customer', 'invoice_due', 'Vade hatırlatması',
                    'Son ödeme tarihinden belirtilen gün kadar önce, ödenmemiş ödeme bildirimleri için.', True),
    'payment_received': ('customer', 'payment_received', 'Ödeme alındı', 'Ödeme bildirimine ödeme kaydedildiğinde.', True),
    'invoice_overdue': ('customer', 'invoice_overdue', 'Gecikme uyarısı',
                        'Ödeme ayarlarındaki uyarı gününde (vade + uyarı günü).', True),
    'suspended': ('customer', 'suspended', 'Askıya alındı',
                  'Abonelik askıya alındığında (ödeme, trafik kotası veya yönetici).', True),
    'resumed': ('customer', 'resumed', 'Tekrar açıldı', 'Askıdaki abonelik yeniden açıldığında.', True),
    'quota_warning': ('customer', 'quota_warning', 'Disk / veritabanı / posta / trafik kotası dolmak üzere',
                      'Kullanım belirtilen yüzdeyi geçtiğinde; her seviye ve ay için bir kez.', True),
    'site_alert': ('customer', 'site_alert', 'Site güvenlik ve SSL uyarıları',
                   'Sitede zararlı yazılım, SSL veya sağlık uyarısı açıldığında müşterinin hesap e-postasına.', True),
    'op_backup': ('operator', 'backup_failed', 'Yedek başarısız / yedek eski',
                  'Yedek hata verdiğinde veya son başarılı yedek 26 saatten eskiyse.', True),
    'op_disk': ('operator', 'disk_alert', 'Disk dolmak üzere',
                'Sunucu diski uyarı (%85) veya kritik (%95) eşiğini geçtiğinde.', True),
    'op_critical': ('operator', 'alert_critical', 'Servis çöktü / kritik uyarılar',
                    'Kritik izleme uyarıları ve WAF yanlış pozitif artışı.', True),
    'op_daily_digest': ('operator', 'daily_digest', 'Günlük özet',
                        'Her gün belirtilen saatte uyarı, yedek, ödeme bildirimi ve e-posta özeti.', True),
    'op_warning_digest': ('operator', 'alert_warning_digest', 'Saatlik uyarı özeti',
                          'Açık uyarı varsa saatte en çok bir özet (gürültülü olabilir).', False),
    'op_login': ('operator', 'login_notice', 'Panele yönetici girişi',
                 'Yönetici hesabıyla girildiğinde; izinsiz adresten doğru parola denenirse de. Aynı adres için günde bir kez.', True),
    'op_ssh_login': ('operator', 'login_notice', 'Sunucuya SSH girişi',
                     'Sunucunun komut satırına girildiğinde. Aynı hesap ve adres için günde bir kez.', True),
    'op_new_customer': ('operator', 'new_customer', 'Yeni müşteri', 'Yeni müşteri hesabı oluşturulduğunda.', False),
    'op_payment': ('operator', 'payment_operator', 'Ödeme alındı (operatör)',
                   'Bir ödeme bildirimine ödeme kaydedildiğinde operatöre de bilgi.', False),
}
TEMPLATE_TYPE = {spec[1]: key for key, spec in TYPES.items()}
TEMPLATE_TYPE.update({'backup_stale': 'op_backup', 'waf_fp_spike': 'op_critical'})
DISK_RULES = ('disk_used', 'disk_forecast')


# ------------------------------------------------------------------ settings

def _safe_one(db, sql, params=()):
    """One optional row; a failing query never poisons the caller's
    transaction (it runs in a savepoint)."""
    try:
        with db.transaction():
            return db.execute(sql, params).fetchone()
    except Exception:  # noqa: BLE001
        return None


def _safe_all(db, sql, params=()):
    try:
        with db.transaction():
            return db.execute(sql, params).fetchall()
    except Exception:  # noqa: BLE001
        return []


def settings(db):
    row = _safe_one(db, 'SELECT * FROM notification_settings WHERE id')
    out = {'panel_url': '', 'due_reminder_days': 3, 'quota_threshold_pct': 90,
           'digest_time': '08:00', 'since': None}
    if row:
        out.update({key: row[key] for key in out if key in row})
    return out


def type_states(db):
    states = {key: spec[4] for key, spec in TYPES.items()}
    for row in _safe_all(db, 'SELECT key, enabled FROM notification_types'):
        if row['key'] in states:
            states[row['key']] = bool(row['enabled'])
    return states


def type_enabled(db, key):
    if key not in TYPES:
        return False
    return type_states(db).get(key, False)


def master_enabled(db):
    row = _safe_one(db, 'SELECT enabled FROM mail_settings WHERE id')
    return bool(row and row['enabled'])


def operator_recipients(db):
    import mailer
    try:
        prefs = mailer.read_preferences(db)
        recipients = mailer.parse_recipients(prefs.get('notify_to'))
    except ValueError:
        recipients = []
    if not recipients:
        sender = mailer.read_settings(db).get('from_addr')
        recipients = [sender] if sender else []
    return recipients


def panel_url(db):
    value = settings(db).get('panel_url') or ''
    if not value:
        value = default_panel_url()
    return value if mail_templates.safe_url(value) else ''


def default_panel_url():
    for origin in os.getenv('CONTROL_BROWSER_ORIGINS', '').split(','):
        origin = origin.strip().rstrip('/')
        if origin.startswith('https://') and mail_templates.safe_url(origin):
            return origin
    return ''


def send_allowed(db, row):
    """Delivery-time check used by mailer.Mailer.process.

    Returns None when the row may be sent, else a short cancel reason."""
    payload = row.get('payload_json') or {}
    if isinstance(payload, str):
        try:
            payload = json.loads(payload)
        except ValueError:
            payload = {}
    key = payload.get('type') or TEMPLATE_TYPE.get(row.get('template') or '')
    if key and key in TYPES and not type_enabled(db, key):
        return 'type_disabled'
    expires = payload.get('expires_at')
    if expires:
        try:
            if datetime.fromisoformat(str(expires).replace('Z', '+00:00')) < datetime.now(timezone.utc):
                return 'link_expired'
        except ValueError:
            pass
    return None


# --------------------------------------------------------------------- emit

def _mailer():
    import mailer
    return mailer.Mailer(lambda: None)


def emit(db, type_key, recipients, context, key, *, expires_at=None):
    """Queue one notification. Never raises; returns the outcome status.

    Runs in a savepoint so a failed insert cannot abort the caller's
    transaction. The master switch and the type switch are checked here."""
    try:
        if type_key not in TYPES or not recipients:
            return 'skipped'
        if not master_enabled(db) or not type_enabled(db, type_key):
            return 'off'
        context = dict(context)
        template = context.pop('template', None) or TYPES[type_key][1]
        context.setdefault('panel_url', panel_url(db))
        rendered = mail_templates.render(template, context)
        payload = {'type': type_key, 'key': key[:120]}
        if expires_at is not None:
            payload['expires_at'] = expires_at.astimezone(timezone.utc).isoformat()
        with db.transaction():
            outcome = _mailer().enqueue(
                db, to=recipients[0], cc=list(recipients[1:]), subject=rendered['subject'],
                text=rendered['text'], html=rendered['html'], template=template,
                payload=payload, idempotency_key=key)
        return outcome.get('status') or 'unknown'
    except Exception as exc:  # noqa: BLE001 - mail must never break the event
        log.warning('notify.emit.failed type=%s error=%s', type_key, exc.__class__.__name__)
        return 'error'


def user_contact(db, user_id):
    if not user_id:
        return None
    row = _safe_one(db, 'SELECT id,username,email,contact_name,enabled,deleted_at FROM users'
                    ' WHERE id=%s', (str(user_id),))
    if not row or not row['enabled'] or row.get('deleted_at') is not None:
        return None
    import mailer
    try:
        address = mailer.validate_address(row.get('email') or '')
    except ValueError:
        return None
    return {'id': row['id'], 'username': row['username'], 'email': address,
            'name': row.get('contact_name') or row['username']}


def emit_customer(db, type_key, user_id, context, key, **kwargs):
    if TYPES.get(type_key, ('',))[0] != 'customer':
        return 'skipped'
    try:
        contact = user_contact(db, user_id)
    except Exception:  # noqa: BLE001
        contact = None
    if not contact:
        return 'no_address'
    context = dict(context)
    context.setdefault('name', contact['name'])
    context.setdefault('username', contact['username'])
    return emit(db, type_key, [contact['email']], context, key, **kwargs)


def emit_operator(db, type_key, context, key):
    if TYPES.get(type_key, ('',))[0] != 'operator':
        return 'skipped'
    try:
        recipients = operator_recipients(db)
    except Exception:  # noqa: BLE001
        recipients = []
    return emit(db, type_key, recipients, dict(context), key)


# ------------------------------------------------------------ formatting

def money(amount, currency):
    try:
        import billing_core
        return billing_core.format_money(amount, currency)
    except Exception:  # noqa: BLE001
        return '%s %s' % (amount, currency or '')


def day(value):
    if value is None:
        return '—'
    if isinstance(value, datetime):
        value = value.date()
    if isinstance(value, date):
        return value.strftime('%d.%m.%Y')
    return str(value)[:10]


def local_now(now=None):
    now = now or datetime.now(timezone.utc)
    try:
        from zoneinfo import ZoneInfo
        return now.astimezone(ZoneInfo(TZ_NAME))
    except Exception:  # noqa: BLE001
        return now


def _payment_info(db):
    row = _safe_one(db, 'SELECT payment_info FROM billing_settings WHERE id=1')
    return (row or {}).get('payment_info') or ''


def invoice_context(db, invoice):
    hostname = None
    if invoice.get('subscription_id'):
        row = _safe_one(db, 'SELECT d.hostname FROM subscriptions s LEFT JOIN domains d'
                        ' ON d.id=s.primary_domain_id WHERE s.id=%s',
                        (str(invoice['subscription_id']),))
        hostname = str(row['hostname']) if row and row.get('hostname') else None
    period = ''
    if invoice.get('period_start') and invoice.get('period_end'):
        period = '%s – %s' % (day(invoice['period_start']), day(invoice['period_end']))
    context = {'number': invoice.get('number'), 'total_text': money(invoice.get('total'), invoice.get('currency')),
               'due_text': day(invoice.get('due_at')), 'period_text': period, 'hostname': hostname,
               'payment_info': _payment_info(db)}
    context.update(_seller_context(invoice))
    return context


def _seller_context(invoice):
    """A reseller-issued notice (invoices.seller_id, migration 069) names the
    reseller's company in the text and carries its payment details; the SMTP
    sender stays the panel's."""
    if not invoice.get('seller_id'):
        return {}
    seller = invoice.get('seller') or {}
    out = {'seller_name': seller.get('company_name') or ''}
    if seller.get('payment_info'):
        out['payment_info'] = seller['payment_info']
    return out


# ------------------------------------------------------------- event hooks

def invoice_issued(db, invoice_id):
    """Hook: an invoice became 'unpaid' (issued)."""
    try:
        invoice = _safe_one(db, 'SELECT * FROM invoices WHERE id=%s', (str(invoice_id),))
        if not invoice or invoice['status'] != 'unpaid' or not invoice.get('customer_id'):
            return 'skipped'
        return emit_customer(db, 'invoice_new', invoice['customer_id'], invoice_context(db, invoice),
                             'invoice-new:%s' % invoice['id'])
    except Exception as exc:  # noqa: BLE001
        log.warning('notify.invoice_issued.failed %s', exc.__class__.__name__)
        return 'error'


def invoice_overdue(db, invoice_id, suspend_days=None):
    try:
        invoice = _safe_one(db, 'SELECT * FROM invoices WHERE id=%s', (str(invoice_id),))
        if not invoice or invoice['status'] != 'unpaid' or not invoice.get('customer_id'):
            return 'skipped'
        context = invoice_context(db, invoice)
        if suspend_days is not None and invoice.get('subscription_id') and invoice.get('due_at'):
            context['suspend_text'] = day(invoice['due_at'] + timedelta(days=int(suspend_days)))
        return emit_customer(db, 'invoice_overdue', invoice['customer_id'], context,
                             'invoice-overdue:%s' % invoice['id'])
    except Exception as exc:  # noqa: BLE001
        log.warning('notify.invoice_overdue.failed %s', exc.__class__.__name__)
        return 'error'


def payment_recorded(db, payment_id):
    try:
        row = _safe_one(
            db, 'SELECT p.*,i.number,i.total,i.customer_id,i.currency AS inv_currency,i.seller_id,i.seller,'
            ' billing_invoice_paid(i.id) AS paid,'
            ' u.username,u.contact_name,u.company FROM payments p JOIN invoices i ON i.id=p.invoice_id'
            ' LEFT JOIN users u ON u.id=i.customer_id WHERE p.id=%s', (str(payment_id),))
        if not row:
            return 'skipped'
        currency = row['currency'] or row['inv_currency']
        balance = max(0, float(row['total']) - float(row['paid']))
        context = {'number': row['number'], 'amount_text': money(row['amount'], currency),
                   'paid_text': day(row['paid_at']), 'balance_text': money(balance, currency)}
        context.update(_seller_context(row))
        result = 'skipped'
        if row.get('customer_id'):
            result = emit_customer(db, 'payment_received', row['customer_id'], context,
                                   'payment:%s' % row['id'])
        methods = {'bank_transfer': 'Havale / EFT', 'cash': 'Nakit', 'card': 'Kredi kartı'}
        emit_operator(db, 'op_payment', {
            **context, 'customer': row.get('company') or row.get('contact_name') or row.get('username') or '—',
            'method': methods.get(row['method'], row['method'])}, 'op-payment:%s' % row['id'])
        return result
    except Exception as exc:  # noqa: BLE001
        log.warning('notify.payment.failed %s', exc.__class__.__name__)
        return 'error'


def subscription_changed(db, subscription_id, event, source=None, reason=None, stamp=None):
    """Hook from subscription_api.suspend_rows / resume_rows."""
    try:
        row = _safe_one(db, 'SELECT s.id,s.owner_user_id,d.hostname FROM subscriptions s'
                        ' LEFT JOIN domains d ON d.id=s.primary_domain_id WHERE s.id=%s',
                        (str(subscription_id),))
        if not row:
            return 'skipped'
        stamp = stamp or datetime.now(timezone.utc)
        key = 'sub-%s:%s:%d' % (event, row['id'], int(stamp.timestamp()))
        context = {'hostname': str(row['hostname']) if row.get('hostname') else 'aboneliğiniz',
                   'source': source, 'reason': reason}
        return emit_customer(db, 'suspended' if event == 'suspend' else 'resumed',
                             row['owner_user_id'], context, key)
    except Exception as exc:  # noqa: BLE001
        log.warning('notify.subscription.failed %s', exc.__class__.__name__)
        return 'error'


# ------------------------------------------------------- password tokens

def token_hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


def create_token(db, user_id, purpose, lifetime):
    """Create a single-use token; older unused tokens of the purpose die."""
    token = secrets.token_urlsafe(32)
    expires = datetime.now(timezone.utc) + lifetime
    db.execute('UPDATE password_reset_tokens SET used_at=now() WHERE user_id=%s'
               ' AND purpose=%s AND used_at IS NULL', (str(user_id), purpose))
    db.execute('INSERT INTO password_reset_tokens(token_hash,user_id,purpose,expires_at)'
               ' VALUES(%s,%s,%s,%s)', (token_hash(token), str(user_id), purpose, expires))
    return token, expires


def reset_link(db, token):
    base = panel_url(db)
    return (base + '/#reset=' + token) if base else ''


def send_password_reset(db, user):
    """Create a reset token and queue the mail. Caller has already found an
    eligible user; returns the outcome (never the token)."""
    contact = user_contact(db, user['id'])
    if not contact or not master_enabled(db) or not type_enabled(db, 'password_reset'):
        return 'off'
    if not panel_url(db):
        return 'no_panel_url'
    token, expires = create_token(db, user['id'], 'reset', timedelta(minutes=RESET_MINUTES))
    return emit(db, 'password_reset', [contact['email']],
                {'username': contact['username'], 'name': contact['name'],
                 'reset_url': reset_link(db, token), 'minutes': RESET_MINUTES},
                'pwreset:%s' % token_hash(token)[:32], expires_at=expires)


# ------------------------------------------------------------------- scan

def _since(db, window, now):
    floor = now - window
    start = settings(db).get('since')
    return max(floor, start) if start else floor


def scan(connect, now=None, heavy=None):
    """Turn durable state into notifications. Bounded and idempotent."""
    now = now or datetime.now(timezone.utc)
    result = {'enabled': False}
    with connect() as db:
        if not master_enabled(db):
            return result
        result['enabled'] = True
        states = type_states(db)
        conf = settings(db)
        steps = [('welcome', _scan_welcome), ('invoice_due', _scan_due),
                 ('site_alert', _scan_site_alerts), ('quota_warning', _scan_disk_quota),
                 ('op_new_customer', _scan_new_customers), ('op_disk', _scan_disk),
                 ('op_login', _scan_logins), ('op_ssh_login', _scan_ssh_logins),
                 ('op_daily_digest', _scan_daily_digest)]
        if heavy is None:
            heavy = (int(now.timestamp()) // 30) % 10 == 0
        if heavy:
            steps.append(('quota_warning', _scan_traffic))
        for type_key, step in steps:
            if not states.get(type_key):
                continue
            try:
                with db.transaction():
                    count = step(db, conf, now)
            except Exception as exc:  # noqa: BLE001 - one bad step never blocks the rest
                log.warning('notify.scan.failed step=%s error=%s', step.__name__, exc.__class__.__name__)
                count = 0
            result[step.__name__.lstrip('_')] = count
    return result


def _queued(outcome):
    return 1 if outcome in ('pending', 'suppressed') else 0


def _scan_welcome(db, conf, now):
    rows = db.execute(
        "SELECT id FROM users WHERE role='customer' AND enabled AND deleted_at IS NULL"
        " AND email IS NOT NULL AND email<>'' AND created_at > %s"
        " AND NOT EXISTS (SELECT 1 FROM mail_outbox o WHERE o.idempotency_key='welcome:'||users.id)"
        ' ORDER BY created_at LIMIT 20', (_since(db, WELCOME_WINDOW, now),)).fetchall()
    count = 0
    for row in rows:
        contact = user_contact(db, row['id'])
        if not contact:
            continue
        base = panel_url(db)
        link, expires = '', None
        if base:
            token, expires = create_token(db, row['id'], 'welcome', timedelta(hours=WELCOME_HOURS))
            link = base + '/#reset=' + token
        count += _queued(emit_customer(db, 'welcome', row['id'], {
            'login_url': base or '—', 'set_password_url': link, 'hours': WELCOME_HOURS},
            'welcome:%s' % row['id']))
    return count


def _scan_due(db, conf, now):
    today = local_now(now).date()
    days = int(conf.get('due_reminder_days') or 3)
    rows = db.execute(
        "SELECT i.* FROM invoices i LEFT JOIN subscriptions s ON s.id=i.subscription_id"
        " WHERE i.status='unpaid' AND i.customer_id IS NOT NULL AND i.due_at >= %s"
        " AND i.due_at <= %s AND i.issued_at < %s AND i.issued_at::date < i.due_at - %s"
        " AND (i.subscription_id IS NULL OR s.status<>'deleted')"
        " AND NOT EXISTS (SELECT 1 FROM mail_outbox o WHERE o.idempotency_key='invoice-due:'||i.id)"
        ' ORDER BY i.due_at LIMIT 50',
        (today, today + timedelta(days=days), now - timedelta(hours=12), days)).fetchall()
    count = 0
    for invoice in rows:
        context = invoice_context(db, invoice)
        context['days_left'] = (invoice['due_at'] - today).days
        count += _queued(emit_customer(db, 'invoice_due', invoice['customer_id'], context,
                                       'invoice-due:%s' % invoice['id']))
    return count


# disk/db/mail quota alerts have their own mail (_scan_disk_quota, type
# quota_warning). site_down pages the operator only (critical alert path); the
# owner still sees it on the panel Alerts page.
QUOTA_ALERT_KINDS = {'disk_quota': ('disk', 'quota-disk'), 'db_quota': ('database', 'quota-db'),
                     'mail_quota': ('mail', 'quota-mail')}
CUSTOMER_MAIL_EXCLUDED_RULES = ('disk_quota', 'db_quota', 'mail_quota', 'site_down')


def _scan_site_alerts(db, conf, now):
    from site_alerts_api import RESOLVED
    rows = db.execute(
        'SELECT r.* FROM (' + RESOLVED + ") r WHERE r.status='open'"
        ' AND r.rule NOT IN (' + ','.join("'%s'" % rule for rule in CUSTOMER_MAIL_EXCLUDED_RULES) + ')'
        ' AND r.opened_at > %s AND r.owner_id IS NOT NULL'
        " AND NOT EXISTS (SELECT 1 FROM mail_outbox o WHERE o.idempotency_key='site-alert:'||r.id)"
        ' ORDER BY r.opened_at LIMIT 20', (_since(db, ALERT_WINDOW, now),)).fetchall()
    count = 0
    for row in rows:
        context = {'domain': row.get('domain') or 'siteniz', 'rule': row['rule'],
                   'severity': row['severity'], 'summary': row['summary'],
                   'opened_text': local_now(row['opened_at']).strftime('%d.%m.%Y %H:%M')}
        count += _queued(emit_customer(db, 'site_alert', row['owner_id'], context,
                                       'site-alert:%s' % row['id']))
    return count


def _scan_disk_quota(db, conf, now):
    threshold = int(conf.get('quota_threshold_pct') or 90)
    rows = db.execute(
        "SELECT a.id,a.rule,a.value,a.threshold,a.detail,s.owner_user_id,d.hostname"
        " FROM alerts a JOIN subscriptions s ON s.id::text=a.detail->>'subscription_id'"
        " LEFT JOIN domains d ON d.id=s.primary_domain_id"
        " WHERE a.rule IN ('disk_quota','db_quota','mail_quota') AND a.status<>'resolved'"
        " AND a.value >= %s"
        " AND a.last_seen > %s AND s.status<>'deleted' ORDER BY a.opened_at LIMIT 20",
        (threshold, _since(db, ALERT_WINDOW, now))).fetchall()
    count = 0
    for row in rows:
        detail = row.get('detail') if isinstance(row.get('detail'), dict) else {}
        level = int(detail.get('level') or row['threshold'] or threshold)
        limit_mb = int(detail.get('limit_mb') or 0)
        used = detail.get('used_bytes')
        kind, prefix = QUOTA_ALERT_KINDS.get(row.get('rule') or 'disk_quota',
                                             QUOTA_ALERT_KINDS['disk_quota'])
        context = {'kind': kind, 'hostname': str(row['hostname'] or 'aboneliğiniz'),
                   'percent': row['value'],
                   'used_text': _bytes(used) if used is not None else '—',
                   'limit_text': _bytes(limit_mb * 1048576) if limit_mb else '—'}
        count += _queued(emit_customer(db, 'quota_warning', row['owner_user_id'], context,
                                       '%s:%s:%d' % (prefix, row['id'], level)))
    return count


def _scan_traffic(db, conf, now):
    threshold = int(conf.get('quota_threshold_pct') or 90)
    month = local_now(now).strftime('%Y-%m')
    rows = db.execute(
        "SELECT s.id,s.owner_user_id,d.hostname,s.limits,s.addon_limits,"
        " (SELECT coalesce(sum(h.bytes),0) FROM domain_stats_hourly h JOIN domains x ON x.id=h.domain_id"
        "   WHERE x.subscription_id=s.id AND h.hour>=date_trunc('month', now() AT TIME ZONE 'UTC')"
        "   AT TIME ZONE 'UTC') AS http,"
        " (SELECT coalesce(sum(m.smtp_in+m.smtp_out+m.imap),0) FROM mail_stats_hourly m"
        "   WHERE m.hour>=date_trunc('month', now() AT TIME ZONE 'UTC') AT TIME ZONE 'UTC'"
        "   AND m.domain IN (SELECT lower(y.hostname::text) FROM domains y"
        "   WHERE y.subscription_id=s.id AND y.status<>'deleted')) AS mail"
        " FROM subscriptions s LEFT JOIN domains d ON d.id=s.primary_domain_id"
        " WHERE s.status='active' AND coalesce((s.limits->>'max_traffic_gb')::bigint,0)>0"
        " AND NOT EXISTS (SELECT 1 FROM mail_outbox o WHERE o.idempotency_key="
        "   'quota-traffic:'||s.id||':'||%s) LIMIT 200", (month,)).fetchall()
    count = 0
    from limits_core import limit_value, row_limits
    for row in rows:
        # Effective quota (add-ons included); the SQL filter already dropped 0 = unlimited.
        limit = int(limit_value(row_limits(row), 'max_traffic_gb') or 0) * 1024 ** 3
        used = int(row['http']) + int(row['mail'])
        percent = used * 100.0 / limit if limit else 0
        if percent < threshold:
            continue
        context = {'kind': 'traffic', 'hostname': str(row['hostname'] or 'aboneliğiniz'),
                   'percent': percent, 'used_text': _bytes(used), 'limit_text': _bytes(limit)}
        count += _queued(emit_customer(db, 'quota_warning', row['owner_user_id'], context,
                                       'quota-traffic:%s:%s' % (row['id'], month)))
    return count


def _scan_new_customers(db, conf, now):
    rows = db.execute(
        "SELECT id,username,contact_name,company,email FROM users WHERE role='customer'"
        ' AND deleted_at IS NULL AND created_at > %s'
        " AND NOT EXISTS (SELECT 1 FROM mail_outbox o WHERE o.idempotency_key='op-new-customer:'||users.id)"
        ' ORDER BY created_at LIMIT 20', (_since(db, WELCOME_WINDOW, now),)).fetchall()
    count = 0
    for row in rows:
        count += _queued(emit_operator(db, 'op_new_customer', dict(row),
                                       'op-new-customer:%s' % row['id']))
    return count


def login_notices(db, since, ssh, now):
    """(key, context) of administrator logins, one per account, address and day.

    Shared with the Telegram channel (telegram.py)."""
    types = ['ssh_login'] if ssh else ['login_success', '2fa_verify_success', '2fa_recovery_used', 'login_address_blocked']
    rows = db.execute(
        "SELECT DISTINCT ON (e.username,e.ip,e.type='login_address_blocked') e.id,e.username,e.type,e.ip,e.ua,e.meta,e.created_at,"
        ' EXISTS (SELECT 1 FROM auth_events o WHERE o.username=e.username AND o.ip=e.ip AND o.type=ANY(%s)'
        "  AND o.created_at < e.created_at - interval '5 minutes') AS known"
        ' FROM auth_events e LEFT JOIN users u ON u.id=e.user_id WHERE e.type=ANY(%s) AND e.created_at > %s'
        " AND (%s OR u.role='superadmin') ORDER BY e.username,e.ip,e.type='login_address_blocked',e.created_at LIMIT 50",
        (types, types, since, ssh)).fetchall()
    out = []
    for row in rows:
        local = local_now(row['created_at'])
        blocked = row['type'] == 'login_address_blocked'
        meta = row['meta'] if isinstance(row['meta'], dict) else {}
        key = '%s:%s:%s:%s' % ('ssh' if ssh else 'blocked' if blocked else 'panel', row['username'], row['ip'],
                               local.strftime('%Y-%m-%d'))
        out.append((key, {'ssh': ssh, 'blocked': blocked, 'username': row['username'], 'ip': row['ip'],
                          'at_text': local.strftime('%d.%m.%Y %H:%M'), 'known': bool(row['known']),
                          'agent': row['ua'], 'key_name': meta.get('key_name'), 'method': meta.get('method')}))
    return out


def _scan_logins(db, conf, now, ssh=False):
    kind = 'op_ssh_login' if ssh else 'op_login'
    return sum(_queued(emit_operator(db, kind, context, 'op-login:' + key))
               for key, context in login_notices(db, _since(db, ALERT_WINDOW, now), ssh, now))


def _scan_ssh_logins(db, conf, now):
    return _scan_logins(db, conf, now, ssh=True)


def _scan_disk(db, conf, now):
    rows = db.execute(
        "SELECT * FROM alerts WHERE rule = ANY(%s) AND severity='warning' AND status<>'resolved'"
        ' AND opened_at > %s'
        " AND NOT EXISTS (SELECT 1 FROM mail_outbox o WHERE o.idempotency_key='alert-disk:'||alerts.id)"
        ' ORDER BY opened_at LIMIT 10', (list(DISK_RULES), _since(db, ALERT_WINDOW, now))).fetchall()
    count = 0
    for row in rows:
        count += _queued(emit_operator(db, 'op_disk', {'alert': dict(row)}, 'alert-disk:%s' % row['id']))
    return count


def _scan_daily_digest(db, conf, now):
    local = local_now(now)
    hour, minute = (int(part) for part in str(conf.get('digest_time') or '08:00').split(':'))
    due = local.replace(hour=hour, minute=minute, second=0, microsecond=0)
    if local < due or local - due > timedelta(hours=6):
        return 0
    key = 'daily-digest:%s' % local.strftime('%Y-%m-%d')
    if db.execute('SELECT 1 FROM mail_outbox WHERE idempotency_key=%s', (key,)).fetchone():
        return 0
    context = {'date': local.strftime('%d.%m.%Y'), 'rows': digest_rows(db)}
    return _queued(emit_operator(db, 'op_daily_digest', context, key))


def digest_rows(db):
    """(label, value) pairs for the daily digest; every query is optional."""
    rows = []

    def one(label, sql, params=(), fmt=lambda r: str(r['n'])):
        try:
            with db.transaction():
                row = db.execute(sql, params).fetchone()
        except Exception:  # noqa: BLE001
            return
        if row is not None:
            rows.append((label, fmt(row)))

    one('Açık kritik uyarı', "SELECT count(*) AS n FROM alerts WHERE status<>'resolved' AND severity='critical'")
    one('Açık uyarı (toplam)', "SELECT count(*) AS n FROM alerts WHERE status<>'resolved'")
    one('Son başarılı yedek', "SELECT max(coalesce(finished_at,started_at)) AS t FROM backup_runs"
        " WHERE status IN ('succeeded','verified')",
        fmt=lambda r: local_now(r['t']).strftime('%d.%m.%Y %H:%M') if r['t'] else 'yok')
    one('Başarısız yedek (24 saat)', "SELECT count(*) AS n FROM backup_runs WHERE status='failed'"
        " AND finished_at > now() - interval '24 hours'")
    one('Oluşturulan ödeme bildirimi (24 saat)', "SELECT count(*) AS n FROM invoices WHERE issued_at > now() - interval '24 hours'")
    one('Kaydedilen ödeme (24 saat)', "SELECT count(*) AS n FROM payments WHERE created_at > now() - interval '24 hours'")
    one('Gecikmiş ödeme bildirimi', "SELECT count(*) AS n FROM invoices WHERE status='unpaid' AND due_at < current_date")
    one('Askıdaki abonelik', "SELECT count(*) AS n FROM subscriptions WHERE status='suspended'")
    one('Yeni müşteri (24 saat)', "SELECT count(*) AS n FROM users WHERE role='customer'"
        " AND created_at > now() - interval '24 hours'")
    one('Gönderilen e-posta (24 saat)', "SELECT count(*) AS n FROM mail_outbox WHERE status='sent'"
        " AND sent_at > now() - interval '24 hours'")
    one('Başarısız e-posta (24 saat)', "SELECT count(*) AS n FROM mail_outbox WHERE status='failed'"
        " AND created_at > now() - interval '24 hours'")
    return rows


def _bytes(value):
    try:
        number = float(value)
    except (TypeError, ValueError):
        return '—'
    for unit in ('B', 'KB', 'MB', 'GB', 'TB'):
        if number < 1024 or unit == 'TB':
            return ('%.0f %s' if unit == 'B' else '%.1f %s') % (number, unit)
        number /= 1024
    return '—'


# ------------------------------------------------------------------ preview

SAMPLES = {
    'welcome': {'username': 'ornekmusteri', 'name': 'Ayşe Yılmaz', 'login_url': 'https://panel.example.com',
                'set_password_url': 'https://panel.example.com/#reset=ORNEK', 'hours': WELCOME_HOURS},
    'password_reset': {'username': 'ornekmusteri', 'name': 'Ayşe Yılmaz',
                       'reset_url': 'https://panel.example.com/#reset=ORNEK', 'minutes': RESET_MINUTES},
    'invoice_new': {'name': 'Ayşe Yılmaz', 'number': 'CB-2026-000123', 'total_text': '1.200,00 ₺',
                    'due_text': '20.12.2026', 'period_text': '20.12.2026 – 20.01.2027',
                    'hostname': 'ornek.com', 'payment_info': 'IBAN: TR00 0000 0000 0000 0000 0000 00'},
    'payment_received': {'name': 'Ayşe Yılmaz', 'number': 'CB-2026-000123', 'amount_text': '1.200,00 ₺',
                         'paid_text': '18.12.2026', 'balance_text': '0,00 ₺'},
    'suspended': {'name': 'Ayşe Yılmaz', 'hostname': 'ornek.com', 'source': 'billing',
                  'reason': 'Ödenmemiş ödeme bildirimi: CB-2026-000123'},
    'resumed': {'name': 'Ayşe Yılmaz', 'hostname': 'ornek.com'},
    'quota_warning': {'name': 'Ayşe Yılmaz', 'kind': 'disk', 'hostname': 'ornek.com', 'percent': 92,
                      'used_text': '9.2 GB', 'limit_text': '10.0 GB'},
    'site_alert': {'name': 'Ayşe Yılmaz', 'domain': 'ornek.com', 'rule': 'malware_found', 'severity': 'critical',
                   'summary': 'wp-content/uploads altında şüpheli PHP dosyası bulundu.', 'opened_text': '18.12.2026 09:40'},
    'op_backup': {'run': {'id': 'ornek', 'error_code': 'insufficient_space', 'started_at': '2026-12-18T03:00:00Z',
                          'finished_at': '2026-12-18T03:04:00Z'}},
    'op_disk': {'alert': {'rule': 'disk_used', 'severity': 'warning', 'summary': 'Disk kullanımı %87.2; uyarı eşiği %85.',
                          'value': 87.2, 'threshold': 85, 'opened_at': '2026-12-18T09:00:00Z'}},
    'op_critical': {'alert': {'rule': 'service_down', 'severity': 'critical', 'scope': 'host',
                              'summary': 'nginx servisi çalışmıyor.', 'opened_at': '2026-12-18T09:00:00Z'}},
    'op_daily_digest': {'date': '18.12.2026', 'rows': [('Açık kritik uyarı', '0'), ('Son başarılı yedek', '18.12.2026 03:05'),
                                                      ('Oluşturulan ödeme bildirimi (24 saat)', '2'), ('Gönderilen e-posta (24 saat)', '5')]},
    'op_warning_digest': {'alerts': [{'rule': 'disk_used', 'summary': 'Disk kullanımı %86', 'domain': 'sunucu'}]},
    'op_new_customer': {'username': 'ornekmusteri', 'contact_name': 'Ayşe Yılmaz', 'company': 'Örnek Ltd.',
                        'email': 'ayse@example.com'},
    'op_login': {'username': 'admin', 'ip': '203.0.113.10', 'at_text': '24.12.2026 14:20', 'known': False,
                 'agent': 'Mozilla/5.0 (Macintosh) Safari/605.1'},
    'op_ssh_login': {'ssh': True, 'username': 'root', 'ip': '203.0.113.10', 'at_text': '24.12.2026 14:20',
                     'known': True, 'method': 'publickey', 'key_name': 'ofis-bilgisayari'},
    'op_payment': {'customer': 'Örnek Ltd.', 'number': 'CB-2026-000123', 'amount_text': '1.200,00 ₺',
                   'method': 'Havale / EFT'},
}
SAMPLES['invoice_due'] = dict(SAMPLES['invoice_new'], days_left=3)
SAMPLES['invoice_overdue'] = dict(SAMPLES['invoice_new'], suspend_text='27.12.2026')


def preview(type_key, panel='https://panel.example.com'):
    if type_key not in TYPES:
        raise ValueError('unknown_type')
    context = dict(SAMPLES.get(type_key) or {})
    context.setdefault('panel_url', panel or 'https://panel.example.com')
    return mail_templates.render(TYPES[type_key][1], context)
