"""Turkish transactional mail templates (plain text + HTML).

Every variable is treated as untrusted: values are stripped of control
characters, length-bounded and HTML-escaped before they reach the markup, so a
site name, alert summary or error detail can never inject tags or headers.
Rendering never raises for missing keys; it degrades to an em dash.
"""
from __future__ import annotations

import html
import re

CONTROL = re.compile(r'[\x00-\x1f\x7f]+')
SPACES = re.compile(r'[ \t]+')

# White-label defaults. ``install_branding`` registers a resolver that reads the
# global branding row; when it is absent or raises, these values are used, so a
# template always renders (the pre-branding copy stays the fallback).
BRAND = {'name': 'Codebool', 'support_email': None}
_brand_resolver = None


def set_brand_resolver(resolver):
    global _brand_resolver
    _brand_resolver = resolver


def brand():
    data = dict(BRAND)
    if _brand_resolver is None:
        return data
    try:
        live = _brand_resolver() or {}
    except Exception:
        return data
    if live.get('name'):
        data['name'] = live['name']
    if live.get('support_email'):
        data['support_email'] = live['support_email']
    return data


def brand_name():
    return text(brand()['name'], 60)


def brand_upper():
    # Turkish locale uppercase keeps the dotted İ in "Panel" (the pre-branding
    # templates used it, and the panel is Turkish-only).
    return brand_name().replace('i', 'İ').upper()


def text(value, limit=300):
    """Single-line, bounded, control-character-free text."""
    if value is None:
        return '—'
    cleaned = CONTROL.sub(' ', str(value)).strip()
    cleaned = SPACES.sub(' ', cleaned)
    return cleaned[:limit] or '—'


def multiline(value, limit=2000):
    """Bounded text that keeps paragraph breaks but no control characters."""
    if value is None:
        return ''
    cleaned = str(value).replace('\r\n', '\n').replace('\r', '\n')
    cleaned = re.sub(r'[\x00-\x09\x0b-\x1f\x7f]', ' ', cleaned)
    return cleaned[:limit]


def html_text(value, limit=300):
    return html.escape(text(value, limit), quote=True)


def number(value, digits=2):
    try:
        return ('%.' + str(digits) + 'f') % float(value)
    except (TypeError, ValueError):
        return '—'


def integer(value):
    try:
        return str(int(value))
    except (TypeError, ValueError):
        return '—'


def percent(value):
    try:
        return '%.1f%%' % (float(value) * 100)
    except (TypeError, ValueError):
        return '—'


def _row(label, value):
    return ('<tr><th style="text-align:left;padding:4px 12px 4px 0;'
            'color:#475569;font-weight:600">' + html_text(label, 60) +
            '</th><td style="padding:4px 0;color:#0f172a">' + html_text(value) +
            '</td></tr>')


SAFE_URL = re.compile(r'^https://[A-Za-z0-9.-]{1,253}(?::[0-9]{1,5})?(?:/[^\s<>"\'`\\]*)?$')


def safe_url(value):
    """An https URL fit for a button, or None. Never javascript:, never http:."""
    link = str(value or '').strip()
    if len(link) > 600 or CONTROL.search(link) or not SAFE_URL.match(link):
        return None
    return link


def _button(action):
    if not action:
        return ''
    label, link = action
    link = safe_url(link)
    if not link:
        return ''
    return ('<p style="margin:20px 0 4px"><a href="' + html.escape(link, quote=True) +
            '" style="display:inline-block;background:#2472df;color:#ffffff;'
            'text-decoration:none;padding:10px 18px;border-radius:8px;font-weight:600;'
            'font-size:14px">' + html_text(label, 60) + '</a></p>'
            '<p style="margin:4px 0 0;color:#64748b;font-size:11px;word-break:break-all">' +
            html.escape(link, quote=True) + '</p>')


def layout(heading, intro, rows, footer=None, action=None):
    body = ''.join(_row(label, value) for label, value in rows)
    note = ('<p style="margin:16px 0 0;color:#64748b;font-size:12px">' +
            html_text(footer, 300) + '</p>') if footer else ''
    support = brand().get('support_email')
    if support:
        note += ('<p style="margin:6px 0 0;color:#64748b;font-size:12px">' +
                 html_text('Destek: ' + support, 320) + '</p>')
    return (
        '<!doctype html><html lang="tr"><body style="margin:0;padding:24px;'
        'background:#f1f5f9;font-family:-apple-system,Segoe UI,Roboto,Arial,sans-serif">'
        '<div style="max-width:560px;margin:0 auto;background:#ffffff;border-radius:12px;'
        'padding:24px;border:1px solid #e2e8f0">'
        '<p style="margin:0 0 4px;color:#64748b;font-size:12px;letter-spacing:.08em">' +
        html_text(brand_upper(), 60) + '</p>'
        '<h1 style="margin:0 0 12px;font-size:18px;color:#0f172a">' +
        html_text(heading, 160) + '</h1>'
        '<p style="margin:0 0 16px;color:#334155;font-size:14px;line-height:1.5">' +
        html_text(intro, 400) + '</p>'
        '<table style="border-collapse:collapse;font-size:13px">' + body + '</table>' +
        _button(action) + note + '</div></body></html>')


def _plain(heading, intro, rows, footer=None, action=None):
    lines = [heading, '', intro, '']
    for label, value in rows:
        lines.append('%s: %s' % (text(label, 60), text(value)))
    if action and safe_url(action[1]):
        lines.extend(['', '%s: %s' % (text(action[0], 60), safe_url(action[1]))])
    if footer:
        lines.extend(['', text(footer, 300)])
    support = brand().get('support_email')
    if support:
        lines.extend(['', 'Destek: ' + text(support, 254)])
    lines.extend(['', '— ' + brand_name()])
    return '\n'.join(lines)


def _alerts(rows, limit=20):
    return [{
        'rule': text(row.get('rule'), 61),
        'severity': text(row.get('severity'), 16),
        'scope': text(row.get('scope'), 16),
        'domain': text(row.get('domain') or row.get('site_id') or 'sunucu', 253),
        'summary': text(row.get('summary'), 300),
        'value': text(row.get('value'), 32),
        'seen': text(row.get('last_seen') or row.get('opened_at'), 40),
    } for row in (rows or [])[:limit]]


def _alert_critical(context):
    row = context.get('alert') or context
    summary = text(row.get('summary'), 200)
    subject = 'Kritik uyarı: ' + summary
    rows = [
        ('Kural', text(row.get('rule'), 61)),
        ('Kapsam', text(row.get('scope'), 16)),
        ('Site', text(row.get('domain') or row.get('site_id') or 'sunucu', 253)),
        ('Özet', summary),
        ('Değer', text(row.get('value'), 32)),
        ('Eşik', text(row.get('threshold'), 32)),
        ('İlk görülme', text(row.get('opened_at'), 40)),
        ('Son görülme', text(row.get('last_seen'), 40)),
    ]
    intro = 'Kritik bir sistem uyarısı açıldı. Sunucu durumunu kontrol edin.'
    if row.get('rule') == 'site_down':
        # "acmehost.example yanıt vermiyor (HTTP 502)." Value/threshold mean
        # nothing to a reader here; show the probe result instead.
        detail = row.get('detail') if isinstance(row.get('detail'), dict) else {}
        subject = 'Site yanıt vermiyor: ' + summary
        intro = ('Site art arda iki yerel kontrolde yanıt vermedi. Web sunucusunu, '
                 'PHP-FPM havuzunu veya uygulama kapsayıcısını kontrol edin.')
        rows = [
            ('Site', text(row.get('domain') or detail.get('domain') or row.get('site_id'), 253)),
            ('Özet', summary),
            ('HTTP durumu', text(detail.get('status') or '—', 8)),
            ('Hata', text(detail.get('error') or '—', 20)),
            ('İlk görülme', text(row.get('opened_at'), 40)),
            ('Son görülme', text(row.get('last_seen'), 40)),
        ]
    plain = _plain(subject, intro, rows, 'Bu e-posta uyarı tercihlerinizden kapatılabilir.')
    return subject, plain, layout(subject, intro, rows, 'Bu e-posta uyarı tercihlerinizden kapatılabilir.')


def _warning_digest(context):
    items = _alerts(context.get('alerts'))
    count = len(items)
    subject = 'Uyarı özeti · %d açık uyarı' % count
    intro = 'Son saatte açık kalan uyarıların özeti.'
    rows = [('Uyarı sayısı', count)]
    for index, item in enumerate(items, 1):
        rows.append(('%d. %s' % (index, item['rule']),
                     '%s · %s · %s' % (item['summary'], item['domain'], item['seen'])))
    plain = _plain(subject, intro, rows, 'Saatlik özet; her uyarı yalnızca bir kez listelenir.')
    return subject, plain, layout(subject, intro, rows, 'Saatlik özet; her uyarı yalnızca bir kez listelenir.')


BACKUP_ERRORS = {
    'insufficient_space': 'disk alanı yetersiz',
    'target_unwritable': 'hedef yazılamıyor',
    'dump_failed': 'döküm tamamlanamadı',
    'verify_failed': 'doğrulama başarısız',
    'interrupted': 'işlem yarıda kesildi',
    'config_invalid': 'yapılandırma geçersiz',
    'busy': 'başka bir yedek çalışıyor',
}


def backup_error_text(code):
    return BACKUP_ERRORS.get(text(code, 40), 'bilinmeyen hata')


def _backup_failed(context):
    run = context.get('run') or context
    code = text(run.get('error_code'), 40)
    reason = backup_error_text(code)
    subject = 'Yedek alınamadı: ' + reason
    rows = [
        ('Neden', reason),
        ('Hata kodu', code),
        ('Çalışma', text(run.get('id'), 40)),
        ('Başlangıç', text(run.get('started_at'), 40)),
        ('Bitiş', text(run.get('finished_at'), 40)),
        ('Ayrıntı', text(run.get('error_detail') or '—', 300)),
    ]
    intro = 'Planlanmış yedek tamamlanamadı. Yedek sekmesinden durumu inceleyin.'
    plain = _plain(subject, intro, rows, 'Hata ayrıntısı sır içermez; günlükler sunucuda kalır.')
    return subject, plain, layout(subject, intro, rows,
                                  'Hata ayrıntısı sır içermez; günlükler sunucuda kalır.')


def _backup_stale(context):
    hours = integer(context.get('hours'))
    last_ok = text(context.get('last_success'), 40)
    subject = 'Yedek zamanı geçti: son başarılı yedek %s saatten eski' % hours
    rows = [('Son başarılı yedek', last_ok), ('Eşik', hours + ' saat'),
            ('Öneri', 'Yedek sekmesinden elle yedek başlatın ve doğrulayın.')]
    intro = 'Yedek yaşı eşiği aştı; yeni bir başarılı yedek kaydı yok.'
    plain = _plain(subject, intro, rows, 'Bu hatırlatma günde en fazla bir kez gönderilir.')
    return subject, plain, layout(subject, intro, rows,
                                  'Bu hatırlatma günde en fazla bir kez gönderilir.')


def _waf_fp_spike(context):
    requests = integer(context.get('requests'))
    blocked = integer(context.get('blocked'))
    ratio = percent(context.get('ratio'))
    subject = 'WAF yanlış pozitif artışı: %s istek engellendi' % blocked
    rows = [
        ('Toplam istek', requests),
        ('Engellenen', blocked),
        ('Oran', ratio),
        ('Ana makine', text(context.get('host') or 'genel', 253)),
        ('Kural', text(context.get('rule_id') or '—', 20)),
    ]
    intro = 'Engelleme oranı eşiği aştı. WAF soak istisnalarını inceleyin.'
    plain = _plain(subject, intro, rows, 'Hiçbir kural genel olarak kapatılmaz; istisna sürelidir.')
    return subject, plain, layout(subject, intro, rows,
                                  'Hiçbir kural genel olarak kapatılmaz; istisna sürelidir.')


def _test_mail(context):
    subject = '%s test e-postası' % brand_name()
    rows = [
        ('Gönderim', text(context.get('sent_at'), 40)),
        ('SMTP sunucusu', text(context.get('host'), 253)),
        ('Mod', text(context.get('mode'), 16)),
    ]
    intro = 'Bu ileti yönetici tarafından başlatılan bir yapılandırma testidir.'
    plain = _plain(subject, intro, rows, 'Başka bir işlem yapmanız gerekmez.')
    return subject, plain, layout(subject, intro, rows, 'Başka bir işlem yapmanız gerekmez.')


def _account_invite(context):
    username = text(context.get('username'), 64)
    role = text(context.get('role'), 32)
    subject = 'CloudPanel davetiniz hazır'
    link = str(context.get('invite_url') or '')
    if not re.match(r'^https://[A-Za-z0-9.-]{1,253}(?:/[^\s<>"]*)?$', link):
        link = 'Yöneticinizden giriş adresini isteyin.'
    rows = [
        ('Kullanıcı adı', username),
        ('Rol', role),
        ('Geçerlilik', text(context.get('expires'), 40)),
        ('Giriş adresi', link),
    ]
    intro = 'Hesabınız oluşturuldu. İlk girişte parolanızı belirleyin.'
    plain = _plain(subject, intro, rows, 'Bu bağlantıyı kimseyle paylaşmayın.')
    return subject, plain, layout(subject, intro, rows, 'Bu bağlantıyı kimseyle paylaşmayın.')


CUSTOMER_FOOTER = 'Bu bilgilendirme e-postası hesabınızla ilgili bir olay nedeniyle gönderildi.'


def _mail(subject, intro, rows, footer=None, action=None):
    """Shared builder: (subject, plain, html) with the same rows and button."""
    return (subject, _plain(subject, intro, rows, footer, action),
            layout(subject, intro, rows, footer, action))


def _panel_action(context, label='Panele git'):
    link = safe_url(context.get('panel_url'))
    return (label, link) if link else None


def _greeting(context):
    name = context.get('name') or context.get('username')
    return ('Merhaba %s, ' % text(name, 80)) if name else 'Merhaba, '


def _welcome(context):
    username = text(context.get('username'), 64)
    subject = '%s hesabınız hazır' % brand_name()
    rows = [('Kullanıcı adı', username),
            ('Giriş adresi', text(context.get('login_url') or '—', 300)),
            ('Bağlantı geçerliliği', '%s saat' % integer(context.get('hours')))]
    intro = (_greeting(context) + 'panel hesabınız oluşturuldu. Aşağıdaki bağlantıyla kendi '
             'parolanızı belirleyip giriş yapabilirsiniz. Parolanız e-postayla gönderilmez.')
    action = ('Parolamı belirle', context.get('set_password_url'))
    if not safe_url(action[1]):
        action = _panel_action(context, 'Panele giriş yap')
    return _mail(subject, intro, rows,
                 'Bağlantı tek kullanımlıktır; kimseyle paylaşmayın. Süresi dolarsa giriş '
                 'ekranındaki "Şifremi unuttum" bağlantısını kullanın.', action)


def _password_reset(context):
    subject = 'Parola sıfırlama isteği'
    rows = [('Kullanıcı adı', text(context.get('username'), 64)),
            ('Geçerlilik', '%s dakika' % integer(context.get('minutes')))]
    intro = (_greeting(context) + 'hesabınız için bir parola sıfırlama isteği aldık. Parolanızı '
             'değiştirmek için aşağıdaki bağlantıyı kullanın.')
    return _mail(subject, intro, rows,
                 'Bu isteği siz yapmadıysanız bu e-postayı yok sayın; parolanız değişmez. '
                 'İki adımlı doğrulama açıksa girişte yine istenir.',
                 ('Parolamı sıfırla', context.get('reset_url')))


def _invoice_rows(context):
    rows = [('Bildirim no', text(context.get('number'), 40)),
            ('Tutar', text(context.get('total_text'), 40)),
            ('Son ödeme tarihi', text(context.get('due_text'), 20))]
    if context.get('seller_name'):
        rows.insert(0, ('Gönderen', text(context.get('seller_name'), 160)))
    if context.get('period_text'):
        rows.append(('Dönem', text(context.get('period_text'), 60)))
    if context.get('hostname'):
        rows.append(('Hizmet', text(context.get('hostname'), 253)))
    return rows


def _invoice_new(context):
    subject = 'Yeni ödeme bildirimi: %s' % text(context.get('number'), 40)
    intro = (_greeting(context) + 'hizmetiniz için yeni bir ödeme bildirimi oluşturuldu. '
             'Ödeme bildirimi fatura yerine geçmez.')
    rows = _invoice_rows(context)
    if context.get('payment_info'):
        rows.append(('Ödeme bilgisi', text(context.get('payment_info'), 300)))
    return _mail(subject, intro, rows, CUSTOMER_FOOTER, _panel_action(context, 'Bildirimi görüntüle'))


def _invoice_due(context):
    days = integer(context.get('days_left'))
    subject = 'Ödeme hatırlatması: %s · %s gün kaldı' % (text(context.get('number'), 40), days)
    intro = (_greeting(context) + 'aşağıdaki ödeme bildiriminin son ödeme tarihine %s gün kaldı. '
             'Ödemeyi yaptıysanız bu e-postayı dikkate almayın.' % days)
    rows = _invoice_rows(context)
    if context.get('payment_info'):
        rows.append(('Ödeme bilgisi', text(context.get('payment_info'), 300)))
    return _mail(subject, intro, rows, CUSTOMER_FOOTER, _panel_action(context, 'Bildirimi görüntüle'))


def _payment_received(context):
    subject = 'Ödemeniz alındı: %s' % text(context.get('amount_text'), 40)
    intro = _greeting(context) + 'ödemeniz kaydedildi, teşekkür ederiz.'
    rows = [('Bildirim no', text(context.get('number'), 40)),
            ('Ödenen tutar', text(context.get('amount_text'), 40)),
            ('Ödeme tarihi', text(context.get('paid_text'), 20)),
            ('Kalan bakiye', text(context.get('balance_text'), 40))]
    if context.get('seller_name'):
        rows.insert(0, ('Gönderen', text(context.get('seller_name'), 160)))
    return _mail(subject, intro, rows, CUSTOMER_FOOTER, _panel_action(context, 'Ödemelerim'))


def _invoice_overdue(context):
    subject = 'Gecikmiş ödeme: %s' % text(context.get('number'), 40)
    intro = (_greeting(context) + 'aşağıdaki ödeme bildiriminin son ödeme tarihi geçti. Hizmetinizin '
             'kesintiye uğramaması için lütfen ödemeyi tamamlayın.')
    rows = _invoice_rows(context)
    if context.get('suspend_text'):
        rows.append(('Askıya alma tarihi', text(context.get('suspend_text'), 20)))
    if context.get('payment_info'):
        rows.append(('Ödeme bilgisi', text(context.get('payment_info'), 300)))
    return _mail(subject, intro, rows, CUSTOMER_FOOTER, _panel_action(context, 'Bildirimi görüntüle'))


SUSPEND_SOURCES = {'billing': 'Ödenmemiş ödeme bildirimi', 'traffic': 'Aylık trafik kotası aşıldı',
                   'manual': 'Yönetici kararı'}


def _suspended(context):
    host = text(context.get('hostname'), 253)
    subject = 'Hizmetiniz askıya alındı: %s' % host
    intro = (_greeting(context) + 'aşağıdaki hizmet askıya alındı; siteleriniz şu anda '
             'ziyaretçilere kapalı.')
    rows = [('Hizmet', host),
            ('Neden', SUSPEND_SOURCES.get(str(context.get('source') or ''), 'Askıya alındı')),
            ('Ayrıntı', text(context.get('reason') or '—', 200))]
    footer = ('Ödeme kaydedildiğinde hizmetiniz kendiliğinden yeniden açılır.'
              if context.get('source') == 'billing' else
              'Ayrıntı ve yeniden açma için bizimle iletişime geçin.')
    return _mail(subject, intro, rows, footer, _panel_action(context))


def _resumed(context):
    host = text(context.get('hostname'), 253)
    subject = 'Hizmetiniz yeniden açıldı: %s' % host
    intro = _greeting(context) + 'aşağıdaki hizmet yeniden etkinleştirildi.'
    return _mail(subject, intro, [('Hizmet', host)], CUSTOMER_FOOTER, _panel_action(context))


QUOTA_KINDS = {'disk': 'Disk alanı', 'traffic': 'Aylık trafik',
               'database': 'Veritabanı alanı', 'mail': 'Posta alanı'}


def _quota_warning(context):
    kind = QUOTA_KINDS.get(str(context.get('kind') or ''), 'Kota')
    pct = integer(context.get('percent'))
    host = text(context.get('hostname'), 253)
    subject = '%s kotanız dolmak üzere: %%%s · %s' % (kind, pct, host)
    intro = (_greeting(context) + '%s kullanımınız %%%s seviyesine ulaştı. Kota dolduğunda '
             'hizmetiniz kısıtlanabilir.' % (kind.lower(), pct))
    rows = [('Hizmet', host), ('Kullanım', text(context.get('used_text'), 40)),
            ('Kota', text(context.get('limit_text'), 40)), ('Oran', '%' + pct)]
    return _mail(subject, intro, rows,
                 'Gereksiz dosyaları temizleyebilir veya paket yükseltmesi için bize yazabilirsiniz.',
                 _panel_action(context))


SITE_RULES = {'malware_found': 'Zararlı yazılım bulgusu', 'webshell': 'Web shell bulgusu',
              'ssl_expiry': 'SSL sertifikası süresi doluyor', 'ssl_expiring': 'SSL sertifikası süresi doluyor',
              'cert_expiry': 'SSL sertifikası süresi doluyor', 'egress_spike': 'Olağandışı dış bağlantı',
              'container_unhealthy': 'Uygulama sağlıksız', 'site_down': 'Site yanıt vermiyor'}


def _site_alert(context):
    domain = text(context.get('domain'), 253)
    rule = str(context.get('rule') or '')
    title = SITE_RULES.get(rule, 'Site uyarısı')
    subject = '%s: %s' % (title, domain)
    severity = 'Kritik' if context.get('severity') == 'critical' else 'Uyarı'
    intro = _greeting(context) + 'sitenizle ilgili bir güvenlik veya sağlık uyarısı açıldı.'
    rows = [('Site', domain), ('Önem', severity), ('Özet', text(context.get('summary'), 300)),
            ('Zaman', text(context.get('opened_text'), 40))]
    return _mail(subject, intro, rows,
                 'Uyarının ayrıntıları panelinizdeki Uyarılar sayfasında yer alır.',
                 _panel_action(context, 'Uyarıları görüntüle'))


def _disk_alert(context):
    row = context.get('alert') or context
    summary = text(row.get('summary'), 200)
    subject = 'Disk dolmak üzere: ' + summary
    rows = [('Kural', text(row.get('rule'), 61)), ('Önem', text(row.get('severity'), 16)),
            ('Özet', summary), ('Değer', text(row.get('value'), 32)),
            ('Eşik', text(row.get('threshold'), 32)), ('İlk görülme', text(row.get('opened_at'), 40))]
    return _mail(subject, 'Sunucu diski eşiği aştı. Yer açın veya diski büyütün.', rows,
                 'Operatör bildirimi; E-posta Bildirimleri ekranından kapatılabilir.',
                 _panel_action(context, 'Monitoring'))


def _daily_digest(context):
    subject = 'Günlük özet · %s' % text(context.get('date'), 20)
    intro = 'Son 24 saatin özeti.'
    rows = [(text(label, 60), text(value, 120)) for label, value in (context.get('rows') or [])[:30]]
    return _mail(subject, intro, rows,
                 'Operatör bildirimi; gönderim saati E-posta Bildirimleri ekranından değiştirilebilir.',
                 _panel_action(context))


def _new_customer(context):
    subject = 'Yeni müşteri: %s' % text(context.get('username'), 64)
    rows = [('Kullanıcı adı', text(context.get('username'), 64)),
            ('Ad', text(context.get('contact_name') or '—', 120)),
            ('Firma', text(context.get('company') or '—', 120)),
            ('E-posta', text(context.get('email') or '—', 254))]
    return _mail(subject, 'Panelde yeni bir müşteri hesabı oluşturuldu.', rows,
                 'Operatör bildirimi; E-posta Bildirimleri ekranından kapatılabilir.',
                 _panel_action(context, 'Müşteriler'))


def _payment_operator(context):
    subject = 'Ödeme alındı: %s · %s' % (text(context.get('number'), 40),
                                         text(context.get('amount_text'), 40))
    rows = [('Müşteri', text(context.get('customer'), 120)),
            ('Bildirim no', text(context.get('number'), 40)),
            ('Tutar', text(context.get('amount_text'), 40)),
            ('Yöntem', text(context.get('method'), 40))]
    return _mail(subject, 'Bir ödeme bildirimine ödeme kaydedildi.', rows,
                 'Operatör bildirimi; E-posta Bildirimleri ekranından kapatılabilir.',
                 _panel_action(context, 'Ödemeler'))


def login_words(context):
    """Subject and explanation of a login notice; also used by telegram.py."""
    user, ip = text(context.get('username'), 64), text(context.get('ip') or '—', 60)
    new = '' if context.get('known') else ' (ilk kez görülen adres)'
    if context.get('blocked'):
        return ('Panele izinsiz adresten giriş denendi: %s' % user,
                'Parola doğruydu ama adres izinli listede olmadığı için giriş engellendi. Bu siz değilseniz parolayı hemen değiştirin.',
                ip + new)
    if context.get('ssh'):
        return ('Sunucuya SSH girişi: %s · %s' % (user, ip),
                'Sunucunun komut satırına giriş yapıldı. Bu siz ya da ekibiniz değilse sunucudaki SSH anahtarlarını hemen kontrol edin.',
                ip + new)
    return ('Panele yönetici girişi: %s · %s' % (user, ip),
            'Yönetici hesabıyla panele giriş yapıldı. Bu siz değilseniz parolayı hemen değiştirin.', ip + new)


def _login_notice(context):
    subject, intro, address = login_words(context)
    rows = [('Kullanıcı', text(context.get('username'), 64)), ('Adres', address),
            ('Zaman', text(context.get('at_text'), 40))]
    if context.get('agent'):
        rows.append(('Tarayıcı', text(context.get('agent'), 160)))
    if context.get('ssh'):
        rows.append(('Yöntem', 'SSH anahtarı' if context.get('method') == 'publickey' else 'Parola'))
        if context.get('key_name'):
            rows.append(('Anahtar', text(context.get('key_name'), 80)))
    return _mail(subject, intro, rows,
                 'Aynı adres için günde bir kez gönderilir; E-posta Bildirimleri ekranından kapatılabilir.',
                 _panel_action(context))


TEMPLATES = {
    'login_notice': _login_notice,
    'alert_critical': _alert_critical,
    'alert_warning_digest': _warning_digest,
    'backup_failed': _backup_failed,
    'backup_stale': _backup_stale,
    'waf_fp_spike': _waf_fp_spike,
    'test_mail': _test_mail,
    'account_invite': _account_invite,
    'welcome': _welcome,
    'password_reset': _password_reset,
    'invoice_new': _invoice_new,
    'invoice_due': _invoice_due,
    'payment_received': _payment_received,
    'invoice_overdue': _invoice_overdue,
    'suspended': _suspended,
    'resumed': _resumed,
    'quota_warning': _quota_warning,
    'site_alert': _site_alert,
    'disk_alert': _disk_alert,
    'daily_digest': _daily_digest,
    'new_customer': _new_customer,
    'payment_operator': _payment_operator,
}


def render(name, context=None):
    """Render one template into ``{subject, text, html}``."""
    builder = TEMPLATES.get(name)
    if builder is None:
        raise ValueError('unknown_template')
    subject, plain, markup = builder(context or {})
    return {'subject': text(subject, 200), 'text': plain, 'html': markup}
