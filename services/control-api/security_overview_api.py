"""One page that says how safe the server is and what to do next.

It scans nothing itself: it reads what the panel already collects (root update
helper, malware and egress snapshots, WAF mode, alerts, sign-in log, backups)
and turns it into findings with a weight. docs/security-overview.md lists them.
"""
from __future__ import annotations

import json
import os
import time
from datetime import date
from pathlib import Path

from fastapi import Depends, HTTPException

import panel_access

SNAPSHOTS = Path(os.environ.get('CONTROL_METRICS_SNAPSHOTS', '/run/cloudpanel-metrics'))
# End of security support, php.net/supported-versions.
PHP_END = {'7.4': date(2022, 11, 28), '8.0': date(2023, 11, 26), '8.1': date(2025, 12, 31), '8.2': date(2026, 12, 31),
           '8.3': date(2027, 12, 31), '8.4': date(2028, 12, 31), '8.5': date(2029, 12, 31)}
WEIGHT = {'bad': 15, 'warn': 6, 'tip': 3}
HOST_LINKS = {'firewall': 'firewall', 'fail2ban': 'firewall'}
HOST_WEIGHT = {'lists_age': 3, 'reboot': 4, 'ssh_root': 25, 'firewall': 25}
ALERT_RULES = {
    'webshell_suspect': ('Zararlı dosya şüphesi', 'bad', 30), 'egress_policy_broken': ('Siteler arası duvar bozuk', 'bad', 30),
    'clp_sudo_unexpected': ('Beklenmeyen root komutu', 'bad', 30), 'php_file_changed': ('Yeni ya da değişmiş PHP dosyası', 'warn', 8),
    'outbound_suspicious': ('Bir site ya da uygulama dışarıya şüpheli bağlantı kuruyor', 'warn', 8),
    'egress_blocked': ('Bir site yasak bağlantı denedi', 'warn', 6), 'clp_ui_exposed': ('CloudPanel arayüzü açık', 'warn', 8),
    'hardening_drift': ('Site sıkılaştırması eksik', 'warn', 8), 'host_hardening_drift': ('Sunucu sıkılaştırması eksik', 'warn', 8),
    'malware_scan_incomplete': ('Zararlı dosya taraması yarım kaldı', 'warn', 5),
    'cloudpanel_update_unverified': ('Doğrulanmamış CloudPanel sürümü', 'warn', 5),
    'mail_rate_limited': ('Bir site çok fazla e-posta gönderiyor', 'warn', 6), 'tls_expiry': ('SSL sertifikasının süresi doluyor', 'warn', 8)}


def snapshot(name, max_age):
    """A root collector's file, or None when missing or old."""
    try:
        data = json.loads((SNAPSHOTS / name).read_bytes())
        return data if time.time() - float(data['collected_at']) < max_age else None
    except (OSError, ValueError, KeyError, TypeError):
        return None


def score(findings):
    return max(0, 100 - sum(item['weight'] for item in findings if item['status'] in WEIGHT))


def install_security_overview(app, connect, authenticate):
    @app.get('/admin/security/overview')
    def overview(user=Depends(authenticate)):
        if user['role'] != 'superadmin':
            raise HTTPException(403, 'Superadmin required')
        out = []

        def add(ident, group, label, status, detail, link=None, weight=None):
            out.append({'id': ident, 'group': group, 'label': label, 'status': status, 'detail': detail, 'link': link,
                        'weight': (weight or WEIGHT[status]) if status in WEIGHT else 0})

        server_checks(app, add)
        with connect() as db:
            sign_in(db, add)
            sites(app, db, add)
            protection(app, db, add)
        order = {'bad': 0, 'warn': 1, 'tip': 2, 'unknown': 3, 'ok': 4}
        out.sort(key=lambda item: (order[item['status']], -item['weight']))
        return {'score': score(out), 'findings': out}


def server_checks(app, add):
    try:
        checks = app.state.system_updates().get('checks') or []
    except Exception:  # noqa: BLE001 - shown as unknown
        checks = []
    if not checks:
        add('server', 'server', 'Sunucu denetimi', 'unknown', 'Güncelleme ve güvenlik duvarı durumu okunamadı', 'updates')
    for item in checks:
        status = item['status'] if item['status'] in ('ok', 'warn', 'bad') else 'unknown'
        add('host_' + item['id'], 'server', item['label'], status, item['detail'], HOST_LINKS.get(item['id'], 'updates'),
            HOST_WEIGHT.get(item['id']))


def sign_in(db, add):
    admins = db.execute(
        "SELECT u.username, t.confirmed_at IS NOT NULL AS mfa FROM users u LEFT JOIN user_totp t ON t.user_id=u.id"
        " WHERE u.role='superadmin' AND u.enabled").fetchall()
    missing = [row['username'] for row in admins if not row['mfa']]
    if missing:
        add('admin_2fa', 'login', 'Yönetici iki adımlı doğrulama', 'bad',
            'Kapalı: %s. Parolayı öğrenen biri bütün sunucuyu ele geçirir.' % ', '.join(missing[:5]), 'security', 20)
    else:
        add('admin_2fa', 'login', 'Yönetici iki adımlı doğrulama', 'ok', 'Bütün yöneticilerde açık')
    if panel_access.read(db)['scope'] == 'off':
        add('panel_access', 'login', 'Panele giriş adresleri', 'tip',
            'Panel her adresten açılıyor; adresiniz sabitse yönetici girişini ona sınırlayabilirsiniz', 'settings:identity')
    else:
        add('panel_access', 'login', 'Panele giriş adresleri', 'ok', 'Yalnız izinli adresler')
    failed = db.execute("SELECT count(*)::int AS n, count(DISTINCT ip)::int AS ips FROM auth_events"
                        " WHERE type IN ('login_failed','login_blocked') AND created_at>now()-interval '24 hours'").fetchone()
    add('failed_logins', 'login', 'Hatalı panel girişleri', 'warn' if failed['n'] >= 50 else 'ok',
        'Son 24 saatte %d deneme, %d adresten' % (failed['n'], failed['ips']), 'audit', 4)
    refused = db.execute("SELECT count(*)::int AS n FROM auth_events WHERE type='login_address_blocked'"
                         " AND created_at>now()-interval '7 days'").fetchone()['n']
    if refused:
        add('stolen_password', 'login', 'Doğru parola, izinsiz adres', 'bad',
            'Son 7 günde %d kez. Bu siz değilseniz parolayı değiştirin.' % refused, 'audit', 20)


def sites(app, db, add):
    rows = db.execute("SELECT a.rule, count(*)::int AS n, (array_agg(a.summary ORDER BY a.last_seen DESC))[1] AS summary FROM alerts a"
                      " WHERE a.status<>'resolved' AND a.rule = ANY(%s) GROUP BY a.rule", (list(ALERT_RULES),)).fetchall()
    for row in rows:
        label, status, weight = ALERT_RULES[row['rule']]
        more = ' (+%d)' % (row['n'] - 1) if row['n'] > 1 else ''
        add('alert_' + row['rule'], 'sites', label, status, str(row['summary'])[:300] + more,
            'firewall' if row['rule'] == 'outbound_suspicious' else 'health', weight)
    malware = snapshot('malware.json', 1800)
    if malware is None:
        add('malware', 'sites', 'Zararlı dosya taraması', 'unknown', 'Son yarım saatte tarama sonucu yok', 'health')
    elif not any(row['rule'] == 'webshell_suspect' for row in rows):
        add('malware', 'sites', 'Zararlı dosya taraması', 'ok', '%d site tarandı, şüpheli dosya yok' % len(malware.get('sites') or []))
    old, soon = [], []
    for row in db.execute("SELECT s.domain,p.php_version FROM site_php_settings p JOIN sites s ON s.id=p.site_id"
                          " WHERE s.kind='php' AND s.state='ready'").fetchall():
        left = (PHP_END.get(row['php_version'], date.max) - date.today()).days
        if left < 90:
            (old if left < 0 else soon).append('%s (%s)' % (row['domain'], row['php_version']))
    if old:
        add('php_old', 'sites', 'Desteği bitmiş PHP', 'bad', 'Güvenlik yaması almıyor: ' + ', '.join(old[:6]), 'domains', 10)
    if soon:
        add('php_soon', 'sites', 'Desteği bitmek üzere olan PHP', 'tip', ', '.join(soon[:6]), 'domains')
    if not old and not soon:
        add('php', 'sites', 'PHP sürümleri', 'ok', 'Bütün siteler desteklenen sürümde')
    wordpress = db.execute(
        'SELECT DISTINCT ON (r.site_id) s.domain,r.score FROM wp_scan_results r JOIN sites s ON s.id=r.site_id::text'
        ' JOIN site_wordpress w ON w.site_id=r.site_id AND w.detected ORDER BY r.site_id,r.created_at DESC').fetchall()
    weak = [row for row in wordpress if row['score'] is not None and row['score'] < 70]
    if weak:
        add('wordpress', 'sites', 'WordPress güvenliği', 'warn',
            ', '.join('%s: %d/100' % (row['domain'], row['score']) for row in weak[:6]), 'wordpress', 8)
    elif wordpress:
        add('wordpress', 'sites', 'WordPress güvenliği', 'ok', '%d kurulum tarandı' % len(wordpress))
    plain = db.execute("SELECT hostname FROM domains WHERE status='active' AND NOT ssl_enabled AND site_id IS NOT NULL"
                       ' ORDER BY hostname').fetchall()
    if plain:
        add('ssl', 'sites', 'SSL’i olmayan alan adları', 'warn', ', '.join(str(row['hostname']) for row in plain[:6])
            + (' (+%d)' % (len(plain) - 6) if len(plain) > 6 else ''), 'domains')
    else:
        add('ssl', 'sites', 'SSL', 'ok', 'Bütün alan adlarında var')


def protection(app, db, add):
    try:
        mode = app.state.waf_mode()
    except Exception:  # noqa: BLE001
        mode = 'unknown'
    if mode == 'active':
        off = db.execute('SELECT domain FROM sites WHERE waf_disabled ORDER BY domain').fetchall()
        if off:
            add('waf', 'protection', 'Web güvenlik duvarı (WAF)', 'tip', 'Açık; şu sitelerde kapatılmış: '
                + ', '.join(row['domain'] for row in off[:6]), 'waf')
        else:
            add('waf', 'protection', 'Web güvenlik duvarı (WAF)', 'ok', 'Saldırıları engelliyor')
    elif mode in ('detection', 'off'):
        add('waf', 'protection', 'Web güvenlik duvarı (WAF)', 'bad', 'Yalnız izliyor, engellemiyor' if mode == 'detection' else 'Kapalı', 'waf')
    else:
        add('waf', 'protection', 'Web güvenlik duvarı (WAF)', 'unknown', 'Durum okunamadı', 'waf')
    egress = snapshot('egress.json', 1800)
    if egress is None:
        add('egress', 'protection', 'Siteler arası duvar', 'unknown', 'Durum okunamadı', 'health')
    elif egress.get('enabled') and (egress.get('posture') or {}).get('ok'):
        add('egress', 'protection', 'Siteler arası duvar', 'ok', 'Bir site diğerine ve panele bağlanamıyor')
    else:
        add('egress', 'protection', 'Siteler arası duvar', 'bad', 'Etkin değil ya da eksik', 'health', 30)
    last = db.execute(
        "SELECT max(finished_at) AS at, extract(epoch FROM now()-max(finished_at))/3600 AS hours,"
        " extract(epoch FROM now()-max(finished_at) FILTER (WHERE storage IN ('remote','both')))/3600 AS remote_hours"
        " FROM backup_runs WHERE status IN ('succeeded','verified') AND pruned_at IS NULL").fetchone()
    if last['at'] is None or last['hours'] > 26:
        add('backup', 'protection', 'Yedek', 'bad', 'Son 26 saatte başarılı yedek yok', 'backups', 20)
    else:
        add('backup', 'protection', 'Yedek', 'ok', 'Son yedek %d saat önce' % int(last['hours']))
    if last['remote_hours'] is None or last['remote_hours'] > 50:
        add('backup_remote', 'protection', 'Yedeğin sunucu dışında kopyası', 'warn',
            'Son iki günde yok; sunucu kaybolursa yedekler de kaybolur', 'backups', 10)
    else:
        add('backup_remote', 'protection', 'Yedeğin sunucu dışında kopyası', 'ok', 'Var')
    mail = db.execute('SELECT enabled FROM mail_settings WHERE id').fetchone()
    telegram = db.execute('SELECT enabled FROM telegram_settings WHERE id').fetchone()
    if (mail and mail['enabled']) or (telegram and telegram['enabled']):
        add('alerts', 'protection', 'Uyarı bildirimleri', 'ok', 'Açık')
    else:
        add('alerts', 'protection', 'Uyarı bildirimleri', 'warn', 'Kapalı; bir sorun olduğunda haberiniz olmaz', 'email-notifications', 8)
