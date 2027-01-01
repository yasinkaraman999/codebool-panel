#!/usr/bin/env python3
"""Katman standard end-to-end test (run as root on the panel host).

Drives the real API like an operator and checks the real result on the host
for every step, then deletes everything it created and proves nothing is
left behind. Standard library only; nothing secret is printed.

    sudo python3 /root/cloudpanel-src/ops/smoke-test.py [--with-backup]

Credentials: the [Katman paneli] block of /root/katman-giris-bilgileri.txt
(written by the one-shot installer), or SMOKE_USER + an interactive prompt.
Everything it creates is named smoke-<time> / smoke-<time>.test.
Exit status 0 only when every step passed (and cleanup left no trace).
"""
from __future__ import annotations

import argparse
import getpass
import glob
import imaplib
import json
import os
import pwd
import re
import secrets
import socket
import ssl
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path

API = 'http://127.0.0.1:18080'
CREDENTIALS = Path('/root/katman-giris-bilgileri.txt')
REPORT_DIR = Path('/var/log/katman-smoke')
PDNS_CONFIG = '/etc/cloudpanel-local-network/pdns'
GREEN, RED, DIM, BOLD, OFF = '\033[32m', '\033[31m', '\033[2m', '\033[1m', '\033[0m'
# Real Let's Encrypt runs under this public test zone (Cloudflare DNS on cp1).
LE_PARENT = os.environ.get('SMOKE_LE_PARENT', 'acmehost.example')
# What the application subscription must be able to hold at once.
APP_PLAN_NEEDS = {'max_sites': 3, 'max_subdomains': 1, 'max_databases': 2}
# (runtime, title, subdomain label)
RUNTIMES = (('node', 'Node.js', 'node'), ('python', 'Python', 'py'), ('dotnet', '.NET', 'net'))
# The page is written by "npm run build", so the answer proves the whole chain.
NODE_FILES = {
    'package.json': json.dumps({'name': 'katman-smoke', 'private': True, 'type': 'module', 'scripts': {
        'build': 'node build.js', 'start': 'node server.js'}}),
    'build.js': "import fs from 'node:fs';\nfs.mkdirSync('dist', {recursive: true});\n"
                "fs.copyFileSync('page.txt', 'dist/page.txt');\n",
    'server.js': "import fs from 'node:fs';\nimport http from 'node:http';\n"
                 "const body = fs.readFileSync('dist/page.txt');\n"
                 "http.createServer((req, res) => res.end(body)).listen(process.env.PORT);\n",
}
# Flask comes from requirements.txt and the panel finds app:app by itself.
PYTHON_FILES = {
    'requirements.txt': 'flask\n',
    'app.py': "from flask import Flask\napp = Flask(__name__)\n\n\n@app.get('/')\ndef page():\n"
              "    return open('page.txt').read()\n",
}
# Built on the server; {version} is a version that is installed there.
DOTNET_FILES = {
    'SmokeApp.csproj': '<Project Sdk="Microsoft.NET.Sdk.Web"><PropertyGroup><TargetFramework>net{version}</TargetFramework>'
                       '<ImplicitUsings>enable</ImplicitUsings></PropertyGroup></Project>\n',
    'Program.cs': 'var app = WebApplication.Create(args);\n'
                  'var page = Path.Combine(app.Environment.ContentRootPath, "..", "page.txt");\n'
                  'app.MapGet("/", () => Results.Text(File.ReadAllText(page)));\napp.Run();\n',
}
APP_FILES = {'node': NODE_FILES, 'python': PYTHON_FILES, 'dotnet': DOTNET_FILES}


class Fail(Exception):
    pass


# ----------------------------------------------------------------- helpers
def sh(argv, *, input=None, env=None, timeout=60, check=False):
    proc = subprocess.run(argv, input=input, capture_output=True, text=True,
                          timeout=timeout, env=env)
    if check and proc.returncode != 0:
        raise Fail('%s -> %s' % (argv[0], (proc.stderr or proc.stdout).strip()[-200:]))
    return proc


def wait(predicate, what, timeout=180, every=2.0):
    end = time.monotonic() + timeout
    last = None
    while time.monotonic() < end:
        last = predicate()
        if last:
            return last
        time.sleep(every)
    raise Fail('zaman aşımı (%ds): %s' % (timeout, what))


class Api:
    def __init__(self):
        self.token = None

    def call(self, method, path, body=None, expect=(200, 201, 202, 204), raw=None, headers=None):
        data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
        req = urllib.request.Request(API + path, data=data, method=method)
        req.add_header('Content-Type', 'application/zip' if raw is not None else 'application/json')
        for key, value in (headers or {}).items():
            req.add_header(key, value)
        if self.token:
            req.add_header('Authorization', 'Bearer ' + self.token)
        try:
            with urllib.request.urlopen(req, timeout=120) as resp:
                status, raw = resp.status, resp.read()
        except urllib.error.HTTPError as error:
            status, raw = error.code, error.read()
        try:
            payload = json.loads(raw) if raw else None
        except ValueError:
            payload = None
        if status not in expect:
            detail = payload.get('detail') if isinstance(payload, dict) else raw[:200]
            raise Fail('%s %s -> %s %s' % (method, path, status, detail))
        return payload

    def job(self, job_id, what, timeout=300):
        def done():
            row = self.call('GET', '/jobs/' + job_id)
            if row['status'] in ('ready', 'succeeded', 'active'):
                return row
            if row['status'] == 'failed':
                raise Fail('%s işi başarısız: %s' % (what, str(row.get('result'))[:200]))
            return None
        return wait(done, what, timeout)


def https_get(host, path='/', timeout=15, auth=None):
    """Status and body through the local nginx (SNI + Host, no DNS). Basic
    auth goes to curl on stdin, never on the command line."""
    argv = ['curl', '-sk', '-m', str(timeout), '-o', '-', '-w', '\n%{http_code}',
            '--resolve', '%s:443:127.0.0.1' % host, 'https://%s%s' % (host, path)]
    config = None
    if auth:
        argv += ['-K', '-']
        config = 'user = "%s:%s"\n' % auth
    proc = sh(argv, input=config, timeout=timeout + 5)
    body, _, code = proc.stdout.rpartition('\n')
    return int(code or 0), body


def expect_body(host, expected, timeout=60, every=2.0, path='/'):
    """Wait until the site answers 200 with exactly `expected`."""
    last = {}

    def ok():
        last['r'] = https_get(host, path)
        return last['r'] if last['r'][0] == 200 and last['r'][1].strip() == expected else None
    try:
        return wait(ok, '%s yanıtı' % host, timeout, every)
    except Fail:
        code, body = last.get('r') or (0, '')
        raise Fail('%s beklenen yanıtı vermedi: HTTP %s %r' % (host, code, body[:80])) from None


def site_traces(api, site_id, host):
    """Everything a deleted site could leave on this host; [] = clean."""
    hexid = site_id.replace('-', '')
    user = 'ks' + hexid[:18]
    found = []
    try:
        pwd.getpwnam(user)
        found.append('Linux kullanıcısı')
    except KeyError:
        pass
    paths = {
        'ev dizini': '/home/' + user,
        'vhost': '/etc/nginx/sites-enabled/%s.conf' % host,
        'sertifika': '/etc/nginx/ssl-certificates/%s.crt' % host,
        'site dizini': '/opt/cloudpanel-sites/' + site_id,
        'sürüm dizini': '/opt/cloudpanel-releases/' + site_id,
        'kurulum günlüğü': '/var/lib/cloudpanel-site-journals/%s.json' % site_id,
        'yerel ağ': '/var/lib/cloudpanel-local-network/%s.json' % site_id,
        'PHP birimi': '/etc/systemd/system/cloudpanel-php-%s.service' % site_id,
        'systemd dilimi': '/etc/systemd/system/cloudpanel-%s.slice' % user,
        'dilim ayarları': '/run/systemd/system.control/cloudpanel-%s.slice.d' % user,
        'Node.js birimi': '/etc/systemd/system/katman-node-%s.service' % user,
        'Node.js ayarı': '/etc/katman-node/%s.json' % user,
        'Node.js ortam değişkenleri': '/etc/katman-node/%s.env' % user,
    }
    found += [label for label, path in paths.items() if os.path.lexists(path)]
    if glob.glob('/var/lib/cloudpanel-local-network/%s-g*' % site_id):
        found.append('yerel ağ kuşağı')
    if sh(['grep', '-rlF', host, '/etc/nginx']).stdout.strip():
        found.append('nginx yapılandırması')
    if sh(['grep', '-rl', user, '/etc/php']).stdout.strip():
        found.append('FPM havuzu')
    units = sh(['systemctl', 'list-units', '--all', '--no-legend', '--plain']).stdout
    if hexid in units or user in units:
        found.append('systemd birimi')
    if any(str(row.get('id')) == site_id for row in api.call('GET', '/sites').get('sites') or []):
        found.append('site kaydı')
    return found


def no_traces(api, site_id, host, timeout=60):
    """Wait for asynchronous clean-up (nginx reload, unit removal), then report."""
    last = {}

    def clean():
        last['found'] = site_traces(api, site_id, host)
        return not last['found']
    try:
        wait(clean, '%s izleri' % host, timeout, every=5)
    except Fail:
        raise Fail('%s silindikten sonra kalanlar: %s' % (host, ', '.join(last['found']))) from None


def mariadb_count(prefix):
    """Databases + MariaDB users whose name starts with prefix."""
    return sh(['mariadb', '--defaults-file=/etc/cloudpanel-control/mariadb-admin.cnf', '-N', '-B', '-e',
               "SELECT (SELECT count(*) FROM information_schema.schemata WHERE schema_name LIKE '%s%%')"
               "+(SELECT count(*) FROM mysql.user WHERE user LIKE '%s%%')" % (prefix, prefix)]).stdout.strip()


def leaf_issuer(host):
    """Issuer of the certificate nginx serves for host (SNI on 127.0.0.1)."""
    cert = sh(['openssl', 's_client', '-connect', '127.0.0.1:443', '-servername', host],
              input='', timeout=20).stdout
    return sh(['openssl', 'x509', '-noout', '-issuer'], input=cert).stdout.strip()


def login_credentials():
    user = os.environ.get('SMOKE_USER')
    if not user and CREDENTIALS.is_file():
        text = CREDENTIALS.read_text()
        block = re.search(r'\[Katman paneli\]\n(.*?)(?:\n\n|\Z)', text, re.S)
        if block:
            fields = dict(re.findall(r'^(\w+): (.*)$', block.group(1), re.M))
            if fields.get('kullanici') and fields.get('sifre'):
                return fields['kullanici'], fields['sifre']
    if not user or not sys.stdin.isatty():
        raise Fail('giriş bilgisi yok: %s ya da SMOKE_USER + terminal' % CREDENTIALS)
    return user, getpass.getpass('%s şifresi: ' % user)


# ----------------------------------------------------------------- the run
class Smoke:
    def __init__(self, args):
        self.args = args
        self.api = Api()
        stamp = time.strftime('%m%d%H%M')
        self.name = 'smoke-' + stamp
        self.host = self.name + '.test'
        self.app_host = self.name + '-app.test'
        self.wp_host = self.name + '-wp.test'
        self.le_host = '%s.%s' % (self.name, LE_PARENT)
        self.token = secrets.token_hex(4)
        self.results = []
        self.state = {}

    def step(self, title, fn):
        started = time.monotonic()
        try:
            detail = fn() or ''
            ok = True
        except Exception as error:  # every step reports, the run goes on
            detail, ok = '%s' % error, False
        took = time.monotonic() - started
        self.results.append({'step': title, 'ok': ok, 'seconds': round(took, 1),
                             'detail': str(detail)[:300]})
        mark = GREEN + 'GEÇTİ' if ok else RED + 'HATA '
        print('%s%s%s  %-34s %s%5.1fs%s  %s' % (BOLD, mark, OFF, title, DIM, took, OFF, detail),
              flush=True)
        return ok

    # -- 1 system
    def system(self):
        health = self.api.call('GET', '/health')
        if health.get('status') != 'ok':
            raise Fail('API sağlıksız: %s' % health)
        failed = sh(['systemctl', '--failed', '--no-legend', '--plain']).stdout.split()
        units = [u for u in failed if '.' in u]
        if units:
            raise Fail('başarısız birim: ' + ', '.join(units))
        down = [u for u in ('nginx', 'mariadb', 'postgresql', 'docker', 'postfix', 'dovecot',
                            'cloudpanel-control', 'cloudpanel-egress')
                if sh(['systemctl', 'is-active', u]).stdout.strip() != 'active']
        if down:
            raise Fail('çalışmayan servis: ' + ', '.join(down))
        return 'API ok, başarısız birim yok, temel servisler aktif'

    def second_step(self):
        """The operator types the 6 digit code; it is never read from anywhere else."""
        if not sys.stdin.isatty():
            raise Fail('hesapta 2FA açık: testi terminalde (tmux) çalıştırın, kodu sorar')
        for left in (2, 1, 0):
            print('%s>>> 2FA kodunu yazıp Enter\'a basın: %s' % (BOLD, OFF), end='', flush=True)
            code = sys.stdin.readline().strip()
            try:
                self.api.token = self.api.call('POST', '/auth/2fa/verify', {'code': code})['access_token']
                return
            except Fail:
                if not left:
                    raise
                print('kod kabul edilmedi, yeni kodu deneyin', flush=True)

    def login(self):
        user, password = login_credentials()
        body = self.api.call('POST', '/auth/login', {'username': user, 'password': password})
        if not body.get('access_token'):
            raise Fail('panel oturum açmadı')
        self.api.token = body['access_token']
        if not body.get('mfa_required'):
            return 'kullanıcı %s' % user
        if body.get('mfa_stage') != 'pending':
            raise Fail('bu hesapta önce panelden iki adımlı doğrulama kurulmalı')
        self.second_step()
        return 'kullanıcı %s, 2FA kodu ile' % user

    # -- 2 customer + subscription
    def customer(self):
        password = secrets.token_urlsafe(18) + 'Aa1'
        body = self.api.call('POST', '/users', {'username': self.name, 'password': password,
                                                'role': 'customer', 'reseller_id': None})
        self.state['customer'] = body['id']
        return 'müşteri %s' % self.name

    def subscription(self):
        plans = self.api.call('GET', '/service-plans')
        items = plans['plans']
        plan = next((p for p in items if p.get('is_default')), items[0])
        body = self.api.call('POST', '/subscriptions', {
            'hostname': self.host, 'plan_key': plan['key'], 'owner_user_id': self.state['customer'],
            'mail_enabled': True, 'dns_enabled': True})
        self.state.update(sub=body['id'], site=body['site_id'], domain=body['primary_domain_id'])
        if body.get('job_id'):
            self.api.job(body['job_id'], 'site kurulumu')
        site_user = 'ks' + body['site_id'].replace('-', '')[:18]
        pwd.getpwnam(site_user)
        self.state['site_user'] = site_user
        self.state['docroot'] = '/home/%s/htdocs/%s' % (site_user, self.host)
        if not Path(self.state['docroot']).is_dir():
            raise Fail('docroot yok: ' + self.state['docroot'])
        return '%s (plan %s), Linux kullanıcısı %s' % (self.host, plan['key'], site_user)

    # -- 3 web: PHP serves, open_basedir holds
    def web(self):
        user, root = self.state['site_user'], self.state['docroot']
        files = {
            'index.php': '<?php echo "katman-smoke-ok ".PHP_VERSION;',
            'escape.php': '<?php echo @file_get_contents("/etc/passwd") === false ? "blocked" : "LEAK";',
        }
        # Release-managed docroots are root:<site group> 0755 by design: the
        # site user reads code, it does not own it. Install files the same way.
        group = pwd.getpwnam(user).pw_gid
        for name, content in files.items():
            path = Path(root) / name
            path.write_text(content)
            os.chown(path, 0, group)
            os.chmod(path, 0o644)
        # nginx prefers the panel's placeholder index.html: ask for the script.
        # OPcache revalidates every 2 s, so the provisioning probe's cached
        # placeholder index.php can answer first: wait for our own output.
        last = {}

        def served():
            last['r'] = https_get(self.host, '/index.php')
            return last['r'] if last['r'][0] == 200 and 'katman-smoke-ok' in last['r'][1] else None
        try:
            code, body = wait(served, 'PHP çıktısı', 60)
        except Fail:
            raise Fail('PHP çıktısı beklenmedik: %r' % (last.get('r') or (0, ''))[1][:80])
        code, escape = https_get(self.host, '/escape.php')
        if escape.strip() != 'blocked':
            raise Fail('open_basedir /etc/passwd okumaya izin verdi: %r' % escape[:40])
        return 'HTTPS 200, %s; /etc/passwd erişimi engelli' % body.strip()

    # -- 3b monitoring: site_down opens, operator mail queued, resolves
    def monitoring(self):
        site, root = self.state['site'], Path(self.state['docroot'])
        group = pwd.getpwnam(self.state['site_user']).pw_gid
        index = root / 'index.php'
        original = index.read_text()
        placeholder = root / 'index.html'
        parked = root / 'index.html.smoke'
        if placeholder.exists():
            placeholder.rename(parked)
        index.write_text('<?php http_response_code(503); echo "smoke-down";')
        os.chown(index, 0, group)
        os.chmod(index, 0o644)

        def sql(query):
            return sh(['runuser', '-u', 'postgres', '--', 'psql', '-d', 'cloudpanel_control',
                       '-tAc', query]).stdout.strip()

        def opened():
            alerts = self.api.call('GET', '/admin/alerts?status=open&limit=100')
            items = alerts.get('alerts', alerts) if isinstance(alerts, dict) else alerts
            return next((a for a in items if a.get('rule') == 'site_down'
                         and a.get('site_id') == site), None)
        try:
            alert = wait(opened, 'site_down uyarısı', 300, 10)
            alert_id = alert['id']
            if not re.fullmatch(r'[A-Za-z0-9-]{1,64}', str(alert_id)):
                raise Fail('beklenmedik uyarı kimliği')
            mail = wait(lambda: sql("SELECT status FROM mail_outbox WHERE idempotency_key="
                                    "'alert-critical:%s'" % alert_id) or None,
                        'yönetici e-postası kuyruğu', 120, 5)
            customer = sql("SELECT count(*) FROM mail_outbox WHERE idempotency_key="
                           "'site-alert:%s'" % alert_id)
            if customer not in ('', '0'):
                raise Fail('site_down müşteriye e-posta olarak gitti')
            uptime = self.api.call('GET', '/sites/%s/uptime?days=1' % site)
            if uptime.get('status') == 'up' or not uptime.get('recent_outages'):
                raise Fail('uptime kesintiyi göstermiyor: %s' % uptime.get('status'))
        finally:
            index.write_text(original)
            os.chown(index, 0, group)
            os.chmod(index, 0o644)
            if parked.exists():
                parked.rename(placeholder)

        def resolved():
            return None if opened() else True
        wait(resolved, 'site_down çözülmesi', 300, 10)
        return 'uyarı açıldı, yönetici e-postası %s, müşteriye gitmedi, kapandı; uptime %%%s' % (
            mail, self.api.call('GET', '/sites/%s/uptime?days=1' % site).get('uptime_percent'))

    # -- 4 WAF
    def waf(self):
        conf = sh(['nginx', '-T'], timeout=30).stdout
        if 'modsecurity_rules_file' not in conf:
            raise Fail('nginx http bloğunda WAF kural dosyası yok')
        code, _ = https_get(self.host, '/?q=%3Cscript%3Ealert(1)%3C/script%3E')
        mode = self.api.call('GET', '/admin/waf').get('mode')
        if code != 403 and mode in (None, 'active'):
            raise Fail('XSS denemesi engellenmedi (HTTP %s, mod %s)' % (code, mode))
        return 'XSS denemesi HTTP %s (WAF modu %s)' % (code, mode or 'active')

    # -- 5 database
    def database(self):
        site = self.state['site']
        body = self.api.call('POST', '/sites/%s/databases' % site, {})
        name, user, password = body['name'], body['username'], body['password']
        self.state['database'] = (body.get('database_id') or body.get('id'), name)
        self.api.job(body['id'], 'veritabanı', 180)
        sql = ('CREATE TABLE smoke (id INT PRIMARY KEY, note VARCHAR(20));'
               "INSERT INTO smoke VALUES (1, 'katman');SELECT note FROM smoke WHERE id=1;")
        env = dict(os.environ, MYSQL_PWD=password)
        out = sh(['mariadb', '-u', user, '-h', 'localhost', '-N', '-B', name, '-e', sql],
                 env=env, check=True).stdout.strip()
        self.state['db_login'] = (user, password)  # in memory only, for the quota step
        del password, env
        if out != 'katman':
            raise Fail('sorgu sonucu %r' % out)
        return '%s: tablo oluşturuldu, yazıldı, okundu (kullanıcı %s)' % (name, user)

    # -- 5b plans and quotas: add-on, count limit, downgrade, DB write lock
    def plans(self):
        sub, site = self.state['sub'], self.state['site']

        def detail():
            return self.api.call('GET', '/subscriptions/%s' % sub)

        def patch(override, force=False, expect=(200,)):
            body = {'limits_override': override}
            if force:
                body['force'] = True
            return self.api.call('PATCH', '/subscriptions/%s' % sub, body, expect=expect)

        base = detail()
        disk = base['limits']['max_disk_mb']
        hard = (base.get('disk_pool') or {}).get('hard_bytes') or 0
        key = 'smoke-' + self.token
        self.api.call('POST', '/service-addons', {'key': key, 'name': 'Smoke +1 GB disk',
                                                  'limits': {'max_disk_mb': 1024}})
        try:
            self.api.call('POST', '/subscriptions/%s/addons' % sub, {'addon_key': key, 'quantity': 1})
            grown = detail()
            if grown['limits']['max_disk_mb'] != disk + 1024:
                raise Fail('ek paket disk sınırına eklenmedi: %s' % grown['limits']['max_disk_mb'])
            if hard and not (grown.get('disk_pool') or {}).get('hard_bytes', 0) > hard:
                raise Fail('ek paket çekirdek kotasını büyütmedi')
            self.api.call('DELETE', '/subscriptions/%s/addons/%s' % (sub, key))
            if detail()['limits']['max_disk_mb'] != disk:
                raise Fail('ek paket çıkınca disk sınırı geri dönmedi')
        finally:
            self.api.call('DELETE', '/subscriptions/%s/addons/%s?force=true' % (sub, key),
                          expect=(200, 204, 404))
            self.api.call('DELETE', '/service-addons/%s' % key, expect=(200, 204, 404))

        patch({'max_cron': 0})
        try:
            self.api.call('POST', '/sites/%s/cron' % site, {
                'kind': 'php', 'schedule': '*/30 * * * *', 'target': 'index.php',
                'host': self.host, 'description': 'smoke'}, expect=(409,))
        finally:
            patch({'max_cron': None})

        databases = base['limits']['max_databases']
        over = patch({'max_databases': 0}, expect=(409,))
        if 'database' not in json.dumps(over, ensure_ascii=False):
            raise Fail('küçültme aşım listesi beklenmedik: %s' % str(over)[:120])
        patch({'max_databases': 0}, force=True)
        patch({'max_databases': databases})

        user, password = self.state['db_login']
        name = self.state['database'][1]
        env = dict(os.environ, MYSQL_PWD=password)

        def sql(statement, check=True):
            return sh(['mariadb', '-u', user, '-h', 'localhost', '-N', '-B', name, '-e', statement],
                      env=env, check=check)
        sql("CREATE TABLE smoke_fill (id INT PRIMARY KEY, body LONGTEXT);"
            "INSERT INTO smoke_fill VALUES (1, REPEAT('x', 3000000));ANALYZE TABLE smoke_fill;")
        try:
            patch({'max_db_mb': 1}, force=True)
            self.api.call('POST', '/admin/quota/reconcile', {})
            pools = detail().get('size_pools') or {}
            if not (pools.get('db') or {}).get('write_locked'):
                raise Fail('veritabanı sınırı aşıldı ama yazma kilitlenmedi (%s bayt)'
                           % (pools.get('db') or {}).get('used_bytes'))
            if sql("INSERT INTO smoke VALUES (2, 'locked');", check=False).returncode == 0:
                raise Fail('kilitliyken yazma başarılı oldu')
            if sql('SELECT count(*) FROM smoke;').stdout.strip() == '':
                raise Fail('kilitliyken okuma çalışmadı')
        finally:
            patch({'max_db_mb': 0})
        if (detail().get('size_pools') or {}).get('db', {}).get('write_locked'):
            raise Fail('sınır kalkınca kilit açılmadı')
        sql("INSERT INTO smoke VALUES (2, 'open');DROP TABLE smoke_fill;")
        del password, env
        return ('ek paket +1 GB (çekirdek kotası dahil) takıldı/çıktı; cron 0 → 409; '
                'küçültme 409, zorla geçti; DB 1 MB → yazma kilitli, okuma açık, kalkınca açıldı')

    # -- 6 DNS
    def dns(self):
        zone = self.api.call('GET', '/domains/%s/dns' % self.state['domain'])
        text = json.dumps(zone)
        if '"A"' not in text:
            raise Fail('bölgede A kaydı yok')
        public = Path('/etc/cloudpanel-control/dns.json').exists()
        if not public:
            # No nameservers configured (test VM): by design no zone is created.
            return 'beklenen kayıtlar API\'de; genel ad sunucusu yok, bölge oluşturulmaz (tasarım)'
        listed = wait(lambda: (lambda z: z if self.host in z else None)(
            sh(['pdnsutil', '--config-dir=%s' % PDNS_CONFIG, 'list-all-zones']).stdout.split()),
            'PowerDNS bölgesi', 30)
        return 'bölge PowerDNS\'te (%d bölge), A/MX kayıtları API\'de' % len(listed)

    # -- 7 mail
    def mail(self):
        # New domains get mail prepared in the background ("posta etkin değil"
        # until then): retry the mailbox for up to a minute.
        def create():
            try:
                return self.api.call('POST', '/domains/%s/mail/mailboxes' % self.state['domain'],
                                     {'local_part': 'test'})
            except Fail as error:
                if ' 409 ' in str(error) and 'etkin' in str(error):
                    return None
                raise
        body = wait(create, 'alan adında posta hazırlığı', 90, every=3)
        password = body['password']
        address = 'test@' + self.host
        maildir = Path('/var/vmail/%s/test/Maildir' % self.host)
        wait(lambda: maildir.is_dir(), 'maildir', 60)
        before = len(list((maildir / 'new').glob('*')))
        marker = 'katman-smoke-' + secrets.token_hex(4)
        message = 'From: root@localhost\nTo: %s\nSubject: %s\n\nsmoke\n' % (address, marker)
        sh(['/usr/sbin/sendmail', '-f', 'root@localhost', address], input=message, check=True)
        wait(lambda: len(list((maildir / 'new').glob('*'))) > before, 'posta teslimi', 60)
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        imap = imaplib.IMAP4('127.0.0.1', 143)
        try:
            imap.starttls(ssl_context=ctx)
            imap.login(address, password)
            imap.select('INBOX', readonly=True)
            _, found = imap.search(None, 'SUBJECT', marker)
        finally:
            try:
                imap.logout()
            except Exception:
                pass
        del password
        if not found or not found[0].split():
            raise Fail('IMAP ile ileti bulunamadı')
        return '%s: teslim edildi, IMAP (STARTTLS) ile okundu' % address

    # -- 8 cron
    def cron(self):
        site = self.state['site']
        body = self.api.call('POST', '/sites/%s/cron' % site, {
            'kind': 'php', 'schedule': '*/30 * * * *', 'target': 'index.php', 'host': self.host,
            'description': 'smoke'})
        listed = self.api.call('GET', '/subscriptions/%s/cron' % self.state['sub'])
        if body.get('id') not in json.dumps(listed):
            raise Fail('görev listede yok')
        self.api.call('DELETE', '/cron/%s' % body['id'])
        return 'PHP görevi oluşturuldu (uygulandı: %s), listelendi, silindi' % body.get('applied')

    # -- 9 suspend / resume
    def suspend(self):
        sub = self.state['sub']
        self.api.call('PATCH', '/subscriptions/' + sub, {'status': 'suspended'})
        code = wait(lambda: (lambda c: c if c == 503 else None)(https_get(self.host)[0]),
                    'askıda 503', 30)
        self.api.call('PATCH', '/subscriptions/' + sub, {'status': 'active'})
        wait(lambda: https_get(self.host)[0] == 200, 'yeniden 200', 30)
        return 'askıda HTTP %s, açınca 200' % code

    # -- 10 backup (optional: writes a run and, with offsite, uploads it)
    def backup(self):
        # Through the panel, like an operator's "Yedekle": the run is labelled
        # as a smoke run instead of looking like the nightly schedule.
        stamp = time.strftime('%Y-%m-%d %H:%M')
        run = self.api.call('POST', '/admin/backups/run',
                            {'comment': 'Smoke testi %s' % stamp, 'type': 'full'})
        run_id = run['id']
        self.state['backup_run'] = run_id

        def done():
            row = self.api.call('GET', '/admin/backups/' + run_id)
            return row if row.get('status') in ('succeeded', 'verified', 'failed', 'partial') else None
        row = wait(done, 'yedek bitti', 1800)
        if row.get('status') not in ('succeeded', 'verified'):
            raise Fail('yedek %s: %s' % (row.get('status'), row.get('error_code')))
        self.state['backup_snapshot'] = row.get('snapshot')
        verify = json.loads(sh(['cloudpanel-backup', 'verify'],
                               input=json.dumps({'run': row.get('snapshot') or 'latest'}),
                               timeout=900).stdout or '{}')
        if verify.get('status') != 'ok':
            raise Fail('verify: %s' % verify.get('errors'))
        return 'yedek alındı ve doğrulandı (%s)' % row.get('snapshot')

    # -- 10b restore: one file, one database, then the whole site (panel API)
    def restore_job(self, path, body, what, site=None):
        site = site or self.state['site']
        job = self.api.call('POST', '/sites/%s/%s' % (site, path), body)

        def done():
            rows = self.api.call('GET', '/sites/%s/restores' % site).get('jobs') or []
            row = next((r for r in rows if str(r.get('id')) == job['id']), None)
            if row and row.get('status') == 'failed':
                raise Fail('%s geri yükleme başarısız: %s' % (what, str(row.get('result'))[:200]))
            return row if row and row.get('status') in ('succeeded', 'ready') else None
        return wait(done, what + ' geri yükleme', 900, every=3.0)

    def restore(self):
        run_id, host, root = self.state['backup_run'], self.host, Path(self.state['docroot'])
        cnf = '--defaults-file=/etc/cloudpanel-control/mariadb-admin.cnf'
        db_name = self.state['database'][1]
        index = root / 'index.php'
        original = index.read_text()
        # 1. One file: break it, restore just that path.
        index.write_text('<?php echo "bozuk";')
        self.restore_job('restore/file', {'run_id': run_id, 'path': 'index.php', 'confirm': host}, 'dosya')
        if index.read_text() != original:
            raise Fail('dosya geri gelmedi')
        # 2. One database: change the row, restore the dump.
        sh(['mariadb', cnf, db_name, '-e', "UPDATE smoke SET note='bozuk' WHERE id=1"], check=True)
        self.restore_job('restore/db', {'run_id': run_id, 'database': db_name, 'confirm': host}, 'veritabanı')
        note = sh(['mariadb', cnf, '-N', '-B', db_name, '-e', 'SELECT note FROM smoke WHERE id=1'],
                  check=True).stdout.strip()
        if note != 'katman':
            raise Fail('veritabanı geri gelmedi (%r)' % note)
        # 3. Whole site (files + db): add a stray file and drop the table.
        stray = root / 'stray.txt'
        stray.write_text('x')
        sh(['mariadb', cnf, db_name, '-e', 'DROP TABLE smoke'], check=True)
        self.restore_job('restore', {'run_id': run_id, 'files': True, 'db': True, 'confirm': host}, 'site')
        note = sh(['mariadb', cnf, '-N', '-B', db_name, '-e', 'SELECT note FROM smoke WHERE id=1'],
                  check=True).stdout.strip()
        if note != 'katman' or index.read_text() != original:
            raise Fail('site geri yüklemesi eksik (db %r)' % note)
        if stray.exists():
            raise Fail('tam geri yükleme sonrası fazladan dosya kaldı')
        code, body = wait(lambda: (lambda r: r if r[0] == 200 and 'katman-smoke-ok' in r[1] else None)(
            https_get(host, '/index.php')), 'geri yükleme sonrası PHP', 60)
        return 'tek dosya, tek veritabanı ve tam site geri yüklendi; site HTTP %s' % code

    # -- 11 delete + trace
    def delete(self):
        site, user = self.state['site'], self.state['site_user']
        self.api.call('DELETE', '/subscriptions/%s?confirm=%s' % (self.state['sub'], self.host))
        self.state.pop('sub', None)
        leftovers = []
        try:
            pwd.getpwnam(user)
            leftovers.append('Linux kullanıcısı')
        except KeyError:
            pass
        checks = {
            'ev dizini': Path('/home/' + user).exists(),
            'vhost': Path('/etc/nginx/sites-enabled/%s.conf' % self.host).exists(),
            'vmail': Path('/var/vmail/' + self.host).exists(),
            'DKIM': Path('/etc/opendkim/keys/' + self.host).exists(),
        }
        leftovers += [key for key, present in checks.items() if present]
        pools = sh(['grep', '-rl', user, '/etc/php']).stdout.strip()
        if pools:
            leftovers.append('FPM havuzu')
        db_prefix = 'db-' + site.split('-')[0]
        mysql = sh(['mariadb', '--defaults-file=/etc/cloudpanel-control/mariadb-admin.cnf', '-N', '-B', '-e',
                    "SELECT (SELECT count(*) FROM information_schema.schemata WHERE schema_name LIKE '%s%%')"
                    "+(SELECT count(*) FROM mysql.user WHERE user LIKE 'cp-%s%%')" % (db_prefix, site[:6])]).stdout.strip()
        if mysql not in ('0', ''):
            leftovers.append('MariaDB (%s)' % mysql)
        zones = sh(['pdnsutil', '--config-dir=%s' % PDNS_CONFIG, 'list-all-zones']).stdout.split()
        if self.host in zones:
            leftovers.append('DNS bölgesi')
        if leftovers:
            raise Fail('silmeden sonra kalanlar: ' + ', '.join(leftovers))
        no_traces(self.api, site, self.host)
        return 'abonelik silindi; kullanıcı, dizin, vhost, FPM, systemd, veritabanı, DNS, mail, DKIM temiz'

    def delete_customer(self):
        self.api.call('DELETE', '/customers/%s?confirm=%s' % (self.state['customer'], self.name))
        self.state.pop('customer', None)
        self.state.pop('app_sub', None)  # the customer delete removed it too
        return 'müşteri silindi'

    # -- 12 core apps: a second subscription on a plan that can host them
    def app_subscription(self):
        plans = self.api.call('GET', '/service-plans')['plans']

        def fits(plan):
            limits = plan.get('limits') or {}
            return ('standard' in (limits.get('hosting_kinds') or [])
                    and all(int(limits.get(key) or 0) >= need for key, need in APP_PLAN_NEEDS.items()))
        plan = next((p for p in plans if fits(p)), None)
        if plan is None:
            raise Fail('uygulama testleri için uygun servis planı yok (gerekli: %s)' % APP_PLAN_NEEDS)
        body = self.api.call('POST', '/subscriptions', {
            'hostname': self.app_host, 'plan_key': plan['key'],
            'owner_user_id': self.state['customer'], 'mail_enabled': False, 'dns_enabled': False})
        self.state.update(app_sub=body['id'], app_domain=body['primary_domain_id'], app_site=body['site_id'])
        if body.get('job_id'):
            self.api.job(body['job_id'], 'uygulama aboneliği kurulumu')
        return '%s (plan %s)' % (self.app_host, plan['key'])

    def dotnet_version(self):
        """The newest version installed here, None while nothing can be built."""
        seen = self.api.call('GET', '/dotnet/versions')
        have = [item['major'] for item in seen['versions'] if item['installed']]
        return have[0] if have and seen['sdk']['installed'] else None

    def runtime_create(self, kind, label):
        host = '%s.%s' % (label, self.app_host)
        body = self.api.call('POST', '/subscriptions/%s/domains' % self.state['app_sub'], {
            'hostname': host, 'kind': 'subdomain', 'parent_id': self.state['app_domain'],
            'mail_enabled': False, 'runtime': kind})
        self.state.setdefault('runtimes', {})[kind] = {
            'host': host, 'domain': body['id'], 'site': body['site_id'],
            'version': self.dotnet_version() if kind == 'dotnet' else ''}
        self.api.job(body['job_id'], '%s kurulumu' % kind, 300)
        self.app_deploy(kind, 'v1')
        return '%s: kuruldu, derlendi ve PM2 altında yayında (HTTPS 200)' % host

    def app_deploy(self, kind, version):
        """Files in the site folder as the site user, then install, build, restart (PM2)."""
        rt, url = self.state['runtimes'][kind], '/domains/%s/' + kind
        body = 'katman-smoke %s %s-%s' % (kind, version, self.token)
        user = 'ks' + rt['site'].replace('-', '')[:18]
        project = '/home/%s/htdocs/%s/' % (user, rt['host'])
        for name, content in {**APP_FILES[kind], 'page.txt': body}.items():
            content = content.replace('net{version}', 'net' + rt.get('version', ''))
            subprocess.run(['runuser', '-u', user, '--', 'tee', project + name], input=content.encode(),
                           stdout=subprocess.DEVNULL, check=True, timeout=15)
        self.api.call('POST', url % rt['domain'] + '-jobs', {'action': 'deploy'})

        def finished():
            job = self.api.call('GET', url % rt['domain']).get('run') or {}
            return job if job.get('status') not in (None, 'running') else None
        job = wait(finished, '%s kurulum ve derleme' % kind, 300, every=3)
        if job['status'] != 'ok':
            raise Fail('%s işlemi %s: %s' % (kind, job['status'], str(job.get('output'))[-300:]))
        expect_body(rt['host'], body, timeout=60, every=2)
        rt['body_' + version] = body

    def app_restart(self, kind):
        """A new version, then stop and start; only nginx and the site reach the port."""
        rt = self.state['runtimes'][kind]
        url = '/domains/%s/%s' % (rt['domain'], kind)
        self.app_deploy(kind, 'v2')
        self.api.call('POST', url + '/stop')
        wait(lambda: self.api.call('GET', url).get('state') == 'stopped', '%s durması' % kind, 30, every=2)
        self.api.call('POST', url + '/start')
        expect_body(rt['host'], rt['body_v2'], timeout=60, every=2)
        user = 'ks' + rt['site'].replace('-', '')[:18]
        port = self.api.call('GET', url)['settings']['port']
        if sh(['pgrep', '-u', user, '-f', {'node': 'server.js', 'python': 'gunicorn', 'dotnet': 'SmokeApp.dll'}[kind]]).returncode:
            raise Fail('uygulama site kullanıcısıyla çalışmıyor')
        neighbour = 'ks' + self.state['app_site'].replace('-', '')[:18]
        other = subprocess.run(['runuser', '-u', neighbour, '--', 'curl', '-s', '-m', '4', '-o', '/dev/null',
                                'http://127.0.0.1:%d/' % port], capture_output=True, timeout=15)
        if other.returncode == 0:
            raise Fail('uygulama portuna başka bir site erişebildi')
        return 'v2 derlendi; durdurup başlatma çalışıyor, port %d başka siteye kapalı' % port

    def runtime_restore(self, kind):
        """Back up, spoil a file, restore: the application serves the saved file."""
        rt = self.state['runtimes'][kind]
        site, host = rt['site'], rt['host']
        run = self.api.call('POST', '/admin/backups/run', {
            'comment': 'Smoke testi (%s) %s' % (kind, time.strftime('%Y-%m-%d %H:%M')), 'type': 'full',
            'content': {'sites': True, 'databases': False, 'mail': False, 'config': False}})

        def done():
            row = self.api.call('GET', '/admin/backups/' + run['id'])
            return row if row.get('status') in ('succeeded', 'verified', 'failed', 'partial') else None
        row = wait(done, 'uygulama yedeği', 1800)
        if row.get('status') not in ('succeeded', 'verified'):
            raise Fail('yedek %s: %s' % (row.get('status'), row.get('error_code')))
        user = 'ks' + site.replace('-', '')[:18]
        subprocess.run(['runuser', '-u', user, '--', 'tee', '/home/%s/htdocs/%s/page.txt' % (user, host)], input=b'bozuk',
                       stdout=subprocess.DEVNULL, check=True, timeout=15)
        expect_body(host, 'bozuk', timeout=30, every=2)
        self.restore_job('restore', {'run_id': run['id'], 'files': True, 'db': False, 'confirm': host}, kind, site=site)
        expect_body(host, rt['body_v2'], timeout=60, every=3)
        return 'yedeklendi, dosyalar geri yüklendi, uygulama eski içeriği veriyor'

    def runtime_delete(self, kind):
        rt = self.state['runtimes'][kind]
        self.api.call('DELETE', '/domains/%s?confirm=%s' % (rt['domain'], rt['host']))
        rt['deleted'] = True
        no_traces(self.api, rt['site'], rt['host'])
        return 'silindi; kullanıcı, uygulama, vhost, günlük temiz'

    def runtime_steps(self, kind, title, label):
        if not self.step('%s: site + dağıtım' % title, lambda: self.runtime_create(kind, label)):
            if (self.state.get('runtimes') or {}).get(kind):
                self.step('%s: silme + iz kontrolü' % title, lambda: self.runtime_delete(kind))
            return
        self.step('%s: yeni sürüm + durdur/başlat' % title, lambda: self.app_restart(kind))
        if kind == 'dotnet' and self.args.with_backup:
            self.step('%s: yedek + geri yükleme' % title, lambda: self.runtime_restore(kind))
        self.step('%s: silme + iz kontrolü' % title, lambda: self.runtime_delete(kind))

    # -- 13 WordPress into a new PHP site, staging copy
    def wordpress(self):
        made = self.api.call('POST', '/subscriptions/%s/domains' % self.state['app_sub'], {
            'hostname': self.wp_host, 'kind': 'addon', 'runtime': 'php', 'app': {
                'app': 'wordpress', 'title': 'Katman smoke', 'admin_user': 'smokeadmin',
                'admin_email': 'smoke@' + self.wp_host, 'locale': 'en_US'}})
        self.state['wp_site'] = made['site_id']

        def finished():
            row = self.api.call('GET', '/domains/%s/php-app' % made['id'])['install']
            if row['status'] == 'failed':
                raise Fail('kurulum başarısız: %s' % row['message'])
            return row if row['status'] == 'done' else None
        row = wait(finished, 'WordPress kurulumu', 900, every=5)
        domains = self.api.call('GET', '/domains?q=%s' % self.wp_host)['domains']
        domain = next((d for d in domains if d['hostname'] == self.wp_host), None)
        if not domain:
            raise Fail('alan adı listede yok')
        self.state['wp_domain'] = domain['id']
        last = {}

        def served():
            last['r'] = https_get(self.wp_host, '/')
            return last['r'][0] == 200 and 'wp-content' in last['r'][1]
        try:
            wait(served, 'WordPress sayfası', 60)
        except Fail:
            raise Fail('WordPress sayfası gelmedi: HTTP %s' % (last.get('r') or (0,))[0]) from None
        info = self.api.call('GET', '/domains/%s/wordpress' % domain['id'])
        if not info.get('detected'):
            raise Fail('WordPress araç seti kurulumu görmüyor')
        return '%s: WordPress %s kuruldu, sayfa HTTPS 200' % (self.wp_host, info.get('version') or row['version'])

    def wordpress_staging(self):
        body = self.api.call('POST', '/domains/%s/wordpress/clone-staging' % self.state['wp_domain'],
                             {'subdomain': 'staging'})
        target = body['target']
        self.state['wp_staging'] = {'host': target['hostname'], 'domain': target['domain_id'],
                                    'site': target['site_id']}
        basic = body.get('basic_auth') or {}
        auth = (basic.get('user') or basic.get('username'), basic.get('password'))
        body.clear()
        code, _ = https_get(target['hostname'], '/')
        if basic and code != 401:
            raise Fail('staging parola korumasız: HTTP %s' % code)
        if not all(auth):
            raise Fail('staging erişim bilgisi dönmedi')
        code, page = https_get(target['hostname'], '/', auth=auth)
        del auth
        if code != 200 or 'wp-content' not in page:
            raise Fail('staging WordPress sayfası gelmedi: HTTP %s' % code)
        return '%s: kopya hazır, parolasız 401, parolayla 200' % target['hostname']

    def wordpress_delete(self):
        leftovers = []
        staging = self.state.get('wp_staging')
        if staging:
            self.api.call('DELETE', '/domains/%s?confirm=%s' % (staging['domain'], staging['host']))
            staging['deleted'] = True
        if not self.state.get('wp_domain'):  # install failed after the site was created
            found = [d for d in self.api.call('GET', '/domains?q=%s' % self.wp_host)['domains']
                     if d['hostname'] == self.wp_host]
            self.state['wp_domain'] = found[0]['id'] if found else None
        if self.state['wp_domain']:
            self.api.call('DELETE', '/domains/%s?confirm=%s' % (self.state['wp_domain'], self.wp_host))
        self.state['wp_deleted'] = True
        sites = [(self.state['wp_site'], self.wp_host)]
        if staging:
            sites.append((staging['site'], staging['host']))
        for site_id, host in sites:
            try:
                no_traces(self.api, site_id, host)
            except Fail as error:
                leftovers.append(str(error))
            count = mariadb_count('wp' + site_id.replace('-', '')[:8])
            if count not in ('0', ''):
                leftovers.append('%s: MariaDB (%s)' % (host, count))
        if leftovers:
            raise Fail('; '.join(leftovers))
        return 'WordPress ve staging silindi; site, veritabanı, kullanıcı, vhost temiz'

    def delete_app_subscription(self):
        self.api.call('DELETE', '/subscriptions/%s?confirm=%s' % (self.state['app_sub'], self.app_host))
        self.state.pop('app_sub', None)
        found = [row for row in self.api.call('GET', '/domains?q=%s' % self.app_host)['domains']]
        if found:
            raise Fail('silinen abonelikten alan adı kaldı: %s' % ', '.join(d['hostname'] for d in found))
        if Path('/etc/nginx/sites-enabled/%s.conf' % self.app_host).exists():
            raise Fail('vhost kaldı')
        return 'uygulama aboneliği silindi'

    # -- 14 real Let's Encrypt under the public test zone
    def le_domain(self):
        domains = self.api.call('GET', '/domains?q=%s' % LE_PARENT)['domains']
        parent = next((d for d in domains if d['hostname'] == LE_PARENT), None)
        if parent is None:
            self.state['le_skip'] = True
            return 'atlandı: %s bu panelde yok (genel DNS gerektirir)' % LE_PARENT
        sub = parent['subscription_id']
        capacity = self.api.call('GET', '/subscriptions/%s/capacity' % sub)
        blocked = capacity['kinds']['subdomain']['blocked_by']
        if blocked:
            if blocked != ['max_sites']:
                raise Fail('%s aboneliği alt alan adı alamıyor: %s' % (LE_PARENT, blocked))
            # The test tenant's plan is full: one extra site slot, restored afterwards.
            limits = self.api.call('GET', '/subscriptions/' + sub)['limits']
            self.state['le_limit'] = (sub, int(limits['max_sites']))
            self.api.call('PATCH', '/subscriptions/' + sub,
                          {'limits_override': {'max_sites': int(limits['max_sites']) + 1}})
        body = self.api.call('POST', '/subscriptions/%s/domains' % sub, {
            'hostname': self.le_host, 'kind': 'subdomain', 'parent_id': parent['id'],
            'mail_enabled': False, 'runtime': 'php'})
        self.state['le'] = {'domain': body['id'], 'site': body['site_id'], 'parent': parent['id']}
        self.api.job(body['job_id'], 'LE alt alan adı kurulumu', 300)
        if body.get('dns_record') not in ('created', 'exists'):
            raise Fail('DNS kaydı oluşturulmadı: %s' % body.get('dns_record'))

        def resolves():
            try:
                return socket.getaddrinfo(self.le_host, 443, proto=socket.IPPROTO_TCP)
            except OSError:
                return None
        wait(resolves, 'genel DNS çözümü', 180, every=5)
        return '%s: site kuruldu, DNS kaydı (%s) genel DNS\'te' % (self.le_host, body['dns_record'])

    def le_issue(self):
        if self.state.get('le_skip'):
            return 'atlandı: %s yok' % LE_PARENT
        domain = self.state['le']['domain']
        body = self.api.call('POST', '/domains/%s/ssl/letsencrypt' % domain, {
            'email': 'hostmaster@' + LE_PARENT, 'confirm': self.le_host})

        def done():
            job = self.api.call('GET', '/domains/%s/ssl/jobs/%s' % (domain, body['job_id']))
            if not job.get('done'):
                return None
            if job['status'] != 'succeeded':
                raise Fail('LE işi başarısız: %s' % job.get('detail'))
            return job
        job = wait(done, 'Let\'s Encrypt sertifikası', 400, every=5)
        issuer = wait(lambda: (lambda i: i if "Let's Encrypt" in i else None)(leaf_issuer(self.le_host)),
                      'nginx\'in LE sertifikası sunması', 60, every=3)
        status = self.api.call('GET', '/domains/%s/ssl' % domain)
        if status.get('source') != 'letsencrypt':
            raise Fail('panel sertifika kaynağı %s' % status.get('source'))
        code, _ = https_get(self.le_host, '/')
        method = (job.get('result') or {}).get('method')
        # The helper has no renew verb; CloudPanel renews its own LE certificates.
        names = dict(re.findall(r'\b(O|CN)\s*=\s*([^,/]+)', issuer))
        return '%s %s (%s), %s gün; yenileme kuru çalıştırması yok (helper desteklemiyor); HTTPS %s' % (
            names.get('O', '?').strip(), names.get('CN', '').strip(), method,
            status.get('days_left'), code)

    def le_delete(self):
        if self.state.get('le_skip'):
            return 'atlandı: %s yok' % LE_PARENT
        le = self.state['le']
        self.api.call('DELETE', '/domains/%s?confirm=%s' % (le['domain'], self.le_host))
        le['deleted'] = True
        self.restore_le_limit()
        leftovers = []
        try:
            no_traces(self.api, le['site'], self.le_host)
        except Fail as error:
            leftovers.append(str(error))
        if os.path.exists('/root/.acme.sh/%s' % self.le_host) or os.path.exists('/root/.acme.sh/%s_ecc' % self.le_host):
            leftovers.append('acme.sh kaydı')
        zone = json.dumps(self.api.call('GET', '/domains/%s/dns' % le['parent']))
        if self.le_host in zone:
            leftovers.append('DNS kaydı (%s bölgesi)' % LE_PARENT)

        def gone():
            answer = sh(['dig', '+short', '@1.1.1.1', self.le_host, 'A'], timeout=15).stdout.strip()
            return answer == ''
        try:
            wait(gone, 'genel DNS\'ten silinme', 120, every=10)
        except Fail:
            leftovers.append('genel DNS hâlâ yanıtlıyor')
        if leftovers:
            raise Fail('; '.join(leftovers))
        return 'alt alan adı, sertifika ve DNS kaydı silindi; plan limiti geri alındı'

    def restore_le_limit(self):
        saved = self.state.pop('le_limit', None)
        if saved:
            self.api.call('PATCH', '/subscriptions/' + saved[0],
                          {'limits_override': {'max_sites': saved[1]}})

    def cleanup(self):
        """Best effort when a step failed half-way: never leave test data."""
        le = self.state.get('le')
        actions = [
            lambda: le and not le.get('deleted') and self.api.call(
                'DELETE', '/domains/%s?confirm=%s' % (le['domain'], self.le_host)),
            self.restore_le_limit,
            lambda: self.state.get('app_sub') and self.api.call(
                'DELETE', '/subscriptions/%s?confirm=%s' % (self.state['app_sub'], self.app_host)),
            lambda: self.state.get('sub') and self.api.call(
                'DELETE', '/subscriptions/%s?confirm=%s' % (self.state['sub'], self.host)),
            lambda: self.state.get('customer') and self.api.call(
                'DELETE', '/customers/%s?confirm=%s' % (self.state['customer'], self.name)),
        ]
        for action in actions:  # each independently: one failure must not keep the rest
            try:
                action()
            except Exception as error:
                print(RED + 'temizlik hatası: %s' % error + OFF)

    def run(self):
        print('%sKatman standart test%s  %s  (%s)\n' % (BOLD, OFF, self.host, time.strftime('%Y-%m-%d %H:%M')))
        if not self.step('sistem sağlığı', self.system) or not self.step('panel girişi', self.login):
            return self.finish()
        try:
            made = self.step('müşteri oluştur', self.customer)
            if made and self.args.only_runtimes:
                self.core_apps()
            elif made and self.step('abonelik + PHP sitesi', self.subscription):
                self.step('web (PHP + open_basedir)', self.web)
                if self.args.with_monitoring:
                    self.step('izleme: site düştü uyarısı', self.monitoring)
                self.step('WAF', self.waf)
                self.step('veritabanı', self.database)
                if self.state.get('db_login'):
                    self.step('planlar ve kotalar', self.plans)
                self.step('DNS bölgesi', self.dns)
                self.step('mail (teslim + IMAP)', self.mail)
                self.step('zamanlanmış görev', self.cron)
                self.step('askıya al / aç', self.suspend)
                if self.args.with_backup:
                    if self.step('yedek + doğrulama', self.backup):
                        self.step('geri yükleme (dosya, veritabanı, site)', self.restore)
                self.step('abonelik silme + iz kontrolü', self.delete)
                self.core_apps()
            if self.state.get('customer'):
                self.step('müşteri silme', self.delete_customer)
        finally:
            self.cleanup()
        return self.finish()

    def core_apps(self):
        """Node.js (PM2), Python, .NET, WordPress and real Let's Encrypt (always run)."""
        if self.step('uygulama aboneliği', self.app_subscription):
            for kind, title, label in RUNTIMES:
                if kind == 'dotnet' and not self.dotnet_version():
                    self.step('%s: atlandı' % title, lambda: 'sunucuda derleme aracı (SDK) kurulu değil')
                    continue
                self.runtime_steps(kind, title, label)
            if self.args.only_runtimes:
                self.step('uygulama aboneliği silme', self.delete_app_subscription)
                return
            if self.step('WordPress (katalog)', self.wordpress):
                self.step('WordPress staging', self.wordpress_staging)
                self.step('WordPress silme + iz kontrolü', self.wordpress_delete)
            elif self.state.get('wp_site'):
                self.step('WordPress silme + iz kontrolü', self.wordpress_delete)
            self.step('uygulama aboneliği silme', self.delete_app_subscription)
        if self.step('Let\'s Encrypt: alt alan adı + DNS', self.le_domain):
            self.step('Let\'s Encrypt sertifikası', self.le_issue)
            self.step('Let\'s Encrypt silme + DNS temizliği', self.le_delete)
        elif self.state.get('le'):
            self.step('Let\'s Encrypt silme + DNS temizliği', self.le_delete)

    def finish(self):
        passed = sum(1 for item in self.results if item['ok'])
        total = len(self.results)
        colour = GREEN if passed == total else RED
        print('\n%s%s%d/%d adım geçti%s' % (BOLD, colour, passed, total, OFF))
        REPORT_DIR.mkdir(mode=0o750, parents=True, exist_ok=True)
        report = REPORT_DIR / ('%s.json' % self.name)
        report.write_text(json.dumps({'host': self.host, 'results': self.results}, indent=2,
                                     ensure_ascii=False))
        print('%srapor: %s%s' % (DIM, report, OFF))
        print('SMOKE_RESULT=%s %d/%d' % ('PASS' if passed == total else 'FAIL', passed, total))
        return 0 if passed == total else 1


def main():
    parser = argparse.ArgumentParser(description='Katman standart uçtan uca test')
    parser.add_argument('--with-backup', action='store_true',
                        help='bir yedek alıp doğrular (sunucu dışı hedef varsa oraya da yükler)')
    parser.add_argument('--with-monitoring', action='store_true',
                        help='siteyi bozup site_down uyarısını, yönetici e-postasını ve çözülmeyi dener (~6 dk)')
    parser.add_argument('--only-runtimes', action='store_true', help='yalnız Node.js, Python ve .NET adımları')
    args = parser.parse_args()
    if os.geteuid() != 0:
        print('root olarak çalıştırın', file=sys.stderr)
        return 2
    return Smoke(args).run()


if __name__ == '__main__':
    sys.exit(main())
