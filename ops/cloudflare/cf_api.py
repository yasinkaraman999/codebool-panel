#!/usr/bin/python3 -I
"""CloudPanel Cloudflare tooling: shared stdlib client and decisions.

The module is imported by ``ops/cloudflare/dns-record.py`` and executed by
``ops/cloudflare/tunnel-setup.sh`` (the CLI verbs at the bottom). It never
prints the API token and reads ``/etc/cloudpanel-control/cloudflare.env`` only
at runtime on the VM.

Design notes:

* Remotely-managed tunnels (``config_src=cloudflare``) keep the ingress config
  in Cloudflare, so no local config.yml is written.
* ``apply_ingress`` reads the live config first and skips the PUT when it
  already matches. Cloudflare fills in extra ``originRequest`` defaults, so the
  comparison is field-wise on the values this project owns.
* DNS decisions are pure functions (``validate_hostname``, ``decide_record``)
  so the protected-name and conflict policy is tested without network access.
"""
import argparse
import json
import os
import re
import secrets
import stat
import sys
import tempfile
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

API_BASE = 'https://api.cloudflare.com/client/v4'
ENV_FILE = '/etc/cloudpanel-control/cloudflare.env'
TUNNEL_NAME = 'cloudpanel-acmehost'
ORIGIN_SNI = 'tunnel-origin.internal'
ORIGIN_SERVICE = 'https://127.0.0.1:443'
PROBE_PREFIX = 'cloudpanel-permprobe-'
TIMEOUT = 20
ENV_KEYS = ('CLOUDFLARE_API_TOKEN', 'CLOUDFLARE_ACCOUNT_ID',
            'CLOUDFLARE_ZONE_NAME')
PROTECTED_NAMES = frozenset({'mail', 'webmail', 'autoconfig', 'autodiscover'})
LABEL_RE = re.compile(r'\A[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z')


class ConfigError(Exception):
    """Missing, unreadable or unsafe local configuration."""


class CloudflareError(Exception):
    """Non-success Cloudflare API response or transport failure."""

    def __init__(self, status, code=None, message='', path=''):
        self.status = status
        self.code = code
        self.message = message
        self.path = path
        super().__init__('HTTP %s kod %s: %s' % (status, code, message))


class TunnelPermissionError(CloudflareError):
    """403 on a tunnel/create/config call with actionable Turkish text."""


class DnsPolicyError(ValueError):
    """Hostname refused by the local safety policy."""


class RecordConflictError(DnsPolicyError):
    """An existing DNS record conflicts with the CNAME this tool manages."""


def parse_env(text):
    """Parse ``KEY=value`` lines without executing or expanding anything."""
    values = {}
    for line in (text or '').splitlines():
        line = line.strip()
        if not line or line.startswith('#') or '=' not in line:
            continue
        key, _, value = line.partition('=')
        key = key.strip()
        value = value.strip()
        if len(value) >= 2 and value[0] == value[-1] and value[0] in '"\'':
            value = value[1:-1]
        if key:
            values[key] = value
    return values


def load_env(path=None):
    """Read the root-owned 0600 credential file; refuse symlinks and loose modes."""
    configured = path or os.environ.get('CLOUDPANEL_CF_ENV') or ENV_FILE
    env_path = Path(configured)
    try:
        lst = env_path.lstat()
    except OSError as exc:
        raise ConfigError('%s okunamadı: %s' % (env_path, exc)) from exc
    if stat.S_ISLNK(lst.st_mode):
        raise ConfigError('%s sembolik bağlantı olamaz' % env_path)
    info = env_path.stat()
    if not stat.S_ISREG(info.st_mode):
        raise ConfigError('%s normal dosya olmalı' % env_path)
    if info.st_uid != 0:
        raise ConfigError('%s root sahipliğinde olmalı' % env_path)
    if info.st_mode & 0o077:
        raise ConfigError('%s izinleri 0600 olmalı (şu an %04o)'
                          % (env_path, stat.S_IMODE(info.st_mode)))
    values = parse_env(env_path.read_text(encoding='utf-8'))
    missing = [key for key in ENV_KEYS if not values.get(key)]
    if missing:
        raise ConfigError('Eksik anahtar(lar): %s' % ', '.join(missing))
    return values


def api_from_env(path=None):
    values = load_env(path)
    return CloudflareAPI(values['CLOUDFLARE_API_TOKEN'],
                         values['CLOUDFLARE_ACCOUNT_ID'],
                         values['CLOUDFLARE_ZONE_NAME'])


def permission_hint(exc):
    """Actionable text for a 403, used by both scripts."""
    if getattr(exc, 'status', None) != 403:
        return ''
    return (
        'Gereken token izinleri: Zone → DNS → Edit (kayıtlar), Zone → Zone → Read '
        '(bölge), Account → Cloudflare Tunnel → Edit (tünel/ingress). '
        'Zero Trust organizasyonu hiç açılmamışsa dashboard → Networking → Tunnels '
        'bir kez açılmalı; ardından aynı çağrı çalışır.'
    )


def _decode(raw):
    try:
        payload = json.loads(raw.decode('utf-8') or '{}')
    except (UnicodeDecodeError, ValueError):
        return {}
    return payload if isinstance(payload, dict) else {}


class HttpTransport:
    """Minimal ``Authorization: Bearer`` JSON transport (stdlib only)."""

    def __init__(self, token, base=API_BASE, timeout=TIMEOUT):
        self.token = token
        self.base = base.rstrip('/')
        self.timeout = timeout

    def request(self, method, path, body=None):
        data = None if body is None else json.dumps(body).encode('utf-8')
        request = urllib.request.Request(self.base + path, data=data,
                                         method=method)
        request.add_header('Authorization', 'Bearer ' + self.token)
        request.add_header('Accept', 'application/json')
        if data is not None:
            request.add_header('Content-Type', 'application/json')
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as resp:
                return resp.status, _decode(resp.read())
        except urllib.error.HTTPError as exc:
            return exc.code, _decode(exc.read())
        except urllib.error.URLError as exc:
            raise CloudflareError(0, None, 'ağ hatası: %s' % exc.reason,
                                  path) from exc


def desired_ingress(zone_name):
    """Ingress owned by this project: wildcard to the stable SNI origin + 404."""
    return [
        {
            'hostname': '*.%s' % zone_name,
            'service': ORIGIN_SERVICE,
            'originRequest': {
                'noTLSVerify': True,
                'originServerName': ORIGIN_SNI,
                'connectTimeout': 10,
            },
        },
        {'service': 'http_status:404'},
    ]


def ingress_matches(current, zone_name):
    """Field-wise comparison that tolerates Cloudflare's extra defaults."""
    wanted = desired_ingress(zone_name)
    if not isinstance(current, list) or len(current) != len(wanted):
        return False
    for got, want in zip(current, wanted):
        if not isinstance(got, dict):
            return False
        if got.get('hostname') != want.get('hostname'):
            return False
        if got.get('service') != want.get('service'):
            return False
        if 'originRequest' in want:
            origin = got.get('originRequest') or {}
            for key, value in want['originRequest'].items():
                if origin.get(key) != value:
                    return False
    return True


def normalize_name(value):
    """Lowercase, strip the trailing dot, convert IDNA labels to ASCII."""
    name = (value or '').strip().lower().rstrip('.')
    if not name:
        raise DnsPolicyError('hostname boş olamaz')
    try:
        name = name.encode('idna').decode('ascii').lower()
    except UnicodeError as exc:
        raise DnsPolicyError('geçersiz hostname: %s' % value) from exc
    return name


def validate_hostname(hostname, zone_name, mx_targets=()):
    """Refuse apex, wildcard, service labels, mail names and MX targets."""
    name = normalize_name(hostname)
    zone = normalize_name(zone_name)
    if '*' in name:
        raise DnsPolicyError('joker (wildcard) DNS kaydı bu araçla açılmaz: %s'
                             % name)
    if name == zone:
        raise DnsPolicyError('apex adı CNAME olamaz: %s (apex A kaydı korunur)'
                             % zone)
    if not name.endswith('.' + zone):
        raise DnsPolicyError('%s, %s bölgesinde değil' % (name, zone))
    if '_' in name:
        raise DnsPolicyError('hizmet etiketi (_) içeren ad yönetilmez: %s'
                             % name)
    for label in name.split('.'):
        if label in PROTECTED_NAMES:
            raise DnsPolicyError('korunan ad reddedildi: %s (%s)'
                                 % (name, label))
        if not LABEL_RE.match(label):
            raise DnsPolicyError('geçersiz DNS etiketi: %s' % label)
    targets = {normalize_name(value) for value in mx_targets if value}
    if name in targets:
        raise DnsPolicyError('MX hedefi korunuyor: %s' % name)
    return name


def decide_record(existing, hostname, target):
    """Return ``(action, record)`` where action is create or unchanged."""
    hostname = normalize_name(hostname)
    target = normalize_name(target)
    relevant = [rec for rec in existing or []
                if normalize_name(rec.get('name', '')) == hostname]
    if not relevant:
        return 'create', None
    cnames = [rec for rec in relevant
              if (rec.get('type') or '').upper() == 'CNAME']
    if len(relevant) == 1 and len(cnames) == 1:
        record = cnames[0]
        same_target = normalize_name(record.get('content', '')) == target
        if same_target and record.get('proxied') is True:
            return 'unchanged', record
        raise RecordConflictError(
            '%s için farklı bir CNAME var (hedef/proxied uyuşmuyor); '
            'elle inceleyin' % hostname)
    types = ', '.join(sorted({(rec.get('type') or '?')
                              for rec in relevant}))
    raise RecordConflictError(
        '%s adında çakışan kayıt(lar) var (%s); CNAME oluşturulmadı'
        % (hostname, types))


class CloudflareAPI:
    def __init__(self, token, account_id, zone_name, transport=None):
        self.account_id = account_id
        self.zone_name = zone_name
        self.transport = transport or HttpTransport(token)
        self._zone = None

    # -- transport -------------------------------------------------------
    def call(self, method, path, body=None):
        status, payload = self.transport.request(method, path, body)
        if status >= 400 or not (payload or {}).get('success', False):
            errors = (payload or {}).get('errors') or [{}]
            first = errors[0] if isinstance(errors[0], dict) else {}
            raise CloudflareError(status, first.get('code'),
                                  first.get('message', ''),
                                  path)
        return (payload or {}).get('result')

    def _account(self, suffix):
        return '/accounts/%s%s' % (urllib.parse.quote(self.account_id), suffix)

    def _zone_id_cached(self):
        if self._zone is None:
            found = self.call('GET', '/zones?name=%s'
                              % urllib.parse.quote(self.zone_name)) or []
            for zone in found:
                if zone.get('name') == self.zone_name and zone.get('id'):
                    self._zone = zone
                    break
            if self._zone is None:
                raise CloudflareError(404, None,
                                      'bölge bulunamadı: %s' % self.zone_name,
                                      '/zones')
        return self._zone

    # -- token / zone ----------------------------------------------------
    def verify_token(self):
        """Verify through the account-scoped endpoint (read-only)."""
        try:
            self.call('GET', self._account('/tokens/verify'))
        except CloudflareError as exc:
            return False, str(exc)
        return True, 'ok'

    def zone(self):
        return self._zone_id_cached()

    # -- tunnels ---------------------------------------------------------
    def find_tunnel(self, name=TUNNEL_NAME):
        path = self._account('/cfd_tunnel?is_deleted=false&name=%s&per_page=50'
                             % urllib.parse.quote(name))
        tunnels = self.call('GET', path) or []
        for tunnel in tunnels:
            if tunnel.get('name') == name and not tunnel.get('deleted_at'):
                return tunnel
        return None

    def create_tunnel(self, name):
        try:
            return self.call('POST', self._account('/cfd_tunnel'),
                             {'name': name, 'config_src': 'cloudflare'})
        except CloudflareError as exc:
            if exc.status == 403:
                raise TunnelPermissionError(
                    exc.status, exc.code,
                    'Tünel oluşturma yetkisi yok (Account → Cloudflare Tunnel → '
                    'Edit gerekli). Zero Trust organizasyonu hiç açılmamışsa '
                    'dashboard → Networking → Tunnels bir kez açılmalı. '
                    'Cloudflare yanıtı: %s' % exc.message,
                    exc.path) from exc
            raise

    def delete_tunnel(self, tunnel_id):
        return self.call('DELETE', self._account('/cfd_tunnel/%s'
                                                 % urllib.parse.quote(tunnel_id)))

    def probe_create_permission(self):
        """Prove tunnel write access, then delete the probe (no leftover state)."""
        probe = PROBE_PREFIX + secrets.token_hex(4)
        tunnel = self.create_tunnel(probe)
        if not isinstance(tunnel, dict) or not tunnel.get('id'):
            raise CloudflareError(0, None,
                                  'tünel oluşturma yanıtı beklenmedik', '')
        try:
            self.delete_tunnel(tunnel['id'])
        except CloudflareError as exc:
            if exc.status == 404:  # already gone: no leftover state
                return {'id': tunnel['id'], 'name': probe}
            raise CloudflareError(
                exc.status, exc.code,
                'Yetki deneme tüneli silinemedi (%s, id %s): %s; elle silin'
                % (probe, tunnel['id'], exc.message),
                '') from exc
        return {'id': tunnel['id'], 'name': probe}

    def ensure_tunnel(self, name=TUNNEL_NAME, dry_run=False, probe=True):
        """Reuse the exact-name tunnel, otherwise create it once."""
        existing = self.find_tunnel(name)
        if existing is not None:
            return existing, False
        if dry_run:
            return None, False
        if probe:
            self.probe_create_permission()
        try:
            tunnel = self.create_tunnel(name)
        except CloudflareError as exc:
            if exc.status == 409:
                reused = self.find_tunnel(name)
                if reused is not None:
                    return reused, False
            raise
        return tunnel, True

    def get_tunnel_token(self, tunnel_id):
        result = self.call('GET', self._account(
            '/cfd_tunnel/%s/token' % urllib.parse.quote(tunnel_id)))
        if isinstance(result, dict):
            result = result.get('token', '')
        if not isinstance(result, str) or not result:
            raise CloudflareError(404, None, 'tünel tokenı alınamadı', '')
        return result

    def install_tunnel_token(self, tunnel_id, path):
        """Write ``TUNNEL_TOKEN=`` atomically as 0600; return changed state."""
        token = self.get_tunnel_token(tunnel_id)
        data = 'TUNNEL_TOKEN=%s\n' % token
        target = Path(path)
        try:
            current = target.read_text(encoding='utf-8')
        except OSError:
            current = None
        if current == data:
            os.chmod(target, 0o600)
            return False
        atomic_write(target, data.encode('utf-8'), 0o600)
        return True

    # -- ingress ---------------------------------------------------------
    def get_ingress(self, tunnel_id):
        result = self.call('GET', self._account(
            '/cfd_tunnel/%s/configurations' % urllib.parse.quote(tunnel_id)))
        config = (result or {}).get('config') or {}
        ingress = config.get('ingress')
        return ingress if isinstance(ingress, list) else []

    def apply_ingress(self, tunnel_id, dry_run=False):
        """Return updated | unchanged | would-update without redundant PUTs."""
        current = self.get_ingress(tunnel_id)
        if ingress_matches(current, self.zone_name):
            return 'unchanged'
        if dry_run:
            return 'would-update'
        self.call('PUT', self._account(
            '/cfd_tunnel/%s/configurations' % urllib.parse.quote(tunnel_id)),
            {'config': {'ingress': desired_ingress(self.zone_name)}})
        return 'updated'

    # -- DNS -------------------------------------------------------------
    def dns_records(self, zone_id, name=None, rtype=None):
        records = []
        page = 1
        while True:
            query = '?per_page=100&page=%d' % page
            if name:
                query += '&name=%s' % urllib.parse.quote(name)
            if rtype:
                query += '&type=%s' % urllib.parse.quote(rtype)
            batch = self.call('GET', '/zones/%s/dns_records%s'
                              % (urllib.parse.quote(zone_id), query)) or []
            records.extend(batch)
            if len(batch) < 100:
                break
            page += 1
        return records

    def mx_targets(self, zone_id):
        targets = set()
        for record in self.dns_records(zone_id, rtype='MX'):
            for value in (record.get('content'), record.get('name')):
                if value:
                    try:
                        targets.add(normalize_name(value))
                    except DnsPolicyError:
                        continue
        return targets

    def create_dns_record(self, zone_id, name, target):
        return self.call('POST', '/zones/%s/dns_records'
                         % urllib.parse.quote(zone_id),
                         {'type': 'CNAME', 'name': name, 'content': target,
                          'proxied': True, 'ttl': 1})

    def delete_dns_record(self, zone_id, record_id):
        return self.call('DELETE', '/zones/%s/dns_records/%s'
                         % (urllib.parse.quote(zone_id),
                            urllib.parse.quote(record_id)))

    # -- aggregate -------------------------------------------------------
    def status(self):
        info = {'tunnel': None, 'ingress': [], 'error': None}
        try:
            tunnel = self.find_tunnel()
        except CloudflareError as exc:
            info['error'] = str(exc)
            return info
        if tunnel is None:
            return info
        info['tunnel'] = {
            'id': tunnel.get('id'),
            'name': tunnel.get('name'),
            'created_at': tunnel.get('created_at'),
        }
        try:
            info['ingress'] = self.get_ingress(tunnel['id'])
        except CloudflareError as exc:
            info['error'] = str(exc)
        return info


def tunnel_cname_target(api):
    tunnel = api.find_tunnel(TUNNEL_NAME)
    if tunnel is None:
        raise CloudflareError(
            404, None, '"%s" tüneli yok; önce tunnel-setup.sh --install '
            'çalıştırın' % TUNNEL_NAME, '')
    return '%s.cfargotunnel.com' % tunnel['id']


def create_plan(api, zone_id, hostname, zone_name, mx_targets=()):
    """Validate, resolve the tunnel and classify the record (no writes)."""
    name = validate_hostname(hostname, zone_name, mx_targets)
    target = tunnel_cname_target(api)
    existing = api.dns_records(zone_id, name=name)
    action, record = decide_record(existing, name, target)
    return {'name': name, 'target': target, 'action': action,
            'record': record}


def execute_create(api, zone_id, plan, dry_run=False):
    if plan['action'] != 'create' or dry_run:
        return plan['action']
    api.create_dns_record(zone_id, plan['name'], plan['target'])
    return 'created'


def delete_plan(api, zone_id, hostname, zone_name, mx_targets=()):
    name = validate_hostname(hostname, zone_name, mx_targets)
    target = tunnel_cname_target(api)
    relevant = [rec for rec in api.dns_records(zone_id, name=name)
                if normalize_name(rec.get('name', '')) == name]
    managed = [rec for rec in relevant
               if (rec.get('type') or '').upper() == 'CNAME'
               and normalize_name(rec.get('content', '')) == normalize_name(target)]
    if not relevant:
        return {'name': name, 'action': 'absent', 'records': []}
    if len(managed) != len(relevant):
        types = ', '.join(sorted({(rec.get('type') or '?')
                                  for rec in relevant}))
        raise RecordConflictError(
            '%s bu aracın yönettiği CNAME değil (%s); silinmedi'
            % (name, types))
    return {'name': name, 'action': 'delete', 'records': managed}


def execute_delete(api, zone_id, plan, dry_run=False):
    if plan['action'] != 'delete' or dry_run:
        return plan['action']
    for record in plan['records']:
        api.delete_dns_record(zone_id, record['id'])
    return 'deleted'


def atomic_write(path, data, mode):
    """Write via a sibling tempfile, fsync, then rename."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, tmp = tempfile.mkstemp(prefix='.%s.' % target.name,
                               dir=str(target.parent))
    try:
        with os.fdopen(fd, 'wb') as handle:
            os.fchmod(handle.fileno(), mode)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, target)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)


# ---------------------------------------------------------------------------
# CLI used by tunnel-setup.sh. Never prints the API token or the tunnel token.
# ---------------------------------------------------------------------------

def _print_error(exc):
    print('hata: %s' % exc, file=sys.stderr)
    hint = permission_hint(exc)
    if hint:
        print(hint, file=sys.stderr)


def _cmd_preflight(api):
    ok, message = api.verify_token()
    if not ok:
        print('uyarı: token doğrulama ucu başarısız (%s); işlevsel '
              'kontroller sürüyor' % message, file=sys.stderr)
    zone = api.zone()
    print('zone=%s name=%s' % (zone['id'], zone['name']))
    return 0


def _cmd_ensure_tunnel(api, dry_run):
    tunnel, created = api.ensure_tunnel(TUNNEL_NAME, dry_run=dry_run)
    if tunnel is None:
        print('none')
        print('dry-run: %s tüneli yok; oluşturulacak' % TUNNEL_NAME,
              file=sys.stderr)
        return 0
    print(tunnel['id'])
    print('%s: %s' % ('oluşturuldu' if created else 'yeniden kullanıldı',
                      TUNNEL_NAME), file=sys.stderr)
    return 0


def _cmd_apply_ingress(api, tunnel_id, dry_run):
    result = api.apply_ingress(tunnel_id, dry_run=dry_run)
    print(result)
    if result == 'would-update':
        print('dry-run: ingress güncellenecek (PUT atlandı)', file=sys.stderr)
    elif result == 'unchanged':
        print('ingress zaten istenen durumda', file=sys.stderr)
    return 0


def _cmd_install_token(api, tunnel_id, path):
    changed = api.install_tunnel_token(tunnel_id, path)
    print('changed' if changed else 'unchanged')
    return 0


def _format_ingress(ingress):
    if not ingress:
        return 'yok'
    parts = []
    for rule in ingress:
        if rule.get('hostname'):
            origin = rule.get('originRequest') or {}
            parts.append('%s -> %s (noTLSVerify=%s, originServerName=%s, '
                         'connectTimeout=%s)'
                         % (rule['hostname'], rule.get('service'),
                            str(bool(origin.get('noTLSVerify'))).lower(),
                            origin.get('originServerName'),
                            origin.get('connectTimeout')))
        else:
            parts.append('catch-all %s' % rule.get('service'))
    return '; '.join(parts)


def _cmd_status(api, as_json):
    info = api.status()
    if as_json:
        print(json.dumps(info, ensure_ascii=False, sort_keys=True))
        return 0
    if info['error'] and info['tunnel'] is None:
        print('tünel: durum okunamadı (%s)' % info['error'])
        return 1
    if info['tunnel'] is None:
        print('tünel: yok (%s)' % TUNNEL_NAME)
        return 0
    print('tünel: %s (id=%s)' % (info['tunnel']['name'],
                                 info['tunnel']['id']))
    print('ingress: %s' % _format_ingress(info['ingress']))
    if info['error']:
        print('ingress okunamadı: %s' % info['error'])
    return 0


def parse_args(argv):
    parser = argparse.ArgumentParser(
        prog='cf_api.py', description='CloudPanel Cloudflare ortak istemcisi')
    parser.add_argument('--env-file', default=None)
    sub = parser.add_subparsers(dest='command', required=True)
    sub.add_parser('preflight')
    ensure = sub.add_parser('ensure-tunnel')
    ensure.add_argument('--dry-run', action='store_true')
    ingress = sub.add_parser('apply-ingress')
    ingress.add_argument('--tunnel-id', required=True)
    ingress.add_argument('--dry-run', action='store_true')
    token = sub.add_parser('install-token')
    token.add_argument('--tunnel-id', required=True)
    token.add_argument('--path', required=True)
    status = sub.add_parser('status')
    status.add_argument('--json', action='store_true')
    return parser.parse_args(argv)


def main(argv=None):
    args = parse_args(sys.argv[1:] if argv is None else argv)
    if os.geteuid() != 0:
        print('sudo ile çalıştırın', file=sys.stderr)
        return 1
    try:
        api = api_from_env(args.env_file)
        if args.command == 'preflight':
            return _cmd_preflight(api)
        if args.command == 'ensure-tunnel':
            return _cmd_ensure_tunnel(api, args.dry_run)
        if args.command == 'apply-ingress':
            return _cmd_apply_ingress(api, args.tunnel_id, args.dry_run)
        if args.command == 'install-token':
            return _cmd_install_token(api, args.tunnel_id, args.path)
        return _cmd_status(api, args.json)
    except (ConfigError, CloudflareError, DnsPolicyError, OSError) as exc:
        _print_error(exc)
        return 1


if __name__ == '__main__':
    sys.exit(main())
