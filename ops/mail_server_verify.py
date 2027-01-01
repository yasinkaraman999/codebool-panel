#!/usr/bin/env python3
"""Mail hosting stack E2E verification helper.

`ops/mail-server-verify.sh` tarafından çağrılır. Dağıtılmış mail yığınına
karşı geçici alan adı/kutular/takma ad açar; SMTP/IMAP teslimi, DKIM, servis
anahtarları ve public modun yalnızca kuru çalıştırma çıktısını doğrular.
Üretim kodunu, migration'ları veya kalıcı yapılandırmayı değiştirmez.

Alt komutlar:
  run --state DOSYA --json DOSYA   canlı doğrulama
  cleanup --state DOSYA            yalnızca kaydedilmiş geçici kaynakları sil
  self-test                        platforma dokunmadan sınıflandırma testi

Çıkış kodları: 0 PASS, 1 doğrulama FAIL, 2 kullanım/ortam, 3 platform/güvenlik.
"""
from __future__ import annotations

import base64
import hashlib
import ipaddress
import imaplib
import json
import os
import re
import secrets
import shutil
import smtplib
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from email.utils import formatdate, make_msgid
from pathlib import Path
from typing import Any, Callable

VERSION = '1.0.0'
TERMINAL_JOB = {'ready', 'succeeded', 'failed', 'done'}
SECRETS: set[str] = set()
MESSAGE_LIMIT = 12 * 1024 * 1024
PUBLIC_PORTS = (25, 587, 465, 143, 993)
SERVICE_NAMES = ('postfix', 'dovecot')


# ---------------------------------------------------------------------------
# Hatalar ve çıkış kodları
# ---------------------------------------------------------------------------
class EnvError(Exception):
    """Kullanım/ortam hatası (2)."""


class SafetyError(Exception):
    """Güvenlik/önkoşul iptali (3)."""


class PlatformError(Exception):
    """API/yardımcı/systemd erişilemedi (3)."""


class CheckAbort(Exception):
    """Bir doğrulama önkoşulu FAIL oldu (1)."""


def now() -> str:
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def redact(text: Any, limit: int = 4000) -> str:
    value = '' if text is None else str(text)
    for secret in SECRETS:
        if secret:
            value = value.replace(secret, '<redacted>')
    value = re.sub(r'(?i)(authorization:\s*bearer\s+)\S+', r'\1<redacted>', value)
    value = re.sub(r'(?i)((?:password|passwd|token|secret)\s*[=:]\s*)\S+', r'\1<redacted>', value)
    value = re.sub(r'(?i)(AUTH\s+(?:PLAIN|LOGIN)\s+)[A-Za-z0-9+/=]+', r'\1<redacted>', value)
    value = re.sub(r'-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----',
                   '<redacted-private-key>', value, flags=re.DOTALL)
    return value[-limit:]


# ---------------------------------------------------------------------------
# Kayıt ve raporlama
# ---------------------------------------------------------------------------
@dataclass
class Check:
    id: str
    title: str
    status: str
    expected: str = ''
    actual: str = ''
    evidence: str = ''


class Recorder:
    def __init__(self, verbose: bool = False, quiet: bool = False):
        self.verbose = verbose
        self.quiet = quiet
        self.checks: list[Check] = []
        self.notes: list[str] = []

    def add(self, cid: str, title: str, ok: bool | None, expected: str = '',
            actual: str = '', evidence: str = '') -> bool:
        status = 'skip' if ok is None else ('pass' if ok else 'fail')
        check = Check(cid, title, status, redact(expected, 500), redact(actual, 2000),
                      redact(evidence, 8000))
        self.checks.append(check)
        marker = {'pass': 'PASS', 'fail': 'FAIL', 'skip': 'SKIP'}[status]
        if not self.quiet:
            line = f'[{marker}] {cid} — {title}'
            if status != 'pass':
                line += f' (beklenen: {expected}; gözlenen: {actual})'
            print(line)
            if self.verbose and check.evidence:
                print(f'        kanıt: {check.evidence}')
        return status == 'pass'

    def skip(self, cid: str, title: str, reason: str) -> None:
        self.add(cid, title, None, actual='-', evidence=reason)

    def failed(self) -> list[Check]:
        return [c for c in self.checks if c.status == 'fail']

    def summary(self) -> dict[str, int]:
        result = {'pass': 0, 'fail': 0, 'skip': 0}
        for check in self.checks:
            result[check.status] += 1
        return result

    def to_json(self) -> list[dict[str, str]]:
        return [check.__dict__ for check in self.checks]


# ---------------------------------------------------------------------------
# Yapılandırma
# ---------------------------------------------------------------------------
def _env(name: str, default: str = '') -> str:
    return os.environ.get(name, default).strip()


def _env_int(name: str, default: int) -> int:
    raw = _env(name)
    if raw == '':
        return default
    try:
        return int(raw)
    except ValueError:
        raise EnvError(f'{name} tam sayı olmalı') from None


def _env_bool(name: str, default: bool = False) -> bool:
    raw = _env(name).lower()
    if raw == '':
        return default
    return raw in {'1', 'on', 'true', 'yes', 'evet'}


def host_is_public(host: str) -> bool:
    if not host:
        return False
    if host.lower() in {'localhost', 'localhost.localdomain'}:
        return False
    try:
        address = ipaddress.ip_address(host)
        return not (address.is_loopback or address.is_private or address.is_link_local
                    or address.is_unspecified or address.is_multicast)
    except ValueError:
        if host.endswith('.local') or host.endswith('.internal') or host.endswith('.test'):
            return False
        return '.' in host


@dataclass
class Config:
    api_base: str
    api_token: str
    token_file: str
    mode: str
    domain: str
    parent_domain: str
    confirm: str
    helper: str
    mail_root: str
    smtp_host: str
    smtp_port: int
    submission_port: int
    imap_ssl_port: int
    imap_port: int
    quota_mb: int
    min_ram_mb: int
    min_disk_mb: int
    timeout: int
    keep: bool
    verbose: bool
    openssl: str
    opendkim_testkey: str
    production: bool

    @classmethod
    def from_env(cls) -> 'Config':
        api_base = (_env('MV_API_BASE') or _env('MAIL_VERIFY_API_BASE')
                    or _env('CLOUDPANEL_API_BASE') or 'http://127.0.0.1:18080').rstrip('/')
        if not re.match(r'^https?://', api_base):
            raise EnvError('MV_API_BASE http(s):// ile başlamalı')
        token = _env('MV_API_TOKEN') or _env('MAIL_VERIFY_API_TOKEN') or _env('CLOUDPANEL_API_TOKEN')
        token_file = _env('MV_TOKEN_FILE', '/etc/cloudpanel-control/token')
        if not token:
            path = Path(token_file)
            if not path.is_file():
                raise EnvError('MV_API_TOKEN veya okunabilir MV_TOKEN_FILE gerekli')
            try:
                token = path.read_text().strip()
            except OSError as error:
                raise EnvError(f'token dosyası okunamadı: {type(error).__name__}') from None
            if len(token) < 16:
                raise EnvError('token dosyası çok kısa')
        SECRETS.add(token)

        mode = _env('MV_MODE', 'auto').lower()
        if mode not in {'auto', 'dev', 'public'}:
            raise EnvError('MV_MODE auto, dev veya public olmalı')
        domain = (_env('MV_DOMAIN') or _env('MAIL_VERIFY_DOMAIN')).lower().strip('.')
        if domain and not re.fullmatch(r'[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?', domain):
            raise EnvError('MV_DOMAIN geçersiz')
        parent = _env('MV_PARENT_DOMAIN', 'test').lower().strip('.')
        if not re.fullmatch(r'[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?', parent):
            raise EnvError('MV_PARENT_DOMAIN geçersiz')

        parsed = urllib.parse.urlparse(api_base)
        if parsed.username or parsed.password:
            raise EnvError('MV_API_BASE kullanıcı/parola içeremez')
        production = host_is_public(parsed.hostname or '') or _env_bool('MV_PRODUCTION')

        cfg = cls(
            api_base=api_base,
            api_token=token,
            token_file=token_file,
            mode=mode,
            domain=domain,
            parent_domain=parent,
            confirm=_env('MV_CONFIRM'),
            helper=_env('MV_HELPER', '/usr/local/sbin/cloudpanel-mail-helper'),
            mail_root=_env('MV_MAIL_ROOT'),
            smtp_host=_env('MV_SMTP_HOST', '127.0.0.1'),
            smtp_port=_env_int('MV_SMTP_PORT', 25),
            submission_port=_env_int('MV_SUBMISSION_PORT', 587),
            imap_ssl_port=_env_int('MV_IMAP_SSL_PORT', 993),
            imap_port=_env_int('MV_IMAP_PORT', 143),
            quota_mb=_env_int('MV_QUOTA_MB', 1),
            min_ram_mb=_env_int('MV_MIN_RAM_MB', 300),
            min_disk_mb=_env_int('MV_MIN_DISK_MB', 200),
            timeout=_env_int('MV_TIMEOUT', 30),
            keep=_env_bool('MV_KEEP'),
            verbose=_env_bool('MV_VERBOSE'),
            openssl=_env('MV_OPENSSL', 'openssl'),
            opendkim_testkey=_env('MV_OPENDKIM_TESTKEY', 'opendkim-testkey'),
            production=production,
        )
        if cfg.quota_mb < 1 or cfg.quota_mb > 512:
            raise EnvError('MV_QUOTA_MB 1..512 olmalı')
        if cfg.min_ram_mb < 64:
            raise EnvError('MV_MIN_RAM_MB en az 64 olmalı')
        if cfg.timeout < 3 or cfg.timeout > 300:
            raise EnvError('MV_TIMEOUT 3..300 olmalı')
        return cfg

    def guard(self, status_mode: str = '', write: bool = True) -> None:
        """Üretim guard'ı. Yazma işleminden önce çağrılır.

        Üretim API'sinde her koşuda --confirm istenir; canlı yazma (dev E2E)
        için ayrıca MV_DOMAIN'in --confirm ile eşleşmesi gerekir. Public mod
        simülasyonu yalnızca kuru çalıştırmadır.
        """
        if not self.production:
            return
        if not self.confirm:
            raise SafetyError(
                'üretim hedef: --confirm <alan> olmadan doğrulama yapılmaz')
        if not write:
            return
        target = self.domain
        if not target:
            raise SafetyError(
                'üretim hedefte MV_DOMAIN zorunlu; --confirm ile eşleşmeli')
        if not (target == self.confirm or target.endswith('.' + self.confirm)):
            raise SafetyError('--confirm alan adı hedef alan adıyla eşleşmiyor')


# ---------------------------------------------------------------------------
# HTTP API
# ---------------------------------------------------------------------------
class ApiError(PlatformError):
    def __init__(self, status: int, detail: str):
        self.status = status
        self.detail = redact(detail, 600)
        super().__init__(f'HTTP {status}: {self.detail}')


class Api:
    """Thin client for the mail hosting routes (contract: mail_hosting_api.py)."""

    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.base = cfg.api_base.rstrip('/')
        self.token = cfg.api_token
        self.context = ssl._create_unverified_context()

    def _request(self, method: str, path: str, body: Any = None, *,
                 auth: bool = True, timeout: int | None = None, raw: bool = False) -> Any:
        url = self.base + path
        data: bytes | None = None
        headers = {'Accept': 'application/json'}
        if body is not None:
            data = json.dumps(body, separators=(',', ':')).encode()
            headers['Content-Type'] = 'application/json'
        if auth and self.token:
            headers['Authorization'] = 'Bearer ' + self.token
        request = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(
                    request, timeout=timeout or self.cfg.timeout, context=self.context) as response:
                payload = response.read()
                if raw:
                    return payload
                return json.loads(payload.decode('utf-8')) if payload else None
        except urllib.error.HTTPError as error:
            payload = error.read().decode('utf-8', 'replace')
            raise ApiError(error.code, payload) from None
        except (urllib.error.URLError, TimeoutError, OSError) as error:
            raise ApiError(0, f'API erişilemedi: {type(error).__name__}') from None
        except json.JSONDecodeError:
            raise ApiError(0, 'API JSON olmayan yanıt döndü') from None

    def get(self, path: str, **kwargs: Any) -> Any:
        return self._request('GET', path, **kwargs)

    def post(self, path: str, body: Any = None, **kwargs: Any) -> Any:
        return self._request('POST', path, body, **kwargs)

    def patch(self, path: str, body: Any = None, **kwargs: Any) -> Any:
        return self._request('PATCH', path, body, **kwargs)

    def delete(self, path: str, body: Any = None, **kwargs: Any) -> Any:
        return self._request('DELETE', path, body, **kwargs)

    def code(self, path: str) -> int:
        try:
            self._request('GET', path, timeout=10)
            return 200
        except ApiError as error:
            return error.status

    def get_status(self) -> tuple[int, Any]:
        try:
            return 200, self._request('GET', '/admin/mail/status', timeout=20)
        except ApiError as error:
            try:
                payload = json.loads(error.detail)
            except (json.JSONDecodeError, TypeError):
                payload = {'detail': error.detail}
            return error.status, payload

    def server_status(self) -> dict[str, Any]:
        code, payload = self.get_status()
        if code != 200 or not isinstance(payload, dict):
            raise PlatformError(f'/admin/mail/status HTTP {code}')
        return payload

    def inventory(self) -> 'Inventory':
        """Compose the real inventory: status + domains + mailboxes + aliases."""
        status = self.server_status()
        domains = self._request('GET', '/admin/mail/domains', timeout=30) or {}
        boxes = self._request('GET', '/admin/mail/mailboxes', timeout=30) or {}
        aliases = self._request('GET', '/admin/mail/aliases', timeout=30) or {}
        payload = dict(status)
        payload['domains'] = domains.get('domains', []) if isinstance(domains, dict) else []
        payload['mailboxes'] = boxes.get('mailboxes', []) if isinstance(boxes, dict) else []
        payload['aliases'] = aliases.get('aliases', []) if isinstance(aliases, dict) else []
        return Inventory.parse(payload)

    @staticmethod
    def _id(payload: Any, *keys: str) -> int | str | None:
        value: Any = payload
        for key in keys:
            if not isinstance(value, dict):
                return None
            value = value.get(key)
        if isinstance(value, (int, str)) and str(value).isdigit():
            return int(value)
        return value if isinstance(value, (int, str)) else None

    def create_domain(self, domain: str, selector: str = 'mail',
                      site_id: str | None = None) -> tuple[Any, str]:
        body: dict[str, Any] = {'domain': domain, 'dkim_selector': selector, 'active': True}
        if site_id:
            body['site_id'] = site_id
        data = self._request('POST', '/admin/mail/domains', body, timeout=120)
        return data, 'POST /admin/mail/domains'

    def delete_domain(self, domain_id: int | str, domain: str) -> tuple[Any, str]:
        data = self._request('DELETE', f'/admin/mail/domains/{domain_id}',
                             {'confirm': domain}, timeout=120)
        return data, f'DELETE /admin/mail/domains/{domain_id}'

    def create_mailbox(self, domain_id: int | str, local_part: str, password: str,
                       quota_mb: int) -> tuple[Any, str]:
        SECRETS.add(password)
        body = {'domain_id': int(domain_id), 'local_part': local_part,
                'quota_mb': int(quota_mb), 'password': password}
        data = self._request('POST', '/admin/mail/mailboxes', body, timeout=120)
        return data, 'POST /admin/mail/mailboxes'

    def update_mailbox(self, mailbox_id: int | str, fields: dict[str, Any]) -> tuple[Any, str]:
        data = self._request('PATCH', f'/admin/mail/mailboxes/{mailbox_id}', fields,
                             timeout=120)
        return data, f'PATCH /admin/mail/mailboxes/{mailbox_id}'

    def delete_mailbox(self, mailbox_id: int | str, local_part: str) -> tuple[Any, str]:
        data = self._request('DELETE', f'/admin/mail/mailboxes/{mailbox_id}',
                             {'confirm': local_part}, timeout=120)
        return data, f'DELETE /admin/mail/mailboxes/{mailbox_id}'

    def create_alias(self, domain_id: int | str, source_local: str,
                     destination: str) -> tuple[Any, str]:
        body = {'domain_id': int(domain_id), 'source_local': source_local,
                'destination': destination, 'active': True}
        data = self._request('POST', '/admin/mail/aliases', body, timeout=120)
        return data, 'POST /admin/mail/aliases'

    def delete_alias(self, alias_id: int | str, source_local: str) -> tuple[Any, str]:
        data = self._request('DELETE', f'/admin/mail/aliases/{alias_id}',
                             {'confirm': source_local}, timeout=120)
        return data, f'DELETE /admin/mail/aliases/{alias_id}'

    def service_state(self, name: str, enabled: bool) -> tuple[Any, str]:
        body = {'on': bool(enabled), 'confirm': 'etkinleştir' if enabled else ''}
        data = self._request('POST', f'/admin/mail/services/{name}', body, timeout=180)
        return data, f'POST /admin/mail/services/{name}'

    def dkim_generate(self, domain_id: int | str) -> tuple[Any, str]:
        data = self._request('POST', f'/admin/mail/domains/{domain_id}/dkim', None,
                             timeout=120)
        return data, f'POST /admin/mail/domains/{domain_id}/dkim'

    def sync(self) -> Any:
        return self._request('POST', '/admin/mail/sync', None, timeout=120)


# ---------------------------------------------------------------------------
# Durum (inventory) normalizasyonu
# ---------------------------------------------------------------------------
def _first(root: Any, keys: tuple[str, ...]) -> Any:
    if not isinstance(root, dict):
        return None
    for key in keys:
        if key in root and root[key] is not None:
            return root[key]
    return None


def _items(value: Any, key_name: str = '') -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    if isinstance(value, dict):
        if any(key in value for key in ('address', 'domain', 'name', 'local_part')):
            return [value]
        expanded: list[Any] = []
        for key, item in value.items():
            if isinstance(item, dict):
                row = dict(item)
                if key_name:
                    row.setdefault(key_name, key)
                expanded.append(row)
            elif isinstance(item, (bool, str)):
                expanded.append({key_name or 'name': key, 'desired': _bool(item),
                                 'actual': _bool(item)})
        return expanded
    return [value]


def _bool(value: Any, default: bool = True) -> bool:
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    text = str(value).strip().lower()
    if text in {'1', 'true', 'yes', 'on', 'enabled', 'active', 'running', 'ready',
                'applied', 'consistent', 'ok', 'up'}:
        return True
    if text in {'0', 'false', 'no', 'off', 'disabled', 'inactive', 'failed',
                'stopped', 'down', 'missing', 'pending'}:
        return False
    return default


@dataclass
class Inventory:
    raw: dict[str, Any]
    domains: dict[str, dict[str, Any]]
    mailboxes: dict[str, dict[str, Any]]
    aliases: dict[str, dict[str, Any]]
    services: dict[str, dict[str, Any]]
    mode: str
    maildir_root: str
    dkim: dict[str, Any]
    config_path: str

    @classmethod
    def parse(cls, payload: Any) -> 'Inventory':
        root: dict[str, Any] = payload if isinstance(payload, dict) else {}
        body = root
        for key in ('mail', 'data', 'status'):
            if isinstance(body.get(key), dict):
                body = body[key]
                break
        # desired/actual ayrı sözlüklerde tutulabilir; üç katmanı da tara.
        layers: list[dict[str, Any]] = [body]
        for key in ('actual', 'desired', 'state'):
            value = body.get(key)
            if isinstance(value, dict):
                layers.append(value)

        def pick(*names: str) -> Any:
            for layer in layers:
                value = _first(layer, names)
                if value is not None:
                    return value
            return _first(root, names)

        domains: dict[str, dict[str, Any]] = {}
        for item in _items(pick('domains', 'mail_domains', 'domain'), 'domain'):
            if isinstance(item, str):
                domains[item.lower()] = {'domain': item.lower(), 'desired': True, 'actual': True}
                continue
            if not isinstance(item, dict):
                continue
            name = str(item.get('domain') or item.get('name') or item.get('id') or '').lower()
            if name:
                domains[name] = item

        mailboxes: dict[str, dict[str, Any]] = {}
        for item in _items(pick('mailboxes', 'accounts', 'mailbox'), 'address'):
            if isinstance(item, str):
                mailboxes[item.lower()] = {'address': item.lower(), 'desired': True, 'actual': True}
                continue
            if not isinstance(item, dict):
                continue
            address = str(item.get('address') or item.get('email') or '').lower()
            if not address and item.get('local_part'):
                local = str(item['local_part']).lower()
                domain = str(item.get('domain') or '').lower()
                if domain:
                    address = f'{local}@{domain}'
                elif item.get('domain_id') is not None:
                    # domain_id -> domain eşlemesi aşağıda doldurulur.
                    address = f'{local}@id:{item["domain_id"]}'
            if address:
                mailboxes[address] = item

        aliases: dict[str, dict[str, Any]] = {}
        for item in _items(pick('aliases', 'alias', 'forwardings'), 'address'):
            if isinstance(item, str):
                aliases[item.lower()] = {'address': item.lower(), 'desired': True, 'actual': True}
                continue
            if not isinstance(item, dict):
                continue
            address = str(item.get('address') or item.get('alias') or item.get('source') or '').lower()
            if not address and item.get('source_local'):
                source_local = str(item['source_local']).lower()
                domain = str(item.get('domain') or '').lower()
                address = f'{source_local}@{domain}' if domain else source_local
            if address:
                aliases[address] = item

        if domains:
            by_id = {str(item.get('id')): name for name, item in domains.items()
                     if item.get('id') is not None}
            normalized: dict[str, dict[str, Any]] = {}
            for address, item in mailboxes.items():
                local, _, tail = address.rpartition('@id:')
                if local and tail in by_id:
                    address = f'{local}@{by_id[tail]}'
                normalized[address] = item
            mailboxes = normalized

        services: dict[str, dict[str, Any]] = {}
        raw_services = pick('services', 'service_state', 'service-table')
        if isinstance(raw_services, dict):
            for name, value in raw_services.items():
                if isinstance(value, dict):
                    services[str(name).lower()] = value
                else:
                    services[str(name).lower()] = {'name': name, 'active': value, 'enabled': value}
        else:
            for item in _items(raw_services, 'name'):
                if isinstance(item, dict):
                    name = str(item.get('name') or item.get('service') or '').lower()
                    if name:
                        services[name] = item
                elif isinstance(item, str):
                    services[item.lower()] = {'name': item, 'active': True, 'enabled': True}

        mode = str(pick('mode', 'deployment_mode', 'profile') or root.get('mode') or '').lower()
        maildir_root = str(pick('maildir_root', 'mail_root', 'maildir', 'vmail_home') or '')
        dkim = pick('dkim', 'dkim_keys', 'dkim_key')
        if not isinstance(dkim, dict):
            dkim = {}
        config_path = str(pick('config_path', 'config', 'main_config') or '')
        return cls(root, domains, mailboxes, aliases, services, mode, maildir_root,
                   dkim, config_path)

    def domain_names(self) -> set[str]:
        return set(self.domains)

    def mailbox_addresses(self) -> set[str]:
        return set(self.mailboxes)

    def alias_addresses(self) -> set[str]:
        return set(self.aliases)

    def item(self, kind: str, key: str) -> dict[str, Any]:
        table = {'domain': self.domains, 'mailbox': self.mailboxes, 'alias': self.aliases}[kind]
        return table.get(key.lower(), {})

    def item_id(self, kind: str, key: str) -> int | str | None:
        item = self.item(kind, key)
        value = item.get('id')
        return value if isinstance(value, (int, str)) else None

    def service_active(self, name: str) -> bool | None:
        item = self.services.get(name.lower())
        if not item:
            return None
        for key in ('active', 'running', 'enabled', 'state', 'status', 'actual', 'desired'):
            if key in item:
                return _bool(item[key], True)
        return True

    def consistency(self, fixtures: 'Fixtures') -> tuple[bool, str]:
        problems: list[str] = []
        for domain in (fixtures.domain,):
            item = self.item('domain', domain)
            if not item:
                problems.append(f'domain yok: {domain}')
            elif not item_consistent(item):
                problems.append(f'domain tutarsız: {domain}')
        for address in fixtures.mailboxes:
            item = self.item('mailbox', address)
            if not item:
                problems.append(f'mailbox yok: {address}')
            elif not item_consistent(item):
                problems.append(f'mailbox tutarsız: {address}')
        for address in (fixtures.alias,):
            item = self.item('alias', address)
            if not item:
                problems.append(f'alias yok: {address}')
            elif not item_consistent(item):
                problems.append(f'alias tutarsız: {address}')
        for name in ('postfix', 'dovecot', 'opendkim'):
            item = self.services.get(name)
            if not item:
                problems.append(f'servis durumu yok: {name}')
                continue
            desired = item.get('desired')
            actual = item.get('actual', item.get('active'))
            if desired is not None and actual is not None and _bool(desired) != _bool(actual):
                problems.append(f'servis tutarsız: {name} desired={desired} actual={actual}')
            if actual is not None and not _bool(actual, False):
                problems.append(f'servis etkin değil: {name}')
        stack = self.raw.get('stack') if isinstance(self.raw.get('stack'), dict) else {}
        if stack and stack.get('healthy') is False:
            problems.append('stack.healthy=false')
        helper = self.raw.get('helper') if isinstance(self.raw.get('helper'), dict) else {}
        if helper and helper.get('available') is False:
            problems.append('helper.available=false')
        desired = self.raw.get('desired') if isinstance(self.raw.get('desired'), dict) else None
        actual = self.raw.get('actual') if isinstance(self.raw.get('actual'), dict) else None
        if desired is not None and actual is not None:
            for kind, key in (('domains', fixtures.domain),
                              *[('mailboxes', address) for address in fixtures.mailboxes],
                              ('aliases', fixtures.alias)):
                for layer in (desired, actual):
                    collection = layer.get(kind)
                    if collection is not None and not _contains(collection, key):
                        problems.append(f'{kind} içinde yok: {key}')
            for key, value in desired.items():
                if isinstance(value, (dict, list)):
                    continue
                if actual.get(key) != value:
                    problems.append(f'desired/actual farkı: {key}')
        return not problems, '; '.join(problems) if problems else 'desired=actual'


def _contains(collection: Any, value: str) -> bool:
    if isinstance(collection, dict):
        if value in collection:
            return True
        collection = list(collection.values())
    if isinstance(collection, list):
        for item in collection:
            if isinstance(item, str) and item.lower() == value.lower():
                return True
            if isinstance(item, dict) and value.lower() in {
                    str(item.get(key, '')).lower()
                    for key in ('address', 'domain', 'alias', 'source', 'name')}:
                return True
    return False


def item_consistent(item: dict[str, Any]) -> bool:
    if 'consistent' in item:
        return _bool(item['consistent'], False)
    if 'desired' in item and 'actual' in item:
        return _bool(item['desired'], False) == _bool(item['actual'], False)
    for key in ('state', 'status', 'sync', 'apply_state'):
        if key in item:
            return str(item[key]).lower() in {
                'ready', 'active', 'applied', 'enabled', 'consistent', 'ok', 'synced', 'in-sync'}
    return True


# ---------------------------------------------------------------------------
# Geçici kaynak tanımı
# ---------------------------------------------------------------------------
@dataclass
class Fixtures:
    domain: str
    mailboxes: list[str]
    alias: str
    target: str
    passwords: dict[str, str] = field(default_factory=dict)
    quota_mb: int = 1
    domain_id: int | str | None = None
    mailbox_ids: dict[str, int | str] = field(default_factory=dict)
    alias_id: int | str | None = None

    @property
    def alias_local(self) -> str:
        return self.alias.split('@', 1)[0]

    def local(self, address: str) -> str:
        return address.split('@', 1)[0]


def make_fixtures(cfg: Config) -> Fixtures:
    tag = secrets.token_hex(4)
    domain = cfg.domain or f'mail-verify-{tag}.{cfg.parent_domain}'
    first = f'verify-a@{domain}'
    second = f'verify-b@{domain}'
    alias = f'alias@{domain}'
    passwords = {first: secrets.token_urlsafe(18), second: secrets.token_urlsafe(18)}
    for password in passwords.values():
        SECRETS.add(password)
    return Fixtures(domain, [first, second], alias, first, passwords, cfg.quota_mb)


# ---------------------------------------------------------------------------
# Yardımcı (root helper)
# ---------------------------------------------------------------------------
def run_cmd(args: list[str], *, timeout: int = 60, input_text: str | None = None,
            check: bool = False) -> tuple[int, str, str]:
    try:
        proc = subprocess.run(
            args, input=input_text, capture_output=True, text=True, timeout=timeout,
            env={**os.environ, 'LC_ALL': 'C', 'LANG': 'C'})
    except FileNotFoundError:
        return 127, '', 'command not found'
    except subprocess.TimeoutExpired:
        return 124, '', 'timeout'
    except OSError as error:
        return 126, '', type(error).__name__
    out, err = redact(proc.stdout, 20000), redact(proc.stderr, 6000)
    return proc.returncode, out, err


class Helper:
    """Root mail helper. Contract: one verb on argv, JSON object on stdin."""

    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.path = cfg.helper
        self._status: dict[str, Any] | None = None

    def exists(self) -> bool:
        return os.path.isfile(self.path) and os.access(self.path, os.X_OK)

    def run(self, verb: str, payload: dict[str, Any] | None = None,
            timeout: int = 60) -> tuple[int, str, str]:
        command = [self.path, verb]
        if os.geteuid() != 0:
            command = ['sudo', '-n', *command]
        return run_cmd(command, timeout=timeout,
                       input_text=json.dumps(payload or {}, separators=(',', ':')))

    def json_run(self, verb: str, payload: dict[str, Any] | None = None,
                 timeout: int = 60) -> tuple[int, Any, str]:
        code, out, err = self.run(verb, payload, timeout=timeout)
        payload_out: Any = None
        text = out.strip()
        if text.startswith('{') or text.startswith('['):
            try:
                payload_out = json.loads(text)
            except json.JSONDecodeError:
                payload_out = None
        if payload_out is None:
            for line in reversed(text.splitlines()):
                line = line.strip()
                if line.startswith('{') and line.endswith('}'):
                    try:
                        payload_out = json.loads(line)
                        break
                    except json.JSONDecodeError:
                        continue
        if isinstance(payload_out, dict) and payload_out.get('status') == 'error':
            return 1, payload_out, str(payload_out.get('error') or err)
        return code, payload_out, err

    def status(self) -> dict[str, Any]:
        if self._status is not None:
            return self._status
        code, payload, err = self.json_run('status', {})
        if code != 0 or not isinstance(payload, dict):
            raise PlatformError(f'cloudpanel-mail-helper status başarısız (rc={code}): {err[:200]}')
        self._status = payload
        return payload

    def service_state(self, name: str, enabled: bool) -> tuple[int, str, str]:
        return self.run('service-state', {'service': name, 'desired': bool(enabled)},
                        timeout=90)

    def dkim_generate(self, domain: str, selector: str = 'mail') -> tuple[int, str, str]:
        return self.run('dkim-generate', {'domain': domain, 'selector': selector},
                        timeout=90)

    def domain_delete(self, domain: str, purge: bool = True) -> tuple[int, str, str]:
        return self.run('domain-delete', {'domain': domain, 'purge': bool(purge)},
                        timeout=120)

    def apply_config(self, overrides: dict[str, Any], timeout: int = 120) -> tuple[int, str, str]:
        """Apply config. Callers MUST NOT use this for public simulation."""
        return self.run('apply-config', overrides, timeout=timeout)

    def sync_maps(self, payload: dict[str, Any] | None = None) -> tuple[int, str, str]:
        return self.run('sync-maps', payload or {}, timeout=90)


# ---------------------------------------------------------------------------
# SMTP / IMAP / Maildir
# ---------------------------------------------------------------------------
@dataclass
class Probe:
    code: int
    text: str = ''


def tcp_state(host: str, port: int, timeout: float = 3.0) -> str:
    try:
        with socket.create_connection((host, port), timeout=timeout) as connection:
            connection.settimeout(timeout)
            try:
                connection.recv(256)
            except (socket.timeout, OSError):
                pass
            return 'open'
    except ConnectionRefusedError:
        return 'refused'
    except socket.timeout:
        return 'timeout'
    except OSError as error:
        return f'error:{type(error).__name__}'


def socket_code(port: int, host: str = '127.0.0.1', timeout: float = 3.0) -> Probe:
    try:
        with socket.create_connection((host, port), timeout=timeout) as connection:
            connection.settimeout(timeout)
            data = connection.recv(256).decode('utf-8', 'replace')
            match = re.match(r'(\d{3})', data)
            return Probe(int(match.group(1)) if match else 0, data.strip())
    except OSError as error:
        return Probe(0, type(error).__name__)


def build_message(sender: str, recipient: str, subject: str, body: str,
                  msgid: str | None = None) -> tuple[bytes, str]:
    msgid = msgid or uuid.uuid4().hex
    message_id = make_msgid(idstring=msgid, domain='mail-verify.invalid')
    headers = [
        f'From: {sender}',
        f'To: {recipient}',
        f'Subject: {subject}',
        f'Date: {formatdate(localtime=True)}',
        f'Message-ID: {message_id}',
        'MIME-Version: 1.0',
        'Content-Type: text/plain; charset=utf-8',
        'Content-Transfer-Encoding: 8bit',
    ]
    raw = ('\r\n'.join(headers) + '\r\n\r\n' + body + '\r\n').encode('utf-8')
    return raw, message_id


def smtp_deliver(host: str, port: int, sender: str, recipient: str, raw: bytes,
                 user: str = '', password: str = '', starttls: bool = False,
                 timeout: int = 25) -> Probe:
    server: smtplib.SMTP | None = None
    try:
        server = smtplib.SMTP(host, port, timeout=timeout, local_hostname='mail-verify.local')
        code, text = server.ehlo()
        if code >= 400:
            return Probe(code, text.decode('utf-8', 'replace') if isinstance(text, bytes) else str(text))
        if starttls and server.has_extn('starttls'):
            try:
                server.starttls(context=ssl._create_unverified_context())
                code, text = server.ehlo()
                if code >= 400:
                    return Probe(code, str(text))
            except smtplib.SMTPException as error:
                return Probe(getattr(error, 'smtp_code', 0), str(error))
        if user:
            try:
                server.login(user, password)
            except smtplib.SMTPAuthenticationError as error:
                return Probe(int(error.smtp_code), str(error.smtp_error))
        code, text = server.mail(sender)
        if code >= 400:
            return Probe(code, str(text))
        code, text = server.rcpt(recipient)
        if code >= 400:
            return Probe(code, str(text))
        code, text = server.data(raw)
        return Probe(code, str(text))
    except smtplib.SMTPResponseException as error:
        return Probe(int(error.smtp_code), str(error.smtp_error))
    except (smtplib.SMTPException, OSError) as error:
        return Probe(0, type(error).__name__)
    finally:
        if server is not None:
            try:
                server.quit()
            except Exception:
                try:
                    server.close()
                except Exception:
                    pass


def imap_banner(host: str, port: int, timeout: float = 5.0) -> str:
    try:
        with socket.create_connection((host, port), timeout=timeout) as connection:
            connection.settimeout(timeout)
            if port == 993:
                context = ssl._create_unverified_context()
                with context.wrap_socket(connection, server_hostname=host) as tls:
                    data = tls.recv(256)
            else:
                data = connection.recv(256)
            return data.decode('utf-8', 'replace').strip()
    except (OSError, ssl.SSLError) as error:
        return type(error).__name__


def smtp_auth_probe(host: str, port: int, user: str, password: str,
                    timeout: int = 15) -> Probe:
    server: smtplib.SMTP | None = None
    try:
        server = smtplib.SMTP(host, port, timeout=timeout, local_hostname='mail-verify.local')
        code, text = server.ehlo()
        if code >= 400:
            return Probe(code, str(text))
        if server.has_extn('starttls'):
            try:
                server.starttls(context=ssl._create_unverified_context())
                code, text = server.ehlo()
                if code >= 400:
                    return Probe(code, str(text))
            except smtplib.SMTPServerDisconnected as error:
                return Probe(421, 'connection closed before AUTH response: ' + str(error))
            except smtplib.SMTPException as error:
                return Probe(getattr(error, 'smtp_code', 0), str(error))
        code, text = server.login(user, password)
        return Probe(code, str(text))
    except smtplib.SMTPResponseException as error:
        return Probe(int(error.smtp_code), str(error.smtp_error))
    except smtplib.SMTPServerDisconnected as error:
        # Postfix drops the connection with "fatal: no SASL authentication
        # mechanisms" when the Dovecot auth socket is gone. SMTP models this
        # as 421 service-not-available; the message was not accepted.
        return Probe(421, 'connection closed before AUTH response: ' + str(error))
    except (smtplib.SMTPException, OSError) as error:
        return Probe(0, type(error).__name__)
    finally:
        if server is not None:
            try:
                server.quit()
            except Exception:
                try:
                    server.close()
                except Exception:
                    pass


def imap_fetch(host: str, port: int, use_ssl: bool, address: str, password: str,
               message_id: str, timeout: int = 30) -> tuple[bool, str, str]:
    client: imaplib.IMAP4 | None = None
    try:
        socket.setdefaulttimeout(timeout)
        context = ssl._create_unverified_context()
        if use_ssl:
            client = imaplib.IMAP4_SSL(host, port, ssl_context=context, timeout=timeout)
        else:
            client = imaplib.IMAP4(host, port, timeout=timeout)
            capabilities = tuple(item.upper() for item in (client.capabilities or ()))
            if b'STARTTLS' in [item.encode() for item in capabilities] or 'STARTTLS' in capabilities:
                client.starttls(context)
        client.login(address, password)
        client.select('INBOX', readonly=True)
        ids: list[bytes] = []
        for criteria in (f'(HEADER Message-ID "<{message_id}>")', f'(HEADER Message-ID "<{message_id}>")'):
            typ, data = client.search(None, criteria)
            if typ == 'OK' and data and data[0]:
                ids = data[0].split()
                break
        if not ids:
            typ, data = client.search(None, 'ALL')
            if typ != 'OK':
                return False, '', 'SEARCH başarısız'
            recent = (data[0].split() if data and data[0] else [])[-25:]
            for number in recent:
                typ, header = client.fetch(number, '(BODY.PEEK[HEADER.FIELDS (MESSAGE-ID)])')
                if typ == 'OK' and header:
                    text = b''.join(part[1] for part in header if isinstance(part, tuple))
                    if message_id.encode() in text:
                        ids = [number]
                        break
        if len(ids) != 1:
            return False, f'{len(ids)} mesaj', 'tam olarak 1 ileti bekleniyordu'
        typ, data = client.fetch(ids[0], '(RFC822)')
        if typ != 'OK' or not data:
            return False, '', 'FETCH başarısız'
        raw = b''.join(part[1] for part in data if isinstance(part, tuple))
        return True, raw.decode('utf-8', 'replace'), f'uid={ids[0].decode()}'
    except (imaplib.IMAP4.error, OSError, ssl.SSLError) as error:
        return False, '', type(error).__name__
    finally:
        socket.setdefaulttimeout(None)
        if client is not None:
            try:
                client.logout()
            except Exception:
                pass


def maildir_candidates(address: str, roots: list[str]) -> list[Path]:
    local, _, domain = address.partition('@')
    candidates: list[Path] = []
    for root in roots:
        if not root:
            continue
        base = Path(root)
        candidates.extend([
            base / domain / local,
            base / domain / local / 'Maildir',
            base / address,
            base / f'{local}@{domain}',
            base / f'{domain}_{local}',
        ])
    return candidates


def find_maildir(address: str, roots: list[str]) -> Path | None:
    for candidate in maildir_candidates(address, roots):
        if (candidate / 'new').is_dir() or (candidate / 'cur').is_dir():
            return candidate
    for root in roots:
        if not root:
            continue
        base = Path(root)
        if not base.is_dir():
            continue
        local, _, domain = address.partition('@')
        for path in base.rglob('new'):
            if len(path.parts) > 7:
                continue
            text = str(path)
            if '/.deleted/' in text or '/.deleted' in text:
                continue
            if domain in text and path.parent.name == local:
                return path.parent
    return None


def message_in_maildir(address: str, roots: list[str], message_id: str,
                       timeout: int = 30) -> tuple[bool, str, int]:
    deadline = time.time() + timeout
    needle = message_id.encode()
    last = 'Maildir bulunamadı'
    while time.time() < deadline:
        maildir = find_maildir(address, roots)
        if maildir is None:
            last = 'Maildir bulunamadı: ' + ', '.join(roots[:4])
        else:
            for folder in ('new', 'cur'):
                directory = maildir / folder
                if not directory.is_dir():
                    continue
                try:
                    files = sorted(directory.iterdir(),
                                   key=lambda item: item.stat().st_mtime, reverse=True)
                except OSError:
                    continue
                for path in files:
                    try:
                        if path.stat().st_size > MESSAGE_LIMIT:
                            continue
                        data = path.read_bytes()
                    except OSError:
                        continue
                    if needle in data:
                        return True, f'{path}:{data.count(needle)}', len(data)
            last = f'{maildir} içinde ileti yok'
        time.sleep(1)
    return False, last, 0


def maildir_bytes(address: str, roots: list[str]) -> int:
    maildir = find_maildir(address, roots)
    if maildir is None:
        return 0
    total = 0
    for name in ('new', 'cur'):
        directory = maildir / name
        if not directory.is_dir():
            continue
        for path in directory.iterdir():
            try:
                if path.is_file():
                    total += path.stat().st_size
            except OSError:
                continue
    return total


# ---------------------------------------------------------------------------
# DKIM yardımcıları
# ---------------------------------------------------------------------------
def find_dkim_key(domain: str, status: Inventory, generate_output: str = '') -> Path | None:
    candidates: list[str] = []
    for key in ('private_key', 'key', 'key_path', 'private', 'path', 'keyfile'):
        value = status.dkim.get(key) if isinstance(status.dkim, dict) else None
        if isinstance(value, str):
            candidates.append(value)
    for key in ('dkim_key', 'dkim_private_key'):
        value = status.raw.get(key) if isinstance(status.raw, dict) else None
        if isinstance(value, str):
            candidates.append(value)
    for match in re.findall(r'(/[^\s"\']+\.(?:private|key))', generate_output):
        candidates.append(match)
    for candidate in candidates:
        path = Path(candidate)
        if path.is_file():
            return path
    globs = [
        f'/etc/cloudpanel-mail/dkim/{domain}*',
        f'/etc/cloudpanel-mail/dkim/{domain}/*',
        f'/etc/opendkim/keys/{domain}/*',
        f'/etc/dkimkeys/{domain}*',
        f'/var/lib/cloudpanel-mail/dkim/{domain}*',
    ]
    for pattern in globs:
        for path in sorted(Path('/').glob(pattern.lstrip('/'))):
            if path.is_file() and path.suffix in {'.private', '.key'}:
                return path
    return None


def key_bits(path: Path, openssl: str) -> tuple[int, str]:
    code, out, err = run_cmd([openssl, 'rsa', '-in', str(path), '-modulus', '-noout'], timeout=20)
    match = re.search(r'Modulus=([0-9A-Fa-f]+)', out)
    if code == 0 and match:
        return len(match.group(1)) * 4, 'modulus'
    code, out, err = run_cmd([openssl, 'pkey', '-in', str(path), '-text', '-noout'], timeout=20)
    match = re.search(r'(\d+)\s+bit', out)
    if code == 0 and match:
        return int(match.group(1)), 'text'
    return 0, (err or out)[-200:]


def key_permissions(path: Path) -> tuple[bool, str]:
    try:
        stat = path.stat()
    except OSError as error:
        return False, type(error).__name__
    mode = stat.st_mode & 0o777
    return mode == 0o600, f'mode={oct(mode)} uid={stat.st_uid}'


def flatten_strings(value: Any, limit: int = 200) -> list[str]:
    found: list[str] = []
    if len(found) >= limit:
        return found
    if isinstance(value, str):
        found.append(value)
    elif isinstance(value, dict):
        for item in value.values():
            found.extend(flatten_strings(item, limit - len(found)))
    elif isinstance(value, list):
        for item in value:
            found.extend(flatten_strings(item, limit - len(found)))
    return found


def normalize_dkim_txt(value: str) -> str:
    text = value.strip().strip('"').replace('\\;', ';')
    text = re.sub(r'\s+', ' ', text)
    return text.replace('" "', '')


def txt_matches_key(txt: str, public_b64: str) -> bool:
    if not public_b64:
        return False
    normalized = normalize_dkim_txt(txt)
    # DMARC/SPF metinlerinde de p= vardır; yalnızca DKIM bölümünü kullan.
    if 'v=DKIM1' in normalized:
        normalized = normalized[normalized.index('v=DKIM1'):]
    elif not re.match(r'^\s*p=', normalized):
        return False
    match = re.search(r'(?:^|;|\s)p=([A-Za-z0-9+/=\s]+)', normalized)
    if not match:
        return False
    candidate = re.sub(r'\s+', '', match.group(1)).rstrip(';')
    return candidate == public_b64


# ---------------------------------------------------------------------------
# Public mod kuru çalıştırma ayrıştırma
# ---------------------------------------------------------------------------
def render_assertions(text: str) -> dict[str, Any]:
    lower = text.lower()
    return {
        'binds_all': '0.0.0.0' in text,
        'ports': {port: bool(re.search(rf'(?<![\d.]){port}(?![\d])', text)) for port in PUBLIC_PORTS},
        'loopback': '127.0.0.1' in text,
        'ufw': 'ufw' in lower,
        'ufw_allow': 'allow' in lower,
        'ufw_remove': any(token in lower for token in ('delete', 'remove', 'close', 'withdraw')),
        'dry_run': any(token in lower for token in ('dry-run', 'dry run', 'simulation', 'simüle')),
    }


def public_listeners(ports: tuple[int, ...] = PUBLIC_PORTS) -> list[str]:
    code, out, _ = run_cmd(['ss', '-ltnH'], timeout=10)
    if code != 0:
        return []
    found: list[str] = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        local = parts[3]
        match = re.search(r':(\d+)$', local)
        if not match:
            continue
        port = int(match.group(1))
        if port in ports and (local.startswith('0.0.0.0:') or local.startswith('[::]:')
                              or local.startswith('*:')):
            found.append(local)
    return sorted(set(found))


# ---------------------------------------------------------------------------
# Servis / systemd
# ---------------------------------------------------------------------------
def systemd_active(name: str) -> bool | None:
    code, out, _ = run_cmd(['systemctl', 'is-active', name], timeout=15)
    text = out.strip().lower()
    if text in {'active', 'reloading', 'activating'}:
        return True
    if text in {'inactive', 'failed', 'deactivating', 'unknown', 'dead'}:
        return False
    if code == 127:
        return None
    return False


def wait_systemd(name: str, enabled: bool, timeout: int = 30) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        state = systemd_active(name)
        if state is (True if enabled else False):
            return True
        time.sleep(0.7)
    return (systemd_active(name) is True) == enabled


# ---------------------------------------------------------------------------
# Durum dosyası
# ---------------------------------------------------------------------------
class State:
    def __init__(self, path: Path):
        self.path = path
        self.data: dict[str, Any] = {
            'version': VERSION,
            'created_at': now(),
            'domain': '',
            'mailboxes': [],
            'aliases': [],
            'baseline': {},
            'services': [],
            'maildir_roots': [],
        }
        if path.exists():
            try:
                self.data.update(json.loads(path.read_text()))
            except (json.JSONDecodeError, OSError):
                pass

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        temporary = self.path.with_suffix('.tmp')
        temporary.write_text(json.dumps(self.data, indent=2, sort_keys=True))
        os.replace(temporary, self.path)


# ---------------------------------------------------------------------------
# Güvenlik önkoşulları
# ---------------------------------------------------------------------------
def mem_available_mb() -> int | None:
    try:
        for line in Path('/proc/meminfo').read_text().splitlines():
            if line.startswith('MemAvailable:'):
                return int(line.split()[1]) // 1024
    except (OSError, ValueError, IndexError):
        return None
    return None


def disk_free_mb(path: str = '/') -> int | None:
    try:
        stats = os.statvfs(path)
        return (stats.f_bavail * stats.f_frsize) // (1024 * 1024)
    except OSError:
        return None


def preflight(cfg: Config, rec: Recorder) -> None:
    if os.geteuid() != 0 and not _env_bool('MV_ALLOW_NONROOT'):
        raise SafetyError('canlı doğrulama root gerektirir (Maildir/systemd/yardımcı)')
    ram = mem_available_mb()
    if ram is not None:
        ok = ram >= cfg.min_ram_mb
        rec.add('safety.ram', f'Boş RAM güvenlik eşiği (>= {cfg.min_ram_mb} MB)', ok,
                expected=f'>={cfg.min_ram_mb} MB', actual=f'{ram} MB')
        if not ok:
            raise SafetyError(f'boş RAM {ram} MB < {cfg.min_ram_mb} MB')
    else:
        rec.skip('safety.ram', 'Boş RAM güvenlik eşiği', '/proc/meminfo okunamadı')
    free = disk_free_mb('/')
    if free is not None:
        ok = free >= cfg.min_disk_mb
        rec.add('safety.disk', f'Boş disk güvenlik eşiği (>= {cfg.min_disk_mb} MB)', ok,
                expected=f'>={cfg.min_disk_mb} MB', actual=f'{free} MB')
        if not ok:
            raise SafetyError(f'boş disk {free} MB < {cfg.min_disk_mb} MB')


def token_permissions(cfg: Config, rec: Recorder) -> None:
    if _env('MV_API_TOKEN'):
        rec.add('env.token', 'API token ortamdan okundu', True, actual='MV_API_TOKEN')
        return
    path = Path(cfg.token_file)
    try:
        stat = path.stat()
        mode = stat.st_mode & 0o777
        ok = (mode & 0o007) == 0
        rec.add('env.token_file', 'Token dosyası dünya tarafından okunamaz', ok,
                expected='mode 0600/0640', actual=oct(mode), evidence=str(path))
        if not ok:
            raise SafetyError(f'token dosyası dünya tarafından okunabilir: {oct(mode)}')
    except OSError as error:
        rec.add('env.token_file', 'Token dosyası okunabilir', False,
                expected='okunabilir', actual=type(error).__name__)


# ---------------------------------------------------------------------------
# Envanter bekleme
# ---------------------------------------------------------------------------
def refresh(api: Api) -> Inventory:
    return api.inventory()


def wait_inventory(api: Api, predicate: Callable[[Inventory], bool], timeout: int = 90,
                   label: str = 'envanter') -> Inventory:
    deadline = time.time() + timeout
    last: Inventory | None = None
    while time.time() < deadline:
        try:
            last = refresh(api)
        except PlatformError:
            time.sleep(1)
            continue
        if predicate(last):
            return last
        time.sleep(1)
    raise CheckAbort(f'{label} zaman aşımı')


# ---------------------------------------------------------------------------
# Envanter kökleri ve ileti okuma
# ---------------------------------------------------------------------------
def mail_roots(cfg: Config, inv: Inventory, helper: Helper | None = None) -> list[str]:
    roots: list[str] = [inv.maildir_root, cfg.mail_root]
    if helper is not None:
        try:
            payload = helper.status()
            for value in flatten_strings(payload, 400):
                if 'maildir' in value.lower() or value.startswith('/var/mail'):
                    if value.startswith('/'):
                        roots.append(value)
        except PlatformError:
            pass
    roots.extend(['/var/mail/vhosts', '/var/mail', '/var/lib/cloudpanel-mail/vhosts',
                  '/var/vmail', '/home/vmail', '/var/spool/mail'])
    seen: set[str] = set()
    result: list[str] = []
    for root in roots:
        if not root:
            continue
        text = str(root).rstrip('/')
        if text and text not in seen:
            seen.add(text)
            result.append(text)
    return result


def read_maildir_message(address: str, roots: list[str], message_id: str) -> str:
    needle = message_id.encode()
    for candidate in maildir_candidates(address, roots):
        for folder in ('new', 'cur'):
            directory = candidate / folder
            if not directory.is_dir():
                continue
            for path in directory.iterdir():
                try:
                    if path.is_file() and path.stat().st_size <= MESSAGE_LIMIT:
                        data = path.read_bytes()
                except OSError:
                    continue
                if needle in data:
                    return data.decode('utf-8', 'replace')
    return ''


def maildir_contains_text(address: str, roots: list[str], needles: tuple[str, ...]) -> bool:
    maildir = find_maildir(address, roots)
    if maildir is None:
        return False
    for folder in ('new', 'cur'):
        directory = maildir / folder
        if not directory.is_dir():
            continue
        for path in directory.iterdir():
            try:
                if not path.is_file() or path.stat().st_size > MESSAGE_LIMIT:
                    continue
                text = path.read_bytes().decode('utf-8', 'replace').lower()
            except OSError:
                continue
            if any(needle in text for needle in needles):
                return True
    return False


def effective_quota_mb(inv: Inventory, address: str, fallback: int) -> int:
    item = inv.item('mailbox', address)
    for key in ('quota_mb', 'quota', 'quota_size', 'quota_mb_effective'):
        value = item.get(key)
        if isinstance(value, (int, float)) and value > 0:
            return int(value)
        if isinstance(value, str) and value.isdigit():
            return int(value)
    return fallback


def log_offsets() -> dict[str, int]:
    offsets: dict[str, int] = {}
    for path in ('/var/log/mail.log', '/var/log/maillog', '/var/log/mail/mail.log'):
        try:
            handle = Path(path)
            if handle.is_file():
                offsets[path] = handle.stat().st_size
        except OSError:
            continue
    return offsets


def mail_log_quota(offsets: dict[str, int], since: float) -> str:
    for path, offset in offsets.items():
        try:
            with Path(path).open('rb') as stream:
                stream.seek(offset)
                text = stream.read(262144).decode('utf-8', 'replace').lower()
            if any(token in text for token in
                   ('over quota', 'quota exceeded', 'mailbox full')):
                return path
        except OSError:
            continue
    code, out, _ = run_cmd(['journalctl', '-u', 'postfix', '-u', 'dovecot',
                            '--since', f'@{int(since)}', '--no-pager'], timeout=20)
    if code == 0 and any(token in out.lower() for token in
                         ('over quota', 'quota exceeded', 'mailbox full')):
        return 'journalctl'
    return ''


def quota_response(code: int, text: str) -> bool:
    lower = text.lower()
    return code in {452, 552} or any(token in lower for token in
                                    ('over quota', 'quota exceeded', 'mailbox full',
                                     '4.2.2', '5.2.2', 'quota'))


# ---------------------------------------------------------------------------
# Fixture oluşturma
# ---------------------------------------------------------------------------
def create_fixtures(cfg: Config, api: Api, helper: Helper, fixtures: Fixtures,
                    state: State, rec: Recorder) -> Inventory:
    # Temizlik güvenlik ağı: yazma denemesinden ÖNCE kimliği kaydet.
    state.data['domain'] = fixtures.domain
    state.save()

    payload, route = api.create_domain(fixtures.domain, selector='mail')
    domain_id = api._id(payload, 'id') or api._id(payload, 'domain', 'id')
    if domain_id is None:
        raise CheckAbort('domain-create yanıtında id yok')
    fixtures.domain_id = domain_id
    state.data['domain_id'] = domain_id
    state.save()
    rec.add('fixture.domain', 'Geçici alan adı API ile açıldı', True,
            actual=f'{fixtures.domain} (id={domain_id})', evidence=route)
    inv = wait_inventory(api, lambda i: fixtures.domain in i.domains, 120, 'alan adı')
    rec.add('fixture.domain.ready', 'Alan adı envanterde görünür', True,
            actual=fixtures.domain, evidence=str(inv.domains.get(fixtures.domain, {}))[:300])

    quota_first = max(64, cfg.quota_mb)
    quota_second = cfg.quota_mb
    for index, address in enumerate(fixtures.mailboxes):
        quota = quota_first if index == 0 else quota_second
        local = fixtures.local(address)
        payload, route = api.create_mailbox(domain_id, local,
                                            fixtures.passwords[address], quota)
        mailbox_id = api._id(payload, 'mailbox', 'id') or api._id(payload, 'id')
        if mailbox_id is None:
            raise CheckAbort('mailbox-create yanıtında id yok')
        fixtures.mailbox_ids[address] = mailbox_id
        state.data.setdefault('mailbox_ids', {})[address] = mailbox_id
        state.data.setdefault('mailboxes', [])
        if address not in state.data['mailboxes']:
            state.data['mailboxes'].append(address)
        state.data['quota_mb'] = quota
        state.save()
        rec.add(f'fixture.mailbox.{index + 1}', 'Geçici posta kutusu API ile açıldı', True,
                actual=f'{address} (id={mailbox_id})', evidence=f'{route}; kota={quota} MB')
    inv = wait_inventory(api, lambda i: all(a in i.mailboxes for a in fixtures.mailboxes),
                         120, 'posta kutuları')
    rec.add('fixture.mailboxes.ready', 'İki posta kutusu envanterde görünür', True,
            actual=', '.join(fixtures.mailboxes))

    payload, route = api.create_alias(domain_id, fixtures.alias_local, fixtures.target)
    alias_id = api._id(payload, 'alias', 'id') or api._id(payload, 'id')
    if alias_id is None:
        raise CheckAbort('alias-create yanıtında id yok')
    fixtures.alias_id = alias_id
    state.data['alias_id'] = alias_id
    state.data.setdefault('aliases', [])
    if fixtures.alias not in state.data['aliases']:
        state.data['aliases'].append(fixtures.alias)
    state.save()
    rec.add('fixture.alias', 'Geçici takma ad API ile açıldı', True,
            actual=f'{fixtures.alias} -> {fixtures.target} (id={alias_id})', evidence=route)
    inv = wait_inventory(api, lambda i: fixtures.alias in i.aliases, 120, 'takma ad')
    rec.add('fixture.alias.ready', 'Takma ad envanterde görünür', True, actual=fixtures.alias)

    return inv


# ---------------------------------------------------------------------------
# SMTP / IMAP / kota / alias / DKIM kontrolleri
# ---------------------------------------------------------------------------
def check_delivery(cfg: Config, fixtures: Fixtures, inv: Inventory, roots: list[str],
                   rec: Recorder) -> None:
    host = cfg.smtp_host
    first, second = fixtures.mailboxes
    marker = uuid.uuid4().hex

    # 1) Dev modda loopback:25'e kimlik doğrulamasız enjeksiyon.
    raw, msgid = build_message(second, first, 'mail-verify direct 25',
                               f'direct injection marker {marker}')
    probe = smtp_deliver(host, cfg.smtp_port, second, first, raw)
    injected = probe.code == 250
    rec.add('smtp.25.inject', f'Loopback:{cfg.smtp_port} SMTP enjeksiyonu kabul edildi',
            injected, expected='250', actual=f'{probe.code} {probe.text[:120]}')
    if injected:
        delivered, evidence, size = message_in_maildir(first, roots, msgid, 30)
        rec.add('maildir.delivery', '25 enjeksiyonu Maildir new/cur içine teslim edildi',
                delivered, expected='1 ileti', actual=f'{size} B', evidence=evidence)

    # 2) 587 submission + AUTH ile teslim.
    marker2 = uuid.uuid4().hex
    raw2, msgid2 = build_message(first, second, 'mail-verify submission 587',
                                 f'submission marker {marker2}')
    probe2 = smtp_deliver(host, cfg.submission_port, first, second, raw2,
                          user=first, password=fixtures.passwords[first], starttls=True)
    accepted = probe2.code == 250
    rec.add('smtp.587.auth', f':{cfg.submission_port} submission AUTH ile kabul edildi',
            accepted, expected='250', actual=f'{probe2.code} {probe2.text[:120]}')
    if accepted:
        delivered, evidence, size = message_in_maildir(second, roots, msgid2, 30)
        rec.add('maildir.submission', '587 teslimatı Maildir içine yazıldı', delivered,
                expected='1 ileti', actual=f'{size} B', evidence=evidence)

    # 3) IMAP: 993 (implicit TLS), gerekirse 143 (STARTTLS).
    imap_ok = False
    imap_evidence = ''
    for port, use_ssl in ((cfg.imap_ssl_port, True), (cfg.imap_port, False)):
        ok, raw_message, detail = imap_fetch(host, port, use_ssl, second,
                                             fixtures.passwords[second], msgid2)
        if ok and marker2 in raw_message:
            imap_ok = True
            imap_evidence = f'port={port} ssl={use_ssl} {detail}'
            break
        imap_evidence = f'port={port} {detail}'
    rec.add('imap.fetch', 'IMAP oturumu tam olarak tek iletiyi getirdi', imap_ok,
            expected='tek ileti + marker', actual=imap_evidence)

    # 4) Kota: kutu dolana kadar gönder, açık "over quota" yanıtı bekle.
    quota_mb = effective_quota_mb(inv, second, fixtures.quota_mb)
    quota_bytes = max(1, quota_mb) * 1024 * 1024
    if quota_bytes > 64 * 1024 * 1024:
        rec.add('quota.enforced', 'Kota aşımı açık hata ile reddedildi', False,
                expected='kota <= 64 MB', actual=f'{quota_mb} MB')
    else:
        hit = False
        evidence = ''
        payload_size = min(max(quota_bytes // 2, 64 * 1024), 4 * 1024 * 1024)
        body = 'q' * payload_size
        sent = 0
        quota_start = time.time()
        quota_offsets = log_offsets()
        for attempt in range(1, 9):
            rawq, _ = build_message(second, second, f'mail-verify quota {attempt}', body)
            probeq = smtp_deliver(host, cfg.submission_port, second, second, rawq,
                                  user=second, password=fixtures.passwords[second],
                                  starttls=True)
            sent += 1
            if quota_response(probeq.code, probeq.text):
                hit = True
                evidence = f'deneme={attempt} kod={probeq.code} yanıt={probeq.text[:160]}'
                break
            if probeq.code != 250:
                break
            time.sleep(2)
            used = maildir_bytes(second, roots)
            if maildir_contains_text(second, roots,
                                     ('over quota', 'quota exceeded', 'mailbox full',
                                      '5.2.2', '4.2.2')):
                hit = True
                evidence = f'deneme={attempt} used={used} bounce/over-quota'
                break
            if used >= int(quota_bytes * 0.95):
                evidence = f'deneme={attempt} used={used} kota doldu'
            log_source = mail_log_quota(quota_offsets, quota_start)
            if log_source:
                hit = True
                evidence = f'deneme={attempt} log={log_source} over quota'
                break
        if not hit:
            evidence = (evidence + f' ({sent} deneme, used={maildir_bytes(second, roots)},'
                        f' kota={quota_bytes})').strip()
        rec.add('quota.enforced', 'Kota aşımı "over quota" ile reddedildi', hit,
                expected='452/552 + over quota', actual=evidence or 'yanıt yok')

    # 5) Alias yönlendirme: alias -> ilk kutu.
    marker3 = uuid.uuid4().hex
    raw3, msgid3 = build_message(second, fixtures.alias, 'mail-verify alias',
                                 f'alias marker {marker3}')
    probe3 = smtp_deliver(host, cfg.smtp_port, second, fixtures.alias, raw3)
    if probe3.code != 250:
        probe3 = smtp_deliver(host, cfg.submission_port, second, fixtures.alias, raw3,
                              user=second, password=fixtures.passwords[second],
                              starttls=True)
    forwarded, evidence, size = message_in_maildir(first, roots, msgid3, 40)
    rec.add('alias.forward', 'Takma ad hedef kutuya yönlendirildi',
            probe3.code == 250 and forwarded, expected='250 + hedefte ileti',
            actual=f'smtp={probe3.code} teslim={forwarded} {size}B', evidence=evidence)

    # 6) DKIM imzası teslim edilen iletide bulunmalı.
    message = read_maildir_message(second, roots, msgid2)
    has_signature = 'dkim-signature:' in message.lower()
    domain_ok = bool(re.search(r'(?i)dkim-signature:.*\bd=' + re.escape(fixtures.domain),
                               message, re.S))
    rec.add('dkim.header', 'Teslim edilen iletide DKIM-Signature başlığı var',
            has_signature and domain_ok, expected=f'DKIM-Signature d={fixtures.domain}',
            actual=f'signature={has_signature} d=={domain_ok}', evidence=message[:300])


def dkim_selector(inv: Inventory, text: str) -> str:
    for key in ('selector', 'dkim_selector'):
        value = inv.dkim.get(key) if isinstance(inv.dkim, dict) else None
        if value:
            return str(value).strip()
    match = re.search(r'([A-Za-z0-9_-]{1,63})\._domainkey', text)
    if match:
        return match.group(1)
    match = re.search(r'(?i)selector\s*[:=]\s*["\']?([A-Za-z0-9_-]{1,63})', text)
    return match.group(1) if match else 'mail'


def check_dkim(cfg: Config, api: Api, helper: Helper, fixtures: Fixtures, inv: Inventory,
               rec: Recorder) -> None:
    gen_parts: list[str] = []
    payload: Any = None
    if fixtures.domain_id is not None:
        try:
            api_payload, route = api.dkim_generate(fixtures.domain_id)
            payload = api_payload
            gen_parts.append(route)
            gen_parts.append(json.dumps(api_payload, sort_keys=True))
        except (CheckAbort, PlatformError):
            pass
    selector = str(inv.item('domain', fixtures.domain).get('dkim_selector') or 'mail')
    code, helper_payload, err = helper.json_run(
        'dkim-generate', {'domain': fixtures.domain, 'selector': selector}, timeout=90)
    gen_parts.append(json.dumps(helper_payload, sort_keys=True) if helper_payload else '')
    gen_parts.append(err)
    generate_text = '\n'.join(part for part in gen_parts if part)
    rec.add('dkim.generate', 'DKIM anahtarı üretildi',
            code == 0 or isinstance(payload, dict) or isinstance(helper_payload, dict),
            expected='helper rc=0', actual=f'helper_rc={code}',
            evidence=generate_text[:300])

    key = find_dkim_key(fixtures.domain, inv, generate_text)
    if key is None:
        rec.add('dkim.key', 'DKIM özel anahtarı bulundu', False,
                expected='2048-bit özel anahtar', actual='bulunamadı',
                evidence=generate_text[:300])
        rec.add('dkim.key.bits', 'DKIM anahtarı 2048 bit', False,
                expected='2048', actual='anahtar yok')
        rec.add('dkim.key.perms', 'DKIM anahtarı 0600 root', False,
                expected='0600 root', actual='anahtar yok')
        rec.add('dkim.testkey', 'opendkim-testkey OK', False,
                expected='rc=0', actual='anahtar yok')
        rec.add('dkim.dns.txt', 'DNS TXT kaydı anahtarla eşleşiyor', False,
                expected='p= eşleşir', actual='anahtar yok')
        return

    bits, detail = key_bits(key, cfg.openssl)
    rec.add('dkim.key.bits', 'DKIM anahtarı 2048 bit', bits == 2048,
            expected='2048', actual=str(bits), evidence=f'{key} {detail}')
    perms_ok, perms_detail = key_permissions(key)
    rec.add('dkim.key.perms', 'DKIM özel anahtarı 0600 izinli',
            perms_ok, expected='mode=0600', actual=perms_detail, evidence=str(key))

    selector = dkim_selector(inv, generate_text)
    tcode, tout, terr = run_cmd(
        [cfg.opendkim_testkey, '-d', fixtures.domain, '-s', selector, '-k', str(key)],
        timeout=40)
    testkey_output = (tout + terr)
    if tcode == 0:
        rec.add('dkim.testkey', 'opendkim-testkey anahtarı doğruladı', True,
                expected='rc=0', actual='rc=0', evidence=testkey_output[:300])
    elif tcode == 69 and 'record not found' in testkey_output.lower():
        rec.skip('dkim.testkey', 'opendkim-testkey DNS TXT kaydı',
                 'yerel DNS TXT yok (dev); anahtar ve TXT eşleşmesi ayrıca doğrulanır')
    else:
        rec.add('dkim.testkey', 'opendkim-testkey anahtarı doğruladı', False,
                expected='rc=0', actual=f'rc={tcode}', evidence=testkey_output[:300])

    public_b64 = public_key_base64_bytes(key, cfg.openssl)
    txt_candidates: list[str] = []
    for source in (payload, helper_payload, inv.dkim, inv.raw, tout, terr):
        for value in flatten_strings(source, 300):
            if 'v=DKIM1' in value:
                txt_candidates.append(value)
            elif re.fullmatch(r'\s*p=[A-Za-z0-9+/=\s]+;?\s*', value):
                txt_candidates.append(value)
    if not txt_candidates:
        dcode, dout, _ = run_cmd(
            ['dig', '+short', 'TXT', f'{selector}._domainkey.{fixtures.domain}'], timeout=15)
        if dcode == 0 and dout.strip():
            txt_candidates.extend(dout.splitlines())
    if not txt_candidates:
        gcode, gout, _ = run_cmd(
            ['opendkim-genzone', '-d', fixtures.domain, '-s', selector, '-k', str(key)],
            timeout=20)
        if gcode == 0:
            txt_candidates.extend(line for line in gout.splitlines() if 'p=' in line)
    matched = next((text for text in txt_candidates if txt_matches_key(text, public_b64)), '')
    rec.add('dkim.dns.txt', 'DNS TXT kaydı özel anahtarın public kısmıyla eşleşiyor',
            bool(matched), expected='v=DKIM1; p=<eşleşen>',
            actual=f'{len(txt_candidates)} aday', evidence=(matched or '; '.join(txt_candidates[:3]))[:400])
    rec.add('dkim.selector', 'DKIM selector belirlendi', bool(selector), actual=selector)


def public_key_base64_bytes(path: Path, openssl: str) -> str:
    try:
        proc = subprocess.run([openssl, 'rsa', '-in', str(path), '-pubout', '-outform', 'DER'],
                              capture_output=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        return ''
    if proc.returncode != 0:
        return ''
    return base64.b64encode(proc.stdout).decode()


# ---------------------------------------------------------------------------
# Servis anahtarları
# ---------------------------------------------------------------------------
def service_method(api: Api, helper: Helper, name: str, enabled: bool) -> str:
    try:
        _payload, route = api.service_state(name, enabled)
        return f'api:{route}'
    except (CheckAbort, PlatformError):
        pass
    code, _out, _err = helper.service_state(name, enabled)
    if code == 0:
        return f'helper:service-state {name} {"on" if enabled else "off"}'
    if name == 'stack':
        for service in SERVICE_NAMES:
            code, _out, _err = helper.service_state(service, enabled)
            if code != 0:
                raise PlatformError(f'servis anahtarı başarısız: {service} rc={code}')
        return 'helper:stack(postoftix+dovecot)'
    raise PlatformError(f'servis anahtarı başarısız: {name} rc={code}')


def wait_services(enabled: bool, timeout: int = 40) -> bool:
    return all(wait_systemd(name, enabled, timeout) for name in SERVICE_NAMES)


def check_state_table(inv: Inventory, rec: Recorder, label: str) -> bool:
    problems: list[str] = []
    for name in SERVICE_NAMES:
        api_state = inv.service_active(name)
        sys_state = systemd_active(name)
        if api_state is None:
            problems.append(f'{name}: API durumu yok')
        elif sys_state is None:
            problems.append(f'{name}: systemd durumu yok')
        elif api_state != sys_state:
            problems.append(f'{name}: api={api_state} systemd={sys_state}')
    rec.add(f'toggle.systemd.{label}', f'Servis durum tablosu systemd ile uyumlu ({label})',
            not problems, expected='tüm servisler eşit',
            actual='; '.join(problems) if problems else 'eşit',
            evidence=str({name: inv.services.get(name) for name in SERVICE_NAMES})[:500])
    return not problems


def api_degraded(api: Api, service: str) -> tuple[bool, str]:
    """503 ya da 200 + stack.healthy=false / ilgili servis actual=false."""
    code = api.code('/admin/mail/status')
    if code == 503:
        return True, 'HTTP 503'
    if code != 200:
        return False, f'HTTP {code}'
    try:
        payload = api.server_status()
    except PlatformError as error:
        return False, str(error)
    stack = payload.get('stack') if isinstance(payload.get('stack'), dict) else {}
    services = payload.get('services') if isinstance(payload.get('services'), list) else []
    row = next((item for item in services if item.get('service') == service), {})
    actual = row.get('actual')
    degraded = (stack.get('healthy') is False) or (_bool(actual, True) is False)
    return degraded, f'HTTP 200 healthy={stack.get("healthy")} {service}.actual={actual}'


def toggle_checks(cfg: Config, api: Api, helper: Helper, fixtures: Fixtures,
                  rec: Recorder) -> None:
    host = cfg.smtp_host
    first, _second = fixtures.mailboxes
    restored = False
    try:
        inv = refresh(api)
        check_state_table(inv, rec, 'baseline')

        # postfix kapat
        method = service_method(api, helper, 'postfix', False)
        off = wait_systemd('postfix', False, 40)
        state25 = tcp_state(host, cfg.smtp_port)
        rec.add('toggle.postfix.off.smtp', 'Postfix kapalıyken SMTP bağlantısı reddedildi',
                off and state25 == 'refused', expected='refused',
                actual=f'{state25} ({method})')
        degraded, degraded_detail = api_degraded(api, 'postfix')
        rec.add('toggle.postfix.off.api503', 'Postfix kapalıyken API 503/degrade döndü',
                degraded, expected='503 veya healthy=false',
                actual=degraded_detail)
        rec.add('toggle.postfix.independent', 'Postfix kapatma Dovecot’u etkilemedi',
                systemd_active('dovecot') is True, expected='dovecot active',
                actual=str(systemd_active('dovecot')))

        # postfix aç
        service_method(api, helper, 'postfix', True)
        on = wait_systemd('postfix', True, 40)
        banner = socket_code(cfg.smtp_port, host)
        rec.add('toggle.postfix.on', 'Postfix açılınca SMTP yeniden çalıştı',
                on and banner.code in {220, 250}, expected='220/250',
                actual=f'active={on} banner={banner.code}')

        # dovecot kapat
        method = service_method(api, helper, 'dovecot', False)
        doff = wait_systemd('dovecot', False, 40)
        imap993 = tcp_state(host, cfg.imap_ssl_port)
        imap143 = tcp_state(host, cfg.imap_port)
        rec.add('toggle.dovecot.off.imap', 'Dovecot kapalıyken IMAP bağlantıları reddedildi',
                doff and imap993 == 'refused' and imap143 in {'refused', 'timeout'},
                expected='993/143 refused', actual=f'993={imap993} 143={imap143} ({method})')
        auth = smtp_auth_probe(host, cfg.submission_port, first, fixtures.passwords[first])
        rec.add('toggle.dovecot.off.smtp4xx', 'Dovecot kapalıyken SMTP 4xx döndü',
                400 <= auth.code < 500, expected='4xx', actual=f'{auth.code} {auth.text[:120]}')
        rec.add('toggle.dovecot.independent', 'Dovecot kapatma Postfix’i etkilemedi',
                systemd_active('postfix') is True, expected='postfix active',
                actual=str(systemd_active('postfix')))

        # dovecot aç
        service_method(api, helper, 'dovecot', True)
        don = wait_systemd('dovecot', True, 40)
        banner = imap_banner(host, cfg.imap_ssl_port)
        rec.add('toggle.dovecot.on', 'Dovecot açılınca IMAP yeniden çalıştı',
                don and banner.upper().startswith(('* OK', '220')), expected='* OK',
                actual=f'active={don} banner={banner[:80]}')

        # tüm yığın kapat
        try:
            method = service_method(api, helper, 'stack', False)
            stopped = wait_services(False, 40)
        except PlatformError:
            stopped = False
            method = 'helper:postfix+dovecot'
        if not stopped:
            for service in SERVICE_NAMES:
                service_method(api, helper, service, False)
            wait_services(False, 40)
            method = 'helper:postfix+dovecot'
        states = {port: tcp_state(host, port) for port in (25, 587, 993, 143)}
        all_off = all(state == 'refused' for state in states.values())
        rec.add('toggle.stack.off', 'Yığın kapalıyken SMTP/IMAP portları kapalı',
                all_off, expected='tümü refused', actual=str(states) + f' ({method})')
        degraded, degraded_detail = api_degraded(api, 'postfix')
        rec.add('toggle.stack.off.api503', 'Yığın kapalıyken API 503/degrade döndü',
                degraded, expected='503 veya healthy=false',
                actual=degraded_detail)

        # tüm yığın aç (API stack desired=true + config/sync)
        try:
            service_method(api, helper, 'stack', True)
        except PlatformError:
            for service in SERVICE_NAMES:
                service_method(api, helper, service, True)
        stack_on = wait_services(True, 60)
        restored = stack_on
        states = {port: tcp_state(host, port) for port in (25, 587, 993, 143)}
        rec.add('toggle.stack.on', 'Yığın açılınca SMTP/IMAP portları geri geldi',
                stack_on and all(state == 'open' for state in states.values()),
                expected='tümü open', actual=str(states))

        inv = refresh(api)
        check_state_table(inv, rec, 'restore')
    finally:
        if not restored:
            try:
                service_method(api, helper, 'stack', True)
            except PlatformError:
                for service in SERVICE_NAMES:
                    try:
                        service_method(api, helper, service, True)
                    except PlatformError:
                        pass


# ---------------------------------------------------------------------------
# Public mod kuru çalıştırma
# ---------------------------------------------------------------------------
def load_helper_module(path: str) -> Any:
    import importlib.machinery
    import importlib.util
    loader = importlib.machinery.SourceFileLoader('cloudpanel_mail_helper', path)
    spec = importlib.util.spec_from_loader(loader.name, loader)
    if spec is None:
        raise PlatformError('yardımcı modülü yüklenemedi')
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


def render_public_config(cfg: Config, helper_path: str) -> tuple[str, str]:
    """Salt-okunur public render: yardımcının saf render_all() fonksiyonu."""
    module = load_helper_module(helper_path)
    conf = module.load_conf()
    db = module.DB(conf)
    with tempfile.TemporaryDirectory(prefix='mail-verify-tls-') as temporary:
        cert = str(Path(temporary) / 'cert.pem')
        key = str(Path(temporary) / 'key.pem')
        code, _out, err = run_cmd(
            [cfg.openssl, 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
             '-subj', '/CN=mail-verify.invalid', '-keyout', key, '-out', cert,
             '-days', '1'], timeout=30)
        if code != 0:
            raise PlatformError(f'geçici TLS sertifikası üretilemedi: {err[:120]}')
        st = module.resolve_settings(conf, db, {
            'mode': 'public', 'bind_address': '0.0.0.0',
            'tls_cert': cert, 'tls_key': key,
        })
        files = module.render_all(conf, db, st, db.domains())
        text = '\n'.join(
            f'# {path}\n{content}' for path, (content, _mode, _owner) in sorted(files.items()))
        return text, st.get('mode', 'public')


def find_install_script() -> Path | None:
    override = _env('MV_MAIL_INSTALL')
    candidates = [Path(override)] if override else []
    candidates.extend([
        Path(__file__).resolve().parent / 'mail-server' / 'install.sh',
        Path('/root/cloudpanel-src/ops/mail-server/install.sh'),
        Path('/opt/cloudpanel-control/ops/mail-server/install.sh'),
        Path('/opt/cloudpanel-src/ops/mail-server/install.sh'),
    ])
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def public_simulation(cfg: Config, api: Api, helper: Helper, rec: Recorder) -> bool:
    before_inv = refresh(api)
    config_files = ['/etc/postfix/main.cf', '/etc/postfix/master.cf',
                    '/etc/dovecot/dovecot.conf', '/etc/opendkim.conf']
    hashes_before = {}
    for path in config_files:
        try:
            hashes_before[path] = hashlib.sha256(Path(path).read_bytes()).hexdigest()
        except OSError:
            hashes_before[path] = ''

    try:
        text, mode = render_public_config(cfg, helper.path)
        render_error = ''
    except (PlatformError, OSError, AttributeError, TypeError) as error:
        text, mode = '', ''
        render_error = str(error)
    rec.add('public.render', 'Public yapılandırma bellekte render edildi',
            bool(text) and mode == 'public', expected='mode=public',
            actual=mode or 'hata', evidence=render_error or text[:400])
    rendered = render_assertions(text)
    binds_ok = rendered['binds_all'] and 'inet_interfaces = 0.0.0.0' in text
    rec.add('public.binds', 'Public render Postfix/Dovecot 0.0.0.0 bağlarını içeriyor',
            binds_ok, expected='inet_interfaces=0.0.0.0 + listen=0.0.0.0',
            actual=str(rendered['binds_all']),
            evidence='; '.join(line for line in text.splitlines()
                               if '0.0.0.0' in line)[:300])
    missing = [port for port, present in rendered['ports'].items() if not present]
    rec.add('public.ports', 'Public render 25/587/465/143/993 portlarını içeriyor',
            not missing, expected='tüm portlar', actual=f'eksik={missing}',
            evidence=text[:800])
    rec.add('public.submission', 'Public render submission/smtps ve IMAPS üretiyor',
            'submission inet' in text and 'smtps' in text and 'imaps' in text,
            expected='submission/smtps/imaps', actual='var' if text else 'yok')

    script = find_install_script()
    if script is None:
        rec.skip('public.ufw.add', 'Public kurulum planı UFW allow üretiyor',
                 'ops/mail-server/install.sh bulunamadı')
        rec.skip('public.ufw.remove', 'Dev/rollback planı UFW delete üretiyor',
                 'install.sh bulunamadı')
    else:
        pcode, pout, perr = run_cmd(
            [str(script), '--dry-run', '--mode', 'public', '--db-name', 'cloudpanel_mail'],
            timeout=60)
        public_plan = pout + perr
        rec.add('public.install.dryrun', 'Kurulum public dry-run çalıştı', pcode == 0,
                expected='rc=0', actual=f'rc={pcode}', evidence=public_plan[-600:])
        rec.add('public.ufw.add', 'Public kurulum planı UFW allow üretiyor',
                'firewall: allow 25,143,993,587,465' in public_plan
                and '0.0.0.0:25/587/465' in public_plan,
                expected='firewall: allow ... + 0.0.0.0 listeners',
                actual='uyumlu' if pcode == 0 else 'plan yok',
                evidence=public_plan[-500:])
        dcode, dout, derr = run_cmd(
            [str(script), '--dry-run', '--mode', 'dev', '--db-name', 'cloudpanel_mail'],
            timeout=60)
        dev_plan = dout + derr
        rec.add('public.install.dev', 'Dev dry-run loopback planı üretiyor',
                dcode == 0 and '127.0.0.1:25/587/143/993' in dev_plan
                and 'firewall: no change' in dev_plan,
                expected='127.0.0.1 + no change', actual='uyumlu' if dcode == 0 else 'hata',
                evidence=dev_plan[-500:])
        try:
            source = script.read_text(encoding='utf-8')
        except OSError:
            source = ''
        rec.add('public.ufw.remove', 'Rollback/kaldırma yolu UFW delete allow içeriyor',
                'ufw delete allow' in source, expected='ufw delete allow',
                actual='var' if 'ufw delete allow' in source else 'yok')

    hashes_after = {}
    for path in config_files:
        try:
            hashes_after[path] = hashlib.sha256(Path(path).read_bytes()).hexdigest()
        except OSError:
            hashes_after[path] = ''
    unchanged = all(hashes_before[path] == hashes_after[path] for path in config_files)
    rec.add('public.noapply.config', 'Public simülasyonu yapılandırma dosyalarını değiştirmedi',
            unchanged, expected='hash sabit',
            actual='sabit' if unchanged else 'değişti', evidence=', '.join(config_files))

    listeners = public_listeners()
    rec.add('public.noapply', 'Public simülasyonu sonrası 0.0.0.0 dinleyicisi yok',
            not listeners, expected='boş', actual=','.join(listeners) or 'boş',
            evidence='ss -ltnH')
    if not unchanged:
        raise SafetyError('public simülasyonu yapılandırmayı değiştirdi; durduruldu')

    inv = refresh(api)
    check_state_table(inv, rec, 'public')
    return bool(text)


# ---------------------------------------------------------------------------
# Güvenlik: geçersiz yapılandırma ve rollback
# ---------------------------------------------------------------------------
def config_path(inv: Inventory, helper: Helper) -> str:
    candidates = [inv.config_path]
    try:
        for value in flatten_strings(helper.status(), 300):
            if value.endswith(('.cf', '.conf')) and value.startswith('/'):
                candidates.append(value)
    except PlatformError:
        pass
    candidates.extend(['/etc/cloudpanel-mail/main.cf', '/etc/postfix/main.cf',
                       '/etc/dovecot/dovecot.conf'])
    for candidate in candidates:
        if candidate and Path(candidate).is_file():
            return candidate
    return ''


def safety_invalid_config(cfg: Config, helper: Helper, inv: Inventory, rec: Recorder) -> None:
    path = config_path(inv, helper)
    if not path:
        rec.skip('safety.invalid_config', 'Geçersiz yapılandırma reddi ve rollback',
                 'yapılandırma dosyası bulunamadı')
        return
    try:
        before = hashlib.sha256(Path(path).read_bytes()).hexdigest()
    except OSError as error:
        rec.add('safety.invalid_config', 'Geçersiz yapılandırma reddi ve rollback', False,
                expected='okunabilir yapılandırma', actual=type(error).__name__)
        return
    # resolve_settings() do_apply() içinde write_tree()'den ÖNCE çalışır:
    # geçersiz mod yazma olmadan reddedilir. Bu yüzden gerçek apply-config
    # çağrısı güvenli bir negatif testtir.
    code, out, err = helper.apply_config({'mode': 'invalid-mode'}, timeout=45)
    refused = code != 0
    rec.add('safety.invalid_config', 'Geçersiz mod yazma olmadan reddedildi', refused,
            expected='rc!=0', actual=f'rc={code}', evidence=(out + err)[:300])
    try:
        after = hashlib.sha256(Path(path).read_bytes()).hexdigest()
    except OSError:
        after = ''
    unchanged = before == after
    rec.add('safety.rollback', 'Geçersiz istek sonrası yapılandırma değişmedi', unchanged,
            expected=before[:16], actual=after[:16] if after else 'okunamadı',
            evidence=path)
    pcode, _, perr = run_cmd(['postfix', 'check'], timeout=30)
    rec.add('safety.config.valid', 'Mevcut Postfix yapılandırması geçerli', pcode == 0,
            expected='postfix check rc=0', actual=f'rc={pcode}', evidence=perr[:200])
    if Path('/usr/sbin/doveconf').exists() or Path('/usr/bin/doveconf').exists():
        dcode, _, derr = run_cmd(['doveconf', '-n'], timeout=30)
        rec.add('safety.dovecot.valid', 'Mevcut Dovecot yapılandırması geçerli', dcode == 0,
                expected='doveconf -n rc=0', actual=f'rc={dcode}', evidence=derr[:200])


# ---------------------------------------------------------------------------
# Temizlik
# ---------------------------------------------------------------------------
def purge_own_data(domain: str) -> list[str]:
    """Yalnızca bu koşucunun açtığı geçici alan adının arşiv/anahtar izlerini sil."""
    removed: list[str] = []
    if not domain:
        return removed
    for base in ('/var/vmail/.deleted', '/var/mail/.deleted',
                 '/var/lib/cloudpanel-mail/.deleted'):
        root = Path(base)
        if not root.is_dir():
            continue
        try:
            stamps = list(root.iterdir())
        except OSError:
            continue
        for stamp in stamps:
            target = stamp / domain
            if target.is_dir():
                try:
                    shutil.rmtree(target)
                    removed.append(str(target))
                except OSError:
                    pass
    for keydir in (Path('/etc/opendkim/keys') / domain,
                   Path('/etc/cloudpanel-mail/dkim') / domain):
        if keydir.is_dir():
            try:
                shutil.rmtree(keydir)
                removed.append(str(keydir))
            except OSError:
                pass
    return removed


def cleanup(cfg: Config, api: Api | None, helper: Helper | None, state: State,
            rec: Recorder | None = None) -> bool:
    if cfg.keep:
        if rec:
            rec.skip('cleanup.fixtures', 'Geçici kaynaklar silindi', 'MV_KEEP=1')
        return True
    ok = True
    problems: list[str] = []
    has_fixtures = bool(state.data.get('domain') or state.data.get('mailboxes')
                        or state.data.get('aliases'))
    restored = not has_fixtures
    if has_fixtures and api is not None:
        try:
            api.service_state('stack', True)
            restored = True
        except (CheckAbort, PlatformError):
            restored = False
    if has_fixtures and not restored and helper is not None and helper.exists() and os.geteuid() == 0:
        try:
            helper.service_state('stack', True)
        except Exception:
            for service in SERVICE_NAMES:
                try:
                    helper.service_state(service, True)
                except Exception:
                    pass
    if has_fixtures:
        wait_services(True, 30)

    domain = state.data.get('domain', '')
    current: Inventory | None = None
    if api is not None:
        try:
            current = api.inventory()
        except PlatformError:
            current = None
    if api is not None:
        alias_id = state.data.get('alias_id')
        for alias in reversed(state.data.get('aliases', [])):
            source_local = alias.split('@', 1)[0]
            alias_id = alias_id or (current.item_id('alias', alias) if current else None)
            try:
                if alias_id is None:
                    raise CheckAbort('takma ad id yok')
                api.delete_alias(alias_id, source_local)
            except (CheckAbort, PlatformError) as error:
                problems.append(f'alias {alias}: {error}')
        mailbox_ids = state.data.get('mailbox_ids') or {}
        for address in reversed(state.data.get('mailboxes', [])):
            local = address.split('@', 1)[0]
            mailbox_id = mailbox_ids.get(address) or (
                current.item_id('mailbox', address) if current else None)
            try:
                if mailbox_id is None:
                    raise CheckAbort('posta kutusu id yok')
                api.delete_mailbox(mailbox_id, local)
            except (CheckAbort, PlatformError) as error:
                problems.append(f'mailbox {address}: {error}')
        if domain:
            domain_id = state.data.get('domain_id') or (
                current.item_id('domain', domain) if current else None)
            try:
                if domain_id is None:
                    raise CheckAbort('alan adı id yok')
                api.delete_domain(domain_id, domain)
            except (CheckAbort, PlatformError) as error:
                problems.append(f'domain {domain}: {error}')
                if helper is not None and helper.exists():
                    code, _unused, _unused_err = helper.domain_delete(domain)
                    if code != 0:
                        problems.append(f'helper domain-delete rc={code}')
    elif helper is not None and domain:
        code, _, err = helper.domain_delete(domain)
        if code != 0:
            problems.append(f'helper domain-delete rc={code}')
    purged = purge_own_data(domain)
    archived_left: list[str] = []
    if domain:
        for base in ('/var/vmail/.deleted', '/var/mail/.deleted',
                     '/var/lib/cloudpanel-mail/.deleted'):
            root = Path(base)
            if not root.is_dir():
                continue
            try:
                for stamp in root.iterdir():
                    target = stamp / domain
                    if target.exists():
                        archived_left.append(str(target))
            except OSError:
                continue

    if api is not None and domain:
        try:
            inv = wait_inventory(
                api, lambda i: domain not in i.domains
                and not any(a in i.mailboxes for a in state.data.get('mailboxes', []))
                and not any(a in i.aliases for a in state.data.get('aliases', [])),
                60, 'temizlik')
        except CheckAbort as error:
            inv = None
            problems.append(str(error))
        if inv is not None:
            baseline = state.data.get('baseline') or {}
            if baseline:
                current = {'domains': sorted(inv.domains), 'mailboxes': sorted(inv.mailboxes),
                           'aliases': sorted(inv.aliases)}
                equal = all(current[key] == sorted(baseline.get(key, []))
                            for key in ('domains', 'mailboxes', 'aliases'))
                if not equal:
                    problems.append('baseline farkı')
    roots = state.data.get('maildir_roots') or []
    leftover: list[str] = []
    if domain:
        for address in state.data.get('mailboxes', []):
            maildir = find_maildir(address, roots)
            if maildir is not None:
                leftover.append(str(maildir))
    if leftover:
        problems.append('Maildir kaldı: ' + ', '.join(leftover))

    ok = not problems
    if rec:
        rec.add('cleanup.data', 'Geçici Maildir/DKIM arşiv izleri silindi',
                not archived_left, expected='temiz',
                actual=','.join(archived_left) or (', '.join(purged) or 'iz yok'),
                evidence=domain)
        rec.add('cleanup.fixtures', 'Geçici alan adı/kutular/takma adlar silindi', ok,
                expected='temiz', actual='; '.join(problems) if problems else 'temiz',
                evidence=f'domain={domain}')
        rec.add('cleanup.baseline', 'Temizlik sonrası başlangıç envanteri korundu', ok,
                expected='baseline', actual='; '.join(problems) if problems else 'eşit')
    return ok


# ---------------------------------------------------------------------------
# Çalıştırma
# ---------------------------------------------------------------------------
def final_exit(rc: int, rec: Recorder, cleanup_ok: bool) -> int:
    if rc in {2, 3}:
        return rc
    if not cleanup_ok:
        return 1
    if rec.failed():
        return 1
    return 0


def summary_payload(rc: int, cfg: Config, rec: Recorder, state: State, cleanup_ok: bool,
                    started: str, mode: str, abort: str = '') -> dict[str, Any]:
    return {
        'status': 'pass' if rc == 0 else ('error' if rc in {2, 3} else 'fail'),
        'exit_code': rc,
        'version': VERSION,
        'started_at': started,
        'finished_at': now(),
        'mode': mode,
        'api_base': cfg.api_base,
        'fixtures': {
            'domain': state.data.get('domain', ''),
            'mailboxes': state.data.get('mailboxes', []),
            'aliases': state.data.get('aliases', []),
        },
        'counts': rec.summary(),
        'checks': rec.to_json(),
        'cleanup': {'ok': cleanup_ok, 'keep': cfg.keep},
        'abort_reason': redact(abort, 500) if abort else '',
    }


def run(cfg: Config, state_path: Path, json_path: Path) -> int:
    rec = Recorder(cfg.verbose)
    state = State(state_path)
    api: Api | None = None
    helper: Helper | None = None
    cleanup_ok = True
    rc = 0
    abort = ''
    started = now()
    mode = cfg.mode if cfg.mode != 'auto' else 'dev'
    inv: Inventory | None = None
    try:
        preflight(cfg, rec)
        token_permissions(cfg, rec)

        helper = Helper(cfg)
        if not helper.exists():
            raise PlatformError(f'cloudpanel-mail-helper yok: {cfg.helper} (yığın dağıtılmamış)')
        rec.add('env.helper', 'cloudpanel-mail-helper bulundu ve çalıştırılabilir', True,
                actual=cfg.helper)
        helper.status()
        rec.add('env.helper.status', 'Yardımcı status JSON döndürdü', True)

        api = Api(cfg)
        code, payload = api.get_status()
        if code != 200:
            raise PlatformError(f'/admin/mail/status HTTP {code}; yığın hazır değil')
        rec.add('env.api', 'Control API /admin/mail/status 200 döndü', True,
                actual=cfg.api_base)
        inv = api.inventory()
        actual_mode = (inv.mode or 'dev').lower()
        if actual_mode not in {'dev', 'public'}:
            actual_mode = 'dev'
        if cfg.mode == 'auto':
            mode = actual_mode
        elif cfg.mode == 'dev' and actual_mode == 'public':
            raise SafetyError('yığın public modda; canlı E2E yapılmaz (--mode public)')
        cfg.guard(mode, write=(mode != 'public'))

        roots = mail_roots(cfg, inv, helper)
        state.data['maildir_roots'] = roots
        state.data['baseline'] = {
            'domains': sorted(inv.domains),
            'mailboxes': sorted(inv.mailboxes),
            'aliases': sorted(inv.aliases),
        }
        state.save()
        rec.add('status.baseline', 'Başlangıç envanteri kaydedildi', True,
                actual=f'{len(inv.domains)} alan, {len(inv.mailboxes)} kutu, '
                       f'{len(inv.aliases)} takma ad')

        if mode == 'public':
            rec.skip('e2e.live', 'Canlı SMTP/IMAP E2E', 'public mod: yalnızca kuru çalıştırma')
            public_simulation(cfg, api, helper, rec)
            safety_invalid_config(cfg, helper, inv, rec)
        else:
            # Dev mod önkoşulu: çekirdek servisler ve port 25 ayakta olmalı.
            # Submission/IMAPS eksikse bu bir doğrulama FAIL'idir, platform
            # iptali değil; böylece kalan kanıtlar yine toplanır.
            for service in SERVICE_NAMES:
                active = systemd_active(service)
                rec.add(f'env.{service}', f'{service} aktif', active is True,
                        expected='active', actual=str(active))
                if service in SERVICE_NAMES and active is not True:
                    raise PlatformError(f'{service} aktif değil; dev E2E başlatılamaz')
            smtp_state = tcp_state(cfg.smtp_host, cfg.smtp_port)
            rec.add(f'env.port.{cfg.smtp_port}', f'Port {cfg.smtp_port} dinliyor',
                    smtp_state == 'open', expected='open', actual=smtp_state)
            if smtp_state != 'open':
                raise PlatformError(f'port {cfg.smtp_port} açık değil; yığın hazır değil')
            for port in (cfg.submission_port, cfg.imap_ssl_port):
                state_port = tcp_state(cfg.smtp_host, port)
                rec.add(f'env.port.{port}', f'Port {port} dinliyor', state_port == 'open',
                        expected='open', actual=state_port)
            imap_any = (tcp_state(cfg.smtp_host, cfg.imap_ssl_port) == 'open'
                        or tcp_state(cfg.smtp_host, cfg.imap_port) == 'open')
            rec.add('env.imap.any', 'En az bir IMAP portu (993/143) dinliyor', imap_any,
                    expected='993 veya 143', actual='açık' if imap_any else 'kapalı')

            fixtures = make_fixtures(cfg)
            inv = create_fixtures(cfg, api, helper, fixtures, state, rec)
            consistent, consistency_detail = inv.consistency(fixtures)
            rec.add('status.consistent', 'Yardımcı status desired/actual tutarlı',
                    consistent, expected='desired=actual', actual=consistency_detail,
                    evidence='desired/actual karşılaştırması')
            check_delivery(cfg, fixtures, inv, roots, rec)
            check_dkim(cfg, api, helper, fixtures, inv, rec)
            toggle_checks(cfg, api, helper, fixtures, rec)
            public_simulation(cfg, api, helper, rec)
            safety_invalid_config(cfg, helper, inv, rec)

    except EnvError as error:
        rec.add('ortam', 'Ortam/konfigürasyon hazır', False, expected='hazır',
                actual='eksik', evidence=str(error))
        abort = str(error)
        rc = 2
    except SafetyError as error:
        rec.add('guvenlik', 'Güvenlik/önkoşul kapısı', False, expected='geçti',
                actual='iptal', evidence=str(error))
        abort = str(error)
        rc = 3
    except PlatformError as error:
        rec.add('platform', 'Platform erişimi ve iş akışı', False, expected='çalışıyor',
                actual='hata', evidence=str(error))
        abort = str(error)
        rc = 3
    except CheckAbort as error:
        rec.add('onkosul', 'Doğrulama önkoşulları', False, expected='hazır',
                actual='başarısız', evidence=str(error))
        abort = str(error)
        rc = 1
    except Exception as error:
        rec.add('beklenmeyen', 'Beklenmeyen koşucu hatası', False, expected='yok',
                actual=type(error).__name__, evidence=redact(traceback.format_exc(), 1500))
        abort = type(error).__name__
        rc = 3
    finally:
        try:
            cleanup_ok = cleanup(cfg, api, helper, state, rec)
        except Exception as error:
            cleanup_ok = False
            rec.add('cleanup.error', 'Temizlik tamamlanamadı', False, expected='temiz',
                    actual=type(error).__name__, evidence=redact(traceback.format_exc(), 800))
        rc = final_exit(rc, rec, cleanup_ok)
        summary = summary_payload(rc, cfg, rec, state, cleanup_ok, started, mode, abort)
        try:
            json_path.parent.mkdir(parents=True, exist_ok=True)
            json_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False))
        except OSError as error:
            print(f'ORTAM: JSON yazılamadı: {error}', file=sys.stderr)
        print('\n--- ÖZET JSON ---')
        print(json.dumps(summary, indent=2, ensure_ascii=False))
        if rc == 0:
            print('\nSONUÇ: PASS — mail hosting yığını doğrulandı.')
        elif rc == 1:
            print('\nSONUÇ: FAIL — en az bir doğrulama başarısız.')
        elif rc == 2:
            print('\nSONUÇ: ORTAM HATASI — doğrulama başlatılamadı.')
        else:
            print('\nSONUÇ: PLATFORM/GÜVENLİK — doğrulama tamamlanamadı.')
    return rc


# ---------------------------------------------------------------------------
# Kendi kendini test
# ---------------------------------------------------------------------------
class FakeSMTP(threading.Thread):
    """Yalnızca self-test için minimal SMTP sunucusu (loopback, tek oturum)."""

    def __init__(self):
        super().__init__(daemon=True)
        self.server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server.bind(('127.0.0.1', 0))
        self.server.listen(4)
        self.port = self.server.getsockname()[1]
        self.messages: list[bytes] = []

    def run(self) -> None:
        try:
            connection, _ = self.server.accept()
        except OSError:
            return
        with connection:
            connection.settimeout(5)
            stream = connection.makefile('rb')
            connection.sendall(b'220 fake.local ESMTP\r\n')
            data_mode = False
            buffer = bytearray()
            while True:
                line = stream.readline()
                if not line:
                    break
                if data_mode:
                    if line == b'.\r\n':
                        self.messages.append(bytes(buffer))
                        buffer.clear()
                        data_mode = False
                        connection.sendall(b'250 2.0.0 queued\r\n')
                    else:
                        buffer.extend(line)
                    continue
                upper = line.strip().upper()
                if upper.startswith(b'EHLO') or upper.startswith(b'HELO'):
                    connection.sendall(b'250-fake.local\r\n250 HELP\r\n')
                elif upper.startswith(b'MAIL FROM') or upper.startswith(b'RCPT TO'):
                    connection.sendall(b'250 2.1.0 ok\r\n')
                elif upper.startswith(b'DATA'):
                    connection.sendall(b'354 end with .\r\n')
                    data_mode = True
                elif upper.startswith(b'QUIT'):
                    connection.sendall(b'221 bye\r\n')
                    break
                else:
                    connection.sendall(b'250 ok\r\n')

    def close(self) -> None:
        try:
            self.server.close()
        except OSError:
            pass


def self_test() -> int:
    tests: list[dict[str, Any]] = []
    failures: list[str] = []

    def expect(name: str, condition: bool, detail: str = '') -> None:
        tests.append({'name': name, 'ok': bool(condition), 'detail': detail})
        if not condition:
            failures.append(name)

    # Üretim algısı ve guard.
    expect('host.loopback', not host_is_public('127.0.0.1'))
    expect('host.private', not host_is_public(str(ipaddress.ip_address(0x0A010203)))
           and not host_is_public(str(ipaddress.ip_address(0xC0A80109))))
    expect('host.public_ip', host_is_public(str(ipaddress.ip_address(0x08080808))))
    expect('host.public_dns', host_is_public('panel.example.com'))
    expect('host.test_dns', not host_is_public('mail-verify-1.test'))

    class Guard:
        production = True
        mode = 'dev'
        confirm = ''
        domain = ''

    try:
        Config.guard(Guard(), 'dev')
        expect('guard.production_refuses', False)
    except SafetyError:
        expect('guard.production_refuses', True)
    Guard.confirm = 'example.com'
    Guard.domain = 'mail-verify-1.example.com'
    try:
        Config.guard(Guard(), 'dev')
        expect('guard.confirm_ok', True)
    except SafetyError:
        expect('guard.confirm_ok', False)
    Guard.domain = 'other.test'
    try:
        Config.guard(Guard(), 'dev')
        expect('guard.confirm_mismatch', False)
    except SafetyError:
        expect('guard.confirm_mismatch', True)

    # Redaksiyon.
    SECRETS.add('self-test-secret-value')
    expect('redact.token', 'self-test-secret-value' not in redact('x=self-test-secret-value'))
    expect('redact.bearer', 'abc' not in redact('Authorization: Bearer abc'))
    expect('redact.auth', 'QUJD' not in redact('AUTH PLAIN QUJD'))

    # İleti ve Maildir.
    raw, msgid = build_message('a@x.test', 'b@x.test', 'test', 'body')
    expect('message.msgid', msgid.encode() in raw and b'Subject: test' in raw)
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        maildir = root / 'x.test' / 'b' / 'new'
        maildir.mkdir(parents=True)
        (maildir / 'msg1').write_bytes(raw)
        ok, detail, size = message_in_maildir('b@x.test', [str(root)], msgid, 2)
        expect('maildir.find', ok and size == len(raw), detail)
        expect('maildir.bytes', maildir_bytes('b@x.test', [str(root)]) == len(raw))
        expect('maildir.read', msgid in read_maildir_message('b@x.test', [str(root)], msgid))
        expect('maildir.candidates', any(path.name == 'b'
                                         for path in maildir_candidates('b@x.test', [str(root)])))

    # Envanter normalizasyonu.
    synthetic = {
        'mode': 'dev',
        'maildir_root': '/var/mail/vhosts',
        'domains': [{'domain': 'x.test', 'desired': True, 'actual': True}],
        'mailboxes': [{'address': 'a@x.test', 'quota_mb': 1}],
        'aliases': [{'address': 'alias@x.test', 'target': 'a@x.test'}],
        'services': {'postfix': {'active': True, 'desired': True, 'actual': True},
                     'dovecot': 'active', 'opendkim': {'active': True}},
        'stack': {'healthy': True},
        'helper': {'available': True},
    }
    inv = Inventory.parse(synthetic)
    fixture = Fixtures('x.test', ['a@x.test'], 'alias@x.test', 'a@x.test')
    expect('inventory.domains', 'x.test' in inv.domains)
    expect('inventory.mailboxes', 'a@x.test' in inv.mailboxes)
    expect('inventory.aliases', 'alias@x.test' in inv.aliases)
    expect('inventory.mode', inv.mode == 'dev')
    expect('inventory.consistent', inv.consistency(fixture)[0])
    expect('inventory.service', inv.service_active('postfix') is True)
    expect('inventory.quota', effective_quota_mb(inv, 'a@x.test', 9) == 1)
    expect('item.tolerates_state', item_consistent({'state': 'ready'}))
    expect('item.rejects_drift', not item_consistent({'desired': True, 'actual': False}))

    # Public render ayrıştırma.
    sample = ('# dry-run\n'
              'postfix master.cf:\n0.0.0.0:25 inet n\n0.0.0.0:587 inet n\n'
              '0.0.0.0:465 inet n\n0.0.0.0:143 inet n\n0.0.0.0:993 inet n\n'
              'ufw allow 25/tcp\nufw allow 587/tcp\nufw delete allow 25/tcp\n')
    rendered = render_assertions(sample)
    expect('render.binds', rendered['binds_all'])
    expect('render.ports', all(rendered['ports'].values()))
    expect('render.ufw', rendered['ufw'] and rendered['ufw_allow'] and rendered['ufw_remove'])
    expect('render.dry', rendered['dry_run'])
    expect('render.dev_loopback', render_assertions('listen 127.0.0.1\n25 587\n')['loopback'])

    # Kota yanıtı.
    expect('quota.452', quota_response(452, '4.2.2 mailbox full'))
    expect('quota.text', quota_response(550, 'over quota'))
    expect('quota.250', not quota_response(250, 'ok'))

    # DKIM TXT eşleşmesi.
    expect('dkim.txt', txt_matches_key('v=DKIM1; k=rsa; p=AAAA BBBB', 'AAAABBBB'))
    expect('dkim.txt_quoted', txt_matches_key('"v=DKIM1; k=rsa; p=AAAA" "BBBB"', 'AAAABBBB'))
    expect('dkim.txt_mismatch', not txt_matches_key('v=DKIM1; p=CCCC', 'AAAABBBB'))
    expect('dkim.txt_dmarc_not_confused',
           txt_matches_key('{"dmarc":"v=DMARC1; p=quarantine", '
                           '"dns":"v=DKIM1; k=rsa; p=AAAABBBB"}', 'AAAABBBB'))

    # Gerçek SMTP istemcisi, sahte sunucuya karşı.
    fake = FakeSMTP()
    fake.start()
    probe = smtp_deliver('127.0.0.1', fake.port, 'a@x.test', 'b@x.test', raw, timeout=5)
    fake.close()
    expect('smtp.fake_accept', probe.code == 250, str(probe))
    expect('smtp.fake_payload', bool(fake.messages) and msgid.encode() in fake.messages[0])

    # Çıkış sınıflandırması ve özet şeması.
    ok_rec = Recorder(quiet=True)
    ok_rec.add('ok', 'ok', True)
    fail_rec = Recorder(quiet=True)
    fail_rec.add('bad', 'bad', False)
    expect('exit.pass', final_exit(0, ok_rec, True) == 0)
    expect('exit.fail', final_exit(0, fail_rec, True) == 1)
    expect('exit.cleanup', final_exit(0, ok_rec, False) == 1)
    expect('exit.env', final_exit(2, ok_rec, True) == 2)
    expect('exit.platform', final_exit(3, ok_rec, True) == 3)
    state = State(Path('/nonexistent/mail-verify-state.json'))
    cfg_stub = Config('http://127.0.0.1:18080', 'x' * 32, '/tmp/token', 'dev', 'x.test',
                      'test', '', '/bin/true', '', '127.0.0.1', 25, 587, 993, 143, 1,
                      300, 200, 30, True, False, 'openssl', 'opendkim-testkey', False)
    summary = summary_payload(0, cfg_stub, ok_rec, state, True, now(), 'dev')
    for key in ('status', 'exit_code', 'version', 'started_at', 'finished_at', 'mode',
                'api_base', 'fixtures', 'counts', 'checks', 'cleanup'):
        expect(f'summary.{key}', key in summary)
    expect('summary.no_secret', 'self-test-secret-value' not in json.dumps(summary))

    # Eksik ortam.
    old = dict(os.environ)
    try:
        for key in ('MV_API_TOKEN', 'MAIL_VERIFY_API_TOKEN', 'CLOUDPANEL_API_TOKEN',
                    'MV_TOKEN_FILE'):
            os.environ.pop(key, None)
        os.environ['MV_TOKEN_FILE'] = '/nonexistent/mail-verify-token'
        try:
            Config.from_env()
            missing = False
        except EnvError:
            missing = True
        expect('config.missing_token', missing)
    finally:
        os.environ.clear()
        os.environ.update(old)

    result = {'status': 'ok' if not failures else 'failed', 'self_test': tests,
              'failures': failures}
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0 if not failures else 1


def cleanup_only(state_path: Path) -> int:
    try:
        cfg = Config.from_env()
    except (EnvError, ValueError, TypeError) as error:
        print(f'ORTAM: temizlik yapılandırması geçersiz: {error}', file=sys.stderr)
        return 2
    state = State(state_path)
    helper = Helper(cfg)
    api: Api | None = None
    try:
        api = Api(cfg)
        api.get_status()
    except (PlatformError, EnvError):
        api = None
    rec = Recorder(cfg.verbose)
    ok = cleanup(cfg, api, helper if helper.exists() else None, state, rec)
    print(json.dumps({'status': 'ok' if ok else 'failed', 'cleanup': ok,
                      'checks': rec.to_json()}, indent=2, ensure_ascii=False))
    return 0 if ok else 1


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print('Kullanım: mail_server_verify.py run|cleanup|self-test [...]', file=sys.stderr)
        return 2
    command = argv[1]
    if command == 'self-test':
        return self_test()
    args = argv[2:]
    state_path = None
    json_path = None
    index = 0
    while index < len(args):
        if args[index] == '--state' and index + 1 < len(args):
            state_path = Path(args[index + 1])
            index += 2
        elif args[index] == '--json' and index + 1 < len(args):
            json_path = Path(args[index + 1])
            index += 2
        else:
            print(f'Bilinmeyen argüman: {args[index]}', file=sys.stderr)
            return 2
    if state_path is None:
        print('--state zorunlu', file=sys.stderr)
        return 2
    if command == 'cleanup':
        return cleanup_only(state_path)
    if command != 'run':
        print('Bilinmeyen alt komut', file=sys.stderr)
        return 2
    try:
        cfg = Config.from_env()
    except EnvError as error:
        print(f'ORTAM: {error}', file=sys.stderr)
        return 2
    except (ValueError, TypeError) as error:
        print(f'ORTAM: yapılandırma değeri geçersiz: {error}', file=sys.stderr)
        return 2
    if json_path is None:
        json_path = state_path.parent / 'summary.json'
    return run(cfg, state_path, json_path)


if __name__ == '__main__':
    sys.exit(main(sys.argv))
