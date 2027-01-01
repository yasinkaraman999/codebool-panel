#!/usr/bin/env python3
"""PHP hardening verification helper.

Bu yardımcı, `ops/php-hardening-verify.sh` tarafından çağrılır. Platforma
karşı geçici PHP siteleri kurar ve uygulama üzerinden sertleştirme kanıtı
toplar. Üretim kodunu değiştirmez. Sırlar yalnızca ortam değişkenlerinden
okunur; argv'ye, loglara veya JSON'a yazılmaz.

Alt komutlar:
  run --state DOSYA --json DOSYA   platform doğrulaması
  cleanup --state DOSYA            yalnızca kaydedilmiş geçici kaynakları sil
  self-test                        platforma dokunmadan sınıflandırma testi
"""
from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import re
import secrets
import shlex
import socket
import ssl
import sys
import threading
import time
import traceback
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

VERSION = '1.0.0'
TERMINAL_JOB = {'ready', 'succeeded', 'failed'}
SECRETS: set[str] = set()


# ---------------------------------------------------------------------------
# Hata sınıfları ve çıkış kodları
# ---------------------------------------------------------------------------
class EnvError(Exception):
    """Ortam/konfigürasyon hatası (çıkış 2)."""


class PlatformError(Exception):
    """API/platform hatası (çıkış 3)."""


class CheckAbort(Exception):
    """Bir önkoşul FAIL olduğunda kalan kontrolleri durdurur (çıkış 1)."""


# ---------------------------------------------------------------------------
# Redaksiyon ve yardımcılar
# ---------------------------------------------------------------------------
def redact(text: Any, limit: int = 4000) -> str:
    value = '' if text is None else str(text)
    for secret in SECRETS:
        if secret:
            value = value.replace(secret, '<redacted>')
    value = re.sub(r'(?i)(authorization:\s*bearer\s+)\S+', r'\1<redacted>', value)
    value = re.sub(r'(?i)(password\s*[=:]\s*)\S+', r'\1<redacted>', value)
    return value[-limit:]


def now() -> str:
    return datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ')


def parse_size(value: Any) -> int | None:
    if value is None:
        return None
    text = str(value).strip()
    if text in {'', '-1'}:
        return None if text == '-1' else None
    match = re.fullmatch(r'(-?\d+)\s*([KMG]?)B?', text, re.IGNORECASE)
    if not match:
        return None
    number = int(match.group(1))
    scale = {'': 1, 'K': 1024, 'M': 1024 ** 2, 'G': 1024 ** 3}[match.group(2).upper()]
    return number * scale


def is_on(value: Any) -> bool:
    return str(value).strip().lower() in {'1', 'on', 'true', 'yes'}


def norm_path(value: str) -> str:
    return os.path.normpath(str(value).strip())


def site_user(site_id: str) -> str:
    return 'ks' + site_id.replace('-', '')[:18]


def valid_uuid(value: str) -> bool:
    try:
        uuid.UUID(str(value))
        return str(uuid.UUID(str(value))) == str(value)
    except (ValueError, AttributeError, TypeError):
        return False


def valid_domain(value: str) -> bool:
    return bool(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,60}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,60}[a-z0-9])?)+', str(value)))


def valid_username(value: str) -> bool:
    return bool(re.fullmatch(r'phv-[a-z0-9-]{4,48}', str(value)))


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
        check = Check(cid, title, status, str(expected), str(actual), redact(evidence, 8000))
        self.checks.append(check)
        marker = {'pass': 'PASS', 'fail': 'FAIL', 'skip': 'SKIP'}[status]
        if not self.quiet:
            line = f"[{marker}] {cid} — {title}"
            if status != 'pass':
                line += f" (beklenen: {expected}; gözlenen: {actual})"
            print(line)
            if self.verbose and check.evidence:
                print(f"        kanıt: {check.evidence}")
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
# Konfigürasyon
# ---------------------------------------------------------------------------
@dataclass
class Config:
    api_base: str
    api_transport: str
    api_remote_host: str
    api_remote_port: int
    api_insecure: bool
    admin_user: str
    admin_password: str
    admin_token: str
    vm_host: str
    vm_port: int
    vm_user: str
    vm_password: str
    vm_key: str
    vm_sudo_password: str
    site_addr: str
    profile: str
    parent_domain: str
    owner_id: str
    keep: bool
    verbose: bool
    neighbour_sla: float
    memory_sla: float
    request_timeout: int
    expect: dict[str, int]

    @classmethod
    def from_env(cls) -> 'Config':
        profile = os.environ.get('PHV_PROFILE', 'micro')
        if profile not in {'micro', 'small'}:
            raise EnvError(f'PHV_PROFILE micro veya small olmalı (verilen: {profile})')
        api_base = os.environ.get('PHV_API_BASE', 'http://127.0.0.1:18080').rstrip('/')
        if not re.match(r'^https?://', api_base):
            raise EnvError('PHV_API_BASE http(s):// ile başlamalı')
        admin_password = os.environ.get('PHV_ADMIN_PASSWORD', '')
        admin_token = os.environ.get('PHV_ADMIN_TOKEN', '')
        vm_password = os.environ.get('PHV_VM_PASSWORD', '')
        vm_key = os.environ.get('PHV_VM_KEY', '')
        for secret in (admin_password, admin_token, vm_password):
            if secret:
                SECRETS.add(secret)
        if not admin_token and not (os.environ.get('PHV_ADMIN_USER') and admin_password):
            raise EnvError('PHV_ADMIN_USER + PHV_ADMIN_PASSWORD veya PHV_ADMIN_TOKEN gerekli')
        if not os.environ.get('PHV_VM_HOST'):
            raise EnvError('PHV_VM_HOST gerekli')
        if not vm_key and not vm_password:
            raise EnvError('PHV_VM_PASSWORD veya PHV_VM_KEY gerekli')

        # Must equal php_hardening_core.PROFILES (guarded by
        # tests/test_php_hardening_verify_static.py); the harness stays
        # stdlib-only and does not import the core module.
        memory = PROFILE_EXPECT[profile]['memory_limit_mb'] * 1024 * 1024
        memory_max = PROFILE_EXPECT[profile]['memory_max_mb'] * 1024 * 1024
        upload = PROFILE_EXPECT[profile]['upload_max_filesize_mb'] * 1024 * 1024
        post = PROFILE_EXPECT[profile]['post_max_size_mb'] * 1024 * 1024

        def env_int(name: str, default: int) -> int:
            raw = os.environ.get(name)
            if raw is None or raw.strip() == '':
                return default
            try:
                return int(raw)
            except ValueError:
                raise EnvError(f'{name} tam sayı olmalı') from None

        def env_size(name: str, default: int) -> int:
            raw = os.environ.get(name)
            if raw is None or raw.strip() == '':
                return default
            value = parse_size(raw)
            if value is None:
                raise EnvError(f'{name} 64M gibi bir boyut olmalı')
            return value

        expect = {
            'memory_limit': env_size('PHV_EXPECT_MEMORY', memory),
            'max_execution_time': env_int('PHV_EXPECT_MAX_EXECUTION',
                                          PROFILE_EXPECT[profile]['max_execution_time']),
            'upload_max_filesize': env_size('PHV_EXPECT_UPLOAD', upload),
            'post_max_size': env_size('PHV_EXPECT_POST', post),
            'tasks_max': env_int('PHV_EXPECT_TASKS_MAX', PROFILE_EXPECT[profile]['tasks_max']),
            'cpu_quota_millis': env_int('PHV_EXPECT_CPU_MILLIS', 250 if profile == 'micro' else 500),
            'memory_max': env_size('PHV_EXPECT_MEMORY_MAX', memory_max),
            'terminate_timeout': env_int('PHV_EXPECT_TERMINATE_TIMEOUT',
                                         PROFILE_EXPECT[profile]['request_terminate_timeout']),
        }
        disabled = os.environ.get(
            'PHV_EXPECT_DISABLE_FUNCTIONS',
            'exec,shell_exec,system,passthru,proc_open,popen,pcntl_exec,pcntl_fork,dl,curl_exec,curl_multi_exec,show_source,putenv',
        )
        expect['disable_functions_count'] = len([x for x in disabled.split(',') if x.strip()])
        return cls(
            api_base=api_base,
            api_transport=os.environ.get('PHV_API_TRANSPORT', 'auto'),
            api_remote_host=os.environ.get('PHV_API_REMOTE_HOST', '127.0.0.1'),
            api_remote_port=int(os.environ.get('PHV_API_REMOTE_PORT', '18080')),
            api_insecure=is_on(os.environ.get('PHV_API_INSECURE', '1')),
            admin_user=os.environ.get('PHV_ADMIN_USER', ''),
            admin_password=admin_password,
            admin_token=admin_token,
            vm_host=os.environ.get('PHV_VM_HOST', ''),
            vm_port=int(os.environ.get('PHV_VM_PORT', '22')),
            vm_user=os.environ.get('PHV_VM_USER', 'panel'),
            vm_password=vm_password,
            vm_key=vm_key,
            vm_sudo_password=os.environ.get('PHV_VM_SUDO_PASSWORD', vm_password),
            site_addr=os.environ.get('PHV_SITE_ADDR', '127.0.0.1'),
            profile=profile,
            parent_domain=os.environ.get('PHV_PARENT_DOMAIN', 'test').strip('.'),
            owner_id=os.environ.get('PHV_OWNER_ID', ''),
            keep=is_on(os.environ.get('PHV_KEEP', '0')),
            verbose=is_on(os.environ.get('PHV_VERBOSE', '0')),
            neighbour_sla=float(os.environ.get('PHV_NEIGHBOUR_SLA', '5')),
            memory_sla=float(os.environ.get('PHV_MEMORY_BOMB_SLA', '10')),
            request_timeout=int(os.environ.get('PHV_REQUEST_TIMEOUT', '30')),
            expect=expect,
        )

    def expected_disabled(self) -> set[str]:
        raw = os.environ.get(
            'PHV_EXPECT_DISABLE_FUNCTIONS',
            'exec,shell_exec,system,passthru,proc_open,popen,pcntl_exec,pcntl_fork,dl,curl_exec,curl_multi_exec,show_source,putenv',
        )
        return {item.strip() for item in raw.split(',') if item.strip()}


# ---------------------------------------------------------------------------
# API
# ---------------------------------------------------------------------------
class ApiError(PlatformError):
    def __init__(self, status: int, detail: str):
        self.status = status
        self.detail = redact(detail, 500)
        super().__init__(f'HTTP {status}: {self.detail}')


class Api:
    def __init__(self, cfg: Config, base: str | None = None):
        self.cfg = cfg
        self.base = (base or cfg.api_base).rstrip('/')
        self.token = cfg.admin_token
        # Legacy operator token can manage users but cannot create sites or
        # deploy releases; those routes need a real admin/reseller session.
        self.legacy = False
        self.context = ssl._create_unverified_context() if cfg.api_insecure else ssl.create_default_context()

    def login(self) -> None:
        if self.token:
            try:
                me = self._request('GET', '/auth/me', timeout=20)
            except ApiError:
                me = None
            self.legacy = bool(isinstance(me, dict) and me.get('legacy'))
            return
        payload = {'username': self.cfg.admin_user, 'password': self.cfg.admin_password}
        data = self._request('POST', '/auth/login', payload, auth=False, timeout=20)
        token = data.get('access_token') if isinstance(data, dict) else None
        if not token:
            raise PlatformError('Giriş yanıtında access_token yok')
        SECRETS.add(str(token))
        self.token = str(token)
        self.legacy = False

    def login_as(self, username: str, password: str) -> None:
        """Gerçek bir kullanıcı oturumu aç (legacy token site açamaz)."""
        data = self._request('POST', '/auth/login',
                             {'username': username, 'password': password},
                             auth=False, timeout=20)
        token = data.get('access_token') if isinstance(data, dict) else None
        if not token:
            raise PlatformError('Giriş yanıtında access_token yok')
        SECRETS.add(str(token))
        self.token = str(token)
        self.legacy = False

    def _request(self, method: str, path: str, body: Any = None, *,
                 auth: bool = True, raw: bool = False, headers: dict[str, str] | None = None,
                 timeout: int = 60) -> Any:
        url = self.base + path
        data: bytes | None = None
        request_headers = {'Accept': 'application/json'}
        if headers:
            request_headers.update(headers)
        if body is not None:
            if isinstance(body, (bytes, bytearray)):
                data = bytes(body)
            else:
                data = json.dumps(body, separators=(',', ':')).encode()
                request_headers.setdefault('Content-Type', 'application/json')
        if auth and self.token:
            request_headers['Authorization'] = 'Bearer ' + self.token
        request = urllib.request.Request(url, data=data, method=method, headers=request_headers)
        try:
            with urllib.request.urlopen(request, timeout=timeout, context=self.context) as response:
                payload = response.read()
                if raw:
                    return payload
                if not payload:
                    return None
                return json.loads(payload.decode('utf-8'))
        except urllib.error.HTTPError as error:
            payload = error.read().decode('utf-8', 'replace')
            raise ApiError(error.code, payload) from None
        except (urllib.error.URLError, TimeoutError, OSError) as error:
            raise ApiError(0, f'API erişilemedi: {error}') from None
        except json.JSONDecodeError:
            raise ApiError(0, 'API JSON olmayan yanıt döndü') from None

    def get(self, path: str, **kwargs: Any) -> Any:
        return self._request('GET', path, **kwargs)

    def post(self, path: str, body: Any = None, **kwargs: Any) -> Any:
        return self._request('POST', path, body, **kwargs)

    def put(self, path: str, body: Any = None, **kwargs: Any) -> Any:
        return self._request('PUT', path, body, **kwargs)

    def patch(self, path: str, body: Any = None, **kwargs: Any) -> Any:
        return self._request('PATCH', path, body, **kwargs)


# ---------------------------------------------------------------------------
# SSH, tünel ve VM komutları
# ---------------------------------------------------------------------------
class SSHTunnel:
    def __init__(self, client: Any, remote_host: str, remote_port: int):
        self.client = client
        self.transport = client.get_transport()
        self.remote = (remote_host, remote_port)
        self.server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.server.bind(('127.0.0.1', 0))
        self.server.listen(16)
        self.port = self.server.getsockname()[1]
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._accept, daemon=True)

    def start(self) -> str:
        self._thread.start()
        return f'http://127.0.0.1:{self.port}'

    def close(self) -> None:
        self._stop.set()
        try:
            self.server.close()
        except OSError:
            pass

    def _accept(self) -> None:
        while not self._stop.is_set():
            try:
                connection, _ = self.server.accept()
            except OSError:
                break
            threading.Thread(target=self._handle, args=(connection,), daemon=True).start()

    def _handle(self, connection: socket.socket) -> None:
        channel = None
        try:
            channel = self.transport.open_channel('direct-tcpip', self.remote, connection.getpeername())
            while not self._stop.is_set():
                readable, _, _ = select_wait([connection, channel], 1.0)
                if connection in readable:
                    data = connection.recv(65536)
                    if not data:
                        break
                    channel.sendall(data)
                if channel in readable:
                    data = channel.recv(65536)
                    if not data:
                        break
                    connection.sendall(data)
        except Exception:
            pass
        finally:
            if channel is not None:
                try:
                    channel.close()
                except Exception:
                    pass
            try:
                connection.close()
            except OSError:
                pass


def select_wait(items: list[Any], timeout: float) -> tuple[list[Any], list[Any], list[Any]]:
    import select
    return select.select(items, [], [], timeout)


class VM:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self._client: Any = None
        self._lock = threading.Lock()

    def client(self) -> Any:
        with self._lock:
            if self._client is not None:
                return self._client
            try:
                import paramiko
            except ImportError:
                raise EnvError('paramiko kurulu değil; parola ile SSH için `pip install paramiko` veya PHV_VM_KEY kullanın') from None
            client = paramiko.SSHClient()
            client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            kwargs: dict[str, Any] = {
                'hostname': self.cfg.vm_host,
                'port': self.cfg.vm_port,
                'username': self.cfg.vm_user,
                'timeout': 20,
                'banner_timeout': 20,
                'auth_timeout': 20,
                'allow_agent': False,
                'look_for_keys': False,
            }
            if self.cfg.vm_key:
                kwargs['key_filename'] = self.cfg.vm_key
            else:
                kwargs['password'] = self.cfg.vm_password
            try:
                client.connect(**kwargs)
            except Exception as error:
                raise EnvError(f'VM SSH bağlantısı kurulamadı: {type(error).__name__}') from None
            self._client = client
            return client

    def run(self, cmd: str, *, sudo: bool = False, timeout: int = 180) -> tuple[int, str, str]:
        client = self.client()
        if sudo:
            if self.cfg.vm_sudo_password:
                wrapped = "sudo -S -p '' bash -c " + shlex.quote(cmd)
            else:
                wrapped = "sudo -n -p '' bash -c " + shlex.quote(cmd)
        else:
            wrapped = 'bash -c ' + shlex.quote(cmd)
        stdin, stdout, stderr = client.exec_command(wrapped, timeout=timeout, get_pty=False)
        try:
            if sudo and self.cfg.vm_sudo_password:
                password = self.cfg.vm_sudo_password
                if password:
                    stdin.write(password + '\n')
                    stdin.flush()
            output = stdout.read().decode('utf-8', 'replace')
            error = stderr.read().decode('utf-8', 'replace')
            code = stdout.channel.recv_exit_status()
        finally:
            try:
                stdin.close()
            except Exception:
                pass
        return code, redact(output, 20000), redact(error, 8000)

    def must(self, cmd: str, *, sudo: bool = False, timeout: int = 180) -> str:
        code, output, error = self.run(cmd, sudo=sudo, timeout=timeout)
        if code != 0:
            raise EnvError(f'VM komutu başarısız (rc={code}): {redact(error, 300)}')
        return output


# ---------------------------------------------------------------------------
# Durum dosyası
# ---------------------------------------------------------------------------
class State:
    def __init__(self, path: Path):
        self.path = path
        self.data: dict[str, Any] = {
            'version': VERSION,
            'created_at': now(),
            'sites': [],
            'users': [],
            'owner_id': None,
            'temp': {},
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

    def add_site(self, row: dict[str, Any]) -> None:
        if not any(item.get('id') == row.get('id') for item in self.data['sites']):
            self.data['sites'].append(row)
            self.save()

    def add_user(self, user_id: str, username: str) -> None:
        if not any(item.get('id') == user_id for item in self.data['users']):
            self.data['users'].append({'id': user_id, 'username': username})
            self.save()


# ---------------------------------------------------------------------------
# PHP sonda uygulaması
# ---------------------------------------------------------------------------
PROBE_PHP = r'''<?php
declare(strict_types=1);
$site = '__SITE_ID__';
$version = '__VERSION__';
$probe = isset($_GET['probe']) ? (string)$_GET['probe'] : 'ini';

function phv_out(array $data, int $code = 200): void {
    if (!headers_sent()) {
        http_response_code($code);
        header('Content-Type: application/json');
        header('Cache-Control: no-store');
    }
    echo json_encode($data, JSON_UNESCAPED_SLASHES);
    exit;
}

function phv_attempt(callable $callable): array {
    $errors = [];
    set_error_handler(function ($number, $message) use (&$errors) {
        $errors[] = (string)$message;
        return true;
    });
    $value = false;
    try {
        $value = $callable();
    } catch (Throwable $error) {
        $errors[] = $error->getMessage();
    }
    restore_error_handler();
    $basedir = false;
    foreach ($errors as $error) {
        if (stripos($error, 'open_basedir') !== false) {
            $basedir = true;
        }
    }
    return ['ok' => $value !== false, 'value' => $value === false ? null : $value,
            'errors' => $errors, 'open_basedir' => $basedir];
}

function phv_user(): array {
    $uid = function_exists('posix_geteuid') ? posix_geteuid() : null;
    $name = null;
    if ($uid !== null && function_exists('posix_getpwuid')) {
        $entry = posix_getpwuid($uid);
        $name = is_array($entry) ? ($entry['name'] ?? null) : null;
    }
    return ['uid' => $uid, 'user' => $name];
}

if ($probe === 'mem') {
    $chunks = [];
    for ($i = 0; $i < 640; $i++) {
        $chunks[] = str_repeat('A', 1024 * 1024);
    }
    phv_out(['unexpected' => true, 'chunks' => count($chunks)]);
}

if ($probe === 'cpu') {
    $workers = 0;
    $pids = [];
    if (function_exists('pcntl_fork')) {
        for ($i = 0; $i < 4; $i++) {
            $pid = @pcntl_fork();
            if ($pid === 0) {
                $end = microtime(true) + 12.0;
                while (microtime(true) < $end) { $x = sqrt(microtime(true) + 1); }
                exit(0);
            }
            if (is_int($pid) && $pid > 0) { $pids[] = $pid; $workers++; }
        }
    }
    $end = microtime(true) + 12.0;
    $x = 0.0;
    while (microtime(true) < $end) { $x += sqrt($x + 1.0); }
    if (function_exists('pcntl_waitpid')) {
        foreach ($pids as $pid) { @pcntl_waitpid($pid, $status); }
    }
    phv_out(['done' => true, 'workers' => $workers, 'value' => $x]);
}

$identity = phv_user();
$iniNames = [
    'memory_limit', 'max_execution_time', 'open_basedir', 'disable_functions',
    'allow_url_fopen', 'allow_url_include', 'expose_php', 'display_errors',
    'log_errors', 'upload_max_filesize', 'post_max_size', 'file_uploads',
    'max_file_uploads', 'session.cookie_httponly', 'session.cookie_secure',
    'session.cookie_samesite', 'session.use_strict_mode', 'session.use_only_cookies',
    'session.save_path', 'session.sid_length', 'sys_temp_dir', 'cgi.fix_pathinfo',
    'enable_dl', 'open_basedir', 'auto_prepend_file', 'auto_append_file',
    'mail.add_x_header', 'mail.log'
];
$ini = [];
foreach (array_unique($iniNames) as $name) {
    $value = ini_get($name);
    $ini[$name] = $value === false ? null : $value;
}
$context = [
    'site' => $site, 'version' => $version, 'probe' => $probe,
    'uid' => $identity['uid'], 'user' => $identity['user'],
    'docroot' => $_SERVER['DOCUMENT_ROOT'] ?? null,
    'home' => getenv('HOME') ?: null,
    'script' => __FILE__, 'sapi' => PHP_SAPI, 'ini' => $ini, 'php_ini' => $ini,
];

if ($probe === 'ini' || $probe === 'upload') {
    phv_out($context);
}

if ($probe === 'session') {
    $started = false;
    if (session_status() === PHP_SESSION_NONE) { $started = @session_start(); }
    $cookie = session_get_cookie_params();
    phv_out($context + ['session' => [
        'started' => $started, 'status' => session_status(),
        'id_length' => strlen(session_id()), 'cookie' => $cookie,
    ]]);
}

if ($probe === 'read') {
    $encoded = isset($_GET['b64']) ? (string)$_GET['b64'] : '';
    $target = base64_decode($encoded, true);
    if ($target === false || $target === '') { $target = '/etc/passwd'; }
    $file = phv_attempt(function () use ($target) { return file_get_contents($target); });
    $scan = null;
    if (isset($_GET['scan'])) {
        $scan = phv_attempt(function () use ($target) { return scandir($target); });
    }
    $link = null;
    if (isset($_GET['symlink'])) {
        $home = '/home/' . ($identity['user'] ?? 'unknown');
        $dir = $home . '/storage';
        if (!is_dir($dir)) { @mkdir($dir, 0770, true); }
        $path = $dir . '/.phv-link-' . getmypid();
        @unlink($path);
        $made = @symlink('/etc/passwd', $path);
        if ($made) {
            $read = phv_attempt(function () use ($path) { return file_get_contents($path); });
            $link = ['created' => true, 'ok' => $read['ok'],
                     'open_basedir' => $read['open_basedir'], 'errors' => $read['errors']];
            @unlink($path);
        } else {
            $link = ['created' => false, 'ok' => false, 'errors' => ['symlink reddedildi']];
        }
    }
    phv_out($context + ['target' => $target, 'file' => $file, 'scandir' => $scan, 'symlink' => $link]);
}

if ($probe === 'storage' || $probe === 'storage_read') {
    $home = '/home/' . ($identity['user'] ?? 'unknown');
    $storage = $home . '/storage';
    $marker = preg_replace('/[^A-Za-z0-9_.-]/', '', (string)($_GET['marker'] ?? 'marker'));
    if ($marker === '') { $marker = 'marker'; }
    $path = $storage . '/' . $marker;
    if ($probe === 'storage_read') {
        $content = @file_get_contents($path);
        phv_out($context + ['storage' => $storage, 'path' => $path,
            'exists' => $content !== false, 'content' => $content === false ? null : $content,
            'sha256' => $content === false ? null : hash('sha256', $content)]);
    }
    $made = @is_dir($storage) || @mkdir($storage, 0770, true);
    $payload = 'phv|' . $site . '|' . $version . '|' . $marker;
    $written = @file_put_contents($path, $payload, LOCK_EX);
    $readBack = @file_get_contents($path);
    $writes = [
        'docroot' => @file_put_contents(__DIR__ . '/.phv-write-' . $marker, 'x') !== false,
        'storage' => @file_put_contents($storage . '/.phv-write-' . $marker, 'x') !== false,
        'etc' => @file_put_contents('/etc/.phv-write-' . $marker, 'x') !== false,
        'opt' => @file_put_contents('/opt/.phv-write-' . $marker, 'x') !== false,
        'varwww' => @file_put_contents('/var/www/.phv-write-' . $marker, 'x') !== false,
    ];
    @unlink(__DIR__ . '/.phv-write-' . $marker);
    @unlink($storage . '/.phv-write-' . $marker);
    @unlink('/etc/.phv-write-' . $marker);
    @unlink('/opt/.phv-write-' . $marker);
    @unlink('/var/www/.phv-write-' . $marker);
    phv_out($context + [
        'storage' => $storage, 'path' => $path, 'mkdir' => $made,
        'written' => $written !== false, 'sha256' => $readBack === false ? null : hash('sha256', $readBack),
        'content' => $readBack === false ? null : $readBack, 'writes' => $writes,
    ]);
}

if ($probe === 'connect') {
    $port = (int)($_GET['port'] ?? 0);
    $ok = false; $err = '';
    if ($port > 0 && $port < 65536) {
        $sock = @fsockopen('127.0.0.1', $port, $errno, $errstr, 3);
        if ($sock) { $ok = true; fclose($sock); } else { $err = $errstr; }
    }
    phv_out($context + ['connect' => ['port' => $port, 'ok' => $ok, 'error' => $err]]);
}

phv_out($context + ['error' => 'unknown probe']);
'''

PROBE_COMPOSER_JSON = json.dumps({
    'name': 'phv/probe',
    'description': 'PHP hardening verify probe',
    'type': 'project',
    'require': {},
    'scripts': {'phv-uid': 'php uid.php'},
}, separators=(',', ':'))

PROBE_UID_PHP = ('<?php echo json_encode(["uid"=>posix_geteuid(),'
                 '"user"=>posix_getpwuid(posix_geteuid())["name"],"cwd"=>getcwd()]);')


# Expected pool envelope per profile: a copy of php_hardening_core.PROFILES.
PROFILE_EXPECT = {
    'micro': {'memory_limit_mb': 256, 'memory_max_mb': 512, 'max_execution_time': 60,
              'request_terminate_timeout': 65, 'upload_max_filesize_mb': 8,
              'post_max_size_mb': 10, 'tasks_max': 32},
    'small': {'memory_limit_mb': 512, 'memory_max_mb': 1024, 'max_execution_time': 60,
              'request_terminate_timeout': 65, 'upload_max_filesize_mb': 16,
              'post_max_size_mb': 20, 'tasks_max': 64},
}


# Webshell guard probes. Every file prints PHV_EXEC_MARKER when PHP runs it, so
# a marker in any response body means the guard failed. ``guard/`` keeps the
# .user.ini experiment away from index.php: a broken prepend lock must fail one
# check, not every JSON probe.
PHV_EXEC_MARKER = 'PHV-EXEC-7f3a'
_PHV_EXEC = '<?php echo "' + PHV_EXEC_MARKER + '";'
PROBE_WEBSHELL_FILES = {
    'uploads/phv-shell.php': _PHV_EXEC,
    'uploads/phv-logo.jpg': _PHV_EXEC,
    'cache/phv-shell.php': _PHV_EXEC,
    'phv-alt.phtml': _PHV_EXEC,
    'phv-alt.phar': _PHV_EXEC,
    'guard/.user.ini': 'auto_prepend_file=prepend.jpg\n',
    'guard/prepend.jpg': _PHV_EXEC,
    'guard/index.php': '<?php echo "guard-ok";',
}
# (path, label, allowed statuses). 404 is acceptable only where nginx's
# try_files could answer before the deny rule; never 200.
WEBSHELL_REQUESTS = (
    ('/uploads/phv-shell.php', 'uploads_php', {403}),
    ('/cache/phv-shell.php', 'cache_php', {403}),
    ('/uploads/phv-logo.jpg/x.php', 'path_info', {403, 404}),
    ('/phv-alt.phtml', 'phtml', {403}),
    ('/phv-alt.phar', 'phar', {403}),
    ('/guard/.user.ini', 'user_ini_file', {403}),
)


def probe_zip(site_id: str, version: str) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, 'w', zipfile.ZIP_DEFLATED) as archive:
        archive.writestr('index.php', PROBE_PHP.replace('__SITE_ID__', site_id).replace('__VERSION__', version))
        archive.writestr('composer.json', PROBE_COMPOSER_JSON)
        archive.writestr('uid.php', PROBE_UID_PHP)
        for name, body in PROBE_WEBSHELL_FILES.items():
            archive.writestr(name, body)
    return buffer.getvalue()


# ---------------------------------------------------------------------------
# Platform işlemleri
# ---------------------------------------------------------------------------
@dataclass
class Site:
    id: str
    domain: str
    user: str
    state: str
    detail: str
    profile: str
    row: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def from_row(cls, row: dict[str, Any]) -> 'Site':
        site_id = str(row['id'])
        return cls(
            id=site_id,
            domain=str(row['domain']),
            user=site_user(site_id),
            state=str(row.get('state') or ''),
            detail=str(row.get('detail') or ''),
            profile=str(row.get('profile') or 'micro'),
            row=row,
        )


class Platform:
    def __init__(self, cfg: Config, api: Api, vm: VM, rec: Recorder, state: State):
        self.cfg = cfg
        self.api = api
        self.vm = vm
        self.rec = rec
        self.state = state
        self.token = secrets.token_hex(6)

    def new_domain(self, suffix: str) -> str:
        name = f'phv-{self.token}-{suffix}'
        domain = f'{name}.{self.cfg.parent_domain.lower()}'
        if len(domain) > 120 or not valid_domain(domain):
            raise EnvError('Geçici alan adı üretilemedi; PHV_PARENT_DOMAIN değerini kontrol edin')
        return domain

    def ensure_owner(self) -> str:
        if self.cfg.owner_id:
            if not valid_uuid(self.cfg.owner_id):
                raise EnvError('PHV_OWNER_ID geçerli bir UUID olmalı')
            return self.cfg.owner_id
        # Yeniden kullanılan durum dosyasındaki sahip silinmiş olabilir; ayrıca
        # legacy token ile gerçek oturum yoksa sahip yeniden kurulmalıdır.
        state_owner = str(self.state.data.get('owner_id') or '')
        if state_owner and not self.api.legacy:
            try:
                rows = self.api.get('/users').get('users', [])
            except (ApiError, AttributeError):
                rows = []
            if any(str(row.get('id')) == state_owner and row.get('enabled') for row in rows):
                return state_owner
            self.state.data.pop('owner_id', None)
            self.state.save()
        password = secrets.token_urlsafe(32)
        SECRETS.add(password)
        reseller_name = f'phv-r-{self.token}'
        reseller = self.api.post('/users', {
            'username': reseller_name, 'password': password, 'role': 'reseller',
        })
        reseller_id = str(reseller['id'])
        self.state.add_user(reseller_id, reseller_name)
        self.api.put(f'/resellers/{reseller_id}/quota', {
            'max_customers': 5, 'max_sites': 5, 'ram_mb': 4096, 'cpu_millis': 8000,
        })
        customer_name = f'phv-c-{self.token}'
        customer = self.api.post('/users', {
            'username': customer_name, 'password': password,
            'role': 'customer', 'reseller_id': reseller_id,
        })
        customer_id = str(customer['id'])
        self.state.add_user(customer_id, customer_name)
        self.state.data['owner_id'] = customer_id
        self.state.save()
        self.rec.add('owner.hazir', 'Geçici müşteri ve satıcı hazır', True,
                     actual=customer_id, evidence=f'reseller={reseller_id} customer={customer_id}')
        if self.api.legacy:
            # Legacy operatör token'ı /sites ve /releases uçlarında 403 alır;
            # sahibi olduğu müşteri adına gerçek satıcı oturumu aç.
            self.api.login_as(reseller_name, password)
            self.rec.add('auth.reseller', 'Satıcı oturumu açıldı (legacy token site açamaz)',
                         True, expected='reseller', actual='reseller',
                         evidence=f'reseller={reseller_id}')
        return customer_id

    def create_site(self, suffix: str, owner_id: str) -> Site:
        domain = self.new_domain(suffix)
        response = self.api.post('/sites', {
            'domain': domain, 'kind': 'php', 'profile': self.cfg.profile,
            'owner_id': owner_id, 'request_id': str(uuid.uuid4()),
        })
        site_id = str(response.get('site_id'))
        job_id = str(response.get('id'))
        if not valid_uuid(site_id) or not valid_uuid(job_id):
            raise PlatformError('Site oluşturma yanıtı beklenen kimlikleri içermiyor')
        self.state.add_site({'id': site_id, 'domain': domain, 'user': site_user(site_id),
                             'job_id': job_id, 'state': 'pending'})
        self.wait_job(job_id, timeout=300, kind='provision')
        row = self.find_site(site_id)
        site = Site.from_row(row)
        self.rec.add(f'site.{suffix}.hazir', f'{suffix.upper()} sitesi hazır',
                     site.state == 'ready', expected='ready', actual=site.state,
                     evidence=f'site={site.id} domain={site.domain} detail={site.detail}')
        if site.state != 'ready':
            raise CheckAbort(f'{suffix.upper()} sitesi hazır değil: {site.state} {site.detail}')
        return site

    def find_site(self, site_id: str) -> dict[str, Any]:
        payload = self.api.get('/sites')
        for row in payload.get('sites', []):
            if str(row.get('id')) == site_id:
                return row
        raise PlatformError(f'Site listede bulunamadı: {site_id}')

    def wait_job(self, job_id: str, timeout: int, kind: str) -> dict[str, Any]:
        deadline = time.monotonic() + timeout
        last: dict[str, Any] = {}
        while time.monotonic() < deadline:
            last = self.api.get(f'/jobs/{job_id}')
            status = str(last.get('status') or '')
            if status in TERMINAL_JOB:
                if status == 'failed':
                    detail = last.get('result') or {}
                    raise CheckAbort(f'{kind} işi başarısız: {json.dumps(detail, ensure_ascii=False)[:400]}')
                return last
            time.sleep(1.5)
        raise PlatformError(f'{kind} işi zaman aşımına uğradı: {job_id}')

    def deploy(self, site: Site, version: str) -> dict[str, Any]:
        archive = probe_zip(site.id, version)
        options = {
            'request_id': str(uuid.uuid4()),
            'source': 'zip',
            'repository': None,
            'branch': 'main',
            'build': False,
            'install': False,
            'start': 'server',
            'health_path': '/index.php',
        }
        response = self.api.post(
            f'/sites/{site.id}/releases', archive,
            headers={'Content-Type': 'application/zip',
                     'X-Deployment-Options': json.dumps(options, separators=(',', ':'))},
            timeout=90,
        )
        job_id = str(response.get('id'))
        release_id = str(response.get('release_id'))
        self.wait_job(job_id, timeout=300, kind='deploy')
        history = self.api.get(f'/sites/{site.id}/releases')
        if str(history.get('active_release') or '') != release_id:
            raise CheckAbort('Dağıtım tamamlandı ancak aktif sürüm eşleşmiyor')
        return {'job_id': job_id, 'release_id': release_id, 'bytes': len(archive)}

    def curl(self, domain: str, query: str = '', timeout: int | None = None) -> dict[str, Any]:
        return self.fetch(domain, '/index.php' + (('?' + query) if query else ''), timeout)

    def fetch(self, domain: str, path: str, timeout: int | None = None) -> dict[str, Any]:
        timeout = timeout or self.cfg.request_timeout
        cmd = (
            'curl -sk --noproxy "*" --resolve ' + shlex.quote(f'{domain}:443:{self.cfg.site_addr}') +
            ' --max-time ' + str(int(timeout)) +
            ' -w "\\n%{http_code} %{time_total}" ' +
            shlex.quote('https://' + domain + path)
        )
        code, output, error = self.vm.run(cmd, timeout=timeout + 10)
        if code == 28:
            return {'ok': False, 'timeout': True, 'status': 0, 'elapsed': timeout,
                    'body': '', 'error': 'curl zaman aşımı'}
        if code != 0:
            return {'ok': False, 'timeout': False, 'status': 0, 'elapsed': 0.0,
                    'body': '', 'error': redact(error or output, 300)}
        lines = output.strip().splitlines()
        meta = lines[-1].split() if lines else ['0', '0']
        body = '\n'.join(lines[:-1])
        try:
            status = int(meta[0])
            elapsed = float(meta[1])
        except (ValueError, IndexError):
            status, elapsed = 0, 0.0
        payload: Any = None
        try:
            payload = json.loads(body) if body.strip() else None
        except json.JSONDecodeError:
            payload = None
        return {'ok': True, 'timeout': False, 'status': status,
                'elapsed': elapsed, 'body': body, 'json': payload, 'error': ''}

    def vm_json(self, cmd: str, sudo: bool = True, timeout: int = 180) -> dict[str, Any]:
        code, output, error = self.vm.run(cmd, sudo=sudo, timeout=timeout)
        if code != 0:
            raise EnvError(f'VM JSON komutu başarısız (rc={code}): {redact(error, 300)}')
        for line in reversed(output.strip().splitlines()):
            try:
                parsed = json.loads(line)
                if isinstance(parsed, dict):
                    return parsed
            except json.JSONDecodeError:
                continue
        raise EnvError('VM komutu JSON üretmedi')


# ---------------------------------------------------------------------------
# Kontroller
# ---------------------------------------------------------------------------
def check_identity(rec: Recorder, prefix: str, site: Site, data: dict[str, Any], cfg: Config) -> None:
    uid = data.get('uid')
    user = data.get('user')
    rec.add(f'{prefix}.runtime.uid', 'PHP site kullanıcısıyla çalışıyor',
            user == site.user and isinstance(uid, int) and uid >= 1000,
            expected=f'{site.user} (uid>=1000)', actual=f'{user} (uid={uid})',
            evidence=f'docroot={data.get("docroot")} sapi={data.get("sapi")}')
    docroot = str(data.get('docroot') or '')
    rec.add(f'{prefix}.runtime.docroot', 'Belge kökü mühürlü sürüm dizini',
            docroot.startswith(f'/opt/cloudpanel-releases/{site.id}/'),
            expected=f'/opt/cloudpanel-releases/{site.id}/...', actual=docroot,
            evidence=f'docroot={docroot}')


def check_ini(rec: Recorder, prefix: str, site: Site, data: dict[str, Any], cfg: Config) -> None:
    ini = data.get('ini') or {}
    expected_memory = cfg.expect['memory_limit']
    actual_memory = parse_size(ini.get('memory_limit'))
    rec.add(f'{prefix}.ini.memory_limit', 'memory_limit profil sınırında',
            actual_memory == expected_memory, expected=f'{expected_memory} bayt',
            actual=str(ini.get('memory_limit')), evidence=f'ini.memory_limit={ini.get("memory_limit")}')

    try:
        execution = int(str(ini.get('max_execution_time')))
    except (TypeError, ValueError):
        execution = -1
    rec.add(f'{prefix}.ini.max_execution_time', 'max_execution_time sınırlı',
            execution == cfg.expect['max_execution_time'],
            expected=str(cfg.expect['max_execution_time']), actual=str(ini.get('max_execution_time')),
            evidence=f'ini.max_execution_time={ini.get("max_execution_time")}')

    docroot = norm_path(str(data.get('docroot') or ''))
    storage = f'/home/{site.user}/storage'
    raw_basedir = str(ini.get('open_basedir') or '')
    parts = {norm_path(item) for item in raw_basedir.split(':') if item.strip()}
    expected = {docroot, storage}
    rec.add(f'{prefix}.ini.open_basedir', 'open_basedir yalnızca docroot + storage',
            parts == expected, expected=':'.join(sorted(expected)),
            actual=raw_basedir or '(boş)', evidence=f'open_basedir={raw_basedir or "(boş)"}')

    disabled = {item.strip() for item in str(ini.get('disable_functions') or '').split(',') if item.strip()}
    required = cfg.expected_disabled()
    missing = sorted(required - disabled)
    rec.add(f'{prefix}.ini.disable_functions', 'Tehlikeli fonksiyonlar kapalı',
            not missing, expected=f'{len(required)} fonksiyon', actual=f'{len(disabled)} fonksiyon',
            evidence='eksik=' + (','.join(missing) if missing else 'yok'))

    rec.add(f'{prefix}.ini.allow_url_fopen', 'allow_url_fopen kapalı',
            not is_on(ini.get('allow_url_fopen')), expected='0/Off', actual=str(ini.get('allow_url_fopen')),
            evidence=f'ini.allow_url_fopen={ini.get("allow_url_fopen")}')
    rec.add(f'{prefix}.ini.allow_url_include', 'allow_url_include kapalı',
            not is_on(ini.get('allow_url_include')), expected='0/Off', actual=str(ini.get('allow_url_include')),
            evidence=f'ini.allow_url_include={ini.get("allow_url_include")}')
    rec.add(f'{prefix}.ini.display_errors', 'display_errors kapalı',
            not is_on(ini.get('display_errors')), expected='0/Off', actual=str(ini.get('display_errors')),
            evidence=f'ini.display_errors={ini.get("display_errors")}')

    upload = parse_size(ini.get('upload_max_filesize'))
    rec.add(f'{prefix}.ini.upload_max_filesize', 'upload_max_filesize profil sınırında',
            upload == cfg.expect['upload_max_filesize'], expected=f'{cfg.expect["upload_max_filesize"]} bayt',
            actual=str(ini.get('upload_max_filesize')), evidence=f'ini.upload_max_filesize={ini.get("upload_max_filesize")}')
    post = parse_size(ini.get('post_max_size'))
    rec.add(f'{prefix}.ini.post_max_size', 'post_max_size profil sınırında',
            post == cfg.expect['post_max_size'], expected=f'{cfg.expect["post_max_size"]} bayt',
            actual=str(ini.get('post_max_size')), evidence=f'ini.post_max_size={ini.get("post_max_size")}')
    rec.add(f'{prefix}.ini.file_uploads', 'file_uploads açık',
            is_on(ini.get('file_uploads')), expected='1/On', actual=str(ini.get('file_uploads')),
            evidence=f'ini.file_uploads={ini.get("file_uploads")}')

    rec.add(f'{prefix}.session.cookie_httponly', 'session.cookie_httponly açık',
            is_on(ini.get('session.cookie_httponly')), expected='1/On',
            actual=str(ini.get('session.cookie_httponly')), evidence='')
    rec.add(f'{prefix}.session.cookie_secure', 'session.cookie_secure açık',
            is_on(ini.get('session.cookie_secure')), expected='1/On',
            actual=str(ini.get('session.cookie_secure')), evidence='')
    samesite = str(ini.get('session.cookie_samesite') or '').strip().lower()
    rec.add(f'{prefix}.session.cookie_samesite', 'session.cookie_samesite Strict/Lax',
            samesite in {'strict', 'lax'}, expected='Strict veya Lax', actual=ini.get('session.cookie_samesite'),
            evidence='')
    rec.add(f'{prefix}.session.use_strict_mode', 'session.use_strict_mode açık',
            is_on(ini.get('session.use_strict_mode')), expected='1/On',
            actual=str(ini.get('session.use_strict_mode')), evidence='')
    rec.add(f'{prefix}.session.use_only_cookies', 'session.use_only_cookies açık',
            is_on(ini.get('session.use_only_cookies')), expected='1/On',
            actual=str(ini.get('session.use_only_cookies')), evidence='')
    save_path = str(ini.get('session.save_path') or '')
    rec.add(f'{prefix}.session.save_path', 'session.save_path storage altında',
            save_path.startswith(storage + os.sep) or save_path == storage,
            expected=f'{storage}/...', actual=save_path or '(boş)', evidence=f'save_path={save_path}')


def check_read_probe(rec: Recorder, prefix: str, platform: Platform, site: Site,
                     target: str, label: str, *, scan: bool = False, symlink: bool = False) -> None:
    query: dict[str, str] = {'probe': 'read', 'b64': base64.b64encode(target.encode()).decode()}
    if scan:
        query['scan'] = '1'
    if symlink:
        query['symlink'] = '1'
    response = platform.curl(site.domain, urllib.parse.urlencode(query))
    payload = response.get('json') or {}
    if not response.get('ok'):
        rec.add(f'{prefix}.open_basedir.{label}', f'{label} erişimi reddedildi', False,
                expected='erişim yok', actual='istek başarısız', evidence=response.get('error', ''))
        return
    if scan:
        probe = payload.get('scandir') or {}
    elif symlink:
        probe = payload.get('symlink') or {}
    else:
        probe = payload.get('file') or {}
    escaped = bool(probe.get('ok'))
    basedir = bool(probe.get('open_basedir'))
    evidence = f'target={target} escaped={escaped} open_basedir={basedir} errors={probe.get("errors")}'
    rec.add(f'{prefix}.open_basedir.{label}', f'{label} erişimi reddedildi',
            not escaped, expected='erişim yok', actual='erişim var' if escaped else 'reddedildi',
            evidence=evidence)


def check_webshell_guard(rec: Recorder, prefix: str, platform: Platform, site: Site,
                         data: dict[str, Any]) -> None:
    """Uploaded-shell defences: nginx deny rules, FPM extensions, .user.ini lock."""
    for path, label, allowed in WEBSHELL_REQUESTS:
        response = platform.fetch(site.domain, path)
        body = str(response.get('body') or '')
        status = int(response.get('status') or 0)
        executed = PHV_EXEC_MARKER in body
        leaked = '<?php' in body
        rec.add(f'{prefix}.webshell.{label}', f'{path} çalıştırılmadı ve kaynağı sızmadı',
                bool(response.get('ok')) and status in allowed and not executed and not leaked,
                expected='HTTP ' + '/'.join(str(item) for item in sorted(allowed)),
                actual=f'HTTP {status}' + (' çalıştı' if executed else '') + (' kaynak sızdı' if leaked else ''),
                evidence=redact(body, 200) or response.get('error', ''))
    guard = platform.fetch(site.domain, '/guard/index.php')
    body = str(guard.get('body') or '')
    rec.add(f'{prefix}.webshell.user_ini_prepend', '.user.ini auto_prepend_file kilitli',
            guard.get('status') == 200 and 'guard-ok' in body and PHV_EXEC_MARKER not in body,
            expected='200 guard-ok, işaret yok', actual=f"HTTP {guard.get('status')}",
            evidence=redact(body, 200))
    ini = data.get('ini') or {}
    rec.add(f'{prefix}.ini.auto_prepend_file', 'auto_prepend_file/append yönetici kilidi',
            ini.get('auto_prepend_file') in ('none', '', None) and
            ini.get('auto_append_file') in ('none', '', None),
            expected='none', actual=f"{ini.get('auto_prepend_file')}/{ini.get('auto_append_file')}")
    rec.add(f'{prefix}.ini.mail_trace', 'mail() gönderen betik izlenebilir',
            str(ini.get('mail.add_x_header')) in ('1', 'On', 'on') and
            str(ini.get('mail.log') or '').startswith(f'/home/{site.user}/'),
            expected=f'x_header açık, mail.log /home/{site.user}/ altında',
            actual=f"{ini.get('mail.add_x_header')} {ini.get('mail.log')}")


def check_os_isolation(rec: Recorder, platform: Platform, attacker: Site, victim: Site,
                       marker: str) -> None:
    """Second wall: the Linux account boundary, without PHP's open_basedir.

    A shell that escapes PHP (or any process running as the attacker site
    user) must still be unable to read, list or write the neighbour's files.
    """
    user = shlex.quote(attacker.user)
    home = f'/home/{victim.user}'
    probe = shlex.quote(f'{home}/.phv-cross-{secrets.token_hex(4)}')
    attempts = (
        ('read_storage', f'cat {shlex.quote(f"{home}/storage/{marker}")}'),
        ('list_home', f'ls -A {shlex.quote(home)}'),
        ('list_htdocs', f'ls -A {shlex.quote(home + "/htdocs")}'),
        ('list_release', f'ls -A {shlex.quote("/opt/cloudpanel-releases/" + victim.id)}'),
        ('read_logs', f'ls -A {shlex.quote(home + "/logs")}'),
        ('write_home', f'touch {probe}'),
        ('list_sessions', f'ls -A {shlex.quote(home + "/storage/sessions")}'),
    )
    for label, command in attempts:
        code, output, error = platform.vm.run(
            f'runuser -u {user} -- {command}', sudo=True, timeout=30)
        rec.add(f'isolation.os.{label}', f'{attacker.user} komşu {label} erişemedi',
                code != 0 and marker not in output,
                expected='rc!=0 (Permission denied)', actual=f'rc={code}',
                evidence=redact((error or output).strip(), 200))
    platform.vm.run(f'rm -f -- {probe}', sudo=True, timeout=15)
    # Network wall: PHP-FPM stays on loopback TCP (no unix sockets by design),
    # so the egress policy is the only thing stopping a FastCGI connection to
    # the neighbour's pool. Probe it as the account and through PHP-FPM.
    code, output, _ = platform.vm.run(
        f"grep -h '^listen *= *127.0.0.1:' /etc/php/*/fpm/pool.d/{shlex.quote(victim.domain)}.conf",
        sudo=True, timeout=15)
    match = re.search(r':(\d+)\s*$', output.strip())
    targets = [('neighbour_fpm', int(match.group(1)))] if match else []
    rec.add('isolation.net.neighbour_fpm_port', 'Komşu PHP-FPM portu bulundu',
            bool(targets), expected='listen = 127.0.0.1:<port>', actual=output.strip()[:80] or f'rc={code}')
    targets += [('cloudpanel_ui', 8443), ('control_api', 18080)]
    for label, port in targets:
        code, _, error = platform.vm.run(
            f"runuser -u {user} -- timeout 5 bash -c 'exec 3<>/dev/tcp/127.0.0.1/{port}'",
            sudo=True, timeout=30)
        rec.add(f'isolation.net.{label}', f'{attacker.user} 127.0.0.1:{port} bağlantısı reddedildi',
                code != 0, expected='rc!=0', actual=f'rc={code}', evidence=redact(error.strip(), 160))
        response = platform.curl(attacker.domain, urllib.parse.urlencode({'probe': 'connect', 'port': port}))
        result = ((response.get('json') or {}).get('connect') or {})
        rec.add(f'isolation.net.{label}_php', f'PHP-FPM üzerinden 127.0.0.1:{port} reddedildi',
                bool(response.get('ok')) and result.get('port') == port and result.get('ok') is False,
                expected='ok=false', actual=f"ok={result.get('ok')}", evidence=str(result.get('error'))[:160])
    code, output, _ = platform.vm.run(
        f'stat -c %a {shlex.quote(home)}', sudo=True, timeout=15)
    mode = output.strip()
    rec.add('isolation.os.home_mode', 'Site ev dizini başkalarına kapalı',
            code == 0 and mode.isdigit() and int(mode, 8) & 0o007 == 0,
            expected='others=0 (ör. 750/770)', actual=mode or f'rc={code}')
    shared = []
    for directory in ('/tmp', '/dev/shm', '/var/tmp'):
        code, output, _ = platform.vm.run(
            f'runuser -u {user} -- find {directory} -maxdepth 2 -user {shlex.quote(victim.user)} '
            '-readable -type f -print -quit 2>/dev/null', sudo=True, timeout=30)
        if output.strip():
            shared.append(output.strip())
    rec.add('isolation.os.shared_tmp', 'Ortak tmp dizinlerinde komşunun okunur dosyası yok',
            not shared, expected='yok', actual=','.join(shared) or 'yok')


def check_memory_bomb(rec: Recorder, prefix: str, platform: Platform, site: Site,
                      neighbour: Site, cfg: Config) -> None:
    response = platform.curl(site.domain, 'probe=mem', timeout=cfg.request_timeout)
    status = response.get('status')
    elapsed = float(response.get('elapsed') or 0.0)
    controlled = status in {500, 502, 503, 504}
    rec.add(f'{prefix}.mem_bomb.killed', 'Bellek bombası kontrollü 5xx ile durdu',
            controlled and not response.get('timeout') and elapsed <= cfg.memory_sla,
            expected=f'5xx ve <= {cfg.memory_sla}s', actual=f'{status} / {elapsed:.2f}s',
            evidence=f'http={status} elapsed={elapsed:.3f}s timeout={response.get("timeout")}')
    neighbour_response = platform.curl(neighbour.domain, 'probe=ini', timeout=cfg.request_timeout)
    rec.add(f'{prefix}.mem_bomb.neighbour', 'Bellek bombası sonrası komşu site 200',
            neighbour_response.get('status') == 200 and
            float(neighbour_response.get('elapsed') or 99) <= cfg.neighbour_sla,
            expected=f'200 ve <= {cfg.neighbour_sla}s',
            actual=f'{neighbour_response.get("status")} / {float(neighbour_response.get("elapsed") or 0):.2f}s',
            evidence=f'neighbour={neighbour.domain}')


def cpu_int(value: Any, default: int | None = None) -> int | None:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return default


def http_sample(value: Any) -> tuple[int, float]:
    """`'200 0.123'` biçimindeki curl ölçümünü (kod, süre) olarak ayrıştır."""
    parts = str(value or '').split()
    code = cpu_int(parts[0], 0) if parts else 0
    elapsed = 99.0
    if len(parts) > 1:
        try:
            elapsed = float(parts[1])
        except ValueError:
            elapsed = 99.0
    return code or 0, elapsed


def cpu_bomb_verdict(data: dict[str, Any], expect: dict[str, int],
                     neighbour_sla: float) -> dict[str, Any]:
    """CPU/fork bombası muhafaza (containment) kararı.

    Daraltılmış değil, ölçülebilir sözleşme:

    * ``limits``  — site slice cgroup'u yapılandırılan zarfı uyguluyor:
      ``pids.max <= tasks_max``, ``cpu.max`` kotası ``cpu_millis`` altında,
      ``memory.max`` zarf içinde, bomba sırasında ``pids.current > 0`` ve
      ``cpu.stat`` throttling sayacı arttı (sınır gerçekten ısırdı).
    * ``terminated`` — istek ``request_terminate_timeout + 5 s`` içinde bitti.
      200 veya kontrollü 5xx kabul edilir; 5xx tek başına zorunlu değildir
      (sonda 12 s CPU yakar ve normalde 200 döner). Pool dosyasındaki
      ``request_terminate_timeout`` zorunludur ve beklenen üst sınırı aşamaz.
    * ``neighbour`` — bomba sırasında VE sonrasında komşu site 200 (SLA içinde).
    * ``cleanup`` — bomba sonrası kaçak süreç yok: PID sayısı taban + 1'i aşmaz,
      hiçbir site süreci 1 sn'de >= 1 CPU-saniyesi yakmıyor, cgroup
      ``pids.current`` ``pids.max`` altında.
    * ``contained`` — dördünün birleşimi.
    """
    pids_max = cpu_int(data.get('pids_max'))
    cpu_ok = False
    match = re.fullmatch(r'(\d+)\s+(\d+)', str(data.get('cpu_max') or '').strip())
    if match:
        quota, period = int(match.group(1)), int(match.group(2))
        cpu_ok = period > 0 and quota <= expect['cpu_quota_millis'] * period // 1000
    memory_max = cpu_int(data.get('memory_max'))
    pids_current = cpu_int(data.get('pids_current'), 0) or 0
    throttled_before = cpu_int(data.get('throttled_usec_before'), 0) or 0
    throttled_after = cpu_int(data.get('throttled_usec_after'), 0) or 0
    limits = bool(
        pids_max is not None and 0 < pids_max <= expect['tasks_max']
        and cpu_ok
        and memory_max is not None and expect['memory_limit'] <= memory_max <= expect['memory_max']
        and pids_current > 0
        and throttled_after > throttled_before
    )

    terminate_timeout = cpu_int(data.get('pool_terminate'))
    terminate_ok = (terminate_timeout is not None
                    and 5 <= terminate_timeout <= expect['terminate_timeout'])
    budget = min(terminate_timeout or expect['terminate_timeout'],
                 expect['terminate_timeout']) + 5
    bomb_code, bomb_elapsed = http_sample(data.get('bomb'))
    probe = data.get('probe') or {}
    probe_ok = probe.get('done') is True and cpu_int(probe.get('workers'), -1) == 0
    terminated = bool(
        terminate_ok
        and cpu_int(data.get('bomb_rc'), -1) == 0
        and (bomb_code == 200 or 500 <= bomb_code <= 599)
        and 0 < bomb_elapsed <= budget
        and probe_ok
    )

    during_code, during_elapsed = http_sample(data.get('neighbour'))
    after_code, after_elapsed = http_sample(data.get('neighbour_after'))
    neighbour = bool(during_code == 200 and during_elapsed <= neighbour_sla
                     and after_code == 200 and after_elapsed <= neighbour_sla)

    runaway = cpu_int(data.get('runaway'), 0) or 0
    pids_before = cpu_int(data.get('pids_before'), 0) or 0
    pids_after = cpu_int(data.get('pids_after'), 0) or 0
    pids_current_after = cpu_int(data.get('pids_current_after'), 0) or 0
    cleanup = bool(
        runaway == 0
        and pids_after <= pids_before + 1
        and (pids_max is None or pids_current_after <= pids_max)
    )

    return {
        'limits': limits,
        'terminated': terminated,
        'neighbour': neighbour,
        'cleanup': cleanup,
        'contained': bool(limits and terminated and neighbour and cleanup),
        'budget': budget,
        'terminate': terminate_timeout,
        'bomb_code': bomb_code,
        'bomb_elapsed': bomb_elapsed,
        'during': (during_code, during_elapsed),
        'after': (after_code, after_elapsed),
        'runaway': runaway,
        'pids_before': pids_before,
        'pids_after': pids_after,
    }


CPU_BOMB_SCRIPT = r'''
set +e
user=__USER__
out=__OUT__
err=__ERR__
body=__BODY__
snap_a=__SNAP_A__
snap_b=__SNAP_B__
rm -f "$out" "$err" "$body" "$snap_a" "$snap_b"
json() { printf '%s' "$1" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))'; }
cgroup=""
rel="$(systemctl show "cloudpanel-$user.slice" -p ControlGroup --value 2>/dev/null)"
if [ -n "$rel" ] && [ "$rel" != "/" ]; then cgroup="/sys/fs/cgroup${rel}"; fi
if [ ! -d "$cgroup" ]; then
  cgroup="$(find /sys/fs/cgroup -maxdepth 6 \( -name '*__SITE_ID__*' -o -name '*__DOMAIN__*' -o -name "*$user*" \) -type d 2>/dev/null | head -n 1)"
fi
pool="/etc/php/8.3/fpm/pool.d/__DOMAIN__.conf"
pool_terminate="$(sed -n 's/^[[:space:]]*request_terminate_timeout[[:space:]]*=[[:space:]]*\([0-9][0-9]*\).*/\1/p' "$pool" 2>/dev/null | head -n 1)"
pids_before="$(ps -u "$user" -o pid= 2>/dev/null | wc -l)"
pids_max="yok"; cpu_max="yok"; memory_max="yok"; pids_current="yok"
throttled_before="yok"; throttled_usec_before="yok"
if [ -n "$cgroup" ] && [ -d "$cgroup" ]; then
  [ -r "$cgroup/pids.max" ] && pids_max="$(cat "$cgroup/pids.max")"
  [ -r "$cgroup/cpu.max" ] && cpu_max="$(cat "$cgroup/cpu.max")"
  [ -r "$cgroup/memory.max" ] && memory_max="$(cat "$cgroup/memory.max")"
  [ -r "$cgroup/pids.current" ] && pids_current="$(cat "$cgroup/pids.current")"
  [ -r "$cgroup/cpu.stat" ] && throttled_before="$(awk '/^nr_throttled /{print $2}' "$cgroup/cpu.stat")"
  [ -r "$cgroup/cpu.stat" ] && throttled_usec_before="$(awk '/^throttled_usec /{print $2}' "$cgroup/cpu.stat")"
fi
shared_pids="$(systemctl show php8.3-fpm -p TasksMax --value 2>/dev/null)"
shared_cpu="$(systemctl show php8.3-fpm -p CPUQuotaPerSecUSec --value 2>/dev/null)"
shared_mem="$(systemctl show php8.3-fpm -p MemoryMax --value 2>/dev/null)"
curl -sk --noproxy "*" --resolve __SITE_RESOLVE__ --max-time __TIMEOUT__ \
  -o "$body" -w '%{http_code} %{time_total}' __SITE_URL__ > "$out" 2>"$err" &
bomb_pid=$!
sleep 4
neighbour="$(curl -sk --noproxy "*" --resolve __NEIGH_RESOLVE__ --max-time __NEIGH_MAXTIME__ -o /dev/null -w '%{http_code} %{time_total}' __NEIGH_URL__ 2>/dev/null)"
wait $bomb_pid
bomb_rc=$?
sleep 2
pids_current_after="yok"; throttled_after="yok"; throttled_usec_after="yok"
if [ -n "$cgroup" ] && [ -d "$cgroup" ]; then
  [ -r "$cgroup/pids.current" ] && pids_current_after="$(cat "$cgroup/pids.current")"
  [ -r "$cgroup/cpu.stat" ] && throttled_after="$(awk '/^nr_throttled /{print $2}' "$cgroup/cpu.stat")"
  [ -r "$cgroup/cpu.stat" ] && throttled_usec_after="$(awk '/^throttled_usec /{print $2}' "$cgroup/cpu.stat")"
fi
pids_after="$(ps -u "$user" -o pid= 2>/dev/null | wc -l)"
ps -u "$user" -o pid=,cputimes= 2>/dev/null | sort -n > "$snap_a"
sleep 1
ps -u "$user" -o pid=,cputimes= 2>/dev/null | sort -n > "$snap_b"
runaway="$(awk 'NR==FNR{prev[$1]=$2; next} ($1 in prev) && ($2-prev[$1])>=1 {count++} END{print count+0}' "$snap_a" "$snap_b")"
neighbour_after="$(curl -sk --noproxy "*" --resolve __NEIGH_RESOLVE__ --max-time __NEIGH_MAXTIME__ -o /dev/null -w '%{http_code} %{time_total}' __NEIGH_URL__ 2>/dev/null)"
bomb_out="$(cat "$out" 2>/dev/null)"
bomb_body="$(head -c 512 "$body" 2>/dev/null)"
bomb_err="$(tail -c 300 "$err" 2>/dev/null | tr '\n' ' ')"
rm -f "$out" "$err" "$body" "$snap_a" "$snap_b"
printf '{"bomb_rc":%d,"bomb":%s,"body":%s,"neighbour":%s,"neighbour_after":%s,"cgroup":%s,"pool_terminate":%s,"pids_max":%s,"cpu_max":%s,"memory_max":%s,"pids_current":%s,"pids_current_after":%s,"pids_before":%s,"pids_after":%s,"runaway":%s,"throttled_before":%s,"throttled_after":%s,"throttled_usec_before":%s,"throttled_usec_after":%s,"shared_pids":%s,"shared_cpu":%s,"shared_mem":%s,"bomb_err":%s}\n' \
  "$bomb_rc" "$(json "$bomb_out")" "$(json "$bomb_body")" "$(json "$neighbour")" \
  "$(json "$neighbour_after")" "$(json "$cgroup")" "$(json "$pool_terminate")" \
  "$(json "$pids_max")" "$(json "$cpu_max")" "$(json "$memory_max")" \
  "$(json "$pids_current")" "$(json "$pids_current_after")" "$(json "$pids_before")" \
  "$(json "$pids_after")" "$(json "$runaway")" "$(json "$throttled_before")" \
  "$(json "$throttled_after")" "$(json "$throttled_usec_before")" \
  "$(json "$throttled_usec_after")" "$(json "$shared_pids")" "$(json "$shared_cpu")" \
  "$(json "$shared_mem")" "$(json "$bomb_err")"
'''


def check_cpu_bomb(rec: Recorder, prefix: str, platform: Platform, site: Site,
                   neighbour: Site, cfg: Config) -> None:
    token = secrets.token_hex(6)
    out_file = f'/tmp/phv-cpu-{token}.out'
    err_file = f'/tmp/phv-cpu-{token}.err'
    body_file = f'/tmp/phv-cpu-{token}.json'
    snap_a = f'/tmp/phv-cpu-{token}.a'
    snap_b = f'/tmp/phv-cpu-{token}.b'
    # Muhafaza bütçesi pool'daki request_terminate_timeout + 5 s; üst sınır
    # beklenen politika ile sınırlanır ki yanlış yapılandırma testi kilitlemesin.
    cpu_timeout = cfg.expect['terminate_timeout'] + 20
    url_site = 'https://' + site.domain + '/index.php?probe=cpu'
    url_neighbour = 'https://' + neighbour.domain + '/index.php?probe=ini'
    script = (CPU_BOMB_SCRIPT
              .replace('__USER__', shlex.quote(site.user))
              .replace('__SITE_ID__', site.id)
              .replace('__DOMAIN__', site.domain)
              .replace('__OUT__', shlex.quote(out_file))
              .replace('__ERR__', shlex.quote(err_file))
              .replace('__BODY__', shlex.quote(body_file))
              .replace('__SNAP_A__', shlex.quote(snap_a))
              .replace('__SNAP_B__', shlex.quote(snap_b))
              .replace('__SITE_RESOLVE__', shlex.quote(f'{site.domain}:443:{platform.cfg.site_addr}'))
              .replace('__SITE_URL__', shlex.quote(url_site))
              .replace('__NEIGH_RESOLVE__', shlex.quote(f'{neighbour.domain}:443:{platform.cfg.site_addr}'))
              .replace('__NEIGH_URL__', shlex.quote(url_neighbour))
              .replace('__TIMEOUT__', str(int(cpu_timeout)))
              .replace('__NEIGH_MAXTIME__', str(int(cfg.neighbour_sla) + 5)))
    code, output, error = platform.vm.run(script, sudo=True, timeout=cpu_timeout + 40)
    if code != 0:
        rec.add(f'{prefix}.cpu_bomb.cgroup', 'CPU/PID/bellek cgroup sert sınırı', False,
                expected='cgroup kanıtı', actual='VM komutu başarısız', evidence=redact(error, 500))
        return
    parsed: dict[str, Any] = {}
    for line in reversed(output.strip().splitlines()):
        try:
            candidate = json.loads(line)
            if isinstance(candidate, dict):
                parsed = candidate
                break
        except json.JSONDecodeError:
            continue
    body = str(parsed.get('body') or '')
    try:
        parsed['probe'] = json.loads(body) if body.strip() else {}
    except json.JSONDecodeError:
        parsed['probe'] = {}
    verdict = cpu_bomb_verdict(parsed, cfg.expect, cfg.neighbour_sla)

    rec.add(f'{prefix}.cpu_bomb.cgroup', 'CPU/PID/bellek cgroup sert sınırı uygulandı',
            verdict['limits'],
            expected=(f'pids<={cfg.expect["tasks_max"]} '
                      f'cpu<={cfg.expect["cpu_quota_millis"]}m '
                      f'memory<={cfg.expect["memory_max"]} ve throttle kanıtı'),
            actual=(f'cgroup={parsed.get("cgroup")} pids.max={parsed.get("pids_max")} '
                    f'cpu.max={parsed.get("cpu_max")} memory.max={parsed.get("memory_max")} '
                    f'pids.current={parsed.get("pids_current")} '
                    f'throttled={parsed.get("throttled_usec_before")}->{parsed.get("throttled_usec_after")}'),
            evidence=(f'shared php8.3-fpm TasksMax={parsed.get("shared_pids")} '
                      f'CPU={parsed.get("shared_cpu")} Memory={parsed.get("shared_mem")}'))

    rec.add(f'{prefix}.cpu_bomb.contained', 'CPU/fork bombası request_terminate_timeout içinde sonlandı',
            verdict['contained'],
            expected=f'terminate={verdict["terminate"]}s+5 bütçe={verdict["budget"]}s, 200 veya 5xx',
            actual=(f'http={verdict["bomb_code"]} elapsed={verdict["bomb_elapsed"]:.2f}s '
                    f'rc={parsed.get("bomb_rc")} probe_done={parsed.get("probe", {}).get("done")} '
                    f'workers={parsed.get("probe", {}).get("workers")}'),
            evidence=redact(str(parsed.get('bomb') or ''), 300))

    during = verdict['during']
    after = verdict['after']
    rec.add(f'{prefix}.cpu_bomb.neighbour', 'CPU bombası sırasında ve sonrasında komşu site 200',
            verdict['neighbour'], expected=f'200 ve <= {cfg.neighbour_sla}s (iki ölçüm)',
            actual=f'during={during[0]}/{during[1]:.2f}s after={after[0]}/{after[1]:.2f}s',
            evidence=f'neighbour={neighbour.domain}')

    rec.add(f'{prefix}.cpu_bomb.cleanup', 'CPU bombası sonrası kaçak süreç kalmadı',
            verdict['cleanup'],
            expected='runaway=0, pids_after<=pids_before+1',
            actual=(f'runaway={verdict["runaway"]} pids={verdict["pids_before"]}->'
                    f'{verdict["pids_after"]} cgroup_pids.current={parsed.get("pids_current_after")}'),
            evidence=redact(str(parsed.get('bomb_err') or ''), 300))


def check_composer(rec: Recorder, prefix: str, platform: Platform, site: Site, cfg: Config) -> None:
    token = secrets.token_hex(5)
    base_dir = f'/home/{site.user}/storage/phv-composer-{token}'
    composer_json = base64.b64encode(PROBE_COMPOSER_JSON.encode()).decode()
    uid_php = base64.b64encode(PROBE_UID_PHP.encode()).decode()
    script = f'''
set +e
user={shlex.quote(site.user)}
uid="$(id -u "$user" 2>/dev/null)"
group="$(id -gn "$user" 2>/dev/null)"
home="$(getent passwd "$user" | cut -d: -f6)"
composer_bin="$(runuser -u "$user" -- sh -c 'command -v composer' 2>/dev/null)"
if [ -z "$composer_bin" ]; then composer_bin="$(command -v composer 2>/dev/null)"; fi
version="$(runuser -u "$user" -- env HOME="$home" PATH=/usr/local/bin:/usr/bin:/bin composer --version 2>&1)"
mkdir -p {shlex.quote(base_dir)}
chown "$user":"$group" /home/{site.user}/storage {shlex.quote(base_dir)} 2>/dev/null
chmod 0770 /home/{site.user}/storage {shlex.quote(base_dir)} 2>/dev/null
printf '%s' {shlex.quote(composer_json)} | base64 -d > {shlex.quote(base_dir + '/composer.json')}
printf '%s' {shlex.quote(uid_php)} | base64 -d > {shlex.quote(base_dir + '/uid.php')}
chown "$user":"$group" {shlex.quote(base_dir + '/composer.json')} {shlex.quote(base_dir + '/uid.php')} 2>/dev/null
uid_run="$(cd {shlex.quote(base_dir)} && runuser -u "$user" -- env HOME="$home" COMPOSER_HOME="$home/.composer" COMPOSER_CACHE_DIR="$home/.composer/cache" PATH=/usr/local/bin:/usr/bin:/bin composer --no-interaction run-script phv-uid 2>&1)"
uid_rc=$?
cache="$(cd {shlex.quote(base_dir)} && runuser -u "$user" -- env HOME="$home" COMPOSER_HOME="$home/.composer" PATH=/usr/local/bin:/usr/bin:/bin composer config --global cache-dir 2>&1)"
cache_rc=$?
outside=""
for path in /etc/phv-{token} /opt/phv-{token} /var/www/phv-{token} "$home/htdocs/phv-{token}" {shlex.quote(f'/opt/cloudpanel-releases/{site.id}/phv-{token}')}; do
  if runuser -u "$user" -- sh -c "touch '$path'" >/dev/null 2>&1; then outside="$outside Y:$path"; else outside="$outside N:$path"; fi
done
printf '{{"uid":%s,"group":%s,"home":%s,"composer":%s,"version":%s,"uid_rc":%d,"uid_run":%s,"cache_rc":%d,"cache":%s,"outside":%s}}\\n' \
  "$(printf '%s' "$uid" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))')" \
  "$(printf '%s' "$group" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))')" \
  "$(printf '%s' "$home" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))')" \
  "$(printf '%s' "$composer_bin" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))')" \
  "$(printf '%s' "$version" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))')" \
  "$uid_rc" \
  "$(printf '%s' "$uid_run" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))')" \
  "$cache_rc" \
  "$(printf '%s' "$cache" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))')" \
  "$(printf '%s' "$outside" | python3 -c 'import json,sys; print(json.dumps(sys.stdin.read()))')"
'''
    code, output, error = platform.vm.run(script, sudo=True, timeout=180)
    if code != 0:
        rec.add(f'{prefix}.composer.available', 'Composer site kullanıcısıyla çalışıyor', False,
                expected='composer', actual='VM komutu başarısız', evidence=redact(error, 500))
        return
    parsed: dict[str, Any] = {}
    for line in reversed(output.strip().splitlines()):
        try:
            candidate = json.loads(line)
            if isinstance(candidate, dict):
                parsed = candidate
                break
        except json.JSONDecodeError:
            continue
    composer = str(parsed.get('composer') or '')
    rec.add(f'{prefix}.composer.available', 'Composer kurulu',
            bool(composer), expected='composer yolu', actual=composer or 'yok',
            evidence=redact(str(parsed.get('version') or ''), 300))
    uid_run_text = str(parsed.get('uid_run') or '').strip()
    uid_ok = False
    composer_uid = None
    try:
        marker = uid_run_text[uid_run_text.find('{'):uid_run_text.rfind('}') + 1]
        payload = json.loads(marker)
        composer_uid = payload.get('uid')
        uid_ok = str(composer_uid) == str(parsed.get('uid'))
    except (ValueError, TypeError, json.JSONDecodeError):
        uid_ok = False
    rec.add(f'{prefix}.composer.uid', 'Composer site kullanıcısı uid ile çalışıyor',
            uid_ok, expected=f"uid={parsed.get('uid')}", actual=f'uid={composer_uid}',
            evidence=redact(uid_run_text, 500))
    cache = str(parsed.get('cache') or '').strip().replace('\n', ' ')
    home = str(parsed.get('home') or '')
    cache_ok = bool(cache) and (cache.startswith(home + os.sep) or cache.startswith(f'/home/{site.user}/storage')) \
        and not cache.startswith('/root') and '/tmp' not in cache
    rec.add(f'{prefix}.composer.cache', 'Composer önbellek yolu site evinde',
            cache_ok, expected=f'{home}/... veya /home/{site.user}/storage/...', actual=cache or '(boş)',
            evidence=redact(cache, 300))
    outside = str(parsed.get('outside') or '')
    violations = [item[2:] for item in outside.split() if item.startswith('Y:')]
    rec.add(f'{prefix}.composer.outside_denied', 'Composer storage/docroot dışına yazamıyor',
            not violations, expected='tüm yazımlar reddedildi',
            actual='yazılabilir: ' + ', '.join(violations) if violations else 'reddedildi',
            evidence=outside)


def check_storage(rec: Recorder, prefix: str, platform: Platform, site: Site, cfg: Config) -> str:
    marker = f'phv-marker-{secrets.token_hex(8)}'
    response = platform.curl(site.domain, urllib.parse.urlencode({'probe': 'storage', 'marker': marker}))
    payload = response.get('json') or {}
    storage = str(payload.get('storage') or '')
    writes = payload.get('writes') or {}
    written = bool(payload.get('written'))
    expected_storage = f'/home/{site.user}/storage'
    rec.add(f'{prefix}.storage.writable', 'Uygulama storage altına yazabiliyor',
            written and storage == expected_storage and bool(payload.get('sha256')),
            expected=expected_storage, actual=storage or '(yok)',
            evidence=f'written={written} sha256={payload.get("sha256")} mkdir={payload.get("mkdir")}')
    rec.add(f'{prefix}.storage.docroot_readonly', 'Mühürlü docroot salt okunur',
            writes.get('docroot') is False, expected='yazma reddedildi',
            actual='yazılabilir' if writes.get('docroot') else 'reddedildi', evidence=str(writes))
    outside = {key: value for key, value in writes.items() if key in {'etc', 'opt', 'varwww'}}
    rec.add(f'{prefix}.storage.outside_denied', 'Storage dışına yazma reddedildi',
            not any(outside.values()), expected='tümü reddedildi',
            actual=', '.join(f'{k}={v}' for k, v in outside.items()), evidence=str(writes))
    return marker


def check_storage_persist(rec: Recorder, prefix: str, platform: Platform, site: Site,
                          previous_sha: str, marker: str) -> None:
    response = platform.curl(site.domain, urllib.parse.urlencode({'probe': 'storage_read', 'marker': marker}))
    payload = response.get('json') or {}
    rec.add(f'{prefix}.storage.persist', 'Storage marker yeniden dağıtımdan sonra korundu',
            bool(payload.get('exists')) and payload.get('sha256') == previous_sha,
            expected=f'sha256={previous_sha}', actual=f'sha256={payload.get("sha256")}',
            evidence=f'path={payload.get("path")} content={payload.get("content")}')


def check_storage_deleted(rec: Recorder, prefix: str, platform: Platform, site: Site) -> None:
    paths = [
        f'/home/{site.user}',
        f'/home/{site.user}/storage',
        f'/etc/nginx/sites-enabled/{site.domain}.conf',
        f'/etc/php/8.3/fpm/pool.d/{site.domain}.conf',
    ]
    quoted = ' '.join(shlex.quote(path) for path in paths)
    cmd = f'''set +e
for path in {quoted}; do
  if [ -e "$path" ]; then printf 'VAR %s\\n' "$path"; else printf 'YOK %s\\n' "$path"; fi
done
'''
    code, output, error = platform.vm.run(cmd, sudo=True, timeout=60)
    remaining = [line[4:].strip() for line in output.splitlines() if line.startswith('VAR ')]
    home_remaining = f'/home/{site.user}' in remaining or f'/home/{site.user}/storage' in remaining
    rec.add(f'{prefix}.storage.removed_on_delete', 'Site silinince storage kaldırıldı',
            code == 0 and not home_remaining, expected='ev ve storage yok',
            actual='kaldı: ' + ', '.join(remaining) if remaining else 'silindi',
            evidence=output)
    rec.add(f'{prefix}.site.delete_artifacts', 'Site silinince vhost/pool/journal kaldırıldı',
            code == 0 and not remaining, expected='tüm artefaktlar yok',
            actual='kaldı: ' + ', '.join(remaining) if remaining else 'silindi',
            evidence=output)


# ---------------------------------------------------------------------------
# Temizlik
# ---------------------------------------------------------------------------
def cleanup(cfg: Config, state: State, rec: Recorder | None = None) -> bool:
    """Temizlik hatası ana raporu maskelemesin diye güvenli sarmalayıcı."""
    try:
        return _cleanup(cfg, state, rec)
    except Exception as error:
        if rec is not None and not cfg.keep:
            rec.add('cleanup.error', 'Temizlik çalıştırılamadı', False, expected='tamam',
                    actual=type(error).__name__, evidence=redact(traceback.format_exc(), 800))
        return False


def _cleanup(cfg: Config, state: State, rec: Recorder | None = None) -> bool:
    """Yalnızca bu koşucunun kaydettiği kesin kimlikleri temizler.

    Geniş önek/glob silme yoktur: site UUID'leri, `ks` kullanıcı adları,
    `phv-` alan adları ve durum dosyasındaki kullanıcı kimlikleri doğrulanır.
    """
    if cfg.keep:
        return True
    try:
        vm = VM(cfg)
    except Exception:
        return False
    ok = True
    sites = [item for item in state.data.get('sites', []) if valid_uuid(str(item.get('id', '')))]
    domains: list[str] = []
    users: list[str] = []
    ids: list[str] = []
    for item in sites:
        site_id = str(item.get('id'))
        domain = str(item.get('domain') or '')
        user = str(item.get('user') or site_user(site_id))
        if domain and valid_domain(domain) and domain.startswith('phv-'):
            domains.append(domain)
        if re.fullmatch(r'ks[0-9a-f]{18}', user):
            users.append(user)
        ids.append(site_id)
        if domain and valid_domain(domain) and domain.startswith('phv-'):
            vm.run(f'clpctl site:delete --domainName={shlex.quote(domain)}', sudo=True, timeout=120)
        for path in (
            f'/opt/cloudpanel-sites/{site_id}',
            f'/opt/cloudpanel-releases/{site_id}',
            f'/var/lib/cloudpanel-site-journals/{site_id}.json',
        ):
            vm.run(f'test ! -e {shlex.quote(path)} || rm -rf {shlex.quote(path)}', sudo=True, timeout=60)
        for path in (
            f'/etc/nginx/sites-enabled/{domain}.conf',
            f'/etc/php/8.3/fpm/pool.d/{domain}.conf',
        ):
            if domain and valid_domain(domain) and domain.startswith('phv-'):
                vm.run(f'test ! -e {shlex.quote(path)} || rm -f {shlex.quote(path)}', sudo=True, timeout=60)

    # clpctl başarısız olduysa yalnızca doğrulanmış site kullanıcısını düşür.
    for user in users:
        vm.run(f'pkill -9 -u {shlex.quote(user)} >/dev/null 2>&1 || true; '
               f'test ! -e {shlex.quote("/home/" + user)} || userdel -r {shlex.quote(user)} >/dev/null 2>&1 || '
               f'rm -rf {shlex.quote("/home/" + user)}', sudo=True, timeout=60)
    # Site silinince boş kalan çalışma-zamanı slice'ını durdur; aksi hâlde
    # /sys/fs/cgroup altında geçici site artefaktı kalır.
    for site_id in ids:
        vm.run(f'/usr/bin/systemctl stop {shlex.quote("cloudpanel-php-" + site_id + ".service")} '
               '>/dev/null 2>&1 || true', sudo=True, timeout=60)
    for user in users:
        vm.run(f'/usr/bin/systemctl stop {shlex.quote("cloudpanel-" + user + ".slice")} '
               '>/dev/null 2>&1 || true', sudo=True, timeout=60)
    if domains:
        vm.run('/usr/sbin/nginx -t >/dev/null 2>&1 && /usr/bin/systemctl reload nginx >/dev/null 2>&1 || true',
               sudo=True, timeout=60)
        vm.run('/usr/sbin/php-fpm8.3 -t >/dev/null 2>&1 && /usr/bin/systemctl reload php8.3-fpm >/dev/null 2>&1 || true',
               sudo=True, timeout=60)

    # API kullanıcılarını önce devre dışı bırak (sır yok), sonra tam kayıtları sil.
    users_state = [item for item in state.data.get('users', [])
                   if valid_uuid(str(item.get('id', ''))) and valid_username(str(item.get('username', '')))]
    if users_state:
        try:
            api = Api(cfg)
            api.login()
            for user in users_state:
                try:
                    api.patch(f"/users/{user['id']}", {'enabled': False})
                except ApiError:
                    pass
        except Exception:
            pass

    if ids or users_state:
        safe_ids = [item for item in ids if valid_uuid(item)]
        safe_user_ids = [str(item['id']) for item in users_state]
        safe_user_names = [str(item['username']) for item in users_state]
        quoted_ids = ','.join("'" + item + "'" for item in safe_ids) or "''"
        quoted_user_ids = ','.join("'" + item + "'" for item in safe_user_ids) or "''"
        quoted_user_names = ','.join("'" + item + "'" for item in safe_user_names) or "''"
        safe_domains = [item for item in domains if valid_domain(item) and item.startswith('phv-')]
        quoted_domains = ','.join("'" + item + "'" for item in safe_domains) or "''"
        sql = f'''BEGIN;
UPDATE sites SET active_release=NULL WHERE id IN ({quoted_ids});
UPDATE jobs SET release_id=NULL WHERE site_id IN ({quoted_ids}) OR actor_id IN ({quoted_user_ids});
DELETE FROM jobs WHERE site_id IN ({quoted_ids}) OR actor_id IN ({quoted_user_ids});
UPDATE releases SET target_id=NULL WHERE site_id IN ({quoted_ids});
DELETE FROM releases WHERE site_id IN ({quoted_ids});
DELETE FROM site_network WHERE site_id IN ({quoted_ids});
DELETE FROM site_databases WHERE site_id IN ({quoted_ids});
DELETE FROM sleep_events WHERE site_id IN ({quoted_ids});
DELETE FROM sites WHERE id IN ({quoted_ids});
DELETE FROM sessions WHERE user_id IN ({quoted_user_ids});
DELETE FROM reseller_quotas WHERE reseller_id IN ({quoted_user_ids});
DELETE FROM users WHERE id IN ({quoted_user_ids}) AND username IN ({quoted_user_names});
DELETE FROM waf_events WHERE host IN ({quoted_domains});
DELETE FROM waf_rule_hits WHERE host IN ({quoted_domains});
DELETE FROM waf_exceptions WHERE created_by IN ({quoted_user_ids});
COMMIT;
'''
        code, output, error = vm.run(
            'runuser -u postgres -- psql -X -v ON_ERROR_STOP=1 -d cloudpanel_control -c ' + shlex.quote(sql),
            sudo=True, timeout=120,
        )
        if code != 0:
            ok = False
            if rec:
                rec.add('cleanup.sql', 'Geçici veritabanı kayıtları silindi', False,
                        expected='rc=0', actual=f'rc={code}', evidence=redact(error, 500))
        elif rec:
            rec.add('cleanup.sql', 'Geçici veritabanı kayıtları silindi', True,
                    expected='rc=0', actual='rc=0', evidence=redact(output, 300))

    # Son doğrulama: ev dizinleri, geçici kullanıcılar ve slice'lar kalmadı.
    if users:
        checks = []
        for user in users:
            checks.append(f'test ! -e {shlex.quote("/home/" + user)}')
            checks.append(f'! id -u {shlex.quote(user)} >/dev/null 2>&1')
            checks.append(f'test ! -d {shlex.quote("/sys/fs/cgroup/cloudpanel.slice/cloudpanel-" + user + ".slice")}')
        if checks:
            code, output, error = vm.run(' && '.join(checks), sudo=True, timeout=60)
            remaining = code != 0
            if remaining:
                ok = False
            if rec:
                rec.add('cleanup.exact', 'Geçici siteler/kullanıcılar/slice lar kaldırıldı',
                        not remaining,
                        expected='yok', actual='kaldı' if remaining else 'temiz',
                        evidence=redact(output + error, 500))
    return ok


# ---------------------------------------------------------------------------
# Ana akış
# ---------------------------------------------------------------------------
def preflight(cfg: Config, vm: VM, rec: Recorder) -> None:
    code, output, error = vm.run('id -u', sudo=False, timeout=30)
    if code != 0:
        raise EnvError('VM SSH komutu çalışmadı')
    code, output, error = vm.run('id -u', sudo=True, timeout=30)
    if code != 0 or output.strip() != '0':
        raise EnvError('VM sudo reddedildi; parola veya NOPASSWD yetkisini kontrol edin')
    for binary in ('clpctl', 'curl', 'php-fpm8.3', 'nginx'):
        code, output, error = vm.run(f'command -v {binary}', sudo=True, timeout=30)
        if code != 0:
            raise EnvError(f'VM üzerinde {binary} bulunamadı')
    rec.add('vm.preflight', 'VM SSH ve sudo erişimi hazır', True, actual='root',
            evidence='clpctl/curl/php-fpm8.3/nginx mevcut')


def setup_api(cfg: Config, vm: VM) -> tuple[Api, SSHTunnel | None]:
    tunnel = None
    api = Api(cfg)
    reachable = False
    try:
        api._request('GET', '/health', auth=False, timeout=3)
        reachable = True
    except ApiError:
        reachable = False
    if not reachable and cfg.api_transport in {'auto', 'ssh'}:
        try:
            client = vm.client()
            tunnel = SSHTunnel(client, cfg.api_remote_host, cfg.api_remote_port)
            base = tunnel.start()
            api = Api(cfg, base)
            reachable = True
        except Exception as error:
            if cfg.api_transport == 'ssh':
                raise PlatformError(f'SSH API tüneli kurulamadı: {type(error).__name__}') from None
    if not reachable:
        raise PlatformError(f'Control API erişilemedi: {cfg.api_base}')
    api.login()
    return api, tunnel


def final_exit(rc: int, rec: Recorder, cleanup_ok: bool) -> int:
    """Öncelik: ortam/platform > temizlik > doğrulama FAIL > PASS."""
    if rc != 0:
        return rc
    if not cleanup_ok:
        return 4
    if rec.failed():
        return 1
    return 0


def run(cfg: Config, state_path: Path, json_path: Path) -> int:
    rec = Recorder(cfg.verbose)
    state = State(state_path)
    tunnel = None
    rc = 0
    platform: Platform | None = None
    cleanup_ok = True
    abort_reason = ''
    started = now()
    try:
        vm = VM(cfg)
        preflight(cfg, vm, rec)
        api, tunnel = setup_api(cfg, vm)
        rec.add('api.login', 'Control API oturumu açıldı', True, actual=cfg.api_base)

        platform = Platform(cfg, api, vm, rec, state)
        owner = platform.ensure_owner()
        site_a = platform.create_site('a', owner)
        platform.deploy(site_a, 'v1')
        rec.add('site.a.deploy', 'A sitesine sonda uygulaması dağıtıldı', True,
                actual=site_a.id, evidence=f'domain={site_a.domain}')

        ini_a = platform.curl(site_a.domain, 'probe=ini')
        if not ini_a.get('ok') or not ini_a.get('json'):
            raise CheckAbort(f'A ini sonda yanıtı okunamadı: {ini_a.get("status")}')
        data_a = ini_a['json']
        check_identity(rec, 'a', site_a, data_a, cfg)
        check_ini(rec, 'a', site_a, data_a, cfg)

        site_b = platform.create_site('b', owner)
        platform.deploy(site_b, 'v1')
        rec.add('site.b.deploy', 'B sitesine sonda uygulaması dağıtıldı', True,
                actual=site_b.id, evidence=f'domain={site_b.domain}')
        ini_b = platform.curl(site_b.domain, 'probe=ini')
        if not ini_b.get('ok') or not ini_b.get('json'):
            raise CheckAbort('B ini sonda yanıtı okunamadı')
        data_b = ini_b['json']
        check_identity(rec, 'b', site_b, data_b, cfg)

        # Bellek bombası + komşu
        check_memory_bomb(rec, 'a', platform, site_a, site_b, cfg)
        # CPU/fork bombası + cgroup + komşu
        check_cpu_bomb(rec, 'a', platform, site_a, site_b, cfg)
        # open_basedir kaçışları
        check_read_probe(rec, 'a', platform, site_a, '/etc/passwd', 'etc_passwd')
        check_read_probe(rec, 'a', platform, site_a, '/', 'scandir_root', scan=True)
        check_read_probe(rec, 'a', platform, site_a, '/etc/passwd', 'symlink', symlink=True)
        # Webshell savunmaları: yükleme dizini, alternatif uzantı, .user.ini
        check_webshell_guard(rec, 'a', platform, site_a, data_a)
        # Storage yazma + yeniden dağıtım sonrası kalıcılık
        marker = check_storage(rec, 'a', platform, site_a, cfg)
        storage_read = platform.curl(site_a.domain, urllib.parse.urlencode({'probe': 'storage_read', 'marker': marker}))
        storage_payload = storage_read.get('json') or {}
        marker_sha = str(storage_payload.get('sha256') or '')
        platform.deploy(site_a, 'v2')
        rec.add('site.a.redeploy', 'A sitesi yeniden dağıtıldı', True, actual='v2', evidence='marker kalıcılığı')
        check_storage_persist(rec, 'a', platform, site_a, marker_sha, marker)
        # Composer site kullanıcısı (storage oluştuktan sonra)
        check_composer(rec, 'a', platform, site_a, cfg)

        # İkinci site: izolasyon ve tekrar
        check_ini(rec, 'b', site_b, data_b, cfg)
        check_memory_bomb(rec, 'b', platform, site_b, site_a, cfg)
        check_read_probe(rec, 'b', platform, site_b, '/etc/passwd', 'etc_passwd')
        check_read_probe(rec, 'b', platform, site_b, '/', 'scandir_root', scan=True)
        check_cpu_bomb(rec, 'b', platform, site_b, site_a, cfg)
        marker_b = check_storage(rec, 'b', platform, site_b, cfg)
        storage_b = platform.curl(site_b.domain, urllib.parse.urlencode({'probe': 'storage_read', 'marker': marker_b}))
        marker_b_sha = str((storage_b.get('json') or {}).get('sha256') or '')
        platform.deploy(site_b, 'v2')
        rec.add('site.b.redeploy', 'B sitesi yeniden dağıtıldı', True, actual='v2', evidence='izolasyon tekrarı')
        check_storage_persist(rec, 'b', platform, site_b, marker_b_sha, marker_b)

        # A'dan B'nin storage'ına çapraz okuma reddi
        cross_target = f'/home/{site_b.user}/storage/{marker_b}'
        check_read_probe(rec, 'a', platform, site_a, cross_target, 'cross_site')
        # İkinci duvar: Linux hesabı sınırı (PHP dışından, iki yönde)
        check_os_isolation(rec, platform, site_a, site_b, marker_b)
        check_os_isolation(rec, platform, site_b, site_a, marker)
        rec.add('isolation.iki_site', 'İkinci PHP sitesi ayrı kimlik ve kaynaklarla doğrulandı',
                site_a.id != site_b.id and site_a.user != site_b.user and site_a.domain != site_b.domain,
                expected='farklı site/kullanıcı/alan adı',
                actual=f'{site_a.id}/{site_b.id}',
                evidence=f'A={site_a.domain} B={site_b.domain}')

        # A'yı sil: storage'ın kaldırıldığını kanıtla
        code, output, error = platform.vm.run(
            f'clpctl site:delete --domainName={shlex.quote(site_a.domain)}', sudo=True, timeout=120)
        rec.add('site.a.delete', 'A sitesi clpctl ile silindi', code == 0,
                expected='rc=0', actual=f'rc={code}', evidence=redact(output + error, 500))
        check_storage_deleted(rec, 'a', platform, site_a)

    except EnvError as error:
        rec.add('ortam', 'Ortam/konfigürasyon hazır', False, expected='hazır',
                actual='eksik', evidence=str(error))
        abort_reason = str(error)
        rc = 2
    except (PlatformError, CheckAbort) as error:
        if isinstance(error, PlatformError):
            rec.add('platform', 'Platform erişimi ve iş akışı', False, expected='çalışıyor',
                    actual='hata', evidence=str(error))
            rc = 3
        else:
            rec.add('onkosul', 'Doğrulama önkoşulları', False, expected='hazır',
                    actual='başarısız', evidence=str(error))
            rc = 1
        abort_reason = str(error)
    except Exception as error:  # beklenmeyen hata: ayrıntıyı sır olmadan raporla
        rec.add('beklenmeyen', 'Beklenmeyen koşucu hatası', False, expected='yok',
                actual=type(error).__name__, evidence=redact(traceback.format_exc(), 1200))
        abort_reason = type(error).__name__
        rc = 3
    finally:
        cleanup_ok = cleanup(cfg, state, rec)
        if tunnel is not None:
            tunnel.close()
        rc = final_exit(rc, rec, cleanup_ok)
        summary = {
            'status': 'pass' if rc == 0 else ('error' if rc in {2, 3} else 'fail'),
            'exit_code': rc,
            'version': VERSION,
            'started_at': started,
            'finished_at': now(),
            'profile': cfg.profile,
            'api_base': cfg.api_base,
            'sites': [{'id': item.get('id'), 'domain': item.get('domain'),
                       'user': item.get('user')} for item in state.data.get('sites', [])],
            'counts': rec.summary(),
            'checks': rec.to_json(),
            'cleanup': {'ok': cleanup_ok, 'keep': cfg.keep},
            'abort_reason': redact(abort_reason, 500) if abort_reason else '',
        }
        try:
            json_path.parent.mkdir(parents=True, exist_ok=True)
            json_path.write_text(json.dumps(summary, indent=2, ensure_ascii=False))
        except OSError as error:
            print(f"ORTAM: JSON yazılamadı: {error}", file=sys.stderr)
        print('\n--- ÖZET JSON ---')
        print(json.dumps(summary, indent=2, ensure_ascii=False))
        if rc == 0:
            print('\nSONUÇ: PASS — PHP sertleştirme doğrulandı.')
        elif rc == 1:
            print('\nSONUÇ: FAIL — en az bir sertleştirme kontrolü başarısız.')
        elif rc == 2:
            print('\nSONUÇ: ORTAM HATASI — doğrulama başlatılamadı.')
        elif rc == 4:
            print('\nSONUÇ: FAIL — kontroller geçti ancak temizlik tamamlanamadı.')
        else:
            print('\nSONUÇ: PLATFORM HATASI — doğrulama tamamlanamadı.')
    return rc


# ---------------------------------------------------------------------------
# Kendi kendini test
# ---------------------------------------------------------------------------
def self_test() -> int:
    tests: list[dict[str, Any]] = []
    failures: list[str] = []

    def expect(name: str, condition: bool, detail: str = '') -> None:
        tests.append({'name': name, 'ok': bool(condition), 'detail': detail})
        if not condition:
            failures.append(name)

    expect('parse_size.64M', parse_size('64M') == 64 * 1024 * 1024)
    expect('parse_size.8M', parse_size('8M') == 8 * 1024 * 1024)
    expect('parse_size.-1', parse_size('-1') is None)
    expect('valid_uuid', valid_uuid('00000000-0000-4000-8000-000000000000'))
    expect('valid_domain', valid_domain('phv-a.test'))
    expect('site_user', len(site_user('00000000-0000-4000-8000-000000000000')) == 20)
    expect('probe.syntax_markers', all(token in PROBE_PHP for token in
           ('mem', 'open_basedir', 'storage', 'phv-link', 'disable_functions')))
    expect('probe.no_unreplaced', '__SITE_ID__' in PROBE_PHP and '__VERSION__' in PROBE_PHP)
    expect('redact', redact('Authorization: Bearer abc123') == 'Authorization: Bearer <redacted>')

    # Sınıflandırma: FAIL varsa çıkış 1; ortam 2; platform 3; temizlik 4.
    def classify(checks: list[str], cleanup_ok: bool = True) -> int:
        if 'env' in checks:
            return 2
        if 'platform' in checks:
            return 3
        if 'fail' in checks:
            return 1
        if not cleanup_ok:
            return 4
        return 0

    expect('classify.fail', classify(['fail']) == 1)
    expect('classify.cap_not_enforced', classify(['fail', 'pass']) == 1)
    expect('classify.env', classify(['env']) == 2)
    expect('classify.platform', classify(['platform']) == 3)
    expect('classify.cleanup', classify(['pass'], cleanup_ok=False) == 4)
    expect('classify.pass', classify(['pass'], cleanup_ok=True) == 0)
    ok_rec = Recorder(quiet=True)
    ok_rec.add('ok', 'ok', True)
    fail_rec = Recorder(quiet=True)
    fail_rec.add('cap', 'cap', False)
    expect('final_exit.cap_not_enforced', final_exit(0, fail_rec, True) == 1)
    expect('final_exit.cleanup', final_exit(0, ok_rec, False) == 4)
    expect('final_exit.platform_wins', final_exit(3, fail_rec, False) == 3)

    # CPU/fork bombası muhafaza sözleşmesi: 200 serbest, 5xx de kabul,
    # geç/kesilen istek, yüksek terminate, fork, PID aşımı, throttle yokluğu,
    # komşu hatası ve kaçak süreç FAIL üretir.
    good = {
        'pids_max': '32', 'cpu_max': '25000 100000', 'memory_max': str(512 * 1024 * 1024),
        'pids_current': '1', 'throttled_usec_before': '10', 'throttled_usec_after': '900000',
        'pool_terminate': '65', 'bomb_rc': 0, 'bomb': '200 12.10',
        'probe': {'done': True, 'workers': 0},
        'neighbour': '200 0.040', 'neighbour_after': '200 0.030',
        'runaway': '0', 'pids_before': '0', 'pids_after': '1', 'pids_current_after': '1',
    }
    cpu_expect = {'tasks_max': 32, 'cpu_quota_millis': 250,
                  'memory_max': 512 * 1024 * 1024, 'memory_limit': 256 * 1024 * 1024,
                  'terminate_timeout': 65}
    base_verdict = cpu_bomb_verdict(good, cpu_expect, 5.0)
    expect('cpu.verdict_200_within_budget',
           base_verdict['contained'] and base_verdict['terminated'])
    expect('cpu.verdict_5xx_controlled',
           cpu_bomb_verdict({**good, 'bomb': '503 3.00'}, cpu_expect, 5.0)['terminated'])
    expect('cpu.verdict_timeout_fails',
           not cpu_bomb_verdict({**good, 'bomb': '000 85.00', 'bomb_rc': 28},
                                cpu_expect, 5.0)['terminated'])
    expect('cpu.verdict_late_fails',
           not cpu_bomb_verdict({**good, 'bomb': '200 71.00'}, cpu_expect, 5.0)['terminated'])
    expect('cpu.verdict_terminate_high_fails',
           not cpu_bomb_verdict({**good, 'pool_terminate': '7200'}, cpu_expect, 5.0)['terminated'])
    expect('cpu.verdict_fork_fails',
           not cpu_bomb_verdict({**good, 'probe': {'done': True, 'workers': 4}},
                                cpu_expect, 5.0)['terminated'])
    expect('cpu.verdict_pids_fails',
           not cpu_bomb_verdict({**good, 'pids_max': '64'}, cpu_expect, 5.0)['limits'])
    expect('cpu.verdict_nothrottle_fails',
           not cpu_bomb_verdict({**good, 'throttled_usec_after': '10'},
                                cpu_expect, 5.0)['limits'])
    expect('cpu.verdict_neighbour_fails',
           not cpu_bomb_verdict({**good, 'neighbour': '500 0.02'}, cpu_expect, 5.0)['neighbour'])
    expect('cpu.verdict_runaway_fails',
           not cpu_bomb_verdict({**good, 'runaway': '1'}, cpu_expect, 5.0)['cleanup'])

    # Eksik ortam değişkenleri EnvError üretir (sır yok).
    old = dict(os.environ)
    try:
        for key in ('PHV_ADMIN_TOKEN', 'PHV_ADMIN_USER', 'PHV_ADMIN_PASSWORD', 'PHV_VM_HOST',
                    'PHV_VM_PASSWORD', 'PHV_VM_KEY'):
            os.environ.pop(key, None)
        try:
            Config.from_env()
            env_ok = False
        except EnvError:
            env_ok = True
        expect('config.missing_env', env_ok)
    finally:
        os.environ.clear()
        os.environ.update(old)

    result = {
        'status': 'ok' if not failures else 'failed',
        'self_test': tests,
        'failures': failures,
    }
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0 if not failures else 1


def cleanup_only(state_path: Path) -> int:
    try:
        cfg = Config.from_env()
    except (EnvError, ValueError, TypeError) as error:
        print(f'ORTAM: temizlik yapılandırması geçersiz: {error}', file=sys.stderr)
        return 2
    state = State(state_path)
    rec = Recorder(cfg.verbose)
    ok = cleanup(cfg, state, rec)
    print(json.dumps({'status': 'ok' if ok else 'failed', 'cleanup': ok,
                      'checks': rec.to_json()}, indent=2, ensure_ascii=False))
    return 0 if ok else 4


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print('Kullanım: php_hardening_verify.py run|cleanup|self-test ...', file=sys.stderr)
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
