#!/usr/bin/env python3
"""CloudPanel metrics exporter and alert evaluator (standard library only).

Runs as the unprivileged `cloudpanel-metrics` user on 127.0.0.1:18081 and
serves Prometheus text at /metrics plus a JSON /summary for the control panel.
Privileged facts (docker, MariaDB, PowerDNS, backup mtimes) are written by the
root oneshot `cloudpanel-metrics-collect` into /run/cloudpanel-metrics/*.json;
this process never holds root and never accepts user SQL.

Design notes:
* Every source is isolated: a missing file, failed psql or closed port removes
  only that source's series. A circuit breaker stops retrying a broken source
  for a cooldown instead of burning CPU on every tick.
* Samples live in bounded in-memory rings (15 s / 1 min / 5 min tiers). Only
  alert state is durable, written through `psql` with `-v` quoted variables.
* Alert evaluation needs two consecutive breaching samples to open and two
  healthy samples to resolve; repeat notifications are rate limited.
"""
from __future__ import annotations

import array
import datetime as dt
import json
import os
import http.client
import queue
import random
import re
import subprocess
import sys
import threading
import time
import socketserver
from pathlib import Path

VERSION = '1'
DEFAULT_PORT = 18081
DEFAULT_SNAPSHOT_DIR = '/run/cloudpanel-metrics'
DEFAULT_STATE_DIR = '/var/lib/cloudpanel-metrics'
DEFAULT_DB = 'cloudpanel_control'
DEFAULT_PSQL = '/usr/bin/psql'
DEFAULT_CONTROL_API = 'http://127.0.0.1:18080'
DEFAULT_CA = '/etc/cloudpanel-control/local-ca.crt'
WEBHOOK_CONFIG = '/etc/cloudpanel-control/alert-webhook.json'
SUPPRESS_FILE = '/run/cloudpanel-metrics/suppressions.json'
LATENCY_MIN_SAMPLES = 25
FLAP_WINDOW = 3600
FLAP_MAX_CYCLES = 3
FLAP_SUPPRESS = 1800

RAW_POINTS = 240          # 15 s x 240 = 1 h
MINUTE_POINTS = 1440      # 1 min x 1440 = 24 h
FIVE_POINTS = 2016        # 5 min x 2016 = 7 d
DS_POINTS = 60            # sparkline points

CPU_INTERVAL = 15
# The dashboard's live charts poll /live every 3 s; 120 points = 6 minutes.
LIVE_INTERVAL = 3
LIVE_POINTS = 120
DISK_INTERVAL = 60
DB_INTERVAL = 60
FORECAST_INTERVAL = 3600
FORECAST_WARN_DAYS = 14
FORECAST_MAX_DAYS = 3650.0
FORECAST_MIN_POINTS = 5  # days with data before a forecast is made
SNAPSHOT_INTERVAL = 60
RESOURCE_GROUP_LIMIT = 200
# The security scan timer runs every 15 minutes; two missed runs are stale.
SECURITY_SNAPSHOT_LIMIT = 2400
EVAL_INTERVAL = 30
BREACH_SAMPLES = 2
# A local /health probe under CPU saturation can exceed one timeout without the
# API being down. Two attempts with a jittered 3 s budget are cheap and keep a
# real stop/refusal visible on the first collection cycle.
API_PROBE_ATTEMPTS = 2
# Written by deploy-control-api.sh while it replaces the API. An abandoned file
# stops counting after ten minutes, so a stuck deploy still raises the alert.
DEPLOY_FLAG = '/run/katman-deploy'
DEPLOY_MAX_SECONDS = 600
API_PROBE_TIMEOUT = 3.0
HEALTHY_SAMPLES = 2
BREAKER_FAILURES = 3
BREAKER_COOLDOWN = 300
# A docker source failure only alerts after three consecutive collections; one
# failed `docker ps` on a busy host is not an outage.
DOCKER_FAILURE_THRESHOLD = 3

# Volatile series describe something that can disappear (a backup source, a
# container, a site). They carry a dynamic label set, so a vanished member must
# be dropped instead of exporting its last value forever.
SERIES_TTL = 900           # 15 min without a fresh sample = gone
VOLATILE_SERIES = frozenset({
    'backup_age_seconds', 'backup_source_missing', 'clp_backup_age_seconds',
    'docker_up', 'container_count',
    'docker_container_state', 'docker_containers', 'docker_restarts_total',
    'docker_oom_killed', 'mariadb_up', 'site_health', 'tls_expiry_days',
}) | frozenset({
    'mariadb_threads_connected', 'mariadb_max_connections', 'mariadb_questions_total',
    'mariadb_slow_queries_total', 'mariadb_aborted_connects_total',
    'mariadb_uptime_seconds', 'mariadb_processlist_count',
})

COOLDOWN = {'critical': 3600, 'warning': 6 * 3600}
ACK_MUTE = 24 * 3600
OUTBOX_CAP = 1024 * 1024
DETAIL_CAP = 4096
SUMMARY_MAX_BODY = 2 * 1024 * 1024

RULE_RE = re.compile(r'^[a-z][a-z0-9_]{2,40}$')
SITE_RE = re.compile(r'^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$')

THRESHOLDS = {
    'disk_warn': 85.0, 'disk_crit': 95.0,
    'inode_warn': 85.0, 'inode_crit': 95.0,
    'mem_available_warn': 15.0, 'mem_available_crit': 8.0,
    'swap_warn': 60.0, 'swap_crit': 85.0,
    'load1_warn': 4.0, 'load1_crit': 8.0,
    'api_5xx_warn': 5, 'api_5xx_crit': 20,
    'latency_warn': 1.5, 'latency_crit': 3.0,
    'job_stuck_warn': 600, 'job_stuck_crit': 1800,
    'job_failure_warn': 3, 'job_failure_crit': 5,
    'tls_warn': 14, 'tls_crit': 7,
    'ca_warn': 30, 'ca_crit': 7,
    'backup_warn': 26 * 3600, 'backup_crit': 50 * 3600,
    # Optional legacy source (CloudPanel's own snapshot tree). It is not part of
    # the hourly contract, so it only raises a low-severity warning after two
    # weeks without a snapshot.
    'clp_backup_warn': 14 * 24 * 3600,
}

# Panel-editable pairs (metric_thresholds, migration 061): prefix -> (low,
# high, direction). 'high' = a higher value is worse (warn < crit), 'low' = a
# lower value is worse (warn > crit). Mirrored by monitoring_api.THRESHOLD_SPEC;
# a test pins both tables to the same defaults and bounds.
THRESHOLD_BOUNDS = {
    'disk': (50.0, 99.9, 'high'), 'inode': (50.0, 99.9, 'high'),
    'mem_available': (1.0, 50.0, 'low'), 'swap': (5.0, 100.0, 'high'),
    'load1': (0.1, 256.0, 'high'), 'api_5xx': (1.0, 10000.0, 'high'),
    'latency': (0.1, 60.0, 'high'), 'job_stuck': (60.0, 86400.0, 'high'),
    'job_failure': (1.0, 1000.0, 'high'), 'tls': (1.0, 90.0, 'low'),
    'ca': (1.0, 365.0, 'low'), 'backup': (3600.0, 30 * 86400.0, 'high'),
}


def merge_thresholds(overrides, defaults=THRESHOLDS, bounds=THRESHOLD_BOUNDS):
    """Defaults with valid DB overrides on top; never raises.

    A key that is unknown, not numeric, not finite or outside its bounds is
    ignored. A pair whose warning/critical order is broken falls back to the
    defaults for both keys, so a bad row can never silence a rule.
    """
    merged = dict(defaults)
    if not isinstance(overrides, dict):
        return merged
    for key, raw in overrides.items():
        prefix, _, level = str(key).rpartition('_')
        if prefix not in bounds or level not in ('warn', 'crit'):
            continue
        if isinstance(raw, bool) or not isinstance(raw, (int, float)):
            continue
        value = float(raw)
        low, high, _ = bounds[prefix]
        if value != value or not low <= value <= high:
            continue
        merged[key] = value
    for prefix, (_, _, direction) in bounds.items():
        warn, crit = merged[prefix + '_warn'], merged[prefix + '_crit']
        if not (warn < crit if direction == 'high' else warn > crit):
            merged[prefix + '_warn'] = defaults[prefix + '_warn']
            merged[prefix + '_crit'] = defaults[prefix + '_crit']
    return merged


# ---------------------------------------------------------------- utilities
# SHA-256 is implemented locally: importing hashlib pulls in OpenSSL and adds
# ~4.5 MiB RSS, which would breach the 25 MiB budget for six short fingerprints
# per evaluation. Correctness is pinned against hashlib/hmac vectors in tests.
_K = (
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
)


def _rotr(value, bits):
    return ((value >> bits) | (value << (32 - bits))) & 0xffffffff


def _sha256(data):
    message = bytearray(data)
    bits = len(data) * 8
    message.append(0x80)
    while len(message) % 64 != 56:
        message.append(0)
    message += bits.to_bytes(8, 'big')
    state = [0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
             0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19]
    for offset in range(0, len(message), 64):
        words = [int.from_bytes(message[offset + index:offset + index + 4], 'big')
                 for index in range(0, 64, 4)]
        for index in range(16, 64):
            s0 = _rotr(words[index - 15], 7) ^ _rotr(words[index - 15], 18) ^ (words[index - 15] >> 3)
            s1 = _rotr(words[index - 2], 17) ^ _rotr(words[index - 2], 19) ^ (words[index - 2] >> 10)
            words.append((words[index - 16] + s0 + words[index - 7] + s1) & 0xffffffff)
        a, b, c, d, e, f, g, h = state
        for index in range(64):
            sigma1 = _rotr(e, 6) ^ _rotr(e, 11) ^ _rotr(e, 25)
            choose = (e & f) ^ ((~e) & g)
            temp1 = (h + sigma1 + choose + _K[index] + words[index]) & 0xffffffff
            sigma0 = _rotr(a, 2) ^ _rotr(a, 13) ^ _rotr(a, 22)
            majority = (a & b) ^ (a & c) ^ (b & c)
            temp2 = (sigma0 + majority) & 0xffffffff
            h, g, f, e = g, f, e, (d + temp1) & 0xffffffff
            d, c, b, a = c, b, a, (temp1 + temp2) & 0xffffffff
        state = [(left + right) & 0xffffffff for left, right in zip(state, (a, b, c, d, e, f, g, h))]
    return b''.join(item.to_bytes(4, 'big') for item in state)


def _hmac_sha256(key, message):
    if len(key) > 64:
        key = _sha256(key)
    key = key.ljust(64, b'\0')
    inner = _sha256(bytes(byte ^ 0x36 for byte in key) + message)
    return _sha256(bytes(byte ^ 0x5c for byte in key) + inner)


def utc(ts=None):
    return dt.datetime.fromtimestamp(time.time() if ts is None else ts, dt.timezone.utc)


def iso(ts=None):
    return utc(ts).isoformat().replace('+00:00', 'Z')


def parse_iso(value):
    if not value:
        return None
    try:
        parsed = dt.datetime.fromisoformat(str(value).replace('Z', '+00:00'))
    except ValueError:
        return None
    return parsed if parsed.tzinfo else parsed.replace(tzinfo=dt.timezone.utc)


def sha_fingerprint(rule, scope, site_id=None):
    return _sha256(('%s|%s|%s' % (rule, scope, site_id or '')).encode()).hex()[:16]


def rss_bytes():
    """Best-effort RSS for the self-report and the <25 MiB acceptance check."""
    try:
        with open('/proc/self/status', encoding='utf-8') as handle:
            for line in handle:
                if line.startswith('VmRSS:'):
                    return int(line.split()[1]) * 1024
    except OSError:
        pass
    try:
        import resource
        value = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        return int(value if sys.platform == 'darwin' else value * 1024)
    except Exception:
        return 0


def atomic_write(path, text, mode=0o640):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name('.' + path.name + '.tmp')
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, path)
    finally:
        temporary.unlink(missing_ok=True)


# --------------------------------------------------------------- /proc parse
def parse_proc_stat(text):
    samples = {}
    for line in text.splitlines():
        parts = line.split()
        if not parts or not parts[0].startswith('cpu'):
            continue
        try:
            values = [int(item) for item in parts[1:]]
        except ValueError:
            continue
        if len(values) < 4:
            continue
        idle = values[3] + (values[4] if len(values) > 4 else 0)
        total = sum(values)
        if total <= 0:
            continue
        key = 'all' if parts[0] == 'cpu' else parts[0][3:]
        samples[key] = (total, idle)
    return samples


def cpu_percent(previous, current):
    result = {}
    for key in set(previous or {}) & set(current or {}):
        total = current[key][0] - previous[key][0]
        idle = current[key][1] - previous[key][1]
        if total <= 0 or idle < 0:
            continue  # counter wrap or a core that just came online
        result[key] = round(min(100.0, max(0.0, 100.0 * (total - idle) / total)), 2)
    return result


def parse_meminfo(text):
    values = {}
    for line in text.splitlines():
        parts = line.split(':')
        if len(parts) != 2:
            continue
        number = parts[1].split()
        if not number:
            continue
        try:
            values[parts[0]] = int(number[0]) * 1024
        except ValueError:
            continue
    return values


def mem_values(mem):
    total = mem.get('MemTotal', 0)
    available = mem.get('MemAvailable', mem.get('MemFree', 0))
    swap_total = mem.get('SwapTotal', 0)
    swap_free = mem.get('SwapFree', 0)
    return {
        'host_mem_total_bytes': total,
        'host_mem_available_bytes': available,
        'host_mem_used_percent': round(100.0 * (total - available) / total, 2) if total else None,
        'host_swap_total_bytes': swap_total,
        'host_swap_used_bytes': max(0, swap_total - swap_free),
        'host_swap_free_bytes': swap_free,
        'host_swap_used_percent': round(100.0 * (swap_total - swap_free) / swap_total, 2) if swap_total else 0.0,
    }


def parse_loadavg(text):
    parts = text.split()
    if len(parts) < 3:
        return {}
    try:
        return {'host_load1': float(parts[0]), 'host_load5': float(parts[1]),
                'host_load15': float(parts[2])}
    except ValueError:
        return {}


def parse_uptime(text):
    try:
        return float(text.split()[0])
    except (ValueError, IndexError):
        return None


def parse_oom_kills(text):
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0] == 'oom_kill':
            try:
                return int(parts[1])
            except ValueError:
                return None
    return None


def parse_net_dev(text):
    """Per-interface rx/tx byte counters from /proc/net/dev."""
    samples = {}
    for line in text.splitlines()[2:]:  # two header lines
        parts = line.split(':', 1)
        if len(parts) != 2:
            continue
        name = parts[0].strip()
        fields = parts[1].split()
        if not name or len(fields) < 9:
            continue
        try:
            samples[name] = (int(fields[0]), int(fields[8]))
        except ValueError:
            continue
    return samples


def disk_values(path='/', statvfs=os.statvfs):
    try:
        stats = statvfs(path)
    except OSError:
        return {}
    used_percent = inode_percent = None
    if stats.f_blocks:
        used_percent = round(100.0 * (stats.f_blocks - stats.f_bfree) / stats.f_blocks, 2)
    if stats.f_files:
        inode_percent = round(100.0 * (stats.f_files - stats.f_ffree) / stats.f_files, 2)
    return {'host_disk_used_percent': used_percent,
            'host_inode_used_percent': inode_percent}


def read_text(path):
    try:
        return Path(path).read_text(encoding='utf-8', errors='replace')
    except OSError:
        return ''


UNIT_RE = re.compile(r'^[A-Za-z0-9@._:\\-]{1,200}\.(service|timer|socket|mount|path)$')
# Units this platform installs: a failure here is critical (a backup that
# silently stops is data loss); any other failed unit is a warning.
PLATFORM_UNIT_PREFIXES = ('cloudpanel-', 'katman-')


def failed_units(previous=()):
    """`systemctl --failed`, unprivileged. None when systemd cannot be read
    (absent signal, never a false 'all clear').

    A timer unit that keeps failing is `activating` while it retries. Units in
    `previous` stay failed during that attempt; only its result clears them,
    otherwise a sample taken mid-run closes and re-opens the same alert."""
    try:
        result = subprocess.run(
            ['/usr/bin/systemctl', 'list-units', '--all', '--state=failed,activating',
             '--plain', '--no-legend', '--no-pager'], capture_output=True, text=True, timeout=3, check=False,
            env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'})
    except (OSError, subprocess.SubprocessError):
        return None
    if result.returncode != 0:
        return None
    return parse_failed_units(result.stdout, previous)


def parse_failed_units(text, previous=()):
    units = []
    for line in (text or '').splitlines():
        parts = line.split()
        if len(parts) < 4 or not UNIT_RE.match(parts[0]):
            continue
        if parts[2] == 'failed' or (parts[2] == 'activating' and parts[0] in previous):
            units.append(parts[0])
    return sorted(set(units))[:50]


def stalled_timers():
    """Platform timers that will never fire again: systemd shows them as active,
    nothing is failed, and the job (a certificate renewal, a scan) just stops.
    None when systemd cannot be read."""
    try:
        result = subprocess.run(
            ['/usr/bin/systemctl', 'list-units', '--type=timer', '--state=elapsed',
             '--plain', '--no-legend', '--no-pager'], capture_output=True, text=True, timeout=3, check=False,
            env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'})
    except (OSError, subprocess.SubprocessError):
        return None
    if result.returncode != 0:
        return None
    names = (line.split()[0] for line in result.stdout.splitlines() if line.split())
    return sorted({name for name in names if UNIT_RE.match(name)
                   and name.startswith(PLATFORM_UNIT_PREFIXES)})[:50]


# Clock: TOTP (30 s window), TLS validity and backup schedules all assume a
# correct clock. A VM resumed from suspend drifted 6164 s once (2026-11).
CLOCK_WARN_SECONDS = 1.0
CLOCK_CRITICAL_SECONDS = 5.0


def chrony_tracking():
    """`chronyc tracking` over the loopback command port (unprivileged)."""
    try:
        result = subprocess.run(['/usr/bin/chronyc', '-n', '-h', '127.0.0.1', 'tracking'],
                                capture_output=True, text=True, timeout=3, check=False,
                                env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8'})
    except (OSError, subprocess.SubprocessError):
        return None
    if result.returncode != 0:
        return None
    return parse_chrony_tracking(result.stdout)


def parse_chrony_tracking(text):
    """{'offset': signed seconds (positive = local clock ahead), 'synced'}."""
    offset = synced = None
    for line in (text or '').splitlines():
        key, _, value = line.partition(':')
        key, value = key.strip(), value.strip()
        if key == 'System time':
            match = re.match(r'([0-9.]+) seconds (fast|slow)', value)
            if match:
                offset = float(match.group(1)) * (1 if match.group(2) == 'fast' else -1)
        elif key == 'Leap status':
            synced = value != 'Not synchronised'
    if offset is None and synced is None:
        return None
    return {'offset': offset, 'synced': synced}


# ------------------------------------------------------------- memory rings
class Ring:
    """Bounded float ring; array('d') keeps 3,700 points near 60 KiB."""

    def __init__(self, limit):
        self.limit = limit
        self.ts = array.array('d')
        self.values = array.array('d')

    def add(self, timestamp, value):
        self.ts.append(float(timestamp))
        self.values.append(float(value))
        overflow = len(self.ts) - self.limit
        if overflow > 0:
            del self.ts[:overflow]
            del self.values[:overflow]

    def last(self):
        return self.values[-1] if self.values else None

    def points(self):
        return list(zip(self.ts, self.values))

    def __len__(self):
        return len(self.values)


class Series:
    def __init__(self):
        self.raw = Ring(RAW_POINTS)
        self.minute = Ring(MINUTE_POINTS)
        self.five = Ring(FIVE_POINTS)
        self.last_seen = None
        self._minute_bucket = None
        self._minute_sum = 0.0
        self._minute_count = 0
        self._five_bucket = None
        self._five_sum = 0.0
        self._five_count = 0

    def add(self, timestamp, value):
        self.last_seen = timestamp
        self.raw.add(timestamp, value)
        minute = int(timestamp // 60)
        if self._minute_bucket is None:
            self._minute_bucket = minute
        if minute != self._minute_bucket:
            self.minute.add(self._minute_bucket * 60, self._minute_sum / max(1, self._minute_count))
            self._minute_bucket, self._minute_sum, self._minute_count = minute, 0.0, 0
        self._minute_sum += value
        self._minute_count += 1
        five = int(timestamp // 300)
        if self._five_bucket is None:
            self._five_bucket = five
        if five != self._five_bucket:
            self.five.add(self._five_bucket * 300, self._five_sum / max(1, self._five_count))
            self._five_bucket, self._five_sum, self._five_count = five, 0.0, 0
        self._five_sum += value
        self._five_count += 1

    def last(self):
        return self.raw.last()

    def downsampled(self, range_seconds=3600, points=DS_POINTS):
        ring = self.raw if range_seconds <= 3600 else self.minute if range_seconds <= 86400 else self.five
        # The rings hold a number of points, not a time span: a series sampled
        # every 60 s keeps 4 h in the raw ring.
        start = (self.last_seen or 0) - range_seconds
        data = [point for point in ring.points() if point[0] >= start]
        if len(data) <= points:
            return data
        step = len(data) / points
        return [data[min(len(data) - 1, int(index * step))] for index in range(points)]


class SeriesStore:
    def __init__(self):
        self._series = {}

    def add(self, name, value, labels=None, timestamp=None):
        if value is None or not isinstance(value, (int, float)):
            return
        key = (name, tuple(sorted((labels or {}).items())))
        series = self._series.get(key)
        if series is None:
            series = self._series[key] = Series()
        series.add(time.time() if timestamp is None else timestamp, value)

    def get(self, name, labels=None):
        return self._series.get((name, tuple(sorted((labels or {}).items()))))

    def latest(self, name, labels=None):
        series = self.get(name, labels)
        return series.last() if series else None

    def items(self):
        return self._series.items()

    def labels_for(self, name):
        """Every label set currently stored under one metric name."""
        return [dict(labels) for key, labels in self._series if key == name]

    def drop(self, name, labels=None):
        return self._series.pop((name, tuple(sorted((labels or {}).items()))), None) is not None

    def retain(self, name, predicate):
        """Drop the series of `name` whose labels fail `predicate`.

        Dynamic dimensions (one series per backup source, per container or per
        site) come and go with the source. Anything the current collection did
        not produce must stop being exported instead of keeping its last value
        forever. Only the named metric family is touched.
        """
        dropped = []
        for key in list(self._series):
            if key[0] != name:
                continue
            if not predicate(dict(key[1])):
                self._series.pop(key, None)
                dropped.append(key)
        return dropped

    def expire(self, now, ttl, names):
        """Drop series in `names` that were not refreshed within `ttl` seconds.

        Belt-and-braces for a source that stops writing its snapshot entirely:
        a per-family active set cannot run when the collector never reaches the
        loop, so the age of the newest sample decides.
        """
        dropped = []
        for key, series in list(self._series.items()):
            if key[0] not in names:
                continue
            last = series.last_seen
            if last is None or now - last > ttl:
                self._series.pop(key, None)
                dropped.append(key)
        return dropped

    def summary(self, range_seconds=3600, points=DS_POINTS):
        output = []
        for (name, labels), series in sorted(self._series.items()):
            data = series.downsampled(range_seconds, points)
            if not data:
                continue
            values = [value for _, value in data]
            output.append({
                'name': name,
                'labels': dict(labels),
                'points': [[round(ts, 3), round(value, 4)] for ts, value in data],
                'min': round(min(values), 4),
                'max': round(max(values), 4),
                'last': round(values[-1], 4),
            })
        return output


# ------------------------------------------------------------ source helpers
class Breaker:
    def __init__(self, failures=BREAKER_FAILURES, cooldown=BREAKER_COOLDOWN, clock=time.monotonic):
        self.failures = failures
        self.cooldown = cooldown
        self.clock = clock
        self.state = {}

    def allow(self, name):
        entry = self.state.get(name)
        return not entry or entry['failures'] < self.failures or self.clock() >= entry['until']

    def success(self, name):
        self.state.pop(name, None)

    def failure(self, name):
        entry = self.state.setdefault(name, {'failures': 0, 'until': 0})
        entry['failures'] += 1
        if entry['failures'] >= self.failures:
            entry['until'] = self.clock() + self.cooldown


class SnapshotReader:
    def __init__(self, directory):
        self.directory = Path(directory)

    def read(self, name):
        path = self.directory / name
        try:
            stat = path.stat()
            data = json.loads(path.read_text(encoding='utf-8'))
            if not isinstance(data, dict):
                return None, None
            return data, max(0.0, time.time() - stat.st_mtime)
        except (OSError, ValueError):
            return None, None


def run_psql(sql, psql=DEFAULT_PSQL, database=DEFAULT_DB, timeout=3, env=None):
    """Static SQL only; values are never interpolated here."""
    command = [psql, '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1', '-d', database, '-c', sql]
    base = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8',
            'PGAPPNAME': 'cloudpanel-metrics', 'PGCONNECT_TIMEOUT': '2'}
    base.update(env or {})
    result = subprocess.run(command, capture_output=True, text=True, timeout=timeout,
                            check=False, env=base)
    if result.returncode:
        raise RuntimeError('psql exited %d' % result.returncode)
    return result.stdout


def deploy_running(path=None):
    """True while root is replacing the control API."""
    try:
        info = os.lstat(path or DEPLOY_FLAG)
    except OSError:
        return False
    return info.st_uid == 0 and -5 <= time.time() - info.st_mtime < DEPLOY_MAX_SECONDS


def _connection(url, timeout):
    scheme, _, rest = url.partition('://')
    if scheme not in ('http', 'https') or not rest:
        raise ValueError('unsupported url')
    host, _, path = rest.partition('/')
    path = '/' + path
    if scheme == 'https':
        import ssl  # lazy: only external webhooks need TLS
        return http.client.HTTPSConnection(host, timeout=timeout, context=ssl.create_default_context()), path
    return http.client.HTTPConnection(host, timeout=timeout), path


def http_json(url, timeout=2, limit=65536):
    connection, path = _connection(url, timeout)
    try:
        connection.request('GET', path, headers={'User-Agent': 'cloudpanel-metrics/' + VERSION})
        response = connection.getresponse()
        body = response.read(limit)
        if response.status != 200:
            raise RuntimeError('http status %d' % response.status)
        return json.loads(body)
    finally:
        connection.close()


def redact(value):
    """Placeholder for a secret-bearing value; never returns the input."""
    return '' if value == '' else '***'


def _safe_headers(raw):
    """Accept only header-shaped names and printable values; drop everything else."""
    headers = {}
    if not isinstance(raw, dict):
        return headers
    for name, value in raw.items():
        if not isinstance(name, str) or not isinstance(value, str):
            continue
        if not re.match(r'^[A-Za-z0-9-]{1,64}$', name):
            continue
        if not re.match(r'^[\x20-\x7e]{0,512}$', value):
            continue
        headers[name] = value
    return headers


def _number(value, default, low, high):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return default
    return max(low, min(high, value))


DEFAULT_ROUTES = {
    'panel': True,
    'webhook': {'enabled': True, 'min_severity': 'warning',
                'events': ['opened', 'resolved'], 'rules': {}},
    'email': {'enabled': False, 'min_severity': 'critical',
              'events': ['opened', 'resolved'], 'rules': {}},
}
SEVERITY_RANK = {'warning': 1, 'critical': 2}


def normalize_routes(raw):
    """Merge a config-provided routing table over the defaults.

    Panel is always on; a config can only choose between webhook and email and
    narrow them per severity, per event and per source (the rule name).
    """
    routes = {
        'panel': True,
        'webhook': dict(DEFAULT_ROUTES['webhook'], rules={}),
        'email': dict(DEFAULT_ROUTES['email'], rules={}),
    }
    if not isinstance(raw, dict):
        return routes
    for channel in ('webhook', 'email'):
        entry = raw.get(channel)
        if not isinstance(entry, dict):
            continue
        if isinstance(entry.get('enabled'), bool):
            routes[channel]['enabled'] = entry['enabled']
        if entry.get('min_severity') in SEVERITY_RANK:
            routes[channel]['min_severity'] = entry['min_severity']
        events = entry.get('events')
        if isinstance(events, list) and events:
            routes[channel]['events'] = [name for name in events
                                         if name in ('opened', 'resolved')] or ['opened']
        rules = entry.get('rules')
        if isinstance(rules, dict):
            for rule, override in rules.items():
                if not isinstance(rule, str) or not RULE_RE.match(rule):
                    continue
                if not isinstance(override, dict):
                    continue
                clean = {}
                if isinstance(override.get('enabled'), bool):
                    clean['enabled'] = override['enabled']
                if override.get('min_severity') in SEVERITY_RANK:
                    clean['min_severity'] = override['min_severity']
                routes[channel]['rules'][rule] = clean
    return routes


def route_channels(config, event):
    """Decide which channels carry one event. Panel (the DB row) is always on."""
    alert = event.get('alert') or {}
    rule = alert.get('rule') or 'unknown'
    severity = alert.get('severity') if alert.get('severity') in SEVERITY_RANK else 'warning'
    kind = event.get('event')
    decision = {'panel': True}
    routes = (config or {}).get('routes') or normalize_routes(None)
    for channel in ('webhook', 'email'):
        entry = routes.get(channel) or DEFAULT_ROUTES[channel]
        override = (entry.get('rules') or {}).get(rule) or {}
        enabled = override.get('enabled', entry.get('enabled', False))
        minimum = override.get('min_severity', entry.get('min_severity', 'critical'))
        events = entry.get('events') or ['opened', 'resolved']
        decision[channel] = bool(
            enabled and ('opened' if kind == 'escalated' else kind) in events
            and kind != 'repeat'
            and SEVERITY_RANK.get(severity, 1) >= SEVERITY_RANK.get(minimum, 2))
    return decision


def _link(base_url, path):
    base = (base_url or '').rstrip('/')
    return base + path


def build_payload(event, base_url=''):
    """Generic JSON body: no credentials, no config, only alert facts and links."""
    alert = dict(event.get('alert') or {})
    fingerprint = str(alert.get('fingerprint') or alert.get('id') or event.get('fingerprint') or '')
    rule = str(alert.get('rule') or 'unknown')
    severity = alert.get('severity') if alert.get('severity') in SEVERITY_RANK else 'warning'
    status = 'resolved' if event.get('event') == 'resolved' else 'open'
    payload = {
        'version': 2,
        'event': event.get('event'),
        'id': fingerprint,
        'fingerprint': fingerprint,
        'severity': severity,
        'source': rule,
        'rule': rule,
        'title': alert.get('summary') or rule,
        'summary': alert.get('summary') or rule,
        'status': status,
        'scope': alert.get('scope') or 'host',
        'site_id': alert.get('site_id'),
        'value': alert.get('value'),
        'threshold': alert.get('threshold'),
        'opened_at': alert.get('opened_at'),
        'last_seen': alert.get('last_seen'),
        'resolved_at': alert.get('resolved_at'),
        'links': {
            'panel': _link(base_url, '/admin/alerts'),
            'alert': _link(base_url, '/admin/alerts?fingerprint=' + fingerprint),
        },
    }
    if alert.get('detail'):
        payload['detail'] = alert['detail']
    if event.get('test'):
        payload['test'] = True
    return payload


class Webhook:
    """Generic JSON webhook; disabled unless a root-owned 0600 config exists.

    Delivery never runs on the exporter's evaluation thread: `Dispatcher` owns a
    single bounded worker so a dead endpoint cannot delay a scrape or an alert.
    """

    def __init__(self, config_path=WEBHOOK_CONFIG, attempts=None, delays=(1, 5, 30),
                 timeout=None, require_owner=False, clock=time.monotonic):
        self.config_path = Path(config_path)
        self.attempts = attempts
        self.delays = delays
        self.timeout = timeout
        self.require_owner = require_owner
        self.clock = clock
        self.breaker = Breaker(failures=3, cooldown=300, clock=clock)

    def config(self):
        try:
            path = self.config_path
            if path.is_symlink() or not path.exists():
                return None
            stat = path.stat()
            if stat.st_mode & 0o077:
                return None
            # 0600 means only the owner can read: accept root or the service
            # user itself, never a third party.
            if self.require_owner and stat.st_uid not in (0, os.geteuid()):
                return None
            if stat.st_size > 32768:
                return None
            data = json.loads(path.read_text(encoding='utf-8'))
            if not isinstance(data, dict):
                return None
            url = data.get('url')
            if not isinstance(url, str) or not url.startswith(('http://', 'https://')):
                return None
            secret = data.get('secret')
            if secret is not None and not isinstance(secret, str):
                return None
            enabled = data.get('enabled', True)
            if not isinstance(enabled, bool):
                return None
            backoff = data.get('backoff')
            if not isinstance(backoff, list) or not backoff:
                backoff = list(self.delays)
            backoff = [float(_number(value, 1.0, 0.0, 60.0)) for value in backoff][:5]
            signature_header = data.get('signature_header', 'X-CloudPanel-Signature')
            if not isinstance(signature_header, str) or not re.match(r'^[A-Za-z0-9-]{1,64}$',
                                                                    signature_header):
                signature_header = 'X-CloudPanel-Signature'
            base_url = data.get('base_url')
            if not isinstance(base_url, str) or len(base_url) > 200:
                base_url = ''
            return {
                'url': url,
                'secret': secret or '',
                'headers': _safe_headers(data.get('headers')),
                'timeout': float(_number(data.get('timeout'), self.timeout or 5, 1.0, 30.0)),
                'attempts': int(_number(data.get('retries'), self.attempts or 3, 1, 5)),
                'backoff': backoff,
                'enabled': enabled,
                'base_url': base_url,
                'signature_header': signature_header,
                'routes': normalize_routes(data.get('routes')),
            }
        except (OSError, ValueError):
            return None

    def deliver(self, payload, config=None):
        """One delivery attempt chain. Returns a dict; never raises."""
        config = config or self.config()
        result = {'ok': False, 'status': None, 'attempts': 0,
                  'error': None, 'target': 'webhook'}
        if config is None:
            result['error'] = 'not_configured'
            return result
        if not config.get('enabled'):
            result['error'] = 'disabled'
            return result
        if not self.breaker.allow('webhook'):
            result['error'] = 'circuit_open'
            return result
        body = json.dumps(payload, sort_keys=True, separators=(',', ':'),
                          ensure_ascii=False).encode()
        headers = dict(config['headers'])
        headers['Content-Type'] = 'application/json'
        headers['User-Agent'] = 'cloudpanel-metrics/' + VERSION
        headers['X-CloudPanel-Event'] = str(payload.get('event') or '')
        if config['secret']:
            signature = _hmac_sha256(config['secret'].encode(), body).hex()
            headers[config['signature_header']] = 'sha256=' + signature
            headers['X-CloudPanel-Timestamp'] = str(int(time.time()))
        attempts = max(1, int(config['attempts']))
        for attempt in range(attempts):
            result['attempts'] = attempt + 1
            try:
                connection, path = _connection(config['url'], config['timeout'])
                try:
                    connection.request('POST', path, body=body, headers=headers)
                    response = connection.getresponse()
                    response.read(2048)
                    status = response.status
                finally:
                    connection.close()
                result['status'] = status
                if 200 <= status < 300:
                    result['ok'] = True
                    self.breaker.success('webhook')
                    return result
                if status == 429 or status >= 500:
                    result['error'] = 'http_%d' % status
                else:
                    result['error'] = 'http_%d' % status
                    self.breaker.failure('webhook')
                    return result
            except Exception as error:
                result['error'] = type(error).__name__.lower()
            if attempt + 1 < attempts:
                time.sleep(config['backoff'][min(attempt, len(config['backoff']) - 1)])
        self.breaker.failure('webhook')
        return result

    def send(self, event):
        """Backwards-compatible boolean helper used by the older tests."""
        return bool(self.deliver(event)['ok'])


class Dispatcher:
    """Bounded background delivery: routing, payloads and channel fan-out.

    The alert engine only ever calls `enqueue`, which is non-blocking. Keeping
    the panel usable when the webhook is down is therefore a property of this
    class, not of the caller.
    """

    def __init__(self, webhook=None, queue_size=64, email_sender=None):
        self.webhook = webhook or Webhook()
        self.queue = queue.Queue(maxsize=queue_size)
        self.email_sender = email_sender or send_email_stub
        self.thread = None
        self.stats = {'queued': 0, 'sent': 0, 'failed': 0, 'dropped': 0,
                      'emailed': 0, 'last_error': None}

    def start(self):
        if self.thread is not None:
            return
        thread = threading.Thread(target=self._run, name='alert-delivery', daemon=True)
        self.thread = thread
        thread.start()

    def enqueue(self, event):
        config = self.webhook.config()
        if config is None:
            return False
        payload = build_payload(event, config.get('base_url') or '')
        channels = route_channels(config, event)
        if not channels.get('webhook') and not channels.get('email'):
            return False
        try:
            self.queue.put_nowait((payload, channels))
        except queue.Full:
            self.stats['dropped'] += 1
            return False
        self.stats['queued'] += 1
        return True

    def _run(self):
        while True:
            payload, channels = self.queue.get()
            try:
                self._deliver(payload, channels)
            except Exception:
                self.stats['failed'] += 1
            finally:
                self.queue.task_done()

    def _deliver(self, payload, channels):
        if channels.get('webhook'):
            result = self.webhook.deliver(payload)
            if result['ok']:
                self.stats['sent'] += 1
            else:
                self.stats['failed'] += 1
                self.stats['last_error'] = result['error']
        if channels.get('email'):
            try:
                delivered = bool(self.email_sender(payload))
            except Exception:
                delivered = False
            if delivered:
                self.stats['emailed'] += 1

    def test_send(self, event=None):
        """Synchronous single delivery for the superadmin test endpoint."""
        config = self.webhook.config()
        if config is None:
            return {'ok': False, 'error': 'not_configured', 'attempts': 0,
                    'status': None, 'target': 'webhook'}
        if not config.get('enabled'):
            return {'ok': False, 'error': 'disabled', 'attempts': 0,
                    'status': None, 'target': 'webhook'}
        event = event or {'event': 'opened', 'test': True,
                          'alert': {'fingerprint': '0' * 16, 'rule': 'webhook_test',
                                    'severity': 'warning', 'scope': 'host',
                                    'summary': 'Webhook test olayı.',
                                    'opened_at': iso(), 'last_seen': iso()}}
        payload = build_payload(event, config.get('base_url') or '')
        return self.webhook.deliver(payload, config=config)


def send_email_stub(*_args, **_kwargs):
    """Email is deliberately disabled in M1: no MTA on this host."""
    return False


# --------------------------------------------------------------- alert engine
def observation(rule, scope, severity, value, threshold, summary, site_id=None, detail=None,
                key=None, samples=None, sustained=False):
    if not RULE_RE.match(rule):
        raise ValueError('invalid rule name')
    if site_id is not None and not SITE_RE.match(site_id):
        raise ValueError('invalid site id')
    if key is not None and not SITE_RE.match(key):
        raise ValueError('invalid fingerprint key')
    item = {
        'rule': rule, 'scope': scope, 'severity': severity, 'site_id': site_id,
        'value': value, 'threshold': threshold, 'summary': summary[:300],
        'detail': detail or {},
        'fingerprint': sha_fingerprint(rule, scope, key or site_id),
    }
    if samples is not None:
        item['samples'] = int(samples)
    if sustained:
        item['sustained'] = True
    return item


def disk_forecast_days(used, daily):
    """Days until the disk is full, from daily averages [(days_ago, percent)].

    The growth per day is the smaller of the median day-to-day change and the
    net change of the whole window: one big upload moves only the second,
    a backup rotation (small rises, then a drop) only the first. Returns
    FORECAST_MAX_DAYS when the disk does not grow and None without enough days.
    """
    points = sorted(((int(ago), float(value)) for ago, value in daily), reverse=True)
    if used is None or len(points) < FORECAST_MIN_POINTS or points[-1][0] != 0:
        return None
    steps = sorted((new - old) / (before - after)
                   for (before, old), (after, new) in zip(points, points[1:]))
    middle = len(steps) // 2
    median = steps[middle] if len(steps) % 2 else (steps[middle - 1] + steps[middle]) / 2
    growth = min(median, (points[-1][1] - points[0][1]) / points[0][0])
    if growth <= 0:
        return FORECAST_MAX_DAYS
    return round(min(FORECAST_MAX_DAYS, max(0.0, 100.0 - used) / growth), 1)


# firewall_rules.OUT_RULES
OUTBOUND_TEXT = {
    'listed': 'saldırgan listesindeki bir adrese bağlandı', 'scan': 'çok sayıda adresi tarıyor',
    'flood': 'tek adrese olağandışı yoğunlukta veri ya da bağlantı gönderiyor',
    'odd': 'kripto madenciliği ya da botnet yönetiminde kullanılan bir porta bağlandı',
    'mail': 'sunucuyu atlayıp doğrudan e-posta göndermeye çalıştı', 'inner': 'sunucunun iç servislerine ulaşmaya çalıştı',
}


def observations_from(signals, thresholds=THRESHOLDS, now=None):
    """Pure rule table. Absent signals produce no observation (never crash)."""
    now = now or time.time()
    found = []

    def add(rule, scope, severity, value, threshold, summary, site_id=None, detail=None,
            samples=None, sustained=False, key=None):
        found.append(observation(rule, scope, severity, value, threshold, summary, site_id,
                                 detail, key=key, samples=samples, sustained=sustained))

    def number(name, default=None):
        value = signals.get(name, default)
        return value if isinstance(value, (int, float)) else default

    disk = number('host_disk_used_percent')
    if disk is not None:
        if disk >= thresholds['disk_crit']:
            add('disk_used', 'host', 'critical', disk, thresholds['disk_crit'],
                'Disk kullanımı %%%.1f; kritik eşik %%%.0f.' % (disk, thresholds['disk_crit']))
        elif disk >= thresholds['disk_warn']:
            add('disk_used', 'host', 'warning', disk, thresholds['disk_warn'],
                'Disk kullanımı %%%.1f; uyarı eşiği %%%.0f.' % (disk, thresholds['disk_warn']))
        forecast = signals.get('disk_forecast_days')
        if isinstance(forecast, (int, float)) and 0 <= forecast < FORECAST_WARN_DAYS:
            add('disk_forecast', 'host', 'warning', forecast, FORECAST_WARN_DAYS,
                'Diskin 14 gün içinde dolması bekleniyor (yaklaşık %.0f gün).' % forecast)

    inode = number('host_inode_used_percent')
    if inode is not None:
        if inode >= thresholds['inode_crit']:
            add('inode_used', 'host', 'critical', inode, thresholds['inode_crit'],
                'Inode kullanımı %%%.1f; kritik eşik %%%.0f.' % (inode, thresholds['inode_crit']))
        elif inode >= thresholds['inode_warn']:
            add('inode_used', 'host', 'warning', inode, thresholds['inode_warn'],
                'Inode kullanımı %%%.1f; uyarı eşiği %%%.0f.' % (inode, thresholds['inode_warn']))

    total, available = number('host_mem_total_bytes'), number('host_mem_available_bytes')
    if total and available is not None:
        percent = 100.0 * available / total
        if percent < thresholds['mem_available_crit']:
            add('mem_available', 'host', 'critical', round(percent, 2), thresholds['mem_available_crit'],
                'Kullanılabilir bellek %%%.1f; kritik sınır %%%.0f.' % (percent, thresholds['mem_available_crit']))
        elif percent < thresholds['mem_available_warn']:
            add('mem_available', 'host', 'warning', round(percent, 2), thresholds['mem_available_warn'],
                'Kullanılabilir bellek %%%.1f; uyarı sınırı %%%.0f.' % (percent, thresholds['mem_available_warn']))

    swap = number('host_swap_used_percent')
    if swap is not None:
        if swap > thresholds['swap_crit']:
            add('swap_used', 'host', 'critical', swap, thresholds['swap_crit'],
                'Takas kullanımı %%%.1f; kritik eşik %%%.0f.' % (swap, thresholds['swap_crit']))
        elif swap > thresholds['swap_warn']:
            add('swap_used', 'host', 'warning', swap, thresholds['swap_warn'],
                'Takas kullanımı %%%.1f; uyarı eşiği %%%.0f.' % (swap, thresholds['swap_warn']))

    load1 = number('host_load1')
    if load1 is not None:
        if load1 > thresholds['load1_crit']:
            add('load1', 'host', 'critical', load1, thresholds['load1_crit'],
                '1 dakikalık yük %.2f; kritik eşik %.1f.' % (load1, thresholds['load1_crit']))
        elif load1 > thresholds['load1_warn']:
            add('load1', 'host', 'warning', load1, thresholds['load1_warn'],
                '1 dakikalık yük %.2f; uyarı eşiği %.1f.' % (load1, thresholds['load1_warn']))

    oom = number('oom_kill_delta')
    if oom is not None and oom > 0:
        add('oom_kill', 'host', 'warning', oom, 0, 'OOM killer %d süreç sonlandırdı.' % oom)

    api_up = number('control_api_up')
    if api_up == 0:
        add('control_api_down', 'host', 'critical', 0, 1, 'Kontrol API /health yanıt vermiyor.')

    fivexx = number('control_api_5xx')
    if fivexx is not None:
        if fivexx > thresholds['api_5xx_crit']:
            add('control_api_5xx', 'host', 'critical', fivexx, thresholds['api_5xx_crit'],
                'Son 5 dakikada %d adet 5xx yanıtı; kritik eşik %d.' % (fivexx, thresholds['api_5xx_crit']))
        elif fivexx > thresholds['api_5xx_warn']:
            add('control_api_5xx', 'host', 'warning', fivexx, thresholds['api_5xx_warn'],
                'Son 5 dakikada %d adet 5xx yanıtı; uyarı eşiği %d.' % (fivexx, thresholds['api_5xx_warn']))

    p95 = number('control_api_p95')
    if p95 is not None:
        samples = number('control_api_latency_samples', 0)
        window = number('control_api_latency_window', 60)
        maximum = number('control_api_latency_max')
        p50 = number('control_api_p50')
        # Low traffic alone is not evidence of health: when even the median is
        # over the warning line, every request is slow and the sample gate is
        # overridden so a real slowdown is never hidden.
        sustained = p50 is not None and p50 > thresholds['latency_warn']
        detail = {'samples': samples, 'window_seconds': window,
                  'max': maximum, 'p50': p50}
        # p95 is only meaningful with enough requests in the window: below the
        # minimum the "p95" is the slowest request, which is why the engine's
        # min_samples gate (not this table) decides whether to open.
        if p95 > thresholds['latency_crit']:
            add('control_api_latency', 'host', 'critical', p95, thresholds['latency_crit'],
                'API p95 gecikmesi %.2f sn; kritik eşik %.1f sn (%d örnek).'
                % (p95, thresholds['latency_crit'], samples), None, detail, samples,
                sustained)
        elif p95 > thresholds['latency_warn']:
            add('control_api_latency', 'host', 'warning', p95, thresholds['latency_warn'],
                'API p95 gecikmesi %.2f sn; uyarı eşiği %.1f sn (%d örnek).'
                % (p95, thresholds['latency_warn'], samples), None, detail, samples,
                sustained)

    oldest = number('jobs_oldest_open_seconds')
    if oldest is not None and oldest > thresholds['job_stuck_warn']:
        critical = oldest > thresholds['job_stuck_crit']
        add('job_stuck', 'global', 'critical' if critical else 'warning', oldest,
            thresholds['job_stuck_crit'] if critical else thresholds['job_stuck_warn'],
            'En eski açık iş %d dakikadır sürüyor.' % (oldest // 60))

    failures = number('job_failure_15m')
    if failures is not None:
        if failures >= thresholds['job_failure_crit']:
            add('job_failure_spike', 'global', 'critical', failures, thresholds['job_failure_crit'],
                'Son 15 dakikada %d başarısız iş.' % failures)
        elif failures >= thresholds['job_failure_warn']:
            add('job_failure_spike', 'global', 'warning', failures, thresholds['job_failure_warn'],
                'Son 15 dakikada %d başarısız iş.' % failures)

    for item in signals.get('tls', []):
        days = item.get('days')
        if days is None:
            continue
        if days < thresholds['tls_crit']:
            add('tls_expiry', 'site', 'critical', days, thresholds['tls_crit'],
                '%s sertifikası %d gün içinde doluyor.' % (item.get('domain', item['site']), days),
                item['site'], {'domain': item.get('domain')})
        elif days < thresholds['tls_warn']:
            add('tls_expiry', 'site', 'warning', days, thresholds['tls_warn'],
                '%s sertifikası %d gün içinde doluyor.' % (item.get('domain', item['site']), days),
                item['site'], {'domain': item.get('domain')})

    ca_days = number('ca_expiry_days')
    if ca_days is not None:
        if ca_days < thresholds['ca_crit']:
            add('ca_expiry', 'host', 'critical', ca_days, thresholds['ca_crit'],
                'Yerel CA sertifikası %d gün içinde doluyor.' % ca_days)
        elif ca_days < thresholds['ca_warn']:
            add('ca_expiry', 'host', 'warning', ca_days, thresholds['ca_warn'],
                'Yerel CA sertifikası %d gün içinde doluyor.' % ca_days)

    unverified = number('backup_unverified_24h')
    if unverified:
        add('backup_unverified', 'host', 'critical', unverified, 0,
            '24 saatten eski %d yedek dogrulanmadi.' % int(unverified))

    verify = signals.get('backup_verify')
    if isinstance(verify, dict) and verify.get('status') == 'failed':
        detail = re.sub(
            r'(?i)(token|password|passwd|secret|authorization|private[_-]?key|api[_-]?key)'
            r'(\s*[=:]\s*)[^\s,;]+', r'\1\2<redacted>', str(verify.get('detail') or ''))
        detail = re.sub(r'[\x00-\x1f\x7f]+', ' ', detail).strip()[:180]
        summary = 'Yedek dogrulamasi basarisiz'
        if detail:
            summary += ': ' + detail
        summary += '. `sudo cloudpanel-backup verify` calistirin ve artefakti inceleyin.'
        add('backup_verify_failed', 'host', 'critical', 1, 0, summary[:300],
            None, {'job_id': verify.get('job_id')})

    for item in signals.get('backups') or []:
        age = item.get('age_seconds')
        if age is None:
            continue
        # One fingerprint per source: two stale roots must open two rows, and a
        # recovered root must not clear another root's alert.
        key = re.sub(r'[^A-Za-z0-9._-]', '-', str(item.get('source') or 'backup'))[:64]
        if age > thresholds['backup_crit']:
            add('backup_stale', 'source', 'critical', age, thresholds['backup_crit'],
                '%s yedeği %.0f saattir güncellenmedi.' % (item.get('source', 'yerel'), age / 3600),
                None, {'source': item.get('source')}, key=key)
        elif age > thresholds['backup_warn']:
            add('backup_stale', 'source', 'warning', age, thresholds['backup_warn'],
                '%s yedeği %.0f saattir güncellenmedi.' % (item.get('source', 'yerel'), age / 3600),
                None, {'source': item.get('source')}, key=key)

    # Optional legacy root (CloudPanel's own snapshots): low severity only, and
    # never allowed to escalate to the hourly backup_stale rule.
    for item in signals.get('clp_backups') or []:
        age = item.get('age_seconds')
        if age is None:
            continue
        if age > thresholds['clp_backup_warn']:
            key = re.sub(r'[^A-Za-z0-9._-]', '-', str(item.get('source') or 'clp_backups'))[:64]
            add('clp_backup_stale', 'source', 'warning', age, thresholds['clp_backup_warn'],
                '%s yedeği %d gündür güncellenmedi (isteğe bağlı kaynak).'
                % (item.get('source', 'clp_backups'), age // 86400),
                None, {'source': item.get('source')}, key=key)

    dns = signals.get('dns') or {}
    if dns.get('configured') is False:
        dns = {}  # PowerDNS not installed on this host: nothing to watch
    elif dns.get('expected') is None:
        dns = dict(dns, expected=signals.get('dns_expected'))
    if dns.get('up') is False:
        add('dns_drift', 'host', 'critical', 0, 1, 'PowerDNS API yanıt vermiyor.')
    elif dns.get('expected') is not None and dns.get('actual') is not None and dns['expected'] != dns['actual']:
        add('dns_drift', 'host', 'warning', dns['actual'], dns['expected'],
            'Beklenen %d DNS bölgesi, bulunan %d.' % (dns['expected'], dns['actual']))

    mariadb = signals.get('mariadb') or {}
    if mariadb.get('ok') is False:
        add('mariadb_down', 'host', 'critical', 0, 1, 'MariaDB durum sorgusu başarısız.')
    docker = signals.get('docker') or {}
    if int(docker.get('failures') or 0) >= DOCKER_FAILURE_THRESHOLD:
        add('docker_down', 'host', 'critical', int(docker.get('failures') or 0),
            DOCKER_FAILURE_THRESHOLD,
            'Docker toplayıcısı %d ardışık çalıştırmada başarısız.' % DOCKER_FAILURE_THRESHOLD)
    pg = signals.get('pg') or {}
    if pg.get('ok') is False:
        add('pg_down', 'host', 'critical', 0, 1, 'PostgreSQL sorgusu başarısız.')


    clock = signals.get('clock') or {}
    offset = clock.get('offset')
    if clock.get('synced') is False:
        add('clock_unsynced', 'host', 'warning', 0, 1,
            'Sunucu saati NTP ile eşitlenmiyor (chrony).')
    if isinstance(offset, (int, float)) and abs(offset) >= CLOCK_WARN_SECONDS:
        severe = abs(offset) >= CLOCK_CRITICAL_SECONDS
        add('clock_drift', 'host', 'critical' if severe else 'warning', abs(offset),
            CLOCK_CRITICAL_SECONDS if severe else CLOCK_WARN_SECONDS,
            'Sunucu saati %.1f sn kaymış (2FA kodları ve sertifikalar etkilenir).' % offset)

    # One alert per failed unit; it stays open while systemd reports the unit
    # failed and resolves once it runs again (or `systemctl reset-failed`).
    for unit in signals.get('failed_units') or []:
        platform = unit.startswith(PLATFORM_UNIT_PREFIXES)
        add('systemd_failure', 'host', 'critical' if platform else 'warning', 1, 0,
            'systemd birimi başarısız: %s' % unit, None, {'unit': unit},
            key=_sha256(unit.encode()).hex()[:32])

    for unit in signals.get('stalled_timers') or []:
        add('systemd_failure', 'host', 'critical', 1, 0,
            'Zamanlanmış iş durmuş, bir daha çalışmayacak: %s' % unit, None, {'unit': unit},
            key=_sha256(('stalled:' + unit).encode()).hex()[:32])

    for item in signals.get('collector_stale', []):
        add('collector_stale', 'host', 'warning', item.get('age_seconds'), item.get('limit'),
            '%s toplayıcı anlık görüntüsü güncel değil.' % item.get('name'),
            None, {'source': item.get('name')})

    malware = signals.get('malware') or {}
    for item in malware.get('sites') or []:
        counts = item.get('counts') or {}
        critical, warning = int(counts.get('critical') or 0), int(counts.get('warning') or 0)
        sample = list(dict.fromkeys(
            f.get('path') for f in item.get('findings') or [] if isinstance(f, dict)))[:3]
        if critical:
            add('webshell_suspect', 'site', 'critical', critical, 0,
                '%s: %d şüpheli dosya (webshell imzası): %s' % (
                    item['domain'], critical, ', '.join(sample)),
                None, {'domain': item['domain'], 'findings': item.get('findings')},
                key=item['domain'])
        elif warning:
            add('php_file_changed', 'site', 'warning', warning, 0,
                '%s: taban çizgisinden sonra %d PHP dosyası eklendi/değişti: %s' % (
                    item['domain'], warning, ', '.join(sample)),
                None, {'domain': item['domain'], 'findings': item.get('findings')},
                key=item['domain'])
    if malware.get('incomplete'):
        partial = [item['domain'] for item in malware.get('sites') or [] if item.get('truncated')]
        add('malware_scan_incomplete', 'host', 'warning', len(partial), 0,
            'Zararlı dosya taraması sınıra takıldı, bazı dosyalar taranmadı: %s' % (
                ', '.join(partial[:5]) or malware['incomplete']),
            None, {'error': malware['incomplete'], 'domains': partial[:20]}, key='malware-scan')
    host_findings = malware.get('host_findings') or []
    if host_findings:
        add('webshell_suspect', 'host', 'critical', len(host_findings), 0,
            'Ortak tmp dizinlerinde site kullanıcısına ait PHP: %s' % ', '.join(
                str(f.get('path')) for f in host_findings[:3]),
            None, {'findings': host_findings}, key='shared-tmp')
    hardening = signals.get('hardening') or {}
    clp = [f for f in hardening.get('clp_unexpected') or [] if isinstance(f, dict)]
    if clp:
        add('clp_sudo_unexpected', 'host', 'critical', len(clp), 0,
            'clp beklenmeyen root komutu çalıştırdı: %s' % ', '.join(
                str(f.get('command'))[:80] for f in clp[-3:]),
            None, {'commands': clp[-20:]}, key='clp-sudo')
    if hardening.get('failed'):
        add('host_hardening_drift', 'host', 'warning', len(hardening['failed']), 0,
            'Sunucu sertleştirmesi uygulanamadı: %s' % '; '.join(
                str(x)[:120] for x in hardening['failed'][:3]),
            None, {'failed': hardening['failed']}, key='hardening')
    egress = signals.get('egress') or {}
    egress_state = egress.get('posture')
    if isinstance(egress_state, dict) and not egress_state.get('ok'):
        problems = ', '.join(str(p) for p in egress_state.get('problems') or []) or 'bilinmiyor'
        add('egress_policy_broken', 'host', 'critical', 1, 0,
            'Site kullanıcısı ağ politikası eksik/bozuk (%s): komşu PHP-FPM portları '
            've 8443 site kullanıcılarına açık olabilir.' % problems,
            None, {'problems': egress_state.get('problems'),
                   'missing_uids': egress_state.get('missing_uids'),
                   'open_forbidden': egress_state.get('open_forbidden'),
                   'config_error': egress_state.get('config_error')})
    posture = signals.get('posture') or {}
    ui = posture.get('clp_ui') or {}
    if ui.get('active_units') and not ui.get('auto_off_pending'):
        add('clp_ui_exposed', 'host', 'warning', len(ui['active_units']), 0,
            'CloudPanel web arayüzü otomatik kapanma olmadan açık (%s); '
            '`cloudpanel-clp-ui off` ile kapatın.' % ', '.join(ui['active_units']),
            None, {'units': ui['active_units']})
    php = posture.get('hardening') or {}
    if php and not php.get('ok'):
        drift = php.get('drift') or []
        add('hardening_drift', 'host', 'warning', php.get('drift_count') or 0, 0,
            'PHP sertleştirme/vhost koruması sapması: %s' % (
                ', '.join('%s %s' % (d.get('kind'), d.get('domain')) for d in drift[:3])
                or php.get('error') or ', '.join(php.get('errors') or []) or 'bilinmiyor'),
            None, {'drift': drift, 'errors': php.get('errors'), 'error': php.get('error')})
    limit = signals.get('mail_limit') or {}
    for account, item in sorted((limit.get('quarantine') or {}).items()):
        if not SITE_RE.match(str(account)) or not isinstance(item, dict) or not item.get('count'):
            continue
        add('mail_rate_limited', 'site', 'warning', item['count'], limit.get('per_hour') or 0,
            '%s saatlik mail limitini (%s) aştı; %d ileti karantinada. İncele: '
            '`cloudpanel-mail-limit list`, sonra `release`/`purge --user %s`.' % (
                account, limit.get('per_hour'), item['count'], account),
            None, {'account': account, 'count': item['count']}, key=account)
    pkgs = posture.get('packages') or {}
    if pkgs.get('baseline') and not pkgs.get('ok'):
        add('cloudpanel_update_unverified', 'host', 'warning', len(pkgs.get('changed') or []), 0,
            'CloudPanel/nginx/PHP paketleri doğrulanmış sürümden farklı (%s); güncelleme '
            '`cloudpanel-safe-update` dışında yapılmış. `cloudpanel-safe-update --post-only` '
            'çalıştırın.' % ', '.join('%s %s→%s' % (c.get('package'), c.get('verified'), c.get('current'))
                                       for c in (pkgs.get('changed') or [])[:3]),
            None, {'changed': pkgs.get('changed')})
    for account, destinations in sorted((egress.get('recent') or {}).items()):
        if not SITE_RE.match(str(account)) or not isinstance(destinations, dict):
            continue
        total = sum(v for v in destinations.values() if isinstance(v, int))
        add('egress_blocked', 'site', 'warning', total, 0,
            '%s kullanıcısının engellenen bağlantıları: %s' % (
                account, ', '.join(list(destinations)[:3])),
            None, {'account': account, 'destinations': destinations}, key=account)

    for item in (signals.get('outbound') or {}).get('findings') or []:
        if not isinstance(item, dict) or item.get('rule') not in OUTBOUND_TEXT:
            continue
        detail = item.get('detail') if isinstance(item.get('detail'), dict) else {}
        add('outbound_suspicious', 'host', 'warning', 1, 0,
            '%s: %s (%s). Güvenlik Duvarı › Dışarı çıkış' % (
                str(item.get('name'))[:120], OUTBOUND_TEXT[item['rule']],
                ' '.join(label + str(detail[key]) for key, label in (('address', ''), ('port', 'port ')) if detail.get(key))),
            None, {'owner': item.get('owner'), 'rule': item['rule'], **detail},
            key=re.sub(r'[^A-Za-z0-9._-]', '-', '%s-%s' % (item['rule'], item.get('owner')))[:64])

    site_down_observations(signals, add)
    return found


def unknown_rules(signals):
    """Rules whose source has no reading right now.

    Without a reading `observations_from` is silent, which looks the same as
    healthy; the engine keeps the open alerts of these rules as they are.
    (site_down has its own hold, see site_down_observations.)
    """
    def known(name):
        return signals.get(name) is not None

    def part(name, key):
        return bool((signals.get(name) or {}).get(key))

    dns, clock = signals.get('dns') or {}, signals.get('clock') or {}
    egress = signals.get('egress') or {}
    # `tls` is always set by a successful database snapshot.
    database = 'tls' in signals
    # Also usable when the scan was cut short: it keeps the findings of files it
    # did not reach, so a finding that is absent is really gone.
    malware = known('malware')
    has_reading = {
        'disk_used': known('host_disk_used_percent'),
        'disk_forecast': known('host_disk_used_percent') and known('disk_forecast_days'),
        'inode_used': known('host_inode_used_percent'),
        'mem_available': known('host_mem_available_bytes'),
        'swap_used': known('host_swap_used_percent'),
        'load1': known('host_load1'),
        'oom_kill': known('oom_kill_delta'),
        'control_api_down': known('control_api_up'),
        'control_api_5xx': known('control_api_5xx'),
        'control_api_latency': known('control_api_p95'),
        'job_stuck': known('jobs_oldest_open_seconds'),
        'job_failure_spike': known('job_failure_15m'),
        'backup_unverified': known('backup_unverified_24h'),
        'backup_verify_failed': database, 'tls_expiry': database,
        'ca_expiry': 'ca_expiry_days' in signals,  # None = no local CA on this host
        'backup_stale': known('backups'), 'clp_backup_stale': known('clp_backups'),
        'dns_drift': (dns.get('configured') is False or dns.get('up') is False
                      or (dns.get('up') is True and dns.get('actual') is not None
                          and (dns.get('expected') is not None or known('dns_expected')))),
        'mariadb_down': known('mariadb'), 'docker_down': known('docker'), 'pg_down': known('pg'),
        'clock_unsynced': clock.get('synced') is not None,
        'clock_drift': clock.get('offset') is not None,
        'systemd_failure': known('failed_units'),
        'collector_stale': known('collector_stale'),
        'webshell_suspect': malware, 'php_file_changed': malware,
        'malware_scan_incomplete': malware,
        'clp_sudo_unexpected': known('hardening'), 'host_hardening_drift': known('hardening'),
        'egress_blocked': known('egress'), 'outbound_suspicious': known('outbound'),
        'egress_policy_broken': egress.get('posture') is not None,
        'clp_ui_exposed': part('posture', 'clp_ui'),
        'hardening_drift': part('posture', 'hardening'),
        'cloudpanel_update_unverified': part('posture', 'packages'),
        'mail_rate_limited': known('mail_limit'),
    }
    return {rule for rule, reading in has_reading.items() if not reading}


# ------------------------------------------------------ site availability
# The root collector probes every ready, unsuspended site once a minute
# and carries consecutive streaks in uptime.json (fail_streak / ok_streak), so
# "two failed probes" is counted per probe, not per 30 s evaluation. A site
# opens after SITE_DOWN_FAILURES failed probes and resolves after
# SITE_DOWN_RECOVERIES healthy ones; in between, and whenever the snapshot is
# stale, missing or reports a failed site query, the open alert is held
# (samples=0 against min_samples=1: neither opened nor resolved).
SITE_DOWN_FAILURES = 2
SITE_DOWN_RECOVERIES = 2
UPTIME_STALE_SECONDS = 180
UPTIME_SITE_LIMIT = 300
UPTIME_ERROR_RE = re.compile(r'^[a-z0-9_]{1,20}$')
UPTIME_DOMAIN_RE = re.compile(r'^[a-z0-9][a-z0-9.-]{1,251}[a-z0-9]$')
SITE_DOWN_REASONS = {
    'timeout': 'zaman aşımı', 'refused': 'bağlantı reddedildi', 'connect': 'bağlantı hatası',
    'tls': 'TLS hatası', 'protocol': 'geçersiz yanıt', 'error': 'hata',
}


def site_down_reason(status, error):
    if isinstance(status, int) and status >= 500:
        return 'HTTP %d' % status
    return SITE_DOWN_REASONS.get(error, 'hata')


def site_down_observations(signals, add):
    uptime = signals.get('uptime')
    if not isinstance(uptime, dict) or not uptime.get('fresh'):
        for site_id in signals.get('site_down_open') or []:
            add('site_down', 'site', 'critical', 0, 500, 'Erişilebilirlik verisi güncel değil.',
                site_id, {}, samples=0)
        return
    for item in uptime.get('sites') or []:
        if item.get('skipped') in ('suspended', 'stopped') or not isinstance(item.get('up'), bool):
            continue
        fail, ok = item.get('fail_streak') or 0, item.get('ok_streak') or 0
        detail = {'domain': item['domain'], 'status': item.get('status'),
                  'error': item.get('error'), 'mode': item.get('mode'),
                  'checked_at': item.get('checked_at'), 'ms': item.get('ms'),
                  'fail_streak': fail}
        if fail >= SITE_DOWN_FAILURES:
            add('site_down', 'site', 'critical',
                item.get('status') if isinstance(item.get('status'), int) else 0, 500,
                '%s yanıt vermiyor (%s).' % (item['domain'],
                                             site_down_reason(item.get('status'), item.get('error'))),
                item['site_id'], detail, samples=1)
        elif fail or ok < SITE_DOWN_RECOVERIES:
            add('site_down', 'site', 'critical', 0, 500, '%s kontrol ediliyor.' % item['domain'],
                item['site_id'], detail, samples=0)


def parse_uptime_snapshot(data, age):
    """Validated view of uptime.json; `fresh` gates every open/resolve."""
    fresh = (isinstance(data, dict) and data.get('ok') is True and age is not None
             and age <= UPTIME_STALE_SECONDS and isinstance(data.get('sites'), list))
    sites = []
    for item in (data.get('sites') if isinstance(data, dict) and isinstance(data.get('sites'), list) else [])[:UPTIME_SITE_LIMIT]:
        if not isinstance(item, dict):
            continue
        site_id, domain = item.get('site_id'), item.get('domain')
        if not isinstance(site_id, str) or not SITE_RE.match(site_id):
            continue
        if not isinstance(domain, str) or not UPTIME_DOMAIN_RE.match(domain):
            continue

        def count(key):
            value = item.get(key)
            return value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0
        status = item.get('status')
        error = item.get('error')
        skipped = item.get('skipped')
        sites.append({
            'site_id': site_id, 'domain': domain,
            'up': item.get('up') if isinstance(item.get('up'), bool) else None,
            'status': status if isinstance(status, int) and not isinstance(status, bool) else None,
            'error': error if isinstance(error, str) and UPTIME_ERROR_RE.match(error) else None,
            'ms': count('ms') if item.get('ms') is not None else None,
            'mode': item.get('mode') if item.get('mode') in ('https', 'http') else None,
            'checked_at': str(item.get('checked_at'))[:40] if item.get('checked_at') else None,
            'skipped': skipped if skipped in ('suspended', 'stopped', 'budget') else None,
            'fail_streak': count('fail_streak'), 'ok_streak': count('ok_streak'),
        })
    return {'fresh': bool(fresh), 'age': age, 'sites': sites}


DEFAULT_POLICY = {
    'breaches': BREACH_SAMPLES,
    'healthy': HEALTHY_SAMPLES,
    'reopen_cooldown': 0,
    'min_samples': 0,
    'escalate': 1,
}

# A rule opens only after N consecutive breaching evaluations and resolves only
# after N consecutive healthy ones. Latency is deliberately slower than the
# default: a single admin request can dominate a small p95 sample, so four
# breaches over two minutes of the same 5-minute window are required.
ALERT_POLICY = {
    # Host load is spiky (a deploy, a backup, a scan). Only a state that lasts
    # is worth an alert, and only a lasting critical level (`escalate`
    # consecutive samples) counts as critical. One evaluation = 30 s.
    'load1': {'breaches': 10, 'healthy': 10, 'escalate': 10, 'reopen_cooldown': 1800},
    'swap_used': {'breaches': 10, 'healthy': 10, 'escalate': 10, 'reopen_cooldown': 3600},
    'mem_available': {'breaches': 4, 'healthy': 4, 'escalate': 4, 'reopen_cooldown': 1800},
    # Recomputed once an hour; resolves after two hourly readings without it.
    'disk_forecast': {'breaches': 2, 'healthy': 240, 'reopen_cooldown': 86400},
    # A kill is a single event, not a state: open at once, stay visible for 1 h.
    'oom_kill': {'breaches': 1, 'healthy': 120},
    'control_api_latency': {'breaches': 4, 'healthy': 4,
                            'reopen_cooldown': 1800,
                            'min_samples': LATENCY_MIN_SAMPLES},
    # Host reachability is binary and probed with retries; after a transient
    # timeout the same rule must not re-open for another 30 minutes. A real
    # outage still opens on the first failed cycle because the probe itself
    # already retried and used its process-level fallback.
    'mariadb_down': {'breaches': 1, 'healthy': 2, 'reopen_cooldown': 1800},
    'control_api_down': {'breaches': 1, 'healthy': 2, 'reopen_cooldown': 1800},
    # `docker_down` only reaches evaluation after three consecutive failed
    # collections (counted in collect_snapshots), so a single transient
    # `docker ps` error never pages.
    'docker_down': {'breaches': 1, 'healthy': 2, 'reopen_cooldown': 1800},
    # Security signals come from a 15-minute scan, not a noisy probe: the first
    # sighting opens the alert, and it stays open until the file is gone or
    # accepted (two clean scans) so a shell is never auto-resolved by a blip.
    'webshell_suspect': {'breaches': 1, 'healthy': 2},
    'php_file_changed': {'breaches': 1, 'healthy': 2},
    'malware_scan_incomplete': {'breaches': 1, 'healthy': 2},
    'egress_blocked': {'breaches': 1, 'healthy': 2, 'reopen_cooldown': 3600},
    'outbound_suspicious': {'breaches': 1, 'healthy': 2, 'reopen_cooldown': 3600},
    'egress_policy_broken': {'breaches': 1, 'healthy': 2},
    'clp_ui_exposed': {'breaches': 1, 'healthy': 2},
    'cloudpanel_update_unverified': {'breaches': 1, 'healthy': 2},
    'mail_rate_limited': {'breaches': 1, 'healthy': 2},
    # The 60 s reconcile timer repairs most drift before the next scan; only a
    # drift seen on two consecutive evaluations of a fresh snapshot pages.
    'hardening_drift': {'breaches': 2, 'healthy': 2},
    # cloudpanel-host-hardening (15 min): an unexpected clp root command stays
    # open until an operator runs `cloudpanel-host-hardening ack`.
    'clp_sudo_unexpected': {'breaches': 1, 'healthy': 2},
    'host_hardening_drift': {'breaches': 1, 'healthy': 2},
    # Streaks are counted per probe by the collector (2 failed / 2 healthy);
    # samples=0 observations hold an open alert while the evidence is mixed
    # or stale.
    'site_down': {'breaches': 1, 'healthy': 1, 'min_samples': 1},
}


def policy_for(rule, policy=None):
    merged = dict(DEFAULT_POLICY)
    merged.update(ALERT_POLICY.get(rule, {}))
    merged.update((policy or {}).get(rule, {}))
    return merged


# Rules whose flapping is tracked per site: one unstable site must not
# silence the same rule for every other site.
PER_SITE_FLAP_RULES = frozenset({'site_down'})


def flap_source(rule, site_id=None):
    if rule in PER_SITE_FLAP_RULES and site_id:
        return '%s.%s' % (rule, site_id)
    return rule


class FlapDetector:
    """Counts completed open/close cycles per source in a sliding window.

    A source that produced more than `max_cycles` cycles inside `window`
    seconds is suppressed for `duration` seconds and reported once through the
    single `alert_flapping` fingerprint. The cycle list is cleared when the
    suppression starts so the next episode is counted from zero.
    """

    def __init__(self, window=FLAP_WINDOW, max_cycles=FLAP_MAX_CYCLES,
                 duration=FLAP_SUPPRESS, state_path=None, clock=time.time):
        self.window = window
        self.max_cycles = max_cycles
        self.duration = duration
        self.state_path = Path(state_path) if state_path else None
        self.clock = clock
        self.cycles = {}
        self.until = {}
        self.spans = {}
        self.load()

    # -- persistence (best effort; a corrupt file is ignored)
    def load(self):
        if not self.state_path:
            return
        try:
            data = json.loads(self.state_path.read_text(encoding='utf-8'))
            cycles = data.get('cycles') or {}
            until = data.get('until') or {}
            spans = data.get('spans') or {}
            self.cycles = {str(key): [float(item) for item in value]
                           for key, value in cycles.items() if isinstance(value, list)}
            self.until = {str(key): float(value) for key, value in until.items()
                          if isinstance(value, (int, float))}
            self.spans = {str(key): [value[0], value[1], int(value[2])]
                          for key, value in spans.items()
                          if isinstance(value, list) and len(value) == 3}
        except (OSError, ValueError, TypeError):
            self.cycles, self.until, self.spans = {}, {}, {}

    def save(self):
        if not self.state_path:
            return
        try:
            atomic_write(self.state_path, json.dumps(
                {'cycles': self.cycles, 'until': self.until, 'spans': self.spans},
                sort_keys=True), mode=0o600)
        except OSError:
            pass

    def is_suppressed(self, source, now=None):
        now = self.clock() if now is None else now
        until = self.until.get(source)
        if until is None:
            return False
        if now >= until:
            self.until.pop(source, None)
            self.spans.pop(source, None)
            return False
        return True

    def suppressed(self, now=None):
        now = self.clock() if now is None else now
        return sorted(source for source in list(self.until)
                      if self.is_suppressed(source, now))

    def record_cycle(self, source, now=None):
        """Record one completed open/close cycle; True when it starts suppression."""
        now = self.clock() if now is None else now
        if source == 'alert_flapping' or self.is_suppressed(source, now):
            return False
        recent = [stamp for stamp in self.cycles.get(source, [])
                  if now - stamp <= self.window]
        recent.append(now)
        self.cycles[source] = recent
        if len(recent) > self.max_cycles:
            self.until[source] = now + self.duration
            self.spans[source] = [recent[0], now, len(recent)]
            self.cycles[source] = []
            self.save()
            return True
        self.save()
        return False

    def info(self, source, now=None):
        now = self.clock() if now is None else now
        span = self.spans.get(source) or [None, None, 0]
        until = self.until.get(source)
        return {
            'source': source,
            'cycles': int(span[2]),
            'window_seconds': self.window,
            'first_cycle_at': iso(span[0]) if span[0] else None,
            'last_cycle_at': iso(span[1]) if span[1] else None,
            'suppressed_until': iso(until) if until and until > now else None,
        }


class Suppressions:
    """Explicit, expiring suppression file for known noisy periods.

    There is no built-in rule list: a rule is suppressed only when a
    root-writable file names it and carries an expiry. This is the seam a
    test-run harness uses, and it cannot accidentally hide a persistent
    problem because the file both names the rule and expires.
    """

    def __init__(self, path=SUPPRESS_FILE, clock=time.time):
        self.path = Path(path)
        self.clock = clock

    def active(self, now=None):
        now = self.clock() if now is None else now
        try:
            if self.path.is_symlink() or not self.path.exists():
                return {}
            if self.path.stat().st_size > 16384:
                return {}
            data = json.loads(self.path.read_text(encoding='utf-8'))
        except (OSError, ValueError):
            return {}
        rules = data.get('rules') if isinstance(data, dict) else None
        if not isinstance(rules, dict):
            return {}
        active = {}
        for rule, entry in rules.items():
            if not isinstance(rule, str) or not RULE_RE.match(rule):
                continue
            if not isinstance(entry, dict):
                continue
            until = parse_iso(entry.get('until'))
            if until is None or until.timestamp() <= now:
                continue
            reason = str(entry.get('reason') or 'suppressed')[:120]
            active[rule] = reason
        return active


class AlertEngine:
    """Hysteresis, dedup, cooldown, severity ratchet and flap suppression."""

    def __init__(self, store=None, notifier=None, cooldown=COOLDOWN, ack_mute=ACK_MUTE,
                 clock=time.time, policy=None, flap=None, suppressions=None):
        self.store = store
        self.notifier = notifier
        self.cooldown = cooldown
        self.ack_mute = ack_mute
        self.clock = clock
        self.policy = policy or {}
        self.flap = flap if flap is not None else FlapDetector(clock=clock)
        self.suppressions = suppressions if suppressions is not None else Suppressions(clock=clock)
        self.breach = {}
        self.critical = {}
        self.healthy = {}
        self.open = {}
        self.closed = {}
        self.last_events = []

    def _notify(self, event, alert):
        if not self.notifier:
            return
        payload = {'version': 1, 'event': event, 'alert': alert}
        try:
            self.notifier(payload)
        except Exception:
            pass

    def _payload(self, state):
        return {key: state[key] for key in
                ('id', 'rule', 'severity', 'scope', 'site_id', 'summary', 'value',
                 'threshold', 'opened_at', 'last_seen', 'resolved_at', 'detail')
                if key in state}

    # -- restart continuity -------------------------------------------------
    def seed(self, rows, now=None):
        """Adopt open rows so a restart never re-opens or re-notifies them."""
        now = self.clock() if now is None else now
        adopted = 0
        for row in rows or []:
            fingerprint = row.get('fingerprint')
            if not isinstance(fingerprint, str) or not re.match(r'^[0-9a-f]{16}$', fingerprint):
                continue
            last = parse_iso(row.get('last_seen'))
            opened = row.get('opened_at') or iso(now)
            rule = row.get('rule') if isinstance(row.get('rule'), str) else 'unknown_rule'
            severity = row.get('severity') if row.get('severity') in SEVERITY_RANK else 'warning'
            self.open[fingerprint] = {
                'id': fingerprint, 'fingerprint': fingerprint, 'rule': rule,
                'severity': severity, 'scope': row.get('scope') or 'host',
                'site_id': row.get('site_id'), 'summary': row.get('summary') or rule,
                'value': row.get('value'), 'threshold': row.get('threshold'),
                'opened_at': opened, 'last_seen': row.get('last_seen') or iso(now),
                'notified_at': (last.timestamp() if last else now),
                'repeat_count': int(row.get('repeat_count') or 0),
                'acked_until': (now + self.ack_mute
                                if row.get('status') == 'acknowledged' else None),
            }
            self.breach[fingerprint] = max(
                1, policy_for(rule, self.policy).get('breaches', BREACH_SAMPLES))
            adopted += 1
        return adopted

    def _reopen_blocked(self, fingerprint, severity, rule, now):
        entry = self.closed.get(fingerprint)
        if not entry:
            return False
        closed_at, closed_severity, closed_rule = entry
        cooldown = policy_for(closed_rule, self.policy).get('reopen_cooldown', 0)
        if not cooldown or now - closed_at >= cooldown:
            return False
        # An escalation is always delivered; only same-or-lower severity waits.
        return SEVERITY_RANK.get(severity, 1) <= SEVERITY_RANK.get(closed_severity, 1)

    def _flap_observation(self, rule, now):
        info = self.flap.info(rule, now)
        site_id = None
        base = rule.split('.', 1)[0]
        if base in PER_SITE_FLAP_RULES and '.' in rule:
            site_id = rule.split('.', 1)[1]
        item = observation(
            'alert_flapping', 'source', 'warning', info['cycles'], FLAP_MAX_CYCLES,
            '%s kaynağı %d dakikada %d kez açılıp kapandı; %d dakika bastırıldı.'
            % (rule, self.flap.window // 60, info['cycles'], self.flap.duration // 60),
            key=rule, detail=info, site_id=site_id if site_id and SITE_RE.match(site_id) else None)
        return dict(item, samples=None)

    # -- evaluation ---------------------------------------------------------
    def evaluate(self, observations, now=None, unknown=()):
        """`unknown` names rules without a reading: their open alerts are held."""
        now = self.clock() if now is None else now
        observed = {}
        for item in observations:
            fingerprint = item.get('fingerprint') or sha_fingerprint(
                item['rule'], item['scope'], item.get('key') or item.get('site_id'))
            observed[fingerprint] = dict(item, fingerprint=fingerprint)

        suppressed = set(self.flap.suppressed(now))
        for rule in sorted(suppressed):
            if rule == 'alert_flapping':
                continue
            item = self._flap_observation(rule, now)
            observed.setdefault(item['fingerprint'], item)

        active_suppressions = self.suppressions.active(now)
        events = []

        for fingerprint, item in observed.items():
            rule = item['rule']
            policy = policy_for(rule, self.policy)
            samples = item.get('samples')
            if (samples is not None and samples < policy.get('min_samples', 0)
                    and not item.get('sustained')):
                # Not enough evidence to judge: neither open nor recover. The
                # fingerprint stays in `observed`, so an open alert is frozen
                # instead of being resolved on a quiet minute.
                continue
            self.healthy[fingerprint] = 0
            self.breach[fingerprint] = self.breach.get(fingerprint, 0) + 1
            if item['severity'] == 'critical':
                self.critical[fingerprint] = self.critical.get(fingerprint, 0) + 1
                if self.critical[fingerprint] < policy['escalate']:
                    item['severity'] = 'warning'
            else:
                self.critical.pop(fingerprint, None)
            current = self.open.get(fingerprint)
            if current is None:
                if self.breach[fingerprint] < policy['breaches']:
                    continue
                if (flap_source(rule, item.get('site_id')) in suppressed
                        or rule in active_suppressions):
                    continue
                if self._reopen_blocked(fingerprint, item['severity'], rule, now):
                    continue
                state = {
                    'id': fingerprint, 'fingerprint': fingerprint, 'rule': rule,
                    'severity': item['severity'], 'scope': item['scope'],
                    'site_id': item.get('site_id'), 'summary': item['summary'],
                    'value': item.get('value'), 'threshold': item.get('threshold'),
                    'detail': item.get('detail') or {},
                    'opened_at': iso(now), 'last_seen': iso(now),
                    'notified_at': now, 'repeat_count': 0, 'acked_until': None,
                }
                self.open[fingerprint] = state
                events.append({'event': 'opened', 'fingerprint': fingerprint, 'alert': state})
                continue
            # Severity ratchet: escalate immediately, never downgrade while open.
            escalated = (SEVERITY_RANK.get(item['severity'], 1)
                         > SEVERITY_RANK.get(current['severity'], 1))
            if escalated:
                current['severity'] = item['severity']
            current.update(last_seen=iso(now), value=item.get('value'),
                           threshold=item.get('threshold'), summary=item['summary'],
                           detail=item.get('detail') or current.get('detail') or {},
                           repeat_count=current.get('repeat_count', 0) + 1)
            if escalated:
                # Announced once, also when acknowledged: it got worse.
                current.update(notified_at=now, acked_until=None)
                events.append({'event': 'escalated', 'fingerprint': fingerprint,
                               'alert': current})
                continue
            if current.get('acked_until') and now < current['acked_until']:
                continue
            if now - (current.get('notified_at') or 0) >= self.cooldown.get(
                    current['severity'], 6 * 3600):
                current['notified_at'] = now
                events.append({'event': 'repeat', 'fingerprint': fingerprint,
                               'alert': current})

        # The breach counters mean consecutive samples.
        for counters in (self.breach, self.critical):
            for fingerprint in [key for key in counters
                                if key not in observed and key not in self.open]:
                del counters[fingerprint]

        for fingerprint, state in list(self.open.items()):
            if fingerprint in observed or state['rule'] in unknown:
                continue
            policy = policy_for(state['rule'], self.policy)
            self.breach[fingerprint] = 0
            self.critical.pop(fingerprint, None)
            self.healthy[fingerprint] = self.healthy.get(fingerprint, 0) + 1
            if self.healthy[fingerprint] < policy['healthy']:
                continue
            del self.open[fingerprint]
            self.closed[fingerprint] = (now, state['severity'], state['rule'])
            state['resolved_at'] = iso(now)
            if state['rule'] != 'alert_flapping':
                self.flap.record_cycle(flap_source(state['rule'], state.get('site_id')), now)
            events.append({'event': 'resolved', 'fingerprint': fingerprint, 'alert': state})

        if self.store and events:
            try:
                self.store.apply(events, now)
            except Exception:
                pass
        for event in events:
            if event['event'] in ('opened', 'escalated', 'repeat', 'resolved'):
                self._notify(event['event'], self._payload(event['alert']))
        self.last_events = events
        return events

    def acknowledge(self, fingerprint, until):
        state = self.open.get(fingerprint)
        if state:
            state['acked_until'] = until

    def snapshot(self):
        return [dict(self.open[key]) for key in sorted(self.open)]


def _jsonb_size(value):
    """Upper bound of PostgreSQL's pg_column_size() for one jsonb value."""
    if isinstance(value, dict):
        return 12 + sum(_jsonb_size(str(key)) + _jsonb_size(item) for key, item in value.items())
    if isinstance(value, (list, tuple)):
        return 12 + sum(_jsonb_size(item) for item in value)
    if isinstance(value, str):
        return 4 + len(value.encode('utf-8', 'replace'))
    return 4 if value is None or isinstance(value, bool) else 24 + len(repr(value))


def _clean_text(value):
    """Text PostgreSQL accepts: no NUL, no lone surrogate."""
    return str(value).replace('\x00', '').encode('utf-8', 'replace').decode('utf-8')


def _trim(value, items, chars):
    if isinstance(value, dict):
        return {_clean_text(key)[:chars]: _trim(item, items, chars)
                for key, item in list(value.items())[:max(items, 12)]}
    if isinstance(value, (list, tuple)):
        return [_trim(item, items, chars) for item in value[:items]]
    if isinstance(value, float) and (value != value or value in (float('inf'), float('-inf'))):
        return None
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return _clean_text(value)[:chars]


def bounded_detail(detail, cap=DETAIL_CAP):
    """Shorten lists and texts until the alerts.detail size check holds."""
    if isinstance(detail, dict):
        for items, chars in ((1000, cap), (20, 200), (10, 120), (5, 80), (2, 60), (1, 40)):
            trimmed = _trim(detail, items, chars)
            if items < 1000:
                trimmed['truncated'] = True
            if _jsonb_size(trimmed) + 4 <= cap:
                return trimmed
    return {'truncated': True} if detail else {}


class StoreRejected(ValueError):
    """PostgreSQL refused the data itself; a retry can never succeed."""


class AlertStore:
    """Durable alert rows through psql. Values become psql variables, never SQL."""

    def __init__(self, psql=DEFAULT_PSQL, database=DEFAULT_DB, state_dir=DEFAULT_STATE_DIR):
        self.psql = psql
        self.database = database
        self.state_dir = Path(state_dir)
        self.outbox = self.state_dir / 'outbox.jsonl'

    def _run(self, sql, variables):
        command = [self.psql, '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1',
                   '-v', 'VERBOSITY=sqlstate', '-d', self.database]
        for key, value in variables.items():
            command += ['-v', '%s=%s' % (key, value)]
        command += ['-f', '-']
        result = subprocess.run(command, input=sql, capture_output=True, text=True,
                                timeout=5, check=False,
                                env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8',
                                     'PGAPPNAME': 'cloudpanel-metrics'})
        if result.returncode:
            # Class 22/23 (bad value, constraint) is final; everything else
            # (connection, shutdown, missing migration) is worth a retry.
            state = re.search(r'ERROR:\s+(2[23][0-9A-Z]{3})\b', result.stderr or '')
            if state:
                raise StoreRejected('alert rejected: ' + state.group(1))
            raise RuntimeError('alert store write failed')

    def _variables(self, event, now):
        alert = event['alert']
        detail = json.dumps(bounded_detail(alert.get('detail') or {}), sort_keys=True,
                            ensure_ascii=False)
        variables = {
            'fp': alert.get('fingerprint') or event['fingerprint'],
            'rule': alert.get('rule') or 'unknown_rule',
            'sev': alert.get('severity') if alert.get('severity') in ('warning', 'critical') else 'warning',
            'scope': alert.get('scope') if alert.get('scope') in ('host', 'global', 'site', 'source') else 'host',
            'sid': alert.get('site_id') or '',
            'summary': _clean_text(alert.get('summary') or 'Uyarı')[:300],
            'detail': detail,
            'value': '' if alert.get('value') is None else repr(float(alert['value'])),
            'threshold': '' if alert.get('threshold') is None else repr(float(alert['threshold'])),
            'now': iso(now),
        }
        variables['fp'] = re.sub(r'[^0-9a-f]', '', variables['fp'])[:16]
        if not RULE_RE.match(variables['rule']):
            variables['rule'] = 'unknown_rule'
        if variables['sid'] and not SITE_RE.match(variables['sid']):
            variables['sid'] = ''
        return variables

    def load_open(self):
        """Open/acknowledged rows so a restart adopts, rather than re-opens."""
        command = [self.psql, '-X', '-A', '-t', '-v', 'ON_ERROR_STOP=1',
                   '-d', self.database, '-c', LOAD_OPEN_SQL]
        result = subprocess.run(command, capture_output=True, text=True, timeout=5,
                                check=False,
                                env={'PATH': '/usr/sbin:/usr/bin:/sbin:/bin',
                                     'LANG': 'C.UTF-8', 'PGCONNECT_TIMEOUT': '2',
                                     'PGAPPNAME': 'cloudpanel-metrics'})
        if result.returncode:
            raise RuntimeError('alert store read failed')
        payload = json.loads(result.stdout.strip() or '[]')
        return payload if isinstance(payload, list) else []

    def _write(self, event, now):
        """One event to one statement; a refused event is logged and dropped,
        otherwise it would block every later one."""
        try:
            self._run({'opened': OPEN_SQL, 'escalated': ESCALATE_SQL, 'repeat': REPEAT_SQL,
                       'resolved': RESOLVE_SQL}[event['event']], self._variables(event, now))
        except (ValueError, KeyError, TypeError, AttributeError) as error:
            sys.stderr.write('alert event dropped: %s\n'
                             % (error if isinstance(error, StoreRejected)
                                else type(error).__name__))

    def apply(self, events, now=None):
        """Write events in order, after everything still waiting in the outbox."""
        now = time.time() if now is None else now
        done = 0
        if self.flush():
            try:
                for event in events:
                    self._write(event, now)
                    done += 1
                return True
            except Exception:
                pass
        self._spool(events[done:], now)
        return False

    def _spool(self, events, now):
        try:
            self.state_dir.mkdir(parents=True, exist_ok=True)
            lines = []
            for event in events:
                lines.append(json.dumps({'event': event, 'at': iso(now)}, sort_keys=True))
            with self.outbox.open('a', encoding='utf-8') as handle:
                handle.write('\n'.join(lines) + '\n')
            if self.outbox.stat().st_size > OUTBOX_CAP:
                data = self.outbox.read_text(encoding='utf-8').splitlines()
                self.outbox.write_text('\n'.join(data[-200:]) + '\n', encoding='utf-8')
        except OSError:
            pass

    def flush(self):
        """Replay the outbox in order with the original times. True when nothing
        is left; on a failure the unwritten rest stays in the file."""
        try:
            lines = self.outbox.read_text(encoding='utf-8', errors='replace').splitlines()
        except OSError:
            return True
        for index, line in enumerate(lines):
            try:
                wrapped = json.loads(line)
                event, at = wrapped['event'], parse_iso(wrapped.get('at'))
            except (ValueError, KeyError, TypeError, AttributeError):
                continue
            try:
                self._write(event, at.timestamp() if at else time.time())
            except Exception:
                if index:
                    try:
                        atomic_write(self.outbox, '\n'.join(lines[index:]) + '\n', mode=0o600)
                    except OSError:
                        pass
                return False
        try:
            self.outbox.unlink(missing_ok=True)
        except OSError:
            pass
        return True


OPEN_SQL = """
INSERT INTO alerts (fingerprint,rule,severity,status,scope,site_id,summary,detail,
                    value,threshold,first_seen,last_seen,opened_at,notified_at,notify_due_at)
VALUES (:'fp',:'rule',:'sev','open',:'scope',nullif(:'sid',''),:'summary',:'detail'::jsonb,
        nullif(:'value','')::double precision,nullif(:'threshold','')::double precision,
        :'now'::timestamptz,:'now'::timestamptz,:'now'::timestamptz,:'now'::timestamptz,now())
ON CONFLICT (fingerprint) WHERE status <> 'resolved' DO UPDATE SET
  last_seen=EXCLUDED.last_seen, repeat_count=alerts.repeat_count+1,
  notified_at=EXCLUDED.notified_at, value=EXCLUDED.value,
  threshold=EXCLUDED.threshold, severity=EXCLUDED.severity,
  summary=EXCLUDED.summary, detail=EXCLUDED.detail,
  notify_due_at=CASE WHEN alerts.severity='warning' AND EXCLUDED.severity='critical'
                     THEN now() ELSE alerts.notify_due_at END;
"""
# notify_due_at (migration 074) is the real write time, not the event time: an
# event replayed after a PostgreSQL outage must still reach e-mail and Telegram.
LOAD_OPEN_SQL = """
SELECT coalesce(json_agg(json_build_object(
  'fingerprint', fingerprint, 'rule', rule, 'severity', severity, 'scope', scope,
  'site_id', site_id, 'summary', summary, 'value', value, 'threshold', threshold,
  'opened_at', opened_at, 'last_seen', last_seen, 'resolved_at', resolved_at,
  'repeat_count', repeat_count, 'status', status)), '[]'::json)
FROM alerts WHERE status <> 'resolved' AND rule NOT IN ('disk_quota','db_quota','mail_quota','waf_fp_spike',
  'billing_long_suspension','billing_issue_failed','mail_rbl_listed');
"""
# These rows are opened and resolved by the control API (quota.py,
# resource_quota.py, waf_soak.py, billing_ledger.py, mail_rbl.py); the metrics
# engine must not adopt them, or it would resolve them as unseen.
REPEAT_SQL = """
UPDATE alerts SET last_seen=:'now'::timestamptz, notified_at=:'now'::timestamptz,
                  repeat_count=repeat_count+1, severity=:'sev', summary=:'summary',
                  detail=:'detail'::jsonb, value=nullif(:'value','')::double precision,
                  threshold=nullif(:'threshold','')::double precision
WHERE fingerprint=:'fp' AND status <> 'resolved';
"""
# Escalation re-opens an acknowledged alert, like quota.evaluate_alert.
ESCALATE_SQL = """
UPDATE alerts SET last_seen=:'now'::timestamptz, notified_at=:'now'::timestamptz,
                  notify_due_at=now(), status='open', acked_at=NULL, acked_by=NULL,
                  repeat_count=repeat_count+1, severity=:'sev', summary=:'summary',
                  detail=:'detail'::jsonb, value=nullif(:'value','')::double precision,
                  threshold=nullif(:'threshold','')::double precision
WHERE fingerprint=:'fp' AND status <> 'resolved';
"""
RESOLVE_SQL = """
UPDATE alerts SET status='resolved', resolved_at=:'now'::timestamptz,
                  last_seen=:'now'::timestamptz
WHERE fingerprint=:'fp' AND status <> 'resolved';
"""


# ------------------------------------------------------------- metric service
class MetricsService:
    def __init__(self, snapshot_dir=DEFAULT_SNAPSHOT_DIR, state_dir=DEFAULT_STATE_DIR,
                 psql=DEFAULT_PSQL, database=DEFAULT_DB, control_api=DEFAULT_CONTROL_API,
                 ca_path=DEFAULT_CA, clock=time.time, disable_db=False,
                 disable_control_api=False, enable_alerts=True, notifier=None,
                 store=None, dispatcher=None, policy=None, flap=None, suppressions=None,
                 suppress_file=SUPPRESS_FILE, seed_alerts=True):
        self.snapshot = SnapshotReader(snapshot_dir)
        self.state_dir = Path(state_dir)
        self.psql = psql
        self.database = database
        self.control_api = control_api.rstrip('/')
        self.ca_path = ca_path
        self.clock = clock
        self.started = clock()
        self.disable_db = disable_db
        self.disable_control_api = disable_control_api
        self.series = SeriesStore()
        # Only the local control-API probe uses this breaker; a shorter
        # cooldown means a recovered API is re-probed within one minute.
        self.breaker = Breaker(failures=3, cooldown=60, clock=time.monotonic)
        self.last = {}
        self.signals = {}
        # Effective alert thresholds: defaults + validated panel overrides
        # (refreshed with every database snapshot, kept when PG is down).
        self.thresholds = dict(THRESHOLDS)
        self.engine = None
        self.dispatcher = dispatcher
        if enable_alerts:
            alert_store = store or AlertStore(psql, database, state_dir)
            self.engine = AlertEngine(
                store=alert_store, notifier=notifier, clock=clock, policy=policy,
                flap=flap if flap is not None else FlapDetector(
                    state_path=Path(state_dir) / 'flap.json', clock=clock),
                suppressions=suppressions if suppressions is not None else Suppressions(
                    path=suppress_file, clock=clock))
            self._seeded = not (seed_alerts and hasattr(alert_store, 'load_open'))
            self._sync_store()
        self._timers = {}
        self._prev_cpu = None
        self._prev_oom = None
        self._prev_net = None
        self._live_cpu = None
        self._live_net = None
        self.live = []
        self._live_lock = threading.Lock()
        # Per-service / per-site resource usage (resources.json from the root
        # collector). Kept out of `series` so /summary and /metrics stay small;
        # two series (memory, cpu) per group, served by /resources.
        self.resources = SeriesStore()
        self.resources_latest = None

    def _sync_store(self):
        """Write spooled events, then adopt the open rows (once). Retried before
        each evaluation: after a start without PostgreSQL the rows it still
        holds as open would otherwise never be resolved."""
        store = self.engine.store
        if hasattr(store, 'flush') and not store.flush():
            return
        if self._seeded:
            return
        try:
            self.engine.seed([row for row in store.load_open()
                              if row.get('fingerprint') not in self.engine.open])
            self._seeded = True
        except Exception:
            # A restart while PostgreSQL is down must still export metrics.
            pass

    # -- metrics helpers
    def _add(self, name, value, labels=None, now=None):
        if value is None:
            return
        self.series.add(name, value, labels, timestamp=now if now is not None else self.clock())
        self.last[(name, tuple(sorted((labels or {}).items())))] = value

    def _retain(self, name, predicate):
        """Drop vanished members of a dynamic family (and their cached value)."""
        dropped = self.series.retain(name, predicate)
        for key in dropped:
            self.last.pop(key, None)
        return [dict(key[1]) for key in dropped]

    def _drop_name(self, name):
        return self._retain(name, lambda labels: False)

    def _expire(self, now):
        for key in self.series.expire(now, SERIES_TTL, VOLATILE_SERIES):
            self.last.pop(key, None)

    def _due(self, name, interval, now):
        previous = self._timers.get(name, 0)
        if now - previous < interval:
            return False
        self._timers[name] = now
        return True

    # -- sources
    def collect_live(self, now=None):
        """Cheap 3-second host sample for the live dashboard charts. Kept
        apart from `series` so the 15 s history and alert inputs are unchanged."""
        now = self.clock() if now is None else now
        if not self._due('live', LIVE_INTERVAL, now):
            return
        point = {'t': round(now, 3)}
        cpu = parse_proc_stat(read_text('/proc/stat'))
        if self._live_cpu is not None and cpu:
            point['cpu'] = cpu_percent(self._live_cpu, cpu).get('all')
        if cpu:
            self._live_cpu = cpu
        mem = mem_values(parse_meminfo(read_text('/proc/meminfo')))
        point['mem'] = mem.get('host_mem_used_percent')
        if mem.get('host_mem_total_bytes'):
            point['mem_free'] = mem['host_mem_available_bytes']
            point['swap'] = mem['host_swap_used_percent']
            point['swap_used'] = mem['host_swap_used_bytes']
        point['load'] = parse_loadavg(read_text('/proc/loadavg')).get('host_load1')
        rx_total = tx_total = 0
        samples = parse_net_dev(read_text('/proc/net/dev'))
        for iface, (rx, tx) in samples.items():
            if (iface in ('lo', 'docker0', 'cpsites0') or
                    iface.startswith(('veth', 'br-', 'virbr', 'dummy', 'sit'))):
                continue
            rx_total += rx
            tx_total += tx
        if samples:
            if self._live_net is not None and now > self._live_net[0]:
                elapsed = now - self._live_net[0]
                point['rx'] = round(max(0.0, (rx_total - self._live_net[1]) / elapsed), 2)
                point['tx'] = round(max(0.0, (tx_total - self._live_net[2]) / elapsed), 2)
            self._live_net = (now, rx_total, tx_total)
        try:
            point['disk'] = disk_values('/').get('host_disk_used_percent')
        except OSError:
            pass
        with self._live_lock:
            self.live.append(point)
            del self.live[:-LIVE_POINTS]

    def live_report(self, since=0.0):
        with self._live_lock:
            points = [p for p in self.live if p['t'] > since]
        return {'interval': LIVE_INTERVAL, 'points': points}

    def collect_host(self, now=None):
        now = self.clock() if now is None else now
        if not self._due('host', CPU_INTERVAL, now):
            return
        current = parse_proc_stat(read_text('/proc/stat'))
        previous = self._prev_cpu
        if previous is None and current:
            # One short second sample so /metrics has CPU from the first scrape
            # (the deploy smoke gate and the first panel poll both read it).
            time.sleep(0.2)
            previous, current = current, parse_proc_stat(read_text('/proc/stat'))
        for core, percent in cpu_percent(previous, current).items():
            self._add('host_cpu_percent', percent, {'core': core}, now)
        if current:
            self._prev_cpu = current
        mem = parse_meminfo(read_text('/proc/meminfo'))
        memory = mem_values(mem) if mem.get('MemTotal') else {}
        load = parse_loadavg(read_text('/proc/loadavg'))
        for name, value in list(memory.items()) + list(load.items()):
            self._add(name, value, None, now)
        # Alert inputs; None = no reading.
        for name in ('host_mem_total_bytes', 'host_mem_available_bytes', 'host_swap_used_percent'):
            self.signals[name] = memory.get(name)
        self.signals['host_load1'] = load.get('host_load1')
        uptime = parse_uptime(read_text('/proc/uptime'))
        self._add('host_uptime_seconds', uptime, None, now)
        oom = parse_oom_kills(read_text('/proc/vmstat'))
        if oom is not None:
            # Summed until the next evaluation, which runs less often.
            delta = max(0, oom - self._prev_oom) if self._prev_oom is not None else 0
            self.signals['oom_kill_delta'] = self.signals.get('oom_kill_delta', 0) + delta
            self._prev_oom = oom
            self._add('host_oom_kills_total', oom, None, now)
        if self._due('disk', DISK_INTERVAL, now):
            disk = disk_values('/')
            for name, value in disk.items():
                self._add(name, value, {'mount': '/'}, now)
            for name in ('host_disk_used_percent', 'host_inode_used_percent'):
                self.signals[name] = disk.get(name)
        if self._due('net', 15, now):
            samples = parse_net_dev(read_text('/proc/net/dev'))
            rx_total = tx_total = 0
            for iface, (rx, tx) in samples.items():
                # Skip loopback, docker/site bridges and virtual pairs: only
                # real host NIC traffic reaches the dashboard chart.
                if (iface in ('lo', 'docker0', 'cpsites0') or
                        iface.startswith(('veth', 'br-', 'virbr', 'dummy', 'sit'))):
                    continue
                rx_total += rx
                tx_total += tx
            if samples:
                if self._prev_net is not None:
                    elapsed = now - self._prev_net[0]
                    if elapsed > 0:
                        rx_rate = max(0.0, (rx_total - self._prev_net[1]) / elapsed)
                        tx_rate = max(0.0, (tx_total - self._prev_net[2]) / elapsed)
                        self._add('host_net_receive_bytes_per_second', round(rx_rate, 2),
                                  {'iface': 'all'}, now)
                        self._add('host_net_transmit_bytes_per_second', round(tx_rate, 2),
                                  {'iface': 'all'}, now)
                # The first sample only establishes the baseline; rates need a
                # second sample to divide the counter delta by real time.
                self._prev_net = (now, rx_total, tx_total)

    def collect_control_api(self, now=None):
        if self.disable_control_api:
            return
        now = self.clock() if now is None else now
        if not self._due('api', CPU_INTERVAL, now):
            return
        if not self.breaker.allow('control_api'):
            self._add('control_api_up', 0, None, now)
            return
        healthy = False
        elapsed = 0.0
        for attempt in range(API_PROBE_ATTEMPTS):
            started = time.monotonic()
            try:
                connection, path = _connection(
                    self.control_api + '/health', API_PROBE_TIMEOUT + random.uniform(0, 1.0))
                try:
                    connection.request('GET', path, headers={'User-Agent': 'cloudpanel-metrics/' + VERSION})
                    response = connection.getresponse()
                    response.read(1024)
                    healthy = response.status == 200
                finally:
                    connection.close()
            except Exception:
                healthy = False
            elapsed = time.monotonic() - started
            if healthy:
                break
            if attempt + 1 < API_PROBE_ATTEMPTS:
                time.sleep(random.uniform(0.5, 1.5))
        if not healthy and deploy_running():
            # A deploy stops the API on purpose. No reading means the alert
            # neither opens nor resolves; the next check after it decides.
            self.signals.pop('control_api_up', None)
            return
        previous = self.signals.get('control_api_up')
        self._add('control_api_up', 1 if healthy else 0, None, now)
        self._add('control_api_health_seconds', round(elapsed, 4), None, now)
        if healthy:
            self.breaker.success('control_api')
            self.signals['control_api_up'] = 1
        else:
            self.breaker.failure('control_api')
            self.signals['control_api_up'] = 0
            # A state change is evaluated in this same pass, so a real stop is
            # reported without waiting for the next 30 s evaluation tick.
            if previous not in (None, 0):
                self._timers['evaluate'] = 0
            return
        try:
            payload = http_json(self.control_api + '/internal/metrics.json', 2, 65536)
            for name, value in (payload.get('totals') or payload.get('counters') or {}).items():
                if name in ('2xx', '3xx', '4xx', '5xx'):
                    self._add('control_api_http_requests_total', float(value), {'class': name}, now)
            for name, value in (payload.get('latency') or {}).items():
                if name in ('p50', 'p95', 'p99'):
                    self._add('control_api_request_seconds', float(value), {'quantile': name}, now)
            latency = payload.get('latency') or {}
            self.signals['control_api_5xx'] = (payload.get('counters') or {}).get('5xx')
            self.signals['control_api_p50'] = latency.get('p50')
            self.signals['control_api_p95'] = latency.get('p95')
            self.signals['control_api_latency_samples'] = latency.get('samples')
            self.signals['control_api_latency_window'] = latency.get('window_seconds')
            self.signals['control_api_latency_max'] = latency.get('max')
        except Exception:
            pass

    def collect_snapshots(self, now=None):
        now = self.clock() if now is None else now
        if not self._due('snapshots', SNAPSHOT_INTERVAL, now):
            return
        stale = []
        docker, age = self.snapshot.read('docker.json')
        previous_docker = self.signals.get('docker') or {}
        docker_failures = int(previous_docker.get('failures') or 0)
        if docker is None:
            stale.append({'name': 'docker', 'age_seconds': None, 'limit': 180})
            for name in ('docker_container_state', 'docker_containers', 'docker_restarts_total',
                         'docker_oom_killed', 'docker_up', 'container_count'):
                self._drop_name(name)
            docker_failures = min(docker_failures + 1, DOCKER_FAILURE_THRESHOLD)
            self.signals['docker'] = {'ok': False, 'failures': docker_failures}
            self.signals['containers'] = []
        else:
            if age is not None and age > 180:
                stale.append({'name': 'docker', 'age_seconds': age, 'limit': 180})
            ok = bool(docker.get('ok'))
            docker_failures = 0 if ok else min(docker_failures + 1, DOCKER_FAILURE_THRESHOLD)
            self.signals['docker'] = {'ok': ok, 'failures': docker_failures}
            self._add('docker_up', 1 if ok else 0, None, now)
            containers = [item for item in docker.get('containers', []) if isinstance(item, dict)]
            if ok:
                self._add('container_count', len(containers), None, now)
            else:
                # The collector failed, so the last count is not a fact.
                self._drop_name('container_count')
            counts = {'running': 0, 'exited': 0, 'unhealthy': 0}
            restarts = {}
            oom_sites = {}
            for item in containers:
                state = item.get('state')
                if state in counts:
                    counts[state] += 1
                if item.get('health') == 'unhealthy':
                    counts['unhealthy'] += 1
                labels = {'site': str(item.get('site') or 'unknown'),
                          'name': str(item.get('name') or 'unknown')[:80],
                          'kind': str(item.get('kind') or 'container')[:16]}
                self._add('docker_container_state', 1, dict(labels, state=str(state or 'unknown'),
                                                           health=str(item.get('health') or 'none')), now)
                restarts[labels['site']] = restarts.get(labels['site'], 0) + int(item.get('restarts') or 0)
                if item.get('oom_killed'):
                    oom_sites[labels['site']] = 1
            for state, count in counts.items():
                self._add('docker_containers', count, {'state': state}, now)
            for site, value in restarts.items():
                self._add('docker_restarts_total', value, {'site': site}, now)
            for site, value in oom_sites.items():
                self._add('docker_oom_killed', value, {'site': site}, now)
            self.signals['containers'] = containers
            # A recreated or removed container/site must not keep exporting its
            # last sample; only what the current snapshot names survives.
            live = {(item.get('site') or 'unknown', item.get('name') or 'unknown')
                    for item in containers}
            self._retain('docker_container_state',
                         lambda labels: (labels.get('site'), labels.get('name')) in live)
            self._retain('docker_restarts_total', lambda labels: labels.get('site') in restarts)
            self._retain('docker_oom_killed', lambda labels: labels.get('site') in oom_sites)
        previous_ok = previous_docker.get('ok')
        if docker_failures >= DOCKER_FAILURE_THRESHOLD and previous_ok is not False:
            # Third consecutive failure: evaluate now instead of waiting for
            # the next 30 s tick so the alert opens on this cycle.
            self._timers['evaluate'] = 0
        elif previous_ok is False and docker_failures == 0:
            self._timers['evaluate'] = 0

        mariadb, age = self.snapshot.read('mariadb.json')
        previous_mariadb = (self.signals.get('mariadb') or {}).get('ok')
        if mariadb is None:
            stale.append({'name': 'mariadb', 'age_seconds': None, 'limit': 180})
            self.signals['mariadb'] = {'ok': False}
            if previous_mariadb not in (None, False):
                self._timers['evaluate'] = 0
            self._drop_name('mariadb_up')
            for name in set(MARIADB_GAUGES.values()):
                self._drop_name(name)
        else:
            if age is not None and age > 180:
                stale.append({'name': 'mariadb', 'age_seconds': age, 'limit': 180})
            ok = bool(mariadb.get('ok'))
            self.signals['mariadb'] = {'ok': ok}
            if previous_mariadb is not None and previous_mariadb != ok:
                self._timers['evaluate'] = 0
            self._add('mariadb_up', 1 if ok else 0, None, now)
            present = set()
            for key, value in (mariadb.get('status') or {}).items():
                if key in MARIADB_GAUGES and isinstance(value, (int, float)):
                    present.add(MARIADB_GAUGES[key])
                    self._add(MARIADB_GAUGES[key], value, None, now)
            for name in set(MARIADB_GAUGES.values()):
                if name not in present:
                    self._drop_name(name)

        self.collect_resources(now)

        backup, age = self.snapshot.read('backup.json')
        backups = []
        active = set()
        if backup is None:
            stale.append({'name': 'backup', 'age_seconds': None, 'limit': 900})
        else:
            if age is not None and age > 900:
                stale.append({'name': 'backup', 'age_seconds': age, 'limit': 900})
            for source, seconds in (backup.get('sources') or {}).items():
                if isinstance(seconds, (int, float)):
                    source = str(source)[:40]
                    active.add(source)
                    self._add('backup_age_seconds', seconds, {'source': source}, now)
                    backups.append({'source': source, 'age_seconds': seconds})
        # Roots that vanished from the snapshot (a dropped database, an emptied
        # directory) are dropped from the metric family and reported once with
        # an explicit 1 instead of exporting a frozen age forever.
        known = {labels.get('source') for labels in self.series.labels_for('backup_age_seconds')}
        known.update(labels.get('source') for labels in
                     self.series.labels_for('backup_source_missing'))
        self._retain('backup_age_seconds', lambda labels: labels.get('source') in active)
        missing = {source for source in known - active if source}
        for source in sorted(active):
            self._add('backup_source_missing', 0, {'source': source}, now)
        for source in sorted(missing):
            self._add('backup_source_missing', 1, {'source': source}, now)
        self._retain('backup_source_missing',
                     lambda labels: labels.get('source') in (active | missing))
        self.signals['backup_missing'] = sorted(missing)
        self.signals['backups'] = backups if backup is not None else None

        # Optional legacy source, kept out of the required freshness family so
        # its slower cadence never opens backup_stale.
        optional = (backup.get('optional') or {}) if backup is not None else {}
        clp_backups = {}
        for source, seconds in optional.items():
            if isinstance(seconds, (int, float)):
                source = str(source)[:40]
                clp_backups[source] = seconds
                self._add('clp_backup_age_seconds', seconds, {'source': source}, now)
        self._retain('clp_backup_age_seconds',
                     lambda labels: labels.get('source') in clp_backups)
        self.signals['clp_backups'] = [
            {'source': source, 'age_seconds': seconds}
            for source, seconds in sorted(clp_backups.items())] if backup is not None else None

        dns, age = self.snapshot.read('dns.json')
        if dns is not None and dns.get('configured') is False:
            for name in ('dns_up', 'dns_zones_expected', 'dns_zones_actual', 'dns_drift'):
                self._drop_name(name)
            self.signals['dns'] = {'configured': False}
        elif dns is None:
            stale.append({'name': 'dns', 'age_seconds': None, 'limit': 900})
            self.signals['dns'] = {}
        else:
            if age is not None and age > 900:
                stale.append({'name': 'dns', 'age_seconds': age, 'limit': 900})
            expected, actual = dns.get('zones_expected'), dns.get('zones_actual')
            self._add('dns_up', 1 if dns.get('up') else 0, None, now)
            self._add('dns_zones_expected', expected, None, now)
            self._add('dns_zones_actual', actual, None, now)
            if isinstance(expected, (int, float)) and isinstance(actual, (int, float)):
                self._add('dns_drift', abs(expected - actual), None, now)
            self.signals['dns'] = {'up': bool(dns.get('up')), 'expected': expected,
                                   'actual': actual}
        self._collect_security(stale, now)
        self._collect_uptime(stale, now)
        self.signals['collector_stale'] = stale

    def _collect_uptime(self, stale, now):
        """Site HTTP probes (root collector, every 60 s)."""
        data, age = self.snapshot.read('uptime.json')
        uptime = parse_uptime_snapshot(data, age)
        self.signals['uptime'] = uptime
        if data is not None and age is not None and age > UPTIME_STALE_SECONDS:
            stale.append({'name': 'uptime', 'age_seconds': age, 'limit': UPTIME_STALE_SECONDS})
        live = set()
        if uptime['fresh']:
            for item in uptime['sites']:
                if item['up'] is None:
                    continue
                live.add(item['site_id'])
                self._add('site_http_up', 1 if item['up'] else 0, {'site': item['site_id']}, now)
                if item['ms'] is not None:
                    self._add('site_http_ms', item['ms'], {'site': item['site_id']}, now)
        self._retain('site_http_up', lambda labels: labels.get('site') in live)
        self._retain('site_http_ms', lambda labels: labels.get('site') in live)

    def _collect_security(self, stale, now):
        """Webshell scan + egress drop snapshots (root timer every 15 min)."""
        malware, age = self.snapshot.read('malware.json')
        if malware is None:
            self.signals['malware'] = None
            for name in ('security_findings', 'security_scan_ok'):
                self._drop_name(name)
        else:
            if age is not None and age > SECURITY_SNAPSHOT_LIMIT:
                stale.append({'name': 'malware', 'age_seconds': age,
                              'limit': SECURITY_SNAPSHOT_LIMIT})
            sites = []
            for item in malware.get('sites') or []:
                if not isinstance(item, dict) or not SITE_RE.match(str(item.get('domain') or '')):
                    continue
                counts = item.get('counts') or {}
                for severity in ('critical', 'warning'):
                    self._add('security_findings', int(counts.get(severity) or 0),
                              {'site': item['domain'], 'severity': severity}, now)
                sites.append({'domain': item['domain'], 'counts': counts,
                              'truncated': item.get('truncated') is True,
                              'findings': (item.get('findings') or [])[:5]})
            self._retain('security_findings', lambda labels: any(
                labels.get('site') == site['domain'] for site in sites))
            self._add('security_scan_ok', 1 if malware.get('ok') else 0, None, now)
            incomplete = (str(malware.get('error') or 'bilinmiyor')[:300]
                          if malware.get('ok') is False else None)
            self.signals['malware'] = {'ok': bool(malware.get('ok')), 'sites': sites,
                                       'incomplete': incomplete,
                                       'host_findings': (malware.get('host_findings') or [])[:5]}
        hardening, _age = self.snapshot.read('hardening.json')
        self.signals['hardening'] = hardening if isinstance(hardening, dict) else None
        egress, age = self.snapshot.read('egress.json')
        if egress is None:
            self.signals['egress'] = None
            self._drop_name('egress_drops_total')
        else:
            if age is not None and age > SECURITY_SNAPSHOT_LIMIT:
                stale.append({'name': 'egress', 'age_seconds': age,
                              'limit': SECURITY_SNAPSHOT_LIMIT})
            if isinstance(egress.get('drops_total'), int):
                self._add('egress_drops_total', egress['drops_total'], None, now)
            recent = egress.get('recent') if isinstance(egress.get('recent'), dict) else {}
            state = egress.get('posture') if isinstance(egress.get('posture'), dict) else None
            if state is not None:
                self._add('egress_policy_ok', 1 if state.get('ok') else 0, None, now)
            self.signals['egress'] = {'enabled': bool(egress.get('enabled')), 'recent': recent,
                                      'posture': state}
        # Absent until the first run of cloudpanel-outbound; old = nothing known.
        outbound, age = self.snapshot.read('outbound.json')
        self.signals['outbound'] = outbound if isinstance(outbound, dict) and (age is None or age <= SECURITY_SNAPSHOT_LIMIT) else None
        limit, age = self.snapshot.read('mail-limit.json')
        if limit is None:
            self.signals['mail_limit'] = None
            self._drop_name('mail_quarantined')
        else:
            quarantine = limit.get('quarantine') if isinstance(limit.get('quarantine'), dict) else {}
            for account, item in quarantine.items():
                if SITE_RE.match(str(account)) and isinstance(item, dict):
                    self._add('mail_quarantined', int(item.get('count') or 0), {'account': account}, now)
            self._retain('mail_quarantined', lambda labels: labels.get('account') in quarantine)
            self.signals['mail_limit'] = {'quarantine': quarantine,
                                          'per_hour': limit.get('per_hour'),
                                          'config_error': limit.get('config_error')}
        posture, age = self.snapshot.read('posture.json')
        if posture is None:
            self.signals['posture'] = None
        else:
            if age is not None and age > SECURITY_SNAPSHOT_LIMIT:
                stale.append({'name': 'posture', 'age_seconds': age,
                              'limit': SECURITY_SNAPSHOT_LIMIT})
            self.signals['posture'] = {
                'clp_ui': posture.get('clp_ui') if isinstance(posture.get('clp_ui'), dict) else {},
                'hardening': posture.get('hardening') if isinstance(posture.get('hardening'), dict) else {},
                'packages': posture.get('packages') if isinstance(posture.get('packages'), dict) else {},
            }

    def collect_database(self, now=None):
        now = self.clock() if now is None else now
        if not self._due('database', DB_INTERVAL, now):
            return
        if self.disable_db:
            return
        if not self.breaker.allow('database'):
            self.signals['pg'] = {'ok': False}
            return
        try:
            payload = json.loads(run_psql(DB_SQL, self.psql, self.database))
            if not isinstance(payload, dict):
                raise ValueError('unexpected payload')
            self.breaker.success('database')
            self.signals['pg'] = {'ok': True}
            self._apply_database(payload, now)
        except Exception:
            self.breaker.failure('database')
            self.signals['pg'] = {'ok': False}
            self._add('pg_up', 0, None, now)

    def _apply_database(self, data, now):
        self._add('pg_up', 1, None, now)
        gauges = {
            'pg_backends': 'pg_backends', 'pg_max_connections': 'pg_max_connections',
            'pg_active_long_queries': 'pg_active_long_queries', 'pg_db_size_bytes': 'pg_db_size_bytes',
        }
        for source, metric in gauges.items():
            self._add(metric, data.get(source), None, now)
        for source, metric in (('pg_xact_commit_total', 'pg_xact_commit_total'),
                               ('pg_deadlocks_total', 'pg_deadlocks_total'),
                               ('pg_temp_bytes_total', 'pg_temp_bytes_total')):
            self._add(metric, data.get(source), None, now)
        self._add('jobs_open', data.get('jobs_open'), None, now)
        self._add('jobs_oldest_open_seconds', data.get('jobs_oldest_open_seconds'), None, now)
        for status, count in (data.get('jobs_total') or {}).items():
            parts = str(status).split('|', 1)
            if len(parts) == 2 and isinstance(count, (int, float)):
                self._add('jobs_total', count, {'status': parts[0], 'operation': parts[1]}, now)
        for window in ('1h', '24h'):
            self._add('job_success_total', data.get('job_success_' + window), {'window': window}, now)
            self._add('job_failure_total', data.get('job_failure_' + window), {'window': window}, now)
        self._add('job_failure_15m', data.get('job_failure_15m'), None, now)
        self._add('backup_unverified_24h', data.get('backup_unverified_24h'), None, now)
        self.signals['backup_unverified_24h'] = data.get('backup_unverified_24h')
        self.signals['backup_verify'] = data.get('backup_verify')
        self.signals['jobs_oldest_open_seconds'] = data.get('jobs_oldest_open_seconds')
        self.signals['job_failure_15m'] = data.get('job_failure_15m')

        durations = {}
        for row in data.get('job_durations') or []:
            operation, seconds = row.get('operation'), row.get('seconds')
            if operation and isinstance(seconds, (int, float)):
                durations.setdefault(operation, []).append(float(seconds))
        for operation, values in durations.items():
            p50, p95 = percentile(values, .5), percentile(values, .95)
            for quantile, value in (('p50', p50), ('p95', p95)):
                self._add('job_duration_seconds', value,
                          {'operation': str(operation)[:40], 'quantile': quantile}, now)
        deploy_values = []
        for operation in ('deploy-release', 'provision-site', 'rollback-release'):
            deploy_values += durations.get(operation, [])
        if deploy_values:
            for quantile, value in (('p50', percentile(deploy_values, .5)),
                                    ('p95', percentile(deploy_values, .95))):
                self._add('deploy_duration_seconds', value, {'quantile': quantile}, now)

        sites = data.get('sites') or []
        if sites:
            self.signals['sites'] = sites
        tls = []
        for item in data.get('tls') or []:
            expires = parse_iso(item.get('expires'))
            if not expires or not item.get('site'):
                continue
            days = (expires - utc(now)).total_seconds() / 86400
            tls.append({'site': item['site'], 'domain': item.get('domain'), 'days': round(days, 2)})
            self._add('tls_expiry_days', round(days, 2), {'site': item['site']}, now)
        expiring = sum(1 for item in tls if 0 <= item['days'] < 14)
        expired = sum(1 for item in tls if item['days'] < 0)
        self._add('tls_expiring_14d', expiring, None, now)
        self._add('tls_expired', expired, None, now)
        self.signals['tls'] = tls

        expected = data.get('dns_zones_expected')
        if not isinstance(expected, int):
            expected = len([item for item in sites if str(item.get('domain', '')).endswith('.test')])
        self.signals['dns_expected'] = expected
        self.thresholds = merge_thresholds(data.get('thresholds'))
        if self.signals.get('dns') and self.signals['dns'].get('expected') is None:
            self.signals['dns']['expected'] = expected

    def collect_forecast(self, now=None):
        """Disk growth from the 30-day history table. A separate query, so a
        problem with it never costs the other database metrics."""
        now = self.clock() if now is None else now
        if self.disable_db or not self._due('forecast', FORECAST_INTERVAL, now):
            return
        try:
            daily = json.loads(run_psql(FORECAST_SQL, self.psql, self.database))
            self.signals['disk_forecast_days'] = disk_forecast_days(
                self.signals.get('host_disk_used_percent'), daily)
        except Exception:
            # The last value stays; try again in five minutes, not in an hour.
            self._timers['forecast'] = now - FORECAST_INTERVAL + 300

    def collect_failed_units(self, now=None):
        now = self.clock() if now is None else now
        if not self._due('failed_units', SNAPSHOT_INTERVAL, now):
            return
        units = failed_units(self.signals.get('failed_units') or ())
        if units is None:
            return  # no reading: the last list stands
        self._add('systemd_failed_units', len(units), None, now)
        self.signals['failed_units'] = units
        stalled = stalled_timers()
        if stalled is not None:
            self.signals['stalled_timers'] = stalled

    def collect_clock(self, now=None):
        now = self.clock() if now is None else now
        if not self._due('clock', SNAPSHOT_INTERVAL, now):
            return
        tracking = chrony_tracking()
        if tracking is None:
            return  # no reading: the last state stands
        if tracking.get('offset') is not None:
            self._add('host_clock_offset_seconds', tracking['offset'], None, now)
        self.signals['clock'] = tracking

    def collect_ca(self, now=None):
        now = self.clock() if now is None else now
        if not self._due('ca', 3600, now):
            return
        if not Path(self.ca_path).exists():
            self.signals['ca_expiry_days'] = None
            return
        try:
            import ssl  # lazy: the CA rotates hourly, keep startup RSS low
            certificate = ssl._ssl._test_decode_cert(self.ca_path)  # stdlib, no subprocess
            expires = dt.datetime.strptime(certificate['notAfter'], '%b %d %H:%M:%S %Y %Z')
            expires = expires.replace(tzinfo=dt.timezone.utc)
            days = round((expires - utc(now)).total_seconds() / 86400, 2)
            self._add('ca_expiry_days', days, None, now)
            self.signals['ca_expiry_days'] = days
        except Exception:
            pass  # unreadable: the last state stands

    def _add_site_health(self, now):
        sites = self.signals.get('sites') or []
        if not sites:
            return
        for site in sites:
            if not site.get('kind'):
                continue
            healthy = 1 if site.get('state') == 'ready' else 0
            self._add('site_health', healthy, {'site': site['id']}, now)

    def collect(self, now=None):
        now = self.clock() if now is None else now
        for step in (self.collect_live, self.collect_host, self.collect_control_api, self.collect_snapshots,
                     self.collect_failed_units, self.collect_clock,
                     self.collect_database, self.collect_forecast, self.collect_ca):
            try:
                step(now)
            except Exception:
                # A source must never take the exporter down; its metrics are
                # simply absent and its breaker decides when to retry.
                continue
        self._add_site_health(now)
        self._expire(now)
        if self.engine is not None and self._due('evaluate', EVAL_INTERVAL, now):
            # Held while uptime.json is stale: never resolved by a silent probe.
            self.signals['site_down_open'] = [
                state['site_id'] for state in self.engine.open.values()
                if state.get('rule') == 'site_down' and state.get('site_id')]
            observations = observations_from(self.signals, thresholds=self.thresholds, now=now)
            if (self.signals.get('pg') or {}).get('ok') is not False:
                self._sync_store()
            self.engine.evaluate(observations, now=now, unknown=unknown_rules(self.signals))
            if 'oom_kill_delta' in self.signals:
                self.signals['oom_kill_delta'] = 0
        return self.last

    def test_webhook(self):
        """Synchronous single delivery for the superadmin test endpoint."""
        if self.dispatcher is None:
            return {'ok': False, 'error': 'not_configured', 'attempts': 0,
                    'status': None, 'target': 'webhook'}
        return self.dispatcher.test_send()

    def channel_status(self):
        """Names and state only: the URL, secret and headers never leave."""
        webhook = getattr(self.dispatcher, 'webhook', None)
        state = 'unconfigured'
        if webhook is not None:
            config = webhook.config()
            if config is not None:
                state = 'enabled' if config['enabled'] else 'disabled'
                if not webhook.breaker.allow('webhook'):
                    state = 'circuit_open'
        return {'webhook': state, 'email': 'disabled'}

    def collect_resources(self, now):
        data, age = self.snapshot.read('resources.json')
        if not data or not isinstance(data.get('groups'), list) or (age is not None and age > 300):
            self.resources_latest = None
            return
        live = set()
        groups = []
        for item in data['groups'][:RESOURCE_GROUP_LIMIT]:
            if not isinstance(item, dict) or not isinstance(item.get('key'), str):
                continue
            key = item['key'][:80]
            row = {'key': key,
                   'category': str(item.get('category') or 'system')[:16],
                   'label': str(item.get('label') or key)[:80],
                   'runtime': str(item.get('runtime'))[:16] if item.get('runtime') else None}
            for field in ('memory_bytes', 'swap_bytes', 'cpu_percent'):
                value = item.get(field)
                row[field] = float(value) if isinstance(value, (int, float)) else None
            live.add(key)
            self.resources.add('memory', row['memory_bytes'], {'group': key}, now)
            self.resources.add('cpu', row['cpu_percent'], {'group': key}, now)
            groups.append(row)
        self.resources.retain('memory', lambda labels: labels.get('group') in live)
        self.resources.retain('cpu', lambda labels: labels.get('group') in live)
        host = data.get('host') if isinstance(data.get('host'), dict) else {}
        self.resources_latest = {
            'collected_at': str(data.get('collected_at') or '')[:40],
            'cpus': data.get('cpus') if isinstance(data.get('cpus'), int) else None,
            'host': {key: value for key, value in host.items()
                     if isinstance(key, str) and isinstance(value, (int, float))},
            'groups': groups,
        }

    def resources_report(self, range_seconds=3600):
        latest = self.resources_latest
        if latest is None:
            return {'status': 'unavailable', 'groups': []}
        groups = []
        for row in latest['groups']:
            entry = dict(row)
            for name in ('memory', 'cpu'):
                series = self.resources.get(name, {'group': row['key']})
                points = series.downsampled(range_seconds, DS_POINTS) if series else []
                entry[name + '_points'] = [[round(ts), round(value, 2)] for ts, value in points]
            groups.append(entry)
        return dict(latest, status='ok', groups=groups, range_seconds=range_seconds)

    def summary(self, range_seconds=3600):
        return {
            'version': VERSION,
            'status': 'ok',
            'generated_at': iso(),
            'uptime_seconds': round(self.clock() - self.started, 1),
            'rss_bytes': rss_bytes(),
            'series': self.series.summary(range_seconds),
            'alerts': self.engine.snapshot() if self.engine else [],
            'channels': self.channel_status(),
            'thresholds': dict(self.thresholds),
            'sources': {
                'pg': (self.signals.get('pg') or {}).get('ok'),
                'mariadb': (self.signals.get('mariadb') or {}).get('ok'),
                'docker': (self.signals.get('docker') or {}).get('ok'),
                'collector_stale': self.signals.get('collector_stale') or [],
            },
        }

    def prometheus(self):
        meta = PROMETHEUS_META
        grouped = {}
        for (name, labels), series in self.series.items():
            value = series.last()
            if value is None:
                continue
            grouped.setdefault(name, []).append((labels, value))
        lines = []
        for name in sorted(grouped):
            help_text, kind = meta.get(name, ('CloudPanel metric ' + name, 'gauge'))
            lines.append('# HELP %s %s' % (name, help_text))
            lines.append('# TYPE %s %s' % (name, kind))
            for labels, value in sorted(grouped[name]):
                rendered = ''
                if labels:
                    rendered = '{' + ','.join('%s="%s"' % (key, _escape_label(val))
                                              for key, val in labels) + '}'
                lines.append('%s%s %s' % (name, rendered, _format_number(value)))
        return '\n'.join(lines) + '\n'


MARIADB_GAUGES = {
    'threads_connected': 'mariadb_threads_connected',
    'max_connections': 'mariadb_max_connections',
    'questions': 'mariadb_questions_total',
    'slow_queries': 'mariadb_slow_queries_total',
    'aborted_connects': 'mariadb_aborted_connects_total',
    'uptime': 'mariadb_uptime_seconds',
    'processlist_count': 'mariadb_processlist_count',
}

PROMETHEUS_META = {
    'host_cpu_percent': ('Host CPU utilisation percent', 'gauge'),
    'host_load1': ('1 minute load average', 'gauge'),
    'host_load5': ('5 minute load average', 'gauge'),
    'host_load15': ('15 minute load average', 'gauge'),
    'host_mem_total_bytes': ('Total memory in bytes', 'gauge'),
    'host_mem_available_bytes': ('MemAvailable in bytes', 'gauge'),
    'host_mem_used_percent': ('Memory used percent', 'gauge'),
    'host_swap_total_bytes': ('Total swap in bytes', 'gauge'),
    'host_swap_used_bytes': ('Used swap in bytes', 'gauge'),
    'host_swap_free_bytes': ('Free swap in bytes', 'gauge'),
    'host_swap_used_percent': ('Swap used percent', 'gauge'),
    'host_disk_used_percent': ('Filesystem used percent', 'gauge'),
    'host_inode_used_percent': ('Filesystem inode used percent', 'gauge'),
    'host_uptime_seconds': ('Host uptime in seconds', 'gauge'),
    'host_oom_kills_total': ('OOM kill counter', 'counter'),
    'host_net_receive_bytes_per_second': ('Host network receive rate in bytes per second', 'gauge'),
    'host_net_transmit_bytes_per_second': ('Host network transmit rate in bytes per second', 'gauge'),
    'docker_container_state': ('Container state sample', 'gauge'),
    'docker_containers': ('Container counts by state', 'gauge'),
    'docker_up': ('Docker collector healthy', 'gauge'),
    'container_count': ('Containers reported by the collector', 'gauge'),
    'docker_restarts_total': ('Container restart counter', 'counter'),
    'docker_oom_killed': ('Container OOMKilled flag', 'gauge'),
    'mariadb_up': ('MariaDB reachable', 'gauge'),
    'mariadb_threads_connected': ('MariaDB connected threads', 'gauge'),
    'mariadb_max_connections': ('MariaDB max_connections', 'gauge'),
    'mariadb_questions_total': ('MariaDB questions counter', 'counter'),
    'mariadb_slow_queries_total': ('MariaDB slow query counter', 'counter'),
    'mariadb_aborted_connects_total': ('MariaDB aborted connect counter', 'counter'),
    'mariadb_uptime_seconds': ('MariaDB uptime', 'gauge'),
    'mariadb_processlist_count': ('MariaDB processlist size', 'gauge'),
    'pg_up': ('PostgreSQL reachable', 'gauge'),
    'pg_backends': ('PostgreSQL client backends', 'gauge'),
    'pg_max_connections': ('PostgreSQL max_connections', 'gauge'),
    'pg_active_long_queries': ('Queries active over 30 s', 'gauge'),
    'pg_db_size_bytes': ('PostgreSQL database size', 'gauge'),
    'pg_xact_commit_total': ('PostgreSQL commits', 'counter'),
    'pg_deadlocks_total': ('PostgreSQL deadlocks', 'counter'),
    'pg_temp_bytes_total': ('PostgreSQL temp bytes', 'counter'),
    'control_api_up': ('Control API /health reachable', 'gauge'),
    'control_api_health_seconds': ('Control API /health latency', 'gauge'),
    'control_api_http_requests_total': ('Control API responses by class', 'counter'),
    'control_api_request_seconds': ('Control API request latency quantiles', 'gauge'),
    'jobs_total': ('Jobs by status and operation', 'gauge'),
    'jobs_open': ('Open jobs', 'gauge'),
    'jobs_oldest_open_seconds': ('Oldest open job age', 'gauge'),
    'job_success_total': ('Successful jobs in window', 'gauge'),
    'job_failure_total': ('Failed jobs in window', 'gauge'),
    'job_duration_seconds': ('Job wall time quantiles', 'gauge'),
    'deploy_duration_seconds': ('Deploy wall time quantiles', 'gauge'),
    'systemd_failed_units': ('Units systemd reports as failed', 'gauge'),
    'host_clock_offset_seconds': ('Local clock minus NTP time (chrony)', 'gauge'),
    'tls_expiry_days': ('TLS certificate days remaining', 'gauge'),
    'tls_expiring_14d': ('Certificates expiring within 14 days', 'gauge'),
    'tls_expired': ('Expired certificates', 'gauge'),
    'ca_expiry_days': ('Local CA days remaining', 'gauge'),
    'backup_age_seconds': ('Backup age in seconds', 'gauge'),
    'backup_source_missing': ('Backup source disappeared from the newest run', 'gauge'),
    'clp_backup_age_seconds': ('Optional CloudPanel snapshot tree age in seconds', 'gauge'),
    'backup_unverified_24h': ('Unverified backup runs older than 24 h', 'gauge'),
    'dns_zones_expected': ('Expected DNS zones', 'gauge'),
    'dns_zones_actual': ('PowerDNS zones', 'gauge'),
    'dns_drift': ('DNS zone count drift', 'gauge'),
    'security_findings': ('Open webshell/tampering findings per site', 'gauge'),
    'security_scan_ok': ('Last webshell scan completed 1/0', 'gauge'),
    'egress_drops_total': ('Blocked site-user egress packets', 'counter'),
    'egress_policy_ok': ('Site-user egress policy loaded and complete 1/0', 'gauge'),
    'mail_quarantined': ('Messages held by the outgoing mail rate limit', 'gauge'),
    'dns_up': ('PowerDNS API reachable', 'gauge'),
    'site_health': ('Site health 1/0', 'gauge'),
    'site_http_up': ('Local HTTP probe answered below 500 (1) or failed (0)', 'gauge'),
    'site_http_ms': ('Local HTTP probe duration in milliseconds', 'gauge'),
}


def _format_number(value):
    if isinstance(value, float):
        if value != value or value in (float('inf'), float('-inf')):
            return '0'
        return ('%.6g' % value)
    return str(value)


def _escape_label(value):
    return str(value).replace('\\', '\\\\').replace('\n', '\\n').replace('"', '\\"')


def percentile(values, quantile):
    if not values:
        return None
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, int(round((len(ordered) - 1) * quantile))))
    return round(ordered[index], 4)


# Average disk use per 24 h for the last 14 days (metric_history, migration 062);
# a day with less than 6 h of samples is left out.
FORECAST_SQL = """
SELECT coalesce(json_agg(json_build_array(ago, used)), '[]'::json) FROM (
  SELECT floor(extract(epoch FROM now()-ts)/86400)::int AS ago, avg(value) AS used
    FROM metric_history
   WHERE key='host:disk' AND ts > now()-interval '14 days' AND ts <= now()
   GROUP BY 1 HAVING count(*) >= 72) d;
"""

DB_SQL = """
SELECT json_build_object(
  'pg_backends', (SELECT count(*) FROM pg_stat_activity WHERE backend_type='client backend'),
  'pg_max_connections', current_setting('max_connections')::int,
  'pg_active_long_queries', (SELECT count(*) FROM pg_stat_activity
                              WHERE state='active' AND now()-query_start > interval '30 seconds'),
  'pg_db_size_bytes', pg_database_size(current_database()),
  'pg_xact_commit_total', (SELECT coalesce(sum(xact_commit),0) FROM pg_stat_database),
  'pg_deadlocks_total', (SELECT coalesce(sum(deadlocks),0) FROM pg_stat_database),
  'pg_temp_bytes_total', (SELECT coalesce(sum(temp_bytes),0) FROM pg_stat_database),
  'jobs_total', (SELECT coalesce(json_object_agg(k,n),'{}'::json) FROM
                  (SELECT status||'|'||operation AS k, count(*) AS n FROM jobs GROUP BY 1) q),
  'jobs_open', (SELECT count(*) FROM jobs WHERE status IN ('queued','running','pending','provisioning')),
  'jobs_oldest_open_seconds', (SELECT coalesce(extract(epoch FROM now()-min(created_at)),0)
                                FROM jobs WHERE status IN ('queued','running','pending','provisioning')),
  'job_success_1h', (SELECT count(*) FROM jobs WHERE status='succeeded'
                      AND updated_at > now()-interval '1 hour'),
  'job_failure_1h', (SELECT count(*) FROM jobs WHERE status='failed'
                      AND updated_at > now()-interval '1 hour'),
  'job_success_24h', (SELECT count(*) FROM jobs WHERE status='succeeded'
                       AND updated_at > now()-interval '24 hours'),
  'job_failure_24h', (SELECT count(*) FROM jobs WHERE status='failed'
                       AND updated_at > now()-interval '24 hours'),
  'job_failure_15m', (SELECT count(*) FROM jobs WHERE status='failed'
                       AND updated_at > now()-interval '15 minutes'),
  'backup_unverified_24h', (SELECT count(*) FROM backup_runs
                             WHERE status IN ('succeeded','verified')
                               AND verified_at IS NULL
                               AND finished_at IS NOT NULL
                               AND finished_at < now()-interval '24 hours'),
  'backup_verify', (SELECT json_build_object(
                        'job_id', id, 'status', status,
                        'detail', left(coalesce(result::json->>'detail',
                                                result::json->>'error', ''), 240),
                        'updated_at', to_char(updated_at, 'YYYY-MM-DD"T"HH24:MI:SS"Z"'))
                     FROM jobs WHERE operation='verify-backup'
                     ORDER BY updated_at DESC LIMIT 1),
  'job_durations', (SELECT coalesce(json_agg(json_build_object(
                        'operation', operation,
                        'seconds', extract(epoch FROM updated_at-created_at))),'[]'::json)
                     FROM jobs WHERE status IN ('succeeded','failed')
                      AND updated_at > now()-interval '24 hours'
                      AND operation IN ('provision-site','deploy-release','rollback-release',
                                        'reconcile','deploy','restart-node','set-node-quota')),
  'sites', (SELECT coalesce(json_agg(json_build_object(
               'id', s.id, 'domain', s.domain, 'state', s.state, 'kind', s.kind)),'[]'::json)
             FROM sites s),
  -- Zones PowerDNS should hold: builtin-mode apex domains (Cloudflare and
  -- external domains live elsewhere) plus local .test zones of the dev network.
  'dns_zones_expected', (SELECT count(*) FROM domains d
                          WHERE d.dns_mode='builtin' AND d.dns_enabled
                            AND d.kind IN ('primary','addon')
                            AND d.status NOT IN ('deleted','failed')
                            AND d.hostname NOT LIKE '%.test')
                      + (SELECT count(*) FROM sites s JOIN site_network n ON n.site_id=s.id
                          WHERE s.domain LIKE '%.test'),
  -- Panel threshold overrides (061); validated again by merge_thresholds.
  'thresholds', (SELECT coalesce(json_object_agg(key, value), '{}'::json) FROM metric_thresholds),
  'tls', (SELECT coalesce(json_agg(json_build_object(
             'site', s.id, 'domain', s.domain, 'expires', n.expires)),'[]'::json)
           FROM sites s JOIN site_network n ON n.site_id=s.id
           WHERE n.tls_state='ready' AND n.expires IS NOT NULL)
);
"""


# --------------------------------------------------------------- HTTP server
class _Handler(socketserver.BaseRequestHandler):
    """Bare-bones HTTP/1.1 GET handler; avoids the heavy http.server module."""

    def handle(self):
        try:
            request = b''
            while b'\r\n\r\n' not in request and len(request) < 8192:
                chunk = self.request.recv(4096)
                if not chunk:
                    return
                request += chunk
            line = request.split(b'\r\n', 1)[0].decode('latin-1')
            parts = line.split()
            method = parts[0] if parts else 'GET'
            target = parts[1] if len(parts) >= 2 else '/'
            path, _, raw_query = target.partition('?')
            query = {}
            for pair in raw_query.split('&')[:8]:
                key, _, value = pair.partition('=')
                if key and len(key) < 32 and len(value) < 32:
                    query[key] = value
            body = b''
            if method == 'POST':
                self.request.settimeout(5)
                head, _, body = request.partition(b'\r\n\r\n')
                length = 0
                for header in head.split(b'\r\n')[1:]:
                    name, _, value = header.partition(b':')
                    if name.strip().lower() == b'content-length':
                        length = max(0, min(65536, int(value.strip() or b'0')))
                while len(body) < length:
                    chunk = self.request.recv(min(4096, length - len(body)))
                    if not chunk:
                        break
                    body += chunk
            peer = self.request.getpeername()[0] if self.request.getpeername() else ''
            status, text, content_type = self.server.route(path, method, body, peer, query)
            data = text.encode('utf-8')
            reason = {200: 'OK', 404: 'Not Found', 405: 'Method Not Allowed',
                      413: 'Payload Too Large'}.get(status, 'OK')
            head = ('HTTP/1.1 %d %s\r\nContent-Type: %s\r\nContent-Length: %d\r\n'
                    'Cache-Control: no-store\r\nConnection: close\r\n\r\n'
                    % (status, reason, content_type, len(data))).encode('latin-1')
            self.request.sendall(head + data)
        except OSError:
            pass
        except ValueError:
            pass


class _Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, address, service):
        self.service = service
        super().__init__(address, _Handler)

    def route(self, path, method='GET', body=b'', peer='127.0.0.1', query=None):
        query = query or {}
        if path == '/metrics' and method == 'GET':
            return 200, self.service.prometheus(), 'text/plain; version=0.0.4; charset=utf-8'
        if path == '/resources' and method == 'GET':
            seconds = {'1h': 3600, '24h': 86400, '7d': 604800}.get(query.get('range', '1h'), 3600)
            return 200, json.dumps(self.service.resources_report(seconds), ensure_ascii=False), \
                'application/json; charset=utf-8'
        if path == '/live' and method == 'GET':
            try:
                since = float(query.get('since', '0') or 0)
            except ValueError:
                since = 0.0
            return 200, json.dumps(self.service.live_report(since)), 'application/json; charset=utf-8'
        if path == '/summary' and method == 'GET':
            # The range used to be ignored here, so 24h/7d charts showed 1 h.
            seconds = {'1h': 3600, '24h': 86400, '7d': 604800}.get(query.get('range', '1h'), 3600)
            return 200, json.dumps(self.service.summary(seconds), ensure_ascii=False), \
                'application/json; charset=utf-8'
        if path in ('/health', '/') and method == 'GET':
            return 200, json.dumps({'status': 'ok', 'version': VERSION}), 'application/json; charset=utf-8'
        if path == '/internal/test-webhook':
            # Loopback only: the control API proxies this, a browser never can.
            if peer not in ('127.0.0.1', '::1'):
                return 404, json.dumps({'detail': 'not found'}), 'application/json'
            if method != 'POST':
                return 405, json.dumps({'detail': 'method not allowed'}), 'application/json'
            try:
                result = self.service.test_webhook()
            except Exception:
                result = {'ok': False, 'error': 'internal', 'attempts': 0,
                          'status': None, 'target': 'webhook'}
            return 200, json.dumps(result), 'application/json; charset=utf-8'
        return 404, json.dumps({'detail': 'not found'}), 'application/json'


def serve(service, port=DEFAULT_PORT, host='127.0.0.1'):
    return _Server((host, port), service)


class _Args:
    pass


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    args = _Args()
    args.port = int(os.getenv('METRICS_PORT', DEFAULT_PORT))
    args.snapshot_dir = os.getenv('METRICS_SNAPSHOT_DIR', DEFAULT_SNAPSHOT_DIR)
    args.state_dir = os.getenv('METRICS_STATE_DIR', DEFAULT_STATE_DIR)
    args.suppress_file = os.getenv('METRICS_SUPPRESS_FILE', SUPPRESS_FILE)
    args.psql = os.getenv('METRICS_PSQL', DEFAULT_PSQL)
    args.database = os.getenv('METRICS_DB', DEFAULT_DB)
    args.control_api = os.getenv('METRICS_CONTROL_API', DEFAULT_CONTROL_API)
    args.once = args.no_db = args.no_api = False
    index = 0
    while index < len(argv):
        flag = argv[index]
        if flag == '--port' and index + 1 < len(argv):
            args.port = int(argv[index + 1]); index += 1
        elif flag == '--snapshot-dir' and index + 1 < len(argv):
            args.snapshot_dir = argv[index + 1]; index += 1
        elif flag == '--state-dir' and index + 1 < len(argv):
            args.state_dir = argv[index + 1]; index += 1
        elif flag == '--psql' and index + 1 < len(argv):
            args.psql = argv[index + 1]; index += 1
        elif flag == '--database' and index + 1 < len(argv):
            args.database = argv[index + 1]; index += 1
        elif flag == '--control-api' and index + 1 < len(argv):
            args.control_api = argv[index + 1]; index += 1
        elif flag == '--once':
            args.once = True
        elif flag == '--no-db':
            args.no_db = True
        elif flag == '--no-api':
            args.no_api = True
        else:
            sys.stderr.write('unknown argument: %s\n' % flag)
            return 2
        index += 1
    thread_safe = None
    dispatcher = Dispatcher(Webhook(require_owner=True))
    dispatcher.start()
    service = MetricsService(snapshot_dir=args.snapshot_dir, state_dir=args.state_dir,
                             psql=args.psql, database=args.database,
                             control_api=args.control_api, disable_db=args.no_db,
                             disable_control_api=args.no_api,
                             suppress_file=args.suppress_file,
                             notifier=dispatcher.enqueue, dispatcher=dispatcher)
    service.started = time.time()
    if args.once:
        service.collect()
        sys.stdout.write(service.prometheus())
        return 0
    server = serve(service, args.port)
    thread_safe = threading.Thread(target=server.serve_forever, name='metrics-http', daemon=True)
    thread_safe.start()
    stop = threading.Event()

    def ticker():
        while not stop.is_set():
            try:
                service.collect()
            except Exception:
                pass
            stop.wait(1)

    worker = threading.Thread(target=ticker, name='metrics-collect', daemon=True)
    worker.start()
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        pass
    finally:
        stop.set()
        server.shutdown()
        server.server_close()
    return 0


if __name__ == '__main__':
    sys.exit(main())
