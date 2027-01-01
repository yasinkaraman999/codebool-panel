"""Site admission policy. Infrastructure identifiers are never accepted from clients."""
import os
import ipaddress
import json
import re
from uuid import UUID
import idna
from pydantic import BaseModel, ConfigDict, Field, field_validator
from typing import Literal

# dotnet mirrors python: 128 MiB / 250 milliCPU (micro), 256 MiB / 500 milliCPU
# (small). Framework-dependent published output is small; the runtime image is
# mcr.microsoft.com/dotnet/aspnet:10.0 (owned by the helper branches).
PROFILES = {'php': {'micro': (128, 250), 'small': (256, 500)},
            'node': {'micro': (128, 250), 'small': (256, 500)},
            'python': {'micro': (128, 250), 'small': (256, 500)},
            'dotnet': {'micro': (128, 250), 'small': (256, 500)}}

# Admission envelope: the sum of every runtime's nominal reservation (the
# PROFILES above) must stay under it. Reservations are nominal (on-demand FPM,
# sleeping containers), so the default overcommits the host 4x - the
# production target hosts many mostly idle sites. Override with
# CONTROL_ADMISSION_RAM_MB / CONTROL_ADMISSION_CPU_MILLIS.
ADMISSION_OVERCOMMIT = 4


def _host_mem_mb():
    try:
        with open('/proc/meminfo', encoding='ascii') as handle:
            for line in handle:
                if line.startswith('MemTotal:'):
                    return int(line.split()[1]) // 1024
    except (OSError, ValueError):
        pass
    return 0


def admission_limits():
    """``(ram_mb, cpu_millis)`` new runtimes may reserve in total."""
    def env_int(name):
        raw = os.environ.get(name, '').strip()
        return int(raw) if raw.isdigit() and int(raw) > 0 else None
    ram = env_int('CONTROL_ADMISSION_RAM_MB')
    cpu = env_int('CONTROL_ADMISSION_CPU_MILLIS')
    if ram is None:
        ram = max(512, _host_mem_mb() * ADMISSION_OVERCOMMIT)
    if cpu is None:
        cpu = max(1000, (os.cpu_count() or 1) * 1000 * ADMISSION_OVERCOMMIT)
    return ram, cpu


def normalize_domain(value):
    if value != value.strip() or len(value) > 128 or any(c in value for c in '/\\:@?#%*'):
        raise ValueError('Use a domain without URL, port, path or wildcard')
    try:
        domain = idna.encode(value, uts46=True, transitional=False, std3_rules=True).decode('ascii').lower()
        ipaddress.ip_address(domain)
    except ValueError as error:
        if isinstance(error, idna.IDNAError):
            raise ValueError('Invalid international domain') from None
    else:
        raise ValueError('IP addresses are not domains')
    labels = domain.split('.')
    if len(domain) > 128 or len(labels) < 2 or any(not re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label) for label in labels):
        raise ValueError('Invalid domain labels')
    if labels[-1].isdigit() or labels[-1] in {'localhost','local','internal','invalid','example'} or labels[0] in {'www','mail','smtp','ftp','panel','admin','localhost'}:
        raise ValueError('Reserved domain name; use an application name')
    if domain in {'php.demo.test','node.demo.test','python.demo.test','dotnet.demo.test'}:
        raise ValueError('Reserved demonstration domain')
    return domain

class SiteCreate(BaseModel):
    model_config = ConfigDict(extra='forbid')
    domain: str = Field(min_length=3, max_length=128)
    kind: Literal['php','node','python','dotnet']
    profile: Literal['micro','small'] = 'micro'
    owner_id: UUID
    request_id: UUID
    @field_validator('domain')
    @classmethod
    def domain_policy(cls, value):
        return normalize_domain(value)


# --------------------------------------------------------------------------
# Per-plan resource profile (migration 065, docs/service-plans.md section 3)
#
# A plan carries its own per-site values (service_plans.profile_values); Micro
# and Small stay as ready-made templates that fill them. A subscription keeps a
# snapshot (subscriptions.profile_values) exactly like its limits, so a plan
# edit reaches existing sites only through "Planı eşitle" or a plan change.
# Every value is a ceiling except reserve_*, the nominal admission counter.
# --------------------------------------------------------------------------

PROFILE_KEYS = ('ram_mb', 'cpu_percent', 'tasks_max', 'php_max_children',
                'php_memory_limit_mb', 'upload_max_mb', 'post_max_mb',
                'request_timeout_s', 'container_ram_mb', 'container_cpu_millis',
                'reserve_ram_mb', 'reserve_cpu_millis')
# Bounds follow the hard envelopes below them: site_php_settings CHECKs
# (migration 014), the PHP hardening BOUNDS and cloudpanel-docker's
# MEM_MIN_MB..MEM_MAX_MB / CPU_MIN..CPU_MAX.
PROFILE_BOUNDS = {
    'ram_mb': (128, 4096),
    'cpu_percent': (5, 100),
    'tasks_max': (4, 512),
    'php_max_children': (1, 32),
    'php_memory_limit_mb': (64, 2048),
    'upload_max_mb': (1, 512),
    'post_max_mb': (1, 1024),
    'request_timeout_s': (5, 600),
    'container_ram_mb': (64, 4096),
    'container_cpu_millis': (100, 4000),
    'reserve_ram_mb': (16, 4096),
    'reserve_cpu_millis': (10, 4000),
}
PROFILE_LABELS = {
    'ram_mb': 'RAM tavanı (MB)',
    'cpu_percent': 'CPU tavanı (%)',
    'tasks_max': 'Süreç sayısı',
    'php_max_children': 'PHP işçisi',
    'php_memory_limit_mb': 'PHP memory_limit (MB)',
    'upload_max_mb': 'Yükleme sınırı (MB)',
    'post_max_mb': 'POST sınırı (MB)',
    'request_timeout_s': 'İstek süresi (sn)',
    'container_ram_mb': 'Konteyner RAM (MB)',
    'container_cpu_millis': 'Konteyner CPU (milliCPU)',
    'reserve_ram_mb': 'Kapasite rezervi RAM (MB)',
    'reserve_cpu_millis': 'Kapasite rezervi CPU (milliCPU)',
}
# FPM kills a request this many seconds after max_execution_time (60 -> 65).
TERMINATE_GRACE_S = 5
PHP_MAX_REQUESTS = 500
PROFILE_TEMPLATES = ('micro', 'small')


def profile_template(name):
    """Template values, derived from the historical tables so a template plan
    is byte-for-byte what the old fixed profiles produced."""
    from php_hardening_core import PROFILES as PHP_PROFILES
    if name not in PROFILE_TEMPLATES:
        name = 'micro'
    php = PHP_PROFILES[name]
    reserve = PROFILES['php'][name]
    container = PROFILES['node'][name]
    return {
        'ram_mb': php['memory_max_mb'],
        'cpu_percent': php['cpu_millis'] // 10,
        'tasks_max': php['tasks_max'],
        'php_max_children': php['max_children'],
        'php_memory_limit_mb': php['memory_limit_mb'],
        'upload_max_mb': php['upload_max_filesize_mb'],
        'post_max_mb': php['post_max_size_mb'],
        'request_timeout_s': php['max_execution_time'],
        'container_ram_mb': container[0],
        'container_cpu_millis': container[1],
        'reserve_ram_mb': reserve[0],
        'reserve_cpu_millis': reserve[1],
    }


def profile_templates():
    return {name: profile_template(name) for name in PROFILE_TEMPLATES}


def host_cpu_millis():
    return (os.cpu_count() or 1) * 1000


def validate_profile_values(value, *, host_ram_mb=None, host_cpu=None):
    """Normalized profile or ValueError with a Turkish message.

    ``host_ram_mb``/``host_cpu`` (0 or None = unknown) additionally cap the
    RAM and CPU ceilings at what this host physically has."""
    if not isinstance(value, dict):
        raise ValueError('Kaynak profili bir nesne olmalı')
    unknown = set(value) - set(PROFILE_KEYS)
    if unknown:
        raise ValueError('Bilinmeyen kaynak profili alanı: ' + ', '.join(sorted(unknown)))
    result = {}
    for key in PROFILE_KEYS:
        label = PROFILE_LABELS[key]
        if key not in value:
            raise ValueError(label + ' gerekli')
        item = value[key]
        if isinstance(item, bool) or not isinstance(item, int):
            raise ValueError(label + ' tam sayı olmalı')
        low, high = PROFILE_BOUNDS[key]
        if not low <= item <= high:
            raise ValueError('%s %d ile %d arasında olmalı' % (label, low, high))
        result[key] = item
    if result['post_max_mb'] < result['upload_max_mb']:
        raise ValueError('POST sınırı yükleme sınırından küçük olamaz')
    if result['php_memory_limit_mb'] > result['ram_mb']:
        raise ValueError('PHP memory_limit RAM tavanını aşamaz')
    if result['tasks_max'] < result['php_max_children'] + 2:
        raise ValueError('Süreç sayısı en az PHP işçisi + 2 olmalı (FPM ana süreci için pay)')
    if result['reserve_ram_mb'] > max(result['ram_mb'], result['container_ram_mb']):
        raise ValueError('Kapasite rezervi RAM tavanından büyük olamaz')
    if result['reserve_cpu_millis'] > max(result['cpu_percent'] * 10,
                                          result['container_cpu_millis']):
        raise ValueError('Kapasite rezervi CPU tavanından büyük olamaz')
    if host_ram_mb:
        for key in ('ram_mb', 'container_ram_mb'):
            if result[key] > host_ram_mb:
                raise ValueError('%s sunucunun belleğini (%d MB) aşamaz'
                                 % (PROFILE_LABELS[key], host_ram_mb))
    if host_cpu and result['container_cpu_millis'] > host_cpu:
        raise ValueError('Konteyner CPU sunucunun çekirdek sayısını (%d milliCPU) aşamaz'
                         % host_cpu)
    return result


def validate_plan_profile(value):
    """Plan-form validation: static bounds plus this host's RAM/CPU."""
    return validate_profile_values(value, host_ram_mb=_host_mem_mb(),
                                   host_cpu=host_cpu_millis())


def stored_profile(value, fallback='micro'):
    """A stored snapshot if it is still valid, otherwise the template."""
    if isinstance(value, str):
        try:
            value = json.loads(value)
        except ValueError:
            value = None
    if isinstance(value, dict):
        try:
            return validate_profile_values(value)
        except ValueError:
            pass
    return profile_template(fallback)


def template_of(values):
    """'micro' / 'small' when the values equal a template, else 'custom'."""
    for name in PROFILE_TEMPLATES:
        if values == profile_template(name):
            return name
    return 'custom'


def php_settings(values):
    """site_php_settings columns (php_hardening_core keys) for one profile."""
    return {
        'max_children': values['php_max_children'],
        'memory_limit_mb': values['php_memory_limit_mb'],
        'max_requests': PHP_MAX_REQUESTS,
        'max_execution_time': values['request_timeout_s'],
        'request_terminate_timeout': values['request_timeout_s'] + TERMINATE_GRACE_S,
        'upload_max_filesize_mb': values['upload_max_mb'],
        'post_max_size_mb': values['post_max_mb'],
        'tasks_max': values['tasks_max'],
        'cpu_millis': values['cpu_percent'] * 10,
        'memory_max_mb': values['ram_mb'],
    }


# Ceiling columns a customer/administrator override may keep below the plan.
PHP_CEILING_KEYS = ('max_children', 'memory_limit_mb', 'max_execution_time',
                    'request_terminate_timeout', 'upload_max_filesize_mb',
                    'post_max_size_mb', 'tasks_max', 'cpu_millis', 'memory_max_mb')


def clamp_php_settings(current, values, overridden):
    """New site_php_settings for a plan profile change.

    A row seeded from the old profile (not overridden) takes the new values.
    An overridden row keeps every value that is within the new ceiling and is
    clamped where it is above it; the pairwise CHECKs (post >= upload,
    terminate >= execution, MemoryMax >= memory_limit) survive a min()."""
    target = php_settings(values)
    if not overridden:
        merged = dict(current)
        merged.update(target)
        return merged
    merged = dict(current)
    for key in PHP_CEILING_KEYS:
        if current.get(key) is None:
            merged[key] = target[key]
        else:
            merged[key] = min(int(current[key]), target[key])
    if merged.get('max_requests') is None:
        merged['max_requests'] = PHP_MAX_REQUESTS
    return merged


def reservation(values):
    """``(ram_mb, cpu_millis)`` one site adds to the admission counter."""
    return values['reserve_ram_mb'], values['reserve_cpu_millis']


def container_limits(values):
    """``(ram_mb, cpu_millis)`` of a Node/Python/.NET container."""
    return values['container_ram_mb'], values['container_cpu_millis']


def plan_profile_values(row):
    """A service_plans row's effective values (row may be None)."""
    row = row or {}
    name = row.get('profile')
    if name not in PROFILE_TEMPLATES:
        name = 'small' if row.get('key') == 'small' else 'micro'
    return stored_profile(row.get('profile_values'), name)


def subscription_profile(db, subscription_id, fallback='micro'):
    """Values a subscription's sites run with: its own snapshot, else its
    plan's values, else the ``fallback`` template (no subscription)."""
    if not subscription_id:
        return profile_template(fallback)
    row = db.execute(
        'SELECT sub.profile_values AS sub_values,p.key,p.profile,'
        ' p.profile_values FROM subscriptions sub'
        ' LEFT JOIN service_plans p ON p.key=sub.plan_key WHERE sub.id=%s',
        (str(subscription_id),)).fetchone()
    if not row:
        return profile_template(fallback)
    if row.get('sub_values') is not None:
        plan_name = row.get('profile') if row.get('profile') in PROFILE_TEMPLATES else fallback
        return stored_profile(row['sub_values'], plan_name)
    if row.get('key') is None:
        return profile_template(fallback)
    return plan_profile_values(row)
