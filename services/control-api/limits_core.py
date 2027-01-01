"""Effective subscription limits: the single resolver (docs/service-plans.md §11).

``subscriptions.limits`` is the plan snapshot with any ``limits_override``
merged in. ``subscriptions.addon_limits`` is the summed contribution of the
add-on packages attached to the subscription (``subscription_addons`` x
``service_addons.limits`` x quantity, kept by ``subscription_api``). Every gate,
usage screen, the disk hard quota, alerts and the wizard read
``effective_limits(limits, addon_limits)``; nothing else adds add-ons.

Unlimited, per key family:

* size keys (``*_mb``, ``*_gb``: max_disk_mb, max_traffic_gb, max_db_mb,
  max_mail_mb, max_docker_ram_mb): 0 or absent = unlimited;
* nullable count keys (``NULLABLE_COUNT_KEYS``): absent or null = unlimited,
  0 = not allowed;
* the original count keys (max_sites, max_domains, ...): always present,
  0 = not allowed (absent counts as 0, the legacy rule).

An unlimited base stays unlimited whatever add-ons are attached. No imports
from the API modules, so ``quota.py`` and the root-free helpers can use it.
"""
from __future__ import annotations

# Count limits added 2026-12-16 (migration 067): empty = unlimited, 0 = none.
NULLABLE_COUNT_KEYS = ('max_cron', 'max_ftp_users', 'max_apps', 'max_containers', 'max_public_ports')
MAX_VALUE = 1000000


def is_size_key(key):
    return str(key).endswith(('_mb', '_gb'))


def _int(value):
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def limit_value(limits, key):
    """The limit as an int, or None when it is unlimited (see module doc)."""
    value = (limits or {}).get(key)
    if is_size_key(key):
        number = _int(value) or 0
        return number if number > 0 else None
    if key in NULLABLE_COUNT_KEYS:
        return _int(value) if value is not None else None
    number = _int(value)
    return number if number is not None else 0


def addon_totals(items):
    """Sum add-on contributions. ``items``: iterable of (limits dict, quantity).
    Non-integer or non-positive deltas are ignored."""
    total = {}
    for limits, quantity in items:
        qty = _int(quantity) or 0
        if qty < 1:
            continue
        for key, delta in (limits or {}).items():
            delta = _int(delta)
            if delta is None or delta <= 0:
                continue
            total[key] = min(MAX_VALUE * 1000, total.get(key, 0) + delta * qty)
    return total


def effective_limits(limits, addon_limits=None):
    """Base limits plus the add-on totals; unlimited keys stay unlimited.
    The result has the same shape as ``limits`` so every existing reader
    (limit_int, max_disk_mb * 1048576, ...) works on it unchanged."""
    out = dict(limits or {})
    for key, delta in (addon_limits or {}).items():
        delta = _int(delta)
        if not delta or delta < 0 or key == 'hosting_kinds':
            continue
        if limit_value(out, key) is None:
            continue
        out[key] = limit_value(out, key) + delta
    return out


def row_limits(row):
    """Effective limits of a subscriptions row (needs ``limits``; ``addon_limits``
    is optional so older SELECTs and fakes keep their base values)."""
    if not row:
        return {}
    getter = row.get if hasattr(row, 'get') else (lambda key, default=None: default)
    return effective_limits(getter('limits') or {}, getter('addon_limits') or {})


def disk_limit_mb(row):
    """Effective max_disk_mb of a subscription row; 0 = unlimited."""
    return limit_value(row_limits(row), 'max_disk_mb') or 0


LIMIT_NAMES = {'max_sites': 'site', 'max_domains': 'alan adı', 'max_addon': 'ek alan adı', 'max_subdomains': 'alt alan adı',
               'max_aliases': 'takma ad', 'max_mailboxes': 'posta kutusu', 'max_databases': 'veritabanı'}


def limit_message(key, current, limit):
    """What is full and what to do about it; the key stays for support and scripts."""
    return ('Plan sınırı doldu: %s (%s/%s). Kullanılmayan bir kaydı silin ya da planı yükseltin. [%s]'
            % (LIMIT_NAMES.get(key, key), current, limit, key))
