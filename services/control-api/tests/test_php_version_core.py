"""Pure PHP version matrix, extension cache and plan gates (no database)."""
from __future__ import annotations

import time
from datetime import datetime

import pytest
from pydantic import ValidationError

import php_version_api as api
from php_hardening_core import (
    set_vhost_fastcgi_port, valid_php_version, render_master, render_unit,
)


@pytest.fixture(autouse=True)
def clean_caches():
    api.clear_caches()
    yield
    api.clear_caches()


def test_supported_matrix_is_ordered_and_complete():
    assert api.supported_versions() == list(api.SUPPORTED_ORDER)
    assert api.SUPPORTED_ORDER[0] == '7.1' and api.SUPPORTED_ORDER[-1] == '8.5'
    assert set(api.SUPPORTED) == set(api.SUPPORTED_ORDER)


@pytest.mark.parametrize('version,expected', [
    ('7.1', True), ('7.4', True), ('8.0', True), ('8.1', True),
    ('8.2', False), ('8.3', False), ('8.4', False), ('8.5', False),
])
def test_eol_flags_follow_security_dates(monkeypatch, version, expected):
    class Clock(datetime):
        @classmethod
        def now(cls, tz=None):
            return cls(2026, 12, 15, tzinfo=tz)
    monkeypatch.setattr(api, 'datetime', Clock)
    assert api.eol_info(version)['eol'] is expected


def test_eol_info_has_iso_date():
    assert api.eol_info('8.5')['eol_date'] == '2029-12-31'
    assert api.eol_info('9.9') == {'eol': True, 'eol_date': None}


@pytest.mark.parametrize('value,expected', [
    ('8.3', True), ('7.1', True), ('8.5', True),
    ('8.6', False), ('5.6', False), ('8', False), ('8.3x', False),
    ('../8.3', False), (8.3, False), (None, False),
])
def test_core_version_allow_list(value, expected):
    assert valid_php_version(value) is expected


@pytest.mark.parametrize('limits,version,expected', [
    ({}, '8.5', True),
    ({'php_versions': ['8.3', '8.4']}, '8.4', True),
    ({'php_versions': ['8.3', '8.4']}, '8.5', False),
    ({'php_version': '8.2'}, '8.2', True),
    ({'php_version': '8.2'}, '8.3', False),
    ({'php_version_default': '8.1'}, '8.1', True),
    ({'php_versions': []}, '8.4', True),
    (None, '8.4', True),
])
def test_plan_allows(limits, version, expected):
    assert api.plan_allows(limits, version) is expected


def test_site_version_defaults_to_eighty_three():
    assert api.site_version({'php_version': None}) == '8.3'
    assert api.site_version({}) == '8.3'
    assert api.site_version({'php_version': '8.5'}) == '8.5'


def test_version_entry_flags(monkeypatch):
    entry = api.version_entry('8.3', '8.3', ['8.3'], {'php_versions': ['8.3']})
    assert entry['current'] is True and entry['installed'] is True
    assert entry['default'] is True and entry['plan_allowed'] is True
    denied = api.version_entry('8.5', '8.3', ['8.3'], {'php_versions': ['8.3']})
    assert denied['installed'] is False and denied['plan_allowed'] is False
    assert denied['current'] is False


def test_extension_inventory_is_cached_for_six_hours(monkeypatch):
    calls = []

    def probe(version):
        calls.append(version)
        return [{'name': 'json', 'version': '8.3.0', 'enabled': True}]

    monkeypatch.setattr(api, '_probe_extensions', probe)
    first = api.extension_inventory('8.3')
    second = api.extension_inventory('8.3')
    assert calls == ['8.3']
    assert first == second
    assert first[0]['name'] == 'json' and first[0]['enabled'] is True
    # A caller cannot mutate the cached copy.
    second[0]['name'] = 'mutated'
    assert api.extension_inventory('8.3')[0]['name'] == 'json'


def test_extension_cache_expires(monkeypatch):
    calls = []

    def probe(version):
        calls.append(version)
        return [{'name': 'curl', 'version': None, 'enabled': True}]

    monkeypatch.setattr(api, '_probe_extensions', probe)
    api.extension_inventory('8.2')
    with api.EXTENSION_LOCK:
        stamp, modules = api.EXTENSION_CACHE['8.2']
        api.EXTENSION_CACHE['8.2'] = (stamp - api.EXTENSION_TTL - 1, modules)
    api.extension_inventory('8.2')
    assert calls == ['8.2', '8.2']


def test_extension_inventory_rejects_unknown_version():
    with pytest.raises(ValueError):
        api.extension_inventory('9.9')


def test_extension_drift_reports_removed_and_added(monkeypatch):
    inventory = {
        '7.4': [{'name': 'mcrypt', 'version': None, 'enabled': True},
                {'name': 'json', 'version': None, 'enabled': True}],
        '8.3': [{'name': 'json', 'version': None, 'enabled': True},
                {'name': 'sodium', 'version': None, 'enabled': True}],
    }
    monkeypatch.setattr(api, 'extension_inventory', lambda version: inventory[version])
    drift = api.extension_drift('7.4', '8.3')
    assert drift['removed'] == ['mcrypt']
    assert drift['added'] == ['sodium']
    assert api.extension_drift('8.3', '8.3') == {'removed': [], 'added': []}


def test_discover_installed_reads_fpm_defaults(tmp_path, monkeypatch):
    for version in ('8.3', '8.4'):
        pool = tmp_path / version / 'fpm' / 'pool.d'
        pool.mkdir(parents=True)
        (pool / 'default.conf').write_text('[www]\n')
    (tmp_path / '9.9' / 'fpm' / 'pool.d').mkdir(parents=True)
    (tmp_path / '9.9' / 'fpm' / 'pool.d' / 'default.conf').write_text('x')
    monkeypatch.setattr(api, 'PHP_ROOT', tmp_path)
    assert api.discover_installed() == ['8.3', '8.4']


def test_installed_versions_cache_can_be_cleared(monkeypatch):
    calls = []

    def discover():
        calls.append(1)
        return ['8.3']

    monkeypatch.setattr(api, 'discover_installed', discover)
    api.clear_caches()
    assert api.installed_versions() == ['8.3']
    assert api.installed_versions() == ['8.3']
    assert len(calls) == 1
    api.clear_caches()
    assert api.installed_versions() == ['8.3']
    assert len(calls) == 2


def test_count_pools_ignores_stock_defaults(tmp_path, monkeypatch):
    pool = tmp_path / '8.3' / 'fpm' / 'pool.d'
    pool.mkdir(parents=True)
    (pool / 'default.conf').write_text('x')
    (pool / 'global.conf').write_text('x')
    (pool / 'one.test.conf').write_text('x')
    (pool / 'two.test.conf').write_text('x')
    monkeypatch.setattr(api, 'PHP_ROOT', tmp_path)
    assert api.count_pools('8.3') == 2
    assert api.count_pools('8.5') == 0


def test_version_request_model_rejects_extra_fields():
    with pytest.raises(ValidationError):
        api.VersionIn(version='8.3', unexpected=True)


def test_version_request_model_accepts_optional_confirm_and_extensions():
    body = api.VersionIn(version='8.3', confirm='8.3',
                         required_extensions=['json', 'redis'])
    assert body.confirm == '8.3' and body.required_extensions == ['json', 'redis']


def test_fastcgi_port_rewrite_is_bounded():
    text = 'location ~ \\.php$ { fastcgi_pass 127.0.0.1:18001; }'
    updated, count = set_vhost_fastcgi_port(text, 18002)
    assert count == 1 and '18002' in updated and '18001' not in updated
    with pytest.raises(ValueError):
        set_vhost_fastcgi_port(text, 80)


def test_render_master_and_unit_are_version_parameterised():
    site = '11111111-1111-1111-1111-111111111111'
    master = render_master('site.test', 'ks' + 'a' * 18, site, '8.5')
    unit = render_unit(site, 'site.test', '8.5')
    assert '/etc/php/8.5/fpm/pool.d/site.test.conf' in master
    assert 'php8.5-fpm-' + site + '.pid' in master
    assert 'ExecStart=/usr/sbin/php-fpm8.5' in unit
    assert '8.3' not in unit


def test_render_master_rejects_bad_version():
    site = '11111111-1111-1111-1111-111111111111'
    with pytest.raises(ValueError):
        render_master('site.test', 'ks' + 'a' * 18, site, '../../etc')
