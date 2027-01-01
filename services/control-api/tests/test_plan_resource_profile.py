"""Per-plan resource profile (migration 065, docs/service-plans.md section 3).

Pure rules, the migration text, the root-helper container sizing and the plan
form. Database-backed checks live in test_plan_resource_profile_db.py.
"""
import json
import re
from pathlib import Path

import pytest

import local_network_helper
import php_hardening_core
import provisioning
import site_helper
from provisioning import (PROFILE_BOUNDS, PROFILE_KEYS, clamp_php_settings, container_limits,
                          php_settings, plan_profile_values, profile_template, reservation,
                          stored_profile, subscription_profile, template_of,
                          validate_profile_values)
from subscription_api import plan_profile_input, plan_runtime, profile_diff

ROOT = Path(__file__).resolve().parents[1]
MIGRATION = (ROOT / 'migrations' / '065_plan_resource_profile.sql').read_text()
APP_JS = (ROOT / 'static' / 'app.js').read_text()

MICRO = {'ram_mb': 512, 'cpu_percent': 25, 'tasks_max': 32, 'php_max_children': 4,
         'php_memory_limit_mb': 256, 'upload_max_mb': 8, 'post_max_mb': 10,
         'request_timeout_s': 60, 'container_ram_mb': 128, 'container_cpu_millis': 250,
         'reserve_ram_mb': 128, 'reserve_cpu_millis': 250}
SMALL = {'ram_mb': 1024, 'cpu_percent': 50, 'tasks_max': 64, 'php_max_children': 8,
         'php_memory_limit_mb': 512, 'upload_max_mb': 16, 'post_max_mb': 20,
         'request_timeout_s': 60, 'container_ram_mb': 256, 'container_cpu_millis': 500,
         'reserve_ram_mb': 256, 'reserve_cpu_millis': 500}


class FakeDb:
    def __init__(self, row):
        self.row = row

    def execute(self, query, params=()):
        return self

    def fetchone(self):
        return self.row


# ------------------------------------------------------------ templates
def test_templates_are_exactly_the_old_fixed_profiles():
    assert profile_template('micro') == MICRO
    assert profile_template('small') == SMALL
    for name in ('micro', 'small'):
        values = profile_template(name)
        # PHP pool + slice: byte-for-byte the historical defaults.
        assert php_settings(values) == php_hardening_core.defaults_for(name)
        assert reservation(values) == provisioning.PROFILES['php'][name]
        for kind in ('node', 'python', 'dotnet'):
            assert container_limits(values) == provisioning.PROFILES[kind][name]
    assert php_settings(MICRO)['request_terminate_timeout'] == 65


def test_template_of_detects_custom():
    assert template_of(dict(MICRO)) == 'micro'
    assert template_of(dict(SMALL)) == 'small'
    assert template_of({**SMALL, 'php_max_children': 12}) == 'custom'


def test_migration_backfill_equals_templates():
    literals = re.findall(r"'(\{[^']*\})'::jsonb", MIGRATION)
    assert len(literals) == 2
    small, micro = (json.loads(text) for text in literals)
    assert small == SMALL and micro == MICRO
    assert set(small) == set(PROFILE_KEYS)
    # micro -> micro, small -> small, legacy/unknown -> micro, idempotent.
    assert "THEN 'small' ELSE 'micro' END) = 'small'" in MIGRATION
    assert 'WHERE profile_values IS NULL' in MIGRATION
    assert 'UPDATE subscriptions s' in MIGRATION and 's.profile_values IS NULL' in MIGRATION
    assert 'container_ram_mb integer' in MIGRATION and 'BETWEEN 64 AND 4096' in MIGRATION
    assert 'VALUES (65)' in MIGRATION


# ------------------------------------------------------------ validation
def test_validation_bounds_and_types():
    assert validate_profile_values(dict(MICRO)) == MICRO
    for key, (low, high) in PROFILE_BOUNDS.items():
        for bad in (low - 1, high + 1):
            # Bounds are checked before the cross rules, so the message names the range.
            with pytest.raises(ValueError, match='%d ile %d arasında olmalı' % (low, high)):
                validate_profile_values({**SMALL, key: bad})
    with pytest.raises(ValueError, match='tam sayı'):
        validate_profile_values({**MICRO, 'ram_mb': True})
    with pytest.raises(ValueError, match='tam sayı'):
        validate_profile_values({**MICRO, 'ram_mb': '512'})
    with pytest.raises(ValueError, match='Bilinmeyen'):
        validate_profile_values({**MICRO, 'swap_mb': 1})
    missing = dict(MICRO)
    del missing['tasks_max']
    with pytest.raises(ValueError, match='gerekli'):
        validate_profile_values(missing)
    with pytest.raises(ValueError, match='nesne'):
        validate_profile_values([1])


def test_validation_cross_rules():
    with pytest.raises(ValueError, match='POST sınırı'):
        validate_profile_values({**MICRO, 'upload_max_mb': 12, 'post_max_mb': 10})
    with pytest.raises(ValueError, match='memory_limit RAM'):
        validate_profile_values({**MICRO, 'php_memory_limit_mb': 1024})
    with pytest.raises(ValueError, match='PHP işçisi \\+ 2'):
        validate_profile_values({**MICRO, 'php_max_children': 31})
    with pytest.raises(ValueError, match='rezervi RAM'):
        validate_profile_values({**MICRO, 'reserve_ram_mb': 600})
    with pytest.raises(ValueError, match='rezervi CPU'):
        validate_profile_values({**MICRO, 'reserve_cpu_millis': 300})
    # Equal is fine: post == upload, memory_limit == ram.
    validate_profile_values({**MICRO, 'post_max_mb': 8, 'php_memory_limit_mb': 512})


def test_validation_host_caps():
    with pytest.raises(ValueError, match='sunucunun belleğini'):
        validate_profile_values({**SMALL, 'ram_mb': 2048}, host_ram_mb=1966)
    with pytest.raises(ValueError, match='çekirdek sayısını'):
        validate_profile_values({**SMALL, 'container_cpu_millis': 3000}, host_cpu=2000)
    assert validate_profile_values(dict(SMALL), host_ram_mb=1966, host_cpu=2000) == SMALL


def test_plan_input_template_fills_values_and_custom_keeps_base():
    assert plan_profile_input('small', None) == ('small', SMALL)
    assert plan_profile_input(None, dict(SMALL)) == ('small', SMALL)
    custom = {**SMALL, 'php_max_children': 12}
    assert plan_profile_input(None, custom) == (None, custom)
    assert plan_profile_input(None, None, MICRO) == (None, MICRO)
    from fastapi import HTTPException
    with pytest.raises(HTTPException) as error:
        plan_profile_input(None, {**SMALL, 'post_max_mb': 1})
    assert error.value.status_code == 422 and 'POST sınırı' in error.value.detail


# ------------------------------------------------------------ resolution
def test_plan_values_fall_back_to_the_template():
    assert plan_profile_values({'key': 'legacy', 'profile': None, 'profile_values': None}) == MICRO
    assert plan_profile_values({'key': 'small', 'profile': None, 'profile_values': None}) == SMALL
    assert plan_profile_values({'key': 'x', 'profile': 'small',
                                'profile_values': {'ram_mb': 1}}) == SMALL
    custom = {**MICRO, 'ram_mb': 768}
    assert plan_profile_values({'key': 'x', 'profile': 'micro',
                                'profile_values': json.dumps(custom)}) == custom
    assert stored_profile(None, 'small') == SMALL


def test_subscription_profile_prefers_the_snapshot():
    custom = {**SMALL, 'upload_max_mb': 4, 'post_max_mb': 4}
    snapshot = FakeDb({'sub_values': custom, 'key': 'small', 'profile': 'small',
                       'profile_values': SMALL})
    assert subscription_profile(snapshot, 'sub-1') == custom
    live = FakeDb({'sub_values': None, 'key': 'small', 'profile': 'small',
                   'profile_values': SMALL})
    assert subscription_profile(live, 'sub-1') == SMALL
    assert subscription_profile(FakeDb(None), 'sub-1', 'small') == SMALL
    # No subscription (legacy POST /sites): the requested template.
    assert subscription_profile(FakeDb(None), None, 'small') == SMALL


def test_plan_runtime_preview_uses_values():
    custom = {**SMALL, 'php_max_children': 12, 'tasks_max': 80, 'container_ram_mb': 384,
              'reserve_ram_mb': 192}
    runtime = plan_runtime('pro', 'small', custom)
    assert runtime['template'] == 'custom' and runtime['values'] == custom
    assert runtime['php']['max_children'] == 12 and runtime['php']['tasks_max'] == 80
    assert runtime['php']['request_terminate_timeout'] == 65
    assert runtime['container'] == {'ram_mb': 384, 'cpu_millis': 500}
    assert runtime['reserve_ram_mb'] == 192
    assert plan_runtime('small')['template'] == 'small'


def test_profile_diff_lists_changed_keys_only():
    assert profile_diff(MICRO, MICRO) == {}
    assert profile_diff(MICRO, SMALL)['ram_mb'] == {'from': 512, 'to': 1024}


# ------------------------------------------------------------ clamping
def current_row(values):
    row = php_settings(values)
    return dict(row)


def test_seeded_rows_take_the_new_values():
    result = clamp_php_settings(current_row(MICRO), SMALL, overridden=False)
    assert result == php_settings(SMALL)
    result = clamp_php_settings(current_row(SMALL), MICRO, overridden=False)
    assert result == php_settings(MICRO)


def test_overrides_within_the_ceiling_are_preserved_and_above_are_clamped():
    current = dict(current_row(SMALL), upload_max_filesize_mb=4, post_max_size_mb=16,
                   max_children=6, max_requests=900)
    lower = {**SMALL, 'upload_max_mb': 8, 'post_max_mb': 10, 'php_max_children': 4}
    result = clamp_php_settings(current, lower, overridden=True)
    assert result['upload_max_filesize_mb'] == 4          # under the ceiling: kept
    assert result['post_max_size_mb'] == 10                # above: clamped
    assert result['max_children'] == 4                     # above: clamped
    assert result['max_requests'] == 900                   # not a ceiling: kept
    # Raising the plan never raises an override.
    higher = {**SMALL, 'upload_max_mb': 64, 'post_max_mb': 64}
    kept = clamp_php_settings(current, higher, overridden=True)
    assert kept['upload_max_filesize_mb'] == 4 and kept['post_max_size_mb'] == 16


def test_clamped_rows_keep_the_pairwise_checks():
    current = dict(current_row(SMALL), max_execution_time=300, request_terminate_timeout=305,
                   memory_limit_mb=900, memory_max_mb=1024)
    small = {**MICRO, 'request_timeout_s': 30}
    result = clamp_php_settings(current, small, overridden=True)
    assert result['request_terminate_timeout'] >= result['max_execution_time']
    assert result['post_max_size_mb'] >= result['upload_max_filesize_mb']
    assert result['memory_max_mb'] >= result['memory_limit_mb']
    merged = php_hardening_core.validate_override('micro', result, {})
    assert merged == result


# ------------------------------------------------------------ root helpers
def manifest(**extra):
    return {'id': '11111111-2222-4333-8444-555555555555', 'domain': 'app.example.com',
            'kind': 'node', 'profile': 'micro',
            'owner_id': '66666666-7777-4888-8999-aaaaaaaaaaaa', **extra}


def test_site_helper_defaults_are_unchanged():
    assert site_helper.container_limits(manifest()) == (128, 250)
    assert site_helper.container_limits(manifest(profile='small')) == (256, 500)
    nulls = manifest(container_ram_mb=None, container_cpu_millis=None)
    assert site_helper.container_limits(nulls) == (128, 250)


def test_local_network_helper_matches_site_helper():
    for extra in ({}, {'profile': 'small'}, {'container_ram_mb': 512, 'container_cpu_millis': 1000}):
        assert (local_network_helper.container_limits(manifest(**extra))
                == site_helper.container_limits(manifest(**extra)))


def test_helper_manifest_queries_carry_the_container_columns():
    for name in ('site_helper.py', 'release_helper.py', 'local_network_helper.py'):
        text = (ROOT / name).read_text()
        assert "'container_ram_mb',s.container_ram_mb" in text, name
        assert "'container_cpu_millis',s.container_cpu_millis" in text, name


# ------------------------------------------------------------ plan form
def test_plan_form_has_the_resource_profile_section():
    assert 'Kaynak profili' in APP_JS
    assert "[['micro','Micro'],['small','Small'],['custom',t('Özel')]]" in APP_JS
    assert 'Tavan, rezerv değil.' in APP_JS
    for key in PROFILE_KEYS:
        assert "['" + key + "',N_('" in APP_JS, key
    for message in ('POST sınırı yükleme sınırından küçük olamaz.',
                    'PHP memory_limit RAM tavanını aşamaz.',
                    'arasında olmalı.', 'tam sayı olmalı.'):
        assert message in APP_JS
    assert 'uiBindPlanProfile(document.querySelector(\'#modal-root\'))' in APP_JS
    assert '...prof' in APP_JS
    # Client templates mirror the server templates.
    assert ('small:{' + ','.join('%s:%d' % (k, SMALL[k]) for k in PROFILE_KEYS) + '}') in APP_JS
    assert ('micro:{' + ','.join('%s:%d' % (k, MICRO[k]) for k in PROFILE_KEYS) + '}') in APP_JS


def test_plan_form_has_no_inline_styles_or_handlers():
    start = APP_JS.index('const UI_PROFILE_FIELDS=')
    end = APP_JS.index('async function uiPlanEditor(plan){')
    block = APP_JS[start:end]
    assert 'style=' not in block and ' onclick=' not in block and ' oninput=' not in block


def test_wizard_preview_and_sync_show_the_profile():
    assert "r.template==='custom'?t('Özel'" in APP_JS
    assert "Süreç sayısı'),uiFmtCount(php.tasks_max)" in APP_JS
    assert 'data.profile&&data.profile.diff' in APP_JS
    assert "'Site kaynağı · {ad}',{ad:uiProfileLabel(k)})" in APP_JS
