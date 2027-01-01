"""Plans expose what each site gets, so the wizard can show it before creation."""
from pathlib import Path

import subscription_api as sub

APP = Path(__file__).resolve().parents[1] / 'static' / 'app.js'


def test_plan_runtime_maps_key_to_profile():
    small = sub.plan_runtime('small')
    micro = sub.plan_runtime('micro')
    assert small['profile'] == 'small' and micro['profile'] == 'micro'
    assert sub.plan_runtime('custom-pro')['profile'] == 'micro'
    assert micro['php']['memory_max_mb'] == 512 and small['php']['memory_max_mb'] == 1024
    assert micro['reserve_ram_mb'] == 128 and small['reserve_ram_mb'] == 256
    assert micro['container'] == {'ram_mb': 128, 'cpu_millis': 250}


def test_plan_out_carries_runtime():
    row = {'key': 'micro', 'name': 'Micro', 'limits': {}, 'is_default': True}
    assert sub._plan_out(row)['runtime']['profile'] == 'micro'


def test_wizard_shows_plan_preview_live():
    js = APP.read_text()
    assert 'function uiSubPlanPreview(plan)' in js
    assert '<div data-plan-preview>${uiSubPlanPreview(plan)}</div>' in js
    assert "planSel.addEventListener('change'" in js
    assert 'svcCapacity=d&&d.capacity' in js


def test_every_wizard_offers_the_site_type():
    js = APP.read_text()
    assert js.count('KatmanSiteType.slot()') == 2       # subscription, addon + subdomain
    assert "{plan_key:w.plan_id}" in js and "{subscription_id:s.subscription_id}" in js
    assert "runtime:'php'})" not in js                  # no hard-wired type on create
