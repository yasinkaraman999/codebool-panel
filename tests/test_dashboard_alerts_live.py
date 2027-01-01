"""Dashboard open-alert list refreshes on the existing 3 s live tick."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
JS = (ROOT / 'services' / 'control-api' / 'static' / 'app.js').read_text(encoding='utf-8')


def _function(name):
    match = re.search(r'^(?:async )?function ' + name + r'\(.*?(?=^(?:async )?function |^const |^let |^/\*)',
                      JS, re.S | re.M)
    assert match, name
    return match.group(0)


def test_alert_panel_is_marked_and_polled_by_live_tick():
    panel = _function('uiAlertsPanel')
    assert panel.count('class="panel dash-alerts"') == 2
    tick = _function('uiLiveTick')
    assert "/admin/alerts?status=open" in tick
    assert 'uiLiveAlertsApply(al)' in tick and 'uiLiveAlertsPaint()' in tick
    # Reuses the live tick: no new timer, and the tick only runs while a live
    # dashboard block (now including the alert block) is on screen.
    for name in ('uiLiveAlertsApply', 'uiLiveAlertsPaint', 'uiAlertsSig'):
        body = _function(name)
        assert 'setInterval' not in body and 'setTimeout' not in body
    assert '.dash-alerts' in _function('uiLiveWanted')


def test_alert_apply_only_reports_real_changes():
    node = shutil.which('node')
    if not node:
        pytest.skip('node not installed')
    source = '\n'.join([
        _function('uiNum'),
        'let health=null,uiCounts=null;',
        _function('uiAlertsSig'),
        _function('uiLiveAlertsApply'),
        r'''
const a1={id:'a1',status:'open',severity:'warning',rule:'disk',summary:'Disk',first_seen:'t1',last_seen:'t2'};
const a2={id:'a2',status:'acknowledged',severity:'critical',rule:'cpu',summary:'CPU',first_seen:'t1',last_seen:'t3'};
health={alerts:[a1,a2],counts:{open:2,acknowledged:1}};uiCounts={alerts:1};
const out={};
out.same=uiLiveAlertsApply({alerts:[a1,a2],counts:{open:2,acknowledged:1}});
out.resolved=uiLiveAlertsApply({alerts:[a2],counts:{open:1,acknowledged:1}});
out.count=uiCounts.alerts;out.ids=health.alerts.map(a=>a.id);out.open=health.counts.open;
out.again=uiLiveAlertsApply({alerts:[a2],counts:{open:1,acknowledged:1}});
out.seen=uiLiveAlertsApply({alerts:[Object.assign({},a2,{last_seen:'t9'})],counts:{open:1,acknowledged:1}});
out.bad=uiLiveAlertsApply({error:'x'});
out.ids2=health.alerts.map(a=>a.id);
health=null;out.nohealth=uiLiveAlertsApply({alerts:[],counts:{open:0}});
console.log(JSON.stringify(out));
''',
    ])
    result = subprocess.run([node, '-e', source], capture_output=True, text=True, timeout=60)
    assert result.returncode == 0, result.stderr
    out = json.loads(result.stdout)
    assert out['same'] is False
    assert out['resolved'] is True
    assert out['count'] == 0  # acknowledged alerts are not counted, as in /ui/counts
    assert out['ids'] == ['a2'] and out['open'] == 1
    assert out['again'] is False
    assert out['seen'] is True
    assert out['bad'] is False and out['ids2'] == ['a2']
    assert out['nohealth'] is False
