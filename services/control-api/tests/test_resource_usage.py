"""Per-service / per-site resource usage: collector, exporter and API join."""
import importlib.machinery
import importlib.util
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'services' / 'control-api'))

import monitoring_api  # noqa: E402


def _load(name, path):
    loader = importlib.machinery.SourceFileLoader(name, str(path))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


c = _load('collect_res', ROOT / 'ops' / 'cloudpanel-metrics-collect')
m = _load('metrics_res', ROOT / 'ops' / 'cloudpanel-metrics.py')

SITE = '0d30fdca-553b-4c75-b666-37bfc1531607'
HEX18 = SITE.replace('-', '')[:18]


def cgroup(path, current, usec, file=0, slab=0, swap=0):
    path.mkdir(parents=True, exist_ok=True)
    (path / 'memory.current').write_text(str(current))
    (path / 'memory.swap.current').write_text(str(swap))
    (path / 'memory.stat').write_text('anon 1\nfile %d\nshmem 0\nslab_reclaimable %d\n' % (file, slab))
    (path / 'cpu.stat').write_text('usage_usec %d\nuser_usec 1\n' % usec)


def fake_host(tmp_path, usec=0):
    root = tmp_path / 'cg'
    cgroup(root / 'system.slice' / 'mariadb.service', 300 << 20, 1000 + usec, file=100 << 20)
    cgroup(root / 'system.slice' / 'system-postgresql.slice' / 'postgresql@16-main.service',
           50 << 20, 10 + usec)
    (root / 'system.slice' / 'system-postgresql.slice' / 'memory.current').write_text('1')
    cgroup(root / 'system.slice' / 'php8.3-fpm.service', 20 << 20, 5)
    cgroup(root / 'system.slice' / ('docker-' + 'a' * 64 + '.scope'), 40 << 20, 7)
    cgroup(root / 'system.slice' / 'snap.cups.cupsd.service', 4 << 20, 1)
    cgroup(root / 'cloudpanel.slice' / ('cloudpanel-ks%s.slice' % HEX18), 9 << 20, 2 * usec)
    cgroup(root / 'user.slice', 440 << 20, 3, slab=430 << 20)
    proc = tmp_path / 'proc'
    proc.mkdir(exist_ok=True)
    (proc / 'meminfo').write_text('MemTotal: 2000000 kB\nMemFree: 100000 kB\nMemAvailable: 900000 kB\n'
                                  'Cached: 800000 kB\nBuffers: 1000 kB\nSReclaimable: 50000 kB\n'
                                  'Shmem: 1000 kB\nSwapTotal: 2000000 kB\nSwapFree: 1200000 kB\n')
    return root, proc


def test_collector_groups_services_sites_and_excludes_cache(tmp_path, monkeypatch):
    root, proc = fake_host(tmp_path)
    monkeypatch.setattr(c, 'CGROUP_ROOT', root)
    monkeypatch.setattr(c, 'PROC_ROOT', proc)
    monkeypatch.setattr(c, 'RESOURCE_STATE', tmp_path / 'state.json')
    names = {'a' * 12: 'katman-' + '11f326c0689b4654af9ccbb19ca12f58'}
    first = c.collect_resources(now=1000.0, names=names, users={})
    groups = {g['key']: g for g in first['groups']}
    assert groups['unit:MariaDB']['memory_bytes'] == 200 << 20      # file cache removed
    assert groups['unit:MariaDB']['category'] == 'database'
    assert groups['unit:PostgreSQL (panel)']['category'] == 'database'
    assert groups['site:' + HEX18]['runtime'] == 'php-fpm'
    assert groups['site:11f326c0689b4654af']['runtime'] == 'container'
    assert groups['unit:SSH oturumları']['memory_bytes'] == 10 << 20  # reclaimable slab removed
    assert groups['unit:Snap (Chromium, CUPS)']['category'] == 'system'
    assert all(g['cpu_percent'] is None for g in first['groups'])   # no previous sample
    assert first['host']['swap_used'] == 800000 * 1024

    root, proc = fake_host(tmp_path, usec=4000000)                   # +4 s CPU in 10 s
    second = c.collect_resources(now=1010.0, names=names, users={})
    groups = {g['key']: g for g in second['groups']}
    cpus = second['cpus']
    assert abs(groups['unit:MariaDB']['cpu_percent'] - round(40.0 / cpus, 2)) < 0.01
    assert abs(groups['site:' + HEX18]['cpu_percent'] - round(80.0 / cpus, 2)) < 0.01
    assert json.dumps(second)  # serialisable


def test_unit_group_names_php_versions_and_unknown_units():
    assert c.unit_group('php7.1-fpm.service') == ('unit:php7.1-fpm', 'web', 'PHP 7.1-FPM')
    assert c.unit_group('rspamd.service')[1] == 'mail'
    assert c.unit_group('pdns.service')[1] == 'dns'
    assert c.unit_group('cloudpanel-metrics.service')[1] == 'panel'
    assert c.unit_group('weird-thing.service') == ('unit:weird-thing', 'system', 'weird-thing')


def test_exporter_keeps_history_and_serves_resources(tmp_path):
    snapshot = {'collected_at': '2026-11-26T11:00:00Z', 'cpus': 4,
                'host': {'memory_total': 2 << 30, 'memory_free': 1 << 28},
                'groups': [{'key': 'unit:MariaDB', 'category': 'database', 'label': 'MariaDB',
                            'memory_bytes': 1 << 20, 'swap_bytes': 0, 'cpu_percent': 1.5},
                           {'key': 'site:' + HEX18, 'category': 'site', 'label': 'x',
                            'runtime': 'php-fpm', 'memory_bytes': 2 << 20, 'swap_bytes': 0,
                            'cpu_percent': None}]}
    (tmp_path / 'resources.json').write_text(json.dumps(snapshot))
    service = m.MetricsService(snapshot_dir=tmp_path, state_dir=tmp_path, disable_db=True,
                               disable_control_api=True, enable_alerts=False)
    service.collect_resources(100.0)
    service.collect_resources(160.0)
    report = service.resources_report(3600)
    assert report['status'] == 'ok' and report['cpus'] == 4
    maria = [g for g in report['groups'] if g['key'] == 'unit:MariaDB'][0]
    assert len(maria['memory_points']) == 2 and maria['cpu_points'][-1][1] == 1.5
    server = m._Server.__new__(m._Server)
    server.service = service
    status, text, _ = server.route('/resources', 'GET', query={'range': '24h'})
    assert status == 200 and json.loads(text)['range_seconds'] == 86400
    assert 'resources' not in json.dumps(service.summary())  # kept out of /summary


def test_exporter_reports_unavailable_without_snapshot(tmp_path):
    service = m.MetricsService(snapshot_dir=tmp_path, state_dir=tmp_path, disable_db=True,
                               disable_control_api=True, enable_alerts=False)
    service.collect_resources(100.0)
    assert service.resources_report()['status'] == 'unavailable'


def test_api_join_groups_sites_into_subscriptions():
    sub = 'aaaaaaaa-0000-0000-0000-000000000001'
    report = {'status': 'ok', 'collected_at': 't', 'cpus': 2, 'host': {'memory_total': 1},
              'groups': [
                  {'key': 'site:' + HEX18, 'category': 'site', 'memory_bytes': 10, 'swap_bytes': 1,
                   'cpu_percent': 0.5, 'memory_points': [[60, 10]], 'cpu_points': [[60, 0.5]]},
                  {'key': 'site:ffffffffffffffffff', 'category': 'site', 'memory_bytes': 0,
                   'cpu_percent': 0},
                  {'key': 'site:eeeeeeeeeeeeeeeeee', 'category': 'site', 'memory_bytes': 5 << 20,
                   'cpu_percent': None},
                  {'key': 'unit:MariaDB', 'category': 'database', 'memory_bytes': 7,
                   'cpu_percent': 1.0},
                  {'key': 'unit:x', 'category': 'bogus', 'memory_bytes': 1, 'cpu_percent': None}]}
    sites = [{'id': SITE, 'domain': 'acmehost.example', 'kind': 'php', 'subscription_id': sub,
              'ram_mb': 256}]
    subs = [{'id': sub, 'status': 'active', 'primary_domain': 'acmehost.example',
             'owner_username': 'k', 'contact_name': None, 'company': None}]
    out = monitoring_api.build_resource_report(report, sites, subs)
    assert out['subscriptions'][0]['label'] == 'acmehost.example'
    assert out['subscriptions'][0]['memory_bytes'] == 10
    assert out['subscriptions'][0]['sites'][0]['ram_limit_mb'] == 256
    assert [g['label'] for g in out['unassigned_sites']] == ['Bilinmeyen site (eeeeeeee)']
    assert out['categories']['database']['memory_bytes'] == 7
    assert out['categories']['system']['memory_bytes'] == 1       # unknown category folded
    assert all(g['category'] != 'site' for g in out['services'])


def test_resources_view_is_wired():
    static = ROOT / 'services' / 'control-api' / 'static'
    assert '/ui/views/resources.js' in (static / 'index.html').read_text()
    assert "'resources.js'" in (ROOT / 'services/control-api/browser.py').read_text()
    assert 'static/views/resources.js' in (ROOT / 'ops/deploy-control-api.sh').read_text()
    view = (static / 'views' / 'resources.js').read_text()
    assert "/admin/resources?range=" in view
    assert 'id="resource-usage"' in (static / 'app.js').read_text()
