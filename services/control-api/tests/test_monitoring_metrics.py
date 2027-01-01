"""Exporter parsers, rings, thresholds, HTTP surface and the RSS ceiling."""
import hashlib
import hmac
import importlib.util
import json
import os
import socket
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[3]
METRICS = ROOT / 'ops' / 'cloudpanel-metrics.py'
LAUNCHER = ROOT / 'ops' / 'cloudpanel-metrics-launch'


def load_metrics():
    spec = importlib.util.spec_from_file_location('cloudpanel_metrics', METRICS)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


m = load_metrics()


def test_proc_stat_first_sample_has_no_delta_and_wrap_is_skipped():
    first = m.parse_proc_stat('cpu  100 0 100 800 0 0 0 0 0 0\ncpu0 1 2 3 4\nbad line\n')
    assert first == {'all': (1000, 800), '0': (10, 4)}
    assert m.cpu_percent({}, first) == {}
    assert m.cpu_percent({'all': (2000, 1600)}, first) == {}
    current = m.parse_proc_stat('cpu  700 0 0 1300 0 0 0 0 0 0\ncpu0 1 2 3 4\n')
    assert m.cpu_percent(first, current)['all'] == 50.0
    assert '0' not in m.cpu_percent(first, current)  # 0 delta for an offline core


def test_meminfo_loadavg_uptime_and_vmstat_parsers():
    mem = m.parse_meminfo('MemTotal: 2000 kB\nMemAvailable: 500 kB\nSwapTotal: 1000 kB\nSwapFree: 400 kB\n')
    values = m.mem_values(mem)
    assert values['host_mem_total_bytes'] == 2000 * 1024
    assert values['host_mem_used_percent'] == 75.0
    assert values['host_swap_used_percent'] == 60.0
    assert m.parse_loadavg('2.5 1.5 1.0 1/100 42')['host_load15'] == 1.0
    assert m.parse_uptime('1234.5 9') == 1234.5
    assert m.parse_oom_kills('pgfault 1\noom_kill 7\n') == 7
    assert m.parse_oom_kills('nonsense') is None


def _net_dev_text(eth_rx, eth_tx):
    row = '{name}: {rx} 100 0 0 0 0 0 0 {tx} 100 0 0 0 0 0 0\n'
    return ('Inter-|   Receive                                                |  Transmit\n'
            ' face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed\n'
            + row.format(name='    lo', rx=900, tx=900)
            + row.format(name='  eth0', rx=eth_rx, tx=eth_tx)
            + row.format(name='docker0', rx=800, tx=800)
            + row.format(name='veth1a2b3c', rx=700, tx=700))


def test_net_dev_parser_maps_rx_and_tx_bytes_and_skips_bad_rows():
    text = (_net_dev_text(5000, 3000)
            + 'garbage line\n'
            + '  short: 1 2 3\n'
            + '  broken: x 1 0 0 0 0 0 0 y 1 0 0 0 0 0 0\n')
    assert m.parse_net_dev(text) == {
        'lo': (900, 900), 'eth0': (5000, 3000),
        'docker0': (800, 800), 'veth1a2b3c': (700, 700)}


def test_host_net_rates_need_two_samples_and_skip_virtual_interfaces(tmp_path, monkeypatch):
    samples = [_net_dev_text(1000, 2000), _net_dev_text(4000, 2500),
               _net_dev_text(100, 100)]  # counter wrap must clamp to zero
    monkeypatch.setattr(m, 'read_text',
                        lambda path: samples.pop(0) if path == '/proc/net/dev' else '')
    service = m.MetricsService(snapshot_dir=tmp_path, state_dir=tmp_path,
                               disable_db=True, disable_control_api=True,
                               enable_alerts=False)
    service.collect_host(now=1000)
    assert service.series.latest('host_net_receive_bytes_per_second', {'iface': 'all'}) is None
    service.collect_host(now=1015)
    assert service.series.latest('host_net_receive_bytes_per_second', {'iface': 'all'}) == 200.0
    assert service.series.latest('host_net_transmit_bytes_per_second', {'iface': 'all'}) == 33.33
    service.collect_host(now=1030)
    assert service.series.latest('host_net_receive_bytes_per_second', {'iface': 'all'}) == 0.0
    assert service.series.latest('host_net_transmit_bytes_per_second', {'iface': 'all'}) == 0.0
    assert m.PROMETHEUS_META['host_net_receive_bytes_per_second'][1] == 'gauge'
    assert m.PROMETHEUS_META['host_net_transmit_bytes_per_second'][1] == 'gauge'


def test_disk_values_handle_zero_inodes():
    class Stats:
        f_blocks, f_bfree, f_bavail = 100, 20, 10
        f_files = f_ffree = 0

    assert m.disk_values('/', statvfs=lambda _path: Stats()) == {
        'host_disk_used_percent': 80.0, 'host_inode_used_percent': None}
    assert m.disk_values('/', statvfs=lambda _path: (_ for _ in ()).throw(OSError())) == {}


def test_ring_eviction_and_downsampling():
    ring = m.Ring(3)
    for index in range(5):
        ring.add(index, index)
    assert ring.points() == [(2.0, 2.0), (3.0, 3.0), (4.0, 4.0)]
    series = m.Series()
    for index in range(600):
        series.add(index * 15, float(index))
    assert len(series.raw) == m.RAW_POINTS
    assert len(series.downsampled(3600)) == m.DS_POINTS
    assert len(series.downsampled(3600)[0]) == 2
    assert series.last() == 599


def test_store_summary_is_bounded_and_labelled():
    store = m.SeriesStore()
    for index in range(5):
        store.add('host_cpu_percent', index, {'core': 'all'}, timestamp=index * 15)
    summary = store.summary()
    assert summary[0]['name'] == 'host_cpu_percent'
    assert summary[0]['labels'] == {'core': 'all'}
    assert summary[0]['last'] == 4
    assert len(summary[0]['points']) == 5


def test_threshold_boundaries_do_not_flap():
    def rules(signals):
        return {item['rule'] for item in m.observations_from(signals)}

    assert 'disk_used' not in rules({'host_disk_used_percent': 84.9})
    assert 'disk_used' in rules({'host_disk_used_percent': 85})
    assert rules({'host_disk_used_percent': 95}) == {'disk_used'}
    assert 'tls_expiry' not in rules({'tls': [{'site': 's1', 'domain': 'a.test', 'days': 14}]})
    assert 'tls_expiry' in rules({'tls': [{'site': 's1', 'domain': 'a.test', 'days': 13.9}]})
    assert 'backup_stale' not in rules({'backups': [{'source': 'pg_dump', 'age_seconds': 26 * 3600}]})
    assert 'backup_stale' in rules({'backups': [{'source': 'pg_dump', 'age_seconds': 26 * 3600 + 1}]})
    assert 'job_stuck' not in rules({'jobs_oldest_open_seconds': 600})
    assert 'job_stuck' in rules({'jobs_oldest_open_seconds': 601})


def test_backup_unverified_clears_once_every_run_is_verified():
    def rules(signals):
        return [item for item in m.observations_from(signals)
                if item['rule'] == 'backup_unverified']

    assert rules({'backup_unverified_24h': 0}) == []
    open_alert = rules({'backup_unverified_24h': 2})
    assert len(open_alert) == 1
    assert open_alert[0]['severity'] == 'critical'
    assert open_alert[0]['value'] == 2
    # The next successful verification lowers the counter; at zero the alert
    # engine auto-resolves it (no observation is emitted).
    assert rules({'backup_unverified_24h': 1})[0]['value'] == 1
    assert rules({'backup_unverified_24h': 0}) == []


def test_backup_verify_failure_stays_actionable_and_success_clears():
    def failed(signals):
        return [item for item in m.observations_from(signals)
                if item['rule'] == 'backup_verify_failed']

    assert failed({'backup_verify': {'job_id': 'j1', 'status': 'succeeded', 'detail': 'ok'}}) == []
    alert = failed({'backup_verify': {'job_id': 'j1', 'status': 'failed',
                                      'detail': 'zstd -t: corrupt artifact'}})
    assert len(alert) == 1
    assert alert[0]['severity'] == 'critical'
    assert 'zstd -t: corrupt artifact' in alert[0]['summary']
    assert 'cloudpanel-backup verify' in alert[0]['summary']


def test_legacy_cloudpanel_tree_never_raises_hourly_backup_stale():
    """The optional root is a separate low-severity rule, at 14 days."""
    def rules(signals):
        return {item['rule']: item for item in m.observations_from(signals)}

    day = 24 * 3600
    assert rules({'clp_backups': [{'source': 'clp_backups', 'age_seconds': 26 * 3600}]}) == {}
    assert rules({'clp_backups': [{'source': 'clp_backups', 'age_seconds': 14 * day}]}) == {}
    stale = rules({'clp_backups': [{'source': 'clp_backups', 'age_seconds': 14 * day + 1}]})
    assert set(stale) == {'clp_backup_stale'}
    assert stale['clp_backup_stale']['severity'] == 'warning'
    # Never escalates to critical even after a very long silence.
    long_gap = rules({'clp_backups': [{'source': 'clp_backups', 'age_seconds': 120 * day}]})
    assert long_gap['clp_backup_stale']['severity'] == 'warning'


def test_backup_sources_get_distinct_fingerprints():
    obs = m.observations_from({'backups': [
        {'source': 'pg_dump', 'age_seconds': 27 * 3600},
        {'source': 'mariadb', 'age_seconds': 27 * 3600}]})
    fingerprints = {item['fingerprint'] for item in obs}
    assert len(fingerprints) == 2


def test_missing_sources_produce_no_exception_and_no_metric(tmp_path):
    service = m.MetricsService(snapshot_dir=tmp_path / 'missing', state_dir=tmp_path,
                               disable_db=True, disable_control_api=True,
                               enable_alerts=False)
    service.collect_snapshots(now=1000)
    assert service.signals['collector_stale']
    assert service.prometheus() is not None
    assert 'pg_up' not in service.prometheus()


def test_corrupt_snapshot_is_ignored(tmp_path):
    (tmp_path / 'docker.json').write_text('{not json')
    reader = m.SnapshotReader(tmp_path)
    assert reader.read('docker.json') == (None, None)


def test_exporter_serves_prometheus_text_and_summary():
    service = m.MetricsService(disable_db=True, disable_control_api=True, enable_alerts=False)
    service._add('host_cpu_percent', 12.5, {'core': 'all'}, now=100)
    service._add('host_mem_total_bytes', 1000, None, now=100)
    server = m.serve(service, port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    port = server.server_address[1]
    try:
        with urllib.request.urlopen('http://127.0.0.1:%d/metrics' % port, timeout=3) as response:
            text = response.read().decode()
        assert '# TYPE host_cpu_percent gauge' in text
        assert 'host_cpu_percent{core="all"} 12.5' in text
        with urllib.request.urlopen('http://127.0.0.1:%d/summary' % port, timeout=3) as response:
            payload = json.loads(response.read())
        assert payload['status'] == 'ok'
        assert payload['series'][0]['name'] == 'host_cpu_percent'
        with urllib.request.urlopen('http://127.0.0.1:%d/health' % port, timeout=3) as response:
            assert json.loads(response.read())['status'] == 'ok'
        with pytest.raises(urllib.error.HTTPError):
            urllib.request.urlopen('http://127.0.0.1:%d/nope' % port, timeout=3)
    finally:
        server.shutdown()
        server.server_close()


def test_label_escaping_and_number_formatting():
    assert m._escape_label('a"b\\c\nd') == 'a\\"b\\\\c\\nd'
    assert m._format_number(1.5) == '1.5'
    assert m._format_number(float('nan')) == '0'


def test_local_sha256_and_hmac_match_the_standard_library():
    for payload in (b'', b'abc', b'x' * 55, b'x' * 56, b'x' * 64, b'x' * 200):
        assert m._sha256(payload) == hashlib.sha256(payload).digest()
    key, message = b's3cret', b'{"version":1}'
    assert m._hmac_sha256(key, message) == hmac.new(key, message, hashlib.sha256).digest()
    assert m._hmac_sha256(b'k' * 100, message) == hmac.new(b'k' * 100, message, hashlib.sha256).digest()


def test_fingerprint_is_stable_and_scope_sensitive():
    assert m.sha_fingerprint('disk_used', 'host') == m.sha_fingerprint('disk_used', 'host')
    assert m.sha_fingerprint('disk_used', 'host', 's1') != m.sha_fingerprint('disk_used', 'host', 's2')
    assert len(m.sha_fingerprint('disk_used', 'host')) == 16


def test_exporter_rss_is_under_the_32_mib_target():
    with socket.socket() as probe:
        probe.bind(('127.0.0.1', 0))
        port = probe.getsockname()[1]
    environment = dict(os.environ, METRICS_MODULE=str(METRICS))
    process = subprocess.Popen([sys.executable, '-I', str(LAUNCHER), '--no-db', '--no-api',
                                '--port', str(port)],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                               env=environment)
    try:
        deadline = time.time() + 15
        while time.time() < deadline:
            try:
                with urllib.request.urlopen('http://127.0.0.1:%d/health' % port, timeout=1):
                    break
            except Exception:
                time.sleep(.1)
        else:
            pytest.fail('exporter did not answer /health')
        output = subprocess.run(['/bin/ps', '-o', 'rss=', '-p', str(process.pid)],
                                capture_output=True, text=True, check=True).stdout.strip()
        rss_kib = int(output or 0)
        assert rss_kib > 0
        assert rss_kib * 1024 < 32 * 1024 * 1024, rss_kib
    finally:
        process.terminate()
        process.wait(timeout=10)


def _docker_service(tmp_path):
    return m.MetricsService(snapshot_dir=tmp_path, state_dir=tmp_path,
                            disable_db=True, disable_control_api=True,
                            enable_alerts=False)


def test_docker_source_alerts_only_after_three_failed_collections(tmp_path):
    service = _docker_service(tmp_path)
    (tmp_path / 'docker.json').write_text(json.dumps({'ok': False, 'containers': []}))
    for index in range(2):
        service.collect_snapshots(now=1000 + index * 60)
    rules = {item['rule'] for item in m.observations_from(service.signals)}
    assert service.signals['docker']['failures'] == 2
    assert 'docker_down' not in rules
    service.collect_snapshots(now=1120)
    rules = {item['rule'] for item in m.observations_from(service.signals)}
    assert service.signals['docker']['failures'] == 3
    assert 'docker_down' in rules
    text = service.prometheus()
    assert 'docker_up 0' in text
    # A failed source must not keep exporting the last known container count.
    assert 'container_count' not in text


def test_docker_success_exports_up_and_container_count(tmp_path):
    service = _docker_service(tmp_path)
    (tmp_path / 'docker.json').write_text(json.dumps({
        'ok': True, 'container_count': 1,
        'containers': [{'name': 'cloudpanel-node-demo-app-1', 'site': 'node-demo',
                        'kind': 'node', 'state': 'running', 'health': 'healthy',
                        'restarts': 0, 'oom_killed': False, 'started_at': ''}]}))
    service.collect_snapshots(now=2000)
    text = service.prometheus()
    assert 'docker_up 1' in text
    assert 'container_count 1' in text
    assert 'docker_container_state{' in text and 'site="node-demo"' in text
    assert 'docker_down' not in {item['rule'] for item in m.observations_from(service.signals)}


def test_empty_docker_host_reports_zero_without_error(tmp_path):
    service = _docker_service(tmp_path)
    (tmp_path / 'docker.json').write_text(json.dumps(
        {'ok': True, 'container_count': 0, 'containers': []}))
    service.collect_snapshots(now=3000)
    text = service.prometheus()
    assert 'docker_up 1' in text
    assert 'container_count 0' in text
    assert 'docker_container_state' not in text


def test_optional_legacy_backup_uses_its_own_series_and_rule(tmp_path):
    service = _docker_service(tmp_path)
    (tmp_path / 'backup.json').write_text(json.dumps({
        'ok': True,
        'sources': {'pg_dump': 600},
        'optional': {'clp_backups': 26 * 3600}}))
    service.collect_snapshots(now=5000)
    text = service.prometheus()
    assert 'backup_age_seconds{source="pg_dump"} 600' in text
    assert 'clp_backup_age_seconds{source="clp_backups"} 93600' in text
    assert 'backup_age_seconds{source="clp_backups"}' not in text.splitlines()
    rules = {item['rule'] for item in m.observations_from(service.signals)}
    assert 'backup_stale' not in rules
    assert 'clp_backup_stale' not in rules


def test_failed_verify_opens_actionable_alert_with_redacted_detail():
    obs = m.observations_from({'backup_verify': {
        'job_id': 'j1', 'status': 'failed',
        'detail': 'api.tar.zst: password=hunter2 sha256 mismatch'}})
    item = next(item for item in obs if item['rule'] == 'backup_verify_failed')
    assert item['severity'] == 'critical'
    assert 'cloudpanel-backup verify' in item['summary']
    assert 'hunter2' not in item['summary'] and '<redacted>' in item['summary']
    assert len(item['summary']) <= 300


def test_successful_verify_does_not_raise_the_verify_alert():
    obs = m.observations_from({'backup_verify': {
        'job_id': 'j1', 'status': 'succeeded', 'detail': 'ok'}})
    assert 'backup_verify_failed' not in {item['rule'] for item in obs}


def _security_service(tmp_path, malware=None, egress=None):
    tmp_path.mkdir(parents=True, exist_ok=True)
    if malware is not None:
        (tmp_path / 'malware.json').write_text(json.dumps(malware))
    if egress is not None:
        (tmp_path / 'egress.json').write_text(json.dumps(egress))
    service = _docker_service(tmp_path)
    service.collect_snapshots(now=1000)
    return service


def test_webshell_findings_open_critical_alert_per_site(tmp_path):
    service = _security_service(tmp_path, malware={'ok': True, 'sites': [
        {'domain': 'a.test', 'counts': {'critical': 2, 'warning': 1},
         'findings': [{'path': 'uploads/x.php', 'rule': 'php_in_writable_dir'}]},
        {'domain': 'b.test', 'counts': {'critical': 0, 'warning': 3},
         'findings': [{'path': 'new.php', 'rule': 'php_file_new'}]},
        {'domain': 'c.test', 'counts': {'critical': 0, 'warning': 0}, 'findings': []},
    ], 'host_findings': []})
    found = {(o['rule'], o['severity'], o['detail'].get('domain')) for o in m.observations_from(service.signals)
             if o['rule'] in ('webshell_suspect', 'php_file_changed')}
    assert found == {('webshell_suspect', 'critical', 'a.test'), ('php_file_changed', 'warning', 'b.test')}
    text = service.prometheus()
    assert 'security_findings{' in text and 'security_scan_ok' in text
    # one fingerprint per site
    prints = {o['fingerprint'] for o in m.observations_from(service.signals)
              if o['rule'] == 'webshell_suspect'}
    assert len(prints) == 1


def test_shared_tmp_and_egress_alerts(tmp_path):
    service = _security_service(
        tmp_path,
        malware={'ok': True, 'sites': [], 'host_findings': [
            {'path': '/tmp/x.php', 'user': 'ks1', 'rule': 'php_in_shared_tmp'}]},
        egress={'enabled': True, 'drops_total': 7,
                'recent': {'demophp': {'tcp/127.0.0.1:8443': 2}}})
    rules = {(o['rule'], o['scope']) for o in m.observations_from(service.signals)}
    assert ('webshell_suspect', 'host') in rules
    assert ('egress_blocked', 'site') in rules
    assert 'egress_drops_total 7' in service.prometheus()


def test_outgoing_connection_alert(tmp_path):
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / 'outbound.json').write_text(json.dumps({'collected_at': 1000, 'findings': [
        {'owner': 'app:x', 'name': 'web', 'rule': 'odd', 'detail': {'address': '5.5.5.5', 'port': 3333}}, {'owner': 'app:x', 'rule': 'new'}, 'x']}))
    service = _docker_service(tmp_path)
    service.collect_snapshots(now=1000)
    found = [o for o in m.observations_from(service.signals) if o['rule'] == 'outbound_suspicious']
    assert [(o['scope'], o['severity']) for o in found] == [('host', 'warning')] and '5.5.5.5 port 3333' in found[0]['summary']
    missing = _docker_service(tmp_path / 'nothing')
    missing.collect_snapshots(now=1000)
    assert missing.signals['outbound'] is None


def test_clp_unexpected_command_and_hardening_failure_alert(tmp_path):
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / 'hardening.json').write_text(json.dumps({
        'ok': False, 'failed': ['fix_realip: nginx -t rejected'],
        'clp_unexpected': [{'when': 'Dec 15 01:00:00', 'command': '/usr/bin/bash -c id'}]}))
    service = _docker_service(tmp_path)
    service.collect_snapshots(now=1000)
    found = {(o['rule'], o['severity']) for o in m.observations_from(service.signals)}
    assert ('clp_sudo_unexpected', 'critical') in found
    assert ('host_hardening_drift', 'warning') in found
    (tmp_path / 'hardening.json').write_text(json.dumps({'ok': True, 'failed': [], 'clp_unexpected': []}))
    clean = _docker_service(tmp_path)
    clean.collect_snapshots(now=1000)
    assert not {o['rule'] for o in m.observations_from(clean.signals)} & {
        'clp_sudo_unexpected', 'host_hardening_drift'}


def test_clean_or_missing_security_snapshots_raise_nothing(tmp_path):
    service = _security_service(tmp_path, malware={'ok': True, 'sites': [
        {'domain': 'a.test', 'counts': {'critical': 0, 'warning': 0}, 'findings': []}]},
        egress={'enabled': True, 'drops_total': 0, 'recent': {}})
    rules = {o['rule'] for o in m.observations_from(service.signals)}
    assert not rules & {'webshell_suspect', 'php_file_changed', 'egress_blocked'}
    missing = _docker_service(tmp_path / 'nothing')
    missing.collect_snapshots(now=1000)
    assert not {o['rule'] for o in m.observations_from(missing.signals)} & {'webshell_suspect'}


def test_truncated_malware_scan_warns_once_and_missing_file_does_not(tmp_path):
    def found(service):
        return [o for o in m.observations_from(service.signals)
                if o['rule'] == 'malware_scan_incomplete']
    clean = {'counts': {'critical': 0, 'warning': 0}, 'findings': []}
    service = _security_service(tmp_path / 'cut', malware={
        'ok': False, 'error': 'scan budget exhausted: big.test', 'host_findings': [],
        'sites': [dict(clean, domain='big.test', truncated=True),
                  dict(clean, domain='small.test', truncated=False)]})
    (alert,) = found(service)
    assert alert['severity'] == 'warning' and 'big.test' in alert['summary']
    assert 'small.test' not in alert['summary'] and alert['detail']['domains'] == ['big.test']
    # Absent findings of a cut scan are real: they must not hold other alerts.
    assert not {'webshell_suspect', 'php_file_changed'} & m.unknown_rules(service.signals)
    tmp_only = _security_service(tmp_path / 'tmp', malware={
        'ok': False, 'error': 'scan budget exhausted: shared tmp', 'sites': []})
    assert 'shared tmp' in found(tmp_only)[0]['summary']

    assert not found(_security_service(tmp_path / 'ok', malware={'ok': True, 'sites': []}))
    missing = _security_service(tmp_path / 'missing')
    (tmp_path / 'bad').mkdir()
    (tmp_path / 'bad' / 'malware.json').write_text('{broken')
    broken = _security_service(tmp_path / 'bad')
    for service in (missing, broken):
        assert not found(service)
        assert 'malware_scan_incomplete' in m.unknown_rules(service.signals)


def test_security_alerts_open_on_first_sighting():
    for rule in ('webshell_suspect', 'php_file_changed', 'egress_blocked'):
        assert m.policy_for(rule)['breaches'] == 1


def test_webshell_summary_lists_each_path_once(tmp_path):
    findings = [{'path': 'u/x.php', 'rule': r} for r in ('exec_request', 'php_in_writable_dir', 'php_file_new')]
    service = _security_service(tmp_path, malware={'ok': True, 'host_findings': [], 'sites': [
        {'domain': 'a.test', 'counts': {'critical': 2, 'warning': 1}, 'findings': findings}]})
    alert = [o for o in m.observations_from(service.signals) if o['rule'] == 'webshell_suspect'][0]
    assert alert['summary'].count('u/x.php') == 1


def _posture_service(tmp_path, egress_posture=None, clp_ui=None, hardening=None):
    tmp_path.mkdir(parents=True, exist_ok=True)
    if egress_posture is not None:
        (tmp_path / 'egress.json').write_text(json.dumps(
            {'enabled': True, 'drops_total': 0, 'recent': {}, 'posture': egress_posture}))
    (tmp_path / 'posture.json').write_text(json.dumps(
        {'ok': True, 'clp_ui': clp_ui or {'active_units': [], 'auto_off_pending': False, 'ok': True},
         'hardening': hardening or {'ok': True, 'drift_count': 0, 'drift': []}}))
    return _security_service(tmp_path)


def _rules(service):
    return {o['rule']: o for o in m.observations_from(service.signals)}


def test_egress_policy_broken_is_critical(tmp_path):
    service = _posture_service(tmp_path, egress_posture={
        'ok': False, 'problems': ['table_missing'], 'missing_uids': [1002], 'open_forbidden': []})
    alert = _rules(service)['egress_policy_broken']
    assert alert['severity'] == 'critical' and 'table_missing' in alert['summary']
    assert 'egress_policy_ok 0' in service.prometheus()


def test_healthy_posture_raises_nothing(tmp_path):
    service = _posture_service(tmp_path, egress_posture={
        'ok': True, 'problems': [], 'missing_uids': [], 'open_forbidden': []})
    assert not set(_rules(service)) & {'egress_policy_broken', 'clp_ui_exposed', 'hardening_drift'}


def test_clp_ui_alert_only_without_auto_off(tmp_path):
    open_ui = {'active_units': ['clp-nginx.service'], 'auto_off_pending': False, 'ok': False}
    assert 'clp_ui_exposed' in _rules(_posture_service(tmp_path / 'a', clp_ui=open_ui))
    timed = dict(open_ui, auto_off_pending=True, ok=True)
    assert 'clp_ui_exposed' not in _rules(_posture_service(tmp_path / 'b', clp_ui=timed))


def test_hardening_drift_warning(tmp_path):
    drift = {'ok': False, 'drift_count': 1,
             'drift': [{'kind': 'legacy-vhost', 'domain': 'php.demo.test', 'keys': ['katman-php-guard']}]}
    alert = _rules(_posture_service(tmp_path, hardening=drift))['hardening_drift']
    assert alert['severity'] == 'warning' and 'php.demo.test' in alert['summary']
    assert m.policy_for('hardening_drift')['breaches'] == 2


def test_unverified_cloudpanel_update_warns(tmp_path):
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / 'posture.json').write_text(json.dumps({'ok': False, 'clp_ui': {}, 'hardening': {},
        'packages': {'ok': False, 'baseline': True, 'changed': [
            {'package': 'nginx', 'verified': '1.30.6-1', 'current': '1.31.0-1'}]}}))
    alert = _rules(_security_service(tmp_path))['cloudpanel_update_unverified']
    assert alert['severity'] == 'warning' and 'nginx 1.30.6-1→1.31.0-1' in alert['summary']


def test_mail_quarantine_raises_rate_limited_warning(tmp_path):
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / 'mail-limit.json').write_text(json.dumps({
        'ok': True, 'per_hour': 100, 'quarantine': {'ks1': {'count': 42, 'oldest': 1}, 'ks2': {'count': 0}}}))
    service = _security_service(tmp_path)
    alerts = [o for o in m.observations_from(service.signals) if o['rule'] == 'mail_rate_limited']
    assert len(alerts) == 1 and '42 ileti' in alerts[0]['summary']
    assert 'mail_quarantined{account="ks1"} 42' in service.prometheus()


def test_host_without_powerdns_raises_no_dns_alert(tmp_path):
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / 'dns.json').write_text(json.dumps({'configured': False, 'up': None, 'zones_actual': None}))
    service = _security_service(tmp_path)
    assert 'dns_drift' not in {o['rule'] for o in m.observations_from(service.signals)}
    assert 'dns_up' not in service.prometheus()
    assert not any(item.get('name') == 'dns' for item in service.signals['collector_stale'])


def test_installed_but_down_powerdns_is_still_critical(tmp_path):
    tmp_path.mkdir(parents=True, exist_ok=True)
    (tmp_path / 'dns.json').write_text(json.dumps({'up': False, 'zones_actual': None}))
    service = _security_service(tmp_path)
    alert = [o for o in m.observations_from(service.signals) if o['rule'] == 'dns_drift'][0]
    assert alert['severity'] == 'critical'


def test_live_point_carries_memory_and_swap(tmp_path, monkeypatch):
    texts = {'/proc/meminfo': 'MemTotal: 2000 kB\nMemAvailable: 500 kB\nSwapTotal: 4000 kB\nSwapFree: 3000 kB\n'}
    monkeypatch.setattr(m, 'read_text', lambda path, *a, **k: texts.get(str(path), ''))
    service = m.MetricsService(snapshot_dir=tmp_path, state_dir=tmp_path, clock=lambda: 1000.0,
                               disable_db=True, disable_control_api=True, enable_alerts=False)
    service.collect_live(1000.0)
    point = service.live_report()['points'][0]
    assert point['mem'] == 75.0 and point['mem_free'] == 500 * 1024
    assert point['swap'] == 25.0 and point['swap_used'] == 1000 * 1024


def test_live_ring_samples_every_three_seconds_and_filters_by_since(tmp_path):
    clock = [1000.0]
    service = m.MetricsService(snapshot_dir=tmp_path, state_dir=tmp_path, clock=lambda: clock[0],
                               disable_db=True, disable_control_api=True, enable_alerts=False)
    for step in range(5):
        service.collect_live(clock[0])
        clock[0] += 1.0  # only every third second is due
    points = service.live_report()['points']
    assert [p['t'] for p in points] == [1000.0, 1003.0]
    assert 'disk' in points[1]  # /proc values exist only on Linux
    assert service.live_report(since=1000.0)['points'] == points[1:]
    for _ in range(m.LIVE_POINTS + 5):
        clock[0] += m.LIVE_INTERVAL
        service.collect_live(clock[0])
    assert len(service.live_report()['points']) == m.LIVE_POINTS
