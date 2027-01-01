"""Unit-file, deploy and documentation checks for monitoring."""
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
OPS = ROOT / 'ops'
UNITS = OPS / 'systemd'
DEPLOY = OPS / 'deploy-control-api.sh'


def test_exporter_unit_is_unprivileged_and_capped():
    text = (UNITS / 'cloudpanel-metrics.service').read_text()
    assert 'User=cloudpanel-metrics' in text
    assert 'Group=cloudpanel-metrics' in text
    assert 'MemoryMax=48M' in text
    assert 'TasksMax=8' in text
    assert 'NoNewPrivileges=yes' in text
    assert 'CapabilityBoundingSet=\n' in text
    assert 'IPAddressAllow=localhost' in text
    assert 'IPAddressDeny=any' in text
    assert 'RestrictAddressFamilies=AF_UNIX AF_INET' in text
    assert 'User=root' not in text


def test_collector_is_root_oneshot_without_docker_sudo():
    collector = (UNITS / 'cloudpanel-metrics-collect.service').read_text()
    assert 'Type=oneshot' in collector
    assert 'ExecStart=/usr/local/sbin/cloudpanel-metrics-collect' in collector
    assert 'RuntimeDirectory=cloudpanel-metrics' in collector
    # A oneshot's runtime directory is removed when it exits unless preserved,
    # which deleted every snapshot the exporter reads between runs.
    assert 'RuntimeDirectoryPreserve=yes' in collector
    timer = (UNITS / 'cloudpanel-metrics-collect.timer').read_text()
    assert 'OnUnitActiveSec=60s' in timer
    deploy = DEPLOY.read_text()
    assert 'cloudpanel-metrics ALL=' not in deploy
    assert '/usr/bin/docker' not in deploy.split('cloudpanel-metrics ALL=')[0]
    assert 'd /run/cloudpanel-metrics 0755 root root -' in (OPS / 'tmpfiles/cloudpanel-metrics.conf').read_text()


def _service_user(unit_name):
    for line in (UNITS / unit_name).read_text().splitlines():
        if line.startswith('User='):
            return line.split('=', 1)[1].strip()
    raise AssertionError('no User= directive in ' + unit_name)


def test_metrics_db_role_equals_the_exporter_service_user():
    """Peer auth maps the socket user to the DB role name.

    The exporter connects as the unit's User=; the deploy must therefore create
    and grant exactly that name. A normalized alias (cloudpanel_metrics) leaves
    the real role missing and silently disables pg_up and all DB metrics.
    """
    role = _service_user('cloudpanel-metrics.service')
    text = DEPLOY.read_text()
    assert role == 'cloudpanel-metrics'
    assert 'cloudpanel_metrics' not in text
    quoted = '"%s"' % role
    assert "rolname='%s'" % role in text
    assert 'CREATE ROLE %s LOGIN' % quoted in text
    grants = [line for line in text.splitlines()
              if line.startswith('GRANT ') and 'metrics' in line]
    assert len(grants) >= 5, 'deploy no longer grants the metrics role access'
    for line in grants:
        assert line.split()[-1].rstrip(';') == quoted, line


def test_deploy_installs_units_scripts_and_no_sudoers_rule():
    text = DEPLOY.read_text()
    for entry in (
            'ops/cloudpanel-metrics.py|/usr/local/sbin/cloudpanel-metrics.py',
            'ops/cloudpanel-metrics-launch|/usr/local/sbin/cloudpanel-metrics',
            'ops/cloudpanel-metrics-collect|/usr/local/sbin/cloudpanel-metrics-collect',
            'ops/systemd/cloudpanel-metrics.service|/etc/systemd/system/cloudpanel-metrics.service',
            'ops/systemd/cloudpanel-metrics-collect.service|/etc/systemd/system/cloudpanel-metrics-collect.service',
            'ops/systemd/cloudpanel-metrics-collect.timer|/etc/systemd/system/cloudpanel-metrics-collect.timer',
            'ops/tmpfiles/cloudpanel-metrics.conf|/etc/tmpfiles.d/cloudpanel-metrics.conf'):
        assert entry in text, entry
    assert 'services/control-api/monitoring_api.py|/opt/cloudpanel-control/api/monitoring_api.py' in text
    assert 'useradd --system --no-create-home --home-dir /var/lib/cloudpanel-metrics' in text
    assert 'systemctl enable --now cloudpanel-metrics.service' in text
    assert 'systemctl enable --now cloudpanel-metrics-collect.timer' in text
    # Read whole, then searched: "curl | grep -q" fails under pipefail when grep is first.
    assert 'metrics_text=$(curl -fsS --max-time 3 http://127.0.0.1:18081/metrics' in text
    assert "== *$'\\nhost_cpu_percent'*" in text and '18081/metrics | grep' not in text
    assert 'cloudpanel-metrics ALL=' not in text
    # The new grants use spaced columns so the existing single-line wake grant
    # assertion keeps its meaning.
    assert 'GRANT SELECT, INSERT, UPDATE, DELETE ON alerts, alert_ack TO controlapi;' in text
    assert 'alert_ack_id_seq TO controlapi' in text


def test_docs_are_turkish_and_document_thresholds():
    text = (ROOT / 'docs' / 'monitoring.md').read_text()
    for phrase in ('Sağlık', 'Uyarı', 'Kritik', 'Kabul et', 'eşik', 'webhook',
                   'Prometheus', 'Grafana', '18081', 'yedek', 'nginx'):
        assert phrase in text, phrase
    assert '32 MiB' in text.replace('\u00a0', ' ')
    # The documented DB role must equal the exporter service user (peer auth).
    assert 'cloudpanel_metrics' not in text
    assert '`cloudpanel-metrics` rolüyle' in text
    assert 'RuntimeDirectoryPreserve=yes' in text


def test_metric_catalog_names_match_the_plan():
    text = (ROOT / 'ops' / 'cloudpanel-metrics.py').read_text()
    for name in ('host_cpu_percent', 'host_load1', 'host_mem_available_bytes',
                 'host_swap_used_percent', 'host_disk_used_percent', 'host_inode_used_percent',
                 'host_uptime_seconds', 'host_oom_kills_total', 'docker_container_state',
                 'docker_containers', 'docker_restarts_total', 'docker_oom_killed',
                 'mariadb_up', 'mariadb_threads_connected', 'mariadb_max_connections',
                 'mariadb_questions_total', 'mariadb_slow_queries_total',
                 'mariadb_aborted_connects_total', 'mariadb_uptime_seconds',
                 'mariadb_processlist_count', 'pg_up', 'pg_backends', 'pg_max_connections',
                 'pg_active_long_queries', 'pg_db_size_bytes', 'pg_xact_commit_total',
                 'pg_deadlocks_total', 'pg_temp_bytes_total', 'control_api_up',
                 'control_api_health_seconds', 'control_api_http_requests_total',
                 'control_api_request_seconds', 'jobs_total', 'jobs_open',
                 'jobs_oldest_open_seconds', 'job_success_total', 'job_failure_total',
                 'job_duration_seconds', 'deploy_duration_seconds', 'tls_expiry_days', 'tls_expiring_14d', 'tls_expired',
                 'ca_expiry_days', 'backup_age_seconds', 'dns_zones_expected',
                 'dns_zones_actual', 'dns_drift', 'dns_up', 'site_health'):
        assert name in text, name
