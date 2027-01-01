"""Static guards for the security-hardening changes.

These are deliberately textual: they pin the decisions that are easy to regress
during a later deploy (AEAD cipher, legacy token off, proxy trust scope).
"""
from pathlib import Path

ROOT = Path(__file__).parents[1]
API = ROOT / 'services' / 'control-api'
SEC = ROOT / 'ops' / 'security'


def test_backup_default_is_aead():
    text = (API / 'backup_helper.py').read_text()
    assert "ENCRYPTION_CIPHER = 'aes-256-gcm+hkdf-sha256-v2'" in text
    assert "KDF_INFO_ENCRYPTION = b'payload:aes-256-gcm'" in text
    assert "KDF_INFO_MANIFEST = b'manifest:hmac-sha256'" in text
    # Legacy CBC may only be decrypted, never selected for new writes.
    assert 'LEGACY_CIPHERS' in text


def test_legacy_bearer_token_is_off_by_default():
    unit = (API / 'cloudpanel-control.service').read_text()
    assert 'Environment=CONTROL_LEGACY_TOKEN=0' in unit
    assert 'CONTROL_LEGACY_TOKEN=1' not in unit


def test_real_ip_trust_is_loopback_only():
    conf = (SEC / 'nginx-realip.conf').read_text()
    assert 'set_real_ip_from 127.0.0.1;' in conf
    assert 'set_real_ip_from ::1;' in conf
    assert 'real_ip_header CF-Connecting-IP;' in conf
    # Only the two directives above may be trusted; comments may mention the
    # rejected nets, the live directives may not.
    assert 'set_real_ip_from 0.0.0.0/0' not in conf
    for private in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16'):
        assert 'set_real_ip_from ' + private not in conf


def test_panel_reference_reaches_loopback_and_blocks_file_manager():
    text = (SEC / 'panel-nginx-hardening.md').read_text()
    assert 'listen 127.0.0.1:8443' in text
    assert 'location ^~ /file-manager/ { return 403; }' in text
    assert 'ssh -L 8443:127.0.0.1:8443' in text


def test_panel_nginx_rate_limit_is_429_and_does_not_trust_forwarded_headers():
    text = (SEC / 'panel-nginx.conf').read_text()
    assert 'limit_req_status 429;' in text
    # The panel is tunnel-only. A client-supplied forwarding header must not
    # rewrite $remote_addr for limit_req or the access log.
    assert 'real_ip_header' not in text
    assert 'set_real_ip_from' not in text
    assert '$http_x_forwarded_for' not in text
    vhost = (SEC / 'panel-nginx-cloudpanel.conf').read_text()
    assert 'listen 127.0.0.1:8443 ssl http2;' in vhost
    assert 'limit_req_status 429;' in vhost


def test_backup_drill_restores_postgres_as_the_postgres_os_user():
    text = (ROOT / 'ops' / 'backup-drill.sh').read_text()
    assert 'runuser -u "$PG_USER" --' in text
    for command in ('pg_run "$CREATEDB"', 'pg_run "$PG_RESTORE"',
                    'pg_run "$PSQL"', 'pg_run "$DROPDB"'):
        assert command in text


def test_metrics_collector_lists_docker_ids_before_inspect():
    text = (ROOT / 'ops' / 'cloudpanel-metrics-collect').read_text()
    assert "'ps', '-aq'" in text
    assert "'inspect', '--type', 'container'" in text
