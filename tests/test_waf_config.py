"""Static contract for the WAF artifacts (M1).

These assertions are intentionally literal: the review gate depends on pinned
checksums, bounded inspection, audit-only-on-relevant and an idempotent deploy.
"""
import re
from pathlib import Path

ROOT = Path(__file__).parents[1]
WAF = ROOT / 'ops' / 'waf'
MAIN = (WAF / 'modsecurity-main.conf').read_text()
SITE = (WAF / 'site-waf.conf').read_text()
BEFORE = (WAF / 'global-before.conf').read_text()
BUILD = (WAF / 'build-modsecurity.sh').read_text()
CRS = (WAF / 'install-crs.sh').read_text()
DEPLOY = (ROOT / 'ops' / 'deploy-control-api.sh').read_text()
SUDOERS = (ROOT / 'services' / 'control-api' / 'sudoers').read_text()


def test_engine_ships_active_and_limits_are_bounded():
    # The deploy path re-installs main.conf from this template, so the template
    # must carry the host's production mode. A DetectionOnly default here
    # silently downgraded the whole host on every redeploy.
    assert 'SecRuleEngine On' in MAIN
    assert 'SecRequestBodyAccess On' in MAIN
    assert 'SecRequestBodyLimit 13107200' in MAIN
    assert 'SecRequestBodyLimitAction Reject' in MAIN
    assert 'SecRequestBodyNoFilesLimit 131072' in MAIN
    assert 'SecResponseBodyAccess Off' in MAIN
    assert not re.search(r'^\s*SecRequestBodyInMemoryLimit', MAIN, re.M)
    assert 'SecDebugLogLevel 0' in MAIN
    assert 'SecCollectionTimeout 600' in MAIN


def test_deploy_reinstalls_active_template_and_reloads_nginx():
    assert 'ops/waf/modsecurity-main.conf|/etc/nginx/modsecurity/main.conf' in DEPLOY
    assert 'systemctl reload nginx' in DEPLOY


def test_audit_is_relevant_only_serial_and_body_free():
    assert 'SecAuditEngine RelevantOnly' in MAIN
    assert 'SecAuditLogRelevantStatus "^(?:5|4(?!04))"' in MAIN
    assert 'SecAuditLogParts ABH' in MAIN
    assert 'SecAuditLog /var/log/nginx/modsec-audit.log' in MAIN
    assert 'SecTmpDir /var/lib/modsecurity/tmp' in MAIN
    assert 'SecDataDir /var/lib/modsecurity/data' in MAIN


def test_crs_is_included_in_order_and_exceptions_win_over_site_modes():
    # site-modes first, then exceptions: a broad ctl:ruleEngine=DetectionOnly
    # must override a site's host-scoped ctl:ruleEngine=On. Both stay before
    # CRS so ctl:ruleRemoveById still applies to the later rules.
    assert MAIN.index('Include /etc/nginx/modsecurity/global-before.conf') < \
        MAIN.index('Include /etc/nginx/modsecurity/site-modes.conf') < \
        MAIN.index('Include /etc/nginx/modsecurity/exceptions.conf') < \
        MAIN.index('Include /usr/share/modsecurity-crs/crs-setup.conf') < \
        MAIN.index('Include /usr/share/modsecurity-crs/rules/*.conf') < \
        MAIN.index('Include /etc/nginx/modsecurity/site-waf.conf')
    assert MAIN.count('Include /usr/share/modsecurity-crs/rules/*.conf') == 1
    assert MAIN.count('Include /etc/nginx/modsecurity/site-modes.conf') == 1
    assert MAIN.count('Include /etc/nginx/modsecurity/exceptions.conf') == 1


def test_single_http_level_engine_and_memory_guard():
    patcher = (ROOT / 'ops' / 'cloudpanel-waf-nginx.py').read_text()
    assert "modsecurity_rules_file ' + str(main_rules)" in patcher
    assert patcher.count("'    modsecurity_rules_file '") == 1
    assert 'SITE_MODE_BEGIN' in patcher and 'UPSTREAM_BEGIN' in patcher
    guard = (ROOT / 'ops' / 'waf' / 'nginx-memory-check.sh').read_text()
    assert 'WAF_NGINX_MEM_LIMIT_MB:-600' in guard
    assert '--restart' in guard and 'nginx -t' in guard
    service = (ROOT / 'ops' / 'systemd' / 'cloudpanel-waf-memory.service').read_text()
    assert 'cloudpanel-waf-memory-check --quiet' in service


def test_health_and_acme_are_excluded_via_ctl():
    for fragment in ('health', 'acme-challenge', 'pki-validation'):
        assert fragment in SITE
    assert SITE.count('ctl:ruleEngine=Off') >= 3
    assert 'id:900100' in SITE and 'id:900101' in SITE


def test_expect_header_false_positive_is_tuned_before_crs():
    assert 'REQUEST_HEADERS:Expect' in BEFORE
    assert 'ruleRemoveTargetById=920450;REQUEST_HEADERS_NAMES:Expect' in BEFORE
    assert 'id:900120' in BEFORE


def test_build_is_pinned_compatible_and_guarded():
    # every accepted nginx source is pinned; the version follows the running binary
    assert '[1.30.6]=3cf46f5ed7504d460125866b7bea99fb357f31d887e2e63b35503310e9b8b6c8' in BUILD
    assert '[1.30.7]=2565b5c837050e958f70fb0f73c48e2bca4542ad349fd356f46fb0c72610bc6e' in BUILD
    assert 'NGINX_SHA256=${NGINX_SHA256:-${NGINX_SHA256S[$NGINX_VERSION]:-}}' in BUILD
    assert 'has no pinned source checksum' in BUILD   # unknown version stops, never unverified
    assert 'sha256sum -c' in BUILD
    assert 'MODSEC_NGINX_VERSION=1.0.4' in BUILD
    assert 'MODSEC_NGINX_SHA256=bb596d146ad0650014168dda9dc8d07c50a070010044c95ed0d167a9a78e63a1' in BUILD
    assert '--with-compat' in BUILD
    assert '--add-dynamic-module=' in BUILD
    assert 'MODSEC_PKG_VERSION' in BUILD
    assert 'MemAvailable' in BUILD
    assert 'MEM_MIN_KIB:-307200' in BUILD
    assert '/etc/nginx/modules-enabled/50-mod-http-modsecurity.conf' in BUILD
    assert 'sha256sum -c' in BUILD
    assert 'rollback' in BUILD
    assert 'SITE_MODES=/etc/nginx/modsecurity/site-modes.conf' in BUILD
    assert 'nginx -t' in BUILD or '"$NGINX_BIN" -t' in BUILD


def test_crs_is_pinned_and_baseline_is_explicit():
    assert 'CRS_VERSION=4.30.0' in CRS
    assert 'CRS_SHA256=a4bb3688ef6205b64471a9ccbf0d7b024eb8edf39b97c6f6c0006e7a948f8550' in CRS
    assert 'CRS_ROOT=/usr/share/modsecurity-crs' in CRS
    assert 'blocking_paranoia_level=1' in CRS
    assert 'inbound_anomaly_score_threshold=5' in CRS
    assert 'outbound_anomaly_score_threshold=4' in CRS
    assert 'id:900900' in CRS
    assert 'sha256sum -c' in CRS


def test_deploy_installs_builds_crs_and_applies_patcher():
    for entry in (
            'ops/cloudpanel-waf-nginx.py|/usr/local/sbin/cloudpanel-waf-nginx',
            'ops/waf/build-modsecurity.sh|/usr/local/sbin/cloudpanel-waf-build',
            'ops/waf/install-crs.sh|/usr/local/sbin/cloudpanel-waf-install-crs',
            'ops/waf/modsecurity-main.conf|/etc/nginx/modsecurity/main.conf',
            'ops/waf/site-waf.conf|/etc/nginx/modsecurity/site-waf.conf',
            'ops/waf/global-before.conf|/etc/nginx/modsecurity/global-before.conf',
            'services/control-api/waf_api.py|/opt/cloudpanel-control/api/waf_api.py'):
        assert entry in DEPLOY, entry
    assert '/usr/local/sbin/cloudpanel-waf-build' in DEPLOY
    assert '/usr/local/sbin/cloudpanel-waf-install-crs' in DEPLOY
    assert '/usr/local/sbin/cloudpanel-waf-nginx apply --all' in DEPLOY
    assert 'install -o root -g www-data -m 640 /dev/null /var/log/nginx/modsec-audit.log' in DEPLOY
    assert 'GRANT SELECT, INSERT, UPDATE, DELETE ON waf_events TO controlapi;' in DEPLOY
    assert 'waf_events_id_seq' in DEPLOY


def test_sudoers_verbs_are_exact():
    assert '^status --json( --events)?$' in SUDOERS
    assert '^set-mode --global (off|detection|active)$' in SUDOERS
    assert '^set-mode --domain [a-z0-9.-]{1,253} --mode (off|detection|active)$' in SUDOERS
    assert 'cloudpanel-waf-nginx \\^' not in SUDOERS


def test_logrotate_truncates_without_losing_the_fd():
    text = (WAF / 'cloudpanel-waf.logrotate').read_text()
    assert 'copytruncate' in text
    assert 'create 0640 root www-data' in text
    assert 'size 50M' in text


def test_site_creation_applies_the_waf_gate():
    text = (ROOT / 'services' / 'control-api' / 'site_helper.py').read_text()
    assert "WAF_NGINX = '/usr/local/sbin/cloudpanel-waf-nginx'" in text
    assert "STAGE='waf-gate'; waf_gate(m)" in text
    assert "command([WAF_NGINX,'apply','--domain',m['domain']],90)" in text


def test_apply_all_on_a_host_without_sites_is_a_noop(tmp_path):
    import subprocess
    import sys
    script = Path(__file__).resolve().parents[1] / 'ops' / 'cloudpanel-waf-nginx.py'
    (tmp_path / 'sites-enabled').mkdir()
    result = subprocess.run([sys.executable, str(script), '--allow-non-root', '--config-root', str(tmp_path), 'apply', '--all'],
                            capture_output=True, text=True)
    assert result.returncode == 0, result.stderr
    assert '"domains": []' in result.stdout


def test_deploy_narrows_distro_nginx_logrotate_glob():
    # The distro glob also matched the WAF audit log; logrotate then skipped the
    # whole nginx file (seen on cp1, 2026-11-24).
    assert "/var/log/nginx/access.log /var/log/nginx/error.log {" in DEPLOY
    assert "grep -q '^/var/log/nginx/\\*\\.log {' /etc/logrotate.d/nginx" in DEPLOY
