"""WAF soak tooling: parser, rotation, aggregation, FP classes, patcher.

The first fixture is a verbatim transaction from the VM audit log
(`/var/log/nginx/modsec-audit.log`, CRS 4.30.0). The blocked variant keeps the
same H lines and changes only the action prefix, so the parser is exercised
against the real grammar rather than a hand-invented one.
"""
import importlib.util
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]
MODULE_PATH = ROOT / 'ops' / 'waf_soak.py'
UNIT = (ROOT / 'ops' / 'systemd' / 'cloudpanel-waf-soak.service').read_text()
TIMER = (ROOT / 'ops' / 'systemd' / 'cloudpanel-waf-soak.timer').read_text()
SUDOERS = (ROOT / 'services' / 'control-api' / 'sudoers').read_text()
MIGRATION = (ROOT / 'services' / 'control-api' / 'migrations' / '015_waf_soak.sql').read_text()
DOCS = (ROOT / 'docs' / 'waf.md').read_text()


def load():
    spec = importlib.util.spec_from_file_location('waf_soak_tool', MODULE_PATH)
    module = importlib.util.module_from_spec(spec)
    sys.modules['waf_soak_tool'] = module
    spec.loader.exec_module(module)
    return module


soak = load()


REAL_LOGGED = """---u3pts3D4---A--
[19/Nov/2026:15:39:26 +0000] 179510276697.467397 127.0.0.1 58012 127.0.0.1 443
---u3pts3D4---B--
GET /?id=1%27+OR+%271%27%3D%271 HTTP/2.0
user-agent: curl/8.5.0
accept: */*
host: node.demo.test


---u3pts3D4---H--
ModSecurity: Warning. detected SQLi using libinjection. [file "/usr/share/modsecurity-crs/rules/REQUEST-942-APPLICATION-ATTACK-SQLI.conf"] [line "46"] [id "942100"] [rev ""] [msg "SQL Injection Attack Detected via libinjection"] [data "Matched Data: s&sos found within ARGS:id: 1' OR '1'='1"] [severity "2"] [ver "OWASP_CRS/4.30.0"] [maturity "0"] [accuracy "0"] [tag "application-multi"] [tag "language-multi"] [tag "platform-multi"] [tag "attack-sqli"] [tag "paranoia-level/1"] [tag "OWASP_CRS"] [tag "OWASP_CRS/ATTACK-SQLI"] [tag "capec/1000/152/248/66"] [hostname "127.0.0.1"] [uri "/"] [unique_id "179510276697.467397"] [ref "v9,12"]
ModSecurity: Warning. Matched "Operator `Ge' with parameter `5' against variable `TX:BLOCKING_INBOUND_ANOMALY_SCORE' (Value: `5' ) [file "/usr/share/modsecurity-crs/rules/REQUEST-949-BLOCKING-EVALUATION.conf"] [line "222"] [id "949110"] [rev ""] [msg "Inbound Anomaly Score Exceeded (Total Score: 5)"] [data ""] [severity "0"] [ver "OWASP_CRS/4.30.0"] [maturity "0"] [accuracy "0"] [tag "anomaly-evaluation"] [tag "OWASP_CRS"] [hostname "127.0.0.1"] [uri "/"] [unique_id "179510276697.467397"] [ref ""]

---u3pts3D4---Z--

"""

REAL_BLOCKED = REAL_LOGGED.replace(
    'ModSecurity: Warning.', 'ModSecurity: Access denied with code 403 (phase 2).')


def make_block(request='GET / HTTP/1.1', host='node.demo.test', ua='curl/8.5.0',
               rule='942100', severity='2', blocked=True, rid=None,
               when='19/Nov/2026:15:39:26 +0000', msg='Test match'):
    rid = rid or ('17951027%04d.1' % (abs(hash(request + host)) % 10000))
    action = ('Access denied with code 403 (phase 2).' if blocked
              else 'Warning.')
    return (
        '---%s---A--\n[%s] %s 127.0.0.1 58012 127.0.0.1 443\n'
        '---%s---B--\n%s\nuser-agent: %s\nhost: %s\n\n'
        '---%s---H--\n'
        'ModSecurity: %s Matched "Operator `Rx\'" [file "/x.conf"] [id "%s"] '
        '[msg "%s"] [data "Matched Data: value"] [severity "%s"] '
        '[hostname "127.0.0.1"] [uri "/"] [unique_id "%s"]\n'
        'ModSecurity: %s Matched "Operator `Ge\'" [file "/b.conf"] [id "949110"] '
        '[msg "Inbound Anomaly Score Exceeded"] [severity "0"] '
        '[hostname "127.0.0.1"] [uri "/"] [unique_id "%s"]\n\n'
        '---%s---Z--\n\n'
    ) % (rid, when, rid, rid, request, ua, host, rid, action, rule, msg,
         severity, rid, action, rid, rid)


def write_log(tmp_path, text, name='audit.log'):
    path = tmp_path / name
    path.write_text(text, encoding='utf-8')
    return path


def scan(tmp_path, log, name='run'):
    return soak.scan(str(log), str(tmp_path / (name + '-state.json')),
                     str(tmp_path / (name + '-summary.json')))


# --------------------------------------------------------------------- parser

def test_real_crs_transaction_is_normalised():
    event = soak.parse_block(REAL_LOGGED.encode())
    assert event is not None
    assert event['host'] == 'node.demo.test'
    assert event['method'] == 'GET'
    assert event['uri'] == '/?id=1%27+OR+%271%27%3D%271'
    assert event['path'] == '/'
    assert event['user_agent'] == 'curl/8.5.0'
    assert event['request_id'] == '179510276697.467397'
    assert event['blocked'] is False
    assert [rule['rule_id'] for rule in event['rules']] == ['942100']
    assert event['rules'][0]['severity'] == 2
    assert event['rules'][0]['action'] == 'logged'
    assert event['keyword'] is True
    assert event['bucket_start'].endswith('Z')


def test_blocked_action_is_taken_from_the_h_section():
    event = soak.parse_block(REAL_BLOCKED.encode())
    assert event['blocked'] is True
    assert event['rules'][0]['action'] == 'blocked'
    # 949110 is the anomaly summary, never a per-rule hit.
    assert all(rule['rule_id'] != '949110' for rule in event['rules'])


def test_duplicate_rule_lines_in_one_transaction_count_once():
    rid = 'dup.1'
    raw = make_block(rid=rid)
    extra = ('ModSecurity: Warning. Matched "Operator `Rx\'" [id "942100"] '
             '[msg "duplicate line"] [severity "3"] [unique_id "%s"]' % rid)
    raw = raw.replace('---%s---Z--' % rid, extra + '\n\n---%s---Z--' % rid)
    event = soak.parse_block(raw.encode())
    assert len([rule for rule in event['rules'] if rule['rule_id'] == '942100']) == 1
    assert event['rules'][0]['severity'] == 3


# ---------------------------------------------------------------- incremental

def test_scan_is_incremental_and_offset_lands_on_eof(tmp_path):
    log = write_log(tmp_path, REAL_LOGGED)
    first = scan(tmp_path, log)
    assert first['totals']['requests'] == 1
    assert first['state']['offset'] == log.stat().st_size
    second = scan(tmp_path, log)
    assert second['totals']['requests'] == 0
    assert second['read_bytes'] == 0


def test_partial_transaction_is_not_consumed(tmp_path):
    partial = REAL_LOGGED.split('---u3pts3D4---Z--')[0]
    log = write_log(tmp_path, partial)
    result = scan(tmp_path, log)
    assert result['totals']['requests'] == 0
    assert result['state']['offset'] == 0


def test_truncation_rewinds_the_offset(tmp_path):
    log = write_log(tmp_path, REAL_LOGGED)
    first = scan(tmp_path, log)
    assert first['totals']['requests'] == 1
    # logrotate copytruncate: same inode, size below the stored offset.
    log.write_text(make_block(request='GET /health HTTP/1.1', rule='942100',
                              rid='fresh.1'))
    second = scan(tmp_path, log)
    assert second['rotated'] is True
    assert second['state']['offset'] == log.stat().st_size
    assert second['totals']['requests'] == 1


def test_inode_change_rewinds_even_when_size_grows(tmp_path):
    log = write_log(tmp_path, REAL_LOGGED)
    state_path = tmp_path / 'run-state.json'
    state_path.write_text(json.dumps({'version': 1, 'offset': 10, 'inode': 1,
                                      'dev': 2, 'size': 10,
                                      'seen_request_ids': []}))
    result = soak.scan(str(log), str(state_path), str(tmp_path / 'run-summary.json'))
    assert result['rotated'] is True
    assert result['totals']['requests'] == 1


def test_reparse_with_reset_offset_does_not_double_count(tmp_path):
    log = write_log(tmp_path, REAL_LOGGED)
    state_path = tmp_path / 'run-state.json'
    first = soak.scan(str(log), str(state_path), str(tmp_path / 'run-summary.json'))
    assert first['totals']['requests'] == 1
    state = json.loads(state_path.read_text())
    state['offset'] = 0          # simulate an operator resetting the offset
    state_path.write_text(json.dumps(state))
    second = soak.scan(str(log), str(state_path), str(tmp_path / 'run-summary.json'))
    assert second['totals']['requests'] == 0


# ----------------------------------------------------------------- aggregation

def test_aggregation_math_and_bucket_split(tmp_path):
    early = make_block(request='GET /api/items?page=2 HTTP/1.1', rid='a.1',
                       when='19/Nov/2026:15:30:05 +0000')
    same_bucket = make_block(request='GET /api/items?page=3 HTTP/1.1', rid='a.2',
                             when='19/Nov/2026:15:35:05 +0000')
    next_bucket = make_block(request='GET /api/items?page=4 HTTP/1.1', rid='a.3',
                             when='19/Nov/2026:15:41:05 +0000')
    logged = make_block(request='GET /api/items HTTP/1.1', rid='a.4',
                        blocked=False, when='19/Nov/2026:15:42:05 +0000')
    log = write_log(tmp_path, early + same_bucket + next_bucket + logged)
    result = scan(tmp_path, log)
    assert result['totals'] == dict(result['totals'], requests=4, blocked=3, logged=1)
    buckets = {row['bucket_start'] for row in result['rules']}
    assert len(buckets) == 2
    total_hits = sum(row['hits'] for row in result['rules'])
    assert total_hits == 4
    assert sum(row['blocked'] for row in result['rules']) == 3


def test_candidate_detection_classifies_benign_health_and_agent():
    benign = soak.parse_block(make_block(
        request='GET /api/items?page=2&sort=name HTTP/1.1', rid='b.1').encode())
    attack = soak.parse_block(make_block(
        request='GET /?q=%3Cscript%3Ealert(1)%3C/script%3E HTTP/1.1', rid='b.2').encode())
    health = soak.parse_block(make_block(
        request='GET /health HTTP/1.1', rid='b.3').encode())
    agents = [soak.parse_block(make_block(
        request='GET /api/items?page=2 HTTP/1.1', ua='AcmeSync/1.0',
        rid='b.%d' % (10 + index)).encode()) for index in range(25)]
    scanner = soak.parse_block(make_block(
        request='GET /api/items HTTP/1.1', ua='nikto/2.5', rid='b.99').encode())
    candidates = soak.detect_candidates([benign, attack, health] + agents + [scanner])
    kinds = {row['kind'] for row in candidates}
    assert 'benign_get_block' in kinds
    assert 'health_static_block' in kinds
    assert 'high_volume_user_agent' in kinds
    # The XSS request is a true positive and must not become a benign candidate.
    assert not any(row['kind'] == 'benign_get_block' and row['path'] == '/'
                   and row['sample_request_id'] == 'b.2' for row in candidates)
    # Scanner agents are excluded from the high-volume rule.
    assert not any(row['kind'] == 'high_volume_user_agent'
                   and row['user_agent'] == 'nikto/2.5' for row in candidates)


def test_turkish_summary_is_human_readable(tmp_path):
    log = write_log(tmp_path, make_block(request='GET /health HTTP/1.1', rid='t.1'))
    text = soak.turkish_summary(scan(tmp_path, log))
    assert 'WAF soak' in text
    assert 'engellenen' in text
    assert 'Yanlış pozitif adayı' in text


# ----------------------------------------------------------------- exceptions

def rows(now):
    return [
        {'id': 'a', 'host': 'app.example.com', 'path_regex': '^/api/items',
         'rule_id': '942100', 'reason': 'pagination query is benign',
         'created_by': 'u1', 'expires_at': now + timedelta(days=7), 'active': True},
        {'id': 'b', 'host': 'app.example.com', 'path_regex': '^/health',
         'rule_id': None, 'reason': 'health probe gets blocked',
         'created_by': 'u1', 'expires_at': now + timedelta(days=30), 'active': True},
        {'id': 'c', 'host': 'old.example.com', 'path_regex': '^/x',
         'rule_id': '930100', 'reason': 'expired row must not be emitted',
         'created_by': 'u1', 'expires_at': now - timedelta(days=1), 'active': True},
    ]


def test_exception_generation_is_host_and_uri_scoped():
    now = datetime.now(timezone.utc)
    text = soak.render_exceptions(rows(now), now=now)
    assert '^app\\.example\\.com$' in text
    assert 'REQUEST_URI "@rx ^/api/items"' in text
    assert 'ctl:ruleRemoveById=942100' in text
    assert 'ctl:ruleEngine=DetectionOnly' in text
    assert 'old.example.com' not in text            # expired
    assert 'SecRuleEngine Off' not in text
    assert 'SecRuleRemoveById' not in text          # only scoped ctl
    assert text.count('id:9007') == 2
    assert 'until=' in text


def test_exception_without_expiry_or_with_broad_path_is_refused():
    now = datetime.now(timezone.utc)
    no_expiry = [dict(rows(now)[0], expires_at=None)]
    with pytest.raises(soak.SoakError):
        soak.render_exceptions(no_expiry, now=now)
    broad = [dict(rows(now)[0], path_regex='^/.*', rule_id=None)]
    with pytest.raises(soak.SoakError):
        soak.render_exceptions(broad, now=now)
    protected = [dict(rows(now)[0], rule_id='949110')]
    with pytest.raises(soak.SoakError):
        soak.render_exceptions(protected, now=now)
    injection = [dict(rows(now)[0], path_regex='^/x"\nSecRuleEngine Off')]
    with pytest.raises(soak.SoakError):
        soak.render_exceptions(injection, now=now)


class Result:
    def __init__(self, code):
        self.returncode = code


def test_patcher_is_idempotent_and_rolls_back():
    now = datetime.now(timezone.utc)
    target = Path(os.environ.get('TMPDIR', '/tmp')) / ('soak-%d.conf' % os.getpid())
    calls = []

    def good(argv, **_kwargs):
        calls.append(argv)
        return Result(0)

    try:
        first = soak.apply_exceptions(rows(now), path=target, runner=good, now=now)
        assert first['status'] == 'changed'
        content = target.read_text()
        before = len(calls)
        second = soak.apply_exceptions(rows(now), path=target, runner=good, now=now)
        assert second['status'] == 'unchanged'
        assert len(calls) == before
        assert target.read_text() == content

        def bad(argv, **_kwargs):
            return Result(1)

        target.unlink()
        with pytest.raises(soak.ApplyError):
            soak.apply_exceptions(rows(now), path=target, runner=bad, now=now)
        assert not target.exists()                  # nothing was left behind
    finally:
        try:
            target.unlink()
        except OSError:
            pass


def test_dry_run_does_not_touch_the_target(tmp_path):
    now = datetime.now(timezone.utc)
    target = tmp_path / 'exceptions.conf'
    result = soak.apply_exceptions(rows(now), path=target, now=now, dry_run=True)
    assert result['status'] == 'dry-run'
    assert not target.exists()


# --------------------------------------------------------------------- static

def test_systemd_units_are_bounded_and_run_every_ten_minutes():
    assert 'ExecStart=/usr/local/sbin/cloudpanel-waf-soak scan' in UNIT
    assert 'User=root' in UNIT
    assert 'StateDirectory=cloudpanel-waf-soak' in UNIT
    assert 'MemoryMax=96M' in UNIT
    assert 'ProtectSystem=strict' in UNIT
    assert 'OnUnitActiveSec=10min' in TIMER
    assert 'Persistent=true' in TIMER


def test_sudoers_exposes_only_two_exact_verbs():
    assert ('controlapi ALL=(root) NOPASSWD: /usr/local/sbin/cloudpanel-waf-soak'
            ' ^summary$') in SUDOERS
    assert ('controlapi ALL=(root) NOPASSWD: /usr/local/sbin/cloudpanel-waf-soak'
            ' ^apply-exceptions$') in SUDOERS


def test_migration_pins_tables_unique_key_and_version():
    for table in ('waf_rule_hits', 'waf_exceptions', 'waf_soak_state'):
        assert 'CREATE TABLE %s' % table in MIGRATION
    assert 'UNIQUE (bucket_start, host, rule_id, path)' in MIGRATION
    assert 'expires_at' in MIGRATION and 'active' in MIGRATION
    assert 'CHECK (expires_at > created_at)' in MIGRATION
    assert 'VALUES(15)' in MIGRATION


def test_docs_have_a_turkish_waf_soak_section():
    assert '## WAF soak' in DOCS or '## WAF soak (M1)' in DOCS
    section = DOCS.split('## WAF soak', 1)[1]
    for word in ('aday', 'istisna', 'süre', 'Active'):
        assert word.lower() in section.lower()
