"""Root collector: redacted docker projection, atomic writes, backup/DNS safety."""
import importlib.machinery
import importlib.util
import json
import os
import stat
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
COLLECTOR = ROOT / 'ops' / 'cloudpanel-metrics-collect'


def load_collector():
    loader = importlib.machinery.SourceFileLoader('cloudpanel_metrics_collect', str(COLLECTOR))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


c = load_collector()


def test_container_projection_drops_environment_and_secrets():
    item = {
        'Name': '/app-node-demo',
        'State': {'Status': 'running', 'OOMKilled': True, 'StartedAt': '2026-11-19T00:00:00Z',
                  'Health': {'Status': 'healthy'}},
        'RestartCount': 3,
        'Config': {'Image': 'python:3.12-slim', 'Env': ['PASSWORD=hunter2', 'TOKEN=abc'],
                   'Labels': {'katman.site': 'site-1', 'other': 'secret'}},
    }
    projected = c.project_container(item)
    assert projected == {'name': 'app-node-demo', 'site': 'site-1', 'kind': 'python',
                         'state': 'running', 'health': 'healthy', 'restarts': 3,
                         'oom_killed': True, 'started_at': '2026-11-19T00:00:00Z'}
    text = json.dumps(projected)
    assert 'hunter2' not in text and 'TOKEN' not in text and 'secret' not in text


def test_container_projection_rejects_bad_label_and_unknown_fields():
    assert c.project_container(None) is None
    item = {'Name': 'x', 'State': {'Status': 'weird'}, 'Config': {'Labels': {'katman.site': '../etc'}}}
    projected = c.project_container(item)
    assert projected['site'] is None
    assert projected['state'] == 'unknown'


def test_atomic_json_replaces_without_leaving_temp(tmp_path):
    target = tmp_path / 'docker.json'
    c.atomic_json(target, {'ok': True, 'containers': []})
    assert json.loads(target.read_text()) == {'ok': True, 'containers': []}
    assert stat.S_IMODE(target.stat().st_mode) == 0o644
    assert not (tmp_path / '.docker.json.tmp').exists()


def test_mariadb_status_parser_ignores_strings_and_unknown_keys():
    text = 'threads_connected\t4\nquestions\t123\nslow_queries\t2\naborted_connects\t0\n' \
           'uptime\t99\nmax_connections\t151\nprocesslist_count\t4\nversion\t11.4\n'
    assert c.parse_mariadb_status(text) == {'threads_connected': 4, 'questions': 123,
                                            'slow_queries': 2, 'aborted_connects': 0,
                                            'uptime': 99, 'max_connections': 151,
                                            'processlist_count': 4}


def test_backup_age_uses_newest_mtime_and_missing_dirs_are_skipped(tmp_path, monkeypatch):
    pg = tmp_path / 'pg'
    pg.mkdir()
    (pg / 'dump').write_text('x')
    old = 1_700_000_000
    os.utime(pg / 'dump', (old, old))
    monkeypatch.setattr(c, 'BACKUP_ROOTS', (pg, tmp_path / 'missing'))
    import datetime as dt
    payload = c.collect_backup(now=dt.datetime.fromtimestamp(old + 7200, dt.timezone.utc))
    assert payload['sources']['pg_dump'] == 7200
    assert 'mariadb' not in payload['sources']


def test_legacy_tree_is_optional_and_readdir_only(tmp_path, monkeypatch):
    """CloudPanel snapshots are timestamped dirs; age comes from the name and
    the multi-hundred-MB tree is never walked."""
    legacy = tmp_path / 'clp'
    (legacy / '2026-11-19_04-15-00' / 'app' / 'files').mkdir(parents=True)
    (legacy / '2026-11-20_04-15-00' / 'app' / 'files').mkdir(parents=True)
    (legacy / 'not-a-snapshot').mkdir()
    os.utime(legacy / 'not-a-snapshot', (1_600_000_000, 1_600_000_000))
    monkeypatch.setattr(c, 'LEGACY_BACKUP_ROOTS', (legacy,))
    monkeypatch.setattr(c, 'BACKUP_ROOTS', (tmp_path / 'missing',))
    import datetime as dt
    now = dt.datetime(2026, 11, 21, 12, 0, 0, tzinfo=dt.timezone.utc)
    payload = c.collect_backup(now=now)
    # 2026-11-20 04:15 UTC -> 31h45m
    assert payload['optional']['clp_backups'] == 31 * 3600 + 45 * 60
    assert 'clp_backups' not in payload['sources']


def test_legacy_tree_missing_is_simply_absent(tmp_path, monkeypatch):
    monkeypatch.setattr(c, 'LEGACY_BACKUP_ROOTS', (tmp_path / 'nope',))
    payload = c.collect_backup()
    assert payload['optional'] == {}



def test_dns_requires_a_private_key_file(tmp_path, monkeypatch):
    key = tmp_path / 'api.key'
    key.write_text('k' * 32)
    key.chmod(0o644)
    monkeypatch.setattr(c, 'POWERDNS_KEY', key)
    assert c.collect_dns()['up'] is False
    key.chmod(0o600)
    monkeypatch.setattr(c, 'POWERDNS_API', 'http://127.0.0.1:1')
    assert c.collect_dns()['up'] is False


def test_collector_never_calls_sudo_or_prints_credentials():
    text = COLLECTOR.read_text()
    assert 'sudo' not in text
    assert 'PASSWORD' not in text and 'hunter2' not in text
    assert "Config" in text  # projected, never serialised wholesale


class _Run:
    def __init__(self, returncode, stdout=''):
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = ''


def test_collect_docker_lists_ids_then_inspects(monkeypatch):
    """Docker 29 rejects `inspect --type container` without arguments, so the
    collector must list ids with `docker ps -aq` first and inspect only those."""
    calls = []

    def fake_run(command, **_kwargs):
        calls.append(command)
        if command[1:] == ['ps', '-aq']:
            return _Run(0, 'abc123\n')
        if command[1] == 'inspect':
            return _Run(0, json.dumps([{
                'Name': '/cloudpanel-node-demo-app-1',
                'State': {'Status': 'running', 'Health': {'Status': 'healthy'}},
                'RestartCount': 0,
                'Config': {'Image': 'node:24-alpine',
                           'Labels': {'katman.site': 'node-demo'}},
            }]))
        raise AssertionError('unexpected docker argv: %r' % (command,))

    monkeypatch.setattr(c.subprocess, 'run', fake_run)
    payload = c.collect_docker()
    assert payload['ok'] is True
    assert payload['container_count'] == 1
    assert payload['containers'][0]['name'] == 'cloudpanel-node-demo-app-1'
    assert calls[0][:3] == [c.DOCKER, 'ps', '-aq']
    assert calls[1][:3] == [c.DOCKER, 'inspect', '--type']
    assert 'abc123' in calls[1]


def test_collect_docker_empty_host_is_ok_without_inspect(monkeypatch):
    calls = []

    def fake_run(command, **_kwargs):
        calls.append(command)
        return _Run(0, '')

    monkeypatch.setattr(c.subprocess, 'run', fake_run)
    payload = c.collect_docker()
    assert payload['ok'] is True
    assert payload['container_count'] == 0
    assert payload['containers'] == []
    assert len(calls) == 1 and calls[0][1:3] == ['ps', '-aq']


def test_collect_docker_source_failure_is_reported(monkeypatch):
    monkeypatch.setattr(c.subprocess, 'run', lambda command, **_kwargs: _Run(1, ''))
    payload = c.collect_docker()
    assert payload['ok'] is False
    assert payload['container_count'] == 0
    assert payload['containers'] == []
