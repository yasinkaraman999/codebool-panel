"""WordPress or Laravel into an empty site: ops/laravel_install.py and the
``install`` verb of ops/cloudpanel-tasks (docs/php-apps.md)."""
import importlib.util
import json
import os
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from test_tasks_helper import SITE, h

ROOT = Path(__file__).resolve().parents[1]
HELPER, LARAVEL = ROOT / 'ops' / 'cloudpanel-tasks', ROOT / 'ops' / 'laravel_install.py'
spec = importlib.util.spec_from_file_location('laravel_install_test', LARAVEL)
li = importlib.util.module_from_spec(spec)
spec.loader.exec_module(li)

STARTER = ('<?php header("Content-Type: application/json"); echo json_encode(["status"=>"ok","runtime"=>"php","site"=>"%s"]);'
           % SITE['site'])
EXAMPLE = 'APP_NAME=Laravel\nAPP_KEY=\nAPP_URL=http://localhost\n\nDB_CONNECTION=sqlite\n# DB_HOST=127.0.0.1\n# DB_PASSWORD=\n'
# Stands in for PHP: Composer writes a small project, artisan notes what it was asked.
FAKE = '''#!/bin/sh
case "$*" in
  *create-project*) for last in "$@"; do case "$last" in */app) mkdir -p "$last/public"; printf '%s' "$EXAMPLE" > "$last/.env.example"; : > "$last/artisan";; esac; done;;
  *--version*) echo 'Laravel Framework 13.2.1';;
  *"$FAIL"*) echo 'SQLSTATE[HY000]'; exit 1;;
  *) echo "$*" >> "$NOTES";;
esac
'''


@pytest.fixture
def order(tmp_path, monkeypatch):
    php, project = tmp_path / 'php8.4', tmp_path / 'htdocs'
    php.write_text(FAKE)
    php.chmod(0o755)
    project.mkdir()
    (project / 'index.php').write_text(STARTER)
    monkeypatch.setattr(li, 'PHP', str(tmp_path / 'php'))
    for key, value in (('EXAMPLE', EXAMPLE), ('FAIL', 'hicbiri'), ('NOTES', str(tmp_path / 'notes'))):
        monkeypatch.setenv(key, value)
    return {'php': '8.4', 'project': str(project), 'home': str(tmp_path), 'url': 'https://demo.test', 'name': 'demo.test',
            'database': {'name': 'laravel-1', 'user': 'laravel-1', 'password': 'a$b"c\\d'}}


def test_laravel_is_ready_to_use(order, tmp_path, capfd):
    li.install(order)
    project = Path(order['project'])
    env = (project / '.env').read_text().splitlines()
    for line in ('APP_ENV="production"', 'APP_DEBUG="false"', 'APP_URL="https://demo.test"', 'DB_CONNECTION="mysql"',
                 'DB_HOST="localhost"', 'DB_DATABASE="laravel-1"', 'DB_PASSWORD="a\\$b\\"c\\\\d"'):
        assert env.count(line) == 1, line
    assert stat.S_IMODE((project / '.env').stat().st_mode) == 0o600
    assert not (tmp_path / li.WORK).exists() and (project / 'public').is_dir()
    notes = (tmp_path / 'notes').read_text()
    assert [word in notes for word in ('key:generate', 'package:discover', 'migrate --force', 'storage:link')] == [True] * 4
    out = capfd.readouterr().out
    assert '@@version 13.2.1' in out and 'a$b' not in out


def test_a_failed_step_leaves_the_site_as_it_was(order, tmp_path, monkeypatch):
    monkeypatch.setenv('FAIL', 'migrate')
    with pytest.raises(li.Failed, match='Veritabanı tabloları'):
        li.install(order)
    assert os.listdir(order['project']) == ['index.php'] and not (tmp_path / li.WORK).exists()


def test_files_that_came_meanwhile_are_never_overwritten(order):
    (Path(order['project']) / 'artisan').write_text('benim')
    with pytest.raises(li.Failed, match='dosya eklendi'):
        li.install(order)
    assert (Path(order['project']) / 'artisan').read_text() == 'benim'


# -- cloudpanel-tasks install -------------------------------------------------

@pytest.fixture
def folder(tmp_path, monkeypatch):
    project = tmp_path / 'site'
    project.mkdir()
    (project / 'index.php').write_text(STARTER)
    (project / '.well-known').mkdir()
    real = h.os.open
    monkeypatch.setattr(h.os, 'open', lambda path, *rest, **more: real(project if path == SITE['project'] else path, *rest, **more))
    return project


def test_only_the_panels_own_page_counts_as_empty(folder):
    assert h.occupied(SITE) == []
    (folder / 'index.php').write_text('<?php echo 1;')
    assert h.occupied(SITE) == ['index.php']
    (folder / 'index.php').write_text(STARTER)
    (folder / 'foto.jpg').write_text('')
    assert h.occupied(SITE) == ['foto.jpg']
    assert h.occupied(dict(SITE, project='/opt/cloudpanel-releases/x/y')) == ['release']


@pytest.fixture
def state(tmp_path, monkeypatch, folder):
    path = tmp_path / 'state'
    path.mkdir()
    started = []
    monkeypatch.setattr(h, 'state_dir', lambda site: path)
    monkeypatch.setattr(h, 'load_site', lambda site, active=True: dict(SITE))
    monkeypatch.setattr(h, 'unit_active', lambda unit: False)
    monkeypatch.setattr(h, 'run', lambda args, check=True: started.append(args))
    return path, started


def test_the_order_is_private_and_gone_after_the_run(state, folder, monkeypatch):
    path, started = state
    assert h.install({'site': SITE['site'], 'app': 'wordpress', 'data': {'admin_password': 'gizli'}}) == {'status': 'ok'}
    assert stat.S_IMODE((path / 'install.json').stat().st_mode) == 0o600
    assert not any('gizli' in part for args in started for part in args)
    seen = []
    monkeypatch.setitem(h.INSTALLS, 'wordpress', lambda site, where, data: seen.append(data) or {'version': '7.2'})
    h.supervise(SITE['site'])
    info = json.loads((path / 'run.json').read_text())
    assert seen == [{'admin_password': 'gizli'}] and not (path / 'install.json').exists()
    assert (info['status'], info['tool'], info['version']) == ('ok', 'wordpress', '7.2') and 'gizli' not in str(info)
    # The security scan learns the new files, so they are not reported as tampering.
    assert started[-1][-4:] == [h.MALWARE, 'baseline', '--site', SITE['domain']]


def test_a_broken_installation_is_told(state, monkeypatch):
    path, _ = state
    h.install({'site': SITE['site'], 'app': 'laravel', 'data': {}})
    def broken(*args):
        raise h.TaskError('x', 'PHP yok')
    monkeypatch.setitem(h.INSTALLS, 'laravel', broken)
    h.supervise(SITE['site'])
    info = json.loads((path / 'run.json').read_text())
    assert (info['status'], info['message']) == ('failed', 'PHP yok')
    assert not any(h.MALWARE in args for args in state[1])


def test_nothing_starts_over_files_or_with_an_unknown_name(state, folder):
    (folder / 'foto.jpg').write_text('')
    for order, code in (({'app': 'laravel', 'data': {}}, 'not_empty'), ({'app': 'ghost', 'data': {}}, 'invalid')):
        with pytest.raises(h.TaskError) as error:
            h.install(dict(order, site=SITE['site']))
        assert error.value.code == code
    assert state[1] == [] and list(state[0].iterdir()) == []


def test_the_marks_of_the_installer_are_not_part_of_the_log():
    text = 'a\n@@version 13.2.1\nb\n'
    assert dict(h.MARK_RE.findall(text)) == {'version': '13.2.1'} and h.MARK_RE.sub('', text) == 'a\nb\n'


def test_a_command_ends_with_its_supervisor_and_the_folder_closes(state, tmp_path, monkeypatch):
    unit = 'katman-run-%s.service' % SITE['user']
    assert h.bound(SITE) == ['-p', 'BindsTo=' + unit, '-p', 'After=' + unit]
    assert HELPER.read_text().count("'TimeoutStopSec=10'] + bound(site)") == 2
    # Still ending after its supervisor was killed: not over yet, nothing else starts.
    monkeypatch.setattr(h, 'unit_active', lambda name: name.startswith('katman-cmd-'))
    with pytest.raises(h.TaskError) as error:
        h.install({'site': SITE['site'], 'app': 'laravel', 'data': {}})
    assert error.value.code == 'busy'
    marks = tmp_path / 'open'
    marks.mkdir()
    for user in ('ks1', 'ks2'):
        (marks / user).touch()
    monkeypatch.setattr(h, 'OPEN', marks)
    monkeypatch.setattr(h, 'HOME', tmp_path / 'none')
    monkeypatch.setattr(h, 'sibling', lambda name: SimpleNamespace(GROUP='no-such-group'))
    monkeypatch.setattr(h, 'unit_active', lambda name: name == 'katman-run-ks1.service')
    state[1].clear()
    h.close_folders()
    assert state[1] == [[h.SYSTEMCTL, 'reset-failed', 'katman-cmd-ks2.service']]
    assert [mark.name for mark in marks.iterdir()] == ['ks1']


def test_an_installation_told_to_stop_leaves_no_work_folder(tmp_path):
    php = tmp_path / 'php'
    php.write_text('#!/bin/sh\ntouch "%s/busy"\nsleep 20\n' % tmp_path)
    php.chmod(0o755)
    source = LARAVEL.read_text().replace("PHP = '/usr/bin/php'", 'PHP = %r' % str(php))
    script, project = tmp_path / 'laravel_install.py', tmp_path / 'project'
    script.write_text(source)
    project.mkdir()
    order = {'php': '', 'project': str(project), 'home': str(tmp_path), 'url': 'https://x', 'name': 'x', 'database': {}}
    process = subprocess.Popen([sys.executable, str(script)], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, start_new_session=True)
    process.stdin.write(json.dumps(order).encode())
    process.stdin.close()
    for _ in range(200):
        if (tmp_path / 'busy').exists():
            break
        time.sleep(.02)
    assert (tmp_path / '.katman-laravel').is_dir()
    os.killpg(process.pid, signal.SIGTERM)
    assert process.wait(10) == 1
    assert not (tmp_path / '.katman-laravel').exists() and list(project.iterdir()) == []
