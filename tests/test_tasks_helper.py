"""Site commands: splitting the text, the sandbox, unit files (ops/cloudpanel-tasks)."""
import importlib.machinery
import importlib.util
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def load():
    loader = importlib.machinery.SourceFileLoader('tasks_helper_test', str(ROOT / 'ops' / 'cloudpanel-tasks'))
    module = importlib.util.module_from_spec(importlib.util.spec_from_loader(loader.name, loader))
    sys.dont_write_bytecode = True
    loader.exec_module(module)
    return module


h = load()
SITE = {'site': '0d30fdca-553b-4c75-b666-37bfc1531607', 'user': 'ks0d30fdca553b4c75b6', 'domain': 'demo.test',
        'project': '/home/ks0d30fdca553b4c75b6/htdocs/demo.test', 'version': '8.3'}


def test_pasted_lines_lose_their_prefix():
    parse = h.site_commands.parse
    assert parse('artisan', 'php artisan migrate --force') == ['migrate', '--force']
    assert parse('composer', "composer require 'a/b:^1'") == ['require', 'a/b:^1']
    assert parse('php', 'php is/a.php "x y"') == ['is/a.php', 'x y']
    for tool, bad in (('sh', 'x'), ('artisan', ''), ('artisan', 'a\nb'), ('artisan', 'a && b'), ('artisan', "a 'b"),
                      ('php', '-r evil'), ('php', '../x.php'), ('php', '/etc/x.php')):
        with pytest.raises(h.site_commands.CommandError):
            parse(tool, bad)


def test_worker_unit_cannot_be_extended_by_its_arguments():
    item = {'id': 'x', 'tool': 'artisan', 'args': 'queue:work --name="%h $HOME \\" ExecStart=/bin/sh"', 'folder': '/app'}
    text = h.worker_unit(SITE, item)
    exec_lines = [line for line in text.splitlines() if line.startswith('ExecStart')]
    assert len(exec_lines) == 1 and '%%h $$HOME' in exec_lines[0] and exec_lines[0].startswith('ExecStart="/usr/bin/php8.3" "artisan"')
    for line in ('User=' + SITE['user'], 'Slice=cloudpanel-%s.slice' % SITE['user'], 'ProtectHome=tmpfs',
                 'BindPaths=/home/' + SITE['user'], 'ProtectSystem=strict', 'NoNewPrivileges=yes', 'Restart=always',
                 'WorkingDirectory=%s/app' % SITE['project']):
        assert line in text.splitlines()


def test_projects_are_found_without_following_links(tmp_path):
    project = tmp_path / 'p'
    (project / 'app' / 'x').mkdir(parents=True)
    (project / 'app' / 'artisan').write_text('')
    (project / 'app' / 'composer.json').write_text('{}')
    (project / 'vendor').mkdir()
    (project / 'vendor' / 'composer.json').write_text('{}')
    (project / 'link').symlink_to(project / 'app')
    assert h.folders(str(project)) == [{'path': '', 'artisan': False, 'composer': False},
                                       {'path': '/app', 'artisan': True, 'composer': True}]


def test_output_is_plain_text():
    assert h.clean(b'\x1b[32mok\x1b[0m\r\n10%\r20%\x07\n') == b'ok\n10%\n20%\n'
