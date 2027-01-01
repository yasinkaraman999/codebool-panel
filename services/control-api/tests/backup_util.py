"""Shared fixtures for backup tests (not collected by pytest)."""
import json
import os
import tempfile
from pathlib import Path

import backup_helper as bh


def write_config(root, *, source_root=None, artifacts=None, retention=None,
                 guards=None, exclude=None, target=None):
    root = Path(root)
    source_root = Path(source_root or root / 'src')
    payload = {
        'schema': 1,
        'root': str(root / 'target'),
        'source_root': str(source_root),
        'target': target or {'name': 'local', 'root': str(root / 'target')},
        'retention': retention or {'daily': 7, 'weekly': 4, 'monthly': 3,
                                   'keep_last': 2, 'min_runs': 2},
        'guards': guards or {'min_free_bytes': 0, 'min_free_pct': 0},
        'artifacts': artifacts if artifacts is not None else {
            'sites': True, 'docker_volumes': False, 'secrets': True,
            'api_code': False, 'control_db': True, 'mariadb': False,
            'sqlite': False, 'pdns': False, 'configs': True},
        'exclude': exclude if exclude is not None else [],
        'alerts': {'stale_hours': 26},
    }
    (root / 'target' / 'runs').mkdir(parents=True, exist_ok=True)
    path = root / 'backup.json'
    path.write_text(json.dumps(payload))
    os.chmod(path, 0o600)
    return path


def write_tree(source_root):
    source_root = Path(source_root)
    files = {
        'etc/nginx/nginx.conf': 'worker_processes 1;\n',
        'etc/php/8.3/fpm/php.ini': 'memory_limit = 128M\n',
        'home/demophp/htdocs/index.php': '<?php echo "ok";\n',
        'opt/cloudpanel-sites/app/compose.yml': 'services: {}\n',
        'etc/cloudpanel-control/token': 'not-a-real-token\n',
        'etc/cloudpanel-control/mariadb-admin.cnf': '[client]\nuser=root\n',
    }
    for name, content in files.items():
        path = source_root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
    return source_root


def run(tmp, config, when=None, executor=None, trigger='schedule', run_id=None):
    options = {'lock': str(Path(tmp) / 'backup.lock'), 'trigger': trigger}
    if run_id:
        options['run_id'] = run_id
    return bh.take_run(options, config=config, executor=executor or bh.RecordingExecutor(),
                       state=bh.NullState(), now=when)


def manifest_of(result):
    return json.loads((Path(result['path']) / 'manifest.json').read_text())
