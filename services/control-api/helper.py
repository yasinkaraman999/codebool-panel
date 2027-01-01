#!/usr/bin/python3 -I
"""Root helper: fixed commands/paths only; no application-supplied execution."""
import fcntl
import json
import os
from pathlib import Path
import stat
import signal
import subprocess
import sys

BUNDLE = Path('/opt/cloudpanel-control/bundle')
RUNTIME = Path('/opt/cloudpanel-examples/node')
COMPOSE = ['/usr/bin/docker', 'compose', '--project-directory', str(RUNTIME)]
QUOTAS = {'micro': ('0.5', '128m'), 'small': ('0.5', '256m')}
ALLOWED = {('status',), ('reconcile',), ('deploy',), ('restart-node',),
           ('set-node-quota', 'micro'), ('set-node-quota', 'small')}
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8', 'HOME': '/root'}


def validate_args(args):
    if tuple(args) not in ALLOWED:
        raise ValueError('Unsupported operation or arguments')
    return args[0]


def trusted(path, recursive=False):
    """Reject symlinks or any ancestor/source writable by nonroot."""
    paths = [path, *path.parents]
    if recursive:
        paths.extend(path.rglob('*'))
    for entry in paths:
        info = entry.lstat()
        if stat.S_ISLNK(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
            raise RuntimeError('Untrusted infrastructure path')


def command(args, *, timeout=150):
    process = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, env=ENV, cwd='/', start_new_session=True)
    try:
        output, _ = process.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        os.killpg(process.pid, signal.SIGKILL)
        process.communicate()
        raise
    if process.returncode:
        raise subprocess.CalledProcessError(process.returncode, args)
    return output.decode()


def status():
    sites = []
    for domain, user, runtime in [('php.demo.test', 'demophp', 'php-fpm'),
                                   ('node.demo.test', 'demonode', 'docker')]:
        sites.append({'domain': domain, 'user': user, 'runtime': runtime,
                      'configured': Path('/etc/nginx/sites-enabled', domain + '.conf').is_file()})
    node = {'state': 'absent'}
    try:
        raw = command(['/usr/bin/docker', 'inspect', 'cloudpanel-node-demo-app-1'], timeout=15)
        container = json.loads(raw)[0]
        config = container['HostConfig']
        node = {'state': container['State']['Status'],
                'health': container['State'].get('Health', {}).get('Status'),
                'memoryBytes': config['Memory'], 'nanoCpus': config['NanoCpus'],
                'pidsLimit': config['PidsLimit'], 'readOnly': config['ReadonlyRootfs'],
                'ports': container['NetworkSettings']['Ports']}
    except subprocess.CalledProcessError:
        pass
    return {'sites': sites, 'node': node}


def execute(args):
    action = validate_args(args)
    if action == 'status':
        return status()
    trusted(BUNDLE, recursive=True)
    trusted(RUNTIME if RUNTIME.exists() else RUNTIME.parent, recursive=True)
    descriptor = os.open('/run/lock/cloudpanel-demo-control.lock', os.O_WRONLY | os.O_CREAT | os.O_NOFOLLOW, 0o600)
    if os.fstat(descriptor).st_uid != 0:
        os.close(descriptor)
        raise RuntimeError('Untrusted lock file')
    with os.fdopen(descriptor, 'w') as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if action in ('reconcile', 'deploy'):
            command(['/bin/bash', str(BUNDLE / 'ops/deploy-examples.sh')])
        elif action == 'restart-node':
            command(COMPOSE + ['restart', 'app'])
            command(COMPOSE + ['up', '-d', '--wait', '--wait-timeout', '40'])
        else:
            cpu, memory = QUOTAS[args[1]]
            override = RUNTIME / 'compose.override.yaml'
            # Runtime directory is verified root-owned and not writable by app.
            override.write_text('services:\n  app:\n    cpus: ' + cpu + '\n    mem_limit: ' + memory + '\n    memswap_limit: ' + memory + '\n')
            override.chmod(0o644)
            command(COMPOSE + ['config', '--quiet'])
            command(COMPOSE + ['up', '-d', '--wait', '--wait-timeout', '40'])
    return {'operation': action, 'status': 'completed', **({'quota': args[1]} if len(args) == 2 else {})}


def main():
    try:
        validate_args(sys.argv[1:])
        if os.geteuid() != 0:
            raise RuntimeError('Root execution required')
        print(json.dumps(execute(sys.argv[1:])))
    except Exception:
        # Never forward CLI stdout/args/tracebacks that could contain credentials.
        print(json.dumps({'error': 'Fixed infrastructure operation failed'}))
        return 1
    return 0


if __name__ == '__main__':
    sys.exit(main())
