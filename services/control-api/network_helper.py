#!/usr/bin/python3 -I
"""Root helper for the bridge MariaDB also listens on (172.30.0.1).

Remote database access reaches MariaDB through this address, so the bridge must
exist before MariaDB starts (cloudpanel-sites-network.service). The subnet,
gateway and bridge name are compiled in; the caller supplies only the verb.

Verbs:
    ensure-network         create the pinned bridge once, or verify it exactly
    status                 read-only network summary

Output: one JSON line on stdout (or on stderr with a machine `code` on failure).
Exit codes: 0 ok, 1 internal, 2 invalid argv, 4 conflict.
"""
import ipaddress
import json
import os
import re
import stat
import subprocess
import sys

# `-I` drops the script directory from sys.path, but the shared module
# (bridge_db) is installed next to this helper. Add back only that directory.
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import bridge_db

DOCKER_PATHS = ('/usr/bin/docker', '/usr/local/bin/docker', '/bin/docker')
ENV = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LANG': 'C.UTF-8', 'HOME': '/root'}
MAX_LOG = 512

EXIT_OK = 0
EXIT_INTERNAL = 1
EXIT_INVALID = 2
EXIT_CONFLICT = 4

VERBS = ('ensure-network', 'status')


class InvalidInput(Exception):
    pass


class Conflict(Exception):
    pass


class InternalError(Exception):
    pass


def scrub(text):
    value = '' if text is None else str(text)
    value = re.sub(r'\x1b\[[0-9;]*[A-Za-z]', '', value)
    return value[:MAX_LOG]


def docker_binary():
    for path in DOCKER_PATHS:
        try:
            info = os.lstat(path)
        except OSError:
            continue
        if stat.S_ISREG(info.st_mode) and os.access(path, os.X_OK):
            return path
    raise InternalError('Docker is not installed')


def run_result(argv, timeout=30):
    try:
        return subprocess.run(argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              env=ENV, cwd='/', timeout=timeout, check=False)
    except (OSError, subprocess.SubprocessError):
        raise InternalError('Command failed')


def run(argv, timeout=30):
    process = run_result(argv, timeout=timeout)
    if process.returncode != 0:
        raise InternalError(scrub(process.stderr.decode('utf-8', 'replace')) or 'Command failed')
    return process.stdout.decode('utf-8', 'replace')


def validate_argv(argv):
    if len(argv) != 1 or argv[0] not in VERBS:
        raise InvalidInput('Unsupported operation')
    return argv[0]


def inspect_network():
    """Current network config or None when it does not exist."""
    process = run_result([docker_binary(), 'network', 'inspect', bridge_db.NETWORK], timeout=20)
    if process.returncode != 0:
        return None
    try:
        data = json.loads(process.stdout)
    except ValueError:
        raise InternalError('Malformed docker network inspect output')
    if not isinstance(data, list) or not data or not isinstance(data[0], dict):
        raise InternalError('Malformed docker network inspect output')
    return data[0]


def network_config(net):
    """The five fields the pinned network contract fixes."""
    ipam = (net.get('IPAM') or {})
    configs = [entry for entry in (ipam.get('Config') or []) if isinstance(entry, dict)]
    first = configs[0] if configs else {}
    options = net.get('Options') or {}
    return {'driver': net.get('Driver'),
            'subnet': first.get('Subnet'),
            'gateway': first.get('Gateway'),
            'bridge': options.get('com.docker.network.bridge.name'),
            'ipv6': bool(net.get('EnableIPv6'))}


def expected_config():
    return {'driver': 'bridge', 'subnet': bridge_db.SUBNET,
            'gateway': bridge_db.GATEWAY, 'bridge': bridge_db.BRIDGE, 'ipv6': False}


def network_mismatch(config):
    expected = expected_config()
    return {key: value for key, value in config.items() if expected.get(key) != value}


def overlaps(subnet):
    try:
        candidate = ipaddress.ip_network(subnet, strict=False)
    except ValueError:
        return False
    wanted = ipaddress.ip_network(bridge_db.NETWORK_ID)
    return candidate.version == wanted.version and candidate.overlaps(wanted)


def preflight_overlap():
    """Refuse to create when the subnet is already claimed by any other network."""
    process = run_result([docker_binary(), 'network', 'ls', '-q'], timeout=20)
    if process.returncode != 0:
        raise InternalError('Unable to list Docker networks')
    ids = process.stdout.decode('utf-8', 'replace').split()
    if not ids:
        return []
    process = run_result([docker_binary(), 'network', 'inspect', *ids], timeout=30)
    if process.returncode != 0:
        raise InternalError('Unable to inspect Docker networks')
    try:
        networks = json.loads(process.stdout)
    except ValueError:
        raise InternalError('Malformed docker network inspect output')
    claimed = []
    for net in networks if isinstance(networks, list) else []:
        if not isinstance(net, dict) or net.get('Name') == bridge_db.NETWORK:
            continue
        for entry in ((net.get('IPAM') or {}).get('Config') or []):
            if isinstance(entry, dict) and entry.get('Subnet') and overlaps(entry['Subnet']):
                claimed.append({'name': net.get('Name'), 'subnet': entry['Subnet']})
    return claimed


def create_network():
    run([docker_binary(), 'network', 'create',
         '--driver', 'bridge',
         '--subnet', bridge_db.SUBNET,
         '--gateway', bridge_db.GATEWAY,
         '--ip-range', bridge_db.NETWORK_ID,
         '--opt', 'com.docker.network.bridge.name=' + bridge_db.BRIDGE,
         '--ipv6=false', bridge_db.NETWORK], timeout=30)


def ensure_network():
    """Idempotent: create once, then refuse to run with any drift.

    An existing network with another subnet is never replaced: MariaDB would lose
    the address it listens on.
    """
    net = inspect_network()
    if net is None:
        claimed = preflight_overlap()
        if claimed:
            raise Conflict('Bridge subnet is already in use by another Docker network')
        create_network()
        net = inspect_network()
        if net is None:
            raise InternalError('Bridge network was not created')
    config = network_config(net)
    mismatch = network_mismatch(config)
    if mismatch:
        raise Conflict('Existing bridge network does not match the pinned contract')
    return {'status': 'ok', 'network': bridge_db.NETWORK, 'bridge': config['bridge'],
            'subnet': config['subnet'], 'gateway': config['gateway'],
            'ipv6': config['ipv6'], 'created': False}


def status():
    net = inspect_network()
    if net is None:
        return {'status': 'ok', 'network': bridge_db.NETWORK, 'present': False}
    config = network_config(net)
    return {'status': 'ok', 'network': bridge_db.NETWORK, 'present': True,
            'driver': config['driver'], 'subnet': config['subnet'],
            'gateway': config['gateway'], 'bridge': config['bridge'],
            'ipv6': config['ipv6'],
            'mismatch': network_mismatch(config)}


def execute(verb):
    if verb == 'ensure-network':
        return ensure_network()
    if verb == 'status':
        return status()
    raise InvalidInput('Unsupported operation')


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    try:
        verb = validate_argv(argv)
        if os.geteuid() != 0:
            raise InternalError('Root required')
        payload = execute(verb)
        print(json.dumps(payload, separators=(',', ':')))
        return EXIT_OK
    except InvalidInput as error:
        code, label = EXIT_INVALID, 'invalid_input'
    except Conflict as error:
        code, label = EXIT_CONFLICT, 'conflict'
    except Exception as error:
        code, label = EXIT_INTERNAL, 'internal'
    detail = scrub(error.args[0] if error.args else '')
    sys.stderr.write(json.dumps({'status': 'error', 'code': label, 'detail': detail},
                                separators=(',', ':')) + '\n')
    return code


if __name__ == '__main__':
    sys.exit(main())
