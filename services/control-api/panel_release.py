"""Rules for panel versions, release notes and the signed release.json.

Shared by the API (notes window), the root updater (/usr/local/lib/cloudpanel)
and scripts/release.py, so all three accept exactly the same thing.
"""
from __future__ import annotations

import json
import re
from datetime import date

VERSION_RE = re.compile(r'(0|[1-9]\d{0,4})\.(0|[1-9]\d{0,4})\.(0|[1-9]\d{0,4})\Z')
GROUPS = ('added', 'improved', 'fixed')
MAX_PACKAGE = 200 * 1024 * 1024


def version_key(value):
    """(major, minor, patch) for comparing; ValueError for anything else."""
    match = VERSION_RE.match(value) if isinstance(value, str) else None
    if not match:
        raise ValueError('invalid version')
    return tuple(int(part) for part in match.groups())


def check_releases(data):
    """The checked list of releases; ValueError names the first problem."""
    if not isinstance(data, list) or not data:
        raise ValueError('releases must be a non-empty list')
    releases, previous = [], None
    for item in data:
        if not isinstance(item, dict):
            raise ValueError('a release must be an object')
        key = version_key(item.get('version'))
        if previous is not None and key >= previous:
            raise ValueError('releases must be ordered, newest first: ' + item['version'])
        previous = key
        # "reboot": this version needs a restart of the whole server.
        release = {'version': item['version'], 'date': date.fromisoformat(str(item.get('date') or '')).isoformat(),
                   'title': str(item.get('title') or ''), 'reboot': item.get('reboot', False) is True}
        for group in GROUPS:
            lines = item.get(group, [])
            if not isinstance(lines, list) or not all(isinstance(line, str) and line.strip() for line in lines):
                raise ValueError('%s of %s must be a list of texts' % (group, item['version']))
            release[group] = lines
        if not any(release[group] for group in GROUPS):
            raise ValueError('release without notes: ' + item['version'])
        releases.append(release)
    return releases


def parse_releases(text):
    return check_releases(json.loads(text))


def parse_manifest(text):
    """release.json. Call it only on text whose signature was verified."""
    data = json.loads(text)
    if not isinstance(data, dict) or data.get('format') != 1:
        raise ValueError('unknown release format')
    releases = check_releases(data.get('releases'))
    version, size = releases[0]['version'], data.get('size')
    if data.get('version') != version or data.get('file') != 'codebool-panel-%s.tar.gz' % version:
        raise ValueError('release.json does not agree with its notes')
    if type(size) is not int or not 0 < size <= MAX_PACKAGE or not re.fullmatch(r'[0-9a-f]{64}', str(data.get('sha256'))):
        raise ValueError('invalid package size or checksum')
    return {'version': version, 'file': data['file'], 'size': size, 'sha256': data['sha256'], 'releases': releases}


def newer(releases, installed):
    """Releases above the installed version, newest first."""
    return [release for release in releases if version_key(release['version']) > version_key(installed)]
