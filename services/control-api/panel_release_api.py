"""Panel version, release notes and the "new version" sign of the top bar.

``releases.json`` next to this file is part of the code: its first entry is the
installed version. What can be installed is written by the root helper
(``cloudpanel-updates-helper panel-check``, timer and "Şimdi denetle") to
``/var/lib/katman-panel/available.json`` after it verified the signature; the
API only reads that file. The installation itself is a job of updates_api.

Integration: ``install_panel_release(app, authenticate, superadmin)``.
"""
from __future__ import annotations

import json
from pathlib import Path

from fastapi import Depends

from panel_release import check_releases, newer, parse_releases

FILE = Path(__file__).with_name('releases.json')
AVAILABLE = Path('/var/lib/katman-panel/available.json')


def install_panel_release(app, authenticate, superadmin, path=FILE, available=AVAILABLE):
    # Read once: a broken file stops the start instead of showing a wrong version.
    releases = parse_releases(Path(path).read_text(encoding='utf-8'))
    installed = releases[0]['version']
    app.state.panel_version = installed

    @app.get('/system/panel/releases')
    def panel_releases(user=Depends(authenticate)):
        superadmin(user)
        out = {'version': installed, 'releases': releases, 'latest': None, 'reboot': False,
               'checked': None, 'check_failed': False}
        try:
            found = json.loads(Path(available).read_text(encoding='utf-8'))
            out['checked'], out['check_failed'] = found.get('checked'), not found.get('ok')
            if found.get('releases'):
                fresh = newer(check_releases(found['releases']), installed)
                if fresh:
                    out.update(latest=fresh[0]['version'], releases=fresh + releases,
                               reboot=any(release['reboot'] for release in fresh))
        except (OSError, ValueError, TypeError, AttributeError):
            pass  # never checked yet, or written by another version
        return out
