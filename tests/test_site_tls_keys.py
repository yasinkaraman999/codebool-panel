"""Site TLS key hardening script only touches regular site keys."""
import os
import stat
import subprocess
from pathlib import Path

SCRIPT = Path(__file__).resolve().parents[1] / 'ops' / 'harden-site-tls-keys.sh'


def test_hardens_site_keys_and_leaves_ca(tmp_path):
    site = tmp_path / 'app.test.key'
    ca = tmp_path / 'ca.key'
    public = tmp_path / 'app.test.crt'
    for path in (site, ca, public):
        path.write_text('x')
        os.chmod(path, 0o644)
    (tmp_path / 'sub').mkdir()
    outside = tmp_path / 'sub' / 'other.key'
    outside.write_text('x')
    os.chmod(outside, 0o644)
    os.symlink(outside, tmp_path / 'link.key')
    env = dict(os.environ, CLOUDPANEL_SSL_DIR=str(tmp_path))
    subprocess.run([str(SCRIPT)], check=True, env=env)
    assert stat.S_IMODE(site.stat().st_mode) == 0o600
    assert stat.S_IMODE(ca.stat().st_mode) == 0o644
    assert stat.S_IMODE(public.stat().st_mode) == 0o644
    assert stat.S_IMODE(outside.stat().st_mode) == 0o644
