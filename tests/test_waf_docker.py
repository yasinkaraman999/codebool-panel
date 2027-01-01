"""Docker acceptance fixture; opt in with RUN_WAF_DOCKER=1.

The fixture builds nginx 1.30.6 + ModSecurity-nginx in Ubuntu 24.04 ARM64 and
runs the attack/benign matrix. It is skipped by default because it downloads a
toolchain and takes a few minutes.
"""
import os
import subprocess
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]


@pytest.mark.skipif(os.getenv('RUN_WAF_DOCKER') != '1',
                    reason='set RUN_WAF_DOCKER=1 to build and run the WAF container')
def test_waf_docker_acceptance_matrix():
    image = os.getenv('WAF_E2E_IMAGE', 'cloudpanel-waf-e2e')
    build = subprocess.run(['docker', 'build', '--platform', 'linux/arm64',
                            '-f', 'tests/waf/Dockerfile', '-t', image, '.'],
                           cwd=ROOT, capture_output=True, text=True)
    assert build.returncode == 0, build.stdout + build.stderr
    run = subprocess.run(['docker', 'run', '--rm', '--platform', 'linux/arm64', image],
                         cwd=ROOT, capture_output=True, text=True, timeout=900)
    assert run.returncode == 0, run.stdout + run.stderr
    assert 'RESULT: 40 checks, 0 failed' in run.stdout
    for fragment in ('SQLi query', 'XSS query', 'path traversal', 'webshell upload',
                     'scanner user agent', '14 MB multipart body (limit)',
                     'per-site: SQLi query', 'cgroup memory.current'):
        assert fragment in run.stdout, fragment
