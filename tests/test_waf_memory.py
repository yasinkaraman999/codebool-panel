"""Memory contract for the single http-level ModSecurity engine.

The measured failure mode (docs/capacity.md, "Ölçüm 2") is one compiled CRS per
`server` block (~37.5 MB each) plus a full generation leaked per reload. These
tests pin the structural fix:

* exactly one `modsecurity_rules_file` per nginx instance,
* zero rules files in vhosts, including the internal 8080 upstream block,
* flat PSS for 1/2/6 sites when nginx runs with the http-level include.

The Docker part is skipped unless the `cloudpanel-waf-e2e` image and docker are
available; it starts nginx with a generated config, sums PSS over the master and
workers, and compares the old per-vhost shape with the new http-level shape.
"""
import importlib.util
import shutil
import subprocess
import textwrap
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]


def load_patcher():
    spec = importlib.util.spec_from_file_location(
        'cloudpanel_waf_nginx_memory', ROOT / 'ops' / 'cloudpanel-waf-nginx.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


waf = load_patcher()

MAIN = (
    '# BEGIN CLOUDPANEL WAF MODE (managed; do not edit)\n'
    'SecRuleEngine DetectionOnly\n'
    '# END CLOUDPANEL WAF MODE\n'
)

VHOST = (
    'server {\n'
    '    listen %d;\n'
    '    server_name site%d.test;\n'
    '    root /srv/site%d;\n'
    '    location / { return 200 "ok"; }\n'
    '}\n'
)


def make_root(tmp_path, count):
    root = tmp_path / 'nginx'
    (root / 'sites-enabled').mkdir(parents=True)
    (root / 'modsecurity').mkdir(parents=True)
    (root / 'modsecurity' / 'main.conf').write_text(MAIN)
    (root / 'modsecurity' / 'site-modes.conf').write_text(
        waf.render_site_modes({}))
    (root / 'nginx.conf').write_text(
        'events {}\nhttp {\n    include %s;\n}\n'
        % (root / 'sites-enabled' / '*.conf'))
    domains = []
    for index in range(count):
        domain = 'site%d.test' % index
        (root / 'sites-enabled' / (domain + '.conf')).write_text(
            VHOST % (18080 + index, index, index))
        domains.append(domain)
    return root, domains


def test_one_rules_include_for_any_site_count(tmp_path):
    for count in (1, 2, 6, 10):
        root, domains = make_root(tmp_path / str(count), count)
        waf.apply_domains(root, root / 'modsecurity', domains,
                          nginx='/usr/bin/true', reload_nginx=False,
                          strict_owner=False)
        http = (root / 'nginx.conf').read_text()
        assert http.count('modsecurity_rules_file') == 1
        for domain in domains:
            text = (root / 'sites-enabled' / (domain + '.conf')).read_text()
            assert 'modsecurity_rules_file' not in text
            assert text.count('modsecurity on;') == 1


def test_internal_upstream_disables_the_inherited_engine(tmp_path):
    root = tmp_path / 'nginx'
    (root / 'sites-enabled').mkdir(parents=True)
    (root / 'modsecurity').mkdir(parents=True)
    (root / 'modsecurity' / 'main.conf').write_text(MAIN)
    (root / 'nginx.conf').write_text('events {}\nhttp {\n}\n')
    (root / 'sites-enabled' / 'app.test.conf').write_text(textwrap.dedent('''\
        server {
            listen 443 ssl;
            server_name app.test;
            location / {
                proxy_pass http://127.0.0.1:8080;
            }
        }
        server {
            listen 8080;
            listen [::]:8080;
            server_name app.test;
            root /srv/app;
            location ~ \\.php$ { fastcgi_pass 127.0.0.1:18001; }
        }
        '''))
    waf.apply_domains(root, root / 'modsecurity', ['app.test'],
                      nginx='/usr/bin/true', reload_nginx=False,
                      strict_owner=False)
    text = (root / 'sites-enabled' / 'app.test.conf').read_text()
    assert waf.UPSTREAM_BEGIN in text
    assert text.count('modsecurity off;') == 1
    assert 'modsecurity_rules_file' not in text
    assert 'listen 127.0.0.1:8080;' in text
    assert 'listen [::1]:8080;' in text


# --- Docker PSS measurement ------------------------------------------------

IMAGE = 'cloudpanel-waf-e2e:latest'
MEASURE = textwrap.dedent('''\
    #!/bin/bash
    set -u
    nginx -c /work/nginx.conf -g 'daemon off;' &
    sleep 3
    pss=0
    for p in /proc/[0-9]*; do
      [ -r "$p/cmdline" ] || continue
      if tr '\\0' ' ' < "$p/cmdline" 2>/dev/null | grep -q '^nginx:'; then
        v=$(awk '/^Pss:/{s+=$2} END{print s+0}' "$p/smaps_rollup" 2>/dev/null)
        pss=$((pss + v))
      fi
    done
    echo "$pss"
    kill %1 2>/dev/null || true
    wait 2>/dev/null || true
    ''')


def docker_ready():
    if shutil.which('docker') is None:
        return False
    return subprocess.run(['docker', 'image', 'inspect', IMAGE],
                          stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                          check=False).returncode == 0


def nginx_config(root, count, mode):
    servers = []
    for index in range(count):
        port = 18090 + index
        if mode == 'http':
            servers.append(
                'server { listen %d; server_name s%d; root /tmp; '
                'location / { return 200 "ok"; } }' % (port, index))
        else:
            servers.append(
                'server { listen %d; server_name s%d; root /tmp; '
                'modsecurity on; '
                'modsecurity_rules_file /etc/nginx/modsecurity/main.conf; '
                'location / { return 200 "ok"; } }' % (port, index))
    head = [
        'include /etc/nginx/modules-enabled/*.conf;',
        'pid /tmp/nginx.pid;',
        'error_log /tmp/nginx-error.log;',
        'events { worker_connections 128; }',
        'http {',
        '    access_log off;',
    ]
    if mode == 'http':
        head.append('    modsecurity on;')
        head.append('    modsecurity_rules_file /etc/nginx/modsecurity/main.conf;')
    return '\n'.join(head + ['    ' + s for s in servers] + ['}', ''])


def measure(tmp_path, count, mode):
    work = tmp_path / ('%s-%d' % (mode, count))
    work.mkdir(parents=True)
    (work / 'nginx.conf').write_text(nginx_config(work, count, mode))
    (work / 'measure.sh').write_text(MEASURE)
    (work / 'exceptions.conf').write_text('')
    (work / 'panel-methods.conf').write_text('')
    (work / 'docker-apps.conf').write_text('')
    (work / 'site-modes.conf').write_text(waf.render_site_modes({}))
    mounts = [
        '-v', '%s:/work' % work,
        '-v', '%s:/etc/nginx/modsecurity/main.conf:ro'
        % (ROOT / 'ops' / 'waf' / 'modsecurity-main.conf'),
        '-v', '%s:/etc/nginx/modsecurity/global-before.conf:ro'
        % (ROOT / 'ops' / 'waf' / 'global-before.conf'),
        '-v', '%s:/etc/nginx/modsecurity/site-waf.conf:ro'
        % (ROOT / 'ops' / 'waf' / 'site-waf.conf'),
        '-v', '%s:/etc/nginx/modsecurity/exceptions.conf:ro'
        % (work / 'exceptions.conf'),
        '-v', '%s:/etc/nginx/modsecurity/panel-methods.conf:ro'
        % (work / 'panel-methods.conf'),
        '-v', '%s:/etc/nginx/modsecurity/docker-apps.conf:ro'
        % (work / 'docker-apps.conf'),
        '-v', '%s:/etc/nginx/modsecurity/site-modes.conf:ro'
        % (work / 'site-modes.conf'),
    ]
    result = subprocess.run(
        ['docker', 'run', '--rm', '--entrypoint', 'bash', *mounts, IMAGE,
         '/work/measure.sh'], capture_output=True, text=True, check=False,
        timeout=120)
    assert result.returncode == 0, result.stderr[-2000:]
    value = result.stdout.strip().splitlines()[-1]
    return int(value) / 1024.0  # MiB


@pytest.mark.skipif(not docker_ready(), reason='docker image not available')
def test_docker_pss_is_flat_for_http_level_rules(tmp_path):
    http = {count: measure(tmp_path, count, 'http') for count in (1, 2, 6)}
    vhost = {count: measure(tmp_path, count, 'vhost') for count in (1, 2, 6)}
    # Measured on this image: http 27.6/27.7/27.8 MiB; per-vhost 27.6/45.9/
    # 119.1 MiB. The http shape is flat within noise; the old shape grows
    # ~18-23 MiB per server block.
    assert http[6] - http[1] < 2, http
    assert vhost[6] - vhost[1] > 80, vhost
    assert http[6] < vhost[6] / 3, (http, vhost)
