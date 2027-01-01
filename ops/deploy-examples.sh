#!/usr/bin/env bash
# Run as root on the development VM from the transferred repository bundle.
set -euo pipefail
set +x
cd "$(dirname "$0")/.."
[[ $(id -u) == 0 ]] || { echo 'Run with sudo.' >&2; exit 1; }
create_site() {
  local domain=$1 user=$2 kind=$3
  if [[ -e /etc/nginx/sites-enabled/$domain.conf ]]; then
    python3 ops/check-demo-site.py "$domain" "$user" "$kind"
    return
  fi
  [[ ! -e /home/$user && ! -L /home/$user ]] || { echo "Refusing pre-existing site user home" >&2; exit 1; }
  if getent passwd "$user" >/dev/null; then echo "Refusing pre-existing site account" >&2; exit 1; fi
  local site_password
  site_password=$(openssl rand -hex 24)
  # CloudPanel requires this option. Only disposable generated site credentials
  # enter CLI arguments; no admin or SSH credential is accepted by this script.
  if [[ $kind == php ]]; then
    clpctl site:add:php --domainName="$domain" --phpVersion=8.3 --vhostTemplate=Generic --siteUser="$user" --siteUserPassword="$site_password"
  else
    clpctl site:add:reverse-proxy --domainName="$domain" --reverseProxyUrl=http://127.0.0.1:13001 --siteUser="$user" --siteUserPassword="$site_password"
  fi
  unset site_password
  passwd -l "$user"
}
create_site php.demo.test demophp php
python3 ops/check-demo-site.py php.demo.test demophp php
python3 - <<'SAFE_PHP'
import os, pwd, secrets
from pathlib import Path
account = pwd.getpwnam('demophp')
# Open each component without following symlinks, then replace via held dirfd.
fd = os.open('/', os.O_RDONLY | os.O_DIRECTORY)
for name in ['home', 'demophp', 'htdocs', 'php.demo.test']:
    following = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
    os.close(fd)
    fd = following
name = '.deploy-' + secrets.token_hex(12)
out = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o660, dir_fd=fd)
try:
    os.fchown(out, account.pw_uid, account.pw_gid)
    os.fchmod(out, 0o660)
    with os.fdopen(out, 'wb') as target:
        target.write(Path('examples/php/public/index.php').read_bytes())
    os.replace(name, 'index.php', src_dir_fd=fd, dst_dir_fd=fd)
finally:
    os.close(fd)
SAFE_PHP
pool=/etc/php/8.3/fpm/pool.d/php.demo.test.conf
python3 - "$pool" <<'POOL'
from pathlib import Path
import re, sys
p = Path(sys.argv[1])
s = p.read_text()
s = re.sub(r'^\s*pm.max_children\s*=.*$', 'pm.max_children = 2', s, flags=re.M)
s = re.sub(r'^\s*php_admin_value\[memory_limit\]\s*=.*\n?', '', s, flags=re.M)
p.write_text(s.rstrip() + '\nphp_admin_value[memory_limit] = 64M\n')
POOL
php8.3 -l /home/demophp/htdocs/php.demo.test/index.php
php-fpm8.3 -t
systemctl reload php8.3-fpm
create_site node.demo.test demonode proxy
install -d -m 755 /opt/cloudpanel-examples/node
install -m 644 examples/node/server.mjs examples/node/compose.yaml /opt/cloudpanel-examples/node/
cd /opt/cloudpanel-examples/node
docker compose config --quiet
docker compose up -d --wait
docker compose exec -T app node --check server.mjs
nginx -t
