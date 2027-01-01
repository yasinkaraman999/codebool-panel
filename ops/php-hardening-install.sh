#!/usr/bin/env bash
# Host-side M1 PHP integration. Idempotent; run after the helper modules are
# installed and migration 014 is applied. It owns the shared master include
# list, the pinned Composer wrapper, the reconcile timer and MariaDB tuning.
set -euo pipefail
[[ $(id -u) == 0 ]] || { echo 'Run with sudo' >&2; exit 1; }
SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd -P)

PHP_FPM_CONF=/etc/php/8.3/fpm/php-fpm.conf
MASTER_DIR=/etc/php/8.3/fpm/sites
POOL_DIR=/etc/php/8.3/fpm/pool.d
HELPER=/usr/local/sbin/cloudpanel-php-hardening
ADMIN_CNF=/etc/cloudpanel-control/mariadb-admin.cnf

install -d -o root -g root -m 755 "$MASTER_DIR"

render_shared_master() {
  python3 - "$PHP_FPM_CONF" "$POOL_DIR" "$MASTER_DIR" <<'PY'
import glob, os, sys
conf, pool_dir, master_dir = sys.argv[1:4]
managed = set()
for master in glob.glob(os.path.join(master_dir, '*.conf')):
    try:
        for line in open(master, encoding='utf-8'):
            if line.startswith('include = ') and '/pool.d/' in line:
                managed.add(os.path.basename(line.split('=', 1)[1].strip()))
    except OSError:
        continue
pools = [path for path in sorted(glob.glob(os.path.join(pool_dir, '*.conf')))
         if os.path.basename(path) not in managed]
lines = ['[global]', 'error_log = /var/log/php8.3-fpm.log']
# global.conf carries the shared [global] directives and must stay first.
pools.sort(key=lambda p: (os.path.basename(p) != 'global.conf', p))
lines += ['include=' + path for path in pools]
text = '\n'.join(lines) + '\n'
current = open(conf, encoding='utf-8').read() if os.path.exists(conf) else ''
if current != text:
    temp = conf + '.tmp-hardening'
    with open(temp, 'w', encoding='utf-8') as handle:
        handle.write(text)
        handle.flush()
        os.fsync(handle.fileno())
    os.chmod(temp, 0o644)
    os.replace(temp, conf)
    print('shared master updated: %d pool(s)' % len(pools))
PY
}

render_shared_master

# Reconcile orphaned units first, then migrate every existing managed PHP site
# to its private master. A failure aborts the deploy before the API restarts.
"$HELPER" reconcile >/dev/null
if [[ -f $ADMIN_CNF ]]; then
  sites=$(runuser -u postgres -- psql -X -A -t -d cloudpanel_control -c \
    "SELECT id FROM sites WHERE kind='php' AND id ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' AND state IN ('ready','provisioning')" 2>/dev/null || true)
  while IFS= read -r site; do
    [[ -n $site ]] || continue
    domain=$(runuser -u postgres -- psql -X -A -t -d cloudpanel_control -c \
      "SELECT domain FROM sites WHERE id='$site'" 2>/dev/null | head -n1)
    [[ -n $domain && -f $POOL_DIR/$domain.conf && -f /etc/nginx/sites-enabled/$domain.conf ]] || continue
    if ! "$HELPER" apply "$site" >/dev/null; then
      echo "php-hardening-install: apply failed for $site" >&2
      exit 1
    fi
  done <<<"$sites"
fi
render_shared_master

/usr/sbin/php-fpm8.3 -t
/usr/bin/systemctl reload php8.3-fpm

# --- pinned Composer -------------------------------------------------------
PIN_FILE=$SCRIPT_DIR/composer/composer.sha256
[[ -f $PIN_FILE ]] || PIN_FILE=/usr/local/lib/cloudpanel/composer.sha256
[[ -f $PIN_FILE ]] || { echo 'Missing composer sha256 pin' >&2; exit 1; }
PIN=$(awk 'NR==1 {print $1}' "$PIN_FILE")
[[ $PIN =~ ^[0-9a-f]{64}$ ]] || { echo 'Invalid composer sha256 pin' >&2; exit 1; }
LIB=/usr/local/lib/cloudpanel
install -d -o root -g root -m 755 "$LIB"
PHAR=$LIB/composer.phar
hash_of() { sha256sum -- "$1" | awk '{print $1}'; }

if [[ ! -f $PHAR ]] || [[ $(hash_of "$PHAR") != "$PIN" ]]; then
  if [[ -f /usr/local/bin/composer ]] && [[ $(hash_of /usr/local/bin/composer 2>/dev/null || true) == "$PIN" ]]; then
    install -o root -g root -m 0644 /usr/local/bin/composer "$PHAR"
  else
    tmp=$(mktemp)
    trap 'rm -f "$tmp"' EXIT
    curl -fsSL --max-time 90 -o "$tmp" https://getcomposer.org/download/2.11.2/composer.phar
    [[ $(hash_of "$tmp") == "$PIN" ]] || { echo 'Composer phar sha256 mismatch' >&2; exit 1; }
    install -o root -g root -m 0644 "$tmp" "$PHAR"
  fi
fi
[[ $(hash_of "$PHAR") == "$PIN" ]] || { echo 'Composer phar pin mismatch' >&2; exit 1; }

cat > /usr/local/bin/composer <<'WRAPPER'
#!/bin/sh
# CloudPanel wrapper: pinned phar, scripts disabled for dependency installs
# unless the site opts in with CLOUDPANEL_COMPOSER_SCRIPTS=1.
set -eu
phar=/usr/local/lib/cloudpanel/composer.phar
command_name=
for arg in "$@"; do
  case "$arg" in
    -*) continue ;;
    *) command_name=$arg; break ;;
  esac
done
if [ "${CLOUDPANEL_COMPOSER_SCRIPTS:-0}" != "1" ]; then
  case "$command_name" in
    install|update|require|create-project)
      exec /usr/bin/php "$phar" --no-scripts "$@" ;;
  esac
fi
exec /usr/bin/php "$phar" "$@"
WRAPPER
chown root:root /usr/local/bin/composer
chmod 0755 /usr/local/bin/composer
# Root-run version probe: without this Composer asks "Continue as root?" on a
# fresh host and an unattended install hangs.
COMPOSER_ALLOW_SUPERUSER=1 /usr/bin/php "$PHAR" --version </dev/null >/dev/null

# --- non-interactive clpctl delete ----------------------------------------
install -o root -g root -m 755 "$SCRIPT_DIR/cloudpanel-clpctl" /usr/local/bin/clpctl

# --- reconcile timer -------------------------------------------------------
install -o root -g root -m 644 "$SCRIPT_DIR/systemd/cloudpanel-php-hardening-reconcile.service" \
  /etc/systemd/system/cloudpanel-php-hardening-reconcile.service
install -o root -g root -m 644 "$SCRIPT_DIR/systemd/cloudpanel-php-hardening-reconcile.timer" \
  /etc/systemd/system/cloudpanel-php-hardening-reconcile.timer
install -o root -g root -m 644 "$SCRIPT_DIR/systemd/cloudpanel-php-hardening-pool.path" \
  /etc/systemd/system/cloudpanel-php-hardening-pool.path
systemctl daemon-reload
systemctl enable --now cloudpanel-php-hardening-reconcile.timer >/dev/null
systemctl enable --now cloudpanel-php-hardening-pool.path >/dev/null

# --- MariaDB envelope ------------------------------------------------------
if [[ -f $SCRIPT_DIR/mariadb-tune.sh ]]; then
  bash "$SCRIPT_DIR/mariadb-tune.sh"
fi

/usr/sbin/nginx -t
echo 'php-hardening-install: ok'
