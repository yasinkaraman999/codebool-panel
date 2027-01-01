#!/usr/bin/env bash
# MariaDB envelope for a 4 GB VM: 64 connections, 256 MiB buffer pool and 1 MiB
# per-session buffers. Idempotent; verifies with mariadb-admin ping and rolls the
# drop-in back if the server does not come back with the requested values.
set -euo pipefail
[[ $(id -u) == 0 ]] || { echo 'Run with sudo' >&2; exit 1; }

ADMIN=/etc/cloudpanel-control/mariadb-admin.cnf
DROPIN=/etc/mysql/mariadb.conf.d/110-cloudpanel-hardening.cnf
BACKUP=/var/backups/cloudpanel/mariadb
[[ -f $ADMIN ]] || { echo "Missing $ADMIN" >&2; exit 1; }
[[ $(stat -c '%a %u' "$ADMIN") == '600 0' ]] || { echo "$ADMIN must be 0600 root" >&2; exit 1; }
command -v mariadb >/dev/null || { echo 'mariadb client missing' >&2; exit 1; }
command -v mariadb-admin >/dev/null || { echo 'mariadb-admin missing' >&2; exit 1; }

desired() {
  mariadb --defaults-file="$ADMIN" -N -B -e \
    "SELECT @@max_connections,@@innodb_buffer_pool_size,@@performance_schema,@@read_buffer_size,@@sort_buffer_size,@@join_buffer_size,@@read_rnd_buffer_size"
}

target='64	268435456	0	1048576	1048576	1048576	1048576'
current=$(desired 2>/dev/null || true)
if [[ $current == "$target" && -f $DROPIN ]]; then
  echo 'mariadb-tune: already applied'
  exit 0
fi

mkdir -p "$BACKUP"
chmod 0700 "$BACKUP"
if [[ -f $DROPIN ]]; then
  cp -a "$DROPIN" "$BACKUP/110-cloudpanel-hardening.$(date -u +%Y%m%dT%H%M%SZ).cnf"
fi

mariadb-admin --defaults-file="$ADMIN" ping >/dev/null

cat > "$DROPIN" <<'CNF'
# CloudPanel M1: 4 GB host envelope. Loaded after 100-cloudpanel.cnf.
[mysqld]
max_connections = 64
innodb_buffer_pool_size = 256M
innodb_buffer_pool_instances = 1
performance_schema = OFF
read_buffer_size = 1M
read_rnd_buffer_size = 1M
sort_buffer_size = 1M
join_buffer_size = 1M
tmp_table_size = 32M
max_heap_table_size = 32M
CNF
chown root:root "$DROPIN"
chmod 0644 "$DROPIN"

rollback() {
  echo 'mariadb-tune: rollback' >&2
  rm -f "$DROPIN"
  systemctl restart mariadb.service || true
  for _ in $(seq 1 30); do
    mariadb-admin --defaults-file="$ADMIN" ping >/dev/null 2>&1 && return 0
    sleep 1
  done
  return 1
}

if ! systemctl restart mariadb.service; then
  rollback || true
  exit 1
fi
for _ in $(seq 1 30); do
  mariadb-admin --defaults-file="$ADMIN" ping >/dev/null 2>&1 && break
  sleep 1
done
if ! mariadb-admin --defaults-file="$ADMIN" ping >/dev/null 2>&1; then
  rollback || true
  exit 1
fi

actual=$(desired)
if [[ $actual != "$target" ]]; then
  echo "mariadb-tune: values not applied: $actual" >&2
  rollback || true
  exit 1
fi

# Prove an ordinary SQL round-trip and that the schema is still readable.
mariadb --defaults-file="$ADMIN" -N -B -e 'SELECT 1' | grep -qx 1
mariadb --defaults-file="$ADMIN" -N -B -e 'SELECT COUNT(*) FROM information_schema.schemata' >/dev/null
echo "mariadb-tune: applied ($actual)"
