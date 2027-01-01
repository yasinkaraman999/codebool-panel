#!/usr/bin/env bash
# DB tests on a panel host (as root), three at a time:
#   bash scripts/run-db-tests.sh services/control-api/tests/test_x.py [more files]
# They get a throwaway PostgreSQL of their own (own data folder and socket).
# Never run tests in parallel against the panel's PostgreSQL: dropping schemas
# exhausts its lock table and the live panel gets errors (2026-12-25).
# Needs the test venv that run-server-tests.sh makes.
umask 022
SRC=$(cd "$(dirname "$0")/.." && pwd)
B=/var/lib/postgresql/katman-shard; V=/var/tmp/katman-test-venv/bin/python; N=3; P=/usr/lib/postgresql/16/bin
[ -e $B/pg/postmaster.pid ] && { echo "zaten çalışıyor"; exit 1; }
rm -rf /var/lib/postgresql/katman-shard
install -d -m 0755 -o postgres -g postgres "$B"; cp -a "$SRC" "$B/src"; rm -rf "$B/src/.git"; chown -R postgres:postgres "$B/src"
install -d -m 0700 -o postgres -g postgres "$B/sock"; cd "$B"
sudo -u postgres $P/initdb -D "$B/pg" -E UTF8 --locale=C.UTF-8 -A trust >/dev/null
sudo -u postgres $P/pg_ctl -D "$B/pg" -w -l "$B/pg.log" -o "-c listen_addresses='' -c unix_socket_directories=$B/sock -c port=5499 -c fsync=off -c synchronous_commit=off -c full_page_writes=off -c shared_buffers=64MB -c max_connections=100 -c max_locks_per_transaction=1024" start >/dev/null
sudo -u postgres createuser -h "$B/sock" -p 5499 controlapi
trap 'sudo -u postgres $P/pg_ctl -D "$B/pg" -m immediate stop >/dev/null; rm -rf /var/lib/postgresql/katman-shard' EXIT
i=0; for f in "$@"; do S[$((i%N))]="${S[$((i%N))]} $f"; i=$((i+1)); done
cd "$B/src"
for k in 0 1 2; do [ -n "${S[$k]}" ] || continue
 ( install -d -m 0700 -o postgres -g postgres "$B/tmp$k"; DB=katman_shard${k}_test
   sudo -u postgres createdb -h "$B/sock" -p 5499 $DB
   sudo -u postgres env PYTHONDONTWRITEBYTECODE=1 TMPDIR="$B/tmp$k" CONTROL_TEST_DATABASE_URL="dbname=$DB user=postgres host=$B/sock port=5499" \
     sh -c 'umask 022; exec nice "$0" -m pytest -q --tb=short -p no:cacheprovider "$@"' $V ${S[$k]} > /root/katman-shard$k.log 2>&1 ) &
done; wait $(jobs -p)
for k in 0 1 2; do [ -n "${S[$k]}" ] && { grep -E '^(FAILED|ERROR|E  )' /root/katman-shard$k.log | cut -c1-260 | sort | uniq -c | head -40; tail -1 /root/katman-shard$k.log; }; done
