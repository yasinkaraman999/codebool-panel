#!/usr/bin/env bash
# Full test suite on a panel host (as root), including the PostgreSQL tests.
#   bash scripts/run-server-tests.sh [pytest args]
# Runs as the postgres user against a freshly created throwaway database.
# The source copy and TMPDIR live under postgres's own 0755/0700 home: the
# root helpers refuse group/world-writable ancestry (/tmp, /var/tmp), which
# would fail their tests for the wrong reason.
set -euo pipefail
# Helpers refuse group-writable files; the host shell umask may be 0002.
umask 022
SRC=$(cd "$(dirname "$0")/.." && pwd)
BASE=/var/lib/postgresql/katman-test
VENV=/var/tmp/katman-test-venv
DB=cloudpanel_control_test
LOG=/root/katman-test.log
[ "$(id -u)" = 0 ] || { echo "root olarak çalıştırın" >&2; exit 2; }
# Reinstall when the requirement files change, so a new runtime dependency
# (e.g. fpdf2) reaches the long-lived test venv.
REQ_SUM=$(cat "$SRC/services/control-api/requirements.txt" "$SRC/services/control-api/requirements-test.txt" | sha256sum | cut -d' ' -f1)
"$VENV/bin/python" -m pip --version >/dev/null 2>&1 || { rm -rf "$VENV"; python3 -m venv "$VENV"; }
if [ "$(cat "$VENV/.req-sum" 2>/dev/null)" != "$REQ_SUM" ]; then
  "$VENV/bin/python" -m pip install -q -r "$SRC/services/control-api/requirements.txt" -r "$SRC/services/control-api/requirements-test.txt"
  echo "$REQ_SUM" > "$VENV/.req-sum"
fi
rm -rf "$BASE"
install -d -m 0755 -o postgres -g postgres "$BASE"
install -d -m 0700 -o postgres -g postgres "$BASE/tmp"
cp -a "$SRC" "$BASE/src"
rm -rf "$BASE/src/.git"
chown -R postgres:postgres "$BASE/src"
sudo -u postgres dropdb --if-exists "$DB"
sudo -u postgres createdb "$DB"
set +e
# Arguments replace the default test paths (e.g. one file or a -k filter).
[ $# -gt 0 ] || set -- tests services/control-api/tests
# sudo's PAM session (pam_umask usergroups) resets umask to 0002: set it inside.
(cd "$BASE/src" && sudo -u postgres env PYTHONDONTWRITEBYTECODE=1 TMPDIR="$BASE/tmp" \
  CONTROL_TEST_DATABASE_URL="dbname=$DB user=postgres host=/var/run/postgresql" \
  sh -c 'umask 022; exec "$0" -m pytest -q -p no:cacheprovider "$@"' "$VENV/bin/python" "$@") > "$LOG" 2>&1
status=$?
set -e
echo "TESTS_EXIT=$status" >> "$LOG"
grep -E '^(FAILED|ERROR)' "$LOG" | cut -c1-200 || true
tail -2 "$LOG"
exit $status
