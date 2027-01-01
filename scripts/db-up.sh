#!/usr/bin/env bash
# Start the throwaway PostgreSQL 16 + MariaDB 11 pair used by DB-backed tests.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT"

if ! docker compose version >/dev/null 2>&1; then
  echo "db-up: docker compose is required" >&2
  exit 1
fi

docker compose -f docker-compose.ci.yml up -d --wait

cat >&2 <<'MSG'
db-up: ready
  CONTROL_TEST_DATABASE_URL=postgresql://postgres:postgres@127.0.0.1:55477/cloudpanel_control_test
  MARIADB: root/root (or cloudpanel/cloudpanel) on 127.0.0.1:53377/cloudpanel_ci
Stop with: ./scripts/db-down.sh
MSG
