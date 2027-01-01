#!/usr/bin/env bash
# Stop and remove the throwaway PostgreSQL 16 + MariaDB 11 containers.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT"

if ! docker compose version >/dev/null 2>&1; then
  echo "db-down: docker compose is required" >&2
  exit 1
fi

docker compose -f docker-compose.ci.yml down --remove-orphans --volumes
echo "db-down: stopped" >&2
