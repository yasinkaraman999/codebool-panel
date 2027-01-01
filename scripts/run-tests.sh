#!/usr/bin/env bash
# Run the whole Python suite (root tests + control-api tests).
# DB-backed tests skip unless CONTROL_TEST_DATABASE_URL is set.
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
cd "$ROOT"

if [[ -n "${CLOUDPANEL_PYTHON:-}" ]]; then
  PY=$CLOUDPANEL_PYTHON
elif [[ -x services/control-api/.venv/bin/python ]]; then
  PY=services/control-api/.venv/bin/python
elif [[ -x .venv/bin/python ]]; then
  PY=.venv/bin/python
else
  PY=python3
fi

if ! "$PY" -m pytest --version >/dev/null 2>&1; then
  echo "run-tests: pytest missing for '$PY'; install services/control-api/requirements-test.txt" >&2
  exit 1
fi
# backup_helper imports cryptography; a test-only venv that skipped it fails 12
# tests with a misleading import error. Fail fast with the fix instead.
if ! "$PY" -c 'import cryptography' >/dev/null 2>&1; then
  echo "run-tests: '$PY' cannot import cryptography; install services/control-api/requirements-test.txt or set CLOUDPANEL_PYTHON=services/control-api/.venv/bin/python (canonical 3.12)" >&2
  exit 1
fi

export PYTHONDONTWRITEBYTECODE=1
if [[ -n "${CONTROL_TEST_DATABASE_URL:-}" ]]; then
  echo "run-tests: DB tests enabled (CONTROL_TEST_DATABASE_URL is set)" >&2
else
  echo "run-tests: CONTROL_TEST_DATABASE_URL unset; DB-backed tests will skip" >&2
fi

exec "$PY" -m pytest tests services/control-api/tests -p no:cacheprovider "$@"
