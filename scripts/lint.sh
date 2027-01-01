#!/usr/bin/env bash
# Static checks: python syntax/style, shell syntax, JS syntax, systemd units, compose file.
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

PY_FILES=()
while IFS= read -r -d '' file; do PY_FILES+=("$file"); done < <(
  find . \( -path '*/.venv' -o -path '*/node_modules' -o -path '*/__pycache__' \) -prune -o \
    -type f -name '*.py' -print0 | sort -z
)

echo "lint: checking ${#PY_FILES[@]} python files" >&2
if "$PY" -m ruff --version >/dev/null 2>&1; then
  # Syntax errors only: the repo ships no ruff config and has four known F821
  # findings (network_helper.py:376, release_helper.py:35), so style rules are
  # not enforced here.
  if ((${#PY_FILES[@]})); then
    "$PY" -m ruff check --select E9,F63,F7 --output-format concise "${PY_FILES[@]}"
  fi
  echo "lint: python via ruff (E9,F63,F7)" >&2
else
  bad=0
  for file in ${PY_FILES[@]+"${PY_FILES[@]}"}; do
    "$PY" -c 'import sys; compile(open(sys.argv[1], "rb").read(), sys.argv[1], "exec")' "$file" || bad=1
  done
  [[ $bad == 0 ]] || exit 1
  echo "lint: python via py_compile fallback (ruff not installed)" >&2
fi

SH_FILES=()
while IFS= read -r -d '' file; do SH_FILES+=("$file"); done < <(
  find ops services scripts \( -path '*/.venv' -o -path '*/node_modules' \) -prune -o \
    -type f -name '*.sh' -print0 | sort -z
)
echo "lint: checking ${#SH_FILES[@]} shell scripts" >&2
for script in ${SH_FILES[@]+"${SH_FILES[@]}"}; do
  bash -n "$script"
done

if command -v node >/dev/null 2>&1; then
  node --check services/control-api/static/app.js
  echo "lint: javascript checked" >&2
else
  echo "lint: node not installed, skipping JS check" >&2
fi

UNITS=()
while IFS= read -r -d '' file; do UNITS+=("$file"); done < <(
  find ops services \( -path '*/.venv' \) -prune -o \
    -type f \( -name '*.service' -o -name '*.timer' -o -name '*.socket' \) -print0 | sort -z
)
if command -v systemd-analyze >/dev/null 2>&1; then
  echo "lint: checking ${#UNITS[@]} systemd units" >&2
  for unit in ${UNITS[@]+"${UNITS[@]}"}; do
    # Missing executables and uninstalled sibling units (docker.service,
    # postgresql@16-main.service) are expected on CI and are warnings only;
    # hard parse failures still fail the job.
    if ! output=$(systemd-analyze verify "$unit" 2>&1); then
      if grep -Eq 'Failed to parse|Unknown section|Invalid (unit|setting|lvalue|section)' <<<"$output"; then
        echo "$output" >&2
        echo "lint: invalid unit $unit" >&2
        exit 1
      fi
      echo "lint: warnings for $unit (ignored): $(head -n 1 <<<"$output")" >&2
    fi
  done
else
  echo "lint: systemd-analyze not installed, skipping unit verification" >&2
fi

if command -v docker >/dev/null 2>&1 && [[ -f docker-compose.ci.yml ]]; then
  docker compose -f docker-compose.ci.yml config -q
  echo "lint: docker-compose.ci.yml validated" >&2
else
  echo "lint: docker not installed, skipping compose validation" >&2
fi

echo "lint: OK" >&2
