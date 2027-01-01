#!/usr/bin/env bash
# Install the pinned WP-CLI phar used by /usr/local/sbin/cloudpanel-wp.
#
# The helper never downloads at request time: this script is the only network
# step, run once by an administrator. The digest is pinned in wp-cli.pin.json
# and re-verified by the helper before every execution.
#
# Offline alternative: copy a reviewed WP-CLI 2.12.0 phar into place (the
# distribution /usr/bin/wp is already the same build on this image) and confirm
# `sha256sum` matches the pin before installing it.
set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
PIN_FILE=${PIN_FILE:-"$SCRIPT_DIR/wp-cli.pin.json"}
BASE_DIR=${BASE_DIR:-/usr/local/share/cloudpanel-wp}

[[ $EUID -eq 0 ]] || { echo "run as root" >&2; exit 1; }
[[ -r "$PIN_FILE" ]] || { echo "pin file not found: $PIN_FILE" >&2; exit 1; }

read_pin() {
  python3 - "$PIN_FILE" "$1" <<'PY'
import json
import sys
value = json.load(open(sys.argv[1], encoding='utf-8'))[sys.argv[2]]
if not isinstance(value, str) or not value:
    raise SystemExit('pin field is empty')
print(value)
PY
}

version=$(read_pin version)
sha=$(read_pin sha256)
url=$(read_pin source)
dest="$BASE_DIR/wp-cli-$version.phar"

install -d -o root -g root -m 0755 "$BASE_DIR"
tmp=$(mktemp "$BASE_DIR/.wp-cli.XXXXXX")
trap 'rm -f "$tmp"' EXIT

curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \
     --output "$tmp" "$url"
printf '%s  %s\n' "$sha" "$tmp" | sha256sum --check --status -
install -o root -g root -m 0644 "$tmp" "$dest"
chmod 0644 "$dest"
rm -f "$tmp"
trap - EXIT

# A stable symlink keeps the helper path constant across pin bumps.
ln -sfn "wp-cli-$version.phar" "$BASE_DIR/wp-cli.phar"
printf 'installed %s (%s)\n' "$dest" "$sha"
