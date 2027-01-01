#!/usr/bin/env bash
# Idempotent post-issuance hardening for CloudPanel site TLS private keys.
# CloudPanel's `clpctl site:add:*` creates a self-signed key with the caller's
# umask; nginx runs as root, so root 0600 is sufficient and removes world read.
set -euo pipefail
DIR=${CLOUDPANEL_SSL_DIR:-/etc/nginx/ssl-certificates}
[[ -d $DIR ]] || exit 0
# Only regular files ending in .key; never follow symlinks and never touch a
# CA private key if one is ever placed in this directory.
find -P "$DIR" -maxdepth 1 -type f ! -type l -name '*.key' ! -name 'ca.key' -exec chmod 0600 {} +
