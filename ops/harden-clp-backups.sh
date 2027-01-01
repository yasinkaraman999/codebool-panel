#!/bin/bash
# Keep CloudPanel's own snapshot tree (/home/clp/backups) owner-only.
#
# CloudPanel's GUI creates those snapshots itself (04:15 UTC, cron.d/clp) with
# 775/770 modes and world-readable files that include site .env files. The
# tree is excluded from the encrypted chain (698 MB, same LUN), so the modes
# are the protection: directories 0700, files 0600, owner clp:clp. Contents are
# never touched; only the mode/owner metadata changes.
#
# Env: CLP_BACKUPS_DIR (default /home/clp/backups), CLP_BACKUPS_OWNER
# (default clp:clp; empty skips the chown, used by the tests).
set -u
ROOT="${CLP_BACKUPS_DIR:-/home/clp/backups}"
OWNER="${CLP_BACKUPS_OWNER-clp:clp}"

[ -d "$ROOT" ] || exit 0

if [ -n "$OWNER" ] && [ "$(id -u)" = 0 ]; then
    chown -R "$OWNER" "$ROOT" || exit 1
fi

dirs=0
files=0
while IFS= read -r -d '' path; do
    chmod 700 "$path" || exit 1
    dirs=$((dirs + 1))
done < <(find "$ROOT" -type d -print0)
while IFS= read -r -d '' path; do
    chmod 600 "$path" || exit 1
    files=$((files + 1))
done < <(find "$ROOT" -type f -print0)

printf '{"status": "ok", "root": "%s", "dirs": %d, "files": %d, "dir_mode": "0700", "file_mode": "0600"}\n' \
    "$ROOT" "$dirs" "$files"
