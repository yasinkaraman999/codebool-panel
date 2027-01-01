#!/bin/bash
# Disable the unused CloudPanel Varnish front end.
#
# The measured state: varnishd listens on :6081 with 0 client requests, 0 cache
# hits and 0 objects; no nginx vhost proxies to :6081 (CloudPanel vhosts proxy
# straight to the internal nginx block on 127.0.0.1:8080). It only holds RAM.
#
# This script refuses to act when any nginx config references 6081, so a vhost
# that really uses Varnish is never silently bypassed.
#
# Reversible:
#     sudo systemctl enable --now varnish
#
# Usage:
#     sudo ops/disable-varnish.sh            # stop + disable (idempotent)
#     sudo ops/disable-varnish.sh --status   # report only
#     sudo ops/disable-varnish.sh --dry-run  # show what would change
set -euo pipefail

NGINX_ROOT="${NGINX_ROOT:-/etc/nginx}"
SERVICE="varnish"
RESTORE="sudo systemctl enable --now ${SERVICE}"

mode="apply"
case "${1:-}" in
    ""|--apply) mode="apply" ;;
    --status) mode="status" ;;
    --dry-run) mode="dry-run" ;;
    *) echo "usage: $0 [--status|--dry-run]" >&2; exit 2 ;;
esac

if [[ "$(id -u)" -ne 0 && "$mode" != "status" ]]; then
    echo "run as root (sudo $0)" >&2
    exit 1
fi

references=""
if [[ -d "$NGINX_ROOT" ]]; then
    references="$(grep -RIn --include='*.conf' --include='*.inc' '6081' "$NGINX_ROOT" 2>/dev/null || true)"
fi
if [[ -n "$references" ]]; then
    echo "refusing: nginx still references varnish port 6081:" >&2
    printf '%s\n' "$references" >&2
    exit 3
fi

active="no"
enabled="no"
systemctl is-active --quiet "$SERVICE" 2>/dev/null && active="yes" || true
systemctl is-enabled --quiet "$SERVICE" 2>/dev/null && enabled="yes" || true

if [[ "$mode" == "status" ]]; then
    echo "service=$SERVICE active=$active enabled=$enabled"
    echo "restore=$RESTORE"
    exit 0
fi

if [[ "$active" == "no" && "$enabled" == "no" ]]; then
    echo "already disabled (active=no enabled=no); nothing to do"
    exit 0
fi

if [[ "$mode" == "dry-run" ]]; then
    echo "would run: systemctl stop $SERVICE"
    echo "would run: systemctl disable $SERVICE"
    echo "restore with: $RESTORE"
    exit 0
fi

# Snapshot the unit state so the change is auditable and reversible.
state_dir="/var/lib/cloudpanel-varnish"
install -d -m 0750 "$state_dir"
{
    echo "timestamp=$(date -Is)"
    echo "active=$active"
    echo "enabled=$enabled"
    echo "restore=$RESTORE"
} > "$state_dir/last-disable.txt"

if [[ "$active" == "yes" ]]; then
    systemctl stop "$SERVICE"
fi
if [[ "$enabled" == "yes" ]]; then
    systemctl disable "$SERVICE"
fi

systemctl is-active --quiet "$SERVICE" && { echo "stop failed" >&2; exit 1; } || true
if systemctl is-enabled --quiet "$SERVICE" 2>/dev/null; then
    echo "disable failed" >&2
    exit 1
fi

echo "varnish stopped and disabled"
echo "restore with: $RESTORE"
