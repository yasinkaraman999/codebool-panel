#!/bin/bash
# CloudPanel WAF — nginx cgroup memory guard.
#
# The ModSecurity CRS is compiled once per nginx instance, but every reload
# keeps the previous generation alive in the old workers until they exit. A
# reload therefore costs roughly one generation (~37 MB measured on this VM)
# and a busy day of deploys can grow the nginx cgroup without bound.
#
# This check is read-only by default: it prints the current/peak cgroup value
# and logs a warning above the threshold. `--restart` explicitly reclaims the
# leaked generations with a gated restart. `--strict` exits non-zero so a
# supervisor can page; the systemd timer deliberately does not use it.
set -u

UNIT="${WAF_NGINX_UNIT:-nginx.service}"
LIMIT_MB="${WAF_NGINX_MEM_LIMIT_MB:-600}"
STATE_DIR="${WAF_STATE_DIR:-/var/lib/cloudpanel-waf}"
ALERT_FILE="$STATE_DIR/memory-alert"
MODE="check"

for arg in "$@"; do
    case "$arg" in
        --json) MODE="json" ;;
        --quiet) MODE="quiet" ;;
        --restart) MODE="restart" ;;
        --strict) MODE="strict" ;;
        -h|--help)
            printf 'usage: %s [--json|--quiet|--restart|--strict]\n' "$0"
            printf 'threshold: WAF_NGINX_MEM_LIMIT_MB=%s unit: %s\n' "$LIMIT_MB" "$UNIT"
            exit 0 ;;
        *) printf 'unknown argument: %s\n' "$arg" >&2; exit 2 ;;
    esac
done

cgroup_file() {
    for path in \
        "/sys/fs/cgroup/system.slice/$UNIT/memory.current" \
        "/sys/fs/cgroup/memory/system.slice/$UNIT/memory.current" \
        "/sys/fs/cgroup/memory/$UNIT/memory.current"; do
        [ -r "$path" ] && { printf '%s' "$path"; return 0; }
    done
    return 1
}

CURRENT_FILE=$(cgroup_file) || {
    printf 'nginx cgroup not found for %s\n' "$UNIT" >&2
    exit 3
}
PEAK_FILE="${CURRENT_FILE/memory.current/memory.peak}"

current_bytes=$(cat "$CURRENT_FILE" 2>/dev/null || echo 0)
peak_bytes=$(cat "$PEAK_FILE" 2>/dev/null || echo 0)
current_mb=$((current_bytes / 1048576))
peak_mb=$((peak_bytes / 1048576))
over=0
[ "$current_mb" -gt "$LIMIT_MB" ] && over=1

case "$MODE" in
    json)
        printf '{"unit":"%s","current_mb":%d,"peak_mb":%d,"limit_mb":%d,"over":%s}\n' \
            "$UNIT" "$current_mb" "$peak_mb" "$LIMIT_MB" \
            "$([ "$over" -eq 1 ] && echo true || echo false)"
        ;;
    quiet)
        ;;
    *)
        printf '%s current=%dMB peak=%dMB limit=%dMB\n' \
            "$UNIT" "$current_mb" "$peak_mb" "$LIMIT_MB"
        ;;
esac

if [ "$over" -eq 1 ]; then
    install -d -m 0750 "$STATE_DIR" 2>/dev/null || true
    printf 'unit=%s current_mb=%d limit_mb=%d\n' \
        "$UNIT" "$current_mb" "$LIMIT_MB" > "$ALERT_FILE" 2>/dev/null || true
    logger -t cloudpanel-waf -p daemon.warning \
        "nginx cgroup ${current_mb}MB exceeds ${LIMIT_MB}MB; reloads leak ~37MB per generation, run: $0 --restart" \
        2>/dev/null || true
else
    rm -f "$ALERT_FILE" 2>/dev/null || true
fi

if [ "$MODE" = "restart" ] && [ "$over" -eq 1 ]; then
    if ! /usr/sbin/nginx -t >/dev/null 2>&1; then
        printf 'refusing to restart: nginx -t failed\n' >&2
        exit 4
    fi
    printf 'restarting %s to reclaim %dMB (peak %dMB)\n' \
        "$UNIT" "$current_mb" "$peak_mb"
    /usr/bin/systemctl restart "$UNIT" || exit 5
    sleep 2
    after=$(( $(cat "$CURRENT_FILE" 2>/dev/null || echo 0) / 1048576 ))
    printf 'after restart: %dMB\n' "$after"
fi

if [ "$MODE" = "strict" ] && [ "$over" -eq 1 ]; then
    exit 1
fi
exit 0
