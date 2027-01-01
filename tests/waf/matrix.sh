#!/usr/bin/env bash
# End-to-end WAF matrix inside the Docker fixture. Exits non-zero on any
# unexpected status so the container run is the acceptance signal.
set -uo pipefail
set +x

BASE=http://127.0.0.1:8080
HOST_HEADER='Host: test.test'
FAILS=0
TOTAL=0

expect() {
  local want=$1 label=$2
  shift 2
  local got
  got=$(curl -s -o /dev/null -w '%{http_code}' -H "$HOST_HEADER" "$@" || echo 000)
  TOTAL=$((TOTAL + 1))
  printf '%-48s %s (want %s)\n' "$label" "$got" "$want"
  if [[ $got != "$want" ]]; then
    FAILS=$((FAILS + 1))
  fi
}

reload() {
  nginx -t >/dev/null || { echo 'nginx -t failed'; exit 1; }
  nginx -s reload
  sleep 0.7
}

audit_blocks() { local n; n=$(grep -c '^---.*-A--' /var/log/nginx/modsec-audit.log 2>/dev/null); echo "${n:-0}"; }
rss_kb() { ps -o rss= -C nginx 2>/dev/null | awk '{s+=$1} END {print s+0}'; }

printf '<?php system($_GET["c"]); ?>\n' >/tmp/webshell.php
head -c 2097152 /dev/zero | tr '\0' 'a' >/tmp/big2.bin
head -c 14000000 /dev/zero | tr '\0' 'a' >/tmp/big13.bin
python3 - <<'PY'
import json
open('/tmp/payload64.json', 'w').write(json.dumps({'q': 'a' * 65000}))
PY

nginx -t
nginx
sleep 1
BASELINE_RSS=$(rss_kb)
printf 'nginx RSS after CRS load: %s KiB\n' "$BASELINE_RSS"

echo
echo '== DetectionOnly (global): payloads pass, audit records them =='
BEFORE=$(audit_blocks)
expect 200 'SQLi query'                 "$BASE/?id=1%27+OR+%271%27%3D%271"
expect 200 'XSS query'                  "$BASE/?q=%3Cscript%3Ealert(1)%3C/script%3E"
expect 200 'path traversal'             "$BASE/?file=../../etc/passwd"
expect 200 'RCE shell expression'       "$BASE/?x=%24%28id%29"
expect 200 'webshell upload'            -F 'file=@/tmp/webshell.php;filename=x.php' "$BASE/upload"
expect 200 'scanner user agent'         -A 'nikto/2.5' "$BASE/"
expect 200 'benign GET'                 "$BASE/"
expect 200 'benign form POST'           -d 'name=hello&message=world' "$BASE/api"
expect 200 'benign JSON POST'           -H 'Content-Type: application/json' \
  -d '{"query":"{ user(id:1){ name } }"}' "$BASE/api"
expect 200 '64 KiB JSON body'           -H 'Content-Type: application/json' \
  --data-binary @/tmp/payload64.json "$BASE/api"
expect 200 '2 MiB multipart body'       -F 'file=@/tmp/big2.bin;filename=big.bin' "$BASE/upload"
expect 200 '14 MB multipart body (detection)' -F 'file=@/tmp/big13.bin;filename=big13.bin' "$BASE/upload"
AFTER=$(audit_blocks)
printf 'audit blocks: %s -> %s\n' "$BEFORE" "$AFTER"
TOTAL=$((TOTAL + 1))
if (( AFTER <= BEFORE )); then
  echo 'FAIL: DetectionOnly did not write audit events'
  FAILS=$((FAILS + 1))
fi

echo
echo '== Active (global): attack matrix is blocked, benign matrix passes =='
/usr/local/sbin/cloudpanel-waf-nginx set-mode --global active --no-reload
reload
expect 403 'SQLi query'                 "$BASE/?id=1%27+OR+%271%27%3D%271"
expect 403 'XSS query'                  "$BASE/?q=%3Cscript%3Ealert(1)%3C/script%3E"
expect 403 'path traversal'             "$BASE/?file=../../etc/passwd"
expect 403 'RCE shell expression'       "$BASE/?x=%24%28id%29"
expect 403 'webshell upload'            -F 'file=@/tmp/webshell.php;filename=x.php' "$BASE/upload"
expect 403 'scanner user agent'         -A 'nikto/2.5' "$BASE/"
expect 200 'benign GET'                 "$BASE/"
expect 200 'benign form POST'           -d 'name=hello&message=world' "$BASE/api"
expect 200 'benign JSON POST'           -H 'Content-Type: application/json' \
  -d '{"query":"{ user(id:1){ name } }"}' "$BASE/api"
expect 200 '64 KiB JSON body'           -H 'Content-Type: application/json' \
  --data-binary @/tmp/payload64.json "$BASE/api"
expect 200 '2 MiB multipart body'       -F 'file=@/tmp/big2.bin;filename=big.bin' "$BASE/upload"
expect 403 '14 MB multipart body (limit)' -F 'file=@/tmp/big13.bin;filename=big13.bin' "$BASE/upload"
expect 200 'health exclusion with SQLi' "$BASE/health?id=1%27+OR+%271%27%3D%271"
expect 200 'wake exclusion with SQLi'   "$BASE/_katman_wake?id=1%27+OR+%271%27%3D%271"
expect 200 'ACME exclusion'             "$BASE/.well-known/acme-challenge/token?x=%3Cscript%3E"

echo
echo '== Per-site active while the global engine stays in detection =='
/usr/local/sbin/cloudpanel-waf-nginx set-mode --global detection --no-reload
/usr/local/sbin/cloudpanel-waf-nginx set-mode --domain test.test --mode active --no-reload
reload
expect 403 'per-site: SQLi query'       "$BASE/?id=1%27+OR+%271%27%3D%271"
expect 200 'per-site: benign GET'       "$BASE/"
/usr/local/sbin/cloudpanel-waf-nginx set-mode --domain test.test --mode detection --no-reload
reload
expect 200 'per-site reset: SQLi passes' "$BASE/?id=1%27+OR+%271%27%3D%271"

echo
echo '== Audit evidence =='
for rule in 942100 941100 930110 932130 933110 913100; do
  count=$(grep -c "id \"$rule\"" /var/log/nginx/modsec-audit.log 2>/dev/null || true)
  printf 'rule %s: %s match(es)\n' "$rule" "$count"
  TOTAL=$((TOTAL + 1))
  if [[ ${count:-0} -lt 1 ]]; then
    echo "FAIL: rule $rule absent from the audit log"
    FAILS=$((FAILS + 1))
  fi
done
printf 'audit log lines: %s\n' "$(wc -l </var/log/nginx/modsec-audit.log)"

echo
echo '== Status JSON =='
STATUS=$(/usr/local/sbin/cloudpanel-waf-nginx status --json --events)
printf '%s\n' "$STATUS"
TOTAL=$((TOTAL + 1))
if ! printf '%s' "$STATUS" | grep -q '"crs_version": "4.30.0"'; then
  echo 'FAIL: status did not report CRS 4.30.0'
  FAILS=$((FAILS + 1))
fi
TOTAL=$((TOTAL + 1))
if ! printf '%s' "$STATUS" | grep -q '"loaded": true'; then
  echo 'FAIL: status did not report a loaded module'
  FAILS=$((FAILS + 1))
fi
TOTAL=$((TOTAL + 1))
if printf '%s' "$STATUS" | grep -q '"events": \[\]'; then
  echo 'FAIL: status parsed no audit events'
  FAILS=$((FAILS + 1))
fi

sleep 2
echo
printf 'RSS: %s KiB total (nginx master + workers; shared pages counted twice)\n' "$(rss_kb)"
printf 'Module baseline RSS: %s KiB\n' "$BASELINE_RSS"
printf 'cgroup memory.current: %s bytes\n' "$(cat /sys/fs/cgroup/memory.current 2>/dev/null || echo n/a)"
ps -o pid,rss,comm -C nginx 2>/dev/null || true
printf 'MemAvailable: %s\n' "$(awk '/^MemAvailable:/{print $2" KiB"}' /proc/meminfo)"

echo
printf 'RESULT: %s checks, %s failed\n' "$TOTAL" "$FAILS"
if (( FAILS > 0 )); then
  exit 1
fi
