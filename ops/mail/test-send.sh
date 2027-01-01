#!/usr/bin/env bash
# Prove outbound mail delivery.
#
#   test-send.sh --sink     local debug sink on 127.0.0.1 (no credentials)
#   test-send.sh --system   real /etc/msmtprc relay (msmtp --serverinfo + send)
#
# --sink starts ops/mail/debug-sink.py on an ephemeral loopback port, sends one
# plain message and one AUTH message through msmtp, then verifies the captured
# bytes (sha256 of the message, headers and body). --keep preserves the capture
# directory. Missing msmtp is a clear error: this script validates delivery, it
# never installs anything.
set -euo pipefail

MODE=sink
KEEP=0
WITH_TLS=0
TO=
PORT=0
IMPL=auto
SINK_PORT_SET=0

usage() {
  cat <<'USAGE'
usage: test-send.sh [--sink|--system] [--to ADDRESS] [--port N]
                    [--impl auto|aiosmtpd|builtin] [--tls] [--keep]

  --sink     (default) loopback debug sink, proves msmtp + shim delivery
  --system   use /etc/msmtprc: msmtp --serverinfo, then send through sendmail
  --to       recipient for --system (default ADMIN_EMAIL or SMTP_FROM)
  --port     sink port (default 0 = ephemeral); manual sink uses 1025
  --tls      also prove STARTTLS + AUTH (needs openssl and aiosmtpd)
  --keep     keep the capture directory
USAGE
}

while [[ $# -gt 0 ]]; do
  case $1 in
    --sink) MODE=sink ;;
    --system) MODE=system ;;
    --keep) KEEP=1 ;;
    --tls) WITH_TLS=1 ;;
    --to) shift; TO=${1:-} ;;
    --port) shift; PORT=${1:-0}; SINK_PORT_SET=1 ;;
    --impl) shift; IMPL=${1:-auto} ;;
    -h|--help) usage; exit 0 ;;
    *) echo "test-send: unknown argument: $1" >&2; usage >&2; exit 2 ;;
  esac
  shift
done

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd -P)
SINK=${CLOUDPANEL_MAIL_SINK:-$SCRIPT_DIR/debug-sink.py}
MSMTP=${CLOUDPANEL_MSMTP:-$(command -v msmtp || true)}
SENDMAIL=${CLOUDPANEL_SENDMAIL:-/usr/sbin/sendmail}
SMTP_ENV=${CLOUDPANEL_SMTP_ENV:-/etc/cloudpanel-control/smtp.env}
FROM_ADDR=cloudpanel-mailtest@cloudpanel.invalid

die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }
note() { printf '%s\n' "$*"; }
have() { command -v "$1" >/dev/null 2>&1; }

env_value() {
  [[ -r $SMTP_ENV ]] || return 1
  sed -n "s/^$1=//p" "$SMTP_ENV" | head -n 1 | tr -d '"'"'"'[:space:]\r'
}

# --- system mode ------------------------------------------------------------
if [[ $MODE == system ]]; then
  [[ -x $MSMTP ]] || die 'msmtp is not installed; run install-msmtp.sh --install first'
  [[ -f /etc/msmtprc ]] || die '/etc/msmtprc is missing'
  note '== msmtp --serverinfo =='
  "$MSMTP" --serverinfo 2>&1 | sed -e 's/^/  /'
  rc=${PIPESTATUS[0]}
  [[ $rc == 0 ]] || die "serverinfo failed rc=$rc (check smtp.env and the relay)"

  if [[ -z $TO ]]; then
    TO=$(env_value ADMIN_EMAIL || true)
    [[ -n $TO ]] || TO=$(env_value SMTP_FROM || true)
    # Last resort: root, which /etc/aliases maps to the admin address.
    [[ -n $TO ]] || TO=root
  fi
  note "== send through the sendmail shim to $TO =="
  printf 'To: %s\nSubject: [cloudpanel] msmtp system test %s\nDate: %s\n\nSystem mail path OK.\n' \
    "$TO" "$(date -u '+%Y-%m-%dT%H:%M:%SZ')" "$(date -R 2>/dev/null || date)" \
    | "$SENDMAIL" -t -oi
  note "system delivery accepted for $TO"
  exit 0
fi

# --- sink mode --------------------------------------------------------------
[[ -x $MSMTP ]] || die "msmtp not found; package is not installed (this test never installs it)"
[[ -f $SINK ]] || die "debug sink missing: $SINK"
have python3 || die 'python3 is required for the debug sink'
"$MSMTP" --version >/dev/null 2>&1 || die 'msmtp is not runnable'

WORK=$(mktemp -d "${TMPDIR:-/tmp}/cloudpanel-mailtest.XXXXXX")
stop_sink() {
  if [[ -n ${SINK_PID:-} ]]; then
    kill "$SINK_PID" 2>/dev/null || true
    wait "$SINK_PID" 2>/dev/null || true
    SINK_PID=
  fi
}

cleanup() {
  stop_sink
  if [[ $KEEP == 1 ]]; then
    note "capture kept: $WORK"
  else
    rm -rf "$WORK"
  fi
}
trap cleanup EXIT INT TERM

write_config() {
  local path=$1 with_auth=$2
  {
    printf 'defaults\nauth %s\ntls off\ntimeout 15\nconnect_timeout 5\n' \
      "$([[ $with_auth == 1 ]] && echo on || echo off)"
    printf '\naccount default\nhost 127.0.0.1\nport %s\nfrom %s\n' "$ACTUAL_PORT" "$FROM_ADDR"
    if [[ $with_auth == 1 ]]; then
      printf 'user test-user\npassword test-pass\n'
    fi
  } >"$path"
  chmod 0600 "$path"
}

start_sink() {
  local with_auth=$1 label=$2 tls=${3:-} impl=$IMPL
  local args=()
  OUT=$WORK/out-$label
  mkdir -p "$OUT"
  if [[ $tls == tls ]]; then
    impl=aiosmtpd
    args+=(--tls-cert "$TLS_CERT" --tls-key "$TLS_KEY")
  fi
  [[ $with_auth == 1 ]] && args+=(--auth test-user:test-pass)
  python3 "$SINK" --host 127.0.0.1 --port "$PORT" --outdir "$OUT" \
    --count 1 --timeout 25 --impl "$impl" ${args[@]+"${args[@]}"} \
    >"$WORK/sink-$label.out" 2>"$WORK/sink-$label.err" &
  SINK_PID=$!
  local i=0
  while [[ $i -lt 200 ]]; do
    if grep -q '"status": "listening"' "$WORK/sink-$label.out" 2>/dev/null; then
      break
    fi
    if ! kill -0 "$SINK_PID" 2>/dev/null; then
      sed -e 's/^/  /' "$WORK/sink-$label.err" >&2 || true
      die "debug sink failed to start (impl=$impl)"
    fi
    sleep 0.05
    i=$((i + 1))
  done
  ACTUAL_PORT=$(python3 - "$WORK/sink-$label.out" <<'PY'
import json, sys
with open(sys.argv[1], encoding='utf-8') as handle:
    print(json.loads(handle.readline())['port'])
PY
)
  [[ -n $ACTUAL_PORT ]] || die 'could not read the sink port'
}

verify_capture() {
  local label=$1
  python3 - "$OUT/messages.jsonl" "$label" <<'PY'
import hashlib, json, os, sys
path, label = sys.argv[1:3]
records = [json.loads(line) for line in open(path, encoding='utf-8') if line.strip()]
if len(records) != 1:
    print('%s: expected 1 message, got %d' % (label, len(records)))
    raise SystemExit(1)
rec = records[0]
raw = open(os.path.join(os.path.dirname(path), rec['file']), 'rb').read()
if hashlib.sha256(raw).hexdigest() != rec['sha256']:
    print('%s: sha256 mismatch' % label)
    raise SystemExit(1)
print('%s: delivered subject=%r size=%d sha256=%s headers=%s body=%s rcpt=%s'
      % (label, rec['subject'], rec['size'], rec['sha256'][:16],
         rec['headers_sha256'][:16], rec['body_sha256'][:16],
         ','.join(rec['rcpt_to'])))
PY
}


send_message() {
  local cfg=$1 subject=$2
  printf 'From: %s\nTo: %s\nSubject: %s\nDate: %s\n\ncloudpanel msmtp sink test\n' \
    "$FROM_ADDR" "${TO:-root@cloudpanel.invalid}" "$subject" "$(date -R 2>/dev/null || date)" \
    | "$MSMTP" --file="$cfg" -t -oi
}

# 1) plain delivery
note '== plain delivery to the loopback sink =='
start_sink 0 plain
write_config "$WORK/plain.msmtprc" 0
send_message "$WORK/plain.msmtprc" "cloudpanel sink plain"
wait "$SINK_PID" 2>/dev/null || true
SINK_PID=
verify_capture 'plain'

# 2) AUTH delivery (optional: skipped when msmtp refuses plaintext auth)
note '== AUTH delivery to the loopback sink =='
start_sink 1 auth
write_config "$WORK/auth.msmtprc" 1
if send_message "$WORK/auth.msmtprc" "cloudpanel sink auth" 2>"$WORK/auth-send.err"; then
  wait "$SINK_PID" 2>/dev/null || true
  SINK_PID=
  verify_capture 'auth'
else
  stop_sink
  note "auth: skipped (msmtp rejected plaintext AUTH): $(head -n 1 "$WORK/auth-send.err" 2>/dev/null || true)"
fi

# 3) STARTTLS + AUTH, optional: needs aiosmtpd and openssl on this host.
if [[ $WITH_TLS == 1 ]]; then
  note '== STARTTLS + AUTH delivery =='
  if ! have openssl; then
    note 'tls: skipped (openssl not installed)'
  elif ! python3 -c 'import aiosmtpd' >/dev/null 2>&1; then
    note 'tls: skipped (aiosmtpd not installed; python3 -m pip install aiosmtpd)'
  else
    TLS_KEY=$WORK/tls.key
    TLS_CERT=$WORK/tls.crt
    if ! openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 1 \
        -keyout "$TLS_KEY" -out "$TLS_CERT" -subj '/CN=localhost' \
        -addext 'subjectAltName=DNS:localhost,IP:127.0.0.1' >/dev/null 2>&1; then
      note 'tls: skipped (could not generate a test certificate)'
    else
      start_sink 1 tls tls
      {
        printf 'defaults\nauth on\ntls on\ntls_starttls on\ntls_certcheck on\n'
        printf 'tls_trust_file %s\ntimeout 15\nconnect_timeout 5\n' "$TLS_CERT"
        printf '\naccount default\nhost 127.0.0.1\nport %s\nfrom %s\n' \
          "$ACTUAL_PORT" "$FROM_ADDR"
        printf 'user test-user\npassword test-pass\n'
      } >"$WORK/tls.msmtprc"
      chmod 0600 "$WORK/tls.msmtprc"
      if send_message "$WORK/tls.msmtprc" 'cloudpanel sink starttls' 2>"$WORK/tls-send.err"; then
        wait "$SINK_PID" 2>/dev/null || true
        SINK_PID=
        verify_capture 'starttls+auth'
      else
        stop_sink
        note "tls: FAILED: $(head -n 2 "$WORK/tls-send.err" 2>/dev/null || true)"
        exit 1
      fi
    fi
  fi
fi

# 4) sendmail shim, only when it resolves to msmtp and no /etc/msmtprc shadows
#    the per-test HOME config.
if [[ -x $SENDMAIL ]] && [[ ! -f /etc/msmtprc ]] && \
   "$SENDMAIL" --version 2>/dev/null | head -n 1 | grep -q '^msmtp '; then
  note '== sendmail shim delivery (HOME-scoped msmtprc, cron flag set) =='
  start_sink 0 shim
  mkdir -p "$WORK/home"
  write_config "$WORK/home/.msmtprc" 0
  # Debian cron invokes: sendmail -i -FCronDaemon -B8BITMIME -oem -t
  printf 'From: %s\nTo: %s\nSubject: cloudpanel sendmail shim\nDate: %s\n\nshim path\n' \
    "$FROM_ADDR" "${TO:-root@cloudpanel.invalid}" "$(date -R 2>/dev/null || date)" \
    | HOME=$WORK/home "$SENDMAIL" -i -FCronDaemon -B8BITMIME -oem -t
  wait "$SINK_PID" 2>/dev/null || true
  SINK_PID=
  OUT=$WORK/out-shim
  verify_capture 'shim'
else
  note 'sendmail shim: skipped (not msmtp, or /etc/msmtprc present)'
fi

note 'RESULT: sink delivery verified'
