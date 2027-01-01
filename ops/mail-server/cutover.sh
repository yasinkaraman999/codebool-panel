#!/usr/bin/env bash
# CloudPanel mail public-mode cutover.
#
#   cutover.sh --dry-run
#   cutover.sh --apply --confirm mail.acmehost.example
#
# The script validates the static-IP prerequisites, switches the mail stack to
# public mode through the helper (0.0.0.0 binds + UFW rules), restarts the
# services, runs smoke tests and rolls everything back on the first failure.
#
# It refuses to run on the development VM: the detected address is RFC1918,
# CGNAT or otherwise not globally routable. --force-lab bypasses only the IP
# and PTR gates for a lab; it never bypasses the certificate or smoke tests.
set -euo pipefail
IFS=$'\n\t'

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ACTION=""
CONFIRM=""
HOSTNAME="${CUTOVER_HOSTNAME:-}"
PUBLIC_IP="${CUTOVER_PUBLIC_IP:-}"
DNS_SOURCE="${CUTOVER_DNS_SOURCE:-cloudflare}"
MAIL_DOMAIN="${CUTOVER_MAIL_DOMAIN:-}"
DKIM_SELECTOR="${CUTOVER_DKIM_SELECTOR:-mail}"
EXTERNAL_CMD="${CUTOVER_EXTERNAL_CMD:-}"
FORCE_LAB="${CUTOVER_FORCE_LAB:-0}"
LAN_CIDR="${CUTOVER_LAN_CIDR:-}"
ROLLBACK_AFTER_SMOKE="${CUTOVER_ROLLBACK_AFTER_SMOKE:-0}"
TEST_MODE="${CLOUDPANEL_MAIL_TEST:-0}"

CERT_DIR="${CUTOVER_CERT_DIR:-/etc/ssl/mail}"
HELPER="${CUTOVER_HELPER:-/usr/local/sbin/cloudpanel-mail-helper}"
HELPER_CONF="${CUTOVER_HELPER_CONF:-/etc/cloudpanel-mail/helper.json}"
STATE_DIR="${CUTOVER_STATE_DIR:-/var/lib/cloudpanel-mail}"
UFW="${CUTOVER_UFW:-ufw}"
SYSTEMCTL="${CUTOVER_SYSTEMCTL:-systemctl}"
DIG="${CUTOVER_DIG:-dig}"
SS="${CUTOVER_SS:-ss}"
OPENSSL="${CUTOVER_OPENSSL:-openssl}"
IP_BIN="${CUTOVER_IP_BIN:-ip}"
PYTHON="${CUTOVER_PYTHON:-python3}"
DNS_PY="${CUTOVER_DNS_PY:-$SCRIPT_DIR/dns.py}"
PORTS=(25 587 465 143 993 110 995)

say() { printf '%s\n' "$*"; }
ok() { printf '  [ok]   %s\n' "$*"; }
warn() { printf '  [warn] %s\n' "$*" >&2; }
fail() { printf 'cutover: %s\n' "$*" >&2; exit 1; }
need_root() { [[ "$TEST_MODE" == "1" || ${EUID:-$(id -u)} -eq 0 ]] || fail "must run as root (sudo)"; }

file_mode() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }

usage() {
  cat <<'EOF'
Usage: cutover.sh <--dry-run|--apply --confirm <hostname>> [options]

  --hostname FQDN      mail hostname (default: helper.json hostname)
  --mail-domain DOMAIN apex mail domain (default: hostname minus first label)
  --public-ip IP       static public IPv4 (default: ip route get 1.1.1.1)
  --cert-dir PATH      TLS directory (default: /etc/ssl/mail)
  --external-cmd CMD   run CMD on the operator side as the external port probe
  --lan-cidr CIDR      lab: source-restrict UFW mail ports to CIDR
  --rollback-after-smoke  lab: prove apply+smoke+rollback, exit after rollback
  --force-lab          lab only: relax the private-IP and PTR gates
  --dns-source SRC     cloudflare (dns.py plan, default) or public (resolver check:
                       MX -> hostname -> public IP, SPF present, DKIM key published)
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run) [[ -z "$ACTION" ]] || fail "only one action"; ACTION="dry-run"; shift ;;
    --apply) [[ -z "$ACTION" ]] || fail "only one action"; ACTION="apply"; shift ;;
    --confirm) CONFIRM="${2:?}"; shift 2 ;;
    --hostname) HOSTNAME="${2:?}"; shift 2 ;;
    --mail-domain) MAIL_DOMAIN="${2:?}"; shift 2 ;;
    --public-ip) PUBLIC_IP="${2:?}"; shift 2 ;;
    --cert-dir) CERT_DIR="${2:?}"; shift 2 ;;
    --external-cmd) EXTERNAL_CMD="${2:?}"; shift 2 ;;
    --lan-cidr) LAN_CIDR="${2:?}"; shift 2 ;;
    --rollback-after-smoke) ROLLBACK_AFTER_SMOKE="1"; shift ;;
    --force-lab) FORCE_LAB="1"; shift ;;
    --dns-source) DNS_SOURCE="${2:?}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) printf 'cutover.sh: unknown option %s\n' "$1" >&2; usage >&2; exit 2 ;;
  esac
done

[[ -n "$ACTION" ]] || { usage >&2; exit 2; }
[[ "$ACTION" != "apply" ]] || [[ -n "$CONFIRM" ]] || fail "--apply requires --confirm <hostname>"

# --------------------------------------------------------------------------- #
# Inputs
# --------------------------------------------------------------------------- #
read_helper_hostname() {
  [[ -r "$HELPER_CONF" ]] || return 0
  "$PYTHON" - "$HELPER_CONF" <<'PY' 2>/dev/null || true
import json, sys
try:
    with open(sys.argv[1], encoding='utf-8') as fh:
        print((json.load(fh) or {}).get('hostname') or '')
except Exception:
    pass
PY
}

if [[ -z "$HOSTNAME" ]]; then
  HOSTNAME=$(read_helper_hostname)
  HOSTNAME=${HOSTNAME:-mail.acmehost.example}
fi
HOSTNAME=$(printf '%s' "$HOSTNAME" | tr '[:upper:]' '[:lower:]')
[[ "$HOSTNAME" =~ ^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$ && "$HOSTNAME" == *.* ]] \
  || fail "invalid hostname: $HOSTNAME"
CONFIRM_LC=$(printf '%s' "$CONFIRM" | tr '[:upper:]' '[:lower:]')
if [[ "$ACTION" == "apply" && "$CONFIRM_LC" != "$HOSTNAME" ]]; then
  fail "confirmation mismatch: --confirm $CONFIRM (expected $HOSTNAME)"
fi
if [[ -n "$LAN_CIDR" ]]; then
  "$PYTHON" -c 'import ipaddress,sys; ipaddress.ip_network(sys.argv[1], strict=False)' "$LAN_CIDR" 2>/dev/null \
    || fail "invalid --lan-cidr: $LAN_CIDR"
  [[ "$FORCE_LAB" == "1" ]] || fail "--lan-cidr requires --force-lab"
fi
if [[ "$ROLLBACK_AFTER_SMOKE" == "1" && "$FORCE_LAB" != "1" ]]; then
  fail "--rollback-after-smoke requires --force-lab"
fi
if [[ -z "$MAIL_DOMAIN" ]]; then
  MAIL_DOMAIN="${HOSTNAME#*.}"
fi
MAIL_DOMAIN=$(printf '%s' "$MAIL_DOMAIN" | tr '[:upper:]' '[:lower:]')
[[ "$MAIL_DOMAIN" == *.* ]] || fail "invalid mail domain: $MAIL_DOMAIN"

public_ip_default() {
  "$IP_BIN" -4 route get 1.1.1.1 2>/dev/null \
    | awk '{for (i = 1; i <= NF; i++) if ($i == "src") {print $(i + 1); exit}}'
}

if [[ -z "$PUBLIC_IP" ]]; then
  PUBLIC_IP=$(public_ip_default || true)
fi
[[ -n "$PUBLIC_IP" ]] || fail "could not detect a public IPv4; pass --public-ip"

ip_class() {
  "$PYTHON" - "$1" <<'PY'
import ipaddress, sys
try:
    addr = ipaddress.ip_address(sys.argv[1])
except ValueError:
    print('invalid')
    raise SystemExit(1)
cgnat = addr in ipaddress.ip_network('100.64.0.0/10')
bad = (addr.version != 4 or addr.is_private or addr.is_loopback
       or addr.is_link_local or addr.is_multicast or addr.is_reserved
       or addr.is_unspecified or cgnat)
print('private' if bad else 'public')
PY
}

# --------------------------------------------------------------------------- #
# Preflight checks
# --------------------------------------------------------------------------- #
check_ip() {
  local kind
  kind=$(ip_class "$PUBLIC_IP") || fail "invalid public IP: $PUBLIC_IP"
  if [[ "$kind" != "public" ]]; then
    if [[ "$FORCE_LAB" == "1" ]]; then
      warn "IP $PUBLIC_IP is not globally routable; --force-lab set"
      return 0
    fi
    fail "refusing on the dev VM: $PUBLIC_IP is private/CGNAT/reserved; assign a static public IP (use --force-lab only for a lab)"
  fi
  ok "public IP: $PUBLIC_IP"
}

check_ports() {
  command -v "$SS" >/dev/null 2>&1 || fail "ss not found; cannot inspect listeners"
  local listeners port line addr proc
  listeners=$("$SS" -lntp 2>/dev/null || true)
  for port in "${PORTS[@]}"; do
    line=$(printf '%s\n' "$listeners" | awk -v p=":$port" '
      index($4, p) == length($4) - length(p) + 1 || $4 ~ (p "$") {print; exit}')
    if [[ -z "$line" ]]; then
      ok "port $port: free"
      continue
    fi
    addr=$(printf '%s\n' "$line" | awk '{print $4}')
    proc=$(printf '%s\n' "$line" | sed -n 's/.*users:(("\([^"]*\)".*/\1/p')
    if [[ "$addr" == 127.0.0.1:* || "$addr" == "[::1]:"* ]]; then
      ok "port $port: $addr (${proc:-mail stack})"
      continue
    fi
    if [[ "$addr" == 0.0.0.0:* || "$addr" == "*:"* || "$addr" == "[::]:"* ]]; then
      if [[ "$proc" == "master" || "$proc" == "postfix" || "$proc" == "dovecot" ]]; then
        warn "port $port already public on $addr ($proc); rerun is idempotent"
        continue
      fi
      fail "port $port is bound to $addr by ${proc:-unknown}; expected postfix/dovecot"
    fi
    fail "port $port is bound to $addr by ${proc:-unknown}; free it or stop the owner"
  done
}

check_ptr() {
  local raw expected
  expected="${HOSTNAME}."
  raw=$("$DIG" +short -x "$PUBLIC_IP" 2>/dev/null || true)
  if printf '%s\n' "$raw" | sed 's/[[:space:]]*$//' | grep -qx "$expected"; then
    ok "PTR: $PUBLIC_IP -> $expected"
    return 0
  fi
  if [[ "$FORCE_LAB" == "1" ]]; then
    warn "PTR for $PUBLIC_IP does not point to $expected (--force-lab)"
    return 0
  fi
  fail "PTR mismatch: $PUBLIC_IP -> $(printf '%s' "$raw" | head -n 1); provider must publish $expected"
}

check_cert() {
  local cert key san
  cert="$CERT_DIR/fullchain.pem"
  key="$CERT_DIR/privkey.pem"
  [[ -f "$cert" ]] || fail "certificate missing: $cert (run tls.sh --install)"
  [[ -f "$key" ]] || fail "private key missing: $key"
  [[ "$(file_mode "$key")" == "600" ]] || fail "private key mode must be 0600: $key"
  "$OPENSSL" x509 -in "$cert" -noout -checkend 604800 >/dev/null \
    || fail "certificate expires within 7 days: $cert"
  san=$("$OPENSSL" x509 -in "$cert" -noout -ext subjectAltName 2>/dev/null || true)
  printf '%s' "$san" | grep -q "DNS:$HOSTNAME" \
    || fail "certificate SAN does not contain $HOSTNAME"
  ok "certificate: $cert (SAN $HOSTNAME, >7d)"
}

check_dns_public() {
  # Provider-neutral: what the internet resolves is what senders will use.
  "$PYTHON" - "$MAIL_DOMAIN" "$HOSTNAME" "$PUBLIC_IP" "$DKIM_SELECTOR" <<'PY' || fail "public DNS check failed for $MAIL_DOMAIN"
import re, subprocess, sys
domain, host, ip, selector = sys.argv[1:5]
def dig(name, rtype):
    out = subprocess.run(['dig', '+short', rtype, name], capture_output=True, text=True, timeout=15).stdout
    return [line.strip() for line in out.splitlines() if line.strip()]
bad = []
mx = [line.split()[-1].rstrip('.').lower() for line in dig(domain, 'MX')]
if host not in mx:
    bad.append('MX of %s is %s, expected %s' % (domain, mx or 'none', host))
if ip not in dig(host, 'A'):
    bad.append('%s does not resolve to %s' % (host, ip))
spf = [t for t in dig(domain, 'TXT') if 'v=spf1' in t]
if len(spf) != 1:
    bad.append('expected exactly one SPF record, found %d' % len(spf))
key_txt = '/etc/opendkim/keys/%s/%s.txt' % (domain, selector)
try:
    want = re.sub(r'[\s"()]', '', open(key_txt).read())
    want = re.search(r'p=([A-Za-z0-9+/=]+)', want).group(1)
    have = re.sub(r'[\s"]', '', ''.join(dig('%s._domainkey.%s' % (selector, domain), 'TXT')))
    if 'p=' + want not in have:
        bad.append('DKIM %s._domainkey.%s does not publish the local key' % (selector, domain))
except (OSError, AttributeError):
    bad.append('local DKIM key missing: %s' % key_txt)
dmarc = [t for t in dig('_dmarc.' + domain, 'TXT') if 'v=DMARC1' in t]
if not dmarc:
    print('dns warning: no DMARC record', file=sys.stderr)
for line in bad:
    print('dns: ' + line, file=sys.stderr)
raise SystemExit(1 if bad else 0)
PY
  ok "public DNS for $MAIL_DOMAIN: MX -> $HOSTNAME -> $PUBLIC_IP, SPF, DKIM $DKIM_SELECTOR"
}

check_dns_plan() {
  local output
  if [[ "$DNS_SOURCE" == "public" ]]; then check_dns_public; return; fi
  [[ "$DNS_SOURCE" == "cloudflare" ]] || fail "--dns-source must be cloudflare or public"
  command -v "$PYTHON" >/dev/null 2>&1 || fail "python3 is required"
  [[ -f "$DNS_PY" ]] || fail "dns planner missing: $DNS_PY"
  # dns.py exits 1 when it finds a conflict, but still prints the JSON plan.
  # Parse the plan and decide which conflicts are acceptable (pre-existing
  # SPF/DMARC TXT are never written by the cutover).
  output=$("$PYTHON" "$DNS_PY" plan --domain "$MAIL_DOMAIN" \
    --mail-host "$HOSTNAME" --json 2>/dev/null) || true
  [[ -n "$output" ]] || fail "DNS plan failed for $MAIL_DOMAIN (no output)"
  printf '%s' "$output" | "$PYTHON" -c '
import json, sys
try:
    plan = json.load(sys.stdin)
except ValueError:
    raise SystemExit(1)
bad = []
warn = []
for r in plan.get("records", []):
    action = r.get("action")
    if action == "blocked":
        bad.append(r)
    elif action == "conflict":
        # Existing SPF/DMARC TXT records that differ are left untouched (the
        # cutover never writes DNS); only structural conflicts are fatal.
        (warn if r.get("type") == "TXT" else bad).append(r)
for r in warn:
    print("dns pre-existing (not modified): %s %s" % (r.get("key"), r.get("name")),
          file=sys.stderr)
raise SystemExit(1 if bad else 0)
' || fail "DNS plan has conflicts or is blocked"
  ok "DNS plan for $MAIL_DOMAIN: no conflict, nothing blocked"
}

preflight() {
  say "cutover preflight: host=$HOSTNAME domain=$MAIL_DOMAIN ip=${PUBLIC_IP:-<none>}"
  check_ip
  check_ports
  check_ptr
  check_cert
  check_dns_plan
}

# --------------------------------------------------------------------------- #
# Smoke tests (post-apply)
# --------------------------------------------------------------------------- #
smoke_banner() {
  "$PYTHON" - <<'PY'
import socket, sys
try:
    with socket.create_connection(('127.0.0.1', 25), timeout=8) as sock:
        banner = sock.recv(256).decode('ascii', 'replace')
except OSError as exc:
    print('smtp connect failed: %s' % exc, file=sys.stderr)
    raise SystemExit(1)
if not banner.startswith('220'):
    print('unexpected SMTP banner: %r' % banner, file=sys.stderr)
    raise SystemExit(1)
print(banner.splitlines()[0])
PY
}

smoke_auth_required() {
  "$PYTHON" - <<'PY'
import smtplib, sys
try:
    with smtplib.SMTP('127.0.0.1', 25, timeout=8) as smtp:
        smtp.ehlo('cutover.invalid')
        smtp.mail('relay-probe@example.net')
        code, message = smtp.rcpt('relay-probe@example.invalid')
except (smtplib.SMTPException, OSError) as exc:
    print('SMTP probe failed: %s' % exc, file=sys.stderr)
    raise SystemExit(1)
if code < 500:
    print('unauthenticated relay was accepted (%s)' % code, file=sys.stderr)
    raise SystemExit(1)
import ssl
context = ssl._create_unverified_context()
with smtplib.SMTP('127.0.0.1', 587, timeout=8) as smtp:
    smtp.ehlo('cutover.invalid')
    pre_auth = smtp.has_extn('auth')
    smtp.starttls(context=context)
    smtp.ehlo('cutover.invalid')
    post_auth = smtp.has_extn('auth')
if pre_auth:
    print('submission advertises AUTH before STARTTLS', file=sys.stderr)
    raise SystemExit(1)
if not post_auth:
    print('submission does not advertise AUTH after STARTTLS', file=sys.stderr)
    raise SystemExit(1)
print('relay denied %s; AUTH only after STARTTLS' % code)
PY
}

smoke_imap() {
  "$PYTHON" - <<'PY'
import socket, ssl, sys
context = ssl._create_unverified_context()
try:
    with socket.create_connection(('127.0.0.1', 993), timeout=8) as raw:
        with context.wrap_socket(raw, server_hostname='mail.invalid') as tls:
            banner = tls.recv(256).decode('ascii', 'replace')
except OSError as exc:
    print('IMAPS probe failed: %s' % exc, file=sys.stderr)
    raise SystemExit(1)
if not banner.startswith('* OK'):
    print('unexpected IMAP banner: %r' % banner, file=sys.stderr)
    raise SystemExit(1)
print('IMAPS ok: %s' % banner.splitlines()[0])
PY
}

smoke_dkim() {
  if ! command -v opendkim-testmsg >/dev/null 2>&1; then
    printf 'opendkim-testmsg not found (opendkim-tools missing)\n' >&2
    return 1
  fi
  local signed key
  key="/etc/opendkim/keys/$MAIL_DOMAIN/$DKIM_SELECTOR.private"
  if [[ -f "$key" ]]; then
    signed=$(printf 'From: cutover@%s\nTo: cutover@%s\nSubject: cutover\nDate: %s\n\nbody\n' \
      "$MAIL_DOMAIN" "$MAIL_DOMAIN" "$(date -u -R 2>/dev/null || date -u)" \
      | opendkim-testmsg -d "$MAIL_DOMAIN" -s "$DKIM_SELECTOR" -k "$key" 2>/dev/null || true)
  else
    signed=$(printf 'From: cutover@%s\nTo: cutover@%s\nSubject: cutover\nDate: %s\n\nbody\n' \
      "$MAIL_DOMAIN" "$MAIL_DOMAIN" "$(date -u -R 2>/dev/null || date -u)" \
      | opendkim-testmsg 2>/dev/null || true)
  fi
  if ! printf '%s' "$signed" | grep -q '^DKIM-Signature:'; then
    printf 'opendkim-testmsg produced no DKIM-Signature\n' >&2
    return 1
  fi
  ok "DKIM: signature produced for $MAIL_DOMAIN"
}

smoke_external() {
  if [[ -z "$EXTERNAL_CMD" ]]; then
    warn "external probe skipped; run from outside: for p in 25 587 465 143 993 110 995; do nc -vz $PUBLIC_IP \$p; done"
    return 0
  fi
  if ! sh -c "$EXTERNAL_CMD"; then
    printf 'external probe failed: %s\n' "$EXTERNAL_CMD" >&2
    return 1
  fi
  ok "external probe: $EXTERNAL_CMD"
}

smoke_all() {
  say "cutover smoke:"
  smoke_banner || return 1
  ok "SMTP :25 banner 220"
  smoke_auth_required || return 1
  ok "SMTP :25 relay denied, :587 AUTH advertised"
  smoke_imap || return 1
  ok "IMAPS :993 TLS banner"
  smoke_dkim || return 1
  smoke_external || return 1
}

# --------------------------------------------------------------------------- #
# Apply / rollback
# --------------------------------------------------------------------------- #
helper_call() {
  local payload=$1
  printf '%s' "$payload" | "$HELPER" apply-config
}

snapshot_state() {
  mkdir -p "$STATE_DIR"
  chmod 0700 "$STATE_DIR"
  SNAPSHOT="$STATE_DIR/cutover-backup-$(date -u +%Y%m%dT%H%M%SZ).json"
  if [[ -f "$HELPER_CONF" ]]; then
    cp -p "$HELPER_CONF" "$SNAPSHOT"
    chmod 0600 "$SNAPSHOT"
  fi
  printf '%s\n' "$SNAPSHOT" >"$STATE_DIR/last-cutover-snapshot"
  ADDED_RULES=()
  local port
  for port in "${PORTS[@]}"; do
    if ! "$UFW" status 2>/dev/null | grep -q "^${port}/tcp"; then
      ADDED_RULES+=("$port")
    fi
  done
}

apply_public() {
  say "applying public mode (helper: 0.0.0.0 binds${LAN_CIDR:+, UFW from $LAN_CIDR})"
  if ! helper_call "{\"mode\":\"public\",\"bind_address\":\"0.0.0.0\",\"hostname\":\"$HOSTNAME\",\"firewall_source\":\"$LAN_CIDR\"}" >/dev/null; then
    printf 'helper apply-config (public) failed\n' >&2
    return 1
  fi
  local port
  for port in "${PORTS[@]}"; do
    if [[ -n "$LAN_CIDR" ]]; then
      "$UFW" allow from "$LAN_CIDR" to any port "$port" proto tcp >/dev/null 2>&1 || {
        printf 'ufw allow from %s port %s failed\n' "$LAN_CIDR" "$port" >&2; return 1; }
    else
      "$UFW" allow "${port}/tcp" >/dev/null 2>&1 || {
        printf 'ufw allow %s/tcp failed\n' "$port" >&2; return 1; }
    fi
  done
  say "restarting services"
  "$SYSTEMCTL" restart postfix >/dev/null 2>&1 || { printf 'postfix restart failed\n' >&2; return 1; }
  "$SYSTEMCTL" restart dovecot >/dev/null 2>&1 || { printf 'dovecot restart failed\n' >&2; return 1; }
  if "$SYSTEMCTL" list-unit-files --type=service --no-legend 2>/dev/null \
      | awk '{print $1}' | grep -qx 'opendkim.service'; then
    "$SYSTEMCTL" restart opendkim >/dev/null 2>&1 || { printf 'opendkim restart failed\n' >&2; return 1; }
  fi
}

rollback() {
  say "ROLLBACK: restoring dev mode and firewall" >&2
  if [[ -f "${SNAPSHOT:-}" ]]; then
    cp -p "$SNAPSHOT" "$HELPER_CONF" 2>/dev/null || true
    chmod 0600 "$HELPER_CONF" 2>/dev/null || true
  fi
  helper_call "{\"mode\":\"dev\",\"bind_address\":\"127.0.0.1\",\"hostname\":\"$HOSTNAME\",\"firewall_source\":\"$LAN_CIDR\"}" \
    >/dev/null 2>&1 || true
  local port
  for port in "${ADDED_RULES[@]:-}"; do
    [[ -n "$port" ]] || continue
    if [[ -n "$LAN_CIDR" ]]; then
      "$UFW" delete allow from "$LAN_CIDR" to any port "$port" proto tcp >/dev/null 2>&1 || true
    fi
    "$UFW" delete allow "${port}/tcp" >/dev/null 2>&1 || true
  done
  "$SYSTEMCTL" restart postfix >/dev/null 2>&1 || true
  "$SYSTEMCTL" restart dovecot >/dev/null 2>&1 || true
  say "rollback complete: mode=dev, mail ports closed" >&2
}

main() {
  [[ "$ACTION" == "dry-run" ]] || need_root
  preflight
  if [[ "$ACTION" == "dry-run" ]]; then
    say "DRY RUN -- no change: would apply mode=public, UFW allow ${PORTS[*]}, restart postfix/dovecot/opendkim and run smoke tests"
    return 0
  fi
  snapshot_state
  if ! apply_public; then
    rollback
    exit 1
  fi
  if ! smoke_all; then
    rollback
    exit 1
  fi
  if [[ "$ROLLBACK_AFTER_SMOKE" == "1" ]]; then
    say "lab proof: apply + smoke passed; rolling back"
    rollback
    say "lab proof complete: mode=dev, mail ports closed"
    return 0
  fi
  printf '{"hostname":"%s","public_ip":"%s","applied_at":"%s"}\n' \
    "$HOSTNAME" "$PUBLIC_IP" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    >"$STATE_DIR/cutover-state.json"
  chmod 0600 "$STATE_DIR/cutover-state.json"
  say "cutover complete: public mode active for $HOSTNAME"
}

main "$@"
