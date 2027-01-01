#!/usr/bin/env bash
# CloudPanel mail TLS: Let's Encrypt DNS-01 via the Cloudflare API.
#
#   tls.sh --dry-run      print the plan; no network write, no file change
#   tls.sh --staging      issue a staging certificate and prove the DNS-01 path
#   tls.sh --install      issue the production certificate and install it
#   tls.sh --renew        run one renewal pass (systemd timer target)
#   tls.sh --renew-status show certificate, acme.sh and timer state
#   tls.sh --remove       disable renewal, restore the last certificate backup
#
# Design rules:
#   * acme.sh is installed from a pinned release tarball whose sha256 is checked
#     before extraction; there is no `curl | sh`.
#   * Cloudflare credentials are parsed from the root-owned 0600 env file and
#     exported to the child process. Tokens never appear in argv or output.
#   * --staging writes no file under /etc/ssl/mail; it only proves DNS-01 and
#     records a marker. --install refuses to run without that marker.
set -euo pipefail
IFS=$'\n\t'
umask 077

ACME_VERSION="3.1.6"
ACME_URL="https://github.com/acmesh-official/acme.sh/archive/refs/tags/${ACME_VERSION}.tar.gz"
ACME_SHA256="0d3f9000ac44a6331314742a88c475f79134e24fc991997883652adc59efc486"
LE_PROD="https://acme-v02.api.letsencrypt.org/directory"
LE_STAGING="https://acme-staging-v02.api.letsencrypt.org/directory"

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
ACTION=""
HOSTNAME_ARG="${MAIL_TLS_HOSTNAME:-mail.acmehost.example}"
ENV_FILE="${CLOUDPANEL_CF_ENV:-/etc/cloudpanel-control/cloudflare.env}"
CERT_DIR="${MAIL_TLS_CERT_DIR:-/etc/ssl/mail}"
ACME_HOME="${MAIL_TLS_ACME_HOME:-/var/lib/cloudpanel-mail/acme}"
ACME_CERT_HOME="${MAIL_TLS_CERT_HOME:-/var/lib/cloudpanel-mail/acme-certs}"
STATE_DIR="${MAIL_TLS_STATE_DIR:-/var/lib/cloudpanel-mail/tls}"
BACKUP_ROOT="${MAIL_TLS_BACKUP_DIR:-/var/backups/cloudpanel-mail/tls}"
RELOAD_CMD="${MAIL_TLS_RELOAD_CMD:-/usr/local/sbin/cloudpanel-mail-tls-reload}"
FORCE_PROD="${MAIL_TLS_FORCE_PROD:-0}"
TEST_MODE="${CLOUDPANEL_MAIL_TEST:-0}"
ACME_BIN=""

say() { printf '%s\n' "$*"; }
die() { printf 'tls.sh: %s\n' "$*" >&2; exit 1; }
need_root() { [[ "$TEST_MODE" == "1" || ${EUID:-$(id -u)} -eq 0 ]] || die "must run as root (sudo)"; }

usage() {
  cat <<'EOF'
Usage: tls.sh <--dry-run|--staging|--install|--renew|--renew-status|--remove> [options]

  --hostname FQDN       certificate hostname (default: mail.acmehost.example)
  --env-file PATH       Cloudflare env file (default: /etc/cloudpanel-control/cloudflare.env)
  --cert-dir PATH       install directory (default: /etc/ssl/mail)
  --acme-home PATH      acme.sh home (default: /var/lib/cloudpanel-mail/acme)

Actions:
  --dry-run       print the plan, change nothing, no ACME/DNS call
  --staging       issue a staging certificate (writes _acme-challenge TXT)
  --install       issue the production certificate and install fullchain/key
  --renew         one renewal pass for the systemd timer
  --renew-status  show certificate, acme and timer state
  --remove        disable renewal and restore the last certificate backup
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run|--staging|--install|--renew|--renew-status|--remove)
      [[ -z "$ACTION" ]] || die "only one action is allowed"
      ACTION="${1#--}"; shift ;;
    --hostname) HOSTNAME_ARG="${2:?}"; shift 2 ;;
    --env-file) ENV_FILE="${2:?}"; shift 2 ;;
    --cert-dir) CERT_DIR="${2:?}"; shift 2 ;;
    --acme-home) ACME_HOME="${2:?}"; shift 2 ;;
    -h|--help) usage; exit 0 ;;
    *) printf 'tls.sh: unknown option %s\n' "$1" >&2; usage >&2; exit 2 ;;
  esac
done

[[ -n "$ACTION" ]] || { usage >&2; exit 2; }
HOSTNAME=$(printf '%s' "$HOSTNAME_ARG" | tr '[:upper:]' '[:lower:]')
[[ "$HOSTNAME" =~ ^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$ ]] \
  || die "invalid --hostname: $HOSTNAME"
[[ "$HOSTNAME" == *.* ]] || die "--hostname must be fully qualified: $HOSTNAME"
[[ "$CERT_DIR" == /* && "$ACME_HOME" == /* && "$STATE_DIR" == /* ]] \
  || die "paths must be absolute"
ACME_BIN="$ACME_HOME/acme.sh"
CERT_FILE="$CERT_DIR/fullchain.pem"
KEY_FILE="$CERT_DIR/privkey.pem"
RELOAD_CMD_INSTALLED="$RELOAD_CMD"

file_uid() { stat -c %u "$1" 2>/dev/null || stat -f %u "$1"; }
file_mode() { stat -c %a "$1" 2>/dev/null || stat -f %Lp "$1"; }
sha256_of() { if command -v sha256sum >/dev/null 2>&1; then sha256sum "$1" | awk '{print $1}';
              else shasum -a 256 "$1" | awk '{print $1}'; fi; }

# --------------------------------------------------------------------------- #
# Cloudflare env: parse KEY=value without executing the file. Values are kept
# in shell variables and exported to acme.sh; they are never printed.
# --------------------------------------------------------------------------- #
CF_TOKEN=""
CF_ACCOUNT_ID=""
CF_ZONE_NAME=""

load_cf_env() {
  [[ -e "$ENV_FILE" ]] || die "env file missing: $ENV_FILE"
  [[ ! -L "$ENV_FILE" ]] || die "env file must not be a symlink: $ENV_FILE"
  [[ -f "$ENV_FILE" ]] || die "env file must be a regular file: $ENV_FILE"
  local uid mode
  uid=$(file_uid "$ENV_FILE")
  mode=$(file_mode "$ENV_FILE")
  if [[ "$TEST_MODE" != "1" ]]; then
    [[ "$uid" == "0" ]] || die "env file must be owned by root: $ENV_FILE"
    [[ "$mode" == "600" ]] || die "env file mode must be 0600 (is $mode): $ENV_FILE"
  fi
  local line key value
  while IFS= read -r line || [[ -n "$line" ]]; do
    line=${line%$'\r'}
    [[ -z "${line//[[:space:]]/}" ]] && continue
    [[ "$line" == \#* ]] && continue
    [[ "$line" == *=* ]] || continue
    key=${line%%=*}
    value=${line#*=}
    key=${key//[[:space:]]/}
    value=${value#"${value%%[![:space:]]*}"}
    value=${value%"${value##*[![:space:]]}"}
    if [[ ${#value} -ge 2 && ${value:0:1} == \" && ${value: -1} == \" ]]; then
      value=${value:1:${#value}-2}
    elif [[ ${#value} -ge 2 && ${value:0:1} == \' && ${value: -1} == \' ]]; then
      value=${value:1:${#value}-2}
    fi
    case "$key" in
      CLOUDFLARE_API_TOKEN) CF_TOKEN=$value ;;
      CLOUDFLARE_ACCOUNT_ID) CF_ACCOUNT_ID=$value ;;
      CLOUDFLARE_ZONE_NAME) CF_ZONE_NAME=$value ;;
    esac
  done <"$ENV_FILE"
  [[ -n "$CF_TOKEN" ]] || die "CLOUDFLARE_API_TOKEN missing in $ENV_FILE"
  [[ -n "$CF_ACCOUNT_ID" ]] || die "CLOUDFLARE_ACCOUNT_ID missing in $ENV_FILE"
  [[ -n "$CF_ZONE_NAME" ]] || die "CLOUDFLARE_ZONE_NAME missing in $ENV_FILE"
  [[ "$HOSTNAME" == "$CF_ZONE_NAME" || "$HOSTNAME" == *."$CF_ZONE_NAME" ]] \
    || die "hostname $HOSTNAME is outside zone $CF_ZONE_NAME"
}

export_cf_env() {
  # acme.sh's dns_cf plugin reads these from the environment. Exports are not
  # visible in argv; the child inherits them directly.
  export CF_Token="$CF_TOKEN"
  export CF_Account_ID="$CF_ACCOUNT_ID"
}

unset_cf_env() {
  unset CF_Token CF_Account_ID CF_TOKEN CF_ACCOUNT_ID 2>/dev/null || true
  CF_TOKEN=""
  CF_ACCOUNT_ID=""
}

# --------------------------------------------------------------------------- #
# Pinned acme.sh install.
# --------------------------------------------------------------------------- #
acme_installed() { [[ -x "$ACME_BIN" ]]; }
acme_version() {
  "$ACME_BIN" --version 2>/dev/null | awk '{print $NF}' | tail -n 1
}

install_acme() {
  if acme_installed; then
    local current
    current=$(acme_version)
    current=${current#v}
    [[ "$current" == "$ACME_VERSION" ]] \
      || die "installed acme.sh $current does not match pinned $ACME_VERSION; remove $ACME_HOME to reinstall"
    say "acme.sh already installed: $current"
    return 0
  fi
  command -v curl >/dev/null 2>&1 || die "curl is required to fetch the pinned tarball"
  command -v tar >/dev/null 2>&1 || die "tar is required"
  local tmp
  tmp=$(mktemp -d)
  say "downloading acme.sh $ACME_VERSION"
  if ! curl -fsSL --proto '=https' --tlsv1.2 --retry 3 --max-time 180 \
      -o "$tmp/acme.tar.gz" "$ACME_URL"; then
    rm -rf "$tmp"
    die "download failed: $ACME_URL"
  fi
  local digest
  digest=$(sha256_of "$tmp/acme.tar.gz")
  if [[ "$digest" != "$ACME_SHA256" ]]; then
    rm -rf "$tmp"
    die "acme.sh tarball sha256 mismatch (got $digest)"
  fi
  tar -xzf "$tmp/acme.tar.gz" -C "$tmp"
  if [[ ! -x "$tmp/acme.sh-$ACME_VERSION/acme.sh" ]]; then
    rm -rf "$tmp"
    die "unexpected tarball layout"
  fi
  # acme.sh --install copies ./acme.sh relative to its cwd; run it from the
  # extracted directory instead of the caller's cwd.
  (
    cd "$tmp/acme.sh-$ACME_VERSION" || exit 1
    ./acme.sh --install \
      --home "$ACME_HOME" \
      --config-home "$ACME_HOME/config" \
      --cert-home "$ACME_CERT_HOME" \
      --no-cron --no-profile >/dev/null
  )
  rm -rf "$tmp"
  acme_installed || die "acme.sh install did not produce $ACME_BIN"
  say "acme.sh installed: $(acme_version)"
}

# --------------------------------------------------------------------------- #
# Certificates
# --------------------------------------------------------------------------- #
staging_marker() { printf '%s/staging-ok.%s\n' "$STATE_DIR" "${HOSTNAME//./_}"; }

acme_issue() {
  local profile=$1
  local server=$LE_PROD
  [[ "$profile" == "staging" ]] && server=$LE_STAGING
  mkdir -p "$STATE_DIR" "$ACME_HOME" "$ACME_CERT_HOME"
  chmod 0700 "$STATE_DIR" "$ACME_HOME" "$ACME_CERT_HOME"
  export_cf_env
  local rc=0
  # DNS-01 propagation check: acme.sh polls public DoH for up to 20 minutes by
  # default. MAIL_TLS_DNSSLEEP lets an operator pin a fixed wait (0 = skip the
  # public check when the zone's own authoritative servers are the source of
  # truth, e.g. a Cloudflare-hosted lab).
  local dns_wait=()
  if [[ -n "${MAIL_TLS_DNSSLEEP:-}" ]]; then
    [[ "${MAIL_TLS_DNSSLEEP}" =~ ^[0-9]+$ ]] \
      || die "MAIL_TLS_DNSSLEEP must be a non-negative integer"
    dns_wait=(--dnssleep "$MAIL_TLS_DNSSLEEP")
  fi
  "$ACME_BIN" --issue --dns dns_cf -d "$HOSTNAME" \
    --server "$server" --keylength 2048 "${dns_wait[@]}" \
    --home "$ACME_HOME" --config-home "$ACME_HOME/config" \
    --cert-home "$ACME_CERT_HOME" \
    --log "$STATE_DIR/acme.log" --log-level 2 || rc=$?
  unset_cf_env
  chmod 0600 "$ACME_HOME/config/account.conf" 2>/dev/null || true
  return "$rc"
}

acme_saved_cert() {
  printf '%s/%s/fullchain.cer\n' "$ACME_CERT_HOME" "$HOSTNAME"
}

verify_cert_file() {
  local file=$1 expect_san=$2 expect_staging=$3
  [[ -f "$file" ]] || die "certificate missing: $file"
  command -v openssl >/dev/null 2>&1 || die "openssl is required"
  openssl x509 -in "$file" -noout -checkend 604800 >/dev/null \
    || die "certificate expires within 7 days: $file"
  local san
  san=$(openssl x509 -in "$file" -noout -ext subjectAltName 2>/dev/null || true)
  printf '%s' "$san" | grep -q "DNS:${expect_san}" \
    || die "certificate SAN does not contain $expect_san"
  local issuer
  issuer=$(openssl x509 -in "$file" -noout -issuer 2>/dev/null || true)
  if [[ "$expect_staging" == "1" ]]; then
    printf '%s' "$issuer" | grep -qi 'staging' \
      || die "staging run did not return a staging certificate"
  elif printf '%s' "$issuer" | grep -qi 'staging'; then
    die "production install received a staging certificate"
  fi
  say "certificate ok: $(openssl x509 -in "$file" -noout -subject -dates 2>/dev/null | tr '\n' ' ')"
}

backup_certs() {
  mkdir -p "$BACKUP_ROOT"
  chmod 0700 "$BACKUP_ROOT"
  local dir
  dir="$BACKUP_ROOT/$(date -u +%Y%m%dT%H%M%SZ).$$"
  mkdir -p "$dir"
  chmod 0700 "$dir"
  local found=0
  if [[ -f "$CERT_FILE" ]]; then cp -p "$CERT_FILE" "$dir/fullchain.pem"; found=1; fi
  if [[ -f "$KEY_FILE" ]]; then cp -p "$KEY_FILE" "$dir/privkey.pem"; found=1; fi
  if [[ "$found" == "1" ]]; then
    printf '%s\n' "$dir" >"$STATE_DIR/last-backup"
    say "certificate backup: $dir"
  else
    rmdir "$dir" 2>/dev/null || true
    say "certificate backup: none (first install)"
  fi
}

restore_certs() {
  local last="$STATE_DIR/last-backup"
  [[ -f "$last" ]] || { say "rollback: no certificate backup to restore"; return 0; }
  local dir
  dir=$(head -n 1 "$last")
  [[ -n "$dir" && -d "$dir" ]] || { say "rollback: backup directory missing"; return 0; }
  mkdir -p "$CERT_DIR"
  if [[ -f "$dir/fullchain.pem" ]]; then
    install -o root -g root -m 0644 "$dir/fullchain.pem" "$CERT_FILE"
  fi
  if [[ -f "$dir/privkey.pem" ]]; then
    install -o root -g root -m 0600 "$dir/privkey.pem" "$KEY_FILE"
  fi
  say "rollback: certificate restored from $dir"
}

install_cert() {
  mkdir -p "$CERT_DIR"
  chmod 0755 "$CERT_DIR"
  backup_certs
  local rc=0
  "$ACME_BIN" --install-cert -d "$HOSTNAME" \
    --key-file "$KEY_FILE" \
    --fullchain-file "$CERT_FILE" \
    --reloadcmd "$RELOAD_CMD_INSTALLED" \
    --home "$ACME_HOME" --config-home "$ACME_HOME/config" \
    --cert-home "$ACME_CERT_HOME" || rc=$?
  if [[ "$rc" -ne 0 ]]; then
    restore_certs
    die "acme.sh --install-cert failed (rc=$rc); previous certificate restored"
  fi
  chown root:root "$CERT_FILE" "$KEY_FILE" 2>/dev/null || true
  chmod 0644 "$CERT_FILE"
  chmod 0600 "$KEY_FILE"
}

live_checks() {
  if command -v postfix >/dev/null 2>&1 && systemctl is-active --quiet postfix 2>/dev/null; then
    postfix check || die "postfix check failed after certificate install"
  fi
  if command -v doveconf >/dev/null 2>&1 && systemctl is-active --quiet dovecot 2>/dev/null; then
    doveconf -n >/dev/null || die "doveconf -n failed after certificate install"
  fi
  say "live checks: postfix/dovecot configuration valid"
}

# --------------------------------------------------------------------------- #
# systemd units
# --------------------------------------------------------------------------- #
UNIT_DIR="${MAIL_TLS_UNIT_DIR:-/etc/systemd/system}"
SOURCE_SYSTEMD="${MAIL_TLS_SYSTEMD_DIR:-$SCRIPT_DIR/../systemd}"

install_units() {
  [[ -f "$SOURCE_SYSTEMD/cloudpanel-mail-acme.service" ]] \
    || die "missing unit source: $SOURCE_SYSTEMD/cloudpanel-mail-acme.service"
  command -v systemctl >/dev/null 2>&1 || die "systemd is required"
  install -o root -g root -m 0644 "$SOURCE_SYSTEMD/cloudpanel-mail-acme.service" "$UNIT_DIR/"
  install -o root -g root -m 0644 "$SOURCE_SYSTEMD/cloudpanel-mail-acme.timer" "$UNIT_DIR/"
  # Install the tool and reload hook at stable paths used by the unit.
  install -o root -g root -m 0755 "$SCRIPT_DIR/tls.sh" /usr/local/sbin/cloudpanel-mail-tls
  install -o root -g root -m 0755 "$SCRIPT_DIR/tls-reload.sh" /usr/local/sbin/cloudpanel-mail-tls-reload
  systemctl daemon-reload
  systemctl enable --now cloudpanel-mail-acme.timer
  say "renewal timer: cloudpanel-mail-acme.timer"
}

remove_units() {
  command -v systemctl >/dev/null 2>&1 || return 0
  systemctl disable --now cloudpanel-mail-acme.timer 2>/dev/null || true
  rm -f "$UNIT_DIR/cloudpanel-mail-acme.timer" "$UNIT_DIR/cloudpanel-mail-acme.service"
  systemctl daemon-reload 2>/dev/null || true
  say "renewal timer removed"
}

# --------------------------------------------------------------------------- #
# Actions
# --------------------------------------------------------------------------- #
status_cert() {
  if [[ -f "$CERT_FILE" ]]; then
    openssl x509 -in "$CERT_FILE" -noout -subject -issuer -dates 2>/dev/null
    openssl x509 -in "$CERT_FILE" -noout -ext subjectAltName 2>/dev/null || true
  else
    say "certificate: absent ($CERT_FILE)"
  fi
  if [[ -f "$KEY_FILE" ]]; then
    say "key: $KEY_FILE mode $(file_mode "$KEY_FILE")"
  fi
}

renew_status() {
  say "hostname: $HOSTNAME"
  status_cert
  if acme_installed; then
    say "acme.sh: $(acme_version)"
    "$ACME_BIN" --list --home "$ACME_HOME" --config-home "$ACME_HOME/config" \
      --cert-home "$ACME_CERT_HOME" 2>/dev/null || true
  else
    say "acme.sh: not installed"
  fi
  if command -v systemctl >/dev/null 2>&1; then
    systemctl is-enabled cloudpanel-mail-acme.timer 2>/dev/null || say "timer: not enabled"
    systemctl list-timers cloudpanel-mail-acme.timer --no-pager 2>/dev/null || true
  fi
}

do_dry_run() {
  say "DRY RUN -- no changes, no ACME or DNS call"
  say "  hostname: $HOSTNAME"
  say "  env: $ENV_FILE"
  load_cf_env
  say "  credentials: token=set account=set zone=$CF_ZONE_NAME"
  unset_cf_env
  say "  acme.sh: $([[ -x "$ACME_BIN" ]] && acme_version || echo "not installed (pin $ACME_VERSION, sha256 ${ACME_SHA256:0:12}...)")"
  say "  cert dir: $CERT_DIR (fullchain.pem, privkey.pem 0600 root)"
  say "  staging proof: $([[ -f "$(staging_marker)" ]] && echo present || echo absent)"
  say "  flow: staging DNS-01 -> verify SAN -> production DNS-01 -> install -> reload postfix+dovecot(+opendkim)"
  say "  note: --staging writes a _acme-challenge TXT through the Cloudflare API"
  say "  timer: cloudpanel-mail-acme.timer (daily, --renew)"
}

do_staging() {
  need_root
  load_cf_env
  install_acme
  say "issuing STAGING certificate for $HOSTNAME (DNS-01 via Cloudflare)"
  acme_issue staging || die "staging issue failed; inspect $STATE_DIR/acme.log"
  verify_cert_file "$(acme_saved_cert)" "$HOSTNAME" 1
  mkdir -p "$STATE_DIR"
  chmod 0700 "$STATE_DIR"
  date -u +%Y-%m-%dT%H:%M:%SZ >"$(staging_marker)"
  chmod 0600 "$(staging_marker)"
  say "staging proof recorded: $(staging_marker)"
  say "no file under $CERT_DIR was changed"
}

do_install() {
  need_root
  load_cf_env
  if [[ "$FORCE_PROD" != "1" && ! -f "$(staging_marker)" ]]; then
    die "staging-first required: run tls.sh --staging successfully first (or MAIL_TLS_FORCE_PROD=1)"
  fi
  install -o root -g root -m 0755 "$SCRIPT_DIR/tls-reload.sh" /usr/local/sbin/cloudpanel-mail-tls-reload
  [[ -x "$RELOAD_CMD_INSTALLED" ]] \
    || die "reload hook missing: $RELOAD_CMD_INSTALLED"
  install_acme
  say "issuing PRODUCTION certificate for $HOSTNAME (DNS-01 via Cloudflare)"
  acme_issue production || die "production issue failed; inspect $STATE_DIR/acme.log"
  verify_cert_file "$(acme_saved_cert)" "$HOSTNAME" 0
  install_cert
  verify_cert_file "$CERT_FILE" "$HOSTNAME" 0
  [[ "$(file_mode "$KEY_FILE")" == "600" ]] || die "private key mode is not 0600"
  live_checks
  install_units
  say "installed: $CERT_FILE (0644) and $KEY_FILE (0600)"
}

do_renew() {
  need_root
  # Before the first --install there is no acme.sh and no certificate to renew.
  # This is the normal state of a dev/loopback host: the timer is enabled but
  # must be a clean no-op instead of a failing unit on every boot.
  if ! acme_installed; then
    say "acme.sh not installed; nothing to renew (run --staging then --install)"
    return 0
  fi
  load_cf_env
  mkdir -p "$STATE_DIR"
  chmod 0700 "$STATE_DIR"
  export_cf_env
  local rc=0
  "$ACME_BIN" --cron --home "$ACME_HOME" --config-home "$ACME_HOME/config" \
    --cert-home "$ACME_CERT_HOME" --log "$STATE_DIR/acme.log" --log-level 2 || rc=$?
  unset_cf_env
  [[ "$rc" -eq 0 ]] || die "acme.sh --cron failed (rc=$rc)"
  if [[ -f "$CERT_FILE" ]]; then
    verify_cert_file "$CERT_FILE" "$HOSTNAME" 0
  fi
  say "renewal pass complete"
}

do_remove() {
  need_root
  remove_units
  restore_certs
  rm -f "$STATE_DIR/staging-ok.${HOSTNAME//./_}" 2>/dev/null || true
  say "removed renewal units; acme.sh home kept at $ACME_HOME"
}

case "$ACTION" in
  dry-run) do_dry_run ;;
  staging) do_staging ;;
  install) do_install ;;
  renew) do_renew ;;
  renew-status) renew_status ;;
  remove) do_remove ;;
esac
