#!/usr/bin/env bash
# Install msmtp as the sendmail-compatible outbound relay for cron, systemd and
# root mail. Outbound only: msmtp is a client and never opens a listener.
#
#   install-msmtp.sh --dry-run    validate env and print the planned changes
#   install-msmtp.sh --install    write /etc/msmtprc, aliases, helper + drop-in
#   install-msmtp.sh --remove     remove the config, alias block and drop-in
#
# Reads /etc/cloudpanel-control/smtp.env (never sourced by a shell). No secret
# is ever printed or passed in argv. Idempotent: re-running --install rewrites
# files only when their content changes.
set -euo pipefail

MODE=
REPLACE_MTA=0
PURGE=0

usage() {
  cat <<'USAGE'
usage: install-msmtp.sh --dry-run|--install|--remove [--replace-mta] [--purge]

  --dry-run      validate smtp.env, print the rendered config (password masked)
  --install      install msmtp/msmtp-mta, write /etc/msmtprc 0600 root, alias,
                 helper, systemd drop-in and the test tools
  --remove       remove /etc/msmtprc, the root alias block and the mail drop-in
  --replace-mta  allow replacing an existing MTA (postfix) that owns sendmail
  --purge        with --remove: also uninstall the msmtp packages

Environment overrides (tests/deploy tooling):
  CLOUDPANEL_MAIL_ETC      default /etc
  CLOUDPANEL_SMTP_ENV      default /etc/cloudpanel-control/smtp.env
  CLOUDPANEL_MAIL_STATE    default /var/lib/cloudpanel-mail
  CLOUDPANEL_MAIL_SBIN     default /usr/local/sbin
  CLOUDPANEL_MAIL_LIB      default /usr/local/lib/cloudpanel/mail
  CLOUDPANEL_SYSTEMD_DIR   default /etc/systemd/system
  CLOUDPANEL_MAIL_SRC      default the directory holding this script
  CLOUDPANEL_MAIL_DB_JSON  optional mail_settings JSON export (tests)
  CLOUDPANEL_MAIL_SKIP_DB  1 = do not read mail_settings from PostgreSQL
USAGE
}

for arg in "$@"; do
  case $arg in
    --dry-run|--install|--remove)
      [[ -z $MODE ]] || { echo 'install-msmtp: pick one mode' >&2; exit 2; }
      MODE=${arg#--}
      ;;
    --replace-mta) REPLACE_MTA=1 ;;
    --purge) PURGE=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "install-msmtp: unknown argument: $arg" >&2; usage >&2; exit 2 ;;
  esac
done

if [[ -z $MODE ]]; then
  echo 'install-msmtp: a mode is required' >&2
  usage >&2
  exit 2
fi
if [[ $PURGE == 1 && $MODE != remove ]]; then
  echo 'install-msmtp: --purge is only valid with --remove' >&2
  exit 2
fi
if [[ $REPLACE_MTA == 1 && $MODE != install ]]; then
  echo 'install-msmtp: --replace-mta is only valid with --install' >&2
  exit 2
fi

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd -P)
SRC=${CLOUDPANEL_MAIL_SRC:-$SCRIPT_DIR}
ETC=${CLOUDPANEL_MAIL_ETC:-/etc}
SMTP_ENV=${CLOUDPANEL_SMTP_ENV:-/etc/cloudpanel-control/smtp.env}
STATE=${CLOUDPANEL_MAIL_STATE:-/var/lib/cloudpanel-mail}
SBIN=${CLOUDPANEL_MAIL_SBIN:-/usr/local/sbin}
LIB=${CLOUDPANEL_MAIL_LIB:-/usr/local/lib/cloudpanel/mail}
SYSD=${CLOUDPANEL_SYSTEMD_DIR:-/etc/systemd/system}
MSMTPRC=$ETC/msmtprc
ALIASES=$ETC/aliases
RENDER=$SRC/render_msmtprc.py
DB_JSON=${CLOUDPANEL_MAIL_DB_JSON:-}
DB_TMP=

UNPRIV=${CLOUDPANEL_MAIL_TEST_UNPRIVILEGED:-0}
if [[ $UNPRIV == 1 ]]; then
  if [[ $ETC == /etc || $SYSD == /etc/systemd/system || $SBIN == /usr/local/sbin ]]; then
    echo 'install-msmtp: test-unprivileged mode needs non-system paths' >&2
    exit 2
  fi
fi
if [[ $MODE != dry-run && $(id -u) != 0 && $UNPRIV != 1 ]]; then
  echo 'install-msmtp: run --install/--remove as root' >&2
  exit 1
fi

[[ -f $RENDER ]] || { echo "install-msmtp: missing renderer: $RENDER" >&2; exit 1; }
command -v python3 >/dev/null 2>&1 || { echo 'install-msmtp: python3 is required' >&2; exit 1; }

log() { printf '%s\n' "$*"; }
cleanup_mail() {
  [[ -n $DB_TMP ]] && rm -f "$DB_TMP"
  return 0
}
trap cleanup_mail EXIT

install_file() {
  local source=$1 target=$2 mode=$3
  if [[ $(id -u) == 0 && $UNPRIV != 1 ]]; then
    install -o root -g root -m "$mode" "$source" "$target"
  else
    install -m "$mode" "$source" "$target"
  fi
}

install_dir() {
  local target=$1
  if [[ $(id -u) == 0 && $UNPRIV != 1 ]]; then
    install -d -o root -g root -m 0755 "$target"
  else
    install -d -m 0755 "$target"
  fi
}
warn() { printf 'WARN: %s\n' "$*" >&2; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

pkg_status() {
  dpkg-query -W -f='${Status}' "$1" 2>/dev/null || true
}
pkg_installed() {
  [[ $(pkg_status "$1") == 'install ok installed' ]]
}
systemd_running() {
  [[ -d /run/systemd/system ]]
}
resolved_sendmail() {
  if [[ -e /usr/sbin/sendmail ]]; then
    readlink -f /usr/sbin/sendmail 2>/dev/null || printf '/usr/sbin/sendmail\n'
  fi
}

# --- preflight: env ---------------------------------------------------------
if [[ ! -f $SMTP_ENV ]]; then
  die "smtp env missing: $SMTP_ENV (create it from ops/mail/smtp.env.example)"
fi
ENV_META=$(python3 - "$SMTP_ENV" <<'PY'
import os, pwd, stat, sys
st = os.stat(sys.argv[1])
try:
    owner = pwd.getpwuid(st.st_uid).pw_name
except KeyError:
    owner = str(st.st_uid)
print('%o %s' % (stat.S_IMODE(st.st_mode), owner))
PY
) || ENV_META=
if [[ -n $ENV_META ]]; then
  ENV_PERMS=${ENV_META%% *}
  ENV_OWNER=${ENV_META#* }
  if [[ $ENV_PERMS != 600 ]]; then
    warn "$SMTP_ENV is mode $ENV_PERMS; the control-api mailer requires 0600 (chmod 600)"
  fi
  case $ENV_OWNER in
    root|controlapi) ;;
    *) warn "$SMTP_ENV owner is $ENV_OWNER; expected controlapi (or root)" ;;
  esac
fi

# --- preflight: MTA conflict ------------------------------------------------
BLOCKERS=0
POSTFIX=0
MSMTP_MTA=0
SENDMAIL=
if [[ $UNPRIV != 1 ]]; then
  if pkg_installed postfix; then
    POSTFIX=1
  fi
  if pkg_installed msmtp-mta; then
    MSMTP_MTA=1
  fi
  SENDMAIL=$(resolved_sendmail)
  case $SENDMAIL in
    ''|*/msmtp|/usr/bin/msmtp) ;;
    *)
      if [[ $POSTFIX == 1 && $MSMTP_MTA == 0 ]]; then
        if [[ $REPLACE_MTA == 1 ]]; then
          log "mta: postfix owns $SENDMAIL; --replace-mta will purge it"
        else
          warn "postfix owns $SENDMAIL (listening on :25); --install needs --replace-mta"
          BLOCKERS=$((BLOCKERS + 1))
        fi
      else
        warn "an unknown MTA owns $SENDMAIL; msmtp-mta must provide the shim"
        BLOCKERS=$((BLOCKERS + 1))
      fi
      ;;
  esac
  if [[ $POSTFIX == 1 && $MODE == install ]]; then
    if ss -ltn 2>/dev/null | grep -qE '[:.]25[[:space:]]'; then
      warn 'postfix is still listening on :25; it will be stopped before install'
    fi
  fi
fi

# --- mail_settings (same source as the API mailer) --------------------------
if [[ -z $DB_JSON && $UNPRIV != 1 && ${CLOUDPANEL_MAIL_SKIP_DB:-0} != 1 \
      && $(id -u) == 0 ]] && command -v runuser >/dev/null 2>&1; then
  DB_TMP=$(mktemp "${TMPDIR:-/tmp}/cloudpanel-mail-settings.XXXXXX")
  chmod 0600 "$DB_TMP"
  ROW=$(runuser -u postgres -- psql -X -q -A -t -d cloudpanel_control -c \
    "SELECT json_build_object('host',host,'port',port,'mode',mode,'username',username,'from_addr',from_addr,'tls_verify',tls_verify,'enabled',enabled) FROM mail_settings WHERE id" 2>/dev/null || true)
  if [[ -n $ROW ]]; then
    printf '%s\n' "$ROW" >"$DB_TMP"
    DB_JSON=$DB_TMP
  fi
fi

# --- dry-run ----------------------------------------------------------------
if [[ $MODE == dry-run ]]; then
  log '== planned: msmtp outbound relay (dry-run, nothing written) =='
  if command -v apt-cache >/dev/null 2>&1; then
    log "package: msmtp $(apt-cache policy msmtp 2>/dev/null | awk '/Candidate:/ {print $2; exit}')"
  else
    log 'package: msmtp (apt-cache unavailable)'
  fi
  log "sendmail shim: /usr/sbin/sendmail -> msmtp (msmtp-mta)"
  log "state: $STATE"
  log "aliases: $ALIASES (managed root: block)"
  log "helper: $SBIN/cloudpanel-mail-notify"
  log "drop-in: $SYSD/cloudpanel-alert@.service.d/10-mail.conf"
  log "test tools: $SBIN/cloudpanel-mail-test-send, $LIB/debug-sink.py"
  log 'listener: none (msmtp is a client; no socket unit, no :25 inbound)'
  if [[ $POSTFIX == 1 ]]; then
    log 'postfix: installed and active; --install will purge it only with --replace-mta'
  else
    log 'postfix: not installed'
  fi
  if [[ -n $DB_JSON ]]; then
    log "settings: mail_settings row + smtp.env credentials"
  else
    log 'settings: smtp.env only (mail_settings row not read)'
  fi
  log ''
  if [[ -n $DB_JSON ]]; then
    python3 "$RENDER" --env "$SMTP_ENV" --msmtprc "$MSMTPRC" --aliases "$ALIASES" \
      --db-json "$DB_JSON" --mode dry-run
  else
    python3 "$RENDER" --env "$SMTP_ENV" --msmtprc "$MSMTPRC" --aliases "$ALIASES" --mode dry-run
  fi
  log ''
  log "blockers: $BLOCKERS"
  if [[ $BLOCKERS -gt 0 ]]; then
    log 'dry-run: env is valid; --install would refuse until the MTA conflict is resolved'
  else
    log 'dry-run: ok'
  fi
  exit 0
fi

# --- install ----------------------------------------------------------------
if [[ $MODE == install ]]; then
  if [[ $BLOCKERS -gt 0 ]]; then
    die 'MTA conflict unresolved; re-run with --replace-mta after reviewing docs/mail.md'
  fi
  if [[ $(id -u) == 0 && $UNPRIV != 1 ]]; then
    mkdir -p "$STATE"
    chmod 0700 "$STATE"
    printf '%s\n' "$SENDMAIL" >"$STATE/sendmail-before"
    if [[ $POSTFIX == 1 ]]; then
      printf 'postfix\n' >"$STATE/mta-package"
    elif [[ $MSMTP_MTA == 1 ]]; then
      printf 'msmtp-mta\n' >"$STATE/mta-package"
    else
      printf 'none\n' >"$STATE/mta-package"
    fi
  fi

  if [[ $UNPRIV != 1 && $(id -u) == 0 ]]; then
    if [[ $POSTFIX == 1 && $REPLACE_MTA == 1 ]]; then
      log 'replacing postfix: disabling the inbound :25 daemon'
      systemctl disable --now postfix >/dev/null 2>&1 || true
    fi
    if ! pkg_installed msmtp || ! pkg_installed msmtp-mta; then
      log 'installing msmtp + msmtp-mta (sendmail shim)'
      # Resolve the MTA conflict inside one apt transaction. Purging postfix
      # first also purges its reverse dependencies (bsd-mailx and the
      # cloudpanel metapackage); installing msmtp-mta directly removes only
      # postfix because msmtp-mta provides mail-transport-agent.
      DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
        msmtp msmtp-mta >/dev/null || die 'apt-get install msmtp failed'
    else
      log 'msmtp already installed'
    fi
  fi

  if [[ $UNPRIV != 1 && $(id -u) == 0 ]]; then
    install -d -o root -g root -m 0755 "$(dirname "$MSMTPRC")"
  fi
  if [[ -n $DB_JSON ]]; then
    python3 "$RENDER" --env "$SMTP_ENV" --msmtprc "$MSMTPRC" --aliases "$ALIASES" \
      --db-json "$DB_JSON" --mode install --json
  else
    python3 "$RENDER" --env "$SMTP_ENV" --msmtprc "$MSMTPRC" --aliases "$ALIASES" \
      --mode install --json
  fi

  if [[ $(id -u) == 0 && $UNPRIV != 1 ]] && command -v newaliases >/dev/null 2>&1; then
    newaliases >/dev/null 2>&1 || warn 'newaliases failed (alias text file is still used by msmtp)'
  fi

  # helper + local test tools
  install_dir "$SBIN"
  install_dir "$LIB"
  install_file "$SRC/cloudpanel-mail-notify" "$SBIN/cloudpanel-mail-notify" 0755
  install_file "$SRC/test-send.sh" "$SBIN/cloudpanel-mail-test-send" 0755
  install_file "$SRC/debug-sink.py" "$LIB/debug-sink.py" 0755

  # systemd drop-in: mail notification appended to the alert unit
  DROPIN_SRC=$SRC/10-mail.conf
  if [[ ! -f $DROPIN_SRC ]]; then
    DROPIN_SRC=$SRC/../systemd/cloudpanel-alert@.service.d/10-mail.conf
  fi
  if [[ -f $DROPIN_SRC ]]; then
    install_dir "$SYSD/cloudpanel-alert@.service.d"
    install_file "$DROPIN_SRC" "$SYSD/cloudpanel-alert@.service.d/10-mail.conf" 0644
    if [[ $UNPRIV != 1 && $(id -u) == 0 ]] && systemd_running; then
      systemctl daemon-reload
    fi
  else
    warn "missing drop-in source: $DROPIN_SRC"
  fi

  if [[ $UNPRIV != 1 && $(id -u) == 0 ]]; then
    perms=$(python3 - "$MSMTPRC" <<'PY'
import os, stat, sys
st = os.stat(sys.argv[1])
print('%o %d' % (stat.S_IMODE(st.st_mode), st.st_uid))
PY
)
    [[ $perms == '600 0' ]] || die "unexpected msmtprc mode/owner: ${perms:-missing}"
    if [[ ! -x /usr/sbin/sendmail ]] && [[ ! -e /usr/sbin/sendmail ]]; then
      warn '/usr/sbin/sendmail is missing; msmtp-mta did not install the shim'
    fi
    shim=$(resolved_sendmail)
    case $shim in
      *msmtp*) ;;
      *) warn "sendmail resolves to $shim, not msmtp" ;;
    esac
    if systemctl is-active postfix >/dev/null 2>&1; then
      warn 'postfix is still active'
    fi
    log 'listener check: msmtp opens no socket (no unit, no :25)'
    log 'next: cloudpanel-mail-test-send --system   (uses the real relay)'
  fi
  log 'install-msmtp: ok'
  exit 0
fi

# --- remove -----------------------------------------------------------------
if [[ $MODE == remove ]]; then
  python3 "$RENDER" --env "$SMTP_ENV" --msmtprc "$MSMTPRC" --aliases "$ALIASES" \
    --mode remove || true
  if [[ $UNPRIV == 1 || $(id -u) == 0 ]]; then
    rm -f "$SYSD/cloudpanel-alert@.service.d/10-mail.conf"
    rmdir "$SYSD/cloudpanel-alert@.service.d" 2>/dev/null || true
    rm -f "$SBIN/cloudpanel-mail-notify" "$SBIN/cloudpanel-mail-test-send" "$LIB/debug-sink.py"
    if [[ $UNPRIV != 1 ]] && systemd_running; then
      systemctl daemon-reload
    fi
    if [[ $PURGE == 1 && $UNPRIV != 1 ]]; then
      DEBIAN_FRONTEND=noninteractive apt-get remove -y --purge msmtp msmtp-mta >/dev/null 2>&1 || \
        warn 'msmtp package removal failed'
      log 'msmtp packages purged'
    fi
    if [[ -f $STATE/mta-package ]]; then
      previous=$(cat "$STATE/mta-package")
      if [[ $previous == postfix ]]; then
        warn 'postfix was replaced by msmtp; reinstall it with: apt-get install postfix'
      fi
    fi
  fi
  log 'install-msmtp: removed (platform keeps working without mail)'
  exit 0
fi
