#!/usr/bin/env bash
# Reload the mail stack after a certificate install. Used as the acme.sh
# --reloadcmd target, so it must be idempotent and must never run before the
# new key pair is complete.
set -euo pipefail
IFS=$'\n\t'

POSTFIX_UNIT="${MAIL_TLS_POSTFIX_UNIT:-postfix}"
DOVECOT_UNIT="${MAIL_TLS_DOVECOT_UNIT:-dovecot}"
OPENDKIM_UNIT="${MAIL_TLS_OPENDKIM_UNIT:-opendkim}"

log() { printf 'cloudpanel-mail-tls-reload: %s\n' "$*" >&2; }

have_unit() {
  command -v systemctl >/dev/null 2>&1 || return 1
  # Capture first: under `set -o pipefail` an early-exiting `grep -q` makes
  # the producer die of SIGPIPE and the check report "not installed".
  local units
  units=$(systemctl list-unit-files --type=service --no-legend 2>/dev/null | awk '{print $1}')
  grep -qx "$1.service" <<<"$units"
}

reload_or_restart() {
  local unit=$1
  if ! have_unit "$unit"; then
    log "$unit: unit not installed, skipped"
    return 0
  fi
  if ! systemctl is-active --quiet "$unit"; then
    log "$unit: inactive, skipped"
    return 0
  fi
  if systemctl reload "$unit" 2>/dev/null; then
    log "$unit: reloaded"
    return 0
  fi
  log "$unit: reload failed, restarting"
  systemctl restart "$unit"
}

reload_or_restart "$POSTFIX_UNIT"
reload_or_restart "$DOVECOT_UNIT"

# OpenDKIM is optional: only touch it when the unit is installed and active.
if have_unit "$OPENDKIM_UNIT" && systemctl is-active --quiet "$OPENDKIM_UNIT"; then
  if systemctl reload-or-restart "$OPENDKIM_UNIT" 2>/dev/null; then
    log "$OPENDKIM_UNIT: reloaded"
  else
    log "$OPENDKIM_UNIT: reload failed, restarting"
    systemctl restart "$OPENDKIM_UNIT"
  fi
else
  log "$OPENDKIM_UNIT: not configured, skipped"
fi

# Live configuration checks. They only run when the daemon is present so a
# renewal on a host without the mail stack does not fail.
if command -v postfix >/dev/null 2>&1 && systemctl is-active --quiet "$POSTFIX_UNIT"; then
  postfix check
fi
if command -v doveconf >/dev/null 2>&1 && systemctl is-active --quiet "$DOVECOT_UNIT"; then
  doveconf -n >/dev/null
fi
log "done"
