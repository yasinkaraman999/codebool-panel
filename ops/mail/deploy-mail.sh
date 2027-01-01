#!/usr/bin/env bash
# Deploy the outbound msmtp relay on the host. This is the only entry point that
# writes /etc; it backs up the previous mail state first, then delegates to
# install-msmtp.sh (idempotent) and verifies the real relay.
#
#   deploy-mail.sh --dry-run            validate only, write nothing
#   deploy-mail.sh --install            backup, install, verify
#   deploy-mail.sh --install --replace-mta   same, replacing postfix
#   deploy-mail.sh --remove             remove config/units (packages stay)
set -euo pipefail

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd -P)
INSTALL=$SCRIPT_DIR/install-msmtp.sh
TEST_SEND=$SCRIPT_DIR/test-send.sh
BACKUP_ROOT=${CLOUDPANEL_MAIL_BACKUP:-/var/backups/cloudpanel-mail}
MODE=
ARGS=

usage() {
  sed -n '2,10p' "$SCRIPT_DIR/deploy-mail.sh" | sed 's/^# \{0,1\}//'
}

while [[ $# -gt 0 ]]; do
  case $1 in
    --dry-run|--install|--remove) MODE=${1#--} ;;
    --replace-mta|--purge) ARGS="$ARGS $1" ;;
    -h|--help) usage; exit 0 ;;
    *) echo "deploy-mail: unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done

[[ -n $MODE ]] || { usage >&2; exit 2; }
[[ -f $INSTALL ]] || { echo "deploy-mail: missing $INSTALL" >&2; exit 1; }

if [[ $MODE == dry-run ]]; then
  exec bash "$INSTALL" --dry-run
fi

[[ $(id -u) == 0 ]] || { echo 'deploy-mail: run as root' >&2; exit 1; }

STAMP=$(date -u '+%Y%m%dT%H%M%SZ')
BACKUP=$BACKUP_ROOT/$STAMP
mkdir -p "$BACKUP"
chmod 0700 "$BACKUP_ROOT" "$BACKUP"
for path in /etc/msmtprc /etc/aliases /etc/systemd/system/cloudpanel-alert@.service.d; do
  if [[ -e $path ]]; then
    cp -a "$path" "$BACKUP/" 2>/dev/null || true
  fi
done
printf 'backup: %s\n' "$BACKUP"

# shellcheck disable=SC2086
bash "$INSTALL" --"$MODE" $ARGS

if [[ $MODE == install ]]; then
  if bash "$TEST_SEND" --system; then
    echo 'deploy-mail: relay verified end-to-end'
  else
    echo 'deploy-mail: WARNING relay verification failed; config kept for debugging' >&2
  fi
  printf 'rollback: install -m 0600 %s/msmtprc /etc/msmtprc; install -m 0644 %s/aliases /etc/aliases\n' \
    "$BACKUP" "$BACKUP"
  printf 'rollback units: cp -a %s/cloudpanel-alert@.service.d /etc/systemd/system/ && systemctl daemon-reload\n' \
    "$BACKUP"
fi
echo 'deploy-mail: ok'
