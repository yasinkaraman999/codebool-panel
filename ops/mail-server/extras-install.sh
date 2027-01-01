#!/usr/bin/env bash
# Install the mail extras (Pigeonhole + Rspamd, optional ClamAV) with pinned
# apt versions. Writes nothing until --confirm is given; prints a plan first.
set -Eeuo pipefail

RSPAMD_VERSION=${RSPAMD_VERSION:-3.8.1-1ubuntu3}
SIEVE_VERSION=${SIEVE_VERSION:-1:2.3.21+dfsg1-2ubuntu6.5}
CLAMAV_VERSION=${CLAMAV_VERSION:-1.5.4+dfsg-0ubuntu0.24.04.1}
SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

CONFIRM=0
WITH_CLAMAV=0
for arg in "$@"; do
  case "$arg" in
    --confirm) CONFIRM=1 ;;
    --with-clamav) WITH_CLAMAV=1 ;;
    -h|--help)
      cat <<'USAGE'
Kullanım: sudo extras-install.sh [--confirm] [--with-clamav]
  Pinned: RSPAMD_VERSION, SIEVE_VERSION, CLAMAV_VERSION env ile değişir.
USAGE
      exit 0 ;;
    *) echo "bilinmeyen argüman: $arg" >&2; exit 2 ;;
  esac
done

plan() {
  echo "rspamd=$RSPAMD_VERSION"
  echo "dovecot-sieve=$SIEVE_VERSION"
  echo "dovecot-managesieved=$SIEVE_VERSION"
  echo "dovecot-pop3d=$SIEVE_VERSION"
  [[ $WITH_CLAMAV -eq 1 ]] && echo "clamav-daemon=$CLAMAV_VERSION"
  echo "helper: $SCRIPT_DIR/cloudpanel-mail-helper"
}

if [[ $CONFIRM -ne 1 ]]; then
  echo "PLAN (yazma yok; --confirm ile uygulayın):"
  plan
  exit 0
fi

if [[ $EUID -ne 0 ]]; then echo "sudo ile çalıştırın" >&2; exit 1; fi

export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y --no-install-recommends \
  "rspamd=$RSPAMD_VERSION" \
  "dovecot-sieve=$SIEVE_VERSION" \
  "dovecot-managesieved=$SIEVE_VERSION" \
  "dovecot-pop3d=$SIEVE_VERSION"
if [[ $WITH_CLAMAV -eq 1 ]]; then
  apt-get install -y --no-install-recommends "clamav-daemon=$CLAMAV_VERSION"
fi

# Verify pins, then install the helper and its templates.
test "$(dpkg-query -W -f='${Version}' rspamd)" = "$RSPAMD_VERSION"
install -m 0755 "$SCRIPT_DIR/cloudpanel-mail-helper" /usr/local/sbin/cloudpanel-mail-helper
install -d -m 0755 /usr/local/share/cloudpanel-mail/templates
install -m 0644 "$SCRIPT_DIR"/templates/* /usr/local/share/cloudpanel-mail/templates/
install -d -m 0755 /etc/rspamd/local.d
install -m 0440 "$SCRIPT_DIR/sudoers" /etc/sudoers.d/cloudpanel-mail
visudo -cf /etc/sudoers.d/cloudpanel-mail >/dev/null

# rspamd's DNSBL lookups need a local recursive resolver (public resolvers are
# refused by Spamhaus/URIBL); the helper below renders rspamd against it.
resolver=$SCRIPT_DIR/rspamd-resolver.sh
[[ -f $resolver ]] || resolver=$SCRIPT_DIR/cloudpanel-mail-resolver
bash "$resolver"

# Enable spam headers with dev-safe thresholds, then re-render Postfix milters.
# The database is the source of truth the renderer reads; update it first.
sudo -u postgres psql -d cloudpanel_control -qc \
  "UPDATE mail_spam_settings SET enabled=true, greylist=false, updated_at=now() WHERE id;"
printf '%s' '{"global_scope":true,"enabled":true,"clamav":false,"greylist":false}' \
  | /usr/local/sbin/cloudpanel-mail-helper spam-apply
systemctl enable --now rspamd

if [[ $WITH_CLAMAV -eq 1 ]]; then
  systemctl enable --now clamav-daemon
else
  systemctl disable --now clamav-daemon 2>/dev/null || true
fi

rspamadm configtest >/dev/null
echo "extras installed: rspamd=$(dpkg-query -W -f='${Version}' rspamd) sieve=$(dpkg-query -W -f='${Version}' dovecot-sieve)"
