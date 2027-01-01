#!/usr/bin/env bash
# Use the panel host's Let's Encrypt certificate for the mail stack.
#
# The mail host is the panel host (cp1: PTR, HELO, MX target), and CloudPanel
# already keeps a public LE certificate for it in /etc/nginx/ssl-certificates
# and renews it. This copies that pair into /etc/ssl/mail (fullchain 0644,
# key 0600 root) only when it changed and is valid for MAIL_HOST, then reloads
# postfix/dovecot. Run by cloudpanel-mail-tls-sync.path whenever the source
# certificate changes, and once at install time. No ACME, no DNS API.
set -euo pipefail
HOST="${MAIL_HOST:-}"
SRC_DIR="${MAIL_TLS_SOURCE_DIR:-/etc/nginx/ssl-certificates}"
DST_DIR="${MAIL_TLS_CERT_DIR:-/etc/ssl/mail}"
RELOAD="${MAIL_TLS_RELOAD:-/usr/local/sbin/cloudpanel-mail-tls-reload}"
CONF=/etc/cloudpanel-mail/tls-source.conf
[[ $(id -u) == 0 ]] || { echo 'Run as root' >&2; exit 1; }
if [[ -z $HOST && -r $CONF ]]; then HOST=$(sed -n 's/^MAIL_HOST=//p' "$CONF" | head -1); fi
[[ $HOST =~ ^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$ ]] \
  || { echo "tls-from-panel: MAIL_HOST missing or invalid" >&2; exit 2; }
src_crt="$SRC_DIR/$HOST.crt"; src_key="$SRC_DIR/$HOST.key"
[[ -f $src_crt && -f $src_key ]] || { echo "tls-from-panel: no certificate for $HOST in $SRC_DIR" >&2; exit 1; }
# Only a public, unexpired certificate that names the host and matches its key.
openssl x509 -in "$src_crt" -noout -checkend 86400 >/dev/null \
  || { echo "tls-from-panel: $src_crt expires within a day" >&2; exit 1; }
openssl x509 -in "$src_crt" -noout -ext subjectAltName | grep -q "DNS:$HOST\b" \
  || { echo "tls-from-panel: $src_crt does not name $HOST" >&2; exit 1; }
[[ $(openssl x509 -in "$src_crt" -noout -pubkey | sha256sum) == $(openssl pkey -in "$src_key" -pubout | sha256sum) ]] \
  || { echo "tls-from-panel: key does not match certificate" >&2; exit 1; }
install -d -o root -g root -m 755 "$DST_DIR"
if cmp -s "$src_crt" "$DST_DIR/fullchain.pem" && cmp -s "$src_key" "$DST_DIR/privkey.pem"; then
  echo "tls-from-panel: $HOST unchanged"; exit 0
fi
install -o root -g root -m 644 "$src_crt" "$DST_DIR/fullchain.pem.new"
install -o root -g root -m 600 "$src_key" "$DST_DIR/privkey.pem.new"
mv -f "$DST_DIR/privkey.pem.new" "$DST_DIR/privkey.pem"
mv -f "$DST_DIR/fullchain.pem.new" "$DST_DIR/fullchain.pem"
echo "tls-from-panel: installed $HOST ($(openssl x509 -in "$DST_DIR/fullchain.pem" -noout -enddate))"
[[ -x $RELOAD ]] && "$RELOAD" || true
