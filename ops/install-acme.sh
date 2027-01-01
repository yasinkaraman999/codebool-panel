#!/usr/bin/env bash
# Install the pinned acme.sh used for Let's Encrypt DNS-01 (site certificates
# via cloudpanel-domain-ssl, mail TLS via ops/mail-server/tls.sh).
#
# Same pin and home as the mail installer, so whichever runs first wins and
# the other finds it: version 3.1.6, tarball sha256 checked before extraction,
# no cron (renewal is driven by our timers), no shell profile changes.
set -euo pipefail
[[ $(id -u) == 0 ]] || { echo 'Run as root' >&2; exit 1; }
ACME_VERSION=3.1.6
ACME_URL="https://github.com/acmesh-official/acme.sh/archive/refs/tags/${ACME_VERSION}.tar.gz"
ACME_SHA256=0d3f9000ac44a6331314742a88c475f79134e24fc991997883652adc59efc486
ACME_HOME=${ACME_HOME:-/var/lib/cloudpanel-mail/acme}
ACME_CERT_HOME=${ACME_CERT_HOME:-/var/lib/cloudpanel-mail/acme-certs}
ACME_BIN=$ACME_HOME/acme.sh

if [[ -x $ACME_BIN ]]; then
  current=$("$ACME_BIN" --version 2>/dev/null | sed -n 's/^v\{0,1\}\([0-9][0-9.]*\)$/\1/p' | tail -1)
  if [[ $current == "$ACME_VERSION" ]]; then
    echo "acme.sh $current already installed at $ACME_BIN"
    exit 0
  fi
  echo "acme.sh $current does not match pinned $ACME_VERSION; remove $ACME_HOME to reinstall" >&2
  exit 1
fi
install -d -m 700 "$ACME_HOME" "$ACME_CERT_HOME"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
curl -fsSL --proto '=https' --tlsv1.2 --retry 3 --max-time 180 -o "$tmp/acme.tar.gz" "$ACME_URL"
echo "$ACME_SHA256  $tmp/acme.tar.gz" | sha256sum -c - >/dev/null
tar -xzf "$tmp/acme.tar.gz" -C "$tmp"
[[ -x $tmp/acme.sh-$ACME_VERSION/acme.sh ]] || { echo 'unexpected tarball layout' >&2; exit 1; }
(
  cd "$tmp/acme.sh-$ACME_VERSION"
  ./acme.sh --install --home "$ACME_HOME" --config-home "$ACME_HOME/config" \
    --cert-home "$ACME_CERT_HOME" --no-cron --no-profile >/dev/null
)
[[ -x $ACME_BIN ]] || { echo "acme.sh install did not produce $ACME_BIN" >&2; exit 1; }
echo "acme.sh $("$ACME_BIN" --version | tail -1) installed at $ACME_BIN"
