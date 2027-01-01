#!/usr/bin/env bash
# Install the pinned OWASP Core Rule Set for the CloudPanel WAF.
#
# CRS is installed as a versioned tree, never through apt: Ubuntu noble ships
# modsecurity-crs 3.3.x, which is a 2022 ruleset and must not be mixed with the
# pinned 4.x tree. The tarball checksum, version file and SHA256SUMS are the
# only update contract.
#
# Idempotent: a matching VERSION plus a green `nginx -t` exits 0. A failed
# install restores the previous /usr/share/modsecurity-crs tree.
set -euo pipefail
set +x

[[ $(id -u) == 0 ]] || { echo 'Run with sudo' >&2; exit 1; }

CRS_VERSION=4.30.0
CRS_SHA256=a4bb3688ef6205b64471a9ccbf0d7b024eb8edf39b97c6f6c0006e7a948f8550
CRS_ROOT=/usr/share/modsecurity-crs
MODSEC_ROOT=/etc/nginx/modsecurity
FORCE=${FORCE:-0}
NGINX_BIN=${NGINX_BIN:-$(command -v nginx || echo /usr/sbin/nginx)}

log() { printf '%s\n' "$*"; }
die() { echo "install-crs: $*" >&2; exit 1; }

crs_healthy() {
  [[ -f $CRS_ROOT/VERSION && -f $CRS_ROOT/SHA256SUMS ]] || return 1
  grep -qx "v$CRS_VERSION" "$CRS_ROOT/VERSION" || return 1
  grep -q "coreruleset-$CRS_VERSION.tar.gz" "$CRS_ROOT/SHA256SUMS" || return 1
  [[ -f /etc/nginx/modsecurity/main.conf ]] || return 0
  "$NGINX_BIN" -t >/dev/null 2>&1
}

if (( FORCE == 0 )) && crs_healthy; then
  log "OWASP CRS v$CRS_VERSION is already installed"
  exit 0
fi

# Disk-backed scratch directories are part of the WAF runtime contract.
install -d -m 750 -o root -g root /var/lib/modsecurity /var/lib/modsecurity/tmp \
  /var/lib/modsecurity/data /var/lib/modsecurity/audit

WORK=$(mktemp -d /var/tmp/cloudpanel-crs.XXXXXX)
BACKUP=''
SUCCESS=0
cleanup() {
  local rc=$?
  if (( SUCCESS == 0 )) && [[ -n $BACKUP && -d $BACKUP ]]; then
    rm -rf "$CRS_ROOT"
    mv "$BACKUP" "$CRS_ROOT"
    echo 'install-crs: failed; previous CRS tree restored' >&2
  fi
  [[ -n $WORK ]] && rm -rf "$WORK"
  [[ -n $BACKUP ]] && rm -rf "$BACKUP"
  exit "$rc"
}
trap cleanup EXIT

log "downloading OWASP CRS v$CRS_VERSION"
curl -fsSL -o "$WORK/crs.tar.gz" \
  "https://github.com/coreruleset/coreruleset/archive/refs/tags/v$CRS_VERSION.tar.gz"
echo "$CRS_SHA256  $WORK/crs.tar.gz" | sha256sum -c - >/dev/null

mkdir -p "$WORK/tree"
tar -xzf "$WORK/crs.tar.gz" -C "$WORK/tree" --strip-components=1
[[ -f $WORK/tree/crs-setup.conf.example ]] || die 'CRS tarball has no crs-setup.conf.example'

# crs-setup.conf keeps the upstream defaults and makes the M1 baseline explicit
# with new rule ids (no duplicate 900000/900110 ids). CRS 901-INITIALIZATION
# would otherwise set the same values; making them explicit makes drift visible.
cp "$WORK/tree/crs-setup.conf.example" "$WORK/tree/crs-setup.conf"
cat >>"$WORK/tree/crs-setup.conf" <<'CRSCONF'

#
# -- [[ CloudPanel WAF baseline ]] ---------------------------------------------
# PL1, inbound anomaly threshold 5, outbound anomaly threshold 4.
# These ids are new, so they do not duplicate the commented examples above.
#
SecAction \
    "id:900900,\
    phase:1,\
    pass,\
    t:none,\
    nolog,\
    tag:'OWASP_CRS',\
    ver:'OWASP_CRS/4.30.0',\
    setvar:tx.blocking_paranoia_level=1,\
    setvar:tx.detection_paranoia_level=1,\
    setvar:tx.inbound_anomaly_score_threshold=5,\
    setvar:tx.outbound_anomaly_score_threshold=4"
CRSCONF

# The .example exclusion files are documentation only. They are not activated,
# so `rules/*.conf` cannot load a rule twice.
printf 'v%s\n' "$CRS_VERSION" >"$WORK/tree/VERSION"
printf '%s  coreruleset-%s.tar.gz\n' "$CRS_SHA256" "$CRS_VERSION" >"$WORK/tree/SHA256SUMS"

chown -R root:root "$WORK/tree"
chmod -R go-w "$WORK/tree"

if [[ -d $CRS_ROOT ]]; then
  BACKUP=$(mktemp -d /var/tmp/cloudpanel-crs-backup.XXXXXX)
  mv "$CRS_ROOT" "$BACKUP/tree"
  BACKUP="$BACKUP/tree"
fi
mv "$WORK/tree" "$CRS_ROOT"

if [[ -f $MODSEC_ROOT/main.conf ]]; then
  if ! "$NGINX_BIN" -t; then
    die 'nginx -t rejected the CRS tree'
  fi
fi

SUCCESS=1
log "installed OWASP CRS v$CRS_VERSION at $CRS_ROOT"
