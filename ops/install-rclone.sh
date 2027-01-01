#!/usr/bin/env bash
# Install the pinned rclone static binary used by the S3/offsite target.
#
# The helper never bundles a provider SDK: one rclone binary gives S3/MinIO,
# SFTP/FTP and Google Drive the same code path. The version and both Linux
# archive checksums are pinned here. Every run verifies integrity, including the
# `rclone version` already matches the pin: the archive sha256 is checked, the
# extracted binary sha256 is compared with the installed binary, and the result
# is recorded in a root-owned sidecar. A cached archive can be supplied for
# offline hosts with RCLONE_ARCHIVE_DIR or RCLONE_ARCHIVE.
#
# Usage: install-rclone.sh [--force]
#   --force  reinstall even when the installed binary is already verified, and
#            replace an installed binary whose checksum does not match the pin.
set -euo pipefail

RCLONE_VERSION=${RCLONE_VERSION:-v1.76.0}
RCLONE_SHA256_AMD64=${RCLONE_SHA256_AMD64:-b00f00b3266c3764413afe599d3ec316f6f43b3e0ea8a0bc1d186d2133e46df7}
RCLONE_SHA256_ARM64=${RCLONE_SHA256_ARM64:-ee169016675e23a69d77240565133ff7dbc9b33d16fa8f7053d4af39f1eaeb78}
DEST=${DEST:-/usr/local/bin/rclone}
CACHE=${RCLONE_ARCHIVE_DIR:-/var/cache/cloudpanel}
SIDECAR=${RCLONE_SHA256_FILE:-/usr/local/lib/cloudpanel/rclone.sha256}

FORCE=0
for arg in "$@"; do
  case $arg in
    --force) FORCE=1 ;;
    -h|--help) echo "usage: $0 [--force]"; exit 0 ;;
    *) echo "Unknown argument: ${arg}" >&2; exit 2 ;;
  esac
done

[[ $(id -u) == 0 ]] || { echo 'Run with sudo' >&2; exit 1; }

case $(uname -m) in
  x86_64|amd64) arch=amd64; expected=$RCLONE_SHA256_AMD64 ;;
  aarch64|arm64) arch=arm64; expected=$RCLONE_SHA256_ARM64 ;;
  *) echo "Unsupported architecture: $(uname -m)" >&2; exit 1 ;;
esac
archive="rclone-${RCLONE_VERSION}-linux-${arch}.zip"
url="https://downloads.rclone.org/${RCLONE_VERSION}/${archive}"

sha256_of() {
  sha256sum "$1" | awk '{print $1}'
}

record_sidecar() {
  local sha=$1 dir
  dir=$(dirname "$SIDECAR")
  install -d -o root -g root -m 755 "$dir"
  printf '%s\n' "$sha" > "${SIDECAR}.tmp"
  chmod 644 "${SIDECAR}.tmp"
  chown root:root "${SIDECAR}.tmp"
  mv -f "${SIDECAR}.tmp" "$SIDECAR"
}

installed_sha=''
installed_version=''
if [[ -f $DEST ]]; then
  installed_sha=$(sha256_of "$DEST")
  installed_version=$("$DEST" version 2>/dev/null | head -n 1 || true)
fi
pinned_installed=0
if [[ $installed_version == "rclone ${RCLONE_VERSION}" ]]; then
  pinned_installed=1
fi

# Cheap no-op path: the sidecar records the hash produced by a verified install,
# so it is only trusted after it is re-checked against the binary itself.
recorded=''
if [[ -f $SIDECAR ]]; then
  recorded=$(tr -d '[:space:]' < "$SIDECAR")
fi
if [[ $FORCE == 0 && -n $installed_sha && -n $recorded ]]; then
  if [[ ! $recorded =~ ^[0-9a-f]{64}$ ]]; then
    echo "Ignoring malformed checksum sidecar ${SIDECAR}; re-verifying" >&2
  elif [[ $installed_sha == "$recorded" && $pinned_installed == 1 ]]; then
    echo "rclone ${RCLONE_VERSION} already installed and verified at ${DEST}"
    exit 0
  else
    echo "Sidecar does not match ${DEST}; re-verifying against the pinned archive" >&2
  fi
fi

install -d -o root -g root -m 755 "$CACHE"
if [[ ! -f $CACHE/$archive ]]; then
  if [[ -n ${RCLONE_ARCHIVE:-} && -f ${RCLONE_ARCHIVE} ]]; then
    cp -f "$RCLONE_ARCHIVE" "$CACHE/$archive"
  else
    echo "Downloading ${url}" >&2
    curl -fsSL --retry 3 --connect-timeout 20 -o "$CACHE/$archive.part" "$url"
    mv -f "$CACHE/$archive.part" "$CACHE/$archive"
  fi
fi
archive_sha=$(sha256_of "$CACHE/$archive")
if [[ $archive_sha != "$expected" ]]; then
  rm -f "$CACHE/$archive"
  echo "rclone archive checksum mismatch for ${CACHE}/${archive}: expected ${expected}, got ${archive_sha}; refusing to install" >&2
  exit 1
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
unzip -q "$CACHE/$archive" -d "$tmp"
binary=$(find "$tmp" -type f -name rclone -perm -u+x | head -n 1)
[[ -n $binary ]] || { echo 'rclone binary missing from archive' >&2; exit 1; }
binary_sha=$(sha256_of "$binary")

if [[ -n $installed_sha && $installed_sha == "$binary_sha" ]]; then
  record_sidecar "$binary_sha"
  echo "rclone ${RCLONE_VERSION} already installed and verified at ${DEST}"
  exit 0
fi
if [[ $pinned_installed == 1 && $FORCE == 0 ]]; then
  echo "Installed ${DEST} reports ${RCLONE_VERSION} but its sha256 (${installed_sha}) does not match the pinned binary (${binary_sha}); refusing to replace a working binary (use --force to overwrite)" >&2
  exit 1
fi

install -o root -g root -m 755 "$binary" "$DEST"
installed_sha=$(sha256_of "$DEST")
if [[ $installed_sha != "$binary_sha" ]]; then
  echo "Installed ${DEST} sha256 is ${installed_sha}, expected ${binary_sha}" >&2
  exit 1
fi
record_sidecar "$binary_sha"
installed_version=$("$DEST" version)
printf '%s\n' "${installed_version%%$'\n'*}"
