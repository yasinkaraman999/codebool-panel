#!/usr/bin/env bash
# Local S3 lab: pinned MinIO on 127.0.0.1:9000 inside Docker.
#
# MinIO's community binaries and images were withdrawn upstream in 2025/2026;
# this script pins the last release that still publishes a static arm64/amd64
# binary and imports it into a tiny local image. Credentials are generated once,
# stored as root 0600, and never printed. Used by ops/offsite-s3-test.sh.
set -euo pipefail

MINIO_VERSION=${MINIO_VERSION:-RELEASE.2025-09-07T16-13-09Z}
MINIO_SHA256_ARM64=${MINIO_SHA256_ARM64:-5c83cd2cf151717ba0243f73e1c7802ff36e272b67144bdd7f1f7d684fd6f03d}
MINIO_SHA256_AMD64=${MINIO_SHA256_AMD64:-7c5bd8512c6e966455b1d198209358b2d191c77a83ab377c4073281065fb855f}
CACHE=${MINIO_CACHE:-/var/cache/cloudpanel}
DATA=${MINIO_DATA:-/var/lib/cloudpanel-minio}
CONF=${MINIO_ENV:-/etc/cloudpanel-control/minio-lab.env}
IMAGE="cloudpanel-minio:${MINIO_VERSION}"
CONTAINER=cloudpanel-minio-lab

[[ $(id -u) == 0 ]] || { echo 'Run with sudo' >&2; exit 1; }

arch=$(uname -m)
case $arch in
  aarch64|arm64) minio_arch=arm64; expected=$MINIO_SHA256_ARM64 ;;
  x86_64|amd64) minio_arch=amd64; expected=$MINIO_SHA256_AMD64 ;;
  *) echo "Unsupported architecture: $arch" >&2; exit 1 ;;
esac

binary="$CACHE/minio-${MINIO_VERSION}-linux-${minio_arch}"

fetch_binary() {
  install -d -o root -g root -m 755 "$CACHE"
  if [[ ! -f $binary ]]; then
    local url="https://github.com/minio/minio/releases/download/${MINIO_VERSION}/minio.linux-${minio_arch}.${MINIO_VERSION}"
    echo "Downloading pinned MinIO ${MINIO_VERSION} (${minio_arch})" >&2
    curl -fsSL --retry 3 --connect-timeout 20 -o "$binary.part" "$url"
    mv -f "$binary.part" "$binary"
  fi
  actual=$(sha256sum "$binary" | awk '{print $1}')
  [[ $actual == "$expected" ]] || { rm -f "$binary"; echo 'MinIO checksum mismatch' >&2; exit 1; }
}

ensure_env() {
  install -d -o root -g root -m 750 /etc/cloudpanel-control
  if [[ ! -f $CONF ]]; then
    umask 077
    {
      printf 'MINIO_ROOT_USER=cp%s\n' "$(openssl rand -hex 8)"
      printf 'MINIO_ROOT_PASSWORD=%s\n' "$(openssl rand -hex 24)"
      printf 'MINIO_BROWSER=off\n'
    } > "$CONF"
    chown root:root "$CONF"
    chmod 0600 "$CONF"
  fi
}

build_image() {
  if docker image inspect "$IMAGE" >/dev/null 2>&1; then
    return 0
  fi
  local tmp
  tmp=$(mktemp -d)
  trap 'rm -rf "${tmp:-}"' RETURN
  install -m 755 "$binary" "$tmp/minio"
  tar -C "$tmp" -cf - . | docker import - "$IMAGE" >/dev/null
}

start() {
  fetch_binary
  ensure_env
  build_image
  install -d -o root -g root -m 700 "$DATA"
  docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
  docker run -d --name "$CONTAINER" --restart=no \
    -p 127.0.0.1:9000:9000 --env-file "$CONF" \
    -v "$DATA":/data --entrypoint /minio "$IMAGE" server /data >/dev/null
  for _ in $(seq 1 30); do
    if curl -fsS --max-time 2 http://127.0.0.1:9000/minio/health/live >/dev/null 2>&1; then
      echo "MinIO ${MINIO_VERSION} is listening on 127.0.0.1:9000 (container ${CONTAINER})"
      return 0
    fi
    sleep 1
  done
  echo 'MinIO did not become healthy' >&2
  docker logs "$CONTAINER" 2>&1 | tail -20 >&2
  exit 1
}

stop() {
  docker rm -f "$CONTAINER" >/dev/null 2>&1 || true
  echo "MinIO ${CONTAINER} stopped; data kept in ${DATA}"
}

status() {
  if docker inspect -f '{{.State.Running}}' "$CONTAINER" 2>/dev/null | grep -q true; then
    echo "running ${CONTAINER} on 127.0.0.1:9000"
  else
    echo 'stopped'
  fi
}

case ${1:-start} in
  start) start ;;
  stop) stop ;;
  status) status ;;
  *) echo "usage: $0 {start|stop|status}" >&2; exit 2 ;;
esac
