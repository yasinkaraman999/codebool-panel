#!/usr/bin/env bash
# Install and verify the persistent CloudPanel capacity tuning.
# Idempotent: rewrites only the reviewed files, then applies the whole tree.
set -euo pipefail
set +x
[[ $(id -u) == 0 ]] || { echo 'Run with sudo' >&2; exit 1; }
cd "$(dirname "$0")/.."
install -d -o root -g root -m 755 /etc/sysctl.d /etc/modules-load.d
install -o root -g root -m 644 ops/sysctl/90-cloudpanel-conntrack.conf \
  /etc/sysctl.d/90-cloudpanel-conntrack.conf
install -o root -g root -m 644 ops/sysctl/cloudpanel-conntrack-modules.conf \
  /etc/modules-load.d/cloudpanel-conntrack.conf
modprobe nf_conntrack 2>/dev/null || true
sysctl --system >/dev/null
max=$(sysctl -n net.netfilter.nf_conntrack_max)
established=$(sysctl -n net.netfilter.nf_conntrack_tcp_timeout_established)
count=$(sysctl -n net.netfilter.nf_conntrack_count 2>/dev/null || echo 0)
if [[ $max != 262144 || $established != 86400 ]]; then
  echo "conntrack tuning did not apply (max=$max established=$established)" >&2
  exit 1
fi
if (( count > max )); then
  echo "conntrack count $count exceeds max $max" >&2
  exit 1
fi
echo "conntrack max=$max established=${established}s count=$count"
