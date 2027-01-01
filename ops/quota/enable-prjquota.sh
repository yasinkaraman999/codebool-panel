#!/usr/bin/env bash
# Enable ext4 project quotas on / for per-subscription hard disk limits.
#
#   enable-prjquota.sh            install tools + initramfs hook + boot unit, then activate if possible
#   enable-prjquota.sh --activate activate only (run by katman-prjquota.service at boot)
#
# The ext4 "project" feature can only be switched on while / is unmounted, so the
# first enable needs ONE reboot: the initramfs premount script turns the feature
# on before / is mounted. Everything else is idempotent and safe to re-run.
# prjquota is written to /etc/fstab only once the feature is really present, so
# a failed hook can never leave an unmountable fstab behind.
# Last line of output: PRJQUOTA_STATE=active | reboot-required | unsupported
set -euo pipefail

SRC=$(cd "$(dirname "$0")" && pwd)

root_dev() { findmnt -no SOURCE /; }
root_fstype() { findmnt -no FSTYPE /; }
# read whole outputs into variables: grep -q under pipefail can turn a match into a SIGPIPE failure
has_feature() { local out; out=$(tune2fs -l "$(root_dev)" 2>/dev/null || true); [[ $out =~ Filesystem\ features:[^$'\n']*project ]]; }
mounted_with_prjquota() { [[ ,$(findmnt -no OPTIONS /), == *,prjquota,* ]]; }

fstab_add_prjquota() {
  # add prjquota to the options of the ext4 "/" entry, once
  if awk '$2=="/" && $3=="ext4" && $4 ~ /(^|,)prjquota(,|$)/ {found=1} END {exit !found}' /etc/fstab; then
    return 0
  fi
  cp -a /etc/fstab "/etc/fstab.katman-prjquota.$(date +%Y%m%d%H%M%S)"
  awk 'BEGIN{OFS="\t"} !/^[[:space:]]*#/ && $2=="/" && $3=="ext4" && $4 !~ /(^|,)prjquota(,|$)/ {$4=$4",prjquota"} {print}' \
    /etc/fstab > /etc/fstab.katman-new
  findmnt --verify --tab-file /etc/fstab.katman-new >/dev/null 2>&1 || { rm -f /etc/fstab.katman-new; echo 'fstab verify failed' >&2; return 1; }
  mv /etc/fstab.katman-new /etc/fstab
}

activate() {
  if [[ $(root_fstype) != ext4 ]]; then echo PRJQUOTA_STATE=unsupported; return 0; fi
  if ! has_feature; then echo PRJQUOTA_STATE=reboot-required; return 0; fi
  fstab_add_prjquota
  if ! mounted_with_prjquota; then mount -o remount,prjquota /; fi
  if ! enforcing; then quotaon -P / >/dev/null 2>&1 || true; fi
  if enforcing; then echo PRJQUOTA_STATE=active; else echo PRJQUOTA_STATE=reboot-required; fi
}

# quotaon -p exits non-zero when quotas are on, so read its text, not its status
enforcing() { local out; out=$(quotaon -Pp / 2>&1 || true); [[ $out == *'is on'* ]]; }

if [[ ${1:-} == --activate ]]; then
  activate
  exit 0
fi

[[ $(id -u) -eq 0 ]] || { echo 'run as root' >&2; exit 1; }
if [[ $(root_fstype) != ext4 ]]; then echo PRJQUOTA_STATE=unsupported; exit 0; fi

command -v setquota >/dev/null || DEBIAN_FRONTEND=noninteractive apt-get install -y -q quota >/dev/null

changed=0
install_if_changed() {  # src dst
  if ! cmp -s "$1" "$2"; then install -o root -g root -m 755 "$1" "$2"; changed=1; fi
}
install_if_changed "$SRC/initramfs-hook-prjquota" /etc/initramfs-tools/hooks/katman-prjquota
install_if_changed "$SRC/initramfs-premount-prjquota" /etc/initramfs-tools/scripts/local-premount/katman-prjquota
if [[ $changed -eq 1 ]] || ! lsinitramfs "/boot/initrd.img-$(uname -r)" | grep -q katman-prjquota; then
  update-initramfs -u -k "$(uname -r)" >/dev/null
fi

install -o root -g root -m 755 "$0" /usr/local/sbin/katman-prjquota-activate
install -o root -g root -m 644 "$SRC/katman-prjquota.service" /etc/systemd/system/katman-prjquota.service
systemctl daemon-reload
systemctl enable katman-prjquota.service >/dev/null 2>&1

activate
