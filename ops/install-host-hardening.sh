#!/usr/bin/env bash
# Host hardening that every panel server gets (idempotent):
#   ssh       key-only login: PasswordAuthentication no, root by key only.
#             Refuses unless /root/.ssh/authorized_keys holds a key. The
#             provider's console (local getty) is not affected.
#   updates   unattended Ubuntu security updates, no automatic reboot. Packages
#             whose upgrade needs the panel's update runner (nginx: WAF module
#             ABI; PostgreSQL: control API restart; MariaDB, Docker, CloudPanel)
#             are blacklisted here and go through "Güvenlik ve Güncellemeler".
#   logrotate MariaDB logs rotate with copytruncate: CloudPanel's root account
#             has no socket auth, so the stock flush-logs postrotate fails and
#             makes logrotate.service fail every night.
#   journal   systemd journal capped at 1 GB (about nine days on cp1); the stock
#             limit is 10% of the disk and had grown to 2.3 GB of 30.
#
# Usage: bash ops/install-host-hardening.sh [ssh|updates|logrotate|journal ...]
set -euo pipefail
[[ $(id -u) == 0 ]] || { echo 'Run as root' >&2; exit 1; }
STEPS=${*:-ssh updates logrotate journal}
export DEBIAN_FRONTEND=noninteractive

harden_ssh() {
  local keys=/root/.ssh/authorized_keys conf=/etc/ssh/sshd_config.d/00-katman-hardening.conf
  if ! grep -qE '^(ssh-|ecdsa-|sk-)' "$keys" 2>/dev/null; then
    echo "ssh: $keys has no key; refusing to turn password login off" >&2
    return 1
  fi
  # sshd keeps the first value it reads, and 00- sorts before cloud-init's
  # 50-cloud-init.conf (which sets PasswordAuthentication yes).
  cat > "$conf.new" <<'EOF'
# Managed by ops/install-host-hardening.sh
PasswordAuthentication no
KbdInteractiveAuthentication no
PermitRootLogin prohibit-password
PubkeyAuthentication yes
EOF
  mv "$conf.new" "$conf"
  chmod 644 "$conf"
  if ! sshd -t; then
    rm -f "$conf"
    echo 'ssh: sshd -t failed; change removed' >&2
    return 1
  fi
  systemctl reload ssh
  sshd -T | grep -Ei '^(passwordauthentication|permitrootlogin|kbdinteractiveauthentication) '
}

harden_updates() {
  dpkg -s unattended-upgrades >/dev/null 2>&1 || apt-get install -y -q unattended-upgrades >/dev/null
  cat > /etc/apt/apt.conf.d/20auto-upgrades <<'EOF'
// Managed by ops/install-host-hardening.sh
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
EOF
  cat > /etc/apt/apt.conf.d/52katman-unattended <<'EOF'
// Managed by ops/install-host-hardening.sh: security pocket only, no reboot.
// Blacklisted packages are upgraded through the panel's update runner.
#clear Unattended-Upgrade::Allowed-Origins;
Unattended-Upgrade::Allowed-Origins {
	"${distro_id}:${distro_codename}-security";
	"${distro_id}ESMApps:${distro_codename}-apps-security";
	"${distro_id}ESM:${distro_codename}-infra-security";
};
Unattended-Upgrade::Package-Blacklist {
	"nginx";
	"postgresql";
	"libpq5";
	"mariadb";
	"mysql";
	"galera";
	"docker";
	"containerd";
	"cloudpanel";
};
Unattended-Upgrade::Automatic-Reboot "false";
// A VM passes its host's battery through; security updates must run regardless.
Unattended-Upgrade::OnlyOnACPower "false";
Unattended-Upgrade::Remove-Unused-Dependencies "false";
EOF
  systemctl enable --now unattended-upgrades >/dev/null
  unattended-upgrade --dry-run >/dev/null 2>&1 || {
    echo 'updates: unattended-upgrade --dry-run failed' >&2
    return 1
  }
  echo 'updates: unattended security upgrades on (no reboot, panel-managed packages excluded)'
}

harden_logrotate() {
  local f=/etc/logrotate.d/mariadb
  [[ -f $f ]] || { echo 'logrotate: no mariadb config, skipped'; return 0; }
  grep -q 'install-host-hardening' "$f" && { echo 'logrotate: already done'; return 0; }
  cp -a "$f" "/root/logrotate-mariadb.bak-$(date +%Y%m%d%H%M%S)"
  cat > "$f" <<'EOF'
# Managed by ops/install-host-hardening.sh: copytruncate instead of a
# mariadb-admin flush (root has no socket auth on CloudPanel hosts).
/var/lib/mysql/mysqld.log /var/lib/mysql/mariadb.log /var/log/mysql/*.log {
  su mysql adm
  missingok
  notifempty
  monthly
  rotate 6
  maxsize 500M
  minsize 50M
  compress
  delaycompress
  copytruncate
}
EOF
  logrotate -d "$f" >/dev/null 2>&1 || { echo 'logrotate: config check failed' >&2; return 1; }
  systemctl reset-failed logrotate.service 2>/dev/null || true
  echo 'logrotate: mariadb uses copytruncate'
}

harden_journal() {
  local conf=/etc/systemd/journald.conf.d/90-katman.conf
  local want=$'# Managed by ops/install-host-hardening.sh\n[Journal]\nSystemMaxUse=1G'
  if [[ $(cat "$conf" 2>/dev/null) != "$want" ]]; then
    install -d -o root -g root -m 755 /etc/systemd/journald.conf.d
    printf '%s\n' "$want" > "$conf"
    chmod 644 "$conf"
    systemctl restart systemd-journald
    journalctl --quiet --rotate
    journalctl --quiet --vacuum-size=1G
  fi
  echo "journal: $(journalctl --disk-usage)"
}

for step in $STEPS; do
  case $step in
    ssh) harden_ssh ;;
    updates) harden_updates ;;
    logrotate) harden_logrotate ;;
    journal) harden_journal ;;
    *) echo "unknown step: $step" >&2; exit 2 ;;
  esac
done
