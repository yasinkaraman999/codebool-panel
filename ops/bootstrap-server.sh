#!/usr/bin/env bash
# Bootstrap a fresh CloudPanel host into a katman panel server.
#
# Prerequisites (done by hand, once):
#   * Ubuntu 24.04 with CloudPanel CE installed (DB_ENGINE=MARIADB_11.4)
#   * CloudPanel's first admin created in its web UI: until then clpctl hides
#     site:add / lets-encrypt / db:show commands
#   * this repository synced to /root/cloudpanel-src (the deploy staging tree)
#   * PANEL_DOMAIN with a DNS-only (grey) A record to this host
#
# Phases (idempotent, run in order; --phase NAME runs one):
#   packages     PostgreSQL 16, Docker, git, python3-venv, sqlite3, fail2ban, Chromium snap
#   postgres     ops/setup-control-postgres.sh (socket-only, peer auth)
#   mariadb      /etc/cloudpanel-control/mariadb-admin.cnf from clpctl master creds
#   images       pinned node/python/.NET runtime images, architecture checked
#   trim         Varnish and ProFTPD off (unused; RAM and attack surface)
#   deploy       ops/deploy-control-api.sh
#   panel        public panel on https://PANEL_DOMAIN (reverse proxy + Let's Encrypt)
#   dns          public authoritative PowerDNS on PUBLIC_IP:53, nameservers
#                DNS_NS1/DNS_NS2 in /etc/cloudpanel-control/dns.json, ufw 53
#   mail         Postfix/Dovecot/OpenDKIM (loopback until cutover), Rspamd +
#                Sieve, mail TLS copied from the panel certificate, mail
#                fail2ban jails, outgoing limit. Skipped when already installed.
#   localdns     loopback-only PowerDNS 127.0.0.1:1053 + local CA (hosts
#                without public DNS: test VMs); skipped when `dns` runs
#   fail2ban     sshd jail
#   hardening    ops/install-host-hardening.sh: key-only SSH (when a root key
#                exists), unattended security updates, MariaDB logrotate fix
#   admin        panel superadmin `admin` with a random password, written to
#                /root/katman-giris-bilgileri.txt (root 0600); skipped if one exists
#   finish       CloudPanel UI off, health summary, next steps
#
# Usage: PANEL_DOMAIN=cp1.example.com bash ops/bootstrap-server.sh [--phase NAME]
#        SKIP_PHASES="panel dns" ... skips phases in a full run (ops/install-server.sh
#        sets it when there is no public domain / nameservers).
# Secrets are generated on the host and never printed.
set -euo pipefail
set +H
[[ $(id -u) == 0 ]] || { echo 'Run as root' >&2; exit 1; }
cd "$(dirname "$0")/.."
SRC=$(pwd -P)
PANEL_DOMAIN=${PANEL_DOMAIN:-}
PANEL_PROXY_USER=${PANEL_PROXY_USER:-katmanpanel}
DNS_NS1=${DNS_NS1:-}
DNS_NS2=${DNS_NS2:-}
SKIP_PHASES=${SKIP_PHASES:-}
CREDENTIALS=${CREDENTIALS:-/root/katman-giris-bilgileri.txt}
ONLY=
[[ ${1:-} == --phase ]] && ONLY=${2:?phase name}
export DEBIAN_FRONTEND=noninteractive
say() { printf '\n\033[1m== %s\033[0m\n' "$*"; }
want() {
  if [[ -n $ONLY ]]; then [[ $ONLY == "$1" ]]; return; fi
  [[ " $SKIP_PHASES " != *" $1 "* ]] || { say "$1 (atlandı: SKIP_PHASES)"; return 1; }
}

preflight() {
  . /etc/os-release
  [[ $ID == ubuntu && $VERSION_ID == 24.04 ]] || { echo "Ubuntu 24.04 required (found $PRETTY_NAME)" >&2; exit 1; }
  command -v clpctl >/dev/null || { echo 'CloudPanel is not installed' >&2; exit 1; }
  [[ $SRC == /root/cloudpanel-src ]] || echo "note: running from $SRC (deploy staging tree is /root/cloudpanel-src)"
  if ! timeout 30 clpctl db:show:master-credentials </dev/null 2>/dev/null | grep -q 'User Name'; then
    echo 'clpctl master credentials unavailable: create the CloudPanel admin in its web UI first' >&2
    exit 1
  fi
}

phase_packages() {
  say 'packages'
  apt-get update -q
  apt-get install -y -q postgresql postgresql-contrib git python3-venv sqlite3 rsync jq \
    docker.io docker-compose-v2 docker-buildx python3-yaml fail2ban build-essential fonts-dejavu-core
  systemctl enable --now docker postgresql >/dev/null
  # Site preview screenshots (cloudpanel-shot); optional, the card stays
  # text-only without it, so a snap failure must not stop the install.
  # Under sudo, snap picks the invoking user from SUDO_* and fails on that
  # user's ~/.snap/auth.json (seen in the 2026-11-26 rehearsal): clear them.
  [[ -x /snap/bin/chromium ]] || env -u SUDO_USER -u SUDO_UID -u SUDO_GID -u SUDO_COMMAND HOME=/root snap install chromium >/dev/null || echo 'warn: chromium snap not installed (previews text-only)' >&2
  pg_lsclusters
  docker version --format 'docker {{.Server.Version}} ({{.Server.Arch}})'
}

phase_postgres() {
  say 'postgres'
  bash ops/setup-control-postgres.sh
}

phase_mariadb() {
  say 'mariadb admin credentials'
  local cnf=/etc/cloudpanel-control/mariadb-admin.cnf
  install -d -o root -g root -m 755 /etc/cloudpanel-control
  if [[ -f $cnf ]]; then
    echo "$cnf exists (kept)"
  else
    # Parse CloudPanel's master credentials table without echoing it.
    timeout 30 clpctl db:show:master-credentials </dev/null 2>/dev/null | python3 -c '
import os, re, sys
rows = dict(re.findall(r"^\|\s*(Host|User Name|Password|Port)\s*\|\s*(\S+)\s*\|", sys.stdin.read(), re.M))
if set(rows) != {"Host", "User Name", "Password", "Port"}:
    sys.exit("could not parse clpctl master credentials")
path = "/etc/cloudpanel-control/mariadb-admin.cnf"
fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
with os.fdopen(fd, "w") as handle:
    handle.write("[client]\nhost=%s\nport=%s\nuser=%s\npassword=%s\n" % (
        rows["Host"], rows["Port"], rows["User Name"], rows["Password"]))
'
    chown root:root "$cnf"; chmod 600 "$cnf"
    echo "$cnf written (0600 root)"
  fi
  mariadb --defaults-extra-file="$cnf" -NBe 'SELECT CONCAT("mariadb ok: ", VERSION())'
}

phase_trim() {
  say 'trim unused services'
  if systemctl list-unit-files varnish.service >/dev/null 2>&1; then
    bash ops/disable-varnish.sh || echo 'varnish: left as is (see output)'
  fi
  if systemctl list-unit-files proftpd.service >/dev/null 2>&1; then
    systemctl disable --now proftpd.service && echo 'proftpd disabled (SFTP-only)'
  fi
}

phase_deploy() {
  say 'deploy control plane'
  bash ops/deploy-control-api.sh
  # The deploy only reconciles panel-managed sites; a fresh host also needs
  # the shared php<v>-fpm resource envelopes and INI on every stock pool.
  /usr/local/sbin/cloudpanel-php-hardening reconcile --all --apply >/dev/null
  /usr/local/sbin/cloudpanel-php-hardening reconcile --all --dry-run \
    | python3 -c 'import json,sys; print("php hardening drift:", json.load(sys.stdin)["drift_count"])'
}

phase_panel() {
  say "public panel https://$PANEL_DOMAIN"
  [[ $PANEL_DOMAIN =~ ^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$ ]] \
    || { echo 'set PANEL_DOMAIN' >&2; exit 2; }
  local ip resolved vhost dropin=/etc/systemd/system/cloudpanel-control.service.d/public.conf
  ip=$(curl -fsS --max-time 10 https://api.ipify.org || true)
  resolved=$(getent ahostsv4 "$PANEL_DOMAIN" | awk 'NR==1{print $1}')
  [[ -n $ip && $resolved == "$ip" ]] \
    || { echo "$PANEL_DOMAIN resolves to '$resolved', this host is '$ip': fix the (grey) A record first" >&2; exit 1; }

  # API behind the local nginx: secure cookie, browser origin, and the real
  # client address only from the local proxy (site users cannot reach :18080,
  # the egress policy rejects it).
  install -d -m 755 /etc/systemd/system/cloudpanel-control.service.d
  cat > "$dropin.tmp" <<EOF
# Managed by bootstrap-server.sh: public panel on https://$PANEL_DOMAIN
[Service]
Environment=CONTROL_COOKIE_SECURE=1
Environment=CONTROL_BROWSER_ORIGINS=https://$PANEL_DOMAIN
ExecStart=
ExecStart=/opt/cloudpanel-control/venv/bin/uvicorn app:app --host 127.0.0.1 --port 18080 --workers 1 --no-access-log --proxy-headers --forwarded-allow-ips 127.0.0.1
EOF
  if ! cmp -s "$dropin.tmp" "$dropin"; then
    mv "$dropin.tmp" "$dropin"; chmod 644 "$dropin"
    systemctl daemon-reload
    systemctl restart cloudpanel-control.service
  else
    rm -f "$dropin.tmp"
  fi

  vhost=/etc/nginx/sites-enabled/$PANEL_DOMAIN.conf
  if [[ ! -f $vhost ]]; then
    local pw
    pw="$(openssl rand -base64 30 | tr -dc A-Za-z0-9 | cut -c1-28)Aa1"
    timeout 120 clpctl site:add:reverse-proxy --domainName="$PANEL_DOMAIN" \
      --reverseProxyUrl=http://127.0.0.1:18080 --siteUser="$PANEL_PROXY_USER" \
      --siteUserPassword="$pw" </dev/null
    unset pw
    # The proxy site's Linux account is never used to log in.
    passwd -l "$PANEL_PROXY_USER" >/dev/null
    usermod -s /usr/sbin/nologin "$PANEL_PROXY_USER"
  fi
  # Loopback-only API paths must never be reachable through the proxy.
  if ! grep -q 'katman-panel-guard' "$vhost"; then
    python3 - "$vhost" <<'PY'
import re, sys
path = sys.argv[1]
text = open(path).read()
guard = ('  # katman-panel-guard: loopback-only API paths\n'
         '  location ^~ /internal/ { return 404; }\n')
new, count = re.subn(r'(?m)^(\s*server_name\s+[^;]+;\s*\n)', lambda m: m.group(1) + guard, text)
if not count:
    sys.exit('server_name not found in panel vhost')
open(path, 'w').write(new)
PY
  fi
  nginx -t -q && systemctl reload nginx
  if ! openssl x509 -noout -issuer -in "/etc/nginx/ssl-certificates/$PANEL_DOMAIN.crt" 2>/dev/null | grep -qi "let's encrypt"; then
    timeout 300 clpctl lets-encrypt:install:certificate --domainName="$PANEL_DOMAIN" </dev/null
  fi
  # clpctl writes the certificate; make sure the running nginx serves it.
  nginx -t -q && systemctl reload nginx
  sleep 1
  openssl x509 -noout -issuer -enddate -in "/etc/nginx/ssl-certificates/$PANEL_DOMAIN.crt"
  curl -s -o /dev/null -w "https://$PANEL_DOMAIN/health -> %{http_code}\n" --resolve "$PANEL_DOMAIN:443:127.0.0.1" "https://$PANEL_DOMAIN/health"
  curl -s -o /dev/null -w "https://$PANEL_DOMAIN/internal/metrics.json -> %{http_code} (must be 404)\n" --resolve "$PANEL_DOMAIN:443:127.0.0.1" "https://$PANEL_DOMAIN/internal/metrics.json"
}

phase_dns() {
  say "public authoritative DNS ($DNS_NS1, $DNS_NS2)"
  local host_re='^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$' ip ns
  [[ $DNS_NS1 =~ $host_re && $DNS_NS2 =~ $host_re ]] || { echo 'set DNS_NS1 and DNS_NS2' >&2; exit 2; }
  ip=$(curl -fsS --max-time 10 https://api.ipify.org)
  for ns in "$DNS_NS1" "$DNS_NS2"; do
    [[ $(getent ahostsv4 "$ns" | awk 'NR==1{print $1}') == "$ip" ]] \
      || { echo "$ns must have an A record to $ip (DNS only)" >&2; exit 1; }
  done
  PDNS_LOCAL_ADDRESS=$ip PDNS_LOCAL_PORT=53 PDNS_SOA_NS=$DNS_NS1 bash ops/setup-local-network.sh
  python3 - "$DNS_NS1" "$DNS_NS2" "$ip" <<'PY'
import json, os, sys
path = '/etc/cloudpanel-control/dns.json'
data = {'nameservers': [sys.argv[1], sys.argv[2]], 'public_ip': sys.argv[3]}
tmp = path + '.tmp'
with open(tmp, 'w') as handle:
    json.dump(data, handle, indent=2)
os.chmod(tmp, 0o644)
os.replace(tmp, path)
print('wrote', path, data)
PY
  ufw allow 53/udp comment 'authoritative dns' >/dev/null
  ufw allow 53/tcp comment 'authoritative dns' >/dev/null
  systemctl is-active pdns
  dig +short +norecurse @"$ip" "$DNS_NS1" A || true
  # never an open resolver
  if dig +short @"$ip" example.com A 2>/dev/null | grep -q .; then
    echo 'PowerDNS answered a foreign name: recursion must be off' >&2; exit 1
  fi
  echo "recursion: off (foreign names unanswered)"
}

phase_mail() {
  say 'mail'
  # Mail hostname: the public panel name, or the host's own name on a host
  # without one (test VM); the cutover to public mail needs a real name anyway.
  local mail_host=${PANEL_DOMAIN:-$(hostname -f)}
  # A bare host name (test VM: "panel") is not a valid mail FQDN.
  [[ $mail_host == *.* ]] || mail_host=$mail_host.test
  # Never re-run the installer on a host that already has the managed stack:
  # it would re-render in dev mode and could close a public mail server.
  if [[ -f /etc/postfix/main.cf ]] && head -1 /etc/postfix/main.cf | grep -q 'cloudpanel-mail-helper'; then
    echo 'mail stack already installed; mode and listeners left unchanged'
  else
    bash ops/mail-server/install.sh --install --mode dev --hostname "$mail_host" --no-relay
  fi
  # Mail TLS = the panel's Let's Encrypt certificate (same host); no ACME/DNS-01.
  # Without a public panel domain there is no certificate to copy: the sync
  # unit would fail on every certificate change (2026-11-26 rehearsal).
  if [[ -n $PANEL_DOMAIN ]]; then
    if [[ ! -f /etc/cloudpanel-mail/tls-source.conf ]]; then
      install -d -o root -g root -m 755 /etc/cloudpanel-mail
      printf 'MAIL_HOST=%s\n' "$PANEL_DOMAIN" > /etc/cloudpanel-mail/tls-source.conf
      chmod 644 /etc/cloudpanel-mail/tls-source.conf
    fi
    systemctl enable --now cloudpanel-mail-tls-sync.path >/dev/null
    /usr/local/sbin/cloudpanel-mail-tls-from-panel || echo 'warn: mail TLS copy failed (panel certificate missing?)' >&2
  else
    echo 'mail TLS: no public panel domain, nothing to copy (loopback mail only)'
  fi
  if ! dpkg -s rspamd >/dev/null 2>&1; then
    bash ops/mail-server/extras-install.sh --confirm
  fi
  bash ops/mail-server/fail2ban-mail.sh || echo 'warn: fail2ban-mail failed' >&2
  if [[ -x /usr/local/sbin/cloudpanel-mail-limit ]]; then
    /usr/local/sbin/cloudpanel-mail-limit apply >/dev/null || echo 'warn: mail limit apply failed' >&2
    systemctl enable --now cloudpanel-mail-limit.timer >/dev/null
  fi
}

phase_localdns() {
  say 'local DNS (loopback 127.0.0.1:1053, no public nameservers)'
  bash ops/setup-local-network.sh
}

phase_admin() {
  say 'panel superadmin'
  local out
  out=$(/usr/local/sbin/cloudpanel-bootstrap-admin --generate)
  # The JSON carries the password: hand it over in the environment (root-only
  # /proc/<pid>/environ) and parse it in Python; it is never echoed.
  KATMAN_ADMIN_JSON=$out python3 - "$CREDENTIALS" "$PANEL_DOMAIN" <<'PY'
import json, os, sys
data = json.loads(os.environ.pop('KATMAN_ADMIN_JSON'))
if data.get('status') != 'created':
    print('panel superadmin already exists; nothing written')
    sys.exit(0)
path, domain = sys.argv[1], sys.argv[2]
url = ('https://%s' % domain) if domain else 'ssh -L 18880:127.0.0.1:18080 <sunucu>, sonra http://127.0.0.1:18880/'
block = ('[Katman paneli]\nadres: %s\nkullanici: %s\nsifre: %s\n'
         'Ilk giriste sifreyi degistirin ve 2FA acin.\n\n' % (url, data['username'], data['password']))
fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW, 0o600)
with os.fdopen(fd, 'a') as handle:
    handle.write(block)
os.chmod(path, 0o600)
print('panel superadmin "%s" created; credentials in %s (root 0600)' % (data['username'], path))
PY
  unset out
}

phase_fail2ban() {
  say 'fail2ban (sshd)'
  cat > /etc/fail2ban/jail.d/katman.conf <<'EOF'
# Managed by bootstrap-server.sh
[DEFAULT]
backend = systemd
banaction = ufw

[sshd]
enabled  = true
maxretry = 5
findtime = 10m
bantime  = 1h
EOF
  systemctl enable --now fail2ban >/dev/null
  systemctl restart fail2ban
  sleep 2
  fail2ban-client status sshd | sed -n '1,8p'
}

phase_hardening() {
  say 'host hardening'
  if grep -qE '^(ssh-|ecdsa-|sk-)' /root/.ssh/authorized_keys 2>/dev/null; then
    bash "$SRC/ops/install-host-hardening.sh" ssh updates logrotate journal
  else
    echo 'no root SSH key: password login left on'
    bash "$SRC/ops/install-host-hardening.sh" updates logrotate journal
  fi
}

phase_finish() {
  say 'finish'
  # CloudPanel's installer opens 8433:8443 to the world; its UI is only ever
  # used through an SSH tunnel (cloudpanel-clp-ui), so the rule is pure risk.
  # On cp1 it was removed by hand; the 2026-11-26 rehearsal found it still open.
  if command -v ufw >/dev/null && ufw status | grep -q '^8433:8443/tcp'; then
    ufw delete allow 8433:8443/tcp >/dev/null
  fi
  [[ -x /usr/local/sbin/cloudpanel-clp-ui ]] && /usr/local/sbin/cloudpanel-clp-ui off
  systemctl --failed --no-legend
  for unit in cloudpanel-control cloudpanel-metrics cloudpanel-egress nginx mariadb postgresql docker fail2ban; do
    printf '%-20s %s\n' "$unit" "$(systemctl is-active "$unit")"
  done
  free -m | sed -n 1,3p
  cat <<EOF

Next:
  1. Login details (CloudPanel + panel superadmin): sudo cat $CREDENTIALS
     Change both passwords at first login, enroll 2FA, then delete the file.
  2. Panel: ${PANEL_DOMAIN:+https://$PANEL_DOMAIN}${PANEL_DOMAIN:-ssh -L 18880:127.0.0.1:18080 <host>, then http://127.0.0.1:18880/}
EOF
  [[ -z $PANEL_DOMAIN ]] || cat <<EOF
  3. Public mail (after PTR = $PANEL_DOMAIN and the MX/SPF/DKIM records exist):
       sudo bash ops/mail-server/cutover.sh --apply --confirm $PANEL_DOMAIN \\
         --mail-domain <first domain> --dns-source public
     (opens 25/587/465/143/993 in ufw and runs the smoke checks)
EOF
}

preflight
want packages && phase_packages
want postgres && phase_postgres
want mariadb && phase_mariadb
want trim && phase_trim
want deploy && phase_deploy
want panel && phase_panel
want dns && phase_dns
want localdns && phase_localdns
want mail && phase_mail
want fail2ban && phase_fail2ban
want hardening && phase_hardening
want admin && phase_admin
want finish && phase_finish
say 'done'
