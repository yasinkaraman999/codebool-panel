#!/usr/bin/env bash
# CloudPanel local mail stack installer (Postfix + Dovecot + OpenDKIM).
#
#   install.sh --dry-run [options]   print the plan, change nothing
#   install.sh --install [options]   install/repair the stack (root)
#   install.sh --remove  [options]   stop and uninstall the managed pieces
#
# Dev mode is the default: every listener stays on 127.0.0.1, inbound SMTP is
# not exposed and UFW is not touched. Public mode is an explicit opt-in for the
# static-IP cutover (see docs/mail-server.md).
set -euo pipefail

ROOT=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
SRC_DIR="$ROOT/ops/mail-server"
TEMPLATE_DIR="$SRC_DIR/templates"
HELPER_SRC="$SRC_DIR/cloudpanel-mail-helper"
SYSTEMD_DIR="$ROOT/ops/systemd"

ACTION=""
MODE="dev"
DB_NAME="cloudpanel_control"
MAIL_HOSTNAME=""
RELAY_HOST="mail.acmehost.example"
RELAY_PORT="587"
RELAY_TLS="1"
NO_RELAY="0"
LAN_CIDR="${MAIL_LAN_CIDR:-}"
NO_APT="0"
PURGE="0"
VMAIL_UID=5000
VMAIL_GID=5000
MIN_MEM_KB=409600
PACKAGES=(
  postfix postfix-pgsql
  dovecot-core dovecot-imapd dovecot-pop3d dovecot-lmtpd dovecot-pgsql
  opendkim opendkim-tools
  mailutils
)

usage() {
  cat <<'EOF'
Usage: install.sh <--dry-run|--install|--remove> [options]

  --mode dev|public      dev (default, loopback only) or public listeners
  --db-name NAME         PostgreSQL database (default: cloudpanel_control)
  --hostname FQDN        mail hostname (default: hostname -f)
  --relay-host HOST      smarthost for outbound (default: mail.acmehost.example)
  --relay-port PORT      smarthost port (default: 587)
  --relay-no-tls         disable STARTTLS to the smarthost
  --no-relay             do not configure a relayhost
  --lan-cidr CIDR        public mode: restrict UFW mail ports to CIDR
  --no-apt               skip package installation (assume installed)
  --purge                with --remove: also purge the mail packages
  --dry-run|--install|--remove
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --dry-run|--install|--remove) ACTION="${1#--}"; shift ;;
    --preflight) ACTION="preflight"; shift ;;
    --mode) MODE="${2:?}"; shift 2 ;;
    --db-name) DB_NAME="${2:?}"; shift 2 ;;
    --hostname) MAIL_HOSTNAME="${2:?}"; shift 2 ;;
    --relay-host) RELAY_HOST="${2:?}"; shift 2 ;;
    --relay-port) RELAY_PORT="${2:?}"; shift 2 ;;
    --relay-no-tls) RELAY_TLS="0"; shift ;;
    --no-relay) NO_RELAY="1"; shift ;;
    --lan-cidr) LAN_CIDR="${2:?}"; shift 2 ;;
    --no-apt) NO_APT="1"; shift ;;
    --purge) PURGE="1"; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "install.sh: unknown option $1" >&2; usage >&2; exit 2 ;;
  esac
done

[[ -n "$ACTION" ]] || { usage >&2; exit 2; }
[[ "$MODE" == "dev" || "$MODE" == "public" ]] || { echo "invalid --mode" >&2; exit 2; }
[[ "$DB_NAME" =~ ^[a-z_][a-z0-9_]{0,62}$ ]] || { echo "invalid --db-name" >&2; exit 2; }
[[ "$RELAY_PORT" =~ ^[0-9]+$ ]] || { echo "invalid --relay-port" >&2; exit 2; }
[[ "$NO_RELAY" == "1" ]] || [[ "$RELAY_HOST" =~ ^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$ ]] \
  || { echo "invalid --relay-host" >&2; exit 2; }
if [[ -n "$LAN_CIDR" ]]; then
  python3 -c 'import ipaddress,sys; ipaddress.ip_network(sys.argv[1], strict=False)' "$LAN_CIDR" 2>/dev/null \
    || { echo "invalid --lan-cidr: $LAN_CIDR" >&2; exit 2; }
fi

if [[ -z "$MAIL_HOSTNAME" ]]; then
  MAIL_HOSTNAME=$(hostname -f 2>/dev/null || hostname 2>/dev/null || echo "mail.example.invalid")
fi
MAIL_HOSTNAME=$(printf '%s' "$MAIL_HOSTNAME" | tr '[:upper:]' '[:lower:]')
[[ "$MAIL_HOSTNAME" =~ ^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?$ ]] \
  || { echo "invalid hostname: $MAIL_HOSTNAME" >&2; exit 2; }

say() { printf '%s\n' "$*"; }
run() { if [[ "$ACTION" == "dry-run" ]]; then say "  + $*"; else "$@"; fi; }
need_root() { [[ ${EUID:-$(id -u)} -eq 0 ]] || { echo "install.sh: must run as root" >&2; exit 1; }; }

preflight() {
  if [[ "${CLOUDPANEL_MAIL_TEST:-0}" != "1" ]]; then
    [[ "$(uname -s)" == "Linux" ]] || { echo "install.sh: Linux required" >&2; exit 1; }
  fi
  local mem memfile
  memfile=${CLOUDPANEL_MAIL_MEMINFO:-/proc/meminfo}
  mem=$(awk '/^MemAvailable:/ {print $2}' "$memfile" 2>/dev/null || echo 0)
  if [[ -z "$mem" || "$mem" -lt "$MIN_MEM_KB" ]]; then
    echo "install.sh: refusing: MemAvailable=${mem:-0}kB < ${MIN_MEM_KB}kB (400 MB guard)" >&2
    exit 1
  fi
  command -v python3 >/dev/null || { echo "python3 required" >&2; exit 1; }
  if command -v getent >/dev/null && ! getent group vmail >/dev/null; then
    if getent passwd "$VMAIL_UID" >/dev/null || getent group "$VMAIL_GID" >/dev/null; then
      echo "install.sh: uid/gid $VMAIL_UID already in use" >&2; exit 1
    fi
  fi
}

install_packages() {
  export DEBIAN_FRONTEND=noninteractive
  if [[ "$NO_APT" == "1" ]]; then
    say "  skipping apt (--no-apt)"
    return
  fi
  say "  installing packages: ${PACKAGES[*]}"
  echo 'postfix postfix/main_mailer_type select Internet Site' | debconf-set-selections
  echo "postfix postfix/mailname string $MAIL_HOSTNAME" | debconf-set-selections
  apt-get update -qq
  # postfix conflicts with msmtp-mta; apt removes the *-mta wrapper package but
  # keeps the msmtp binary and our /usr/sbin/sendmail compatibility path.
  apt-get install -y --no-install-recommends "${PACKAGES[@]}"
  # msmtp-mta is gone, Postfix owns /usr/sbin/sendmail. Repair the binary if a
  # previous msmtp-mta alternative left a symlink in its place.
  if [[ -L /usr/sbin/sendmail ]] || ! /usr/sbin/sendmail -bp >/dev/null 2>&1; then
    say "  restoring Postfix /usr/sbin/sendmail (MTA handover)"
    apt-get install --reinstall -y postfix >/dev/null
  fi
}

setup_generic_map() {
  # Local (cron/systemd) mail keeps the previous notification sender, while
  # virtual mailbox senders are never rewritten (smtp_generic_maps is applied
  # by the SMTP client, not by smtpd).
  local notify_from=""
  if [[ -r /etc/msmtprc ]]; then
    notify_from=$(awk 'tolower($1)=="from" {print $2; exit}' /etc/msmtprc || true)
  fi
  if [[ -n "$notify_from" && "$notify_from" == *@* ]]; then
    {
      echo "# Managed by ops/mail-server/install.sh"
      echo "root@$MAIL_HOSTNAME $notify_from"
      echo "root $notify_from"
      echo "www-data@$MAIL_HOSTNAME $notify_from"
      echo "cron@$MAIL_HOSTNAME $notify_from"
    } >/etc/postfix/generic
    postmap /etc/postfix/generic
  else
    : >/etc/postfix/generic
    postmap /etc/postfix/generic
  fi
}

create_accounts() {
  if ! getent group vmail >/dev/null; then
    groupadd --system --gid "$VMAIL_GID" vmail
  fi
  if ! getent passwd vmail >/dev/null; then
    useradd --system --uid "$VMAIL_UID" --gid "$VMAIL_GID" --home-dir /var/vmail \
      --shell /usr/sbin/nologin vmail
  fi
  if ! getent passwd cloudpanel-mail >/dev/null; then
    useradd --system --home-dir /var/lib/cloudpanel-mail --shell /usr/sbin/nologin \
      --user-group cloudpanel-mail
  fi
  install -d -m 0700 -o vmail -g vmail /var/vmail
  install -d -m 0750 -o root -g root /var/lib/cloudpanel-mail
  install -d -m 0700 -o root -g root /etc/cloudpanel-mail
  install -d -m 0755 -o root -g root /etc/ssl/mail
  install -d -m 0750 -o opendkim -g opendkim /etc/opendkim /etc/opendkim/keys
  install -d -m 0755 -o root -g root /var/backups/cloudpanel-mail
}

setup_postgres() {
  if ! systemctl is-active --quiet postgresql 2>/dev/null && ! pg_isready -q 2>/dev/null; then
    say "  PostgreSQL is not running; skipping role/grant setup"
    return
  fi
  say "  PostgreSQL role, grants and peer mapping for cloudpanel-mail"
  sudo -u postgres psql -X -q -v ON_ERROR_STOP=1 <<SQL
DO \$\$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'cloudpanel-mail') THEN
    CREATE ROLE "cloudpanel-mail" LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE;
  END IF;
END
\$\$;
GRANT CONNECT ON DATABASE "$DB_NAME" TO "cloudpanel-mail";
GRANT USAGE ON SCHEMA public TO "cloudpanel-mail";
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO "cloudpanel-mail";
ALTER DEFAULT PRIVILEGES IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO "cloudpanel-mail";
ALTER DEFAULT PRIVILEGES IN SCHEMA public
  GRANT USAGE, SELECT ON SEQUENCES TO "cloudpanel-mail";
SQL
  sudo -u postgres psql -X -q -v ON_ERROR_STOP=1 -d "$DB_NAME" <<'SQL'
DO $$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY['mail_domains','mailboxes','mail_aliases',
                            'mail_settings','mail_hosting_settings'] LOOP
    IF to_regclass('public.'||t) IS NOT NULL THEN
      EXECUTE format('GRANT SELECT, INSERT, UPDATE, DELETE ON %I TO "cloudpanel-mail"', t);
    END IF;
  END LOOP;
  IF to_regclass('public.mail_service_state') IS NOT NULL THEN
    EXECUTE 'GRANT SELECT, INSERT, UPDATE, DELETE ON mail_service_state TO "cloudpanel-mail"';
  END IF;
  IF to_regclass('public.mail_events') IS NOT NULL THEN
    EXECUTE 'GRANT SELECT, INSERT ON mail_events TO "cloudpanel-mail"';
  END IF;
  -- M2 extras (migration 029): the helper renders forwarders, vacation,
  -- webmail, spam and DKIM rotation from these; it only reads them.
  -- Suspension (migration 045): Postfix/Dovecot read hostname+status of panel
  -- domains to defer mail and refuse logins for suspended domains.
  IF to_regclass('public.domains') IS NOT NULL THEN
    EXECUTE 'GRANT SELECT (hostname, status) ON domains TO "cloudpanel-mail"';
  END IF;
  FOREACH t IN ARRAY ARRAY['mail_forwarders','mail_autoresponders',
                            'mail_webmail_settings','mail_webmail_domains',
                            'mail_spam_settings','mail_spam_domains',
                            'mail_dkim_selectors'] LOOP
    IF to_regclass('public.'||t) IS NOT NULL THEN
      EXECUTE format('GRANT SELECT ON %I TO "cloudpanel-mail"', t);
    END IF;
  END LOOP;
END
$$;
SQL

  local hba ident
  hba=$(sudo -u postgres psql -Atc 'show hba_file')
  ident=$(sudo -u postgres psql -Atc 'show ident_file')
  if ! grep -q 'BEGIN cloudpanel-mail' "$ident" 2>/dev/null; then
    cp -a "$ident" "${ident}.bak.cloudpanel-mail"
    cat >>"$ident" <<'EOF'

# BEGIN cloudpanel-mail (managed by ops/mail-server/install.sh)
cloudpanel_mail cloudpanel-mail cloudpanel-mail
cloudpanel_mail postfix       cloudpanel-mail
cloudpanel_mail dovecot       cloudpanel-mail
cloudpanel_mail root          cloudpanel-mail
# END cloudpanel-mail
EOF
  fi
  if ! grep -q 'cloudpanel_mail' "$hba" 2>/dev/null; then
    cp -a "$hba" "${hba}.bak.cloudpanel-mail"
    python3 - "$hba" <<'PY'
import sys
path = sys.argv[1]
lines = open(path, encoding='utf-8').read().splitlines()
needle = 'local   all             all                                     peer'
out = []
done = False
for line in lines:
    if not done and line.strip().startswith('local') and line.rstrip().endswith('peer') and 'replication' not in line:
        out.append('local   all             "cloudpanel-mail"                     peer map=cloudpanel_mail')
        done = True
    out.append(line)
if not done:
    out.append('local   all             "cloudpanel-mail"                     peer map=cloudpanel_mail')
open(path, 'w', encoding='utf-8').write('\n'.join(out) + '\n')
PY
  fi
  pg_ctlcluster 16 main reload 2>/dev/null || systemctl reload postgresql 2>/dev/null || true
}

install_helper() {
  say "  helper -> /usr/local/sbin/cloudpanel-mail-helper"
  install -o root -g root -m 0755 "$HELPER_SRC" /usr/local/sbin/cloudpanel-mail-helper
  install -d -o root -g root -m 0755 /usr/local/share/cloudpanel-mail
  install -d -o root -g root -m 0755 /usr/local/share/cloudpanel-mail/templates
  for tpl in "$TEMPLATE_DIR"/*; do
    install -o root -g root -m 0644 "$tpl" /usr/local/share/cloudpanel-mail/templates/
  done
  cat >/etc/cloudpanel-mail/helper.json <<EOF
{
  "db_name": "$DB_NAME",
  "mode": "$MODE",
  "hostname": "$MAIL_HOSTNAME",
  "relayhost": "$([[ "$NO_RELAY" == "1" ]] && echo "" || echo "$RELAY_HOST")",
  "relay_port": $RELAY_PORT,
  "relay_tls": $([[ "$RELAY_TLS" == "1" ]] && echo true || echo false),
  "firewall_source": "$LAN_CIDR",
  "template_dir": "/usr/local/share/cloudpanel-mail/templates",
  "state_dir": "/var/lib/cloudpanel-mail",
  "backup_dir": "/var/backups/cloudpanel-mail",
  "vmail_home": "/var/vmail",
  "dkim_dir": "/etc/opendkim/keys"
}
EOF
  chmod 0600 /etc/cloudpanel-mail/helper.json
}

install_systemd() {
  say "  systemd reconcile/status units"
  install -o root -g root -m 0644 "$SYSTEMD_DIR/cloudpanel-mail-reconcile.service" /etc/systemd/system/
  install -o root -g root -m 0644 "$SYSTEMD_DIR/cloudpanel-mail-reconcile.timer" /etc/systemd/system/
  install -o root -g root -m 0644 "$SYSTEMD_DIR/cloudpanel-mail-status.service" /etc/systemd/system/
  install -o root -g root -m 0644 "$SYSTEMD_DIR/cloudpanel-mail-status.timer" /etc/systemd/system/
  systemctl daemon-reload
  systemctl enable --now cloudpanel-mail-reconcile.timer cloudpanel-mail-status.timer
}

install_sudoers() {
  say "  sudoers -> /etc/sudoers.d/cloudpanel-mail"
  install -o root -g root -m 0440 "$SRC_DIR/sudoers" /etc/sudoers.d/cloudpanel-mail
  visudo -cf /etc/sudoers.d/cloudpanel-mail >/dev/null
}

configure_firewall() {
  command -v ufw >/dev/null || return 0
  local ports=(25 143 993 587 465 110 995)
  if [[ "$MODE" == "public" ]]; then
    for port in "${ports[@]}"; do
      if [[ -n "$LAN_CIDR" ]]; then
        ufw allow from "$LAN_CIDR" to any port "$port" proto tcp >/dev/null 2>&1 || true
      else
        ufw allow "${port}/tcp" >/dev/null 2>&1 || true
      fi
    done
    if [[ -n "$LAN_CIDR" ]]; then
      say "  UFW: mail ports allowed from $LAN_CIDR only (public mode)"
    else
      say "  UFW: mail ports allowed (public mode)"
    fi
  else
    # Remove only the rules this installer owns; 22/80/443 and the rest of the
    # platform firewall are never touched.
    for port in "${ports[@]}"; do
      if ufw status 2>/dev/null | grep -q "^${port}/tcp"; then
        ufw delete allow "${port}/tcp" >/dev/null 2>&1 || true
      fi
    done
    say "  UFW: untouched in dev mode (no mail ports published)"
  fi
}

apply_initial_config() {
  say "  initial apply-config (mode=$MODE, db=$DB_NAME)"
  # The helper (and its reconcile timer) read mail_hosting_settings first;
  # the migration seeds dev-lab defaults (hostname/relay mail.acmehost.example).
  # Persist this install's choices there, or the next reconcile reverts them
  # (seen on production: relayhost pointed back at the server itself).
  local relay tls bind
  relay=$([[ "$NO_RELAY" == "1" ]] && echo "" || echo "$RELAY_HOST")
  tls=$([[ "$RELAY_TLS" == "1" ]] && echo starttls || echo none)
  bind=$([[ "$MODE" == "public" ]] && echo 0.0.0.0 || echo 127.0.0.1)
  sudo -u postgres psql -X -q -v ON_ERROR_STOP=1 -d "$DB_NAME" \
    -v host="$MAIL_HOSTNAME" -v relay="$relay" -v port="$RELAY_PORT" -v tls="$tls" \
    -v mode="$MODE" -v bind="$bind" <<'SQL'
UPDATE mail_hosting_settings
   SET hostname = :'host', relayhost = :'relay', relay_port = :'port'::int,
       relay_tls = :'tls', mode = :'mode', bind_address = :'bind', updated_at = now();
SQL
  printf '%s' "{\"mode\":\"$MODE\",\"hostname\":\"$MAIL_HOSTNAME\",\"relayhost\":\"$([[ "$NO_RELAY" == "1" ]] && echo "" || echo "$RELAY_HOST")\",\"relay_port\":$RELAY_PORT,\"relay_tls\":$([[ "$RELAY_TLS" == "1" ]] && echo true || echo false)}" \
    | /usr/local/sbin/cloudpanel-mail-helper apply-config
}

install_flow() {
  need_root
  preflight
  say "mail stack install: mode=$MODE db=$DB_NAME host=$MAIL_HOSTNAME"
  install_packages
  # Keep the pre-config window loopback-safe: package postinst may have started
  # stock daemons. They are started again after the rendered config is applied.
  systemctl stop postfix dovecot opendkim 2>/dev/null || true
  create_accounts
  setup_generic_map
  setup_postgres
  install_helper
  install_systemd
  install_sudoers
  configure_firewall
  newaliases 2>/dev/null || true
  apply_initial_config
  # Its timer is enabled by the deploy and may have fired between the helper and
  # its database access; run it now that both are there.
  if [[ -f /etc/systemd/system/cloudpanel-mail-names.service ]]; then
    systemctl start cloudpanel-mail-names.service || true
  fi
  say "  starting stack (desired=true)"
  printf '%s' '{"service":"stack","desired":true}' \
    | /usr/local/sbin/cloudpanel-mail-helper service-state
  say "done. dev listeners: 127.0.0.1:25/587 (SMTP), 127.0.0.1:143/993 (IMAP)"
  say "run: cloudpanel-mail-helper status | jq"
}

remove_flow() {
  need_root
  preflight
  say "mail stack remove: mode=$MODE"
  systemctl disable --now cloudpanel-mail-reconcile.timer cloudpanel-mail-status.timer 2>/dev/null || true
  rm -f /etc/systemd/system/cloudpanel-mail-reconcile.service \
        /etc/systemd/system/cloudpanel-mail-reconcile.timer \
        /etc/systemd/system/cloudpanel-mail-status.service \
        /etc/systemd/system/cloudpanel-mail-status.timer
  systemctl daemon-reload 2>/dev/null || true
  for svc in postfix dovecot opendkim; do
    systemctl stop "$svc" 2>/dev/null || true
    systemctl disable "$svc" 2>/dev/null || true
  done
  rm -f /etc/sudoers.d/cloudpanel-mail
  rm -f /usr/local/sbin/cloudpanel-mail-helper
  rm -rf /usr/local/share/cloudpanel-mail
  rm -f /etc/cloudpanel-mail/helper.json
  if command -v msmtp >/dev/null; then
    ln -sfn ../bin/msmtp /usr/sbin/sendmail
    say "  /usr/sbin/sendmail restored to msmtp (Postfix stopped)"
  fi
  if command -v ufw >/dev/null; then
    for port in 25 143 993 587 465 110 995; do
      ufw delete allow "${port}/tcp" >/dev/null 2>&1 || true
    done
  fi
  if [[ "$PURGE" == "1" ]]; then
    say "  purging mail packages"
    DEBIAN_FRONTEND=noninteractive apt-get remove -y "${PACKAGES[@]}" || true
  fi
  say "kept: /var/vmail, /etc/ssl/mail, /etc/postfix, /etc/dovecot, /var/backups/cloudpanel-mail"
}

dry_run() {
  say "DRY RUN -- no changes"
  say "  action: install (mode=$MODE, db=$DB_NAME, host=$MAIL_HOSTNAME)"
  say "  packages: ${PACKAGES[*]}"
  say "  users: vmail uid/gid $VMAIL_UID, system user cloudpanel-mail"
  say "  dirs: /var/vmail (vmail:vmail), /etc/opendkim/keys (opendkim), /etc/ssl/mail (TLS)"
  say "  helper: /usr/local/sbin/cloudpanel-mail-helper"
  say "  systemd: cloudpanel-mail-{reconcile,status}.{service,timer}"
  say "  postgres: role cloudpanel-mail, pg_ident map cloudpanel_mail"
  say "  MTA: Postfix owns /usr/sbin/sendmail; local senders mapped to notification From"
  say "  listeners: $([[ "$MODE" == "dev" ]] && echo '127.0.0.1:25/587/143/993/110/995' || echo '0.0.0.0:25/587/465, 143/993, 110/995')"
  say "  relay: $([[ "$NO_RELAY" == "1" ]] && echo none || echo "[$RELAY_HOST]:$RELAY_PORT")"
  say "  firewall: $([[ "$MODE" == "public" ]] && echo 'allow 25,143,993,587,465,110,995/tcp' || echo 'no change')"
  say "  RAM guard: refuse below $((MIN_MEM_KB / 1024)) MB available"
}

case "$ACTION" in
  dry-run) dry_run ;;
  preflight) preflight; echo "preflight: ok" ;;
  install) install_flow ;;
  remove) remove_flow ;;
esac
