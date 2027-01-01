#!/usr/bin/env bash
# cloudpanel-mail-resolver: local recursive DNS resolver for rspamd only.
#
# DNS blocklists (Spamhaus ZEN/DBL, URIBL, SURBL) refuse queries that arrive
# through public resolvers such as 1.1.1.1 / 8.8.8.8 and answer
# 127.255.255.254 ("blocked"), so rspamd's RBL checks silently do nothing.
# This installs Unbound on 127.0.0.1:5335 (not :53: systemd-resolved and
# PowerDNS keep theirs; the host's own resolv.conf is not touched). Site users
# cannot reach it: 5335 is not in the egress loopback allow-list.
# Idempotent; afterwards the mail helper points rspamd at it (reconcile).
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo 'root gerekli' >&2; exit 1; }
CONF=/etc/unbound/unbound.conf.d/katman-rspamd.conf

if ! command -v unbound >/dev/null; then
  DEBIAN_FRONTEND=noninteractive apt-get install -y -q --no-install-recommends unbound >/dev/null
fi
# The package's resolvconf hook would advertise Unbound as the system
# resolver; this one is for rspamd only.
systemctl disable --now unbound-resolvconf.service >/dev/null 2>&1 || true
systemctl mask unbound-resolvconf.service >/dev/null 2>&1 || true

want=$(cat <<'CONF'
# Managed by cloudpanel-mail-resolver -- do not edit by hand.
# Recursive resolver for rspamd's DNSBL lookups (loopback only).
server:
  interface: 127.0.0.1
  port: 5335
  do-ip6: no
  access-control: 0.0.0.0/0 refuse
  access-control: 127.0.0.0/8 allow
  num-threads: 1
  msg-cache-size: 8m
  rrset-cache-size: 16m
  prefetch: yes
  qname-minimisation: yes
  hide-identity: yes
  hide-version: yes
CONF
)
changed=0
if [[ ! -f $CONF ]] || [[ $(cat "$CONF") != "$want" ]]; then
  install -d -m 755 /etc/unbound/unbound.conf.d
  printf '%s\n' "$want" > "$CONF.tmp"
  chmod 644 "$CONF.tmp"
  mv -f "$CONF.tmp" "$CONF"
  changed=1
fi
unbound-checkconf >/dev/null
systemctl enable unbound >/dev/null 2>&1
if [[ $changed -eq 1 ]] || ! systemctl is-active --quiet unbound; then
  systemctl restart unbound
fi
command -v dig >/dev/null || { echo 'rspamd çözücüsü 127.0.0.1:5335 kuruldu'; exit 0; }
for _ in $(seq 1 10); do
  dig +time=2 +tries=1 +short @127.0.0.1 -p 5335 . NS >/dev/null 2>&1 && break
  sleep 1
done
answer=$(dig +time=3 +tries=2 +short @127.0.0.1 -p 5335 2.0.0.127.zen.spamhaus.org A | tr '\n' ' ')
echo "rspamd çözücüsü 127.0.0.1:5335 hazır (Spamhaus test kaydı: ${answer:-yanıt yok})"
