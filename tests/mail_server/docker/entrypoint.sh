#!/bin/bash
set -euo pipefail

mkdir -p /var/vmail/test.local/user/Maildir/{cur,new,tmp}
chown -R vmail:vmail /var/vmail
rm -f /tmp/relay.eml

python3 /opt/mailtest/sink.py &
SINK=$!
trap 'kill $SINK 2>/dev/null || true' EXIT

dovecot
newaliases >/dev/null 2>&1 || true
postfix check >/dev/null 2>&1 || true
postfix start

sleep 1
set +e
python3 /opt/mailtest/test_delivery.py
RC=$?
set -e
postfix stop >/dev/null 2>&1 || true
if [[ $RC -ne 0 ]]; then
  echo "=== dovecot.log ==="
  tail -40 /var/log/dovecot.log 2>/dev/null || true
fi
exit $RC
