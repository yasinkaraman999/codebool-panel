#!/usr/bin/env bash
# fail2ban jails for the public mail stack: SMTP AUTH (postfix-sasl) and
# IMAP/POP3 login (dovecot; 143/993/110/995 share one auth log). Same policy as sshd: 5 failures / 10 min -> 1 h ban
# through ufw. Idempotent; refuses when postfix/dovecot are not installed.
# The shared webmail container logs in from the docker bridge; that address is
# never banned (it would lock out every webmail user). Webmail brute force is
# caught by the roundcube jail on the real client IP instead.
set -euo pipefail
[[ $(id -u) == 0 ]] || { echo 'Run as root' >&2; exit 1; }
command -v postconf >/dev/null && command -v doveconf >/dev/null \
  || { echo 'fail2ban-mail: postfix/dovecot not installed' >&2; exit 1; }
# Roundcube logs the docker gateway as the peer and appends the headers nginx
# sets; nginx overwrites X-Real-IP with $remote_addr, so it is the client.
cat > /etc/fail2ban/filter.d/katman-roundcube.conf <<'FILTER'
# Managed by ops/mail-server/fail2ban-mail.sh
[Definition]
# Greedy .* takes the LAST X-Real-IP, the one Roundcube appends after the
# (attacker-controlled) username.
failregex = <\w+> Failed login for .* from \S+ \(X-Real-IP: <HOST>[,)]
ignoreregex =
FILTER
cat > /etc/fail2ban/jail.d/katman-mail.conf <<'JAIL'
# Managed by ops/mail-server/fail2ban-mail.sh
[postfix-sasl]
enabled  = true
backend  = systemd
filter   = postfix[mode=auth]
ignoreip = 127.0.0.1/8 ::1 172.17.0.0/16
port     = smtp,submission,submissions,imap,imaps,pop3,pop3s
maxretry = 5
findtime = 10m
bantime  = 1h

[dovecot]
enabled  = true
# dovecot.conf sets log_path/info_log_path: login failures ("imap-login:" /
# "pop3-login: ... auth failed") are info lines in dovecot-info.log and never
# reach the journal, so this jail reads the files, not systemd.
backend  = auto
logpath  = /var/log/dovecot-info.log
           /var/log/dovecot.log
ignoreip = 127.0.0.1/8 ::1 172.17.0.0/16
port     = imap,imaps,pop3,pop3s,submission,submissions
maxretry = 5
findtime = 10m
bantime  = 1h

[katman-roundcube]
enabled  = true
backend  = auto
filter   = katman-roundcube
logpath  = /var/log/cloudpanel-webmail/userlogins.log
port     = http,https
maxretry = 5
findtime = 10m
bantime  = 1h
JAIL
install -d -o www-data -g www-data -m 750 /var/log/cloudpanel-webmail
touch /var/log/cloudpanel-webmail/userlogins.log
chown www-data:www-data /var/log/cloudpanel-webmail/userlogins.log
# A missing logpath would stop the dovecot jail from loading.
for log in /var/log/dovecot.log /var/log/dovecot-info.log; do
  [[ -e $log ]] || install -o root -g root -m 0640 /dev/null "$log"
done
systemctl restart fail2ban
sleep 2
fail2ban-client status | sed -n '1,4p'
