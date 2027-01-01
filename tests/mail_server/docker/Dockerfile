# Protocol-level harness: real Postfix + Dovecot, static auth (no PostgreSQL).
# Proves SMTP -> LMTP -> Maildir -> IMAP and Postfix relayhost delivery.
FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update \
 && echo 'postfix postfix/main_mailer_type select No configuration' | debconf-set-selections \
 && apt-get install -y --no-install-recommends \
      postfix dovecot-core dovecot-imapd dovecot-lmtpd python3 ca-certificates \
 && rm -rf /var/lib/apt/lists/*

RUN groupadd -g 5000 vmail \
 && useradd -u 5000 -g 5000 -d /var/vmail -s /usr/sbin/nologin vmail \
 && mkdir -p /var/vmail /opt/mailtest \
 && chown -R vmail:vmail /var/vmail

COPY main.cf /etc/postfix/main.cf
COPY master.cf /etc/postfix/master.cf
COPY vmailbox /etc/postfix/vmailbox
COPY dovecot.conf /etc/dovecot/dovecot.conf
COPY users /etc/dovecot/users
COPY sink.py /opt/mailtest/sink.py
COPY test_delivery.py /opt/mailtest/test_delivery.py
COPY entrypoint.sh /entrypoint.sh

RUN postmap /etc/postfix/vmailbox \
 && chown root:dovecot /etc/dovecot/users \
 && chmod 0640 /etc/dovecot/users \
 && chmod +x /entrypoint.sh

EXPOSE 25 143
ENTRYPOINT ["/entrypoint.sh"]
