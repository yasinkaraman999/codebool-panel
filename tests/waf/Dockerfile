# End-to-end WAF fixture: Ubuntu 24.04 ARM64, nginx 1.30.6 built from the
# pinned source, ModSecurity-nginx v1.0.4 built by ops/waf/build-modsecurity.sh,
# OWASP CRS installed by ops/waf/install-crs.sh, vhost patched by
# ops/cloudpanel-waf-nginx.py.
FROM --platform=linux/arm64 ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends \
      build-essential ca-certificates curl libpcre2-dev zlib1g-dev libssl-dev \
      "libmodsecurity3t64=3.0.12-1.1build2" "libmodsecurity-dev=3.0.12-1.1build2" \
      python3 pkg-config >/dev/null

COPY tests/waf/build-nginx.sh /usr/local/sbin/build-nginx
RUN chmod 755 /usr/local/sbin/build-nginx && /usr/local/sbin/build-nginx

COPY ops/waf/build-modsecurity.sh /usr/local/sbin/cloudpanel-waf-build
COPY ops/waf/install-crs.sh /usr/local/sbin/cloudpanel-waf-install-crs
RUN chmod 755 /usr/local/sbin/cloudpanel-waf-build /usr/local/sbin/cloudpanel-waf-install-crs \
 && /usr/local/sbin/cloudpanel-waf-build \
 && /usr/local/sbin/cloudpanel-waf-install-crs

COPY ops/waf/modsecurity-main.conf /etc/nginx/modsecurity/main.conf
COPY ops/waf/site-waf.conf /etc/nginx/modsecurity/site-waf.conf
COPY ops/waf/global-before.conf /etc/nginx/modsecurity/global-before.conf
RUN touch /etc/nginx/modsecurity/docker-apps.conf
COPY ops/cloudpanel-waf-nginx.py /usr/local/sbin/cloudpanel-waf-nginx

RUN install -d -m 755 /etc/nginx/modsecurity/site-mode \
 && install -d -m 750 /var/lib/cloudpanel-waf \
 && install -o root -g www-data -m 640 /dev/null /var/log/nginx/modsec-audit.log \
 && chmod 755 /usr/local/sbin/cloudpanel-waf-nginx

COPY tests/waf/vhost-test.conf /etc/nginx/sites-enabled/test.test.conf
COPY tests/waf/vhost-backend.conf /etc/nginx/sites-enabled/backend.conf

RUN /usr/local/sbin/cloudpanel-waf-nginx apply --domain test.test --no-reload \
 && nginx -t

COPY tests/waf/matrix.sh /opt/waf/matrix.sh
RUN chmod 755 /opt/waf/matrix.sh

CMD ["/opt/waf/matrix.sh"]
