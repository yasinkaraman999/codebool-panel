#!/usr/bin/env bash
# Build nginx 1.30.6 from the pinned source with the same layout CloudPanel
# uses, so ops/waf/build-modsecurity.sh can run unmodified inside the fixture.
set -euo pipefail
set +x

NGINX_VERSION=1.30.6
NGINX_SHA256=3cf46f5ed7504d460125866b7bea99fb357f31d887e2e63b35503310e9b8b6c8
WORK=$(mktemp -d /usr/src/nginx-build.XXXXXX)

cd "$WORK"
curl -fsSL -o nginx.tar.gz "https://nginx.org/download/nginx-$NGINX_VERSION.tar.gz"
echo "$NGINX_SHA256  nginx.tar.gz" | sha256sum -c - >/dev/null
tar -xzf nginx.tar.gz
cd "nginx-$NGINX_VERSION"
./configure \
  --prefix=/usr/share/nginx \
  --conf-path=/etc/nginx/nginx.conf \
  --sbin-path=/usr/sbin/nginx \
  --pid-path=/run/nginx.pid \
  --lock-path=/var/lock/nginx.lock \
  --http-log-path=/var/log/nginx/access.log \
  --error-log-path=/var/log/nginx/error.log \
  --http-client-body-temp-path=/var/lib/nginx/body \
  --http-fastcgi-temp-path=/var/lib/nginx/fastcgi \
  --http-proxy-temp-path=/var/lib/nginx/proxy \
  --http-scgi-temp-path=/var/lib/nginx/scgi \
  --http-uwsgi-temp-path=/var/lib/nginx/uwsgi \
  --modules-path=/usr/lib/nginx/modules \
  --with-compat --with-threads --with-pcre-jit \
  --with-http_ssl_module --with-http_v2_module --with-http_realip_module \
  --with-http_auth_request_module --with-http_stub_status_module >/dev/null
make -j"$(nproc)" >/dev/null
make install >/dev/null

mkdir -p /var/lib/nginx/body /var/lib/nginx/fastcgi /var/lib/nginx/proxy \
  /var/lib/nginx/scgi /var/lib/nginx/uwsgi /etc/nginx/modules-enabled \
  /etc/nginx/sites-enabled /var/log/nginx /srv/www
printf 'ok\n' >/srv/www/index.html
cat >/etc/nginx/nginx.conf <<'CONF'
include /etc/nginx/modules-enabled/*.conf;
events { worker_connections 256; }
http {
    include /etc/nginx/mime.types;
    access_log /var/log/nginx/access.log;
    error_log /var/log/nginx/error.log notice;
    include /etc/nginx/sites-enabled/*.conf;
}
CONF
nginx -V 2>&1 | tr ' ' '\n' | grep -E 'with-compat|modules-path|nginx/'
rm -rf "$WORK"
