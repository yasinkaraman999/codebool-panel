# Panel TLS certificate (clp-nginx, `:8443`)

The CloudPanel panel is served by a **separate** nginx instance
(`clp-nginx`, config `/home/clp/services/nginx/nginx.conf`, site
`/home/clp/services/nginx/sites-enabled/cloudpanel.conf`). It does not share
the traffic nginx on `:80/:443`.

The listener uses the local test CA (`/etc/cloudpanel-control/local-ca.crt`)
and files:

| Path | Mode | Owner |
|---|---|---|
| `/home/clp/services/nginx/ssl-certificates/cert.crt` | 0644 | root:root |
| `/home/clp/services/nginx/ssl-certificates/private.key` | 0600 | root:root |
| `/var/lib/cloudpanel-local-network/ca/ca.crt` + `ca.key` | 0600 | root:root |

Current leaf: `CN=10.20.55.12`, SANs `IP:10.20.55.12, IP:127.0.0.1,
DNS:localhost`, valid until **2036-11-06** (just under the CA's 2036-11-14).
Because the master process runs as root, the 0600 root-owned key is read before
workers drop to `clp`.

## Rotation

```sh
CERTDIR=/home/clp/services/nginx/ssl-certificates
CA=/etc/cloudpanel-control/local-ca.crt
CAKEY=/var/lib/cloudpanel-local-network/ca/ca.key
W=$(mktemp -d); chmod 700 "$W"

cat > "$W/ext.cnf" <<'EXT'
basicConstraints=critical,CA:FALSE
keyUsage=critical,digitalSignature,keyEncipherment
extendedKeyUsage=serverAuth
subjectAltName=IP:10.20.55.12,IP:127.0.0.1,DNS:localhost
EXT

openssl req -new -newkey rsa:3072 -nodes -sha256 \
  -keyout "$W/private.key" -out "$W/panel.csr" -subj "/CN=10.20.55.12"
openssl x509 -req -in "$W/panel.csr" -CA "$CA" -CAkey "$CAKEY" \
  -set_serial "0x$(openssl rand -hex 16)" -days 3640 -sha256 \
  -extfile "$W/ext.cnf" -out "$W/cert.crt"

openssl verify -CAfile "$CA" "$W/cert.crt"
install -o root -g root -m 0644 "$W/cert.crt"      "$CERTDIR/cert.crt"
install -o root -g root -m 0600 "$W/private.key"   "$CERTDIR/private.key"
nginx -t -c /home/clp/services/nginx/nginx.conf
systemctl reload clp-nginx
```

Rollback: keep `cp -a` copies of both files; restore and `systemctl reload
clp-nginx` if `nginx -t` or the smoke check fails. `-days 3640` keeps the leaf
inside the CA lifetime; renew the CA before 2036 and re-issue.

## Verification

```sh
curl -s --cacert /etc/cloudpanel-control/local-ca.crt \
  -o /dev/null -w '%{http_code}\n' https://10.20.55.12:8443/    # 302
curl -s --cacert /etc/cloudpanel-control/local-ca.crt \
  -o /dev/null -w '%{http_code}\n' https://10.20.55.12:8443/login  # 200
openssl verify -CAfile /etc/cloudpanel-control/local-ca.crt \
  <(echo | openssl s_client -connect 10.20.55.12:8443 -servername localhost 2>/dev/null | openssl x509)
```

Browser trust: the private CA is not in any OS/browser store, so a browser
still shows an untrusted-CA warning. Import `/etc/cloudpanel-control/local-ca.crt`
into the client trust store (macOS Keychain: System → trust "Always Trust") to
silence it. No `-k` is needed once the CA is supplied or trusted.
