#!/usr/bin/env bash
# Render /etc/nginx/modsecurity/panel-methods.conf (included by
# global-before.conf, before CRS). The panel API uses PUT/PATCH/DELETE; CRS
# 911100 allows only GET/HEAD/POST/OPTIONS. Only the panel host gets the wider
# list; customer sites keep the CRS default. The host comes from the API's
# CONTROL_BROWSER_ORIGINS (set by bootstrap's panel phase); without it the file
# is empty so nginx -t still passes.
set -euo pipefail
out=/etc/nginx/modsecurity/panel-methods.conf
host=$(systemctl show -p Environment cloudpanel-control.service 2>/dev/null \
  | grep -oE 'CONTROL_BROWSER_ORIGINS=https://[A-Za-z0-9.-]+' | head -1 | sed 's#.*https://##' || true)
host=${host,,}
rule=''
if [[ $host =~ ^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$ ]]; then
  escaped=${host//./\\.}
  # The panel is an authenticated admin API (CSRF, 2FA, login rate limit,
  # fail2ban) whose legitimate payloads are ZIP uploads, PHP source in the
  # file manager and DNS TXT values: CRS blocks those (920420, 932xxx,
  # 933xxx). Keep CRS in DetectionOnly here so it still logs, never blocks.
  rule="SecRule REQUEST_HEADERS:Host \"@rx ^${escaped}(?::443)?\$\" \"id:900130,phase:1,pass,nolog,t:lowercase,ctl:ruleEngine=DetectionOnly,setvar:'tx.allowed_methods=GET HEAD POST OPTIONS PUT PATCH DELETE'\""
fi
tmp=$(mktemp "$out.XXXXXX")
printf '%s\n' "$rule" > "$tmp"
chmod 644 "$tmp"
mv -f "$tmp" "$out"
echo "panel-methods: ${host:-none}"
