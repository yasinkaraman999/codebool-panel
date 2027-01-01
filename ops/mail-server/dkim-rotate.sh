#!/usr/bin/env bash
# Publish a staged DKIM selector TXT through the existing Cloudflare tooling.
# Dry-run is the default. A real write requires --confirm <domain>.
set -Eeuo pipefail

SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
DNS_TOOL=${DNS_TOOL:-/usr/local/share/cloudpanel-mail/dns.py}
[[ -f $DNS_TOOL ]] || DNS_TOOL=$SCRIPT_DIR/dns.py
DOMAIN=''
SELECTOR='mail2'
CONFIRM=''
DRY=1

while [[ $# -gt 0 ]]; do
  case "$1" in
    --domain) DOMAIN=${2:-}; shift 2 ;;
    --selector) SELECTOR=${2:-}; shift 2 ;;
    --confirm) CONFIRM=${2:-}; DRY=0; shift 2 ;;
    --dry-run) DRY=1; shift ;;
    -h|--help)
      cat <<'USAGE'
Kullanım: dkim-rotate.sh --domain <domain> [--selector mail2] [--confirm <domain>]
  Varsayılan dry-run; yazma için --confirm <domain>.
  1) Panel/API ile stage: POST /domains/<id>/mail/dkim/rotate {"action":"stage"}
  2) Bu betik TXT kaydını yayınlar (dns.py apply --only dkim)
  3) API verify + activate; eski seçici 30 gün geçerli kalır.
USAGE
      exit 0 ;;
    *) echo "bilinmeyen argüman: $1" >&2; exit 2 ;;
  esac
done

[[ -n "$DOMAIN" ]] || { echo "--domain gerekli" >&2; exit 2; }
[[ $EUID -eq 0 ]] || { echo "sudo ile çalıştırın" >&2; exit 1; }
[[ -f "$DNS_TOOL" ]] || { echo "dns.py bulunamadı: $DNS_TOOL" >&2; exit 1; }

if [[ $DRY -eq 1 ]]; then
  python3 "$DNS_TOOL" plan --domain "$DOMAIN" --selector "$SELECTOR" --only dkim
  echo "dry-run: DNS yazılmadı; --confirm $DOMAIN ile uygulayın" >&2
  exit 0
fi

[[ "$CONFIRM" == "$DOMAIN" ]] || { echo "Onay gerekli: --confirm $DOMAIN" >&2; exit 2; }
python3 "$DNS_TOOL" apply --domain "$DOMAIN" --selector "$SELECTOR" \
  --only dkim --confirm "$DOMAIN"
echo "TXT yayınlandı. Doğrulama için: POST .../mail/dkim/rotate action=verify, ardından activate." >&2
