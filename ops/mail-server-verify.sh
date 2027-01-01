#!/usr/bin/env bash
# Mail hosting stack E2E doğrulayıcı (bağımsız, dev + public simülasyonu).
#
# Dağıtılmış mail yığınına karşı geçici bir alan adı, iki kutu ve bir takma ad
# açar; SMTP/IMAP teslimi, DKIM, servis anahtarları ve public modun yalnızca
# kuru çalıştırma çıktısını kanıtlar. Üretim kodunu, migration'ları veya
# yapılandırmayı değiştirmez; yalnızca kendi açtığı geçici kaynakları siler.
#
# Kullanım:
#   ./ops/mail-server-verify.sh [--self-test] [--help]
#   ./ops/mail-server-verify.sh [--confirm ALAN] [--mode dev|public|auto]
#       [--api-base URL] [--domain ALAN] [--json DOSYA] [--keep] [--verbose]
#
# Zorunlu ortam değişkenleri (sırlar argv'ye KONMAZ):
#   MV_API_BASE       Control API tabanı (varsayılan http://127.0.0.1:18080)
#   MV_API_TOKEN      bearer token; verilmezse MV_TOKEN_FILE okunur
#   MV_TOKEN_FILE     token dosyası (varsayılan /etc/cloudpanel-control/token)
#
# İsteğe bağlı ortam:
#   MV_DOMAIN         geçici alan adı (varsayılan mail-verify-<rastgele>.test)
#   MV_MODE           auto|dev|public (varsayılan auto; durumdan okunur)
#   MV_CONFIRM        üretim için --confirm ile aynı etki
#   MV_PRODUCTION=1   API loopback olsa bile üretim guard'ını zorla
#   MV_HELPER         yardımcı yol (varsayılan /usr/local/sbin/cloudpanel-mail-helper)
#   MV_MAIL_INSTALL   ops/mail-server/install.sh yolu (UFW public dry-run)
#   MV_MAIL_ROOT      Maildir kökü (varsayılan durumdan; yoksa /var/mail)
#   MV_SMTP_HOST/PORT loopback SMTP (varsayılan 127.0.0.1:25)
#   MV_SUBMISSION_PORT varsayılan 587, MV_IMAP_SSL_PORT 993, MV_IMAP_PORT 143
#   MV_QUOTA_MB       kota testi kutusu kotası (varsayılan 1)
#   MV_MIN_RAM_MB     güvenlik eşiği (varsayılan 300)
#   MV_MIN_DISK_MB    güvenlik eşiği (varsayılan 200)
#   MV_TIMEOUT        HTTP zaman aşımı saniye (varsayılan 30)
#   MV_KEEP=1         hata ayıklama için geçici kaynakları bırak
#   MV_VERBOSE=1      kanıt satırlarını ayrıntılı yaz
#   MV_ALLOW_NONROOT=1  yalnızca self-test için; canlı koşuda root zorunlu
#
# Üretim koruması: API tabanı loopback/özel ağ dışındaysa --confirm <alan>
# verilmeden doğrulama başlamaz; canlı yazma için MV_DOMAIN de eşleşmelidir.
# Public modda canlı SMTP/IMAP denemesi YAPILMAZ; yalnızca yardımcının
# apply-config --dry-run çıktısı doğrulanır (0.0.0.0 bağları + UFW kuralları).
#
# Çıkış kodları: 0 PASS, 1 doğrulama FAIL, 2 kullanım/ortam hatası,
#                3 platform/önkoşul/güvenlik iptali.
# Gereksinim: python3 (stdlib), root (veya parolasız sudo), postfix/dovecot/
# opendkim-testkey ve dağıtılmış cloudpanel-mail-helper.
set -Eeuo pipefail
umask 077

SELF_TEST=0
KEEP=${MV_KEEP:-0}
VERBOSE=${MV_VERBOSE:-0}
MODE=${MV_MODE:-auto}
JSON_OUT=${MV_JSON:-}
CONFIRM=${MV_CONFIRM:-}
API_BASE=${MV_API_BASE:-${MAIL_VERIFY_API_BASE:-http://127.0.0.1:18080}}
DOMAIN=${MV_DOMAIN:-}
TIMEOUT=${MV_TIMEOUT:-30}

usage() {
  awk 'NR > 1 { if ($0 ~ /^#/) { sub(/^# ?/, ""); print } else { exit } }' "$0"
}

die() { printf 'ORTAM: %s\n' "$1" >&2; exit 2; }

while [[ $# -gt 0 ]]; do
  case $1 in
    -h|--help) usage; exit 0 ;;
    --self-test) SELF_TEST=1; shift ;;
    --keep) KEEP=1; shift ;;
    --verbose) VERBOSE=1; shift ;;
    --confirm) CONFIRM=${2:-}; [[ -n $CONFIRM ]] || die '--confirm değeri gerekli'; shift 2 ;;
    --confirm=*) CONFIRM=${1#*=}; shift ;;
    --mode) MODE=${2:-}; [[ -n $MODE ]] || die '--mode değeri gerekli'; shift 2 ;;
    --mode=*) MODE=${1#*=}; shift ;;
    --api-base) API_BASE=${2:-}; [[ -n $API_BASE ]] || die '--api-base değeri gerekli'; shift 2 ;;
    --api-base=*) API_BASE=${1#*=}; shift ;;
    --domain) DOMAIN=${2:-}; [[ -n $DOMAIN ]] || die '--domain değeri gerekli'; shift 2 ;;
    --domain=*) DOMAIN=${1#*=}; shift ;;
    --json) JSON_OUT=${2:-}; [[ -n $JSON_OUT ]] || die '--json değeri gerekli'; shift 2 ;;
    --json=*) JSON_OUT=${1#*=}; shift ;;
    --timeout) TIMEOUT=${2:-}; [[ -n $TIMEOUT ]] || die '--timeout değeri gerekli'; shift 2 ;;
    --timeout=*) TIMEOUT=${1#*=}; shift ;;
    *) printf 'HATA: bilinmeyen argüman: %s\n' "$1" >&2; usage >&2; exit 2 ;;
  esac
done

case $MODE in
  auto|dev|public) ;;
  *) die "MV_MODE auto, dev veya public olmalı (verilen: $MODE)" ;;
esac
[[ $TIMEOUT =~ ^[0-9]+$ ]] || die 'MV_TIMEOUT tam sayı olmalı'
[[ -n $API_BASE ]] || die 'MV_API_BASE boş olamaz'

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd -P)
HELPER=$SCRIPT_DIR/mail_server_verify.py
[[ -f $HELPER ]] || die "yardımcı bulunamadı: $HELPER"

PYTHON=${MV_PYTHON:-python3}
command -v "$PYTHON" >/dev/null 2>&1 || die 'python3 bulunamadı (MV_PYTHON ile belirtin)'

if [[ $SELF_TEST -eq 1 ]]; then
  exec "$PYTHON" "$HELPER" self-test
fi

if [[ -z ${MV_API_TOKEN:-} && -z ${MAIL_VERIFY_API_TOKEN:-} && -z ${CLOUDPANEL_API_TOKEN:-} ]]; then
  TOKEN_FILE=${MV_TOKEN_FILE:-/etc/cloudpanel-control/token}
  [[ -r $TOKEN_FILE ]] || die "MV_API_TOKEN veya okunabilir MV_TOKEN_FILE gerekli: $TOKEN_FILE"
fi

STATE_DIR=${MV_STATE_DIR:-}
if [[ -z $STATE_DIR ]]; then
  STATE_DIR=$(mktemp -d "${TMPDIR:-/tmp}/mail-server-verify.XXXXXX")
  OWN_STATE=1
else
  mkdir -p "$STATE_DIR"
  OWN_STATE=0
fi
STATE_FILE=$STATE_DIR/state.json

cleanup() {
  rc=$?
  trap - EXIT INT TERM
  if [[ $KEEP -eq 1 ]]; then
    printf 'BILGI: MV_KEEP=1, geçici kaynaklar bırakıldı: %s\n' "$STATE_DIR" >&2
  elif [[ -f $STATE_FILE ]]; then
    # Idempotent güvenlik ağı: python çökse bile yalnızca kendi açtığı
    # alan adı/kutuları/takma adları siler; önceden var olanlara dokunmaz.
    "$PYTHON" "$HELPER" cleanup --state "$STATE_FILE" >/dev/null 2>&1 || true
  fi
  if [[ $OWN_STATE -eq 1 && $KEEP -ne 1 ]]; then
    rm -rf "$STATE_DIR" || true
  fi
  exit $rc
}
trap cleanup EXIT INT TERM

export MV_MODE=$MODE
export MV_CONFIRM=$CONFIRM
export MV_VERBOSE=$VERBOSE
export MV_KEEP=$KEEP
export MV_TIMEOUT=$TIMEOUT
export MV_API_BASE=$API_BASE
if [[ -n $DOMAIN ]]; then export MV_DOMAIN=$DOMAIN; fi

set +e
"$PYTHON" "$HELPER" run --state "$STATE_FILE" --json "${JSON_OUT:-$STATE_DIR/summary.json}"
rc=$?
set -e
exit "$rc"
