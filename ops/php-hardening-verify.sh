#!/usr/bin/env bash
# PHP sertleştirme doğrulama koşucusu (bağımsız, yıkıcı olmayan).
#
# Verili bir platforma karşı geçici iki PHP sitesi kurar, uygulama üzerinden
# php.ini/pool/cgroup/open_basedir/composer/storage kanıtlarını toplar ve
# PASS/FAIL JSON özeti üretir. Üretim kodunu değiştirmez; yalnızca bu koşucunun
# oluşturduğu geçici kaynakları temizler.
#
# Kullanım: ./ops/php-hardening-verify.sh [--help] [--self-test] [--keep]
#           [--profile micro|small] [--json DOSYA] [--verbose]
#
# Zorunlu ortam değişkenleri (sırlar argv'ye KONMAZ):
#   PHV_API_BASE          Control API tabanı (varsayılan http://127.0.0.1:18080)
#   PHV_ADMIN_USER        superadmin kullanıcı adı
#   PHV_ADMIN_PASSWORD    superadmin parolası (yalnızca ortamda)
#   veya PHV_ADMIN_TOKEN  hazır bearer token (PHV_ADMIN_USER/PASSWORD yerine)
#   PHV_VM_HOST           VM adresi (cgroup/sudo kanıtı için)
#   PHV_VM_USER           SSH kullanıcısı (varsayılan panel)
#   PHV_VM_PASSWORD       SSH parolası (veya PHV_VM_KEY ile anahtar yolu)
#
# İsteğe bağlı:
#   PHV_API_TRANSPORT=auto|http|ssh   loopback API'ye SSH tüneli (auto)
#   PHV_API_REMOTE_HOST/PORT          tünel hedefi (127.0.0.1:18080)
#   PHV_SITE_ADDR         curl --resolve hedefi, IP (varsayılan 127.0.0.1; curl VM içinde)
#   PHV_PROFILE           micro|small (varsayılan micro)
#   PHV_PARENT_DOMAIN     geçici alan adı kökü (varsayılan test)
#   PHV_OWNER_ID          mevcut bir müşteri UUID'si (geçici kullanıcı açmaz)
#   PHV_KEEP=1            hata ayıklama için geçici kaynakları bırak
#   PHV_NEIGHBOUR_SLA     komşu site 200 SLA saniyesi (varsayılan 5)
#   PHV_MEMORY_BOMB_SLA   bellek bombası yanıt SLA saniyesi (varsayılan 10)
#   PHV_EXPECT_TERMINATE_TIMEOUT  pool request_terminate_timeout üst sınırı
#                         (varsayılan 65; CPU bombası bütçesi budur + 5 s)
#   PHV_VERBOSE=1         kanıt satırlarını ayrıntılı yaz
#
# CPU bombası muhafaza (contained) anlamı: (a) site slice cgroup'unda
# cpu.max/pids.max/memory.max yapılandırılan zarfı uygular ve cpu.stat
# throttling kanıtı vardır, (b) istek request_terminate_timeout+5 s içinde
# biter — 200 VEYA kontrollü 5xx kabul edilir, (c) bomba sırasında ve
# sonrasında komşu site 200 döner, (d) sonrasında kaçak süreç kalmaz.
# 200 yanıtı tek başına FAIL değildir; geç/kesilen istek veya sınırsız
# cgroup FAIL'dir.
#
# Çıkış kodları: 0 PASS, 1 doğrulama FAIL, 2 ortam/kullanım hatası,
#                3 platform/API hatası, 4 temizlik tamamlanamadı.
# Gereksinim: python3 (stdlib) ve parola ile SSH için paramiko.
set -euo pipefail

SELF_TEST=0
KEEP=${PHV_KEEP:-0}
PROFILE=${PHV_PROFILE:-micro}
JSON_OUT=${PHV_JSON:-}
VERBOSE=${PHV_VERBOSE:-0}

usage() {
  awk 'NR > 1 { if ($0 ~ /^#/) { sub(/^# ?/, ""); print } else { exit } }' "$0"
}

while [[ $# -gt 0 ]]; do
  case $1 in
    -h|--help) usage; exit 0 ;;
    --self-test) SELF_TEST=1; shift ;;
    --keep) KEEP=1; shift ;;
    --verbose) VERBOSE=1; shift ;;
    --profile) PROFILE=${2:-}; [[ -n $PROFILE ]] || { echo "HATA: --profile değeri gerekli" >&2; exit 2; }; shift 2 ;;
    --profile=*) PROFILE=${1#*=}; shift ;;
    --json) JSON_OUT=${2:-}; [[ -n $JSON_OUT ]] || { echo "HATA: --json değeri gerekli" >&2; exit 2; }; shift 2 ;;
    --json=*) JSON_OUT=${1#*=}; shift ;;
    *) echo "HATA: bilinmeyen argüman: $1" >&2; usage >&2; exit 2 ;;
  esac
done

case $PROFILE in
  micro|small) ;;
  *) echo "HATA: profil micro veya small olmalı (verilen: $PROFILE)" >&2; exit 2 ;;
esac

SCRIPT_DIR=$(cd "$(dirname "$0")" && pwd -P)
HELPER=$SCRIPT_DIR/php_hardening_verify.py

if [[ ! -f $HELPER ]]; then
  echo "ORTAM: yardımcı bulunamadı: $HELPER" >&2
  exit 2
fi

PYTHON=${PHV_PYTHON:-python3}
if ! command -v "$PYTHON" >/dev/null 2>&1; then
  echo "ORTAM: python3 bulunamadı (PHV_PYTHON ile belirtin)" >&2
  exit 2
fi

if [[ $SELF_TEST -eq 1 ]]; then
  "$PYTHON" "$HELPER" self-test
  exit $?
fi

if [[ -z ${PHV_ADMIN_TOKEN:-} ]]; then
  if [[ -z ${PHV_ADMIN_USER:-} || -z ${PHV_ADMIN_PASSWORD:-} ]]; then
    echo "ORTAM: PHV_ADMIN_USER + PHV_ADMIN_PASSWORD veya PHV_ADMIN_TOKEN gerekli" >&2
    exit 2
  fi
fi
if [[ -z ${PHV_VM_HOST:-} ]]; then
  echo "ORTAM: PHV_VM_HOST gerekli (cgroup/sudo kanıtı olmadan doğrulama yapılmaz)" >&2
  exit 2
fi
if [[ -z ${PHV_VM_KEY:-} && -z ${PHV_VM_PASSWORD:-} ]]; then
  echo "ORTAM: PHV_VM_PASSWORD veya PHV_VM_KEY gerekli" >&2
  exit 2
fi

STATE_DIR=${PHV_STATE_DIR:-}
if [[ -z $STATE_DIR ]]; then
  STATE_DIR=$(mktemp -d "${TMPDIR:-/tmp}/php-hardening-verify.XXXXXX")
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
    echo "BILGI: PHV_KEEP=1, geçici kaynaklar bırakıldı: $STATE_DIR" >&2
  elif [[ -f $STATE_FILE ]]; then
    # Idempotent güvenlik ağı: koşucu çökmüş olsa bile yalnızca kendi
    # oluşturduğu kimlikleri temizler.
    "$PYTHON" "$HELPER" cleanup --state "$STATE_FILE" >/dev/null 2>&1 || true
  fi
  if [[ $OWN_STATE -eq 1 && $KEEP -ne 1 ]]; then
    rm -rf "$STATE_DIR" || true
  fi
  exit $rc
}
trap cleanup EXIT INT TERM

export PHV_PROFILE=$PROFILE
export PHV_VERBOSE=$VERBOSE
export PHV_KEEP=$KEEP

set +e
"$PYTHON" "$HELPER" run --state "$STATE_FILE" --json "${JSON_OUT:-$STATE_DIR/summary.json}"
rc=$?
set -e
exit "$rc"
