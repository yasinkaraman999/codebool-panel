#!/usr/bin/env bash
# CloudPanel — Cloudflare Tunnel (uzak yönetimli) kurulum aracı.
#
# Tünel adı: cloudpanel-acmehost, bölge: acmehost.example.
# Origin: https://127.0.0.1:443, SNI tunnel-origin.internal (self-signed).
# ingress: *.acmehost.example -> origin, ardından http_status:404 yakalayıcı.
#
# Kullanım:
#   sudo tunnel-setup.sh --dry-run   # salt-okunur plan, hiçbir şey yazmaz
#   sudo tunnel-setup.sh --install   # idempotent kurulum
#   sudo tunnel-setup.sh --status    # tünel id, servis, ingress, RAM
#   sudo tunnel-setup.sh --remove    # servis + vhost kaldır; DNS'e dokunmaz
#
# Token dosyası /etc/cloudpanel-control/cloudflare.env (0600 root) her çalışmada
# okunur; token hiçbir zaman stdout'a yazılmaz. cloudflared bağlayıcı tokenı
# /etc/cloudpanel-control/cloudflared.env (0600 root) içinde tutulur ve systemd
# EnvironmentFile ile okunur (argv'de görünmez).
set -euo pipefail
umask 077

SCRIPT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
readonly SCRIPT_DIR
readonly CF_VERSION='2026.11.1'
readonly CF_RELEASE_BASE='https://github.com/cloudflare/cloudflared/releases/download'
readonly CLOUDFLARED='/usr/local/bin/cloudflared'
readonly CLOUDFLARED_UNIT='/etc/systemd/system/cloudflared.service'
readonly TUNNEL_ENV='/etc/cloudpanel-control/cloudflared.env'
readonly ENV_FILE="${CLOUDPANEL_CF_ENV:-/etc/cloudpanel-control/cloudflare.env}"
readonly VHOST='/etc/nginx/sites-enabled/tunnel-origin.internal.conf'
readonly SSL_DIR='/etc/nginx/ssl'
readonly SNI='tunnel-origin.internal'
readonly TUNNEL_NAME='cloudpanel-acmehost'
readonly LOCK='/run/cloudpanel-tunnel-setup.lock'
readonly UNIT_SRC="${SCRIPT_DIR}/cloudflared.service"
readonly VHOST_SRC="${SCRIPT_DIR}/tunnel-origin.internal.conf"

# Pinned checksums. Update procedure: bump CF_VERSION, fetch the release asset,
# run `sha256sum cloudflared-linux-arm64`, replace the value here and in
# docs/cloudflare.md, then rerun the test suite. amd64 has no in-repo pin: pass
# CLOUDFLARED_SHA256_AMD64 (or CLOUDFLARED_SHA256) after verifying the asset on
# a trusted host. Mirrored/air-gapped installs may set CLOUDFLARED_URL and
# CLOUDFLARED_SHA256 instead.
declare -A PINNED_SHA256=(
  [arm64]='b155cec3e48e489cfb8e5c602769fb8c771083018d8881d68b4d18a791567c5a'
  [amd64]=''
)

MODE=''
CLOUDFLARED_CHANGED=0
NGINX=''
SYSTEMCTL=''

say() { printf '%s\n' "$*"; }
warn() { printf 'uyarı: %s\n' "$*" >&2; }
die() { printf 'hata: %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<'EOF'
Kullanım: tunnel-setup.sh <--dry-run|--install|--remove|--status>

  --dry-run   Salt-okunur plan; hiçbir dosya, servis veya Cloudflare durumu değişmez.
  --install   Tüneli oluşturur/yeniden kullanır, ingress'i uygular, cloudflared
              servisini ve tunnel-origin.internal vhost'unu kurar. Idempotenttir.
  --remove    Yalnızca cloudflared.service ve origin vhost'unu kaldırır; DNS
              kayıtlarına ve Cloudflare tarafındaki tünele dokunmaz.
  --status    Tünel id, servis durumu, ingress ve RAM kullanımını yazdırır.
EOF
}

require_root() {
  if [[ $(id -u) -ne 0 ]]; then
    die "Bu araç root gerektirir: sudo $0 ${1:-}"
  fi
}

resolve_tools() {
  command -v python3 >/dev/null 2>&1 || die 'python3 bulunamadı'
  command -v openssl >/dev/null 2>&1 || die 'openssl bulunamadı'
  command -v flock >/dev/null 2>&1 || die 'flock bulunamadı'
  NGINX=${NGINX_BIN:-/usr/sbin/nginx}
  [[ -x $NGINX ]] || NGINX=$(command -v nginx || true)
  [[ -n $NGINX ]] || die 'nginx bulunamadı'
  SYSTEMCTL=${SYSTEMCTL_BIN:-/usr/bin/systemctl}
  [[ -x $SYSTEMCTL ]] || SYSTEMCTL=$(command -v systemctl || true)
  [[ -n $SYSTEMCTL ]] || die 'systemctl bulunamadı'
}

lock_run() {
  local kind=$1
  exec 9>"$LOCK" || die "$LOCK açılamadı"
  if [[ $kind == write ]]; then
    flock -n 9 || die 'Başka bir tunnel-setup çalışıyor'
  else
    flock -s -n 9 || die 'Başka bir tunnel-setup çalışıyor'
  fi
}

check_env_file() {
  [[ -e $ENV_FILE ]] || die "$ENV_FILE yok; CLOUDFLARE_API_TOKEN, CLOUDFLARE_ACCOUNT_ID ve CLOUDFLARE_ZONE_NAME ekleyin"
  [[ -L $ENV_FILE ]] && die "$ENV_FILE sembolik bağlantı olamaz"
  [[ -f $ENV_FILE ]] || die "$ENV_FILE normal dosya olmalı"
  local owner mode
  owner=$(stat -c '%u' "$ENV_FILE")
  mode=$(stat -c '%a' "$ENV_FILE")
  [[ $owner == 0 ]] || die "$ENV_FILE root sahipliğinde olmalı (owner uid=$owner)"
  if (( (8#$mode & 8#077) != 0 )); then
    die "$ENV_FILE izinleri 0600 olmalı (şu an $mode)"
  fi
}

api() {
  python3 "$SCRIPT_DIR/cf_api.py" --env-file "$ENV_FILE" "$@"
}

cloudflared_version() {
  [[ -x $CLOUDFLARED ]] || return 1
  "$CLOUDFLARED" --version 2>/dev/null | awk '{print $3}'
}

resolve_checksum() {
  local arch=$1 sha=''
  case "$arch" in
    arm64)
      sha="${CLOUDFLARED_SHA256_ARM64:-${CLOUDFLARED_SHA256:-${PINNED_SHA256[arm64]}}}"
      ;;
    amd64)
      sha="${CLOUDFLARED_SHA256_AMD64:-${CLOUDFLARED_SHA256:-}}"
      ;;
  esac
  printf '%s' "$sha"
}

install_cloudflared() {
  command -v curl >/dev/null 2>&1 || die 'curl bulunamadı'
  command -v sha256sum >/dev/null 2>&1 || die 'sha256sum bulunamadı'
  local installed=''
  installed=$(cloudflared_version || true)
  if [[ $installed == "$CF_VERSION" ]]; then
    say "cloudflared $CF_VERSION zaten kurulu; indirme atlandı"
    return 0
  fi

  local arch
  case "$(uname -m)" in
    aarch64|arm64) arch='arm64' ;;
    x86_64|amd64) arch='amd64' ;;
    *) die "Desteklenmeyen mimari: $(uname -m)" ;;
  esac

  local sha url var
  sha=$(resolve_checksum "$arch")
  case "$arch" in
    arm64) var='CLOUDFLARED_SHA256_ARM64' ;;
    *) var='CLOUDFLARED_SHA256_AMD64' ;;
  esac
  if [[ -z $sha ]]; then
    die "$arch için sha256 pinli değil; güvenilir bir hostta doğrulayıp $var verin"
  fi
  url="${CLOUDFLARED_URL:-${CF_RELEASE_BASE}/${CF_VERSION}/cloudflared-linux-${arch}}"

  local tmp
  tmp=$(mktemp /var/tmp/cloudflared.XXXXXX)
  say "cloudflared $CF_VERSION indiriliyor: $url"
  if ! curl -fsSL --proto '=https' --tlsv1.2 --retry 3 --connect-timeout 15 \
      -o "$tmp" "$url"; then
    rm -f "$tmp"
    die "cloudflared indirilemedi: $url"
  fi
  if ! printf '%s  %s\n' "$sha" "$tmp" | sha256sum -c - >/dev/null 2>&1; then
    rm -f "$tmp"
    die "cloudflared sha256 doğrulaması başarısız: $url"
  fi
  if ! install -o root -g root -m 0755 "$tmp" "$CLOUDFLARED"; then
    rm -f "$tmp"
    die "$CLOUDFLARED yazılamadı"
  fi
  rm -f "$tmp"
  CLOUDFLARED_CHANGED=1
  say "cloudflared $CF_VERSION kuruldu (sha256 doğrulandı)"
}

origin_cert_valid() {
  local crt="${SSL_DIR}/${SNI}.crt" key="${SSL_DIR}/${SNI}.key"
  [[ -s $crt && -s $key ]] || return 1
  [[ $(stat -c '%a' "$key") == 600 ]] || return 1
  openssl x509 -in "$crt" -noout -checkend 2592000 >/dev/null 2>&1 || return 1
  openssl x509 -in "$crt" -noout -subject 2>/dev/null | grep -q "CN *= *${SNI}" || return 1
}

ensure_origin_cert() {
  if origin_cert_valid; then
    say "origin sertifikası geçerli: ${SSL_DIR}/${SNI}.crt"
    return 0
  fi
  [[ -d $SSL_DIR ]] || install -d -m 0755 "$SSL_DIR"
  local crt key
  crt=$(mktemp)
  key=$(mktemp)
  if ! openssl req -x509 -newkey rsa:2048 -sha256 -nodes -days 3650 \
      -subj "/CN=${SNI}" -addext "subjectAltName=DNS:${SNI}" \
      -keyout "$key" -out "$crt" >/dev/null 2>&1; then
    rm -f "$crt" "$key"
    die 'origin sertifikası üretilemedi'
  fi
  install -o root -g root -m 0600 "$key" "${SSL_DIR}/${SNI}.key"
  install -o root -g root -m 0644 "$crt" "${SSL_DIR}/${SNI}.crt"
  rm -f "$crt" "$key"
  say "origin sertifikası üretildi (CN=${SNI}, 3650 gün, key 0600)"
}

install_vhost() {
  [[ -f $VHOST_SRC ]] || die "$VHOST_SRC bulunamadı"
  if [[ -f $VHOST ]] && cmp -s "$VHOST_SRC" "$VHOST"; then
    say 'origin vhost değişmedi'
    return 0
  fi
  local backup='' existed=0
  if [[ -f $VHOST ]]; then
    backup=$(mktemp)
    cp -a "$VHOST" "$backup"
    existed=1
  fi
  install -o root -g root -m 0644 "$VHOST_SRC" "$VHOST"
  if ! "$NGINX" -t >/dev/null 2>&1; then
    if (( existed )); then
      install -o root -g root -m 0644 "$backup" "$VHOST"
    else
      rm -f "$VHOST"
    fi
    rm -f "$backup"
    die 'nginx -t başarısız; vhost geri alındı'
  fi
  rm -f "$backup"
  "$SYSTEMCTL" reload nginx
  say "origin vhost kuruldu ve nginx reload edildi: $VHOST"
}

install_unit() {
  local token_state=${1:-unchanged}
  [[ -f $UNIT_SRC ]] || die "$UNIT_SRC bulunamadı"
  local unit_changed=0
  if ! cmp -s "$UNIT_SRC" "$CLOUDFLARED_UNIT"; then
    install -o root -g root -m 0644 "$UNIT_SRC" "$CLOUDFLARED_UNIT"
    unit_changed=1
  fi
  "$SYSTEMCTL" daemon-reload
  "$SYSTEMCTL" enable cloudflared.service >/dev/null 2>&1
  local active
  active=$("$SYSTEMCTL" is-active cloudflared.service 2>/dev/null || true)
  if (( unit_changed )) || (( CLOUDFLARED_CHANGED )) || [[ $token_state == changed ]] || [[ $active != active ]]; then
    "$SYSTEMCTL" restart cloudflared.service
    say 'cloudflared.service yeniden başlatıldı'
  else
    "$SYSTEMCTL" start cloudflared.service
    say 'cloudflared.service çalışıyor'
  fi
}

print_status() {
  say '== Cloudflare Tunnel durumu =='
  api status || true
  local state enabled pid rss
  state=$("$SYSTEMCTL" is-active cloudflared.service 2>/dev/null || true)
  enabled=$("$SYSTEMCTL" is-enabled cloudflared.service 2>/dev/null || true)
  say "servis: ${state:-yok} / ${enabled:-yok}"
  pid=$("$SYSTEMCTL" show -p MainPID --value cloudflared.service 2>/dev/null || echo 0)
  if [[ $pid =~ ^[0-9]+$ ]] && (( pid > 0 )); then
    rss=$(ps -o rss= -p "$pid" 2>/dev/null | tr -d ' ' || true)
    if [[ -n $rss ]]; then
      say "RAM: $((rss / 1024)) MiB (PID $pid)"
    else
      say 'RAM: -'
    fi
  else
    say 'RAM: -'
  fi
  if origin_cert_valid && [[ -f $VHOST ]]; then
    say "origin vhost: kurulu (${VHOST})"
  else
    say 'origin vhost: eksik (--install çalıştırın)'
  fi
}

run_dry_run() {
  say '== DRY-RUN: hiçbir dosya, servis veya Cloudflare kaydı değiştirilmedi =='
  check_env_file
  api preflight
  local tunnel_id
  tunnel_id=$(api ensure-tunnel --dry-run 2>/dev/null)
  if [[ -n $tunnel_id && $tunnel_id != none ]]; then
    say "tünel: ${TUNNEL_NAME} (id=${tunnel_id}) yeniden kullanılacak"
    api apply-ingress --tunnel-id "$tunnel_id" --dry-run
  else
    say "tünel: ${TUNNEL_NAME} yok; yetki denemesi sonrası oluşturulacak"
    say 'ingress: *.acmehost.example -> https://127.0.0.1:443 (noTLSVerify=true) + http_status:404'
  fi
  if [[ $(cloudflared_version || true) == "$CF_VERSION" ]]; then
    say "cloudflared: $CF_VERSION kurulu"
  else
    say "cloudflared: $CF_VERSION kurulacak (pinned sha256 doğrulamalı)"
  fi
  [[ -f $CLOUDFLARED_UNIT ]] && say 'unit: var' || say 'unit: kurulacak'
  [[ -f $TUNNEL_ENV ]] && say 'tünel token dosyası: var (0600)' || say 'tünel token dosyası: yazılacak (0600)'
  if origin_cert_valid; then
    say 'origin sertifikası: geçerli'
  else
    say 'origin sertifikası: üretilecek (CN=tunnel-origin.internal, 10 yıl)'
  fi
  if [[ -f $VHOST ]] && cmp -s "$VHOST_SRC" "$VHOST"; then
    say 'origin vhost: güncel'
  else
    say 'origin vhost: yazılacak (return 444, default değil)'
  fi
}

run_install() {
  check_env_file
  resolve_tools
  [[ -f $UNIT_SRC && -f $VHOST_SRC ]] || die "Eksik şablon: ${UNIT_SRC} / ${VHOST_SRC}"
  say '== 1/7 token ve bölge doğrulanıyor =='
  api preflight
  say '== 2/7 tünel hazırlanıyor =='
  local tunnel_id
  tunnel_id=$(api ensure-tunnel)
  [[ -n $tunnel_id && $tunnel_id != none ]] || die 'tünel id alınamadı'
  say '== 3/7 ingress uygulanıyor =='
  api apply-ingress --tunnel-id "$tunnel_id"
  say '== 4/7 origin sertifikası ve vhost =='
  ensure_origin_cert
  install_vhost
  say '== 5/7 cloudflared bağlayıcısı =='
  install_cloudflared
  say '== 6/7 tünel token dosyası =='
  local token_state
  token_state=$(api install-token --tunnel-id "$tunnel_id" --path "$TUNNEL_ENV" 2>/dev/null)
  say "token dosyası: ${TUNNEL_ENV} (${token_state:-unchanged})"
  say '== 7/7 systemd servisi =='
  install_unit "$token_state"
  print_status
}

run_remove() {
  resolve_tools
  say '== cloudflared servisi kaldırılıyor =='
  "$SYSTEMCTL" disable --now cloudflared.service 2>/dev/null || true
  rm -f "$CLOUDFLARED_UNIT" "$TUNNEL_ENV"
  "$SYSTEMCTL" daemon-reload
  "$SYSTEMCTL" reset-failed cloudflared.service 2>/dev/null || true
  say '== origin vhost kaldırılıyor =='
  local had_vhost=0
  [[ -f $VHOST ]] && had_vhost=1
  rm -f "$VHOST" "${SSL_DIR}/${SNI}.crt" "${SSL_DIR}/${SNI}.key"
  if (( had_vhost )); then
    if ! "$NGINX" -t >/dev/null 2>&1; then
      warn 'nginx -t başarısız; nginx reload edilmedi'
    else
      "$SYSTEMCTL" reload nginx
      say 'nginx reload edildi'
    fi
  fi
  say 'DNS kayıtları ve Cloudflare tüneli korundu (yalnızca servis + vhost kaldırıldı).'
}

main() {
  local modes=0
  while (($#)); do
    case "$1" in
      --dry-run) MODE='dry-run'; modes=$((modes + 1)) ;;
      --install) MODE='install'; modes=$((modes + 1)) ;;
      --remove) MODE='remove'; modes=$((modes + 1)) ;;
      --status) MODE='status'; modes=$((modes + 1)) ;;
      -h|--help) usage; exit 0 ;;
      *) die "Bilinmeyen argüman: $1" ;;
    esac
    shift
  done
  (( modes == 1 )) || { usage >&2; exit 2; }

  require_root "$MODE"
  case "$MODE" in
    dry-run)
      resolve_tools
      lock_run read
      run_dry_run
      ;;
    install)
      lock_run write
      run_install
      ;;
    remove)
      lock_run write
      run_remove
      ;;
    status)
      resolve_tools
      lock_run read
      print_status
      ;;
  esac
}

main "$@"
