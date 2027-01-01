#!/usr/bin/env bash
# cloudpanel-offsite-setup: write the offsite S3 credentials for backups.
#
# Run by the operator in a root shell on the server. It asks for the S3
# endpoint, bucket and keys (the secret is read without echo), writes
# /etc/cloudpanel-control/rclone.conf (root 0600, remote name "offsite"),
# then proves the bucket is reachable and writable with a tiny test object.
# It never prints a key and does not touch backup.json: switching the backup
# target is a separate, reviewed step (it requires backup encryption on).
set -euo pipefail
umask 077

CONF=/etc/cloudpanel-control/rclone.conf
RCLONE=/usr/local/bin/rclone
[[ $EUID -eq 0 ]] || { echo 'root gerekli: sudo cloudpanel-offsite-setup' >&2; exit 1; }
[[ -x $RCLONE ]] || { echo "rclone yok: $RCLONE (deploy kurar)" >&2; exit 1; }
[[ -t 0 ]] || { echo 'Etkileşimli çalıştırın (terminal gerekli).' >&2; exit 1; }

echo 'Sunucu dışı yedek: S3 uyumlu depolama bilgileri'
echo 'Cloudflare R2 uç noktası: https://<HESAP_ID>.r2.cloudflarestorage.com'
echo '  (bucket AB/EU bölgesindeyse: https://<HESAP_ID>.eu.r2.cloudflarestorage.com)'
read -r -p 'S3 uç noktası (https://...): ' endpoint
read -r -p 'Bucket adı: ' bucket
read -r -p 'Access Key ID: ' key_id
read -r -s -p 'Secret Access Key (ekranda görünmez): ' secret; echo
read -r -p 'Bölge [auto]: ' region; region=${region:-auto}

[[ $endpoint =~ ^https://[A-Za-z0-9.-]+(:[0-9]+)?/?$ ]] || { echo 'Uç nokta https://alan.adi biçiminde olmalı.' >&2; exit 1; }
[[ $bucket =~ ^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$ ]] || { echo 'Geçersiz bucket adı.' >&2; exit 1; }
[[ $key_id =~ ^[A-Za-z0-9+/=_-]{8,128}$ ]] || { echo 'Geçersiz Access Key ID.' >&2; exit 1; }
[[ ${#secret} -ge 16 && ${#secret} -le 256 && $secret != *[[:space:]]* ]] || { echo 'Geçersiz Secret Access Key.' >&2; exit 1; }
[[ $region =~ ^[a-z0-9-]{1,32}$ ]] || { echo 'Geçersiz bölge.' >&2; exit 1; }

provider=Other
case $endpoint in
  *r2.cloudflarestorage.com*) provider=Cloudflare ;;
  *backblazeb2.com*) provider=Other ;;
  *amazonaws.com*) provider=AWS ;;
esac

tmp=$(mktemp "${CONF}.XXXXXX")
trap 'rm -f "$tmp"' EXIT
{
  echo '# Managed by cloudpanel-offsite-setup. Root 0600; never commit or print.'
  echo '[offsite]'
  echo 'type = s3'
  echo "provider = $provider"
  echo "access_key_id = $key_id"
  echo "secret_access_key = $secret"
  echo "endpoint = ${endpoint%/}"
  echo "region = $region"
  echo 'no_check_bucket = true'
} > "$tmp"
unset secret
chown root:root "$tmp"; chmod 600 "$tmp"

probe="katman-offsite-probe-$(date +%s).txt"
echo 'Bağlantı deneniyor...'
if ! "$RCLONE" --config "$tmp" --contimeout 10s --retries 1 --low-level-retries 2 lsf "offsite:$bucket" --max-depth 1 >/dev/null 2>&1; then
  echo 'HATA: bucket listelenemedi (uç nokta, bucket adı veya anahtar yanlış; anahtarın bu bucket için okuma/yazma izni olmalı; R2 bucket EU bölgesindeyse uç nokta .eu.r2.cloudflarestorage.com olmalı).' >&2
  exit 1
fi
if ! printf 'katman offsite probe\n' | "$RCLONE" --config "$tmp" --contimeout 10s --retries 1 rcat "offsite:$bucket/$probe" 2>/dev/null; then
  echo 'HATA: bucket okunuyor ama yazılamıyor (anahtara "Object Read & Write" izni verin).' >&2
  exit 1
fi
"$RCLONE" --config "$tmp" --contimeout 10s --retries 1 deletefile "offsite:$bucket/$probe" >/dev/null 2>&1 || true
mv -f "$tmp" "$CONF"
trap - EXIT
echo "TAMAM: $CONF yazıldı (provider=$provider, bucket=$bucket). Okuma/yazma denemesi geçti."
echo 'Sonraki adım: panelde Yedekler → Yedek şifreleme parolasını belirleyin.'
