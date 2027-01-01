#!/usr/bin/env bash
# Standard end-to-end test against a panel host, from the Mac.
#
#   scripts/smoke-test.sh panel@10.20.55.15            # test VM
#   scripts/smoke-test.sh root@192.0.43.8 --with-backup --with-monitoring
#
# Copies ops/smoke-test.py, runs it in the host's tmux session `claude`
# (window `smoke`, watch with: /usr/bin/ssh -t <host> sudo tmux attach -t claude),
# waits for the result and prints the log. Exit 0 = every step passed.
set -euo pipefail
[[ $# -ge 1 ]] || { sed -n 2,9p "$0"; exit 2; }
HOST=$1; shift
extra=''
for arg in "$@"; do
  case $arg in
    --with-backup|--with-monitoring|--only-runtimes) extra="$extra $arg" ;;
    *) echo "bilinmeyen seçenek: $arg" >&2; exit 2 ;;
  esac
done
ROOT=$(cd "$(dirname "$0")/.." && pwd)
SSH=(/usr/bin/ssh -o BatchMode=yes)
SUDO=sudo
[[ $HOST == root@* ]] && SUDO=

rsync -a --rsync-path="$SUDO rsync" -e "${SSH[*]}" "$ROOT/ops/smoke-test.py" "$HOST:/root/cloudpanel-src/ops/smoke-test.py"
log=/root/katman-smoke.log
cmd="clear; python3 /root/cloudpanel-src/ops/smoke-test.py $extra 2>&1 | tee $log"
"${SSH[@]}" "$HOST" "$SUDO rm -f $log
$SUDO tmux has-session -t claude 2>/dev/null || $SUDO tmux new-session -d -s claude -n kurulum
$SUDO tmux kill-window -t claude:smoke 2>/dev/null || true
$SUDO tmux new-window -t claude -n smoke
$SUDO tmux send-keys -t claude:smoke $(printf '%q' "$cmd") Enter"
echo "test başladı ($HOST, tmux claude:smoke)…"
for _ in $(seq 1 900); do
  if "${SSH[@]}" "$HOST" "$SUDO grep -aq '^SMOKE_RESULT=' $log 2>/dev/null"; then break; fi
  sleep 5
done
"${SSH[@]}" "$HOST" "$SUDO cat $log" | sed 's/\x1b\[[0-9;]*m//g'
"${SSH[@]}" "$HOST" "$SUDO grep -aq '^SMOKE_RESULT=PASS' $log"
