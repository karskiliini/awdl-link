#!/bin/bash
# Stop the awdl-link daemon on this Mac (no sudo needed: the daemon runs as you).
set -u
src="${BASH_SOURCE[0]}"
while [ -L "$src" ]; do
  d=$(cd -P "$(dirname "$src")" && pwd) || exit 1
  src=$(readlink "$src")
  case "$src" in /*) ;; *) src="$d/$src" ;; esac
done
here=$(cd -P "$(dirname "$src")" && pwd) || exit 1
bin="$here/bin/awdl-link"
state="$HOME/.config/awdl-link"
pid=$(cat "$state/pid" 2>/dev/null)
if ! "$bin" status >/dev/null 2>&1; then echo "awdl-link: not running"; exit 0; fi
"$bin" down >/dev/null 2>&1
n=0
while [ "$n" -lt 50 ]; do
  case "$pid" in ''|*[!0-9]*) break ;; esac
  kill -0 "$pid" 2>/dev/null || break
  n=$((n + 1)); /bin/sleep 0.2
done
if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then echo "awdl-link: daemon (pid $pid) did not exit within 10 s" >&2; exit 1; fi
echo "awdl-link: stopped"
