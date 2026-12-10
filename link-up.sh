#!/bin/bash
# Start the awdl-link daemon on this Mac (asks for your sudo password once).
#   link-up.sh --listen                       (on one Mac)
#   link-up.sh --peer <bonjour name>          (on the other; the listening Mac's local host name, e.g. --peer other-mac)
#   options: [--limit N] [--local IP] [--remote IP]
# sudo is used only to create the utun interface (tun-exec); the daemon itself runs as you.
set -u
src="${BASH_SOURCE[0]}"
while [ -L "$src" ]; do                      # resolve symlinks: files live next to the real script
  d=$(cd -P "$(dirname "$src")" && pwd) || exit 1
  src=$(readlink "$src")
  case "$src" in /*) ;; *) src="$d/$src" ;; esac
done
here=$(cd -P "$(dirname "$src")" && pwd) || exit 1
bin="$here/bin/awdl-link"
swiftsrc="$here/awdl-link.swift"
state="$HOME/.config/awdl-link"

mode=""; peer=""; limit="max"; local_ip=""; remote_ip=""
usage() { echo "usage: link-up.sh (--listen | --peer <bonjour name>) [--limit <Mbit/s|max>] [--local IP] [--remote IP]" >&2; exit 64; }
while [ $# -gt 0 ]; do
  case "$1" in
    --listen) mode=listen; shift ;;
    --peer)   [ $# -ge 2 ] && [ -n "$2" ] || usage; mode=dial; peer="$2"; shift 2 ;;
    --limit)  [ $# -ge 2 ] || usage; limit="$2"; shift 2 ;;
    --local)  [ $# -ge 2 ] || usage; local_ip="$2"; shift 2 ;;
    --remote) [ $# -ge 2 ] || usage; remote_ip="$2"; shift 2 ;;
    *) usage ;;
  esac
done
[ -n "$mode" ] || usage
if [ "$mode" = listen ]; then
  : "${local_ip:=10.99.77.1}" "${remote_ip:=10.99.77.2}"; runner_default=swift
else
  : "${local_ip:=10.99.77.2}" "${remote_ip:=10.99.77.1}"; runner_default=bin
fi
runner="${AWDL_RUNNER:-$runner_default}"

# check the arguments before sudo is ever asked for
# same rule as the daemon's parseLimit: "max", or digits with at most one dot, between 0.001 and 4000000
limit=$(printf '%s' "$limit" | tr 'A-Z' 'a-z')
limit_ok=0
case "$limit" in
  max) limit_ok=1 ;;
  ''|*[!0-9.]*|*.*.*|.) ;;
  *) awk -v v="$limit" 'BEGIN { exit !(v + 0 >= 0.001 && v + 0 <= 4000000) }' && limit_ok=1 ;;
esac
[ "$limit_ok" = 1 ] || { echo "link-up: bad --limit '$limit' (Mbit/s such as 20 or 12.5, or max)" >&2; exit 64; }
for ip in "$local_ip" "$remote_ip"; do
  [[ "$ip" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] && [ "${BASH_REMATCH[1]}" -le 255 ] && [ "${BASH_REMATCH[2]}" -le 255 ] \
    && [ "${BASH_REMATCH[3]}" -le 255 ] && [ "${BASH_REMATCH[4]}" -le 255 ] || { echo "link-up: bad IPv4 address '$ip'" >&2; exit 64; }
done

[ -x "$bin" ] || { echo "link-up: $bin is missing: run install.sh first" >&2; exit 1; }
# sudo is about to run $bin as root: refuse if someone else could have replaced it
me=$(id -un)
for f in "$bin" "$here/bin" "$here"; do
  owner=$(stat -f %Su "$f") && perm=$(stat -f %Lp "$f") || { echo "link-up: cannot stat $f" >&2; exit 1; }
  [ "$owner" = "$me" ] || { echo "link-up: $f is owned by $owner, not by you; refusing to run it with sudo" >&2; exit 1; }
  [ $(( 8#$perm & 8#022 )) -eq 0 ] || { echo "link-up: $f is writable by group or others (mode $perm); refusing to run it with sudo" >&2; exit 1; }
done
[ -f "$swiftsrc" ] || { echo "link-up: $swiftsrc is missing" >&2; exit 1; }

# already running? then just say so
if "$bin" status >/dev/null 2>&1; then
  echo "awdl-link already running: $("$bin" status | sed -n 's/^dev: //p;s/^state: /state=/p' | tr '\n' ' ')"
  exit 0
fi

# a start already in progress (the interpreter needs many seconds before it answers on its socket)?
pid=$(cat "$state/pid" 2>/dev/null)
case "$pid" in ''|*[!0-9]*) ;; *) if ps -p "$pid" -o command= 2>/dev/null | grep -q 'awdl-link.*--dev env'; then
  echo "awdl-link is already starting or running (pid $pid); check: $bin status" >&2; exit 0; fi ;; esac
mkdir -p "$state" && chmod 700 "$state" || exit 1
lock="$state/link-up.lock"
if ! mkdir "$lock" 2>/dev/null; then
  lp=$(cat "$lock/pid" 2>/dev/null)
  if [ -n "$lp" ] && kill -0 "$lp" 2>/dev/null; then echo "link-up: another link-up.sh (pid $lp) is starting the daemon" >&2; exit 1; fi
  rm -rf "$lock"; mkdir "$lock" || exit 1
fi
echo $$ > "$lock/pid"
trap 'rm -rf "$lock"' EXIT
trap 'exit 130' INT TERM

case "$runner" in
  swift) daemon=(/usr/bin/swift -swift-version 5 "$swiftsrc") ;;   # interpreter: Apple-signed, so the firewall lets it listen
  bin)   daemon=("$bin") ;;
  *) echo "link-up: AWDL_RUNNER must be swift or bin" >&2; exit 64 ;;
esac
if [ "$mode" = listen ]; then
  updargs=(up --listen)
else
  updargs=(up --peer "$peer")
fi

sudo -v || { echo "link-up: sudo failed" >&2; exit 1; }
log="$state/link.log"
( umask 077; : >> "$log" ) || { echo "link-up: cannot create $log" >&2; exit 1; }   # created as you, so root's output lands in a file you own
before=0; [ -f "$log" ] && before=$(wc -l < "$log")

# detached (the daemon also starts its own session), so it survives this terminal or ssh session closing.
# stdout/stderr go to the log: errors of tun-exec and of the daemon's startup checks end up there. The log is opened HERE,
# unprivileged, and handed to the root shell as a descriptor: root never opens a path inside the user-writable state dir.
sudo /bin/sh -c '/usr/bin/nohup "$@" </dev/null &' sh \
  "$bin" tun-exec --local "$local_ip" --remote "$remote_ip" -- \
  "${daemon[@]}" "${updargs[@]}" --limit "$limit" --dev env --log "$log" >>"$log" 2>&1 || { echo "link-up: could not start" >&2; exit 1; }

# the interpreter is slow to start: wait up to 90 s for the daemon to answer
n=0
while [ "$n" -lt 90 ]; do
  if "$bin" status >/dev/null 2>&1; then break; fi
  fatal=$(tail -n +"$((before + 1))" "$log" 2>/dev/null | grep -m1 '^awdl-link: ')
  if [ -n "$fatal" ]; then echo "link-up: daemon failed: $fatal" >&2; exit 1; fi
  n=$((n + 1)); /bin/sleep 1
done
if ! "$bin" status >/dev/null 2>&1; then
  echo "link-up: daemon did not start within 90 s (see $log)" >&2; exit 1
fi
dev=$("$bin" status | sed -n 's/^dev: //p')
st=$("$bin" status | sed -n 's/^state: //p')
echo "awdl-link: $dev $local_ip -> $remote_ip state=$st (waiting for the peer if not up yet; check: $bin status)"
