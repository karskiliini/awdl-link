#!/bin/bash
# For LATER: run WITHOUT root, after the owner has started both real daemons:
#   ./link-up.sh --peer other-mac                 (here)
#   ssh -t you@other-mac.local '~/.local/share/awdl-link/link-up.sh --listen'
# Needs AWDL_HOST=you@other-mac.local.
# Checks the real utun link end to end. One "PASS name" / "FAIL name: reason" per check; exit 0 only if all pass.
# The 'limit' check changes this Mac's limit and restores the previous limit on exit.
set -u
here=$(cd -P "$(dirname "${BASH_SOURCE[0]}")" && pwd) || exit 1
lbin="$here/bin/awdl-link"
host="${AWDL_HOST:?set AWDL_HOST to the other Mac, e.g. AWDL_HOST=you@other-mac.local}"
tun_remote="${AWDL_TUN_REMOTE:-10.99.77.1}"       # the listening Mac's tunnel address (default for --listen)
alias_name="${host##*@}"
tun_target="$tun_remote"; case "$host" in *@*) tun_target="${host%@*}@$tun_remote" ;; esac
SSHN=(ssh -o BatchMode=yes -o ConnectTimeout=10 "$host")                                               # normal Wi-Fi path
SSHT=(ssh -o BatchMode=yes -o ConnectTimeout=10 -o "HostKeyAlias=$alias_name" "$tun_target")  # through the tunnel
RB='$HOME/.local/share/awdl-link/bin/awdl-link'
tmp=$(mktemp -d "${TMPDIR:-/tmp}/awdl-tunnel.XXXXXX") || exit 1
passes=0; fails=0; limit_changed=0
pass() { echo "PASS $1${2:+: $2}"; passes=$((passes + 1)); }
fail() { echo "FAIL $1: $2"; fails=$((fails + 1)); }
old_limit=max
cleanup() { [ "$limit_changed" = 1 ] && "$lbin" limit "$old_limit" >/dev/null 2>&1; rm -rf "$tmp"; }
trap cleanup EXIT
trap 'echo interrupted; exit 130' INT TERM

jf() { python3 -c 'import sys,json
try: d=json.loads(sys.stdin.read())
except Exception: print(""); sys.exit(0)
v=d.get(sys.argv[1]); print("null" if v is None else v)' "$1"; }
lget() { "$lbin" status --json 2>/dev/null | jf "$1"; }
rget() { "${SSHN[@]}" "$RB status --json" 2>/dev/null | jf "$1"; }
now() { perl -MTime::HiRes=time -e 'printf "%.3f\n", time'; }
isnum() { case "$1" in ''|null|*[!0-9.]*) return 1 ;; esac; }
numeq() { isnum "$1" && awk -v a="$1" -v b="$2" 'BEGIN { exit !(a + 0 == b + 0) }'; }
waitfor() { local until=$((SECONDS + $1)); shift; while [ "$SECONDS" -le "$until" ]; do "$@" && return 0; /bin/sleep 0.5; done; return 1; }
both_eff() { numeq "$(lget effectiveLimitMbit)" "$1" && numeq "$(rget effectiveLimitMbit)" "$1"; }
mbit() { awk -v mb="$1" -v s="$2" 'BEGIN { printf "%.1f", mb * 8.388608 / s }'; }   # MiB and seconds -> Mbit/s
upload() { # upload <file> <"tunnel"|"wifi">
  local t0 t1
  t0=$(now)
  if [ "$2" = tunnel ]; then "${SSHT[@]}" 'cat > /dev/null' < "$1" || return 1; else "${SSHN[@]}" 'cat > /dev/null' < "$1" || return 1; fi
  t1=$(now); awk -v a="$t0" -v b="$t1" 'BEGIN { printf "%.2f", b - a }'
}

# ---- 1. both daemons up on awdl0 with a utun device
ls_=$(lget state); li=$(lget iface); dev=$(lget dev); rs_=$(rget state); ri=$(rget iface); rdev=$(rget dev)
case "$dev" in utun*) dev_ok=1 ;; *) dev_ok=0 ;; esac
case "$rdev" in utun*) rdev_ok=1 ;; *) rdev_ok=0 ;; esac
if [ "$ls_" = up ] && [ "$rs_" = up ] && [ "$li" = awdl0 ] && [ "$ri" = awdl0 ] && [ $dev_ok = 1 ] && [ $rdev_ok = 1 ]; then pass status "both up on awdl0; devices $dev here, $rdev there"
else fail status "here: state=$ls_ iface=$li dev=$dev; there: state=$rs_ iface=$ri dev=$rdev (start both with link-up.sh first)"; echo "summary: $passes passed, $fails failed"; exit 1; fi

# ---- 2. route
via=$(route -n get "$tun_remote" 2>/dev/null | awk '/interface:/ { print $2 }')
if [ "$via" = "$dev" ]; then pass route "route to $tun_remote goes via $via"; else fail route "route to $tun_remote goes via '${via:-nothing}', expected $dev"; fi

# ---- 3. ping
got=$(ping -c 5 -i 0.3 -W 2000 -q "$tun_remote" 2>/dev/null | awk '/packets received/ { print $4 }')
if isnum "$got" && [ "$got" -ge 4 ]; then pass ping "$got of 5 answered"; else fail ping "${got:-0} of 5 answered (need 4)"; fi

# ---- 4. ssh over the tunnel
out=$("${SSHT[@]}" 'echo tunnel-ok' 2>&1)
if [ "$out" = tunnel-ok ]; then pass ssh "ssh to $tun_remote works"; else fail ssh "got: $out"; fi

# ---- 5. 64 MB with equal SHA-256 on both ends
head -c 67108864 /dev/urandom > "$tmp/r64"
lsum=$(shasum -a 256 < "$tmp/r64" | cut -d' ' -f1)
rsum=$("${SSHT[@]}" 'shasum -a 256 | cut -d" " -f1' < "$tmp/r64" 2>/dev/null)
if [ -n "$lsum" ] && [ "$lsum" = "$rsum" ]; then pass sha256-64MB "equal ($lsum)"; else fail sha256-64MB "here $lsum, there '${rsum:-nothing}'"; fi
rm -f "$tmp/r64"

# ---- 6. 200 MB upload: tunnel vs normal network (informational comparison)
head -c 209715200 /dev/urandom > "$tmp/r200"
st=$(upload "$tmp/r200" tunnel); sw=$(upload "$tmp/r200" wifi)
if isnum "$st"; then
  pass upload-200MB "tunnel $(mbit 200 "$st") Mbit/s ($st s); via $alias_name $(isnum "$sw" && mbit 200 "$sw" || echo '?') Mbit/s (${sw:-failed} s)"
else fail upload-200MB "upload through the tunnel failed"; fi
rm -f "$tmp/r200"

# ---- 7. SMB port (informational: never fails)
if nc -z -G 3 "$tun_remote" 445 >/dev/null 2>&1; then pass smb-port-445 "info: open on $tun_remote"; else pass smb-port-445 "info: closed or filtered on $tun_remote (File Sharing may be off)"; fi

# ---- 8. limit 20 -> a 60 MB upload runs at 12..24 Mbit/s, then back to max
old_limit=$(lget localLimitMbit); case "$old_limit" in null|'') old_limit=max ;; esac   # restore what was in place
limit_changed=1
"$lbin" limit 20 >/dev/null
if waitfor 5 both_eff 20; then
  head -c 62914560 /dev/urandom > "$tmp/r60"
  s60=$(upload "$tmp/r60" tunnel); rm -f "$tmp/r60"
  rate=$(isnum "$s60" && mbit 60 "$s60" || echo 0)
  if awk -v r="$rate" 'BEGIN { exit !(r >= 12 && r <= 24) }'; then pass limit-20 "60 MB at $rate Mbit/s"; else fail limit-20 "60 MB at $rate Mbit/s (want 12..24)"; fi
else fail limit-20 "effective limit did not become 20 on both (here $(lget effectiveLimitMbit), there $(rget effectiveLimitMbit))"; fi
"$lbin" limit "$old_limit" >/dev/null && limit_changed=0

echo "summary: $passes passed, $fails failed"
[ "$fails" -eq 0 ]
