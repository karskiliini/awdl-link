#!/bin/bash
# No-root proof against the real peer: runs its OWN pair of daemons in udp-device mode (listener on the peer
# through the swift interpreter, dialer here) over real AWDL. One "PASS name" / "FAIL name: reason" line per
# check; exits 0 only if every check passes. Run ./install.sh first. Stops only what it started, removes its temp dirs.
set -u
here=$(cd -P "$(dirname "${BASH_SOURCE[0]}")" && pwd) || exit 1
host="${AWDL_HOST:?set AWDL_HOST to the other Mac, e.g. AWDL_HOST=you@other-mac.local}"
lbin="$here/bin/awdl-link"
R='$HOME/.local/share/awdl-link'                 # expanded on the peer
SVC=awdl-link-test
PIN=47001; POUT=47002

tmp=$(mktemp -d "${TMPDIR:-/tmp}/awdl-test.XXXXXX") || exit 1
rtmp=""
SSH=(ssh -o BatchMode=yes -o ConnectTimeout=10 -o ControlMaster=auto -o "ControlPath=$tmp/cm" -o ControlPersist=120 "$host")
passes=0; fails=0
pass() { echo "PASS $1${2:+: $2}"; passes=$((passes + 1)); }
fail() { echo "FAIL $1: $2"; fails=$((fails + 1)); }
helpers=()                                         # local pids of helpers this script started
UNLIMITED_MBIT=0
SIZE=1200                                          # datagram size used by xfer

# ---------- helpers ----------
jf() { python3 -c 'import sys,json
try: d=json.loads(sys.stdin.read())
except Exception: print(""); sys.exit(0)
v=d.get(sys.argv[1]); print("null" if v is None else v)' "$1"; }
lget() { "$lbin" status --json --state-dir "$tmp/L" 2>/dev/null | jf "$1"; }
rget() { "${SSH[@]}" "$R/bin/awdl-link status --json --state-dir '$rtmp/S'" 2>/dev/null | jf "$1"; }
isnum() { case "$1" in ''|null|*[!0-9.]*) return 1 ;; esac; }
numeq() { isnum "$1" && awk -v a="$1" -v b="$2" 'BEGIN { exit !(a + 0 == b + 0) }'; }
inrange() { isnum "$1" && awk -v v="$1" -v lo="$2" -v hi="$3" 'BEGIN { exit !(v + 0 >= lo && v + 0 <= hi) }'; }
now_ms() { perl -MTime::HiRes=time -e 'printf "%d\n", time * 1000'; }
waitfor() { # waitfor <seconds> <command...>: poll until the command succeeds; it must have succeeded (not merely started) in time
  local end=$(($(now_ms) + $1 * 1000)); shift
  while :; do
    "$@" && [ "$(now_ms)" -le "$end" ] && return 0
    [ "$(now_ms)" -ge "$end" ] && return 1
    /bin/sleep 0.3
  done
}
l_state_is() { [ "$(lget state)" = "$1" ]; }
r_state_is() { [ "$(rget state)" = "$1" ]; }
l_not_up() { [ "$(lget state)" != up ]; }
r_not_up() { [ "$(rget state)" != up ]; }
both_up() { l_state_is up && r_state_is up; }
r_pid_gone() { ! "${SSH[@]}" "test -e '$rtmp/S/pid'" 2>/dev/null; }
# after a flat-out flood Network.framework still holds seconds of queued data: wait until it has drained on both sides
quiet() { local v f; for f in txMbit rxMbit; do v=$(lget $f); inrange "$v" 0 0.5 || return 1; v=$(rget $f); inrange "$v" 0 0.5 || return 1; done; }
settle() { waitfor 40 quiet || fail settle "link queues had not drained 40 s after a transfer; the next measurement may be disturbed"; /bin/sleep 1; }
both_up_eff20() { both_eff 20 && numeq "$(rget peerLimitMbit)" 20; }
both_eff() { numeq "$(lget effectiveLimitMbit)" "$1" && numeq "$(rget effectiveLimitMbit)" "$1"; }

start_listener() {
  "${SSH[@]}" "nohup /usr/bin/swift -swift-version 5 $R/awdl-link.swift up --listen --name $SVC --dev udp:$PIN:$POUT --state-dir '$rtmp/S' --log '$rtmp/listener.log' >/dev/null 2>&1 </dev/null &"
}
start_dialer() {
  nohup "$lbin" up --peer "$SVC" --dev "udp:$PIN:$POUT" --state-dir "$tmp/L" --log "$tmp/dialer.log" >/dev/null 2>&1 </dev/null &
  helpers+=($!); disown $! 2>/dev/null
}
# stop a daemon of ours by the pid in its own state dir, only if its command line names our temp dir
stop_local() { # <state dir>
  local p; p=$(cat "$1/pid" 2>/dev/null)
  case "$p" in ''|*[!0-9]*) return 0 ;; esac
  ps -p "$p" -o command= 2>/dev/null | grep -qF "$tmp" || return 0
  "$lbin" down --state-dir "$1" >/dev/null 2>&1
  local n=0; while kill -0 "$p" 2>/dev/null && [ $n -lt 15 ]; do n=$((n + 1)); /bin/sleep 0.2; done
  kill -0 "$p" 2>/dev/null && { kill "$p" 2>/dev/null; /bin/sleep 1; kill -0 "$p" 2>/dev/null && kill -9 "$p" 2>/dev/null; }
  return 0
}
stop_remote() {
  [ -n "$rtmp" ] || return 0
  "${SSH[@]}" "p=\$(cat '$rtmp/S/pid' 2>/dev/null); case \"\$p\" in ''|*[!0-9]*) exit 0 ;; esac
    ps -p \"\$p\" -o command= 2>/dev/null | grep -qF '$rtmp' || exit 0
    $R/bin/awdl-link down --state-dir '$rtmp/S' >/dev/null 2>&1
    n=0; while kill -0 \"\$p\" 2>/dev/null && [ \$n -lt 15 ]; do n=\$((n + 1)); /bin/sleep 0.2; done
    if kill -0 \"\$p\" 2>/dev/null; then kill \"\$p\" 2>/dev/null; /bin/sleep 1; kill -0 \"\$p\" 2>/dev/null && kill -9 \"\$p\" 2>/dev/null; fi; exit 0" >/dev/null 2>&1
  # helper python processes of ours on the peer (pid files in our temp dir; only if still sink.py/blast.py)
  "${SSH[@]}" "for f in '$rtmp'/h-*.pid; do [ -f \"\$f\" ] || continue; p=\$(cat \"\$f\"); case \"\$p\" in ''|*[!0-9]*) continue ;; esac
    ps -p \"\$p\" -o command= 2>/dev/null | grep -Eq 'tools/(sink|blast)\\.py' && kill \"\$p\" 2>/dev/null; done; exit 0" >/dev/null 2>&1
}
cleanup() {
  trap '' INT TERM
  stop_local "$tmp/L"; stop_local "$tmp/W"
  stop_remote
  for p in "${helpers[@]:-}"; do                    # only pids that are still one of our own processes (pids can be reused)
    case "$p" in ''|*[!0-9]*) continue ;; esac
    ps -p "$p" -o command= 2>/dev/null | grep -qF -e "$tmp" -e "$here/tools/" || continue
    kill "$p" 2>/dev/null
  done
  if [ -n "$rtmp" ] && [[ "$rtmp" =~ ^/[A-Za-z0-9_./-]+/awdl-test\.[A-Za-z0-9]+$ ]]; then "${SSH[@]}" "rm -rf '$rtmp'" >/dev/null 2>&1; fi
  ssh -o "ControlPath=$tmp/cm" -O exit "$host" >/dev/null 2>&1
  rm -rf "$tmp"
}
trap cleanup EXIT
trap 'echo "interrupted"; exit 130' INT TERM

# one-direction transfer: xfer there|back <Mbit/s or 0 = flat out> <seconds>  -> sets SENT and SINK (json)
xfer() {
  local dir=$1 rate=$2 dur=$3 sinkf="$tmp/sink.json" blastf="$tmp/blast.json" ratearg=""
  [ "$rate" != 0 ] && ratearg="--rate $rate"
  rm -f "$sinkf" "$blastf"
  if [ "$dir" = there ]; then
    "${SSH[@]}" "echo \$\$ > '$rtmp/h-sink.pid'; exec /usr/bin/python3 $R/tools/sink.py --port $POUT --duration $((dur + 5))" > "$sinkf" 2>/dev/null &
    local sp=$!; helpers+=($sp)
    /bin/sleep 2
    python3 "$here/tools/blast.py" --port $PIN --duration "$dur" $ratearg --size $SIZE > "$blastf"
  else
    python3 "$here/tools/sink.py" --port $POUT --duration $((dur + 5)) > "$sinkf" &
    local sp=$!; helpers+=($sp)
    /bin/sleep 1
    "${SSH[@]}" "echo \$\$ > '$rtmp/h-blast.pid'; exec /usr/bin/python3 $R/tools/blast.py --port $PIN --duration $dur $ratearg --size $SIZE" > "$blastf" 2>/dev/null
  fi
  wait "$sp" 2>/dev/null
  SENT=$(jf sent < "$blastf"); SINK=$(cat "$sinkf" 2>/dev/null)
  settle
  GOT=$(printf '%s' "$SINK" | jf datagrams); BAD=$(printf '%s' "$SINK" | jf bad_crc)
  DUP=$(printf '%s' "$SINK" | jf duplicates); MBIT=$(printf '%s' "$SINK" | jf mbit)
}

# ---------- preconditions (not checks: nothing below means anything without them) ----------
"${SSH[@]}" 'test -f "$HOME/.local/share/awdl-link/awdl-link.swift" && test -x "$HOME/.local/share/awdl-link/bin/awdl-link" && test -f "$HOME/.local/share/awdl-link/tools/sink.py" && test -f "$HOME/.config/awdl-link/key"' \
  || { echo "FAIL precondition: not installed on $host (run ./install.sh)"; exit 1; }
[ -f "$HOME/.config/awdl-link/key" ] || { echo "FAIL precondition: no local key"; exit 1; }
lsum=$(cd "$here" && cat awdl-link.swift tools/blast.py tools/sink.py | shasum -a 256 | cut -d" " -f1)
rsum=$("${SSH[@]}" 'cd "$HOME/.local/share/awdl-link" && cat awdl-link.swift tools/blast.py tools/sink.py | shasum -a 256 | cut -d" " -f1')
[ -n "$lsum" ] && [ "$lsum" = "$rsum" ] || { echo "FAIL precondition: the code on $host differs from the code here (run ./install.sh)"; exit 1; }
rtmp=$("${SSH[@]}" 'mktemp -d "${TMPDIR:-/tmp}/awdl-test.XXXXXX"') || { echo "FAIL precondition: no temp dir on $host"; exit 1; }
[[ "$rtmp" =~ ^/[A-Za-z0-9_./-]+/awdl-test\.[A-Za-z0-9]+$ ]] || { echo "FAIL precondition: odd temp dir on $host: $rtmp"; rtmp=""; exit 1; }
mkdir -p "$tmp/L" "$tmp/W" "$tmp/empty" "$tmp/G"; chmod 700 "$tmp/L" "$tmp/W" "$tmp/empty" "$tmp/G"

# ---------- a. build ----------
if xcrun swiftc -swift-version 5 -O "$here/awdl-link.swift" -o "$lbin" 2>"$tmp/build.err"; then
  if "$lbin" selftest >"$tmp/selftest.out" 2>&1; then pass build "swiftc ok, selftest: $(tail -1 "$tmp/selftest.out")"
  else fail build "selftest failed: $(grep FAIL "$tmp/selftest.out" | head -3 | tr '\n' ' ')"; fi
else fail build "swiftc: $(head -3 "$tmp/build.err" | tr '\n' ' ')"; fi

# ---------- b. link-up ----------
start_listener
/bin/sleep 3
start_dialer
if waitfor 40 both_up; then
  li=$(lget iface); ri=$(rget iface)
  if [ "$li" = awdl0 ] && [ "$ri" = awdl0 ]; then pass link-up "both up on awdl0"
  else fail link-up "both up but iface here=$li there=$ri (want awdl0)"; fi
else fail link-up "not both up within 40 s (here: $(lget state), there: $(rget state)); dialer log: $(tail -3 "$tmp/dialer.log" 2>/dev/null | tr '\n' '|')"; fi

if ! both_up; then
  for c in data-there data-back size-1380 size-oversize throughput limit-here limit-there limit-both-and-raise wrong-key peer-vanishes listener-restarts listener-vanishes; do fail "$c" "link is not up"; done
else
# ---------- c. data both ways ----------
for dir in there back; do
  xfer $dir 10 4
  if isnum "$SENT" && isnum "$GOT" && [ "$SENT" -gt 0 ] && [ "$BAD" = 0 ] && [ "$DUP" = 0 ] && awk -v g="$GOT" -v s="$SENT" 'BEGIN { exit !(g >= 0.97 * s) }'; then
    pass "data-$dir" "sent $SENT, delivered $GOT, bad_crc 0, sink saw $MBIT Mbit/s"
  else fail "data-$dir" "sent=$SENT delivered=$GOT bad_crc=$BAD duplicates=$DUP sink=$SINK"; fi
done

# ---------- c2. packets at the tunnel MTU arrive; packets above the ceiling are dropped and counted, not lost silently ----------
SIZE=1380; xfer there 10 3
if isnum "$SENT" && isnum "$GOT" && [ "$SENT" -gt 0 ] && [ "$BAD" = 0 ] && awk -v g="$GOT" -v s="$SENT" 'BEGIN { exit !(g >= 0.97 * s) }'; then
  pass size-1380 "sent $SENT 1380-byte datagrams, delivered $GOT, bad_crc 0"
else fail size-1380 "sent=$SENT delivered=$GOT bad_crc=$BAD sink=$SINK"; fi
SIZE=1400; d0=$(lget dropped); xfer there 5 3; d1=$(lget dropped)
if isnum "$SENT" && [ "$SENT" -gt 0 ] && [ "${GOT:-0}" = 0 ] && isnum "$d0" && isnum "$d1" && awk -v a="$d0" -v b="$d1" -v s="$SENT" 'BEGIN { exit !(b - a >= 0.9 * s) }'; then
  pass size-oversize "sent $SENT 1400-byte datagrams (above the 1399 maximum), delivered 0, dropped counter rose $d0 -> $d1"
else fail size-oversize "sent=$SENT delivered=$GOT dropped $d0 -> $d1 (want delivered 0 and dropped up by about $SENT)"; fi
SIZE=1200

# ---------- d. throughput ----------
xfer there 0 6
if inrange "$MBIT" 50 100000 && [ "$BAD" = 0 ]; then UNLIMITED_MBIT=$MBIT; pass throughput "$MBIT Mbit/s delivered here -> peer, no limits (offered $(jf mbit_offered < "$tmp/blast.json") Mbit/s, bad_crc $BAD)"
else fail throughput "delivered ${MBIT:-?} Mbit/s (need > 50), bad_crc=$BAD"; fi

# ---------- e. limit here only ----------
"$lbin" limit 20 --state-dir "$tmp/L" >/dev/null
if waitfor 3 both_up_eff20; then
  xfer there 0 6; a=$MBIT; xfer back 0 6; b=$MBIT
  if inrange "$a" 15 23 && inrange "$b" 15 23; then pass limit-here "effective 20 on both; delivered there=$a back=$b Mbit/s"
  else fail limit-here "delivered there=$a back=$b Mbit/s (want 15..23)"; fi
else fail limit-here "effective limit not 20 on both within 3 s (here $(lget effectiveLimitMbit), there $(rget effectiveLimitMbit), peer sees $(rget peerLimitMbit))"; fi

# ---------- f. limit on the peer only ----------
"$lbin" limit max --state-dir "$tmp/L" >/dev/null
"${SSH[@]}" "$R/bin/awdl-link limit 10 --state-dir '$rtmp/S'" >/dev/null
if waitfor 3 both_eff 10; then
  xfer there 0 6; a=$MBIT; xfer back 0 6; b=$MBIT
  if inrange "$a" 7.5 11.5 && inrange "$b" 7.5 11.5; then pass limit-there "effective 10 on both; delivered there=$a back=$b Mbit/s"
  else fail limit-there "delivered there=$a back=$b Mbit/s (want 7.5..11.5)"; fi
else fail limit-there "effective limit not 10 on both within 3 s (here $(lget effectiveLimitMbit), there $(rget effectiveLimitMbit))"; fi

# ---------- g. both limits, then raise without reconnect ----------
s0=$(lget sessions); u0=$(lget uptimeSec); rs0=$(rget sessions); ru0=$(rget uptimeSec)
"$lbin" limit 30 --state-dir "$tmp/L" >/dev/null
"${SSH[@]}" "$R/bin/awdl-link limit 15 --state-dir '$rtmp/S'" >/dev/null
if waitfor 3 both_eff 15; then
  "${SSH[@]}" "$R/bin/awdl-link limit max --state-dir '$rtmp/S'" >/dev/null
  if waitfor 3 both_eff 30; then
    s1=$(lget sessions); u1=$(lget uptimeSec); rs1=$(rget sessions); ru1=$(rget uptimeSec)
    if [ -n "$s0" ] && [ "$s1" = "$s0" ] && [ -n "$rs0" ] && [ "$rs1" = "$rs0" ] && awk -v a="$u0" -v b="$u1" -v c="$ru0" -v d="$ru1" 'BEGIN { exit !(b > a && d > c) }'; then
      pass limit-both-and-raise "15 then 30 on both, no reconnect on either side (sessions here $s1 there $rs1, uptime $u0 -> $u1 s / $ru0 -> $ru1 s)"
    else fail limit-both-and-raise "reconnected: sessions here $s0 -> $s1 there $rs0 -> $rs1, uptime $u0 -> $u1 / $ru0 -> $ru1"; fi
  else fail limit-both-and-raise "after the peer's 'limit max' effective is here=$(lget effectiveLimitMbit) there=$(rget effectiveLimitMbit), want 30"; fi
else fail limit-both-and-raise "effective is here=$(lget effectiveLimitMbit) there=$(rget effectiveLimitMbit), want 15"; fi
"$lbin" limit max --state-dir "$tmp/L" >/dev/null

# ---------- h. wrong key ----------
( umask 077; openssl rand -hex 32 > "$tmp/wrongkey" )
wl0=$("${SSH[@]}" "wc -l < '$rtmp/listener.log'" | tr -d ' '); rsess0=$(rget sessions)
nohup "$lbin" up --peer "$SVC" --dev udp:47011:47012 --key-file "$tmp/wrongkey" --state-dir "$tmp/W" --log "$tmp/wrong.log" >/dev/null 2>&1 </dev/null &
helpers+=($!)
wk=ok; end=$((SECONDS + 12))
while [ "$SECONDS" -le "$end" ]; do
  [ "$("$lbin" status --json --state-dir "$tmp/W" 2>/dev/null | jf state)" = up ] && { wk="wrong-key dialer reached up"; break; }
  /bin/sleep 0.5
done
listener_dropped() { "${SSH[@]}" "tail -n +$((wl0 + 1)) '$rtmp/listener.log'" > "$tmp/wrong.listener" 2>/dev/null; grep -qE 'no handshake in 10 s, dropped|flow [0-9]+.*(failed|cancelled)' "$tmp/wrong.listener"; }
waitfor 8 listener_dropped; ldrop=$?
stop_local "$tmp/W"
if [ "$wk" != ok ]; then fail wrong-key "$wk"
elif cmp -s "$tmp/wrongkey" "$HOME/.config/awdl-link/key"; then fail wrong-key "the test key equals the real key"
elif [ "$ldrop" -ne 0 ]; then fail wrong-key "the listener never logged dropping the wrong-key flow (new log lines: $(tr '\n' '|' < "$tmp/wrong.listener"))"
elif grep -q 'handshake done' "$tmp/wrong.listener"; then fail wrong-key "the listener completed a handshake while only the wrong-key dialer was connecting"
elif [ "$(rget sessions)" != "$rsess0" ]; then fail wrong-key "listener session count changed ($rsess0 -> $(rget sessions))"
elif ! grep -q 'on awdl0, connecting (flow' "$tmp/wrong.log" 2>/dev/null; then fail wrong-key "wrong-key dialer never even found the service and started connecting on awdl0 (log: $(tail -2 "$tmp/wrong.log" 2>/dev/null | tr '\n' '|'))"
elif grep -q 'handshake done' "$tmp/wrong.log" 2>/dev/null; then fail wrong-key "wrong-key dialer completed a handshake"
elif both_up; then pass wrong-key "wrong-key dialer connected on awdl0 but never finished the handshake; the listener logged dropping that flow; real link still up"
else fail wrong-key "real link not up afterwards (here $(lget state), there $(rget state))"; fi

# ---------- i. peer vanishes ----------
dp=$(cat "$tmp/L/pid" 2>/dev/null)
if [ -n "$dp" ] && ps -p "$dp" -o command= 2>/dev/null | grep -qF "$tmp"; then
  kill -9 "$dp"
  if waitfor 10 r_not_up; then
    start_dialer
    if waitfor 40 both_up; then pass peer-vanishes "listener left up within 10 s after kill -9 of the dialer; both up again after restarting it"
    else fail peer-vanishes "after restarting the dialer: here $(lget state), there $(rget state) (not both up in 40 s)"; fi
  else fail peer-vanishes "listener still up 10 s after kill -9 of the dialer"; start_dialer; fi
else fail peer-vanishes "cannot find the dialer pid"; fi

# ---------- j. listener restarts ----------
"${SSH[@]}" "$R/bin/awdl-link down --state-dir '$rtmp/S'" >/dev/null 2>&1
if waitfor 10 l_not_up; then
  waitfor 10 r_pid_gone || fail listener-restarts "old listener still running 10 s after its down"
  start_listener
  if waitfor 45 both_up; then pass listener-restarts "dialer left up after the listener went down and came back up by itself"
  else fail listener-restarts "dialer did not come back: here $(lget state), there $(rget state) (45 s)"; fi
else fail listener-restarts "dialer still up 10 s after the listener's down"; start_listener; fi

# ---------- j2. listener vanishes silently (kill -9: no BYE, the dialer must notice by keepalive timeout) ----------
if both_up || waitfor 40 both_up; then
  rp9=$("${SSH[@]}" "p=\$(cat '$rtmp/S/pid' 2>/dev/null); case \"\$p\" in ''|*[!0-9]*) exit 1 ;; esac
    ps -p \"\$p\" -o command= 2>/dev/null | grep -qF '$rtmp' || exit 1; echo \"\$p\"" 2>/dev/null)
  if [ -n "$rp9" ] && "${SSH[@]}" "kill -9 $rp9" 2>/dev/null; then
    if waitfor 12 l_not_up; then
      start_listener
      if waitfor 45 both_up; then pass listener-vanishes "dialer left up within 12 s after kill -9 of the listener (no BYE) and came back by itself"
      else fail listener-vanishes "dialer did not come back after a silent listener loss: here $(lget state), there $(rget state) (45 s)"; fi
    else fail listener-vanishes "dialer still up 12 s after kill -9 of the listener"; start_listener; fi
  else fail listener-vanishes "cannot find or kill the listener pid ('$rp9')"; fi
else fail listener-vanishes "link not up before the check"; fi
fi

# ---------- k. down ----------
lp=$(cat "$tmp/L/pid" 2>/dev/null); rp=$("${SSH[@]}" "cat '$rtmp/S/pid' 2>/dev/null")
"$lbin" down --state-dir "$tmp/L" >/dev/null 2>&1
"${SSH[@]}" "$R/bin/awdl-link down --state-dir '$rtmp/S'" >/dev/null 2>&1
gone() { ! kill -0 "$lp" 2>/dev/null && [ ! -e "$tmp/L/pid" ] && [ ! -e "$tmp/L/ctl.sock" ] \
  && "${SSH[@]}" "! kill -0 '$rp' 2>/dev/null && [ ! -e '$rtmp/S/pid' ] && [ ! -e '$rtmp/S/ctl.sock' ]"; }
if [ -n "$lp" ] && [ -n "$rp" ] && waitfor 5 gone; then pass down "both daemons gone, pid files and ctl.sock removed"
else fail down "pids here=$lp there=$rp; not gone/cleaned within 5 s"; fi

# ---------- l. guards ----------
out=$(env -u AWDL_TUN_FD "$lbin" up --peer x --state-dir "$tmp/G" 2>&1); rc=$?
if [ $rc -ne 0 ] && printf '%s' "$out" | grep -q 'link-up.sh'; then pass guard-no-device "exit $rc, mentions link-up.sh"; else fail guard-no-device "rc=$rc out=$out"; fi
out=$("$lbin" tun-exec --local 10.99.77.2 --remote 10.99.77.1 -- /usr/bin/true 2>&1); rc=$?
if [ $rc -ne 0 ] && printf '%s' "$out" | grep -q 'sudo'; then pass guard-tun-exec-needs-root "exit $rc, mentions sudo"; else fail guard-tun-exec-needs-root "rc=$rc out=$out"; fi
out=$("$lbin" status --state-dir "$tmp/empty" 2>&1); rc=$?
if [ $rc -eq 3 ]; then pass guard-status-not-running "exit 3: $out"; else fail guard-status-not-running "rc=$rc out=$out"; fi

echo "summary: $passes passed, $fails failed; unlimited throughput ${UNLIMITED_MBIT} Mbit/s"
[ "$fails" -eq 0 ] && [ "$passes" -gt 0 ]
