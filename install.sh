#!/bin/bash
# Idempotent, no sudo. Builds bin/awdl-link here, copies the sources and scripts to the peer under
# ~/.local/share/awdl-link/ and builds bin/awdl-link there too. The key must already exist on both Macs.
# Peer: $AWDL_HOST (required), e.g. AWDL_HOST=you@other-mac.local ./install.sh
set -u
here=$(cd -P "$(dirname "${BASH_SOURCE[0]}")" && pwd) || exit 1
host="${AWDL_HOST:?set AWDL_HOST to the other Mac, e.g. AWDL_HOST=you@other-mac.local}"
SSH=(ssh -o BatchMode=yes -o ConnectTimeout=10 "$host")
fail() { echo "install: $*" >&2; exit 1; }

# the key: present, a regular file, mode 600 -- checked without reading it out
mode=$(stat -f %Lp "$HOME/.config/awdl-link/key" 2>/dev/null) || fail "no key at ~/.config/awdl-link/key on this Mac (create it once with: umask 077; mkdir -p ~/.config/awdl-link; openssl rand -hex 32 > ~/.config/awdl-link/key; the SAME key must be on both Macs)"
[ "$mode" = 600 ] || fail "~/.config/awdl-link/key must have mode 600 here (is $mode)"
"${SSH[@]}" 'm=$(stat -f %Lp "$HOME/.config/awdl-link/key" 2>/dev/null) && [ "$m" = 600 ]' \
  || fail "no key with mode 600 at ~/.config/awdl-link/key on $host (or $host is unreachable)"

echo "install: building here"
mkdir -p "$here/bin" || exit 1
xcrun swiftc -swift-version 5 -O "$here/awdl-link.swift" -o "$here/bin/awdl-link" || fail "local build failed"
"$here/bin/awdl-link" selftest >/dev/null || fail "selftest failed"

put() { # put <local file> <path under ~/.local/share/awdl-link> <mode>
  "${SSH[@]}" "cat > \"\$HOME/.local/share/awdl-link/$2.tmp\" && chmod $3 \"\$HOME/.local/share/awdl-link/$2.tmp\" && mv \"\$HOME/.local/share/awdl-link/$2.tmp\" \"\$HOME/.local/share/awdl-link/$2\"" < "$1" \
    || fail "copy of $2 to $host failed"
}
echo "install: copying to $host:~/.local/share/awdl-link/"
"${SSH[@]}" 'mkdir -p "$HOME/.local/share/awdl-link/tools" "$HOME/.local/share/awdl-link/bin" && chmod 700 "$HOME/.local/share/awdl-link"' || fail "cannot create directories on $host"
put "$here/awdl-link.swift" awdl-link.swift 644
put "$here/link-up.sh" link-up.sh 755
put "$here/link-down.sh" link-down.sh 755
for f in "$here"/tools/*; do put "$f" "tools/$(basename "$f")" 755; done
echo "install: building on $host"
"${SSH[@]}" 'cd "$HOME/.local/share/awdl-link" && xcrun swiftc -swift-version 5 -O awdl-link.swift -o bin/awdl-link.new && mv bin/awdl-link.new bin/awdl-link && bin/awdl-link selftest >/dev/null' \
  || fail "build on $host failed"
echo "install: done (key untouched; bin/awdl-link built on both Macs, files in ~/.local/share/awdl-link on $host)"
