# awdl-link

A point-to-point network link between two Macs over Apple's peer-to-peer Wi-Fi (AWDL, `awdl0`), while both
stay connected to their normal Wi-Fi base station. It shows up on each Mac as a virtual interface (`utunN`)
with a private IPv4 address, so any protocol (ssh, SMB, ping, ...) can use it. Each side has a bandwidth
limit; the link runs at the lower of the two.

**Status:** experimental. Tested on one pair of Apple-silicon Macs running macOS 27: `test.sh` passes 18 of 18
checks and `test-tunnel.sh` 8 of 8 over the real utun link.

## Install
One Mac listens, the other dials. Run this on the dialing Mac; `you@other-mac.local` is the listening one:

    umask 077; mkdir -p ~/.config/awdl-link; openssl rand -hex 32 > ~/.config/awdl-link/key   # once
    scp -p ~/.config/awdl-link/key you@other-mac.local:.config/awdl-link/key                  # same key on both (create the folder there first, mode 700)
    AWDL_HOST=you@other-mac.local ./install.sh

`install.sh` builds `bin/awdl-link` here, copies the files to `~/.local/share/awdl-link/` on the other Mac and
builds there. Needs the Xcode command line tools on both.

## Start (each asks for your sudo password once; sudo is used only to create the utun interface)
    ssh -t you@other-mac.local '~/.local/share/awdl-link/link-up.sh --listen'   # listening Mac: 10.99.77.1
    ./link-up.sh --peer other-mac                                               # dialing Mac:   10.99.77.2
`--peer` takes the listening Mac's local host name (System Settings > General > Sharing), without `.local`.
Both keep running after the terminal or ssh session closes; startup errors go to `~/.config/awdl-link/link.log`.
Options: `--limit <Mbit/s|max>`, `--local IP`, `--remote IP` (two different private addresses that overlap no
existing interface network; a VPN that claims every address blocks the start).

## Use
    ssh you@10.99.77.1
    open smb://10.99.77.1          # needs File Sharing on in the listening Mac's settings
    ping 10.99.77.1

## Limit, status, down
    bin/awdl-link limit 20         # Mbit/s (decimal, 12.5 works); `max` removes it. Takes effect within about a second
    bin/awdl-link status [--json]  # state, interface, limits, rates, RTT, uptime; exit 3 = not running
    ./link-down.sh                 # stop the daemon (the utun interface disappears with it)
The limit applies to what a Mac sends, per direction: each side announces its limit and each side sends at the
lower of the two. So `limit 20` on either Mac limits both directions to 20 Mbit/s unless the other side is lower.
Shaping is by delaying reads from the tunnel. Under real congestion (the peer reports over 1 s of queueing) the
link drops packets, like a full queue, and counts them in `dropped`. `link-up.sh` sets the interface MTU to 1380;
the largest packet the link carries is 1399 bytes, because AWDL's reported datagram size of 1452 does not allow
for DTLS overhead.

## Trade-off
While the link is up, AWDL makes your normal Wi-Fi connection more jittery (one radio hops between channels),
and the tunnel itself has high latency. Measured on one pair of Macs on a 5 GHz base station:

| | Result |
|---|---|
| ssh upload of 200 MB | 161 Mbit/s over the tunnel, 140 Mbit/s through the base station |
| Ping to the router, no link | 5 ms average |
| Ping to the router, link up but idle | 26 ms average, 205 ms max |
| Ping to the router, tunnel carrying traffic | about 120 ms average, 400 ms max |
| Ping through the tunnel | 90 to 120 ms average, 350 ms max |

The router latency was the same with the tunnel at 20, 50 and 130 Mbit/s: the limit bounds bandwidth, it does not
reduce the jitter. So the link suits bulk transfers, not interactive use. Take it down when you do not need it.

## Security model
- Transport is DTLS 1.2 with a pre-shared 256-bit key over UDP (Network.framework). A peer without the key never
  completes the handshake. AWDL itself is unencrypted and reaches anyone in radio range.
- Root exists only in `tun-exec` (about 70 lines): it opens the utun, runs ifconfig, drops to your user for good
  (and checks that it cannot get root back), and execs the daemon. It reads no key and touches no network.
- The daemon refuses to run as root. It forwards only IPv4 packets from the peer's tunnel address to this Mac's
  tunnel address, and sends only packets for the peer. Every service on this Mac that listens on all addresses
  (ssh, SMB, AirPlay, ...) is reachable by the peer there.
- Caveat: sudo runs `bin/awdl-link`, a file you can write; anything running as you can get root the next time
  `link-up.sh` runs. `link-up.sh` refuses if that file or its folders are owned or writable by anyone else.
- The listener keeps at most 8 pending handshakes and evicts the oldest, and drops any flow that is not on `awdl0`.
- The listener runs through `/usr/bin/swift` (Apple-signed), so the macOS application firewall lets it listen
  without a prompt. A compiled listener would need a manual "allow incoming connections" approval.

## Test
    AWDL_HOST=you@other-mac.local ./test.sh          # no root: own daemons in loopback-UDP mode over real AWDL
    AWDL_HOST=you@other-mac.local ./test-tunnel.sh   # after link-up.sh on both Macs: route, ping, ssh, sha256, speed, limit

## Remove
    ./link-down.sh
    ssh you@other-mac.local '~/.local/share/awdl-link/link-down.sh; rm -rf ~/.local/share/awdl-link ~/.config/awdl-link'
    rm -rf ~/.config/awdl-link
Then delete this folder.

## License
MIT, see [LICENSE](LICENSE).
