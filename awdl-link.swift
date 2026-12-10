// awdl-link: a point-to-point IPv4 link between two Macs over AWDL (awdl0), as a utun interface.
//
//   awdl-link up (--listen | --peer <bonjour name>) [--limit <Mbit/s|max>] [--dev env|udp:<in>:<out>]
//                [--name N] [--key-file F] [--state-dir D] [--log F]      the daemon (never root)
//   awdl-link tun-exec --local IP --remote IP [--mtu 1380] -- cmd args...   the only root code (via sudo)
//   awdl-link status [--json] | limit <Mbit/s|max> | down  [--state-dir D]  talk to a running daemon
//   awdl-link selftest                                                       pure-logic unit tests
//
// Wire: DTLS 1.2 + pre-shared key over UDP (Network.framework, includePeerToPeer, _awdllink._udp).
// Datagram: byte 0 = type. 0 DATA (rest = one IPv4 packet) | 1 KEEPALIVE | 2 BYE.
// KEEPALIVE = [1, version, limit kbit/s u32 BE (0 = unlimited), ts u64 BE, echo u64 BE, qMs u32 BE]; ts is the
// sender's monotonic ns; echo is the peer's last ts plus the time we held it, so the peer reads RTT = now - echo.
// qMs is how far the receiver's view of the sender's last keepalive was delayed beyond the lowest delay it has seen:
// the sender's own send-queue delay (one way, clock offsets cancel). 0xFFFFFFFF = not known.
import Foundation
import Network
import Security
import SystemConfiguration

setvbuf(stdout, nil, _IOLBF, 0)
setvbuf(stderr, nil, _IONBF, 0)

let svcType = "_awdllink._udp"
let pskIdentity = "awdl-link"
let protoVersion: UInt8 = 1
// connection.maximumDatagramSize reports 1452 but does not allow for the DTLS record overhead on awdl0: measured over real
// AWDL, datagrams up to 1411 bytes arrive and 1416..1451 bytes vanish silently. 1400 leaves a margin; bigger packets are dropped and counted.
let maxDatagram = 1400

func errLine(_ s: String) { fputs(s + "\n", stderr) }
var ownedPidFile: String? = nil                                        // set once this process has claimed a state dir
func die(_ s: String, _ code: Int32 = 1) -> Never {
    errLine("awdl-link: " + s)
    if let p = ownedPidFile { unlink(p) }                              // a failed start must not leave a stale pid behind
    exit(code)
}
enum Fmt { static let iso = ISO8601DateFormatter() }                  // lazy: nothing Foundation-heavy runs in tun-exec
func logLine(_ s: String) { print("\(Fmt.iso.string(from: Date())) \(s)") }
func nowNs() -> UInt64 { clock_gettime_nsec_np(CLOCK_UPTIME_RAW) }
func nowSec() -> Double { Double(nowNs()) / 1e9 }

// ====================================================================
// pure logic (covered by selftest)
// ====================================================================
let qUnknown: UInt32 = 0xFFFF_FFFF
struct Keepalive: Equatable { var version: UInt8; var limitKbit: UInt32; var ts: UInt64; var echo: UInt64; var qMs: UInt32 = qUnknown }
enum Msg: Equatable { case data, keepalive(Keepalive), bye, bad }

func be32(_ b: UnsafeRawBufferPointer, _ o: Int) -> UInt32 { (0..<4).reduce(0) { $0 << 8 | UInt32(b[o + $1]) } }
func be64(_ b: UnsafeRawBufferPointer, _ o: Int) -> UInt64 { (0..<8).reduce(0) { $0 << 8 | UInt64(b[o + $1]) } }
func putBE(_ v: UInt64, _ n: Int, _ out: inout [UInt8]) { for i in (0..<n).reversed() { out.append(UInt8((v >> UInt64(8 * i)) & 0xff)) } }

func encodeKeepalive(_ k: Keepalive) -> [UInt8] {
    var o: [UInt8] = [1, k.version]
    putBE(UInt64(k.limitKbit), 4, &o); putBE(k.ts, 8, &o); putBE(k.echo, 8, &o); putBE(UInt64(k.qMs), 4, &o)
    return o
}
func decodeMsg(_ b: UnsafeRawBufferPointer) -> Msg {
    guard b.count >= 1 else { return .bad }
    switch b[0] {
    case 0: return b.count > 1 ? .data : .bad
    case 1:
        guard b.count >= 26, b[1] == protoVersion else { return .bad }
        return .keepalive(Keepalive(version: b[1], limitKbit: be32(b, 2), ts: be64(b, 6), echo: be64(b, 14), qMs: be32(b, 22)))
    case 2: return .bye
    default: return .bad
    }
}

/// "max" -> 0 (unlimited); "12.5" -> kbit/s; nil for anything else (including "0": use "max").
func parseLimit(_ s: String) -> UInt32? {
    let t = s.trimmingCharacters(in: .whitespaces).lowercased()
    if t == "max" { return 0 }
    guard !t.isEmpty, t.allSatisfy({ $0.isASCII && ($0.isNumber || $0 == ".") }), t.filter({ $0 == "." }).count <= 1,
          let v = Double(t), v >= 0.001, v <= 4_000_000 else { return nil }
    return UInt32((v * 1000).rounded())
}
func effectiveLimit(_ a: UInt32, _ b: UInt32) -> UInt32 { a == 0 ? b : (b == 0 ? a : min(a, b)) }
func mbit(_ kbit: UInt32) -> Double? { kbit == 0 ? nil : Double(kbit) / 1000 }

/// Token bucket in bytes; may go into debt, so every packet is paid for. Burst = 50 ms, at least two packets.
struct TokenBucket {
    var rate = 0.0, burst = 0.0, tokens = 0.0, last = 0.0     // rate in bytes/s, 0 = unlimited
    var limited: Bool { rate > 0 }
    mutating func refill(_ now: Double) {
        if rate > 0 { tokens = min(burst, tokens + (now - last) * rate) }
        last = now
    }
    mutating func configure(kbit: UInt32, now: Double) {
        refill(now)
        let wasUnlimited = rate == 0
        rate = Double(kbit) * 125
        burst = max(rate * 0.05, 3000)
        tokens = wasUnlimited ? burst : min(tokens, burst)
    }
    /// seconds until sending may resume (0 = may send now); resumes with a few packets of credit
    mutating func wait(_ now: Double) -> Double {
        refill(now)
        if rate == 0 || tokens > 0 { return 0 }
        return (min(burst / 2, 6000) - tokens) / rate
    }
    var canSend: Bool { rate == 0 || tokens > 0 }
    mutating func consume(_ n: Int) { if rate > 0 { tokens -= Double(n) } }
}

func parseIPv4(_ s: String) -> UInt32? {
    var a = in_addr()
    guard inet_pton(AF_INET, s, &a) == 1 else { return nil }
    return UInt32(bigEndian: a.s_addr)
}
/// (src, dst) of a well-formed IPv4 packet, else nil (IPv6, short header, bad length)
func ipv4Addrs(_ p: UnsafeRawBufferPointer) -> (src: UInt32, dst: UInt32)? {
    guard p.count >= 20, p[0] >> 4 == 4 else { return nil }
    let ihl = Int(p[0] & 15) * 4, total = Int(p[2]) << 8 | Int(p[3])
    guard ihl >= 20, ihl <= p.count, total >= ihl, total <= p.count else { return nil }
    return (be32(p, 12), be32(p, 16))
}
func outboundOK(_ p: UnsafeRawBufferPointer, remote: UInt32) -> Bool { ipv4Addrs(p)?.dst == remote }
func inboundOK(_ p: UnsafeRawBufferPointer, local: UInt32, remote: UInt32) -> Bool {
    guard let a = ipv4Addrs(p) else { return false }
    return a.src == remote && a.dst == local
}

// ====================================================================
// arguments, key, state dir, control socket client
// ====================================================================
struct Args { var opts: [String: String] = [:]; var flags = Set<String>(); var pos: [String] = [] }
func parseArgs(_ a: [String], flags known: Set<String>, opts allowed: Set<String>) -> Args {
    var r = Args(), i = 0
    while i < a.count {
        let x = a[i]
        if x.hasPrefix("--") {
            let k = String(x.dropFirst(2))
            if known.contains(k) { r.flags.insert(k); i += 1; continue }
            guard allowed.contains(k) else { die("unknown option \(x)", 64) }
            guard i + 1 < a.count else { die("missing value for \(x)", 64) }
            r.opts[k] = a[i + 1]; i += 2
        } else { r.pos.append(x); i += 1 }
    }
    return r
}
func stateDirPath(_ a: Args) -> String { a.opts["state-dir"] ?? NSHomeDirectory() + "/.config/awdl-link" }

func loadKey(_ path: String) -> Data {
    let kfd = open(path, O_RDONLY | O_NOFOLLOW)                           // check and read the very same file
    guard kfd >= 0 else { die("key file missing or a symlink: \(path)", 66) }
    defer { close(kfd) }
    var st = stat()
    guard fstat(kfd, &st) == 0, (st.st_mode & S_IFMT) == S_IFREG, st.st_uid == getuid() else { die("key file \(path) must be a regular file owned by you", 77) }
    guard st.st_mode & 0o077 == 0 else { die("key file \(path) is accessible by group/other (chmod 600)", 77) }
    var kb = [UInt8](repeating: 0, count: 257)
    let kn = read(kfd, &kb, 257)
    guard kn > 0, kn <= 256 else { die("key file \(path) must hold exactly 64 hex characters", 65) }
    let hex = String(decoding: kb[0..<kn], as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
    guard hex.utf8.count == 64, hex.allSatisfy({ $0.isASCII && $0.isHexDigit }) else {
        die("key file \(path) must hold exactly 64 hex characters", 65)
    }
    var out = Data(), idx = hex.startIndex
    while idx < hex.endIndex {
        let next = hex.index(idx, offsetBy: 2)
        out.append(UInt8(hex[idx..<next], radix: 16)!)
        idx = next
    }
    return out
}

func dtlsParams(_ key: Data) -> NWParameters {
    let tls = NWProtocolTLS.Options()
    let so = tls.securityProtocolOptions
    let k = key.withUnsafeBytes { DispatchData(bytes: $0) }
    let id = Array(pskIdentity.utf8).withUnsafeBytes { DispatchData(bytes: $0) }
    sec_protocol_options_add_pre_shared_key(so, k as __DispatchData, id as __DispatchData)
    sec_protocol_options_append_tls_ciphersuite(so, tls_ciphersuite_t(rawValue: UInt16(TLS_PSK_WITH_AES_128_GCM_SHA256))!)
    sec_protocol_options_set_min_tls_protocol_version(so, .DTLSv12)
    sec_protocol_options_set_max_tls_protocol_version(so, .DTLSv12)
    let p = NWParameters(dtls: tls, udp: NWProtocolUDP.Options())
    p.includePeerToPeer = true
    return p
}

func unixAddr(_ path: String) -> sockaddr_un? {
    var a = sockaddr_un()
    let b = Array(path.utf8CString)
    guard b.count <= MemoryLayout.size(ofValue: a.sun_path) else { return nil }
    a.sun_family = sa_family_t(AF_UNIX)
    a.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
    withUnsafeMutableBytes(of: &a.sun_path) { p in b.withUnsafeBytes { p.copyMemory(from: $0) } }
    return a
}
func withSockaddr<T>(_ a: inout sockaddr_un, _ f: (UnsafePointer<sockaddr>, socklen_t) -> T) -> T {
    withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { f($0, socklen_t(MemoryLayout<sockaddr_un>.size)) } }
}
func setTimeouts(_ fd: Int32, _ secs: Int) {
    var tv = timeval(tv_sec: secs, tv_usec: 0)
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
    var one: Int32 = 1
    setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, socklen_t(4))
}
/// one request line to the daemon's control socket; nil if no daemon answers
func ctlRequest(_ dir: String, _ line: String) -> String? {
    guard var a = unixAddr(dir + "/ctl.sock") else { die("state dir path too long for a unix socket: \(dir)", 64) }
    let fd = socket(AF_UNIX, SOCK_STREAM, 0)
    guard fd >= 0 else { return nil }
    defer { close(fd) }
    setTimeouts(fd, 3)
    guard withSockaddr(&a, { connect(fd, $0, $1) }) == 0 else { return nil }
    let req = Array((line + "\n").utf8)
    guard write(fd, req, req.count) == req.count else { return nil }
    var out = Data(), buf = [UInt8](repeating: 0, count: 4096)
    while true { let n = read(fd, &buf, buf.count); if n <= 0 { break }; out.append(buf, count: n) }
    return out.isEmpty ? nil : String(data: out, encoding: .utf8)
}

// ====================================================================
// device: the utun fd handed over by tun-exec, or a loopback UDP pair for tests
// ====================================================================
final class Device {
    let fd: Int32, isTun: Bool, label: String
    var local: UInt32 = 0, remote: UInt32 = 0
    var outAddr = sockaddr_in()

    init(_ spec: String) {
        if spec == "env" {
            let e = ProcessInfo.processInfo.environment
            guard let fds = e["AWDL_TUN_FD"], let f = Int32(fds), let nm = e["AWDL_TUN_NAME"],
                  let l = e["AWDL_TUN_LOCAL"].flatMap(parseIPv4), let r = e["AWDL_TUN_REMOTE"].flatMap(parseIPv4) else {
                die("no tunnel device: start it with link-up.sh (it runs this through sudo ... tun-exec so AWDL_TUN_FD/NAME/LOCAL/REMOTE are set)", 78)
            }
            var fst = stat(), nb = [CChar](repeating: 0, count: 32), nl = socklen_t(32)      // really the utun that tun-exec opened?
            guard fstat(f, &fst) == 0, (fst.st_mode & S_IFMT) == S_IFSOCK, getsockopt(f, 2, 2, &nb, &nl) == 0, String(cString: nb) == nm else {
                die("AWDL_TUN_FD=\(f) is not the utun interface \(nm); start it with link-up.sh", 78) }
            _ = fcntl(f, F_SETFL, fcntl(f, F_GETFL) | O_NONBLOCK)
            fd = f; isTun = true; label = nm; local = l; remote = r
        } else {
            let p = spec.split(separator: ":", omittingEmptySubsequences: false).map(String.init)
            guard p.count == 3, p[0] == "udp", let pin = UInt16(p[1]), let pout = UInt16(p[2]) else { die("bad --dev \(spec)", 64) }
            let s = socket(AF_INET, SOCK_DGRAM, 0)
            var a = sockaddr_in()
            a.sin_len = UInt8(MemoryLayout<sockaddr_in>.size); a.sin_family = sa_family_t(AF_INET)
            a.sin_addr.s_addr = UInt32(0x7f000001).bigEndian; a.sin_port = pin.bigEndian
            let rc = withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(s, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } }
            guard s >= 0, rc == 0 else { die("cannot bind 127.0.0.1:\(pin): \(String(cString: strerror(errno)))") }
            var big: Int32 = 4 << 20
            setsockopt(s, SOL_SOCKET, SO_RCVBUF, &big, 4); setsockopt(s, SOL_SOCKET, SO_SNDBUF, &big, 4)
            _ = fcntl(s, F_SETFL, fcntl(s, F_GETFL) | O_NONBLOCK)
            a.sin_port = pout.bigEndian; outAddr = a
            fd = s; isTun = false; label = "udp:\(pin):\(pout)"
        }
    }
    /// Reads one packet into buf+4. Returns its length, 0 = nothing to read now, -1 = unusable (counted as dropped),
    /// -2 = the device is gone (EOF or a hard read error).
    func readPacket(_ buf: UnsafeMutablePointer<UInt8>) -> Int {
        if isTun {
            let n = read(fd, buf, 2000)
            if n < 0 { return errno == EAGAIN || errno == EINTR ? 0 : -2 }
            if n == 0 { return -2 }
            return n > 4 && buf[0] == 0 && buf[1] == 0 && buf[2] == 0 && buf[3] == 2 ? n - 4 : -1   // 4-byte AF_INET = 2 first
        }
        let n = recv(fd, buf + 4, 2000, 0)
        if n < 0 { return errno == EAGAIN || errno == EINTR ? 0 : -2 }
        return n == 0 ? -1 : n
    }
    func outboundAllowed(_ p: UnsafeRawBufferPointer) -> Bool { !isTun || outboundOK(p, remote: remote) }
    func inboundAllowed(_ p: UnsafeRawBufferPointer) -> Bool { !isTun || inboundOK(p, local: local, remote: remote) }
    func write(_ p: UnsafeRawBufferPointer) -> Bool {
        if isTun {
            let h: [UInt8] = [0, 0, 0, 2]
            return h.withUnsafeBytes { hp in
                var iov = [iovec(iov_base: UnsafeMutableRawPointer(mutating: hp.baseAddress), iov_len: 4),
                           iovec(iov_base: UnsafeMutableRawPointer(mutating: p.baseAddress), iov_len: p.count)]
                return writev(fd, &iov, 2) > 0
            }
        }
        var a = outAddr
        return withUnsafePointer(to: &a) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
            sendto(fd, p.baseAddress, p.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size)) } } > 0
    }
}

// ====================================================================
// the daemon
// ====================================================================
final class Flow {
    let id: Int, conn: NWConnection
    var ready = false, up = false, dead = false, ended = false
    var lastRx = 0.0, upSince = 0.0
    var peerKbit: UInt32 = 0
    var peerTs: UInt64 = 0, peerTsAt: UInt64 = 0
    var rttMs: Double? = nil
    var minD: Int64? = nil                      // lowest (arrival - peer ts) seen: clock offset + minimum delay
    var seenQMs: UInt32 = 0                     // peer's send-queue delay as I see it (reported back in my keepalives)
    var myQMs: UInt32 = qUnknown                // my send-queue delay as the peer reports it
    var maxDgram = maxDatagram
    init(id: Int, conn: NWConnection) { self.id = id; self.conn = conn }
}

final class Daemon {
    enum Role: String { case listen, dial }
    let q = DispatchQueue(label: "awdl-link")
    let role: Role, name: String, peer: String, key: Data, stateDir: String, dev: Device
    var localKbit: UInt32
    var bucket = TokenBucket()
    var flow: Flow?
    var pendings: [Int: Flow] = [:]
    var nextId = 1
    var inflight = false, sendSeq = 0
    var tx: UInt64 = 0, rx: UInt64 = 0, dropped: UInt64 = 0, sessions = 0
    var txRate = 0.0, rxRate = 0.0, lastTx: UInt64 = 0, lastRx: UInt64 = 0, lastTick = nowSec()
    var readSrc: DispatchSourceRead!
    var srcActive = false, paceArmed = false, shuttingDown = false, gated = false
    var listener: NWListener?, browser: NWBrowser?
    var attempt = 0, failures = 0, redialArmed = false
    var lastState = ""
    var ctlFd: Int32 = -1, keep: [Any] = []
    let buf = UnsafeMutablePointer<UInt8>.allocate(capacity: 4096)

    init(role: Role, name: String, peer: String, key: Data, stateDir: String, dev: Device, limit: UInt32) {
        self.role = role; self.name = name; self.peer = peer; self.key = key
        self.stateDir = stateDir; self.dev = dev; self.localKbit = limit
    }

    var state: String {
        if flow?.up == true { return "up" }
        if flow != nil || (role == .dial && !pendings.isEmpty) { return "connecting" }
        return "waiting"
    }
    func noteState() { let s = state; if s != lastState { lastState = s; logLine("state: \(s)") } }
    var peerKbit: UInt32 { flow?.up == true ? flow!.peerKbit : 0 }
    var effKbit: UInt32 { effectiveLimit(localKbit, peerKbit) }

    func start() {
        readSrc = DispatchSource.makeReadSource(fileDescriptor: dev.fd, queue: q)
        readSrc.setEventHandler { [weak self] in self?.onReadable() }
        bucket.configure(kbit: effKbit, now: nowSec())
        startControl()
        for s in [SIGTERM, SIGINT] {
            signal(s, SIG_IGN)
            let src = DispatchSource.makeSignalSource(signal: s, queue: q)
            src.setEventHandler { [weak self] in self?.shutdown("signal \(s)") }
            src.resume(); keep.append(src)
        }
        let t = DispatchSource.makeTimerSource(queue: q)
        t.schedule(deadline: .now() + 1, repeating: 1, leeway: .milliseconds(50))
        t.setEventHandler { [weak self] in self?.tick() }
        t.resume(); keep.append(t)
        logLine("started role=\(role.rawValue) name=\(name) peer=\(peer) dev=\(dev.label) limit=\(mbit(localKbit).map { "\($0)" } ?? "max") pid=\(getpid())")
        if role == .listen { startListener() } else { startAttempt() }
        noteState(); kick()
    }

    // ---------------- device side ----------------
    func setReading(_ on: Bool) {
        if on && !srcActive { srcActive = true; readSrc.resume() }
        else if !on && srcActive { srcActive = false; readSrc.suspend() }
    }
    /// decide whether the device may be read now (back-pressure: shaping is done by not reading)
    func kick() {
        if shuttingDown { return }
        guard flow?.up == true else { setReading(true); return }          // no peer: read and drop
        if inflight { setReading(false); return }
        // Network.framework accepts data faster than AWDL carries it and queues it for seconds. The peer reports how
        // long my keepalives sat in MY send queue (one way, so the peer's own flood does not count); while that is deep
        // the device is still read but the packets are dropped and counted (as a full queue would do), see onReadable.
        // NOTE: this deviates from "shape by delaying reads": under congestion (more than 1 s of queueing) the link drops, as a
        // full queue does, because Network.framework would otherwise buffer seconds of data. Below that, shaping is by not reading.
        if let f = flow {
            let q: Double? = f.myQMs != qUnknown ? Double(f.myQMs) : f.rttMs
            if let r = q { if r > 1000 { gated = true } else if r < 500 { gated = false } }
        }
        if gated { setReading(true); return }
        let w = bucket.wait(nowSec())
        if w > 0 {
            setReading(false)
            if !paceArmed { paceArmed = true; q.asyncAfter(deadline: .now() + w) { [weak self] in self?.paceArmed = false; self?.kick() } }
            return
        }
        setReading(true)
    }
    func drain() {
        for _ in 0..<256 {
            let n = dev.readPacket(buf)
            if n == 0 { break }
            if n == -2 { shutdown("device closed or unreadable"); return }
            dropped += 1
        }
    }
    func onReadable() {
        guard let f = flow, f.up else { drain(); return }
        if inflight { setReading(false); return }
        if gated { drain(); return }
        var batch = [Data](); batch.reserveCapacity(32)
        var bytes = 0
        bucket.refill(nowSec())
        var spins = 0
        while batch.count < 32 && bucket.canSend && spins < 256 {            // bounded: drops must not starve the queue
            spins += 1
            let n = dev.readPacket(buf)
            if n == 0 { break }
            if n == -2 { shutdown("device closed or unreadable"); return }
            if n < 0 { dropped += 1; continue }
            if !dev.outboundAllowed(UnsafeRawBufferPointer(start: buf + 4, count: n)) || n + 1 > f.maxDgram { dropped += 1; continue }
            buf[3] = 0                                                       // DATA type byte, in front of the packet
            batch.append(Data(bytes: buf + 3, count: n + 1))
            bucket.consume(n); bytes += n
        }
        if batch.isEmpty { kick(); return }
        tx += UInt64(bytes)
        inflight = true; sendSeq += 1
        let mine = sendSeq, c = f.conn
        c.batch {
            for (i, d) in batch.enumerated() {
                if i == batch.count - 1 {
                    c.send(content: d, completion: .contentProcessed { [weak self] _ in
                        guard let s = self, s.sendSeq == mine else { return }
                        s.inflight = false; s.kick() })
                } else { c.send(content: d, completion: .idempotent) }
            }
        }
        setReading(false)
    }
    func applyLimits() {
        bucket.configure(kbit: effKbit, now: nowSec())
        kick()
    }
    func setLocalLimit(_ kbit: UInt32) {
        localKbit = kbit
        logLine("local limit \(mbit(kbit).map { "\($0) Mbit/s" } ?? "max")")
        applyLimits()
        if let f = flow, f.ready { for _ in 0..<3 { sendKeepalive(f) } }
    }

    // ---------------- flows ----------------
    func sendKeepalive(_ f: Flow) {
        let now = nowNs()
        let echo: UInt64 = f.peerTs == 0 ? 0 : f.peerTs &+ (now &- f.peerTsAt)
        f.conn.send(content: Data(encodeKeepalive(Keepalive(version: protoVersion, limitKbit: localKbit, ts: now, echo: echo, qMs: f.seenQMs))), completion: .idempotent)
    }
    func register(_ f: Flow) {
        pendings[f.id] = f
        f.conn.stateUpdateHandler = { [weak self] st in self?.onConnState(f, st) }
        q.asyncAfter(deadline: .now() + 10) { [weak self] in                 // handshake must finish within 10 s
            guard let s = self, !f.ready, !f.dead else { return }
            logLine("flow \(f.id): no handshake in 10 s, dropped")
            s.end(f)
        }
        f.conn.start(queue: q)
    }
    func onConnState(_ f: Flow, _ st: NWConnection.State) {
        switch st {
        case .ready:
            guard !f.dead, !f.ended else { return }
            if role == .listen, ifaceName(f) != "awdl0" {                    // the listener answers on every interface: keep awdl0 only
                logLine("flow \(f.id): path interface \(ifaceName(f) ?? "?") is not awdl0, dropped"); end(f); return }
            pendings[f.id] = nil
            f.maxDgram = max(100, min(f.conn.maximumDatagramSize, maxDatagram))
            attach(f)
        case .failed(let e): logLine("flow \(f.id) failed: \(e)"); end(f)
        case .cancelled: end(f)
        default: break
        }
    }
    func ifaceName(_ f: Flow) -> String? { f.conn.currentPath?.availableInterfaces.first?.name }
    func attach(_ f: Flow) {
        if let old = flow, old !== f { logLine("flow \(old.id) replaced by newer flow \(f.id)"); end(old) }
        flow = f; f.ready = true; f.lastRx = nowSec()
        inflight = false; sendSeq += 1; gated = false
        logLine("flow \(f.id) handshake done, iface=\(ifaceName(f) ?? "?") maxDatagram=\(f.maxDgram)")
        receiveLoop(f)
        for _ in 0..<3 { sendKeepalive(f) }
        noteState(); applyLimits()
    }
    /// a flow is over (failed, cancelled, silent, BYE, timed out, replaced)
    func end(_ f: Flow, _ why: String? = nil) {
        if f.ended { return }
        f.ended = true; f.dead = true; pendings[f.id] = nil
        f.conn.cancel()
        if let w = why { logLine("flow \(f.id) down: \(w)") }
        if flow === f {
            flow = nil; inflight = false; sendSeq += 1
            applyLimits()
            if role == .dial { scheduleRedial() }
        } else if role == .dial && flow == nil && pendings.isEmpty { failAttempt(attempt) }
        noteState()
    }
    func receiveLoop(_ f: Flow) {
        f.conn.receiveMessage { [weak self] data, _, _, err in
            guard let s = self, !f.dead else { return }
            if let d = data, !d.isEmpty { s.handle(f, d) }
            if let e = err { s.end(f, "receive error \(e)"); return }
            if !f.dead { s.receiveLoop(f) }
        }
    }
    func handle(_ f: Flow, _ d: Data) {
        let now = nowNs()
        f.lastRx = nowSec()
        d.withUnsafeBytes { (b: UnsafeRawBufferPointer) in
            switch decodeMsg(b) {
            case .data:
                guard flow === f else { return }
                let p = UnsafeRawBufferPointer(rebasing: b[1...])
                if dev.inboundAllowed(p) && dev.write(p) { rx += UInt64(p.count) } else { dropped += 1 }
            case .keepalive(let k):
                f.peerTs = k.ts; f.peerTsAt = now
                let dly = Int64(bitPattern: now &- k.ts)                    // clock offset + delay; its excess over the minimum is queueing
                let lo = min(f.minD.map { $0 &+ 1_000_000 } ?? dly, dly)    // minimum creeps up 1 ms/s so clock drift cannot pin it
                f.minD = lo; f.seenQMs = UInt32(clamping: (dly - lo) / 1_000_000); f.myQMs = k.qMs
                if k.echo != 0 && now >= k.echo { f.rttMs = Double(now - k.echo) / 1e6; kick() }
                let changed = f.peerKbit != k.limitKbit
                f.peerKbit = k.limitKbit
                if !f.up {
                    f.up = true; f.upSince = nowSec(); failures = 0; sessions += 1
                    logLine("peer up on \(ifaceName(f) ?? "?"), peer limit \(mbit(k.limitKbit).map { "\($0) Mbit/s" } ?? "max")")
                    noteState(); applyLimits()
                } else if changed {
                    logLine("peer limit now \(mbit(k.limitKbit).map { "\($0) Mbit/s" } ?? "max")")
                    applyLimits()
                }
            case .bye: end(f, "peer said BYE")
            case .bad: break
            }
        }
    }
    func tick() {
        let now = nowSec(), dt = max(0.001, now - lastTick)
        lastTick = now
        txRate = Double(tx - lastTx) * 8 / 1e6 / dt; rxRate = Double(rx - lastRx) * 8 / 1e6 / dt
        lastTx = tx; lastRx = rx
        if let f = flow, f.ready {
            if now - f.lastRx > 6 { end(f, "nothing received for 6 s") } else { sendKeepalive(f) }
        }
    }

    // ---------------- listener role ----------------
    func startListener() {
        guard !shuttingDown else { return }
        let l: NWListener
        do { l = try NWListener(using: dtlsParams(key)) } catch { die("cannot create listener: \(error)") }
        l.service = NWListener.Service(name: name, type: svcType)
        l.stateUpdateHandler = { [weak self] st in
            switch st {
            case .ready: logLine("listening, advertising \"\(self?.name ?? "")\" port=\(l.port.map { "\($0)" } ?? "?")")
            case .failed(let e):
                logLine("listener failed: \(e), restarting in 2 s"); l.cancel()
                self?.q.asyncAfter(deadline: .now() + 2) { self?.startListener() }
            default: break
            }
        }
        l.newConnectionHandler = { [weak self] c in
            guard let s = self, !s.shuttingDown else { c.cancel(); return }
            if s.pendings.count >= 8, let oldest = s.pendings.values.min(by: { $0.id < $1.id }) {     // evict, never refuse: bogus flows must not lock out the real dialer
                logLine("flow \(oldest.id): too many pending flows, oldest dropped"); s.end(oldest) }
            let f = Flow(id: s.nextId, conn: c); s.nextId += 1
            s.register(f)
        }
        listener = l
        l.start(queue: q)
    }

    // ---------------- dialer role ----------------
    func startAttempt() {
        guard !shuttingDown, flow == nil else { return }
        redialArmed = false
        attempt += 1
        let mine = attempt
        browser?.cancel(); browser = nil
        for p in Array(pendings.values) { end(p) }
        let bp = NWParameters.udp
        bp.includePeerToPeer = true
        let b = NWBrowser(for: .bonjour(type: svcType, domain: nil), using: bp)
        b.browseResultsChangedHandler = { [weak self] results, _ in self?.onBrowse(results, mine) }
        b.stateUpdateHandler = { [weak self] st in
            if case .failed(let e) = st { logLine("browser failed: \(e)"); self?.failAttempt(mine) }
        }
        browser = b
        b.start(queue: q)
        q.asyncAfter(deadline: .now() + 20) { [weak self] in self?.failAttempt(mine) }   // attempt budget
        noteState()
    }
    func onBrowse(_ results: Set<NWBrowser.Result>, _ mine: Int) {
        guard mine == attempt, flow == nil, pendings.isEmpty else { return }
        for r in results {
            guard case let .service(n, type, domain, _) = r.endpoint, n.lowercased() == peer.lowercased(),
                  let iface = r.interfaces.first(where: { $0.name == "awdl0" }) else { continue }   // awdl0 only
            browser?.cancel(); browser = nil
            let p = dtlsParams(key)
            p.requiredInterface = iface
            let c = NWConnection(to: .service(name: n, type: type, domain: domain, interface: iface), using: p)
            let f = Flow(id: nextId, conn: c); nextId += 1
            logLine("found \"\(n)\" on awdl0, connecting (flow \(f.id))")
            register(f)
            noteState()
            return
        }
    }
    /// this attempt did not produce a flow in time: tear down, back off 1..5 s, browse again
    func failAttempt(_ mine: Int) {
        guard mine == attempt, flow == nil, !shuttingDown else { return }
        attempt += 1
        browser?.cancel(); browser = nil
        for p in Array(pendings.values) { end(p) }
        scheduleRedial()
    }
    func scheduleRedial() {
        guard role == .dial, !redialArmed, !shuttingDown else { return }
        redialArmed = true; failures += 1
        let delay = Double(min(5, failures))
        q.asyncAfter(deadline: .now() + delay) { [weak self] in self?.startAttempt() }
    }

    // ---------------- shutdown ----------------
    func shutdown(_ why: String) {
        guard !shuttingDown else { return }
        shuttingDown = true
        logLine("shutting down (\(why))")
        setReading(false)
        if let f = flow, f.ready { for _ in 0..<3 { f.conn.send(content: Data([2]), completion: .idempotent) } }
        q.asyncAfter(deadline: .now() + 0.3) { [weak self] in self?.finish() }
        DispatchQueue.global().asyncAfter(deadline: .now() + 1.5) { [weak self] in self?.finish() }
    }
    func finish() {
        unlink(stateDir + "/ctl.sock"); unlink(stateDir + "/pid")
        exit(0)
    }

    // ---------------- control socket ----------------
    func startControl() {
        let path = stateDir + "/ctl.sock"
        unlink(path)
        guard var a = unixAddr(path) else { die("state dir path too long for a unix socket: \(stateDir)", 64) }
        let fd = socket(AF_UNIX, SOCK_STREAM, 0)
        let old = umask(0o177)
        let rc = withSockaddr(&a) { bind(fd, $0, $1) }
        umask(old)
        guard fd >= 0, rc == 0, listen(fd, 8) == 0 else { die("cannot create \(path): \(String(cString: strerror(errno)))") }
        chmod(path, 0o600)
        ctlFd = fd
        let src = DispatchSource.makeReadSource(fileDescriptor: fd, queue: q)
        src.setEventHandler { [weak self] in
            let c = accept(fd, nil, nil)
            guard c >= 0 else { return }
            setTimeouts(c, 2)
            DispatchQueue.global().async {                                   // read the request line off the main queue
                var line = [UInt8](), b: UInt8 = 0
                while line.count < 200, read(c, &b, 1) == 1, b != 10 { line.append(b) }
                self?.q.async {
                    guard let s = self else { close(c); return }
                    let (reply, after) = s.handleCtl(String(decoding: line, as: UTF8.self))
                    let r = Array(reply.utf8); _ = write(c, r, r.count); close(c)
                    after?()
                }
            }
        }
        src.resume(); keep.append(src)
    }
    func handleCtl(_ line: String) -> (String, (() -> Void)?) {
        let w = line.split(separator: " ").map(String.init)
        switch w.first ?? "" {
        case "status": return (statusJSON(), nil)
        case "limit":
            guard w.count == 2, let k = parseLimit(w[1]) else { return ("error: limit must be Mbit/s (e.g. 20 or 12.5) or max\n", nil) }
            setLocalLimit(k)
            return ("ok limit \(mbit(k).map { "\($0) Mbit/s" } ?? "max")\n", nil)
        case "down": return ("ok\n", { [weak self] in self?.shutdown("down command") })
        default: return ("error: unknown command\n", nil)
        }
    }
    func statusJSON() -> String {
        let f = flow
        func r3(_ x: Double) -> Any { (x * 1000).rounded() / 1000 }
        func lim(_ k: UInt32) -> Any { mbit(k).map { $0 as Any } ?? NSNull() }
        let d: [String: Any] = [
            "state": state, "role": role.rawValue, "name": name,
            "peer": role == .dial ? peer as Any : (f.map { "\($0.conn.endpoint)" } as Any? ?? NSNull()),
            "iface": f.flatMap { ifaceName($0) } as Any? ?? NSNull(),
            "dev": dev.label,
            "localLimitMbit": lim(localKbit), "peerLimitMbit": lim(peerKbit), "effectiveLimitMbit": lim(effKbit),
            "txBytes": tx, "rxBytes": rx, "txMbit": r3(txRate), "rxMbit": r3(rxRate), "dropped": dropped,
            "rttMs": f?.up == true ? (f?.rttMs.map { r3($0) } ?? NSNull()) : NSNull(),
            "uptimeSec": f?.up == true ? r3(nowSec() - f!.upSince) : 0.0,
            "sessions": sessions, "pid": Int(getpid()),
        ]
        let data = (try? JSONSerialization.data(withJSONObject: d, options: [.sortedKeys])) ?? Data("{}".utf8)
        return String(decoding: data, as: UTF8.self) + "\n"
    }
}

// ====================================================================
// commands
// ====================================================================
func runUp(_ argv: [String]) -> Never {
    let a = parseArgs(argv, flags: ["listen"], opts: ["peer", "limit", "dev", "name", "key-file", "state-dir", "log"])
    if geteuid() == 0 { die("refusing to run as root (the daemon never needs it; tun-exec drops privileges before starting it)", 77) }
    let listen = a.flags.contains("listen"), peer = a.opts["peer"]
    guard listen != (peer != nil) else { die("give exactly one of --listen or --peer <bonjour name>", 64) }
    guard let kbit = parseLimit(a.opts["limit"] ?? "max") else { die("bad --limit (Mbit/s such as 20 or 12.5, or max)", 64) }
    if let log = a.opts["log"] {                                           // first, so every later error lands in the log
        _ = setsid()                                                       // own session: Ctrl-C in link-up.sh's terminal must not reach us
        let old = umask(0o077)
        guard freopen(log, "a", stdout) != nil, freopen(log, "a", stderr) != nil else { die("cannot open log \(log)") }
        umask(old)
        setvbuf(stdout, nil, _IOLBF, 0); setvbuf(stderr, nil, _IONBF, 0)
    }
    let key = loadKey(a.opts["key-file"] ?? NSHomeDirectory() + "/.config/awdl-link/key")
    var name = a.opts["name"] ?? ""
    if name.isEmpty { name = (SCDynamicStoreCopyLocalHostName(nil) as String?)?.lowercased() ?? "" }
    if name.isEmpty { die("cannot determine LocalHostName; pass --name", 64) }

    let dir = stateDirPath(a)
    var st = stat()
    if stat(dir, &st) != 0 { guard mkdir(dir, 0o700) == 0 || errno == EEXIST else { die("cannot create state dir \(dir)") }; stat(dir, &st) }
    guard st.st_uid == getuid() else { die("state dir \(dir) is not owned by you", 77) }
    chmod(dir, 0o700)
    let pfd = open(dir + "/pid", O_CREAT | O_RDWR, 0o600)                    // flock = "this daemon owns the state dir"
    guard pfd >= 0, flock(pfd, LOCK_EX | LOCK_NB) == 0 else { die("a daemon already owns \(dir) (see: awdl-link status --state-dir ...)", 75) }
    ftruncate(pfd, 0)
    let pidText = Array("\(getpid())\n".utf8); _ = write(pfd, pidText, pidText.count)
    ownedPidFile = dir + "/pid"

    signal(SIGHUP, SIG_IGN); signal(SIGPIPE, SIG_IGN)
    let dev = Device(a.opts["dev"] ?? "env")                                // after the flock; fails with a link-up.sh hint when not started via sudo
    let d = Daemon(role: listen ? .listen : .dial, name: name, peer: peer ?? "", key: key, stateDir: dir, dev: dev, limit: kbit)
    d.start()
    dispatchMain()
}

func runStatus(_ argv: [String]) -> Never {
    let a = parseArgs(argv, flags: ["json"], opts: ["state-dir"])
    guard let reply = ctlRequest(stateDirPath(a), "status") else { print("not running"); exit(3) }
    if a.flags.contains("json") { print(reply, terminator: ""); exit(0) }
    guard let j = try? JSONSerialization.jsonObject(with: Data(reply.utf8)) as? [String: Any] else { die("bad reply from daemon: \(reply)") }
    func s(_ k: String) -> String { if let v = j[k], !(v is NSNull) { return "\(v)" }; return "-" }
    func lim(_ k: String) -> String { if let v = j[k], !(v is NSNull) { return "\(v) Mbit/s" }; return "unlimited" }
    print("state: \(s("state"))\nrole: \(s("role"))\nname: \(s("name"))\npeer: \(s("peer"))\niface: \(s("iface"))\ndev: \(s("dev"))")
    print("limit: local \(lim("localLimitMbit")), peer \(lim("peerLimitMbit")), effective \(lim("effectiveLimitMbit"))")
    print("traffic: tx \(s("txBytes")) B (\(s("txMbit")) Mbit/s), rx \(s("rxBytes")) B (\(s("rxMbit")) Mbit/s), dropped \(s("dropped"))")
    print("rtt: \(s("rttMs")) ms\nuptime: \(s("uptimeSec")) s\npid: \(s("pid"))")
    exit(0)
}

func runSimple(_ cmd: String, _ argv: [String]) -> Never {
    let a = parseArgs(argv, flags: [], opts: ["state-dir"])
    var line = cmd
    if cmd == "limit" {
        guard a.pos.count == 1, parseLimit(a.pos[0]) != nil else { die("usage: awdl-link limit <Mbit/s|max> [--state-dir D]   (e.g. 20, 12.5, max)", 64) }
        line += " " + a.pos[0]
    }
    guard let reply = ctlRequest(stateDirPath(a), line) else { print("not running"); exit(3) }
    print(reply, terminator: "")
    exit(reply.hasPrefix("ok") ? 0 : 1)
}

// ---------------------------------------------------------------------
// tun-exec: the ONLY code that runs as root. No networking, no key, no file parsing.
// ---------------------------------------------------------------------
func tunExec(_ a: [String]) -> Never {
    var local = "", remote = "", mtuText = "1380", cmd = [String](), i = 0
    while i < a.count {
        if a[i] == "--" { cmd = Array(a[(i + 1)...]); break }
        guard i + 1 < a.count else { die("missing value for \(a[i])", 64) }
        switch a[i] { case "--local": local = a[i + 1]; case "--remote": remote = a[i + 1]; case "--mtu": mtuText = a[i + 1]
                      default: die("tun-exec: unknown option \(a[i])", 64) }
        i += 2
    }
    func idEnv(_ k: String) -> UInt32? { getenv(k).flatMap { UInt32(String(cString: $0)) }.flatMap { $0 != 0 ? $0 : nil } }
    guard geteuid() == 0, let uid = idEnv("SUDO_UID"), let gid = idEnv("SUDO_GID") else {
        die("tun-exec must run as root through sudo (SUDO_UID/SUDO_GID of a normal user): use link-up.sh", 77) }
    guard let la = parseIPv4(local), let ra = parseIPv4(remote), let mtu = Int(mtuText), (576...(maxDatagram - 1)).contains(mtu), !cmd.isEmpty else {
        die("usage: tun-exec --local <ipv4> --remote <ipv4> [--mtu 576..\(maxDatagram - 1)] -- <command> [args...]", 64) }
    // a typo must not install a host route that steals traffic: private unicast addresses only, distinct, and not inside
    // (or equal to) any network an existing interface already has (this covers the LAN gateway and LAN hosts)
    func privateHost(_ x: UInt32) -> Bool {
        let lo = x & 0xff
        return lo != 0 && lo != 255 && ((x >> 24) == 10 || (x >> 20) == 0xac1 || (x >> 16) == 0xc0a8) }
    guard privateHost(la), privateHost(ra), la != ra else { die("tun-exec: --local/--remote must be two different private unicast addresses (10/8, 172.16/12, 192.168/16)", 64) }
    var ifs: UnsafeMutablePointer<ifaddrs>? = nil
    guard getifaddrs(&ifs) == 0 else { die("cannot list interfaces: \(String(cString: strerror(errno)))") }
    var cur = ifs
    while let c = cur {
        if let ad = c.pointee.ifa_addr, let nm = c.pointee.ifa_netmask, ad.pointee.sa_family == sa_family_t(AF_INET) {
            let ia = ad.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { UInt32(bigEndian: $0.pointee.sin_addr.s_addr) }
            let im = nm.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { UInt32(bigEndian: $0.pointee.sin_addr.s_addr) }
            if (la & im) == (ia & im) || (ra & im) == (ia & im) {
                die("tun-exec: \(local)/\(remote) overlaps the network of interface \(String(cString: c.pointee.ifa_name)); pick other addresses", 64) }
        }
        cur = c.pointee.ifa_next
    }
    freeifaddrs(ifs)
    let fd = socket(32, SOCK_DGRAM, 2)                                      // PF_SYSTEM, SYSPROTO_CONTROL
    var info = ctl_info()
    withUnsafeMutableBytes(of: &info.ctl_name) { p in
        let n = Array("com.apple.net.utun_control".utf8CString); n.withUnsafeBytes { p.copyMemory(from: $0) } }
    var sc = sockaddr_ctl()
    guard fd >= 0, ioctl(fd, 0xC0644E03, &info) == 0, fcntl(fd, F_SETFD, FD_CLOEXEC) == 0 else {    // cloexec until the very last step
        die("cannot open the utun control socket: \(String(cString: strerror(errno)))") }
    sc.sc_len = UInt8(MemoryLayout<sockaddr_ctl>.size); sc.sc_family = 32; sc.ss_sysaddr = 2   // AF_SYSTEM, AF_SYS_CONTROL
    sc.sc_id = info.ctl_id; sc.sc_unit = 0                                  // unit 0: the kernel picks a free utun
    let rc = withUnsafePointer(to: &sc) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_ctl>.size)) } }
    guard rc == 0 else { die("cannot create a utun interface: \(String(cString: strerror(errno)))") }
    var nameBuf = [CChar](repeating: 0, count: 32), nameLen = socklen_t(32)
    guard getsockopt(fd, 2, 2, &nameBuf, &nameLen) == 0 else { die("cannot read the utun name: \(String(cString: strerror(errno)))") }   // SYSPROTO_CONTROL, UTUN_OPT_IFNAME
    let ifname = String(cString: nameBuf)
    let ifargs = ["/sbin/ifconfig", ifname, "inet", local, remote, "netmask", "255.255.255.255", "mtu", String(mtu), "up"]
    var cargs: [UnsafeMutablePointer<CChar>?] = ifargs.map { strdup($0) } + [nil]
    var pid: pid_t = 0, status: Int32 = 0
    let src = posix_spawn(&pid, "/sbin/ifconfig", nil, nil, &cargs, [nil])
    guard src == 0 else { die("cannot run /sbin/ifconfig: \(String(cString: strerror(src)))") }
    var wr: pid_t; repeat { wr = waitpid(pid, &status, 0) } while wr < 0 && errno == EINTR
    guard wr == pid, status == 0 else { die("ifconfig failed to configure \(ifname) (wait status \(status))") }
    guard let pw = getpwuid(uid_t(uid)) else { die("no passwd entry for uid \(uid)") }
    let user = String(cString: pw.pointee.pw_name), home = String(cString: pw.pointee.pw_dir)   // copied before anything else can reuse the buffer
    guard initgroups(user, Int32(gid)) == 0, setgid(gid_t(gid)) == 0, setuid(uid_t(uid)) == 0 else { die("cannot drop privileges") }
    if setuid(0) == 0 || setgid(0) == 0 || geteuid() != uid_t(uid) || getuid() != uid_t(uid) || getegid() != gid_t(gid) || getgid() != gid_t(gid) {
        die("privilege drop did not stick, refusing to continue") }
    guard fcntl(fd, F_SETFD, 0) == 0 else { die("cannot keep the tunnel fd across exec") }   // the utun fd must survive exec
    _ = setsid()                                                         // own session now, not ~10 s later when the interpreter has compiled
    let env = ["PATH=/usr/bin:/bin", "HOME=" + home, "USER=" + user, "LOGNAME=" + user,
               "AWDL_TUN_FD=\(fd)", "AWDL_TUN_NAME=" + ifname, "AWDL_TUN_LOCAL=" + local, "AWDL_TUN_REMOTE=" + remote]
    var path = cmd[0]
    if !path.contains("/") {
        guard let hit = ["/usr/bin/", "/bin/"].map({ $0 + path }).first(where: { access($0, X_OK) == 0 }) else { die("command not found in /usr/bin:/bin: \(path)", 127) }
        path = hit
    }
    var cenv: [UnsafeMutablePointer<CChar>?] = env.map { strdup($0) } + [nil]
    var cexec: [UnsafeMutablePointer<CChar>?] = [strdup(path)] + cmd.dropFirst().map { strdup($0) } + [nil]
    execve(path, &cexec, &cenv)
    die("cannot execute \(path): \(String(cString: strerror(errno)))", 126)
}

// ---------------------------------------------------------------------
// selftest
// ---------------------------------------------------------------------
func runSelftest() -> Never {
    var failed = 0
    func t(_ n: String, _ ok: Bool) { print((ok ? "ok   " : "FAIL ") + n); if !ok { failed += 1 } }
    func dec(_ b: [UInt8]) -> Msg { b.withUnsafeBytes { decodeMsg($0) } }
    func pkt(_ src: String, _ dst: String, version: UInt8 = 0x45, total: Int = 40, size: Int = 40) -> [UInt8] {
        var p = [UInt8](repeating: 0, count: size)
        p[0] = version; p[2] = UInt8(total >> 8); p[3] = UInt8(total & 255)
        var s = in_addr(), d = in_addr(); inet_pton(AF_INET, src, &s); inet_pton(AF_INET, dst, &d)
        withUnsafeBytes(of: s.s_addr) { for i in 0..<4 where 12 + i < size { p[12 + i] = $0[i] } }
        withUnsafeBytes(of: d.s_addr) { for i in 0..<4 where 16 + i < size { p[16 + i] = $0[i] } }
        return p
    }
    func out(_ p: [UInt8]) -> Bool { p.withUnsafeBytes { outboundOK($0, remote: parseIPv4("10.99.77.1")!) } }
    func inn(_ p: [UInt8]) -> Bool { p.withUnsafeBytes { inboundOK($0, local: parseIPv4("10.99.77.2")!, remote: parseIPv4("10.99.77.1")!) } }

    let k = Keepalive(version: 1, limitKbit: 20000, ts: 0x0102030405060708, echo: 0xa1a2a3a4a5a6a7a8, qMs: 1234)
    let enc = encodeKeepalive(k)
    t("keepalive is 26 bytes, type 1", enc.count == 26 && enc[0] == 1)
    t("keepalive without queue info round trips as unknown", dec(encodeKeepalive(Keepalive(version: 1, limitKbit: 1, ts: 2, echo: 3))) == .keepalive(Keepalive(version: 1, limitKbit: 1, ts: 2, echo: 3, qMs: qUnknown)))
    t("keepalive round trip", dec(enc) == .keepalive(k))
    t("keepalive limit 0 (unlimited) round trip", dec(encodeKeepalive(Keepalive(version: 1, limitKbit: 0, ts: 5, echo: 0))) == .keepalive(Keepalive(version: 1, limitKbit: 0, ts: 5, echo: 0)))
    t("keepalive max limit round trip", dec(encodeKeepalive(Keepalive(version: 1, limitKbit: UInt32.max, ts: UInt64.max, echo: UInt64.max, qMs: 0))) == .keepalive(Keepalive(version: 1, limitKbit: UInt32.max, ts: UInt64.max, echo: UInt64.max, qMs: 0)))
    t("truncated keepalive is bad", dec(Array(enc.dropLast())) == .bad)
    t("keepalive with other protocol version is bad", dec([1, 9] + enc[2...]) == .bad)
    t("data datagram decodes, empty data does not", dec([0, 1, 2, 3]) == .data && dec([0]) == .bad)
    t("bye decodes", dec([2]) == .bye)
    t("empty and unknown type are bad", dec([]) == .bad && dec([7, 1]) == .bad)

    t("limit max = unlimited", parseLimit("max") == 0 && parseLimit("MAX") == 0)
    t("limit 0 is rejected", parseLimit("0") == nil)
    t("limit 12.5 = 12500 kbit/s", parseLimit("12.5") == 12500 && parseLimit("20") == 20000 && parseLimit(" 7 ") == 7000)
    t("limit garbage is rejected", ["", "abc", "-5", "1e3", "0x10", "nan", "inf", "1.2.3", "5 Mbit", "0.0001", "5000000"].allSatisfy { parseLimit($0) == nil })
    t("effective limit: lower of the two, 0 = unlimited", effectiveLimit(0, 0) == 0 && effectiveLimit(0, 9) == 9 && effectiveLimit(9, 0) == 9
        && effectiveLimit(30000, 15000) == 15000 && effectiveLimit(15000, 30000) == 15000)

    func simulate(kbit: UInt32, packets: Int, size: Int) -> Double {      // returns simulated seconds
        var b = TokenBucket(), now = 100.0
        b.configure(kbit: kbit, now: now)
        var sent = 0
        while sent < packets {
            let w = b.wait(now)
            if w > 0 { now += w; continue }
            b.refill(now)
            while sent < packets && b.canSend { b.consume(size); sent += 1 }
        }
        return now - 100
    }
    let s8 = simulate(kbit: 8000, packets: 2000, size: 1000)            // 2 MB at 1 MB/s, minus the 50 ms burst
    t("bucket: 8 Mbit/s moves 2 MB in about 1.95 s (got \(String(format: "%.3f", s8)))", s8 > 1.90 && s8 < 2.02)
    let s20 = simulate(kbit: 20000, packets: 5000, size: 1400)         // 7 MB at 2.5 MB/s
    t("bucket: 20 Mbit/s moves 7 MB in about 2.75 s (got \(String(format: "%.3f", s20)))", s20 > 2.68 && s20 < 2.82)
    t("bucket: unlimited never waits", { var b = TokenBucket(); b.configure(kbit: 0, now: 1); b.consume(1_000_000); return b.wait(1) == 0 && b.canSend }())
    t("bucket: burst is 50 ms, at least two packets", { var b = TokenBucket(); b.configure(kbit: 80000, now: 0); let big = b.burst
        b.configure(kbit: 100, now: 0); return abs(big - 500_000) < 1 && b.burst >= 3000 }())
    t("bucket: raising the limit takes effect at once", { var b = TokenBucket(); b.configure(kbit: 1000, now: 0); b.consume(100_000)
        let slow = b.wait(0); b.configure(kbit: 0, now: 0); return slow > 0.5 && b.wait(0) == 0 }())

    t("parseIPv4", parseIPv4("10.99.77.1") == 0x0a634d01 && parseIPv4("10.99.77") == nil && parseIPv4("300.1.1.1") == nil && parseIPv4("") == nil)
    t("filter: good outbound packet", out(pkt("10.99.77.2", "10.99.77.1")))
    t("filter: outbound to the wrong destination", !out(pkt("10.99.77.2", "10.99.77.9")))
    t("filter: good inbound packet", inn(pkt("10.99.77.1", "10.99.77.2")))
    t("filter: inbound from the wrong source", !inn(pkt("10.99.77.9", "10.99.77.2")))
    t("filter: inbound to the wrong destination", !inn(pkt("10.99.77.1", "10.99.77.3")))
    t("filter: IPv6 is dropped", !out(pkt("10.99.77.2", "10.99.77.1", version: 0x60)) && !inn(pkt("10.99.77.1", "10.99.77.2", version: 0x60)))
    t("filter: truncated header is dropped", !out(Array(pkt("10.99.77.2", "10.99.77.1").prefix(19))) && !inn(Array(pkt("10.99.77.1", "10.99.77.2").prefix(10))))
    t("filter: total length beyond the data is dropped", !inn(pkt("10.99.77.1", "10.99.77.2", total: 100, size: 40)))
    t("filter: header length below 20 is dropped", !out(pkt("10.99.77.2", "10.99.77.1", version: 0x44)))
    print(failed == 0 ? "selftest: all passed" : "selftest: \(failed) FAILED")
    exit(failed == 0 ? 0 : 1)
}

// ====================================================================
let argv = CommandLine.arguments
let rest = Array(argv.dropFirst(2))
switch argv.count > 1 ? argv[1] : "" {
case "up": runUp(rest)
case "tun-exec": tunExec(rest)
case "status": runStatus(rest)
case "limit", "down": runSimple(argv[1], rest)
case "selftest": runSelftest()
default:
    errLine("usage: awdl-link up (--listen | --peer NAME) [--limit N|max] [--dev env|udp:IN:OUT] [--name N] [--key-file F] [--state-dir D] [--log F]\n"
          + "       awdl-link tun-exec --local IP --remote IP [--mtu 1380] -- cmd...   (root, via sudo; see link-up.sh)\n"
          + "       awdl-link status [--json] | limit <Mbit/s|max> | down  [--state-dir D]\n       awdl-link selftest")
    exit(64)
}
