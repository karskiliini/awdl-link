#!/usr/bin/env python3
"""Send UDP datagrams to 127.0.0.1:<port> for <duration> s, flat out or at --rate Mbit/s.

Datagram = 8-byte sequence number (big endian) + 4-byte CRC32 of the padding + padding, --size bytes in all.
Prints one JSON line: sent, bytes, seconds, mbit_offered.   Standard library only (python3 >= 3.9).
"""
import argparse, json, os, socket, struct, time, zlib


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--duration", type=float, default=5.0)
    ap.add_argument("--rate", type=float, default=0.0, help="Mbit/s; 0 or absent = flat out")
    ap.add_argument("--size", type=int, default=1200, help="datagram size in bytes (>= 12)")
    a = ap.parse_args()
    if a.size < 12:
        ap.error("--size must be at least 12")
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 << 20)
    dest = ("127.0.0.1", a.port)
    padlen = a.size - 12
    block = os.urandom(padlen + 256)
    crcs = [zlib.crc32(block[o:o + padlen]) for o in range(256)]
    pack = struct.Struct(">QI").pack
    interval = a.size * 8 / (a.rate * 1e6) if a.rate > 0 else 0.0
    t0 = time.perf_counter()
    end = t0 + a.duration
    seq = 0
    sent_bytes = 0
    while True:
        now = time.perf_counter()
        if now >= end:
            break
        if interval:
            ahead = t0 + seq * interval - now          # seconds we are ahead of schedule
            if ahead > 0.002:
                time.sleep(ahead - 0.001)
                continue
            if ahead > 0:
                continue
        off = seq & 255
        try:
            s.sendto(pack(seq, crcs[off]) + block[off:off + padlen], dest)
        except OSError:
            pass                                        # receiver buffer full / ENOBUFS: counts as not sent
        else:
            sent_bytes += a.size
        seq += 1
    secs = time.perf_counter() - t0
    print(json.dumps({"sent": seq, "bytes": sent_bytes, "seconds": round(secs, 3),
                      "mbit_offered": round(sent_bytes * 8 / 1e6 / secs, 2)}))


if __name__ == "__main__":
    main()
