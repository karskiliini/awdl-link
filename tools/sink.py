#!/usr/bin/env python3
"""Listen on UDP 127.0.0.1:<port> for <duration> s and check the datagrams made by blast.py.

Prints one JSON line: datagrams, bytes, bad_crc, duplicates, first, last (epoch seconds), mbit
(bytes*8 measured between the first and the last datagram).   Standard library only (python3 >= 3.9).
"""
import argparse, json, socket, struct, time, zlib


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--duration", type=float, default=10.0)
    a = ap.parse_args()
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 8 << 20)
    s.bind(("127.0.0.1", a.port))
    s.settimeout(0.25)
    unpack = struct.Struct(">QI").unpack_from
    seen = set()
    n = nbytes = bad = dup = 0
    first = last = None
    end = time.time() + a.duration
    while time.time() < end:
        try:
            d = s.recv(65535)
        except socket.timeout:
            continue
        t = time.time()
        if first is None:
            first = t
        last = t
        n += 1
        nbytes += len(d)
        if len(d) < 12:
            bad += 1
            continue
        seq, crc = unpack(d, 0)
        if zlib.crc32(d[12:]) != crc:
            bad += 1
        if seq in seen:
            dup += 1
        seen.add(seq)
    span = (last - first) if first is not None and last > first else 0
    # the first datagram only starts the clock: bytes after it are what flowed during the span
    mbit = 0.0
    if span > 0 and n > 1:
        mbit = (nbytes - nbytes / n) * 8 / 1e6 / span
    print(json.dumps({"datagrams": n, "bytes": nbytes, "bad_crc": bad, "duplicates": dup,
                      "first": first, "last": last, "mbit": round(mbit, 2)}))


if __name__ == "__main__":
    main()
