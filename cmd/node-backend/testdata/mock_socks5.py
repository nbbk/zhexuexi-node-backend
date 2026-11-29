#!/usr/bin/env python3
"""Minimal SOCKS5 mock for the agent 0.1.10 upstream DNS test.

Listens on 127.0.0.1 TCP, answers SOCKS5 CONNECT, logs the requested
target address type + address to --log, then replies success and
closes. It never forwards anything: the point is to prove the core
(Xray / sing-box) hands the proxy the domain itself (ATYP 0x03)
instead of a locally resolved IP (ATYP 0x01).

Usage:
  python3 mock_socks5.py --port 11180 --log /tmp/mock.log [--user U --pass P]
"""
import argparse
import socket
import sys


def read_exact(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            raise EOFError("connection closed")
        buf += chunk
    return buf


def handle(conn, logf, user, password):
    # Greeting: VER, NMETHODS, METHODS...
    ver, nmethods = read_exact(conn, 2)
    if ver != 5:
        raise ValueError(f"bad version {ver}")
    methods = read_exact(conn, nmethods)
    if user is not None:
        if 0x02 not in methods:
            raise ValueError("client did not offer user/pass auth")
        conn.sendall(bytes([0x05, 0x02]))
        # RFC 1929 auth: VER, ULEN, UNAME, PLEN, PASSWD
        aver, ulen = read_exact(conn, 2)
        uname = read_exact(conn, ulen)
        plen = read_exact(conn, 1)[0]
        passwd = read_exact(conn, plen)
        if aver != 0x01 or uname.decode() != user or passwd.decode() != password:
            conn.sendall(bytes([0x01, 0x01]))
            raise ValueError("bad proxy credentials")
        conn.sendall(bytes([0x01, 0x00]))
    else:
        if 0x00 not in methods:
            raise ValueError("client did not offer no-auth")
        conn.sendall(bytes([0x05, 0x00]))
    # Request: VER, CMD, RSV, ATYP, DST.ADDR, DST.PORT
    ver, cmd, _rsv, atyp = read_exact(conn, 4)
    if atyp == 0x01:
        dst = socket.inet_ntoa(read_exact(conn, 4))
    elif atyp == 0x03:
        dlen = read_exact(conn, 1)[0]
        dst = read_exact(conn, dlen).decode()
    elif atyp == 0x04:
        dst = socket.inet_ntop(socket.AF_INET6, read_exact(conn, 16))
    else:
        raise ValueError(f"unknown ATYP {atyp}")
    port = int.from_bytes(read_exact(conn, 2), "big")
    with open(logf, "a") as f:
        f.write(f"ATYP={atyp} DST={dst} PORT={port} CMD={cmd}\n")
    # Reply success (BND.ADDR 0.0.0.0:0), then close: the core will
    # fail the relay, which is fine — the log line is the evidence.
    conn.sendall(bytes([0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
    try:
        conn.settimeout(1.0)
        conn.recv(4096)
    except (socket.timeout, OSError):
        pass


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, required=True)
    ap.add_argument("--log", required=True)
    ap.add_argument("--user", default=None)
    ap.add_argument("--pass", dest="password", default=None)
    args = ap.parse_args()
    if (args.user is None) != (args.password is None):
        ap.error("--user and --pass must be given together")
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", args.port))
    srv.listen(16)
    print(f"mock socks5 listening on 127.0.0.1:{args.port}", flush=True)
    while True:
        try:
            conn, _ = srv.accept()
        except OSError:
            return 0
        try:
            handle(conn, args.log, args.user, args.password)
        except Exception as e:  # noqa: BLE001 - log and keep serving
            print(f"mock: {e}", file=sys.stderr, flush=True)
        finally:
            conn.close()


if __name__ == "__main__":
    sys.exit(main())
