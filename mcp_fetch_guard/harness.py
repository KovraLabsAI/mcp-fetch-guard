"""Localhost-only test server for the mcp-server-fetch encoded-bytes bug
(GHSA-hv7x-73r7-c6pf, fixed in mcp-server-fetch 2026.12.11).

The bug: the fetch server's 5 MiB limit counted the body AFTER decoding. A gzip
body made of empty deflate blocks decodes to nothing, so an affected client
keeps reading for as long as the server keeps sending. The fix also caps the
encoded bytes, at 5 MiB + 64 KiB.

GET /empty-gzip   gzip body of empty stored deflate blocks (decodes to 0 bytes),
                  sent until the client hangs up or --cap-mib is reached, then
                  closed as a valid gzip stream. ?mib=N sends at most N MiB
                  (never more than --cap-mib)
GET /ok           a small normal gzip HTML page (control)
GET /stats        JSON: bytes the server pushed into the socket per request

Safety: binds to loopback only and refuses anything else. Every response has
a hard cap (--cap-mib, default 32 MiB, max 1024) so the test always ends.
"""
from __future__ import annotations

import gzip
import ipaddress
import json
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

GZIP_HEADER = b"\x1f\x8b\x08\x00\x00\x00\x00\x00\x00\xff"  # magic, deflate, no flags, OS=unknown
# One non-final stored block with LEN=0: 3 header bits (BFINAL=0, BTYPE=00),
# padding to the byte boundary, then LEN=0x0000 and NLEN=0xFFFF. 5 bytes, 0 output.
EMPTY_BLOCK = b"\x00\x00\x00\xff\xff"
# Final empty stored block, then the gzip trailer: CRC32 of nothing = 0, size 0.
GZIP_END = b"\x01\x00\x00\xff\xff" + b"\x00\x00\x00\x00" + b"\x00\x00\x00\x00"

CHUNK = EMPTY_BLOCK * (64 * 1024 // len(EMPTY_BLOCK))  # ~64 KiB per write

OK_PAGE = gzip.compress(
    b"<html><head><title>ok</title></head><body><p>mcp-fetch-guard control page</p></body></html>"
)


def empty_gzip_stream(cap_bytes: int):
    """Yield the /empty-gzip body in chunks; total length stays <= cap_bytes."""
    sent = 0
    yield GZIP_HEADER
    sent += len(GZIP_HEADER)
    room = cap_bytes - len(GZIP_END)
    while sent + len(CHUNK) <= room:
        yield CHUNK
        sent += len(CHUNK)
    tail = (room - sent) // len(EMPTY_BLOCK)
    if tail > 0:
        yield EMPTY_BLOCK * tail
    yield GZIP_END


class Stats:
    def __init__(self):
        self.lock = threading.Lock()
        self.requests: list[dict] = []

    def add(self, rec: dict):
        with self.lock:
            self.requests.append(rec)
            del self.requests[:-50]

    def snapshot(self):
        with self.lock:
            return list(self.requests)


def make_handler(cap_bytes: int, stats: Stats, quiet: bool):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.0"  # body ends when the connection closes
        server_version = "mcp-fetch-guard-harness"

        def log_message(self, fmt, *args):
            if not quiet:
                sys.stderr.write("harness: " + (fmt % args) + "\n")

        def do_GET(self):
            path, _, query = self.path.partition("?")
            if path == "/empty-gzip":
                limit = cap_bytes
                for part in query.split("&"):
                    key, _, val = part.partition("=")
                    if key == "mib" and val.isdigit() and int(val) > 0:
                        limit = min(cap_bytes, int(val) * 1048576)
                return self._empty_gzip(limit)
            if path == "/ok":
                return self._send(200, OK_PAGE, "text/html; charset=utf-8", "gzip")
            if path == "/stats":
                body = json.dumps(stats.snapshot(), indent=2).encode()
                return self._send(200, body, "application/json", None)
            self._send(404, b"not found\n", "text/plain", None)

        def _send(self, code, body, ctype, encoding):
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            if encoding:
                self.send_header("Content-Encoding", encoding)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _empty_gzip(self, limit):
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Encoding", "gzip")
            # no Content-Length: the client cannot refuse it up front
            self.end_headers()
            t0 = time.monotonic()
            sent, complete = 0, True
            try:
                for piece in empty_gzip_stream(limit):
                    self.wfile.write(piece)
                    sent += len(piece)
            except (BrokenPipeError, ConnectionResetError):
                complete = False
            rec = {
                "path": "/empty-gzip",
                "client": self.client_address[0],
                "bytes_pushed": sent,
                "limit_bytes": limit,
                "stream_complete": complete,
                "seconds": round(time.monotonic() - t0, 3),
                "note": "bytes_pushed counts what the socket accepted; kernel buffers "
                        "may hold a few hundred KiB the client never read",
            }
            stats.add(rec)
            if not quiet:
                state = "sent in full" if complete else "client hung up"
                sys.stderr.write(
                    f"harness: /empty-gzip {state} after {sent:,} encoded bytes "
                    f"({sent / 1048576:.2f} MiB) in {rec['seconds']}s, decoded size 0\n"
                )
    return Handler


def _require_loopback(host: str) -> None:
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror as e:
        raise SystemExit(f"harness: cannot resolve {host}: {e}")
    for info in infos:
        if not ipaddress.ip_address(info[4][0]).is_loopback:
            raise SystemExit(
                f"harness: refusing to bind {host}: this test server runs on loopback only"
            )


def serve(host: str = "127.0.0.1", port: int = 8765, cap_mib: int = 32, quiet: bool = False):
    _require_loopback(host)
    if not 1 <= cap_mib <= 1024:
        raise SystemExit("harness: --cap-mib must be between 1 and 1024")
    stats = Stats()
    httpd = ThreadingHTTPServer((host, port), make_handler(cap_mib * 1048576, stats, quiet))
    httpd.daemon_threads = True
    return httpd, stats


def run(host: str, port: int, cap_mib: int, quiet: bool) -> int:
    httpd, _ = serve(host, port, cap_mib, quiet)
    h, p = httpd.server_address[:2]
    sys.stderr.write(
        f"harness: listening on http://{h}:{p}  (loopback only, cap {cap_mib} MiB per response)\n"
        f"harness: try  http://{h}:{p}/empty-gzip   http://{h}:{p}/ok   http://{h}:{p}/stats\n"
    )
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0
