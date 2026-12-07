#!/usr/bin/env python3
"""Minimalist static HTTP server for Cisco IOS ACL Gyakorlo."""

from __future__ import annotations

import functools
import http.server
import os
import signal
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
START_PORT = int(os.environ.get("ACL_PORT", "8787"))
HOST = "127.0.0.1"
PORT_FILE = ROOT / ".acl_server.port"


class ReusableThreadingHTTPServer(http.server.ThreadingHTTPServer):
    allow_reuse_address = True


class QuietHandler(http.server.SimpleHTTPRequestHandler):
    extensions_map = {
        **http.server.SimpleHTTPRequestHandler.extensions_map,
        ".pkt": "application/octet-stream",
        ".js": "application/javascript; charset=utf-8",
        ".css": "text/css; charset=utf-8",
        ".html": "text/html; charset=utf-8",
    }

    def end_headers(self) -> None:
        self.send_header("Cache-Control", "no-store")
        super().end_headers()

    def log_message(self, format: str, *args: object) -> None:
        sys.stdout.write(f"[HTTP] {self.address_string()} -> {format % args}\n")
        sys.stdout.flush()


def bind_first_free_port(handler: type[http.server.SimpleHTTPRequestHandler]) -> tuple[ReusableThreadingHTTPServer, int]:
    last_err: OSError | None = None
    for port in range(START_PORT, START_PORT + 20):
        try:
            srv = ReusableThreadingHTTPServer((HOST, port), handler)
            return srv, port
        except OSError as exc:
            last_err = exc
    raise RuntimeError(f"Nem talalhato szabad port ({START_PORT}-{START_PORT + 19}): {last_err}")


def main() -> None:
    handler = functools.partial(QuietHandler, directory=str(ROOT))
    server, port = bind_first_free_port(handler)
    PORT_FILE.write_text(str(port), encoding="utf-8")

    def handle_sig(_signum: int, _frame: object) -> None:
        try:
            PORT_FILE.unlink(missing_ok=True)
        except OSError:
            pass
        server.shutdown()
        sys.exit(0)

    signal.signal(signal.SIGTERM, handle_sig)
    signal.signal(signal.SIGINT, handle_sig)

    print(f"Helyi szerver fut: http://{HOST}:{port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
