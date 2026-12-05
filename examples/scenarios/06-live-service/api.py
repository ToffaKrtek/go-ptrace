#!/usr/bin/env python3
"""api.py — the target of scenario 06: an HTTP service that must never be stopped.

This is the "client" process: it is already running, already serving live requests, and it may be
neither restarted nor paused — any stall is a missed answer to a client. The functionality we want
to add (self-observation) is introduced NOT by editing its source and not by restarting it, but by
injecting a .so.

The server is single-threaded and deliberately parks in accept() between requests — exactly the
state where the injector has to sidestep the kernel's syscall-restart path (T39). Requests are
handled one at a time, so any stall of the process shows up immediately at the load generator as
latency growth or outright errors.

Endpoints:
  /health -> 200 {"ok": true, "pid": <pid>, "served": <n>}
  other   -> 404

Configuration (environment):
  GOPTRACE_API_PORT   port on 127.0.0.1 (default 8099)
"""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

SERVED = 0


class Handler(BaseHTTPRequestHandler):
    # HTTP/1.0, no keep-alive: every request really does go through accept(), so a stall of the
    # process turns into a visible stall of the client instead of hiding in a reused socket.
    protocol_version = "HTTP/1.0"

    def do_GET(self):
        global SERVED
        SERVED += 1
        if self.path == "/health":
            body = json.dumps({"ok": True, "pid": os.getpid(), "served": SERVED}).encode()
            code = 200
        else:
            body = b'{"ok": false, "error": "not found"}'
            code = 404

        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        """Keep the target's stdout quiet: the scenario log should only carry payload lines."""
        pass


def main():
    port = int(os.environ.get("GOPTRACE_API_PORT", "8099"))
    httpd = HTTPServer(("127.0.0.1", port), Handler)
    print(f"[api] pid={os.getpid()} listening on 127.0.0.1:{port}", flush=True)
    httpd.serve_forever()


if __name__ == "__main__":
    main()
