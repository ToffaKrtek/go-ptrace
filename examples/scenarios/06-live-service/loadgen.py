#!/usr/bin/env python3
"""loadgen.py — continuous client traffic for scenario 06.

Hammers the target's /health endpoint and appends one CSV row per request:

    <unix_ts>,<OK|ERR>,<latency_ms>

The scenario's proof of "no downtime" is read from this file: while the tracer attaches, runs the
shellcode and detaches, every single request must still have come back 200. A row count that keeps
growing with zero ERR rows is what "the injection was invisible to clients" means in practice.

Usage:
    loadgen.py URL OUT_FILE

Configuration (environment):
  GOPTRACE_LOAD_SECONDS       total run time in seconds (default 6)
  GOPTRACE_LOAD_INTERVAL_MS   delay between requests in ms (default 10)
"""
import json
import os
import sys
import time
import urllib.error
import urllib.request

url = sys.argv[1]
out_path = sys.argv[2]

seconds = float(os.environ.get("GOPTRACE_LOAD_SECONDS", "6"))
interval = float(os.environ.get("GOPTRACE_LOAD_INTERVAL_MS", "10")) / 1000.0
deadline = time.monotonic() + seconds

with open(out_path, "a") as out:
    while time.monotonic() < deadline:
        started = time.monotonic()
        status = "ERR"
        try:
            with urllib.request.urlopen(url, timeout=1.0) as resp:
                # Parse the body too: a 200 with a truncated or unexpected answer is a failed
                # request from a client's point of view, not a success.
                payload = json.loads(resp.read())
                if resp.status == 200 and payload.get("ok") is True:
                    status = "OK"
        except (urllib.error.URLError, OSError, ValueError):
            status = "ERR"

        elapsed_ms = (time.monotonic() - started) * 1000.0
        out.write(f"{time.time():.3f},{status},{elapsed_ms:.2f}\n")
        out.flush()  # the check polls this file, so a buffered row would be an invisible request
        time.sleep(interval)
