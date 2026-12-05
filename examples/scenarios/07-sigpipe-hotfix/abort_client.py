#!/usr/bin/env python3
"""abort_client.py — the client that kills an unpatched service.

Sends "GET /big" and hangs up. The default closes the socket right away, before reading anything:
nothing is left unread in the receive buffer, so the kernel sends a FIN. The server is still
streaming its body, its next write() hits a connection the peer has closed, and the kernel raises
SIGPIPE — fatal by default, which is the failure this scenario reproduces.

The other two modes are here because the difference is easy to get wrong and silently breaks the
demo. Reading a little before closing leaves data in the receive buffer, so close() sends RST
instead; the server then gets ECONNRESET from write() and NO signal, so it survives for the wrong
reason.

Usage:
    abort_client.py PORT [PATH] [now|read-then-close|rst]
"""
import socket
import struct
import sys
import time

port = int(sys.argv[1])
path = sys.argv[2] if len(sys.argv) > 2 else "/big"
mode = sys.argv[3] if len(sys.argv) > 3 else "now"

sock = socket.create_connection(("127.0.0.1", port), timeout=5)
sock.sendall(f"GET {path} HTTP/1.0\r\n\r\n".encode())

if mode != "now":
    # Any read here puts data into the receive buffer, and that is what turns the close into an RST.
    time.sleep(0.05)
    try:
        sock.recv(8192)
    except OSError:
        pass
    if mode == "rst":
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))

sock.close()
print(f"[abort-client] disconnected during {path} ({mode})")
