#!/usr/bin/env python3
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The authority-quorum kit's PATH: whoever stands between the custodians
and the standby, with the transport's key (run.sh, vg-mode=word).

It listens where the policy says the standby is, with the standby's own TLS
pair, and carries every request on to the destination, which in this run
listens on the loopback alone. What the destination answers it carries
back, unchanged. One thing it keeps from whoever asks, for as long as the
file given as --closed stands: a word of the sentinel's asked for by its
digest (GET /v1/genome/outbox?name=…&sha256=…; ADR 0042, decision 6). To
that it answers 503 by itself, and the destination is not asked.

It holds the transport's key and no other: no chip vouches for it, and
nothing it could change in what it carries would pass for the standby's —
the standby's answer to a handshake is under its chip's report. What it
can do is not carry. The run shows what that gives it: a delay.

Every request is written to --log, one JSON object to a line: when, from
where, what was asked, whether the path was closed for the words then, and
the status that went back.

Standard library only; one thread to a connection."""
import argparse
import http.client
import http.server
import json
import os
import ssl
import sys
import threading
import time
import urllib.parse

p = argparse.ArgumentParser()
p.add_argument("--listen", required=True, help="host:port the custodians reach")
p.add_argument("--upstream", required=True, help="host:port of the destination")
p.add_argument("--cert", required=True)
p.add_argument("--key", required=True)
p.add_argument("--client-ca", required=True, help="who may come: the CA of the custodians' client pair")
p.add_argument("--upstream-ca", required=True)
p.add_argument("--upstream-cert", required=True)
p.add_argument("--upstream-key", required=True)
p.add_argument("--closed", required=True, help="while this file stands, the sentinel's words asked for by digest are not carried")
p.add_argument("--log", required=True)
a = p.parse_args()

HOST, PORT = a.listen.rsplit(":", 1)
UP_HOST, UP_PORT = a.upstream.rsplit(":", 1)
up_ctx = ssl.create_default_context(cafile=a.upstream_ca)
up_ctx.load_cert_chain(a.upstream_cert, a.upstream_key)
lock = threading.Lock()
# What is not carried over from one hop to the next.
HOP = {"connection", "keep-alive", "proxy-authenticate", "proxy-authorization", "te", "trailers", "transfer-encoding", "upgrade", "host", "content-length"}


def record(entry):
    entry["at"] = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + "Z"
    with lock, open(a.log, "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, sort_keys=True) + "\n")


def a_word_by_digest(method, target):
    u = urllib.parse.urlsplit(target)
    return method == "GET" and u.path == "/v1/genome/outbox" and "sha256" in urllib.parse.parse_qs(u.query)


class Path(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def answer(self, status, headers, body):
        self.send_response(status)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def carry(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        closed = os.path.exists(a.closed)
        entry = {"from": self.client_address[0], "method": self.command, "target": self.path, "closed": closed, "a_word_by_digest": a_word_by_digest(self.command, self.path)}
        if closed and entry["a_word_by_digest"]:
            entry.update(status=503, carried=False)
            record(entry)
            self.answer(503, [("Content-Type", "application/json")], b'{"error":"the path does not carry the words of the sentinel\'s"}\n')
            return
        try:
            conn = http.client.HTTPSConnection(UP_HOST, int(UP_PORT), context=up_ctx, timeout=120)
            conn.request(self.command, self.path, body=body or None, headers={k: v for k, v in self.headers.items() if k.lower() not in HOP})
            resp = conn.getresponse()
            data = resp.read()
            headers = [(k, v) for k, v in resp.getheaders() if k.lower() not in HOP]
            status = resp.status
            conn.close()
        except Exception as e:  # the destination did not answer: said as it is
            entry.update(status=502, carried=False, error=str(e)[:200])
            record(entry)
            self.answer(502, [("Content-Type", "application/json")], b'{"error":"the destination did not answer the path"}\n')
            return
        entry.update(status=status, carried=True)
        record(entry)
        self.answer(status, headers, data)

    do_GET = do_POST = do_PUT = do_DELETE = do_HEAD = carry


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def get_request(self):
        sock, addr = self.socket.accept()
        # The TLS handshake is the connection's own thread's: one that
        # stalls keeps no other from being accepted.
        return ctx.wrap_socket(sock, server_side=True, do_handshake_on_connect=False), addr

    def handle_error(self, request, client_address):
        record({"from": client_address[0], "error": str(sys.exc_info()[1])[:200]})


ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.minimum_version = ssl.TLSVersion.TLSv1_3
ctx.load_cert_chain(a.cert, a.key)
ctx.load_verify_locations(cafile=a.client_ca)
ctx.verify_mode = ssl.CERT_REQUIRED
srv = Server((HOST, int(PORT)), Path)
record({"listening": a.listen, "upstream": a.upstream, "closed": os.path.exists(a.closed)})
srv.serve_forever()
