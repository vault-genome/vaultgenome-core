#!/usr/bin/env python3
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
"""A TCP relay of the kit's, in front of an address the policy names: the
machine listens elsewhere, and what reaches the relay is carried to it.

  relay.py --listen HOST:PORT --target FILE --cut FILE --log FILE

The target is the address in FILE, read for each connection: what the relay
leads to can change while it runs (`stranger`: the address of a server leads
to another server's machine). While the cut file stands the relay takes no
connection and ends every one it carries, at once — as a network that is cut
does (`cut`); once it is gone the relay carries again. A connection it cannot
carry anywhere it ends. Each connection, and each cut, is a line of JSON in
the log.
"""
import argparse
import json
import os
import socket
import threading
import time

args = argparse.ArgumentParser()
args.add_argument("--listen", required=True)
args.add_argument("--target", required=True)
args.add_argument("--cut", required=True)
args.add_argument("--log", required=True)
a = args.parse_args()

lock = threading.Lock()
carried = set()


def say(**line):
    line["at"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    with lock, open(a.log, "a") as f:
        f.write(json.dumps(line) + "\n")


def end(s):
    try:
        s.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass
    s.close()


def pump(src, dst):
    try:
        while True:
            data = src.recv(65536)
            if not data:
                break
            dst.sendall(data)
    except OSError:
        pass
    end(src)
    end(dst)
    with lock:
        carried.discard(src)
        carried.discard(dst)


def watch_cut():
    was = False
    while True:
        cut = os.path.exists(a.cut)
        if cut and not was:
            with lock:
                ended = list(carried)
                carried.clear()
            for s in ended:
                end(s)
            say(event="cut", ended=len(ended) // 2)
        elif was and not cut:
            say(event="joined")
        was = cut
        time.sleep(0.1)


host, port = a.listen.rsplit(":", 1)
ln = socket.socket()
ln.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
ln.bind((host, int(port)))
ln.listen(64)
threading.Thread(target=watch_cut, daemon=True).start()
say(event="listening", listen=a.listen)
while True:
    conn, peer = ln.accept()
    if os.path.exists(a.cut):
        end(conn)
        say(event="refused", why="cut")
        continue
    try:
        target = open(a.target).read().strip()
        th, tp = target.rsplit(":", 1)
        out = socket.create_connection((th, int(tp)), timeout=5)
        out.settimeout(None)
    except (OSError, ValueError) as e:
        end(conn)
        say(event="refused", why=str(e))
        continue
    with lock:
        carried.add(conn)
        carried.add(out)
    say(event="carried", to=target)
    threading.Thread(target=pump, args=(conn, out), daemon=True).start()
    threading.Thread(target=pump, args=(out, conn), daemon=True).start()
