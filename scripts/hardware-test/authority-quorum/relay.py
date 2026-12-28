#!/usr/bin/env python3
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The run's path to the machine of the reserve (vg-mode=replace-stranger;
# custodian.sh): whoever holds the network between the custodians and that
# machine. It listens where the policy says the machine answers its word,
# and carries each connection, byte for byte, to where its file says —
# machine X's address while X stands in the place of the reserve, the
# machine's own sagvd failover on the loopback after. It reads the file at
# every connection, and writes a line for each to its record: when, from
# where, to where, and how it ended. What it carries it does not read: a
# custodian's TLS, where there is one, ends at the machine it reaches.
#
#   relay.py <listen host:port> <file that names host:port> <record>
import json
import socket
import sys
import threading
import time


def now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def address(text):
    host, _, port = text.strip().rpartition(":")
    return host, int(port)


class Relay:
    def __init__(self, listen, target_file, record):
        self.listen, self.target_file = address(listen), target_file
        self.out = open(record, "a", buffering=1)
        self.lock = threading.Lock()

    def note(self, **line):
        line["at"] = now()
        with self.lock:
            self.out.write(json.dumps(line, sort_keys=True) + "\n")

    def target(self):
        try:
            with open(self.target_file) as f:
                t = f.read().strip()
            return t or None
        except OSError:
            return None

    def serve(self):
        srv = socket.create_server(self.listen, reuse_port=False)
        self.note(listening="%s:%d" % self.listen)
        while True:
            client, peer = srv.accept()
            threading.Thread(target=self.carry, args=(client, peer), daemon=True).start()

    def carry(self, client, peer):
        to = self.target()
        if not to:
            self.note(came_from="%s:%d" % peer[:2], carried=False, error="the path leads nowhere yet")
            client.close()
            return
        try:
            far = socket.create_connection(address(to), timeout=5)
            far.settimeout(None)
        except OSError as e:
            self.note(came_from="%s:%d" % peer[:2], to=to, carried=False, error=str(e))
            client.close()
            return
        self.note(came_from="%s:%d" % peer[:2], to=to, carried=True)

        # Each way until its end, which is passed on: what one side has said
        # to its end the other reads to its end, and answers to its own.
        def pipe(a, b, ended):
            try:
                while True:
                    data = a.recv(65536)
                    if not data:
                        break
                    b.sendall(data)
            except OSError:
                pass
            finally:
                try:
                    b.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
                ended.set()

        back = threading.Event()
        threading.Thread(target=pipe, args=(far, client, back), daemon=True).start()
        pipe(client, far, threading.Event())
        back.wait(30)
        for s in (client, far):
            try:
                s.close()
            except OSError:
                pass


if __name__ == "__main__":
    if len(sys.argv) != 4:
        sys.exit("usage: relay.py <listen host:port> <file that names host:port> <record>")
    Relay(sys.argv[1], sys.argv[2], sys.argv[3]).serve()
