#!/usr/bin/env python3
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The kit's hold on a machine's memory (ring, on machines): it takes all
the memory a program could have now (MemAvailable, as a server's statement
reads it) but KEEP bytes, writes every page of it so that the system has
given it, and holds it until it is stopped.

  hog.py <keep bytes>
"""
import sys
import time


def available():
    for line in open("/proc/meminfo"):
        if line.startswith("MemAvailable:"):
            return int(line.split()[1]) * 1024
    raise SystemExit("hog.py: the system does not say MemAvailable")


keep = int(sys.argv[1])
size = max(available() - keep, 0)
held = bytearray(size)
held[::4096] = b"\x01" * len(range(0, size, 4096))
print("hog.py: %d bytes held, %d kept free" % (size, keep), flush=True)
while True:
    time.sleep(3600)
