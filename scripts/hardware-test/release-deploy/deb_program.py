#!/usr/bin/env python3
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The SHA-256 of one file in a Debian package, on a machine without dpkg.

deb_program.py PACKAGE ./PATH/IN/IT
"""
import hashlib
import io
import sys
import tarfile

ar = open(sys.argv[1], "rb").read()
if not ar.startswith(b"!<arch>\n"):
    sys.exit(f"{sys.argv[1]} is no Debian package")
at = 8
while at < len(ar):  # a member: 60 bytes that say its name and size, and its bytes, made even
    name, size = ar[at : at + 16].decode().strip().rstrip("/"), int(ar[at + 48 : at + 58])
    if name.startswith("data.tar"):
        with tarfile.open(fileobj=io.BytesIO(ar[at + 60 : at + 60 + size])) as files:
            print(hashlib.sha256(files.extractfile(sys.argv[2]).read()).hexdigest())
        sys.exit()
    at += 60 + size + size % 2
sys.exit(f"{sys.argv[1]} holds no files")
