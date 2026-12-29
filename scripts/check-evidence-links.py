#!/usr/bin/env python3
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
"""check-evidence-links.py EVIDENCE: every link of this tree into https://github.com/vault-genome/evidence
names what stands in EVIDENCE, a checkout of it: a file under /blob/main/, a folder under /tree/main/."""
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
LINK = re.compile(r"https://github\.com/vault-genome/evidence(?:/(blob|tree)/([^/\s)>\]\"'`]+)(?:/([^\s)>\]\"'`#?]*))?)?")


def main():
    records = pathlib.Path(sys.argv[1])
    if not (records / "runs").is_dir():
        sys.exit(f"no records in {records}: name a checkout of https://github.com/vault-genome/evidence")
    links, faults = 0, []
    listed = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-z"], check=True, capture_output=True, text=True).stdout
    for name in filter(None, listed.split("\0")):
        try:
            text = (ROOT / name).read_text(encoding="utf-8")
        except (UnicodeDecodeError, FileNotFoundError, IsADirectoryError):
            continue
        for n, line in enumerate(text.splitlines(), 1):
            for kind, ref, path in LINK.findall(line):
                links += 1
                where = records / path.rstrip(".,;:")
                if kind and (ref != "main" or not (where.is_dir() if kind == "tree" or path.endswith("/") else where.is_file())):
                    faults.append(f"{name}:{n}: no such {'file' if kind == 'blob' else 'folder'} on main: {path or ref}")
    print("\n".join(faults + [f"{links} links into the records, {len(faults)} name nothing there"]))
    return 1 if faults or not links else 0


if __name__ == "__main__":
    sys.exit(main())
