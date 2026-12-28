#!/bin/bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The authority-quorum kit's POSTBOX: what the run's postman (postman.sh)
# does at a custodian whose store is a directory of its own. Three things,
# each one command, run on the custodian's machine:
#
#   postbox.sh take <store>               a tar on standard input: every file
#                                         in it comes to be in the store whole,
#                                         through a rename, in the order the
#                                         tar holds them, and nothing else of
#                                         the store is touched
#   postbox.sh list <store> <index>       what the custodian of that index has
#                                         put in the store for the run — its
#                                         hand-off to the operator, what it
#                                         says of its record, its record — one
#                                         line a file, its SHA-256 and its
#                                         name, in the order they were written
#   postbox.sh give <store> <name>...     those files, as a tar on standard
#                                         output
#
# The order is kept both ways because the kit's scripts write a thing and
# then the word that it is there: whoever reads the word must find the
# thing.
#
# It reads and writes the store and nothing else of the machine. A file
# whose name begins with a dot is one that is not whole yet (lib.sh): it is
# neither listed nor given.
set -euo pipefail
CMD="${1:?usage: postbox.sh take|list|give <store> ...}"
STORE="${2:?usage: postbox.sh take|list|give <store> ...}"
shift 2

case "$CMD" in
take)
  mkdir -p "$STORE"
  # Unpacked beside where the files go, on the same file system: each then
  # takes its place by a rename.
  IN="$(mktemp -d "$STORE/.incoming.XXXXXX")"
  trap 'rm -rf "$IN"' EXIT
  cat > "$IN/sent.tar"
  mkdir "$IN/files"
  tar -C "$IN/files" -xf "$IN/sent.tar"
  tar -tf "$IN/sent.tar" | while IFS= read -r f; do
    [ -f "$IN/files/$f" ] || continue
    mkdir -p "$STORE/$(dirname "$f")"
    mv "$IN/files/$f" "$STORE/$f"
  done
  ;;
list)
  I="${1:?usage: postbox.sh list <store> <index>}"
  python3 - "$STORE" "$I" <<'PY'
import hashlib, os, sys
store, i = sys.argv[1], sys.argv[2]
names = []
def under(rel):
    for d, _, files in os.walk(os.path.join(store, rel)):
        for f in files:
            names.append(os.path.relpath(os.path.join(d, f), store))
under("handoff/custodian-" + i)
under("out/custodian-" + i)
for name in ("out/custodian-%s.tgz" % i, "out/custodian-%s-so-far.tgz" % i):
    # its record once it is done, and its record as it stands meanwhile
    # (lib.sh, so_far)
    if os.path.isfile(os.path.join(store, name)):
        names.append(name)
if os.path.isdir(os.path.join(store, "progress")):
    for f in os.listdir(os.path.join(store, "progress")):
        if f == "custodian-" + i or f.startswith("custodian-%s." % i) or f.startswith("custodian-%s-" % i):
            names.append("progress/" + f)
found = []
for n in names:
    if any(part.startswith(".") for part in n.split(os.sep)):
        continue
    try:
        with open(os.path.join(store, n), "rb") as f:
            found.append((os.fstat(f.fileno()).st_mtime_ns, n, hashlib.sha256(f.read()).hexdigest()))
    except OSError:
        continue  # gone between the two looks: it is listed the next time
for _, n, digest in sorted(found):
    print(digest, n)
PY
  ;;
give)
  [ "$#" -gt 0 ] || { echo "postbox.sh give: no file named" >&2; exit 2; }
  COPYFILE_DISABLE=1 tar --no-xattrs -C "$STORE" -cf - "$@"
  ;;
*) echo "postbox.sh: take, list or give; got $CMD" >&2; exit 2 ;;
esac
