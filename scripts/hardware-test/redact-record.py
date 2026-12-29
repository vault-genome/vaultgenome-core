#!/usr/bin/env python3
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
"""What a record of a hardware run may not name: an account of whoever ran it,
or the address they ran it from.

A record of a run on servers is evidence that others read. It names no
account of the workstation the run was made from, nor of the person at it:

  - a macOS home — /Users/<name>/... — is written ~/... (a path a runner
    printed, or a file it listed);
  - a program's working folder on that workstation —
    /private/tmp/<program>/<project>/<session>/scratchpad — is written
    <scratch>, and a project of its named after a home (-Users-<name>-…)
    is written -Users-~-…;
  - a user that a machine's guest agent makes for a key in the project's
    metadata, or whose keys it updates, is written "(an account of whoever
    runs the kit)": gcloud puts its keys there under the workstation's
    user, and the agent names that user on the machine's serial console;
  - the mail of whoever is signed in to the cloud is written the same way:
    deploy.sh prints it and writes it to verify/tools.txt;
  - so is the comment of an SSH public key, if it is a mail or a user at a
    machine: a cloud's metadata gives it back with the key. A machine's own
    host key (root@...) is nobody's;
  - the owner a macOS `ls -l` names, of the group staff or admin, is
    written "(owner)";
  - the workstation's address on the internet is written <runner>: where the
    words before it say whose it is (ssh_from=, ssh from, runner_ip=); then
    wherever else it stands in the files it was given to read; and where a
    kit knows it and says so (VG_RUNNER_ADDRESS), anywhere;
  - and, when it redacts on a workstation (--stream, or in place), the
    workstation's own user name (`id -un`), wherever it is left.

Each but the last is told by its form, not by a name: the check holds a
tree to them wherever it runs (scripts/check-records.sh, in CI as well),
and needs to know nobody's name nor address. It does not ask `id -un`: the
user of a machine of CI is no account of a person, and its name may be a
word of the text.

  redact-record.py --stream          stdin to stdout, as a kit keeps a console
  redact-record.py PATH...           files and folders in place; the lines of a
                                     record's sums list (sha256sums.txt and its
                                     kind) for a file changed are written again
  redact-record.py --check PATH...   say which files would change, and fail
"""
import hashlib
import os
import re
import subprocess
import sys

PLACEHOLDER = "(an account of whoever runs the kit)"
SCRATCH = re.compile(r"(?:/private)?/tmp/[A-Za-z0-9._-]+/[^/\s\"']+/[0-9a-f-]{36}/scratchpad")
SLUG = re.compile(r"-Users-(?!Shared-)[A-Za-z0-9._]+(?=-)")
# A name ends before a full stop that ends the sentence it is in.
HOME = re.compile(r"/Users/(?!Shared(?:/|\b))[A-Za-z0-9._-]*[A-Za-z0-9_-]")
AGENT = re.compile(r"(Creating user|Updating keys for user|Adding user|Removing user) (?!\(an account of whoever runs the kit\))([A-Za-z0-9._-]*[A-Za-z0-9_-])")
SIGNED_IN = re.compile(r"((?:, as |Z by )(?:[^\n;@]* )?)[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+(; the record goes to | on (?:Darwin|Linux) )")
KEY = re.compile(r"(\b(?:ssh-(?:ed25519|rsa)|ecdsa-sha2-nistp[0-9]+) AAAA[A-Za-z0-9+/]+=* )(?!root@)[A-Za-z0-9._%+-]+@[A-Za-z0-9._-]*[A-Za-z0-9_-]")
OWNER = re.compile(r"([-dlcbps][-rwxsStT]{9}[@+.]?\s+\d+\s+)(?!\(owner\))([A-Za-z0-9._-]+)(\s+(?:staff|admin)\s)")
RUNNER = re.compile(r"\b(ssh[_ ]from[= ]|runner_ip=)((?:[0-9]{1,3}\.){3}[0-9]{1,3})(?![0-9]|\.[0-9])")
# An address of a network of one's own, or of the ranges for examples in a text, is nobody's.
NOBODYS = re.compile(r"(?:0|10|127)\.|169\.254\.|172\.(?:1[6-9]|2[0-9]|3[01])\.|192\.168\.|192\.0\.2\.|198\.51\.100\.|203\.0\.113\.")
WRITTEN = re.compile("(" + "|".join(re.escape(m) for m in (PLACEHOLDER, "<scratch>", "<runner>", "(owner)")) + ")")
SUMS = re.compile(r"(sha256sums|SHA256SUMS|\.sha256$|checksums|sums\.txt$)")


def local_name():
    try:
        name = subprocess.run(["id", "-un"], capture_output=True, text=True, check=True).stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return ""
    # A name of a few letters is a word of the text as much as a name.
    return name if len(name) >= 6 else ""


def addresses_in(text):
    return {m.group(2) for m in RUNNER.finditer(text) if not NOBODYS.match(m.group(2))}


def redact(text, name, addresses=()):
    text = SCRATCH.sub("<scratch>", text)
    text = HOME.sub("~", text)
    text = SLUG.sub("-Users-~", text)
    text = AGENT.sub(lambda m: m.group(1) + " " + PLACEHOLDER, text)
    text = SIGNED_IN.sub(lambda m: m.group(1) + PLACEHOLDER + m.group(2), text)
    text = KEY.sub(lambda m: m.group(1) + PLACEHOLDER, text)
    text = OWNER.sub(lambda m: m.group(1) + "(owner)" + m.group(3), text)
    for a in sorted(addresses_in(text).union(addresses)):
        text = re.sub(r"(?<![0-9])(?<![0-9]\.)" + re.escape(a) + r"(?![0-9]|\.[0-9])", "<runner>", text)
    if name:  # but not in what is written here in a name's place: a machine of CI has the user "runner"
        text = "".join(t if WRITTEN.fullmatch(t) else t.replace(name, PLACEHOLDER) for t in WRITTEN.split(text))
    return text


def is_text(raw):
    return b"\0" not in raw[:8192]


def files_under(paths):
    for p in paths:
        if os.path.isdir(p):
            for d, dirs, names in os.walk(p):
                dirs[:] = sorted(x for x in dirs if x != ".git")
                for n in sorted(names):
                    yield os.path.join(d, n)
        elif os.path.isfile(p):
            yield p


def resum(changed):
    """The lines of each record's sums list naming a file that changed, for
    the file as it is now: the record stays whole by its own list."""
    lists = set()
    for f in changed:
        d = os.path.dirname(os.path.abspath(f))
        while True:
            for n in os.listdir(d):
                p = os.path.join(d, n)
                if os.path.isfile(p) and SUMS.search(n):
                    lists.add(p)
            parent = os.path.dirname(d)
            if parent == d or os.path.exists(os.path.join(d, ".git")):
                break
            d = parent
    done = 0
    wanted = {os.path.abspath(f) for f in changed}
    for p in sorted(lists):
        base = os.path.dirname(p)
        lines = open(p, "rb").read().decode("utf-8", "surrogateescape").split("\n")
        again = False
        for i, line in enumerate(lines):
            parts = line.split()
            if len(parts) < 2 or not re.fullmatch(r"[0-9a-f]{64}", parts[0]):
                continue
            target = os.path.abspath(os.path.join(base, parts[-1].lstrip("*")))
            if target in wanted:
                now = hashlib.sha256(open(target, "rb").read()).hexdigest()
                if now != parts[0]:
                    lines[i] = line.replace(parts[0], now, 1)
                    again = True
                    done += 1
        if again:
            open(p, "wb").write("\n".join(lines).encode("utf-8", "surrogateescape"))
    return done


def main(argv):
    check = argv[:1] == ["--check"]
    name = "" if check else local_name()
    addresses = {a for a in [os.environ.get("VG_RUNNER_ADDRESS", "")] if a}
    if argv[:1] == ["--stream"]:
        raw = sys.stdin.buffer.read()
        sys.stdout.buffer.write(redact(raw.decode("utf-8", "surrogateescape"), name, addresses).encode("utf-8", "surrogateescape"))
        return 0
    paths = argv[1:] if check else argv
    if not paths:
        print(__doc__.strip().split("\n\n")[-1], file=sys.stderr)
        return 2
    for f in files_under(paths):  # one file of a record says whose address it is, another only names it
        raw = open(f, "rb").read()
        if is_text(raw):
            addresses |= addresses_in(raw.decode("utf-8", "surrogateescape"))
    changed = []
    for f in files_under(paths):
        raw = open(f, "rb").read()
        if not is_text(raw):
            continue
        text = raw.decode("utf-8", "surrogateescape")
        out = redact(text, name, addresses)
        if out == text:
            continue
        changed.append(f)
        if not check:
            open(f, "wb").write(out.encode("utf-8", "surrogateescape"))
    if check:
        for f in changed:
            print(f)
        return 1 if changed else 0
    lines = resum(changed) if changed else 0
    print("redacted %d file(s); %d line(s) of sums lists written again" % (len(changed), lines), file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
