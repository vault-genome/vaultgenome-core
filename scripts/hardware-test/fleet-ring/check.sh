#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# What a record of the fleet-ring kit is held to, wherever it is read: an
# auditor with the record alone, and no machine of the run. Each line says
# ok or FAIL, and why; the check fails when one does.
#
#   check.sh <record>
#
# The whole: the sums of the record, which names no account of whoever ran
# it; the programs and the kit it was made with; the operator's policy —
# schema v5, a fleet of five in places of their own, each server pinned and
# armed as it printed itself, three custodians, the rule —, which stands;
# every custodian's log, whole under its own key. Then what the mode said
# would be done, as the machines' public records and the custodians' logs
# say it was; and that the operator's screen said so (screen.py).
set -uo pipefail
R="${1:?check.sh <record>}"
KIT="$(cd "$(dirname "$0")" && pwd)"
ROOT="${VG_ROOT:-$(cd "$KIT/../../.." && pwd)}"
FAILED=0
ok() { echo "ok   $*"; }
bad() { echo "FAIL $*"; FAILED=1; }
# holds <what> <command> [args...]: ok when the command holds, FAIL else.
holds() { local what="$1"; shift; if "$@"; then ok "$what"; else bad "$what"; fi; }
MODE="$(cat "$R/mode.txt" 2>/dev/null)"
# The waits of the mode were a workstation's times this: 1 in a dry run.
TEMPO="$(cat "$R/tempo.txt" 2>/dev/null)"
case "$TEMPO" in '' | *[!0-9]*) TEMPO=1 ;; esac

echo "== the record ($MODE)"
holds "every file of the record is as its sums say" bash -c "cd '$R' && shasum -a 256 -c sha256sums.txt > /dev/null"
holds "the record names no account of whoever ran it, nor their address" python3 "$ROOT/scripts/hardware-test/redact-record.py" --check "$R"
for f in mode.txt tempo.txt code-rev.txt binaries.sha256 kit.sha256 machines.txt steps.txt; do holds "$f is in the record" test -s "$R/$f"; done
holds "the code it was built from had nothing uncommitted" test ! -s "$R/code-dirty.txt"

echo "== the policy"
holds "the operator's policy stands (failover verify)" grep -q stands "$R/operator/policy-verify.txt"
python3 - "$R" <<'PY' || FAILED=1
import json, os, sys
R = sys.argv[1]
# A record a run left before its end lacks what its end writes: what of it
# the record does not hold is said, and the part stops there.
def unread(kind, e, tb):
    if issubclass(kind, OSError) and getattr(e, "filename", None):
        print("FAIL %s is in the record" % os.path.relpath(e.filename, R))
    else:
        sys.__excepthook__(kind, e, tb)
sys.excepthook = unread
p = json.load(open(R + "/operator/policy.json"))
body = p.get("policy", p)
fails = []
def say(ok, what):
    print(("ok   " if ok else "FAIL ") + what)
    if not ok:
        fails.append(what)
fleet = body.get("fleet") or {}
servers = fleet.get("servers") or []
say(body.get("schema", "").endswith("v5") or "v5" in json.dumps(body.get("schema", "")), "the policy is of schema v5: " + str(body.get("schema")))
say(len(servers) == 5, "the fleet has five servers: %d" % len(servers))
places = [s.get("place") for s in servers]
say(len(set(places)) == 5, "each server stands in a place of its own: %s" % places)
for i, s in enumerate(servers, 1):
    ident = json.load(open("%s/operator/identity-server-%d.json" % (R, i)))
    armed = json.load(open("%s/server-%d/armed.json" % (R, i)))
    say(s.get("kind") == ident["tee"] and ident["measurement_hex"] in (s.get("measurements") or []),
        "server %d is pinned at the TEE and the measurement it printed of itself" % i)
    say((s.get("sentinel") or {}).get("arming") == armed["arming"], "server %d's sentinel is armed on the record the policy names" % i)
    pin = s.get("pin") or {}
    if ident.get("chip_id_hex"):
        say(pin == {"chip_id": ident["chip_id_hex"]}, "server %d is pinned to the chip it printed of itself" % i)
    elif ident.get("csp_id"):
        say(pin == {"csp_ids": [ident["csp_id"]]}, "server %d, on EC2, is pinned to its provider: a report there names no chip" % i)
    else:
        say(not pin, "server %d, on a TEE that names no chip, is pinned at its measurement alone" % i)
degraded = R + "/degraded.txt"
if os.path.exists(degraded) and any(l.split()[2:] == ["memory"] for l in open(degraded)):
    rule = fleet.get("rule") or {}
    least = (rule.get("resources") or {}).get("min_memory_bytes") or 0
    say(rule == {"resources": {"min_memory_bytes": least}} and least > 0,
        "the rule is the product's default but for the memory a server must have free, %d bytes, which the run takes from a candidate: %s" % (least, rule))
else:
    say(fleet.get("rule") is None, "the rule is the product's default, as the stage's page names it: the policy says none of its own")
custodians = (body.get("custody") or {}).get("custodians") or []
say(len(custodians) == 3, "three custodians: %d" % len(custodians))
say(all((c.get("endpoint") or "").startswith("https://") for c in custodians), "every custodian answers its word over TLS")
sys.exit(1 if fails else 0)
PY

# Each log is in the record as its machine kept it. It is replayed here by
# the repository's second reader, which has nothing of the product in it
# (tools/auditor), and the events listed beside it are held to it.
echo "== the custodians' logs"
python3 -B - "$R" "$ROOT" <<'PY' || FAILED=1
import base64, glob, json, os, sys
R, ROOT = sys.argv[1], sys.argv[2]
sys.path.insert(0, ROOT + "/tools/auditor")
import verify_audit
fails = 0
def say(ok, what):
    global fails
    fails += not ok
    print(("ok   " if ok else "FAIL ") + what)
def event(kept):
    return {"event_id": kept["event_id"], "kind": kept["kind"], "occurred_at": kept["occurred_at"], "payload": json.loads(base64.b64decode(kept["payload"]))}
for d in sorted(glob.glob(R + "/custodian-*") + glob.glob(R + "/reserve-*")):
    who, db, pem = os.path.basename(d), d + "/xcc-audit.db", d + "/audit-public-key.pem"
    try:
        printed, own = json.load(open(d + "/identity.json")), json.load(open(d + "/audit-verify.json"))
        log = verify_audit.verify(db, pem, printed["audit_kid"])
        wrong = list(log["errors"])
        if open(pem).read() != printed["audit_public_key_pem"]:
            wrong.append("the key beside it is not the one its machine printed")
        say(log["ok"] and not wrong, "%s's log is whole under its own key: %d events%s" % (who, log["events"], "".join("; " + e for e in wrong)))
        say(own.get("ok") is True and (own.get("event_count"), own.get("tip")) == (log["events"], log["tip"]), "%s's own machine read it so too" % who)
        kept = [event(json.loads(raw)) for _, raw in verify_audit.Bolt(open(db, "rb").read()).bucket(b"audit_events") or []]
        listed = [json.loads(line) for line in open(d + "/audit-events.jsonl") if line.strip()]
        say(kept == [{k: e.get(k) for k in ("event_id", "kind", "occurred_at", "payload")} for e in listed], "the events listed beside it are the log's, one for one")
    except OSError as e:
        say(False, "%s is in the record" % os.path.relpath(e.filename or d, R))
    except Exception as e:
        say(False, "%s's log can be read: %s %s" % (who, type(e).__name__, e))
sys.exit(1 if fails else 0)
PY

# Every sentinel of the run holds its custodians' words from the start of
# the ring to the record — its lease renewed: none halts, not heard, in
# that time, but the primary the cut mode cuts off from its custodians,
# which stays cut from its step on, and the primary of the renew mode while
# its custodians are started again. After the record's step the kit stops
# the custodians to take their logs, and a sentinel that halts then halts
# as it should. A record a run left before its end has the time of its
# first failure for the record's.
echo "== the sentinels"
python3 - "$R" "$MODE" <<'PY' || FAILED=1
import glob, json, os, sys
from datetime import datetime
R, MODE = sys.argv[1], sys.argv[2]
# A record a run left before its end lacks what its end writes: what of it
# the record does not hold is said, and the part stops there.
def unread(kind, e, tb):
    if issubclass(kind, OSError) and getattr(e, "filename", None):
        print("FAIL %s is in the record" % os.path.relpath(e.filename, R))
    else:
        sys.__excepthook__(kind, e, tb)
sys.excepthook = unread
def when(stamp):
    return datetime.strptime(stamp[:19], "%Y-%m-%dT%H:%M:%S")
marks = {}
for line in open(R + "/steps.txt"):
    stamp, _, rest = line.rstrip("\n").partition(" ")
    for mark in ("5. ", "6. ", "6.2 ", "6.3 ", "7. "):
        if rest.startswith(mark):
            marks.setdefault(mark, when(stamp))
    if "FAILED" in rest:
        marks.setdefault("failed", when(stamp))
if "5. " not in marks:
    print("FAIL the ring's start is in the record's steps")
    sys.exit(1)
start = marks["5. "]
ends = [marks[k] for k in ("7. ", "failed") if k in marks]
end = min(ends) if ends else None
# The server's log: where the record has it once the run ended, or as the
# mirror held it, in a record a run left before its end.
halted = []
logs = sorted(glob.glob(R + "/server-*/acp-bootstrap.log")) or sorted(glob.glob(R + "/server-*/live/acp-bootstrap.log"))
for log in logs:
    server = [p for p in log.split(os.sep) if p.startswith("server-")][0]
    for line in open(log, errors="replace"):
        if '"the sentinel halts' not in line:
            continue
        d = json.loads(line)
        if d.get("reason") != "not_heard":
            continue
        t = when(d["time"])
        if t < start or (end is not None and t >= end):
            continue
        if MODE == "cut" and server == "server-1" and "6. " in marks and t >= marks["6. "]:
            continue
        if MODE == "renew" and server == "server-1" and "6.2 " in marks and marks["6.2 "] <= t < marks.get("6.3 ", t):
            continue
        halted.append("%s's at %s" % (server, d["time"][11:19]))
what = "no sentinel halted, not heard, while the ring ran" + {"cut": ", but the primary the mode cuts off",
                                                              "renew": ", but the primary, should its custodians be away for longer than the lease"}.get(MODE, "")
print(("ok   " + what) if not halted else ("FAIL %s: %s" % (what, ", ".join(halted))))
sys.exit(1 if halted else 0)
PY

echo "== $MODE"
case "$MODE" in
  ring)
    python3 - "$R" <<'PY' || FAILED=1
import glob, json, os, sys
R = sys.argv[1]
# A record a run left before its end lacks what its end writes: what of it
# the record does not hold is said, and the part stops there.
def unread(kind, e, tb):
    if issubclass(kind, OSError) and getattr(e, "filename", None):
        print("FAIL %s is in the record" % os.path.relpath(e.filename, R))
    else:
        sys.__excepthook__(kind, e, tb)
sys.excepthook = unread
fails = []
def say(ok, what):
    print(("ok   " if ok else "FAIL ") + what)
    if not ok:
        fails.append(what)
moves = [tuple(int(x) for x in l.split()) for l in open(R + "/moves.txt") if l.strip()]
# turn -> (server, how): its copy fell behind, or its machine's memory.
degraded = {int(t): (int(s), how) for t, s, how in (l.split() for l in open(R + "/degraded.txt") if l.strip())}
filters = {"copy": "copy", "memory": "resources"}
say([m[0] for m in moves] == [0, 1, 2], "three moves, of turns 0, 1 and 2: %s" % moves)
for (turn, frm, to), (nturn, nfrm, _) in zip(moves, moves[1:]):
    say(nfrm == to, "the move of turn %d is from the server the move of turn %d went to (%d)" % (nturn, turn, to))
for turn, frm, to in moves:
    worse, how = degraded.get(turn, (None, None))
    say(to != frm and to != worse, "the move of turn %d went from server %d to server %d: not its own primary, nor server %s, made worse by its %s" % (turn, frm, to, worse, how))
for path in sorted(glob.glob(R + "/custodian-*/report.json")):
    who = path.split("/")[-2]
    ring = json.load(open(path)).get("ring") or {}
    got = [(m["turn"], m["from"], m["to"]) for m in ring.get("moves") or []]
    say(ring.get("turn") == 3 and got == moves, "%s records the three moves as the run made them: %s" % (who, got))
    events = [json.loads(l) for l in open(os.path.dirname(path) + "/audit-events.jsonl") if l.strip()]
    for turn, frm, to in moves:
        decided = [e["payload"] for e in events if e["kind"] == "FAILOVER_DECIDED" and (e["payload"] or {}).get("turn", 0) == turn
                   and (e["payload"] or {}).get("decision") == "failover"]
        say(len(decided) >= 1, "%s decided the move of turn %d" % (who, turn))
        for d in decided:
            chosen = d.get("chosen") or {}
            worse, how = degraded.get(turn, (None, None))
            line = [s for s in chosen.get("servers") or [] if s.get("server") == worse]
            say(bool(line) and line[0].get("failed") == filters.get(how),
                "%s's decision of turn %d left server %s out by its %s: %s" % (who, turn, worse, filters.get(how), (line[0].get("why") if line else "not in its order")))
        if turn == 2:
            closed = [e["payload"] for e in events if e["kind"] == "FAILOVER_NOT_COMPLETED" and (e["payload"] or {}).get("turn", 0) == 2]
            say(any(c.get("stop_serial") == 2 for c in closed), "%s closed its decision of turn 2 under the operator's stop of serial 2" % who)
            # The alarm stands all the while, and is on the record once for
            # each thing it was declined for (ADR 0044, decision 5).
            declined = [e["payload"] for e in events if e["kind"] == "FAILOVER_DECIDED" and (e["payload"] or {}).get("turn", 0) == 2
                        and (e["payload"] or {}).get("decision") == "declined"]
            under = [d for d in declined if d.get("stop_serial") == 2]
            bound = [d for d in declined if "may be held by fleet server" in (d.get("reason") or "")]
            say(len(under) == 1 and len(bound) == 1 and len(declined) == 2,
                "%s declined the alarm of turn 2 once under the stop, and once while the closed decision bound it: %d and %d of %d" % (who, len(under), len(bound), len(declined)))
            say(decided and (decided[-1].get("chosen") or {}).get("server") == to, "%s's last decision of turn 2, after the lift, went to server %d" % (who, to))
sys.exit(1 if fails else 0)
PY
    holds "under the stop no custodian recorded the move of turn 2 for $((20 * TEMPO)) s" \
      grep -q "for $((20 * TEMPO)) s under the stop no custodian recorded the move of turn 2" "$R/steps.txt"
    ;;
  stale|split|stranger|stop|cut|lift|replace|renew)
    python3 - "$R" "$MODE" "$TEMPO" <<'PY' || FAILED=1
import base64, calendar, glob, json, os, re, sys, time
R, mode, tempo = sys.argv[1], sys.argv[2], int(sys.argv[3])
# A record a run left before its end lacks what its end writes: what of it
# the record does not hold is said, and the part stops there.
def unread(kind, e, tb):
    if issubclass(kind, OSError) and getattr(e, "filename", None):
        print("FAIL %s is in the record" % os.path.relpath(e.filename, R))
    else:
        sys.__excepthook__(kind, e, tb)
sys.excepthook = unread
fails = []
def say(ok, what):
    print(("ok   " if ok else "FAIL ") + what)
    if not ok:
        fails.append(what)
def lines(path):
    try:
        return [l for l in open(path).read().splitlines() if l.strip()]
    except OSError:
        return []
def log(machine, daemon):
    out = []
    for raw in lines("%s/%s/%s.log" % (R, machine, daemon)):
        try:
            line = json.loads(raw)
        except ValueError:
            continue
        if isinstance(line, dict):
            out.append(line)
    return out
def said(machine, daemon, msg, **fields):
    return any(l.get("msg") == msg and all(str(l.get(k)) == str(v) for k, v in fields.items()) for l in log(machine, daemon))
def events(machine):
    return [json.loads(l) for l in lines("%s/%s/audit-events.jsonl" % (R, machine))]
def decisions(machine, turn=0, decision="failover"):
    # A trigger under the operator's stop is on the record too, as declined.
    return [e["payload"] for e in events(machine) if e["kind"] == "FAILOVER_DECIDED" and (e["payload"] or {}).get("turn", 0) == turn
            and (e["payload"] or {}).get("decision") == decision]
def stamp(s):
    # A time as the programs write it (RFC 3339: its fraction of any length,
    # Z or an offset — a dry run's daemons write the workstation's own).
    m = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?(Z|[+-]\d\d:\d\d)$", s.strip())
    if not m:
        raise ValueError("no time: %r" % s)
    at = calendar.timegm(time.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S")) + float(m.group(2) or 0)
    if m.group(3) != "Z":
        at -= (1 if m.group(3)[0] == "+" else -1) * (int(m.group(3)[1:3]) * 3600 + int(m.group(3)[4:6]) * 60)
    return at
def why(reason):
    # Of a refusal, the words that say what turned it away, and some before.
    for w in ("failed to verify certificate", "attestation_denied", "pins"):
        i = reason.find(w)
        if i >= 0:
            return "…" + reason[max(0, i - 80): i + 100]
    return reason[:180]
the_set = open(R + "/set.txt").read().split()
moves = [tuple(int(x) for x in l.split()) for l in lines(R + "/moves.txt")]
steps = open(R + "/steps.txt").read()
moved = mode not in ("stop", "lift")
if moved:
    say(len(moves) == 1 and moves[0][:2] == (0, 1), "one move, of turn 0, from server 1: %s" % moves)
    to = moves[0][2] if moves else None
    for m in the_set:
        ring = json.load(open("%s/%s/report.json" % (R, m))).get("ring") or {}
        got = [(x["turn"], x["from"], x["to"]) for x in ring.get("moves") or []]
        say(got[:1] == moves[:1], "%s records the move as the run made it: %s" % (m, got))
else:
    say(not moves, "nothing moved")
    for m in the_set:
        say(not decisions(m), "%s decided no move" % m)
        # A custodian reports once it has done something to report.
        path = "%s/%s/report.json" % (R, m)
        if os.path.exists(path):
            ring = json.load(open(path)).get("ring") or {}
            say(ring.get("turn") == 0, "%s reports the ring in turn 0" % m)
        else:
            say(True, "%s reported nothing: it did nothing to report" % m)
if mode == "stale":
    degraded = [l.split() for l in lines(R + "/degraded.txt")]
    say(degraded == [["0", "2", "copy"]], "the first server of the list after the primary, server 2, fell behind by its copy: %s" % degraded)
    say(to != 2, "the move did not go to server 2")
    for m in the_set:
        for d in decisions(m):
            line = [x for x in (d.get("chosen") or {}).get("servers") or [] if x.get("server") == 2]
            say(bool(line) and line[0].get("failed") == "copy", "%s's decision left server 2 out by its copy: %s" % (m, line[0].get("why") if line else "not in its order"))
if mode == "split":
    say(to == 2, "the key came together on server 2")
    c1 = events("custodian-1")
    closed = [e["payload"] for e in c1 if e["kind"] == "FAILOVER_NOT_COMPLETED" and (e["payload"] or {}).get("gave_up")]
    say(len(closed) == 1 and closed[0]["gave_up"].get("server") == 3, "custodian 1 closed its first decision on server 3's statement that it gave its share up")
    ds = decisions("custodian-1")
    say(len(ds) == 2 and ds[0].get("server") == 3 and ds[1].get("server") == 2, "custodian 1 decided for server 3, then anew for server 2: %s" % [d.get("server") for d in ds])
    say(said("server-2", "acp-bootstrap", "genome restored"), "server 2 restored the genome")
    say(not said("server-3", "acp-bootstrap", "genome restored"), "server 3, which gave its one share up, restored nothing")
if mode == "stranger":
    victim, stranger = (int(x) for x in open(R + "/stranger.txt").read().split())
    started = log("foreign", "acp-bootstrap")
    if os.path.exists(R + "/layout.txt"):
        # On machines a server's home is sealed to its chip.
        say(any("this host does not open it" in json.dumps(l) for l in started),
            "another chip given server %d's home did not start as it: what is sealed to server %d's chip does not open on another" % (victim, victim))
    else:
        say(any("this machine is not fleet server %d as policy serial 1 pins it" % victim in json.dumps(l) for l in started),
            "another chip given server %d's home refused to start as it: the policy pins server %d to its own chip" % (victim, victim))
    say(to != victim, "the move did not go to server %d's address, where server %d's machine answered" % (victim, stranger))
    # What answered at the victim's address is turned away for what it is,
    # once it answers there: by its certificate, which names its own address
    # (on machines); by its own refusal of a question to another server, or
    # by the chip the policy pins (on a workstation, every address
    # 127.0.0.1). A refusal before, with no one there, proves nothing.
    there = [l for l in steps.splitlines() if "server %d's machine to answer at server %d's address" % (stranger, victim) in l]
    answered = stamp(there[0].split()[0]) if there else None
    for m in the_set:
        turned = [l.get("reason") or "" for l in log(m, "sagvd") if answered is not None and l.get("msg") == "a fleet server gave this custodian no statement it takes"
                  and str(l.get("server")) == str(victim) and stamp(l.get("time", "")) >= answered
                  and any(w in (l.get("reason") or "") for w in ("failed to verify certificate", "attestation_denied", "pins"))]
        say(bool(turned), "%s turned away what answered at server %d's address once server %d's machine answered there: %s"
            % (m, victim, stranger, why(turned[0]) if turned else "nothing after %s" % (there[0].split()[0] if there else "it answered")))
if mode == "stop":
    window = 60 * tempo
    say("under the operator's stop, with the primary destroyed, no custodian decided anything for %d s" % window in steps,
        "the primary destroyed under the stop: for %d s nothing moved" % window)
    for m in the_set:
        declined = decisions(m, decision="declined")
        say(any("stop list serial 2 is in force" in (d.get("reason") or "") for d in declined), "%s recorded the alarm as not acted on, under the stop of serial 2" % m)
    say(said("server-1", "acp-bootstrap", "the model stops: each process is asked, and killed after the grace"), "server 1's hand stopped the model under the stop")
if mode == "lift":
    say(said("server-1", "acp-bootstrap", "the model stops: each process is asked, and killed after the grace"), "server 1's hand stopped the model under the stop")
    say(said("server-1", "acp-bootstrap", "the model starts again: the sentinel goes on, and holds the custodians' words"), "at the lift server 1's hand started the model again")
if mode == "cut":
    halted = stamp(open(R + "/cut-halted-at.txt").read().strip())
    say(to != 1, "the move went from server 1, cut off, to server %s" % to)
    for m in the_set:
        ds = decisions(m)
        say(bool(ds) and all(stamp(d["decided_at"]) > halted for d in ds), "%s decided only after server 1's sentinel halted, not heard" % m)
if mode == "renew":
    # The operator's next policy: the same machines and the same rule, and
    # the ring where it was.
    before, after = (json.load(open("%s/operator/%s.json" % (R, f))) for f in ("policy", "policy-2"))
    verified = open(R + "/operator/policy-2-verify.txt").read()
    say(after["serial"] == 2 and "stands" in verified and "goes on in turn 0, on server 1" in verified,
        "the policy of serial 2 stands, and goes on with the ring in turn 0, on server 1 (failover verify)")
    say(after["fleet"]["servers"] == before["fleet"]["servers"] and after["custody"] == before["custody"] and after["fleet"].get("rule") == before["fleet"].get("rule"),
        "it names the same servers and custodians, and the same rule")
    goes_on = after["fleet"].get("goes_on") or {}
    asked = [stamp(l.split()[0]) for l in steps.splitlines() if l.split(" ", 1)[1].startswith("6.2 ")][0]
    lost = [stamp(l.split()[0]) for l in steps.splitlines() if "server-1 destroyed" in l][0]
    # Each machine by its own word: its policy, and since when.
    since = {}
    for s in range(1, 6):
        ready = [stamp(l["time"]) for l in log("server-%d" % s, "acp-bootstrap") if l.get("msg") == "acp-bootstrap ready: a server of a fleet" and "failover policy serial 2" in l.get("custody", "")]
        since["server-%d" % s] = ready[0] if ready else None
    for m in the_set:
        words = [stamp(l["time"]) for l in log(m, "sagvd") if l.get("msg") == "this custodian's word" and l.get("policy_serial") == 2]
        since[m] = words[0] if words else None
    say(None not in since.values() and asked - 5 <= min(since.values()) and max(since.values()) < lost,
        "every machine went over to it before the primary was lost, each %s s after the first began" % ", ".join("%.0f" % (at - asked) for at in sorted(x for x in since.values() if x is not None)))
    for m in the_set:
        inforce = {e["payload"]["policy_serial"]: base64.b64decode(e["payload"]["policy_sha256"]).hex() for e in events(m) if e["kind"] == "POLICY_IN_FORCE"}
        say(sorted(inforce) == [1, 2] and goes_on == {"policy_serial": 1, "policy_sha256": inforce[1], "turn": 0},
            "%s has the two in force on its log, one after the other, and the first is the one the ring began under, as the second names it" % m)
        ds = decisions(m)
        say(bool(ds) and all(d["policy_serial"] == 2 and stamp(d["decided_at"]) > lost for d in ds) and not decisions(m, decision="declined"),
            "%s decided nothing until the primary was lost, then under the policy of serial 2" % m)
    # The model stood while its server was started again, and no longer. A
    # service manager asks the model's processes with the daemon: those may
    # have ended when the hand comes to ask, and it says only that the model
    # stops.
    hand = [(l["msg"], stamp(l["time"])) for l in log("server-1", "acp-bootstrap")]
    starts = [at for msg, at in hand if msg.startswith("the model starts: the sentinel holds")]
    stops = [at for msg, at in hand if msg.startswith("the model stops") and starts and at > starts[0]]
    say(len(starts) == 2 and bool(stops) and stops[0] < starts[1], "the model stood once, for %.1f s, while server 1 was started again" % (starts[1] - stops[0] if len(starts) == 2 and stops else -1))
    # One line of generations, in one outbox, across the two policies.
    outbox = glob.glob(R + "/server-1/chains/*-p1-t0")
    records = sorted((json.load(open(p)) for d in outbox for p in glob.glob(d + "/gen-*.seal.json")), key=lambda x: x["generation"])
    line = [(x["generation"], x["custody"]["policy_serial"]) for x in records]
    follow = all(b["generation"] == a["generation"] + 1 and b.get("parent_bundle_sha256") == a["bundle_sha256"] for a, b in zip(records, records[1:]))
    say(len(outbox) == 1 and follow and [s for _, s in line] == sorted(s for _, s in line) and {s for _, s in line} == {1, 2},
        "server 1 sealed turn 0 on in one line, each generation of the one before: %d under serial 1, then %d under serial 2" % (sum(s == 1 for _, s in line), sum(s == 2 for _, s in line)))
    # What a custodian took under the policy before it spends under this one.
    for m in the_set:
        held = {e["payload"]["key_id"]: e["payload"]["policy_serial"] for e in events(m) if e["kind"] == "KEY_SHARE_HELD"}
        spent = [k for e in events(m) if e["kind"] == "KEY_SHARE_DESTROYED" and e["payload"]["policy_serial"] == 2 for k in e["payload"]["key_ids"]]
        old = [k for k in spent if held.get(k) == 1]
        say(bool(old), "%s destroyed under it, by the count, %d of the keys it took under the policy before" % (m, len(old)))
if mode == "replace":
    say(the_set == ["custodian-1", "custodian-2", "reserve-1"], "the set the replacement left: custodians 1 and 2, the machine of the reserve in place 3: %s" % the_set)
    say(said("reserve-1", "sagvd", "this custodian's share released to the standby", turn=0), "the machine of the reserve released its share of the move")
sys.exit(1 if fails else 0)
PY
    ;;
  *) bad "no check for the mode $MODE" ;;
esac

echo "== the operator's screen"
python3 "$KIT/screen.py" check "$R" || FAILED=1

if [ "$FAILED" = 0 ]; then echo "CHECK: PASS"; else echo "CHECK: FAIL"; fi
exit "$FAILED"
