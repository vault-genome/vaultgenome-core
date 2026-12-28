#!/usr/bin/env python3
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The operator at their console (vgconsole, ADR 0046), in its page's place:
once a second it asks the console what to draw, and a press of the button has
the console sign the stop of everything, or its lift.

The console runs on the operator's computer and answers there alone. HOME is
its directory: running.url in it is the page's address, with the page's token.

  screen.py watch HOME RECORD
      RECORD gets a line whenever the console says something new of the
      fleet, and once a minute: when it was asked, how many times it has
      answered, and the whole of what it said. It ends with the run that
      started it.
  screen.py press HOME RECORD stop|resume
      The button. RECORD gets a line: when it was pressed, and when the
      console had signed the list.
  screen.py says RECORD STATE [SERVER]
      Whether that is what the console said last: the fleet in that state,
      and the model on that server.
  screen.py lists HOME OUT
      Every stop list signed at the console, as it was signed, in
      OUT/stop-<serial>.json.
  screen.py check RECORD
      Holds what the console said in the record of a run to what the run's
      machines and the custodians' logs say was so. Each line says ok or
      FAIL, and why; it exits 1 when one does not hold.
"""
import base64
import calendar
import hashlib
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

# The console is on this computer: no proxy of its owner's is asked.
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def ask(home, path, body=None):
    """What the console answers its page; what it refuses, in its words."""
    with open(os.path.join(home, "running.url")) as f:
        base, _, token = f.read().strip().partition("/#t=")
    request = urllib.request.Request(base + path, None if body is None else json.dumps(body).encode(), {"X-VG-Token": token})
    try:
        with OPENER.open(request, timeout=10) as answer:
            return json.load(answer)
    except urllib.error.HTTPError as e:
        raise OSError(json.load(e).get("error", str(e))) from e


def write(record, line):
    """One line, whole: the watch and a press write to one record."""
    out = os.open(record, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)
    os.write(out, (json.dumps(line) + "\n").encode())
    os.close(out)


def news(fleet):
    """What the console says but for what it counts anew at every look."""
    still = {k: v for k, v in fleet.items() if k not in ("elapsed", "wait")}
    still["servers"] = [(s["n"], s.get("failed")) for s in fleet.get("servers") or []]
    return still


def watch(home, record):
    run, answered, last, written = os.getppid(), 0, None, 0.0
    while os.getppid() == run:
        at = now()
        try:
            fleet = ask(home, "/api/fleet")
            answered += 1
            said, line = news(fleet), {"at": at, "answered": answered, "fleet": fleet}
        except (OSError, ValueError) as e:
            said = str(e)
            line = {"at": at, "answered": answered, "error": said}
        if said != last or time.monotonic() - written >= 60:
            write(record, line)
            last, written = said, time.monotonic()
        time.sleep(1)


def press(home, record, word):
    at = now()
    try:
        ask(home, "/api/fleet/stop", {"stop": {"stop": True, "resume": False}[word]})
    except (OSError, ValueError) as e:
        sys.exit("the console did not take it: %s" % e)
    write(record, {"pressed": word, "at": at, "signed": now()})


def says(record, state, server=None):
    last = None
    try:
        with open(record) as f:
            for raw in f:
                try:
                    last = json.loads(raw).get("fleet") or last
                except ValueError:
                    pass  # a line on its way
    except FileNotFoundError:
        return False  # nothing said yet
    return last is not None and last.get("state") == state and server in (None, str(last.get("primary")))


def lists(home, out):
    """The lists as the console keeps them: their bytes, which each custodian
    has the digest of on its log."""
    try:
        with open(os.path.join(home, "fleet-stops.json")) as f:
            signed = json.load(f).get("signed") or []
    except FileNotFoundError:
        return  # none was signed
    for raw in map(base64.b64decode, signed):
        with open(os.path.join(out, "stop-%d.json" % json.loads(raw)["serial"]), "wb") as f:
            f.write(raw)


# --- the check --------------------------------------------------------------

# What the button is pressed for in a mode, in its order.
PRESSED = {"ring": ["stop", "resume"], "lift": ["stop", "resume"], "stop": ["stop"]}
# The filter that leaves a candidate out, by what a mode made worse of it.
FILTERS = {"copy": "copy", "memory": "resources"}
# A press as each custodian records it.
ACTIONS = {"stop": "stop_set", "resume": "stop_lifted"}
# The clocks of two machines of a run, in seconds: how far apart at most.
CLOCKS = 1.0


def stamp(s):
    """A time as the programs write it (RFC 3339: its fraction of any length,
    Z or an offset), in seconds of Unix time."""
    m = re.match(r"(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(\.\d+)?(Z|[+-]\d\d:\d\d)$", s.strip())
    if not m:
        raise ValueError("no time: %r" % s)
    at = calendar.timegm(time.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S")) + float(m.group(2) or 0)
    if m.group(3) != "Z":
        at -= (1 if m.group(3)[0] == "+" else -1) * (int(m.group(3)[1:3]) * 3600 + int(m.group(3)[4:6]) * 60)
    return at


class Run:
    """The record of a run, as the check reads it."""

    def __init__(self, record):
        self.record, self.failed = record, False
        self.mode, self.set = self.text("mode.txt").strip(), self.text("set.txt").split()
        self.moves = [tuple(int(x) for x in l.split()) for l in self.text("moves.txt", none="").splitlines()]
        policy = json.loads(self.text("operator/policy.json"))
        self.policy = policy.get("policy", policy)
        self.needed = self.policy["custody"]["threshold"]
        self.events = {m: list(self.lines(m + "/audit-events.jsonl")) for m in self.set}
        self.looks, self.presses = [], []
        for line in self.lines("operator/screen.jsonl"):
            line["at"] = stamp(line["at"])
            (self.presses if "pressed" in line else self.looks).append(line)
        # The console is left five seconds after the run's last step
        # (close_console), and a step has its second.
        self.end = 6 + next(stamp(l.split()[0]) for l in self.text("steps.txt").splitlines() if l.split()[1:2] == ["7."])

    def text(self, name, none=None):
        path = os.path.join(self.record, name)
        if none is not None and not os.path.exists(path):
            return none
        with open(path) as f:
            return f.read()

    def lines(self, name):
        """The JSON lines of a file: a daemon's log may hold others."""
        for raw in self.text(name).splitlines():
            try:
                line = json.loads(raw)
            except ValueError:
                continue
            if isinstance(line, dict):
                yield line

    def say(self, ok, what):
        print(("ok   " if ok else "FAIL ") + what)
        self.failed = self.failed or not ok

    def said(self, since=0.0, until=float("inf")):
        """What the console said of the fleet in that time, each with when."""
        return [(l["at"], l["fleet"]) for l in self.looks if "fleet" in l and since <= l["at"] < until]

    def logged(self, machine, daemon, message, since=0.0, **fields):
        """When the daemon first said the message, from then on."""
        for l in self.lines("%s/%s.log" % (machine, daemon)):
            if l.get("msg") == message and all(l.get(k) == v for k, v in fields.items()) and stamp(l["time"]) >= since - CLOCKS:
                return stamp(l["time"])
        return None

    def on_record(self, machine, kind, turn=None):
        """What the custodian's log holds of that kind, and of that turn."""
        return [e["payload"] for e in self.events[machine] if e["kind"] == kind and (turn is None or e["payload"].get("turn", 0) == turn)]

    def decided(self, machine, turn):
        return [d for d in self.on_record(machine, "FAILOVER_DECIDED", turn) if d["decision"] == "failover"]

    def as_many(self, times):
        """When as many custodians as give a key back had done a thing, by the
        time each did it; None while none did."""
        return sorted(times)[min(len(times), self.needed) - 1] if times else None

    def steps(self, turn):
        """The steps of the move of that turn by the custodians' logs, as the
        console has them: what each did under the decision the move was made
        by, and what the server it went to said."""
        did = {step: [] for step in ("said", "chosen", "released", "restored", "running")}
        for m in self.set:
            for went in self.on_record(m, "CHAIN_CONTINUED", turn):
                did["running"].append(stamp(went["sealed_at"]))
                own = [d for d in self.decided(m, turn) if d["decision_id"] == went.get("decision_id")]
                if not own:
                    continue  # it followed the others
                did["said"].append(stamp(own[0]["trigger_at"]))
                did["chosen"].append(stamp(own[0]["decided_at"]))
                for step, kind, at in (("released", "KEY_RELEASE_AUTHORIZED", "authorized_at"), ("restored", "CROSS_CLOUD_RESTORE_COMPLETED", "restored_at")):
                    of = [stamp(e[at]) for e in self.on_record(m, kind) if e["decision_id"] == own[0]["decision_id"]]
                    if of:
                        did[step].append(of[0] if step == "released" else of[-1])
        return {step: (max(at) if step in ("said", "running") else self.as_many(at)) if at else None for step, at in did.items()}

    def rounds(self, turn):
        """When as many custodians as give a key back had decided the move of
        that turn: the first time, and each time anew. One that comes over to
        the server the others chose decides nothing anew: it waits for nothing."""
        by = [[stamp(d["decided_at"]) for d in self.decided(m, turn) if not d.get("moved_from")] for m in self.set]
        return [self.as_many([d[i] for d in by if len(d) > i]) for i in range(max(map(len, by)))]


def name(server):
    return "server %d" % server


def check(record):
    try:
        r = Run(record)
        for part in (check_watch, check_moves, check_waits, check_worse, check_presses, check_renewed, check_end):
            part(r)
    except FileNotFoundError as e:
        # A record a run left before its end lacks what its end writes: what
        # of it the record does not hold is said, and the check stops there.
        print("FAIL %s is in the record" % os.path.relpath(e.filename, record))
        return False
    return not r.failed


def check_watch(r):
    """The console answered all the while."""
    times = [l["at"] for l in r.looks] + [r.end]
    pause = max((b - a for a, b in zip(times, times[1:])), default=float("inf"))
    wrong = [l["error"] for l in r.looks if "error" in l and l["answered"]]
    r.say(bool(r.looks) and not wrong and pause <= 75,
          "the console answered from the start of the ring to the record: %d looks in %.0f s, a line at least every %.0f s%s"
          % (r.looks[-1]["answered"] if r.looks else 0, r.end - times[0], pause, ", but: " + wrong[0] if wrong else ""))


def check_moves(r):
    """It named the server the model was on, and told each move as it was."""
    on = []
    for _, f in r.said():
        if f["state"] == "running" and on[-1:] != [f["primary"]]:
            on.append(f["primary"])
    r.say(on == [1] + [to for _, _, to in r.moves], "it had the model running on %s, as the run's moves went" % ", then ".join(map(name, on)))
    for turn, frm, to in r.moves:
        told = [(at, f["last"]) for at, f in r.said() if f["state"] == "running" and f["primary"] == to and (f.get("last") or {}).get("from") == frm]
        did = r.steps(turn)
        if not told or None in did.values():
            r.say(False, "it told the move of turn %d, from server %d to server %d, with the time of every step; the custodians' logs have %s" % (turn, frm, to, did))
            continue
        # The last time it told the move every custodian had recorded it.
        last = told[-1][1]
        apart = {step: last[step] - at for step, at in did.items()}
        order = [last[step] for step in ("said", "chosen", "released", "restored", "running")]
        r.say(last["to"] == to and all(abs(d) < 0.002 for d in apart.values()) and all(a <= b + CLOCKS for a, b in zip(order, order[1:])),
              "it told the move of turn %d, from server %d to server %d, each step at the time the custodians' logs give it: decided %.1f s after the primary's last word, the key released %.1f s after that, "
              "the model restored after %.1f s and going on after %.1f s; it said so %.1f s later%s"
              % (turn, frm, to, order[1] - order[0], order[2] - order[1], order[3] - order[1], order[4] - order[1], told[0][0] - order[4],
                 "" if all(abs(d) < 0.002 for d in apart.values()) else "; apart by %s" % apart))


def check_waits(r):
    """It counted down to each decision."""
    if r.mode == "split":
        return  # its custodians are held still in turns, and none counts on
    timeout, life = r.policy["triggers"]["heartbeat_timeout_seconds"], r.policy["custody"].get("decision_seconds") or 900
    for turn, _, _ in r.moves:
        before = r.said()[0][0]
        for again, at in enumerate(r.rounds(turn)):
            waits = [(t, f) for t, f in r.said(before, at) if f["state"] == "silent" and f["wait"] > 0]
            before = at
            what = "it counted down to the move of turn %d%s" % (turn, ", decided anew once the decision the stop closed had run out its life" if again else "")
            if not waits:
                r.say(False, what + ": it said of no wait")
                continue
            t, f = waits[-1]
            late = at - (t + f["wait"])
            r.say(-CLOCKS <= late <= 15 and f["bound"] == bool(again) and f["limit"] == (life if again else timeout),
                  "%s: %.0f s of %.0f s left when it last said so, and decided %.1f s after the count's end" % (what, f["wait"], f["limit"], late))


def check_worse(r):
    """It named why the candidate a mode made worse was not ready."""
    for turn, server, how in (l.split() for l in r.text("degraded.txt", none="").splitlines()):
        before = r.said(until=r.rounds(int(turn))[0])[-1][1]
        s = next(s for s in before["servers"] if s["n"] == int(server))
        r.say(s["score"] == 0 and s.get("failed") == FILTERS[how], "it had server %s not ready before the move of turn %s, by its %s: %d points, %s" % (server, turn, how, s["score"], s.get("failed")))


def check_presses(r):
    """Its button is the operator's stop."""
    r.say([p["pressed"] for p in r.presses] == PRESSED.get(r.mode, []), "the operator pressed %s" % (" and then ".join(p["pressed"] for p in r.presses) or "nothing"))
    signed = sorted(f for f in os.listdir(os.path.join(r.record, "operator")) if re.match(r"stop-\d+\.json$", f))
    r.say(signed == ["stop-%d.json" % (i + 1) for i in range(len(r.presses) + 1)], "the operator's lists are the first and one for each press: %s" % ", ".join(signed))
    for i, press in enumerate(r.presses):
        serial, stop, since = i + 2, press["pressed"] == "stop", press["at"]
        with open(os.path.join(r.record, "operator", "stop-%d.json" % serial), "rb") as f:
            raw = f.read()
        signed, sha256 = json.loads(raw), hashlib.sha256(raw).hexdigest()
        r.say(signed["serial"] == serial and signed["stop_all"] == stop, "the list of serial %d %s everything" % (serial, "stops" if stop else "lets go of"))
        took = []
        for m in r.set:
            done = [a for a in r.on_record(m, "CONSOLE_ACTION") if a.get("serial") == serial]
            r.say(len(done) == 1 and done[0]["action"] == ACTIONS[press["pressed"]] and done[0]["person"] == signed["signing_key_id"] and done[0]["list_sha256"] == sha256,
                  "%s has the press on its log once: %s" % (m, ", ".join("%s by %s, list %s…" % (a["action"], a["person"], a["list_sha256"][:12]) for a in done) or "nothing"))
            took.append(r.logged(m, "sagvd", "sagvd console: the stop list changed", since, serial=serial))
        reached = "the %s was at the custodians %s s after the press" % (press["pressed"], ", ".join("?" if t is None else "%.1f" % (t - since) for t in took))
        until = next((p["at"] for p in r.presses[i + 1 :]), r.end)
        after = r.said(stamp(press["signed"]), until)
        (check_stopped if stop else check_resumed)(r, reached, since, after)


def check_stopped(r, reached, since, after):
    """It said stopped once that was so, and nothing else until the lift."""
    first = next((t for t, f in after if f["state"] == "stopped"), None)
    if r.mode == "ring":
        # The primary was lost before the stop: the model stands once no move
        # to another server is under way.
        closed = [stamp(c["closed_at"]) for m in r.set for c in r.on_record(m, "FAILOVER_NOT_COMPLETED") if c.get("stop_serial") == 2]
        stood, how = r.as_many(closed), "the custodians had closed the move"
    else:
        stood = r.logged("server-1", "acp-bootstrap", "the sentinel halts: the model stops; the state is sealed once it settles, and nothing after", since, reason="operator")
        how = "server 1's sentinel had halted"
    if first is None or stood is None:
        r.say(False, "%s; it said that everything is stopped, once %s" % (reached, how))
        return
    said = {f["state"] for t, f in after if t < first}, {f["state"] for t, f in after if t >= first}
    r.say(first >= stood - CLOCKS and said[0] <= {"stopping"} and said[1] == {"stopped"},
          "%s; %s after %.1f s; it said stopping, and after %.1f s stopped, and nothing else until %s" % (reached, how, stood - since, first - since, "the lift" if len(r.presses) > 1 else "the end"))


def check_resumed(r, reached, since, after):
    """It said running again once that was so."""
    running = next((t for t, f in after if f["state"] == "running"), None)
    if r.mode == "ring":
        r.say(running is not None and not any(f["state"] == "stopped" for _, f in after), "%s; it said no more that everything is stopped" % reached)
        return
    again = r.logged("server-1", "acp-bootstrap", "the model starts again: the sentinel goes on, and holds the custodians' words", since)
    if running is None or again is None:
        r.say(False, "%s; server 1's model started again, and it said so" % reached)
        return
    said = {f["state"] for t, f in after if t < running}, {f["state"] for t, f in after if t >= running}
    r.say(said[0] <= {"resuming"} and said[1] == {"running"},
          "%s; server 1's model started again after %.1f s; it said resuming, and after %.1f s running, and nothing else to the end" % (reached, again - since, running - since))


def check_renewed(r):
    """A pass is of one policy: once too few of the custodians go by it, the
    console says so, and nothing else of the fleet, until the operator opens
    the pass of the next one."""
    if r.mode != "renew":
        return
    looks = r.said()
    at = next((i for i, (_, f) in enumerate(looks) if f["policy"] == 2), len(looks))
    old, new = looks[:at], looks[at:]
    changed = next((i for i, (_, f) in enumerate(old) if f["state"] == "other_policy"), len(old))
    r.say({f["policy"] for _, f in old} == {1} and {f["policy"] for _, f in new} == {2} and changed < len(old),
          "with the pass of serial 1 it said, once the custodians had gone over, that they go by another policy: %.0f s before the pass of serial 2 was opened"
          % (new[0][0] - old[changed][0] if new and changed < len(old) else -1))
    running = next((i for i, (_, f) in enumerate(new) if f["state"] == "running"), len(new))
    r.say({f["state"] for _, f in new[:running]} <= {"asking"} and running < len(new) and new[running][1]["primary"] == 1,
          "with the pass of serial 2 it had the model running on server 1 after %.1f s" % (new[running][0] - new[0][0] if running < len(new) else -1))


def check_end(r):
    """What it said last is how the run left the ring."""
    f = r.said()[-1][1]
    primary = r.moves[-1][2] if r.moves else 1
    state = "stopped" if r.mode == "stop" else "running"
    r.say((f["state"], f["primary"]) == (state, primary), "its last word is that the model on server %d is %s" % (f["primary"], f["state"]))
    if r.mode != "replace":
        return
    first = r.said()[0][1]
    stands = [{c["n"]: (c.get("cloud"), c["place"]) for c in fleet["custodians"]} for fleet in (first, f)]
    r.say([(c["n"], c["state"]) for c in f["custodians"]] == [(1, "answers"), (2, "answers"), (3, "answers"), (0, "replaced")]
          and stands[1] == {1: stands[0][1], 2: stands[0][2], 3: stands[0][0], 0: stands[0][3]},
          "it has the machine of the reserve in place 3, and the one that held it replaced: %s" % [(c["n"], c["place"], c["state"]) for c in f["custodians"]])


if __name__ == "__main__":
    command, args = sys.argv[1] if len(sys.argv) > 1 else "", sys.argv[2:]
    if command == "watch" and len(args) == 2:
        watch(*args)
    elif command == "press" and len(args) == 3 and args[2] in ("stop", "resume"):
        press(*args)
    elif command == "says" and len(args) in (2, 3):
        sys.exit(0 if says(*args) else 1)
    elif command == "lists" and len(args) == 2:
        lists(*args)
    elif command == "check" and len(args) == 1:
        sys.exit(0 if check(*args) else 1)
    else:
        sys.exit(__doc__)
