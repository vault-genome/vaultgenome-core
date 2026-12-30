# shellcheck shell=bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# What the judges of the kits share. A judge is a kit's check.sh: it reads the
# record of a run and says whether the run has shown what the kit is for.
#
#   check.sh <record>
#
# It writes nothing and needs no machine, so a record brought back earlier can
# be held to it again. Each thing it asks gets one line, "ok" or "FAIL"; the
# last line is the verdict. It ends with 0 (PASS), 1 (FAIL) or 2 (no record
# there). A file that is missing or empty fails whatever is asked of it.
set -uo pipefail

[ $# = 1 ] || { echo "usage: check.sh <record>"; exit 2; }
RECORD="$1"
{ [ -d "$RECORD" ] && CDPATH='' cd -- "$RECORD"; } || { echo "no record at $RECORD"; exit 2; }
ASKED=0; FAILED=0; WHERE=""

# ask <what the run has to have shown> <check> [its arguments]
ask() {
  local what="$1"; shift
  ASKED=$((ASKED + 1)); WHERE=""
  if "$@"; then
    printf 'ok    %s\n' "$what"
  else
    printf 'FAIL  %s%s\n' "$what" "${WHERE:+ ($WHERE)}"; FAILED=$((FAILED + 1))
  fi
}

# verdict <what the run has shown>: the last line, and the exit code
verdict() {
  if [ "$ASKED" -gt 0 ] && [ "$FAILED" = 0 ]; then echo "PASS: $1 ($RECORD)"; exit 0; fi
  echo "FAIL: $FAILED of the $ASKED things asked are not shown ($RECORD)"; exit 1
}

# The checks. Each leaves in WHERE the file to look at.

# there <file>...: each is in the record and holds something
there() {
  local f
  for f; do
    [ -e "$f" ] || { WHERE="no $f"; return 1; }
    [ -s "$f" ] || { WHERE="$f is empty"; return 1; }
  done
  if [ $# -le 3 ]; then WHERE="see $*"; else WHERE="see $1 and $(($# - 1)) more"; fi
}
# says <file> <extended regular expression>: a line of the file matches
says() { there "$1" && grep -Eq -- "$2" "$1"; }
# never <file> <extended regular expression>: no line of the file matches
never() { there "$1" && ! grep -Eq -- "$2" "$1"; }
# lines <number> <file> <extended regular expression>: that many of its lines match
lines() { there "$2" && [ "$(grep -Ec -- "$3" "$2")" = "$1" ]; }
# value <file> <name>: what its line "<name>=…" or "<name> …" says, and nothing where it has no such line
value() { sed -n "s/^$2[= ]//p" "$1" 2>/dev/null; }
# holds <Python expression> <file>...: the expression is true of the files, which
# stand in it as a, b, c ... in their order, and together as every. A .json is the
# document, a .jsonl the list of its lines, a .csv that of its rows; any other, text.
holds() { local expression="$1"; shift; there "$@" && python3 -I -c "$READER" "$expression" "$@" 2>/dev/null; }

read -r -d '' READER <<'PY' || true
import base64, csv, hashlib, json, re, string, sys

def read(path):
    with open(path, encoding="utf-8") as f:
        if path.endswith(".jsonl"):
            return [json.loads(line) for line in f if line.strip()]
        if path.endswith(".csv"):
            return list(csv.DictReader(f))
        return json.load(f) if path.endswith(".json") else f.read()

def exact(job, prompts):
    """The job succeeded, and on every prompt the model gave the bytes it was sealed with."""
    gate = job["gate"]
    verdict = gate["signed_verdict"]["verdict"]
    return (job["status"] == "succeeded" and gate["level"] == verdict["level"] == "EXACT"
            and gate["fixtures"] == verdict["n_exact"] == len(verdict["results"]) == prompts
            and all(r["exact"] is True for r in verdict["results"]))

def doors(report, prompts):
    """What each door of the gate said until one opened, "pinned-replay FAIL, native-float EQUIVALENT"; no prompt is left out or wrong."""
    ladder, verdict, near = report["ladder"], report["ladder"]["verdict"], report["level"] == "EQUIVALENT"
    held = [r for r in verdict["results"] if r["exact"] is True or (near and r["within_tolerance"] is True)]
    counted = verdict["n_exact"] + (verdict["n_equivalent"] if near else 0)
    if (ladder["opened"] is not True or report["level"] != verdict["level"] or verdict["n_mismatch"] or verdict["n_critical_mismatch"]
            or not report["fixtures"] == len(verdict["results"]) == len(held) == counted == prompts):
        return "none opened"
    return ", ".join(a["kind"] + " " + a["level"] for a in ladder["attempts"])

def answers(measured, device, prompts):
    """On this device the model said the same as when it was made: the next token and the text that follows, on every prompt."""
    return (measured["device"] == device and measured["fixtures"] == measured["top1_same"] == measured["greedy_same"] == len(measured["results"]) == prompts
            and all(r["top1_same"] is r["greedy_same"] is True for r in measured["results"]))

def carried(sealed, opened, verified):
    """What came out of the bundle is what went in, and every file of it was held to its digest."""
    return (sealed["ok"] is opened["ok"] is verified["ok"] is verified["authenticated"] is True
            and sealed["payload_sha256"] == opened["payload_sha256"] == verified["payload_sha256"]
            and opened["tree_sha256"] == verified["tree_sha256"]
            and verified["restored_verify"] == "ok: every file matches its recorded digest")

def from_chip(identity, family):
    """The daemon's measurement is a chip's of this family; of a Trust Domain, the digest of its five registers."""
    m = bytes.fromhex(identity["tee_measurement_hex"])
    if family == "gcp-tdx":
        registers = bytes.fromhex(identity["tdx"]["mrtd_hex"] + "".join(identity["tdx"]["rtmr_hex"]))
        return identity["tee_provider"] == family and len(registers) == 5 * 48 and m == hashlib.sha384(registers).digest()
    return identity["tee_provider"] == family and len(m) == 48

def named(policy, role, kind, measurement):
    """The operator's signed policy stands, and in this role it names a machine of this kind by this measurement."""
    return (re.match(r"valid failover policy, serial \d+, .*: stands\n", policy) is not None
            and re.search(r"^ +%s: +%s\b.* measurements %s\b" % (role, kind, measurement), policy, re.M) is not None)

HUNG_UP = "operational[peer_disconnected]"

def admissions(events):
    """Whom the authority let in and whom it did not, in order: "allow deny allow". A worker that hung up before it was judged is neither: one that is stopped may just have dialed again."""
    return " ".join(e["payload"]["outcome"] for e in events if e["kind"] == "TRUST_EVALUATED" and not e["payload"]["reason"].startswith(HUNG_UP))

def refusals(log):
    """How many the authority turned away, by its own log."""
    return sum("sagvd return-path handshake failed" in line and HUNG_UP not in line for line in log.splitlines())

def steps(events):
    """What the signed log says of a failover, in its order: "failover, gcp-tdx proven, key, restored EQUIVALENT"."""
    said = {"FAILOVER_DECIDED": "{decision}", "CROSS_CLOUD_ATTESTATION_VERIFIED": "{destination_kind} proven", "KEY_RELEASE_AUTHORIZED": "key",
            "KEY_RELEASE_DENIED": "no key", "CROSS_CLOUD_RESTORE_COMPLETED": "restored {gate[level]}"}
    return ", ".join(said[e["kind"]].format(**e["payload"]) for e in events if e["kind"] in said)

def nvidia(gpu):
    """A fresh report that the GPU signed, under certificates of NVIDIA's not revoked, and it measures what NVIDIA has signed for its driver and firmware."""
    return (all(gpu[k] is True for k in ("nonce_match", "signature_verified", "chain_verified", "revocation_good", "measurements_match"))
            and gpu["driver_rim"]["signature_verified"] is gpu["vbios_rim"]["signature_verified"] is True)

def answer(ear):
    """What the signed answer of a Verifier says: the claims of its JWT."""
    body = ear.split(".")[1]
    return json.loads(base64.urlsafe_b64decode(body + "=" * (-len(body) % 4)))

def digest(path):
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()

every = [read(p) for p in sys.argv[2:]]
sys.exit(0 if eval("(%s)" % sys.argv[1], dict(globals(), **dict(zip(string.ascii_lowercase, every)))) is True else 1)
PY

# audit_log <number> [<folder>/]: the signed log was verified offline, the record
# holds each of its events, and that many of them release a result
audit_log() {
  holds "a['ok'] is True and a['event_count'] == len(b) and sum(e['kind'] == 'RELEASE_DECIDED' and e['payload']['release'] is True for e in b) == $1" \
    "${2:-}audit-verify.json" "${2:-}audit-events.jsonl"
}

# return_path_host <family> <key files>: what each kit of the Return Path asks of its machine first
return_path_host() {
  local chip="AMD SEV-SNP" sealer=tpm2
  case "$1" in gcp-sev-snp) sealer=sev-snp-derived-key ;; gcp-tdx) chip="Intel TDX" ;; esac
  ask "both daemons took their measurement from the chip they run on, $chip" \
    holds "all(from_chip(i, '$1') for i in every)" sagvd-identity.json acp-compute-identity.json
  ask "all $2 key files are sealed to this machine, and none lies open" \
    holds "len(a.splitlines()) == $2 and all(re.search(r\"'tee': '$1', 'sealer': '$sealer', .*'sealed_bytes': [1-9]\", l) for l in a.splitlines())" sealed-files.txt
}

# gated <job> <seal's report> [<log>]: the job gave the model sealed in that report back
# EXACT on its 6 prompts, over a session the authority opened
gated() {
  { [ -z "${3:-}" ] || says "$3" 'sagvd session opened'; } &&
    holds 'exact(a, 6) and b["ok"] is True and a["genome"]["payload_sha256"] == b["payload_sha256"]' "$1" "$2"
}
# turned_away <log> <the reason>: every worker that came to this authority was refused at the handshake
turned_away() { says "$1" "sagvd return-path handshake failed.*$2" && never "$1" 'sagvd (session opened|dispatching job)'; }

# thieves <family>: a thief with the worker's files, once as they lie on disk, once as they were before they were sealed
thieves() {
  locked() { says steps.txt '^rogue with the sealed files exit=1 ' && says rogue-sealed-worker.log "sealed to $1, this host is simulated"; }
  ask "the sealed key files opened nothing for a process that is not on this chip" locked "$1"
  ask "a worker with the right keys and certificate and no such chip was refused at the handshake" \
    says sagvd.log "sagvd return-path handshake failed.*simulated-evidence.*this peer verifier is $1"
}

# The kits that lose the machine a model is trained on. Each policy is read as `acpctl failover verify` printed it.

# broken_into: the primary was touched, and said so itself
broken_into() {
  ask "the primary, on AMD SEV-SNP, found a file touched, stopped, and left a report that its chip vouches for" \
    holds 'a["outcome"] == "compromised" and a["compromise"]["tripped"] != [] and a["compromise"]["attestation"]["kind"] == a["tee"] == "gcp-sev-snp"' primary/sentinel.json
}
# failed_over <why> <the standby's family> <its name> <the standby's folder> <the authority's family> <its folder>
failed_over() {
  local word=primary/sentinel.json; [ "$1" = heartbeat-timeout ] && word="$6/last-heartbeat.json" # the primary's own last word
  sealed_there() { says primary/steps.txt '^sentinel seal-key exit=0 tee=gcp-sev-snp sealed=True$' && holds 'a["sentinel"] == b["sentinel"]' primary/sentinel-identity.json primary/sentinel-identity-sealed.json; }
  ask "the key the primary's sentinel signs with was sealed to that machine's chip" sealed_there
  ask "the authority failed over for the reason of this drill, $1, from the primary that the operator's signed policy names" \
    holds "a['status'] == 'restored' and a['decision']['decision'] == 'failover' and a['trigger']['kind'] == '$1' and a['trigger']['primary_measurement_hex'] == b['measurement_hex']
      and named(c, 'primary TEE', 'gcp-sev-snp', b['measurement_hex'])" "$6/report.json" primary/sentinel-identity.json "$6/failover-verify.txt"
  ask "it released the key to the standby that the policy names, $3, by what that machine's chip measured" \
    holds "a['release']['destination_kind'] == b['tee_provider'] == '$2' and a['release']['destination_measurement_hex'] == b['measurement_hex']
      and named(c, 'standby', '$2', b['measurement_hex'])" "$6/report.json" "$4/destination-identity.json" "$6/failover-verify.txt"
  ask "what came back there is the generation that the primary itself said it had sealed last, file by file" \
    holds 'a["genome"]["generation"] == b["last"]["generation"] >= 1 and a["genome"]["bundle_sha256"] == b["last"]["bundle_sha256"]
      and a["genome"]["tree_sha256"] == a["restore"]["tree_sha256"] != ""' "$6/report.json" "$word"
  ask "there the model passed the gate that the policy asks for, on 16 prompts" \
    holds 'a["restore"]["gate"]["fixtures"] == 16 and a["restore"]["gate"]["level"] in ("EXACT", "EQUIVALENT") and a["restore"]["required_gate"] == "EQUIVALENT"
      and re.search(r"^ +required gate: +EQUIVALENT\b", b, re.M) is not None' "$6/report.json" "$6/failover-verify.txt"
  ask "the escrow key, which opens every sealed genome, was sealed to the authority's own chip" \
    holds "a['tee_provider'] == '$5' and a['key_escrow_storage'] == 'sealed:$5'" "$6/authority-identity.json"
  ask "the audit log verifies, up to the event the drill ended with" \
    holds 'a["ok"] is True and a["event_count"] == b["audit_chain_length"] > 0 and a["tip"] == b["audit_tip"]' "$6/audit-verify.json" "$6/report.json"
}
# in_order <the authority's folder> <the standby's family>
in_order() {
  ask "it has the steps in their order: the decision, the proof of the standby's chip, only then the key, and the restore that passed the gate" \
    holds "re.fullmatch('failover, $2 proven, key, restored (EXACT|EQUIVALENT)', steps(a)) is not None" "$1/audit-events.jsonl"
}
# gpu_proven: the confidential GPU of a standby at Azure
gpu_proven() {
  ask "the standby's proof held its boot and its GPU too: the vTPM's digest it gave of itself, and a fresh signed report of an H100, not revoked, that matches what NVIDIA publishes" \
    holds '(lambda proof: proof["pcr_digest_hex"] == b["vtpm"]["pcr_digest_hex"] and [g["hw_model"] for g in proof["gpus"]] == ["GH100"]
      and [nvidia(e) for e in proof["evaluations"]] == [True])([e["payload"]["destination_detail"] for e in a if e["kind"] == "CROSS_CLOUD_ATTESTATION_VERIFIED"][0])' \
    authority/audit-events.jsonl destination/destination-identity.json
}
