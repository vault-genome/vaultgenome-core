# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Shared by the authority-quorum kit's machines — the primary, the three
# custodians and the standby, and in part two the machine of the reserve
# and the next standby — in both places the kit runs them: on
# AMD SEV-SNP Confidential VMs (run.sh) and as plain processes of one
# workstation with a simulated TEE (dry-run.sh). The scripts of the
# machines are the same in both; what differs is said here, once. The
# operator's script reads it for one thing: how the anchors are written.
#
# A machine's script is given, in its environment:
#
#   VG_WHERE   cloud | here
#   VG_MODE    quorum | alone | behind | quarantine | restart | rearmed |
#              word | follows | replace | replace-alone |
#              replace-stranger
#   VG_H       the machine's own directory (/root in the cloud)
#   VG_BIN     where sagvd, acp-compute, acp-bootstrap, acpctl and keygen
#              are
#   VG_TEE     the family of the machine's chip: gcp-sev-snp,
#              gcp-sev-snp-vtpm, aws-sev-snp, azure-sev-snp — or simulated
#   VG_AZURE_WITHOUT
#              the bulletins of AMD's, separated by commas, a chip on Azure
#              is accepted without; none, where it is empty
#   VG_ADDR    the address the other machines reach this one at
#   VG_STORE   bucket | directory: where the run's store is for this
#              machine. Without it: the bucket in the cloud, the directory
#              here
#   VG_SHARE   the directory, where the store is one: on a workstation it
#              stands for the run's bucket, and is every machine's; on a
#              custodian in another cloud than the bucket's it is the
#              machine's own, and the run's postman (postman.sh) keeps it
#              and the bucket in step
#   BUCKET     the run's private bucket, where the store is one
#              (../gcp-failover/common.sh)
#
# shellcheck shell=bash
# shellcheck disable=SC2034  # the names below are read by the scripts that source this file

# The pace of the run: the sentinel's interval and settle, how often a
# custodian looks at its copy of the outbox and asks the standby, and the
# heartbeat's silence that is a loss. How long a custodian waits for a
# restore is the life of its decision, which the operator's policy says
# (ADR 0042, decision 5; run.sh, dry-run.sh): the machines are told
# nothing of it.
if [ "${VG_WHERE:-cloud}" = cloud ]; then
  INTERVAL=3s; SETTLE=4s; POLL=1s; ASK_STANDBY=10s; SILENCE=30s; CYCLE=3; SO_FAR_EVERY=60
else
  INTERVAL=200ms; SETTLE=300ms; POLL=200ms; ASK_STANDBY=1500ms; SILENCE=4s; CYCLE=0.3; SO_FAR_EVERY=5
fi
# How long a sentinel is given to take the word of every custodian it is
# to deal to, and how long the custodians are given to hold a generation
# once it is sealed, in cycles: five and fifteen minutes in the cloud. A
# run that waits longer than that waits for something that will not come,
# and the script that sees it says what the sentinel said.
if [ "${VG_WHERE:-cloud}" = cloud ]; then WORDS=100; HOLD=300; else WORDS=100; HOLD=400; fi
# The run with one custodian alone (vg-mode=alone): custodian AWAY is not
# lost with the primary — its sagvd failover is stopped before the loss,
# and started again when it comes back; custodian KILLED is the one that
# is alone, and it is killed in the middle of a failover, with a decision
# of its own no older than FRESH seconds, and started again.
AWAY=2; KILLED=3
if [ "${VG_WHERE:-cloud}" = cloud ]; then FRESH=60; else FRESH=6; fi
# The custodian that is left alone: in that run the one that is killed; in
# the run under a reserve where the primary and custodians 1 and 3 are lost
# at once (vg-mode=replace-alone), custodian 2.
ALONE=""
[ "${VG_MODE:-quorum}" != alone ] || ALONE="$KILLED"
[ "${VG_MODE:-quorum}" != replace-alone ] || ALONE=2
# The run of the sentinel's last word (vg-mode=word; ADR 0042, decision
# 6): the two custodians that are left are both away while generation 2 is
# sealed — their sagvd failover stopped, and their copies of the outbox
# taking nothing more — and come back once the primary is lost. Each one's
# copy then ends at generation 1 and at the sentinel's word that names it,
# and the standby's holds generation 2 and the word that names that.
[ "${VG_MODE:-quorum}" != word ] || AWAY="2 3"
# is_away <index>: whether that custodian is one that goes away in this run.
is_away() { case " $AWAY " in *" $1 "*) return 0 ;; esac; return 1; }

# In the acceptance the standby goes on by itself after the restore (ADR
# 0042, decision 11): its own sentinel, named in the policy, and training
# from the restored generation to this step. So it does in the run where a
# custodian follows the others, and in the run where the set is made whole
# again.
GOES_ON=no; case "${VG_MODE:-quorum}" in quorum|follows|replace|replace-stranger) GOES_ON=yes ;; esac
# The runs under a policy that names a reserve of one machine, SPARE (ADR
# 0042, decision 8; part two of the kit) — provisioned as a custodian is,
# on a chip of its own, and run as one under the policy. In the run where
# the set is made whole again (vg-mode=replace) it takes the place of the
# custodian lost with the primary once the two that stay hold that one
# lost, without a person; in the run where one custodian is left alone
# (vg-mode=replace-alone) nothing brings it in; in the run of a machine no
# policy names (vg-mode=replace-stranger) machine X (stranger.sh) stands
# where the policy says it answers, until the run takes X away, and it then
# comes in as in the first. Every machine of the policy keeps the
# re-dealings of its set, and the standby's destination follows the set in
# force by its lineage.
RESERVE=no; case "${VG_MODE:-quorum}" in replace|replace-alone|replace-stranger) RESERVE=yes ;; esac
# The runs where the set is made whole again: the replacement brings the
# machine of the reserve in — in the second, once the machine no policy
# names has been refused in its place.
REPLACES=no; case "${VG_MODE:-quorum}" in replace|replace-stranger) REPLACES=yes ;; esac
SPARE=4
# is_spare <index>: whether that machine is the policy's reserve.
is_spare() { [ "$RESERVE" = yes ] && [ "$1" = "$SPARE" ]; }
# Where a machine's sagvd failover does not end by itself at a restore it
# confirmed — it goes on after it, or no restore comes for it —, the run's
# end stops it (handoff/wrap-up).
RUNS_ON=no; [ "$GOES_ON" = no ] && [ "$RESERVE" = no ] || RUNS_ON=yes
STEPS_3=320
# How far training goes on under the operator's next policy, on the standby
# that went on and is its primary (vg-mode=replace).
STEPS_NEXT=360
# The run where a custodian follows the others (vg-mode=follows; ADR 0042,
# decision 11, step 9e): no custodian is lost with the primary. Custodian
# KEYLESS has lost the key its share of the newest generation was dealt to
# — the file is gone from its keys —, so that it releases nothing: the two
# others give the key, and it follows them. Its share of what the standby's
# sentinel sealed first went to a key it has destroyed; it says so in its
# word, and that sentinel seals the state anew, by the words of all three.
#
# Custodian MENDED, one of the two that give the key, has its share of the
# newest generation spoiled in its copy of the outbox: the envelope of
# another custodian's share stands in the place of its own, which whoever
# carries a copy can do. The seal record names its shares file by digest
# (ADR 0042, decision 1), so that file is another than the sentinel's: the
# custodian finds no fault by it, takes the file the record names from the
# standby, and gives its share.
KEYLESS=2
MENDED=3

# The question the model is asked on the primary and, from the restored
# genome, on the standby (closed-turn/lib.sh): the same generation gives
# the same tokens.
QUESTION=$'Question: What is the codename of the continuity drill site?\nAnswer:'
ANSWER_TOKENS=16

# json <file> <python expression over d>: one value out of a JSON file.
json() { python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(eval(sys.argv[2], {"d": d}))' "$1" "$2"; }

step() { echo "== $(date -u +%H:%M:%S) $*"; echo "== $(date -u +%H:%M:%S) $*" >> "$OUT/steps.txt"; }
# count <text> <file>: how many lines of the file hold the text, 0 when none
# or no file. Not grep -c: a grep that finds nothing fails, and a command
# that fails in a command substitution runs the ERR trap of a script under
# errtrace (set -E) — in a line that only says something.
count() { [ -f "$2" ] || { echo 0; return 0; }; awk -v s="$1" 'index($0, s) { n++ } END { print n + 0 }' "$2"; }
note() { echo "$*" >> "$OUT/steps.txt"; }

# --- the run's store: its private bucket, or the directory that stands for it
#
# An object comes to be in the directory through a rename, under a name
# that begins with a dot until it is whole: no reader sees half of one,
# and the postman carries nothing whose name begins with a dot.

if [ -z "${VG_STORE:-}" ]; then
  if [ "${VG_WHERE:-cloud}" = cloud ]; then VG_STORE=bucket; else VG_STORE=directory; fi
fi

put() { # put <file> <object>
  if [ "$VG_STORE" = bucket ]; then gcs_put "$1" "$2"; return; fi
  local dir name
  # shellcheck disable=SC2153  # VG_SHARE is the machine's own, from its environment; VG_STORE says whether it is read
  dir="$(dirname "$VG_SHARE/$2")"; name="$(basename "$2")"
  mkdir -p "$dir"
  cp "$1" "$dir/.$name.part.$$" && mv "$dir/.$name.part.$$" "$dir/$name"
}
get() { # get <object> <file>: false while the object is not there
  if [ "$VG_STORE" = bucket ]; then gcs_get "$1" "$2" 2>/dev/null; return; fi
  [ -f "$VG_SHARE/$1" ] && cp "$VG_SHARE/$1" "$2.part.$$" && mv "$2.part.$$" "$2"
}
put_str() { # put_str <object> <text>
  printf '%s\n' "$2" > "$VG_H/.put.$$"; put "$VG_H/.put.$$" "$1"; rm -f "$VG_H/.put.$$"
}
await() { # await <object> <file> <seconds>: the object, once it is there
  local n=0
  until get "$1" "$2"; do
    n=$((n + 1)); [ "$n" -lt "$3" ] || return 1
    sleep 1
  done
}

# finish <DONE|FAILED|LOST>: the machine's record leaves, then its marker.
finish() {
  [ -z "${SO_FAR:-}" ] || kill "$SO_FAR" 2>/dev/null || true
  cp "$VG_H/console.log" "$OUT/console.log" 2>/dev/null || true
  tar -C "$OUT" -czf "$VG_H/out.tgz" . 2>/dev/null && put "$VG_H/out.tgz" "out/$LEG.tgz" 2>/dev/null || true
  put_str "out/$LEG/$1" "$1 at $(date -u +%Y-%m-%dT%H:%M:%SZ)" 2>/dev/null || true
}

# so_far: the machine's record as it stands, every minute, beside the one
# it sends once it is done (finish): its own account so far, and the last
# 4 MB of each live log under its home — of the daemons and the commands it
# runs. Every SO_FAR_EVERY seconds: a minute on servers, five on a
# workstation, where a dry run holds every machine to having put it. A
# run that ends before the machine is done keeps that instead
# (run.sh, cleanup: <leg>-so-far/), so that a run that did not pass says
# what a machine still at work did, and why it waited: on 2026-11-27 a
# run of step 13 that stopped deleted custodian 2 with all it had not
# sent. Started in the background once the machine's record has a folder.
so_far() {
  local stage f
  [ -n "${VG_H:-}" ] && [ -n "${OUT:-}" ] && [ -n "${LEG:-}" ] || return 0
  stage="$VG_H/.so-far"
  while :; do
    sleep "${SO_FAR_EVERY:-60}"
    rm -rf "$stage" && mkdir -p "$stage/live" || continue
    cp -R "$OUT"/. "$stage/" 2>/dev/null || true
    for f in "$VG_H"/*.log ${GO:+"$GO"/*.log}; do
      [ ! -f "$f" ] || tail -c 4000000 "$f" > "$stage/live/$(basename "$f")" 2>/dev/null || true
    done
    tar -C "$stage" -czf "$VG_H/.so-far.tgz" . 2>/dev/null && put "$VG_H/.so-far.tgz" "out/$LEG-so-far.tgz" 2>/dev/null || true
  done
}

# --- a word the sentinel does not take
#
# A sentinel takes a custodian's word only under the report of that
# custodian's chip, held to the policy's measurement and to what the
# registry asks of its family. A word it does not take it names in its
# log, with the reason. One reason is not the deployment's doing: the
# host a cloud chose for the machine runs chip firmware below AMD's floor,
# and the verifier refuses every report of it (ADR 0033). The machine is
# then made again, and the cloud places it elsewhere.

# not_taken <the sentinel's log>: each custodian whose word the sentinel
# last refused, and why, one line a custodian.
not_taken() {
  python3 - "$1" <<'PY'
import json, sys
last = {}
for line in open(sys.argv[1], errors="replace"):
    i = line.find("{")
    if i < 0 or "a custodian's word was not taken" not in line:
        continue
    try:
        e = json.loads(line[i:])
    except ValueError:
        continue
    last[e.get("custodian")] = e.get("err", "")
for c in sorted(last, key=str):
    print("the sentinel did not take the word of custodian %s: %s" % (c, last[c][:600]))
PY
}

# words_of <heartbeat> <index>...: the sentinel's heartbeat names a word
# of each of those custodians.
words_of() {
  python3 -c 'import json, sys
hs = {str(h["index"]): h for h in (json.load(open(sys.argv[1])).get("custody") or {}).get("holders") or []}
sys.exit(0 if all(hs.get(i, {}).get("word") for i in sys.argv[2:]) else 1)' "$@" 2>/dev/null
}

# --- the outbox on its way
#
# The primary's outbox travels as two tars each cycle: the whole of it for
# the standby, which restores from the bundles, and its records and shares
# alone for the custodians, which need no bundle and are sent none. A file
# moves into a copy through a rename, so no reader sees half of one, and
# nothing is ever removed from a copy by the replication.

RECORDS='^(gen-[0-9]{6,}\.(seal\.json|genome\.shares)|heartbeat\.json|compromise\.json)$'

push_outbox() { # push_outbox <outbox> [<where in the store>, default outbox]
  local to="${2:-outbox}"
  tar -C "$1" -czf "$VG_H/$to.tgz" . 2>/dev/null && put "$VG_H/$to.tgz" "$to/outbox.tgz"
  push_records "$1" "$to"
}

# push_records: the records and shares alone, which are small — for a word
# of the sentinel that the custodians are to see now, and not once the
# bundles have travelled.
push_records() { # push_records <outbox> [<where in the store>, default outbox]
  local to="${2:-outbox}"
  # shellcheck disable=SC2010  # the names are the sentinel's own: digits, dots and letters
  ( cd "$1" && ls | grep -E "$RECORDS" | tar -czf "$VG_H/$to-records.tgz" -T - ) 2>/dev/null && put "$VG_H/$to-records.tgz" "$to/records.tgz"
}

pull_into() { # pull_into <object> <copy> [<names to leave out, a regex>]
  get "$1" "$VG_H/pull.tgz" || return 0
  rm -rf "$VG_H/fresh" && mkdir -p "$VG_H/fresh" "$2"
  tar -C "$VG_H/fresh" -xzf "$VG_H/pull.tgz" 2>/dev/null || return 0
  local f name
  for f in "$VG_H/fresh"/*; do
    [ -f "$f" ] || continue
    name="$(basename "$f")"
    if [ -n "${3:-}" ] && printf '%s\n' "$name" | grep -Eq "$3"; then continue; fi
    cmp -s "$f" "$2/$name" 2>/dev/null && continue
    cp "$f" "$2/.incoming-$name" && mv "$2/.incoming-$name" "$2/$name"
  done
}

# --- the registry of verifiers
#
# The operator says, once, what verifies a report of each family of chip
# its policy names (handoff/operator/anchors.json; operator.sh): for a
# family the launch measurement expected of it, the AMD chain of its
# product by file name, and what else the family asks for — the provider
# a VLEK must be of on EC2, the boots a family with a vTPM may run, the
# project a Compute Engine instance must be of. Every machine that
# verifies turns that one document into its registry, with its own paths:
# what a custodian verifies the standby, the primary and the other
# custodians' words with (crosscloud.verifier_registry_path), and a
# sentinel the custodians' words (acpctl sentinel watch
# --custodian-verifiers).
#
# The policy pins each machine by its launch measurement; an entry gives
# what verifies a report of the family whatever it measures. The
# measurement an entry itself carries is that of the first machine of the
# family: the standby's, for the standby's family.

# anchors_file <file> <the standby's hand-off> [<custodian's hand-off directory>...]:
# the anchors of the standby's family and of every custodian's. A
# directory holds identity.json — what `sagvd identity` printed — and, for
# a chip whose product the host chooses, the product's name in `product`.
# Before the custodians have handed over, the standby's entry alone: a
# custodian's configuration names a registry before the policy is signed.
anchors_file() {
  python3 - "$@" <<'PY'
import json, os, sys
out, standby, custodians = sys.argv[1], json.load(open(sys.argv[2])), sys.argv[3:]
anchors = []
def entry(kind):
    for a in anchors:
        if a["provider"] == kind:
            return a
    anchors.append({"provider": kind})
    return anchors[-1]
def add(a, key, value):
    if value and value not in a.setdefault(key, []):
        a[key].append(value)
def chain(a, name):
    if a.setdefault("chain", name) != name:
        sys.exit("anchors: two machines on %s stand on chips of two products (%s, %s); a registry has one entry of a family" % (a["provider"], a["chain"], name))
kind = standby["tee_provider"]
a = entry(kind)
a["expected_measurement_hex"] = standby["measurement_hex"]
if kind == "simulated":
    a["attestor_public_key_pem"] = standby["attestor_public_key_pem"]
else:
    chain(a, "amd-milan-cert_chain.pem")  # the standby is a Compute Engine N2D, AMD Milan: the kit boots no other
for c in custodians:
    d = json.load(open(os.path.join(c, "identity.json")))
    kind = d["tee_provider"]
    a = entry(kind)
    a.setdefault("expected_measurement_hex", d["tee_measurement_hex"])
    if kind == "simulated":
        a.setdefault("attestor_public_key_pem", d["tee_public_key_pem"])
        continue
    product = "milan"
    if os.path.exists(os.path.join(c, "product")):
        product = open(os.path.join(c, "product")).read().strip()
    if product not in ("milan", "genoa", "turin"):
        sys.exit("anchors: %s names the product %r" % (c, product))
    if kind == "aws-sev-snp":
        chain(a, "amd-%s-vlek-cert_chain.pem" % product)
        add(a, "csp_ids", (d.get("aws_sev_snp") or {}).get("csp_id"))
    else:
        chain(a, "amd-%s-cert_chain.pem" % product)
    if kind in ("gcp-sev-snp-vtpm", "azure-sev-snp"):
        add(a, "pcr_digests", (d.get("vtpm") or {}).get("pcr_digest_hex"))
    if kind == "gcp-sev-snp-vtpm":
        add(a, "gce_project_ids", os.environ.get("VG_GCE_PROJECT"))
    if kind == "azure-sev-snp" and os.environ.get("VG_AZURE_WITHOUT"):
        a["accept_without"] = os.environ["VG_AZURE_WITHOUT"].split(",")
json.dump({"anchors": anchors}, open(out, "w"), indent=2)
PY
}

# chains <anchors>: the AMD chains the anchors name, from the run's store
# into this machine's directory — those it does not hold yet, each once
# it is there (a store the postman fills has it a moment later).
chains() {
  local c
  for c in $(python3 -c 'import json,sys; print(" ".join(sorted({a["chain"] for a in json.load(open(sys.argv[1]))["anchors"] if a.get("chain")})))' "$1"); do
    [ -s "$VG_H/$c" ] || await "in/$c" "$VG_H/$c" 300 || { echo "the run's store has no $c"; return 1; }
  done
}

# verifiers_file <anchors> <file>: this machine's registry of verifiers.
verifiers_file() {
  python3 - "$1" "$2" <<'PY'
import json, os, sys
H = os.environ["VG_H"]
verifiers = []
for a in json.load(open(sys.argv[1]))["anchors"]:
    v = {"provider": a["provider"], "expected_measurement_hex": a["expected_measurement_hex"]}
    if a["provider"] == "simulated":
        open(H + "/standby_attestor.pem", "w").write(a["attestor_public_key_pem"])
        v["attestor_pubkey_path"] = H + "/standby_attestor.pem"
    else:
        v["amd_cert_chain_path"] = H + "/" + a["chain"]
        if a["provider"] != "aws-sev-snp":  # no VCEK under a VLEK: the VLEK travels with the report
            v["vcek_cache_dir"] = H + "/vcek-cache"
        for key in ("csp_ids", "pcr_digests", "gce_project_ids"):
            if a.get(key):
                v[key] = a[key]
        if a.get("accept_without"):  # the bulletins the family's chips are accepted without
            v["sev_snp"] = {"accept_without": a["accept_without"]}
    verifiers.append(v)
json.dump({"verifiers": verifiers}, open(sys.argv[2], "w"), indent=2)
PY
}

# --- the chips' certificates
#
# A verifier asks AMD for the certificate of a chip it sees for the first
# time, and AMD answers bursts with a wait. certificates <directory> <file>
# lists what a verifier's cache holds, each with the time it arrived: the
# record then says what a first pass waited for. On a simulated chip there
# is none, and the list is empty.
certificates() {
  python3 - "$1" > "$2" 2>/dev/null <<'PY' || true
import os, sys, time
d = sys.argv[1]
for n in sorted(os.listdir(d)):
    s = os.stat(os.path.join(d, n))
    print("%s.%03dZ %d %s" % (time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(s.st_mtime)), int(s.st_mtime * 1000) % 1000, s.st_size, n))
PY
}

# --- the chip

# tee_json <workload descriptor>: the `tee` section of a daemon's
# configuration for this machine's chip.
tee_json() {
  if [ "$VG_TEE" = simulated ]; then
    printf '{"provider":"simulated","insecure_simulation":true,"workload_descriptor":"%s","seed_path":"%s/tee.seed"}' "$1" "$VG_H"
  else
    printf '{"provider":"%s","workload_descriptor":"%s"}' "$VG_TEE" "$1"
  fi
}

# TEE_FLAGS: acpctl's flags for this machine's chip (set_tee_flags <descriptor>).
set_tee_flags() {
  TEE_FLAGS=(--tee "$VG_TEE")
  [ "$VG_TEE" != simulated ] || TEE_FLAGS+=(--tee-seed "$VG_H/tee.seed" --workload-descriptor "$1")
}

# tsm <evidence file>: what the chip's reports are read through, set up
# and looked at. A family with no vTPM gives them through configfs-tsm, as
# every SEV-SNP guest of the kits sets it up (closed-turn/lib.sh). On
# Azure there is no sev-guest device and no configfs-tsm under the
# paravisor: the chip's report is the one the vTPM holds, and the daemons
# read it with tpm2-tools. On Compute Engine's family with a vTPM
# (gcp-sev-snp-vtpm, ADR 0037) both are there: the chip's report, and the
# vTPM's quote of the boot. Nothing to do off hardware.
tsm() {
  [ "$VG_WHERE" = cloud ] || { echo "simulated TEE: no chip on this machine" > "$1"; return 0; }
  if [ "$VG_TEE" = azure-sev-snp ]; then
    vtpm_tools || { echo "tpm2-tools could not be installed: the vTPM cannot be read" | tee "$1"; return 1; }
    { ls -la /dev/tpm0 /dev/tpmrm0 2>&1; tpm2_nvreadpublic 2>&1 | grep -A3 0x1400001; ls /dev/sev-guest /sys/kernel/config/tsm 2>&1; } > "$1" 2>&1 || true
    return 0
  fi
  modprobe sev-guest 2>/dev/null || {
    export DEBIAN_FRONTEND=noninteractive
    for _ in $(seq 1 60); do fuser /var/lib/dpkg/lock-frontend >/dev/null 2>&1 || break; sleep 5; done
    apt-get -o DPkg::Lock::Timeout=300 update -qq >/dev/null 2>&1 || true
    apt-get -o DPkg::Lock::Timeout=300 install -y -qq "linux-modules-extra-$(uname -r)" >/dev/null 2>&1 || true
    modprobe sev-guest 2>/dev/null || true
  }
  mountpoint -q /sys/kernel/config || mount -t configfs none /sys/kernel/config
  local n=0
  while [ ! -d /sys/kernel/config/tsm/report ] && [ $n -lt 30 ]; do sleep 1; n=$((n+1)); done
  { ls -la /sys/kernel/config/tsm/report 2>&1; ls -la /dev/sev-guest 2>&1; dmesg | grep -i -E "sev|snp|tsm" | tail; } > "$1" 2>&1 || true
  if [ "$VG_TEE" = gcp-sev-snp-vtpm ]; then
    vtpm_tools || { echo "tpm2-tools could not be installed: the vTPM cannot be read" | tee -a "$1"; return 1; }
    # The vTPM's attestation key, as Google certifies it for this instance.
    { ls -la /dev/tpmrm0 2>&1; tpm2_nvread -C o 0x01c10000 2>/dev/null | openssl x509 -inform der -noout -issuer -subject 2>&1; } >> "$1" 2>&1 || true
  fi
}

# vtpm_tools: tpm2-tools, from the distribution's archive, where they are
# not on the machine yet.
vtpm_tools() {
  command -v tpm2_nvread >/dev/null 2>&1 && return 0
  export DEBIAN_FRONTEND=noninteractive
  for _ in $(seq 1 60); do fuser /var/lib/dpkg/lock-frontend >/dev/null 2>&1 || break; sleep 5; done
  apt-get -o DPkg::Lock::Timeout=300 update -qq >/dev/null 2>&1 || true
  apt-get -o DPkg::Lock::Timeout=300 install -y -qq tpm2-tools >/dev/null 2>&1 || true
  command -v tpm2_nvread >/dev/null 2>&1
}

# chip_product: the AMD product line of this machine's chip — milan, genoa
# or turin. The kit boots Milan on Compute Engine (N2D) and on EC2 (M6a).
# On Azure the host decides, and the report says: the CPUID family and
# model of the report the vTPM holds, as the Azure kits read them
# (azure-sev-snp/returnpath-e2e). The AMD chain a report of the chip is
# verified under is the product's.
chip_product() {
  [ "$VG_TEE" = azure-sev-snp ] || { echo milan; return 0; }
  tpm2_nvread -C o 0x1400001 -o "$VG_H/hcl-report.bin" 2> "$VG_H/hcl-nvread.err" || return 1
  python3 - "$VG_H/hcl-report.bin" <<'PY'
import sys
b = open(sys.argv[1], "rb").read()
if b[:4] != b"HCLA":
    sys.exit("not an HCL report")
r = b[32:32 + 1184]
version = int.from_bytes(r[0:4], "little")
if version < 3:
    sys.exit("report version %d carries no CPUID family" % version)
fam, mod = r[0x188], r[0x189]
if fam == 0x19 and mod <= 0x0F:
    print("milan")
elif fam == 0x19 and (0x10 <= mod <= 0x1F or 0xA0 <= mod <= 0xAF):
    print("genoa")
elif fam == 0x1A and mod <= 0x11:
    print("turin")
else:
    sys.exit("CPUID family 0x%02x model 0x%02x: not a known SEV-SNP product line" % (fam, mod))
PY
}

# own_chain <product>: the file name of the AMD chain a report of this
# machine's own chip is verified under — on EC2 the chain of the
# provider's VLEK (ADR 0038), elsewhere that of the chip's VCEK.
own_chain() {
  if [ "$VG_TEE" = aws-sev-snp ]; then echo "amd-$1-vlek-cert_chain.pem"; else echo "amd-$1-cert_chain.pem"; fi
}

# --- the chip, admitted
#
# The host is the cloud's choice, and one whose chip firmware is below
# AMD's floor is refused by every verifier (ADR 0033): by the sentinel
# that would take a custodian's word, by the custodians that would hold
# the primary's records or release to the standby. A run would meet the
# refusal when it asks, with every machine up. So each machine asks first,
# as a deployment on it is asked (deploy/azure/guest.sh): `acpctl
# provision` stands up the release's two daemons on this chip, each pinned
# to the other, and the vault's verifier — the one every other machine
# runs, with its floor — takes the worker's report, or refuses it and says
# why. Nothing of it is kept but the record: the keys are made for this
# and removed, and the daemons are stopped.
#
# `acpctl provision` stands up no deployment on Compute Engine's family
# with a vTPM, whose boot is pinned by hand from the machine's identity
# (docs/operator/runbooks/real-tee-gcp-sev-snp-vtpm.md). A machine of that
# family is admitted as gcp-sev-snp: the report of the same chip, held to
# the same floor. What its vTPM adds is held when a sentinel takes its
# word.

# admit [<the AMD chain of the chip's product, by file name>]: this
# machine's chip admitted by the release's own verifier — or not, with the
# verifier's reason in the machine's account. A real chip's chain is one
# this machine holds already (own_chain).
admit() {
  local chain="${1:-}" d="$VG_H/admission" door=/bin/true as="$VG_TEE" n=0 k p vault worker="" ports pv pa ph pw why=""
  local opened='"msg":"sagvd session opened"'
  [ -x "$door" ] || door=/usr/bin/true
  [ "$as" != gcp-sev-snp-vtpm ] || as=gcp-sev-snp
  # Four ports nothing listens on, taken at once: no two alike.
  ports="$(python3 -c 'import socket
ss = [socket.socket() for _ in range(4)]
for s in ss:
    s.bind(("127.0.0.1", 0))
print(" ".join(str(s.getsockname()[1]) for s in ss))')" || return 1
  read -r pv pa ph pw <<< "$ports"
  local flags=(--out "$d" --bin-dir "$VG_BIN" --provider "$as" --door-command "$door"
    --vault-listen "127.0.0.1:$pv" --api-listen "127.0.0.1:$pa" --vault-health "127.0.0.1:$ph" --worker-health "127.0.0.1:$pw")
  if [ "$as" = simulated ]; then flags+=(--insecure-simulation); else flags+=(--amd-cert-chain "$VG_H/$chain"); fi
  if [ "$as" = azure-sev-snp ] && [ -n "${VG_AZURE_WITHOUT:-}" ]; then flags+=(--accept-without "$VG_AZURE_WITHOUT"); fi
  rm -rf "$d"
  if ! "$VG_BIN/acpctl" provision "${flags[@]}" > "$OUT/admission-provision.out" 2> "$OUT/admission-provision.err"; then
    why="not admitted: acpctl provision stood up no deployment on this chip: $(tail -3 "$OUT/admission-provision.err" | tr '\n' ' ' | cut -c1-600)"
    echo "$why"; note "$why"; rm -rf "$d"
    return 1
  fi
  cp "$d/provision.json" "$OUT/admission-provision.json" 2>/dev/null || true
  "$VG_BIN/sagvd" -config "$d/sagvd.json" > "$OUT/admission-vault.log" 2>&1 &
  vault=$!
  until curl -sf "http://127.0.0.1:$ph/readyz" > /dev/null 2>&1; do
    n=$((n + 1))
    if [ "$n" -ge 180 ] || ! kill -0 "$vault" 2>/dev/null; then break; fi
    sleep 0.5
  done
  if curl -sf "http://127.0.0.1:$ph/readyz" > /dev/null 2>&1; then
    "$VG_BIN/acp-compute" -config "$d/acp-compute.json" > "$OUT/admission-worker.log" 2>&1 &
    worker=$!
    # Three minutes: a verifier asks AMD for the certificate of a chip it
    # sees for the first time, and AMD answers bursts with a wait. A report
    # below the floor is refused every time it is shown: that ends the wait.
    n=0
    until grep -q "$opened" "$OUT/admission-vault.log" 2>/dev/null; do
      n=$((n + 1)); [ "$n" -lt 360 ] || break
      ! grep -q 'shows no fix for AMD-SB-' "$OUT/admission-worker.log" "$OUT/admission-vault.log" 2>/dev/null || break
      sleep 0.5
    done
    # The verifier's reason, in its words: what the worker was last told
    # (deploy/azure/guest.sh reads it the same way).
    grep -q "$opened" "$OUT/admission-vault.log" 2>/dev/null || why="$(python3 -c 'import json, sys
last, lacks = "", ""
for line in open(sys.argv[1], errors="replace"):
    i = line.find("{")
    if i < 0 or "return-path cycle failed" not in line:
        continue
    try:
        last = str(json.loads(line[i:]).get("err") or "")
    except ValueError:
        continue
    if "shows no fix for AMD-SB-" in last:
        lacks = last
said = lacks or last
key = "verification failed: "
i = said.find(key)
print((said[i + len(key):] if i >= 0 else said)[:600])' "$OUT/admission-worker.log" 2>/dev/null)"
  else
    why="sagvd did not come up on this chip: $(tail -1 "$OUT/admission-vault.log" 2>/dev/null | cut -c1-600)"
  fi
  for p in "$worker" "$vault"; do
    [ -n "$p" ] || continue
    kill -TERM "$p" 2>/dev/null || true
    k=0; while kill -0 "$p" 2>/dev/null && [ "$k" -lt 50 ]; do sleep 0.2; k=$((k + 1)); done
    kill -KILL "$p" 2>/dev/null || true
    wait "$p" 2>/dev/null || true
  done
  rm -rf "$d"
  if grep -q "$opened" "$OUT/admission-vault.log" 2>/dev/null; then
    note "admitted: the verifier of the release took this chip's report, as $as — $(python3 -c 'import json, sys
for line in open(sys.argv[1], errors="replace"):
    i = line.find("{")
    if i < 0 or "sagvd session opened" not in line:
        continue
    e = json.loads(line[i:])
    print("%s, measurement %s, handshake %s ms" % (e.get("peer_evidence_type"), e.get("peer_measurement"), e.get("handshake_ms")))
    break' "$OUT/admission-vault.log" 2>/dev/null)"
    return 0
  fi
  case "$why" in
    *"shows no fix for AMD-SB-"*) why="REFUSED by the verifier of the release, not by this run: $why — the host the cloud chose for this machine lacks a fix AMD has published for its chip (ADR 0033). Run again: the cloud places the machine elsewhere" ;;
    "sagvd did not come up"*) why="not admitted: $why" ;;
    *) why="not admitted: the worker opened no session with the verifier of the release in three minutes: ${why:-neither daemon said why (admission-vault.log, admission-worker.log)}" ;;
  esac
  echo "$why"; note "$why"
  return 1
}

# machine_txt <file>: what the machine's cloud says it is — its name, where
# it stands, its type. Nothing that names the account it belongs to.
machine_txt() {
  local t
  case "${VG_CLOUD:-gcp}" in
    gcp)
      { echo "cloud=gcp"; echo "instance=$(md name)"; echo "zone=$(md zone | awk -F/ '{print $NF}')"; echo "machine=$(md machine-type | awk -F/ '{print $NF}')"; } > "$1" ;;
    aws)
      t="$(curl -s -X PUT http://169.254.169.254/latest/api/token -H 'X-aws-ec2-metadata-token-ttl-seconds: 60')"
      { echo "cloud=aws"
        for kv in instance=instance-id zone=placement/availability-zone machine=instance-type; do
          echo "${kv%%=*}=$(curl -s -H "X-aws-ec2-metadata-token: $t" "http://169.254.169.254/latest/meta-data/${kv#*=}")"
        done; } > "$1" ;;
    azure)
      { echo "cloud=azure"
        for kv in instance=name zone=location machine=vmSize; do
          echo "${kv%%=*}=$(curl -s -H Metadata:true "http://169.254.169.254/metadata/instance/compute/${kv#*=}?api-version=2021-02-01&format=text")"
        done; } > "$1" ;;
    *) echo "machine_txt: no cloud named ${VG_CLOUD}" >&2; return 1 ;;
  esac
}

# lost: this machine is gone, now. In the cloud the power goes through the
# kernel's sysrq trigger — no shutdown, no signal to anything on it; on a
# workstation every process of the machine is killed. A machine whose store
# the postman carries (VG_CARRIED) goes only once the run has its record:
# its record is in its own directory when finish returns, and the postman
# takes it from there on its next round — a power that goes first takes the
# record with it (on 2026-11-28 custodian 2, on EC2, went thirteen seconds
# after the word and its record never left). The run says it has the record
# (handoff/record-taken-<leg>), or ten minutes pass. On a workstation its
# store then goes with it, out of the postman's reach, as a server's disk
# goes with its power.
lost() {
  if [ "${VG_CARRIED:-}" = yes ]; then
    await "handoff/record-taken-$LEG" "$VG_H/record-taken" 600 || true
  fi
  if [ "$VG_WHERE" = cloud ]; then
    sync; echo o > /proc/sysrq-trigger; sleep 60
  else
    # shellcheck disable=SC2046  # the process IDs are split into words on purpose
    kill -9 $(jobs -p) 2>/dev/null || true
    gone_here
    # shellcheck disable=SC2153  # VG_SHARE is the machine's own, from its environment
    if [ "${VG_CARRIED:-}" = yes ]; then mv "$VG_SHARE" "$VG_SHARE.gone"; fi
    exit 0
  fi
}

# gone_here: on a workstation, a machine that is lost goes as a server
# does once its power goes: its addresses take a question and answer
# nothing, and each question to it costs its whole wait. A process that
# dies leaves a refusal there instead, which answers at once; a dry run
# that lost its machines so showed nothing of a custodian whose rounds wait
# for answers that do not come (step 13 of ADR 0042, on servers). Its
# ports (VG_PORTS) are held so, by a listener of the machine's own process
# group, until the run ends it with the group.
gone_here() {
  [ -n "${VG_PORTS:-}" ] || return 0
  # shellcheck disable=SC2086  # the ports are split into words on purpose
  python3 -c 'import socket, sys, threading, time
def hold(port):
    s = socket.socket()
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    for _ in range(200):
        try:
            s.bind(("127.0.0.1", port))
            break
        except OSError:
            time.sleep(0.05)
    else:
        return
    s.listen(64)
    held = []
    while True:
        conn, _ = s.accept()
        held.append(conn)
for p in sys.argv[1:]:
    threading.Thread(target=hold, args=(int(p),), daemon=True).start()
while True:
    time.sleep(3600)' $VG_PORTS < /dev/null > /dev/null 2>&1 &
}

# audit_out <audit db> <audit public key PEM> <audit kid>: the machine's
# audit log, verified offline as an auditor would, and its kinds in order.
audit_out() {
  "$VG_BIN/acpctl" audit verify --audit "$1" --audit-pubkey "$2" --audit-kid "$3" --json > "$OUT/audit-verify.json" 2>&1 || true
  "$VG_BIN/acpctl" audit query --audit "$1" --limit 0 --json > "$OUT/audit-events.jsonl" 2>/dev/null || true
  python3 -c 'import json,sys; print(" ".join(json.loads(l)["kind"] for l in open(sys.argv[1]) if l.strip()))' "$OUT/audit-events.jsonl" > "$OUT/audit-kinds.txt" 2>/dev/null || true
  cp "$1" "$OUT/xcc-audit.db" 2>/dev/null || true; cp "$2" "$OUT/audit-public-key.pem" 2>/dev/null || true
}
