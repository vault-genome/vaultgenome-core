# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Shared by the authority-quorum kit's five machines — the primary, the
# three custodians and the standby — in both places the kit runs them: on
# AMD SEV-SNP Confidential VMs (run.sh) and as plain processes of one
# workstation with a simulated TEE (dry-run.sh). The scripts of the
# machines are the same in both; what differs is said here, once.
#
# A machine's script is given, in its environment:
#
#   VG_WHERE   cloud | here
#   VG_MODE    quorum | alone | behind | quarantine | restart | rearmed
#   VG_H       the machine's own directory (/root in the cloud)
#   VG_BIN     where sagvd, acp-bootstrap, acpctl and keygen are
#   VG_TEE     gcp-sev-snp | simulated
#   VG_ADDR    the address the other machines reach this one at
#   VG_SHARE   here: the directory that stands for the run's bucket
#   BUCKET     cloud: the run's private bucket (../gcp-failover/common.sh)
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
  INTERVAL=3s; SETTLE=4s; POLL=1s; ASK_STANDBY=10s; SILENCE=30s; CYCLE=3
else
  INTERVAL=200ms; SETTLE=300ms; POLL=200ms; ASK_STANDBY=1500ms; SILENCE=4s; CYCLE=0.3
fi
# The run with one custodian alone (vg-mode=alone): custodian AWAY is not
# lost with the primary — its sagvd failover is stopped before the loss,
# and started again when it comes back; custodian KILLED is the one that
# is alone, and it is killed in the middle of a failover, with a decision
# of its own no older than FRESH seconds, and started again.
AWAY=2; KILLED=3
if [ "${VG_WHERE:-cloud}" = cloud ]; then FRESH=60; else FRESH=6; fi

# In the acceptance the standby goes on by itself after the restore (ADR
# 0042, decision 11): its own sentinel, named in the policy, and training
# from the restored generation to this step.
GOES_ON=no; [ "${VG_MODE:-quorum}" != quorum ] || GOES_ON=yes
STEPS_3=320

# The question the model is asked on the primary and, from the restored
# genome, on the standby (closed-turn/lib.sh): the same generation gives
# the same tokens.
QUESTION=$'Question: What is the codename of the continuity drill site?\nAnswer:'
ANSWER_TOKENS=16

# json <file> <python expression over d>: one value out of a JSON file.
json() { python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(eval(sys.argv[2], {"d": d}))' "$1" "$2"; }

step() { echo "== $(date -u +%H:%M:%S) $*"; echo "== $(date -u +%H:%M:%S) $*" >> "$OUT/steps.txt"; }
note() { echo "$*" >> "$OUT/steps.txt"; }

# --- the run's store: its private bucket, or the directory that stands for it

put() { # put <file> <object>
  if [ "$VG_WHERE" = cloud ]; then gcs_put "$1" "$2"; return; fi
  mkdir -p "$(dirname "$VG_SHARE/$2")"
  cp "$1" "$VG_SHARE/$2.part.$$" && mv "$VG_SHARE/$2.part.$$" "$VG_SHARE/$2"
}
get() { # get <object> <file>: false while the object is not there
  if [ "$VG_WHERE" = cloud ]; then gcs_get "$1" "$2" 2>/dev/null; return; fi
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
  cp "$VG_H/console.log" "$OUT/console.log" 2>/dev/null || true
  tar -C "$OUT" -czf "$VG_H/out.tgz" . 2>/dev/null && put "$VG_H/out.tgz" "out/$LEG.tgz" 2>/dev/null || true
  put_str "out/$LEG/$1" "$1 at $(date -u +%Y-%m-%dT%H:%M:%SZ)" 2>/dev/null || true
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
# verifiers_file <the standby's hand-off> <file>: the registry a custodian
# verifies the standby, the primary and the other custodians' words with
# (crosscloud.verifier_registry_path), and the primary's sentinel the
# custodians' words (acpctl sentinel watch --custodian-verifiers). One
# file, written the same on every machine that verifies: its entry is of
# the kind of chip the run stands on, with the standby's measurement.
verifiers_file() {
  python3 - "$1" "$2" <<'PY'
import json, os, sys
H, TEE = os.environ["VG_H"], os.environ["VG_TEE"]
d = json.load(open(sys.argv[1]))
if TEE == "simulated":
    open(H + "/standby_attestor.pem", "w").write(d["attestor_public_key_pem"])
    verifier = {"provider": "simulated", "attestor_pubkey_path": H + "/standby_attestor.pem", "expected_measurement_hex": d["measurement_hex"]}
else:
    verifier = {"provider": TEE, "expected_measurement_hex": d["measurement_hex"], "amd_cert_chain_path": H + "/amd-milan-cert_chain.pem", "vcek_cache_dir": H + "/vcek-cache"}
json.dump({"verifiers": [verifier]}, open(sys.argv[2], "w"), indent=2)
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

# tsm: the chip's reports through configfs-tsm, as every SEV-SNP guest of
# the kits sets it up (closed-turn/lib.sh). Nothing to do off hardware.
tsm() { # tsm <evidence file>
  [ "$VG_WHERE" = cloud ] || { echo "simulated TEE: no chip on this machine" > "$1"; return 0; }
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
  { ls -la /sys/kernel/config/tsm/report 2>&1; ls -la /dev/sev-guest 2>&1; dmesg | grep -i -E "sev|snp|tsm" | tail; } > "$1" 2>&1
}

# lost: this machine is gone, now. In the cloud the power goes through the
# kernel's sysrq trigger — no shutdown, no signal to anything on it; on a
# workstation every process of the machine is killed.
lost() {
  if [ "$VG_WHERE" = cloud ]; then
    sync; echo o > /proc/sysrq-trigger; sleep 60
  else
    # shellcheck disable=SC2046  # the process IDs are split into words on purpose
    kill -9 $(jobs -p) 2>/dev/null || true
    exit 0
  fi
}

# audit_out <audit db> <audit public key PEM> <audit kid>: the machine's
# audit log, verified offline as an auditor would, and its kinds in order.
audit_out() {
  "$VG_BIN/acpctl" audit verify --audit "$1" --audit-pubkey "$2" --audit-kid "$3" --json > "$OUT/audit-verify.json" 2>&1 || true
  "$VG_BIN/acpctl" audit query --audit "$1" --limit 0 --json > "$OUT/audit-events.jsonl" 2>/dev/null || true
  python3 -c 'import json,sys; print(" ".join(json.loads(l)["kind"] for l in open(sys.argv[1]) if l.strip()))' "$OUT/audit-events.jsonl" > "$OUT/audit-kinds.txt" 2>/dev/null || true
  cp "$1" "$OUT/xcc-audit.db" 2>/dev/null || true; cp "$2" "$OUT/audit-public-key.pem" 2>/dev/null || true
}
