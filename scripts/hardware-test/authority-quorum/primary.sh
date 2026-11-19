#!/bin/bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The authority-quorum kit's PRIMARY (machine A): it makes a model's state
# and, beside it, runs the sentinel under the operator's policy (ADR 0042).
# Every generation's key is split into three shares, one for each
# custodian the policy names, each in an envelope to the key that
# custodian's own word names; the heartbeat says what each holds.
#
# It seals three generations, each when it is told to go on to it, and
# waits for the three custodians to say they hold their shares of each.
# Then it is lost: it sends its record, says so, and its power goes — no
# shutdown, no signal to the sentinel, no `stopped` heartbeat.
#
# In the cloud the state is the training-continuity drill's recipe on a
# real model, and the last generation answers a question. On a
# workstation it is a tree of files that changes.
#
# vg-mode=quarantine: the policy distrusts what was sealed shortly before
# the trigger, and this machine is lost while generation 2 is that young.
# It says when each generation was sealed, so that whoever runs the kit
# can see to the timing; and it does not hold generation 2 to the recipe
# or ask it the question — there is no time for that, and generation 2 is
# not what comes back.
set -u
if [ -z "${VG_WHERE:-}" ]; then
  attr() { curl -s -H "Metadata-Flavor: Google" "http://metadata.google.internal/computeMetadata/v1/instance/attributes/$1"; }
  export VG_WHERE=cloud VG_H=/root VG_BIN=/usr/local/bin VG_TEE=gcp-sev-snp
  # shellcheck disable=SC2034  # BUCKET is read by common.sh's gcs_get and gcs_put
  BUCKET=$(attr vg-bucket); VG_MODE=$(attr vg-mode)
  attr vg-common > /root/common.sh
  # shellcheck source=/dev/null
  . /root/common.sh
  attr vg-recipe > /root/recipe.sh
  # shellcheck source=/dev/null
  . /root/recipe.sh
  attr vg-lib > /root/lib.sh; LIB=/root/lib.sh
else
  LIB="$(cd "$(dirname "$0")" && pwd)/lib.sh"
fi
LEG=primary; OUT="$VG_H/out"; OUTBOX="$VG_H/outbox"; STATE="$VG_H/genome"
mkdir -p "$OUT" "$OUTBOX" "$VG_H/vcek-cache"; cd "$VG_H"
exec > >(tee -a "$VG_H/console.log") 2>&1
# shellcheck source=lib.sh
. "$LIB"
trap 'finish FAILED' ERR
set -eE

step "inputs (mode: $VG_MODE)"
if [ "$VG_WHERE" = cloud ]; then
  gcs_get in/acpctl /usr/local/bin/acpctl && chmod +x /usr/local/bin/acpctl
  gcs_get in/amd-milan-cert_chain.pem /root/amd-milan-cert_chain.pem
  mkdir -p /opt/worker && gcs_get in/worker.tgz /root/worker.tgz && tar -xzf /root/worker.tgz -C /opt/worker
  { echo "instance=$(md name)"; echo "zone=$(md zone | awk -F/ '{print $NF}')"; echo "machine=$(md machine-type | awk -F/ '{print $NF}')"; } > "$OUT/metadata.txt"
  { uname -a; lscpu; dmesg | grep -i -E "sev|snp" | head; } > "$OUT/system.txt" 2>&1
  step "python runtime (CPU) and base model"
  python_runtime https://download.pytorch.org/whl/cpu
  base_model
else
  head -c 32 /dev/urandom > "$VG_H/tee.seed"; chmod 600 "$VG_H/tee.seed"
fi

step "configfs-tsm (the sentinel attests with this chip)"
tsm "$OUT/tsm.txt"

step "the sentinel's key and this chip's identity; the operator pins both"
set_tee_flags primary-sentinel-v1
"$VG_BIN/acpctl" sentinel keygen --out "$VG_H/sentinel.seed" --pub "$VG_H/sentinel.pem" > "$OUT/sentinel-keygen.txt"
"$VG_BIN/acpctl" sentinel identity "${TEE_FLAGS[@]}" --key "$VG_H/sentinel.seed" > "$OUT/sentinel-identity.json"
note "primary measurement=$(json "$OUT/sentinel-identity.json" 'd["measurement_hex"]') sentinel=$(json "$OUT/sentinel-identity.json" 'd["sentinel"]')"
put "$VG_H/sentinel.pem" handoff/primary/sentinel.pem
put "$OUT/sentinel-identity.json" handoff/primary/sentinel-identity.json
if [ "$VG_WHERE" = cloud ]; then
  step "seal the sentinel's seed to this chip (ADR 0023)"
  acpctl sentinel seal-key --key /root/sentinel.seed --tee gcp-sev-snp > "$OUT/sentinel-seal-key.json"
  note "sentinel seal-key exit=0 tee=$(json "$OUT/sentinel-seal-key.json" 'd["tee"]') sealed=$(json "$OUT/sentinel-seal-key.json" 'd["sealed"]')"
fi

# generation <n>: the state of generation n takes the model's place.
generation() {
  if [ "$VG_WHERE" = cloud ]; then
    local steps; steps=$(eval "echo \$STEPS_$1")
    if [ "$1" = 0 ]; then
      vg finetune --base /opt/base --base-name "$BASE_REPO" "${DATA[@]}" --out "$STATE" "${RECIPE[@]}" --steps "$steps" \
        > "$OUT/finetune-0.json" 2> "$OUT/finetune-0.log"
    else
      vg finetune --continue "$STATE" --base /opt/base --steps "$steps" --out "$VG_H/stage" \
        > "$OUT/finetune-$1.json" 2> "$OUT/finetune-$1.log"
      rm -rf "$STATE" && mv "$VG_H/stage" "$STATE"
    fi
  else
    # No model on a workstation: a tree in a genome's shape — the
    # description, two fixtures with their references, the weights as a
    # file — so that the standby's gate has something to hold a restore to.
    mkdir -p "$STATE/adapter"
    [ -e "$STATE/genome.json" ] || python3 - "$STATE" <<'PY'
import hashlib, json, sys
state = sys.argv[1]
fixtures = json.dumps({"schema": "vault-genome/lora-fixtures/v1", "fixtures": [
    {"id": "fx-000", "critical": True, "expected": {"dtype": "f32", "shape": [2], "raw_b64": "AADAPwAAAMA="}},
    {"id": "fx-001", "expected": {"dtype": "f32", "shape": [2], "raw_b64": "AACAPgAAQEA="}}]}).encode()
open(state + "/fixtures.json", "wb").write(fixtures)
json.dump({"schema": "vault-genome/lora-genome/v1",
           "base": {"name": "dry-run/no-model", "manifest": {"files": {"model.safetensors": "sha256:00"}, "digest": "sha256:base"}},
           "adapter": {"dir": "adapter", "weights_sha256": "sha256:cd"},
           "fixtures": {"file": "fixtures.json", "sha256": "sha256:" + hashlib.sha256(fixtures).hexdigest()}}, open(state + "/genome.json", "w"))
PY
    echo "the weights of generation $1" > "$STATE/adapter/adapter_model.safetensors.next"
    mv "$STATE/adapter/adapter_model.safetensors.next" "$STATE/adapter/adapter_model.safetensors"
  fi
}
# sums <dir>: the SHA-256 of every file the state is made of.
sums() {
  if [ "$VG_WHERE" = cloud ]; then genome_sums "$1"; else ( cd "$1" && find . -type f | LC_ALL=C sort | xargs shasum -a 256 ); fi
}
wait_seal() { for _ in $(seq 1 600); do [ -e "$OUTBOX/$1" ] && return 0; sleep "$CYCLE"; done; return 1; }
# held_by_all <generation>: the heartbeat says every custodian holds its share of it.
held_by_all() {
  python3 -c 'import json,sys
c = json.load(open(sys.argv[1])).get("custody") or {}
hs = c.get("holders") or []
sys.exit(0 if len(hs) == 3 and all(h.get("held") is not None and h["held"] >= int(sys.argv[2]) for h in hs) else 1)' "$OUTBOX/heartbeat.json" "$1" 2>/dev/null
}

step "generation 0: the state the sentinel will find"
generation 0

step "wait for the operator's policy, its key, and what the custodians' answers are verified under"
await handoff/operator/failover.json "$VG_H/failover.json" 7200 || { echo "no policy from the operator"; false; }
await handoff/operator/operator.pem "$VG_H/operator.pem" 60
# The sentinel verifies a custodian's word with the registry the custodians
# verify one another's with: the same file, written the same way.
await handoff/standby/destination.json "$VG_H/destination.json" 3600 || { echo "no hand-off from the standby"; false; }
verifiers_file "$VG_H/destination.json" "$VG_H/verifiers.json"
cp "$VG_H/verifiers.json" "$OUT/verifiers.json"
CUSTODIANS=(--custodian-verifiers "$VG_H/verifiers.json" --insecure-simulated-custodians)
if [ "$VG_WHERE" = cloud ]; then
  await handoff/operator/word-cas.pem "$VG_H/word-cas.pem" 60
  CUSTODIANS=(--custodian-verifiers "$VG_H/verifiers.json" --custodian-ca /root/word-cas.pem)
fi

step "wait until the three custodians answer for their words: the first generation's shares go to keys they name"
await handoff/proceed-0 "$VG_H/proceed-0" 3600 || { echo "not told that the custodians answer"; false; }

step "arm a tripwire and start the sentinel under the policy: it deals every key to the three custodians"
echo "no process reads this" > "$VG_H/canary"
# The outbox goes out every cycle until the machine is gone: whole for the
# standby, records and shares alone for the custodians.
( trap - ERR; set +e; while true; do push_outbox "$OUTBOX" || true; sleep "$CYCLE"; done ) &
"$VG_BIN/acpctl" sentinel watch --content-dir "$STATE" --outbox "$OUTBOX" \
  --policy "$VG_H/failover.json" --operator-pub "$VG_H/operator.pem" --operator-kid operator-1 "${CUSTODIANS[@]}" \
  --key "$VG_H/sentinel.seed" "${TEE_FLAGS[@]}" --tripwire "$VG_H/canary" \
  --interval "$INTERVAL" --settle "$SETTLE" > "$OUT/sentinel.json" 2> "$OUT/sentinel.log" &
SENTINEL=$!

for g in 0 1 2; do
  if [ "$g" != 0 ]; then
    step "wait to be told to go on to generation $g"
    await "handoff/proceed-$g" "$VG_H/proceed-$g" 3600 || { echo "not told to go on to generation $g"; false; }
    step "generation $g"
    generation "$g"
  fi
  step "wait for generation $g to be sealed, and for the three custodians to hold their shares of it"
  RECORD="$(printf 'gen-%06d.seal.json' "$g")"
  wait_seal "$RECORD" || { echo "generation $g not sealed"; tail -5 "$OUT/sentinel.log"; false; }
  n=0; until held_by_all "$g"; do n=$((n + 1)); [ "$n" -lt 1200 ] || { echo "the custodians did not all hold generation $g"; cat "$OUTBOX/heartbeat.json"; false; }; sleep "$CYCLE"; done
  cp "$OUTBOX/$RECORD" "$OUT/generation-$g.seal.json"
  note "generation $g: sealed, key $(json "$OUT/generation-$g.seal.json" 'd["key_id"]'), dealt $(json "$OUT/generation-$g.seal.json" 'd["custody"]["threshold"]') of $(json "$OUT/generation-$g.seal.json" 'len(d["custody"]["custodians"])') to $(json "$OUT/generation-$g.seal.json" '[c["escrow_key"] for c in d["custody"]["custodians"]]'); every custodian holds its share"
  sums "$STATE" > "$OUT/generation-$g.sha256"
  put_str "progress/primary-generation-$g" "sealed and held; sealed_at=$(json "$OUT/generation-$g.seal.json" 'd["sealed_at"]')"
done
cp "$OUTBOX/heartbeat.json" "$OUT/heartbeat-last.json"
ls "$OUTBOX" > "$OUT/outbox.txt"
certificates "$VG_H/vcek-cache" "$OUT/vcek-cache.txt"

if [ "$VG_WHERE" = cloud ] && [ "$VG_MODE" != quarantine ]; then
  step "generation 2 held to the whole recipe: replay runs every step from the base, on this chip"
  vg replay --genome "$STATE" --base /opt/base > "$OUT/replay-2.json" 2> "$OUT/replay-2.log"
  # shellcheck disable=SC2153  # STEPS_2 is the recipe's (recipe.sh); STEPS_3, the standby's, is lib.sh's
  replay_is_exact "$OUT/replay-2.json" || { echo "generation 2 is not the recipe taken to step $STEPS_2"; false; }
  note "generation 2: replay exact=$(json "$OUT/replay-2.json" 'd["exact"]') losses_equal=$(json "$OUT/replay-2.json" 'd["losses_equal"]')"
  step "the model answers a question from generation 2: the answer the standby must give from what it restores"
  vg answer --genome "$STATE" --base /opt/base --prompt "$QUESTION" --max-new-tokens "$ANSWER_TOKENS" \
    > "$OUT/answer.json" 2> "$OUT/answer.log"
  note "answer from generation 2: step=$(json "$OUT/answer.json" 'd["genome"]["step"]') adapter=$(json "$OUT/answer.json" 'd["genome"]["adapter_sha256"]') text=$(json "$OUT/answer.json" 'repr(d["text"])')"
fi
put_str progress/primary-ready "three generations sealed and held"

step "wait to be lost"
await handoff/lose-now "$VG_H/lose-now" 7200 || { echo "never told to be lost"; false; }
note "sentinel running when the power went: $(kill -0 "$SENTINEL" 2>/dev/null && echo yes || echo no)"
step "THE PRIMARY IS LOST: no tripwire, no report — its power goes"
# The evidence leaves first: this machine gets no other chance.
trap - ERR
finish DONE
date -u +%Y-%m-%dT%H:%M:%SZ > "$VG_H/lost-at.txt"
put "$VG_H/lost-at.txt" handoff/lost || true
lost
