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
#
# The tripwire is armed before the operator signs the policy, and the
# policy names what it was armed with (ADR 0043). In two modes this
# machine is not lost; its sentinel is:
#
# vg-mode=restart: the sentinel is killed, the tripwire is touched and the
# model changed while it is down, and the sentinel is started again by the
# command its service runs. It holds the tripwire to what it was armed
# with: it reports, and seals nothing.
#
# vg-mode=rearmed: the sentinel is stopped, the tripwire is touched and
# the model changed, and the tripwire is armed again with the sentinel's
# key — by whoever holds it; no policy names the new arming. The sentinel
# watches on and seals what was planted as generation 3.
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
# Its record as it stands, beside the one it sends when it is done
# (lib.sh, so_far): started before the trap below, so that nothing of it
# is ever said as the machine's own failure.
so_far & SO_FAR=$!
trap 'finish FAILED' ERR
set -eE

step "inputs (mode: $VG_MODE)"
if [ "$VG_WHERE" = cloud ]; then
  # acpctl for the sentinel; sagvd, acp-compute and keygen for the
  # admission of this chip (lib.sh, admit).
  for b in acpctl sagvd acp-compute keygen; do
    gcs_get "in/$b" "/usr/local/bin/$b" || { echo "the run's bucket has no $b"; false; }
    chmod +x "/usr/local/bin/$b"
  done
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

step "this chip, held to the verifier of the release before anything is asked of it"
admit "$(own_chain milan)" || false   # the kit boots this machine on a Compute Engine N2D, AMD Milan

step "the sentinel's key and this chip's identity; the operator pins both"
set_tee_flags primary-sentinel-v1
"$VG_BIN/acpctl" sentinel keygen --out "$VG_H/sentinel.seed" --pub "$VG_H/sentinel.pem" > "$OUT/sentinel-keygen.txt"
"$VG_BIN/acpctl" sentinel identity "${TEE_FLAGS[@]}" --key "$VG_H/sentinel.seed" > "$OUT/sentinel-identity.json"
note "primary measurement=$(json "$OUT/sentinel-identity.json" 'd["measurement_hex"]') sentinel=$(json "$OUT/sentinel-identity.json" 'd["sentinel"]')"

step "arm the tripwire: what it was armed with goes on record under this chip's report, and the operator's policy names it (ADR 0043)"
echo "no process reads this" > "$VG_H/canary"
"$VG_BIN/acpctl" sentinel arm --outbox "$OUTBOX" --key "$VG_H/sentinel.seed" "${TEE_FLAGS[@]}" --tripwire "$VG_H/canary" > "$OUT/sentinel-arm.json"
note "armed: arming=$(json "$OUT/sentinel-arm.json" 'd["arming"]') wires=$(json "$OUT/sentinel-arm.json" '[w["target"] for w in d["wires"]]')"
put "$OUT/sentinel-arm.json" handoff/primary/sentinel-arm.json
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
# planted: what an intruder leaves in the model's place while nobody watches.
planted() {
  echo "weights planted by an intruder" > "$STATE/adapter/adapter_model.safetensors.next"
  mv "$STATE/adapter/adapter_model.safetensors.next" "$STATE/adapter/adapter_model.safetensors"
}
# sentinel_watch <stdout> <stderr>: the sentinel's one command, as its
# service runs it — the first time and every time it is started again. It
# takes the place of the shell that calls it, so it is called in the
# background or in a subshell: the process is then the sentinel itself,
# and a signal sent to it reaches the sentinel and nothing else.
sentinel_watch() {
  exec "$VG_BIN/acpctl" sentinel watch --content-dir "$STATE" --outbox "$OUTBOX" \
    --policy "$VG_H/failover.json" --operator-pub "$VG_H/operator.pem" --operator-kid operator-1 "${CUSTODIANS[@]}" \
    --key "$VG_H/sentinel.seed" "${TEE_FLAGS[@]}" --tripwire "$VG_H/canary" \
    --interval "$INTERVAL" --settle "$SETTLE" > "$1" 2> "$2"
}
# held_by <generation> <index>...: the heartbeat says of three custodians
# what they hold, and that each of those named holds its share of that
# generation.
held_by() {
  python3 -c 'import json,sys
c = json.load(open(sys.argv[1])).get("custody") or {}
hs = c.get("holders") or []
who = {int(i) for i in sys.argv[3:]}
sys.exit(0 if len(hs) == 3 and all(h.get("held") is not None and h["held"] >= int(sys.argv[2]) for h in hs if h["index"] in who) else 1)' "$OUTBOX/heartbeat.json" "$@" 2>/dev/null
}

step "generation 0: the state the sentinel will find"
generation 0

step "wait for the operator's policy, its key, and what the custodians' answers are verified under"
await handoff/operator/failover.json "$VG_H/failover.json" 7200 || { echo "no policy from the operator"; false; }
await handoff/operator/operator.pem "$VG_H/operator.pem" 60
# The sentinel verifies a custodian's word with the registry the custodians
# verify one another's with: the operator's anchors, on every machine that
# verifies, and the AMD chains they name.
await handoff/operator/anchors.json "$VG_H/anchors.json" 60 || { echo "no anchors from the operator"; false; }
chains "$VG_H/anchors.json"
verifiers_file "$VG_H/anchors.json" "$VG_H/verifiers.json"
cp "$VG_H/anchors.json" "$OUT/anchors.json"; cp "$VG_H/verifiers.json" "$OUT/verifiers.json"
# The custodians answer under certificates of their own, which the
# operator gathered; a custodian whose chip is simulated (a workstation's)
# is taken only so.
await handoff/operator/word-cas.pem "$VG_H/word-cas.pem" 60 || { echo "no certificates of the custodians from the operator"; false; }
CUSTODIANS=(--custodian-verifiers "$VG_H/verifiers.json" --custodian-ca "$VG_H/word-cas.pem")
[ "$VG_TEE" != simulated ] || CUSTODIANS+=(--insecure-simulated-custodians)

step "wait until the three custodians answer for their words: the first generation's shares go to keys they name"
await handoff/proceed-0 "$VG_H/proceed-0" 3600 || { echo "not told that the custodians answer"; false; }

step "start the sentinel under the policy: it stands on the arming the policy names, and deals every key to the three custodians"
# The outbox goes out every cycle until the machine is gone: whole for the
# standby, records and shares alone for the custodians. The loop ends,
# between two sendings, once it is told to: nothing of a sending is left
# on its way that could write over what is sent after it.
( trap - ERR; set +e; while [ ! -e "$VG_H/push-stop" ]; do push_outbox "$OUTBOX" || true; sleep "$CYCLE"; done ) &
PUSH=$!
sentinel_watch "$OUT/sentinel.json" "$OUT/sentinel.log" &
SENTINEL=$!

step "wait until the sentinel holds the word of each of the three custodians"
# Without a custodian's word that custodian's share goes to its escrow key
# of the policy, and this run is of three custodians that hold their
# shares under keys of their words. A word the sentinel does not take it
# does not take later either: the run ends here, with the sentinel's
# reason, and not when everything else has waited an hour for it.
n=0; until words_of "$OUTBOX/heartbeat.json" 1 2 3; do
  n=$((n + 1))
  if [ "$n" -ge "$WORDS" ]; then
    echo "the sentinel does not hold the word of every custodian"
    not_taken "$OUT/sentinel.log" | tee -a "$OUT/steps.txt"
    false
  fi
  sleep "$CYCLE"
done
note "the sentinel holds the word of each custodian: $(json "$OUTBOX/heartbeat.json" '[(h["index"], h.get("word")) for h in d["custody"]["holders"]]')"

for g in 0 1 2; do
  if [ "$g" != 0 ]; then
    step "wait to be told to go on to generation $g"
    await "handoff/proceed-$g" "$VG_H/proceed-$g" 3600 || { echo "not told to go on to generation $g"; false; }
    step "generation $g"
    generation "$g"
  fi
  # Who is there to hold it. In the run of the sentinel's last word the two
  # custodians that will be left are away while generation 2 is sealed:
  # their shares of it go to the keys their last words offered, and they
  # hold them only once they are back.
  HOLDERS="1 2 3"; WHO="the three custodians"; HELD="every custodian holds its share"
  if [ "$VG_MODE" = word ] && [ "$g" = 2 ]; then
    HOLDERS="$(for i in 1 2 3; do is_away "$i" || printf '%s ' "$i"; done)"; HOLDERS="${HOLDERS% }"
    WHO="custodian(s) $HOLDERS, the one(s) not away"; HELD="custodian(s) $HOLDERS hold(s) its share; custodian(s) $AWAY, away, hold(s) generation $((g - 1)) by the last word of each"
  fi
  step "wait for generation $g to be sealed, and for $WHO to hold their shares of it"
  RECORD="$(printf 'gen-%06d.seal.json' "$g")"
  wait_seal "$RECORD" || { echo "generation $g not sealed"; tail -5 "$OUT/sentinel.log"; false; }
  n=0
  # shellcheck disable=SC2086  # the indices are split into words on purpose
  until held_by "$g" $HOLDERS; do
    n=$((n + 1))
    if [ "$n" -ge "$HOLD" ]; then
      echo "$WHO did not hold generation $g: $(json "$OUTBOX/heartbeat.json" 'd["custody"]["holders"]')"
      not_taken "$OUT/sentinel.log" | tee -a "$OUT/steps.txt"
      false
    fi
    sleep "$CYCLE"
  done
  cp "$OUTBOX/$RECORD" "$OUT/generation-$g.seal.json"
  note "generation $g: sealed, key $(json "$OUT/generation-$g.seal.json" 'd["key_id"]'), dealt $(json "$OUT/generation-$g.seal.json" 'd["custody"]["threshold"]') of $(json "$OUT/generation-$g.seal.json" 'len(d["custody"]["custodians"])') to $(json "$OUT/generation-$g.seal.json" '[c["escrow_key"] for c in d["custody"]["custodians"]]'); $HELD"
  sums "$STATE" > "$OUT/generation-$g.sha256"
  put_str "progress/primary-generation-$g" "sealed and held; sealed_at=$(json "$OUT/generation-$g.seal.json" 'd["sealed_at"]')"
done
cp "$OUTBOX/heartbeat.json" "$OUT/heartbeat-last.json"
cp "$OUTBOX/arming.json" "$OUT/arming.json"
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
# The custodians that are lost with this machine go first: each kills its
# sagvd failover and sends its record, and this machine does its part only
# when those records are in. What happens here next — the power going, or
# the sentinel's report, which a custodian acts on within seconds — then
# finds none of them deciding.
get handoff/lost-with-the-primary "$VG_H/lost-list" || : > "$VG_H/lost-list"
read -r LOST_WITH < "$VG_H/lost-list" || true   # one line of indices, or none
for i in ${LOST_WITH:-}; do
  await "out/custodian-$i/LOST" "$VG_H/lost-custodian-$i" 600 || { echo "custodian $i, to be lost with this machine, did not send its record"; false; }
  note "custodian $i is gone: its record is in at $(date -u +%H:%M:%SZ)"
done
if [ "$VG_MODE" = restart ] || [ "$VG_MODE" = rearmed ]; then
  # This machine is not lost. The custodian that is lost in every run is
  # lost at this moment all the same: it waits for this word.
  date -u +%Y-%m-%dT%H:%M:%SZ > "$VG_H/lost-at.txt"
  put "$VG_H/lost-at.txt" handoff/lost
  # From here the outbox goes out when this script says: what the
  # custodians see, and when, is the run's to order.
  : > "$VG_H/push-stop"; wait "$PUSH" 2>/dev/null || true
  push_records "$OUTBOX"
  note "sentinel running before it was $([ "$VG_MODE" = restart ] && echo killed || echo stopped): $(kill -0 "$SENTINEL" 2>/dev/null && echo yes || echo no)"
fi
if [ "$VG_MODE" = restart ]; then
  step "THE SENTINEL IS KILLED (SIGKILL: no heartbeat says it was stopped); while it is down the tripwire is touched and the model changed"
  kill -KILL "$SENTINEL" 2>/dev/null || true; wait "$SENTINEL" 2>/dev/null || true
  ! kill -0 "$SENTINEL" 2>/dev/null || { echo "the sentinel is still running after SIGKILL"; false; }
  note "sentinel killed at $(date -u +%H:%M:%SZ): its last heartbeat seq=$(json "$OUTBOX/heartbeat.json" 'd["seq"]') status=$(json "$OUTBOX/heartbeat.json" 'd["status"]')"
  echo "read by an intruder" > "$VG_H/canary"
  planted
  step "the sentinel is started again by the command its service runs: it holds the tripwire to what it was armed with"
  set +e; trap - ERR
  ( sentinel_watch "$OUT/sentinel-again.json" "$OUT/sentinel-again.log" ); AGAIN=$?
  trap 'finish FAILED' ERR; set -e
  note "sentinel started again: exit=$AGAIN outcome=$(json "$OUT/sentinel-again.json" 'd["outcome"]') sealed=$(json "$OUT/sentinel-again.json" 'd["generations_sealed"]') tripped=$(json "$OUT/sentinel-again.json" 'd["compromise"]["tripped"][0]["target"]')"
  [ "$AGAIN" = 3 ] || { echo "the sentinel started again did not report: exit $AGAIN"; tail -5 "$OUT/sentinel-again.log"; false; }
  cp "$OUTBOX/compromise.json" "$OUT/compromise.json"
  cp "$OUTBOX/heartbeat.json" "$OUT/heartbeat-compromised.json"
  ls "$OUTBOX" > "$OUT/outbox-after.txt"
  # The report first, alone: the custodians act on it.
  push_records "$OUTBOX"; push_outbox "$OUTBOX"
  step "the primary's part is over: its record leaves, and the machine stands until the run deletes it"
  trap - ERR
  finish DONE
  exit 0
fi
if [ "$VG_MODE" = rearmed ]; then
  step "THE SENTINEL IS STOPPED (SIGTERM: its last heartbeat says so); the tripwire is touched and the model changed"
  kill -TERM "$SENTINEL" 2>/dev/null || true
  set +e; trap - ERR
  wait "$SENTINEL"; STOPPED=$?
  trap 'finish FAILED' ERR; set -e
  cp "$OUTBOX/heartbeat.json" "$OUT/heartbeat-stopped.json"
  note "sentinel stopped at $(date -u +%H:%M:%SZ): exit=$STOPPED; its last heartbeat seq=$(json "$OUT/heartbeat-stopped.json" 'd["seq"]') status=$(json "$OUT/heartbeat-stopped.json" 'd["status"]')"
  [ "$STOPPED" = 0 ] || { echo "the sentinel did not leave with 0 on SIGTERM: $STOPPED"; tail -5 "$OUT/sentinel.log"; false; }
  # The custodians see `stopped`: the policy's grace runs from there. They
  # look at their copies every cycle; three cycles, and each has seen it
  # before the sentinel's next heartbeat takes its place.
  push_records "$OUTBOX"
  for _ in 1 2 3; do sleep "$CYCLE"; done
  echo "read by an intruder" > "$VG_H/canary"
  planted
  step "the tripwire is armed again with the sentinel's key, and no policy names the new arming"
  "$VG_BIN/acpctl" sentinel rearm --outbox "$OUTBOX" --key "$VG_H/sentinel.seed" "${TEE_FLAGS[@]}" --tripwire "$VG_H/canary" > "$OUT/sentinel-rearm.json"
  note "armed again: arming=$(json "$OUT/sentinel-rearm.json" 'd["arming"]') replaces=$(json "$OUT/sentinel-rearm.json" 'd["replaces"]')"
  step "the sentinel is started again: it watches on the new arming, and seals what was planted"
  sentinel_watch "$OUT/sentinel-rearmed.json" "$OUT/sentinel-rearmed.log" &
  SENTINEL=$!
  wait_seal gen-000003.seal.json || { echo "what was planted was not sealed"; tail -5 "$OUT/sentinel-rearmed.log"; false; }
  # The heartbeat of the tick that sealed it names it.
  n=0; until [ "$(json "$OUTBOX/heartbeat.json" 'd["last"]["generation"]' 2>/dev/null)" = 3 ]; do n=$((n + 1)); [ "$n" -lt 600 ] || { echo "no heartbeat names generation 3"; false; }; sleep "$CYCLE"; done
  cp "$OUTBOX/gen-000003.seal.json" "$OUT/generation-3.seal.json"
  cp "$OUTBOX/heartbeat.json" "$OUT/heartbeat-rearmed.json"
  ls "$OUTBOX" > "$OUT/outbox-after.txt"
  note "generation 3: sealed on the new arming at $(json "$OUT/generation-3.seal.json" 'd["sealed_at"]'), key $(json "$OUT/generation-3.seal.json" 'd["key_id"]'); the heartbeat stands on $(json "$OUT/heartbeat-rearmed.json" 'd["arming"]')"
  # Whole: the standby is to hold what was planted, as a copy of the outbox does.
  push_outbox "$OUTBOX"
  put_str progress/primary-planted "generation 3 sealed on the new arming and sent"
  step "the primary's part is over: its record leaves, and the machine stands, its sentinel watching, until the run deletes it"
  trap - ERR
  finish DONE
  wait "$SENTINEL" 2>/dev/null || true
  exit 0
fi
note "sentinel running when the power went: $(kill -0 "$SENTINEL" 2>/dev/null && echo yes || echo no)"
step "THE PRIMARY IS LOST: no tripwire, no report — its power goes"
# The evidence leaves first: this machine gets no other chance.
trap - ERR
finish DONE
date -u +%Y-%m-%dT%H:%M:%SZ > "$VG_H/lost-at.txt"
put "$VG_H/lost-at.txt" handoff/lost || true
lost
