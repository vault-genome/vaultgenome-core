#!/bin/bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# What the authority-quorum kit's standby runs after a restore its gate
# passed: the one command of `genome.after_restore` in acp-bootstrap's
# configuration (ADR 0041, decision 1), under custodians (ADR 0042,
# decision 11). It moves no key. It puts the restored genome where the
# model lives and starts what goes on there:
#
#   1. the standby's own sentinel on the model's directory, under the
#      operator's policy — the policy that names its key — with the bundle
#      the genome was restored from as its parent: it deals the key of
#      everything training produces to the policy's custodians, once it
#      holds the words of as many of them as give a key back;
#   2. training, from the state the restored genome carries to the step
#      this machine is told: `finetune --continue`, whose result takes the
#      model's place when it is whole. On a workstation, where there is no
#      model, the next state is a file.
#
#   go-on.sh <restored tree> <bundle> <generation>   started by acp-bootstrap, once
#   go-on.sh train <env file> [<steps>]               the training it starts; with
#                                                     steps, training on to them
#   go-on.sh next <env file> <policy> <registry> [<CA bundle>]
#       the operator's next policy names this machine the primary (vg-mode
#       replace, part two of the kit): its sentinel is stopped and started
#       again under that policy — the same key, outbox, tripwire and chip,
#       the custodians' words verified with the registry given — and
#       training goes on once more, to STEPS_NEXT
#
# The services run under systemd where there is one (transient units
# vg-sentinel and vg-train); elsewhere — the kit's dry run — as plain
# background processes with their logs in VG_RUN. Either way a service
# gets nothing of this script's environment but what its command line
# says. The model's answers under training are the closed-turn kit's
# subject (C62) and are not started here: the standby's script asks the
# question once, of what training made.
#
# A run that orders what training makes here after something else leaves
# a file before this machine goes on, VG_RUN/train-waits: training starts
# once that file is gone (standby.sh, vg-mode=follows). The sentinel is
# started all the same, and seals nothing until training has made
# something: the state it finds is the one its parent holds.
#
# From the environment (after_restore.env):
#   VG_WHERE         cloud | here
#   VG_MODEL         the model's directory: training writes it and the
#                    sentinel seals it; must not exist yet
#   VG_OUTBOX        the standby sentinel's outbox
#   VG_POLICY        the operator's policy; VG_OPERATOR_PUB its key
#   VG_VERIFIERS     the registry the custodians' words are verified with
#   VG_WORD_CA       the CA bundle of the custodians' answers (their
#                    words are answered under TLS, on a workstation too)
#   VG_SENTINEL_KEY  the standby sentinel's key file
#   VG_TEE           gcp-sev-snp, or simulated with VG_TEE_SEED and
#                    VG_TEE_DESCRIPTOR
#   VG_CANARY        a path nothing reads: the sentinel's tripwire
#   VG_RUN           where this script keeps its log and its marker and,
#                    without systemd, the services' logs and process IDs
#   VG_INTERVAL, VG_SETTLE, VG_ASK_EVERY   the sentinel's pace
#   VG_ACPCTL        acpctl
#   cloud: VG_BASE the base model, VG_STEPS the step training goes on to,
#          VG_PYTHON and VG_WORKER (default /opt/vg/bin/python, /opt/worker)
set -euo pipefail

if [ "${1:-}" = train ]; then
  # shellcheck source=/dev/null
  . "${2:?usage: go-on.sh train <env file> [<steps>]}"
  # With steps given, training goes on to them, from the state the model
  # holds now — the next policy's generation (go-on.sh next).
  [ -z "${3:-}" ] || VG_STEPS="$3"
  # Held back by the run (VG_RUN/train-waits), training starts when the
  # run lets it go; how long it waited is left beside that file.
  if [ -e "$VG_RUN/train-waits" ]; then
    FROM="$(date -u +%Y-%m-%dT%H:%M:%SZ)"
    while [ -e "$VG_RUN/train-waits" ]; do sleep 1; done
    echo "from $FROM to $(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$VG_RUN/train-waited.txt"
  fi
  if [ "$VG_WHERE" = cloud ]; then
    env "PYTHONPATH=$VG_WORKER" TOKENIZERS_PARALLELISM=false "$VG_PYTHON" -m vg_genome finetune --continue "$VG_MODEL" --base "$VG_BASE" \
      --steps "$VG_STEPS" --out "$VG_MODEL.next" > "$VG_RUN/train.json" 2>> "$VG_RUN/train.log"
    # The next state takes the model's place. The sentinel seals it once
    # it has settled; it does not mind the moment between the two renames
    # (a state unreadable is not sealed).
    mv "$VG_MODEL" "$VG_MODEL.was"
    mv "$VG_MODEL.next" "$VG_MODEL"
    rm -rf "$VG_MODEL.was"
  else
    sleep 1
    echo "the weights trained on the standby${3:+, on to step $3}" > "$VG_MODEL/adapter/adapter_model.safetensors.next"
    mv "$VG_MODEL/adapter/adapter_model.safetensors.next" "$VG_MODEL/adapter/adapter_model.safetensors"
  fi
  date -u +%Y-%m-%dT%H:%M:%SZ > "$VG_RUN/trained-at${3:+-$3}.txt"
  exit 0
fi

# start <name> <command...>: a service of this machine — under systemd
# where there is one (transient units vg-<name>), else a plain background
# process with its log and its process ID in VG_RUN.
start() {
  local name="$1"; shift
  if [ "$VG_WHERE" = cloud ] && command -v systemd-run >/dev/null 2>&1; then
    systemd-run --quiet --collect --unit "vg-$name" "$@"
  else
    env -i "PATH=$PATH" nohup "$@" > "$VG_RUN/$name.log" 2>&1 < /dev/null &
    echo $! > "$VG_RUN/$name.pid"
  fi
  echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) started $name" >> "$VG_RUN/go-on.log"
}
# sentinel <name> <policy> <registry> <CA bundle>: this machine's sentinel
# on the model's directory and its outbox, under a policy.
sentinel() {
  local name="$1" policy="$2" registry="$3" ca="${4:-}"
  local tee_flags=(--tee "$VG_TEE") custodians=(--custodian-verifiers "$registry")
  [ "$VG_TEE" != simulated ] || tee_flags+=(--tee-seed "${VG_TEE_SEED:?}" --workload-descriptor "${VG_TEE_DESCRIPTOR:?}")
  # The custodians' certificates always; a custodian whose chip is
  # simulated taken only where this machine's is too (a workstation).
  [ -n "$ca" ] || { echo "sentinel $name: no bundle of the certificates the custodians answer under" >&2; return 1; }
  custodians+=(--custodian-ca "$ca")
  [ "$VG_TEE" != simulated ] || custodians+=(--insecure-simulated-custodians)
  shift 4 2>/dev/null || shift 3
  start "$name" "$VG_ACPCTL" sentinel watch --content-dir "$VG_MODEL" --outbox "$VG_OUTBOX" \
    --policy "$policy" --operator-pub "$VG_OPERATOR_PUB" --operator-kid operator-1 "${custodians[@]}" \
    --key "$VG_SENTINEL_KEY" "${tee_flags[@]}" "$@" \
    --tripwire "$VG_CANARY" --interval "${VG_INTERVAL:-3s}" --settle "${VG_SETTLE:-4s}" --ask-every "${VG_ASK_EVERY:-5s}"
}

if [ "${1:-}" = next ]; then
  # shellcheck source=/dev/null
  . "${2:?usage: go-on.sh next <env file> <policy> <registry> [<CA bundle>]}"
  POLICY="${3:?the next policy}"; REGISTRY="${4:?the registry the words of the custodians are verified with}"; CA="${5:-}"
  # The sentinel under the first policy stops as an operator stops it: its
  # last word says so, and it is started again under the next.
  if [ "$VG_WHERE" = cloud ] && command -v systemctl >/dev/null 2>&1; then
    systemctl stop vg-sentinel 2>/dev/null || true
  elif [ -s "$VG_RUN/sentinel.pid" ]; then
    kill -TERM "$(cat "$VG_RUN/sentinel.pid")" 2>/dev/null || true
    for _ in $(seq 1 100); do kill -0 "$(cat "$VG_RUN/sentinel.pid")" 2>/dev/null || break; sleep 0.1; done
  fi
  echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) the sentinel stopped: the next policy names this machine the primary" >> "$VG_RUN/go-on.log"
  sentinel sentinel-next "$POLICY" "$REGISTRY" "$CA"
  start train-next bash "$0" train "$2" "${VG_STEPS_NEXT:?how far training goes on under the next policy}"
  exit 0
fi

RESTORED="${1:?usage: go-on.sh <restored tree> <bundle> <generation>}"
BUNDLE="${2:?usage: go-on.sh <restored tree> <bundle> <generation>}"
GENERATION="${3:?usage: go-on.sh <restored tree> <bundle> <generation>}"
: "${VG_WHERE:?}" "${VG_MODEL:?}" "${VG_OUTBOX:?}" "${VG_POLICY:?}" "${VG_OPERATOR_PUB:?}" "${VG_VERIFIERS:?}" "${VG_SENTINEL_KEY:?}" "${VG_TEE:?}" "${VG_CANARY:?}" "${VG_RUN:?}"
VG_ACPCTL="${VG_ACPCTL:-/usr/local/bin/acpctl}"
VG_PYTHON="${VG_PYTHON:-/opt/vg/bin/python}"
VG_WORKER="${VG_WORKER:-/opt/worker}"
mkdir -p "$VG_RUN" "$VG_OUTBOX"
say() { echo "$(date -u +%Y-%m-%dT%H:%M:%SZ) $*" | tee -a "$VG_RUN/go-on.log"; }

# A second restore on a machine that already goes on starts nothing again.
if [ -e "$VG_RUN/going-on" ]; then
  say "generation $GENERATION restored; this machine already goes on ($(cat "$VG_RUN/going-on")): nothing is started"
  exit 0
fi
if [ -e "$VG_MODEL" ]; then
  say "$VG_MODEL exists: not going on over it"
  exit 1
fi

say "generation $GENERATION restored and its gate passed: going on from it, under the operator's policy"
cp -a "$RESTORED" "$VG_MODEL"

sentinel sentinel "$VG_POLICY" "$VG_VERIFIERS" "${VG_WORD_CA:-}" --parent "$BUNDLE"

# What a later command of this script needs of this machine — training, and
# the sentinel started again under the next policy — it reads from here.
for v in VG_WHERE VG_MODEL VG_RUN VG_PYTHON VG_WORKER VG_OUTBOX VG_OPERATOR_PUB VG_SENTINEL_KEY VG_TEE VG_CANARY VG_INTERVAL VG_SETTLE VG_ASK_EVERY VG_ACPCTL; do
  printf 'export %s=%q\n' "$v" "${!v:-}"
done > "$VG_RUN/go-on.env"
if [ "$VG_TEE" = simulated ]; then
  for v in VG_TEE_SEED VG_TEE_DESCRIPTOR; do printf 'export %s=%q\n' "$v" "${!v}"; done >> "$VG_RUN/go-on.env"
fi
[ -z "${VG_STEPS_NEXT:-}" ] || printf 'export VG_STEPS_NEXT=%q\n' "$VG_STEPS_NEXT" >> "$VG_RUN/go-on.env"
if [ "$VG_WHERE" = cloud ]; then
  : "${VG_BASE:?}" "${VG_STEPS:?}"
  for v in VG_BASE VG_STEPS; do printf 'export %s=%q\n' "$v" "${!v}"; done >> "$VG_RUN/go-on.env"
fi
start train bash "$0" train "$VG_RUN/go-on.env"

echo "from generation $GENERATION since $(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$VG_RUN/going-on"
say "this machine goes on: its sentinel and its training are started"
