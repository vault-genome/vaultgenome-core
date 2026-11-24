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
#   go-on.sh train <env file>                         the training it starts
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
#   VG_WORD_CA       the CA bundle of the custodians' answers; without it
#                    their chips are simulated ones (the dry run)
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
  . "${2:?usage: go-on.sh train <env file>}"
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
    echo "the weights trained on the standby" > "$VG_MODEL/adapter/adapter_model.safetensors.next"
    mv "$VG_MODEL/adapter/adapter_model.safetensors.next" "$VG_MODEL/adapter/adapter_model.safetensors"
  fi
  date -u +%Y-%m-%dT%H:%M:%SZ > "$VG_RUN/trained-at.txt"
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

# start <name> <command...>
start() {
  local name="$1"; shift
  if [ "$VG_WHERE" = cloud ] && command -v systemd-run >/dev/null 2>&1; then
    systemd-run --quiet --collect --unit "vg-$name" "$@"
  else
    env -i "PATH=$PATH" nohup "$@" > "$VG_RUN/$name.log" 2>&1 < /dev/null &
    echo $! > "$VG_RUN/$name.pid"
  fi
  say "started $name"
}

say "generation $GENERATION restored and its gate passed: going on from it, under the operator's policy"
cp -a "$RESTORED" "$VG_MODEL"

tee_flags=(--tee "$VG_TEE")
if [ "$VG_TEE" = simulated ]; then
  tee_flags+=(--tee-seed "${VG_TEE_SEED:?}" --workload-descriptor "${VG_TEE_DESCRIPTOR:?}")
fi
custodians=(--custodian-verifiers "$VG_VERIFIERS")
if [ -n "${VG_WORD_CA:-}" ]; then custodians+=(--custodian-ca "$VG_WORD_CA"); else custodians+=(--insecure-simulated-custodians); fi
start sentinel "$VG_ACPCTL" sentinel watch --content-dir "$VG_MODEL" --outbox "$VG_OUTBOX" \
  --policy "$VG_POLICY" --operator-pub "$VG_OPERATOR_PUB" --operator-kid operator-1 "${custodians[@]}" \
  --key "$VG_SENTINEL_KEY" "${tee_flags[@]}" --parent "$BUNDLE" \
  --tripwire "$VG_CANARY" --interval "${VG_INTERVAL:-3s}" --settle "${VG_SETTLE:-4s}" --ask-every "${VG_ASK_EVERY:-5s}"

for v in VG_WHERE VG_MODEL VG_RUN VG_PYTHON VG_WORKER; do printf 'export %s=%q\n' "$v" "${!v}"; done > "$VG_RUN/go-on.env"
if [ "$VG_WHERE" = cloud ]; then
  : "${VG_BASE:?}" "${VG_STEPS:?}"
  for v in VG_BASE VG_STEPS; do printf 'export %s=%q\n' "$v" "${!v}"; done >> "$VG_RUN/go-on.env"
fi
start train bash "$0" train "$VG_RUN/go-on.env"

echo "from generation $GENERATION since $(date -u +%Y-%m-%dT%H:%M:%SZ)" > "$VG_RUN/going-on"
say "this machine goes on: its sentinel and its training are started"
