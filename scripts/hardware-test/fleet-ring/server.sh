#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# A server of the fleet, on its own machine: what it is made of before the
# operator signs the policy, and what is done to it in a run. The runner
# calls it in the machine's home (lib.sh, on), with the machine's
# environment: VG_INDEX (its place in the fleet's list), VG_BIN, VG_TEE (its
# chip's family: simulated on a workstation, a family of real chips on a
# machine of the clouds — gcp-sev-snp, gcp-sev-snp-vtpm, aws-sev-snp,
# azure-sev-snp), VG_ADDR (the address the policy names it at, and its
# certificate),
# VG_LISTEN (where it listens; VG_ADDR when unset) and VG_PORTS (its API and
# its health, which only the machine itself asks). acp-bootstrap itself is
# started by the runner.
#
#   server.sh provision        its sentinel's key, its tripwire armed on the
#                              record, its configuration, and what it prints
#                              of itself for the policy (identity.json)
#   server.sh config           its configuration alone, for the family of
#                              chip its environment names
#   server.sh registry         its registry of verifiers, from the ring's
#                              anchors the operator has given it
#                              (anchors.json): what it holds the other
#                              servers and the custodians to on real chips
#   server.sh chip             (a real chip) what its reports are read
#                              through, its AMD product and its chain
#   server.sh prefetch         (Compute Engine, Azure) its chip's certificate, ahead
#   server.sh processor        (a machine) its processors' model names, as its statement names them
#   server.sh runtime          (a machine of the clouds) the model's runtime:
#                              python and the worker, the base model
#   server.sh hold-gate        its gate waits: a restore stands at it
#   server.sh let-gate-go      and is let through
#   server.sh stop-copies <chain>   its copy of that chain takes nothing more,
#                              as a disk that takes nothing
#   server.sh mend-copies <chain>   and takes again
# shellcheck source-path=SCRIPTDIR
set -euo pipefail
H="$PWD"
KIT_DIR="$(cd "$(dirname "$0")" && pwd)"
cmd="${1:?server.sh: provision, config, registry, hold-gate, let-gate-go, stop-copies or mend-copies}"

# model_tree <dir>: a tree in a genome's shape — the description, two
# fixtures with their references, the weights as a file — where a machine
# has no model: what the hand trains on and the gate holds a restore to.
# On a machine of the clouds the model's runtime is the training kits' own
# (gcp-failover/common.sh: python, the worker, the base model; and the
# recipe, training-continuity/recipe.sh), which the runner put beside this
# kit.
real() { [ "$VG_TEE" != simulated ]; }
# shellcheck source=chip.sh
. "$KIT_DIR/chip.sh"
if real; then
  # shellcheck source=../gcp-failover/common.sh
  . "$KIT_DIR/../gcp-failover/common.sh"
  # shellcheck source=../training-continuity/recipe.sh
  . "$KIT_DIR/../training-continuity/recipe.sh"
fi

model_tree() {
  mkdir -p "$1/adapter"
  python3 - "$1" <<'PY'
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
  echo "lora weights, as provisioned" > "$1/adapter/adapter_model.safetensors"
}

# config: acp-bootstrap's configuration of this server, by its environment
# alone — the family of its chip among it. That the program takes what is
# written here for every family is held by its own test
# (cmd/acp-bootstrap/kit_config_test.go), before any machine is paid for.
config() {
  local port_http port_health train=""
  read -r port_http port_health <<< "$VG_PORTS"
  # Training, while the hand lets it run: on a machine the recipe's
  # (train.sh); on a workstation new weights every twelve seconds, written
  # whole and put in place. The sentinel seals a state that has not changed
  # for its settle (4 s), looking once in its interval (3 s): a state that
  # lasts longer than the two is sealed.
  local weights="$H/model/adapter/adapter_model.safetensors"
  ! real || train='["/bin/bash", "'"$H"'/train.sh"]'
  TRAIN="trap 'exit 0' TERM; i=0; while :; do i=\$((i+1)); echo \"lora weights, epoch \$i\" > $weights.part && mv $weights.part $weights; sleep 12; done" \
  TRAIN_COMMAND="$train" \
  PORT_HTTP="$port_http" PORT_HEALTH="$port_health" python3 - "$H" <<'PY'
import json, os, sys
H, e = sys.argv[1], os.environ
tree = H + "/tree"
family = e["VG_TEE"]
custody = {"policy_path": H + "/policy.json", "operator_kid": "operator-1", "operator_public_key_path": H + "/operator.pem"}
gate = {"command": [H + "/door.sh", "{genome}"], "atol": 0.01, "rtol": 0.001, "required": True}
if family == "simulated":
    tee = {"provider": family, "insecure_simulation": True, "workload_descriptor": "acp-bootstrap-destination-v1", "seed_path": H + "/tee.seed"}
    custody["insecure_simulated_custodians"] = True
    train = {"command": ["sh", "-c", e["TRAIN"]]}
else:
    # The machine's chip signs its reports, and seals its key files
    # (seal-keys); what it holds every other machine of the ring to is the
    # registry the ring's anchors build (server.sh registry).
    tee = {"provider": family, "workload_descriptor": "acp-bootstrap-destination-v1"}
    if family == "azure-sev-snp":
        # The boot without PCR 10, which is IMA's and moves as files are
        # read, as `acpctl provision` writes it (ADR 0037).
        tee["vtpm_quote_pcrs"] = tee["vtpm_seal_pcrs"] = "sha256:0,1,2,3,4,5,6,7,8,9,11,12,13,14"
    custody["custodian_verifiers"] = H + "/verifiers.json"
    gate["timeout_seconds"] = 300
    train = {"command": json.loads(e["TRAIN_COMMAND"])}
cfg = {
    "http": {"listen_address": e.get("VG_LISTEN", e["VG_ADDR"]) + ":" + e["PORT_HTTP"], "bearer_token_file": H + "/api_token",
             "tls": {"enabled": True, "server_cert": H + "/server.crt", "server_key": H + "/server.key",
                     "client_cas": tree + "/shared/tls/ca.crt"}},
    "tee": tee,
    "source_authority": {},
    "custody": custody,
    "genome": {
        "restore_dir": H + "/restored", "rescan_seconds": 1,
        "gate": gate,
        "ring": {
            "server": int(e["VG_INDEX"]), "sentinel_key": H + "/sentinel.seed", "chains_dir": H + "/chains", "model_dir": H + "/model",
            "train": train,
            # The servers ask one another as the custodians ask them: each
            # held to the fleet's bundle, with a client certificate of the
            # deployment's CA.
            "transport": {"tls": {"enabled": True, "client_cert": tree + "/acp-compute/tls/client.crt",
                                  "client_key": tree + "/acp-compute/tls/client.key", "ca_bundle": H + "/fleet-cas.pem"}},
            # The custodians answer their words over TLS, each under its own
            # CA: the operator's bundle of them is what they are held to.
            "sentinel": {"tripwires": [H + "/canary"], "arming": H + "/armed/arming.json", "custodian_ca": H + "/word-cas.pem"},
        },
    },
    "health": {"listen_address": "127.0.0.1:" + e["PORT_HEALTH"]},
    "log": {"level": "debug", "format": "json"},
}
json.dump(cfg, open(H + "/config.json", "w"), indent=2)
PY
}

provision() {
  mkdir -p live chains restored armed model
  local port_http
  read -r port_http _ <<< "$VG_PORTS"
  # Its chip: on a workstation a simulated TEE of its own, on the fleet's
  # image (one workload descriptor for every server); on a machine of the
  # clouds the machine's own, which signs its reports.
  real || { head -c 32 /dev/urandom > tee.seed && chmod 600 tee.seed; }
  # Its certificate, made here for the address it answers at, to outlive
  # the policy; its key stays here. Every machine that asks it holds it to
  # the operator's bundle of the fleet's certificates (fleet-cas.pem).
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 45 -subj "/CN=server-$VG_INDEX" \
    -addext "subjectAltName=IP:$VG_ADDR" -keyout server.key -out server.crt 2> /dev/null
  chmod 600 server.key
  "$VG_BIN/acpctl" sentinel keygen --out sentinel.seed --pub sentinel.pem
  printf 'no process reads this\n' > canary && chmod 600 canary
  # The tripwire is armed before the policy is signed, and the policy names
  # the record (ADR 0043): every turn's sentinel of this server stands on it.
  "$VG_BIN/acpctl" sentinel arm --outbox armed --key sentinel.seed --tripwire "$H/canary" > armed.json
  # The ring starts on server 1, with the model as provisioned; the others
  # have nothing until a move restores it there. On a machine, the recipe's
  # first generation.
  if [ "$VG_INDEX" = 1 ]; then
    if real; then
      # The recipe's, with as many threads as the machine has vCPUs: eight
      # on the stage's servers, as the recipe has it, four on the
      # rehearsal's. The genome carries them: every server that trains it
      # on, and every gate that runs it, runs it with the same.
      local recipe=("${RECIPE[@]}") i
      for i in "${!recipe[@]}"; do [ "${recipe[$i]}" != --threads ] || recipe[i+1]="$(nproc)"; done
      rm -rf "$H/model"
      vg finetune --base /opt/base --base-name "$BASE_REPO" "${DATA[@]}" --out "$H/model" "${recipe[@]}" --steps "$STEPS_0" > live/first-genome.json 2> live/first-genome.log
    else
      model_tree "$H/model"
    fi
  fi
  # The gate's door answers each fixture of the restored genome with the
  # reference it holds, as the right model would — and waits while the
  # runner holds the gate (gate.hold).
  if real; then
    # On a machine the model's own door, which runs the restored genome on
    # every fixture — waiting, as on a workstation, while the runner holds
    # the gate.
    cat > door.sh <<EOF
#!/bin/sh
while [ -e "$H/gate.hold" ]; do sleep 0.2; done
PYTHONPATH=/opt/worker TOKENIZERS_PARALLELISM=false exec /opt/vg/bin/python -m vg_genome door --genome "\$1" --base /opt/base --device cpu
EOF
  else
    cat > door.sh <<EOF
#!/bin/sh
cat > /dev/null
while [ -e "$H/gate.hold" ]; do sleep 0.2; done
exec python3 -c "import json,sys; fx = json.load(open(sys.argv[1] + '/fixtures.json'))['fixtures']; print(json.dumps({'outputs': {f['id']: f['expected'] for f in fx}}))" "\$1"
EOF
  fi
  chmod 755 door.sh
  if real; then
    # On a machine the recipe goes on, eighty steps a generation, from the
    # step the genome says it is at; the next state takes the model's place
    # in two renames, which a stop (SIGTERM, to the whole group) does not
    # part: the renames ignore it, and a stop that comes in between is kept,
    # and ends training once the model is whole again. The names that begin
    # with .ring- behind the model's are the server's own, not training's.
    cat > train.sh <<EOF
#!/bin/bash
set -u
M="$H/model"
while :; do
  step=\$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["training"]["step"])' "\$M/genome.json")
  rm -rf "\$M.trained"
  PYTHONPATH=/opt/worker TOKENIZERS_PARALLELISM=false /opt/vg/bin/python -m vg_genome finetune --continue "\$M" --base /opt/base --steps \$((step + 80)) --out "\$M.trained" >> "$H/live/train.json" 2>> "$H/live/train.log" || exit 1
  stop=no
  trap 'stop=yes' TERM
  ( trap '' TERM; mv "\$M" "\$M.replaced" && mv "\$M.trained" "\$M" && rm -rf "\$M.replaced" )
  trap - TERM
  [ "\$stop" = no ] || exit 0
done
EOF
    chmod 755 train.sh
  fi
  config
  if real; then
    # Its key files sealed to this chip, before it prints what it is.
    "$VG_BIN/acp-bootstrap" seal-keys -config "$H/config.json" > live/seal-keys.json
    # What a vTPM measured of this boot, for the ring's anchors.
    case "$VG_TEE" in gcp-sev-snp-vtpm | azure-sev-snp) "$VG_BIN/acp-bootstrap" identity -config "$H/config.json" > boot.json ;; esac
  fi
  "$VG_BIN/acp-bootstrap" identity -config "$H/config.json" -fleet > identity.json
  python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["arming"])' armed.json > arming.txt
  echo "https://$VG_ADDR:$port_http" > endpoint.txt
}

case "$cmd" in
  provision) provision ;;
  config) config ;;
  registry) python3 "$KIT_DIR/verifiers.py" "$H/anchors.json" "$H" "$H/verifiers.json" ;;
  chip) chip_ready; chip_chain ;;
  prefetch) chip_prefetch ;;
  processor) chip_processor ;;
  runtime)
    # What the runtime is made of, as pip froze it, in live/.
    mkdir -p live /opt/worker && tar -xzf worker.tgz -C /opt/worker
    OUT="$H/live" python_runtime https://download.pytorch.org/whl/cpu
    base_model ;;
  hold-gate) touch gate.hold ;;
  let-gate-go) rm -f gate.hold ;;
  # On a machine of the clouds the daemons are root, whom a directory's mode
  # does not stop: the copy is made immutable there, and mutable again.
  stop-copies) if real; then chattr +i "chains/${2:?the chain}"; else chmod 0500 "chains/${2:?the chain}"; fi ;;
  mend-copies) if real; then chattr -i "chains/${2:?the chain}"; else chmod 0700 "chains/${2:?the chain}"; fi ;;
  *) echo "server.sh: no command $cmd" >&2; exit 2 ;;
esac
