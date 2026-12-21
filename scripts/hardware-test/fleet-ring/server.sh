#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# A server of the fleet, on its own machine: what it is made of before the
# operator signs the policy, and what is done to it in a run. The runner
# calls it in the machine's home (lib.sh, on), with the machine's
# environment: VG_INDEX (its place in the fleet's list), VG_BIN, VG_TEE,
# VG_ADDR and VG_PORTS (its API and its health), VG_RUN (where the run's
# machines stand, for what it serves to name). acp-bootstrap itself is
# started by the runner.
#
#   server.sh provision        its sentinel's key, its tripwire armed on the
#                              record, its configuration, and what it prints
#                              of itself for the policy (identity.json)
#   server.sh registry         its registry of verifiers, from the ring's
#                              anchors the operator has given it
#                              (anchors.json): what it holds the other
#                              servers and the custodians to on real chips
#   server.sh hold-gate        its gate waits: a restore stands at it
#   server.sh let-gate-go      and is let through
#   server.sh stop-copies <chain>   its copy of that chain takes nothing more,
#                              as a disk that takes nothing
#   server.sh mend-copies <chain>   and takes again
set -euo pipefail
H="$PWD"
KIT_DIR="$(cd "$(dirname "$0")" && pwd)"
cmd="${1:?server.sh: provision, registry, hold-gate, let-gate-go, stop-copies or mend-copies}"

# model_tree <dir>: a tree in a genome's shape — the description, two
# fixtures with their references, the weights as a file — where a machine
# has no model: what the hand trains on and the gate holds a restore to.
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

provision() {
  mkdir -p live chains restored armed model
  local port_http port_health
  read -r port_http port_health <<< "$VG_PORTS"
  # Its chip: on a workstation, a simulated TEE of its own, on the fleet's
  # image (one workload descriptor for every server).
  head -c 32 /dev/urandom > tee.seed && chmod 600 tee.seed
  # Its certificate, made here for the address it answers at; its key
  # stays here. Every machine that asks it holds it to the operator's
  # bundle of the fleet's certificates (fleet-cas.pem).
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 7 -subj "/CN=server-$VG_INDEX" \
    -addext "subjectAltName=IP:$VG_ADDR" -keyout server.key -out server.crt 2> /dev/null
  chmod 600 server.key
  "$VG_BIN/acpctl" sentinel keygen --out sentinel.seed --pub sentinel.pem
  printf 'no process reads this\n' > canary && chmod 600 canary
  # The tripwire is armed before the policy is signed, and the policy names
  # the record (ADR 0043): every turn's sentinel of this server stands on it.
  "$VG_BIN/acpctl" sentinel arm --outbox armed --key sentinel.seed --tripwire "$H/canary" > armed.json
  # The ring starts on server 1, with the model as provisioned; the others
  # have nothing until a move restores it there.
  [ "$VG_INDEX" != 1 ] || model_tree "$H/model"
  # The gate's door answers each fixture of the restored genome with the
  # reference it holds, as the right model would — and waits while the
  # runner holds the gate (gate.hold).
  cat > door.sh <<EOF
#!/bin/sh
cat > /dev/null
while [ -e "$H/gate.hold" ]; do sleep 0.2; done
exec python3 -c "import json,sys; fx = json.load(open(sys.argv[1] + '/fixtures.json'))['fixtures']; print(json.dumps({'outputs': {f['id']: f['expected'] for f in fx}}))" "\$1"
EOF
  chmod 755 door.sh
  # Training, while the hand lets it run: new weights every twelve seconds,
  # written whole and put in place. The sentinel seals a state that has not
  # changed for its settle (4 s), looking once in its interval (3 s): a
  # state that lasts longer than the two is sealed.
  local weights="$H/model/adapter/adapter_model.safetensors"
  TRAIN="trap 'exit 0' TERM; i=0; while :; do i=\$((i+1)); echo \"lora weights, epoch \$i\" > $weights.next && mv $weights.next $weights; sleep 12; done" \
  PORT_HTTP="$port_http" PORT_HEALTH="$port_health" python3 - "$H" <<'PY'
import json, os, sys
H, e = sys.argv[1], os.environ
tree = H + "/tree"
cfg = {
    "http": {"listen_address": e["VG_ADDR"] + ":" + e["PORT_HTTP"], "bearer_token_file": H + "/api_token",
             "tls": {"enabled": True, "server_cert": H + "/server.crt", "server_key": H + "/server.key",
                     "client_cas": tree + "/shared/tls/ca.crt"}},
    "tee": {"provider": e["VG_TEE"], "insecure_simulation": True, "workload_descriptor": "acp-bootstrap-destination-v1",
            "seed_path": H + "/tee.seed"},
    "source_authority": {},
    "custody": {"policy_path": H + "/policy.json", "operator_kid": "operator-1", "operator_public_key_path": H + "/operator.pem",
                "insecure_simulated_custodians": True},
    "genome": {
        "restore_dir": H + "/restored", "rescan_seconds": 1,
        "gate": {"command": [H + "/door.sh", "{genome}"], "atol": 0.01, "rtol": 0.001, "required": True},
        "ring": {
            "server": int(e["VG_INDEX"]), "sentinel_key": H + "/sentinel.seed", "chains_dir": H + "/chains", "model_dir": H + "/model",
            "train": {"command": ["sh", "-c", e["TRAIN"]]},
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
    "health": {"listen_address": e["VG_ADDR"] + ":" + e["PORT_HEALTH"]},
    "log": {"level": "debug", "format": "json"},
}
json.dump(cfg, open(H + "/config.json", "w"), indent=2)
PY
  "$VG_BIN/acp-bootstrap" identity -config "$H/config.json" -fleet > identity.json
  python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); print(d["arming"])' armed.json > arming.txt
  echo "https://$VG_ADDR:$port_http" > endpoint.txt
}

case "$cmd" in
  provision) provision ;;
  registry) python3 "$KIT_DIR/verifiers.py" "$H/anchors.json" "$H" "$H/verifiers.json" ;;
  hold-gate) touch gate.hold ;;
  let-gate-go) rm -f gate.hold ;;
  stop-copies) chmod 0500 "chains/${2:?the chain}" ;;
  mend-copies) chmod 0700 "chains/${2:?the chain}" ;;
  *) echo "server.sh: no command $cmd" >&2; exit 2 ;;
esac
