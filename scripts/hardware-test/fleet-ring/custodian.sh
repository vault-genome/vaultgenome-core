#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# A custodian of the ring — or the machine of the reserve —, on its own
# machine: what it is made of before the operator signs the policy. The
# runner calls it in the machine's home (lib.sh, on), with the machine's
# environment: VG_KID (its name in the policy), VG_BIN, VG_TEE, VG_ADDR,
# VG_PORTS (its vault, its API, its health, and where it answers its word),
# VG_RESERVE (yes when the policy names a reserve: every machine keeps the
# re-dealings of its set). The operator has put beside it the ring's anchors
# (anchors.json: anchors.py), the bundle of the fleet's certificates
# (fleet-cas.pem), the operator's key and the deployment's transport
# (transport/: a client's certificate, the token). sagvd failover itself is
# started by the runner.
#
#   custodian.sh provision   its keys, its share keys' escrow, its
#                            configuration, its word's certificate, and what
#                            it prints of itself for the policy
#   custodian.sh registry    its registry of verifiers and its allow list,
#                            again, from the anchors the operator has given it
#                            since: every machine of the ring's
set -euo pipefail
H="$PWD"
KIT_DIR="$(cd "$(dirname "$0")" && pwd)"
# registry: what verifies the ring's reports, and what this custodian
# releases a share to (verifiers.py).
registry() { python3 "$KIT_DIR/verifiers.py" "$H/anchors.json" "$H" "$H/verifiers.json" "$H/allow.json"; }
case "${1:-}" in
  provision) ;;
  registry) registry; exit 0 ;;
  *) echo "custodian.sh: provision or registry" >&2; exit 2 ;;
esac

# The keys its shares are dealt to, and its re-dealings, are its own: no
# other user of the machine reads them (sagvd holds it to that).
mkdir -p live
mkdir -m 700 share-keys
[ "${VG_RESERVE:-no}" != yes ] || mkdir -m 700 re-dealings
"$VG_BIN/keygen" -out "$H/tree" -quiet
# The certificate it answers its word under, made here for the address it
# answers at; its key stays here. The others hold it to the operator's
# bundle of the custodians' certificates (word-cas.pem).
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 7 -subj "/CN=$VG_KID" \
  -addext "subjectAltName=IP:$VG_ADDR" -keyout word.key -out word.crt 2> /dev/null
chmod 600 word.key
# What verifies the fleet's reports, by the anchors of the servers the
# operator has given it so far: the policy's entry of each server pins its
# own machine beside them.
registry
# config <with custody: yes|no>: sagvd's configuration — without the
# custodian's part for the escrow to be made under, with it after.
config() {
  local vault api health word
  read -r vault api health word <<< "$VG_PORTS"
  WITH="$1" VAULT="$vault" API="$api" HEALTH="$health" WORD="$word" python3 - "$H" <<'PY'
import json, os, sys
H, e = sys.argv[1], os.environ
t, tr = H + "/tree", H + "/transport"
cfg = {
    "genome": {"gate": {"atol": 1e-2, "rtol": 1e-3, "max_non_critical_outliers": 0}},
    "audit": {},
    "vault": {"listen_address": e["VG_ADDR"] + ":" + e["VAULT"],
              "tls": {"enabled": True, "server_cert": t + "/sagvd/tls/server.crt", "server_key": t + "/sagvd/tls/server.key",
                      "client_cas": t + "/shared/tls/ca.crt"}},
    "http_api": {"listen_address": e["VG_ADDR"] + ":" + e["API"], "bearer_token_file": t + "/sagvd/api_token"},
    "tee": {"workload_descriptor": "sagvd-fleet-ring-custodian-v1", "seed_path": t + "/sagvd/tee_seed", "insecure_simulation": True,
            "peer": {"public_key_path": t + "/sagvd/peer_worker_pubkey", "measurement_path": t + "/sagvd/peer_worker_measurement"}},
    "keys": {"authority_signing": {"kid": e["VG_KID"], "seed_path": t + "/sagvd/authority_signing_seed"},
             "audit_signing": {"kid": e["VG_KID"] + "-audit", "seed_path": t + "/sagvd/audit_signing_seed"},
             "session_sealing": {"kid": "session-sealing", "material_path": t + "/shared/sealing.key"}},
    "workers": {"registry_path": t + "/shared/workers.json"},
    "health": {"listen_address": e["VG_ADDR"] + ":" + e["HEALTH"]},
    "log": {"level": "debug", "format": "json"},
}
xc = {"enabled": True, "audit_log_path": H + "/xcc-audit.db",
      "operator_stop": {"kid": "operator-1", "public_key_path": H + "/operator.pem", "list_path": H + "/stop.json"},
      "policy_version": "fleet-ring-v1", "insecure_simulated_destinations": True,
      "policy_allow_list_path": H + "/allow.json", "verifier_registry_path": H + "/verifiers.json",
      "transport_bearer_token": open(tr + "/api_token").read().strip(), "request_timeout_seconds": 10,
      # A custodian reaches the fleet's servers with a client certificate of
      # the deployment's CA, and holds each to the fleet's bundle.
      "transport_tls": {"enabled": True, "client_cert": tr + "/client.crt", "client_key": tr + "/client.key", "ca_bundle": H + "/fleet-cas.pem"}}
if e["WITH"] == "yes":
    xc["key_escrow_path"] = H + "/escrow.sealed"
    # It answers its word over TLS under its own CA, and holds the other
    # machines to the operator's bundle of theirs.
    custody = {"keys_dir": H + "/share-keys", "listen_address": e["VG_ADDR"] + ":" + e["WORD"],
               "tls": {"enabled": True, "server_cert": H + "/word.crt", "server_key": H + "/word.key"},
               "peer_ca": H + "/word-cas.pem"}
    if e.get("VG_RESERVE") == "yes":
        custody["redealings_dir"] = H + "/re-dealings"
    xc["custody"] = custody
cfg["crosscloud"] = xc
json.dump(cfg, open(H + ("/sagvd.json" if e["WITH"] == "yes" else "/sagvd-provision.json"), "w"), indent=2)
PY
}
config no
"$VG_BIN/sagvd" escrow-provision -config "$H/sagvd-provision.json" -out "$H/escrow.sealed" -pub "$H/escrow-local.pem" > escrow.json
config yes
"$VG_BIN/sagvd" identity -config "$H/sagvd.json" > identity.json
cp word.crt word-ca.pem
read -r _ _ _ word <<< "$VG_PORTS"
echo "https://$VG_ADDR:$word" > endpoint.txt
