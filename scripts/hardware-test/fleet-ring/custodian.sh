#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# A custodian of the ring — or the machine of the reserve —, on its own
# machine: what it is made of before the operator signs the policy. The
# runner calls it in the machine's home (lib.sh, on), with the machine's
# environment: VG_KID (its name in the policy), VG_BIN, VG_TEE (its chip's
# family: simulated on a workstation, a family of real chips on a machine of
# the clouds), VG_ADDR (the
# address the policy names it at, and its certificate), VG_LISTEN (where it
# answers its word and the consoles; VG_ADDR when unset), VG_PORTS (its vault,
# its API, its health — which only the machine itself asks —, where it answers
# its word, and where the consoles of the fleet's people),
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
#   custodian.sh config <yes|no>  its configuration alone, with the
#                            custodian's part or without, for the family of
#                            chip its environment names
#   custodian.sh chip        (a real chip) what its reports are read through,
#                            its AMD product and its chain
#   custodian.sh prefetch    (Compute Engine, Azure) its chip's certificate, ahead
#   custodian.sh registry    its registry of verifiers and its allow list,
#                            again, from the anchors the operator has given it
#                            since: every machine of the ring's
# shellcheck source-path=SCRIPTDIR
set -euo pipefail
H="$PWD"
KIT_DIR="$(cd "$(dirname "$0")" && pwd)"
# shellcheck source=chip.sh
. "$KIT_DIR/chip.sh"
# registry: what verifies the ring's reports, and what this custodian
# releases a share to (verifiers.py).
registry() { python3 "$KIT_DIR/verifiers.py" "$H/anchors.json" "$H" "$H/verifiers.json" "$H/allow.json"; }
# config <with custody: yes|no>: sagvd's configuration, for the family of
# chip the environment names — without the custodian's part for the escrow to
# be made under, with it after. That the program takes what is written here
# for every family is held by its own test (cmd/sagvd/kit_config_test.go),
# before any machine is paid for.
config() {
  local vault api health word console
  read -r vault api health word console <<< "$VG_PORTS"
  WITH="$1" VAULT="$vault" API="$api" HEALTH="$health" WORD="$word" CONSOLE="$console" python3 - "$H" <<'PY'
import json, os, sys
H, e = sys.argv[1], os.environ
t, tr = H + "/tree", H + "/transport"
family = e["VG_TEE"]
if family == "simulated":
    tee = {"workload_descriptor": "sagvd-fleet-ring-custodian-v1", "seed_path": t + "/sagvd/tee_seed", "insecure_simulation": True,
           "peer": {"public_key_path": t + "/sagvd/peer_worker_pubkey", "measurement_path": t + "/sagvd/peer_worker_measurement"}}
else:
    # The peer of a release host is the worker of its Return Path, and a
    # custodian has none: the section is there because a configuration has
    # one. It names this machine's own family, with what a peer of that
    # family is asked for — as authority-quorum's custodian does.
    peer = {"provider": family, "measurement_path": H + "/peer.meas", "amd_cert_chain_path": H + "/" + open(H + "/chain").read().strip()}
    if family != "aws-sev-snp":
        peer["vcek_cache_dir"] = H + "/vcek-cache"
    if family in ("gcp-sev-snp-vtpm", "azure-sev-snp"):
        peer["pcr_digests"] = ["00" * 32]
    tee = {"workload_descriptor": "sagvd-fleet-ring-custodian-v1", "provider": family, "peer": peer}
    if family == "azure-sev-snp":
        # The boot without PCR 10, which is IMA's and moves as files are
        # read, as `acpctl provision` writes it (ADR 0037).
        tee["vtpm_quote_pcrs"] = tee["vtpm_seal_pcrs"] = "sha256:0,1,2,3,4,5,6,7,8,9,11,12,13,14"
cfg = {
    "genome": {"gate": {"atol": 1e-2, "rtol": 1e-3, "max_non_critical_outliers": 0}},
    "audit": {},
    "vault": {"listen_address": "127.0.0.1:" + e["VAULT"],
              "tls": {"enabled": True, "server_cert": t + "/sagvd/tls/server.crt", "server_key": t + "/sagvd/tls/server.key",
                      "client_cas": t + "/shared/tls/ca.crt"}},
    "http_api": {"listen_address": "127.0.0.1:" + e["API"], "bearer_token_file": t + "/sagvd/api_token"},
    "tee": tee,
    "keys": {"authority_signing": {"kid": e["VG_KID"], "seed_path": t + "/sagvd/authority_signing_seed"},
             "audit_signing": {"kid": e["VG_KID"] + "-audit", "seed_path": t + "/sagvd/audit_signing_seed"},
             "session_sealing": {"kid": "session-sealing", "material_path": t + "/shared/sealing.key"}},
    "workers": {"registry_path": t + "/shared/workers.json"},
    "health": {"listen_address": "127.0.0.1:" + e["HEALTH"]},
    "log": {"level": "debug", "format": "json"},
}
xc = {"enabled": True, "audit_log_path": H + "/xcc-audit.db",
      "operator_stop": {"kid": "operator-1", "public_key_path": H + "/operator.pem", "list_path": H + "/stop.json"},
      "policy_version": "fleet-ring-v1",
      "policy_allow_list_path": H + "/allow.json", "verifier_registry_path": H + "/verifiers.json",
      "transport_bearer_token": open(tr + "/api_token").read().strip(), "request_timeout_seconds": 10,
      # A custodian reaches the fleet's servers with a client certificate of
      # the deployment's CA, and holds each to the fleet's bundle.
      "transport_tls": {"enabled": True, "client_cert": tr + "/client.crt", "client_key": tr + "/client.key", "ca_bundle": H + "/fleet-cas.pem"}}
if family == "simulated":
    xc["insecure_simulated_destinations"] = True
if e["WITH"] == "yes":
    xc["key_escrow_path"] = H + "/escrow.sealed"
    # It answers its word over TLS under its own CA, and holds the other
    # machines to the operator's bundle of theirs; and the consoles of the
    # fleet's people, under a certificate it issues itself (ADR 0046).
    listen = e.get("VG_LISTEN", e["VG_ADDR"]) + ":"
    custody = {"keys_dir": H + "/share-keys", "listen_address": listen + e["WORD"],
               "tls": {"enabled": True, "server_cert": H + "/word.crt", "server_key": H + "/word.key"},
               "peer_ca": H + "/word-cas.pem",
               "console": {"listen_address": listen + e["CONSOLE"], "dir": H + "/console"}}
    if e.get("VG_RESERVE") == "yes":
        custody["redealings_dir"] = H + "/re-dealings"
    xc["custody"] = custody
cfg["crosscloud"] = xc
json.dump(cfg, open(H + ("/sagvd.json" if e["WITH"] == "yes" else "/sagvd-provision.json"), "w"), indent=2)
PY
}
case "${1:-}" in
  provision) ;;
  config) config "${2:?custodian.sh config: yes or no}"; exit 0 ;;
  registry) registry; exit 0 ;;
  chip) chip_ready; chip_chain; exit 0 ;;
  prefetch) chip_prefetch; exit 0 ;;
  *) echo "custodian.sh: provision, config, registry, chip or prefetch" >&2; exit 2 ;;
esac

# The keys its shares are dealt to, and its re-dealings, are its own: no
# other user of the machine reads them (sagvd holds it to that).
mkdir -p live
mkdir -m 700 share-keys
[ "${VG_RESERVE:-no}" != yes ] || mkdir -m 700 re-dealings
"$VG_BIN/keygen" -out "$H/tree" -quiet
# The certificate it answers its word under, made here for the address it
# answers at, to outlive the policy; its key stays here. The others hold it
# to the operator's bundle of the custodians' certificates (word-cas.pem).
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 45 -subj "/CN=$VG_KID" \
  -addext "subjectAltName=IP:$VG_ADDR" -keyout word.key -out word.crt 2> /dev/null
chmod 600 word.key
# What verifies the fleet's reports, by the anchors of the servers the
# operator has given it so far: the policy's entry of each server pins its
# own machine beside them.
registry
[ "$VG_TEE" = simulated ] || head -c 48 /dev/zero > peer.meas
config no
# Its keys sealed to its chip, as a release's operator seals them.
[ "$VG_TEE" = simulated ] || "$VG_BIN/sagvd" seal-keys -config "$H/sagvd-provision.json" > live/seal-keys.json
"$VG_BIN/sagvd" escrow-provision -config "$H/sagvd-provision.json" -out "$H/escrow.sealed" -pub "$H/escrow-local.pem" > escrow.json
config yes
[ "$VG_TEE" = simulated ] || "$VG_BIN/sagvd" seal-keys -config "$H/sagvd.json" > live/seal-keys-2.json
"$VG_BIN/sagvd" identity -config "$H/sagvd.json" > identity.json
cp word.crt word-ca.pem
read -r _ _ _ word console <<< "$VG_PORTS"
echo "https://$VG_ADDR:$word" > endpoint.txt
echo "$VG_ADDR:$console" > console.txt
