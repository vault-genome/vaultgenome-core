#!/bin/bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The authority-quorum kit's STANDBY (machine B): the destination
# (acp-bootstrap) under custody (ADR 0042, decisions 6 and 9). It is given
# the operator's policy in place of one authority's key. No custodian
# holds a genome's key, so none can release it: each releases its own
# share, and the key comes to be here, inside this machine's TEE, once two
# shares have come from two custodians.
#
# Between failovers it answers the custodians, under its chip's report,
# which is the newest generation it holds whole: a custodian destroys a
# key only on that word. It reads every bundle once for it.
#
# This script starts the destination and replicates the primary's outbox
# into its bundle directory. Then it looks: the restore's record, the
# releases the receipt names, the restored files against the primary's,
# and — where the model runs — the question answered from the restored
# genome.
#
# vg-mode=behind: this machine's copy stops at generation 0. Two newer
# generations stand at the primary and with the custodians when the
# primary is lost; generation 0 is what must come back.
# vg-mode=alone: one custodian is left. Nothing may be restored here.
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
  VG_ADDR=$(md network-interfaces/0/ip)
  VG_PORTS="8443 8444"
else
  LIB="$(cd "$(dirname "$0")" && pwd)/lib.sh"
fi
LEG=standby; OUT="$VG_H/out"; REPLICA="$VG_H/replica"; RESTORED="$VG_H/restored"
mkdir -p "$OUT" "$REPLICA" "$VG_H/transport"; cd "$VG_H"
exec > >(tee -a "$VG_H/console.log") 2>&1
# shellcheck source=lib.sh
. "$LIB"
trap 'finish FAILED' ERR
set -eE
read -r API_PORT HEALTH_PORT <<< "$VG_PORTS"
export API_PORT HEALTH_PORT

step "inputs (mode: $VG_MODE)"
if [ "$VG_WHERE" = cloud ]; then
  for b in acp-bootstrap acpctl; do gcs_get "in/$b" "/usr/local/bin/$b" && chmod +x "/usr/local/bin/$b"; done
  mkdir -p /opt/worker && gcs_get in/worker.tgz /root/worker.tgz && tar -xzf /root/worker.tgz -C /opt/worker
  { echo "instance=$(md name)"; echo "zone=$(md zone | awk -F/ '{print $NF}')"; echo "machine=$(md machine-type | awk -F/ '{print $NF}')"; } > "$OUT/metadata.txt"
  { uname -a; lscpu; } > "$OUT/system.txt" 2>&1
  step "python runtime (CPU) and base model: the gate and the answer run the model here"
  python_runtime https://download.pytorch.org/whl/cpu
  base_model
else
  head -c 32 /dev/urandom > "$VG_H/tee.seed"; chmod 600 "$VG_H/tee.seed"
fi

step "configfs-tsm (the chip's reports)"
tsm "$OUT/tsm.txt"

step "wait for the operator: its key, and this destination's TLS material and token"
await handoff/operator/operator.pem "$VG_H/operator.pem" 1200
for f in server.crt server.key ca.crt xcc_token client.crt client.key; do await "handoff/operator/transport/$f" "$VG_H/transport/$f" 1200; done
chmod 600 "$VG_H/transport/server.key" "$VG_H/transport/xcc_token" "$VG_H/transport/client.key"
# What this script looks at the destination with, as a client, is kept
# apart from what the daemon seals in place (ADR 0023).
mkdir -p "$VG_H/look" && cp "$VG_H/transport/ca.crt" "$VG_H/transport/client.crt" "$VG_H/transport/client.key" "$VG_H/transport/xcc_token" "$VG_H/look/"
chmod 600 "$VG_H/look/client.key" "$VG_H/look/xcc_token"

step "acp-bootstrap on this chip: the destination, under the operator's policy in place of one authority's key"
TEE_JSON="$(tee_json acp-bootstrap-standby-v1)"
export TEE_JSON REPLICA RESTORED
python3 - <<'PY'
import json, os
H = os.environ["VG_H"]; cloud = os.environ["VG_WHERE"] == "cloud"
genome = {"bundle_dir": os.environ["REPLICA"], "restore_dir": os.environ["RESTORED"], "rescan_seconds": 2 if cloud else 1}
if cloud:
    # The gate runs the model on what was restored, and must find it EXACT.
    genome["gate"] = {"command": ["/opt/vg/bin/python", "-m", "vg_genome", "door", "--genome", "{genome}", "--base", "/opt/base", "--device", "cpu"],
                      "env": ["PYTHONPATH=/opt/worker", "TOKENIZERS_PARALLELISM=false"], "atol": 0.01, "rtol": 0.001, "timeout_seconds": 300, "required": True}
c = {"http": {"listen_address": ("0.0.0.0:" if cloud else "127.0.0.1:") + os.environ["API_PORT"], "bearer_token_file": H + "/transport/xcc_token",
              "tls": {"enabled": True, "server_cert": H + "/transport/server.crt", "server_key": H + "/transport/server.key", "client_cas": H + "/transport/ca.crt"}},
     "tee": json.loads(os.environ["TEE_JSON"]),
     "source_authority": {},
     "custody": {"policy_path": H + "/failover.json", "operator_kid": "operator-1", "operator_public_key_path": H + "/operator.pem"},
     "genome": genome,
     "health": {"listen_address": "127.0.0.1:" + os.environ["HEALTH_PORT"]}, "log": {"level": "info", "format": "json"}}
json.dump(c, open(H + "/dest.json", "w"), indent=2)
PY
if [ "$VG_WHERE" = cloud ]; then
  acp-bootstrap seal-keys -config "$VG_H/dest.json" > "$OUT/dest-seal-keys.json" 2> "$OUT/dest-seal-keys.err"
  note "acp-bootstrap seal-keys exit=$? sealed=$(python3 -c 'import json,sys;print(",".join(e["name"] for e in json.load(open(sys.argv[1]))["sealed"]))' "$OUT/dest-seal-keys.json" 2>/dev/null)"
fi
"$VG_BIN/acp-bootstrap" identity -config "$VG_H/dest.json" > "$OUT/destination-identity.json" 2> "$OUT/destination-identity.err"
MEAS=$(json "$OUT/destination-identity.json" 'd["measurement_hex"]')
note "standby measurement=$MEAS endpoint=https://$VG_ADDR:$API_PORT"
python3 -c 'import json,sys
d = json.load(open(sys.argv[1]))
out = {"endpoint": "https://%s:%s" % (sys.argv[2], sys.argv[3]), "measurement_hex": d["measurement_hex"], "tee_provider": d["tee_provider"]}
if d.get("attestor_public_key_pem"):
    out["attestor_public_key_pem"] = d["attestor_public_key_pem"]
json.dump(out, open(sys.argv[4], "w"))' "$OUT/destination-identity.json" "$VG_ADDR" "$API_PORT" "$VG_H/destination.json"
put "$VG_H/destination.json" handoff/standby/destination.json

step "wait for the operator's policy, and start the destination under it"
await handoff/operator/failover.json "$VG_H/failover.json" 3600 || { echo "no policy from the operator"; false; }
"$VG_BIN/acp-bootstrap" -config "$VG_H/dest.json" > "$VG_H/acp-bootstrap.log" 2>&1 &
n=0; until curl -sf "http://127.0.0.1:$HEALTH_PORT/readyz" >/dev/null || [ $n -ge 60 ]; do sleep 1; n=$((n+1)); done
curl -sf "http://127.0.0.1:$HEALTH_PORT/readyz" >/dev/null || { echo "the destination did not come up"; tail -5 "$VG_H/acp-bootstrap.log"; false; }

step "replicate: the primary's whole outbox comes into this machine's bundle directory"
# In the run with a standby that is behind, nothing of a generation after
# 0 reaches this machine: its bundles are large, and they are late.
HELD_BACK=""
[ "$VG_MODE" != behind ] || HELD_BACK='^gen-0*[1-9][0-9]*\.'
[ -z "$HELD_BACK" ] || note "behind: nothing of a generation after 0 is let into this machine's copy"
( trap - ERR; set +e
  while true; do pull_into outbox/outbox.tgz "$REPLICA" "$HELD_BACK"; sleep "$CYCLE"; done ) &
PULL=$!

api() { curl -sS --cacert "$VG_H/look/ca.crt" --cert "$VG_H/look/client.crt" --key "$VG_H/look/client.key" -H "Authorization: Bearer $(cat "$VG_H/look/xcc_token")" "https://localhost:$API_PORT$1"; }
# restore_field <restores.json> <python expression over r>: one value of the first restore's record, "" when there is none
restore_field() { python3 -c 'import json,sys
try:
    r = json.load(open(sys.argv[1]))["restores"][0]
    print(eval(sys.argv[2], {"r": r}))
except Exception:
    print("")' "$1" "$2"; }

step "FROM HERE THIS SCRIPT STARTS NOTHING ON THIS MACHINE: it looks"
step "wait for a restore — or to be told that the run is over"
STATE=""
for _ in $(seq 1 36000); do
  api /v1/genome/restores > "$VG_H/restores.json" 2>/dev/null || true
  STATE=$(restore_field "$VG_H/restores.json" 'r["state"]')
  case "$STATE" in restored|gate_failed|failed) break ;; esac
  ! get handoff/wrap-up "$VG_H/wrap-up" || break
  sleep "$CYCLE"
done
note "restore: state=${STATE:-none}"
kill "$PULL" 2>/dev/null || true

step "what this machine holds, and what it says of the keys it takes in shares"
ls "$REPLICA" > "$OUT/replica.txt" 2>&1 || true
api /v1/genome/restores > "$OUT/restore-record.json" 2>/dev/null || true
api /v1/crosscloud/custody > "$OUT/custody-view.json" 2>/dev/null || true
note "custody: $(python3 -c 'import json,sys
v = json.load(open(sys.argv[1]))
print("threshold=%s assembling=%s keys=%s" % (v.get("threshold"), v.get("assembling"), [(k.get("key_id"), k.get("state"), len(k.get("held") or [])) for k in v.get("keys") or []]))' "$OUT/custody-view.json" 2>/dev/null)"

if [ "$STATE" = restored ]; then
  KEY=$(restore_field "$OUT/restore-record.json" 'r["key_id"]')
  step "the restore's receipt: signed in this TEE, it names the two releases the key was assembled from"
  api "/v1/genome/receipt?key_id=$KEY" > "$OUT/receipt-signed.json" 2>/dev/null || true
  python3 -c 'import base64,json,sys; sys.stdout.write(base64.b64decode(json.load(open(sys.argv[1]))["receipt"]).decode())' "$OUT/receipt-signed.json" > "$OUT/receipt.json" 2>/dev/null || true
  note "receipt: schema=$(json "$OUT/receipt.json" 'd["schema"]') releases=$(json "$OUT/receipt.json" '[r["index"] for r in d["custody"]["releases"]]') gate=$(json "$OUT/receipt.json" '(d.get("gate") or {}).get("level")')"
  note "restored: key=$KEY generation=$(json "$OUT/receipt.json" 'd["generation"]') files=$(json "$OUT/receipt.json" 'd["files"]') restore_seconds=$(json "$OUT/receipt.json" 'd["restore_seconds"]')"

  step "what was restored, file by file"
  if [ "$VG_WHERE" = cloud ]; then
    genome_sums "$RESTORED/$KEY" > "$OUT/restored.sha256"
    step "the model answers the question from the restored genome"
    vg answer --genome "$RESTORED/$KEY" --base /opt/base --prompt "$QUESTION" --max-new-tokens "$ANSWER_TOKENS" \
      > "$OUT/answer-restored.json" 2> "$OUT/answer-restored.log"
    note "answer from the restored genome: step=$(json "$OUT/answer-restored.json" 'd["genome"]["step"]') adapter=$(json "$OUT/answer-restored.json" 'd["genome"]["adapter_sha256"]') text=$(json "$OUT/answer-restored.json" 'repr(d["text"])')"
  else
    ( cd "$RESTORED/$KEY" && find . -type f | LC_ALL=C sort | xargs shasum -a 256 ) > "$OUT/restored.sha256"
  fi
else
  step "nothing was restored: what is left under the restore directory"
  find "$RESTORED" -mindepth 1 2>/dev/null | wc -l | tr -d ' ' > "$OUT/restored-entries.txt" || echo 0 > "$OUT/restored-entries.txt"
  note "entries under the restore directory: $(cat "$OUT/restored-entries.txt")"
fi
cp "$VG_H/acp-bootstrap.log" "$OUT/acp-bootstrap.log" 2>/dev/null || true
trap - ERR
finish DONE
