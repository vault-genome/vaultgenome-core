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
# vg-mode=quorum, the acceptance: after the restore this machine goes on
# by itself (ADR 0042, decision 11; go-on.sh). Its own sentinel — its key
# made here before the operator signs, and named in the policy — deals
# the key of what training produces here to the same custodians, and this
# machine's own outbox travels to them as the primary's did.
#
# vg-mode=follows (ADR 0042, decision 11, step 9e): this machine goes on
# as in the acceptance, with all three custodians alive. Two of them gave
# the key — one of them once it had taken from this machine the shares
# file the sentinel's record names, in the place of another file its copy
# held —; the third released nothing: its share was dealt to a key that
# was gone from its keys. Training here waits until the third says that
# it decided by itself and was refused (progress/custodian-N-refused): the
# chain it follows begins with what training makes, and in this run it
# has an open decision when it finds one. This
# machine's sentinel seals what training makes by the words of the two,
# and the third's share of it goes to its escrow key of the policy. The
# third follows the two, by this machine's record and their words beside
# its shares, and gives the sentinel its word — which says that it could
# not take its share of that generation. The sentinel seals the same state
# anew, as the next generation, and deals its key by the words of three.
#
# vg-mode=behind: this machine's copy stops at generation 0. Two newer
# generations stand at the primary and with the custodians when the
# primary is lost; generation 0 is what must come back.
# vg-mode=word (ADR 0042, decision 6): this machine holds generation 2
# whole and the sentinel's word that names it; the two custodians that are
# left come back with copies that end a generation earlier. The destination
# listens on the loopback alone, and where the policy says the standby is
# stands the run's path (path.py): whoever is between the custodians and
# the standby, with the transport's key. It carries everything but the
# sentinel's words asked for by digest, until this script is told to open
# it (handoff/open). Just before that this machine says what it holds
# (handoff/snapshot): no refusal counted, and nothing restored.
# vg-mode=alone: at first one custodian is left, and nothing may be
# restored here: when its decision has run out — it says so itself, in
# progress/custodian-3-act-one — this machine says what it holds: no
# share, no restore, no receipt. It looks at once, before that custodian
# has seen the silence anew and decided again. Then a second custodian
# comes back, and the restore is as in the acceptance.
# vg-mode=replace (ADR 0042, decisions 5 and 8; part two of the kit): this
# machine goes on as in the acceptance, while the two custodians that stay
# replace the one lost with the primary. Training here waits until machine
# SPARE, come into the set, has decided by itself on the primary's silence
# and seen the restore confirmed by the receipt that names its share
# refused (progress/custodian-4-confirmed), and until this machine's
# sentinel deals to the set the re-dealing brought in force: the first
# generation it seals is dealt to that set. On servers the re-dealing
# stands while training runs, and a machine that comes in while the chain
# is not continued decides by itself; which of the two orders a run shows
# is not left to the pace of its machines. The other order — the
# re-dealing standing after the first generation is sealed — is that of
# vg-mode=replace-stranger, whose path leads to the reserve only once this
# machine has gone on.
# vg-mode=replace-stranger: as in vg-mode=replace to the set made whole
# again, a machine no policy names refused on the way; when the run is over
# this machine says what its sentinel did after it, as in vg-mode=replace
# when it is lost: the lineage beside its records, and every generation it
# sealed.
# vg-mode=replace-alone: the primary and custodians 1 and 3 are lost at
# once, under a policy that names a reserve, and custodian 2 — ALONE
# (lib.sh) — is left alone. When its share has gone out
# (progress/custodian-2-released) this machine says what it holds: one key
# collecting, that share and no other, nothing assembled. When its decision
# has run out it says what it holds then, as in vg-mode=alone: no share, no
# restore, no receipt.
set -u
if [ -z "${VG_WHERE:-}" ]; then
  attr() { curl -s -H "Metadata-Flavor: Google" "http://metadata.google.internal/computeMetadata/v1/instance/attributes/$1"; }
  export VG_WHERE=cloud VG_H=/root VG_BIN=/usr/local/bin VG_TEE=gcp-sev-snp
  # shellcheck disable=SC2034  # BUCKET is read by common.sh's gcs_get and gcs_put
  BUCKET=$(attr vg-bucket); VG_MODE=$(attr vg-mode); VG_ROLE=$(attr vg-role)
  attr vg-common > /root/common.sh
  # shellcheck source=/dev/null
  . /root/common.sh
  attr vg-recipe > /root/recipe.sh
  # shellcheck source=/dev/null
  . /root/recipe.sh
  attr vg-lib > /root/lib.sh; LIB=/root/lib.sh
  attr vg-go-on > /usr/local/bin/vg-go-on && chmod +x /usr/local/bin/vg-go-on; GO_ON=/usr/local/bin/vg-go-on
  attr vg-path > /root/path.py; PATH_PY=/root/path.py
  # Where the custodians reach this machine: inside the run's network —
  # or, with custodians in other clouds, at its external address.
  VG_ADDR=$(md network-interfaces/0/ip)
  [ "$(attr vg-layout)" != three-clouds ] || VG_ADDR=$(md network-interfaces/0/access-configs/0/external-ip)
  # The third port is the destination's own, on the loopback, in the run
  # where the path stands in front of it.
  VG_PORTS="8443 8444 8445"
else
  LIB="$(cd "$(dirname "$0")" && pwd)/lib.sh"; GO_ON="$(cd "$(dirname "$0")" && pwd)/go-on.sh"; PATH_PY="$(cd "$(dirname "$0")" && pwd)/path.py"
fi
# VG_ROLE=next (vg-mode=replace, part two of the kit): this machine is C,
# the standby of the operator's next policy — it restores from the outbox
# of the standby that went on and is that policy's primary, and goes on
# with nothing. Otherwise it is the run's standby.
ROLE="${VG_ROLE:-first}"; [ -n "$ROLE" ] || ROLE=first
LEG=standby; [ "$ROLE" != next ] || LEG=standby-c
OUT="$VG_H/out"; REPLICA="$VG_H/replica"; RESTORED="$VG_H/restored"
# What this machine goes on with: the model's directory, its own outbox,
# and where go-on.sh keeps its log.
MODEL="$VG_H/model"; OUTBOX_B="$VG_H/outbox-b"; GO="$VG_H/go-on"
mkdir -p "$OUT" "$REPLICA" "$VG_H/transport" "$VG_H/vcek-cache"; cd "$VG_H"
exec > >(tee -a "$VG_H/console.log") 2>&1
# shellcheck source=lib.sh
. "$LIB"
# Its record as it stands, beside the one it sends when it is done
# (lib.sh, so_far): started before the trap below, so that nothing of it
# is ever said as the machine's own failure.
so_far & SO_FAR=$!
trap 'finish FAILED' ERR
set -eE
[ "$ROLE" != next ] || GOES_ON=no
# The policy this machine is the standby of, and whose outbox it restores
# from: the first and the primary's, or the next and the outbox of the
# standby that went on.
POLICY_OBJ=failover.json; FROM=outbox
[ "$ROLE" != next ] || { POLICY_OBJ=failover-2.json; FROM=standby-outbox; }
read -r API_PORT HEALTH_PORT INNER_PORT <<< "$VG_PORTS"
# Where the destination itself listens: where the custodians reach it —
# or, in the run of the sentinel's last word, on the loopback behind the
# path.
DEST_PORT="$API_PORT"; DEST_HOST=""
if [ "$VG_MODE" = word ]; then
  [ -n "${INNER_PORT:-}" ] || { echo "the run of the sentinel's last word needs a third port, for the destination behind the path"; false; }
  DEST_PORT="$INNER_PORT"; DEST_HOST=127.0.0.1
fi
export API_PORT HEALTH_PORT DEST_PORT DEST_HOST

step "inputs (mode: $VG_MODE)"
if [ "$VG_WHERE" = cloud ]; then
  # acp-bootstrap and acpctl for the destination and its sentinel; sagvd,
  # acp-compute and keygen for the admission of this chip (lib.sh, admit).
  for b in acp-bootstrap acpctl sagvd acp-compute keygen; do
    gcs_get "in/$b" "/usr/local/bin/$b" || { echo "the run's bucket has no $b"; false; }
    chmod +x "/usr/local/bin/$b"
  done
  gcs_get in/amd-milan-cert_chain.pem /root/amd-milan-cert_chain.pem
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

step "this chip, held to the verifier of the release before anything is asked of it"
admit "$(own_chain milan)" || false   # the kit boots this machine on a Compute Engine N2D, AMD Milan

if [ "$GOES_ON" = yes ]; then
  step "this machine's own sentinel: its key and this chip's identity; the operator names both in the policy"
  set_tee_flags standby-sentinel-v1
  "$VG_BIN/acpctl" sentinel keygen --out "$VG_H/standby-sentinel.seed" --pub "$VG_H/standby-sentinel.pem" > "$OUT/standby-sentinel-keygen.txt"
  "$VG_BIN/acpctl" sentinel identity "${TEE_FLAGS[@]}" --key "$VG_H/standby-sentinel.seed" > "$OUT/standby-sentinel-identity.json"
  note "standby sentinel=$(json "$OUT/standby-sentinel-identity.json" 'd["sentinel"]') measurement=$(json "$OUT/standby-sentinel-identity.json" 'd["measurement_hex"]')"
  if [ "$VG_WHERE" = cloud ]; then
    acpctl sentinel seal-key --key /root/standby-sentinel.seed --tee gcp-sev-snp > "$OUT/standby-sentinel-seal-key.json"
    note "standby sentinel seal-key exit=0 sealed=$(json "$OUT/standby-sentinel-seal-key.json" 'd["sealed"]')"
  fi
  put "$VG_H/standby-sentinel.pem" handoff/standby/sentinel.pem
  put "$OUT/standby-sentinel-identity.json" handoff/standby/sentinel-identity.json
  echo "no process reads this" > "$VG_H/canary-b"
fi

step "wait for the operator: its key, and this destination's TLS material and token"
await handoff/operator/operator.pem "$VG_H/operator.pem" 1200
for f in server.crt server.key ca.crt xcc_token client.crt client.key; do await "handoff/operator/transport/$f" "$VG_H/transport/$f" 1200; done
chmod 600 "$VG_H/transport/server.key" "$VG_H/transport/xcc_token" "$VG_H/transport/client.key"
# What this script looks at the destination with, as a client, is kept
# apart from what the daemon seals in place (ADR 0023).
mkdir -p "$VG_H/look" && cp "$VG_H/transport/ca.crt" "$VG_H/transport/client.crt" "$VG_H/transport/client.key" "$VG_H/transport/xcc_token" "$VG_H/look/"
chmod 600 "$VG_H/look/client.key" "$VG_H/look/xcc_token"
if [ "$VG_MODE" = word ]; then
  # What the path holds: the transport's server pair, as whoever has the
  # transport's key would, taken before the daemon seals its own in place.
  mkdir -p "$VG_H/path" && cp "$VG_H/transport/server.crt" "$VG_H/transport/server.key" "$VG_H/transport/ca.crt" "$VG_H/path/"
  chmod 600 "$VG_H/path/server.key"
fi

step "acp-bootstrap on this chip: the destination, under the operator's policy in place of one authority's key"
TEE_JSON="$(tee_json acp-bootstrap-standby-v1)"
export TEE_JSON REPLICA RESTORED GOES_ON GO_ON MODEL OUTBOX_B GO INTERVAL SETTLE STEPS_3 STEPS_NEXT
python3 - <<'PY'
import json, os
H = os.environ["VG_H"]; cloud = os.environ["VG_WHERE"] == "cloud"; e = os.environ
genome = {"bundle_dir": os.environ["REPLICA"], "restore_dir": os.environ["RESTORED"], "rescan_seconds": 2 if cloud else 1}
if cloud:
    # The gate runs the model on what was restored, and must find it EXACT.
    genome["gate"] = {"command": ["/opt/vg/bin/python", "-m", "vg_genome", "door", "--genome", "{genome}", "--base", "/opt/base", "--device", "cpu"],
                      "env": ["PYTHONPATH=/opt/worker", "TOKENIZERS_PARALLELISM=false"], "atol": 0.01, "rtol": 0.001, "timeout_seconds": 300, "required": True}
else:
    # No model on a workstation: the gate's door answers each fixture of
    # the restored genome with the reference it holds, as the right model
    # would. Nothing goes on after a restore without a required gate (ADR
    # 0041).
    door = "import json,sys; sys.stdin.read(); fx = json.load(open(sys.argv[1] + '/fixtures.json'))['fixtures']; print(json.dumps({'outputs': {f['id']: f['expected'] for f in fx}}))"
    genome["gate"] = {"command": ["python3", "-c", door, "{genome}"], "atol": 0.01, "rtol": 0.001, "required": True}
if e["GOES_ON"] == "yes":
    # Once the gate has passed and the receipt is signed, this machine goes
    # on by itself: its own sentinel under the operator's policy, and training.
    env = ["VG_WHERE=" + e["VG_WHERE"], "VG_MODEL=" + e["MODEL"], "VG_OUTBOX=" + e["OUTBOX_B"], "VG_POLICY=" + H + "/failover.json",
           "VG_OPERATOR_PUB=" + H + "/operator.pem", "VG_VERIFIERS=" + H + "/verifiers.json", "VG_SENTINEL_KEY=" + H + "/standby-sentinel.seed",
           "VG_TEE=" + e["VG_TEE"], "VG_CANARY=" + H + "/canary-b", "VG_RUN=" + e["GO"], "VG_INTERVAL=" + e["INTERVAL"], "VG_SETTLE=" + e["SETTLE"],
           "VG_ACPCTL=" + e["VG_BIN"] + "/acpctl", "PATH=" + e["PATH"]]
    env += ["VG_STEPS_NEXT=" + e["STEPS_NEXT"]]
    if cloud:
        env += ["VG_WORD_CA=" + H + "/word-cas.pem", "VG_BASE=/opt/base", "VG_STEPS=" + e["STEPS_3"], "VG_ASK_EVERY=5s"]
    else:
        env += ["VG_TEE_SEED=" + H + "/tee.seed", "VG_TEE_DESCRIPTOR=standby-sentinel-v1", "VG_ASK_EVERY=300ms"]
    genome["after_restore"] = {"command": ["/bin/bash", e["GO_ON"], "{genome}", "{bundle}", "{generation}"], "env": env, "timeout_seconds": 300 if cloud else 60}
c = {"http": {"listen_address": (e["DEST_HOST"] or ("0.0.0.0" if cloud else "127.0.0.1")) + ":" + e["DEST_PORT"], "bearer_token_file": H + "/transport/xcc_token",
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
put "$VG_H/destination.json" "handoff/$LEG/destination.json"

step "wait for the operator's policy, and start the destination under it"
await "handoff/operator/$POLICY_OBJ" "$VG_H/failover.json" 3600 || { echo "no policy from the operator"; false; }
if [ "$GOES_ON" = yes ] || [ "$RESERVE" = yes ]; then
  # What this machine verifies the custodians with — its sentinel their
  # words, once it goes on; its destination their chips, where the policy
  # names a reserve and the set may change: the registry they verify one
  # another's with, the operator's anchors and the AMD chains they name.
  await handoff/operator/anchors.json "$VG_H/anchors.json" 60 || { echo "no anchors from the operator"; false; }
  chains "$VG_H/anchors.json"
  verifiers_file "$VG_H/anchors.json" "$VG_H/verifiers.json"
  cp "$VG_H/anchors.json" "$OUT/anchors.json"; cp "$VG_H/verifiers.json" "$OUT/verifiers.json"
fi
if [ "$GOES_ON" = yes ]; then
  # And the CA of the custodians' answers, which its sentinel asks.
  [ "$VG_WHERE" != cloud ] || await handoff/operator/word-cas.pem "$VG_H/word-cas.pem" 60
  python3 -c 'import json,sys; print(json.dumps(json.load(open(sys.argv[1]))["genome"]["after_restore"], indent=1))' "$VG_H/dest.json" > "$OUT/after-restore-config.json"
fi
if [ "$RESERVE" = yes ]; then
  # A policy that names a reserve has its set change without a new policy:
  # this destination follows the set in force by the lineage, every
  # machine's chip held to the policy as the custodians hold one another's —
  # by the registry they verify one another's with (ADR 0042, decision 9).
  python3 - "$VG_H/dest.json" "$VG_H/verifiers.json" "$VG_TEE" <<'PY'
import json, sys
path, verifiers, tee = sys.argv[1], sys.argv[2], sys.argv[3]
c = json.load(open(path))
c["custody"]["custodian_verifiers"] = verifiers
if tee == "simulated":
    c["custody"]["insecure_simulated_custodians"] = True
json.dump(c, open(path, "w"), indent=2)
PY
  note "the policy names a reserve: the destination follows the set in force by its lineage, the machines' chips held by $(basename "$VG_H/verifiers.json")"
fi
if [ "$VG_MODE" = replace ] && [ "$ROLE" = first ]; then
  # Training here waits for machine SPARE and this machine's sentinel
  # (go-on.sh; vg-mode=replace above).
  mkdir -p "$GO"; : > "$GO/train-waits"
fi
if [ "$VG_MODE" = follows ]; then
  # Training here waits for custodian KEYLESS (go-on.sh). The chain that
  # custodian follows begins with what training makes, and in this run it
  # has decided by itself, and been refused, before there is one: it is
  # started again only once the primary is lost, and counts the silence
  # from there. A custodian that finds the failover carried out while it
  # has decided nothing follows too, with no decision to close
  # (TestLiveCustody_ACustodianThatSeesNoTriggerFollowsTheOthers); which
  # of the two a run shows is not left to the pace of its machines.
  mkdir -p "$GO"; : > "$GO/train-waits"
fi
"$VG_BIN/acp-bootstrap" -config "$VG_H/dest.json" > "$VG_H/acp-bootstrap.log" 2>&1 &
n=0; until curl -sf "http://127.0.0.1:$HEALTH_PORT/readyz" >/dev/null || [ $n -ge 60 ]; do sleep 1; n=$((n+1)); done
curl -sf "http://127.0.0.1:$HEALTH_PORT/readyz" >/dev/null || { echo "the destination did not come up"; tail -5 "$VG_H/acp-bootstrap.log"; false; }
if [ "$VG_MODE" = word ]; then
  step "the path, where the policy says the standby is: it carries everything but the sentinel's words asked for by digest"
  : > "$VG_H/path-closed"; : > "$VG_H/path.jsonl"
  LISTEN=0.0.0.0; [ "$VG_WHERE" = cloud ] || LISTEN=127.0.0.1
  python3 "$PATH_PY" --listen "$LISTEN:$API_PORT" --upstream "localhost:$DEST_PORT" \
    --cert "$VG_H/path/server.crt" --key "$VG_H/path/server.key" --client-ca "$VG_H/path/ca.crt" \
    --upstream-ca "$VG_H/look/ca.crt" --upstream-cert "$VG_H/look/client.crt" --upstream-key "$VG_H/look/client.key" \
    --closed "$VG_H/path-closed" --log "$VG_H/path.jsonl" > "$VG_H/path.log" 2>&1 &
  PATHPID=$!
  # It carries: asked through it, the destination answers what it holds.
  n=0; until curl -sf -o /dev/null --cacert "$VG_H/look/ca.crt" --cert "$VG_H/look/client.crt" --key "$VG_H/look/client.key" \
      -H "Authorization: Bearer $(cat "$VG_H/look/xcc_token")" "https://localhost:$API_PORT/v1/crosscloud/custody"; do
    n=$((n + 1)); [ "$n" -lt 30 ] || { echo "the path does not carry to the destination"; cat "$VG_H/path.log"; tail -3 "$VG_H/path.jsonl"; false; }
    kill -0 "$PATHPID" 2>/dev/null || { echo "the path ended"; cat "$VG_H/path.log"; false; }
    sleep 1
  done
  note "the path stands at $LISTEN:$API_PORT in front of the destination at 127.0.0.1:$DEST_PORT, closed for the sentinel's words asked for by digest"
  # Like the destination, it goes on when this script has finished: the
  # custodians ask for the receipt through it.
fi

step "replicate: the primary's whole outbox comes into this machine's bundle directory"
# In the run with a standby that is behind, nothing of a generation after
# 0 reaches this machine: its bundles are large, and they are late.
HELD_BACK=""
[ "$VG_MODE" != behind ] || HELD_BACK='^gen-0*[1-9][0-9]*\.'
[ -z "$HELD_BACK" ] || note "behind: nothing of a generation after 0 is let into this machine's copy"
( trap - ERR; set +e
  while true; do pull_into "$FROM/outbox.tgz" "$REPLICA" "$HELD_BACK"; sleep "$CYCLE"; done ) &
PULL=$!

api() { curl -sS --cacert "$VG_H/look/ca.crt" --cert "$VG_H/look/client.crt" --key "$VG_H/look/client.key" -H "Authorization: Bearer $(cat "$VG_H/look/xcc_token")" "https://localhost:$DEST_PORT$1"; }
# restore_field <restores.json> <python expression over r>: one value of the first restore's record, "" when there is none
restore_field() { python3 -c 'import json,sys
try:
    r = json.load(open(sys.argv[1]))["restores"][0]
    print(eval(sys.argv[2], {"r": r}))
except Exception:
    print("")' "$1" "$2"; }

step "FROM HERE THIS SCRIPT STARTS NOTHING ON THIS MACHINE: it looks"
step "wait for a restore — or to be told that the run is over"
STATE=""; ACT_ONE=no; SNAPSHOT=no; OPENED=no; HELD_ONE=no
for _ in $(seq 1 36000); do
  api /v1/genome/restores > "$VG_H/restores.json" 2>/dev/null || true
  STATE=$(restore_field "$VG_H/restores.json" 'r["state"]')
  case "$STATE" in restored|gate_failed|failed) break ;; esac
  if [ "$VG_MODE" = word ] && [ "$SNAPSHOT" = no ] && get handoff/snapshot "$VG_H/snapshot"; then
    # The path is closed for the sentinel's words still: what this machine
    # holds, what it counts, and what the path has carried and kept.
    SNAPSHOT=yes
    api /v1/genome/restores > "$OUT/closed-restore-record.json" 2>/dev/null || true
    api /v1/crosscloud/custody > "$OUT/closed-custody-view.json" 2>/dev/null || true
    find "$RESTORED" -mindepth 1 2>/dev/null | wc -l | tr -d ' ' > "$OUT/closed-restored-entries.txt"
    cp "$VG_H/path.jsonl" "$OUT/path-while-closed.jsonl"
    note "with the path closed for the sentinel's words at $(date -u +%H:%M:%SZ): $(python3 -c 'import json,sys
v = json.load(open(sys.argv[1]))
print("assembling=%s refusals counted=%s keys=%s" % (v.get("assembling"), v.get("refused") or {}, [(k.get("key_id"), k.get("state"), len(k.get("held") or [])) for k in v.get("keys") or []]))' "$OUT/closed-custody-view.json" 2>/dev/null); entries under the restore directory: $(cat "$OUT/closed-restored-entries.txt"); words the path kept so far: $(count '"carried": false' "$OUT/path-while-closed.jsonl")"
    put_str progress/standby-snapshot "what the standby holds with the path closed"
  fi
  if [ "$VG_MODE" = word ] && [ "$SNAPSHOT" = yes ] && [ "$OPENED" = no ] && get handoff/open "$VG_H/open"; then
    OPENED=yes
    rm -f "$VG_H/path-closed"
    date -u +%Y-%m-%dT%H:%M:%SZ > "$OUT/path-opened-at.txt"
    note "the path opened at $(cat "$OUT/path-opened-at.txt"): from here it carries the sentinel's words too"
    put_str progress/standby-opened "the path carries the sentinel's words"
  fi
  if [ "$VG_MODE" = replace-alone ] && [ "$HELD_ONE" = no ] && get "progress/custodian-$ALONE-released" "$VG_H/released"; then
    # The one custodian left has released its share: what this machine
    # holds of it, with that decision open.
    HELD_ONE=yes
    api /v1/crosscloud/custody > "$OUT/released-custody-view.json" 2>/dev/null || true
    api /v1/genome/restores > "$OUT/released-restore-record.json" 2>/dev/null || true
    find "$RESTORED" -mindepth 1 2>/dev/null | wc -l | tr -d ' ' > "$OUT/released-restored-entries.txt"
    note "with one custodian's share released at $(date -u +%H:%M:%SZ): $(python3 -c 'import json,sys
v = json.load(open(sys.argv[1]))
print("assembling=%s keys=%s" % (v.get("assembling"), [(k.get("key_id"), k.get("state"), [h.get("index") for h in k.get("held") or []]) for k in v.get("keys") or []]))' "$OUT/released-custody-view.json" 2>/dev/null); entries under the restore directory: $(cat "$OUT/released-restored-entries.txt")"
    put_str progress/standby-released "one share held"
  fi
  if { [ "$VG_MODE" = alone ] || [ "$VG_MODE" = replace-alone ]; } && [ "$ACT_ONE" = no ] && get "progress/custodian-$ALONE-act-one" "$VG_H/act-one-over"; then
    # One custodian decided alone, and its decision has run out: what this
    # machine holds of it now, and what it has to show for it.
    ACT_ONE=yes
    api /v1/genome/restores > "$OUT/act-one-restore-record.json" 2>/dev/null || true
    api /v1/crosscloud/custody > "$OUT/act-one-custody-view.json" 2>/dev/null || true
    find "$RESTORED" -mindepth 1 2>/dev/null | wc -l | tr -d ' ' > "$OUT/act-one-restored-entries.txt"
    NAMED="$(json "$OUT/act-one-custody-view.json" 'd.get("assembling") or ""' 2>/dev/null)"
    curl -sS -o /dev/null -w '%{http_code}' --cacert "$VG_H/look/ca.crt" --cert "$VG_H/look/client.crt" --key "$VG_H/look/client.key" \
      -H "Authorization: Bearer $(cat "$VG_H/look/xcc_token")" "https://localhost:$API_PORT/v1/genome/receipt?key_id=$NAMED" > "$OUT/act-one-receipt-status.txt" 2>/dev/null || true
    note "with one custodian's decision run out at $(date -u +%H:%M:%SZ): $(python3 -c 'import json,sys
v = json.load(open(sys.argv[1]))
print("assembling=%s keys=%s" % (v.get("assembling"), [(k.get("key_id"), k.get("state"), len(k.get("held") or [])) for k in v.get("keys") or []]))' "$OUT/act-one-custody-view.json" 2>/dev/null); entries under the restore directory: $(cat "$OUT/act-one-restored-entries.txt"); a receipt for that key: HTTP $(cat "$OUT/act-one-receipt-status.txt")"
    put_str progress/standby-act-one "nothing restored"
  fi
  ! get handoff/wrap-up "$VG_H/wrap-up" || break
  sleep "$CYCLE"
done
note "restore: state=${STATE:-none}"
kill "$PULL" 2>/dev/null || true

step "what this machine holds, and what it says of the keys it takes in shares"
ls "$REPLICA" > "$OUT/replica.txt" 2>&1 || true
if [ "$VG_MODE" = word ]; then
  # The sentinel's last word in this machine's copy, and what the path did.
  cp "$REPLICA/heartbeat.json" "$OUT/replica-heartbeat.json" 2>/dev/null || true
  cp "$VG_H/path.jsonl" "$OUT/path.jsonl" 2>/dev/null || true
  note "the sentinel's last word in this machine's copy: heartbeat $(json "$OUT/replica-heartbeat.json" 'd["seq"]' 2>/dev/null), which names generation $(json "$OUT/replica-heartbeat.json" 'd["last"]["generation"]' 2>/dev/null), sha256 $(python3 -c 'import hashlib,sys; print(hashlib.sha256(open(sys.argv[1], "rb").read()).hexdigest())' "$OUT/replica-heartbeat.json" 2>/dev/null)"
  note "the path: $(count '"a_word_by_digest": true' "$OUT/path.jsonl") words asked for by digest, $(count '"carried": false' "$OUT/path.jsonl") kept, $(count '"carried": true' "$OUT/path.jsonl") requests carried in all"
fi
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
[ "$ROLE" != next ] || put_str "progress/$LEG-restored" "${STATE:-none}"

if [ "$STATE" = restored ] && [ "$GOES_ON" = yes ]; then
  step "this machine goes on by itself: acp-bootstrap ran go-on.sh once the gate had passed"
  for _ in $(seq 1 600); do
    api /v1/genome/restores > "$VG_H/restores.json" 2>/dev/null || true
    [ "$(restore_field "$VG_H/restores.json" '"yes" if r.get("after_restore") else ""')" = yes ] && break
    sleep "$CYCLE"
  done
  api /v1/genome/restores > "$OUT/restore-record.json" 2>/dev/null || true
  note "after_restore: exit=$(restore_field "$OUT/restore-record.json" 'r["after_restore"]["exit_code"]') seconds=$(restore_field "$OUT/restore-record.json" 'r["after_restore"]["seconds"]')"
  [ "$(restore_field "$OUT/restore-record.json" 'r["after_restore"]["exit_code"]')" = 0 ] || { echo "the after-restore command did not end well"; cat "$GO/go-on.log" 2>/dev/null; false; }
  # This machine's own outbox travels as the primary's did: whole, and its
  # records and shares alone for the custodians.
  ( trap - ERR; set +e; while true; do push_outbox "$OUTBOX_B" standby-outbox || true; sleep "$CYCLE"; done ) &
  PUSH=$!

  if [ "$VG_MODE" = follows ]; then
    step "training waits until custodian $KEYLESS has decided by itself and been refused: only then is there a chain for it to follow"
    await "progress/custodian-$KEYLESS-refused" "$VG_H/keyless-refused" 900 || { echo "custodian $KEYLESS has not said that it was refused: it did not decide by itself, or its release was not refused"; false; }
    [ -e "$GO/train-waits" ] || { echo "what holds training back here was gone before the run let it go"; false; }
    rm -f "$GO/train-waits"
    date -u +%Y-%m-%dT%H:%M:%SZ > "$OUT/training-let-go-at.txt"
    note "training let go at $(cat "$OUT/training-let-go-at.txt"): custodian $KEYLESS $(cat "$VG_H/keyless-refused" 2>/dev/null)"
  fi
  if [ "$VG_MODE" = replace ]; then
    step "training waits until machine $SPARE, come into the set, has decided by itself and seen the restore confirmed, and this machine's sentinel deals to the set the re-dealing brought in force: only then is there a chain for machine $SPARE to follow"
    await "progress/custodian-$SPARE-confirmed" "$VG_H/spare-confirmed" 900 || { echo "machine $SPARE has not said that it saw the restore confirmed: it did not come in, did not decide by itself, or the receipt did not name its share refused"; false; }
    n=0; until [ -n "$(json "$OUTBOX_B/heartbeat.json" '(d.get("custody") or {}).get("in_force") or ""' 2>/dev/null)" ]; do
      n=$((n + 1)); [ "$n" -lt "$HOLD" ] || { echo "this machine's sentinel deals to no set a re-dealing brought in force: $(json "$OUTBOX_B/heartbeat.json" 'd.get("custody")' 2>/dev/null)"; false; }
      sleep "$CYCLE"
    done
    [ -e "$GO/train-waits" ] || { echo "what holds training back here was gone before the run let it go"; false; }
    rm -f "$GO/train-waits"
    date -u +%Y-%m-%dT%H:%M:%SZ > "$OUT/training-let-go-at.txt"
    cp "$OUTBOX_B/heartbeat.json" "$OUT/heartbeat-b-let-go.json"
    note "training let go at $(cat "$OUT/training-let-go-at.txt"): machine $SPARE saw the restore confirmed at $(cat "$VG_H/spare-confirmed" 2>/dev/null); this machine's sentinel deals to the set in force by re-dealing $(json "$OUT/heartbeat-b-let-go.json" 'd["custody"]["in_force"][:12]')"
  fi

  NEXT=$(( $(json "$OUT/receipt.json" 'd["generation"]') + 1 ))
  RECORD="$(printf 'gen-%06d.seal.json' "$NEXT")"
  step "wait for generation $NEXT: what training made here, sealed by this machine's own sentinel and dealt to the custodians"
  n=0; until [ -e "$OUTBOX_B/$RECORD" ]; do
    n=$((n + 1)); [ "$n" -lt 2400 ] || { echo "generation $NEXT was not sealed here"; tail -5 "$GO/go-on.log" "$GO/sentinel.log" 2>/dev/null; false; }
    sleep "$CYCLE"
  done
  cp "$OUTBOX_B/$RECORD" "$OUT/generation-$NEXT.seal.json"
  note "generation $NEXT: sealed here, key $(json "$OUT/generation-$NEXT.seal.json" 'd["key_id"]'), parent bundle $(json "$OUT/generation-$NEXT.seal.json" 'd["parent_bundle_sha256"][:12]'), dealt $(json "$OUT/generation-$NEXT.seal.json" 'd["custody"]["threshold"]') of $(json "$OUT/generation-$NEXT.seal.json" 'len(d["custody"]["custodians"])'), attested by $(json "$OUT/generation-$NEXT.seal.json" 'd["attestation"]["kind"]')"

  if [ "$VG_MODE" = replace ]; then
    # Dealt to the set the re-dealing brought in force: machine SPARE holds
    # the share of the place it came into, as the two that stay hold theirs.
    step "wait until the three of the set in force hold their shares of it, machine $SPARE in the place it came into"
    : > "$VG_H/lost-list"
  else
    step "wait until the custodians that are left hold their shares of it"
    get handoff/lost-with-the-primary "$VG_H/lost-list" || true
  fi
  # Where a custodian follows the others, it has no share of this
  # generation to hold: its share was dealt to its escrow key of the
  # policy, by no word of its own.
  [ "$VG_MODE" != follows ] || echo "$KEYLESS" >> "$VG_H/lost-list"
  # held_by_left <generation>: this machine's sentinel says in its heartbeat
  # that every custodian not lost with the primary holds its share of it.
  held_by_left() {
    python3 -c 'import json,sys
lost = set(open(sys.argv[3]).read().split())
hs = (json.load(open(sys.argv[1])).get("custody") or {}).get("holders") or []
left = [h for h in hs if str(h["index"]) not in lost]
sys.exit(0 if len(hs) == 3 and left and all(h.get("held") is not None and h["held"] >= int(sys.argv[2]) for h in left) else 1)' "$OUTBOX_B/heartbeat.json" "$1" "$VG_H/lost-list" 2>/dev/null
  }
  n=0; until held_by_left "$NEXT"; do
    n=$((n + 1))
    if [ "$n" -ge "$HOLD" ]; then
      echo "the custodians that are left did not hold generation $NEXT: $(json "$OUTBOX_B/heartbeat.json" 'd["custody"]["holders"]' 2>/dev/null)"
      # What this machine's own sentinel said of the words it did not take.
      { journalctl -u vg-sentinel --no-pager -o cat 2>/dev/null; cat "$GO/sentinel.log" 2>/dev/null; } > "$VG_H/standby-sentinel.all" || true
      not_taken "$VG_H/standby-sentinel.all" | tee -a "$OUT/steps.txt"
      false
    fi
    sleep "$CYCLE"
  done
  cp "$OUTBOX_B/heartbeat.json" "$OUT/heartbeat-b.json"
  FINAL="$NEXT"
  if [ "$VG_MODE" = follows ]; then
    cp "$OUTBOX_B/$(printf 'gen-%06d.genome.shares' "$NEXT")" "$OUT/generation-$NEXT.shares.json"
    step "wait until this machine's sentinel holds a word of every custodian: the one that released nothing has followed the two"
    n=0; until words_of "$OUTBOX_B/heartbeat.json" 1 2 3; do
      n=$((n + 1))
      if [ "$n" -ge "$HOLD" ]; then
        echo "the sentinel of this machine holds no word of every custodian: $(json "$OUTBOX_B/heartbeat.json" 'd["custody"]["holders"]' 2>/dev/null || echo nothing)"
        { journalctl -u vg-sentinel --no-pager -o cat 2>/dev/null; cat "$GO/sentinel.log" 2>/dev/null; } > "$VG_H/standby-sentinel.all" || true
        not_taken "$VG_H/standby-sentinel.all" | tee -a "$OUT/steps.txt"
        false
      fi
      sleep "$CYCLE"
    done
    cp "$OUTBOX_B/heartbeat.json" "$OUT/heartbeat-b-every-word.json"
    note "every custodian's word held at $(date -u +%Y-%m-%dT%H:%M:%SZ): $(python3 -c 'import json,sys; print([(h["index"], h.get("word"), h.get("held")) for h in json.load(open(sys.argv[1]))["custody"]["holders"]])' "$OUT/heartbeat-b-every-word.json" 2>/dev/null || echo nothing)"
    FINAL=$((NEXT + 1))
    RECORD="$(printf 'gen-%06d.seal.json' "$FINAL")"
    step "wait for generation $FINAL: the same state, sealed anew by this machine's sentinel for the custodian that could not take its share, its key dealt by the words of all three"
    n=0; until [ -e "$OUTBOX_B/$RECORD" ]; do
      n=$((n + 1)); [ "$n" -lt 2400 ] || { echo "generation $FINAL was not sealed here"; tail -5 "$GO/go-on.log" "$GO/sentinel.log" "$GO/train.log" 2>/dev/null; false; }
      sleep "$CYCLE"
    done
    cp "$OUTBOX_B/$RECORD" "$OUT/generation-$FINAL.seal.json"
    cp "$OUTBOX_B/$(printf 'gen-%06d.genome.shares' "$FINAL")" "$OUT/generation-$FINAL.shares.json"
    step "wait until all three custodians hold their shares of it"
    get handoff/lost-with-the-primary "$VG_H/lost-list" || : > "$VG_H/lost-list"
    n=0; until held_by_left "$FINAL"; do
      n=$((n + 1))
      if [ "$n" -ge "$HOLD" ]; then echo "the three custodians did not hold generation $FINAL: $(json "$OUTBOX_B/heartbeat.json" 'd["custody"]["holders"]' 2>/dev/null || echo nothing)"; false; fi
      sleep "$CYCLE"
    done
    cp "$OUTBOX_B/heartbeat.json" "$OUT/heartbeat-b-final.json"
    note "generation $FINAL: sealed here at $(json "$OUT/generation-$FINAL.seal.json" 'd["sealed_at"]'), key $(json "$OUT/generation-$FINAL.seal.json" 'd["key_id"]'); the heartbeat of this machine's sentinel: $(python3 -c 'import json,sys; print([(h["index"], h.get("word"), h.get("held")) for h in json.load(open(sys.argv[1]))["custody"]["holders"]])' "$OUT/heartbeat-b-final.json" 2>/dev/null || echo nothing)"
  fi
  ls "$OUTBOX_B" > "$OUT/outbox-b.txt"
  cp "$GO/go-on.log" "$OUT/go-on.log" 2>/dev/null || true
  cp "$GO/trained-at.txt" "$OUT/trained-at.txt" 2>/dev/null || true
  cp "$GO/train-waited.txt" "$OUT/train-waited.txt" 2>/dev/null || true
  note "went on: $(tail -1 "$OUT/go-on.log" 2>/dev/null); trained at $(cat "$OUT/trained-at.txt" 2>/dev/null); the heartbeat of this machine's sentinel: $(python3 -c 'import json,sys; print([(h["index"], h.get("word"), h.get("held")) for h in json.load(open(sys.argv[1]))["custody"]["holders"]])' "$OUT/heartbeat-b.json" 2>/dev/null)"
  if [ "$VG_WHERE" = cloud ]; then
    journalctl -u vg-sentinel --no-pager > "$OUT/standby-sentinel.log" 2>&1 || true
    cp "$GO/train.json" "$OUT/continue.json" 2>/dev/null || true
    genome_sums "$MODEL" > "$OUT/generation-$NEXT.sha256"
    step "what training made here, held to the whole recipe on this chip: replay from the first step"
    vg replay --genome "$MODEL" --base /opt/base > "$OUT/replay-$NEXT.json" 2> "$OUT/replay-$NEXT.log"
    replay_is_exact "$OUT/replay-$NEXT.json" || { echo "the continued genome is not the recipe taken to step $STEPS_3"; false; }
    note "generation $NEXT: replay exact=$(json "$OUT/replay-$NEXT.json" 'd["exact"]') losses_equal=$(json "$OUT/replay-$NEXT.json" 'd["losses_equal"]')"
    step "the model answers the question from what training made here"
    vg answer --genome "$MODEL" --base /opt/base --prompt "$QUESTION" --max-new-tokens "$ANSWER_TOKENS" \
      > "$OUT/answer-continued.json" 2> "$OUT/answer-continued.log"
    note "answer from the continued genome: step=$(json "$OUT/answer-continued.json" 'd["genome"]["step"]') adapter=$(json "$OUT/answer-continued.json" 'd["genome"]["adapter_sha256"]') text=$(json "$OUT/answer-continued.json" 'repr(d["text"])')"
  else
    cp "$GO/sentinel.log" "$OUT/standby-sentinel.log" 2>/dev/null || true
    ( cd "$MODEL" && find . -type f | LC_ALL=C sort | xargs shasum -a 256 ) > "$OUT/generation-$NEXT.sha256"
  fi
  put_str progress/standby-went-on "generation $FINAL sealed here and held by $([ "$VG_MODE" = replace ] && echo "the three of the set in force" || echo "the custodians that are left")"

  # b_records: what this machine's sentinel did, from its outbox — the
  # lineage it keeps beside its records, the generations it sealed, its
  # last heartbeat.
  b_records() {
    ls "$OUTBOX_B" > "$OUT/outbox-b-end.txt"
    cp "$OUTBOX_B/heartbeat.json" "$OUT/heartbeat-b-end.json" 2>/dev/null || true
    for f in "$OUTBOX_B"/custody-lineage-*.json; do [ ! -f "$f" ] || cp "$f" "$OUT/$(basename "$f")"; done
    for g in $(ls "$OUTBOX_B" | sed -n 's/^gen-\([0-9]*\)\.seal\.json$/\1/p'); do cp "$OUTBOX_B/gen-$g.seal.json" "$OUT/generation-b-$((10#$g)).seal.json"; done
  }
  if [ "$VG_MODE" = replace ]; then
    # Part two of the kit, acts 6 and 7. The operator's next policy names
    # this machine its primary, by its sentinel's key, chip and arming —
    # the arming its sentinel stands on, which its heartbeat names.
    put_str handoff/standby/sentinel-arming "$(json "$OUTBOX_B/heartbeat.json" 'd["arming"]')"
    step "wait for the operator's next policy: this machine is its primary, a new standby is its standby, the set in force its custodians"
    await handoff/operator/failover-2.json "$VG_H/failover-2.json" 3600 || { echo "no next policy from the operator"; false; }
    await handoff/operator/anchors-2.json "$VG_H/anchors-2.json" 60 || { echo "no anchors of the next policy from the operator"; false; }
    chains "$VG_H/anchors-2.json"
    verifiers_file "$VG_H/anchors-2.json" "$VG_H/verifiers-2.json"
    CA_2=""
    if [ "$VG_WHERE" = cloud ]; then
      await handoff/operator/word-cas-2.pem "$VG_H/word-cas-2.pem" 60 || { echo "no certificates of the set in force from the operator"; false; }
      CA_2="$VG_H/word-cas-2.pem"
    fi
    cp "$VG_H/failover-2.json" "$OUT/failover-2.json"
    BEFORE="$(json "$OUTBOX_B/heartbeat.json" 'd["last"]["generation"]')"
    step "this machine's sentinel, stopped and started again under the next policy, and training once more"
    /bin/bash "$GO_ON" next "$GO/go-on.env" "$VG_H/failover-2.json" "$VG_H/verifiers-2.json" "$CA_2" >> "$OUT/go-on-next.log" 2>&1
    # held_next: the sentinel's heartbeat is under the next policy, names a
    # generation after BEFORE, and says the three hold it.
    held_next() {
      python3 - "$OUTBOX_B/heartbeat.json" "$BEFORE" <<'PY'
import json, sys
h = json.load(open(sys.argv[1])); c = h.get("custody") or {}
g = (h.get("last") or {}).get("generation", -1)
hs = c.get("holders") or []
sys.exit(0 if c.get("policy_serial") == 2 and g > int(sys.argv[2]) and len(hs) == 3 and all(x.get("held") == g for x in hs) else 1)
PY
    }
    n=0; until held_next 2>/dev/null; do
      n=$((n + 1)); [ "$n" -lt "$HOLD" ] || { echo "the set in force did not hold a generation sealed under the next policy: $(json "$OUTBOX_B/heartbeat.json" 'd.get("custody")' 2>/dev/null)"; false; }
      sleep "$CYCLE"
    done
    SECOND="$(json "$OUTBOX_B/heartbeat.json" 'd["last"]["generation"]')"
    cp "$OUTBOX_B/$(printf 'gen-%06d.seal.json' "$SECOND")" "$OUT/generation-next.seal.json"
    cp "$OUTBOX_B/heartbeat.json" "$OUT/heartbeat-b-next.json"
    note "under the next policy: generation $SECOND sealed here at $(json "$OUT/generation-next.seal.json" 'd["sealed_at"]'), its key dealt to the set in force, each of the three holding its share: $(json "$OUT/heartbeat-b-next.json" '[(h["index"], h.get("held")) for h in d["custody"]["holders"]]')"
    put_str progress/standby-sealed-2 "$SECOND"

    step "wait to be lost with a custodian of the set in force"
    await handoff/lose-now-2 "$VG_H/lose-now-2" 3600 || { echo "the second loss was never called"; false; }
    # The receipt of its restore as it stands now: signed again for each
    # release and each share that came after the key was assembled (finding
    # A6-9) — a custodian that came in by the re-dealing while the primary
    # was silent, and decided on that, is named there.
    api "/v1/genome/receipt?key_id=$KEY" > "$OUT/receipt-signed-end.json" 2>/dev/null || true
    python3 -c 'import base64,json,sys; sys.stdout.write(base64.b64decode(json.load(open(sys.argv[1]))["receipt"]).decode())' "$OUT/receipt-signed-end.json" > "$OUT/receipt-end.json" 2>/dev/null || true
    note "the receipt as it stands: releases=$(json "$OUT/receipt-end.json" '[r["index"] for r in d["custody"]["releases"]]') late=$(json "$OUT/receipt-end.json" '[r["index"] for r in d["custody"].get("late") or []]') refused=$(json "$OUT/receipt-end.json" '[r["index"] for r in d["custody"].get("refused") or []]')"
    # What this machine's sentinel did: the lineage it keeps beside its
    # records, the newest generation it sealed and its shares, its last
    # heartbeat — and then it is lost, the way the primary was.
    if [ "$VG_WHERE" = cloud ] && command -v systemctl >/dev/null 2>&1; then systemctl kill -s KILL vg-sentinel-next 2>/dev/null || true
    else kill -KILL "$(cat "$GO/sentinel-next.pid" 2>/dev/null)" 2>/dev/null || true; fi
    b_records
    cp "$GO/go-on.log" "$OUT/go-on.log" 2>/dev/null || true
    # The log of its sentinel under the next policy: its unit's journal on a
    # server, its file here.
    if [ "$VG_WHERE" = cloud ]; then journalctl -u vg-sentinel-next --no-pager > "$OUT/standby-sentinel-next.log" 2>&1 || true
    else cp "$GO/sentinel-next.log" "$OUT/standby-sentinel-next.log" 2>/dev/null || true; fi
    cp "$VG_H/acp-bootstrap.log" "$OUT/acp-bootstrap.log" 2>/dev/null || true
    kill "$PUSH" 2>/dev/null || true
    note "lost at $(date -u +%H:%M:%SZ), its sentinel killed (SIGKILL): this machine is lost with a custodian of the set in force; the newest generation in its outbox is $SECOND"
    trap - ERR
    finish LOST
    await handoff/lost "$VG_H/lost" 900 || true
    lost
  fi

  step "wait to be told that the run is over"
  await handoff/wrap-up "$VG_H/wrap-up" 3600 || true
  if [ "$REPLACES" = yes ]; then
    # The set was made whole again: what this machine's sentinel did after
    # it, as the run where it is lost says it.
    b_records
    note "at the end: generations sealed here $(ls "$OUTBOX_B" | sed -n 's/^gen-0*\([0-9][0-9]*\)\.seal\.json$/\1/p' | tr '\n' ' '); the lineage beside them: $(ls "$OUTBOX_B" | sed -n '/^custody-lineage-/p' | wc -l | tr -d ' ') record(s)"
  fi
  kill "$PUSH" 2>/dev/null || true
fi
cp "$VG_H/acp-bootstrap.log" "$OUT/acp-bootstrap.log" 2>/dev/null || true
trap - ERR
finish DONE
