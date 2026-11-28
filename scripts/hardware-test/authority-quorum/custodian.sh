#!/bin/bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The authority-quorum kit's CUSTODIAN (machines R1, R2, R3): a release
# host that is one of the policy's three custodians (ADR 0042). It holds
# no key of a generation: for each one the sentinel deals it a share, in an
# envelope to a key this machine made and named in its word.
#
# It makes every key it has on itself: its signing and audit keys, and its
# escrow key of the policy, sealed to its chip. It hands the operator what
# `sagvd identity` prints, and where it answers the sentinel. Under the
# operator's policy it then runs `sagvd failover`, which is everything a
# custodian does:
#
#   - between failovers it takes each share, holds it to the seal record,
#     says so in a word its chip quotes, and destroys the keys the policy
#     no longer has it keep — each only on the standby's word, under the
#     standby's chip, that it holds a later generation whole;
#   - when the primary falls silent it decides by itself, and releases its
#     own share to the standby.
#
# The custodians named in handoff/lost-with-the-primary are lost with the
# primary, the same way: no shutdown. Such a custodian's sagvd failover is
# killed first, and its record leaves; the primary waits for that record
# before its own part, so that whatever its sentinel says or stops saying
# then finds that custodian deciding nothing. The power of both machines
# goes at the primary's word.
#
# Before any of that it holds its own chip to the release's verifier
# (lib.sh, admit): a host whose chip firmware is below AMD's floor ends
# this machine's part there, with the verifier's reason.
#
# vg-mode=preflight (run.sh, dry-run.sh; the layout of three clouds): no
# policy is signed and no standby stands. This machine is reached and
# started, takes the programs, has its chip admitted, makes every key it
# has on that chip, and its part is over: its record says what the chip is
# and what was sealed to it.
#
# A custodian stands on a chip of any SEV-SNP family the policy can pin
# (VG_TEE; ADR 0042, decision 7): the daemon's configuration is written
# for the machine's own. A Compute Engine machine of the run reads what it
# is from its metadata, and the run's bucket with its own token. A
# custodian in another cloud is started by the run's postman (postman.sh)
# with what it is in its environment, and its store is a directory of its
# own that the postman keeps in step with the bucket.
#
# vg-mode=quorum, the acceptance: the policy names the standby's own
# sentinel too, and a custodian's run does not end with the restore (ADR
# 0042, decision 11). It records the chain the standby continues, takes
# its share of what the standby's sentinel seals — from its copy of the
# standby's outbox — and is stopped when the run is over.
#
# vg-mode=behind, custodian 2: once told (handoff/trim), its copy of the
# outbox loses the record of generation 0 and does not get it back — what
# whoever can write to the copy could do. It must still hold the key, and
# still release its share.
#
# vg-mode=word (ADR 0042, decision 6), custodians 2 and 3: each is away
# while generation 2 is sealed (handoff/away) — its sagvd failover stopped,
# and its copy of the outbox taking nothing from then on — and comes back
# once the primary is lost (handoff/back), with the copy it had: records
# and shares to generation 1, and the sentinel's word that names
# generation 1. The standby holds generation 2 and names, under its chip's
# report, the sentinel's later word; whoever stands on the path does not
# carry that word for a time (path.py). This custodian must refuse
# nothing meanwhile, come again, and release its share of generation 2
# once it has read the word.
#
# vg-mode=follows (ADR 0042, decision 11, step 9e): no custodian is lost
# with the primary. Custodian KEYLESS (lib.sh) loses the key its share of
# generation 2 was dealt to once it is told (handoff/before-the-loss): its
# sagvd failover is stopped and the key's file is moved out of its keys —
# as a disk that lost a file leaves it —, and sagvd failover is started
# again once the primary is lost. Started while the primary lived, it
# would find at its first pass that its share is dealt to a key it has no
# record of and say so in its word, and the sentinel would seal the state
# anew for it. Started after, it finds the same and puts it on its record,
# with no sentinel left to answer. It decides as the others do, finds the
# same again when it opens the envelope — one fault, on its record once —,
# says so to the standby, and releases nothing; it tells the run so
# (progress/custodian-N-refused), and training on the standby waits for
# that word (standby.sh). The two others give the key. It
# then follows them: by the record with which the standby's sentinel
# continues the chain and their two words beside its shares. It records
# the chain and gives the standby's sentinel its word. Its share of that
# first generation went to its escrow key of the policy, which it has
# destroyed: it says so in its word, the sentinel seals the state anew,
# and it holds its share of that.
#
# In the same run custodian MENDED (lib.sh), told at the same moment, has
# its share of generation 2 spoiled in its copy of the outbox — the
# envelope of another custodian's share stands in the place of its own —,
# and the replication does not bring the one that was dealt back. The seal
# record names its shares file by digest, so the file is another than the
# sentinel's: at the failover this custodian finds no fault by it, takes
# the file the record names from the standby, and gives its share.
#
# vg-mode=rearmed (ADR 0043; ADR 0042, step 9g): the primary's sentinel is
# stopped, armed again with no policy, and speaks on. A custodian that is
# left is then killed, as a host dies, and started again (handoff/start-again)
# — once what stands in its copy of the outbox is the sentinel's heartbeat
# on the arming no policy names, and before the policy's grace has run. The
# sentinel's last word that counted — that it was stopped — is the one this
# custodian kept beside its log: it gives it the whole grace again from its
# start, and then decides.
#
# In every mode, what this custodian kept of the sentinels it watched — the
# last heartbeat of each that it counted — leaves with its record.
#
# vg-mode=replace (ADR 0042, decision 8; part two of the kit): the run of
# the acceptance, under a policy that names a reserve of one machine —
# machine SPARE (lib.sh), which runs this script as the custodians do: its
# keys made on its own chip, handed to the operator, `sagvd failover` under
# the policy. Every machine keeps the re-dealings of its set. Custodian 1 is
# lost with the primary; once the two that stay hold it lost, the
# replacement they open by themselves brings machine SPARE into its place.
# Machine SPARE answers for no word until a re-dealing stands for it: it
# says that it is armed as a machine of the reserve, and then that it came
# in. Each machine of the set the replacement leaves says when the
# re-dealing stood for it, and when it holds a share of what the standby's
# sentinel dealt to that set. Machine SPARE comes in while the primary is
# silent and no chain is continued — training on the standby waits for it
# (standby.sh) —, and decides by itself under the first policy (ADR 0042,
# decision 5): its share, of the sharing the re-dealing made, is refused by
# the standby, which assembled the key before, and named in the receipt; it
# says when it saw the restore confirmed by that receipt
# (progress/custodian-4-confirmed).
#
# Then (acts 6 and 7) the operator signs the next policy: the standby that
# went on is its primary, a new standby C its standby, and the set in force
# its custodians (handoff/operator/failover-2.json). This machine stops its
# sagvd failover and starts it again under that policy — what it may release
# to is C, the primary's outbox is its copy of the outbox of the standby that
# went on, its keys and re-dealings are what they are. B and the custodian
# named in handoff/lost-with-b are then lost at once (handoff/lose-now-2):
# the two others each decide on B's silence and release their shares to C.
#
# vg-mode=replace-alone (ADR 0042, decision 8; part two of the kit): the
# policy of that run, with machine SPARE in its reserve, and the primary
# and custodians 1 and 3 lost at once. Custodian 2 — ALONE (lib.sh) — is
# left alone. It decides on the silence and releases its share, which is no
# key, and says so (progress/custodian-2-released); its decision runs out
# the life the policy gives it, and it is a custodian still. Between its
# decisions it holds 1 and 3 lost on their silence and asks whether
# another custodian holds them so: none does, and its program says of each
# that it is not decided lost (progress/custodian-2-not-decided); it opens
# no replacement, and decides again while the primary is silent
# (progress/custodian-2-decided-again). Machine SPARE is armed as the
# reserve, and nothing brings it in. Each machine leaves, with its record,
# the re-dealings it keeps: none.
#
# vg-mode=replace-stranger (ADR 0042, decision 8; part two of the kit):
# the acceptance's first acts, with machine X (stranger.sh) — a machine no
# policy names, with keys and a chip of its own — where the policy says
# machine SPARE answers. Machine SPARE answers its word behind the run's
# path (relay.py): its sagvd failover listens on the loopback, at a port of
# its own, and the path, where the policy says it answers, leads to X once
# X has said where it is (handoff/stranger-endpoint), and to this machine
# again when the run says so (handoff/path-to-the-reserve). On servers this
# machine leaves where X can take it the key of the certificate it answers
# its word under — what whoever took the files off its disk holds; not its
# signing key, sealed to its chip, nor its chip. The two that stay hold the
# custodian lost with the primary lost and open its replacement to the
# reserve: each refuses what X answers, says so in its log, and says that
# the generations it holds have not come in force by the re-dealing for the
# agreement of the reserve that has not come
# (progress/custodian-N-refused-stranger, progress/custodian-N-held-back).
# Once the path leads to machine SPARE again, the replacement brings it in.
#
# vg-mode=alone (ADR 0042, decision 5): custodian 1 is lost with the
# primary. Custodian 2 is away — its sagvd failover is stopped before the
# loss (handoff/away), and leaves with 0. Custodian 3, alone, decides and
# releases its share; nothing can come of one share, its decision runs
# out the life the policy gives it, and sagvd failover goes on: it is a
# custodian still, and decides again for as long as the primary is
# silent. Then (handoff/act-two) it is killed with a decision of its own
# just taken and its share at the standby, and started again; custodian 2
# comes back (handoff/back), sees the silence and releases; the standby
# has its key, and each of the two confirms the restore — custodian 3 by
# going on with the decision it finds on its own log.
set -u
if [ -z "${VG_WHERE:-}" ]; then
  # A Confidential VM of the run: what it is, is in its metadata.
  attr() { curl -s -H "Metadata-Flavor: Google" "http://metadata.google.internal/computeMetadata/v1/instance/attributes/$1"; }
  export VG_WHERE=cloud VG_H=/root VG_BIN=/usr/local/bin VG_CLOUD=gcp
  # shellcheck disable=SC2034  # BUCKET is read by common.sh's gcs_get and gcs_put
  BUCKET=$(attr vg-bucket); VG_MODE=$(attr vg-mode); VG_INDEX=$(attr vg-index)
  VG_TEE=$(attr vg-tee); export VG_TEE
  attr vg-common > /root/common.sh
  # shellcheck source=/dev/null
  . /root/common.sh
  attr vg-lib > /root/lib.sh; LIB=/root/lib.sh
  VG_ADDR=$(md network-interfaces/0/ip)
  # With custodians in other clouds this one is asked from outside the
  # run's network as well — the custodians ask each other — and the policy
  # names one address for it: the one all of them reach.
  [ "$(attr vg-layout)" != three-clouds ] || VG_ADDR=$(md network-interfaces/0/access-configs/0/external-ip)
  # The fifth port is the word's own, on the loopback, where the run's path
  # stands where the policy says this machine answers (vg-mode=replace-stranger).
  VG_PORTS="9443 9080 9081 8444 8445"
  RELAY=/root/relay.py
  [ "$VG_MODE" != replace-stranger ] || attr vg-relay > "$RELAY"
else
  LIB="$(cd "$(dirname "$0")" && pwd)/lib.sh"; RELAY="$(cd "$(dirname "$0")" && pwd)/relay.py"
fi
LEG="custodian-$VG_INDEX"; OUT="$VG_H/out"; COPY="$VG_H/copy"; STANDBY_COPY="$VG_H/standby-copy"; S="$VG_H/secrets"
mkdir -p "$OUT" "$COPY" "$STANDBY_COPY" "$VG_H/vcek-cache" "$VG_H/transport"; cd "$VG_H"
exec > >(tee -a "$VG_H/console.log") 2>&1
# shellcheck source=lib.sh
. "$LIB"
# Its record as it stands, beside the one it sends when it is done
# (lib.sh, so_far): started before the trap below, so that nothing of it
# is ever said as the machine's own failure.
so_far & SO_FAR=$!
trap 'finish FAILED' ERR
set -eE
read -r VAULT_PORT API_PORT HEALTH_PORT WORD_PORT INNER_PORT <<< "$VG_PORTS"
KID="custodian-$VG_INDEX"
# In the run of a machine no policy names, the machine of the reserve
# answers its word behind the run's path: its sagvd failover on the
# loopback, at the fifth port, and the path where the policy says it
# answers.
PATHED=no
if [ "$VG_MODE" = replace-stranger ] && is_spare "$VG_INDEX"; then
  PATHED=yes
  [ -n "${INNER_PORT:-}" ] || { echo "the machine of the reserve behind the run's path needs a fifth port, for its word on the loopback"; false; }
fi

step "inputs (mode: $VG_MODE, custodian $VG_INDEX, chip family: $VG_TEE)"
# Where this machine's store of the run is: the run's bucket, or a
# directory — on a workstation every machine's, in another cloud than the
# bucket's this machine's own, which the postman keeps in step.
note "store: $VG_STORE"
if [ "$VG_WHERE" = cloud ]; then
  # From the run's store, once they are there: a store the postman fills
  # has them a moment after this machine is started.
  for b in sagvd acp-compute acpctl keygen; do
    await "in/$b" "$VG_BIN/$b" 900 || { echo "the run's store has no $b"; false; }
    chmod +x "$VG_BIN/$b"
  done
  machine_txt "$OUT/metadata.txt"
  { uname -a; lscpu | head -20; } > "$OUT/system.txt" 2>&1
fi

step "this machine's own keys (keygen): nothing of them leaves it but public halves"
"$VG_BIN/keygen" -out "$S" -quiet

step "the chip's reports ($VG_TEE), and the AMD chain of this chip's product"
tsm "$OUT/tsm.txt"
OWN_CHAIN=""
if [ "$VG_WHERE" = cloud ]; then
  PRODUCT="$(chip_product)" || { echo "the product line of this chip could not be read"; false; }
  OWN_CHAIN="$(own_chain "$PRODUCT")"
  await "in/$OWN_CHAIN" "$VG_H/$OWN_CHAIN" 900 || { echo "the run's store has no $OWN_CHAIN"; false; }
  echo "$PRODUCT" > "$OUT/product.txt"
  note "chip: family=$VG_TEE product=$PRODUCT chain=$OWN_CHAIN"
fi

step "this chip, held to the verifier of the release before anything is asked of it"
admit "$OWN_CHAIN" || false
put_str "progress/$LEG-admitted" "$(grep '^admitted: ' "$OUT/steps.txt" | tail -1)"

step "sagvd on this chip: its identity; its escrow key of the policy made here and sealed to it"
[ "$VG_TEE" = simulated ] || head -c 48 /dev/zero > "$VG_H/peer.meas"
export S KID VAULT_PORT API_PORT HEALTH_PORT OWN_CHAIN
python3 - <<'PY'
import json, os
S, H, TEE, KID = os.environ["S"], os.environ["VG_H"], os.environ["VG_TEE"], os.environ["KID"]
tee = {"workload_descriptor": "sagvd-custodian-v1"}
if TEE == "simulated":
    tee.update({"seed_path": S + "/sagvd/tee_seed", "insecure_simulation": True,
                "peer": {"public_key_path": S + "/sagvd/peer_worker_pubkey", "measurement_path": S + "/sagvd/peer_worker_measurement"}})
else:
    # The peer of a release host is the worker of its Return Path, and a
    # custodian has none: the section is there because a configuration has
    # one. It names this machine's own family, with what a peer of that
    # family is asked for: no VCEK cache under a VLEK (EC2), and the boots
    # a family with a vTPM may run — here none.
    peer = {"provider": TEE, "measurement_path": H + "/peer.meas", "amd_cert_chain_path": H + "/" + os.environ["OWN_CHAIN"]}
    if TEE != "aws-sev-snp":
        peer["vcek_cache_dir"] = H + "/vcek-cache"
    if TEE in ("gcp-sev-snp-vtpm", "azure-sev-snp"):
        peer["pcr_digests"] = ["00" * 32]
    tee.update({"provider": TEE, "peer": peer})
    if TEE == "azure-sev-snp":
        # The boot without PCR 10, as `acpctl provision` writes it for the
        # Azure families: the images Azure ships extend PCR 10 — IMA's
        # log — as files are first read, so a quote or a seal over it
        # names one moment, and the boot the anchors pin for this
        # custodian, taken now, would not be the one its next word quotes
        # (ADR 0037, amendment of 2026-10-28).
        tee["vtpm_quote_pcrs"] = tee["vtpm_seal_pcrs"] = "sha256:0,1,2,3,4,5,6,7,8,9,11,12,13,14"
c = {"vault": {"listen_address": "127.0.0.1:" + os.environ["VAULT_PORT"],
               "tls": {"enabled": True, "server_cert": S + "/sagvd/tls/server.crt", "server_key": S + "/sagvd/tls/server.key", "client_cas": S + "/shared/tls/ca.crt"}},
     "http_api": {"listen_address": "127.0.0.1:" + os.environ["API_PORT"], "bearer_token_file": S + "/sagvd/api_token"},
     "tee": tee,
     "keys": {"authority_signing": {"kid": KID, "seed_path": S + "/sagvd/authority_signing_seed"},
              "audit_signing": {"kid": KID + "-audit", "seed_path": S + "/sagvd/audit_signing_seed"},
              "session_sealing": {"kid": "session-sealing-demo", "material_path": S + "/shared/sealing.key"}},
     "workers": {"registry_path": S + "/shared/workers.json"},
     "health": {"listen_address": "127.0.0.1:" + os.environ["HEALTH_PORT"]}, "log": {"level": "info", "format": "json"}}
json.dump(c, open(H + "/sagvd-base.json", "w"), indent=2)
PY
# The keys on this machine's disk sealed to its chip, as a release's
# operator seals them: on a workstation to the simulated one, under a key
# derived from its measurement.
"$VG_BIN/sagvd" seal-keys -config "$VG_H/sagvd-base.json" > "$OUT/seal-keys.json" 2> "$OUT/seal-keys.err"
note "seal-keys exit=$? sealed=$(python3 -c 'import json,sys;print(",".join(e["name"] for e in json.load(open(sys.argv[1]))["sealed"]))' "$OUT/seal-keys.json" 2>/dev/null)"
if [ "$VG_WHERE" = cloud ]; then
  sagvd identity -config "$VG_H/sagvd-base.json" > "$VG_H/identity-0.json" 2> "$OUT/identity-0.err"
  python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); open(sys.argv[2],"wb").write(bytes.fromhex(d["tee_measurement_hex"]))' "$VG_H/identity-0.json" "$VG_H/peer.meas"
fi
"$VG_BIN/sagvd" escrow-provision -config "$VG_H/sagvd-base.json" -out "$VG_H/escrow.sealed" -pub "$VG_H/escrow.pem" \
  > "$OUT/escrow-provision.json" 2> "$OUT/escrow-provision.err"
note "escrow-provision exit=$? escrow_key=$(json "$OUT/escrow-provision.json" 'd["escrow_key"]') sealed to $(json "$OUT/escrow-provision.json" 'd["tee"]')"

if [ "$VG_MODE" = preflight ]; then
  # What is this machine's alone to do is done: it was started, has the
  # programs, and its keys are made on its chip and sealed to it.
  if [ -s "$VG_H/identity-0.json" ]; then
    cp "$VG_H/identity-0.json" "$OUT/identity.json"
    # Asked again: the files sealed to this chip open, and the chip says
    # the same of itself — its launch measurement and, where a vTPM
    # measures the boot, the boot.
    "$VG_BIN/sagvd" identity -config "$VG_H/sagvd-base.json" > "$OUT/identity-again.json" 2> "$OUT/identity-again.err"
    note "identity again exit=$?"
  fi
  step "preflight: this custodian's part is over"
  trap - ERR
  finish DONE
  exit 0
fi

step "wait for the operator's key and stop list, the way to the standby, and the standby itself"
for f in operator.pem stop.json; do await "handoff/operator/$f" "$VG_H/$f" 1200; done
for f in client.crt client.key ca.crt xcc_token; do await "handoff/operator/transport/$f" "$VG_H/transport/$f" 1200; done
chmod 600 "$VG_H/transport/client.key" "$VG_H/transport/xcc_token"
await handoff/standby/destination.json "$VG_H/destination.json" 3600 || { echo "no hand-off from the standby"; false; }
cp "$VG_H/destination.json" "$OUT/destination-handoff.json"
DEST=$(json "$VG_H/destination.json" 'd["endpoint"]'); DMEAS=$(json "$VG_H/destination.json" 'd["measurement_hex"]')
note "standby endpoint=$DEST measurement=$DMEAS"

step "the custodian's configuration: a key for each share, an answer for the sentinel, the standby pinned, the operator's stop"
# The word is answered under TLS, on a workstation as on servers: a
# certificate of this machine's own, for its address, which the operator
# gathers for the sentinels and the other custodians. Its key is sealed to
# this chip with the others of this configuration (seal-keys, below).
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 7 -subj "/CN=$KID" \
  -addext "subjectAltName=IP:$VG_ADDR" -keyout "$VG_H/word.key" -out "$VG_H/word.crt" 2> "$OUT/word-cert.err"
chmod 600 "$VG_H/word.key"
WORD_URL="https://$VG_ADDR:$WORD_PORT"
if [ "$PATHED" = yes ]; then
  # What machine X is given: this key as it was made, before seal-keys
  # seals it — more than whoever takes the files off this machine's disk
  # holds, the key sealed to this chip. Not this machine's signing key, nor
  # its chip.
  put "$VG_H/word.key" handoff/stranger/taken-word.key
fi
DKIND=$(json "$VG_H/destination.json" 'd["tee_provider"]')
export DEST DMEAS DKIND WORD_PORT VG_MODE RESERVE PATHED INNER_PORT
# The registry this configuration names, until the operator has said the
# anchors of every family: the standby's entry alone.
anchors_file "$VG_H/anchors.json" "$VG_H/destination.json"
chains "$VG_H/anchors.json"
verifiers_file "$VG_H/anchors.json" "$VG_H/verifiers.json"
python3 - <<'PY'
import json, os
H, TEE, DMEAS = os.environ["VG_H"], os.environ["VG_TEE"], os.environ["DMEAS"]
cloud = os.environ["VG_WHERE"] == "cloud"
# What a share may be released to: the standby, on its own family of chip.
json.dump({"version": "quorum-policy-v1", "allowed": {os.environ["DKIND"]: [DMEAS]}}, open(H + "/allow.json", "w"))
c = json.load(open(H + "/sagvd-base.json"))
custody = {"keys_dir": H + "/share-keys", "listen_address": ("0.0.0.0:" if cloud else "127.0.0.1:") + os.environ["WORD_PORT"]}
if os.environ.get("PATHED") == "yes":
    # Behind the run's path: on the loopback alone.
    custody["listen_address"] = "127.0.0.1:" + os.environ["INNER_PORT"]
if os.environ.get("RESERVE") == "yes":
    # Under a policy that names a reserve every machine keeps the
    # re-dealings of its set: what it says and is dealt in them.
    custody["redealings_dir"] = H + "/re-dealings"
custody["tls"] = {"enabled": True, "server_cert": H + "/word.crt", "server_key": H + "/word.key"}
# The other custodians answer under certificates of their own: this one
# verifies their endpoints under what the operator gathered.
custody["peer_ca"] = H + "/word-cas.pem"
c["crosscloud"] = {"enabled": True, "policy_version": "quorum-policy-v1", "audit_log_path": H + "/xcc-audit.db",
    "operator_stop": {"kid": "operator-1", "public_key_path": H + "/operator.pem", "list_path": H + "/stop.json"},
    "key_escrow_path": H + "/escrow.sealed", "custody": custody,
    "policy_allow_list_path": H + "/allow.json", "verifier_registry_path": H + "/verifiers.json",
    "transport_bearer_token": open(H + "/transport/xcc_token").read().strip(), "request_timeout_seconds": 120 if cloud else 10,
    "transport_tls": {"enabled": True, "client_cert": H + "/transport/client.crt", "client_key": H + "/transport/client.key",
                      "ca_bundle": H + "/transport/ca.crt", "server_name": "localhost"}}
if TEE == "simulated":
    c["crosscloud"]["insecure_simulated_destinations"] = True
json.dump(c, open(H + "/sagvd.json", "w"), indent=2)
PY
"$VG_BIN/sagvd" seal-keys -config "$VG_H/sagvd.json" > "$OUT/seal-keys-2.json" 2> "$OUT/seal-keys-2.err"
note "seal-keys (custodian's configuration) exit=$?"
cp "$VG_H/allow.json" "$OUT/allow.json"
"$VG_BIN/sagvd" identity -config "$VG_H/sagvd.json" > "$OUT/identity.json" 2> "$OUT/identity.err"
note "custodian $VG_INDEX: kid=$(json "$OUT/identity.json" 'd["authority_kid"]') escrow key=$(json "$OUT/identity.json" 'd["key_escrow_tag"]') storage=$(json "$OUT/identity.json" 'd.get("key_escrow_storage")') measurement=$(json "$OUT/identity.json" 'd["tee_measurement_hex"]') word at $WORD_URL"
python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["audit_public_key_pem"],end="")' "$OUT/identity.json" > "$VG_H/audit.pem"

step "hand the operator what the policy names this custodian by: its identity, and where it answers the sentinel"
put "$OUT/identity.json" "handoff/$LEG/identity.json"
put "$VG_H/word.crt" "handoff/$LEG/word.crt"
[ "$VG_WHERE" != cloud ] || put "$OUT/product.txt" "handoff/$LEG/product"
put_str "handoff/$LEG/endpoint" "$WORD_URL"
RELAY_PID=""
if [ "$PATHED" = yes ]; then
  step "the run's path, where the policy says this machine answers: it leads where the run says, and at the end to this machine's own word"
  PATH_HOST=127.0.0.1; [ "$VG_WHERE" != cloud ] || PATH_HOST=0.0.0.0
  : > "$VG_H/path-to"
  python3 "$RELAY" "$PATH_HOST:$WORD_PORT" "$VG_H/path-to" "$OUT/path.jsonl" > "$VG_H/relay.log" 2>&1 &
  RELAY_PID=$!
  note "the path listens at $PATH_HOST:$WORD_PORT, and leads nowhere yet; this machine's word is at 127.0.0.1:$INNER_PORT"
fi

step "wait for the operator's policy, and for the anchors of every family of chip it names"
await handoff/operator/failover.json "$VG_H/failover.json" 3600 || { echo "no policy from the operator"; false; }
cp "$VG_H/failover.json" "$OUT/failover-policy.json"
# The machine of the policy's reserve, by its signing key ID, where it names one.
RESERVE_KID=""
[ "$RESERVE" = no ] || RESERVE_KID="$(json "$VG_H/failover.json" '((d["custody"].get("reserve") or [{}])[0]).get("signing_key_id", "")')"
# The registry of verifiers, now whole: the standby, the primary, and the
# other custodians' words — each on its own family.
await handoff/operator/anchors.json "$VG_H/anchors.json" 60 || { echo "no anchors from the operator"; false; }
chains "$VG_H/anchors.json"
verifiers_file "$VG_H/anchors.json" "$VG_H/verifiers.json"
cp "$VG_H/anchors.json" "$OUT/anchors.json"; cp "$VG_H/verifiers.json" "$OUT/verifiers.json"
# And the certificates the custodians answer under, each its own: what
# this one verifies the endpoints of the others with when it asks them.
await handoff/operator/word-cas.pem "$VG_H/word-cas.pem" 60 || { echo "no certificates of the custodians from the operator"; false; }
cp "$VG_H/word-cas.pem" "$OUT/word-cas.pem"

step "this custodian's copy of the outbox: records and shares, and no bundle"
# Where the standby goes on, its own outbox comes the same way, once
# there is one: records and shares.
( trap - ERR; set +e
  while true; do
    pull_into outbox/records.tgz "$COPY" "$(cat "$VG_H/leave-out" 2>/dev/null)"
    [ "$GOES_ON" = no ] || pull_into standby-outbox/records.tgz "$STANDBY_COPY"
    sleep "$CYCLE"
  done ) &
PULL=$!

step "sagvd failover: a custodian between failovers, at one, and — where the standby goes on — after it"
GOING_ON=(); [ "$GOES_ON" = no ] || GOING_ON=(-standby-outbox "$STANDBY_COPY")
# How long it waits for a restore is the policy's to say: the life of its
# decision. Started again, it writes on in the same log. Under the
# operator's next policy the same command runs with that policy's own
# configuration, outbox and report (vg-mode=replace).
: > "$VG_H/failover.log"
CONFIG="$VG_H/sagvd.json"; POLICY="$VG_H/failover.json"; WATCHED="$COPY"; REPORT="$OUT/report.json"
start_failover() {
  "$VG_BIN/sagvd" failover -config "$CONFIG" -policy "$POLICY" -outbox "$WATCHED" ${GOING_ON[@]+"${GOING_ON[@]}"} \
    -poll "$POLL" -ask-standby-every "$ASK_STANDBY" -report "$REPORT" >> "$VG_H/failover.log" 2>&1 &
  FAILOVER=$!
}
start_failover

# Asked on this machine itself, and held to the certificate for the address
# the others reach it at: a machine's own external address does not have
# to lead back to it, and from outside it is open to the sentinels alone.
WORD_CA=(--cacert "$VG_H/word.crt" --connect-to "$VG_ADDR:$WORD_PORT:127.0.0.1:$WORD_PORT")
if is_spare "$VG_INDEX"; then
  step "wait until this machine is armed as the policy's reserve: it answers for no word until a re-dealing brings it in"
  n=0; until grep '"msg":"failover armed"' "$VG_H/failover.log" 2>/dev/null | grep -q 'of the reserve'; do
    n=$((n + 1)); [ "$n" -lt 300 ] || { echo "this machine was never armed as one of the reserve"; tail -5 "$VG_H/failover.log"; false; }
    kill -0 "$FAILOVER" 2>/dev/null || { echo "sagvd failover ended before it was armed"; tail -5 "$VG_H/failover.log"; false; }
    sleep "$CYCLE"
  done
  note "armed at $(date -u +%H:%M:%SZ): $(grep -m1 '"msg":"failover armed"' "$VG_H/failover.log" | sed -n 's/.*"as":"\([^"]*\)".*/\1/p')"
  put_str "progress/$LEG-armed" "a machine of the reserve"
else
  step "wait until this custodian answers for its word"
  n=0; until curl -sf ${WORD_CA[@]+"${WORD_CA[@]}"} -o "$VG_H/word.json" "$WORD_URL/v1/custody/word"; do
    n=$((n + 1)); [ "$n" -lt 300 ] || { echo "this custodian never answered for its word"; tail -5 "$VG_H/failover.log"; false; }
    kill -0 "$FAILOVER" 2>/dev/null || { echo "sagvd failover ended before it answered"; tail -5 "$VG_H/failover.log"; false; }
    sleep "$CYCLE"
  done
  cp "$VG_H/word.json" "$OUT/word-first.json"
  note "first word: seq=$(json "$OUT/word-first.json" 'd["seq"]') held=$(json "$OUT/word-first.json" 'len(d.get("held") or [])') attested by $(json "$OUT/word-first.json" 'd["attestation"]["kind"]')"
  put_str "progress/$LEG-answers" "$WORD_URL"
fi

# What this custodian has on its record so far, for whoever runs the kit:
# shares held, keys destroyed, the newest generation of its copy, and which
# custodians it holds lost now — a holding its log has not ended.
progress() {
  "$VG_BIN/acpctl" audit query --audit "$VG_H/xcc-audit.db" --limit 0 --json > "$VG_H/progress.jsonl" 2>/dev/null || return 0
  python3 - "$VG_H/progress.jsonl" "$COPY" > "$VG_H/progress.txt" <<'PY' || return 0
import json, os, re, sys
events = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
kinds = [e["kind"] for e in events]
gens = sorted(int(m.group(1)) for m in (re.match(r"gen-(\d+)\.seal\.json$", n) for n in os.listdir(sys.argv[2])) if m)
lost = []
# A re-dealing that stood for this machine (CUSTODY_SET_CHANGED naming no
# generation), the records that put generations in force by one and the
# generations they name, the shares this machine took after the first
# stood — what a sentinel dealt to the set it left —, and the generations of
# the keys it destroyed as replaced: what opened its old shares.
stood = in_force = held_after = 0
gens_in_force, gens_replaced = set(), set()
for e in events:
    payload = e.get("payload") or {}
    subject = payload.get("subject")
    if e["kind"] == "CUSTODIAN_LOST" and subject not in lost:
        lost.append(subject)
    elif e["kind"] == "CUSTODIAN_HEARD" and subject in lost:
        lost.remove(subject)
    elif e["kind"] == "CUSTODY_SET_CHANGED":
        if payload.get("generations"):
            in_force += 1
            gens_in_force |= {g.get("generation") for g in payload["generations"]}
        else:
            stood += 1
    elif e["kind"] == "KEY_SHARE_HELD" and stood:
        held_after += 1
    elif e["kind"] == "KEY_SHARE_DESTROYED" and payload.get("replaced"):
        gens_replaced |= set(payload.get("generations") or [])
# The decisions this machine took under the first policy, and of them
# those whose restore it confirmed (ADR 0042, decision 5).
first = {(e.get("payload") or {}).get("decision_id") for e in events if e["kind"] == "FAILOVER_DECIDED" and (e.get("payload") or {}).get("policy_serial") == 1}
confirmed = sum(1 for e in events if e["kind"] == "CROSS_CLOUD_RESTORE_COMPLETED" and (e.get("payload") or {}).get("decision_id") in first)
def names(s):
    return ",".join(map(str, sorted(s))) or "none"
print("held=%d destroyed=%d faults=%d continued=%d records=%s holds_lost=%s stood=%d in_force=%d held_after=%d gens_in_force=%s gens_replaced=%s decided=%d confirmed=%d" % (kinds.count("KEY_SHARE_HELD"), kinds.count("KEY_SHARE_DESTROYED"), kinds.count("CUSTODY_FAULT"), kinds.count("CHAIN_CONTINUED"), ",".join(map(str, gens)), ",".join(map(str, sorted(lost))) or "none", stood, in_force, held_after, names(gens_in_force), names(gens_replaced), len(first), confirmed))
PY
  put "$VG_H/progress.txt" "progress/$LEG.txt" 2>/dev/null || true
}
# holds_lost <index>...: by its own log, this custodian holds each of them
# lost now.
holds_lost() {
  local i now
  now=",$(sed -n 's/.* holds_lost=\([0-9,]*\).*/\1/p' "$VG_H/progress.txt" 2>/dev/null),"
  [ "$#" -gt 0 ] || return 1
  for i in "$@"; do case "$now" in *",$i,"*) ;; *) return 1 ;; esac; done
}

LOSE=no; TRIMMED=no; CONTINUED=no; STOPPED=no
# The run of a machine no policy names: where the path leads, on the
# machine of the reserve; and whether one of the two that stay has refused
# what was answered for the reserve, and has said that the reserve holds the
# replacement back.
PATH_TO_X=no; PATH_TO_SELF=no; REFUSED_X=no; HELD_BACK=no
# What this custodian hears of the others (ADR 0042, decision 8): whether
# it has said that it hears the two of them, and whether its own log says
# that it holds lost the custodian that was lost with the primary.
HEARS=no; HOLDS=no
# The run of the sentinel armed again: whether this custodian has been
# killed and started again.
AGAIN=no
# The run where the set is made whole again: whether machine SPARE has come
# in, and whether this machine has said that a re-dealing stood for it, and
# that all of the replacement is on its log; and whether machine SPARE has
# said that it saw the restore of its decision confirmed.
CAME_IN=no; STOOD=no; WHOLE=no; CONFIRMED=no
# And under the operator's next policy: whether this machine has started
# again under it and has been armed by it, whether it is lost with the
# standby that went on, and whether the restore it gave its share for is
# confirmed.
NEXT=no; ARMED_2=no; LOSE_2=no; RESTORED_2=no
# whole: by this machine's own log, all of the replacement is done here — a
# re-dealing stood for it, generations are in force by it, it holds a share
# of what was dealt to the set it left, and, on a machine that held shares
# before, every generation in force by the re-dealing has the key of its
# old share destroyed as replaced.
whole() {
  python3 - "$VG_H/progress.txt" "$1" <<'PY'
import re, sys
line, spare = open(sys.argv[1]).read(), sys.argv[2] == "yes"
f = dict(re.findall(r"(\w+)=(\S+)", line))
gens = lambda k: set() if f.get(k, "none") == "none" else set(f[k].split(","))
ok = int(f.get("stood", 0)) >= 1 and int(f.get("in_force", 0)) >= 1 and int(f.get("held_after", 0)) >= 1 and bool(gens("gens_in_force"))
ok = ok and (spare or gens("gens_in_force") <= gens("gens_replaced"))
sys.exit(0 if ok else 1)
PY
}
# The run where a custodian follows the others: whether this custodian has
# done what it does before the loss — its key gone, or its share spoiled in
# its copy —; and how many shares a custodian holds once it has gone on —
# the three of the primary's generations and that of the standby's first,
# or, in that run, of the standby's first and of the same state sealed anew
# for the two that gave the key, and of the state sealed anew alone for the
# one that followed.
KEY_GONE=no
SPOILT=no
# In that run, whether the custodian whose key is gone has told the run
# that it decided by itself and was refused.
REFUSED=no
HELD_ON=4
if [ "$VG_MODE" = follows ] && [ "$VG_INDEX" != "$KEYLESS" ]; then HELD_ON=5; fi
# kept_out: the last heartbeat of each sentinel that sagvd failover counted,
# as it keeps them beside its audit log, into this machine's record.
kept_out() { rm -rf "$OUT/last-word"; cp -R "$VG_H/xcc-audit.db.last-word" "$OUT/last-word" 2>/dev/null || true; }
# kept_said: what kept_out brought, in a line — each sentinel by its name,
# and the heartbeat kept of it.
kept_said() {
  python3 -c 'import json, os, sys
out = []
for n in sorted(os.listdir(sys.argv[1])):
    try:
        h = json.load(open(os.path.join(sys.argv[1], n, "heartbeat.json")))
        out.append("%s heartbeat %s (%s)" % (n, h.get("seq"), h.get("status")))
    except (OSError, ValueError):
        out.append("%s nothing that reads" % n)
print("; ".join(out) or "nothing")' "$OUT/last-word" 2>/dev/null || echo nothing
}
# The run of the sentinel's last word: how many times sagvd failover has
# said, so far, that a word the standby named could not be read there.
UNREAD=0
# The run with one custodian alone: whether this custodian is away, what
# of the act with one custodian is on its record, and where the killing
# of the one that is alone stands.
IS_AWAY=no; BACK=no; ACT_ONE=no; KILLING=no; DECISIONS=0; DECIDED_AT=0
# The run under a reserve with one custodian left: whether the one alone
# has said that its share went to the standby, that it found each of the
# others it holds lost not decided lost, and that it decided again after
# that — and the line of its log where the last of those findings stands.
RELEASED=no; NOT_DECIDED=no; FOUND_AT=0; AGAIN_DECIDED=no
said_in_log() { grep -c "$1" "$VG_H/failover.log" 2>/dev/null; }
# in_the_middle: the last decision sagvd failover has taken is open, and
# its share has gone out — by the order of what it said in its log.
in_the_middle() {
  awk '/"msg":"failover decided"/ { decided = 1; released = 0; closed = 0 }
       /share released to the standby/ { if (decided) released = 1 }
       /the failover was not completed: the decision is closed/ { if (decided) closed = 1 }
       /failover complete: the standby restored the genome/ { if (decided) closed = 1 }
       END { exit !(decided && released && !closed) }' "$VG_H/failover.log" 2>/dev/null
}
is_lost_with_the_primary() { get handoff/lost-with-the-primary "$VG_H/lost-list" && grep -qw "$VG_INDEX" "$VG_H/lost-list"; }
is_lost_with_b() { get handoff/lost-with-b "$VG_H/lost-list-2" && grep -qw "$VG_INDEX" "$VG_H/lost-list-2"; }
# under_the_next: the configuration of this machine under the operator's
# next policy — the same keys, store of shares and re-dealings; what it may
# release to is that policy's standby, and its registry of verifiers holds
# an entry of each kind of TEE that policy pins or the policy before did:
# under the next one this custodian tends the chain it tended under that
# one, closed, held to that policy's pins (ADR 0042, decision 11), so that
# a kind only the policy before pins is one it verifies still. One entry of
# a kind — a registry takes no two —: the next policy's, and of a kind it
# pins no more, the policy before's.
under_the_next() {
  await handoff/operator/anchors-2.json "$VG_H/anchors-2.json" 60 || return 1
  chains "$VG_H/anchors-2.json"
  python3 -c 'import json, sys
before, nxt = json.load(open(sys.argv[1])), json.load(open(sys.argv[2]))
kinds = {a["provider"] for a in nxt["anchors"]}
both = dict(nxt, anchors=nxt["anchors"] + [a for a in before["anchors"] if a["provider"] not in kinds])
json.dump(both, open(sys.argv[3], "w"), indent=2)' "$VG_H/anchors.json" "$VG_H/anchors-2.json" "$VG_H/anchors-1-2.json" || return 1
  verifiers_file "$VG_H/anchors-1-2.json" "$VG_H/verifiers-2.json"
  await handoff/operator/word-cas-2.pem "$VG_H/word-cas-2.pem" 60 || return 1
  python3 - "$VG_H" "$VG_WHERE" <<'PY'
import json, sys
H, where = sys.argv[1], sys.argv[2]
pol = json.load(open(H + "/failover-2.json"))
json.dump({"version": "quorum-policy-v1", "allowed": {pol["standby"]["kind"]: pol["standby"]["measurements"]}}, open(H + "/allow-2.json", "w"))
c = json.load(open(H + "/sagvd.json"))
x = c["crosscloud"]
x["policy_allow_list_path"] = H + "/allow-2.json"
x["verifier_registry_path"] = H + "/verifiers-2.json"
x["custody"]["peer_ca"] = H + "/word-cas-2.pem"
json.dump(c, open(H + "/sagvd-2.json", "w"), indent=2)
PY
  "$VG_BIN/sagvd" seal-keys -config "$VG_H/sagvd-2.json" > "$OUT/seal-keys-3.json" 2> "$OUT/seal-keys-3.err" || return 1
  cp "$VG_H/failover-2.json" "$OUT/failover-policy-2.json"; cp "$VG_H/allow-2.json" "$OUT/allow-2.json"; cp "$VG_H/verifiers-2.json" "$OUT/verifiers-2.json"
}
step "the custodian works until the failover is over — or until it is lost"
# From here to the end of sagvd failover a command that fails is looked at
# where it stands. The ERR trap is taken off with errexit — bash runs it
# for a failing command whether or not errexit is on.
set +e; trap - ERR
for _ in $(seq 1 36000); do
  if [ "$IS_AWAY" = yes ]; then
    # Away: nothing runs here until this custodian is told to come back.
    if get handoff/back "$VG_H/back"; then
      IS_AWAY=no; BACK=yes
      start_failover
      note "back at $(date -u +%H:%M:%SZ): sagvd failover started again"
      put_str "progress/$LEG-back" "back"
    fi
    sleep "$CYCLE"; continue
  fi
  if [ "$KEY_GONE" = waiting ]; then
    # Stopped, its key gone: nothing runs here until the primary is lost.
    # The primary says so as its power goes (handoff/lost).
    if get handoff/lost "$VG_H/lost"; then
      # A run may have it come back later than at once (VG_BACK_AFTER,
      # seconds): the dry run's way to a custodian that is slow to start
      # and that the two others hold lost meanwhile, as a server may be.
      sleep "${VG_BACK_AFTER:-0}"
      start_failover
      KEY_GONE=yes
      note "started again at $(date -u +%H:%M:%SZ): the primary is lost, and sagvd failover reads its keys without the one that is gone"
      put_str "progress/$LEG-started-again" "started again without the key of its share of generation 2"
    fi
    sleep "$CYCLE"; continue
  fi
  kill -0 "$FAILOVER" 2>/dev/null || break
  progress
  if is_spare "$VG_INDEX" && [ "$CAME_IN" = no ] && [ "$(said_in_log '"msg":"a re-dealing stands for this machine of the reserve: it is a custodian"')" -ge 1 ]; then
    # A re-dealing brought it in: it is a custodian in the place the
    # re-dealing gave it, and answers for its word. Its word is taken once
    # it names the re-dealing in force: between the re-dealing standing
    # for it and its generations coming in force by it, its word names its
    # place alone, and a word taken there says less than the record is to
    # (on 2026-11-28 one dry run in eight took it there).
    if curl -sf ${WORD_CA[@]+"${WORD_CA[@]}"} -o "$VG_H/word.json" "$WORD_URL/v1/custody/word" \
        && [ -n "$(json "$VG_H/word.json" 'd.get("in_force") or ""')" ]; then
      CAME_IN=yes
      cp "$VG_H/word.json" "$OUT/word-came-in.json"
      note "came in at $(date -u +%H:%M:%SZ): $(grep -m1 '"msg":"a re-dealing stands for this machine of the reserve: it is a custodian"' "$VG_H/failover.log" | sed -n 's/.*"place":\([0-9]*\).*"redealing":"\([0-9a-f]\{12\}\).*/place \1, re-dealing \2/p'); its word: index $(json "$OUT/word-came-in.json" 'd.get("index")') in force $(json "$OUT/word-came-in.json" '(d.get("in_force") or "")[:12]') held $(json "$OUT/word-came-in.json" 'len(d.get("held") or [])')"
      put_str "progress/$LEG-came-in" "$(json "$OUT/word-came-in.json" 'd.get("index")')"
    fi
  fi
  if [ "$PATHED" = yes ] && [ "$PATH_TO_X" = no ] && get handoff/stranger-endpoint "$VG_H/stranger-endpoint"; then
    # Machine X has said where it is: the path leads there.
    PATH_TO_X=yes
    cp "$VG_H/stranger-endpoint" "$VG_H/path-to.part" && mv "$VG_H/path-to.part" "$VG_H/path-to"
    note "the path leads to machine X, at $(cat "$VG_H/path-to"), from $(date -u +%H:%M:%SZ)"
  fi
  if [ "$PATHED" = yes ] && [ "$PATH_TO_SELF" = no ] && get handoff/path-to-the-reserve "$VG_H/path-to-the-reserve"; then
    PATH_TO_SELF=yes
    echo "127.0.0.1:$INNER_PORT" > "$VG_H/path-to.part" && mv "$VG_H/path-to.part" "$VG_H/path-to"
    note "the path leads to this machine's own word from $(date -u +%H:%M:%SZ)"
    put_str "progress/$LEG-path-to-itself" "$(date -u +%H:%M:%SZ)"
  fi
  if [ "$VG_MODE" = replace-stranger ] && ! is_spare "$VG_INDEX" && [ -n "$RESERVE_KID" ]; then
    # What its program says of what was answered for the reserve: said to
    # whoever runs the kit by the record, not by the clock.
    if [ "$REFUSED_X" = no ] && grep '"msg":"a round in a re-dealing left something for the next"' "$VG_H/failover.log" 2>/dev/null \
        | grep -F "the offer of $RESERVE_KID: statement: the statement names the signing key" | grep -qF "the policy's $RESERVE_KID signs under"; then
      REFUSED_X=yes
      note "refused what was answered for $RESERVE_KID at $(date -u +%H:%M:%SZ), by its own log: $(grep '"msg":"a round in a re-dealing left something for the next"' "$VG_H/failover.log" | grep -F "the offer of $RESERVE_KID: statement: the statement names the signing key" | head -1 | grep -oE "the offer of $RESERVE_KID: statement: the statement names the signing key [0-9a-f]+…; the policy.s $RESERVE_KID signs under [0-9a-f]+…")"
      put_str "progress/$LEG-refused-stranger" "$(date -u +%H:%M:%SZ)"
    fi
    if [ "$HELD_BACK" = no ] && grep '"level":"WARN"' "$VG_H/failover.log" 2>/dev/null | grep -F 'have not come in force for it by a re-dealing it takes part in' \
        | grep -qF "\"no_agreement_from\":[\"$RESERVE_KID in place "; then
      HELD_BACK=yes
      note "said at $(date -u +%H:%M:%SZ), by its own log, that the generations it holds have not come in force by the re-dealing: no agreement from $RESERVE_KID"
      put_str "progress/$LEG-held-back" "$(date -u +%H:%M:%SZ)"
    fi
  fi
  if [ "$REPLACES" = yes ] && [ "$STOOD" = no ] && grep -q ' stood=[1-9]' "$VG_H/progress.txt" 2>/dev/null; then
    STOOD=yes
    note "a re-dealing stood for this machine at $(date -u +%H:%M:%SZ), by its own log: $(cat "$VG_H/progress.txt")"
    put_str "progress/$LEG-stood" "$(date -u +%H:%M:%SZ)"
  fi
  if [ "$REPLACES" = yes ] && [ "$STOOD" = yes ] && [ "$WHOLE" = no ] && whole "$(is_spare "$VG_INDEX" && echo yes || echo no)"; then
    WHOLE=yes
    note "all of the replacement is on this machine's log at $(date -u +%H:%M:%SZ): $(cat "$VG_H/progress.txt")"
    put_str "progress/$LEG-whole" "$(date -u +%H:%M:%SZ)"
  fi
  if [ "$VG_MODE" = replace ] && is_spare "$VG_INDEX" && [ "$CONFIRMED" = no ] && grep -q ' confirmed=[1-9]' "$VG_H/progress.txt" 2>/dev/null; then
    CONFIRMED=yes
    note "decided by itself under the first policy, and saw the restore confirmed, at $(date -u +%H:%M:%SZ), by its own log: $(cat "$VG_H/progress.txt")"
    put_str "progress/$LEG-confirmed" "$(date -u +%H:%M:%SZ)"
  fi
  if [ "$VG_MODE" = replace ] && [ "$WHOLE" = yes ] && [ "$NEXT" = no ] && get handoff/operator/failover-2.json "$VG_H/failover-2.json"; then
    # The operator's next policy: sagvd failover is stopped as an operator
    # stops it, and started again under that policy.
    NEXT=yes
    under_the_next || { note "the configuration under the next policy could not be made"; finish FAILED; exit 1; }
    kill -TERM "$FAILOVER" 2>/dev/null; wait "$FAILOVER"; FIRST_CODE=$?
    CONFIG="$VG_H/sagvd-2.json"; POLICY="$VG_H/failover-2.json"; WATCHED="$STANDBY_COPY"; REPORT="$OUT/report-2.json"; GOING_ON=()
    cp "$OUT/report.json" "$OUT/report-1.json" 2>/dev/null || true
    start_failover
    note "under the next policy at $(date -u +%H:%M:%SZ): sagvd failover under the first stopped (SIGTERM), exit=$FIRST_CODE, and started again under serial $(json "$VG_H/failover-2.json" 'd["serial"]'), the primary its sentinel $(json "$VG_H/failover-2.json" 'd["sentinel_public_key"][:16]'), its standby $(json "$VG_H/failover-2.json" 'd["standby"]["endpoint"]')"
    continue
  fi
  if [ "$NEXT" = yes ] && [ "$ARMED_2" = no ] && grep '"msg":"failover armed"' "$VG_H/failover.log" 2>/dev/null | grep -q '"policy_serial":2'; then
    ARMED_2=yes
    note "armed under the next policy at $(date -u +%H:%M:%SZ): $(grep '"msg":"failover armed"' "$VG_H/failover.log" | grep '"policy_serial":2' | head -1 | sed -n 's/.*"as":"\([^"]*\)".*/\1/p')"
    put_str "progress/$LEG-armed-2" "$(date -u +%H:%M:%SZ)"
  fi
  if [ "$NEXT" = yes ] && [ "$LOSE_2" = no ] && get handoff/lose-now-2 "$VG_H/lose-now-2" && is_lost_with_b; then
    # Lost with the standby that went on: as the first loss, the command
    # first, then the record, then the power.
    LOSE_2=yes
    kill -KILL "$FAILOVER" 2>/dev/null; wait "$FAILOVER" 2>/dev/null
    note "sagvd failover killed (SIGKILL) at $(date -u +%H:%M:%SZ): this custodian is lost with the primary of the next policy"
    progress
    note "to be lost with the primary of the next policy: $(cat "$VG_H/progress.txt" 2>/dev/null)"
    cp "$VG_H/failover.log" "$OUT/failover.log" 2>/dev/null
    # What it holds when it is lost, as a custodian that finishes says it:
    # its keys by name, its escrow key of the policy, its copies.
    ls "$VG_H/share-keys" > "$OUT/share-keys.txt" 2>&1
    "$VG_BIN/sagvd" identity -config "$CONFIG" > "$OUT/identity-after.json" 2> "$OUT/identity-after.err"
    ls "$COPY" > "$OUT/copy.txt" 2>&1
    ls "$STANDBY_COPY" > "$OUT/standby-copy.txt" 2>&1
    kept_out
    audit_out "$VG_H/xcc-audit.db" "$VG_H/audit.pem" "$KID-audit"
    certificates "$VG_H/vcek-cache" "$OUT/vcek-cache.txt"
    finish LOST
    await handoff/lost "$VG_H/lost" 900 || true
    lost
  fi
  if [ "$NEXT" = yes ] && [ "$RESTORED_2" = no ] && [ "$(json "$OUT/report-2.json" 'd["status"]' 2>/dev/null)" = restored ]; then
    RESTORED_2=yes
    note "the restore under the next policy confirmed at $(date -u +%H:%M:%SZ): generation $(json "$OUT/report-2.json" 'd["genome"]["generation"]'), its share used=$(json "$OUT/report-2.json" 'd["custody"].get("share_used")')"
    put_str "progress/$LEG-restored-2" "$(json "$OUT/report-2.json" 'd["genome"]["generation"]')"
  fi
  if [ "$HEARS" = no ] && [ "$(said_in_log '"msg":"this custodian hears a custodian"')" -ge 2 ]; then
    # Each of the two others has answered a question of this custodian's:
    # under its own key, under its chip's report, to this one's number.
    HEARS=yes
    note "heard the two other custodians by $(date -u +%H:%M:%SZ): $(grep '"msg":"this custodian hears a custodian"' "$VG_H/failover.log" | sed -n 's/.*"of":\([0-9]*\).*/custodian \1/p' | sort -u | tr '\n' ' ')"
    put_str "progress/$LEG-hears" "the two others"
  fi
  if [ "$HOLDS" = no ] && [ -s "$VG_H/lost-list" ] && ! grep -qw "$VG_INDEX" "$VG_H/lost-list"; then
    # A custodian was lost with the primary, and this one is not it. When
    # its own log says that it holds that custodian lost, it says so to
    # whoever runs the kit: by the record, not by the clock.
    read -r LOST_ONES < "$VG_H/lost-list" || true
    # shellcheck disable=SC2086  # a list of indices
    if holds_lost ${LOST_ONES:-}; then
      HOLDS=yes
      note "holds custodian(s) $LOST_ONES lost at $(date -u +%H:%M:%SZ), by its own log: $(cat "$VG_H/progress.txt" 2>/dev/null)"
      put_str "progress/$LEG-holds-lost" "$LOST_ONES"
    fi
  fi
  if { [ "$VG_MODE" = alone ] || [ "$VG_MODE" = word ]; } && is_away "$VG_INDEX" && [ "$BACK" = no ] && get handoff/away "$VG_H/away"; then
    if [ "$VG_MODE" = word ]; then
      # Its copy of the outbox takes nothing more, to the end of the run:
      # what it holds now is what it comes back with.
      echo '.' > "$VG_H/leave-out"
      sleep "$CYCLE"; sleep "$CYCLE"
      ls "$COPY" > "$OUT/copy-when-away.txt" 2>&1
      cp "$COPY/heartbeat.json" "$OUT/heartbeat-when-away.json" 2>/dev/null
    fi
    # Not lost: away. sagvd failover is stopped as an operator stops it,
    # and has failed at nothing.
    kill -TERM "$FAILOVER" 2>/dev/null; wait "$FAILOVER"; AWAY_CODE=$?
    IS_AWAY=yes
    progress
    note "away at $(date -u +%H:%M:%SZ): sagvd failover stopped (SIGTERM), exit=$AWAY_CODE; $(cat "$VG_H/progress.txt" 2>/dev/null)"
    [ "$VG_MODE" != word ] || note "its copy of the outbox stops here: $(tr '\n' ' ' < "$OUT/copy-when-away.txt"); the sentinel's last word in it: heartbeat $(json "$OUT/heartbeat-when-away.json" 'd["seq"]' 2>/dev/null), which names generation $(json "$OUT/heartbeat-when-away.json" 'd["last"]["generation"]' 2>/dev/null)"
    put_str "progress/$LEG-away" "away"
    continue
  fi
  if { [ "$VG_MODE" = alone ] || [ "$VG_MODE" = replace-alone ]; } && [ "$VG_INDEX" = "$ALONE" ]; then
    # How many decisions sagvd failover has taken so far. A decision is
    # dated here when this script first sees it, by this machine's clock:
    # no more than one look after it was taken.
    D="$(said_in_log '"msg":"failover decided"')"
    if [ "${D:-0}" -gt "$DECISIONS" ]; then DECISIONS="$D"; DECIDED_AT="$(date +%s)"; fi
    if [ "$ACT_ONE" = no ] && [ "$(json "$OUT/report.json" 'd["status"]' 2>/dev/null)" = not_completed ]; then
      # One custodian alone: its decision ran out its life, the report says
      # so, and sagvd failover is running still.
      ACT_ONE=yes
      cp "$OUT/report.json" "$OUT/report-act-one.json"
      RUNNING=no; ! kill -0 "$FAILOVER" 2>/dev/null || RUNNING=yes
      note "alone at $(date -u +%H:%M:%SZ): the report says $(json "$OUT/report-act-one.json" 'd["status"]'): $(json "$OUT/report-act-one.json" 'd["error"][:140]'); sagvd failover running=$RUNNING"
      put_str "progress/$LEG-act-one" "not_completed"
    fi
    if [ "$VG_MODE" = alone ] && [ "$ACT_ONE" = yes ] && [ "$KILLING" = no ] && get handoff/act-two "$VG_H/act-two"; then KILLING=wanted; fi
    AGE=$(( $(date +%s) - DECIDED_AT ))
    if [ "$KILLING" = wanted ] && [ "$AGE" -le "$FRESH" ] && in_the_middle; then
      # In the middle of a failover: decided, the share gone out, nothing
      # come back. Killed as a host dies, and started again.
      kill -KILL "$FAILOVER" 2>/dev/null; wait "$FAILOVER" 2>/dev/null
      KILLING=over
      note "killed at $(date -u +%H:%M:%SZ): sagvd failover (SIGKILL) $AGE s after its decision number $DECISIONS, its share at the standby and no receipt yet"
      sleep "$CYCLE"
      start_failover
      note "started again at $(date -u +%H:%M:%SZ)"
      put_str "progress/$LEG-killed" "killed and started again"
      continue
    fi
  fi
  if [ "$VG_MODE" = replace-alone ] && [ "$VG_INDEX" = "$ALONE" ]; then
    # Left alone: what its program says, said to whoever runs the kit — its
    # record is its own while its decision is open. Its share released to
    # the standby, at its first decision.
    if [ "$RELEASED" = no ] && [ "$(said_in_log 'share released to the standby')" -ge 1 ]; then
      RELEASED=yes
      note "released at $(date -u +%H:%M:%SZ), by its own log: its share of generation $(json "$COPY/heartbeat.json" 'd["last"]["generation"]' 2>/dev/null), alone"
      put_str "progress/$LEG-released" "$(date -u +%H:%M:%SZ)"
    fi
    # Each custodian lost with it found not decided lost: held lost by this
    # one and none of the others, under a threshold of two.
    if [ "$NOT_DECIDED" = no ] && read -r LOST_ONES < "$VG_H/lost-list" 2>/dev/null; then
      ALL=yes; AT=0
      for x in $LOST_ONES; do
        L="$(grep -n '"msg":"a custodian held lost is not decided lost yet"' "$VG_H/failover.log" 2>/dev/null \
          | grep "the custodian in place $x is held lost by this custodian and 0 of the others, and the threshold is 2" | head -1 | cut -d: -f1)"
        if [ -z "$L" ]; then ALL=no; elif [ "$L" -gt "$AT" ]; then AT="$L"; fi
      done
      if [ "$ALL" = yes ]; then
        NOT_DECIDED=yes; FOUND_AT="$AT"
        note "found not decided lost at $(date -u +%H:%M:%SZ), by its own log: custodian(s) $LOST_ONES, each held lost by this custodian and 0 of the others, under a threshold of 2; it had decided $(head -n "$FOUND_AT" "$VG_H/failover.log" | grep -c '"msg":"failover decided"') time(s) by then"
        put_str "progress/$LEG-not-decided" "$LOST_ONES"
      fi
    fi
    # And it decided again after that, while the primary was silent: by the
    # order of its log.
    if [ "$NOT_DECIDED" = yes ] && [ "$AGAIN_DECIDED" = no ]; then
      LATER="$(awk -v n="$FOUND_AT" 'NR > n && /"msg":"failover decided"/ { print NR; exit }' "$VG_H/failover.log" 2>/dev/null)"
      if [ -n "$LATER" ]; then
        AGAIN_DECIDED=yes
        note "decided again at $(date -u +%H:%M:%SZ), by its own log: decision number $(head -n "$LATER" "$VG_H/failover.log" | grep -c '"msg":"failover decided"'), after what it found"
        put_str "progress/$LEG-decided-again" "$(date -u +%H:%M:%SZ)"
      fi
    fi
  fi
  if [ "$VG_MODE" = word ] && [ "$BACK" = yes ]; then
    # Back, and kept from the word the standby named: said to whoever runs
    # the kit each time sagvd failover says it, by what is in its log —
    # its record is its own while its decision is open.
    U="$(said_in_log 'it could not be read there')"
    if [ "${U:-0}" -gt "$UNREAD" ]; then
      UNREAD="$U"
      put_str "progress/$LEG-unread" "$UNREAD time(s), the last at $(date -u +%H:%M:%SZ)"
    fi
  fi
  if [ "$VG_MODE" = follows ] && [ "$VG_INDEX" = "$KEYLESS" ] && [ "$KEY_GONE" = yes ] && [ "$REFUSED" = no ]; then
    # Its own log says that it decided and that its release was refused:
    # the run is told, and training on the standby goes on from there
    # (standby.sh) — what this custodian then follows, it follows with a
    # decision of its own to close.
    R="$(said_in_log 'no share released: this custodian refused the generation, and told the standby')"
    if [ "${R:-0}" -ge 1 ]; then
      REFUSED=yes
      note "refused at $(date -u +%H:%M:%SZ), by its own log: it decided by itself, and released nothing"
      put_str "progress/$LEG-refused" "had decided by itself and been refused, by its own log, at $(date -u +%H:%M:%SZ)"
    fi
  fi
  if [ "$VG_MODE" = follows ] && [ "$VG_INDEX" = "$KEYLESS" ] && [ "$KEY_GONE" = no ] && get handoff/before-the-loss "$VG_H/before-the-loss"; then
    # The key its share of the newest generation was dealt to goes from
    # this machine: its file is moved out of the directory of its keys, as
    # a disk that lost a file leaves it. sagvd failover reads its keys when
    # it starts, so it is stopped first; it is started again once the
    # primary is lost: started before, its word would have the sentinel
    # seal the state anew for it, and it would follow nobody.
    TAG="$(json "$COPY/gen-000002.seal.json" "d['custody']['custodians'][$VG_INDEX - 1]['escrow_key']" 2>/dev/null)"
    ls "$VG_H/share-keys" > "$OUT/share-keys-before.txt" 2>&1
    FILE="$(python3 - "$VG_H/share-keys" "$TAG" <<'PY'
import json, os, sys
d, tag = sys.argv[1], sys.argv[2]
for name in sorted(os.listdir(d)):
    if not (name.startswith("key-") and name.endswith(".json")) or name.endswith(".destroyed.json"):
        continue
    try:
        if tag and json.load(open(os.path.join(d, name))).get("escrow_key") == tag:
            print(name)
            break
    except ValueError:
        pass
PY
)"
    kill -TERM "$FAILOVER" 2>/dev/null; wait "$FAILOVER" 2>/dev/null; LEFT_WITH=$?
    GONE=1
    if [ -n "$FILE" ]; then
      mkdir -p "$VG_H/key-gone" && mv "$VG_H/share-keys/$FILE" "$VG_H/key-gone/$FILE"; GONE=$?
    fi
    ls "$VG_H/share-keys" > "$OUT/share-keys-after.txt" 2>&1
    KEY_GONE=waiting
    note "key gone at $(date -u +%H:%M:%SZ) (exit=$GONE): ${FILE:-no file}, the key ${TAG:-unnamed} that this custodian's share of generation 2 was dealt to, is moved out of its keys; sagvd failover was stopped for it (exit=$LEFT_WITH), and is started again once the primary is lost"
    put_str "progress/$LEG-ready" "the key of its share of generation 2 is gone from its keys"
    sleep "$CYCLE"; continue
  fi
  if [ "$VG_MODE" = follows ] && [ "$VG_INDEX" = "$MENDED" ] && [ "$SPOILT" = no ] && get handoff/before-the-loss "$VG_H/before-the-loss"; then
    # Its share of the newest generation no longer opens in its copy, and
    # the replication does not bring the good one back: what whoever can
    # write to this custodian's copy of the outbox could do.
    echo '^gen-000002\.genome\.shares$' > "$VG_H/leave-out"
    sleep "$CYCLE"; sleep "$CYCLE"
    cp "$COPY/gen-000002.genome.shares" "$OUT/shares-2-as-dealt.json" 2>/dev/null
    python3 - "$COPY/gen-000002.genome.shares" "$VG_INDEX" <<'PY'
import json, os, sys
path, me = sys.argv[1], int(sys.argv[2])
doc = json.load(open(path))
shares = doc["shares"]
other = me % len(shares)  # the place of another custodian's share: places are indices less one
shares[me - 1]["ciphertext"] = shares[other]["ciphertext"]
with open(path + ".spoiling", "w") as f:
    json.dump(doc, f)
os.replace(path + ".spoiling", path)
PY
    SPOILING=$?
    cp "$COPY/gen-000002.genome.shares" "$OUT/shares-2-as-spoiled.json" 2>/dev/null
    SPOILT=yes
    note "spoiled at $(date -u +%H:%M:%SZ) (exit=$SPOILING): in this custodian's copy of the outbox the envelope of its share of generation 2 is another custodian's; the replication does not bring the one that was dealt back"
    put_str "progress/$LEG-ready" "in its copy, its share of generation 2 no longer opens"
  fi
  if [ "$VG_MODE" = rearmed ] && [ "$AGAIN" = no ] && get handoff/start-again "$VG_H/start-again" && ! is_lost_with_the_primary; then
    # Killed and started again — when what stands in this custodian's copy
    # of the outbox is a word that does not count: the sentinel's heartbeat
    # on an arming the policy does not name. Until the copy holds that, it
    # looks again.
    SAID_ON="$(json "$COPY/heartbeat.json" 'd.get("arming") or ""' 2>/dev/null)"
    NAMED="$(json "$VG_H/failover.json" 'd.get("sentinel_arming") or ""' 2>/dev/null)"
    if [ -n "$SAID_ON" ] && [ -n "$NAMED" ] && [ "$SAID_ON" != "$NAMED" ]; then
      cp "$COPY/heartbeat.json" "$OUT/heartbeat-when-killed.json" 2>/dev/null
      kill -KILL "$FAILOVER" 2>/dev/null; wait "$FAILOVER" 2>/dev/null
      # What it had said by then, and what it had kept: the lines of its
      # log so far, how many triggers it had seen, the heartbeat on its
      # record.
      wc -l < "$VG_H/failover.log" | tr -d ' ' > "$OUT/log-lines-when-killed.txt"
      said_in_log '"msg":"failover triggered"' > "$OUT/triggers-when-killed.txt"
      rm -rf "$OUT/last-word-when-killed"; cp -R "$VG_H/xcc-audit.db.last-word" "$OUT/last-word-when-killed" 2>/dev/null
      KILLED_AT="$(date -u +%H:%M:%SZ)"
      sleep "$CYCLE"
      date +%s > "$OUT/started-again-at.txt"
      start_failover
      AGAIN=yes
      note "killed at $KILLED_AT: sagvd failover (SIGKILL), with heartbeat $(json "$OUT/heartbeat-when-killed.json" 'd["seq"]' 2>/dev/null) of the sentinel in its copy of the outbox, on the arming $SAID_ON, which the policy does not name; it had seen $(cat "$OUT/triggers-when-killed.txt") trigger(s); started again at $(date -u +%H:%M:%SZ)"
      put_str "progress/$LEG-started-again" "killed at $KILLED_AT and started again"
      continue
    fi
  fi
  if [ "$VG_MODE" = behind ] && [ "$VG_INDEX" = 2 ] && [ "$TRIMMED" = no ] && get handoff/trim "$VG_H/trim"; then
    # The copy loses its oldest record, and the replication does not bring
    # it back.
    echo '^gen-000000\.seal\.json$' > "$VG_H/leave-out"
    sleep "$CYCLE"; sleep "$CYCLE"
    rm -f "$COPY/gen-000000.seal.json"
    TRIMMED=yes
    note "trimmed at $(date -u +%H:%M:%SZ): gen-000000.seal.json taken out of this custodian's copy; the copy now holds $(cd "$COPY" && echo *)"
    put_str "progress/$LEG-trimmed" "trimmed"
  fi
  if [ "$GOES_ON" = yes ] && [ "$CONTINUED" = no ] && grep -q 'continued=1 ' "$VG_H/progress.txt" 2>/dev/null \
      && [ "$(sed -n 's/^held=\([0-9]*\) .*/\1/p' "$VG_H/progress.txt")" -ge "$HELD_ON" ]; then
    # On this custodian's own record: the chain the standby continues, and
    # its share of the generation the standby's sentinel sealed — in the
    # run where a custodian follows the others, of the state that sentinel
    # sealed anew once all three had given it their word.
    CONTINUED=yes
    note "went on: $(cat "$VG_H/progress.txt")"
    put_str "progress/$LEG-continued" "the chain recorded, and a share of the standby's generation held"
  fi
  if [ "$RUNS_ON" = yes ] && [ "$STOPPED" = no ] && get handoff/wrap-up "$VG_H/wrap-up"; then
    # The run is over: a custodian whose sagvd failover runs on is stopped,
    # and leaves with 0.
    STOPPED=yes
    note "told that the run is over at $(date -u +%H:%M:%SZ): sagvd failover is stopped (SIGTERM)"
    kill -TERM "$FAILOVER" 2>/dev/null
  fi
  if [ "$LOSE" = no ] && get handoff/lose-now "$VG_H/lose-now" && is_lost_with_the_primary; then
    LOSE=yes
    # This custodian is lost with the primary. Its sagvd failover goes
    # first, killed: from here it decides nothing and releases nothing,
    # whatever the primary's sentinel says next. Then its record leaves,
    # and the primary, which waits for that record, does its own part only
    # after it. The power of this machine goes on the primary's word.
    kill -KILL "$FAILOVER" 2>/dev/null; wait "$FAILOVER" 2>/dev/null
    if kill -0 "$FAILOVER" 2>/dev/null; then
      note "sagvd failover is still running after SIGKILL"
      finish FAILED
      exit 1
    fi
    note "sagvd failover killed (SIGKILL) at $(date -u +%H:%M:%SZ): this custodian is lost with the primary"
    progress
    note "to be lost with the primary: $(cat "$VG_H/progress.txt" 2>/dev/null)"
    cp "$VG_H/failover.log" "$OUT/failover.log" 2>/dev/null
    kept_out
    audit_out "$VG_H/xcc-audit.db" "$VG_H/audit.pem" "$KID-audit"
    certificates "$VG_H/vcek-cache" "$OUT/vcek-cache.txt"
    finish LOST   # the evidence leaves first: this machine gets no other chance
    await handoff/lost "$VG_H/lost" 900 || true
    lost
  fi
  sleep "$CYCLE"
done
wait "$FAILOVER"; FCODE=$?
trap 'finish FAILED' ERR; set -e
kill "$PULL" 2>/dev/null || true
if [ -n "$RELAY_PID" ]; then
  kill "$RELAY_PID" 2>/dev/null || true
  cp "$VG_H/relay.log" "$OUT/relay.log" 2>/dev/null || true
  note "the path stopped at $(date -u +%H:%M:%SZ): $(count '"carried": true' "$OUT/path.jsonl") connection(s) carried, $(count '"carried": false' "$OUT/path.jsonl") not"
fi
note "sagvd failover exit=$FCODE"
if [ "$NEXT" = yes ] && [ "$RESTORED_2" = no ] && [ "$(json "$OUT/report-2.json" 'd["status"]' 2>/dev/null)" = restored ]; then
  # Under the next policy sagvd failover ends with the restore: it may end
  # before the loop above has looked at its report.
  note "the restore under the next policy confirmed: generation $(json "$OUT/report-2.json" 'd["genome"]["generation"]'), its share used=$(json "$OUT/report-2.json" 'd["custody"].get("share_used")')"
  put_str "progress/$LEG-restored-2" "$(json "$OUT/report-2.json" 'd["genome"]["generation"]')"
fi
cp "$VG_H/failover.log" "$OUT/failover.log" 2>/dev/null || true
progress; note "at the end: $(cat "$VG_H/progress.txt" 2>/dev/null)"

step "what this custodian holds now: its keys by name, its escrow key of the policy, its copy of the outbox"
ls "$VG_H/share-keys" > "$OUT/share-keys.txt" 2>&1 || true
"$VG_BIN/sagvd" identity -config "$VG_H/sagvd.json" > "$OUT/identity-after.json" 2> "$OUT/identity-after.err" || true
note "escrow key of the policy after the run: $(json "$OUT/identity-after.json" 'd.get("key_escrow_storage")' 2>/dev/null)"
ls "$COPY" > "$OUT/copy.txt" 2>&1 || true
if [ "$VG_MODE" = follows ] && [ "$VG_INDEX" = "$MENDED" ]; then
  # The shares of generation 2 in this custodian's copy at the end: the
  # file the sentinel's record names, taken from the standby.
  cp "$COPY/gen-000002.genome.shares" "$OUT/shares-2-at-the-end.json" 2>/dev/null || true
fi
if [ "$VG_MODE" = word ]; then
  # The sentinel's last word in this custodian's own copy, at the end.
  cp "$COPY/heartbeat.json" "$OUT/heartbeat-own.json" 2>/dev/null || true
  note "the sentinel's last word in this custodian's own copy at the end: heartbeat $(json "$OUT/heartbeat-own.json" 'd["seq"]' 2>/dev/null), which names generation $(json "$OUT/heartbeat-own.json" 'd["last"]["generation"]' 2>/dev/null); the copy holds $(tr '\n' ' ' < "$OUT/copy.txt")"
fi
[ "$GOES_ON" = no ] || ls "$STANDBY_COPY" > "$OUT/standby-copy.txt" 2>&1 || true
if [ "$RESERVE" = yes ]; then
  # The re-dealings this machine keeps, by ID: a directory for each.
  find "$VG_H/re-dealings" -mindepth 1 -maxdepth 1 -type d 2>/dev/null | sed 's|.*/||' | LC_ALL=C sort > "$OUT/re-dealings.txt" || true
  note "re-dealings kept at the end: $(wc -l < "$OUT/re-dealings.txt" | tr -d ' ')"
fi
kept_out
note "kept beside the audit log, the last heartbeat counted of each sentinel watched: $(kept_said)"
certificates "$VG_H/vcek-cache" "$OUT/vcek-cache.txt"
[ "$TRIMMED" = no ] || note "trimmed copy at the end: $(tr '\n' ' ' < "$OUT/copy.txt")"
[ ! -s "$OUT/report.json" ] || note "report: status=$(json "$OUT/report.json" 'd["status"]') generation=$(json "$OUT/report.json" 'd["genome"]["generation"] if d.get("genome") else None') share_used=$(json "$OUT/report.json" 'd["custody"].get("share_used") if d.get("custody") else None') taken_up=$(json "$OUT/report.json" 'd["custody"].get("taken_up") if d.get("custody") else None') error=$(json "$OUT/report.json" 'd.get("error")')"

step "audit log verify (offline, as an auditor would)"
audit_out "$VG_H/xcc-audit.db" "$VG_H/audit.pem" "$KID-audit"
note "audit: $(cat "$OUT/audit-kinds.txt")"
trap - ERR
finish DONE
