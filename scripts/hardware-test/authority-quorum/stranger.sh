#!/bin/bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The authority-quorum kit's MACHINE X (vg-mode=replace-stranger; part two
# of the kit; ADR 0042, decision 8): a machine no policy names, with keys
# and a chip of its own, on the custodians' image, which poses as the
# policy's machine of the reserve while the custodians that stay replace
# the one they hold lost. Whoever holds the path to the machine of the
# reserve leads it to this one: the run's path there (relay.py, which
# custodian.sh starts on that machine) carries what the custodians send
# where the policy says the reserve answers, to this machine, until the
# run says otherwise (handoff/path-to-the-reserve).
#
# It runs the kit's program of machine X (stranger/): asked for a key in a
# re-dealing, it offers one under its own signature and its chip's report;
# and it asks each custodian the policy names for its parcel of that
# re-dealing, as the machine that comes in does. It answers under the
# certificate the machine of the reserve answers its word under, with that
# certificate's key as the machine made it, before it sealed it to its chip
# (handoff/stranger/taken-word.key): more than whoever takes the files off
# that machine's disk holds — the key sealed to its chip —, so that the
# custodians reach its program; they verify the endpoint they ask under the
# certificates the operator gathered. What it cannot hold is that
# machine's signing key, sealed to its chip, or its chip.
#
# It stops when the run says it is gone (handoff/stranger-gone), and its
# record leaves: what it is, every question it was asked and what it
# answered, and what each custodian answered it (stranger.jsonl).
set -u
if [ -z "${VG_WHERE:-}" ]; then
  # A Confidential VM of the run: what it is, is in its metadata.
  attr() { curl -s -H "Metadata-Flavor: Google" "http://metadata.google.internal/computeMetadata/v1/instance/attributes/$1"; }
  export VG_WHERE=cloud VG_H=/root VG_BIN=/usr/local/bin VG_CLOUD=gcp
  # shellcheck disable=SC2034  # BUCKET is read by common.sh's gcs_get and gcs_put
  BUCKET=$(attr vg-bucket); VG_MODE=$(attr vg-mode)
  VG_TEE=$(attr vg-tee); export VG_TEE
  attr vg-common > /root/common.sh
  # shellcheck source=/dev/null
  . /root/common.sh
  attr vg-lib > /root/lib.sh; LIB=/root/lib.sh
  VG_ADDR=$(md network-interfaces/0/ip)
  [ "$(attr vg-layout)" != three-clouds ] || VG_ADDR=$(md network-interfaces/0/access-configs/0/external-ip)
  # The port a custodian's word is answered at: the one the run's rule
  # opens among its machines, which the path on the machine of the reserve
  # carries to.
  VG_PORTS="8444"
else
  LIB="$(cd "$(dirname "$0")" && pwd)/lib.sh"
fi
LEG=stranger; OUT="$VG_H/out"
mkdir -p "$OUT"; cd "$VG_H"
exec > >(tee -a "$VG_H/console.log") 2>&1
# shellcheck source=lib.sh
. "$LIB"
# Its record as it stands, beside the one it sends when it is done
# (lib.sh, so_far): started before the trap below, so that nothing of it
# is ever said as the machine's own failure.
so_far & SO_FAR=$!
trap 'finish FAILED' ERR
set -eE
read -r PORT <<< "$VG_PORTS"

step "inputs (mode: $VG_MODE, chip family: $VG_TEE)"
if [ "$VG_WHERE" = cloud ]; then
  await in/stranger "$VG_BIN/stranger" 900 || { echo "the run's store has no stranger"; false; }
  chmod +x "$VG_BIN/stranger"
  machine_txt "$OUT/metadata.txt"
fi

step "this chip: its own — on a workstation a simulated one, of a seed of its own"
CHIP=(--tee "$VG_TEE")
if [ "$VG_TEE" = simulated ]; then
  head -c 32 /dev/urandom > "$VG_H/x-tee.seed"
  chmod 600 "$VG_H/x-tee.seed"
  CHIP+=(--tee-seed "$VG_H/x-tee.seed")
fi
tsm "$OUT/tsm.txt"

step "what it knows of the machine of the reserve, as anyone may: the policy, and the suite of that machine's escrow key"
await handoff/operator/failover.json "$VG_H/failover.json" 3600 || { echo "no policy from the operator"; false; }
await "handoff/custodian-$SPARE/identity.json" "$VG_H/reserve-identity.json" 600 || { echo "no identity of the machine of the reserve"; false; }
SUITE="$(json "$VG_H/reserve-identity.json" 'd["key_escrow_suite"]')"
ASK=()
for e in $(json "$VG_H/failover.json" '" ".join(c["endpoint"] for c in d["custody"]["custodians"])'); do ASK+=(--custodian "$e"); done
note "the policy names custodians at: $(json "$VG_H/failover.json" '", ".join(c["endpoint"] for c in d["custody"]["custodians"])'); its reserve at $(json "$VG_H/failover.json" '", ".join(c["endpoint"] for c in d["custody"].get("reserve") or [])'); the suite of that machine's escrow key: $SUITE"
# What the custodians verify the endpoint they ask under — the certificate
# of the machine of the reserve —, and its key as that machine made it,
# before it sealed it to its chip: on a workstation as on servers.
await "handoff/custodian-$SPARE/word.crt" "$VG_H/word.crt" 600 || { echo "no certificate of the machine of the reserve"; false; }
await handoff/stranger/taken-word.key "$VG_H/word.key" 600 || { echo "no key of the certificate of the machine of the reserve"; false; }
chmod 600 "$VG_H/word.key"
await handoff/operator/word-cas.pem "$VG_H/word-cas.pem" 600 || { echo "no certificates of the custodians from the operator"; false; }
TLS=(--tls-cert "$VG_H/word.crt" --tls-key "$VG_H/word.key" --ca "$VG_H/word-cas.pem")
LISTEN="127.0.0.1:$PORT"; [ "$VG_WHERE" != cloud ] || LISTEN="0.0.0.0:$PORT"

step "machine X answers where the run's path leads, and asks the custodians"
"$VG_BIN/stranger" --listen "$LISTEN" --suite "$SUITE" --record "$OUT/stranger.jsonl" "${CHIP[@]}" ${TLS[@]+"${TLS[@]}"} "${ASK[@]}" \
  > "$VG_H/stranger.log" 2>&1 &
X=$!
n=0; until grep -q '^machine X: signing key ' "$VG_H/stranger.log" 2>/dev/null; do
  n=$((n + 1)); [ "$n" -lt 100 ] || { echo "machine X did not start"; cat "$VG_H/stranger.log"; false; }
  kill -0 "$X" 2>/dev/null || { echo "machine X ended as it started"; cat "$VG_H/stranger.log"; false; }
  sleep 0.2
done
note "$(head -1 "$VG_H/stranger.log")"
put_str handoff/stranger-endpoint "$VG_ADDR:$PORT"

step "until the run says it is gone: what it is asked, and what the custodians answer it"
# The custodians left after the loss: when each has asked it for a key and
# answered it a parcel asked for, the run is told.
set +e; trap - ERR
ASKED=no
for _ in $(seq 1 36000); do
  kill -0 "$X" 2>/dev/null || { note "machine X ended by itself at $(date -u +%H:%M:%SZ)"; cat "$VG_H/stranger.log"; finish FAILED; exit 1; }
  if [ "$ASKED" = no ] && get handoff/lost-with-the-primary "$VG_H/lost-list"; then
    if python3 - "$OUT/stranger.jsonl" "$VG_H/lost-list" "$VG_H/failover.json" <<'PY'
import json, sys
lines = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
lost = [int(x) for x in open(sys.argv[2]).read().split()]
left = [c for c in json.load(open(sys.argv[3]))["custody"]["custodians"] if c["index"] not in lost]
asked = {l.get("from") for l in lines if l.get("asked") == "offer" and l.get("answered")}
answered = {l.get("parcel_of") for l in lines if "status" in l}
sys.exit(0 if left and all(c["signing_key_id"] in asked and c["endpoint"] in answered for c in left) else 1)
PY
    then
      ASKED=yes
      note "asked for a key by each custodian left, and answered a parcel by each, at $(date -u +%H:%M:%SZ)"
      put_str progress/stranger-asked "$(date -u +%H:%M:%SZ)"
    fi
  fi
  get handoff/stranger-gone "$VG_H/gone" && break
  sleep "$CYCLE"
done
kill -TERM "$X" 2>/dev/null; wait "$X"; XCODE=$?
trap 'finish FAILED' ERR; set -e
note "machine X stopped (SIGTERM) at $(date -u +%H:%M:%SZ), exit=$XCODE"
cp "$VG_H/stranger.log" "$OUT/stranger.log"
note "its record: $(python3 - "$OUT/stranger.jsonl" <<'PY'
import collections, json, sys
lines = [json.loads(l) for l in open(sys.argv[1]) if l.strip()]
offers = [l for l in lines if l.get("asked") == "offer"]
by = collections.Counter(l.get("from") for l in offers if l.get("answered"))
parcels = collections.Counter((l.get("parcel_of"), l.get("status", "no answer")) for l in lines if "parcel_of" in l)
print("%d question(s) for a key answered (%s), %d not; parcels asked: %s" % (sum(by.values()), ", ".join("%s %d" % kv for kv in sorted(by.items())),
      len(offers) - sum(by.values()), "; ".join("%s %s x%d" % (e, s, n) for (e, s), n in sorted(parcels.items(), key=str))))
PY
)"
trap - ERR
finish DONE
