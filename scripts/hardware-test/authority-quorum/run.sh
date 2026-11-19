#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The authority of a deployment as a set of custodians, on real hardware
# (ADR 0042): five AMD SEV-SNP Confidential VMs, and the plan's acceptance —
# a custodian and the primary lost at once, the key released by two
# custodians, each by its own decision, and the restore EXACT.
#
#   A   PRIMARY     (primary.sh)    trains a model; its sentinel deals every
#                                   generation's key in three shares.
#   R1  CUSTODIAN 1 (custodian.sh)  in the primary's region: lost with it.
#   R2  CUSTODIAN 2 (custodian.sh)  in a region of its own.
#   R3  CUSTODIAN 3 (custodian.sh)  in a region of its own.
#   B   STANDBY     (standby.sh)    the destination, in a region of its own:
#                                   two shares, one key, the gate, the restore;
#                                   in the acceptance it then goes on by itself
#                                   (go-on.sh): its own sentinel deals what
#                                   training makes there to the custodians.
#
# The operator — the key that signs the policy and the stop list — is here,
# where this script runs, and on none of the five (operator.sh).
#
#   1. builds sagvd, acp-bootstrap, acpctl and keygen for linux/amd64 and
#      for this machine, and packs workers/genome;
#   2. boots the five machines, with one firewall rule of the run's own
#      among them;
#   3. signs the policy from what the machines hand over;
#   4. has the primary seal three generations, each held by the three
#      custodians, and lets the custodians destroy what the policy no
#      longer has them keep, on the standby's word;
#   5. has the primary and the custodians named for it lost at the same
#      moment, sees them dead in Google's API and deletes them, on the
#      record;
#   6. waits for the custodians that are left and for the standby — in the
#      acceptance, until each custodian has recorded the chain the standby
#      continues and holds its share of the generation sealed there; with
#      one custodian alone, through its two acts —
#      brings the five records back to evidence/<stamp>/ and checks them;
#   7. deletes the machines, the rule and the bucket — always, also on
#      failure.
#
# Usage: run.sh <project> [quorum|alone|behind|quarantine|restart|rearmed]
#   quorum  the acceptance: A and R1 are lost, and B goes on by itself
#   alone   A and R1 are lost, and R2 is away: R3 alone gives no key, its
#           decision runs out the life the policy gives it (five minutes
#           here), and it is a custodian still. Then R3 is killed in the
#           middle of a failover and started again, R2 comes back, and
#           the two give the key
#   behind  the standby is two generations behind, and R2's copy of the
#           outbox loses its oldest record; A and R1 are lost
#   quarantine  the policy distrusts what was sealed in the four minutes
#           before the trigger, and A and R1 are lost while generation 2
#           is that young: R2 and R3 each refuse it, under their
#           signatures, B steps back, and generation 1 comes back
#   restart the primary is not lost; its sentinel is killed, and while it
#           is down its tripwire is touched and the model changed. Started
#           again, it holds the tripwire to what it was armed with (ADR
#           0043): it reports, seals nothing, and R2 and R3 fail over on
#           its report to generation 2. R1 is lost at that moment
#   rearmed the sentinel is stopped, its tripwire touched and the model
#           changed, and the tripwire armed again with the sentinel's key;
#           no policy names the new arming. The sentinel watches on and
#           seals what was planted as generation 3. To R2 and R3 it never
#           came back: after the policy's grace (three minutes here) they
#           decide, refuse generation 3, B steps back, and generation 2
#           comes back. R1 is lost when the sentinel is stopped
# Zones, comma-separated and tried in order (the defaults are zones where
# the kits' records were made, or that Google lists for SEV-SNP on N2D):
#   VG_ZONES_A   A and R1   europe-west4-a,europe-west4-b,europe-west4-c
#   VG_ZONES_B   B          us-central1-c,us-central1-a,us-central1-b,us-central1-f
#   VG_ZONES_R2  R2         europe-west3-a,europe-west3-b,europe-west3-c
#   VG_ZONES_R3  R3         asia-southeast1-a,asia-southeast1-b,asia-southeast1-c
# Cost: two n2d-standard-8 and three n2d-standard-2 SEV-SNP VMs for about
# an hour, 22 vCPUs in all and at most 10 N2D vCPUs in a region (see
# README.md).
set -euo pipefail

PROJECT="${1:?usage: run.sh <project> [quorum|alone|behind|quarantine|restart|rearmed]}"
MODE="${2:-quorum}"
case "$MODE" in quorum|alone|behind|quarantine|restart|rearmed) ;; *) echo "mode must be quorum, alone, behind, quarantine, restart or rearmed; got $MODE"; exit 2 ;; esac
ZONES_A="${VG_ZONES_A:-europe-west4-a,europe-west4-b,europe-west4-c}"
ZONES_B="${VG_ZONES_B:-us-central1-c,us-central1-a,us-central1-b,us-central1-f}"
ZONES_R2="${VG_ZONES_R2:-europe-west3-a,europe-west3-b,europe-west3-c}"
ZONES_R3="${VG_ZONES_R3:-asia-southeast1-a,asia-southeast1-b,asia-southeast1-c}"
MACHINE=n2d-standard-8
MACHINE_R=n2d-standard-2
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
FAILOVER="$ROOT/scripts/hardware-test/gcp-failover"
TC="$ROOT/scripts/hardware-test/training-continuity"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
LOW="$(echo "$STAMP" | tr '[:upper:]' '[:lower:]')"
PRIMARY="vg-aq-primary-$LOW"; STANDBY="vg-aq-standby-$LOW"
BUCKET="$PROJECT-vg-aq-$LOW"; RULE="vg-aq-$LOW"; TAG="vg-aq-$LOW"
custodian() { echo "vg-aq-custodian-$1-$LOW"; }
BUILD="$(mktemp -d)"; OP="$BUILD/operator"; mkdir -p "$OP/in"
EVIDENCE="$HERE/evidence/$STAMP"; [ "$MODE" = quorum ] || EVIDENCE="$HERE/evidence/$MODE/$STAMP"
mkdir -p "$EVIDENCE"
RUNLOG="$EVIDENCE/runner.log"
CHAIN="$ROOT/scripts/hardware-test/gcp-sev-snp/keybind-evidence/20260913T222343Z/kds-vcek-cert_chain.pem"
CREATED_RULE=0; RESULT=FAIL; LEFT_BEHIND=0
LOST_WITH=1; LEFT="2 3"
# How long a custodian's decision is open: the policy's own fifteen minutes,
# and in the run with one custodian alone five, so that one is seen to run
# out — long enough for the second custodian to come back, see the silence
# and release while the first one's share is at the standby.
LIFE=""; [ "$MODE" != alone ] || LIFE=5m
# The run of the quarantine: the policy distrusts what was sealed this
# long before the trigger. Generation 1 has to be older than that when the
# primary is lost, and generation 2 younger, and the run sees to both: the
# primary goes on to generation 2 only once generation 1 is that old, and
# is lost while generation 2 is that young with QMARGIN seconds to spare —
# or the run ends saying that it would have shown nothing.
QUARANTINE=""; QSEC=0; QMARGIN=45
[ "$MODE" != quarantine ] || { QUARANTINE=4m; QSEC=240; }
# What is a trigger, and how long a sentinel that said `stopped` stands
# the custodians down. A compromise report is a trigger in the run where
# the sentinel is started again over a changed tripwire, and in no other.
# In the run where it is armed again the grace is three minutes: what was
# planted has to be sealed and at the standby before the custodians
# decide, or the run shows a failover and no step back.
TRIGGER=silence; [ "$MODE" != restart ] || TRIGGER=report
GRACE=60s; [ "$MODE" != rearmed ] || GRACE=180s
# In those two runs the primary is not lost: its sentinel is.
SENTINEL_ONLY=no; case "$MODE" in restart|rearmed) SENTINEL_ONLY=yes ;; esac
ALL=("$PRIMARY" "$STANDBY" "$(custodian 1)" "$(custodian 2)" "$(custodian 3)")
log() { printf '%s %s\n' "$(date -u +%H:%M:%S)" "$*" | tee -a "$RUNLOG"; }
now() { date -u +%Y-%m-%dT%H:%M:%SZ; }
zone_of() { cat "$BUILD/zone.$1" 2>/dev/null; }

cleanup() {
  set +e
  if [ "$RESULT" != PASS ]; then  # a guest that did not finish: its console is the trace that is left
    for n in "${ALL[@]}"; do
      z="$(zone_of "$n")"; [ -n "$z" ] || continue
      gcloud compute instances get-serial-port-output "$n" --project "$PROJECT" --zone "$z" > "$EVIDENCE/${n%-"$LOW"}-serial-console.txt" 2>/dev/null
      [ -s "$EVIDENCE/${n%-"$LOW"}-serial-console.txt" ] || rm -f "$EVIDENCE/${n%-"$LOW"}-serial-console.txt"
    done
  fi
  log "cleanup: deleting the five machines, the rule $RULE and gs://$BUCKET"
  # A delete that fails is asked again, and what it said is kept.
  left=""; rule_left=""
  for pass in 1 2 3; do
    for n in "${ALL[@]}"; do
      z="$(zone_of "$n")"; [ -n "$z" ] || continue
      gcloud compute instances delete "$n" --project "$PROJECT" --zone "$z" --quiet >/dev/null 2>>"$BUILD/cleanup.err"
    done
    [ "$CREATED_RULE" = 1 ] && gcloud compute firewall-rules delete "$RULE" --project "$PROJECT" --quiet >/dev/null 2>>"$BUILD/cleanup.err"
    gcloud storage rm -r "gs://$BUCKET" --project "$PROJECT" >/dev/null 2>&1
    left="$(gcloud compute instances list --project "$PROJECT" --filter="name~^vg-aq-.*-$LOW\$" --format='value(name)' 2>/dev/null | tr '\n' ' ')"
    rule_left="$(gcloud compute firewall-rules list --project "$PROJECT" --filter="name=$RULE" --format='value(name)' 2>/dev/null | tr '\n' ' ')"
    [ -n "$left$rule_left" ] || break
    log "cleanup: pass $pass left ${left}${rule_left}; asking again in 15 s"
    sleep 15
  done
  echo "instances of this run left after cleanup: ${left:-none}; firewall rules: ${rule_left:-none} at $(now)" | tee "$EVIDENCE/vms-deleted.txt" >> "$RUNLOG"
  if [ -n "$left$rule_left" ]; then
    log "CLEANUP INCOMPLETE — delete by hand: ${left}${rule_left}"
    grep -v 'was not found' "$BUILD/cleanup.err" 2>/dev/null | tr -s '\n ' '  ' | cut -c1-600 | sed 's/^/cleanup said: /' | tee -a "$RUNLOG"
    LEFT_BEHIND=1
  fi
  rm -rf "$BUILD"
  # The record is closed last: nothing is written to it after its digests.
  # shellcheck disable=SC2094  # find leaves sha256sums.txt out: it is written, not read
  ( cd "$EVIDENCE" && find . -type f ! -name sha256sums.txt -exec shasum -a 256 {} + | sort -k2 > sha256sums.txt )
  echo "record closed: ${EVIDENCE#"$ROOT"/} ($(wc -l < "$EVIDENCE/sha256sums.txt" | tr -d ' ') files, sha256sums.txt)"
  # Something of the run still stands in the cloud: the run does not end well, whatever its checks said.
  [ "$LEFT_BEHIND" = 0 ] || exit 4
}
trap cleanup EXIT

has() { gcloud storage ls "gs://$BUCKET/$1" --project "$PROJECT" >/dev/null 2>&1; }
put() { gcloud storage cp "$1" "gs://$BUCKET/$2" --project "$PROJECT" >/dev/null; }
say() { echo "$2 at $(now)" > "$BUILD/.say"; put "$BUILD/.say" "$1"; }
fetch() { gcloud storage cp "gs://$BUCKET/$1" "$2" --project "$PROJECT" >/dev/null 2>&1; }
LEGS="primary standby custodian-1 custodian-2 custodian-3"
# wait_obj <object> <minutes> <what is waited for>: the object, once it is
# there — unless a machine has reported FAILED meanwhile.
wait_obj() {
  local deadline=$(( $(date +%s) + $2 * 60 )) l
  until has "$1"; do
    for l in $LEGS; do
      if has "out/$l/FAILED"; then log "   $l reported FAILED while waiting for $3"; return 1; fi
    done
    [ "$(date +%s)" -lt "$deadline" ] || { log "   TIMEOUT waiting for $3"; return 1; }
    sleep 10
  done
}
# said <custodian>: what that custodian last said of its record — shares
# held, keys destroyed, the records of its copy. The custodian writes the
# object anew every cycle, and `gcloud storage cat` looks an object up and
# then downloads the generation it found: a read that falls on a rewrite
# finds that generation gone. So it is read again; a read that still fails
# says so, and why.
said() {
  local try line
  for try in 1 2 3 4 5; do
    if line="$(gcloud storage cat "gs://$BUCKET/progress/custodian-$1.txt" --project "$PROJECT" 2>"$BUILD/said.err")" && [ -n "$line" ]; then
      printf '%s\n' "$line"; return 0
    fi
    [ "$try" = 5 ] || sleep 2
  done
  printf 'not read in %s tries: %s\n' "$try" "$(tr -s '\n ' '  ' < "$BUILD/said.err" | cut -c1-240)"
  return 1
}
# progress <custodian> <field>: one number of that
progress() { said "$1" | sed -n "s/.*$2=\([0-9]*\).*/\1/p" | head -1; }
collect() {
  mkdir -p "$EVIDENCE/$1"
  if fetch "out/$1.tgz" "$BUILD/$1.tgz"; then tar -C "$EVIDENCE/$1" -xzf "$BUILD/$1.tgz" || true; fi
}
# sealed_at <generation>: when the primary's sentinel sealed it, as the
# primary said it, in seconds since the epoch.
sealed_at() {
  fetch "progress/primary-generation-$1" "$BUILD/sealed.$1" || return 1
  python3 -c 'import calendar, re, sys, time
m = re.search(r"sealed_at=(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)", open(sys.argv[1]).read())
print(calendar.timegm(time.strptime(m.group(1), "%Y-%m-%dT%H:%M:%S")))' "$BUILD/sealed.$1"
}

log "== 0. build (linux/amd64, and this machine's acpctl and keygen for the operator) from $(git -C "$ROOT" rev-parse --short=12 HEAD) and pack workers/genome — mode: $MODE"
# Go stamps a binary as modified when `git status` prints anything, and this
# record's own directory is an untracked file by now. Untracked files are
# left out of that one question, for the build alone; code-dirty.txt below
# names every changed or untracked file of the code, the records aside.
( cd "$ROOT" && export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=status.showUntrackedFiles GIT_CONFIG_VALUE_0=no
  for b in sagvd acp-bootstrap acpctl; do
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "$BUILD/$b" "./cmd/$b"; done
  CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "$BUILD/keygen" ./cmd/acp-keygen
  mkdir -p "$BUILD/host" && go build -trimpath -o "$BUILD/host/acpctl" ./cmd/acpctl && go build -trimpath -o "$BUILD/host/keygen" ./cmd/acp-keygen )
cp "$CHAIN" "$BUILD/amd-milan-cert_chain.pem"
COPYFILE_DISABLE=1 tar --no-xattrs -czf "$BUILD/worker.tgz" -C "$ROOT/workers/genome" --exclude __pycache__ --exclude .pytest_cache vg_genome requirements.txt requirements-ci.lock requirements-cuda.lock requirements-torch-cpu.lock requirements-torch-cu126.lock examples
( cd "$BUILD" && shasum -a 256 sagvd acp-bootstrap acpctl keygen worker.tgz ) > "$EVIDENCE/binaries.sha256"
( cd "$HERE" && shasum -a 256 run.sh check.sh lib.sh operator.sh primary.sh custodian.sh standby.sh go-on.sh ../training-continuity/recipe.sh ../gcp-failover/common.sh ) > "$EVIDENCE/kit.sha256"
git -C "$ROOT" rev-parse HEAD > "$EVIDENCE/code-rev.txt"
git -C "$ROOT" status --porcelain -- workers/genome cmd internal go.mod go.sum scripts/hardware-test/authority-quorum scripts/hardware-test/training-continuity/recipe.sh scripts/hardware-test/gcp-failover/common.sh \
  ':(exclude)scripts/hardware-test/authority-quorum/evidence' > "$EVIDENCE/code-dirty.txt"
[ -s "$EVIDENCE/code-dirty.txt" ] && log "   note: the tree differs from $(cut -c1-12 "$EVIDENCE/code-rev.txt") in $(wc -l < "$EVIDENCE/code-dirty.txt" | tr -d ' ') paths (code-dirty.txt)"
echo "$MODE" > "$EVIDENCE/mode.txt"
echo "$LOST_WITH" > "$EVIDENCE/lost-with-the-primary.txt"

# boot <name> <machine type> <startup script> <custodian index or ""> <zone>...:
# the zones in order, in rounds, until one has the capacity. A zone that
# is out of capacity is tried again in the next round. A zone that does
# not offer the configuration at all says so under the same error code
# (ZONE_RESOURCE_POOL_EXHAUSTED, reason configuration_availability): it is
# not asked again, and neither is a zone that refuses for any other
# reason. The boot ends once no zone is left that may yet say yes.
boot() {
  local name="$1" type="$2" script="$3" index="$4" z round again said; shift 4
  for round in $(seq 1 10); do
    again=0
    for z in "$@"; do
      if gcloud compute instances create "$name" --project "$PROJECT" --zone "$z" \
          --machine-type "$type" --min-cpu-platform "AMD Milan" \
          --confidential-compute-type SEV_SNP --maintenance-policy TERMINATE \
          --image-family ubuntu-2404-lts-amd64 --image-project ubuntu-os-cloud --boot-disk-size 40GB \
          --tags "$TAG" --scopes storage-rw --metadata "vg-bucket=$BUCKET,vg-mode=$MODE,vg-index=$index" \
          --metadata-from-file "vg-common=$FAILOVER/common.sh,vg-recipe=$TC/recipe.sh,vg-lib=$HERE/lib.sh,vg-go-on=$HERE/go-on.sh,startup-script=$script" >/dev/null 2>"$BUILD/boot.err"; then
        echo "$z" > "$BUILD/zone.$name"; log "   $name in $z (round $round)"; return 0
      fi
      # What the zone said, in one line: Google's own sentence when there is one.
      said="$(tr -s '\n ' '  ' < "$BUILD/boot.err")"
      case "$said" in *"message: A "*) said="A ${said#*message: A }"; said="${said%% For more information*}" ;; esac
      said="$(printf '%s' "$said" | cut -c1-300)"
      if grep -q 'configuration_availability\|is not supported in the' "$BUILD/boot.err"; then
        log "   $z does not offer this configuration for $name: $said"
      elif grep -q 'ZONE_RESOURCE_POOL_EXHAUSTED\|currently unavailable\|does not have enough resources' "$BUILD/boot.err"; then
        again=1; log "   $z has no capacity for $name: $said"
      else
        log "   $z refused $name: $said"
      fi
      gcloud compute instances delete "$name" --project "$PROJECT" --zone "$z" --quiet >/dev/null 2>&1 || true
    done
    [ "$again" = 1 ] || { log "   no zone of $* would create $name"; return 1; }
    log "   round $round: no capacity for $name; waiting 90 s"; sleep 90
  done
  log "   no capacity for $name after 10 rounds"; return 1
}

log "== 1. the operator: its key, a stop list that stops nothing, the deployment's transport material; gs://$BUCKET (private; deleted with the run)"
bash "$HERE/operator.sh" keys "$OP" "$BUILD/host/acpctl" "$BUILD/host/keygen"
FIRST_ZONE_A="${ZONES_A%%,*}"; BUCKET_REGION="${FIRST_ZONE_A%-*}"
gcloud storage buckets create "gs://$BUCKET" --project "$PROJECT" --location "$BUCKET_REGION" --uniform-bucket-level-access >/dev/null
gcloud storage cp "$BUILD/sagvd" "$BUILD/acp-bootstrap" "$BUILD/acpctl" "$BUILD/keygen" \
  "$BUILD/amd-milan-cert_chain.pem" "$BUILD/worker.tgz" "gs://$BUCKET/in/" --project "$PROJECT" >/dev/null
for f in operator.pem stop.json; do put "$OP/$f" "handoff/operator/$f"; done
for f in server.crt server.key ca.crt xcc_token client.crt client.key; do put "$OP/transport/$f" "handoff/operator/transport/$f"; done
echo "$LOST_WITH" > "$BUILD/lost-with"; put "$BUILD/lost-with" handoff/lost-with-the-primary

log "== 2. one rule among the run's own machines: the standby's port 8443 and the custodians' 8444 (rule $RULE, tag $TAG)"
gcloud compute firewall-rules create "$RULE" --project "$PROJECT" --network default --direction INGRESS --action allow \
  --rules tcp:8443,tcp:8444 --source-tags "$TAG" --target-tags "$TAG" >/dev/null
CREATED_RULE=1

log "== 3. boot the five machines (SEV-SNP): R1 where the primary will be, R2, R3 and B each in a region of its own, then A"
# shellcheck disable=SC2086  # the zone lists are split into words on purpose
{
boot "$(custodian 1)" "$MACHINE_R" "$HERE/custodian.sh" 1 ${ZONES_A//,/ }
boot "$(custodian 2)" "$MACHINE_R" "$HERE/custodian.sh" 2 ${ZONES_R2//,/ }
boot "$(custodian 3)" "$MACHINE_R" "$HERE/custodian.sh" 3 ${ZONES_R3//,/ }
boot "$STANDBY" "$MACHINE" "$HERE/standby.sh" "" ${ZONES_B//,/ }
boot "$PRIMARY" "$MACHINE" "$HERE/primary.sh" "" ${ZONES_A//,/ }
}
ip_of() { gcloud compute instances describe "$1" --project "$PROJECT" --zone "$(zone_of "$1")" --format='value(networkInterfaces[0].networkIP)'; }
{ echo "primary=$PRIMARY zone=$(zone_of "$PRIMARY") machine=$MACHINE ip=$(ip_of "$PRIMARY")"
  echo "standby=$STANDBY zone=$(zone_of "$STANDBY") machine=$MACHINE ip=$(ip_of "$STANDBY")"
  for i in 1 2 3; do echo "custodian-$i=$(custodian "$i") zone=$(zone_of "$(custodian "$i")") machine=$MACHINE_R ip=$(ip_of "$(custodian "$i")")"; done
  echo "bucket=gs://$BUCKET location=$BUCKET_REGION (deleted with the run)"
  echo "firewall=$RULE tcp:8443,tcp:8444 among the machines tagged $TAG (deleted with the run)"; } > "$EVIDENCE/machines.txt"

log "== 4. the operator signs the policy from what the machines hand over: three custodians, a threshold of two (up to 40 min: the standby and the primary install the model's runtime first)"
for i in 1 2 3; do
  wait_obj "handoff/custodian-$i/endpoint" 40 "custodian $i's identity"
  mkdir -p "$OP/in/custodian-$i"
  for f in identity.json endpoint word.crt; do fetch "handoff/custodian-$i/$f" "$OP/in/custodian-$i/$f"; done
  z="$(zone_of "$(custodian "$i")")"; echo "${z%-*}" > "$OP/in/custodian-$i/place"
done
wait_obj handoff/standby/destination.json 40 "the standby's identity"
wait_obj handoff/primary/sentinel-identity.json 40 "the primary's sentinel"
mkdir -p "$OP/in/standby" "$OP/in/primary"
fetch handoff/standby/destination.json "$OP/in/standby/destination.json"
if [ "$MODE" = quorum ]; then
  # The standby's own sentinel, which the policy names: it goes on by itself.
  wait_obj handoff/standby/sentinel-identity.json 5 "the standby's own sentinel"
  fetch handoff/standby/sentinel.pem "$OP/in/standby/sentinel.pem"; fetch handoff/standby/sentinel-identity.json "$OP/in/standby/sentinel-identity.json"
fi
fetch handoff/primary/sentinel.pem "$OP/in/primary/sentinel.pem"; fetch handoff/primary/sentinel-identity.json "$OP/in/primary/sentinel-identity.json"
# What the sentinel's tripwire was armed with: the primary armed it before it handed over.
wait_obj handoff/primary/sentinel-arm.json 5 "the arming of the primary's sentinel"
fetch handoff/primary/sentinel-arm.json "$OP/in/primary/sentinel-arm.json"
bash "$HERE/operator.sh" policy "$OP" "$BUILD/host/acpctl" gcp-sev-snp EXACT 30s "$LIFE" "$QUARANTINE" "$TRIGGER" "$GRACE"
put "$OP/word-cas.pem" handoff/operator/word-cas.pem
put "$OP/failover.json" handoff/operator/failover.json
mkdir -p "$EVIDENCE/operator" && cp "$OP/failover.json" "$OP/failover-verify.txt" "$OP/operator.pem" "$OP/stop.json" "$EVIDENCE/operator/"

log "== 5. three generations, each sealed in shares and held by the three custodians (up to 60 min)"
for i in 1 2 3; do wait_obj "progress/custodian-$i-answers" 20 "custodian $i to answer for its word"; done
say handoff/proceed-0 go
wait_obj progress/primary-generation-0 40 "generation 0 sealed and held"
say handoff/proceed-1 go
wait_obj progress/primary-generation-1 20 "generation 1 sealed and held"
if [ "$MODE" = behind ]; then
  log "   custodian 2's copy of the outbox loses its oldest record"
  say handoff/trim now
  wait_obj progress/custodian-2-trimmed 5 "custodian 2's copy trimmed"
fi
if [ "$MODE" = quarantine ]; then
  T1="$(sealed_at 1)"; WAIT=$(( T1 + QSEC + 5 - $(date +%s) ))
  log "   the quarantine is $QUARANTINE: generation 2 is trained once generation 1 is older than that (in $WAIT s)"
  [ "$WAIT" -le 0 ] || sleep "$WAIT"
fi
say handoff/proceed-2 go
wait_obj progress/primary-generation-2 20 "generation 2 sealed and held"
wait_obj progress/primary-ready 30 "the primary ready: generation 2 replayed and the question answered"

log "== 6. between failovers: what the custodians destroy, and on whose word"
if [ "$MODE" = behind ]; then
  # The standby holds generation 0 and nothing later: time for a custodian
  # to ask it several times over, and to destroy what it would.
  sleep 90
else
  for i in 2 3; do
    deadline=$(( $(date +%s) + 600 ))
    until [ "$(progress "$i" destroyed)" -ge 2 ] 2>/dev/null; do
      [ "$(date +%s)" -lt "$deadline" ] || { log "   TIMEOUT: custodian $i has not destroyed two keys; it last said: $(said "$i")"; exit 1; }
      sleep 10
    done
  done
fi
for i in 1 2 3; do log "   custodian $i: $(said "$i")"; done

if [ "$SENTINEL_ONLY" = yes ]; then
  log "== 7. the primary's sentinel is $([ "$MODE" = restart ] && echo "killed, its tripwire touched while it is down, and started again" || echo "stopped, its tripwire touched and armed again without a policy, and started again"); custodian(s) $LOST_WITH lost at that moment, seen dead in Google's API; both machines deleted, on the record"
else
  log "== 7. the primary is lost, and with it custodian(s) $LOST_WITH — at the same moment; seen dead in Google's API, then deleted, on the record"
fi
if [ "$MODE" = alone ]; then
  log "   before that custodian 2 goes away: its sagvd failover is stopped, and the machine stays"
  say handoff/away now
  wait_obj progress/custodian-2-away 5 "custodian 2 to be away"
fi
if [ "$MODE" = quarantine ]; then
  T2="$(sealed_at 2)"; NOW="$(date +%s)"
  log "   generation 1 was sealed $(( NOW - T1 )) s ago and generation 2 $(( NOW - T2 )) s ago; the quarantine is $QSEC s"
  if [ $(( NOW - T1 )) -le "$QSEC" ] || [ $(( NOW - T2 )) -ge $(( QSEC - QMARGIN )) ]; then
    log "   the run did not keep its timing: generation 1 is to be older than the quarantine and generation 2 younger, with $QMARGIN s to spare. It would show nothing, and ends here"
    exit 1
  fi
fi
say handoff/lose-now now
wait_obj out/primary/DONE 15 "the primary's record"
for i in $LOST_WITH; do wait_obj "out/custodian-$i/LOST" 10 "custodian $i's record"; done
{
  for _ in $(seq 1 30); do fetch handoff/lost "$BUILD/lost-at.txt" && break; sleep 2; done
  if [ "$SENTINEL_ONLY" = yes ]; then
    echo "the primary's sentinel was taken down at (the primary's clock)=$(cat "$BUILD/lost-at.txt" 2>/dev/null); the primary's power did not go: the machine is deleted now that its record is in"
  else
    echo "the power went at (the primary's clock, written just before sysrq o)=$(cat "$BUILD/lost-at.txt" 2>/dev/null)"
  fi
  # shellcheck disable=SC2046  # the names are split into words on purpose
  for n in "$PRIMARY" $(for i in $LOST_WITH; do custodian "$i"; done); do
    z="$(zone_of "$n")"
    echo "machine=$n zone=$z project=$PROJECT"
    for _ in $(seq 1 60); do
      ST="$(gcloud compute instances describe "$n" --project "$PROJECT" --zone "$z" --format='value(status)' 2>&1 | head -1)"
      echo "$(now) status=$ST"
      case "$ST" in TERMINATED|STOPPED) break ;; esac
      # A primary whose sentinel alone was taken down is running, and is not waited for.
      if [ "$SENTINEL_ONLY" = yes ] && [ "$n" = "$PRIMARY" ]; then break; fi
      sleep 2
    done
    echo "Google's record of the machine before it is deleted:"
    gcloud compute instances describe "$n" --project "$PROJECT" --zone "$z" \
      --format='yaml(name,zone.basename(),machineType.basename(),cpuPlatform,confidentialInstanceConfig,status,creationTimestamp,lastStartTimestamp,lastStopTimestamp)' 2>&1 | sed 's/^/  /'
    echo "$(now) delete: the machine and its boot disk"
    gcloud compute instances delete "$n" --project "$PROJECT" --zone "$z" --quiet 2>&1 | sed 's/^/  /'
    echo "$(now) after delete: $(gcloud compute instances describe "$n" --project "$PROJECT" --zone "$z" --format='value(status)' 2>&1 | tr '\n' ' ')"
  done
} > "$EVIDENCE/operator-destroy.txt" 2>&1 || true

log "== 8. what the custodians that are left do, each by itself (up to 30 min)"
if [ "$MODE" = quorum ]; then
  log "   and after the restore: the standby goes on by itself, and each custodian records the chain it continues and holds its share of what is sealed there (up to 40 min)"
  for i in $LEFT; do wait_obj "progress/custodian-$i-continued" 40 "custodian $i to record the chain the standby continues"; done
  # The standby also holds what it trained to the whole recipe: a replay of every step.
  wait_obj progress/standby-went-on 60 "the standby to have gone on"
  for i in $LEFT; do log "   custodian $i: $(said "$i")"; done
  say handoff/wrap-up now
  for i in $LEFT; do wait_obj "out/custodian-$i/DONE" 10 "custodian $i to finish"; done
elif [ "$MODE" = alone ]; then
  log "   act one: custodian 3 alone. It decides and releases its share; its decision runs out its life ($LIFE), and it is a custodian still (up to 15 min)"
  wait_obj progress/custodian-3-act-one 15 "custodian 3's decision to run out"
  wait_obj progress/standby-act-one 5 "the standby to say what it holds"
  log "   act two: custodian 3 is killed in the middle of a failover and started again, and custodian 2 comes back (up to 30 min)"
  say handoff/act-two now
  wait_obj progress/custodian-3-killed 15 "custodian 3 to be killed with its decision open, and started again"
  say handoff/back now
  for i in $LEFT; do wait_obj "out/custodian-$i/DONE" 30 "custodian $i to finish"; done
  say handoff/wrap-up now
else
  for i in $LEFT; do wait_obj "out/custodian-$i/DONE" 30 "custodian $i to finish"; done
  say handoff/wrap-up now
fi
wait_obj out/standby/DONE 20 "the standby to finish"

log "== 9. the record"
{ echo "primary=$(has out/primary/DONE && echo DONE || echo NONE)"
  for i in 1 2 3; do
    if has "out/custodian-$i/DONE"; then echo "custodian-$i=DONE"; elif has "out/custodian-$i/LOST"; then echo "custodian-$i=LOST"; else echo "custodian-$i=NONE"; fi
  done
  echo "standby=$(has out/standby/DONE && echo DONE || echo NONE)"; } > "$EVIDENCE/legs.txt"
for leg in $LEGS; do collect "$leg"; done
# shellcheck disable=SC2046  # the names are split into words on purpose
for n in "$STANDBY" $(for i in $LEFT; do custodian "$i"; done); do
  gcloud compute instances describe "$n" --project "$PROJECT" --zone "$(zone_of "$n")" \
    --format='yaml(name,zone.basename(),machineType.basename(),cpuPlatform,confidentialInstanceConfig,status,creationTimestamp)' > "$EVIDENCE/${n%-"$LOW"}-instance.txt" 2>&1 || true
done
# The checks are a script of their own: a record can be held to them again.
if bash "$HERE/check.sh" "$EVIDENCE" 2>&1 | tee -a "$RUNLOG"; then RESULT=PASS; fi

log "== evidence: ${EVIDENCE#"$ROOT"/}"
if [ "$RESULT" = PASS ]; then log "RESULT: PASS"; else log "RESULT: FAIL"; exit 1; fi
