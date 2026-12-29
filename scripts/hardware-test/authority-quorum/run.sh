#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The authority of a deployment as a set of custodians, on real hardware
# (ADR 0042, ADR 0043). The primary's sentinel deals each generation's key in
# three shares. The primary and a custodian are lost at once. The two
# custodians left each decide by themselves and release their shares, and the
# standby restores the last generation EXACT. Each machine attests with its
# own AMD SEV-SNP chip:
#
#   A   the primary (primary.sh): trains a model, which its sentinel seals
#   R1  custodian 1 (custodian.sh), in the primary's region: lost with it
#   R2  custodian 2, in a region of its own
#   R3  custodian 3, in a region of its own
#   B   the standby (standby.sh), in a region of its own. In quorum, follows,
#       replace and replace-stranger it goes on with training (go-on.sh)
#   R4  the policy's reserve (custodian.sh), in the modes named replace
#   C   the standby of the operator's next policy (standby.sh), in replace
#   X   a machine no policy names (stranger.sh), in replace-stranger
#
# The operator, whose key signs the policy and the stop list, is this computer
# (operator.sh).
#
# The run:
#   1. builds the programs for linux/amd64 and for this computer, and packs
#      workers/genome;
#   2. makes the machines and one firewall rule among them. Each holds its own
#      chip to the release's verifier before anything is asked of it (lib.sh,
#      admit). In three clouds the two large machines, A and B, are made once
#      the chips of the custodians are admitted;
#   3. signs the policy from what the machines hand over;
#   4. has A seal three generations. The custodians hold each, and destroy the
#      keys the policy lets go, on the standby's word;
#   5. has A and the custodians named for it lost at one moment, sees them dead
#      in the cloud's API, and deletes them;
#   6. waits for what the machines left do, brings their records to
#      evidence/[three-clouds/][<mode>/]<stamp>/ and checks them (check.sh);
#   7. deletes every machine, rule and bucket, also after a failure.
#
# It ends with 0 when it prints RESULT: PASS, and with 4 when something of the
# run may still stand in a cloud.
#
# Needs gcloud, signed in, Go, git and python3; for three-clouds also aws and
# az, signed in. A run takes half an hour to 51 minutes. At most six machines
# of SEV-SNP stand at once, 24 vCPUs, and 10 N2D vCPUs in a region.
#
# Usage: run.sh <project> [<mode>] [one-cloud|three-clouds]
#
#   quorum            the default. A and R1 are lost, and B goes on
#   alone             R2 is away as well. R3's share alone is no key, and its
#                     decision runs out (five minutes here). Then R3 is killed
#                     in the middle of a failover and started again, R2 comes
#                     back, and the two give the key
#   behind            B holds generation 0 alone, and R2's copy of the outbox
#                     has lost its oldest record. Generation 0 comes back
#   quarantine        the policy distrusts what was sealed in the last four
#                     minutes. B names generation 1, sealed before them, and it
#                     comes back. Nothing is refused
#   restart           R1 is lost, and A is not. A's sentinel is killed, its
#                     tripwire is touched and the model changed. Started again,
#                     it reports that and seals nothing. Generation 2 comes
#                     back
#   rearmed           R1 is lost, and A is not. A's tripwire is armed again,
#                     and no policy names that arming. A changed model is
#                     sealed as generation 3. R2 and R3 are killed and started
#                     again meanwhile. Each goes on from the sentinel's
#                     `stopped`, which it kept beside its log. They refuse
#                     generation 3, B steps back, and generation 2 comes back
#   word              R2 and R3 are away while generation 2 is sealed. The path
#                     to B (path.py) keeps the sentinel's last word from them.
#                     They refuse nothing and ask again; once the word comes
#                     through, generation 2 comes back
#   follows           A alone is lost. R3 finds its share spoiled and takes the
#                     right one from B. R2 has lost the key of its share: it
#                     gives nothing and follows the others
#   replace           as quorum. Then R4 takes R1's place, and the shares are
#                     dealt anew. The operator's next policy makes B the
#                     primary and C the standby. B and R2 are lost at once, and
#                     R3 and R4 give C the key
#   replace-alone     one cloud only. A, R1 and R3 are lost at once. R2 alone
#                     gives no key and brings no machine in
#   replace-stranger  one cloud only. X answers where the policy says R4 does
#                     (relay.py). R2 and R3 refuse it, and then R4 comes in
#   preflight         three clouds only, before a run there. The custodians and
#                     the postman alone: each chip is admitted, and each
#                     custodian makes its keys
#
#   one-cloud     the default: every machine on Compute Engine
#   three-clouds  R1 on Compute Engine with a vTPM, R2 on EC2, R3 on Azure
#                 (clouds.sh). The others are on Compute Engine, and so is a
#                 postman, which starts R2 and R3 and carries the run's files
#                 to them and back (postman.sh)
#
# Zones, separated by commas and asked in order:
#   VG_ZONES_A   A and R1     europe-west4
#   VG_ZONES_B   B            us-central1
#   VG_ZONES_R2  R2           europe-west3
#   VG_ZONES_R3  R3           asia-southeast1
#   VG_ZONES_R4  R4           us-central1, then us-east4; in three clouds
#                             europe-west3
#   VG_ZONES_C   C            europe-west4, then us-east1
#   VG_ZONES_X   X            europe-west4
#   VG_ZONES_P   the postman  europe-west3
# In three clouds R2 and R3 stand where clouds.sh says: VG_AWS_REGION
# (us-east-2) and VG_AZURE_LOCATION (westeurope).
set -euo pipefail

PROJECT="${1:?usage: run.sh <project> [quorum|alone|behind|quarantine|restart|rearmed|word|follows|replace|replace-alone|replace-stranger|preflight] [one-cloud|three-clouds]}"
MODE="${2:-quorum}"
case "$MODE" in quorum|alone|behind|quarantine|restart|rearmed|word|follows|replace|replace-alone|replace-stranger|preflight) ;; *) echo "mode must be quorum, alone, behind, quarantine, restart, rearmed, word, follows, replace, replace-alone, replace-stranger or preflight; got $MODE"; exit 2 ;; esac
LAYOUT="${3:-one-cloud}"
case "$LAYOUT" in one-cloud|three-clouds) ;; *) echo "the layout is one-cloud or three-clouds; got $LAYOUT"; exit 2 ;; esac
# What the program refuses under a policy with a reserve is shown in one cloud.
# Three clouds are for what it does (replace).
case "$MODE" in replace-alone|replace-stranger) [ "$LAYOUT" = one-cloud ] || { echo "$MODE runs in one-cloud only: it shows what the program refuses, and replace is the mode for three clouds"; exit 2; } ;; esac
[ "$MODE" != preflight ] || [ "$LAYOUT" = three-clouds ] || { echo "the preflight is of the layout of three clouds: run.sh <project> preflight three-clouds"; exit 2; }
ZONES_A="${VG_ZONES_A:-europe-west4-a,europe-west4-b,europe-west4-c}"
ZONES_B="${VG_ZONES_B:-us-central1-c,us-central1-a,us-central1-b,us-central1-f}"
ZONES_R2="${VG_ZONES_R2:-europe-west3-a,europe-west3-b,europe-west3-c}"
ZONES_R3="${VG_ZONES_R3:-asia-southeast1-a,asia-southeast1-b,asia-southeast1-c}"
# The machines of the modes named replace. Google offers SEV-SNP in few
# regions: us-east4 and us-east1 refused it in every run on record, and come
# last. The reserve never stands where a custodian does: the policy counts the
# places of the custodians and the reserve, and the standby's is none of them.
# So R4 may stand in B's region. C may stand in A's, which the loss has freed.
# Where each stood is on the record (machines.txt).
if [ "$LAYOUT" = three-clouds ]; then
  ZONES_R4="${VG_ZONES_R4:-europe-west3-a,europe-west3-b,europe-west3-c}"
else
  ZONES_R4="${VG_ZONES_R4:-us-central1-a,us-central1-b,us-central1-f,us-east4-a,us-east4-b,us-east4-c}"
fi
ZONES_C="${VG_ZONES_C:-europe-west4-a,europe-west4-b,europe-west4-c,us-east1-b,us-east1-c,us-east1-d}"
ZONES_X="${VG_ZONES_X:-europe-west4-a,europe-west4-b,europe-west4-c}"
MACHINE=n2d-standard-8
MACHINE_R=n2d-standard-2
HERE="$(cd "$(dirname "$0")" && pwd)"
# What a custodian reads of the store is named twice, in the same words: by
# the postman that carries it (postman.sh) and by the check that holds a
# record to it (check.sh). No run is begun on two lists that differ.
[ "$(grep -m1 "^READS='" "$HERE/postman.sh")" = "$(grep -m1 "^READS='" "$HERE/check.sh")" ] \
  || { echo "postman.sh and check.sh do not name the same as what a custodian reads of the store (READS)"; exit 2; }
ROOT="$(cd "$HERE/../../.." && pwd)"
FAILOVER="$ROOT/scripts/hardware-test/gcp-failover"
TC="$ROOT/scripts/hardware-test/training-continuity"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
LOW="$(echo "$STAMP" | tr '[:upper:]' '[:lower:]')"
PRIMARY="vg-aq-primary-$LOW"; STANDBY="vg-aq-standby-$LOW"
STANDBY_C="vg-aq-standby-c-$LOW"; STRANGER="vg-aq-stranger-$LOW"
BUCKET="$PROJECT-vg-aq-$LOW"; RULE="vg-aq-$LOW"; TAG="vg-aq-$LOW"
custodian() { echo "vg-aq-custodian-$1-$LOW"; }
BUILD="$(mktemp -d)"; OP="$BUILD/operator"; mkdir -p "$OP/in"
# A record's place says what it is of: the layout, unless it is one-cloud,
# and the mode, unless it is quorum.
EVIDENCE="$HERE/evidence"
[ "$LAYOUT" = one-cloud ] || EVIDENCE="$EVIDENCE/$LAYOUT"
[ "$MODE" = quorum ] || EVIDENCE="$EVIDENCE/$MODE"
EVIDENCE="$EVIDENCE/$STAMP"
mkdir -p "$EVIDENCE"
RUNLOG="$EVIDENCE/runner.log"
CHAIN="$ROOT/test/corpus/sev-snp/chains/Milan.pem"
CREATED_RULE=0; RESULT=FAIL; LEFT_BEHIND=0
LOST_WITH=1; LEFT="2 3"
# In the run where a custodian follows the others no custodian is lost,
# one — KEYLESS, as lib.sh has it — has lost the key of its share, and
# another — MENDED — has its share spoiled in its copy.
KEYLESS=2
MENDED=3
[ "$MODE" != follows ] || { LOST_WITH=""; LEFT="1 2 3"; }
# In the run under a reserve with one custodian left the primary and
# custodians 1 and 3 are lost at once, and custodian 2 — ALONE, as lib.sh
# has it — is left alone.
ALONE=2
[ "$MODE" != replace-alone ] || { LOST_WITH="1 3"; LEFT="$ALONE"; }
# The machine of the reserve (lib.sh, SPARE), under a policy that names one.
SPARE=4; SPARES=""; case "$MODE" in replace|replace-alone|replace-stranger) SPARES="$SPARE" ;; esac
# How long a custodian's decision is open: the policy's own fifteen minutes,
# and in the runs with one custodian alone five, so that one is seen to run
# out — in the first long enough for the second custodian to come back, see
# the silence and release while the first one's share is at the standby; in
# the run under a reserve, with the question whether the others hold the
# two lost asked between its decisions.
LIFE=""; case "$MODE" in alone|replace-alone) LIFE=5m ;; esac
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
# decide, or the run shows a failover and no step back. Within it the two
# custodians are killed and started again, and each gives the whole of it
# again from its start (ADR 0042, decision 5).
TRIGGER=silence; [ "$MODE" != restart ] || TRIGGER=report
GRACE=60s; [ "$MODE" != rearmed ] || GRACE=180s
# How long a custodian goes without an answer of another before it holds it
# lost (ADR 0042, decision 8): two minutes here. A custodian asks each of
# the others every sixth of that. It is longer than the silence of the
# heartbeat that is a trigger, so the loss of a custodian with the primary
# is recorded after the failover it falls into, and not before it.
LOST_AFTER=120s
# In those two runs the primary is not lost: its sentinel is.
SENTINEL_ONLY=no; case "$MODE" in restart|rearmed) SENTINEL_ONLY=yes ;; esac
ALL=("$PRIMARY" "$STANDBY" "$(custodian 1)" "$(custodian 2)" "$(custodian 3)")
log() { printf '%s %s\n' "$(date -u +%H:%M:%S)" "$*" | tee -a "$RUNLOG"; }
now() { date -u +%Y-%m-%dT%H:%M:%SZ; }
# zone_of <machine>: the zone it was last asked for in, on Compute Engine;
# nothing, and no failure, for a machine that stands in another cloud.
zone_of() { cat "$BUILD/zone.$1" 2>/dev/null || true; }
LEGS="primary standby custodian-1 custodian-2 custodian-3"
if [ "$LAYOUT" = three-clouds ]; then
  # shellcheck source=clouds.sh
  . "$HERE/clouds.sh"
  # The machines of the run on Compute Engine: custodians 2 and 3 are not
  # among them, and the postman is.
  ALL=("$PRIMARY" "$STANDBY" "$(custodian 1)" "$POSTMAN")
  LEGS="$LEGS postman"
  # In the preflight the custodians and the postman are all that stands.
  if [ "$MODE" = preflight ]; then ALL=("$(custodian 1)" "$POSTMAN"); LEGS="custodian-1 custodian-2 custodian-3 postman"; fi
fi
# The machines of the modes named replace, on Compute Engine in either layout:
# the reserve, and the one made once A is deleted, C or X.
for i in $SPARES; do ALL+=("$(custodian "$i")"); LEGS="$LEGS custodian-$i"; done
[ "$MODE" != replace ] || { ALL+=("$STANDBY_C"); LEGS="$LEGS standby-c"; }
[ "$MODE" != replace-stranger ] || { ALL+=("$STRANGER"); LEGS="$LEGS stranger"; }

# A record names no account of whoever runs the kit: this workstation's
# user — gcloud puts its keys in the project's metadata under that name,
# and a machine's guest agent then names it on its console, making the
# user —, and the account's user under OS Login. RUNNER_NAMES are those;
# what is kept of a console has them taken out (runner_out), and a console
# that names one still is not kept (names_the_runner). check.sh holds the
# whole record to them (VG_RUNNER_NAMES).
RUNNER_NAMES="$(id -un)"
OS_LOGIN="$(gcloud compute os-login describe-profile --format='value(posixAccounts[0].username)' 2>/dev/null || true)"
[ -z "$OS_LOGIN" ] || RUNNER_NAMES="$RUNNER_NAMES $OS_LOGIN"
runner_out() {
  python3 -c 'import sys
t = sys.stdin.read()
for a in sys.argv[1:]:
    t = t.replace(a, "(an account of whoever runs the kit)")
sys.stdout.write(t)' $RUNNER_NAMES
}
names_the_runner() { local a; for a in $RUNNER_NAMES; do grep -qiF -- "$a" "$1" && return 0; done; return 1; }

# shellcheck source-path=SCRIPTDIR source=../drop.sh
. "$HERE/../drop.sh"
cleanup() {
  cleaning "$HERE"
  if [ "$RESULT" != PASS ]; then  # a guest that did not finish: its console is the trace that is left
    for n in "${ALL[@]}"; do
      z="$(zone_of "$n")"; [ -n "$z" ] || continue
      gcloud compute instances get-serial-port-output "$n" --project "$PROJECT" --zone "$z" 2>/dev/null | runner_out > "$EVIDENCE/${n%-"$LOW"}-serial-console.txt"
      { [ -s "$EVIDENCE/${n%-"$LOW"}-serial-console.txt" ] && ! names_the_runner "$EVIDENCE/${n%-"$LOW"}-serial-console.txt"; } || rm -f "$EVIDENCE/${n%-"$LOW"}-serial-console.txt"
    done
    [ "$LAYOUT" != three-clouds ] || afar_trace
    # And what a machine had sent of its record when the run ended; of one
    # still at work, its record as it stood at its last minute (lib.sh,
    # so_far).
    for leg in $LEGS; do
      [ -d "$EVIDENCE/$leg" ] || ! has "out/$leg.tgz" || collect "$leg"
      if [ ! -d "$EVIDENCE/$leg" ] && has "out/$leg-so-far.tgz"; then collect "$leg-so-far"; fi
    done
  fi
  if [ "$LAYOUT" = three-clouds ]; then
    log "cleanup: deleting the machines on Compute Engine, the rules and gs://$BUCKET; in AWS the instance and its security group; in Azure the resource group $AZ_RG"
  else
    log "cleanup: deleting the machines, the rule $RULE and gs://$BUCKET"
  fi
  # A delete that fails is asked again, and what it said is kept.
  left=""; rule_left=""; afar=""
  for pass in 1 2 3; do
    for n in "${ALL[@]}"; do
      z="$(zone_of "$n")"; [ -n "$z" ] || continue
      gcloud compute instances delete "$n" --project "$PROJECT" --zone "$z" --quiet >/dev/null 2>>"$BUILD/cleanup.err"
    done
    [ "$CREATED_RULE" = 1 ] && gcloud compute firewall-rules delete "$RULE" --project "$PROJECT" --quiet >/dev/null 2>>"$BUILD/cleanup.err"
    [ "$LAYOUT" != three-clouds ] || afar_down
    # A list that could not be had is said, and counts as something left.
    left="$(gcloud compute instances list --project "$PROJECT" --filter="name~^vg-aq-.*-$LOW\$" --format='value(name)' 2>/dev/null | tr '\n' ' ')" || left="gcp-instances-not-read "
    rule_left="$(gcloud compute firewall-rules list --project "$PROJECT" --filter="name=$RULE" --format='value(name)' 2>/dev/null | tr '\n' ' ')" || rule_left="gcp-rule-not-read "
    # What each of the other clouds says is left there of the run.
    afar=""; [ "$LAYOUT" != three-clouds ] || afar="$(afar_left | tr '\n' ' ')"
    [ -n "$left$rule_left$afar" ] || break
    log "cleanup: pass $pass left ${left}${rule_left}${afar}; asking again in 15 s"
    sleep 15
  done
  DROP_TRIES=3 drop "gs://$BUCKET" gcloud storage rm -r "gs://$BUCKET" --project "$PROJECT"
  if [ "$LAYOUT" = three-clouds ]; then
    echo "instances of this run left on Compute Engine after cleanup: ${left:-none}; firewall rules: ${rule_left:-none}; outside Compute Engine's machines (the EC2 instance and its security group, the Azure resource group, the two rules more): ${afar:-none} at $(now)" | tee "$EVIDENCE/vms-deleted.txt" >> "$RUNLOG"
  else
    echo "instances of this run left after cleanup: ${left:-none}; firewall rules: ${rule_left:-none} at $(now)" | tee "$EVIDENCE/vms-deleted.txt" >> "$RUNLOG"
  fi
  if [ -n "$left$rule_left$afar" ]; then
    log "CLEANUP INCOMPLETE — delete by hand: ${left}${rule_left}${afar}"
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
# wait_obj <object> <minutes> <what is waited for>: the object, once it is
# there — unless a machine has reported FAILED meanwhile.
wait_obj() {
  local deadline=$(( $(date +%s) + $2 * 60 )) l
  until has "$1"; do
    for l in $LEGS; do
      if has "out/$l/FAILED"; then
        log "   $l reported FAILED while waiting for $3"
        # The end of its own account, as its record has it.
        if fetch "out/$l.tgz" "$BUILD/failed-$l.tgz"; then
          tar -xzOf "$BUILD/failed-$l.tgz" ./steps.txt 2>/dev/null | tail -6 | cut -c1-700 | sed "s/^/      $l: /" | tee -a "$RUNLOG"
        fi
        return 1
      fi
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
  for b in sagvd acp-compute acp-bootstrap acpctl; do
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "$BUILD/$b" "./cmd/$b"; done
  CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "$BUILD/keygen" ./cmd/acp-keygen
  mkdir -p "$BUILD/host" && go build -trimpath -o "$BUILD/host/acpctl" ./cmd/acpctl && go build -trimpath -o "$BUILD/host/keygen" ./cmd/acp-keygen
  # And machine X's program, in the run of a machine no policy names.
  if [ "$MODE" = replace-stranger ]; then
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "$BUILD/stranger" ./scripts/hardware-test/authority-quorum/stranger
  fi )
X_BIN=(); [ ! -f "$BUILD/stranger" ] || X_BIN=(stranger)
cp "$CHAIN" "$BUILD/amd-milan-cert_chain.pem"
CHAINS=(amd-milan-cert_chain.pem)
if [ "$LAYOUT" = three-clouds ]; then
  # The AMD chains of the other families: the chain of EC2's VLEK from the
  # record of the aws-sev-snp kit, and those of the products an Azure host
  # may be of, as the tree holds them for the verifiers' tests. A verifier
  # takes none of them on trust: the root of each is one the binary pins
  # (ADR 0024).
  cp "$ROOT/test/corpus/sev-snp/chains/Milan-vlek.pem" "$BUILD/amd-milan-vlek-cert_chain.pem"
  cp "$ROOT/internal/shared/tee/testdata/amd/kds-Genoa-cert_chain.pem" "$BUILD/amd-genoa-cert_chain.pem"
  cp "$ROOT/internal/shared/tee/testdata/amd/kds-Turin-cert_chain.pem" "$BUILD/amd-turin-cert_chain.pem"
  CHAINS+=(amd-milan-vlek-cert_chain.pem amd-genoa-cert_chain.pem amd-turin-cert_chain.pem)
fi
COPYFILE_DISABLE=1 tar --no-xattrs -czf "$BUILD/worker.tgz" -C "$ROOT/workers/genome" --exclude __pycache__ --exclude .pytest_cache vg_genome requirements.txt requirements-ci.lock requirements-cuda.lock requirements-torch-cpu.lock requirements-torch-cu126.lock examples
( cd "$BUILD" && shasum -a 256 sagvd acp-compute acp-bootstrap acpctl keygen ${X_BIN[@]+"${X_BIN[@]}"} worker.tgz "${CHAINS[@]}" ) > "$EVIDENCE/binaries.sha256"
( cd "$HERE" && shasum -a 256 run.sh clouds.sh check.sh lib.sh operator.sh primary.sh custodian.sh standby.sh go-on.sh postman.sh postbox.sh path.py relay.py stranger.sh ../training-continuity/recipe.sh ../gcp-failover/common.sh ) > "$EVIDENCE/kit.sha256"
git -C "$ROOT" rev-parse HEAD > "$EVIDENCE/code-rev.txt"
git -C "$ROOT" status --porcelain -- workers/genome cmd internal go.mod go.sum scripts/hardware-test/authority-quorum scripts/hardware-test/training-continuity/recipe.sh scripts/hardware-test/gcp-failover/common.sh \
  ':(exclude)scripts/hardware-test/authority-quorum/evidence' > "$EVIDENCE/code-dirty.txt"
[ -s "$EVIDENCE/code-dirty.txt" ] && log "   note: the tree differs from $(cut -c1-12 "$EVIDENCE/code-rev.txt") in $(wc -l < "$EVIDENCE/code-dirty.txt" | tr -d ' ') paths (code-dirty.txt)"
echo "$MODE" > "$EVIDENCE/mode.txt"
echo "$LAYOUT" > "$EVIDENCE/layout.txt"
echo "$LOST_WITH" > "$EVIDENCE/lost-with-the-primary.txt"

# boot <name> <machine type> <startup script> <custodian index or ""> <family of its chip> <zone>...:
# the zones in order, in rounds, until one has the capacity. A zone that
# is out of capacity is tried again in the next round. A zone that does
# not offer the configuration at all says so under the same error code
# (ZONE_RESOURCE_POOL_EXHAUSTED, reason configuration_availability): it is
# not asked again, and neither is a zone that refuses for any other
# reason. The boot ends once no zone is left that may yet say yes.
boot() {
  local name="$1" type="$2" script="$3" index="$4" tee="$5" z round again said tags="$TAG"; shift 5
  local vtpm=()
  # A family whose boot is measured into a vTPM asks for one (ADR 0037).
  [ "$tee" != gcp-sev-snp-vtpm ] || vtpm=(--shielded-vtpm --shielded-integrity-monitoring)
  # With custodians in other clouds the standby is reached from outside the
  # run's network: a tag of its own, for that one rule (clouds.sh).
  # C, the standby of the next policy, is reached as B is.
  if [ "$LAYOUT" = three-clouds ] && { [ "$name" = "$STANDBY" ] || [ "$name" = "$STANDBY_C" ]; }; then tags="$TAG,$TAG-b"; fi
  # And the custodian on Compute Engine is asked by the two custodians in
  # the other clouds, as it asks them: a tag of its own for that rule. So is
  # the machine of the reserve, once it is a custodian.
  if [ "$LAYOUT" = three-clouds ] && { [ "$name" = "$(custodian 1)" ] || [ "$name" = "$(custodian 4)" ]; }; then tags="$TAG,$TAG-r"; fi
  for round in $(seq 1 10); do
    again=0
    for z in "$@"; do
      echo "$z" > "$BUILD/zone.$name"   # before the call: one that is cut off can leave a machine
      if gcloud compute instances create "$name" --project "$PROJECT" --zone "$z" \
          --machine-type "$type" --min-cpu-platform "AMD Milan" \
          --confidential-compute-type SEV_SNP --maintenance-policy TERMINATE \
          --image-family ubuntu-2404-lts-amd64 --image-project ubuntu-os-cloud --boot-disk-size 40GB \
          --tags "$tags" --scopes storage-rw --metadata "vg-bucket=$BUCKET,vg-mode=$MODE,vg-index=$index,vg-tee=$tee,vg-layout=$LAYOUT,vg-role=${BOOT_ROLE:-first}" \
          --metadata-from-file "vg-common=$FAILOVER/common.sh,vg-recipe=$TC/recipe.sh,vg-lib=$HERE/lib.sh,vg-go-on=$HERE/go-on.sh,vg-path=$HERE/path.py,vg-relay=$HERE/relay.py,startup-script=$script" \
          ${vtpm[@]+"${vtpm[@]}"} >/dev/null 2>"$BUILD/boot.err"; then
        log "   $name in $z (round $round)"; return 0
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
gcloud storage cp "$BUILD/sagvd" "$BUILD/acp-compute" "$BUILD/acp-bootstrap" "$BUILD/acpctl" "$BUILD/keygen" \
  "${CHAINS[@]/#/$BUILD/}" "$BUILD/worker.tgz" "gs://$BUCKET/in/" --project "$PROJECT" >/dev/null
[ ! -f "$BUILD/stranger" ] || put "$BUILD/stranger" in/stranger
for f in operator.pem stop.json; do put "$OP/$f" "handoff/operator/$f"; done
for f in server.crt server.key ca.crt xcc_token client.crt client.key; do put "$OP/transport/$f" "handoff/operator/transport/$f"; done
echo "$LOST_WITH" > "$BUILD/lost-with"; put "$BUILD/lost-with" handoff/lost-with-the-primary

if [ "$MODE" != preflight ]; then
  log "== 2. one rule among the run's own machines: the standby's port 8443 and the custodians' 8444 (rule $RULE, tag $TAG)"
  CREATED_RULE=1
  gcloud compute firewall-rules create "$RULE" --project "$PROJECT" --network default --direction INGRESS --action allow \
    --rules tcp:8443,tcp:8444 --source-tags "$TAG" --target-tags "$TAG" >/dev/null
fi

ip_of() { gcloud compute instances describe "$1" --project "$PROJECT" --zone "$(zone_of "$1")" --format='value(networkInterfaces[0].networkIP)'; }
if [ "$LAYOUT" = three-clouds ]; then
  log "== 3. the machines, in three clouds. First the two custodians that stand outside Compute Engine — R2 on EC2, R3 on Azure — and the postman, which starts them"
  afar_keys
  aws_up
  azure_up
  postman_up
  afar_ssh
  log "   and custodian 1 on Compute Engine (SEV-SNP), where the primary will be, on the family with a vTPM"
  # shellcheck disable=SC2086  # the zone list is split into words on purpose
  boot "$(custodian 1)" "$MACHINE_R" "$HERE/custodian.sh" 1 gcp-sev-snp-vtpm ${ZONES_A//,/ }
  # And the machine of the reserve, on Compute Engine in a region where no
  # custodian stands.
  # shellcheck disable=SC2086  # the zone list is split into words on purpose
  for i in $SPARES; do boot "$(custodian "$i")" "$MACHINE_R" "$HERE/custodian.sh" "$i" gcp-sev-snp ${ZONES_R4//,/ }; done
  wait_obj progress/postman-carries 25 "the postman to reach the two custodians and start custodian.sh on each"
  # The hosts are the clouds' choice. Nothing else is booted until the
  # release's verifier has admitted the chip of each custodian: one it
  # refuses ends the run here, with its reason, while three small machines
  # and the postman stand and no large one.
  log "   each custodian holds its chip to the verifier of the release (up to 15 min)"
  for i in 1 2 3 $SPARES; do
    wait_obj "progress/custodian-$i-admitted" 15 "the chip of custodian $i to be admitted by the verifier of the release"
    # What the custodian said of it, on this record as well: a run that
    # ends here on another custodian's host has this one's word all the same.
    if fetch "progress/custodian-$i-admitted" "$BUILD/admitted-$i"; then log "   custodian $i: $(cut -c1-300 "$BUILD/admitted-$i")"; fi
  done
  # What EC2 and Azure say of the two custodians' machines, while they
  # stand: a custodian lost later in the run is no longer what its cloud
  # says of it at the end (clouds.sh, afar_records).
  afar_records
  if [ "$MODE" = preflight ]; then
    log "== 4. the preflight: each of the three custodians makes its keys on its own chip, and its part is over (up to 20 min)"
    for i in 1 2 3; do wait_obj "out/custodian-$i/DONE" 20 "custodian $i to make its keys on its chip"; done
    log "== 5. the record"
    say handoff/postman-stop now
    wait_obj out/postman/DONE 5 "the postman to finish" || log "   the postman did not finish: its record is not in this one"
    { for i in 1 2 3; do echo "custodian-$i=$(has "out/custodian-$i/DONE" && echo DONE || echo NONE)"; done
      echo "postman=$(has out/postman/DONE && echo DONE || echo NONE)"; } > "$EVIDENCE/legs.txt"
    for leg in $LEGS; do collect "$leg"; done
    gcloud compute instances describe "$(custodian 1)" --project "$PROJECT" --zone "$(zone_of "$(custodian 1)")" \
      --format='yaml(name,zone.basename(),machineType.basename(),cpuPlatform,confidentialInstanceConfig,shieldedInstanceConfig,status,creationTimestamp)' > "$EVIDENCE/custodian-1-instance.txt" 2>&1 || true
    { echo "custodian-1=$(custodian 1) cloud=gcp zone=$(zone_of "$(custodian 1)") machine=$MACHINE_R ip=$(ip_of "$(custodian 1)")"
      afar_machines
      echo "bucket=gs://$BUCKET location=$BUCKET_REGION (deleted with the run)"; } > "$EVIDENCE/machines.txt"
    if VG_RUNNER_NAMES="$RUNNER_NAMES" bash "$HERE/check.sh" "$EVIDENCE" 2>&1 | tee -a "$RUNLOG"; then RESULT=PASS; fi
    log "== evidence: ${EVIDENCE#"$ROOT"/}"
    if [ "$RESULT" = PASS ]; then log "RESULT: PASS"; exit 0; else log "RESULT: FAIL"; exit 1; fi
  fi
  log "   then the two large machines on Compute Engine (SEV-SNP): B in a region of its own, and A"
  # shellcheck disable=SC2086  # the zone lists are split into words on purpose
  {
  boot "$STANDBY" "$MACHINE" "$HERE/standby.sh" "" gcp-sev-snp ${ZONES_B//,/ }
  boot "$PRIMARY" "$MACHINE" "$HERE/primary.sh" "" gcp-sev-snp ${ZONES_A//,/ }
  }
  afar_words
  { echo "primary=$PRIMARY zone=$(zone_of "$PRIMARY") machine=$MACHINE ip=$(ip_of "$PRIMARY") external=$(ext_ip "$PRIMARY")"
    echo "standby=$STANDBY zone=$(zone_of "$STANDBY") machine=$MACHINE ip=$(ip_of "$STANDBY") external=$(ext_ip "$STANDBY")"
    echo "custodian-1=$(custodian 1) cloud=gcp zone=$(zone_of "$(custodian 1)") machine=$MACHINE_R ip=$(ip_of "$(custodian 1)") external=$(ext_ip "$(custodian 1)")"
    for i in $SPARES; do echo "custodian-$i=$(custodian "$i") cloud=gcp zone=$(zone_of "$(custodian "$i")") machine=$MACHINE_R ip=$(ip_of "$(custodian "$i")") external=$(ext_ip "$(custodian "$i")") (the reserve)"; done
    afar_machines
    echo "bucket=gs://$BUCKET location=$BUCKET_REGION (deleted with the run)"
    echo "firewall=$RULE tcp:8443,tcp:8444 among the machines tagged $TAG (deleted with the run)"
    echo "firewall=$RULE-in tcp:8443 to the standby from the three custodians (deleted with the run)"
    echo "firewall=$RULE-r tcp:8444 to custodian 1 from the primary, the standby and the two other custodians (deleted with the run)"; } > "$EVIDENCE/machines.txt"
else
  log "== 3. boot the five machines (SEV-SNP): R1 where the primary will be, R2, R3 and B each in a region of its own, then A"
  # shellcheck disable=SC2086  # the zone lists are split into words on purpose
  {
  boot "$(custodian 1)" "$MACHINE_R" "$HERE/custodian.sh" 1 gcp-sev-snp ${ZONES_A//,/ }
  boot "$(custodian 2)" "$MACHINE_R" "$HERE/custodian.sh" 2 gcp-sev-snp ${ZONES_R2//,/ }
  boot "$(custodian 3)" "$MACHINE_R" "$HERE/custodian.sh" 3 gcp-sev-snp ${ZONES_R3//,/ }
  for i in $SPARES; do boot "$(custodian "$i")" "$MACHINE_R" "$HERE/custodian.sh" "$i" gcp-sev-snp ${ZONES_R4//,/ }; done
  boot "$STANDBY" "$MACHINE" "$HERE/standby.sh" "" gcp-sev-snp ${ZONES_B//,/ }
  boot "$PRIMARY" "$MACHINE" "$HERE/primary.sh" "" gcp-sev-snp ${ZONES_A//,/ }
  }
  { echo "primary=$PRIMARY zone=$(zone_of "$PRIMARY") machine=$MACHINE ip=$(ip_of "$PRIMARY")"
    echo "standby=$STANDBY zone=$(zone_of "$STANDBY") machine=$MACHINE ip=$(ip_of "$STANDBY")"
    for i in 1 2 3 $SPARES; do echo "custodian-$i=$(custodian "$i") zone=$(zone_of "$(custodian "$i")") machine=$MACHINE_R ip=$(ip_of "$(custodian "$i")")"; done
    echo "bucket=gs://$BUCKET location=$BUCKET_REGION (deleted with the run)"
    echo "firewall=$RULE tcp:8443,tcp:8444 among the machines tagged $TAG (deleted with the run)"; } > "$EVIDENCE/machines.txt"
fi

log "== 4. the operator signs the policy from what the machines hand over: three custodians, a threshold of two (up to 40 min: the standby and the primary install the model's runtime first)"
# place_of <custodian index>: the place the policy names that custodian
# by — its region and, with custodians in three clouds, its cloud first.
place_of() {
  local z
  if [ "$LAYOUT" = three-clouds ]; then
    case "$1" in
      1) z="$(zone_of "$(custodian 1)")"; echo "gcp:${z%-*}" ;;
      2) echo "aws:$AWS_REGION" ;;
      3) echo "azure:$AZ_LOCATION" ;;
      *) z="$(zone_of "$(custodian "$1")")"; echo "gcp:${z%-*}" ;;
    esac
  else
    z="$(zone_of "$(custodian "$1")")"; echo "${z%-*}"
  fi
}
for i in 1 2 3; do
  wait_obj "handoff/custodian-$i/endpoint" 40 "custodian $i's identity"
  mkdir -p "$OP/in/custodian-$i"
  for f in identity.json endpoint word.crt product; do fetch "handoff/custodian-$i/$f" "$OP/in/custodian-$i/$f"; done
  place_of "$i" > "$OP/in/custodian-$i/place"
done
for i in $SPARES; do
  # The machine of the reserve: named in the policy as a custodian is, in
  # its own place, and taken in the place of a custodian that is lost.
  wait_obj "handoff/custodian-$i/endpoint" 40 "machine $i's identity"
  mkdir -p "$OP/in/reserve-1"
  for f in identity.json endpoint word.crt product; do fetch "handoff/custodian-$i/$f" "$OP/in/reserve-1/$f"; done
  place_of "$i" > "$OP/in/reserve-1/place"
done
wait_obj handoff/standby/destination.json 40 "the standby's identity"
wait_obj handoff/primary/sentinel-identity.json 40 "the primary's sentinel"
mkdir -p "$OP/in/standby" "$OP/in/primary"
fetch handoff/standby/destination.json "$OP/in/standby/destination.json"
if [ "$MODE" = quorum ] || [ "$MODE" = follows ] || [ "$MODE" = replace ] || [ "$MODE" = replace-stranger ]; then
  # The standby's own sentinel, which the policy names: it goes on by itself.
  wait_obj handoff/standby/sentinel-identity.json 5 "the standby's own sentinel"
  fetch handoff/standby/sentinel.pem "$OP/in/standby/sentinel.pem"; fetch handoff/standby/sentinel-identity.json "$OP/in/standby/sentinel-identity.json"
fi
fetch handoff/primary/sentinel.pem "$OP/in/primary/sentinel.pem"; fetch handoff/primary/sentinel-identity.json "$OP/in/primary/sentinel-identity.json"
# What the sentinel's tripwire was armed with: the primary armed it before it handed over.
wait_obj handoff/primary/sentinel-arm.json 5 "the arming of the primary's sentinel"
fetch handoff/primary/sentinel-arm.json "$OP/in/primary/sentinel-arm.json"
# A custodian on Compute Engine's family with a vTPM is held, in the
# anchors, to an instance of this project.
# And one on Azure is accepted without the bulletins of AMD's whose fixes
# Azure's hosts do not show yet (deploy/azure).
if [ "$LAYOUT" = three-clouds ]; then
  VG_AZURE_WITHOUT="$(cat "$ROOT/deploy/azure/accept-without.txt")"
  export VG_GCE_PROJECT="$PROJECT" VG_AZURE_WITHOUT
fi
bash "$HERE/operator.sh" policy "$OP" "$BUILD/host/acpctl" gcp-sev-snp EXACT 30s "$LIFE" "$QUARANTINE" "$TRIGGER" "$GRACE" "$LOST_AFTER"
put "$OP/word-cas.pem" handoff/operator/word-cas.pem
# The anchors first: a machine that has the policy finds them there.
put "$OP/anchors.json" handoff/operator/anchors.json
put "$OP/failover.json" handoff/operator/failover.json
mkdir -p "$EVIDENCE/operator" && cp "$OP/failover.json" "$OP/failover-verify.txt" "$OP/operator.pem" "$OP/stop.json" "$OP/anchors.json" "$EVIDENCE/operator/"

log "== 5. three generations, each sealed in shares and held by the three custodians (up to 60 min)"
for i in 1 2 3; do wait_obj "progress/custodian-$i-answers" 20 "custodian $i to answer for its word"; done
# Each custodian asks the two others, and takes their answers: nothing is
# sealed, and nobody is lost, before all three have said so.
for i in 1 2 3; do wait_obj "progress/custodian-$i-hears" 10 "custodian $i to hear the two other custodians"; done
log "   the three custodians hear each other: each has had, of each of the two others, an answer under that custodian's key and its chip"
for i in $SPARES; do wait_obj "progress/custodian-$i-armed" 20 "machine $i to be armed as the policy's reserve"; log "   machine $i is armed as the policy's reserve"; done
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
if [ "$MODE" = word ]; then
  # What a custodian destroys between failovers it destroys before it goes
  # away: its escrow key of the policy, which no generation was dealt to.
  # The standby holds generation 1 whole, and the keys of generations 0
  # and 1 are both kept: the one before the newest is what a step back
  # would ask for.
  for i in $LEFT; do
    deadline=$(( $(date +%s) + 600 ))
    until [ "$(progress "$i" destroyed)" -ge 1 ] 2>/dev/null; do
      [ "$(date +%s)" -lt "$deadline" ] || { log "   TIMEOUT: custodian $i has not destroyed its escrow key of the policy; it last said: $(said "$i")"; exit 1; }
      sleep 10
    done
  done
  log "   custodians $LEFT go away before generation 2: sagvd failover stopped, and their copies of the outbox take nothing more"
  say handoff/away now
  for i in $LEFT; do wait_obj "progress/custodian-$i-away" 5 "custodian $i to be away"; done
fi
say handoff/proceed-2 go
wait_obj progress/primary-generation-2 20 "generation 2 sealed and held"
wait_obj progress/primary-ready 30 "the primary ready: generation 2 replayed and the question answered"

log "== 6. between failovers: what the custodians destroy, and on whose word"
if [ "$MODE" = behind ]; then
  # The standby holds generation 0 and nothing later: time for a custodian
  # to ask it several times over, and to destroy what it would.
  sleep 90
elif [ "$MODE" = word ]; then
  # The two that will be left are away: what they destroyed, they destroyed
  # before they went.
  sleep 10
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
elif [ "$MODE" = follows ]; then
  log "== 7. custodian $KEYLESS loses the key its share of generation 2 was dealt to, and custodian $MENDED's share of it is spoiled in its copy of the outbox; then the primary is lost, and no custodian with it; seen dead in Google's API, then deleted, on the record"
  say handoff/before-the-loss now
  wait_obj "progress/custodian-$KEYLESS-ready" 5 "custodian $KEYLESS to have lost the key of its share"
  wait_obj "progress/custodian-$MENDED-ready" 5 "custodian $MENDED's share to be spoiled in its copy"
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
if [ "$MODE" = rearmed ]; then
  # The sentinel speaks on, on the arming no policy names, and what it
  # sealed there is sent. The custodians that are left are killed at that
  # moment and started again (ADR 0042, decision 5) — before anything else is
  # done here: the policy's grace runs from the sentinel's word that it
  # was stopped.
  log "   the sentinel speaks on the arming no policy names: custodians $LEFT are killed, and started again"
  say handoff/start-again now
  for i in $LEFT; do wait_obj "progress/custodian-$i-started-again" 5 "custodian $i to be killed and started again"; done
fi
# Each lost machine's record is in the store: the run says it has it, and
# a machine whose store the postman carries lets its power go (lib.sh, lost).
for i in $LOST_WITH; do wait_obj "out/custodian-$i/LOST" 10 "custodian $i's record"; say "handoff/record-taken-custodian-$i" now; done
# destroy <machine>...: each machine seen dead in Google's API — a primary
# whose sentinel alone was taken down, running — and deleted, on the record.
destroy() {
  local n z ST
  for n in "$@"; do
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
      --format='yaml(name,zone.basename(),machineType.basename(),cpuPlatform,confidentialInstanceConfig,shieldedInstanceConfig,status,creationTimestamp,lastStartTimestamp,lastStopTimestamp)' 2>&1 | sed 's/^/  /'
    echo "$(now) delete: the machine and its boot disk"
    gcloud compute instances delete "$n" --project "$PROJECT" --zone "$z" --quiet 2>&1 | sed 's/^/  /'
    echo "$(now) after delete: $(gcloud compute instances describe "$n" --project "$PROJECT" --zone "$z" --format='value(status)' 2>&1 | tr '\n' ' ')"
  done
}
{
  for _ in $(seq 1 30); do fetch handoff/lost "$BUILD/lost-at.txt" && break; sleep 2; done
  if [ "$SENTINEL_ONLY" = yes ]; then
    echo "the primary's sentinel was taken down at (the primary's clock)=$(cat "$BUILD/lost-at.txt" 2>/dev/null); the primary's power did not go: the machine is deleted now that its record is in"
  else
    echo "the power went at (the primary's clock, written just before sysrq o)=$(cat "$BUILD/lost-at.txt" 2>/dev/null)"
  fi
  # shellcheck disable=SC2046  # the names are split into words on purpose
  destroy "$PRIMARY" $(for i in $LOST_WITH; do custodian "$i"; done)
} > "$EVIDENCE/operator-destroy.txt" 2>&1 || true
# C and X are made once A is deleted: six machines stand at once at the most.
if [ "$MODE" = replace ]; then
  log "   the standby of the next policy, C, is booted now that A is gone (it installs the model's runtime first)"
  BOOT_ROLE=next
  # shellcheck disable=SC2086  # the zone list is split into words on purpose
  boot "$STANDBY_C" "$MACHINE" "$HERE/standby.sh" "" gcp-sev-snp ${ZONES_C//,/ }
  BOOT_ROLE=""
  # Its address from outside where the layout reaches machines from outside,
  # as B's (three clouds: clouds.sh, ext_ip); in one cloud none is recorded,
  # as of every other machine.
  outside=""; [ "$LAYOUT" != three-clouds ] || outside=" external=$(ext_ip "$STANDBY_C")"
  echo "standby-c=$STANDBY_C zone=$(zone_of "$STANDBY_C") machine=$MACHINE ip=$(ip_of "$STANDBY_C")$outside (booted once A was deleted)" >> "$EVIDENCE/machines.txt"
fi
if [ "$MODE" = replace-stranger ]; then
  log "   machine X, which no policy names, is booted now that A is gone"
  # shellcheck disable=SC2086  # the zone list is split into words on purpose
  boot "$STRANGER" "$MACHINE_R" "$HERE/stranger.sh" "" gcp-sev-snp ${ZONES_X//,/ }
  # In one cloud, as replace-stranger always is: no address from outside.
  echo "stranger=$STRANGER zone=$(zone_of "$STRANGER") machine=$MACHINE_R ip=$(ip_of "$STRANGER") (booted once A was deleted; no policy names it)" >> "$EVIDENCE/machines.txt"
fi

log "== 8. what the custodians that are left do, each by itself (up to 30 min)"
if [ "$MODE" = quorum ] || [ "$MODE" = follows ] || [ "$MODE" = replace ] || [ "$MODE" = replace-stranger ]; then
  if [ "$MODE" = follows ]; then
    log "   custodians 1 and $MENDED give the key — $MENDED once it has taken the shares its record names from the standby; custodian $KEYLESS, whose share is dealt to a key it no longer has, releases nothing — and follows them once the standby has gone on: each records the chain, and holds its share of the state the standby's sentinel then seals anew (up to 60 min)"
  else
    log "   and after the restore: the standby goes on by itself, and each custodian records the chain it continues and holds its share of what is sealed there (up to 40 min)"
  fi
  if [ "$MODE" = replace ]; then
    # Training on the standby waits for machine SPARE (standby.sh): the run
    # shows the order of the servers, whatever the pace of its machines.
    log "   training on the standby waits: the two that stay replace custodian $LOST_WITH, machine $SPARE comes into its place, decides by itself on the silence of the primary, and sees the restore confirmed by the receipt that names its share refused (up to 45 min)"
    for i in $SPARES; do wait_obj "progress/custodian-$i-came-in" 30 "machine $i of the reserve to come into the set"; done
    for i in $SPARES; do wait_obj "progress/custodian-$i-confirmed" 15 "machine $i to decide by itself and see the restore confirmed by the receipt that names its share refused"; done
    log "   machine $SPARE came into the set and saw the restore confirmed: training on the standby is let go"
  fi
  for i in $LEFT; do wait_obj "progress/custodian-$i-continued" 60 "custodian $i to record the chain the standby continues"; done
  # The standby also holds what it trained to the whole recipe: a replay of every step.
  wait_obj progress/standby-went-on 60 "the standby to have gone on"
  for i in $LEFT; do log "   custodian $i: $(said "$i")"; done
  if [ -n "$LOST_WITH" ]; then
    # The custodian that was lost with the primary has answered nobody
    # since: each of the two that are left records, by itself, that it
    # holds it lost — once its failover has let its log go.
    for i in $LEFT; do wait_obj "progress/custodian-$i-holds-lost" 15 "custodian $i to record that it holds custodian(s) $LOST_WITH lost"; done
    log "   custodians $LEFT each hold custodian(s) $LOST_WITH lost, by their own logs (the policy: after $LOST_AFTER without an answer)"
  fi
  if [ "$MODE" = replace-stranger ]; then
    log "   machine X stands where the policy says machine $SPARE of the reserve answers: the run's path there leads to it"
    for i in $LEFT; do wait_obj "progress/custodian-$i-refused-stranger" 20 "custodian $i to refuse what machine X answers for the reserve"; done
    for i in $LEFT; do wait_obj "progress/custodian-$i-held-back" 15 "custodian $i to say that the agreement of the reserve has not come"; done
    wait_obj progress/stranger-asked 10 "machine X to be asked for a key by each custodian left, and answered a parcel by each"
    log "   custodians $LEFT each refused what machine X answered, and say why; the path leads to machine $SPARE again, and machine X is gone"
    say handoff/path-to-the-reserve now
    wait_obj "progress/custodian-$SPARE-path-to-itself" 5 "the path to lead to machine $SPARE"
    say handoff/stranger-gone now
    wait_obj out/stranger/DONE 5 "machine X's record"
  fi
  if [ "$MODE" = replace ] || [ "$MODE" = replace-stranger ]; then
    log "   with no person: the two that stay replace custodian $LOST_WITH — machine $SPARE of the reserve comes into its place, and the shares are dealt anew (up to 30 min)"
    for i in $SPARES; do wait_obj "progress/custodian-$i-came-in" 30 "machine $i of the reserve to come into the set"; done
    for i in $SPARES $LEFT; do wait_obj "progress/custodian-$i-stood" 15 "the re-dealing to stand for machine $i"; done
    for i in $SPARES $LEFT; do wait_obj "progress/custodian-$i-whole" 30 "all of the replacement on machine $i's log: generations in force, a share held of what the standby's sentinel deals to the set the re-dealing left, and the keys of the old shares destroyed"; done
    for i in $SPARES $LEFT; do log "   machine $i: $(said "$i")"; done
  fi
  if [ "$MODE" = replace ]; then
    log "== 8b. the operator's next policy: B, which went on, its primary; the new standby, C; the set in force its custodians"
    wait_obj handoff/standby-c/destination.json 60 "the identity of the next standby, C"
    wait_obj handoff/standby/sentinel-arming 10 "the arming B's sentinel stands on"
    mkdir -p "$OP/in/standby-c" "$OP/in/next"
    fetch handoff/standby-c/destination.json "$OP/in/standby-c/destination.json"
    fetch handoff/standby/sentinel-arming "$OP/in/standby/sentinel-arming"
    fetch "progress/custodian-$SPARE-came-in" "$BUILD/came-in"
    # The set in force, by place: the machine of the reserve in the place the
    # re-dealing gave it, the two that stayed in theirs.
    { echo "$(cat "$BUILD/came-in") reserve-1"; for i in $LEFT; do echo "$i custodian-$i"; done; } > "$OP/in/next/set.txt"
    bash "$HERE/operator.sh" next "$OP" "$BUILD/host/acpctl" gcp-sev-snp EXACT 30s "$GRACE" "$LOST_AFTER"
    [ ! -s "$OP/word-cas-2.pem" ] || put "$OP/word-cas-2.pem" handoff/operator/word-cas-2.pem
    # The anchors first: a machine that has the policy finds them there.
    put "$OP/anchors-2.json" handoff/operator/anchors-2.json
    put "$OP/failover-2.json" handoff/operator/failover-2.json
    cp "$OP/failover-2.json" "$OP/failover-2-verify.txt" "$OP/anchors-2.json" "$EVIDENCE/operator/"
    for i in $SPARES $LEFT; do wait_obj "progress/custodian-$i-armed-2" 15 "machine $i to be armed under the next policy"; done
    log "   machines $SPARES $LEFT are armed under the next policy; B's sentinel is started again under it, and training goes on there once more (up to 40 min)"
    wait_obj progress/standby-sealed-2 40 "B to seal under the next policy, and the three to hold it"
    SECOND_LOST="${LEFT%% *}"; GIVE_2="$SPARES ${LEFT#* }"
    log "== 8c. B and custodian $SECOND_LOST are lost at once; seen dead in Google's API, then deleted, on the record"
    echo "$SECOND_LOST" > "$BUILD/lost-with-b"; put "$BUILD/lost-with-b" handoff/lost-with-b
    say handoff/lose-now-2 now
    wait_obj out/standby/LOST 15 "B's record"; say handoff/record-taken-standby now
    wait_obj "out/custodian-$SECOND_LOST/LOST" 15 "custodian $SECOND_LOST's record"; say "handoff/record-taken-custodian-$SECOND_LOST" now
    # On Compute Engine both are deleted as A and R1 were; a custodian in
    # another cloud, by that cloud's own API (clouds.sh, afar_destroy).
    if [ -n "$(zone_of "$(custodian "$SECOND_LOST")")" ]; then
      destroy "$STANDBY" "$(custodian "$SECOND_LOST")" > "$EVIDENCE/operator-destroy-2.txt" 2>&1 || true
    else
      { destroy "$STANDBY"; afar_destroy "$SECOND_LOST"; } > "$EVIDENCE/operator-destroy-2.txt" 2>&1 || true
    fi
    log "== 8d. what machines $GIVE_2 do, each by itself: decide on B's silence, and give the key to C (up to 40 min)"
    for i in $GIVE_2; do wait_obj "progress/custodian-$i-restored-2" 40 "machine $i to see the restore at C confirmed"; done
    wait_obj progress/standby-c-restored 20 "C to say what it restored"
    log "   C restored: $(gcloud storage cat "gs://$BUCKET/progress/standby-c-restored" --project "$PROJECT" 2>/dev/null)"
  fi
  say handoff/wrap-up now
  if [ "$MODE" = replace ]; then
    for i in $GIVE_2; do wait_obj "out/custodian-$i/DONE" 10 "machine $i to finish"; done
    wait_obj out/standby-c/DONE 20 "C to finish"
  else
    for i in $LEFT $SPARES; do wait_obj "out/custodian-$i/DONE" 10 "custodian $i to finish"; done
  fi
elif [ "$MODE" = replace-alone ]; then
  log "   custodian $ALONE alone: it decides and releases its share, which is no key; its decision runs out its life ($LIFE), and it is a custodian still (up to 15 min)"
  wait_obj "progress/custodian-$ALONE-released" 10 "custodian $ALONE to release its share"
  wait_obj progress/standby-released 5 "the standby to say what it holds of that share"
  wait_obj "progress/custodian-$ALONE-act-one" 15 "custodian $ALONE's decision to run out"
  wait_obj progress/standby-act-one 5 "the standby to say what it holds with that decision run out"
  log "   between its decisions custodian $ALONE holds custodians $LOST_WITH lost, and finds neither decided lost: no other custodian holds them so"
  wait_obj "progress/custodian-$ALONE-holds-lost" 15 "custodian $ALONE to hold custodians $LOST_WITH lost, by its own log"
  wait_obj "progress/custodian-$ALONE-not-decided" 15 "custodian $ALONE to find custodians $LOST_WITH not decided lost"
  wait_obj "progress/custodian-$ALONE-decided-again" 15 "custodian $ALONE to decide again while the primary is silent"
  for i in $LEFT $SPARES; do log "   machine $i: $(said "$i")"; done
  say handoff/wrap-up now
  for i in $LEFT $SPARES; do wait_obj "out/custodian-$i/DONE" 10 "machine $i to finish"; done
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
elif [ "$MODE" = word ]; then
  log "   custodians $LEFT come back, each with the copy of the outbox it had: generation 1, and the sentinel's word that names it"
  say handoff/back now
  for i in $LEFT; do wait_obj "progress/custodian-$i-back" 5 "custodian $i to be back"; done
  log "   the path to the standby does not carry the sentinel's words: each sees the silence, decides, comes to the standby, is named the later word under the standby's chip, and cannot read it (up to 20 min)"
  for i in $LEFT; do wait_obj "progress/custodian-$i-unread" 20 "custodian $i to be named a word of the sentinel's and kept from it"; done
  # And each comes again, several times over, with the path closed still.
  sleep 75
  for i in $LEFT; do
    fetch "progress/custodian-$i-unread" "$BUILD/unread-$i" && log "   custodian $i could not read the word the standby named: $(cat "$BUILD/unread-$i")"
  done
  say handoff/snapshot now
  wait_obj progress/standby-snapshot 5 "the standby to say what it holds with the path closed"
  log "   the path is opened: it carries the sentinel's words too"
  say handoff/open now
  wait_obj progress/standby-opened 5 "the path to be opened"
  for i in $LEFT; do wait_obj "out/custodian-$i/DONE" 30 "custodian $i to finish"; done
  say handoff/wrap-up now
else
  for i in $LEFT; do wait_obj "out/custodian-$i/DONE" 30 "custodian $i to finish"; done
  say handoff/wrap-up now
fi
[ "$MODE" = replace ] || wait_obj out/standby/DONE 20 "the standby to finish"

log "== 9. the record"
if [ "$LAYOUT" = three-clouds ]; then
  # The postman has carried the custodians' records: it is told to stop,
  # and sends its own.
  say handoff/postman-stop now
  wait_obj out/postman/DONE 5 "the postman to finish" || log "   the postman did not finish: its record is not in this one"
fi
{ echo "primary=$(has out/primary/DONE && echo DONE || echo NONE)"
  for i in 1 2 3 $SPARES; do
    if has "out/custodian-$i/DONE"; then echo "custodian-$i=DONE"; elif has "out/custodian-$i/LOST"; then echo "custodian-$i=LOST"; else echo "custodian-$i=NONE"; fi
  done
  if has out/standby/DONE; then echo standby=DONE; elif has out/standby/LOST; then echo standby=LOST; else echo standby=NONE; fi
  [ "$MODE" != replace ] || echo "standby-c=$(has out/standby-c/DONE && echo DONE || echo NONE)"
  [ "$MODE" != replace-stranger ] || echo "stranger=$(has out/stranger/DONE && echo DONE || echo NONE)"
  [ "$LAYOUT" != three-clouds ] || echo "postman=$(has out/postman/DONE && echo DONE || echo NONE)"; } > "$EVIDENCE/legs.txt"
for leg in $LEGS; do collect "$leg"; done
# shellcheck disable=SC2046  # the names are split into words on purpose
for n in "$STANDBY" $(for i in $LEFT $SPARES; do custodian "$i"; done) "$STANDBY_C" "$STRANGER"; do
  z="$(zone_of "$n")"; [ -n "$z" ] || continue   # a custodian in another cloud, or a machine this run did not boot
  gcloud compute instances describe "$n" --project "$PROJECT" --zone "$z" \
    --format='yaml(name,zone.basename(),machineType.basename(),cpuPlatform,confidentialInstanceConfig,shieldedInstanceConfig,status,creationTimestamp)' > "$EVIDENCE/${n%-"$LOW"}-instance.txt" 2>&1 || true
done
[ "$LAYOUT" != three-clouds ] || afar_records -end
# The checks are a script of their own: a record can be held to them again.
if VG_RUNNER_NAMES="$RUNNER_NAMES" bash "$HERE/check.sh" "$EVIDENCE" 2>&1 | tee -a "$RUNLOG"; then RESULT=PASS; fi

log "== evidence: ${EVIDENCE#"$ROOT"/}"
if [ "$RESULT" = PASS ]; then log "RESULT: PASS"; else log "RESULT: FAIL"; exit 1; fi
