#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The fleet ring on real hardware (ADR 0044, ADR 0045, ADR 0046). A model
# runs on one server of five and is lost with it. Three custodians, each on a
# machine of its own, choose the next server by the operator's rule and
# release their shares of the key there. The model goes on, and nobody acts.
#
# The machines, each an AMD SEV-SNP guest (clouds.sh):
#   three-clouds   servers 1, 4 and 5 on Google Cloud, server 2 on AWS and
#                  server 3 on Azure, with a custodian in each of the clouds
#   one-cloud      all eight on Google Cloud
#   The modes stranger and replace take one machine more, on Google Cloud.
#
# The run:
#   1. builds the programs for the machines and for the operator, who is this
#      computer;
#   2. reads Google Cloud's quotas, and makes nothing when the machines do not
#      fit; makes the machines, each reached under keys made for the run;
#   3. has each machine make its keys, seal them and print its identity;
#   4. signs the operator's policy, and gives every machine AMD's certificates
#      for all the chips;
#   5. starts the servers, the custodians and the operator's console;
#   6. runs the mode, as dry-run.sh does without a cloud (modes.sh);
#   7. gathers the record in evidence/<layout>/<mode>/<stamp>/ and checks it
#      (check.sh);
#   8. removes every machine and rule, also after a failure.
#
# It ends with 0 when its last line says PASS, and with 1 otherwise: also when
# the clouds still list something of the run.
#
# Needs gcloud, signed in, Go, git, python3, ssh, rsync, curl and openssl, and
# for three-clouds aws and az, signed in. The mode ring takes 65 minutes, any
# other 23 to 44; in one cloud ring takes 84, and any other 23 to 40.
#
# Usage: VG_GCP_PROJECT=<project> run.sh <mode> <three-clouds|one-cloud>
#   <mode> is ring, stale, split, stranger, stop, lift, cut, replace or renew:
#   dry-run.sh and README.md say what each does.
#   VG_MAX_RUN   the minutes after which each cloud ends a machine of the run
#                by itself, should this computer go down first: 240 unless
#                given, and under a day
#   VG_TEMPO     how many times longer than on one computer a mode waits: 6
#                unless given
#   VG_AWS_REGION, VG_AZURE_LOCATION, VG_AZURE_ZONES, VG_AZURE_ROUNDS
#                where machines are asked for (clouds.sh)
# shellcheck source-path=SCRIPTDIR
set -euo pipefail
MODE="${1:-}" LAYOUT="${2:-}"
case "$MODE" in
  ring | stale | split | stranger | stop | cut | lift | replace | renew) ;;
  *) sed -n '2,/^set -euo/p' "$0" | sed '$d'; exit 2 ;;
esac
case "$LAYOUT" in one-cloud | three-clouds) ;; *) sed -n '2,/^set -euo/p' "$0" | sed '$d'; exit 2 ;; esac
PROJECT="${VG_GCP_PROJECT:?run.sh: VG_GCP_PROJECT names the Compute Engine project}"
MAX_RUN="${VG_MAX_RUN:-240}"
case "$MAX_RUN" in 0* | *[!0-9]*) false ;; *) [ "$MAX_RUN" -lt 1440 ] ;; esac ||
  { echo "run.sh: VG_MAX_RUN is the minutes, from 1 to 1439: $MAX_RUN" >&2; exit 2; }
KIT="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$KIT/../../.." && pwd)"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
LOW="$(echo "$STAMP" | tr '[:upper:]' '[:lower:]')"
W="$(mktemp -d)"
BUILD="$W/build"; BIN="$BUILD/host"; OP="$W/operator"
EVIDENCE="$KIT/evidence/$LAYOUT/$MODE/$STAMP"
mkdir -p "$BUILD" "$BIN" "$OP" "$EVIDENCE"
# A generation takes some four minutes on a machine (eighty steps of the
# recipe), where a dry run's takes twelve seconds: every wait of a mode is
# a workstation's, times TEMPO.
# The machines are made, and set up, at their own pace: TEMPO is 1 until
# the mode.
TEMPO=1
# The bulletins of AMD's whose fixes Azure's hosts do not show yet: the ring
# accepts their chips without them, on the record (deploy/azure).
VG_AZURE_WITHOUT="$(cat "$ROOT/deploy/azure/accept-without.txt")"
export W KIT BIN OP EVIDENCE MODE TEMPO VG_AZURE_WITHOUT
# shellcheck source=lib.sh
. "$KIT/lib.sh"
# shellcheck source=clouds.sh
. "$KIT/clouds.sh"
# What a mode needs of the run: a server provisioned and never started, V,
# whose stranger is server S's machine, and another chip (stranger); the
# machine of the reserve under a policy that names it (replace). V is a
# server pinned to its chip, of the family the other chip is of: in three
# clouds server 2 stands on EC2, pinned to its provider, and no other chip
# of Azure's is in the run — V is server 4 there.
IDLE=""; RESERVE=no
MACHINES="server-1 server-2 server-3 server-4 server-5 custodian-1 custodian-2 custodian-3"
case "$MODE:$LAYOUT" in
  stranger:one-cloud) V=2 S=3; IDLE=$V; MACHINES="$MACHINES foreign" ;;
  stranger:three-clouds) V=4 S=5; IDLE=$V; MACHINES="$MACHINES foreign" ;;
  replace:*) RESERVE=yes; export LOST_AFTER=60s; MACHINES="$MACHINES reserve-1" ;;
esac
holders() { echo custodian-1 custodian-2 custodian-3; [ "$RESERVE" = no ] || echo reserve-1; }
# ring_machines: the machines of the ring, which the policy names — the
# fleet's servers and the holders; the other chip of stranger is none: it
# has nothing of the ring's but the home it is given.
ring_machines() { for i in $SERVERS; do echo "server-$i"; done; holders; }
# script_of <machine>: the machine's script — a server's, or a holder's.
script_of() { case "$1" in server-* | foreign) echo server.sh ;; *) echo custodian.sh ;; esac; }
# equip <machine>: the programs, the kit, the AMD chains and its settings on
# the machine.
equip() {
  local m="$1" progs p f c
  ssh_to "$m" "mkdir -p $HOME_ON/live $KIT_ON $BIN_ON /opt/fr/training-continuity /opt/fr/gcp-failover"
  # A server runs acp-bootstrap and arms its sentinel with acpctl; a
  # custodian runs sagvd and makes its keys with keygen, and its audit log
  # is read with acpctl.
  case "$m" in server-* | foreign) progs="acp-bootstrap acpctl" ;; *) progs="sagvd keygen acpctl" ;; esac
  for p in $progs; do put "$m" "$BUILD/$p" "../bin/$p"; done
  ssh_to "$m" "chmod 755 $BIN_ON/*"
  for f in "$KIT"/*.sh "$KIT"/*.py; do put "$m" "$f" "../kit/$(basename "$f")"; done
  put "$m" "$KIT/../training-continuity/recipe.sh" ../training-continuity/recipe.sh
  put "$m" "$KIT/../gcp-failover/common.sh" ../gcp-failover/common.sh
  for c in "$BUILD"/amd-*.pem; do put "$m" "$c" "$(basename "$c")"; done
  case "$m" in
    server-*) { echo "VG_INDEX='${m#server-}'"; echo "VG_PORTS='8443 8080'"; } > "$W/env.$m" ;;
    foreign) { echo "VG_INDEX='$V'"; echo "VG_PORTS='8443 8080'"; } > "$W/env.$m" ;;
    *) { echo "VG_KID='$m'"; echo "VG_PORTS='9443 9080 9081 8444 8445'"; echo "VG_RESERVE='$RESERVE'"; } > "$W/env.$m" ;;
  esac
  { echo "VG_BIN='$BIN_ON'"; echo "VG_TEE='$(family_of "$m")'"; echo "VG_ADDR='$(cat "$W/ip.$m")'"; echo "VG_LISTEN='0.0.0.0'"; echo "VG_AZURE_WITHOUT='$VG_AZURE_WITHOUT'"; } >> "$W/env.$m"
  put "$m" "$W/env.$m" env
}
# look_at <machine>: its chip looked at, and a server's processor named. It
# fails, and says why in the machine's words, when the chip could not be read.
look_at() {
  local m="$1"
  on "$m" "$(script_of "$m")" chip > "$W/$m-chip.txt" 2>&1 ||
    { echo "it could not be read: $(tr -s '\n ' '  ' < "$W/$m-chip.txt" | tail -c 600)"; return 1; }
  [ "${m%%-*}" != server ] || on "$m" server.sh processor > "$W/processor.$m"
}
# settle <machine>: a machine on Azure, on a host the ring can have. The host
# is Azure's to choose: where it cannot have one, or a zone makes no
# machine, the run gives the machine up and asks for another in the next
# zone, each time on the record; anything else that goes wrong ends the run.
# A machine given up stands until the next one is made: Azure cannot choose
# its place on that host again.
settle() {
  local m="$1" round why given_up=""
  for round in $(seq 1 "$AZ_ROUNDS"); do
    if up "$m" "$round"; then
      azure_drop "$given_up"; given_up=""
      known "$m"
      wait_for 600 "$m to answer over ssh by a host key the run knows" reach "$m"
      equip "$m"
      why="$(unfit "$m")" || { note "FAILED: $m's chip: $why"; log "FAILED: $m's chip: $why"; return 1; }
      if [ -z "$why" ]; then
        note "$m: the verifier takes the chip of its host, in $AZ_LOCATION zone $(azure_zone "$round"), round $round"
        return 0
      fi
      note "$m: the host Azure chose in $AZ_LOCATION zone $(azure_zone "$round"), round $round, is not taken: $why"
      log "   $m: the host Azure chose is not taken, and the run asks for another: $why"
      close_channel "$m"
      given_up="$(cat "$W/azure-rg.$m")"
    else
      note "$m: $AZ_LOCATION zone $(azure_zone "$round") made no machine in round $round"
      azure_drop "$given_up"; given_up=""
      azure_drop "$(cat "$W/azure-rg.$m")"
      sleep 60
    fi
  done
  note "FAILED: in $round rounds Azure chose no host for $m whose chip the verifier takes"
  return 1
}
# unfit <machine>: why the ring cannot have the host of a machine on Azure:
# its chip is of an AMD product the kit has no chain of; its firmware is so
# old that the report does not say which chip it is of, and the verifier
# refuses such a one; or in the verifier's words, its report lacks what a
# bulletin of AMD's names, and the bulletin is none of those the ring accepts
# Azure's chips without. Nothing, where it can. It fails, and says why, when
# the chip could not be looked at.
unfit() {
  local m="$1" said
  if ! said="$(look_at "$m")"; then
    echo "$said"
    case "$said" in *"no product this kit knows"* | *"does not say which chip it is of"*) return 0 ;; *) return 1 ;; esac
  fi
  if ! said="$(on "$m" "$(script_of "$m")" prefetch 2>&1)"; then
    echo "$said" | tr -s '\n ' '  ' | cut -c1-600
    case "$said" in *"shows no fix for AMD-SB-"*) return 0 ;; *) return 1 ;; esac
  fi
}
# In ring the candidate of the move of turn 1 falls behind by its machine's
# memory: the rule asks a server to have MIN_MEMORY free, and the run leaves
# the candidate's machine KEEP_FREE (degrade, below).
MIN_MEMORY=$((4 << 30)) KEEP_FREE=$((2 << 30))
[ "$MODE" != ring ] || export FLEET_MIN_MEMORY="$MIN_MEMORY"
RESULT=FAIL

# shellcheck source=../drop.sh
. "$KIT/../drop.sh"
cleanup() {
  cleaning "$KIT"
  # The mirror's loop ends, and is waited for: the shell says nothing of
  # its end in the run's log.
  [ ! -f "$W/mirror.pid" ] || { kill "$(cat "$W/mirror.pid")" 2> /dev/null; wait "$(cat "$W/mirror.pid")" 2> /dev/null; }
  close_channels
  [ ! -d "$OP/console" ] || close_console
  # A run that ended before its record keeps what the mirror held of each
  # machine — its public records and its daemons' logs, no bundle and no
  # key —, and the operator's public files.
  if [ ! -e "$W/recorded" ]; then
    for m in $MACHINES; do [ ! -d "$W/$m" ] || { mkdir -p "$EVIDENCE/$m"; cp -R "$W/$m/." "$EVIDENCE/$m/"; }; done
    mkdir -p "$EVIDENCE/operator"
    for f in policy.json policy-issue.txt policy-verify.txt policy-2.json policy-2-issue.txt policy-2-verify.txt fleet.txt custodians.txt \
      word-cas.pem fleet-cas.pem anchors.json operator.pem fleet.vgpass fleet-2.vgpass; do
      [ ! -f "$OP/$f" ] || cp "$OP/$f" "$EVIDENCE/operator/"
    done
    cp "$OP"/identity-*.json "$OP"/stop-*.json "$EVIDENCE/operator/" 2> /dev/null
  fi
  step "8. the machines removed, and every rule"
  if down; then note "nothing of the run is left in the clouds"; else note "FAILED: the clouds list what the run made: $(cat "$EVIDENCE/left-after-the-run.txt")"; RESULT=FAIL; fi
  ( cd "$EVIDENCE" && python3 "$ROOT/scripts/hardware-test/redact-record.py" . && find . -type f ! -name sha256sums.txt -exec shasum -a 256 {} + | sort -k2 > sha256sums.txt )
  echo "RUN ($MODE, $LAYOUT): $RESULT — the record: $EVIDENCE"
  rm -rf "$W"
  # The run's status is its result, as a dry run's is.
  [ "$RESULT" = PASS ] || exit 1
}
trap cleanup EXIT

# --- 1. the programs ------------------------------------------------------------------------------------------------
step "1. the programs, built from $(git -C "$ROOT" rev-parse --short HEAD): linux/amd64 for the machines, and this machine's acpctl, keygen and vgconsole for the operator"
echo "$MODE" > "$EVIDENCE/mode.txt"; echo "$LAYOUT" > "$EVIDENCE/layout.txt"
git -C "$ROOT" rev-parse HEAD > "$EVIDENCE/code-rev.txt"
git -C "$ROOT" status --porcelain -- cmd internal go.mod go.sum workers/genome scripts/hardware-test/fleet-ring \
  scripts/hardware-test/training-continuity/recipe.sh scripts/hardware-test/gcp-failover/common.sh \
  ':(exclude)scripts/hardware-test/fleet-ring/evidence' > "$EVIDENCE/code-dirty.txt"
( cd "$ROOT" && export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=status.showUntrackedFiles GIT_CONFIG_VALUE_0=no
  for p in acp-bootstrap sagvd acpctl; do CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "$BUILD/$p" "./cmd/$p"; done
  CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "$BUILD/keygen" ./cmd/acp-keygen
  for p in acpctl vgconsole; do go build -trimpath -o "$BIN/$p" "./cmd/$p"; done
  go build -trimpath -o "$BIN/keygen" ./cmd/acp-keygen )
COPYFILE_DISABLE=1 tar --no-xattrs -czf "$BUILD/worker.tgz" -C "$ROOT/workers/genome" --exclude __pycache__ --exclude .pytest_cache \
  vg_genome requirements.txt requirements-ci.lock requirements-cuda.lock requirements-torch-cpu.lock requirements-torch-cu126.lock examples
# The AMD chains the machines' reports are signed under: Milan's from the
# record the Compute Engine kits made, EC2's VLEK chain from the aws-sev-snp
# kit's, Genoa's and Turin's as the verifiers' tests hold them. A verifier
# takes none on trust: the root of each is one the binary pins (ADR 0024).
cp "$ROOT/test/corpus/sev-snp/chains/Milan.pem" "$BUILD/amd-milan-cert_chain.pem"
cp "$ROOT/test/corpus/sev-snp/chains/Milan-vlek.pem" "$BUILD/amd-milan-vlek-cert_chain.pem"
cp "$ROOT/internal/shared/tee/testdata/amd/kds-Genoa-cert_chain.pem" "$BUILD/amd-genoa-cert_chain.pem"
cp "$ROOT/internal/shared/tee/testdata/amd/kds-Turin-cert_chain.pem" "$BUILD/amd-turin-cert_chain.pem"
( cd "$BUILD" && shasum -a 256 acp-bootstrap sagvd acpctl keygen worker.tgz amd-*.pem host/* ) > "$EVIDENCE/binaries.sha256"
( cd "$KIT" && shasum -a 256 -- *.sh *.py ../training-continuity/recipe.sh ../gcp-failover/common.sh ) > "$EVIDENCE/kit.sha256"

# --- 2. the machines ------------------------------------------------------------------------------------------------
step "2. the machines ($LAYOUT), each on its chip, reached by the run's key alone"
if fits $MACHINES > "$EVIDENCE/quotas.txt"; then
  note "the machines fit Compute Engine's quotas, with room left for one more of four vCPUs"
else
  cat "$EVIDENCE/quotas.txt"; note "FAILED: the machines do not fit Compute Engine's quotas with room left for one more of four vCPUs"; exit 1
fi
MYIP="$(curl -sS https://checkip.amazonaws.com | tr -d '[:space:]')"
export VG_RUNNER_ADDRESS="$MYIP" # the record does not name it (redact-record.py)
keys $MACHINES
for m in $MACHINES; do mkdir -p "$W/$m"; done
# Azure's first: they may take several rounds, and no other machine of the
# run stands and waits meanwhile.
for m in $MACHINES; do [ "$(cloud_of "$m")" != azure ] || settle "$m"; done
for m in $MACHINES; do [ "$(cloud_of "$m")" = azure ] || { up "$m"; known "$m"; }; done
open $MACHINES
for m in $MACHINES; do echo "$m $(where "$m")"; done > "$EVIDENCE/machines.txt"
for m in $MACHINES; do
  wait_for 600 "$m to answer over ssh by a host key the run knows" reach "$m"
done
# A machine on EC2 ends by its own power-off, scheduled once its
# cloud-config has run: the run sees it stand. Compute Engine and Azure
# take their ends when the machine is made (clouds.sh).
for m in $MACHINES; do
  [ ! -f "$W/aws-id.$m" ] || wait_for 300 "$m to have its power-off after $MAX_RUN minutes scheduled" \
    ssh_to "$m" "shutdown --show > /dev/null 2>&1"
done
step "   the programs, the kit and the AMD chains on every machine; the model's runtime on every server"
for m in $MACHINES; do
  [ "$(cloud_of "$m")" != azure ] || continue
  equip "$m"
  why="$(look_at "$m")" || { note "FAILED: $m's chip: $why"; log "FAILED: $m's chip: $why"; exit 1; }
done
for i in $SERVERS; do echo "server $i: $(cat "$W/processor.server-$i")"; done > "$EVIDENCE/processors.txt"
for i in $SERVERS; do
  put "server-$i" "$BUILD/worker.tgz" worker.tgz
  ( rc=0; on "server-$i" server.sh runtime > "$W/server-$i-runtime.txt" 2>&1 || rc=$?; echo "$rc" > "$W/server-$i-runtime.rc" ) &
done
wait
for i in $SERVERS; do [ "$(cat "$W/server-$i-runtime.rc")" = 0 ] || { note "FAILED: server $i's model runtime: $(tail -3 "$W/server-$i-runtime.txt")"; exit 1; }; done
note "the model's runtime on every server"

# --- 3. the operator's keys, and each machine's own ---------------------------------------------------------------
step "3. the operator's keys; each server's sentinel key, arming, sealed keys and identity — server 1's first generation"
OP="$OP" BIN="$BIN" bash "$KIT/operator.sh" keys
for i in $SERVERS; do
  m="server-$i"
  for f in shared/tls/ca.crt acp-compute/tls/client.crt acp-compute/tls/client.key; do put "$m" "$OP/tree/$f" "tree/$f"; done
  put "$m" "$OP/transport/api_token" api_token
  put "$m" "$OP/operator.pem" operator.pem
  on "$m" server.sh provision
  get "$m" identity.json "$OP/identity-$m.json"
  get "$m" server.crt "$W/$m-server.crt"
done
for i in $SERVERS; do cat "$W/server-$i-server.crt"; done > "$OP/fleet-cas.pem"
for i in $SERVERS; do put "server-$i" "$OP/fleet-cas.pem" fleet-cas.pem; done
anchors servers
step "   each custodian's keys, sealed, its escrow and its identity"
for m in $(holders); do
  put "$m" "$OP/anchors.json" anchors.json
  put "$m" "$OP/fleet-cas.pem" fleet-cas.pem
  put "$m" "$OP/operator.pem" operator.pem
  put "$m" "$OP/stop-1.json" stop.json
  for f in client.crt client.key api_token; do put "$m" "$OP/transport/$f" "transport/$f"; done
  on "$m" custodian.sh provision
  get "$m" identity.json "$OP/identity-$m.json"
  get "$m" word-ca.pem "$W/$m-word-ca.pem"
done

# --- 4. the policy --------------------------------------------------------------------------------------------------
rule="the rule by default"
[ "$MODE" != ring ] || rule="the rule by default but for the memory a server must have free"
step "4. the operator's policy: the fleet of five, each pinned to its chip — or on EC2 its provider —, the three custodians, $rule"
: > "$OP/fleet.txt"; : > "$OP/custodians.txt"; : > "$OP/reserve.txt"
for i in $SERVERS; do
  m="server-$i" pin=""
  chip="$(json "$OP/identity-$m.json" 'd.get("chip_id_hex", "")')" csp="$(json "$OP/identity-$m.json" 'd.get("csp_id", "")')"
  [ -z "$chip" ] || pin=",chip=$chip"
  [ -z "$csp" ] || pin=",csp=$csp"
  echo "identity=$OP/identity-$m.json,endpoint=https://$(cat "$W/ip.$m"):8443,place=$(place_of "$m"),label=server $i,arming=$(get "$m" arming.txt /dev/stdout)$pin" >> "$OP/fleet.txt"
done
for m in custodian-1 custodian-2 custodian-3; do
  echo "identity=$OP/identity-$m.json,endpoint=https://$(cat "$W/ip.$m"):8444,place=$(place_of "$m")" >> "$OP/custodians.txt"
done
[ "$RESERVE" = no ] || echo "identity=$OP/identity-reserve-1.json,endpoint=https://$(cat "$W/ip.reserve-1"):8444,place=$(place_of reserve-1)" >> "$OP/reserve.txt"
OP="$OP" BIN="$BIN" bash "$KIT/operator.sh" policy "the fleet-ring kit on machines: $MODE, $LAYOUT"
for m in $(holders); do echo "$m=$(cat "$W/ip.$m"):8445"; done > "$OP/consoles.txt"
for m in $(holders); do cat "$W/$m-word-ca.pem"; done > "$OP/word-cas.pem"
anchors all
for m in $(ring_machines); do
  put "$m" "$OP/policy.json" policy.json
  put "$m" "$OP/word-cas.pem" word-cas.pem
  put "$m" "$OP/anchors.json" anchors.json
  on "$m" "$(script_of "$m")" registry
done
step "   every chip's certificate from AMD, ahead: each machine on Compute Engine and Azure fetches its own, and every machine holds them all"
mkdir -p "$W/vcek"
for m in $(ring_machines); do
  case "$(family_of "$m")" in
    gcp-sev-snp | gcp-sev-snp-vtpm | azure-sev-snp)
      on "$m" "$(script_of "$m")" prefetch || { note "FAILED: $m could not fetch its chip's certificate from AMD"; exit 1; }
      ssh_to "$m" "tar -C $HOME_ON/vcek-cache -cf - ." | tar -C "$W/vcek" -xf - ;;
  esac
done
# EC2's reports carry their VLEK, and no machine there keeps a cache.
for m in $(ring_machines); do
  [ "$(family_of "$m")" = aws-sev-snp ] || COPYFILE_DISABLE=1 tar --no-xattrs -C "$W/vcek" -cf - . |
    ssh_to "$m" "tar -C $HOME_ON/vcek-cache --no-same-owner --no-overwrite-dir -xf -"
done
( cd "$W/vcek" && ls ) > "$EVIDENCE/certificates.txt"
note "every machine of the ring holds the certificates of its chips on Compute Engine and Azure: $(wc -l < "$EVIDENCE/certificates.txt" | tr -d ' ')"

# --- 5. the ring starts ---------------------------------------------------------------------------------------------
step "5. the servers start, and the custodians; the ring starts on server 1"
mirror $MACHINES
for m in $MACHINES; do
  wait_for 60 "the mirror to hold $m's records" test -f "$W/$m/units.txt" || { tail -3 "$W/mirror-$m.err" 2> /dev/null; exit 1; }
done
ready() { ssh_to "$1" "curl -sf http://127.0.0.1:8080/readyz > /dev/null"; }
# begin <machine>: the daemon of a machine of the ring, on what its home holds.
begin() {
  case "$1" in
    server-*) start "$1" acp-bootstrap "$BIN_ON/acp-bootstrap" -config "$HOME_ON/config.json" ;;
    *) start "$1" sagvd "$BIN_ON/sagvd" failover -config "$HOME_ON/sagvd.json" -policy "$HOME_ON/policy.json" -poll 1s -report "$HOME_ON/report.json" ;;
  esac
}
for i in $SERVERS; do
  case " $IDLE " in *" $i "*) note "server $i is provisioned and named by the policy, and not started"; continue ;; esac
  begin "server-$i"
  wait_for 120 "server $i to say it is ready" ready "server-$i"
done
# cut: what cuts a listener off is the machine's own packet filter.
if [ "$MODE" = cut ]; then
  for m in server-1 $(holders); do ssh_to "$m" "command -v iptables > /dev/null" || { note "FAILED: $m has no iptables, which cut cuts its listener with"; exit 1; }; done
fi
for m in $(holders); do begin "$m"; done
open_console
wait_for 300 "every custodian to hold its share of a generation server 1 sealed in turn 0" held_by_all 1 0
on_screen 1

# --- 6. the mode ----------------------------------------------------------------------------------------------------
# A generation takes some four minutes on a machine (eighty steps of the
# recipe), where a dry run's takes twelve seconds: every wait of the mode
# is a workstation's, times TEMPO.
#
# processor_of, degrade_by, degrade, short_of_memory, mend (ring): each
# server's processor as its statement names it; the candidate of the move
# of turn 1 falls behind by its machine's memory — a process of the kit's
# (hog.py, out of the units a hold stops, the first the system ends should
# it run short) leaves it KEEP_FREE of the MIN_MEMORY the rule asks —, the
# others by their copy.
processor_of() { cat "$W/processor.server-$1"; }
degrade_by() { if [ "$1" = 1 ]; then echo memory; else echo copy; fi; }
degrade() {
  case "$1" in
    copy) on "server-$2" server.sh stop-copies "$(sentinel_of "$3")-p1-t$4"; note "server $2's copy of the chain of turn $4 takes nothing more" ;;
    memory)
      ssh_to "server-$2" "systemd-run --unit fr-hog -p OOMScoreAdjust=1000 python3 $KIT_ON/hog.py $KEEP_FREE" > /dev/null
      note "a process of the kit's holds server $2's memory: its machine keeps $KEEP_FREE bytes free, of the $MIN_MEMORY the rule asks"
      ;;
  esac
}
# MemAvailable in kB, as the system says it: no number of awk's in between.
short_of_memory() { [ "$(ssh_to "server-$1" "awk '/^MemAvailable:/ { print \$2 }' /proc/meminfo")" -lt $((MIN_MEMORY / 1024)) ]; }
mend() {
  case "$1" in
    copy) on "server-$2" server.sh mend-copies "$(sentinel_of "$3")-p1-t$4" ;;
    memory) ssh_to "server-$2" "systemctl stop fr-hog"; note "server $2's memory is let go" ;;
  esac
}
# cut_off_primary / join_custodians (cut): as the dry run's relays are cut —
# no connection taken at the address the policy names, and each one carried
# ended at once —, the listener the policy names refuses every packet with
# a reset, on server 1 and on every custodian; the custodians' take packets
# again, server 1's stays cut.
cut_rule() { echo "INPUT -p tcp --dport $1 -j REJECT --reject-with tcp-reset"; }
cut_off_primary() {
  local m
  ssh_to server-1 "iptables -I $(cut_rule 8443)"
  for m in $(holders); do ssh_to "$m" "iptables -I $(cut_rule 8444)"; done
  note "the listeners the policy names of server 1 and of every custodian are cut: every packet to them is refused with a reset"
}
join_custodians() {
  local m
  for m in $(holders); do ssh_to "$m" "iptables -D $(cut_rule 8444)"; done
  note "the custodians' listeners take packets again; server 1's stays cut"
}
# foreign_server / foreign_refused / stranger_at_victim (stranger): another
# chip, the machine foreign, given server V's home whole — its
# configuration, its sealed files, its sentinel's key —, streamed from V's
# machine to it through the run's channel and written nowhere between; it
# is to end by itself. Server S's machine answers at V's address: the kit's
# relay on V's machine carries what comes there to S's own listener, and
# what answers is S, under the certificate of its own address.
foreign_server() {
  ssh_to "server-$V" "tar -C $HOME_ON -cf - ." | ssh_to foreign "mkdir -p $HOME_ON && tar -C $HOME_ON -xf -"
  touch "$W/foreign/stopped"
  start foreign acp-bootstrap "$BIN_ON/acp-bootstrap" -config "$HOME_ON/config.json"
}
# On a real chip a server's secrets are sealed to it (seal-keys), its
# sentinel's key among them: the other chip, given V's home, cannot open
# them, and stops there — where a dry run, with nothing sealed, is turned
# away by the policy's pin.
foreign_refused() {
  ! grep -q "^vg-acp-bootstrap.service active$" "$W/foreign/units.txt" 2> /dev/null &&
    grep -q "this host does not open it" "$W/foreign/live/acp-bootstrap.log" 2> /dev/null
}
answers_as() { ssh_to "server-$1" "openssl s_client -connect 127.0.0.1:8443 < /dev/null 2> /dev/null | openssl x509 -noout -subject | grep -q 'CN *= *server-$2\$'"; }
stranger_at_victim() {
  ssh_to "server-$V" "mkdir -p $HOME_ON/relay && echo $(cat "$W/ip.server-$S"):8443 > $HOME_ON/relay/target"
  start "server-$V" relay python3 "$KIT_ON/relay.py" --listen 0.0.0.0:8443 --target "$HOME_ON/relay/target" --cut "$HOME_ON/relay/cut" --log "$HOME_ON/live/relay.jsonl"
  wait_for 60 "server $S's machine to answer at server $V's address" answers_as "$V" "$S"
}
# word_of <machine> (replace): the word the machine answers with at the
# address the policy names it at, held to the operator's bundle of the
# custodians' certificates — asked from server 1's machine: the runner's
# own address is not one the machines' listeners take.
word_of() { ssh_to server-1 "curl -sS --fail --max-time 5 --cacert $HOME_ON/word-cas.pem https://$(cat "$W/ip.$1"):8444/v1/custody/word"; }
TEMPO="${VG_TEMPO:-6}"
echo "$TEMPO" > "$EVIDENCE/tempo.txt"
# shellcheck source=modes.sh
. "$KIT/modes.sh"
"mode_$MODE"

# --- 7. the record --------------------------------------------------------------------------------------------------
step "7. the record: the operator's, each machine's public records and logs; the custodians' logs once they are stopped"
close_console
cp "$OP"/policy*.json "$OP"/policy*.txt "$OP"/fleet.txt "$OP"/custodians.txt "$OP"/identity-*.json "$OP"/stop-*.json \
  "$OP/word-cas.pem" "$OP/fleet-cas.pem" "$OP/anchors.json" "$OP"/fleet*.vgpass "$EVIDENCE/operator/"
for m in $(holders); do mkdir -p "$EVIDENCE/$m"; cp "$W/$m/report.json" "$EVIDENCE/$m/" 2> /dev/null || true; done
for m in $(holders); do stop_machine "$m"; done
echo "$SET" > "$EVIDENCE/set.txt"
for m in $(holders); do
  d="$EVIDENCE/$m"
  for f in identity.json sagvd.json live/sagvd.log; do get "$m" "$f" "$d/$(basename "$f")"; done
  ssh_to "$m" "$BIN_ON/acpctl audit query --audit $HOME_ON/xcc-audit.db --limit 0 --json" > "$d/audit-events.jsonl"
  json "$d/identity.json" 'd["audit_public_key_pem"].rstrip()' > "$d/audit-public-key.pem"
  put "$m" "$d/audit-public-key.pem" audit.pem
  ssh_to "$m" "$BIN_ON/acpctl audit verify --audit $HOME_ON/xcc-audit.db --audit-pubkey $HOME_ON/audit.pem --audit-kid $m-audit --json" > "$d/audit-verify.json"
  get "$m" xcc-audit.db "$d/xcc-audit.db"
done
for i in $SERVERS; do
  m="server-$i" d="$EVIDENCE/server-$i"
  mkdir -p "$d"
  for f in identity.json armed.json config.json live/acp-bootstrap.log live/pip-freeze.txt live/first-genome.json live/train.json live/relay.jsonl; do
    # A destroyed machine's are what the mirror held while it lived: should
    # it come back, its disk holds what the crash left of the newest lines.
    if [ -e "$W/$m/destroyed" ]; then
      [ ! -f "$W/$m/$f" ] || cp "$W/$m/$f" "$d/$(basename "$f")"
    else
      get "$m" "$f" "$d/$(basename "$f")" 2> /dev/null || rm -f "$d/$(basename "$f")"
    fi
  done
  [ ! -d "$W/$m/chains" ] || cp -R "$W/$m/chains" "$d/chains"
done
# The other chip's start (stranger).
case " $MACHINES " in *" foreign "*) mkdir -p "$EVIDENCE/foreign"; get foreign live/acp-bootstrap.log "$EVIDENCE/foreign/acp-bootstrap.log" ;; esac
touch "$W/recorded"
( cd "$EVIDENCE" && python3 "$ROOT/scripts/hardware-test/redact-record.py" . && find . -type f ! -name sha256sums.txt -exec shasum -a 256 {} + | sort -k2 > sha256sums.txt )
if bash "$KIT/check.sh" "$EVIDENCE"; then RESULT=PASS; fi
