#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The fleet-ring kit on machines of the clouds: the ring's five servers and
# three custodians on real chips, the model on the servers, and a mode run on
# them as dry-run.sh runs it on a workstation — the same machine scripts,
# the same modes, the same record and check.sh. Every machine and rule it
# makes it removes, on the record, whatever the run comes to.
#
#   run.sh <mode> one-cloud      every machine on Compute Engine: the rehearsal
#   run.sh <mode> three-clouds   the stage's fleet: servers on Compute Engine,
#                                EC2 and Azure, a custodian in each of the three
#
# The modes on machines: ring (the acceptance), stale, stop, lift, split.
#
# VG_GCP_PROJECT names the project; the AWS and Azure command lines are the
# runner's, signed in. VG_MAX_RUN is the minutes after which each cloud ends
# a machine of the run by itself, should the runner go down first: 240 by
# default, under a day. The record goes in evidence/<layout>/<mode>/<stamp>.
# shellcheck source-path=SCRIPTDIR
set -euo pipefail
MODE="${1:-}" LAYOUT="${2:-}"
case "$MODE:$LAYOUT" in
  ring:one-cloud | ring:three-clouds | stale:* | stop:* | lift:* | split:*) ;;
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
export W KIT BIN OP EVIDENCE MODE TEMPO
# shellcheck source=lib.sh
. "$KIT/lib.sh"
# shellcheck source=clouds.sh
. "$KIT/clouds.sh"
IDLE=""; RESERVE=no
holders() { echo custodian-1 custodian-2 custodian-3; }
# In ring the candidate of the move of turn 1 falls behind by its machine's
# memory: the rule asks a server to have MIN_MEMORY free, and the run leaves
# the candidate's machine KEEP_FREE (degrade, below).
MIN_MEMORY=$((4 << 30)) KEEP_FREE=$((2 << 30))
[ "$MODE" != ring ] || export FLEET_MIN_MEMORY="$MIN_MEMORY"
RESULT=FAIL
MACHINES="server-1 server-2 server-3 server-4 server-5 custodian-1 custodian-2 custodian-3"

cleanup() {
  set +e
  # The mirror's loop ends, and is waited for: the shell says nothing of
  # its end in the run's log.
  [ ! -f "$W/mirror.pid" ] || { kill "$(cat "$W/mirror.pid")" 2> /dev/null; wait "$(cat "$W/mirror.pid")" 2> /dev/null; }
  close_channels
  # A run that ended before its record keeps what the mirror held of each
  # machine — its public records and its daemons' logs, no bundle and no
  # key —, and the operator's public files.
  if [ ! -e "$W/recorded" ]; then
    for m in $MACHINES; do [ ! -d "$W/$m" ] || { mkdir -p "$EVIDENCE/$m"; cp -R "$W/$m/." "$EVIDENCE/$m/"; }; done
    mkdir -p "$EVIDENCE/operator"
    for f in policy.json policy-issue.txt policy-verify.txt fleet.txt custodians.txt word-cas.pem fleet-cas.pem anchors.json operator.pem; do
      [ ! -f "$OP/$f" ] || cp "$OP/$f" "$EVIDENCE/operator/"
    done
    cp "$OP"/identity-*.json "$OP"/stop*.json "$EVIDENCE/operator/" 2> /dev/null
  fi
  step "8. the machines removed, and every rule"
  if down; then note "nothing of the run is left in the clouds"; else note "FAILED: the clouds list what the run made: $(cat "$EVIDENCE/left-after-the-run.txt")"; RESULT=FAIL; fi
  ( cd "$EVIDENCE" && python3 "$ROOT/scripts/hardware-test/redact-record.py" . && find . -type f ! -name sha256sums.txt -exec shasum -a 256 {} + | sort -k2 > sha256sums.txt )
  echo "RUN ($MODE, $LAYOUT): $RESULT — the record: $EVIDENCE"
  rm -rf "$W"
}
trap cleanup EXIT

# --- 1. the programs ------------------------------------------------------------------------------------------------
step "1. the programs, built from $(git -C "$ROOT" rev-parse --short HEAD): linux/amd64 for the machines, and this machine's acpctl and keygen for the operator"
echo "$MODE" > "$EVIDENCE/mode.txt"; echo "$LAYOUT" > "$EVIDENCE/layout.txt"
git -C "$ROOT" rev-parse HEAD > "$EVIDENCE/code-rev.txt"
git -C "$ROOT" status --porcelain -- cmd internal go.mod go.sum workers/genome scripts/hardware-test/fleet-ring \
  scripts/hardware-test/training-continuity/recipe.sh scripts/hardware-test/gcp-failover/common.sh \
  ':(exclude)scripts/hardware-test/fleet-ring/evidence' > "$EVIDENCE/code-dirty.txt"
( cd "$ROOT" && export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=status.showUntrackedFiles GIT_CONFIG_VALUE_0=no
  for p in acp-bootstrap sagvd acpctl; do CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "$BUILD/$p" "./cmd/$p"; done
  CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "$BUILD/keygen" ./cmd/acp-keygen
  go build -trimpath -o "$BIN/acpctl" ./cmd/acpctl && go build -trimpath -o "$BIN/keygen" ./cmd/acp-keygen )
COPYFILE_DISABLE=1 tar --no-xattrs -czf "$BUILD/worker.tgz" -C "$ROOT/workers/genome" --exclude __pycache__ --exclude .pytest_cache \
  vg_genome requirements.txt requirements-ci.lock requirements-cuda.lock requirements-torch-cpu.lock requirements-torch-cu126.lock examples
# The AMD chains the machines' reports are signed under: Milan's from the
# record the Compute Engine kits made, EC2's VLEK chain from the aws-sev-snp
# kit's, Genoa's and Turin's as the verifiers' tests hold them. A verifier
# takes none on trust: the root of each is one the binary pins (ADR 0024).
cp "$ROOT/scripts/hardware-test/gcp-sev-snp/keybind-evidence/20260913T222343Z/kds-vcek-cert_chain.pem" "$BUILD/amd-milan-cert_chain.pem"
cp "$ROOT/scripts/hardware-test/aws-sev-snp/evidence/20261029T164825Z/guest/amd-milan-vlek-cert_chain.pem" "$BUILD/amd-milan-vlek-cert_chain.pem"
cp "$ROOT/internal/shared/tee/testdata/amd/kds-Genoa-cert_chain.pem" "$BUILD/amd-genoa-cert_chain.pem"
( cd "$BUILD" && shasum -a 256 acp-bootstrap sagvd acpctl keygen worker.tgz amd-*.pem ) > "$EVIDENCE/binaries.sha256"
( cd "$KIT" && shasum -a 256 -- *.sh *.py ../training-continuity/recipe.sh ../gcp-failover/common.sh ) > "$EVIDENCE/kit.sha256"

# --- 2. the machines ------------------------------------------------------------------------------------------------
step "2. the machines ($LAYOUT), each on its chip, reached by the run's key alone"
if fits $MACHINES > "$EVIDENCE/quotas.txt"; then
  note "the machines fit Compute Engine's quotas, with room left for the public clock's machine"
else
  cat "$EVIDENCE/quotas.txt"; note "FAILED: the machines do not fit Compute Engine's quotas with room left for the public clock's machine"; exit 1
fi
MYIP="$(curl -sS https://checkip.amazonaws.com | tr -d '[:space:]')"
keys $MACHINES
for m in $MACHINES; do up "$m"; known "$m"; mkdir -p "$W/$m"; done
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
  ssh_to "$m" "mkdir -p $HOME_ON/live $KIT_ON $BIN_ON /opt/fr/training-continuity /opt/fr/gcp-failover"
  # A server runs acp-bootstrap and arms its sentinel with acpctl; a
  # custodian runs sagvd and makes its keys with keygen, and its audit log
  # is read with acpctl.
  case "$m" in server-*) progs="acp-bootstrap acpctl" ;; *) progs="sagvd keygen acpctl" ;; esac
  for p in $progs; do put "$m" "$BUILD/$p" "../bin/$p"; done
  ssh_to "$m" "chmod 755 $BIN_ON/*"
  for f in "$KIT"/*.sh "$KIT"/*.py; do put "$m" "$f" "../kit/$(basename "$f")"; done
  put "$m" "$KIT/../training-continuity/recipe.sh" ../training-continuity/recipe.sh
  put "$m" "$KIT/../gcp-failover/common.sh" ../gcp-failover/common.sh
  for c in "$BUILD"/amd-*.pem; do put "$m" "$c" "$(basename "$c")"; done
  case "$m" in
    server-*) { echo "VG_INDEX='${m#server-}'"; echo "VG_PORTS='8443 8080'"; } > "$W/env.$m" ;;
    *) { echo "VG_KID='$m'"; echo "VG_PORTS='9443 9080 9081 8444'"; echo "VG_RESERVE='$RESERVE'"; } > "$W/env.$m" ;;
  esac
  { echo "VG_BIN='$BIN_ON'"; echo "VG_TEE='$(family_of "$m")'"; echo "VG_ADDR='$(cat "$W/ip.$m")'"; echo "VG_LISTEN='0.0.0.0'"; } >> "$W/env.$m"
  put "$m" "$W/env.$m" env
  on "$m" "${m%%-*}.sh" chip > "$W/$m-chip.txt" 2>&1 || { note "FAILED: $m's chip could not be read"; exit 1; }
  [ "${m%%-*}" != server ] || on "$m" server.sh processor > "$W/processor.$m"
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
  put "$m" "$OP/stop.json" stop.json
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
for m in $(holders); do
  echo "identity=$OP/identity-$m.json,endpoint=https://$(cat "$W/ip.$m"):8444,place=$(place_of "$m")" >> "$OP/custodians.txt"
done
OP="$OP" BIN="$BIN" bash "$KIT/operator.sh" policy "the fleet-ring kit on machines: $MODE, $LAYOUT"
for m in $(holders); do cat "$W/$m-word-ca.pem"; done > "$OP/word-cas.pem"
anchors all
for m in $MACHINES; do
  put "$m" "$OP/policy.json" policy.json
  put "$m" "$OP/word-cas.pem" word-cas.pem
  put "$m" "$OP/anchors.json" anchors.json
  on "$m" "${m%%-*}.sh" registry
done
step "   every chip's certificate from AMD, ahead: each machine on Compute Engine and Azure fetches its own, and every machine holds them all"
mkdir -p "$W/vcek"
for m in $MACHINES; do
  case "$(family_of "$m")" in
    gcp-sev-snp | gcp-sev-snp-vtpm | azure-sev-snp)
      on "$m" "${m%%-*}.sh" prefetch || { note "FAILED: $m could not fetch its chip's certificate from AMD"; exit 1; }
      ssh_to "$m" "tar -C $HOME_ON/vcek-cache -cf - ." | tar -C "$W/vcek" -xf - ;;
  esac
done
# EC2's reports carry their VLEK, and no machine there keeps a cache.
for m in $MACHINES; do
  [ "$(family_of "$m")" = aws-sev-snp ] || COPYFILE_DISABLE=1 tar --no-xattrs -C "$W/vcek" -cf - . |
    ssh_to "$m" "tar -C $HOME_ON/vcek-cache --no-same-owner --no-overwrite-dir -xf -"
done
( cd "$W/vcek" && ls ) > "$EVIDENCE/certificates.txt"
note "every machine holds the certificates of the ring's chips on Compute Engine and Azure: $(wc -l < "$EVIDENCE/certificates.txt" | tr -d ' ')"

# --- 5. the ring starts ---------------------------------------------------------------------------------------------
step "5. the servers start, and the custodians; the ring starts on server 1"
mirror $MACHINES
for m in $MACHINES; do
  wait_for 60 "the mirror to hold $m's records" test -f "$W/$m/units.txt" || { tail -3 "$W/mirror-$m.err" 2> /dev/null; exit 1; }
done
ready() { ssh_to "$1" "curl -sf http://127.0.0.1:8080/readyz > /dev/null"; }
for i in $SERVERS; do
  start "server-$i" acp-bootstrap "$BIN_ON/acp-bootstrap" -config "$HOME_ON/config.json"
  wait_for 120 "server $i to say it is ready" ready "server-$i"
done
for m in $(holders); do
  start "$m" sagvd "$BIN_ON/sagvd" failover -config "$HOME_ON/sagvd.json" -policy "$HOME_ON/policy.json" -poll 1s -report "$HOME_ON/report.json"
done
wait_for 300 "every custodian to hold its share of a generation server 1 sealed in turn 0" held_by_all 1 0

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
TEMPO="${VG_TEMPO:-6}"
echo "$TEMPO" > "$EVIDENCE/tempo.txt"
# shellcheck source=modes.sh
. "$KIT/modes.sh"
"mode_$MODE"

# --- 7. the record --------------------------------------------------------------------------------------------------
step "7. the record: the operator's, each machine's public records and logs; the custodians' logs once they are stopped"
mkdir -p "$EVIDENCE/operator"
cp "$OP"/policy.json "$OP"/policy-issue.txt "$OP"/policy-verify.txt "$OP"/fleet.txt "$OP"/custodians.txt "$OP"/identity-*.json "$OP"/stop*.json \
  "$OP/word-cas.pem" "$OP/fleet-cas.pem" "$OP/anchors.json" "$EVIDENCE/operator/"
for m in $(holders); do mkdir -p "$EVIDENCE/$m"; cp "$W/$m/report.json" "$EVIDENCE/$m/" 2> /dev/null || true; done
for m in $(holders); do stop_machine "$m"; done
echo "$SET" > "$EVIDENCE/set.txt"
for m in $(holders); do
  d="$EVIDENCE/$m"
  for f in identity.json sagvd.json live/sagvd.log; do get "$m" "$f" "$d/$(basename "$f")"; done
  ssh_to "$m" "$BIN_ON/acpctl audit query --audit $HOME_ON/xcc-audit.db --limit 0 --json" > "$d/audit-events.jsonl"
  json "$d/identity.json" 'd["audit_public_key_pem"]' > "$W/$m-audit.pem"
  put "$m" "$W/$m-audit.pem" audit.pem
  ssh_to "$m" "$BIN_ON/acpctl audit verify --audit $HOME_ON/xcc-audit.db --audit-pubkey $HOME_ON/audit.pem --audit-kid $m-audit --json" > "$d/audit-verify.json"
done
for i in $SERVERS; do
  m="server-$i" d="$EVIDENCE/server-$i"
  mkdir -p "$d"
  for f in identity.json armed.json config.json live/acp-bootstrap.log live/pip-freeze.txt live/first-genome.json live/train.json; do
    get "$m" "$f" "$d/$(basename "$f")" 2> /dev/null || rm -f "$d/$(basename "$f")"
  done
  [ ! -d "$W/$m/chains" ] || cp -R "$W/$m/chains" "$d/chains"
done
touch "$W/recorded"
( cd "$EVIDENCE" && python3 "$ROOT/scripts/hardware-test/redact-record.py" . && find . -type f ! -name sha256sums.txt -exec shasum -a 256 {} + | sort -k2 > sha256sums.txt )
if bash "$KIT/check.sh" "$EVIDENCE"; then RESULT=PASS; fi
