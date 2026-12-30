#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The one-button deployment on Azure (deploy/azure), run as a newcomer runs
# it, then its machine's power cut four times in a row, its stop and start as
# the portal does them, its move to another host, and a second job there.
#
#   1. deploy.sh deploys into a resource group of its own: it verifies the
#      release here and makes the Confidential VM from azuredeploy.json, and
#      the guest provisions the deployment on a settled boot, proves it and
#      leaves the record. Azure chooses the host. One that lacks a fix of AMD's
#      which the template does not name in acceptWithout is refused (ADR 0033),
#      and deploy.sh moves the VM to another; deploy.out names each.
#   2. The VM's power is cut four times in a row, with no shutdown before it, and
#      the VM is started again. After each both services must come back by
#      themselves, the vTPM open the sealed key files again, and the worker's
#      session open on this boot. Four, because a TPM takes a start with no
#      shutdown before it for a wrong guess at a password, and Azure's locks the
#      keys it guards at the third in a row, the system disk's among them: the VM
#      would not start (guest.sh, widen_guard).
#   3. The VM is stopped as the portal's Stop does it, which gives its host back,
#      and started on the host that Azure then chooses, which may be the same.
#      The services must come back by themselves.
#   4. The VM is redeployed, which moves it to another host. The services must
#      come back by themselves there too. Where the verifier refuses the host,
#      after the stop or here, the VM moves on, five times at most each.
#   5. A second gate job goes over ssh with `vg submit` and must come back
#      EXACT. `vg verify` replays the audit log: one chain, longer than before,
#      with sessions on two chips or more, unless the VM came back to its host
#      from others that the verifier refused.
#   6. The resource group is deleted, also after a failure. The run ends with
#      4 when it may still stand.
#
# evidence/<stamp>/ holds deploy.sh's record (verify/, guest/, the serial
# console), the results after the restarts and the runner's log. The run ends
# with 0 when every step was good. It stops before it spends anything when the
# committed azuredeploy.json is not what guest.sh makes (make-template.sh
# --check).
#
# Needs az, signed in, curl, git, python3, ssh, scp, cosign and slsa-verifier:
# one Standard_DC4as_v5 for about 15 minutes.
#
# Usage: run.sh [tag] [location] [zone]
#        (the release this checkout is tagged as, or else the latest;
#        westeurope; the zone that deploy.sh chooses)
set -euo pipefail
TAG="${1:-}"
LOC="${2:-westeurope}"
ZONE="${3:-}"
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
DEPLOY="$ROOT/deploy/azure"
RAW_DIR="${VG_E2E_RAW_DIR:-$HOME/.cache/vaultgenome/azure-deploy}"
# shellcheck source-path=SCRIPTDIR source=../../../deploy/lib/second.sh
. "$ROOT/deploy/lib/second.sh"
# shellcheck source-path=SCRIPTDIR source=../../../deploy/azure/move.sh
. "$ROOT/deploy/azure/move.sh"
vg_second "$RAW_DIR/runs"
RG="vg-button-$(echo "$STAMP" | tr '[:upper:]' '[:lower:]')"
NAME="vaultgenome"; ADMIN="vgadmin"
WORK="$(mktemp -d)"
EVIDENCE="$WORK/evidence"; PUBLISHED=0; mkdir -p "$EVIDENCE"
RUNLOG="$EVIDENCE/runner.log"
log() { printf '%s %s\n' "$(date -u +%H:%M:%S)" "$*" | tee -a "$RUNLOG"; }
# shellcheck source=../drop.sh
. "$HERE/../drop.sh"
# shellcheck source=../back.sh
. "$HERE/../back.sh"
cleanup() {
  cleaning "$HERE"
  [ -f "$RUNLOG" ] || RUNLOG=/dev/null
  log "cleanup: deleting the resource group $RG"
  az group delete -n "$RG" --yes -o none 2>"$WORK/err" \
    || grep -qE 'NotFound|BeingDeleted' "$WORK/err" || { cat "$WORK/err"; echo "WARNING: the resource group $RG may still stand; delete it by hand"; LEFT=1; }
  if [ "$PUBLISHED" = 0 ] && [ -d "$EVIDENCE" ]; then cp -R "$EVIDENCE" "$RAW_DIR/failed-$STAMP" && echo "the run's stage is kept at $RAW_DIR/failed-$STAMP (outside the tree)"; fi
  rm -rf "$WORK"; rmdir "$RAW_DIR/runs/$STAMP"
  [ -z "${LEFT:-}" ] || exit 4
}
trap cleanup EXIT
"$DEPLOY/make-template.sh" --check
# A key for this run alone.
ssh-keygen -q -t ed25519 -N '' -C "vg-button $STAMP" -f "$WORK/key"
SSH=(ssh -i "$WORK/key" -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 -o BatchMode=yes)
ssh_vm() { "${SSH[@]}" "$ADMIN@$IP" "$@"; }
# settle EVENT: the services are back after EVENT, on a host that the verifier takes. MOVES counts those left on the way.
MOVES=0
settle() {
  local came left=0
  while :; do
    came=0; back after-restart "$1" 'TCB floor|shows no fix for AMD-SB-|does not say which chip it is of' || came=$?
    [ "$came" = 3 ] || return "$came"
    left=$((left + 1)); MOVES=$((MOVES + 1))
    [ "$left" -le 5 ] || { log "after $1 the verifier refused six hosts of Azure's in a row"; return 3; }
    log "after $1 the verifier refuses the host that Azure gave; the VM moves on ($left of 5)"
    vg_azure_move "$RG" "$NAME" || { log "the VM did not leave its host (see above)"; return 1; }
  done
}
# counted N: the wrong guesses that the TPM counts at start N.
counted() { local c; c="$(sed -nE 's/^ *TPM2_PT_LOCKOUT_COUNTER: *(0x[0-9A-Fa-f]+).*/\1/p' "$EVIDENCE/after-restart/tpm-$1.txt")"; echo "$(( ${c:-0} ))"; }

log "== 1. deploy.sh, as a person runs it (release ${TAG:-latest}, $LOC${ZONE:+, zone $ZONE}, resource group $RG)"
RECORDS_BEFORE="$(ls "$DEPLOY/records" 2>/dev/null || true)"
T0=$(date +%s)
"$DEPLOY/deploy.sh" --resource-group "$RG" --location "$LOC" ${ZONE:+--zone "$ZONE"} --name "$NAME" --ssh-key "$WORK/key.pub" --yes ${TAG:+--tag "$TAG"} 2>&1 \
  | tee "$EVIDENCE/deploy.out" && deployed=yes || deployed=
REFUSED="$(grep -c 'the verifier refuses the host that Azure gave' "$EVIDENCE/deploy.out" || true)"
log "deploy.sh took $(( $(date +%s) - T0 )) s; the hosts that the verifier refused on the way: $REFUSED"
REC=""
for d in "$DEPLOY"/records/*/; do
  d="${d%/}"; case " $RECORDS_BEFORE " in *" $(basename "$d") "*) continue;; esac
  grep -q "resource_group=$RG" "$d/deployment.txt" 2>/dev/null && REC="$d"
done
[ -z "$REC" ] || { mv "$REC" "$EVIDENCE/deploy"; rmdir "$DEPLOY/records" 2>/dev/null || true; }
[ -n "$deployed" ] || { log "deploy.sh failed"; exit 1; }
[ -n "$REC" ] || { log "no record of $RG under $DEPLOY/records"; exit 1; }
IP="$(sed -n 's/^ip=//p' "$EVIDENCE/deploy/deployment.txt")"
TAG="$(sed -n 's/^release=//p' "$EVIDENCE/deploy/deployment.txt")"
EVENTS1="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["event_count"])' "$EVIDENCE/deploy/guest/audit-verify.json")"
log "deployed $TAG on $NAME ($RG, $LOC, $IP); $EVENTS1 audit events after the first job"

log "== 2. the power cut four times in a row: the same VM, a fresh boot, and the services come back by themselves after each"
DEPLOYED=$(date +%s)
mkdir -p "$EVIDENCE/after-restart"
read_vm "$EVIDENCE/after-restart/tpm-0.txt" "sudo tpm2_getcap properties-variable" || true
for i in 1 2 3 4; do
  T1=$(date +%s)
  # `az vm restart` would shut the system down first.
  az vm stop -g "$RG" -n "$NAME" --skip-shutdown -o none
  az vm start -g "$RG" -n "$NAME" -o none
  came=0; back after-restart "power cut $i" || came=$?
  [ "$came" != 2 ] || exit 1
  read_vm "$EVIDENCE/after-restart/tpm-$i.txt" "sudo tpm2_getcap properties-variable" || true
  [ "$came" = 0 ] || {
    read_vm "$EVIDENCE/after-restart/pcrs.txt" "sudo tpm2_pcrread sha256:0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,23" || true
    diff "$EVIDENCE/deploy/guest/pcrs-at-seal.txt" "$EVIDENCE/after-restart/pcrs.txt" > "$EVIDENCE/after-restart/pcrs-diff.txt" 2>&1 || true
    log "tpm-$i.txt has what the TPM counts; the PCRs that moved: $(grep -c '^[<>]' "$EVIDENCE/after-restart/pcrs-diff.txt" || true) lines in after-restart/pcrs-diff.txt"; exit 1; }
  # The TPM's own word that the power was cut: nothing shut the system down before this start, or it counts one guess more.
  # The count tells where the image's initrd has started the machine anew by itself, as it does at times.
  grep -qE 'orderly: *0$' "$EVIDENCE/after-restart/tpm-$i.txt" || [ "$(counted "$i")" -gt "$(counted "$((i-1))")" ] || { log "the TPM does not say that the power was cut before start $i (after-restart/tpm-$i.txt)"; exit 1; }
  log "back after power cut $i in $(( $(date +%s) - T1 )) s: the session opened on this boot"
done

log "== 3. stopped as the portal stops it, and started on the host that Azure then chooses"
T1=$(date +%s)
az vm deallocate -g "$RG" -n "$NAME" -o none
az vm start -g "$RG" -n "$NAME" -o none
settle "the stop" || exit 1
log "back after the stop in $(( $(date +%s) - T1 )) s: the session opened on this boot"

log "== 4. moved to another host"
T1=$(date +%s)
vg_azure_move "$RG" "$NAME"
settle "the move" || exit 1
log "back after the move in $(( $(date +%s) - T1 )) s: the session opened on this boot"
read_vm "$EVIDENCE/after-restart/health.txt" "sudo vg health" || true
read_vm "$EVIDENCE/after-restart/boots.txt" "sudo journalctl --list-boots --no-pager" || true
read_vm "$EVIDENCE/after-restart/deploy-unit.txt" "sudo tail -3 /var/log/vaultgenome-deploy.log; systemctl is-enabled vaultgenome-deploy.service 2>&1" || true
# The vTPM's PCRs and event log on this boot, beside the record's at seal time.
read_vm "$EVIDENCE/after-restart/pcrs.txt" "sudo tpm2_pcrread sha256:0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,23" || true
read_vm "$EVIDENCE/after-restart/eventlog.yaml" "sudo tpm2_eventlog /sys/kernel/security/tpm0/binary_bios_measurements" || true
diff "$EVIDENCE/deploy/guest/pcrs-at-seal.txt" "$EVIDENCE/after-restart/pcrs.txt" > "$EVIDENCE/after-restart/pcrs-diff.txt" 2>&1 || true
log "$(grep -c 'Active: active' "$EVIDENCE/after-restart/health.txt" || true) of 2 services active"

log "== 5. a second gate job over ssh, and the chain verified across the restarts"
ssh_vm "sudo vg submit gen-0.genome gen-0.key" > "$EVIDENCE/after-restart/submit.txt" 2>>"$EVIDENCE/ssh.err" || { cat "$EVIDENCE/after-restart/submit.txt"; log "vg submit failed"; exit 1; }
grep -q 'status=succeeded gate=EXACT' "$EVIDENCE/after-restart/submit.txt" || { cat "$EVIDENCE/after-restart/submit.txt"; log "the second job did not gate EXACT"; exit 1; }
read_vm "$EVIDENCE/after-restart/status-live.txt" "sudo vg status" || true
ssh_vm "sudo vg verify" > "$EVIDENCE/after-restart/audit-verify.json" 2>"$EVIDENCE/after-restart/pause.txt" || { log "vg verify failed"; exit 1; }
ssh_vm "sudo vg audit" > "$EVIDENCE/after-restart/status.txt" 2>>"$EVIDENCE/after-restart/pause.txt" || true
ssh_vm "sudo vg events 0" > "$EVIDENCE/after-restart/audit-events.jsonl" 2>>"$EVIDENCE/after-restart/pause.txt" || true
EVENTS2="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["event_count"])' "$EVIDENCE/after-restart/audit-verify.json")"
OK2="$(python3 -c 'import json,sys; print(str(json.load(open(sys.argv[1]))["ok"]).lower())' "$EVIDENCE/after-restart/audit-verify.json")"
[ "$OK2" = true ] && [ "$EVENTS2" -gt "$EVENTS1" ] || { log "the audit chain after the restarts: ok=$OK2 events=$EVENTS2 (was $EVENTS1)"; exit 1; }
# The chips under the sessions on the record, in their order. A VM that left hosts which the verifier refused may have come
# back to the one it knew.
CHIPS="$(grep -o '"chip_id_hex":"[0-9a-f]\{16\}' "$EVIDENCE/after-restart/audit-events.jsonl" | cut -d'"' -f4 | uniq | paste -sd' ' -)"
read -r -a ON <<< "$CHIPS"
[ "${#ON[@]}" -ge 2 ] || [ "$MOVES" -gt 0 ] || { log "every session was on the chip $CHIPS: the VM did not move"; exit 1; }
log "second job: $(tail -1 "$EVIDENCE/after-restart/submit.txt"); the chain verifies, $EVENTS2 events (was $EVENTS1); the chips under the sessions: $CHIPS"
{ echo "release=$TAG"; echo "platform=azure-sev-snp"; echo "instance=$NAME"; echo "resource_group=$RG"; echo "location=$LOC"; echo "zone=$(sed -n 's/^zone=//p' "$EVIDENCE/deploy/deployment.txt")"; echo "chips=$CHIPS"; echo "stamp=$STAMP"; echo "hosts_refused_by_the_verifier=$REFUSED"; echo "hosts_refused_after_the_deployment=$MOVES"; echo "events_after_first_job=$EVENTS1"; echo "events_after_restart_and_second_job=$EVENTS2"; echo "deploy_seconds=$(( DEPLOYED - T0 ))"; } > "$EVIDENCE/summary.txt"

# This machine's path to the tree is taken out of what deploy.sh printed:
# the record keeps what follows it.
LC_ALL=C sed -i.tmp -e "s|$ROOT/||g" "$EVIDENCE/deploy.out"; rm -f "$EVIDENCE/deploy.out.tmp"
# The record names no account of whoever ran the kit, nor the address it was
# run from (redact-record.py; scripts/check-records.sh holds the tree to
# that). Before the sums.
python3 "$HERE/../redact-record.py" "$EVIDENCE" 2> /dev/null
( cd "$EVIDENCE" && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 shasum -a 256 > "$WORK/sha256sums.txt" ) && mv "$WORK/sha256sums.txt" "$EVIDENCE/sha256sums.txt"
FINAL="$HERE/evidence/$STAMP"; mkdir -p "$HERE/evidence"
[ ! -e "$FINAL" ] || { echo "ERROR: $FINAL is there already: another run began in the same second"; exit 1; }
mv "$EVIDENCE" "$FINAL"; EVIDENCE="$FINAL"; PUBLISHED=1
echo "evidence: $EVIDENCE"
