#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The one-button deployment on Azure (deploy/azure), run as a newcomer runs
# it, and the restart after it.
#
#   1. deploy.sh deploys into a resource group of its own: it verifies the
#      release here and makes the Confidential VM from azuredeploy.json, and
#      the guest provisions the deployment on a settled boot, proves it and
#      leaves the record.
#   2. The VM is restarted, a power cycle at the hypervisor. Both services
#      must come back by themselves, the vTPM open the sealed key files again,
#      and the worker's session open again.
#   3. A second gate job goes over ssh with `vg submit` and must come back
#      EXACT. `vg verify` replays the audit log: one chain, longer than before
#      the restart.
#   4. The resource group is deleted, also after a failure. The run ends with
#      4 when it may still stand.
#
# evidence/<stamp>/ holds deploy.sh's record (verify/, guest/, the serial
# console), the results after the restart and the runner's log. The run ends
# with 0 when every step was good. It stops before it spends anything when the
# committed azuredeploy.json is not what guest.sh makes (make-template.sh
# --check).
#
# Needs az, signed in, curl, git, python3, ssh, scp, cosign and slsa-verifier:
# one Standard_DC4as_v5 for about 15 minutes.
#
# Usage: run.sh [tag] [location]
#        (the release this checkout is tagged as, or else the latest;
#        westeurope)
set -euo pipefail
TAG="${1:-}"
LOC="${2:-westeurope}"
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
DEPLOY="$ROOT/deploy/azure"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
RG="vg-button-$(echo "$STAMP" | tr '[:upper:]' '[:lower:]')"; RGS=("$RG")
NAME="vaultgenome"; ADMIN="vgadmin"
WORK="$(mktemp -d)"
EVIDENCE="$WORK/evidence"; PUBLISHED=0; mkdir -p "$EVIDENCE"
RAW_DIR="${VG_E2E_RAW_DIR:-$HOME/.cache/vaultgenome/azure-deploy}"; mkdir -p "$RAW_DIR"
RUNLOG="$EVIDENCE/runner.log"
log() { printf '%s %s\n' "$(date -u +%H:%M:%S)" "$*" | tee -a "$RUNLOG"; }
# shellcheck source=../drop.sh
. "$HERE/../drop.sh"
cleanup() {
  cleaning "$HERE"
  [ -f "$RUNLOG" ] || RUNLOG=/dev/null
  for rg in "${RGS[@]}"; do
    log "cleanup: deleting the resource group $rg"
    az group delete -n "$rg" --yes -o none 2>"$WORK/err" \
      || grep -qE 'NotFound|BeingDeleted' "$WORK/err" || { cat "$WORK/err"; echo "WARNING: the resource group $rg may still stand; delete it by hand"; LEFT=1; }
  done
  if [ "$PUBLISHED" = 0 ] && [ -d "$EVIDENCE" ]; then cp -R "$EVIDENCE" "$RAW_DIR/failed-$STAMP" && echo "the run's stage is kept at $RAW_DIR/failed-$STAMP (outside the tree)"; fi
  rm -rf "$WORK"
  [ -z "${LEFT:-}" ] || exit 4
}
trap cleanup EXIT
"$DEPLOY/make-template.sh" --check
# A key for this run alone.
ssh-keygen -q -t ed25519 -N '' -C "vg-button $STAMP" -f "$WORK/key"
SSH=(ssh -i "$WORK/key" -o StrictHostKeyChecking=accept-new -o ConnectTimeout=10 -o BatchMode=yes)
ssh_vm() { "${SSH[@]}" "$ADMIN@$IP" "$@"; }

# The host is Azure's choice. The verifier refuses a host that lacks a fix of
# AMD's which the template does not name in acceptWithout. One whose report
# does not say which chip it is of is refused before that (ADR 0033). A person
# would deploy again and land elsewhere. So does the kit, once, in a second
# resource group, and the refusal stays on the record (refused-host.out).
attempt=1
while :; do
  log "== 1. deploy.sh, as a person runs it (release ${TAG:-latest}, $LOC, resource group $RG)"
  RECORDS_BEFORE="$(ls "$DEPLOY/records" 2>/dev/null || true)"
  T0=$(date +%s)
  # The pipeline's status is deploy.sh's (pipefail); as a condition it does
  # not end the script under set -e, so the refusal below can be read.
  if "$DEPLOY/deploy.sh" --resource-group "$RG" --location "$LOC" --name "$NAME" --ssh-key "$WORK/key.pub" --yes ${TAG:+--tag "$TAG"} 2>&1 | tee "$EVIDENCE/deploy.out"; then break; fi
  if [ "$attempt" = 1 ] && grep -qE 'REFUSED (by the verifier|for the host)' "$EVIDENCE/deploy.out"; then
    mv "$EVIDENCE/deploy.out" "$EVIDENCE/refused-host.out"
    for d in "$DEPLOY"/records/*/; do d="${d%/}"; case " $RECORDS_BEFORE " in *" $(basename "$d") "*) continue;; esac; mv "$d" "$EVIDENCE/refused-host-record"; done
    log "the host Azure chose was refused (ADR 0033): $(grep -oE 'REFUSED (by the verifier|for the host)[^—]*' "$EVIDENCE/refused-host.out" | head -1); deploying again in another resource group"
    az group delete -n "$RG" --yes --no-wait -o none 2>/dev/null || true
    RG="$RG-2"; RGS+=("$RG"); attempt=2
    continue
  fi
  log "deploy.sh failed"; exit 1
done
log "deploy.sh took $(( $(date +%s) - T0 )) s"
REC=""
for d in "$DEPLOY"/records/*/; do
  d="${d%/}"; case " $RECORDS_BEFORE " in *" $(basename "$d") "*) continue;; esac
  grep -q "resource_group=$RG" "$d/deployment.txt" 2>/dev/null && REC="$d"
done
[ -n "$REC" ] || { log "no record of $RG under $DEPLOY/records"; exit 1; }
mv "$REC" "$EVIDENCE/deploy"; rmdir "$DEPLOY/records" 2>/dev/null || true
IP="$(sed -n 's/^ip=//p' "$EVIDENCE/deploy/deployment.txt")"
TAG="$(sed -n 's/^release=//p' "$EVIDENCE/deploy/deployment.txt")"
EVENTS1="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["event_count"])' "$EVIDENCE/deploy/guest/audit-verify.json")"
log "deployed $TAG on $NAME ($RG, $LOC, $IP); $EVENTS1 audit events after the first job"

log "== 2. a restart: the same VM, a fresh boot — the services come back on their own"
T1=$(date +%s)
az vm restart -g "$RG" -n "$NAME" -o none
mkdir -p "$EVIDENCE/after-restart"
n=0; until ssh_vm "true" >/dev/null 2>>"$EVIDENCE/ssh.err" || [ $n -ge 36 ]; do sleep 5; n=$((n+1)); done
ssh_vm "true" >/dev/null 2>>"$EVIDENCE/ssh.err" || { log "no ssh to $NAME within 3 minutes of the restart"; exit 1; }
n=0; until ssh_vm "sudo journalctl -b -u sagvd --no-pager -o cat | grep -q 'sagvd session opened'" >/dev/null 2>>"$EVIDENCE/ssh.err" || [ $n -ge 48 ]; do sleep 5; n=$((n+1)); done
ssh_vm "sudo vg health" > "$EVIDENCE/after-restart/health.txt" 2>>"$EVIDENCE/ssh.err" || true
ssh_vm "sudo journalctl -b -u sagvd -u acp-compute --no-pager -o short-iso" > "$EVIDENCE/after-restart/journal-this-boot.txt" 2>>"$EVIDENCE/ssh.err" || true
ssh_vm "sudo journalctl --list-boots --no-pager" > "$EVIDENCE/after-restart/boots.txt" 2>>"$EVIDENCE/ssh.err" || true
ssh_vm "sudo tail -3 /var/log/vaultgenome-deploy.log; systemctl is-enabled vaultgenome-deploy.service 2>&1" > "$EVIDENCE/after-restart/deploy-unit.txt" 2>>"$EVIDENCE/ssh.err" || true
# The vTPM's PCRs and event log on this boot, beside the record's at seal time.
ssh_vm "sudo tpm2_pcrread sha256:0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,23" > "$EVIDENCE/after-restart/pcrs.txt" 2>>"$EVIDENCE/ssh.err" || true
ssh_vm "sudo tpm2_eventlog /sys/kernel/security/tpm0/binary_bios_measurements" > "$EVIDENCE/after-restart/eventlog.yaml" 2>>"$EVIDENCE/ssh.err" || true
diff "$EVIDENCE/deploy/guest/pcrs-at-seal.txt" "$EVIDENCE/after-restart/pcrs.txt" > "$EVIDENCE/after-restart/pcrs-diff.txt" 2>&1 || true
grep -q 'sagvd session opened' "$EVIDENCE/after-restart/journal-this-boot.txt" || { log "after the restart the worker did not open a session (after-restart/journal-this-boot.txt; PCRs that moved: $(grep -c '^[<>]' "$EVIDENCE/after-restart/pcrs-diff.txt" || true) lines in pcrs-diff.txt)"; exit 1; }
log "back after the restart in $(( $(date +%s) - T1 )) s: $(grep -c 'Active: active' "$EVIDENCE/after-restart/health.txt" || true) of 2 services active, the session opened on this boot"

log "== 3. a second gate job over ssh, and the chain verified across the restart"
ssh_vm "sudo vg submit gen-0.genome gen-0.key" > "$EVIDENCE/after-restart/submit.txt" 2>>"$EVIDENCE/ssh.err" || { cat "$EVIDENCE/after-restart/submit.txt"; log "vg submit failed"; exit 1; }
grep -q 'status=succeeded gate=EXACT' "$EVIDENCE/after-restart/submit.txt" || { cat "$EVIDENCE/after-restart/submit.txt"; log "the second job did not gate EXACT"; exit 1; }
ssh_vm "sudo vg status" > "$EVIDENCE/after-restart/status-live.txt" 2>>"$EVIDENCE/ssh.err" || true
ssh_vm "sudo vg verify" > "$EVIDENCE/after-restart/audit-verify.json" 2>"$EVIDENCE/after-restart/pause.txt" || { log "vg verify failed"; exit 1; }
ssh_vm "sudo vg audit" > "$EVIDENCE/after-restart/status.txt" 2>>"$EVIDENCE/after-restart/pause.txt" || true
ssh_vm "sudo vg events 0" > "$EVIDENCE/after-restart/audit-events.jsonl" 2>>"$EVIDENCE/after-restart/pause.txt" || true
EVENTS2="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["event_count"])' "$EVIDENCE/after-restart/audit-verify.json")"
OK2="$(python3 -c 'import json,sys; print(str(json.load(open(sys.argv[1]))["ok"]).lower())' "$EVIDENCE/after-restart/audit-verify.json")"
[ "$OK2" = true ] && [ "$EVENTS2" -gt "$EVENTS1" ] || { log "the audit chain after the restart: ok=$OK2 events=$EVENTS2 (was $EVENTS1)"; exit 1; }
log "second job: $(tail -1 "$EVIDENCE/after-restart/submit.txt"); the chain verifies, $EVENTS2 events (was $EVENTS1)"
{ echo "release=$TAG"; echo "platform=azure-sev-snp"; echo "instance=$NAME"; echo "resource_group=$RG"; echo "location=$LOC"; echo "stamp=$STAMP"; echo "hosts_refused_by_the_verifier=$((attempt - 1))"; echo "events_after_first_job=$EVENTS1"; echo "events_after_restart_and_second_job=$EVENTS2"; echo "deploy_seconds=$(( T1 - T0 ))"; } > "$EVIDENCE/summary.txt"

# This machine's path to the tree is taken out of what deploy.sh printed:
# the record keeps what follows it.
for f in "$EVIDENCE/deploy.out" "$EVIDENCE/refused-host.out"; do
  if [ -f "$f" ]; then LC_ALL=C sed -i.tmp -e "s|$ROOT/||g" "$f"; rm -f "$f.tmp"; fi
done
# The record names no account of whoever ran the kit, nor the address it was
# run from (redact-record.py; scripts/check-records.sh holds the tree to
# that). Before the sums.
python3 "$HERE/../redact-record.py" "$EVIDENCE" 2> /dev/null
( cd "$EVIDENCE" && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 shasum -a 256 > "$WORK/sha256sums.txt" ) && mv "$WORK/sha256sums.txt" "$EVIDENCE/sha256sums.txt"
FINAL="$HERE/evidence/$STAMP"; mkdir -p "$HERE/evidence"
[ ! -e "$FINAL" ] || { echo "ERROR: $FINAL is there already: another run began in the same second"; exit 1; }
mv "$EVIDENCE" "$FINAL"; EVIDENCE="$FINAL"; PUBLISHED=1
echo "evidence: $EVIDENCE"
