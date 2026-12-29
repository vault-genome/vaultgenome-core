#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Reference design 01, a bank that keeps a fine-tuned model alive across two
# sites (docs/reference-designs/01-tier1-bank-model-continuity.md), played from
# end to end on AMD SEV-SNP. Its report puts what the run measured beside the
# figures on record.
#
# The run:
#   A  the bank (bank.sh, a machine in region A) seals its key files to its
#      chip and seals a fine-tuned model. A thief with the sealed files and
#      an unpinned worker are refused. The operator's job comes back EXACT.
#      The model's key is released to the standby once its chip has attested;
#      a release to an unlisted machine and one under the operator's stop are
#      refused;
#   B  the standby (standby.sh, a machine in region B) restores the model,
#      signs a receipt with its chip and gates the model there;
#   C  the third party is this machine: with the audit logs, the published
#      key and acpctl alone it verifies the logs and asks for the job's
#      events and its lineage.
# The files pass through a private bucket. The one port opened is the
# standby's 8443, to A's internal address. The record goes to
# evidence/<stamp>/ with REPORT.md. The run ends with 0 when it prints PASS.
# The machines, the rule and the bucket are deleted, also after a failure. The
# run ends with 4 when a machine may still run.
#
# Needs gcloud, signed in to a project with the Compute and Storage APIs on,
# Go, git and python3: one n2d-standard-4 and one n2d-standard-2 for about 10
# minutes.
#
# Usage: run.sh <gcp-project> [zone-a] [zone-b[,zone-b2,...]] [profile]
#        (us-central1-c; europe-west4-b,us-east4-b,us-west1-b, tried in
#        order, because not every zone creates an n2d with SEV-SNP; general.
#        The profile, general, fips or cnsa (ADR 0029), is written into
#        every configuration)
#   VG_SIGSUITE=<suite>   another signature suite that the profile accepts
#   VG_FIPS=1             the certified module with enforcement on
#   VG_KEEP_ON_FAILURE=1  a failed run's machines are left for a look
set -euo pipefail
PROJECT="${1:?usage: run.sh <gcp-project> [zone-a] [zone-b] [profile]}"
ZONE_A="${2:-us-central1-c}"
ZONE_B_LIST="${3:-europe-west4-b,us-east4-b,us-west1-b}"
ZONE_B="${ZONE_B_LIST%%,*}"   # the one used is settled when B is created
PROFILE="${4:-general}"
case "$PROFILE" in general|fips|cnsa) ;; *) echo "profile must be general, fips or cnsa; got $PROFILE"; exit 2;; esac
# VG_FIPS=1 (ADR 0030): the binaries are built on the certified Go
# Cryptographic Module (GOFIPS140=v1.0.0), and the guest's daemons run under
# GODEBUG=fips140=only, in which a call to a service that is not approved
# fails. So a run that passes shows that the product called approved services
# alone. general is refused at the start: its first suite is X25519, which
# enforcement does not let through.
VG_FIPS="${VG_FIPS:-}"
if [ "$VG_FIPS" = 1 ]; then
  [ "$PROFILE" != general ] || { echo "VG_FIPS=1 needs the fips or cnsa profile: general's first suite is X25519, unavailable under enforcement"; exit 2; }
  export GOFIPS140=v1.0.0
fi
# The signature suite (ADR 0031) is the profile's own: ed25519 under general
# and fips, ecdsa-p384-sha384 under cnsa. VG_SIGSUITE names another that the
# profile accepts, such as ecdsa-p384-sha384 under fips for a bank held to X9.
# The guest makes every key under it and names it in every configuration.
case "$PROFILE" in cnsa) SIGSUITE_DEFAULT=ecdsa-p384-sha384;; *) SIGSUITE_DEFAULT=ed25519;; esac
SIGSUITE="${VG_SIGSUITE:-$SIGSUITE_DEFAULT}"
case "$SIGSUITE" in ed25519|ecdsa-p384-sha384|ml-dsa-87) ;; *) echo "VG_SIGSUITE must be ed25519, ecdsa-p384-sha384 or ml-dsa-87; got $SIGSUITE"; exit 2;; esac
HERE="$(cd "$(dirname "$0")" && pwd)"
# A console is kept with no account of whoever ran the kit in it
# (redact-record.py; scripts/check-records.sh holds the tree to that).
REDACT="$HERE/../redact-record.py"
ROOT="$(cd "$HERE/../../.." && pwd)"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
LOW="$(echo "$STAMP" | tr 'A-Z' 'a-z')"
A="vg-rd01-bank-$LOW"
B="vg-rd01-standby-$LOW"
BUCKET="$PROJECT-vg-rd01-$LOW"
TAG_B="vg-rd01-standby-$LOW"
RULE="vg-rd01-xcc-$LOW"
BUILD="$(mktemp -d)"
EVIDENCE="$HERE/evidence/$STAMP"
CREATED_A=0; CREATED_B=0; CREATED_RULE=0; OK=0
mkdir -p "$EVIDENCE"
TL="$EVIDENCE/runner-timeline.txt"
mark() { echo "$1=$(date -u +%Y-%m-%dT%H:%M:%SZ)" | tee -a "$TL"; }
# gone <instance> <zone>: deletes it, and says so when it may still be there.
gone() {
  gcloud compute instances delete "$1" --project "$PROJECT" --zone "$2" --quiet >/dev/null 2>"$BUILD/err" \
    || grep -q 'was not found' "$BUILD/err" || { cat "$BUILD/err"; echo "WARNING: $1 may still run in $2; delete it by hand"; LEFT=1; }
}
# shellcheck source-path=SCRIPTDIR source=../drop.sh
. "$HERE/../drop.sh"
cleanup() {
  cleaning "$HERE"
  if [ "$OK" = 0 ] && [ -n "${VG_KEEP_ON_FAILURE:-}" ]; then
    echo "cleanup: VG_KEEP_ON_FAILURE is set and the run failed — $A ($ZONE_A), $B ($ZONE_B), the rule $RULE and gs://$BUCKET are left for a look; delete them yourself"
    git -C "$ROOT" worktree prune >/dev/null 2>&1 || true; rm -rf "$BUILD"; return
  fi
  if [ "$OK" = 0 ]; then  # a guest that died before its record: its console is the only trace
    [ "$CREATED_A" = 1 ] && gcloud compute instances get-serial-port-output "$A" --project "$PROJECT" --zone "$ZONE_A" 2>/dev/null | python3 "$REDACT" --stream > "$EVIDENCE/a-serial-console.txt"
    [ "$CREATED_B" = 1 ] && gcloud compute instances get-serial-port-output "$B" --project "$PROJECT" --zone "$ZONE_B" 2>/dev/null | python3 "$REDACT" --stream > "$EVIDENCE/b-serial-console.txt"
  fi
  echo "cleanup: deleting $A, $B, the rule $RULE and gs://$BUCKET"
  [ "$CREATED_A" = 1 ] && gone "$A" "$ZONE_A"
  [ "$CREATED_B" = 1 ] && gone "$B" "$ZONE_B"
  [ "$CREATED_RULE" = 1 ] && drop "the rule $RULE" gcloud compute firewall-rules delete "$RULE" --project "$PROJECT" --quiet
  drop "gs://$BUCKET" gcloud storage rm -r "gs://$BUCKET" --project "$PROJECT"
  git -C "$ROOT" worktree prune >/dev/null 2>&1 || true
  rm -rf "$BUILD"
  [ -z "${LEFT:-}" ] || exit 4
}
trap cleanup EXIT
has() { gcloud storage ls "gs://$BUCKET/$1" --project "$PROJECT" >/dev/null 2>&1; }
wait_marker() { # wait_marker <a|b> <minutes>: DONE, or FAILED / timeout -> 1
  local deadline=$(( $(date +%s) + $2 * 60 ))
  while [ "$(date +%s)" -lt "$deadline" ]; do
    has "out/$1/DONE" && return 0
    has "out/$1/FAILED" && { echo "$1 reported FAILED"; return 1; }
    sleep 10
  done
  echo "$1 did not finish after $2 minutes"; return 1
}
collect() { # collect <a|b>
  mkdir -p "$EVIDENCE/$1"
  if gcloud storage cp "gs://$BUCKET/out/$1.tgz" "$BUILD/$1.tgz" --project "$PROJECT" >/dev/null 2>&1; then
    tar -C "$EVIDENCE/$1" -xzf "$BUILD/$1.tgz"
  else
    echo "no record from $1"
  fi
}
exec > >(tee -a "$EVIDENCE/runner.log") 2>&1
mark run_start
echo "build sagvd, acp-compute, acp-bootstrap, acpctl, acp-keygen (linux/amd64), acpctl for this machine; pack workers/genome"
# The binaries are built from a clean checkout of HEAD when no tracked file is
# changed. The records that other kits write into the tree are untracked files,
# and Go would stamp the binaries as modified because of them. A tree with a
# changed tracked file is built as it stands, and stamped so.
SRC="$ROOT"
if [ -z "$(git -C "$ROOT" status --porcelain --untracked-files=no)" ]; then
  SRC="$BUILD/src"; git -C "$ROOT" worktree add -q --detach "$SRC" HEAD
fi
( cd "$SRC" && for b in sagvd acp-compute acp-bootstrap acpctl; do CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "$BUILD/$b" "./cmd/$b"; done \
  && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "$BUILD/keygen" ./cmd/acp-keygen \
  && CGO_ENABLED=0 go build -trimpath -o "$BUILD/acpctl-host" ./cmd/acpctl )
( cd "$SRC/workers" && COPYFILE_DISABLE=1 tar czf "$BUILD/genome-worker.tgz" --no-xattrs --exclude '__pycache__' --exclude '.pytest_cache' genome )
[ "$SRC" = "$ROOT" ] || git -C "$ROOT" worktree remove --force "$SRC"
( cd "$BUILD" && shasum -a 256 sagvd acp-compute acp-bootstrap acpctl keygen genome-worker.tgz acpctl-host ) | tee "$EVIDENCE/inputs.sha256"
{ echo "tree $(git -C "$ROOT" rev-parse HEAD)"; echo "stamp $STAMP"; echo "profile $PROFILE"; echo "zone_a $ZONE_A"; echo "go $(go version | cut -d' ' -f3)"; echo "host $(uname -sm)"; echo "fips ${VG_FIPS:-0}"; echo "gofips140 ${GOFIPS140:-off}"; } > "$EVIDENCE/run.txt"
# What was built, from the binaries themselves (the module setting and the commit).
for b in sagvd acp-compute acp-bootstrap acpctl keygen acpctl-host; do echo "$b: $(go version -m "$BUILD/$b" | awk '$1=="build" && ($2 ~ /^GOFIPS140=/ || $2 ~ /^vcs.revision=/) {printf "%s ", $2}')"; done > "$EVIDENCE/build.txt"

echo "bucket gs://$BUCKET (private; the hand-off and the records; deleted with the run)"
gcloud storage buckets create "gs://$BUCKET" --project "$PROJECT" --location us --uniform-bucket-level-access >/dev/null
gcloud storage cp "$BUILD/sagvd" "$BUILD/acp-compute" "$BUILD/acp-bootstrap" "$BUILD/acpctl" "$BUILD/keygen" "$BUILD/genome-worker.tgz" "gs://$BUCKET/in/" --project "$PROJECT" >/dev/null

echo "boot A, the bank: $A (n2d-standard-4 SEV-SNP, $ZONE_A)"
mark a_create_issued
CREATED_A=1   # before the call: one that fails can leave a machine
gcloud compute instances create "$A" --project "$PROJECT" --zone "$ZONE_A" \
  --machine-type n2d-standard-4 --min-cpu-platform "AMD Milan" \
  --confidential-compute-type SEV_SNP --maintenance-policy TERMINATE \
  --image-family ubuntu-2404-lts-amd64 --image-project ubuntu-os-cloud --boot-disk-size 20GB \
  --scopes storage-rw --metadata "vg-bucket=$BUCKET,vg-profile=$PROFILE,vg-fips=${VG_FIPS:-0},vg-sigsuite=$SIGSUITE" \
  --metadata-from-file "startup-script=$HERE/bank.sh" >/dev/null
A_IP="$(gcloud compute instances describe "$A" --project "$PROJECT" --zone "$ZONE_A" --format='value(networkInterfaces[0].networkIP)')"
mark a_created
echo "A at $A_IP (internal)"

echo "the standby's port 8443: open to $A_IP only (rule $RULE, tag $TAG_B)"
CREATED_RULE=1
gcloud compute firewall-rules create "$RULE" --project "$PROJECT" --network default --direction INGRESS --action allow \
  --rules tcp:8443 --source-ranges "$A_IP/32" --target-tags "$TAG_B" >/dev/null

mark b_create_issued
BOOTED_B=0
for z in ${ZONE_B_LIST//,/ }; do
  [ "$z" = "$ZONE_A" ] && { echo "zone-b $z is zone-a; skipped"; continue; }
  echo "boot B, the standby: $B (n2d-standard-2 SEV-SNP, $z)"
  ZONE_B="$z"; CREATED_B=1   # before the call: one that fails can leave a machine
  if gcloud compute instances create "$B" --project "$PROJECT" --zone "$z" \
      --machine-type n2d-standard-2 --min-cpu-platform "AMD Milan" \
      --confidential-compute-type SEV_SNP --maintenance-policy TERMINATE \
      --image-family ubuntu-2404-lts-amd64 --image-project ubuntu-os-cloud --boot-disk-size 20GB \
      --tags "$TAG_B" --scopes storage-rw --metadata "vg-bucket=$BUCKET,vg-profile=$PROFILE,vg-fips=${VG_FIPS:-0},vg-sigsuite=$SIGSUITE" \
      --metadata-from-file "startup-script=$HERE/standby.sh" > "$BUILD/b-create.log" 2>&1; then
    BOOTED_B=1; break
  fi
  echo "  $z refused the configuration: $(grep -m1 -oE 'message: .*' "$BUILD/b-create.log" | cut -c1-140)"
  gone "$B" "$z"
done
[ "$BOOTED_B" = 1 ] || { echo "no zone in $ZONE_B_LIST would create an n2d SEV-SNP guest"; exit 1; }
B_IP="$(gcloud compute instances describe "$B" --project "$PROJECT" --zone "$ZONE_B" --format='value(networkInterfaces[0].networkIP)')"
mark b_created
echo "B at $B_IP (internal, $ZONE_B)"
echo "zone_b $ZONE_B" >> "$EVIDENCE/run.txt"
{ echo "a=$A zone=$ZONE_A ip=$A_IP"; echo "b=$B zone=$ZONE_B ip=$B_IP"; echo "bucket=gs://$BUCKET (deleted with the run)"; echo "firewall=$RULE tcp:8443 from $A_IP/32 to tag $TAG_B (deleted with the run)"; } > "$EVIDENCE/machines.txt"

echo "waiting for the bank and the standby (up to 30 min)"
A_OK=0; B_OK=0
wait_marker a 30 && { A_OK=1; mark a_finished; }
wait_marker b 10 && { B_OK=1; mark b_finished; }
collect a; collect b

echo "the third party: this machine, the audit logs, the published audit key and acpctl alone (design 01, step 6)"
TP="$EVIDENCE/third-party"; mkdir -p "$TP"
if gcloud storage cp -r "gs://$BUCKET/handoff/third-party/*" "$BUILD/" --project "$PROJECT" >/dev/null 2>&1; then
  ACP="$BUILD/acpctl-host"
  # Under VG_FIPS=1 the third party's tool runs under enforcement too.
  ACPRUN=("$ACP"); [ "$VG_FIPS" = 1 ] && ACPRUN=(env GODEBUG=fips140=only "$ACP")
  { echo "acpctl: $(shasum -a 256 "$ACP" | cut -d' ' -f1) (built from the same tree for this machine, $(uname -sm))"; "${ACPRUN[@]}" version 2>/dev/null; } > "$TP/tools.txt"
  "${ACPRUN[@]}" audit verify --audit "$BUILD/returnpath-audit.db" --audit-pubkey "$BUILD/audit-public-key.pem" --audit-kid sagvd-audit-e2e --json > "$TP/audit-verify-returnpath.json" 2> "$TP/audit-verify-returnpath.err"; echo "third-party audit verify (return path) exit=$?" | tee -a "$TP/steps.txt"
  "${ACPRUN[@]}" audit verify --audit "$BUILD/xcc-audit.db" --audit-pubkey "$BUILD/audit-public-key.pem" --audit-kid sagvd-audit-e2e --json > "$TP/audit-verify-crosscloud.json" 2> "$TP/audit-verify-crosscloud.err"; echo "third-party audit verify (cross-cloud) exit=$?" | tee -a "$TP/steps.txt"
  REQ="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("request_id",""))' "$BUILD/job.json" 2>/dev/null || true)"
  SID="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("session_id",""))' "$BUILD/job.json" 2>/dev/null || true)"
  "${ACPRUN[@]}" audit query --audit "$BUILD/returnpath-audit.db" --request "$REQ" --limit 0 --json > "$TP/audit-query-request.jsonl" 2> "$TP/audit-query-request.err"; echo "third-party audit query --request $REQ exit=$? events=$(wc -l < "$TP/audit-query-request.jsonl" | tr -d ' ')" | tee -a "$TP/steps.txt"
  "${ACPRUN[@]}" lineage --audit "$BUILD/returnpath-audit.db" --session-id "$SID" --json > "$TP/lineage.json" 2> "$TP/lineage.err"; echo "third-party lineage --session-id $SID exit=$?" | tee -a "$TP/steps.txt"
  cp "$BUILD/audit-public-key.pem" "$TP/"
  ( cd "$BUILD" && shasum -a 256 returnpath-audit.db xcc-audit.db audit-public-key.pem job.json ) > "$TP/inputs.sha256"
else
  echo "no third-party hand-off from the bank" | tee -a "$TP/steps.txt"
fi
mark third_party_done

echo "the report"
python3 "$HERE/report.py" "$EVIDENCE" > "$EVIDENCE/REPORT.md" 2> "$EVIDENCE/report.err" || echo "report.py failed: $(tail -2 "$EVIDENCE/report.err")"
sed -n '1,60p' "$EVIDENCE/REPORT.md" 2>/dev/null || true

echo "== the bank's steps"; cat "$EVIDENCE/a/steps.txt" 2>/dev/null || true
echo "== the standby's steps"; cat "$EVIDENCE/b/steps.txt" 2>/dev/null || true
echo "== the third party's steps"; cat "$TP/steps.txt" 2>/dev/null || true
case "$PROFILE" in general) WANT=hpke-x25519-v2;; fips) WANT=hpke-p384-v2;; cnsa) WANT=hpke-mlkem1024-p384-v2;; esac
# The signature suite on the record (ADR 0031): the bank's daemons sign
# under it, the standby accepts it, both audit logs verify under it on the
# bank and at the third party.
SIG_OK=1
grep -q "sagvd signature_suite=$SIGSUITE " "$EVIDENCE/a/steps.txt" && grep -q "sagvd authority_signature_suite=$SIGSUITE audit_signature_suite=$SIGSUITE" "$EVIDENCE/a/steps.txt" \
  && grep -q "acp-compute signing_signature_suite=$SIGSUITE" "$EVIDENCE/a/steps.txt" \
  && grep -E "^standby signature_suites=.*\b$SIGSUITE\b" "$EVIDENCE/b/steps.txt" >/dev/null \
  && grep -q "audit suite=$SIGSUITE" "$EVIDENCE/a/steps.txt" && grep -q "xcc audit suite=$SIGSUITE" "$EVIDENCE/a/steps.txt" || SIG_OK=0
for f in audit-verify-returnpath audit-verify-crosscloud; do
  python3 -c 'import json,sys; d=json.load(open(sys.argv[1])); sys.exit(0 if d.get("signature_suite")==sys.argv[2] else 1)' "$TP/$f.json" "$SIGSUITE" 2>/dev/null \
    && echo "third-party $f signature_suite=$SIGSUITE" | tee -a "$TP/steps.txt" || SIG_OK=0
done
FIPS_OK=1
if [ "$VG_FIPS" = 1 ]; then
  # The record must say it on every party: the bank's two daemons, the
  # standby's, and the third party's tool, each on the certified module
  # with enforcement on.
  grep -h 'fips' "$EVIDENCE/a/steps.txt" "$EVIDENCE/b/steps.txt" "$TP/tools.txt" "$EVIDENCE/a/versions.txt" "$EVIDENCE/b/versions.txt" 2>/dev/null | sed 's|^|  |'
  grep -q 'fips=1 GODEBUG=fips140=only' "$EVIDENCE/a/steps.txt" && grep -q 'fips=1 GODEBUG=fips140=only' "$EVIDENCE/b/steps.txt" \
    && grep -q 'sagvd fips140 enabled=true enforced=true version=v1.0.0' "$EVIDENCE/a/steps.txt" && grep -q 'acp-compute fips140 enabled=true enforced=true version=v1.0.0' "$EVIDENCE/a/steps.txt" \
    && grep -q 'standby fips140 enabled=true enforced=true version=v1.0.0' "$EVIDENCE/b/steps.txt" \
    && grep -q 'fips140=only module=v1.0.0 enforced=true' "$TP/tools.txt" || FIPS_OK=0
fi
if [ "$A_OK" = 1 ] && [ "$B_OK" = 1 ] && [ "$FIPS_OK" = 1 ] && [ "$SIG_OK" = 1 ] \
   && grep -q 'gate_level=EXACT' "$EVIDENCE/a/steps.txt" && grep -q 'rogue refused after' "$EVIDENCE/a/steps.txt" && grep -q 'rogue with the sealed files exit=1 sealed to' "$EVIDENCE/a/steps.txt" \
   && grep -q 'release exit=0' "$EVIDENCE/a/steps.txt" && grep -q "release suite=$WANT" "$EVIDENCE/a/steps.txt" && grep -q 'confirm exit=0' "$EVIDENCE/a/steps.txt" \
   && grep -q 'unlisted exit=1 policy denied key release: destination measurement not in allow-list' "$EVIDENCE/a/steps.txt" && grep -q 'stopped exit=1 policy denied key release: operator stop in force' "$EVIDENCE/a/steps.txt" \
   && grep -q 'audit verify exit=0' "$EVIDENCE/a/steps.txt" && grep -q 'xcc audit verify exit=0' "$EVIDENCE/a/steps.txt" \
   && grep -q 'standby gate_level=EXACT' "$EVIDENCE/b/steps.txt" \
   && grep -q 'third-party audit verify (return path) exit=0' "$TP/steps.txt" && grep -q 'third-party audit verify (cross-cloud) exit=0' "$TP/steps.txt" \
   && grep -q 'third-party lineage .* exit=0' "$TP/steps.txt"; then OK=1; fi
mark run_end
# runner.log is the runner's own transcript, written by tee until the runner
# exits — after this line — so it stays outside the sums.
( cd "$EVIDENCE" && find . -type f ! -name sha256sums.txt ! -name runner.log -print0 | sort -z | xargs -0 shasum -a 256 > sha256sums.txt )
echo "evidence: ${EVIDENCE#"$ROOT"/}"
[ "$OK" = 1 ] || { echo "FAIL: the run did not reach every mark; see the steps above (signature suite $SIGSUITE on the record: SIG_OK=$SIG_OK)"; exit 1; }
echo "PASS: reference design 01 end to end on SEV-SNP under $PROFILE ($WANT; signatures $SIGSUITE)${VG_FIPS:+ on the certified module v1.0.0 with enforcement on, every party} — the job EXACT on the bank, the key released to the attested standby and the restore gated EXACT there, four refusals, both audit logs verified by the third party ($STAMP)"
