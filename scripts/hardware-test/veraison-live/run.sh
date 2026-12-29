#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# The delegated verifier against a live Veraison (ADR 0025). A daemon can
# leave the appraisal of its peer's Evidence to a RATS Verifier. This kit
# takes that client through one session with Veraison's verification service:
# it runs the test TestRATSVerifier_LiveVeraison_GCPSEVSNPReport
# (internal/shared/tee/rats_live_test.go), and keeps the well-known document,
# the EAR and a summary in evidence/<stamp>/.
#
# No cloud and no special hardware: the report is a captured one of a real
# SEV-SNP guest of Google Cloud (internal/shared/tee/testdata/veraison), and
# the session's nonce is its REPORT_DATA.
#
# It judges the record (check.sh) and ends with 0 when it prints PASS.
#
# Needs Go, git, python3, and a running Veraison with its sevsnp scheme, which
# holds AMD's Milan root and the report's launch measurement (README.md).
#
# Usage: run.sh
#        BENCH_HOME is a local installation of Veraison, ~/.attestation-bench
#        unless given. VG_VERAISON_URL, VG_VERAISON_CA, VG_VERAISON_CLIENT_CERT
#        and VG_VERAISON_CLIENT_KEY name another.
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../../.." && pwd)"
BENCH_HOME="${BENCH_HOME:-$HOME/.attestation-bench}"
V="$BENCH_HOME/veraison"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="$HERE/evidence/$STAMP"
mkdir -p "$OUT"
export VG_VERAISON_URL="${VG_VERAISON_URL:-https://localhost:8443}"
export VG_VERAISON_CA="${VG_VERAISON_CA:-$V/certs/rootCA.crt}"
export VG_VERAISON_CLIENT_CERT="${VG_VERAISON_CLIENT_CERT:-$BENCH_HOME/tls/ca-gateway.crt}"
export VG_VERAISON_CLIENT_KEY="${VG_VERAISON_CLIENT_KEY:-$BENCH_HOME/tls/ca-gateway.key}"
export VG_VERAISON_EVIDENCE_DIR="$OUT"
{
  echo "run=$STAMP"
  echo "tree=$(git -C "$ROOT" rev-parse HEAD)"
  echo "verifier_url=$VG_VERAISON_URL"
  echo "go=$(go version)"
  for s in vts provisioning verification management; do
    p="$V/logs/$s.pid"; [ -f "$p" ] && kill -0 "$(cat "$p")" 2>/dev/null && echo "$s=running" || echo "$s=stopped"
  done
  [ -f "$V/logs/corim-submit.json.sha256" ] && echo "corim_sha256=$(cat "$V/logs/corim-submit.json.sha256")"
} > "$OUT/metadata.txt"
cd "$ROOT"
go test -count=1 -v -run 'TestRATSVerifier_LiveVeraison' ./internal/shared/tee/ 2>&1 | tee "$OUT/go-test.log" || true
( cd "$OUT" && shasum -a 256 well-known.json ear.jwt summary.json go-test.log metadata.txt > sha256sums.txt 2>/dev/null ) || true
bash "$HERE/check.sh" "$OUT"
