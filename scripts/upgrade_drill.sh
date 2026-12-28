#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# upgrade_drill.sh TAG [PLACE...] — a deployment on two releases at once. Of
# one with a standby: the live tests of its custodians, its sentinel and its
# standby, with the programs of the release TAG on some of the machines and
# this tree's on the others. Of a server with a console: its way over, back and
# over again with its stop pressed, and TAG's application before this tree's
# servers. The places are those of test/integration/earlier_release_test.go and
# the console, all of them unless given:
#
#   first-start        a machine a test starts again comes back on this tree's
#                      programs, and goes on from what TAG's left there
#   started-again      the other way round: a step back
#   custodians         TAG on the custodians, and on no other machine
#   other-machines     TAG on the primary's sentinel and the standby
#   every-second-one   TAG on every second custodian, and on the standby
#   console            cmd/vgconsole/earlier_release_test.go
#   everywhere         TAG alone: what of a failure is its own
#
# TAG's programs are built from its tag, by the Go it names. The two longest
# tests are left to `make test-integration`. An hour or so for all the places.
set -euo pipefail

TAG="${1:?usage: upgrade_drill.sh TAG [PLACE...]}"
shift
cd "$(dirname "${BASH_SOURCE[0]}")/.."
[ $# -gt 0 ] || set -- console first-start started-again custodians other-machines every-second-one

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir "$WORK/src" "$WORK/programs"
git archive "$TAG" | tar -xf - -C "$WORK/src"
(
  cd "$WORK/src"
  GOTOOLCHAIN="go$(awk '$1 == "go" {print $2}' go.mod)" go build -o "$WORK/programs/" \
    ./cmd/sagvd ./cmd/acp-bootstrap ./cmd/acpctl ./cmd/acp-compute ./cmd/acp-keygen ./cmd/vgconsole
)

# A test of a fault TAG has and this tree has mended is left out where it asks
# TAG's custodian (CHANGELOG.md of the release that mended it, "Fixed").
case "$TAG" in
  v0.15.0) mended='UnderTheNextPolicyAReplacementDealsTheChainBefore' ;;
  *) mended='' ;;
esac

bad=0
for place in "$@"; do
  skip='TenLosses|ABurst' without=''
  tests=(-timeout=40m -tags=integration -run '^TestLive(Custody|Failover)_' ./test/integration/)
  case "$place" in
    console) tests=(-timeout=10m -run '^TestEarlierRelease_' ./cmd/vgconsole/) ;;
    started-again | custodians)
      [ -z "$mended" ] || { skip="$skip|$mended"; without=", without $mended (mended since)"; }
      ;;
  esac
  log="$WORK/$place.log" rc=0
  VG_EARLIER="$WORK/programs" VG_EARLIER_ON="$place" go test -count=1 -v -skip "$skip" "${tests[@]}" > "$log" 2>&1 || rc=$?
  echo "$TAG on $place: $(grep -c '^--- PASS' "$log" || true) tests passed, $(grep -c '^--- FAIL' "$log" || true) failed;" \
    "$(grep -c ": the earlier release's " "$log" || true) starts of $TAG's programs, $(grep -c ": this tree's " "$log" || true) of this tree's$without"
  if [ "$rc" != 0 ]; then
    bad=1
    cat "$log"
  fi
done
exit "$bad"
