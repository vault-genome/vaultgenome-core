#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# upgrade_drill.sh TAG [PLACE...] — a deployment on two releases at once. Of
# an authority and its workers: their live tests, with the programs of the
# release TAG on one side and this tree's on the other. Of one with a standby,
# and of a fleet: the live tests of its custodians, its sentinels and its
# servers, with TAG's programs on some of the machines. Of a server with a
# console: its way over, back and over again with its stop pressed, and TAG's
# application before this tree's servers. The places are those of
# test/integration/earlier_release_test.go and the console, all of them unless
# given:
#
#   first-start        a machine a test starts again comes back on this tree's
#                      programs, and goes on from what TAG's left there
#   started-again      the other way round: a step back
#   custodians         TAG on the custodians, and on no other machine
#   other-machines     TAG on the sentinels, and on the servers that restore
#   every-second-one   TAG on every second custodian, and on those servers
#   workers            TAG on the workers, this tree on their authority
#   authority          the other way round
#   console            cmd/vgconsole/earlier_release_test.go
#   everywhere         TAG alone: what of a failure is its own
#
# TAG's programs are built from its tag, by the Go it names. The two longest
# tests are left to `make test-integration`. All the places take two and a quarter
# hours or so.
set -euo pipefail

TAG="${1:?usage: upgrade_drill.sh TAG [PLACE...]}"
shift
cd "$(dirname "${BASH_SOURCE[0]}")/.."
[ $# -gt 0 ] || set -- console workers authority first-start started-again custodians other-machines every-second-one

WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
mkdir "$WORK/src" "$WORK/programs"
git archive "$TAG" | tar -xf - -C "$WORK/src"
(
  cd "$WORK/src"
  GOTOOLCHAIN="go$(awk '$1 == "go" {print $2}' go.mod)" go build -o "$WORK/programs/" \
    ./cmd/sagvd ./cmd/acp-bootstrap ./cmd/acpctl ./cmd/acp-compute ./cmd/acp-keygen ./cmd/vgconsole
)

# An authority that hangs for a while is left out: 0.16.0's worker may end then,
# and its authority gives the next job to a worker that has gone. So is the test
# that reads a request's whole record, of which 0.16.0's acpctl prints a part.
daemons=(-timeout=20m -tags=integration -run '^TestLiveDaemons_' ./test/integration/)
bad=0
for place in "$@"; do
  case "$place" in
    console) tests=(-timeout=10m -run '^TestEarlierRelease_' ./cmd/vgconsole/) ;;
    workers) tests=("${daemons[@]}" -skip AuthorityThatHangs) ;;
    authority) tests=("${daemons[@]}" -skip 'AuthorityThatHangs|TwoWorkersServed') ;;
    *) tests=(-timeout=90m -tags=integration -run '^TestLive(Custody|Failover|Ring)_' -skip 'TenLosses|ABurst' ./test/integration/) ;;
  esac
  log="$WORK/$place.log" rc=0
  VG_EARLIER="$WORK/programs" VG_EARLIER_ON="$place" go test -count=1 -v "${tests[@]}" > "$log" 2>&1 || rc=$?
  theirs=$(grep -c ": the earlier release's " "$log" || true)
  echo "$TAG on $place: $(grep -c '^--- PASS' "$log" || true) tests passed, $(grep -c '^--- FAIL' "$log" || true) failed;" \
    "$theirs starts of $TAG's programs, $(grep -c ": this tree's " "$log" || true) of this tree's"
  if [ "$rc" != 0 ] || [ "$theirs" = 0 ]; then
    bad=1
    cat "$log"
  fi
done
exit "$bad"
