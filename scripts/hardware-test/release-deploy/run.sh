#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# A signed release, verified and run on real AMD SEV-SNP: what an operator who
# downloads a release does. No program of the product comes from this tree.
#
#   1. Downloads the release's assets (binaries, signatures, certificates,
#      SBOMs, SLSA provenance) and verifies every one: cosign keyless
#      signatures against the release workflow's identity, SLSA provenance
#      against the source tag, the tag's own signature against the keys in
#      .github/allowed_signers.
#   2. Rebuilds from the tag every released binary (the five, their -fips
#      variants, the tools for the other platforms), the worker package and
#      the Python distribution. Each hash must equal the released file's.
#   3. Runs the guest script of gcp-sev-snp/returnpath-e2e with the released
#      files on a fresh n2d SEV-SNP Confidential VM. Both daemons attest with
#      the chip. A thief with the sealed key files and a worker that is not
#      pinned are refused; the pinned worker is admitted, a gate job runs, and
#      the verdict and the audit log come back. The guest fetches the AMD
#      chain from KDS with the released acpctl, which verifies it against the
#      roots the binary pins (ADR 0024).
#   4. Decodes the results beside the verification records, says PASS or FAIL,
#      and deletes the VM and the bucket, after a failure too. The run ends
#      with 4 when a machine may still run.
#
# Usage: run.sh <project> <tag> [zone]        (an n2d-standard-4 for ~15 min)
# Needs gh, cosign, slsa-verifier, go, git, make, gcloud, python3 (3.12, for the
# Python distribution's rebuild), and for the package rebuilds GNU tar and GNU
# gzip: tar and gzip on Linux, gtar and gzip from Homebrew on macOS. Apple's
# gzip writes another deflate stream for the same tar, so the file would not
# match although its contents do.
#
# The record is evidence/<stamp>/: verify/ (the checks of the release),
# results/ (the guest's) and serial-console.txt.
set -euo pipefail
PROJECT="${1:?usage: run.sh <project> <tag> [zone]}"
TAG="${2:?usage: run.sh <project> <tag> [zone]}"
ZONE="${3:-us-central1-c}"
HERE="$(cd "$(dirname "$0")" && pwd)"
# A console is kept with no account of whoever ran the kit in it
# (redact-record.py; scripts/check-records.sh holds the tree to that).
REDACT="$HERE/../redact-record.py"
ROOT="$(cd "$HERE/../../.." && pwd)"
E2E="$ROOT/scripts/hardware-test/gcp-sev-snp/returnpath-e2e"
REPO="vault-genome/vaultgenome-core"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
LOW="$(echo "$STAMP" | tr 'A-Z' 'a-z')"
NAME="vg-release-$LOW"
BUCKET="$PROJECT-vg-rel-$LOW"
WORK="$(mktemp -d)"
RAW_DIR="${VG_E2E_RAW_DIR:-$HOME/.cache/vaultgenome/release-deploy}"; mkdir -p "$RAW_DIR"
# The record is staged under WORK and published into evidence/ by one move
# at the end: a directory under evidence/ is a finished record, never a run
# in flight. A run that stops early leaves its stage beside the raw capture,
# outside the tree (RAW_DIR/failed-<stamp>).
EVIDENCE="$WORK/evidence"; PUBLISHED=0
mkdir -p "$EVIDENCE/verify"
# cosign's TUF cache is this run's own (TUF_ROOT), so that two kits in the
# same minutes do not race on one, and a fetch that stumbles on the mirror is
# retried.
export TUF_ROOT="$WORK/tuf"
retry() { local n; for n in 1 2 3; do "$@" && return 0; [ "$n" = 3 ] && return 1; echo "  (attempt $n failed; retrying in $((n * 5)) s)"; sleep $((n * 5)); done; }
# shellcheck source-path=SCRIPTDIR source=../drop.sh
. "$HERE/../drop.sh"
cleanup() {
  cleaning "$HERE"
  echo "cleanup: deleting $NAME and gs://$BUCKET"
  gcloud compute instances delete "$NAME" --project "$PROJECT" --zone "$ZONE" --quiet >/dev/null 2>"$WORK/err" \
    || grep -q 'was not found' "$WORK/err" || { cat "$WORK/err"; echo "WARNING: $NAME may still run; delete it by hand"; LEFT=1; }
  drop "gs://$BUCKET" gcloud storage rm -r "gs://$BUCKET" --project "$PROJECT"
  if [ "$PUBLISHED" = 0 ] && [ -d "$EVIDENCE" ]; then cp -R "$EVIDENCE" "$RAW_DIR/failed-$STAMP" && echo "the run's stage is kept at $RAW_DIR/failed-$STAMP (outside the tree)"; fi
  rm -rf "$WORK"
  [ -z "${LEFT:-}" ] || exit 4
}
trap cleanup EXIT
retry cosign initialize > "$EVIDENCE/verify/cosign-initialize.txt" 2>&1 || { echo "ERROR: cosign initialize failed three times (the TUF mirror)"; exit 1; }
rec() { tee -a "$EVIDENCE/verify/$1" ; }

echo "== 1. download the release $TAG"
DL="$WORK/assets"; mkdir -p "$DL"
gh release download "$TAG" --repo "$REPO" --dir "$DL" >/dev/null
( cd "$DL" && sha256sum -- * ) | rec assets.sha256 >/dev/null
echo "assets: $(ls "$DL" | wc -l | tr -d ' ') files"

echo "== 2. verify every asset"
IDENTITY='^https://github\.com/vault-genome/vaultgenome-core/\.github/workflows/release\.yml@refs/tags/v'
ISSUER='https://token.actions.githubusercontent.com'
WORKER_PKG="genome-worker-$TAG.tar.gz"
# The artifacts: five binaries, their -fips variants on the certified module
# (ADR 0030, from 0.8.0), the worker package, the tools for the other
# platforms (<tool>-<os>-<arch>, .exe on Windows; the Makefile's build-cross)
# and the Python distribution, the wheel and the sdist (both from 0.12.0),
# and the console's applications (from 0.16.0): a disk image for macOS, an
# installer for Windows, a package for Debian and Ubuntu on each of two
# processors. Each has a signature, a certificate and an SBOM signed the same
# way. A signed list of every artifact's SHA-256, checksums-<tag>.txt, is
# beside them from 0.12.0: it is verified first, and the artifacts are the
# ones it names. 2b holds the list's tools for the other platforms to those
# the tag's Makefile builds.
FIPS_BINARIES=""; CROSS_BINARIES=""; APPS=""; PY_DIST=""
CHECKSUMS=""; [ -f "$DL/checksums-$TAG.txt" ] && CHECKSUMS="checksums-$TAG.txt"
if [ -n "$CHECKSUMS" ]; then
  out="$( ( cd "$DL" && retry cosign verify-blob --signature "$CHECKSUMS.sig" --certificate "$CHECKSUMS.cert" \
      --certificate-identity-regexp "$IDENTITY" --certificate-oidc-issuer "$ISSUER" "$CHECKSUMS" ) 2>&1 )" || true
  printf '%s\n' "$out" | rec cosign.txt | tail -1 | sed "s|^|  $CHECKSUMS: |"
  case "$out" in *"Verified OK"*) ;; *) echo "ERROR: the signed checksums list did not verify; the kit takes nothing it names"; exit 1;; esac
  ( cd "$DL" && retry slsa-verifier verify-artifact "$CHECKSUMS" --provenance-path multiple.intoto.jsonl \
      --source-uri "github.com/$REPO" --source-tag "$TAG" ) 2>&1 | rec slsa.txt | tail -1 | sed "s|^|  $CHECKSUMS: |"
  LISTED="$(awk '{ n = $2; sub(/^\*/, "", n); print n }' "$DL/$CHECKSUMS")"
  N_ART=0; NAMED=" "
  for n in $LISTED; do
    N_ART=$((N_ART + 1)); NAMED="$NAMED$n "
    case "$n" in
      sagvd|acp-compute|acpctl|acp-bootstrap|acp-keygen|"$WORKER_PKG") ;;
      vaultgenome-*-py3-none-any.whl|vaultgenome-*.tar.gz) PY_DIST="$PY_DIST $n" ;;
      Vault-Genome-"$TAG".dmg|Vault-Genome-"$TAG"-setup.exe|vault-genome_"${TAG#v}"_*.deb) APPS="$APPS $n" ;;
      *-fips) FIPS_BINARIES="$FIPS_BINARIES $n" ;;
      *-linux-*|*-darwin-*|*-windows-*) CROSS_BINARIES="$CROSS_BINARIES $n" ;;
      *) echo "ERROR: the signed list names $n, an artifact this kit does not know"; exit 1 ;;
    esac
  done
  for n in sagvd acp-compute acpctl acp-bootstrap acp-keygen "$WORKER_PKG"; do
    case "$NAMED" in *" $n "*) ;; *) echo "ERROR: the signed list does not name $n"; exit 1;; esac
  done
  ( cd "$DL" && sha256sum -c --strict "$CHECKSUMS" ) 2>&1 | rec checksums.txt >/dev/null || true
  echo "  $CHECKSUMS: $(grep -c ': OK$' "$EVIDENCE/verify/checksums.txt") of the $N_ART artifacts it names downloaded and matching"
  test "$(grep -c ': OK$' "$EVIDENCE/verify/checksums.txt")" = "$N_ART" || { echo "ERROR: the signed checksums list does not match the downloaded files"; exit 1; }
else
  # Before 0.12.0 there is no list: the five, from 0.8.0 the -fips five
  # by their presence, and the worker package.
  [ -f "$DL/sagvd-fips" ] && FIPS_BINARIES="sagvd-fips acp-compute-fips acpctl-fips acp-bootstrap-fips acp-keygen-fips"
  N_ART=6; [ -n "$FIPS_BINARIES" ] && N_ART=11
fi
# the signature pairs and the provenances to expect: two per artifact (the
# file and its SBOM) and one per artifact; the checksums list adds one each
N_SIG=$((N_ART * 2)); N_PROV=$N_ART
[ -n "$CHECKSUMS" ] && { N_SIG=$((N_SIG + 1)); N_PROV=$((N_PROV + 1)); }
# shellcheck disable=SC2086
for b in sagvd acp-compute acpctl acp-bootstrap acp-keygen $FIPS_BINARIES $CROSS_BINARIES $APPS $PY_DIST "$WORKER_PKG"; do
  sbom="$b.sbom.spdx.json"; sbomsig="$b.sbom.sig"; sbomcert="$b.sbom.cert"
  [ "$b" = "$WORKER_PKG" ] && { sbom="genome-worker-$TAG.sbom.spdx.json"; sbomsig="genome-worker-$TAG.sbom.sig"; sbomcert="genome-worker-$TAG.sbom.cert"; }
  for f in "$b" "$sbom"; do
    sig="$f.sig"; cert="$f.cert"
    [ "$f" = "$sbom" ] && { sig="$sbomsig"; cert="$sbomcert"; }
    ( cd "$DL" && retry cosign verify-blob --signature "$sig" --certificate "$cert" \
        --certificate-identity-regexp "$IDENTITY" --certificate-oidc-issuer "$ISSUER" "$f" ) 2>&1 | rec cosign.txt | tail -1 | sed "s|^|  $f: |"
  done
  ( cd "$DL" && retry slsa-verifier verify-artifact "$b" --provenance-path multiple.intoto.jsonl \
      --source-uri "github.com/$REPO" --source-tag "$TAG" ) 2>&1 | rec slsa.txt | tail -1 | sed "s|^|  $b: |"
done
( cd "$ROOT" && git fetch -q origin "refs/tags/$TAG:refs/tags/$TAG" 2>/dev/null || true
  git -c gpg.ssh.allowedSignersFile=.github/allowed_signers verify-tag "$TAG" ) 2>&1 | rec tag.txt | tail -2 | sed 's|^|  tag: |'
{ echo "release: $TAG"; echo "verified at: $(date -u +%Y-%m-%dT%H:%M:%SZ)"; echo "cosign: $(cosign version 2>&1 | grep GitVersion | awk '{print $2}')"; echo "slsa-verifier: $(slsa-verifier version 2>&1 | grep GitVersion | awk '{print $2}')"; } | rec tools.txt >/dev/null
# grep -c ends with 1 when it counts none, which under pipefail would stop the
# run without a word: the count is printed, and the test below names it.
echo "  cosign Verified OK: $(grep -c 'Verified OK' "$EVIDENCE/verify/cosign.txt" || true)"
echo "  slsa PASSED: $(grep -c 'PASSED: SLSA verification passed' "$EVIDENCE/verify/slsa.txt" || true)"
test "$(grep -c 'Verified OK' "$EVIDENCE/verify/cosign.txt")" = "$N_SIG" || { echo "ERROR: a signature did not verify"; exit 1; }
# A release from 0.4.3 on has a Sigstore bundle beside each pair, twelve or
# more. The same files are verified from their bundles with the Sigstore trust
# root as a file (cosign initialize fetches it) and no route: the check an
# air-gapped site runs. On macOS sandbox-exec takes the route away from
# cosign; elsewhere the check runs with the route and says so. The bundle of
# images-<tag>.txt is verified with the images (release-deploy-images).
if [ "$(ls "$DL"/*.sigstore.json 2>/dev/null | wc -l | tr -d ' ')" -ge 12 ]; then
  # the trust root is in this run's TUF cache (cosign initialize, above)
  TRUSTED_ROOT="$(find "${TUF_ROOT:-$HOME/.sigstore/root}" -name trusted_root.json 2>/dev/null | head -1)"
  [ -n "$TRUSTED_ROOT" ] || { echo "ERROR: no trusted_root.json in cosign's TUF cache after cosign initialize"; exit 1; }
  cp "$TRUSTED_ROOT" "$DL/trusted_root.json"
  echo "  trusted_root.json: sha256 $(shasum -a 256 "$DL/trusted_root.json" | awk '{print $1}')" | rec tools.txt
  if command -v sandbox-exec >/dev/null 2>&1; then NONET=(sandbox-exec -p '(version 1)(allow default)(deny network*)' env TUF_ROOT=/nonexistent); echo "  the bundle check runs with the network denied (sandbox-exec)"; else NONET=(env); echo "  the bundle check runs with the route (no sandbox-exec here)"; fi
  # shellcheck disable=SC2086
  for b in sagvd acp-compute acpctl acp-bootstrap acp-keygen $FIPS_BINARIES $CROSS_BINARIES $APPS $PY_DIST "$WORKER_PKG" $CHECKSUMS; do
    sbom="$b.sbom.spdx.json"; sbombundle="$b.sbom.sigstore.json"
    [ "$b" = "$WORKER_PKG" ] && { sbom="genome-worker-$TAG.sbom.spdx.json"; sbombundle="genome-worker-$TAG.sbom.sigstore.json"; }
    [ "$b" = "$CHECKSUMS" ] && sbom=""   # the list has no SBOM of its own
    for f in "$b" $sbom; do
      bundle="$f.sigstore.json"; [ "$f" = "$sbom" ] && bundle="$sbombundle"
      ( cd "$DL" && "${NONET[@]}" cosign verify-blob --new-bundle-format --bundle "$bundle" --trusted-root trusted_root.json \
          --certificate-identity-regexp "$IDENTITY" --certificate-oidc-issuer "$ISSUER" "$f" ) 2>&1 | rec cosign-bundle-nonet.txt | tail -1 | sed "s|^|  bundle, no route, $f: |"
    done
  done
  echo "  cosign bundle with --trusted-root Verified OK: $(grep -c 'Verified OK' "$EVIDENCE/verify/cosign-bundle-nonet.txt" || true)"
  test "$(grep -c 'Verified OK' "$EVIDENCE/verify/cosign-bundle-nonet.txt")" = "$N_SIG" || { echo "ERROR: a bundle did not verify with --trusted-root"; exit 1; }
else
  echo "  no Sigstore bundles in this release (before 0.4.3): the pairs only"
fi
test "$(grep -c 'PASSED: SLSA verification passed' "$EVIDENCE/verify/slsa.txt")" = "$N_PROV" || { echo "ERROR: a provenance did not verify"; exit 1; }
grep -q 'Good "git" signature' "$EVIDENCE/verify/tag.txt" || { echo "ERROR: the tag's signature did not verify against .github/allowed_signers"; exit 1; }

echo "== 2b. rebuild from the tag and compare with the released binaries and package (release procedure §5.4)"
REBUILD="$WORK/rebuild"
git clone -q --no-checkout "https://github.com/$REPO.git" "$REBUILD"
# The same inputs release.yml uses: the tag as VERSION, the full commit as
# COMMIT, the commit's time as SOURCE_DATE_EPOCH, CGO off, linux/amd64 (the
# cross builds set their own GOOS/GOARCH in the Makefile's rules); the
# package with the same tar flags (GNU tar: gtar on macOS) and GNU gzip. The
# same tar compressed by Apple's gzip is a different file, so a gzip that is
# not GNU's stops the run.
GTAR="$(command -v gtar || command -v tar)"
GZIP_BIN=""
for c in /opt/homebrew/bin/gzip /usr/local/bin/gzip "$(command -v gzip)"; do
  [ -x "$c" ] && "$c" --version 2>&1 | grep -qE 'GNU|Free Software Foundation' && { GZIP_BIN="$c"; break; }
done
[ -n "$GZIP_BIN" ] || { echo "ERROR: the package rebuild needs GNU gzip (brew install gzip on macOS); $(gzip --version 2>&1 | head -1) is not it"; exit 1; }
( cd "$REBUILD" && git checkout -q "$TAG" \
  && SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)" CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
     make -s build ${FIPS_BINARIES:+build-fips} ${CROSS_BINARIES:+build-cross} VERSION="$TAG" COMMIT="$(git rev-parse HEAD)" >/dev/null 2>&1 \
  && SOURCE_DATE_EPOCH="$(git log -1 --format=%ct)" \
     "$GTAR" --sort=name --mtime="@$(git log -1 --format=%ct)" --owner=0 --group=0 --numeric-owner \
       --exclude='__pycache__' --exclude='.pytest_cache' -C workers -cf - genome | "$GZIP_BIN" -n > "$REBUILD/$WORKER_PKG" )
# The Python distribution: the tag's own script builds it twice from the
# hash-pinned tools and repacks the sdist like the worker package.
[ -z "$PY_DIST" ] || ( cd "$REBUILD" && scripts/build_python_dist.sh "$REBUILD/pydist" >/dev/null 2>&1 ) \
  || { echo "ERROR: the Python distribution did not rebuild from the tag (scripts/build_python_dist.sh)"; exit 1; }
{
  # The Go named is the one the tag's go.mod selects: it built the files. The
  # folder the kit is run from may select another.
  echo "rebuilt from tag $TAG at $(git -C "$REBUILD" rev-parse HEAD) with $(cd "$REBUILD" && go version | awk '{print $3}'), $("$GTAR" --version | head -1), $("$GZIP_BIN" --version | head -1)${PY_DIST:+ and $(python3 --version 2>&1)} on $(uname -sm)"
  # The tools for the other platforms the signed list names are the ones
  # the tag's Makefile builds: a tool or a platform the list left out would
  # otherwise go unseen, as the kit takes the artifacts from the list.
  if [ -n "$CHECKSUMS" ]; then
    made="$(cd "$REBUILD" && make -s --no-print-directory cross-binaries)"
    # shellcheck disable=SC2086 # the names, split on purpose
    if [ "$(printf '%s\n' $made | sort)" = "$(printf '%s\n' $CROSS_BINARIES | sort)" ]; then
      echo "the tools for the other platforms: the signed list names the $(set -- $made; echo $#) the tag's Makefile builds"
    else
      echo "MISMATCH the tools for the other platforms: the tag's Makefile builds [$made], the signed list names [$CROSS_BINARIES ]"
    fi
  fi
  # shellcheck disable=SC2086
  for b in sagvd acp-compute acpctl acp-bootstrap acp-keygen $FIPS_BINARIES $CROSS_BINARIES; do
    r=$(sha256sum "$REBUILD/bin/$b" | awk '{print $1}'); d=$(sha256sum "$DL/$b" | awk '{print $1}')
    if [ "$r" = "$d" ]; then echo "$b: rebuilt sha256 equals the released file ($d)"; else echo "$b: MISMATCH rebuilt=$r released=$d"; fi
  done
  r=$(sha256sum "$REBUILD/$WORKER_PKG" | awk '{print $1}'); d=$(sha256sum "$DL/$WORKER_PKG" | awk '{print $1}')
  if [ "$r" = "$d" ]; then echo "$WORKER_PKG: repacked sha256 equals the released file ($d)"; else echo "$WORKER_PKG: MISMATCH repacked=$r released=$d"; fi
  # An application carries the time it was made and is not rebuilt. The
  # program in a Debian package, which can be opened anywhere, is the one
  # the release carries by itself; the release job held the programs of
  # every application to its own before they were packed.
  for f in $APPS; do
    case "$f" in *.deb) ;; *) echo "$f: signed and attested; not rebuilt"; continue ;; esac
    b="${f##*_}"; b="vgconsole-linux-${b%.deb}"
    r=$(python3 -I "$HERE/deb_program.py" "$DL/$f" ./usr/lib/vault-genome/vgconsole); d=$(sha256sum "$DL/$b" | awk '{print $1}')
    if [ "$r" = "$d" ]; then echo "$f: the program in it is the released $b ($d)"; else echo "$f: MISMATCH the program in it=$r released $b=$d"; fi
  done
  for f in $PY_DIST; do
    r=$(sha256sum "$REBUILD/pydist/$f" | awk '{print $1}'); d=$(sha256sum "$DL/$f" | awk '{print $1}')
    if [ "$r" = "$d" ]; then echo "$f: rebuilt sha256 equals the released file ($d)"; else echo "$f: MISMATCH rebuilt=$r released=$d"; fi
  done
} | rec rebuild.txt | sed 's|^|  |'
grep -q MISMATCH "$EVIDENCE/verify/rebuild.txt" && { echo "ERROR: a rebuilt artifact differs from the released file"; exit 1; }

echo "== 3. what goes to the guest: the released binaries and package, nothing from this tree"
BUILD="$WORK/build"; mkdir -p "$BUILD"
for b in sagvd acp-compute acpctl; do cp "$DL/$b" "$BUILD/$b"; chmod +x "$BUILD/$b"; done
# The guest script calls the helper keygen and the package genome-worker.tgz.
cp "$DL/acp-keygen" "$BUILD/keygen"; chmod +x "$BUILD/keygen"
cp "$DL/$WORKER_PKG" "$BUILD/genome-worker.tgz"
( cd "$BUILD" && sha256sum -- * ) | rec uploaded.sha256 >/dev/null
echo "  every uploaded file is a release asset of $TAG; the guest fetches the AMD Milan chain from KDS with the released acpctl (tee fetch-amd-chain)" | rec tools.txt

echo "== 4. upload to gs://$BUCKET"
gcloud storage buckets create "gs://$BUCKET" --project "$PROJECT" --location us-central1 --uniform-bucket-level-access >/dev/null
gcloud storage cp "$BUILD"/* "gs://$BUCKET/e2e/" --project "$PROJECT" >/dev/null

echo "== 5. boot $NAME (SEV-SNP, $ZONE) with the Return Path guest script of the tree"
gcloud compute instances create "$NAME" --project "$PROJECT" --zone "$ZONE" \
  --machine-type n2d-standard-4 --min-cpu-platform "AMD Milan" \
  --confidential-compute-type SEV_SNP --maintenance-policy TERMINATE \
  --image-family ubuntu-2404-lts-amd64 --image-project ubuntu-os-cloud \
  --boot-disk-size 20GB \
  --scopes storage-ro --metadata "vg-bucket=$BUCKET" \
  --metadata-from-file "startup-script=$E2E/cvm-returnpath.sh" >/dev/null

echo "== 6. waiting for results on the serial console (up to 25 min)"
SERIAL="$WORK/serial-$STAMP.txt"
for _ in $(seq 1 150); do
  sleep 10
  gcloud compute instances get-serial-port-output "$NAME" --project "$PROJECT" --zone "$ZONE" 2>/dev/null | python3 "$REDACT" --stream > "$SERIAL" || true
  grep -q "===E2E-END===" "$SERIAL" && break
done
grep -q "===E2E-END===" "$SERIAL" || { echo "no results after 25 minutes"; tail -40 "$SERIAL"; exit 1; }
cp "$SERIAL" "$EVIDENCE/serial-console.txt"
# decode-results.sh names the directory after the guest's own stamp; the
# results move under this run's directory, next to the verification records.
DEC="$WORK/decoded"; mkdir -p "$DEC"
"$E2E/decode-results.sh" "$SERIAL" "$DEC"
mv "$DEC"/*/ "$EVIDENCE/results"
# The record is complete: published into evidence/ by one move.
FINAL="$HERE/evidence/$STAMP"; mkdir -p "$HERE/evidence"
[ ! -e "$FINAL" ] || { echo "ERROR: $FINAL is there already: another run began in the same second"; exit 1; }
mv "$EVIDENCE" "$FINAL"; EVIDENCE="$FINAL"; PUBLISHED=1
echo "evidence: $EVIDENCE"
ls "$EVIDENCE/results" | tr '\n' ' '; echo

echo "== 7. the guest's result"
STEPS="$EVIDENCE/results/steps.txt"
grep -E 'exit=|refused|session opened|job status=|gate_level=|elapsed' "$STEPS" | sed 's|^|  |' || true
MISSING=""
for want in 'rogue with the sealed files exit=1 sealed to' 'rogue refused' 'gate_level=EXACT' 'audit verify exit=0'; do
  grep -q "$want" "$STEPS" || MISSING="$MISSING [$want]"
done
[ -z "$MISSING" ] || { echo "FAIL: $STEPS does not say$MISSING"; exit 1; }
echo "PASS: the Return Path from the release $TAG on SEV-SNP ($STAMP)"
