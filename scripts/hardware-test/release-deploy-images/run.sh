#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# A release's container images, verified and run on real AMD SEV-SNP: what an
# operator who deploys from the registry does. sagvd and acp-compute run from
# the two images; no program of the product comes from this tree.
#
#   1. Downloads the release's images-<tag>.txt and verifies it under its
#      Sigstore bundle. Verifies each image by digest: the keyless signature
#      under the release workflow's identity, the SPDX SBOM attestation, the
#      SLSA container provenance. Exports each image: the binary inside must
#      be byte for byte the release asset of the same name, whose bundle is
#      verified too.
#   2. Pulls the images by digest into tarballs (crane) and uploads the two
#      default ones, with the released acpctl, acp-keygen and worker package,
#      to a new private bucket. The guest loads the images from there, so
#      nothing on it reaches the registry or trusts a tag.
#   3. Boots an n2d SEV-SNP Confidential VM whose startup script is
#      cvm-returnpath-images.sh. The daemons run as containers with the chip
#      reachable as deploy/compose/README.md states: the whole configfs bound
#      read-write, Docker's default AppArmor profile set aside, the two
#      devices passed, root inside. Both attest with the chip, the thief and
#      the unpinned worker are refused, a gate job runs, and the verdict and
#      the audit log come back.
#   4. Decodes the results beside the verification records, compares the two,
#      says PASS or FAIL, and deletes the VM and the bucket, after a failure
#      too. The run ends with 4 when a machine may still run.
#
# Usage: run.sh <project> <tag> [zone]        (an n2d-standard-4 for ~15 min)
# Needs gh, cosign, slsa-verifier, go (crane runs through `go run`), git, curl,
# gcloud and python3. The record is evidence/<the guest's stamp>/, with the
# runner's checks in verify/.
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
IDENTITY='^https://github\.com/vault-genome/vaultgenome-core/\.github/workflows/release\.yml@refs/tags/v'
ISSUER='https://token.actions.githubusercontent.com'
CRANE='github.com/google/go-containerregistry/cmd/crane@v0.20.3'
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
LOW="$(echo "$STAMP" | tr 'A-Z' 'a-z')"
NAME="vg-images-$LOW"
BUCKET="$PROJECT-vg-img-$LOW"
WORK="$(mktemp -d)"
RAW_DIR="${VG_E2E_RAW_DIR:-$HOME/.cache/vaultgenome/release-deploy-images}"; mkdir -p "$RAW_DIR"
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

echo "== 1. the release $TAG: images-$TAG.txt, the four image binaries, their bundles"
DL="$WORK/assets"; mkdir -p "$DL"
WORKER_PKG="genome-worker-$TAG.tar.gz"
gh release download "$TAG" --repo "$REPO" --dir "$DL" \
  --pattern "images-$TAG.txt*" --pattern sagvd --pattern 'sagvd.sigstore.json' --pattern acp-compute --pattern 'acp-compute.sigstore.json' \
  --pattern sagvd-fips --pattern 'sagvd-fips.sigstore.json' --pattern acp-compute-fips --pattern 'acp-compute-fips.sigstore.json' \
  --pattern acpctl --pattern 'acpctl.sigstore.json' --pattern acp-keygen --pattern 'acp-keygen.sigstore.json' \
  --pattern "$WORKER_PKG" --pattern "$WORKER_PKG.sigstore.json" >/dev/null
( cd "$DL" && sha256sum -- * ) | rec assets.sha256 >/dev/null
# From 0.8.0 the release carries the -fips images (ADR 0030) beside the two;
# a release before it has no -fips assets, and the kit verifies what is there.
FIPS_ASSETS=""; [ -f "$DL/sagvd-fips" ] && FIPS_ASSETS="sagvd-fips acp-compute-fips"
# shellcheck disable=SC2086
for f in "images-$TAG.txt" sagvd acp-compute $FIPS_ASSETS acpctl acp-keygen "$WORKER_PKG"; do
  ( cd "$DL" && retry cosign verify-blob --new-bundle-format --bundle "$f.sigstore.json" \
      --certificate-identity-regexp "$IDENTITY" --certificate-oidc-issuer "$ISSUER" "$f" ) 2>&1 | rec cosign.txt | tail -1 | sed "s|^|  $f: |"
done
WANT_OK=6; [ -n "$FIPS_ASSETS" ] && WANT_OK=8
test "$(grep -c 'Verified OK' "$EVIDENCE/verify/cosign.txt")" = "$WANT_OK" || { echo "ERROR: an asset did not verify"; exit 1; }
N_IMAGES="$(grep -c . "$DL/images-$TAG.txt")"
cp "$DL/images-$TAG.txt" "$EVIDENCE/verify/"
cat "$DL/images-$TAG.txt" | sed 's|^|  |'

echo "== 1b. each image is publicly readable: an anonymous pull of its manifest"
# A package pushed for the first time is private, and ghcr answers an
# anonymous reader with HTTP 403 (cosign: "authentication required"). An org
# owner makes it public once (Package settings → Change visibility → Public),
# and the pull below answers 200. No local registry login is consulted: this
# is what an integrator sees.
while read -r ref; do
  repo="${ref%@*}"; repo="${repo#ghcr.io/}"; digest="${ref##*@}"
  tok="$(curl -sS "https://ghcr.io/token?scope=repository:$repo:pull" | sed -n 's/.*"token":"\([^"]*\)".*/\1/p')"
  code="$(curl -sS -o /dev/null -w '%{http_code}' -H "Authorization: Bearer $tok" \
    -H 'Accept: application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json, application/vnd.oci.image.index.v1+json' \
    "https://ghcr.io/v2/$repo/manifests/$digest")"
  echo "  $ref: anonymous manifest HTTP $code" | rec public-read.txt
  if [ "$code" != 200 ]; then
    echo "ERROR: $ref is not publicly readable (HTTP $code): a package pushed for the first time is private."
    echo "       An org owner makes it public once: https://github.com/orgs/${REPO%%/*}/packages/container/${repo#*/}/settings"
    echo "       (Danger zone → Change visibility → Public; if Public is greyed out there, first allow public"
    echo "       containers in Organization settings → Packages → Package creation), then run again."
    exit 1
  fi
done < "$DL/images-$TAG.txt"

echo "== 2. each image by digest: the signature, the SBOM attestation, the provenance, the binary inside"
while read -r ref; do
  name="${ref##*/}"; name="${name%@*}"; digest="${ref##*@}"
  echo "  $name @ $digest"
  # `cosign verify` and `verify-attestation` print "Verification for <ref> --"
  # over the checks they made, not verify-blob's "Verified OK".
  retry cosign verify "$ref" --certificate-identity-regexp "$IDENTITY" --certificate-oidc-issuer "$ISSUER" --output text 2>&1 | rec "image-$name-cosign.txt" | { grep -c '^Verification for ' || true; } | sed 's|^|    signature verifications: |'
  retry cosign verify-attestation --type spdxjson "$ref" --certificate-identity-regexp "$IDENTITY" --certificate-oidc-issuer "$ISSUER" --output text 2>&1 | rec "image-$name-attestation.txt" | { grep -c '^Verification for ' || true; } | sed 's|^|    SBOM attestation verifications: |'
  retry slsa-verifier verify-image "$ref" --source-uri "github.com/$REPO" --source-tag "$TAG" 2>&1 | rec "image-$name-slsa.txt" | tail -1 | sed 's|^|    |'
  # The signed manifest's config digest and its rootfs diff_ids, recorded
  # for the tie to the guest: docker's image id after `docker load` is a
  # digest of a manifest rebuilt on the guest (not the registry's), but
  # the loaded image's RootFS.Layers are the config's diff_ids, and the
  # decode step compares them.
  ( cd "$ROOT" && go run "$CRANE" manifest "$ref" ) | python3 -c 'import sys,json; m=json.load(sys.stdin); print(m["config"]["digest"])' | sed "s|^|$ref config.digest=|" | rec config-digests.txt | sed 's|^|    |'
  ( cd "$ROOT" && go run "$CRANE" config "$ref" ) | python3 -c 'import sys,json; print(json.dumps(json.load(sys.stdin)["rootfs"]["diff_ids"]))' > "$EVIDENCE/verify/diff-ids-$name.json"
  echo "    rootfs diff_ids recorded: $(python3 -c 'import sys,json; print(len(json.load(open(sys.argv[1]))))' "$EVIDENCE/verify/diff-ids-$name.json") layers"
  # The -fips image carries the -fips binary under the binary's own name
  # (the same Dockerfile, the same path), so it is a drop-in; the asset it
  # must equal is the -fips one.
  ( cd "$ROOT" && go run "$CRANE" export "$ref" - ) | tar -xO "usr/local/bin/${name%-fips}" > "$WORK/inside-$name"
  a="$(sha256sum "$WORK/inside-$name" | awk '{print $1}')"; b="$(sha256sum "$DL/$name" | awk '{print $1}')"
  if [ "$a" = "$b" ]; then echo "    binary inside = release asset ($a)" | rec binaries-inside.txt; else echo "    MISMATCH $name: image $a asset $b" | rec binaries-inside.txt; exit 1; fi
  ( cd "$ROOT" && go run "$CRANE" pull "$ref" "$WORK/$name.tar" )
  echo "    pulled to $name.tar ($(stat -f %z "$WORK/$name.tar" 2>/dev/null || stat -c %s "$WORK/$name.tar") bytes)"
done < "$DL/images-$TAG.txt"
test "$(grep -c '^Verification for ' "$EVIDENCE"/verify/image-*-cosign.txt | awk -F: '{s+=$2} END {print s}')" -ge "$N_IMAGES" || { echo "ERROR: an image signature did not verify"; exit 1; }
test "$(grep -c '^Verification for ' "$EVIDENCE"/verify/image-*-attestation.txt | awk -F: '{s+=$2} END {print s}')" -ge "$N_IMAGES" || { echo "ERROR: an image SBOM attestation did not verify"; exit 1; }
test "$(grep -c 'PASSED: SLSA verification passed' "$EVIDENCE"/verify/image-*-slsa.txt | awk -F: '{s+=$2} END {print s}')" = "$N_IMAGES" || { echo "ERROR: an image provenance did not verify"; exit 1; }
( cd "$ROOT" && git fetch -q origin "refs/tags/$TAG:refs/tags/$TAG" 2>/dev/null || true
  git -c gpg.ssh.allowedSignersFile=.github/allowed_signers verify-tag "$TAG" ) 2>&1 | rec tag.txt | tail -1 | sed 's|^|  tag: |'
{ echo "release: $TAG"; echo "verified at: $(date -u +%Y-%m-%dT%H:%M:%SZ)"; echo "cosign: $(cosign version 2>&1 | grep GitVersion | awk '{print $2}')"
  echo "slsa-verifier: $(slsa-verifier version 2>&1 | grep -o -E 'v[0-9.]+' | head -1)"; echo "crane: $CRANE"; } | rec tools.txt >/dev/null

echo "== 3. what goes to the guest: the two image tarballs, the released acpctl, acp-keygen and worker package"
UP="$WORK/up"; mkdir -p "$UP"
cp "$WORK/sagvd.tar" "$UP/sagvd-image.tar"; cp "$WORK/acp-compute.tar" "$UP/acp-compute-image.tar"
cp "$DL/acpctl" "$UP/acpctl"; cp "$DL/acp-keygen" "$UP/keygen"; cp "$DL/$WORKER_PKG" "$UP/genome-worker.tgz"; cp "$DL/images-$TAG.txt" "$UP/images.txt"
( cd "$UP" && sha256sum -- * ) | rec guest-inputs.sha256 | sed 's|^|  |'

echo "== 4. upload to gs://$BUCKET"
gcloud storage buckets create "gs://$BUCKET" --project "$PROJECT" --location us-central1 --uniform-bucket-level-access >/dev/null
gcloud storage cp "$UP"/* "gs://$BUCKET/e2e/" --project "$PROJECT" >/dev/null

echo "== 5. boot $NAME (SEV-SNP, $ZONE): the daemons from the images"
gcloud compute instances create "$NAME" --project "$PROJECT" --zone "$ZONE" \
  --machine-type n2d-standard-4 --min-cpu-platform "AMD Milan" \
  --confidential-compute-type SEV_SNP --maintenance-policy TERMINATE \
  --image-family ubuntu-2404-lts-amd64 --image-project ubuntu-os-cloud \
  --boot-disk-size 30GB \
  --scopes storage-ro --metadata "vg-bucket=$BUCKET,vg-tag=$TAG" \
  --metadata-from-file "startup-script=$HERE/cvm-returnpath-images.sh" >/dev/null

echo "== 6. waiting for results on the serial console (up to 30 min)"
SERIAL="$RAW_DIR/serial-$STAMP.txt"
for _ in $(seq 1 180); do
  sleep 10
  gcloud compute instances get-serial-port-output "$NAME" --project "$PROJECT" --zone "$ZONE" 2>/dev/null | python3 "$REDACT" --stream > "$SERIAL" || true
  grep -q "===E2E-END===" "$SERIAL" && break
done
grep -q "===E2E-END===" "$SERIAL" || { echo "no results after 30 minutes"; tail -40 "$SERIAL"; exit 1; }
echo "serial capture: $SERIAL ($(shasum -a 256 "$SERIAL" | cut -d' ' -f1))"
# decode-results names the record by the guest's stamp; it is decoded
# under WORK and published into evidence/ with the runner's records inside
# it by one move — the record appears finished or not at all, and a second
# run in the same minutes cannot be mistaken for this one.
DEC="$WORK/decoded"; mkdir -p "$DEC"
"$E2E/decode-results.sh" "$SERIAL" "$DEC"
GUEST_STAMP="$(ls "$DEC" | head -1)"; [ -n "$GUEST_STAMP" ] || { echo "no decoded guest record"; exit 1; }
GUEST="$HERE/evidence/$GUEST_STAMP"; mkdir -p "$HERE/evidence"
[ ! -e "$GUEST" ] || { echo "ERROR: $GUEST is there already: another run began in the same second"; exit 1; }
mv "$EVIDENCE/verify" "$DEC/$GUEST_STAMP/verify"
mv "$DEC/$GUEST_STAMP" "$GUEST"; PUBLISHED=1
echo "evidence: $GUEST"
echo "== 7. the guest's record against the runner's: the six inputs, and each loaded image's layers against its signed config"
diff <(grep -E ' (sagvd-image\.tar|acp-compute-image\.tar|acpctl|keygen|genome-worker\.tgz|images\.txt)$' "$GUEST/verify/guest-inputs.sha256" | sort) \
     <(grep -E ' (sagvd-image\.tar|acp-compute-image\.tar|acpctl|keygen|genome-worker\.tgz|images\.txt)$' "$GUEST/inputs.sha256" | sort) \
  && echo "  the six inputs the guest hashed are the six the runner uploaded" || { echo "FAIL: the guest's inputs differ from the runner's"; exit 1; }
for name in sagvd acp-compute; do
  python3 -c 'import sys,json; a=json.load(open(sys.argv[1])); b=json.load(open(sys.argv[2])); sys.exit(0 if a==b and len(a)>0 else 1)' "$GUEST/verify/diff-ids-$name.json" "$GUEST/docker-rootfs-$name.json" \
    && echo "  $name: the loaded image's RootFS.Layers are the signed config's diff_ids" \
    || { echo "FAIL: $name: the loaded image's layers are not the signed config's diff_ids"; exit 1; }
done
grep -E 'image|exit=|refused|session opened|gate_level|audit verify|elapsed' "$GUEST/steps.txt" | sed 's|^|  |'
grep -q 'gate_level=EXACT' "$GUEST/steps.txt" && grep -q 'audit verify exit=0' "$GUEST/steps.txt" && grep -q 'rogue refused' "$GUEST/steps.txt" \
  && grep -q 'rogue with the sealed files exit=1 sealed to' "$GUEST/steps.txt" \
  && echo "PASS: the Return Path from the release images on SEV-SNP ($GUEST_STAMP)" || { echo "FAIL: see $GUEST/steps.txt"; exit 1; }
