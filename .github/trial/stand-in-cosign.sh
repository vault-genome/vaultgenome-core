#!/bin/bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# Stands in for cosign where the release is made dry (quiet-release.yml of the
# branch trial/console-applications): it holds the file that would be signed
# to be there and makes the files a signature comes in. It signs nothing and
# asks nobody.
set -euo pipefail
did="$1"
shift
blob="" files=()
while [ $# -gt 0 ]; do
  case "$1" in
    --output-signature | --output-certificate | --bundle) files+=("$2"); shift ;;
    --certificate-identity | --certificate-oidc-issuer) shift ;;
    --*) ;;
    *) blob="$1" ;;
  esac
  shift
done
[ -s "$blob" ] || { echo "cosign $did: no such file: $blob" >&2; exit 1; }
[ ${#files[@]} -gt 0 ] || { echo "cosign $did: names no file of a signature" >&2; exit 1; }
case "$did" in
  sign-blob) for f in "${files[@]}"; do echo "made dry, no signature" > "$f"; done ;;
  verify-blob) for f in "${files[@]}"; do [ -s "$f" ] || { echo "cosign $did: no such file: $f" >&2; exit 1; }; done ;;
  *) echo "cosign $did is not stood in for" >&2; exit 1 ;;
esac
echo "dry: cosign $did $blob"
