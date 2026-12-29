#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# 02-build-enclave-image.sh: write the build manifest that the attestation
# document carries, and its SHA-512.
#
# It builds an enclave image (.eif) that holds acpctl from this tree and reads
# the image's PCR0, PCR1 and PCR2 into the manifest. The SHA-512 of the
# manifest is the report data: 02d puts it into the image that runs, and the
# hypervisor signs it as the document's user_data. Nothing starts the image
# that this script builds.
#
# Needs: 01-bootstrap-vm.sh has run, and a new login since, so that the groups
# ne and docker are active.
# Writes to ~/vg/enclave-build/.

set -euo pipefail

# The tree, found before the cd below: $0 may be a relative path.
CORE_DIR="$(cd "$(dirname "$0")/../../../.." && pwd)"

WORK_DIR="$HOME/vg/enclave-build"
mkdir -p "$WORK_DIR"
cd "$WORK_DIR"

echo "=== verifying nitro-cli + docker accessible ==="
nitro-cli --version
docker --version

echo
echo "=== building Vault Genome enclave Docker image ==="
# A minimal Alpine image with acpctl inside.
cat > Dockerfile.enclave <<'EOF'
# Stage 1: build acpctl from source
FROM golang:1.27.5-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS builder
RUN apk add --no-cache git build-base
WORKDIR /src
# The build context is the whole tree.
COPY . .
RUN cd cmd/acpctl && \
    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 \
    go build -trimpath -ldflags="-s -w" -o /out/acpctl .

# Stage 2: minimal runtime
FROM alpine:3.24.2@sha256:294b683cb724975bec92580e1e685676bd4b50bda910ddb8c51d4cabeaec77e6
RUN apk add --no-cache ca-certificates openssl
COPY --from=builder /out/acpctl /usr/local/bin/acpctl
ENTRYPOINT ["/usr/local/bin/acpctl"]
CMD ["version"]
EOF

echo "Build context: $CORE_DIR"
docker build -f Dockerfile.enclave -t vault-genome/acpctl:enclave "$CORE_DIR"

echo
echo "=== converting Docker image to .eif (Enclave Image Format) ==="
nitro-cli build-enclave \
  --docker-uri vault-genome/acpctl:enclave \
  --output-file vault-genome.eif \
  > eif-build-output.json 2>&1

cat eif-build-output.json

echo
echo "=== capturing PCR measurements from .eif ==="
# describe-eif emits PCR0/PCR1/PCR2 measurements.
nitro-cli describe-eif --eif-path vault-genome.eif > eif-describe.json 2>&1
cat eif-describe.json

# PCR0 is the SHA-384 of the whole enclave image. The policy of a KMS key can
# name it.
PCR0=$(jq -r '.Measurements.PCR0' eif-describe.json 2>/dev/null || echo "unknown")
PCR1=$(jq -r '.Measurements.PCR1' eif-describe.json 2>/dev/null || echo "unknown")
PCR2=$(jq -r '.Measurements.PCR2' eif-describe.json 2>/dev/null || echo "unknown")

echo
echo "=== build manifest ==="
cat > 01-vaultgenome-enclave-build-manifest.json <<EOF
{
  "platform": "aws-nitro-enclaves",
  "enclave_image_path": "$WORK_DIR/vault-genome.eif",
  "enclave_image_sha384_pcr0": "$PCR0",
  "enclave_kernel_pcr1": "$PCR1",
  "enclave_application_pcr2": "$PCR2",
  "build_date_utc": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "docker_image": "vault-genome/acpctl:enclave",
  "build_host": "$(hostname)"
}
EOF
cat 01-vaultgenome-enclave-build-manifest.json

# The report data is the SHA-512 of the manifest. As the document's user_data
# it comes under AWS's signature, which so covers this build.
sha512sum 01-vaultgenome-enclave-build-manifest.json | awk '{print $1}' > 02-report-data.hex
python3 -c 'import sys; open("02-report-data.bin", "wb").write(bytes.fromhex(open("02-report-data.hex").read().strip()))'

echo
echo "=== REPORT_DATA (SHA-512 of manifest) ==="
cat 02-report-data.hex
echo

ls -la

echo
echo "=== ✓ enclave image built ==="
echo "PCR0 (image hash): $PCR0"
echo "Next: ./scripts/02d-build-enclave-image-prod.sh"
