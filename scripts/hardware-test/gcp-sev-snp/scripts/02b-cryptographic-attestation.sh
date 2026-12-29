#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# 02b-cryptographic-attestation.sh: have the chip sign a report over a manifest
# of the workload, and verify that report to AMD's root.
#
# It writes the manifest of what Demo 1 sealed and asks the chip for a report
# whose REPORT_DATA is SHA-512(manifest). With VirTEE's snpguest, which it
# builds if it is not there, it verifies ARK, ASK and VCEK, the VCEK's
# signature on the report, and REPORT_DATA. It also checks that the VCEK is of
# the chip the report names. Any of these that fails ends it with an error. It
# ends with 2 when AMD's key service cannot be reached: the report is kept,
# and 02c-deferred-vcek-fetch.sh verifies it later.
#
# Needs 03-demo1-single-bundle.sh to have run. Writes
# ~/vg/attestation-validation/<VM_ID>/ and ~/<VM_ID>-crypto-attestation.tar.gz.
#
# These variables are read:
#   VM_ID                  the name in the manifest (default: hostname)
#   INSPECT_JSON           what Demo 1 sealed (default:
#                          ~/vg/evidence/demo1-inspect.json, written by 03)
#   AMD_KDS_RETRIES        tries to reach AMD's key service (default: 3)
#   AMD_KDS_SLEEP_SEC      seconds between them (default: 30)
#   SNP_CHIP               AMD product line (default: read from the report)

set -euo pipefail

VM_ID="${VM_ID:-$(hostname)}"
ZONE="$(curl -fs -H "Metadata-Flavor: Google" \
  http://metadata.google.internal/computeMetadata/v1/instance/zone 2>/dev/null \
  | awk -F/ '{print $NF}' || echo "unknown")"
REGION="${ZONE%-*}"

# The manifest names what Demo 1 sealed, as acpctl measured it
# (03-demo1-single-bundle.sh writes evidence/demo1-inspect.json): the digest of
# the sealed components, the sizes, the content reference and the time of
# sealing. Every value is measured in this run, because the report vouches for
# the manifest.
INSPECT_JSON="${INSPECT_JSON:-${HOME}/vg/evidence/demo1-inspect.json}"
[ -s "${INSPECT_JSON}" ] || { echo "ERROR: ${INSPECT_JSON} missing — run 03-demo1-single-bundle.sh before 02b"; exit 1; }
read -r PAYLOAD_SHA256 PAYLOAD_SIZE BUNDLE_SHA256 BUNDLE_SIZE SEALED_AT CONTENT_REF < <(python3 - "${INSPECT_JSON}" <<'PYEOF'
import json, sys
d = json.load(open(sys.argv[1]))
digest = str(d.get("payload_sha256", "")).removeprefix("sha256:")
size = d.get("payload_bytes")
if len(digest) != 64 or not isinstance(size, int):
    sys.exit("demo1-inspect.json carries no measured payload digest and size")
print(digest, size, str(d.get("bundle_sha256", "")).removeprefix("sha256:"), d.get("bundle_bytes"), d.get("sealed_at"), d.get("content_ref"))
PYEOF
)
PAYLOAD_DESCRIPTION="ollama ${CONTENT_REF}, as sealed by acpctl genome seal into demo1-bundle.genome"
AMD_KDS_RETRIES="${AMD_KDS_RETRIES:-3}"
AMD_KDS_SLEEP_SEC="${AMD_KDS_SLEEP_SEC:-30}"

OUT_DIR="${HOME}/vg/attestation-validation/${VM_ID}"
mkdir -p "${OUT_DIR}/06-certificates"
cd "${OUT_DIR}"

# ---- Step 0: install snpguest if missing ----
if ! command -v snpguest >/dev/null 2>&1 && [ ! -x "${HOME}/snpguest-src/target/release/snpguest" ]; then
  echo "=== installing snpguest from VirTEE upstream ==="
  sudo apt-get update -qq
  sudo apt-get install -y -qq build-essential pkg-config libssl-dev curl git
  if ! command -v cargo >/dev/null 2>&1; then
    # rustup-init from Rust's archive, checked against the sha256 that
    # .../rustup/archive/1.29.1/x86_64-unknown-linux-gnu/rustup-init.sha256
    # gives. The toolchain is the stable release of 2026-09-28.
    RUSTUP_INIT_VERSION="1.29.1"
    RUSTUP_INIT_SHA256="dda7234360b7f578ca8b0ddcb80145646fa61a67c1720a5abc7051b35c9fcb71"
    RUST_TOOLCHAIN="1.99.0"
    curl -fsSL --proto '=https' --tlsv1.2 "https://static.rust-lang.org/rustup/archive/${RUSTUP_INIT_VERSION}/x86_64-unknown-linux-gnu/rustup-init" -o /tmp/rustup-init
    echo "${RUSTUP_INIT_SHA256}  /tmp/rustup-init" | sha256sum -c -
    chmod +x /tmp/rustup-init
    /tmp/rustup-init -y --profile minimal --default-toolchain "${RUST_TOOLCHAIN}"
    rm -f /tmp/rustup-init
    # shellcheck disable=SC1091
    . "${HOME}/.cargo/env"
  fi
  # snpguest, a release whose commit is checked after the clone. cargo builds
  # from the repository's own Cargo.lock.
  SNPGUEST_TAG="v0.10.0"
  SNPGUEST_COMMIT="7705fafb3f6b86cf38ef413aad0e23e52a8db629"
  if [ ! -d "${HOME}/snpguest-src" ]; then
    git -c advice.detachedHead=false clone --depth 1 --branch "${SNPGUEST_TAG}" https://github.com/virtee/snpguest.git "${HOME}/snpguest-src"
  fi
  test "$(git -C "${HOME}/snpguest-src" rev-parse HEAD)" = "${SNPGUEST_COMMIT}" || { echo "ERROR: snpguest ${SNPGUEST_TAG} is not commit ${SNPGUEST_COMMIT}" >&2; exit 1; }
  (cd "${HOME}/snpguest-src" && cargo build --release --locked)
fi
SNPGUEST="${SNPGUEST:-${HOME}/snpguest-src/target/release/snpguest}"
[ -x "${SNPGUEST}" ] || { echo "snpguest binary not found at ${SNPGUEST}"; exit 1; }

# The AMD product line (Milan, Genoa, Turin) decides the address at the key
# service and the root. It is read from the report's CPUID family and model
# (report version 3 and later, offsets 0x188 and 0x189), with the table that
# snpguest uses. SNP_CHIP overrides it.
detect_snp_chip() {  # <report.bin>
  python3 - "$1" <<'PYEOF'
import struct, sys
b = open(sys.argv[1], "rb").read()
version = struct.unpack("<I", b[0:4])[0]
if version < 3:
    sys.exit("report version %d carries no CPUID family; set SNP_CHIP" % version)
fam, mod = b[0x188], b[0x189]
if fam == 0x19 and mod <= 0x0F:
    print("milan")
elif fam == 0x19 and (0x10 <= mod <= 0x1F or 0xA0 <= mod <= 0xAF):
    print("genoa")
elif fam == 0x1A and mod <= 0x1F:
    print("turin")
else:
    sys.exit("CPUID family 0x%02x model 0x%02x: not a known SEV-SNP product line" % (fam, mod))
PYEOF
}

# ---- Step 1: identity ----
echo "=== Step 1: VM identity ==="
cat > 00-vm-identity.txt <<EOF
Hostname: ${HOSTNAME}
VM ID:    ${VM_ID}
Zone:     ${ZONE}
Region:   ${REGION}
Kernel:   $(uname -r)
Captured: $(date -u +%Y-%m-%dT%H:%M:%SZ)
EOF
cat 00-vm-identity.txt

# ---- Step 2: workload manifest ----
echo
echo "=== Step 2: workload manifest ==="
cat > 01-vaultgenome-payload-manifest.json <<EOF
{
  "payload_sha256": "${PAYLOAD_SHA256}",
  "payload_size_bytes": ${PAYLOAD_SIZE},
  "payload_description": "${PAYLOAD_DESCRIPTION}",
  "payload_measured_by": "acpctl genome inspect --json of demo1-bundle.genome: sha256 over the sealed components, measured in this run",
  "bundle_sha256": "${BUNDLE_SHA256}",
  "bundle_size_bytes": ${BUNDLE_SIZE},
  "sealed_at": "${SEALED_AT}",
  "demo": "vault-genome-cross-vm-attestation",
  "vm_id": "${VM_ID}",
  "tee_backend": "amd-sev-snp",
  "region": "${REGION}",
  "zone": "${ZONE}"
}
EOF
cat 01-vaultgenome-payload-manifest.json

# ---- Step 3: REPORT_DATA = SHA-512(manifest) ----
echo
echo "=== Step 3: REPORT_DATA = SHA-512(manifest) ==="
sha512sum 01-vaultgenome-payload-manifest.json | awk '{print $1}' > 02-report-data.hex
xxd -r -p 02-report-data.hex 03-report-data.bin
test "$(stat -c %s 03-report-data.bin 2>/dev/null || stat -f %z 03-report-data.bin)" = "64" || \
  { echo "ERROR: report-data must be 64 bytes"; exit 1; }
echo "REPORT_DATA: $(cat 02-report-data.hex)"

# ---- Step 4: capture attestation report ----
echo
echo "=== Step 4: capture attestation report ==="
sudo "${SNPGUEST}" report 04-attestation-report.bin 03-report-data.bin
sudo chown "$USER:$USER" 04-attestation-report.bin
ls -la 04-attestation-report.bin
test "$(stat -c %s 04-attestation-report.bin 2>/dev/null || stat -f %z 04-attestation-report.bin)" = "1184" || \
  { echo "ERROR: attestation report must be 1184 bytes"; exit 1; }
SNP_CHIP="${SNP_CHIP:-$(detect_snp_chip 04-attestation-report.bin)}"
echo "AMD product line (from the report's CPUID family/model): ${SNP_CHIP}"
echo "${SNP_CHIP}" > 03-snp-chip.txt

# ---- Step 5: decoded report (human-readable) ----
echo
echo "=== Step 5: decode report ==="
"${SNPGUEST}" display report 04-attestation-report.bin > 05-attestation-report-decoded.txt
head -30 05-attestation-report-decoded.txt

# ---- Step 6: fetch ARK + ASK + VCEK from AMD KDS ----
echo
echo "=== Step 6: fetch AMD certificates from KDS ==="
KDS_OK=false
for attempt in $(seq 1 "${AMD_KDS_RETRIES}"); do
  echo "--- attempt ${attempt}/${AMD_KDS_RETRIES} ---"
  if "${SNPGUEST}" fetch ca pem 06-certificates/ "${SNP_CHIP}" 2>&1 | tee 06-fetch-ca-log.txt && \
     "${SNPGUEST}" fetch vcek pem 06-certificates/ 04-attestation-report.bin -p "${SNP_CHIP}" 2>&1 | tee 07-fetch-vcek-log.txt; then
    KDS_OK=true
    break
  fi
  echo "KDS unreachable, sleeping ${AMD_KDS_SLEEP_SEC}s..."
  sleep "${AMD_KDS_SLEEP_SEC}"
done

if [ "${KDS_OK}" != "true" ]; then
  echo
  echo "!!! AMD KDS unreachable after ${AMD_KDS_RETRIES} attempts !!!"
  echo "!!! Capturing diagnostic and producing PARTIAL evidence pack  !!!"
  {
    echo "=== AMD KDS outage diagnostic — $(date -u +%Y-%m-%dT%H:%M:%SZ) ==="
    echo "Egress IP: $(curl -fs --max-time 5 https://api.ipify.org 2>/dev/null || echo unknown)"
    echo
    curl -v --max-time 15 "https://kdsintf.amd.com/vcek/v1/${SNP_CHIP^}/cert_chain" 2>&1 | head -30 || true
  } > "12-amd-kds-outage-diagnostic-${ZONE}.txt"
  cat <<'EOF' > 99-VM-STATUS.md
# Status: REPORT-CAPTURED, CHAIN-VALIDATION-DEFERRED

AMD KDS upstream unreachable during validation window. The attestation
report (04-attestation-report.bin) is captured and immutable. To complete
chain validation when KDS recovers, run from any internet-connected machine:

    ./02c-deferred-vcek-fetch.sh <path-to-this-evidence-dir>
EOF
  "${SNPGUEST}" --version > 11-snpguest-version.txt
  echo "Partial evidence at ${OUT_DIR}"
  exit 2
fi

ls -la 06-certificates/

# ---- Step 7: verify chain (ARK → ASK → VCEK) ----
echo
echo "=== Step 7: verify chain ARK → ASK → VCEK ==="
"${SNPGUEST}" verify certs 06-certificates/ | tee 08-verify-certs.txt

# ---- Step 8: verify report signature (VCEK → Report) ----
echo
echo "=== Step 8: verify report signature ==="
"${SNPGUEST}" verify attestation 06-certificates/ 04-attestation-report.bin | tee 09-verify-attestation.txt
# snpguest says nothing of the chip. Its id is in the VCEK (the hwID extension)
# and in the report, at offset 0x1A0.
VCEK_CHIP=$(openssl asn1parse -in 06-certificates/vcek.pem | { grep -A1 '1.3.6.1.4.1.3704.1.4' || true; } | tail -1 | sed 's/.*\[HEX DUMP\]://' | tr 'A-F' 'a-f')
REPORT_CHIP=$(xxd -s 416 -l 64 -p -c 64 04-attestation-report.bin)
if [ -z "${VCEK_CHIP}" ] || [ "${REPORT_CHIP#"${VCEK_CHIP}"}" = "${REPORT_CHIP}" ]; then
  echo "ERROR: the VCEK is not of the report's chip (VCEK ${VCEK_CHIP:-without a chip id}, report ${REPORT_CHIP})"
  exit 1
fi
echo "Chip ID from certificate matches the attestation report." | tee -a 09-verify-attestation.txt

# ---- Step 9: explicit REPORT_DATA binding check ----
echo
echo "=== Step 9: verify REPORT_DATA binding ==="
REPORT_DATA_HEX=$(tr -d '\n ' < 02-report-data.hex)
echo "Expected REPORT_DATA: ${REPORT_DATA_HEX}" | tee 10-verify-report-data-binding.txt
"${SNPGUEST}" verify attestation 06-certificates/ 04-attestation-report.bin -p "${SNP_CHIP}" -r "0x${REPORT_DATA_HEX}" \
  | tee -a 10-verify-report-data-binding.txt

# ---- Step 10: policy validation summary ----
echo
echo "=== Step 10: write policy validation summary ==="
"${SNPGUEST}" --version > 11-snpguest-version.txt
cat > 11-policy-validation-summary.txt <<EOF
Vault Genome SEV-SNP Attestation Validation — ${VM_ID}
=================================================

Date (UTC): $(date -u +%Y-%m-%dT%H:%M:%SZ)
VM:         ${HOSTNAME} (${ZONE})
Tool:       $(cat 11-snpguest-version.txt)
Chip:       AMD EPYC ${SNP_CHIP^} (SEV-SNP), from the report's CPUID family/model

POLICY CHECKS
✓ Report from /dev/sev-guest (real silicon)
✓ Cert chain valid (ARK self-signed → ASK signed by ARK → VCEK signed by ASK)
✓ VEK signed attestation report
✓ TCB values match (cert ↔ report) — Microcode/SNP/TEE/Boot Loader
✓ Chip ID matches (cert ↔ report)
✓ REPORT_DATA = SHA-512(manifest)        — the manifest names what Demo 1 sealed, as measured

RESULT: ALL POLICY CHECKS PASSED
EOF
cat 11-policy-validation-summary.txt

# ---- Step 11: pack evidence ----
echo
echo "=== Step 11: pack evidence ==="
TARBALL="${HOME}/${VM_ID}-crypto-attestation.tar.gz"
( cd "${HOME}/vg/attestation-validation" && tar czf "${TARBALL}" "${VM_ID}/" )
ls -lh "${TARBALL}"

echo
echo "=== ✓ DONE — evidence at ${OUT_DIR}, tarball at ${TARBALL} ==="
echo "Next: download ${TARBALL} to your laptop for the cross-VM matrix."
