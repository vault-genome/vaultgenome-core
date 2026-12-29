#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# 02c-deferred-vcek-fetch.sh: verify a report to AMD's root later, when 02b
# could not reach AMD's key service.
#
# usage: 02c-deferred-vcek-fetch.sh <folder>
#
# The folder is attestation-validation/<VM_ID>/ of the record. The report in
# it is signed, so any machine with a network can verify it at any time:
# Linux, or macOS with bash 3.2. The script fetches AMD's certificates and
# writes 06 to 10 there, as 02b does, and 99-CHAIN-VALIDATION-COMPLETED.md. It
# ends with 2 when the key service still cannot be reached. SNP_CHIP names the
# AMD product line; unset, it is read from the report.

set -euo pipefail

EVIDENCE_DIR="${1:-}"
[ -n "${EVIDENCE_DIR}" ] || { echo "Usage: $0 <path-to-evidence-dir>"; exit 1; }
[ -d "${EVIDENCE_DIR}" ] || { echo "Not a directory: ${EVIDENCE_DIR}"; exit 1; }
[ -f "${EVIDENCE_DIR}/04-attestation-report.bin" ] || { echo "Missing 04-attestation-report.bin in ${EVIDENCE_DIR}"; exit 1; }

cd "${EVIDENCE_DIR}"
mkdir -p 06-certificates

# ---- Locate or install snpguest ----
SNPGUEST=""
for cand in "$(command -v snpguest 2>/dev/null || true)" \
            "${HOME}/snpguest-src/target/release/snpguest" \
            "${HOME}/.cargo/bin/snpguest" \
            "/usr/local/bin/snpguest"; do
  [ -n "${cand}" ] && [ -x "${cand}" ] && SNPGUEST="${cand}" && break
done

if [ -z "${SNPGUEST}" ]; then
  echo "snpguest not found. Installing from VirTEE upstream (~3 minute compile)..."
  if ! command -v cargo >/dev/null 2>&1; then
    if [[ "$(uname)" == "Darwin" ]]; then
      echo "Install rust first: brew install rustup-init && rustup-init -y"
      exit 1
    else
      # As in 02b: checked against the sha256 that Rust's archive gives.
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
  fi
  # As in 02b: a release whose commit is checked after the clone.
  SNPGUEST_TAG="v0.10.0"
  SNPGUEST_COMMIT="7705fafb3f6b86cf38ef413aad0e23e52a8db629"
  if [ ! -d "${HOME}/snpguest-src" ]; then
    git -c advice.detachedHead=false clone --depth 1 --branch "${SNPGUEST_TAG}" https://github.com/virtee/snpguest.git "${HOME}/snpguest-src"
  fi
  test "$(git -C "${HOME}/snpguest-src" rev-parse HEAD)" = "${SNPGUEST_COMMIT}" || { echo "ERROR: snpguest ${SNPGUEST_TAG} is not commit ${SNPGUEST_COMMIT}" >&2; exit 1; }
  (cd "${HOME}/snpguest-src" && cargo build --release --locked)
  SNPGUEST="${HOME}/snpguest-src/target/release/snpguest"
fi

echo "Using snpguest: ${SNPGUEST}"
"${SNPGUEST}" --version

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
SNP_CHIP="${SNP_CHIP:-$(detect_snp_chip 04-attestation-report.bin)}"
echo "AMD product line (from the report's CPUID family/model): ${SNP_CHIP}"
echo "${SNP_CHIP}" > 03-snp-chip.txt

# ---- Confirm AMD KDS reachable ----
echo
echo "=== Checking AMD KDS reachability ==="
HTTP_CODE=$(curl -sS --max-time 30 -o /tmp/amd-kds-probe.bin -w "%{http_code}" \
  "https://kdsintf.amd.com/vcek/v1/$(echo "${SNP_CHIP}" | awk '{print toupper(substr($0, 1, 1)) substr($0, 2)}')/cert_chain" || echo "000")
echo "HTTP code: ${HTTP_CODE}"
if [ "${HTTP_CODE}" != "200" ]; then
  echo "!!! AMD KDS still unreachable (HTTP ${HTTP_CODE}). !!!"
  echo "Try again later. The captured 04-attestation-report.bin is unchanged"
  echo "and chain validation can be completed any time KDS becomes reachable."
  exit 2
fi
rm -f /tmp/amd-kds-probe.bin

# ---- Fetch ARK + ASK ----
echo
echo "=== Fetch ARK + ASK from KDS ==="
"${SNPGUEST}" fetch ca pem 06-certificates/ "${SNP_CHIP}" 2>&1 | tee 06-fetch-ca-log.txt

# ---- Fetch chip-specific VCEK ----
echo
echo "=== Fetch VCEK for this chip from KDS ==="
"${SNPGUEST}" fetch vcek pem 06-certificates/ 04-attestation-report.bin -p "${SNP_CHIP}" 2>&1 | tee 07-fetch-vcek-log.txt
ls -la 06-certificates/

# ---- Verify cert chain ----
echo
echo "=== Verify ARK → ASK → VCEK ==="
"${SNPGUEST}" verify certs 06-certificates/ | tee 08-verify-certs.txt

# ---- Verify attestation signature ----
echo
echo "=== Verify VCEK signed the attestation report ==="
"${SNPGUEST}" verify attestation 06-certificates/ 04-attestation-report.bin -p "${SNP_CHIP}" | tee 09-verify-attestation.txt

# ---- Verify REPORT_DATA binding (if 02-report-data.hex present) ----
if [ -f 02-report-data.hex ]; then
  echo
  echo "=== Verify REPORT_DATA binding to manifest ==="
  REPORT_DATA_HEX=$(tr -d '\n ' < 02-report-data.hex)
  if [ "$(openssl dgst -sha512 -r 01-vaultgenome-payload-manifest.json | cut -c1-128)" != "${REPORT_DATA_HEX}" ]; then
    echo "ERROR: 02-report-data.hex is not the SHA-512 of 01-vaultgenome-payload-manifest.json"
    exit 1
  fi
  echo "Expected REPORT_DATA: ${REPORT_DATA_HEX}" | tee 10-verify-report-data-binding.txt
  "${SNPGUEST}" verify attestation 06-certificates/ 04-attestation-report.bin -p "${SNP_CHIP}" -r "0x${REPORT_DATA_HEX}" \
    | tee -a 10-verify-report-data-binding.txt
fi

# ---- Update status note ----
echo
echo "=== Update status ==="
cat > 99-CHAIN-VALIDATION-COMPLETED.md <<EOF
# Status: CHAIN VALIDATION COMPLETED

Deferred validation completed: $(date -u +%Y-%m-%dT%H:%M:%SZ)
snpguest version: $("${SNPGUEST}" --version)

The chain ARK → ASK → VCEK → Report is now fully verified against AMD's
public certificate authority. The attestation report (immutable) was
captured at the original validation window; cryptographic chain
verification is anchored to the same public-key infrastructure regardless
of when AMD KDS becomes reachable.

Verification artifacts:
- 08-verify-certs.txt              ARK → ASK → VCEK signature chain ✓
- 09-verify-attestation.txt        VCEK → Report signature ✓
$([ -f 10-verify-report-data-binding.txt ] && echo "- 10-verify-report-data-binding.txt  REPORT_DATA = SHA-512(manifest) ✓")
EOF
cat 99-CHAIN-VALIDATION-COMPLETED.md

# ---- Remove the old PARTIAL marker if present ----
if [ -f 99-VM-STATUS.md ]; then
  echo
  echo "=== Archiving old PARTIAL status note ==="
  mv -f 99-VM-STATUS.md 99-VM-STATUS.md.completed
fi

echo
echo "=== ✓ DONE — chain validation completed ==="
echo "Add the new artifacts (08, 09, 10, 99) to your evidence package."
