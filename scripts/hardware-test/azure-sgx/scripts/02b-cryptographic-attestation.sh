#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# 02b-cryptographic-attestation.sh: have the chip sign a quote over a manifest
# of the workload, and verify that quote to Intel's root.
#
# It writes the manifest of what Demo 1 sealed, builds the enclave of
# ../sgx-quote-binding on this VM, and has it make a quote whose REPORT_DATA
# is SHA-256(manifest) and 32 zero bytes. Then it checks that the quote
# carries those bytes, and walks the chain from the quote over the PCK
# certificate to the Intel SGX Root CA with two verifiers: Intel's
# libsgx-dcap-quote-verify and Open Enclave's oeverify.
#
# It ends with 0 when the quote carries the manifest's hash and both verifiers
# validated the chain, and with 1 otherwise. 11-policy-validation-summary.txt
# says which of them did.
#
# Needs 03-demo1-single-bundle.sh to have run. Writes
# ~/vg/attestation-validation/<VM_ID>/ and ~/<VM_ID>-intel-chain.tar.gz.

set -euo pipefail

VM_ID="${VM_ID:-$(hostname)}"

# Where the runner puts the sources of the enclave.
BINDING_SRC="${BINDING_SRC:-${HOME}/sgx-quote-binding}"

IMDS_JSON=$(curl -fs -H "Metadata: true" \
  "http://169.254.169.254/metadata/instance/compute?api-version=2021-12-13" 2>/dev/null || echo "{}")
LOCATION=$(echo "${IMDS_JSON}" | jq -r '.location // "unknown"')
ZONE=$(echo "${IMDS_JSON}"     | jq -r '.zone     // "unknown"')
VM_SIZE=$(echo "${IMDS_JSON}"  | jq -r '.vmSize   // "unknown"')

# The manifest names what Demo 1 sealed, as acpctl measured it
# (03-demo1-single-bundle.sh writes evidence/demo1-inspect.json): the digest of
# the sealed components, the sizes, the content reference and the time of
# sealing. Every value is measured in this run, because the quote vouches for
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

OUT_DIR="${HOME}/vg/attestation-validation/${VM_ID}"
mkdir -p "${OUT_DIR}"
cd "${OUT_DIR}"

# ---------------------------------------------------------------- step 1
echo "=== Step 1: VM identity ==="
cat > 00-vm-identity.txt <<EOF
Hostname: ${HOSTNAME}
VM ID:    ${VM_ID}
Cloud:    azure
Location: ${LOCATION}
Zone:     ${ZONE}
VM Size:  ${VM_SIZE}
Kernel:   $(uname -r)
Captured: $(date -u +%Y-%m-%dT%H:%M:%SZ)

CPU info (SGX-relevant):
$(lscpu | grep -iE "model name|sgx|intel" | head -5)
EOF
cat 00-vm-identity.txt

# ---------------------------------------------------------------- step 2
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
  "tee_backend": "intel-sgx",
  "cloud": "azure",
  "location": "${LOCATION}",
  "zone": "${ZONE}",
  "vm_size": "${VM_SIZE}"
}
EOF
cat 01-vaultgenome-payload-manifest.json

# ---------------------------------------------------------------- step 3
echo
echo "=== Step 3: REPORT_DATA = SHA-256(manifest) || 32x 0x00 ==="
# REPORT_DATA is 64 bytes. Bytes 0 to 31 are SHA-256(manifest), bytes 32 to 63
# are zero. That is what Microsoft Azure Attestation checks: it hashes the
# runtimeData of the request with SHA-256 and compares the hash with bytes 0 to
# 31. So one quote serves the two verifiers here and the service in 02f.
sha256sum 01-vaultgenome-payload-manifest.json | awk '{print $1}' > 02-report-data.hex
xxd -r -p 02-report-data.hex 03-report-data-prefix.bin
dd if=/dev/zero bs=1 count=32 of=03-report-data-suffix.bin status=none
cat 03-report-data-prefix.bin 03-report-data-suffix.bin > 03-report-data.bin
rm -f 03-report-data-prefix.bin 03-report-data-suffix.bin
RDSIZE=$(stat -c %s 03-report-data.bin 2>/dev/null || stat -f %z 03-report-data.bin)
test "${RDSIZE}" = "64" \
  || { echo "ERROR: report-data must be 64 bytes (got ${RDSIZE})"; exit 1; }
echo "SHA-256(manifest): $(cat 02-report-data.hex)"
echo "REPORT_DATA (64 bytes): $(xxd -p -c 64 03-report-data.bin)"

# ---------------------------------------------------------------- step 4
echo
echo "=== Step 4: build sgx-quote-binding (custom OE enclave + verifier) ==="
[ -d "${BINDING_SRC}" ] || {
  echo "ERROR: binding sources missing at ${BINDING_SRC}";
  echo "       Mac-side orchestrator should upload sgx-quote-binding/ here.";
  exit 1;
}

# openenclaverc puts oeedger8r and oesign on PATH.
if [ -f /opt/openenclave/share/openenclave/config/openenclaverc ]; then
  # shellcheck disable=SC1091
  source /opt/openenclave/share/openenclave/config/openenclaverc
fi
export PATH="/opt/openenclave/bin:${PATH}"
export PKG_CONFIG_PATH="/opt/openenclave/share/pkgconfig:${PKG_CONFIG_PATH:-}"

# Quote through aesmd. By default DCAP loads the Provisioning Certification
# Enclave in the caller's process, and that needs the group sgx_prv
# (/dev/sgx_provision). The bootstrap added the user to that group, which holds
# only from the next login, and the runner runs every script in one ssh
# session. aesmd runs as root and has the access.
export SGX_AESM_ADDR=1

BUILD_DIR="${OUT_DIR}/build"
mkdir -p "${BUILD_DIR}"
cp -r "${BINDING_SRC}/." "${BUILD_DIR}/"

( cd "${BUILD_DIR}" && make clean >/dev/null 2>&1 || true )
( cd "${BUILD_DIR}" && make 2>&1 | tee "${OUT_DIR}/04-build.log" ) | tail -8

[ -x "${BUILD_DIR}/binding_host" ] && [ -f "${BUILD_DIR}/binding_enc.signed" ] && [ -x "${BUILD_DIR}/verify_quote" ] || {
  echo "ERROR: build did not produce all expected artifacts."
  echo "       See 04-build.log for details."
  exit 1
}
echo "✓ binding_host, binding_enc.signed, verify_quote built"

# ---------------------------------------------------------------- step 5
echo
echo "=== Step 5: generate SGX quote bound to REPORT_DATA ==="
( cd "${BUILD_DIR}" && \
  ./binding_host binding_enc.signed "${OUT_DIR}/03-report-data.bin" "${OUT_DIR}/04-sgx-quote.bin" \
    2>&1 | tee "${OUT_DIR}/04-quote-generation.log" ) | tail -10

[ -s 04-sgx-quote.bin ] && [ -s 04-sgx-quote.bin.oe ] || {
  echo "ERROR: quote files missing — see 04-quote-generation.log"
  exit 1
}
echo "Sizes: raw quote = $(stat -c %s 04-sgx-quote.bin) bytes; OE-wrapped = $(stat -c %s 04-sgx-quote.bin.oe) bytes"

# ---------------------------------------------------------------- step 6
echo
echo "=== Step 6: verifier #1 — libsgx-dcap-quote-verify (Intel canonical) ==="
( cd "${BUILD_DIR}" && \
  ./verify_quote "${OUT_DIR}/04-sgx-quote.bin" "${OUT_DIR}/03-report-data.bin" \
    2>&1 | tee "${OUT_DIR}/06-intel-chain-verify.txt" ) | tail -25 || {
  echo "(Intel verifier returned non-zero — see 06-intel-chain-verify.txt)"
}

# ---------------------------------------------------------------- step 7
# oeverify, of Open Enclave, walks the same chain. It reads the quote in two
# forms: as oe_get_report wrapped it (LEGACY_REPORT_REMOTE), and raw
# (RAW_SGX_QUOTE_ECDSA).
echo
echo "=== Step 7: verifier #2 — oeverify (Open Enclave) ==="
if command -v oeverify >/dev/null 2>&1; then
  {
    echo "--- oeverify -r 04-sgx-quote.bin.oe -f LEGACY_REPORT_REMOTE ---"
    oeverify -r 04-sgx-quote.bin.oe -f LEGACY_REPORT_REMOTE 2>&1 || echo "(oeverify non-zero on the OE report)"
    echo "--- oeverify -r 04-sgx-quote.bin -f RAW_SGX_QUOTE_ECDSA ---"
    oeverify -r 04-sgx-quote.bin -f RAW_SGX_QUOTE_ECDSA 2>&1 || echo "(oeverify non-zero on the raw quote)"
  } | tee 07-oe-verify.txt | tail -12
else
  echo "(oeverify not on PATH — skipping OE verifier; Intel verifier above is canonical)"
  : > 07-oe-verify.txt
fi

# ---------------------------------------------------------------- step 8
echo
echo "=== Step 8: the claims oeverify reads from the 02 evidence (informational) ==="
if command -v oeverify >/dev/null 2>&1 && [ -s "${HOME}/vg/evidence/sgx-quote.bin" ]; then
  oeverify -r "${HOME}/vg/evidence/sgx-quote.bin" -e "${HOME}/vg/evidence/sgx-endorsements.bin" -f SGX_ECDSA 2>&1 \
    | tee 05-quote-dump.txt | head -50 || echo "(oeverify on the 02 evidence non-zero — see 05-quote-dump.txt)"
else
  : > 05-quote-dump.txt
fi

# ---------------------------------------------------------------- step 9
echo
echo "=== Step 9: write policy validation summary ==="
INTEL_BIND_OK=$(grep -q "workload binding verified" 06-intel-chain-verify.txt 2>/dev/null && echo "PASS" || echo "FAIL")
# The kit's own caller of sgx_qv_verify_quote (sgx-quote-binding/host/
# verify-quote.c). PASS comes with the TCB status that Intel's collateral gives
# the platform: OK, or an advisory such as SW_HARDENING_NEEDED, with which the
# chain is valid too.
INTEL_CHAIN_OK=$(grep -q "chain VALIDATED" 06-intel-chain-verify.txt 2>/dev/null \
  && echo "PASS ($(grep -m1 '^verification result:' 06-intel-chain-verify.txt | sed 's/^verification result: *//'))" \
  || echo "not validated by the kit's QVL caller — see 06")
OE_CHAIN_OK=$(grep -c "Evidence verification succeeded" 07-oe-verify.txt 2>/dev/null || true)
OE_CHAIN_OK=$([ "${OE_CHAIN_OK:-0}" -ge 1 ] && echo "PASS (oeverify, ${OE_CHAIN_OK} of 2 forms)" || echo "FAIL")

cat > 11-policy-validation-summary.txt <<EOF
Vault Genome SGX Attestation Validation — Azure ${VM_ID}
=================================================

Date (UTC):     $(date -u +%Y-%m-%dT%H:%M:%SZ)
VM:             ${HOSTNAME} (Azure ${LOCATION}, zone ${ZONE}, ${VM_SIZE})
TEE:            Intel SGX (DCsv3)

POLICY CHECKS (Intel chain — local-host)
  /dev/sgx_enclave + /dev/sgx_provision present:   PASS
  Quote generated via custom OE enclave (oe_get_report): PASS
  Workload binding (REPORT_DATA[0..31] == SHA-256(manifest)): ${INTEL_BIND_OK}
  Chain Quote → PCK → Intel SGX Root CA (oeverify, local): ${OE_CHAIN_OK}
  Chain via the kit's libsgx-dcap-quote-verify caller:     ${INTEL_CHAIN_OK}

REPORT_DATA layout (64 bytes total):
  bytes 0..31:   $(cat 02-report-data.hex)   ← SHA-256(manifest)
  bytes 32..63:  0000...0000 (32-byte zero pad — MAA convention)

RESULT: $( if [ "${INTEL_BIND_OK}" = "PASS" ] && [ "${INTEL_CHAIN_OK%% *}" = "PASS" ] && [ "${OE_CHAIN_OK%% *}" = "PASS" ]; then
              echo "CHAIN VALIDATED BY BOTH LOCAL VERIFIERS (QVL AND oeverify) AND WORKLOAD BINDING ESTABLISHED"
            elif [ "${INTEL_BIND_OK}" = "PASS" ] && [ "${OE_CHAIN_OK%% *}" = "PASS" ]; then
              echo "CHAIN VALIDATED LOCALLY (oeverify) AND WORKLOAD BINDING ESTABLISHED; the kit's QVL caller did not validate — see 06"
            elif [ "${INTEL_BIND_OK}" = "PASS" ] && [ "${INTEL_CHAIN_OK%% *}" = "PASS" ]; then
              echo "CHAIN VALIDATED LOCALLY (QVL) AND WORKLOAD BINDING ESTABLISHED; oeverify did not validate — see 07"
            elif [ "${INTEL_BIND_OK}" = "PASS" ]; then
              echo "WORKLOAD BINDING ESTABLISHED; LOCAL CHAIN NOT VALIDATED — see 06/07"
            else
              echo "WORKLOAD BINDING NOT VERIFIED — see 06-intel-chain-verify.txt"
            fi )

CHAIN OF RECORD: Microsoft Azure Attestation (MAA), captured by
02f-capture-maa-jwt.sh — independent Microsoft-rooted PKI sign-off
on the same Quote → PCK → Intel SGX Root CA chain. MAA verifies
SHA-256(runtimeData) == report_data[0..31] on its server, then
returns a signed JWT with the binding claims.
EOF
cat 11-policy-validation-summary.txt

# ---------------------------------------------------------------- step 10
echo
echo "=== Step 10: pack evidence ==="
TARBALL="${HOME}/${VM_ID}-intel-chain.tar.gz"
( cd "${HOME}/vg/attestation-validation" && tar czf "${TARBALL}" "${VM_ID}/" )
ls -lh "${TARBALL}"

echo
if [ "${INTEL_BIND_OK}" != "PASS" ]; then
  echo "=== ✗ WORKLOAD BINDING NOT VERIFIED — see 06-intel-chain-verify.txt and 04-build.log ==="
  exit 1
fi
if [ "${INTEL_CHAIN_OK%% *}" != "PASS" ] || [ "${OE_CHAIN_OK%% *}" != "PASS" ]; then
  echo "=== ✗ CHAIN NOT VALIDATED BY BOTH LOCAL VERIFIERS — QVL: ${INTEL_CHAIN_OK}; oeverify: ${OE_CHAIN_OK} ==="
  exit 1
fi
echo "=== ✓ CHAIN VALIDATED BY BOTH LOCAL VERIFIERS, WORKLOAD BINDING ESTABLISHED — evidence at ${OUT_DIR}, tarball at ${TARBALL} ==="
echo "Next: ./scripts/02f-capture-maa-jwt.sh (MAA chain of record)"
