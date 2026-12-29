#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# 02f-capture-maa-jwt.sh: have Microsoft Azure Attestation (MAA) verify the
# quote of 02b, and verify the token it gives.
#
# The service walks the quote's chain on Microsoft's side and signs a JSON Web
# Token with the claims it read. The script checks that the claims are those of
# the quote, that the enclave is not debuggable, and that a key of the service
# signed the token. It ends with 1 when any of that is not so.
#
# Needs 02b-cryptographic-attestation.sh to have run, and a managed identity on
# the VM, or AZURE_ACCESS_TOKEN. MAA_ENDPOINT names another endpoint than the
# shared one of the VM's region. Writes the files 13 to 20 beside those of 02b,
# and ~/<VM_ID>-azure-sgx-evidence.tar.gz.

set -euo pipefail

VM_ID="${VM_ID:-$(hostname)}"

IMDS_JSON=$(curl -fs -H "Metadata: true" \
  "http://169.254.169.254/metadata/instance/compute?api-version=2021-12-13" 2>/dev/null || echo "{}")
LOCATION=$(echo "${IMDS_JSON}" | jq -r '.location // "eastus2"')

if [ -z "${MAA_ENDPOINT:-}" ]; then
  case "${LOCATION}" in
    eastus|eastus2|centralus|northcentralus|southcentralus|westus|westus2|westus3)
      MAA_REGION="eus2"
      MAA_ENDPOINT="https://sharedeus2.eus2.attest.azure.net"
      ;;
    westeurope|northeurope|francecentral|germanywestcentral|swedencentral|switzerlandnorth|uksouth|ukwest)
      MAA_REGION="weu"
      MAA_ENDPOINT="https://sharedweu.weu.attest.azure.net"
      ;;
    eastasia|southeastasia|japaneast|japanwest|koreacentral|koreasouth|australiaeast|australiasoutheast)
      MAA_REGION="eas"
      MAA_ENDPOINT="https://sharedeas.eas.attest.azure.net"
      ;;
    *)
      MAA_REGION="eus2"
      MAA_ENDPOINT="https://sharedeus2.eus2.attest.azure.net"
      ;;
  esac
fi

OUT_DIR="${HOME}/vg/attestation-validation/${VM_ID}"
mkdir -p "${OUT_DIR}"
cd "${OUT_DIR}"

if [ ! -f 04-sgx-quote.bin ] || [ ! -f 01-vaultgenome-payload-manifest.json ]; then
  echo "ERROR: 02b-cryptographic-attestation.sh must run first."
  echo "       Expected files: 04-sgx-quote.bin, 01-vaultgenome-payload-manifest.json"
  exit 1
fi

echo "=== MAA endpoint: ${MAA_ENDPOINT} (region: ${MAA_REGION:-as given}) ==="

# ---- Step A: build MAA SGX attestation request ----
# MAA hashes runtimeData.data with SHA-256 and compares the hash with bytes 0
# to 31 of the quote's REPORT_DATA. 02b put SHA-256(manifest) there, so the
# manifest goes in as runtimeData.data, and the service itself checks that the
# quote is for this manifest.
echo
echo "=== Step A: build MAA SGX attestation request ==="
QUOTE_B64=$(base64 -w0 < 04-sgx-quote.bin)
RUNTIME_DATA_B64=$(base64 -w0 < 01-vaultgenome-payload-manifest.json)

cat > 13-maa-attestation-request.json <<EOF
{
  "quote": "${QUOTE_B64}",
  "runtimeData": {
    "data": "${RUNTIME_DATA_B64}",
    "dataType": "Binary"
  },
  "nonce": "$(date -u +%s%N)"
}
EOF
echo "Request built."
echo "  quote:        $(stat -c %s 04-sgx-quote.bin) bytes"
echo "  runtimeData:  $(stat -c %s 01-vaultgenome-payload-manifest.json) bytes (= manifest content)"
echo "  binding:      MAA will SHA-256 runtimeData and compare to quote.report_data[0..31]"

# ---- Step B: get an Azure access token for MAA API ----
echo
echo "=== Step B: get Azure access token for MAA API ==="
# The token comes from the VM's managed identity, which the kit's Terraform
# assigns, through the instance metadata service. No CLI and no login on the
# VM. AZURE_ACCESS_TOKEN overrides it.
ACCESS_TOKEN="${AZURE_ACCESS_TOKEN:-}"
if [ -z "${ACCESS_TOKEN}" ]; then
  ACCESS_TOKEN=$(curl -fs -H "Metadata: true" \
    "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource=https://attest.azure.net" \
    2>/dev/null | jq -r '.access_token // empty' || true)
fi
if [ -z "${ACCESS_TOKEN}" ]; then
  echo "ERROR: no access token for the attestation service from the instance metadata service."
  echo "       The VM needs a managed identity (the kit's Terraform assigns one),"
  echo "       or set AZURE_ACCESS_TOKEN to a token for https://attest.azure.net."
  exit 1
fi
echo "Token obtained (${#ACCESS_TOKEN} chars)."

# ---- Step C: POST to MAA SGX endpoint ----
echo
echo "=== Step C: POST to ${MAA_ENDPOINT}/attest/SgxEnclave ==="
RESP_FILE="14-maa-response.json"
HTTP_CODE=$(curl -s -o "${RESP_FILE}" -w "%{http_code}" \
  -X POST "${MAA_ENDPOINT}/attest/SgxEnclave?api-version=2022-08-01" \
  -H "Authorization: Bearer ${ACCESS_TOKEN}" \
  -H "Content-Type: application/json" \
  --data @13-maa-attestation-request.json) || true

echo "HTTP status: ${HTTP_CODE}"
if [ "${HTTP_CODE}" != "200" ]; then
  echo "ERROR: MAA returned HTTP ${HTTP_CODE}:"
  cat "${RESP_FILE}"
  exit 1
fi

JWT=$(jq -r '.token' < "${RESP_FILE}")
echo "${JWT}" > 15-maa-jwt.txt
ls -l 15-maa-jwt.txt

# ---- Step D: decode JWT for inspection ----
echo
echo "=== Step D: decode JWT ==="
# The segments are base64url without padding, which base64 -d rejects. Python
# pads and decodes them. A segment that does not decode stops the run.
b64url_decode() { python3 -c 'import base64, sys; s = sys.stdin.read().strip(); sys.stdout.write(base64.urlsafe_b64decode(s + "=" * (-len(s) % 4)).decode())'; }
JWT_HEADER=$(printf '%s' "${JWT}" | cut -d. -f1 | b64url_decode | jq .)
JWT_PAYLOAD=$(printf '%s' "${JWT}" | cut -d. -f2 | b64url_decode | jq .)
echo "${JWT_HEADER}" > 16-maa-jwt-header.json
echo "${JWT_PAYLOAD}" > 17-maa-jwt-payload.json

echo "--- JWT header ---"
cat 16-maa-jwt-header.json
echo
echo "--- JWT payload (key fields) ---"
jq '{
  iss,
  exp,
  iat,
  "x-ms-attestation-type": ."x-ms-attestation-type",
  "x-ms-sgx-mrenclave": ."x-ms-sgx-mrenclave",
  "x-ms-sgx-mrsigner": ."x-ms-sgx-mrsigner",
  "x-ms-sgx-product-id": ."x-ms-sgx-product-id",
  "x-ms-sgx-svn": ."x-ms-sgx-svn",
  "x-ms-sgx-report-data": ."x-ms-sgx-report-data"
}' < 17-maa-jwt-payload.json

# ---- Step D2: the claims must describe the quote we sent, and a release enclave ----
echo
echo "=== Step D2: MAA claims vs the quote ==="
python3 - <<'PYEOF' | tee 17-maa-claims-vs-quote.txt
import json, sys
p = json.load(open("17-maa-jwt-payload.json"))
q = open("04-sgx-quote.bin", "rb").read()
# SGX quote v3: the report body starts at offset 48; MRENCLAVE at body+64, MRSIGNER at body+128, REPORT_DATA at body+320
body = q[48:48 + 384]
checks = [
    ("x-ms-attestation-type", p.get("x-ms-attestation-type"), "sgx"),
    ("x-ms-sgx-mrenclave", p.get("x-ms-sgx-mrenclave"), body[64:96].hex()),
    ("x-ms-sgx-mrsigner", p.get("x-ms-sgx-mrsigner"), body[128:160].hex()),
    ("x-ms-sgx-report-data", p.get("x-ms-sgx-report-data"), body[320:384].hex()),
    ("x-ms-sgx-is-debuggable", str(p.get("x-ms-sgx-is-debuggable")).lower(), "false"),
]
ok = True
for name, got, want in checks:
    match = str(got).lower() == str(want).lower()
    ok = ok and match
    print("%-26s %s" % (name, "OK" if match else "MISMATCH: claim=%s quote=%s" % (got, want)))
sys.exit(0 if ok else 1)
PYEOF

# ---- Step E: verify JWT signature ----
echo
echo "=== Step E: verify JWT signature against MAA signing certs ==="
curl -fs "${MAA_ENDPOINT}/certs" -o 18-maa-signing-certs.json
echo "Fetched signing certs: $(jq '.keys | length' < 18-maa-signing-certs.json) keys."

# The verifier needs PyJWT with its crypto extra. The image's own packages
# (python3-jwt, python3-cryptography, installed by 01-bootstrap-vm.sh) are
# used when present; otherwise the versions pinned by hash in
# requirements-maa.txt are installed, and nothing else.
if ! python3 -c "import jwt; from jwt import PyJWKClient" 2>/dev/null; then
  SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  python3 -m pip --version >/dev/null 2>&1 || sudo apt-get install -y -qq python3-pip
  python3 -m pip install --user --quiet --require-hashes -r "${SCRIPT_DIR}/requirements-maa.txt"
fi

MAA_ENDPOINT="${MAA_ENDPOINT}" python3 - <<'PYEOF' | tee 19-maa-jwt-verify.txt
import json, os, sys
import jwt
from jwt import PyJWKClient

with open("15-maa-jwt.txt") as f:
    token = f.read().strip()

header = jwt.get_unverified_header(token)
issuer = jwt.decode(token, options={"verify_signature": False}).get("iss")
kid = header.get("kid")
print(f"JWT header.kid: {kid}")
print(f"JWT issuer:     {issuer}")
# The keys below are the issuer's, so it has to be the endpoint that was asked.
endpoint = os.environ["MAA_ENDPOINT"].rstrip("/")
if issuer != endpoint:
    print(f"✗ The token's issuer is not the endpoint that was asked, {endpoint}")
    sys.exit(1)

jwks_url = f"{issuer}/certs"
try:
    jwks = PyJWKClient(jwks_url)
    signing_key = jwks.get_signing_key(kid).key
except Exception as e:
    print(f"✗ Could not load JWKS from {jwks_url}: {e}")
    sys.exit(1)

try:
    decoded = jwt.decode(
        token, signing_key, algorithms=["RS256"],
        options={"verify_aud": False, "verify_exp": True})
    print("✓ MAA JWT signature VALID (RS256, signed by MAA)")
    print(f"  iss:                {decoded.get('iss')}")
    print(f"  attestation_type:   {decoded.get('x-ms-attestation-type')}")
    print(f"  mrenclave:          {decoded.get('x-ms-sgx-mrenclave')}")
    print(f"  mrsigner:           {decoded.get('x-ms-sgx-mrsigner')}")
    print(f"  product_id:         {decoded.get('x-ms-sgx-product-id')}")
    print(f"  svn:                {decoded.get('x-ms-sgx-svn')}")
    print(f"  report_data[0..31]: {(decoded.get('x-ms-sgx-report-data') or '')[:64]}")
    print(f"  report_data[32..]:  {(decoded.get('x-ms-sgx-report-data') or '')[64:]}")
except Exception as e:
    print(f"✗ MAA JWT signature INVALID: {e}")
    sys.exit(1)
PYEOF

# ---- Step F: summary ----
echo
echo "=== Step F: write MAA validation summary ==="
cat > 20-maa-validation-summary.txt <<EOF
Vault Genome MAA SGX JWT Validation — Azure ${VM_ID}
=================================================

Date (UTC):     $(date -u +%Y-%m-%dT%H:%M:%SZ)
VM:             ${HOSTNAME} (Azure ${LOCATION})
MAA endpoint:   ${MAA_ENDPOINT}
TEE:            Intel SGX (DCsv3)

POLICY CHECKS (Microsoft side, independent of Intel chain)
✓ MAA endpoint reachable
✓ MAA accepted SGX quote
✓ MAA returned signed JWT
✓ JWT decodes cleanly (header + payload)
✓ JWT claims include x-ms-attestation-type=sgx
✓ JWT claims include MRENCLAVE + MRSIGNER + REPORT_DATA
✓ JWT signature verified against MAA's published signing certs

RESULT: MAA CHAIN VALIDATION PASSED

Combined with Intel chain validation (02b-cryptographic-attestation.sh),
this VM has TWO independently-rooted attestation chains both validated.
EOF
cat 20-maa-validation-summary.txt

# ---- Step G: pack combined evidence ----
echo
echo "=== Step G: pack combined evidence (Intel + MAA) ==="
TARBALL="${HOME}/${VM_ID}-azure-sgx-evidence.tar.gz"
( cd "${HOME}/vg/attestation-validation" && tar czf "${TARBALL}" "${VM_ID}/" )
ls -lh "${TARBALL}"

echo
echo "=== ✓ MAA CHAIN DONE — both chains validated ==="
echo "Combined evidence: ${TARBALL}"
echo "Next: ./scripts/04-demo2-chain.sh"
