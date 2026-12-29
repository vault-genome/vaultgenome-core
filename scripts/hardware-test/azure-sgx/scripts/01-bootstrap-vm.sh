#!/usr/bin/env bash
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
#
# 01-bootstrap-vm.sh: prepare a fresh Azure DCsv3 VM for the SGX kit.
#
# It installs Intel's DCAP libraries, the Open Enclave SDK, Go and Ollama, and
# sets Intel's quote provider up for Azure. Each download is checked against a
# hash or against the fingerprint of its signing key. It can run again on the
# same VM.

set -euo pipefail

# Go, checked against the sha256 of go.dev before it is unpacked.
GO_VERSION="1.27.5"
GO_SHA256="174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91"  # go.dev/dl, go1.27.5.linux-amd64.tar.gz

# The key that signs Intel's packages, checked by its fingerprint after the
# download. `gpg --show-keys --with-fingerprint` gave this one on 2026-10-14.
INTEL_SGX_KEY_FPR="150434D1488BF80308B69398E5C7F0FA1C6C6C3C"   # CN=Intel(R) Software Development Products

# Open Enclave for Ubuntu 22.04, from the project's GitHub release, checked
# against this sha256.
OE_VERSION="0.19.19"
OE_DEB_SHA256="b9ed505b717e3e108c516fd837bad955d541886354832af7ea9377126d5fcc08"

# import_apt_key <url> <fingerprint> <keyring>: of the keys in the file at the
# address, the one with this fingerprint is installed and no other.
import_apt_key() {
  local url="$1" fpr="$2" keyring="$3" tmp got
  tmp="$(mktemp -d)"
  curl -fsSL "$url" -o "$tmp/file"
  gpg --batch --quiet --homedir "$tmp" --import "$tmp/file" 2>/dev/null || true
  gpg --batch --quiet --homedir "$tmp" --export "$fpr" >"$tmp/key" 2>/dev/null || true
  # The fingerprints of what was taken out, its subkeys left aside.
  got="$(gpg --batch --quiet --homedir "$tmp" --show-keys --with-colons "$tmp/key" 2>/dev/null \
    | awk -F: '$1 == "pub" {own = 1} $1 == "fpr" && own {print $10; own = 0}' || true)"
  if [ "$got" != "$fpr" ]; then
    echo "ERROR: the file at $url does not hold the key $fpr; nothing is installed from it" >&2
    rm -rf "$tmp"
    exit 1
  fi
  sudo install -m 0644 "$tmp/key" "$keyring"
  rm -rf "$tmp"
}

echo "=== verify Intel SGX devices present on this Azure SGX VM ==="
if [ ! -c /dev/sgx_enclave ] || [ ! -c /dev/sgx_provision ]; then
  echo "ERROR: /dev/sgx_enclave and/or /dev/sgx_provision missing."
  echo "       This VM is not running on Intel SGX silicon."
  echo "       Use a Standard_DC*s_v3 VM size (or any DCsv3-family)."
  exit 1
fi
ls -l /dev/sgx_enclave /dev/sgx_provision

echo
echo "=== install build dependencies ==="
sudo apt-get update -qq
sudo apt-get install -y -qq build-essential pkg-config libssl-dev curl git jq tar gnupg lsb-release software-properties-common dkms linux-headers-generic python3-jwt python3-cryptography

echo
echo "=== install Intel SGX DCAP libraries ==="
if ! dpkg -l libsgx-enclave-common 2>/dev/null | grep -q '^ii'; then
  import_apt_key https://download.01.org/intel-sgx/sgx_repo/ubuntu/intel-sgx-deb.key \
    "${INTEL_SGX_KEY_FPR}" /usr/share/keyrings/intel-sgx-keyring.gpg
  echo "deb [signed-by=/usr/share/keyrings/intel-sgx-keyring.gpg] https://download.01.org/intel-sgx/sgx_repo/ubuntu $(lsb_release -cs) main" \
    | sudo tee /etc/apt/sources.list.d/intel-sgx.list
  sudo apt-get update -qq
  sudo apt-get install -y -qq \
    libsgx-enclave-common libsgx-dcap-default-qpl libsgx-dcap-ql \
    libsgx-dcap-quote-verify libsgx-quote-ex libsgx-urts \
    sgx-aesm-service
fi

# The headers that sgx-quote-binding/host/verify-quote.c includes
# (sgx_quote_3.h, sgx_dcap_quoteverify.h).
sudo apt-get install -y -qq \
  libsgx-dcap-ql-dev libsgx-dcap-quote-verify-dev 2>/dev/null || true
sudo systemctl enable --now aesmd 2>/dev/null || true

echo
echo "=== install Open Enclave SDK (provides oeutil for quote generation + verification) ==="
# The package comes from the project's GitHub release: neither Intel's
# download site nor Microsoft's apt repository has it for Ubuntu 22.04
# (2026-10-14). It is checked against its sha256 before dpkg sees it. Without
# it no quote can be made: 02-capture-attestation.sh then ends with 1.
if ! dpkg -l open-enclave 2>/dev/null | grep -q '^ii'; then
  OE_URL="https://github.com/openenclave/openenclave/releases/download/v${OE_VERSION}/Ubuntu_2204_open-enclave_${OE_VERSION}_amd64.deb"
  # apt treats an argument as a local package only when its path ends in .deb
  OE_DEB="$(mktemp --suffix=.deb)"
  if curl -fsSL --connect-timeout 15 "${OE_URL}" -o "${OE_DEB}" \
     && echo "${OE_DEB_SHA256}  ${OE_DEB}" | sha256sum -c - \
     && sudo apt-get install -y -qq "${OE_DEB}"; then
    echo "✓ Open Enclave ${OE_VERSION} installed from the GitHub release"
  else
    echo "WARNING: Open Enclave ${OE_VERSION} not installed (download, sha256 or apt failed)."
  fi
  rm -f "${OE_DEB}"
fi
# Ensure oeutil is in PATH (Open Enclave installs to /opt/openenclave/bin).
if [ -x /opt/openenclave/bin/oeutil ] && ! command -v oeutil >/dev/null 2>&1; then
  echo 'export PATH=$PATH:/opt/openenclave/bin' >>~/.bashrc
  export PATH=$PATH:/opt/openenclave/bin
fi
if command -v oeutil >/dev/null 2>&1; then
  echo "✓ oeutil at: $(command -v oeutil)"
else
  echo "WARNING: oeutil not available: 02-capture-attestation.sh cannot make a quote and will end with 1."
fi

# The quote provider is Intel's QPL (libsgx-dcap-default-qpl, installed above),
# set up for Azure. Azure registers DCsv3 hosts with Intel indirectly, so a PCK
# certificate comes only from Azure's Trusted Hardware Identity Management
# (THIM), never from Intel PCS. TCB info, QE identity and the CRLs may come
# from either. This is the configuration that Microsoft documents for Intel's
# QPL with THIM (learn.microsoft.com, "Trusted Hardware Identity Management",
# 2026-03-26; it also says that Ubuntu 24.04 must use Intel's QPL).
# collateral_service is the current endpoint of Intel, as Intel's own
# sgx_default_qcnl.conf lists it.
#
# The other provider is Microsoft's Azure DCAP client (az-dcap-client 1.13.1).
# Both were measured on one VM, with the kit's caller of
# libsgx-dcap-quote-verify (run 20261015T043607Z, qpl-selection.txt):
#   Azure DCAP client, its default (v1) and v4   0xE03A, TCB info chain error
#   Azure DCAP client, v2                        0xE01B, no collateral
#   Azure DCAP client, v3                        0x0000
#   Intel's QPL, THIM v3 for everything          0x0000, but THIM's collateral
#                                                is past its nextUpdate
#   Intel's QPL, THIM v4                         0xE03A
#   Intel's QPL, THIM v3 for the certificate,    0xA007: the chain is valid and
#   Intel PCS v4 for the rest                    current, SW_HARDENING_NEEDED
# The kit takes the last one: the provider that Microsoft documents, current
# collateral, and Intel's own word on the TCB.
echo
echo "=== the quote provider: Intel QPL, PCK certificates from Azure THIM, the rest of the collateral from Intel PCS ==="
sudo tee /etc/sgx_default_qcnl.conf >/dev/null <<'QCNL'
{
  "pccs_url": "https://global.acccache.azure.net/sgx/certification/v3/",
  "use_secure_cert": true,
  "collateral_service": "https://api.trustedservices.intel.com/sgx/certification/v4/",
  "pccs_api_version": "3.1",
  "retry_times": 6,
  "retry_delay": 5,
  "local_pck_url": "http://169.254.169.254/metadata/THIM/sgx/certification/v3/",
  "pck_cache_expire_hours": 24,
  "verify_collateral_cache_expire_hours": 24,
  "custom_request_options": {
    "get_cert": {
      "headers": { "metadata": "true" },
      "params": { "api-version": "2021-07-22-preview" }
    }
  }
}
QCNL
# libdcap_quoteprov.so.1 is Intel's QPL. The verifiers open the name without a
# version, so that one points at it too.
sudo ln -sf /usr/lib/x86_64-linux-gnu/libdcap_quoteprov.so.1 /usr/lib/x86_64-linux-gnu/libdcap_quoteprov.so
ls -la /usr/lib/x86_64-linux-gnu/libdcap_quoteprov.so*
cat /etc/sgx_default_qcnl.conf

# aesmd loads the provider once, so it is restarted to take up the
# configuration above.
echo
echo "=== restart aesmd so quote generation uses the configured provider ==="
sudo systemctl restart aesmd
sleep 2
sudo systemctl is-active aesmd && echo "✓ aesmd reloaded"

# oeutil generate-evidence reaches the quoting enclave through aesmd, so aesmd
# must run. The user joins the group sgx_prv, which may open
# /dev/sgx_provision; that holds from the next login on.
if ! systemctl is-active aesmd >/dev/null 2>&1; then
  echo "(re-starting aesmd...)"
  sudo systemctl restart aesmd 2>/dev/null || true
fi
sudo usermod -a -G sgx_prv "$(whoami)" 2>/dev/null || true

echo
echo "=== install Go ${GO_VERSION} ==="
if ! command -v go >/dev/null 2>&1 || ! go version | grep -q "go${GO_VERSION} "; then
  curl -fsSL "https://go.dev/dl/go${GO_VERSION}.linux-amd64.tar.gz" -o /tmp/go.tar.gz
  echo "${GO_SHA256}  /tmp/go.tar.gz" | sha256sum -c -
  sudo rm -rf /usr/local/go
  sudo tar -C /usr/local -xzf /tmp/go.tar.gz
  rm /tmp/go.tar.gz
  echo 'export PATH=$PATH:/usr/local/go/bin' >>~/.bashrc
  export PATH=$PATH:/usr/local/go/bin
fi
/usr/local/go/bin/go version

echo
echo "=== install Ollama (CPU-only) ==="
if ! command -v ollama >/dev/null 2>&1; then
  # The installer is that of the release it installs, and is checked before it
  # runs, as the Go archive above is. The script that ollama.com gives changes
  # with each release.
  OLLAMA_VERSION="0.40.4"
  OLLAMA_INSTALL_SHA256="25f64b810b947145095956533e1bdf56eacea2673c55a7e586be4515fc882c9f"
  OLLAMA_INSTALLER="$(mktemp)"
  trap 'rm -f "$OLLAMA_INSTALLER"' EXIT
  curl -fsSL "https://github.com/ollama/ollama/releases/download/v${OLLAMA_VERSION}/install.sh" -o "$OLLAMA_INSTALLER"
  if ! echo "${OLLAMA_INSTALL_SHA256}  ${OLLAMA_INSTALLER}" | sha256sum -c -; then
    echo "ERROR: ollama install.sh sha256 mismatch; not running it" >&2
    rm -f "$OLLAMA_INSTALLER"
    exit 1
  fi
  OLLAMA_VERSION="$OLLAMA_VERSION" sh "$OLLAMA_INSTALLER"
  rm -f "$OLLAMA_INSTALLER"
fi

echo
echo "=== prepare workdir ==="
mkdir -p ~/vg ~/vg/evidence

echo
echo "=== capture VM identity from Azure IMDS ==="
# The comment of an SSH public key is most often the mail of whoever runs the
# kit: the record keeps the key alone.
{
  echo "=== Azure IMDS metadata ==="
  curl -fs -H "Metadata: true" \
    "http://169.254.169.254/metadata/instance?api-version=2021-12-13" 2>/dev/null \
    | jq '(.compute.publicKeys[]?.keyData | strings) |= (split(" ")[:2] | join(" "))' || echo "IMDS unavailable"
} | tee ~/vg/evidence/azure-imds.json

echo
echo "=== sanity-check installed tools ==="
FAIL=0
if command -v go >/dev/null 2>&1; then echo "✓ go     $(go version | awk '{print $3}')"; else echo "✗ go MISSING"; FAIL=1; fi
if command -v ollama >/dev/null 2>&1; then echo "✓ ollama $(ollama --version 2>/dev/null | head -1 || echo 'present')"; else echo "✗ ollama MISSING"; FAIL=1; fi
if python3 -c "from jwt import PyJWKClient" 2>/dev/null; then echo "✓ pyjwt  $(python3 -c 'import jwt; print(jwt.__version__)')"; else echo "✗ python3-jwt MISSING (02f will install the pinned wheels)"; fi
if command -v jq >/dev/null 2>&1; then echo "✓ jq     $(jq --version)"; else echo "✗ jq MISSING"; FAIL=1; fi
if [ -c /dev/sgx_enclave ] && [ -c /dev/sgx_provision ]; then echo "✓ /dev/sgx_*"; else echo "✗ /dev/sgx_* MISSING"; FAIL=1; fi
if [ "${FAIL}" = "1" ]; then
  echo
  echo "ERROR: one or more critical tools missing. Workload tests will fail."
  exit 1
fi

echo
echo "=== bootstrap complete ==="
echo "Next: ./scripts/02-capture-attestation.sh"
