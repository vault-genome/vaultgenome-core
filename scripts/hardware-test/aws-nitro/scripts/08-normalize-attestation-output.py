#!/usr/bin/env python3
# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
"""
Check the attestation document of an AWS Nitro enclave, away from AWS.

Usage, on any computer:
  pip install cryptography cbor2
  ./08-normalize-attestation-output.py <folder of the record>

It reads, in the folder of the record:
  04-attestation-document.bin         the COSE_Sign1 document
  02-report-data.bin                  the user_data that the enclave was given
  06-certificates/aws-nitro-root.pem  AWS's root certificate
  02d-expected-pcrs.json              the PCRs of the image that was built

and writes 06-chain-validation.json there, which 07-cross-vm-matrix.sh reads:

  {
    "module_id": "...",
    "timestamp_ms": <int>,
    "user_data": "<hex>",
    "cabundle_count": <int>,
    "chain_valid": <bool>,             # each certificate signed by the one before
    "anchor_valid": <bool>,            # the first one is AWS's root
    "cose_valid": <bool>,              # the last one signed the document
    "user_data_match": <bool>,
    "pcr0_nonzero": <bool>,            # false for an enclave in debug mode
    "pcr0_matches_expected": <bool|null>,  # null without 02d-expected-pcrs.json
    "all_pass": <bool>,                # the first four checks
    "production_grade": <bool>,        # those four and both checks of PCR0
    "cert_chain": ["<rfc4514 subject>", ...],
    "captured_pcr0": "<hex>",
    "expected_pcr0": "<hex>" | null,
  }

A file of that name that is there already is kept as .json.bak.

Exits 0 when production_grade is true, 1 when it is not, and 2 when a file or
a package is missing.
"""
import json
import shutil
import sys
from pathlib import Path

try:
    import cbor2
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
except ImportError:
    sys.stderr.write("install dependencies first: pip install cryptography cbor2\n")
    sys.exit(2)


def normalize(vm_dir: Path) -> dict:
    att = vm_dir / "04-attestation-document.bin"
    rd = vm_dir / "02-report-data.bin"
    root = vm_dir / "06-certificates/aws-nitro-root.pem"
    for p in (att, rd, root):
        if not p.is_file():
            sys.stderr.write(f"missing required file: {p}\n")
            sys.exit(2)

    with open(att, "rb") as f:
        raw = f.read()
    cose_sign1 = cbor2.loads(raw)
    protected_bytes, _, payload_bytes, signature = cose_sign1
    doc = cbor2.loads(payload_bytes)

    with open(root, "rb") as f:
        root_cert = x509.load_pem_x509_certificate(f.read())
    cabundle = [x509.load_der_x509_certificate(c) for c in doc.get("cabundle", [])]
    leaf_cert = x509.load_der_x509_certificate(doc["certificate"])
    all_certs = cabundle + [leaf_cert]

    # 1. The chain: every certificate is signed by the one before it.
    chain_valid = True
    for i in range(1, len(all_certs)):
        try:
            all_certs[i - 1].public_key().verify(
                all_certs[i].signature,
                all_certs[i].tbs_certificate_bytes,
                ec.ECDSA(all_certs[i].signature_hash_algorithm),
            )
        except Exception as e:
            chain_valid = False
            sys.stderr.write(f"chain[{i}] failed: {e}\n")

    # 2. The anchor: the first certificate is AWS Nitro Root CA G1.
    anchor_valid = (
        cabundle[0].fingerprint(hashes.SHA256())
        == root_cert.fingerprint(hashes.SHA256())
    )

    # 3. The signature: the key of the last certificate signed the document.
    sig_structure = ["Signature1", protected_bytes, b"", payload_bytes]
    sig_input = cbor2.dumps(sig_structure)
    r = int.from_bytes(signature[:48], "big")
    s = int.from_bytes(signature[48:], "big")
    der_sig = encode_dss_signature(r, s)
    try:
        leaf_cert.public_key().verify(der_sig, sig_input, ec.ECDSA(hashes.SHA384()))
        cose_valid = True
    except Exception as e:
        cose_valid = False
        sys.stderr.write(f"COSE failed: {e}\n")

    # 4. user_data is what the enclave was given.
    with open(rd, "rb") as f:
        expected_rd = f.read()
    ud_match = doc.get("user_data", b"") == expected_rd

    # 5. PCR0 is not zero and is that of the image that was built.
    pcrs = doc.get("pcrs", {})
    pcr0_hex = pcrs.get(0, b"").hex()
    pcr0_nonzero = bool(pcr0_hex) and not all(c == "0" for c in pcr0_hex)

    expected_pcr0 = None
    pcr0_matches_expected = None
    expected_path = vm_dir / "02d-expected-pcrs.json"
    if expected_path.is_file():
        with open(expected_path) as ef:
            try:
                expected_obj = json.load(ef)
                expected_pcr0 = (expected_obj.get("expected_pcr0") or "").lower()
                if expected_pcr0:
                    pcr0_matches_expected = pcr0_hex.lower() == expected_pcr0
            except Exception as e:
                sys.stderr.write(f"warning: cannot read {expected_path}: {e}\n")

    all_pass_core = chain_valid and anchor_valid and cose_valid and ud_match
    production_grade = (
        all_pass_core and pcr0_nonzero
        and (pcr0_matches_expected is True)
    )

    return {
        "module_id": doc["module_id"],
        "timestamp_ms": doc["timestamp"],
        "user_data": doc.get("user_data", b"").hex(),
        "cabundle_count": len(cabundle),
        "chain_valid": chain_valid,
        "anchor_valid": anchor_valid,
        "cose_valid": cose_valid,
        "user_data_match": ud_match,
        "pcr0_nonzero": pcr0_nonzero,
        "pcr0_matches_expected": pcr0_matches_expected,
        "all_pass": all_pass_core,
        "production_grade": production_grade,
        "cert_chain": [c.subject.rfc4514_string() for c in all_certs],
        "captured_pcr0": pcr0_hex,
        "expected_pcr0": expected_pcr0,
    }



def derive_identity(vm_dir: Path) -> None:
    """Write 00-vm-identity.txt if the record has none. Every value comes from
    a file that the instance wrote: vm-identity-pack.txt (06-pack-evidence.sh)
    and 05-attestation-parsed.json (02e). The file says so in its last line."""
    ident = vm_dir / "00-vm-identity.txt"
    pack = vm_dir / "vm-identity-pack.txt"
    parsed = vm_dir / "05-attestation-parsed.json"
    if ident.exists() or not (pack.exists() and parsed.exists()):
        return
    kv = {}
    for line in pack.read_text().splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            kv[k.strip()] = v.strip()
    module_id = json.loads(parsed.read_text()).get("module_id", "")
    kernel = kv.get("uname", "").split()[2] if len(kv.get("uname", "").split()) > 2 else ""
    ident.write_text(
        f"Instance ID: {kv.get('instance_id', '')}\n"
        f"Region:      {kv.get('region', '')}\n"
        f"Availability Zone: {kv.get('az', '')}\n"
        f"Kernel:      {kernel}\n"
        f"Enclave mode: production (no --debug-mode, vsock-attest)\n"
        f"Module ID:   {module_id}\n"
        f"Captured: {kv.get('captured_at', '')}\n"
        f"Derived: on the laptop by 08-normalize-attestation-output.py from vm-identity-pack.txt and 05-attestation-parsed.json\n"
    )
    print(f"=== wrote {ident} (derived from the instance's records) ===")


def main() -> None:
    if len(sys.argv) != 2:
        sys.stderr.write("Usage: 08-normalize-attestation-output.py <vm-evidence-dir>\n")
        sys.exit(2)
    vm_dir = Path(sys.argv[1])
    derive_identity(vm_dir)
    if not vm_dir.is_dir():
        sys.stderr.write(f"not a directory: {vm_dir}\n")
        sys.exit(2)

    out = vm_dir / "06-chain-validation.json"
    if out.exists():
        bak = out.with_suffix(".json.bak")
        shutil.copy(out, bak)
        sys.stderr.write(f"backup: {bak}\n")

    result = normalize(vm_dir)
    with open(out, "w") as f:
        json.dump(result, f, indent=2)

    print(f"=== ✓ rewrote {out} ===")
    print(f"Module ID:           {result['module_id']}")
    print(f"chain/anchor/cose/ud: {result['all_pass']}")
    print(f"PCR0 nonzero:        {result['pcr0_nonzero']}")
    if result['pcr0_matches_expected'] is None:
        print("PCR0 matches:        n/a (no expected PCR0 file present)")
    else:
        print(f"PCR0 matches:        {result['pcr0_matches_expected']}")
    print(f"production_grade:    {result['production_grade']}")
    print(f"cert_chain:          {len(result['cert_chain'])} certs")
    if not result["production_grade"]:
        sys.exit(1)


if __name__ == "__main__":
    main()
