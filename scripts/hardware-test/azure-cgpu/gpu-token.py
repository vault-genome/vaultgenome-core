# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
"""The command that an azure-cgpu host's daemons run for NVIDIA's word on its
GPUs (tee.gpu_attest_command):

    python3 gpu-token.py NONCE      64 hexadecimal characters, the last argument

It asks the driver for each GPU's attestation report over the nonce and its
certificate chain (NVML, the library libnvidia-ml.so.1 that comes with the
driver), sends them to NVIDIA's Remote Attestation Service, and prints one JSON
object on stdout and nothing else: the service's answer, its signed tokens,
under "nras", and under "gpu_evidence" what the service was given, per GPU in
base64, so that a verifier can evaluate the report itself (ADR 0021). An error
goes to stderr, with an exit that is not 0. It needs Python's standard library
alone.
"""
import base64
import ctypes
import json
import re
import ssl
import sys
import urllib.error
import urllib.request

# The service reads the evidence of a newer driver (595.112.13) only at this
# address and with this version of the claims. It takes an older one's too.
NRAS = "https://nras.attestation.nvidia.com/v4/attest/gpu"
CLAIMS_VERSION = "4.0"

UINT, BYTES = ctypes.c_uint, ctypes.c_ubyte


class Certificate(ctypes.Structure):
    """nvmlConfComputeGpuCertificate_t of NVIDIA's nvml.h."""
    _fields_ = [("certChainSize", UINT), ("attestationCertChainSize", UINT),
                ("certChain", BYTES * 0x1000), ("attestationCertChain", BYTES * 0x1400)]


class Report(ctypes.Structure):
    """nvmlConfComputeGpuAttestationReport_t of NVIDIA's nvml.h; the nonce goes in."""
    _fields_ = [("isCecAttestationReportPresent", UINT), ("attestationReportSize", UINT), ("cecAttestationReportSize", UINT),
                ("nonce", BYTES * 0x20), ("attestationReport", BYTES * 0x2000), ("cecAttestationReport", BYTES * 0x1000)]


def collect(nonce: bytes) -> list:
    """The evidence of each GPU, as NVIDIA's service takes it."""
    nvml = ctypes.CDLL("libnvidia-ml.so.1")
    nvml.nvmlErrorString.restype = ctypes.c_char_p

    def ask(name, *args):
        failed = getattr(nvml, name)(*args)
        if failed:
            raise RuntimeError(f"{name}: {nvml.nvmlErrorString(failed).decode()}")

    ask("nvmlInit_v2")
    try:
        count = UINT()
        ask("nvmlDeviceGetCount_v2", ctypes.byref(count))
        evidence = []
        for i in range(count.value):
            gpu, report, certificate = ctypes.c_void_p(), Report(), Certificate()
            report.nonce[:] = nonce
            ask("nvmlDeviceGetHandleByIndex_v2", UINT(i), ctypes.byref(gpu))
            ask("nvmlDeviceGetConfComputeGpuAttestationReport", gpu, ctypes.byref(report))
            ask("nvmlDeviceGetConfComputeGpuCertificate", gpu, ctypes.byref(certificate))
            evidence.append({
                "evidence": base64.b64encode(bytes(report.attestationReport[:report.attestationReportSize])).decode(),
                "certificate": base64.b64encode(chain(bytes(certificate.attestationCertChain[:certificate.attestationCertChainSize]))).decode()})
        return evidence
    finally:
        nvml.nvmlShutdown()


def chain(raw: bytes) -> bytes:
    """The certificates alone, each written in the one way, as NVIDIA's own tools send them."""
    found = re.findall("-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", raw.decode("ascii", "replace"), re.DOTALL)
    if not found:
        raise RuntimeError("the driver gave no certificate")
    return "".join(ssl.DER_cert_to_PEM_cert(ssl.PEM_cert_to_DER_cert(c)) for c in found).encode()


def main(nonce: str) -> int:
    if not re.fullmatch("[0-9a-fA-F]{64}", nonce):
        print("the nonce must be 64 hexadecimal characters", file=sys.stderr)
        return 2
    try:
        evidence = collect(bytes.fromhex(nonce))
    except (OSError, RuntimeError) as e:
        print(f"no evidence of the GPU: {e}", file=sys.stderr)
        return 1
    if not evidence:
        print("no evidence of the GPU: the driver knows none", file=sys.stderr)
        return 1
    asked = {"nonce": nonce.lower(), "arch": "HOPPER", "claims_version": CLAIMS_VERSION, "evidence_list": evidence}
    try:
        request = urllib.request.Request(NRAS, data=json.dumps(asked).encode(), headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(request, timeout=90) as answer:
            said = json.load(answer)
    except urllib.error.HTTPError as e:
        print(f"NVIDIA's service: HTTP {e.code}: {e.read(300).decode('utf-8', 'replace')}", file=sys.stderr)
        return 1
    except (OSError, ValueError) as e:
        print(f"NVIDIA's service: {e}", file=sys.stderr)
        return 1
    print(json.dumps({"nras": said, "gpu_evidence": evidence}))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[-1] if len(sys.argv) > 1 else ""))
