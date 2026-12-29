# Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
# SPDX-License-Identifier: AGPL-3.0-or-later
"""What NVIDIA says of this machine's GPUs for a nonce, written down for the
record:

    python3 nras_attest.py NONCE OUT

It runs gpu-token.py, the command that the daemons run, and keeps in OUT the
evidence (gpu-evidence.json, and per GPU the attestation report and the
certificate chain), the answer of NVIDIA's service, the keys that its tokens
are signed with, and a readable copy of their claims. It verifies no signature:
the verifier in internal/shared/tee does, from these files. It ends with 1 where
NVIDIA does not confirm the GPUs.
"""
import base64
import json
import os
import subprocess
import sys
import urllib.request

COMMAND = os.path.join(os.path.dirname(os.path.abspath(__file__)), "gpu-token.py")
JWKS = "https://nras.attestation.nvidia.com/.well-known/jwks.json"


def readable(token: str) -> dict:
    header, claims = (json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))) for part in token.split(".")[:2])
    return {"header": header, "claims": claims}


def main(nonce: str, out: str) -> int:
    ran = subprocess.run([sys.executable, COMMAND, nonce], stdout=subprocess.PIPE, check=False)
    if ran.returncode:
        return ran.returncode
    said = json.loads(ran.stdout)

    def keep(name: str, what) -> None:
        with open(os.path.join(out, name), "w", encoding="utf-8") as f:
            json.dump(what, f, indent=1)

    keep("gpu-evidence.json", {"nonce": nonce, "arch": "HOPPER", "evidence_list": said["gpu_evidence"]})
    for i, e in enumerate(said["gpu_evidence"]):
        for name, value in (("attestation-report.bin", e["evidence"]), ("cert-chain.pem", e["certificate"])):
            with open(os.path.join(out, f"gpu{i}-{name}"), "wb") as f:
                f.write(base64.b64decode(value))
    keep("nras-response.json", said["nras"])
    (_, overall), detached = said["nras"]
    claims = {"overall": readable(overall), "detached": {gpu: readable(token) for gpu, token in detached.items()}}
    keep("nras-claims-decoded.json", claims)
    with urllib.request.urlopen(JWKS, timeout=30) as answer:
        keep("nras-jwks.json", json.load(answer))

    def show(who: str, c: dict, names) -> None:
        print(who + ":", {n: c.get(n) for n in names})

    whole = claims["overall"]["claims"]
    show("overall", whole, ("iss", "x-nvidia-ver", "x-nvidia-overall-att-result", "eat_nonce", "exp"))
    for gpu, token in claims["detached"].items():
        show(gpu, token["claims"], ("measres", "x-nvidia-gpu-attestation-report-nonce-match", "x-nvidia-gpu-driver-version",
                                    "x-nvidia-gpu-vbios-version", "hwmodel", "secboot", "dbgstat", "x-nvidia-gpu-arch-check", "x-nvidia-error-details"))
    return 0 if whole.get("x-nvidia-overall-att-result") is True else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], sys.argv[2]))
