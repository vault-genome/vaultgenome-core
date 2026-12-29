# NVIDIA GPU attestation test material

Public documents of NVIDIA, for the verifier's own evaluation of an H100's
attestation report (`nvidia_gpu_report.go`, `nvidia_rim.go`).

The report and the certificate chain the tests evaluate are
`gpu0-attestation-report.bin` and `gpu0-cert-chain.pem` of
[`runs/azure-cgpu/20260916T133506Z`](https://github.com/vault-genome/evidence/tree/main/runs/azure-cgpu/20260916T133506Z),
taken for the nonce in its `nonces.txt`.

## Roots

The NVIDIA Device Identity CA (self-signed, SHA-256 fingerprint
`102bf659…167b48`) and the NVIDIA CoRIM signing Root CA (fingerprint
`12977b51…1df5d1`) are pinned in the binary (`../../nvidia_roots.go`), and the
tests take them from there: `.gitignore` keeps `*.pem` out of the repository.
Both are as NVIDIA ships them in its open-source verifier
(github.com/NVIDIA/nvtrust,
`guest_tools/gpu_verifiers/local_gpu_verifier/src/verifier/certs/`).

## Reference integrity manifests

`rim-NV_GPU_DRIVER_GH100_595.71.05.json` and
`rim-NV_GPU_VBIOS_1010_0210_886_96009F0004.json` are the manifests of that H100's
driver and VBIOS, as the RIM service returned them
(`https://rim.attestation.nvidia.com/v1/rim/<id>`): `id`, `rim` (the signed SWID
tag, base64) and the service's `sha256`.

## `ocsp/`: NVIDIA's OCSP responses for that chain

One response from `http://ocsp.ndis.nvidia.com` (the AIA URL the intermediates
carry) for each certificate of the chain that the responder serves. Each was
asked for with a SHA-256 CertID and a nonce (`openssl ocsp -sha256 -issuer …
-cert … -url … -respout …`), and each says `good`.

| File | Certificate | Issued by | Signed by the delegated responder |
|---|---|---|---|
| `gh100-a01-gsp-brom.der` | "GH100 A01 GSP BROM" | the Provisioner ICA 1 | "NVIDIA OCSP Responder L3 GH100 ICA1 Identity", its certificate embedded |
| `gh100-provisioner-ica1.der` | "NVIDIA GH100 Provisioner ICA 1" | "NVIDIA GH100 Identity" | "NVIDIA OCSP Responder L2 GH100 Identity" |
| `gh100-identity.der` | "NVIDIA GH100 Identity" | the NVIDIA Device Identity CA | "NVIDIA OCSP Responder L1-A 02" |

They are signed with ECDSA-SHA384 and hold for one day:
`thisUpdate 2026-09-16T23:21:39Z`, `nextUpdate 2026-09-17T23:21:39Z`. The tests
set their clock inside that day. The files show the form of the responder's
answers, not a live status.

The per-GPU leaf ("GH100 A01 GSP FMC LF", issued by the BROM certificate) is not
served: the responder answers `unauthorized` in every form of request tried. Its
status is that of the three certificates above it.
