# github.com/beevik/etree

| | |
|---|---|
| License | BSD-2-Clause |
| Used in | `internal/shared/tee/nvidia_rim.go` only |
| Brings with it | nothing |
| Version | the one in `go.mod`; upgrades as for [bbolt](bbolt.md#upgrades) |

## What it is for

NVIDIA's reference integrity manifests are signed XML, and
[goxmldsig](goxmldsig.md) verifies a signature over an etree document and takes
no other form ([ADR 0021](../adr/0021-the-verifiers-own-evaluation-of-the-gpu.md)).
The verifier parses a manifest into an etree document. NVIDIA writes the
`SignatureValue` as r||s, so the verifier re-encodes it to DER in that document,
outside the signed bytes, and hands the document to goxmldsig's validation
context.

It parses nothing but a manifest that goxmldsig is about to verify. It is pure Go.
