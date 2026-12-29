# golang.org/x/crypto

| | |
|---|---|
| License | BSD-3-Clause (the Go project) |
| Used in | `internal/shared/tee` only, three packages |
| Brings with it | `x/net`, `x/sys`, `x/term` and `x/text`, all of the Go project. The three packages link none of them |
| Version | the one in `go.mod`; upgrades as for [bbolt](bbolt.md#upgrades) |

## What it is for

| Package | Files | Use |
|---|---|---|
| `ocsp` | `nvidia_ocsp.go`, `cache_status.go` | reading and verifying what NVIDIA's responder says of each certificate in a GPU's attestation chain ([ADR 0021](../adr/0021-the-verifiers-own-evaluation-of-the-gpu.md)), with `ocsp.ParseResponseForCert`; reading until when a kept answer holds, with `ocsp.ParseResponse`; in tests, making answers for a synthetic chain, with `ocsp.CreateResponse` |
| `cryptobyte`, `cryptobyte/asn1` | `gce_vtpm.go` | reading the extension in which Google's certificate of a Compute Engine vTPM's attestation key names its instance: zone, project, name and security properties ([ADR 0037](../adr/0037-the-boot-chain-on-sev-snp-without-a-paravisor.md)) |

An OCSP answer (RFC 6960) is signed by the certificate's issuer or by a responder
the issuer has delegated. NVIDIA delegates one for each level of the chain and
embeds its certificate in the answer. `ocsp` finds the answer for the certificate
asked about, checks the responder's certificate under the issuer and the answer's
signature under the responder. The Go team maintains it beside `crypto/x509`; one
written here would walk the same ASN.1 with fewer readers.

`cryptobyte` is the reader `crypto/x509` parses certificates with. The standard
library's own copy cannot be imported by other modules.

## What it is not used for

OCSP requests are encoded in the product, because `CreateRequest` writes no nonce.
TLS, SSH and the module's other packages are not used.
