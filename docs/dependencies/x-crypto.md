# Dependency Justification — golang.org/x/crypto

**Version:** the one pinned in `go.mod` (Dependabot keeps it current, grouped weekly, through the same gate as any change; the justification here does not depend on the patch level — a major version is a new review)
**License:** BSD-3-Clause (the Go project)
**Transitive depth:** 2 (x/crypto → x/net, x/sys, x/term, x/text — all Go
project modules; none of them is linked into a binary by the packages used,
`ocsp`, `cryptobyte` and `cryptobyte/asn1`, which import the standard library
and each other only)
**Usage scope:** three packages, in `internal/shared/tee` only:

- `ocsp` (`nvidia_ocsp.go`, `cache_status.go`) — the OCSP revocation check
  of a confidential GPU's attestation certificate chain against NVIDIA's
  responder (ADR 0021, amended): parsing and verifying the responder's
  answers (`ocsp.ParseResponseForCert`), and, in tests, making answers for
  a synthetic chain (`ocsp.CreateResponse`). The request is encoded
  in-house, because x/crypto's `CreateRequest` writes no nonce.
  `cache_status.go` reads the cached answers (`ocsp.ParseResponse`) to say
  until when they hold.
- `cryptobyte` and `cryptobyte/asn1` (`gce_vtpm.go`) — reading the extension
  in which Google's certificate of a Compute Engine vTPM's attestation key
  names the instance it was issued to: its zone, project, name and security
  properties (ADR 0037).

## Advisories against the module

None on the version pinned. GO-2026-5932 (`golang.org/x/crypto/openpgp` is
unmaintained) stood against every version up to v0.58.0, and the vault-gate's
osv-scanner step ignored it by id, for a package this tree never imported.
Since v0.59.0 the package is a module of its own, and the exception went
with the update.

## Why this dependency

RFC 6960 answers are DER structures signed either by the certificate's
issuer or by a responder certificate the issuer delegated — NVIDIA uses
delegated responders, one per level of the chain, embedded in each
answer. Parsing the response, locating the single response for the
certificate asked about, checking the responder certificate's signature
under the issuer and the answer's signature under the responder is the
whole of what the `ocsp` package does, in about a thousand lines that
the Go team maintains beside `crypto/x509`. Writing the same in-house is
possible; it would be the same ASN.1 walked with less review. The package
is pure Go and imports only the standard library. `cryptobyte` is the reader
`crypto/x509` itself parses certificates with, from the standard library's
own copy, which other modules cannot import.

## What it is not used for

Making OCSP requests in production (encoded here, with a nonce), TLS,
SSH, or any of the module's other packages. The dependency-depth check
(`scripts/check_dep_depth.sh`) and govulncheck cover the module graph;
`go mod graph` shows no non-Go-project module behind it.

## Review

Sign-off: both founders on the PR that adds it (policy §3.3).
