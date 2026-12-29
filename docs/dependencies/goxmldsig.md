# github.com/russellhaering/goxmldsig

| | |
|---|---|
| License | Apache-2.0 |
| Used in | `internal/shared/tee/nvidia_rim.go` only, to verify; it never makes a signature |
| Brings with it | `github.com/beevik/etree`, `github.com/jonboulle/clockwork`; testify in its own tests |
| Version | the one in `go.mod`; upgrades as for [bbolt](bbolt.md#upgrades) |

## What it is for

NVIDIA publishes the reference measurements of a GPU's driver and VBIOS as signed
SWID tags: an enveloped XML signature (W3C XMLDSig) over Canonical XML 1.1, with
ECDSA-SHA384, under a chain to the NVIDIA CoRIM signing Root CA. The signature is
what makes a manifest NVIDIA's word and not the RIM service's. The verifier's own
evaluation of a GPU's report (`gpu_policy.evaluation: "own"`,
[ADR 0021](../adr/0021-the-verifiers-own-evaluation-of-the-gpu.md)) stands on it.

The signed bytes are the canonical form of the document without its signature. The
standard library has no XML canonicalizer. goxmldsig implements Canonical XML 1.0,
1.1 and Exclusive 1.0, and XMLDSig validation for RSA and ECDSA, ECDSA-SHA384
among them. Go's SAML libraries, gosaml2 among them, are built on it, so its
canonicalizer meets the documents of many signers.

## What it is trusted for

It is trusted to canonicalize the document and to verify an ECDSA signature over
the canonical bytes. It does not decide which certificate is trusted: the store it
is given holds the manifest's signing certificate alone, which the verifier has
chained to the pinned root (`VerifyRIMCertChain`). A manifest whose signature does
not verify is refused, and with it the evaluation of the GPU.

## Alternatives

| Alternative | Why not |
|---|---|
| A canonicalizer of our own | right only if complete, and that is a whole specification for one format. A partial one fails as soon as NVIDIA's tools change a namespace declaration; a wrong one verifies the wrong bytes |
| `encoding/xml`, written out again | not Canonical XML: it verifies nothing NVIDIA signed |
| libxml2 or xmlsec, lestrrat-go/libxml2 | C through cgo in the verifier's process, against the builds with `CGO_ENABLED=0` |

## What comes with it

- `github.com/beevik/etree`: the tree goxmldsig canonicalizes. It has a page of
  [its own](etree.md), because the verifier imports it too.
- `github.com/jonboulle/clockwork`: a clock, for goxmldsig's check of a
  certificate's validity. The verifier makes that check itself
  (`VerifyRIMCertChain`) and does not rely on this one. No dependencies.
- `github.com/stretchr/testify`: goxmldsig's tests only.
