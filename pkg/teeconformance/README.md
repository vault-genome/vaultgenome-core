# `pkg/teeconformance`

The public conformance suite for a TEE adapter: it holds a producer, a
verifier and a sealer of any kind to the contract Vault Genome's own are held
to, and a SEV-SNP verifier to a corpus of genuine reports.
[`doc.go`](doc.go) documents the package.

## A producer, a verifier, a sealer

```go
package myadapter_test

import (
    "testing"
    "github.com/vault-genome/vaultgenome-core/pkg/teeconformance"
)

func TestMyAdapter_Conformance(t *testing.T) {
    teeconformance.RunProducerVerifierContract(t, func(t teeconformance.Tester) (teeconformance.Producer, teeconformance.Verifier) {
        // build a fresh producer and verifier for each sub-test
        return producer, verifier
    })
    teeconformance.RunSealerContract(t, func(t teeconformance.Tester) (teeconformance.Sealer, func(t teeconformance.Tester) teeconformance.Sealer) {
        // build a fresh sealer, and a closure that returns a new sealer
        // with the same identity (sealing key)
        return sealer, rebuildSealer
    })
}
```

`go test ./...` runs twelve sub-tests.

| Producer and verifier | |
| - | - |
| RoundTrip | Verify returns the producer's measurement from its quote |
| NonceFloor_Producer | the producer refuses a nonce under 16 bytes |
| NonceFloor_Verifier | the verifier refuses a nonce under 16 bytes |
| Replay | Verify under another nonce than the one bound fails |
| Tamper | evidence with its last byte flipped fails |
| MeasurementStability | the measurement returned equals `Producer.Measurement()`, is 32, 48 or 64 bytes, carried whole, and not all zero |

| Sealer | |
| - | - |
| RoundTrip | Unseal returns what Seal took |
| WrongAAD | unsealing under other associated data fails |
| Tamper | ciphertext with a byte flipped does not unseal |
| DistinctNoncePerSeal | the same plaintext and associated data sealed twice give distinct ciphertexts |
| Truncation | ciphertext without its last byte does not unseal |
| CrossInstance | a sealer rebuilt with the same identity unseals what the first one sealed |

[`conformance_test.go`](conformance_test.go) runs the suite against a
reference backend of some hundred lines on `crypto/ed25519`, `crypto/aes` and
`crypto/cipher`: the suite's own test, and an example of an adapter.

## The SEV-SNP corpus

`RunSEVSNPCorpus` holds a SEV-SNP verifier to every genuine attestation report
on record ([`test/corpus/sev-snp`](../../test/corpus/sev-snp/)), to the fields
every verifier must read from each, and to two mutants of each, which must be
refused:

```go
func TestMyVerifier_Corpus(t *testing.T) {
    teeconformance.RunSEVSNPCorpus(t, "path/to/test/corpus/sev-snp", func(report, vcek, chain []byte) (teeconformance.SEVSNPReading, error) {
        // verify report under vcek and AMD's chain; return what you read
        return teeconformance.SEVSNPReading{Verified: true, Measurement: m, ChipID: c, ReportedTCB: tcb, Policy: p, PlatformInfo: pi, Version: v}, nil
    })
}
```

A field left zero or nil is not compared. A verifier in any other language
runs the same corpus through
[`tools/corpus-harness`](../../tools/corpus-harness/).

## Outside the suite

- Wire formats (CBOR offsets, the layout of `sgx_quote3_t`, the COSE_Sign1
  envelope): each adapter tests its own.
- Resistance to side channels, and speed.
- What a deployment pins (MRSIGNER, an ISVSVN floor, HOST_DATA): that is the
  verifier's configuration.

Passing means that an adapter behaves as the reference backend does under this
contract, and no more.

## Versioning

The suite follows the contract frozen as V1 in
[ADR 0001](../../docs/adr/0001-frozen-producer-verifier-sealer-interface.md)
and is stable across the module's versions. A V2 would stand beside it, at
`pkg/teeconformance/v2`.

## License

[Apache-2.0](LICENSE), so that anyone can run it in their own tests; the rest
of the module is AGPL-3.0-or-later, with a commercial license beside it
([ADR 0003](../../docs/adr/0003-agpl-commercial-dual-licensing.md)).
