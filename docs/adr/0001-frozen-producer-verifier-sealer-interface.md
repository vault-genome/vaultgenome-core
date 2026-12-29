# ADR 0001 — Frozen Producer/Verifier/Sealer interface

**Status:** Accepted, 2026-01-21. Amended by ADR 0007
([a measurement has the length its TEE gives it](0007-measurement-variable-length.md)).

## Context

The same Go code runs on trusted execution environments (TEEs) of several
vendors and clouds, and on a simulated one in tests. The code that decides on
trust, releases keys, seals and restores has to work on each of them without a
change, and another TEE has to be an addition. That takes a boundary that does
not move.

## Decision

Three Go interfaces in
[`internal/shared/tee/tee.go`](../../internal/shared/tee/tee.go) are frozen:

```go
type Producer interface {
    Quote(nonce Nonce) (Evidence, error)
    Measurement() Measurement
}

type Verifier interface {
    Verify(evidence Evidence, nonce Nonce) (Measurement, error)
}

type Sealer interface {
    Seal(plaintext, aad []byte) (sealed []byte, err error)
    Unseal(sealed, aad []byte) (plaintext []byte, err error)
}
```

Frozen means:

- No name, parameter or result of a method changes, and no method is added,
  without an amendment of this decision. Each would break every adapter.
- Evidence is opaque bytes to everything but the adapter that made it and the
  verifier of its family.
- A nonce has at least 16 bytes of fresh randomness (`NonceMinBytes`; RFC 9334
  §10.1). Producer and verifier both refuse a shorter one.
- A measurement has the length of the hardware's own digest (ADR 0007).
- A contract suite, `RunProducerVerifierContract` and `RunSealerContract`, is
  the definition of how an implementation behaves.
- `TestFrozen_InterfaceSurface` holds the exported names of `tee.go`, and the
  methods of the three interfaces, to a fixed list.

What some hardware can do beyond this stands beside the interfaces, not in them:

- A verifier that can say more than the measurement (the chip, its firmware, the
  GPUs) also implements `tee.DetailedVerifier`. The detail goes on the audit
  record that admits the peer or releases a key to it (ADR 0021,
  [the verifier's own evaluation of the GPU's report](0021-the-verifiers-own-evaluation-of-the-gpu.md)).
- A public key is bound to a quote through the nonce: the challenge commits to
  the key (ADR 0009,
  [X25519 for a key sent across clouds](0009-x25519-kem-cross-cloud-key-delivery.md)).
- An adapter that holds a device has a `Close` method of its own, reached by a
  type assertion.

How a daemon picks its adapter is ADR 0002
([multi-TEE adapter dispatch by provider](0002-multi-tee-adapter-dispatch.md)).

## Consequences

- Other hardware is another value of `tee.provider` in the configuration. The
  code that calls the three interfaces stays as it is.
- Anyone can hold an adapter to the contract with
  [`pkg/teeconformance`](../../pkg/teeconformance/), the public copy of the
  suite: twelve sub-tests. In this repository the suite runs against the
  simulated TEE and that package's reference backend. The hardware adapters have
  tests of their own, over fakes of the hardware and genuine evidence (ADR 0005,
  [mock-based integration testing](0005-mock-based-integration-testing.md)).
- The freeze test compares names. A changed type of a parameter is the
  compiler's to catch, at the adapters and their callers.

## Alternatives

- **One interface with a single `Operate` method.** The compiler could not tell
  a producer from a verifier or a sealer.
- **A Go module for each TEE.** The operator would choose the hardware at build
  time. One binary serves all of it.
- **A struct of function pointers.** Go's interfaces say the same, with simpler
  test doubles.
