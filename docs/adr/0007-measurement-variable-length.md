# ADR 0007 — A measurement has the length its TEE gives it

**Status:** Accepted, 2026-09-13. Amends ADR 0001
([frozen Producer/Verifier/Sealer interface](0001-frozen-producer-verifier-sealer-interface.md)).

## Context

A measurement names the code a TEE runs. An operator pins it, and a key or a job
goes to that value and to nothing else. The families give it different lengths,
so a type of one fixed length would hold only a part of some.

| Measurement | Length | Hash |
| --- | --- | --- |
| AMD SEV-SNP `MEASUREMENT` | 48 bytes | SHA-384 |
| AWS Nitro PCR0 | 48 bytes | SHA-384 |
| Intel TDX, over MRTD and RTMR0 to RTMR3 (ADR 0018, [Intel TDX on the Return Path](0018-intel-tdx-on-the-return-path.md)) | 48 bytes | SHA-384 |
| The `simulated` TEE, for tests | 32 bytes | SHA-256 |

## Decision

1. `tee.Measurement` is a byte slice
   ([`internal/shared/tee/tee.go`](../../internal/shared/tee/tee.go)) that holds
   the whole value the TEE reports. No adapter shortens it.
2. `MeasurementFromBytes` takes 32, 48 or 64 bytes and refuses any other length.
3. `Measurement.Equal` compares two measurements byte for byte. A prefix is not
   a match.
4. A method that returns a measurement returns a copy, because a slice can be
   written to by whoever holds it.
5. `Producer`, `Verifier` and `Sealer` name the type `Measurement` and not its
   length, so their signatures are those of ADR 0001.

## Consequences

- An operator pins the whole value everywhere. The allow-list and the verifier
  registry take it in hexadecimal, 96 digits for SEV-SNP, TDX and Nitro. The
  file that `tee.peer.measurement_path` names holds the bytes themselves.
- A pin of another length is refused when it is read, and the error says how
  many bytes were given.
- Code compares measurements with `Equal`: Go does not compile `==` between
  slices.
