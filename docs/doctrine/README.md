# Doctrine

| Page | What it holds |
| - | - |
| [terminology.md](terminology.md) | The canonical words, and the ones not to use. `scripts/terminology_check.sh` holds every page and comment to them. |
| [ci-security-policy.md](ci-security-policy.md) | What the gate checks before a change is merged, and what a new dependency has to pass. |

The rules themselves are tests: `test/doctrine/` reads the tree and fails where
one is broken ([ADR 0004](../adr/0004-doctrine-invariants-as-tests.md)). A new
rule, or a change of one, is a decision record in [`docs/adr/`](../adr/README.md)
and its test.

## Two papers that comments name

Comments in the code and four decision records name
`bootstrap-contracts.md` and `open-decisions-resolved.md`. They were the
working papers of the first stages and are not in this repository. What
they decided stands here:

| Named in a comment | The rule | Where it stands |
| - | - | - |
| `bootstrap-contracts.md` §2 | What the receiving side signs: each disclosure it took, and its own decision | `internal/contracts/received_disclosure`, `internal/contracts/reconstitution_decision` |
| §3 | The two manifests agree on the session, the policy and the order of disclosures | `CheckAgreement` in `internal/bootstrap` |
| §4 | The releasing and the receiving side sign with keys of their own | `internal/bootstrap` |
| §5, and R-13 | A contract names its schema first, refuses a field it does not know, and is signed over its canonical bytes | [terminology.md](terminology.md) §3; `TestInvariant_09_ContractsFrozen` |
| §6, §8 | The bytes on the wire, each unsealed component and the root of the whole are checked one by one, each refusal under a code of its own | `internal/reassembly`; `internal/integration` |
| §9 | The receiving side validates what it assembled by checks of its own | `internal/recvvalidator` |
| §15, R-10, R-11 | The interfaces of the TEE and of the worker's reconstruction do not change by themselves; a nonce has sixteen bytes at least | [ADR 0001](../adr/0001-frozen-producer-verifier-sealer-interface.md); `TestFrozen_InterfaceSurface`, `TestFrozen_ReconstructorInterface` |
| R-5 | The audit log and the job store are kept in bbolt | [`docs/dependencies/bbolt.md`](../dependencies/bbolt.md) |
| R-7 | A session keeps the policy it was opened under: once that has changed, nothing more is disclosed in it | `internal/vault/disclosure` |
| R-14 | What the gate checks | [ci-security-policy.md](ci-security-policy.md) |
| R-15 | A failed attestation ends the session, and a failed validation the job | `internal/vault/incident` |
