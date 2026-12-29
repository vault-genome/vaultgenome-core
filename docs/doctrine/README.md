# Doctrine

The rules the code and its pages are written under.

| Page | What it holds |
| - | - |
| [Terminology](terminology.md) | The words to use, and the names not to use. `scripts/terminology_check.sh` keeps the names out of the tree. |
| [CI and supply-chain security policy](ci-security-policy.md) | What the gate checks before a change is merged, and what a new dependency has to pass. |

The rules about the code are tests. `test/doctrine/` reads the tree and fails
where one is broken; [ADR 0004](../adr/0004-doctrine-invariants-as-tests.md)
lists the eleven invariants with the tests that hold them. A new rule, or a
change of one, is a decision record in [`docs/adr/`](../adr/README.md) and its
test.

## Rules cited by number

Comments in the code cite these rules by their number.

| Rule | What it says | Where it stands |
| - | - | - |
| R-5 | The audit log and the jobs on disk are kept in bbolt | [bbolt](../dependencies/bbolt.md) |
| R-7 | A session keeps the policy it was opened under. When another policy is in force, nothing more is disclosed in that session | `internal/vault/disclosure` |
| R-10 | The interfaces of the TEE do not change by themselves, and a nonce has at least sixteen bytes. What is disclosed is sealed with AES-256-GCM under a nonce of twelve bytes | [ADR 0001](../adr/0001-frozen-producer-verifier-sealer-interface.md), `TestFrozen_InterfaceSurface`; `internal/shared/crypto` |
| R-11 | The interface of the worker's reconstruction does not change by itself | `TestFrozen_ReconstructorInterface` |
| R-13 | A contract names its schema first, refuses a field it does not know, and is signed over its canonical bytes | `internal/contracts`, `TestInvariant_09_ContractsFrozen` |
| R-14 | What the gate checks | [CI and supply-chain security policy](ci-security-policy.md) |
| R-15 | A failed attestation opens no session. A failed validation ends the job as an incident: the log says that it was detected, that the session was invalidated and that the job ended | `internal/vault/orchestration`, `internal/vault/incident` |
