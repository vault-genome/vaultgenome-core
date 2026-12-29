# ADR 0004 — Doctrinal invariants enforced by Go tests

**Status:** Accepted, 2026-01-08.

## Context

The protection rests on a few rules about the whole module: which package may
make an authority's decision, what must come before a release, where the
plaintext of a genome may be written. No test of a single package sees such a
rule broken, and a document does not hold the code to it.

## Decision

1. **Each rule is a Go test** in [`test/doctrine/`](../../test/doctrine/), named
   `TestInvariant_NN_…`. Most of them parse the source (`go/ast`, `go/parser`)
   or read the import graph, the state machine's table or a workflow file.
2. **A broken rule blocks the merge.** The tests run with `go test ./...`, with
   `make test-doctrine`, and as sub-check 15 of the merge gate. The message
   names the file, the line and the rule.
3. **A rule changes with its test.** A new rule, or a change of one, is a
   decision record in this folder and its test. An allowance, such as one more
   package that may write a file, is an entry in the test with its reason beside
   it, where a reviewer sees it.

The eleven invariants:

| | What holds | Tests, after `TestInvariant_` |
| --- | --- | --- |
| 1 | Only packages of `internal/vault` make an authority's decision, and no other package of `internal/` imports one that does | `01_VaultIsAuthority` |
| 2 | Trust is a gate. A denied attestation leads to no session and to nothing after it, and a session opens only on an allowed one | `02_TrustIsGateNotLog` |
| 3 | No component of a genome is disclosed outside a session, and each contract of the release flow carries the session's id | `03_SessionsMandatory` |
| 4 | Disclosure is staged: one message names one component, with its place in the sequence | `04_DisclosureIsStaged` |
| 5 | A release is decided after validation, or on a denial of trust, which releases nothing. The decision names the validation's result | `05_ValidationPrecedesRelease` |
| 6 | The operational checks veto: when they fail the verdict is fail, whatever the other dimensions say | `06_OperationalVetoes`, `06c_AggregatorMatchesReference` |
| 7 | No plaintext of a genome leaves by another way. Files are written only where the test lists it, each with a reason; the package that discloses imports no file, network or log package; only `acpctl` and `acp-bootstrap` link the code that writes an opened genome | `07_NoRawExport`, `07_SafetarOnlyServesRestore`, `07_DurableServesThePrograms`, `07_ProductCodeImportsNoTestPackage`, `07b_DisclosurePackageImports`, `07c_AuthorityLinksNoMaterialisation` |
| 8 | The audit log is a part of the decision. A release names its audit event, and each stage of the flow has an event of its own kind | `08_AuditFirstClass` |
| 9 | A contract begins with its schema version and is defined once. One that is signed names its signature suite | `09_ContractsFrozen`, `09b_SignedContractsCarryAlg` |
| 10 | The words are the canonical ones: the check of the deprecated terms is there, and works | `10_TerminologyEnforced` |
| 11 | The release workflow signs every binary, with an SBOM and SLSA provenance. A step that fails stops it, and no file, application or list of packages is left out | `11_SupplyChainAttested`, `11b_EveryCrossBuildIsNamed`, `11c_AReleaseStopsInsideAPipe`, `11d_NoApplicationIsLeftOut`, `11e_EveryListOfPackagesIsScanned` |

The frozen interfaces of ADR 0001
([frozen Producer/Verifier/Sealer interface](0001-frozen-producer-verifier-sealer-interface.md))
have a test beside them, `TestFrozen_InterfaceSurface`.

## Consequences

- The tests are the text of the rules and their check in one.
- The checks on calls are syntactic. They see a call by the package's own name
  and not a renamed import, a dot import or a function kept in a variable; those
  are the reviewer's.

## Alternatives

- **Prose alone.** Nothing notices when the code departs from it.
- **A linter or a `go vet` pass.** One more tool to build and to debug; everyone
  here can debug a Go test.
- **A panic at run time.** Too late: a rule about the code is to be held before
  the code ships.
- **Open Policy Agent.** A dependency and a second language for what Go's own
  parser gives.
