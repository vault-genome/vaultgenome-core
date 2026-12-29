<!--
  Fill in every section: the reviewer reads the description against the diff
  (CONTRIBUTING.md, "Code Review").
-->

## Summary

<!-- One paragraph: what this pull request changes, and why. -->

Fixes # / Refs #

## Type of change

<!-- Check all that apply. -->

- [ ] Bug fix (non-breaking change that fixes an issue)
- [ ] New feature (non-breaking change that adds functionality)
- [ ] Breaking change (fix or feature that changes existing behavior)
- [ ] Documentation only
- [ ] CI / tooling only
- [ ] ADR amendment (paired with `docs/adr/NNNN-…md` change in this PR)

## Architectural context

<!--
  Cite the ADR, the doctrine section or the threat-model entry this rests on.
  A pull request that introduces or amends an architectural invariant carries
  the ADR change with it.
-->

- ADR(s) referenced:
- Doctrinal invariants potentially impacted:
- Threat-model entries potentially impacted:

## Test plan

<!--
  How you validated the change. A change of behavior needs tests; a change to a
  hot path needs bench numbers.
-->

- [ ] `make vault-gate` passes locally
- [ ] `make test-doctrine` passes
- [ ] `make verify-reproducible` passes (for changes to build-affecting code)
- [ ] New unit tests added for new behavior
- [ ] New integration / property / fuzz tests added where applicable
- [ ] Bench numbers attached (for changes to hot paths)

## Compatibility

<!-- Check all that apply. -->

- [ ] No public API surface change
- [ ] Public API surface change documented in the PR description AND in the affected `doc.go`
- [ ] Wire-format / contract change documented in the PR description AND in the affected `internal/contracts/*` package
- [ ] The copyright line of `NOTICE` and the SPDX identifier on every new Go, Python or shell file (`AGPL-3.0-or-later`; `Apache-2.0` under `pkg/teeconformance`, `tools/corpus-harness` and `test/corpus/sev-snp`)
- [ ] No new dependencies, OR new dependency justified at `docs/dependencies/<name>.md` AND added to `scripts/dep_allowlist.txt`

## Deployment notes

<!-- What an operator has to do to roll this out: configuration, migration, order of upgrade. -->

- [ ] No deployment-side action required
- [ ] Operator config change required (documented above)
- [ ] Migration required (documented above)
- [ ] Backwards-incompatible (documented above + ADR amendment)

## Pre-merge checklist

- [ ] Branch follows naming convention (`feat/…`, `fix/…`, `docs/…`, `ci/…`, `chore/…`)
- [ ] The title says what the change does
- [ ] Conventional Commits format on every commit
- [ ] All commits cryptographically signed
- [ ] Every commit carries a `Signed-off-by` trailer with the author's email (DCO; `make dco`)
- [ ] Security-sensitive change? Reviewed against `SECURITY.md` scope
