# Mutation testing

| Last updated | 2026-12-27 |
|--------------|------------|
| Tool         | [go-mutesting](https://github.com/avito-tech/go-mutesting), a fork of zimmski's |
| Runs         | Sundays at 03:00 UTC and on demand, `.github/workflows/mutation.yml`, a job for each row of the table below; here, `make mutation` |
| Packages     | [`scripts/mutation_floors.txt`](../../scripts/mutation_floors.txt) |

## What it asks

Coverage says which lines the tests run. It does not say whether a test
would notice if one of those lines were wrong. A mutation run asks that. It
changes the code in one small place: a `<` becomes a `<=`, a constant the
next one, a `return` is taken out. Then it runs the package's own tests, and
does the same with the next place.

Where a test fails, the change was noticed. Where every test passes, either
nothing holds that line, or the change makes no difference that a test could
see. Each such place is gone through by hand: the first kind gets a test.

## What is asked about, and what has to be noticed

| Package or file | At least | On 2026-12-27 | What rests on it |
|-----------------|----------|---------------|------------------|
| `internal/shared/crypto` | 90 % | 331 of 365 | signatures, sealing, derived keys, the one form in which a record is signed |
| `internal/audit/chain` | 97 % | 97 of 100 | the audit log: its links, its segments, what it refuses to extend |
| `internal/vault/keys` | 89 % | 177 of 197 | the keys in memory: what each may be used for, and that they are wiped |
| `internal/vault/revocation` | 99 % | 214 of 216 | the operator's stop: who signs it, and which list is in force |
| `internal/recvvalidator` | 95 % | 111 of 116 | what the receiving side takes for a whole model |
| `internal/shared/tee/amd_roots.go` | 93 % | 89 of 95 | whose certificates may vouch for an AMD chip |
| `internal/shared/tee/gcp_sev_snp_verify.go` | 93 % | 163 of 175 | an AMD report: how it is read, its signature and its chain |
| `internal/shared/tee/sev_snp_policy.go` | 98 % | 463 of 470 | what an AMD chip has to say of itself to be taken |
| `internal/shared/tee/pinned.go` | 100 % | 68 of 68 | the machines that an operator names, and no other |

What notices less than its floor fails the run. A floor goes up with what the
tests notice. It goes down only where each change that is left has been gone
through and makes no difference, and the commit says so: code written anew may
leave more of these behind.

The run is weekly because of the time it takes, and it blocks no request. The
tests of `internal/shared/tee` take seconds for each change, and all of the
package would take a night: these four files are what every verdict on an AMD
chip goes through.

A package whose tests were asked nothing fails the run too: because they
fail before anything is changed, because they take so long that every change
would count as noticed, or because the tool did not run. From September to
December 2026 the tool was given an argument that it refuses, nothing said
so, and each weekly run was green within a minute, over nothing.
`test/doctrine/mutation_run_test.go` holds the run to this.

## What is left, and why

The first run that asked anything was on 2026-12-27. Every change that no
test noticed was gone through, and where nothing held a line it has a test
now. What the table above still counts as not noticed changes nothing that a
test could see in a build like the run's. It is of these kinds:

- no change at all: a branch that was empty is emptied;
- what cannot come here, because it was refused before or is a part of the
  program: an error in encoding a key that was already measured, or a record
  of plain fields; a root certificate of AMD's that does not parse; a chain of
  certificates that is one byte long;
- a value that comes to the same: no source of random numbers for the
  standard library's own, a precision of −2 for one of −1, `1 >> 0` for
  `1 << 0`, a bound at which both ways give the same number;
- one half of a condition whose other half says the same, and a step that
  what follows makes in any case;
- an error handed on without a wrapping that had the same words;
- a number that goes along with an error, which nobody reads, or that tells
  one name from another and is written nowhere;
- the size that a buffer begins with, and a place more in an array than
  anybody reads;
- a byte more than is read, of a part of a report that goes into an array or
  a number of a set length;
- a search that goes on after it has found;
- the wiping of a copy of a key that no caller ever holds;
- what only a build on the certified cryptographic module does. The tests
  hold that in a build of that kind, which the gate makes for every request.

## Running it here

```bash
make mutation                                    # all of them
make mutation-quick PKG=internal/audit/chain     # one
```

The changes are made in the files of the tree and taken back one by one.
Commit first: where a run is broken off, `git status` shows the change that
was left behind.

`dist/mutation.txt` has a line for each package, and `dist/mutation.out` all
that the tool said. There, `PASS` stands for a change that was noticed and
`FAIL` for one that was not, with the change above it:

```
--- Original
+++ New
@@ -193,5 +193,5 @@
-	if idx < 0 || idx >= len(c.events) {
+	if idx < 0 || idx > len(c.events) {
FAIL "/tmp/go-mutesting-…/internal/audit/chain/chain.go.12" with checksum …
```

## Beside the other tests

| Tests | What they find |
|-------|----------------|
| Unit and property tests | a function that does not do what it says |
| Fuzz targets (`make fuzz`) | an input that nobody thought of |
| The live suite (`make test-integration`) | parts that do not fit together |
| Breaks made by hand, in the review of a change | a mend that no test holds |
| Mutation testing | a line that no test holds |
