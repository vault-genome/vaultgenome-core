# Mutation testing

Coverage says which lines the tests run. It does not say whether a test would
notice if one of them were wrong. A mutation run asks that. It changes the code
in one small place: a `<` becomes a `<=`, a constant the next one, a `return` is
taken out. Then it runs the package's own tests, and goes on to the next place.
When a test fails, the change was noticed.

| | |
|---|---|
| Tool | [go-mutesting](https://github.com/avito-tech/go-mutesting), a fork of zimmski's, in the version `.github/workflows/mutation.yml` installs |
| When | Sundays at 03:00 UTC and on demand, a job for each row of the table below. It takes hours and blocks no pull request |
| Here | `make mutation` |

## What is asked about, and what has to be noticed

| Package or file | At least | What rests on it |
|---|---|---|
| `internal/shared/crypto` | 90 % | signatures, sealing, derived keys, the one form in which a record is signed |
| `internal/audit/chain` | 97 % | the audit log: its links, its segments, what it refuses to extend |
| `internal/vault/keys` | 89 % | the keys in memory: what each may be used for, and that they are wiped |
| `internal/vault/revocation` | 99 % | the operator's stop: who signs it, and which list is in force |
| `internal/shared/tee/amd_roots.go` | 93 % | whose certificates may vouch for an AMD chip |
| `internal/shared/tee/gcp_sev_snp_verify.go` | 93 % | an AMD report: how it is read, its signature and its chain |
| `internal/shared/tee/sev_snp_policy.go` | 98 % | what an AMD chip has to say of itself to be taken |
| `internal/shared/tee/pinned.go` | 100 % | the machines that an operator names, and no other |

The rows and their floors stand in
[`scripts/mutation_floors.txt`](../../scripts/mutation_floors.txt). A run fails
where the tests notice a smaller share than the floor. It also fails where they
were asked nothing: because they fail before anything is changed, because they
take so long that every change would count as noticed, or because the tool did
not run. `test/doctrine/mutation_run_test.go` holds the run to this.

A floor goes up with what the tests notice. It goes down only where each change
that is left has been gone through and makes no difference, and the commit says
so.

Of `internal/shared/tee` the run asks about the four files that every verdict on
an AMD chip goes through. The package's tests take seconds for each change; all of
it would take a night.

## What is left, and why

Every change that no test notices is gone through by hand. Where nothing held the
line, it gets a test. What remains changes nothing that a test could see in a
build like the run's:

- no change at all: a branch that was empty is emptied;
- what cannot come here, because it was refused before or is a part of the
  program: a root certificate of AMD's that does not parse, an error in encoding a
  record of plain fields;
- a value that comes to the same: `1 >> 0` for `1 << 0`, a bound at which both
  ways give one number;
- one half of a condition whose other half says the same, or a step that what
  follows makes in any case;
- an error handed on without a wrapping that had the same words;
- a number beside an error, or one that only tells a name from another;
- the size a buffer begins with, or a place more in an array than anybody reads;
- a byte more than is read, of a part of a report that goes into a field of a set
  length;
- a search that goes on after it has found;
- the wiping of a copy of a key that no caller ever holds;
- what only a build on the certified cryptographic module does. The gate runs the
  tests in a build of that kind for every request.

## Run it

```bash
make mutation                                    # all of them
make mutation-quick PKG=internal/audit/chain     # one
```

The changes are made in the files of the tree and taken back one by one. Commit
first: where a run is broken off, `git status` shows the change left behind.

`dist/mutation.txt` has a line for each package, and `dist/mutation.out` all that
the tool said. There, `PASS` stands for a change that was noticed and `FAIL` for
one that was not, with the change above it:

```
--- Original
+++ New
@@ -193,5 +193,5 @@
-	if idx < 0 || idx >= len(c.events) {
+	if idx < 0 || idx > len(c.events) {
FAIL "/tmp/go-mutesting-…/internal/audit/chain/chain.go.12" with checksum …
```
