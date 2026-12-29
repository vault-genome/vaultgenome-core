# trial: a hardware kit, run on the release's own programs

A kit builds the product from the tree it stands in. This runner runs a kit from a
checkout of a signed release tag and shows that the programs the kit puts on its
machines are the release's own files, byte for byte. A kit that passes this way
speaks for what a customer downloads. The runner makes no claim of its own: each kit
is held to the criterion of its claim in the
[register](../../../VERIFIABLE-CLAIMS.md).

## What it needs

- the lane: a git worktree detached at the release's tag
- the SHA-256 list of the release's files: `verify/assets.sha256` in a record of the
  kit [`release-deploy`](../release-deploy/README.md), which verifies the signature
  of every file first
- Go, `git`, `make` and `shasum`
- the accounts, the quotas and the time of the kit itself

## Run it

```bash
git worktree add --detach ../lane v0.16.0
export VG_TRIAL_TAG=v0.16.0
export VG_TRIAL_ASSETS=<record of release-deploy>/verify/assets.sha256
scripts/hardware-test/trial/run.sh ../lane <row> <kit> [kit arguments...]
```

| Argument or variable | Default | What it sets |
| --- | --- | --- |
| `<row>` | none | your name for the run, such as `T1`; its record is named after it |
| `<kit>` | none | the kit's folder under `scripts/hardware-test` |
| `VG_TRIAL_TAG` | none | the release's tag |
| `VG_TRIAL_ASSETS` | none | the list of the release's files |
| `VG_TRIAL_CONSOLE` | `~/vg-trial-console` | the folder for the kit's console output, which can hold what a record leaves out |

The kit gets its own arguments and variables as you give them.

## What it does

1. Checks that the lane is the tag: its commit, its signature under
   `.github/allowed_signers`, and no tracked file changed.
2. Takes the release's link flags from the tag's `Makefile` and passes them to the
   kit's builds in `GOFLAGS`.
3. Builds `sagvd`, `acp-compute`, `acpctl`, `acp-bootstrap` and `acp-keygen`, and
   the `-fips` variant of each. All ten must equal the release's files, or nothing
   runs.
4. Runs the kit as the tag has it.
5. Compares the digests of the programs the kit uploaded, its `inputs.sha256`, with
   the release's list. Copies the kit's record into the tree you run from and
   compares the copy byte for byte.

The exit code is the kit's own, or 2 when the runner refuses to start it. When the
kit ends well but a program differs from the release's file, or a record did not copy
whole, the runner ends with 1: `release-bytes.txt` names the program. A kit that
writes no `inputs.sha256` has step 3 alone to show for its programs.

Kits that share nothing can run side by side within your quotas. Run a kit that
measures its host with no other kit on processors in the same cloud.

## Evidence files

| In `evidence/<UTC time>-<row>/` | |
| --- | --- |
| `run.txt` | the tag and its signature, the kit with its arguments and variables, start, end and exit code |
| `lane-build.txt` | the ten programs of step 3, each `EQUAL` or `DIFFER` |
| `release-bytes.txt` | each uploaded program: `EQUAL` with the release's file, or `DIFFER` |
| `versions.txt` | the versions the uploaded programs gave |

The kit's own record is in the kit's folder.

The record of
[v0.10.0](https://github.com/vault-genome/evidence/blob/main/releases/v0.10.0.md)
shows that release on every hardware kit the product had: each capability met the
criterion of its claim. The runner's files for it are in
[`runs/trial`](https://github.com/vault-genome/evidence/tree/main/runs/trial).
