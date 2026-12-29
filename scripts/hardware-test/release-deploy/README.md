# release-deploy: a signed release, verified and running on SEV-SNP

This kit does what an operator does with a release of Vault Genome. It downloads
the assets, verifies every one, builds them again from the tag and compares, and
then deploys the released programs on a fresh AMD SEV-SNP machine at Google Cloud.
Its record is what a first deployment can be compared with
([First deployment](../../../docs/operator/09_first_deployment.md)). Claims
[C9](../../../VERIFIABLE-CLAIMS.md#c9) and [C27](../../../VERIFIABLE-CLAIMS.md#c27)
stand on it. The same from the release's container images is
[`release-deploy-images`](../release-deploy-images/README.md).

## What it needs

- `gcloud`, signed in to a Google Cloud project with room for one `n2d-standard-4`
  Confidential VM (AMD Milan)
- `gh`, signed in; `cosign`, `slsa-verifier`, `git`, `make`, Go, and Python 3.12 as
  `python3`
- GNU tar and GNU gzip. On macOS they are `gtar` and `gzip` from Homebrew: Apple's
  gzip packs the same tar into a different file, and the kit stops if it finds no
  other.
- about fifteen minutes

## Run it

```bash
./scripts/hardware-test/release-deploy/run.sh <gcp-project> <tag> [zone]
```

`<tag>` is the release, such as `v0.16.0`. The zone is `us-central1-c` unless given.

## What it does

1. Downloads every asset of the release and verifies the signed list of checksums
   first. The artifacts are the ones the list names, and each must match it.
2. Verifies each artifact and each SBOM: the cosign signature against the identity
   of the release workflow, and the same again from its Sigstore bundle with the
   trust root as a file. On macOS `cosign` has no network in that second check, as
   at an air-gapped site. Each artifact's SLSA provenance must name this repository
   and the tag, and the tag must be signed by a key in
   [`.github/allowed_signers`](../../../.github/allowed_signers).
3. Builds the release again from the tag: the binaries and their `-fips` variants,
   the tools for the other platforms, the worker package, the Python distribution.
   Every SHA-256 must be the released file's. The console's applications carry the
   time they were made and are not rebuilt; the program in a Debian package must be
   the released one.
4. Uploads release assets only: `sagvd`, `acp-compute`, `acpctl`, `acp-keygen` and
   the worker package. The guest gets AMD's certificates with the released
   `acpctl`, which checks them against the roots it carries.
5. Boots the VM and runs the guest script of
   [`gcp-sev-snp/returnpath-e2e`](../gcp-sev-snp/returnpath-e2e/README.md) on it.
   Both daemons attest with the chip and seal their key files to it. A thief with
   the sealed files and a worker that is not pinned are refused. The pinned worker
   restores a model, `sagvd` judges its answers, and the audit log is verified.
6. Deletes the VM and the bucket, after a failure too.

The run stops when a signature, a provenance or a rebuilt file does not hold.
[Supply chain](../../../docs/security/supply_chain.md) says what a release carries
and how to check one file by hand.

## Evidence files

| In `evidence/<UTC time>/` | |
| --- | --- |
| `verify/assets.sha256`, `verify/checksums.txt` | every file downloaded, and the signed list held to them |
| `verify/cosign.txt`, `verify/cosign-bundle-nonet.txt` | a line `Verified OK` for each signature and each bundle |
| `verify/slsa.txt`, `verify/tag.txt` | the provenances and the tag's signature |
| `verify/rebuild.txt` | each rebuilt file beside the released one |
| `verify/uploaded.sha256`, `verify/tools.txt` | what went to the VM, and the versions of the tools |
| `serial-console.txt`, `results/` | the guest's output and its record |

The runner ends with a line that begins with
`PASS: the Return Path from the release`, or with `FAIL:` and what the guest's
record does not say. It has checked the release by then. To pass,
`results/steps.txt` must say `rogue with the sealed files exit=1 sealed to` (the
thief), `rogue refused` (the worker that is not pinned), `gate_level=EXACT` and
`audit verify exit=0`.

The folder appears when the record is complete. What a run that stopped had
gathered is kept in `~/.cache/vaultgenome/release-deploy`, or in the folder
`VG_E2E_RAW_DIR` names. Keys, tokens and configurations stay on the VM and end with
it. The runs on record are in
[`runs/release-deploy`](https://github.com/vault-genome/evidence/tree/main/runs/release-deploy).
