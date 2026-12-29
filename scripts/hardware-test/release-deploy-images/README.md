# release-deploy-images: the release's container images, verified and running on SEV-SNP

A deployment that starts from the registry: the images of a release are verified
by digest and loaded onto a fresh AMD SEV-SNP machine at Google Cloud. `sagvd` and
`acp-compute` attest with the chip from inside their containers. Nothing the guest
runs is built from this tree. Claim [C27](../../../VERIFIABLE-CLAIMS.md#c27) stands
on this kit and on [`release-deploy`](../release-deploy/README.md), which does the
same with the binaries.

## What it needs

- `gcloud`, signed in to a Google Cloud project with room for one `n2d-standard-4`
  Confidential VM (AMD Milan)
- `gh`, signed in; `cosign`, `slsa-verifier`, `git`, `curl`, `python3`, and Go, which
  runs `crane`
- about fifteen minutes

## Run it

```bash
scripts/hardware-test/release-deploy-images/run.sh <gcp-project> <tag> [zone]
```

`<tag>` is the release, such as `v0.16.0`. The zone is `us-central1-c` unless given.

## What it does

1. Downloads the release's list of images, `images-<tag>.txt`, and the assets it
   will compare or use, and verifies each from its Sigstore bundle.
2. Reads each image's manifest from the registry without an account, as you would.
3. Verifies each image by its digest: the signature, the SBOM attested to it, its
   SLSA provenance. The program inside must be byte for byte the release's asset of
   that name; in a `-fips` image it is the `-fips` asset, at the same path.
4. Puts the two default images into a private bucket as files, with the released
   `acpctl`, `acp-keygen` and worker package.
5. Boots the VM ([`cvm-returnpath-images.sh`](cvm-returnpath-images.sh)). Docker
   loads the images from those files and pulls nothing. The steps are those of
   [`gcp-sev-snp/returnpath-e2e`](../gcp-sev-snp/returnpath-e2e/README.md), with
   every daemon in a container: the key files are sealed to the chip, a thief with
   the sealed files and a worker that is not pinned are refused, a freshly trained
   model is restored by the worker image's own door, and the audit log is verified.
6. Compares the guest's record with the runner's: the files are the ones uploaded,
   and each loaded image has the layers its signed configuration names.
7. Deletes the VM and the bucket, after a failure too.

## What to know

- To reach the chip, a container needs the whole `configfs` bound read-write, the
  devices `/dev/sev-guest` and `/dev/tpmrm0`, Docker's default AppArmor profile set
  aside, and root inside. [`deploy/compose`](../../../deploy/compose/README.md) has
  the commands.
- The images serve `gcp-sev-snp`. Families that seal to a vTPM call `tpm2-tools`,
  which the images do not carry.
- `docker load` gives an image a new id on the guest. Its layers are what ties it to
  the signed image.
- A package pushed to the registry for the first time is private. The kit then stops
  at step 2 and prints where an owner makes it public.

## Evidence files

`evidence/<UTC time>/` holds the guest's record: `steps.txt`, the daemons' logs and
identities, `job.json`, `audit-verify.json`, `docker-images.txt` and the layers of
each loaded image. Its `verify/` holds the runner's: `images-<tag>.txt`,
`public-read.txt`, the checks of each image, `binaries-inside.txt` and
`guest-inputs.sha256`.

The kit prints a line that begins with
`PASS: the Return Path from the release images on SEV-SNP`, or with `FAIL:` or
`ERROR:` and what is wrong or where to read it. To pass, the comparison of step 6
must hold, the gate must be EXACT, the thief and the worker that is not pinned
refused, and the log verified. What a run that stopped had gathered is kept in
`$HOME/.cache/vaultgenome/release-deploy-images`, or in the folder `VG_E2E_RAW_DIR`
names. The runs on record are in
[`runs/release-deploy-images`](https://github.com/vault-genome/evidence/tree/main/runs/release-deploy-images).
