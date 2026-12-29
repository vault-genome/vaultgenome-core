# gcp-sev-snp/keyrelease-e2e: a genome's key goes only to a machine that proves its chip

The shipping binaries run a whole release on one AMD SEV-SNP Confidential VM:
the chip attests, the authority checks the report up to AMD's root and only
then gives the key, the genome is restored, and the chip signs the receipt.
Three releases that must be refused follow. The kit has shown:

- the release, the restore and its confirmation under each of the three
  cryptographic profiles ([C40](../../../../VERIFIABLE-CLAIMS.md#c40));
- the same on the certified Go Cryptographic Module v1.0.0 with enforcement on
  ([C42](../../../../VERIFIABLE-CLAIMS.md#c42)), with the signature suite that
  the profile decides on every record
  ([C43](../../../../VERIFIABLE-CLAIMS.md#c43));
- the chip's firmware held to the floors of AMD's bulletins, what the chip said
  on the record, and a release refused under a floor one above the chip
  ([C46](../../../../VERIFIABLE-CLAIMS.md#c46)).

## What it needs

- A Google Cloud project with the Compute and Storage APIs on and room for one
  `n2d-standard-2` Confidential VM (AMD Milan, SEV-SNP), for about ten minutes.
- `gcloud`, signed in; Go, `git` and `python3`.

## Run it

```bash
scripts/hardware-test/gcp-sev-snp/keyrelease-e2e/run.sh <gcp-project> [zone] [profile]
```

| | |
| - | - |
| `zone` | `us-central1-b` unless given |
| `profile` | `general`, the default, `fips` or `cnsa`: `crypto.profile` of both sides ([ADR 0029](../../../../docs/adr/0029-kem-suites-and-the-cryptographic-profile.md)) |
| `VG_FIPS=1` | builds every binary on the certified module (`GOFIPS140=v1.0.0`) and runs every Go process on the guest under `GODEBUG=fips140=only`, in which a service that is not approved fails ([ADR 0030](../../../../docs/adr/0030-the-fips-140-3-build.md)). `general` is refused: its first suite is X25519 |
| `VG_SIGSUITE` | `ed25519`, `ecdsa-p384-sha384` or `ml-dsa-87`: `crypto.signature_suite`, within what the profile accepts ([ADR 0031](../../../../docs/adr/0031-the-signature-suite.md)). Unset: `ecdsa-p384-sha384` under `cnsa`, `ed25519` otherwise |

The binaries are built from a clean checkout of `HEAD` when no tracked file is
changed, otherwise from the working tree; their version says which.

## What it does

1. `acpctl genome seal` seals a genome, its key in a separate file: 16 MiB of
   random bytes in the shape of a LoRA adapter.
2. `acp-bootstrap` attests with the chip. For each handshake it makes a key
   under the KEM suite the two profiles meet on, and the report is bound to the
   suite, the key and the authority's nonce.
3. `sagvd crosscloud-restore` checks the report: its signature, the chain from
   the VCEK to ARK-Milan, the TCB against the floors, the platform's alias check
   and mitigation vector, a guest policy without debug or a migration agent,
   VMPL 0, the binding. It applies the allow-list and the operator's stop, and
   only then encapsulates the genome's key to the attested key.
4. `acp-bootstrap` restores the genome, whole or not at all, and the chip signs
   a receipt. `sagvd crosscloud-confirm` holds the receipt to the release and
   to the operator's bundle, and records the restore.
5. Three more releases are refused, each on the record: to a guest the
   allow-list does not name, under an operator's stop, and under a floor one
   above the chip's SNP firmware.
6. `acpctl audit verify` checks the log. The VM and the bucket are deleted,
   also when a step has failed.

## Evidence files

The kit writes to `evidence/<stamp>/`, which git leaves out. The runs kept are
in [`runs/gcp-sev-snp/keyrelease-e2e`](https://github.com/vault-genome/evidence/tree/main/runs/gcp-sev-snp/keyrelease-e2e).

| | |
| - | - |
| `steps.txt` | each step's exit code, the profile and suites of both sides, the chip's firmware and the floor it was held to |
| `release.json`, `confirm.json`, `receipt.json` | the release, its confirmation, the receipt under the chip's report |
| `attestation-verified.jsonl`, `key-release-denied.jsonl` | what the chip said, and the refusals, from the audit log |
| `audit-verify.json`, `versions.txt`, `build.txt` | the log verified; the binaries, and under `VG_FIPS=1` the module they were built on |

The kit prints a line that begins with `PASS: key release under`, or with
`FAIL:` and the file to read. No key, seed, token or configuration leaves the VM.
A receipt this kit brought back verifies offline in
[`hardware_test.go`](../../../../internal/genome/receipt/hardware_test.go), with
no machine and no call to AMD.

## What to know

- The guest's firmware differs between zones, and the launch measurement covers
  it: one image and kernel measure otherwise in `us-central1-b` than in
  `us-central1-c`. An allow-list names every measurement it is to trust.
- AMD's key service answers too many requests with HTTP 429. The verifier waits
  and asks again, and `vcek_cache_dir` keeps what it has fetched.
- Both programs share one guest here. A fine-tuned model released from one
  machine to another is measured by
  [`failover-tdx`](../../failover-tdx/README.md) and
  [`failover-cgpu`](../../failover-cgpu/README.md).
