# aws-nitro/crosscloud-e2e: a genome key released across clouds into an enclave

An authority on a GCP Confidential VM (AMD SEV-SNP) releases a genome's key to
`acp-bootstrap` in a production-mode Nitro enclave on AWS. It does so only after
the enclave's attestation document has met its policy. The genome is restored
inside the enclave, and a receipt signed by the enclave's Nitro Security Module
confirms it. Four releases that must be refused are refused. The decision behind
it is
[ADR 0036](../../../../docs/adr/0036-the-nitro-enclave-as-a-key-release-destination.md).

## What it needs

- the stack of [`iam`](../iam/README.md) in the AWS account, and the AWS CLI
  signed in as the user that stack names
- `gcloud`, signed in, and a GCP project that may create an `n2d-standard-2`
  Confidential VM
- Go, `git`, `python3`, `curl`, `ssh` and `scp`
- one `m5.xlarge`, and up to 15 minutes at the end for CloudTrail to show the
  calls

## Run it

```bash
VG_GCP_PROJECT=<project> scripts/hardware-test/aws-nitro/crosscloud-e2e/run.sh
```

| Variable | Default | What it sets |
| --- | --- | --- |
| `VG_GCP_ZONE` | `us-central1-c` | the authority's zone |
| `VG_REGION` | `us-east-2` | the enclave's region: the one the stack allows |
| `VG_INSTANCE_TYPE` | `m5.xlarge` | the enclave's parent instance |
| `VG_WORK` | a folder in `$HOME/vg-nitro-runs` | the working folder, outside the tree |

## What it does

1. `sagvd` starts on the GCP VM and attests with the chip. Its key files are
   sealed to that chip, and a genome is sealed with `acpctl genome seal`.
2. The enclave's image is built: `acp-bootstrap`, its configuration, the
   authority's public key, the TLS certificate and the CA. PCR0 covers them all,
   and nothing in the image is secret.
3. The enclave's two key files, the TLS server key and the API token, are sealed
   on the operator's machine for that PCR0 (`acp-bootstrap seal-keys -pcr0
   -root`). The KMS key's policy releases to that image alone.
4. The parent instance takes ssh from your address alone; the kit asks
   `checkip.amazonaws.com` for it. The parent hands the enclave its sealed files,
   and the enclave opens them through KMS with its own attestation document. The
   parent forwards the authority's TLS to the enclave and the enclave's TLS to
   KMS, and reads neither.
5. The sealed genome goes into the enclave over its API. `sagvd
   crosscloud-restore` checks the document and releases the key: PCR0 is the
   measurement, PCR1 and PCR2 are pinned, the root is AWS's, debug mode is
   refused, and the nonce is the authority's challenge. The enclave restores the
   genome in its memory, and `sagvd crosscloud-confirm` holds the signed receipt
   to the genome that was sealed.
6. Four releases are refused, each with a `KEY_RELEASE_DENIED` record: an image
   the allow-list does not name; PCR2 pinned to another value; the operator's
   stop; and the same image in debug mode, given its key files in the clear as an
   insider could. The last is refused because a debug document's PCR0 is zero.
7. `acpctl audit verify` and the auditor's own verifier
   (`tools/auditor/verify_audit.py`) accept the audit log, with the same count.
8. Both machines are deleted and the KMS key is scheduled for deletion, after a
   failure too. CloudTrail must then show two `Decrypt` calls on the key, each
   with the enclave's document, and no other.

`verdict.py` holds the record to each of these points. A good run ends its
`verdict.txt` with `VERDICT PASS`.

## Evidence files

`evidence/<UTC time>/` holds:

- the authority's steps, identity, releases and refusals, what its audit log says of
  the attestations and the refusals, and what two verifiers said of that log, in the
  files whose names begin with `authority-`
- the enclave's logs in production and in debug mode, and the image's
  measurements (`eif-describe.json`)
- `key-policy.json` and CloudTrail's records (`cloudtrail-decrypt.json`)
- `run.txt`, `verdict.txt`, `teardown.txt` and `SHA256SUMS`

`redact.py` takes out what names the account: its number, the three public
addresses, IAM's unique identifiers, and PCR3, which measures the parent's role.
The receipt's attestation document carries PCR3, so only its SHA-256 is kept. The
run deletes the record if any of that, or a credential, is still in it.

The runs on record are in
[`runs/aws-nitro/crosscloud-e2e`](https://github.com/vault-genome/evidence/tree/main/runs/aws-nitro/crosscloud-e2e),
and claim [C52](../../../../VERIFIABLE-CLAIMS.md#c52) stands on them.
