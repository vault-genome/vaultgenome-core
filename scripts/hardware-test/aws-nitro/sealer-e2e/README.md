# aws-nitro/sealer-e2e: the enclave's sealer against AWS KMS itself

A secret sealed for one enclave image opens inside that enclave, through AWS KMS
itself, and nowhere else. A program in a production-mode enclave attests itself
and opens the secret with the product's own producer, sealer and KMS client.
Another image, another secret, another key's policy, an enclave in debug mode and
a caller with no enclave are all refused, and CloudTrail records each call. The
decision behind it is
[ADR 0036](../../../../docs/adr/0036-the-nitro-enclave-as-a-key-release-destination.md).

## What it needs

- the stack of [`iam`](../iam/README.md) in the AWS account, and the AWS CLI
  signed in as the user that stack names
- Go, `git`, `python3`, `curl`, `ssh` and `scp`
- one `m5.xlarge`, and up to 15 minutes at the end for CloudTrail to show the
  calls

## Run it

```bash
scripts/hardware-test/aws-nitro/sealer-e2e/run.sh
```

| Variable | Default | What it sets |
| --- | --- | --- |
| `VG_REGION` | `us-east-2` | the region: the one the stack allows |
| `VG_INSTANCE_TYPE` | `m5.xlarge` | the enclave's parent instance |
| `VG_WORK` | a folder in `$HOME/vg-nitro-runs` | the working folder, outside the tree |

## What it does

1. Two KMS keys are made for the run. One will admit the run's image, the other
   admits a different one. Both deny `kms:Decrypt` to every caller that brings no
   attestation document.
2. An `m5.xlarge` starts with enclaves on. Its role has no permissions of its
   own, its metadata service answers IMDSv2 only, and ssh is open to the
   operator's address alone; the kit asks `checkip.amazonaws.com` for it.
3. The enclave image is built from one static program (`enclave/`) and its
   configuration, so PCR0 covers both. The first key's policy is pinned to that
   PCR0.
4. 64 random bytes are sealed on the operator's machine (`seal/`) in four ways,
   and the enclave tries to open each. It sends KMS `Decrypt` with its own
   attestation document as the recipient, and opens the answer inside. The parent
   (`parent/`) forwards its traffic to KMS and to the metadata service and reads
   neither.

   | Sealed | What must come back |
   | --- | --- |
   | for this image | the same bytes |
   | for another PCR0 | `InvalidCiphertextException` |
   | under another name | `InvalidCiphertextException` |
   | under the key that admits another image | `AccessDeniedException` |

5. The parent's role and the kit's role ask KMS for the data key without an
   enclave. Both are refused.
6. The same image starts in debug mode. Its document has zeros for PCR0, PCR1 and
   PCR2, so the sealer refuses to work there, and KMS refuses that document a
   secret sealed for the production image.
7. The instance, its security group and its key pair are deleted, and the keys are
   scheduled for deletion in seven days, after a failure too.
8. CloudTrail must show seven `Decrypt` calls on the run's keys: the one granted,
   whose recipient is the production enclave's own document, and the six refused.

`verdict.py` holds the record to each of these points. A good run ends its
`verdict.txt` with `VERDICT PASS`.

## What to know

- Pin the image in a key policy, not only the parent. AWS's guide says that a
  debug-mode document's PCRs are all zero, but PCR3 and PCR4, which measure the
  parent's role and instance, keep their values. A policy that pins only them
  admits a debug-mode enclave.
- CloudTrail records a denied call without its parameters or resources: the key's
  name is only in the error message.

## Evidence files

`evidence/<UTC time>/` holds the enclave's reports in both modes, the image's
measurements, both key policies, the refusals without an enclave, CloudTrail's
records, `run.txt`, `verdict.txt`, `teardown.txt` and `SHA256SUMS`.

`redact.py` takes out what names the account: its number, the two public
addresses, IAM's unique identifiers, and PCR3, a hash from which the account
number can be searched in minutes. The run deletes the record if any of that, or a
credential, is still in it.

The runs on record are in
[`runs/aws-nitro/sealer-e2e`](https://github.com/vault-genome/evidence/tree/main/runs/aws-nitro/sealer-e2e),
and claim [C51](../../../../VERIFIABLE-CLAIMS.md#c51) stands on them.
