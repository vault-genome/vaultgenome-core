# aws-nitro/iam: the two roles of the Nitro kits

[`sealer-e2e`](../sealer-e2e/README.md) and
[`crosscloud-e2e`](../crosscloud-e2e/README.md) run under roles that may do what
the kits need and no more. `vaultgenome-nitro-kit-iam.yaml` is the CloudFormation
template that makes them. An account's administrator creates its stack once.

## Create the stack

In the CloudFormation console, in the region the kits will run in: Create stack,
With new resources, Upload a template file. Name the stack
`vaultgenome-nitro-kit` and acknowledge that it creates IAM resources.

| Parameter | What to give it |
| --- | --- |
| `OperatorUserName` | the IAM user who will run the kits; the user needs no policy of its own |
| `KitRegion` | the one region the kits may act in, `us-east-2` unless you change it |

Deleting the stack removes the roles and the instance profile.

## What the roles may do

`vaultgenome-nitro-kit` is the role a kit assumes for each run, for at most two
hours. Only the named user may assume it. In its one region it may:

- launch `m5.xlarge` or `m5.2xlarge` instances and no other type
- tag what it creates, and stop, terminate or delete only what carries the tag
  `vaultgenome-kit=nitro`, and a key pair whose name begins with
  `vaultgenome-nitro-`
- give an instance the parent's role and no other
- create KMS keys with that tag, write their policies, ask them for data keys and
  schedule their deletion

In any region it may read CloudTrail, the list of KMS keys and the quotas. It has no
`kms:Decrypt`.

`vaultgenome-nitro-parent`, with its instance profile, is the role of the
instance that holds the enclave. It has no permissions of its own. The policy of
each run's key gives it `kms:Decrypt` on two conditions: the request carries the
attestation document of the run's enclave image
(`kms:RecipientAttestation:ImageSha384`), and the encryption context names that
image. The same policy denies `kms:Decrypt` to every caller that brings no
attestation document.
