# aws-nitro/kms-live: the KMS client against AWS KMS itself

This kit sends the product's KMS client and its Signature Version 4 signer to the
real AWS KMS endpoint of a region. KMS checks a request's signature before it asks
whether the caller may make the request, so the answers show that the signer and
the client are right even for a caller with no permission in KMS. The decision
behind the client is
[ADR 0036](../../../../docs/adr/0036-the-nitro-enclave-as-a-key-release-destination.md).

## What it needs

Go, `git`, `python3`, and the AWS CLI with credentials. No KMS key and no
permission on one is needed, and nothing is created.

## Run it

```bash
scripts/hardware-test/aws-nitro/kms-live/run.sh
```

`VG_KMS_LIVE_REGION` names another region than `us-east-2`. The credentials go
into the test's environment and nowhere else.

## What it does

It runs `internal/shared/awskms/live_test.go` (build tag `kmslive`):

| Request | What KMS answers | What it shows |
| --- | --- | --- |
| GenerateRandom, signed right | the bytes, or `AccessDeniedException` | the signature is accepted; only the permission is left |
| the wrong secret | `InvalidSignatureException` | KMS computes the signature itself and refuses a wrong one |
| the clock twenty minutes behind | `InvalidSignatureException`, "Signature expired" | the date is signed; KMS allows five minutes |
| an access key nobody has | `UnrecognizedClientException` | the credential's scope is read |
| no trusted root certificates | the handshake fails: "certificate signed by unknown authority" | TLS is verified, and only against Amazon's roots |
| Decrypt and GenerateDataKey on a key that does not exist | an error that is not about the signature or the request's form | the two requests the sealer sends are well formed |

The run passes when the test does. Its exit status is the test's, or 3 when the
script has deleted the record (below).

## Evidence files

`evidence/<UTC time>/` holds `run.txt` (the commit, whether the tree was clean, Go,
the region, the test's exit status), `go-test.log` (each answer with KMS's request
ID, which the account's CloudTrail also records) and `SHA256SUMS`. The access key
is shortened to its first four characters and the account number is written
`<account>`. The script deletes a record that a credential or an account number
has reached.

The runs on record are in
[`runs/aws-nitro/kms-live`](https://github.com/vault-genome/evidence/tree/main/runs/aws-nitro/kms-live),
and claim [C50](../../../../VERIFIABLE-CLAIMS.md#c50) stands on them.
