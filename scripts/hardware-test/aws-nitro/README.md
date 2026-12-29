# aws-nitro: an AWS Nitro enclave and its attestation document

This kit starts an enclave in production mode on an EC2 instance and has the
Nitro hypervisor sign an attestation document for it. Then it checks that the
document comes from AWS and is for the image that was built, which is what a key
release to an enclave rests on. The same run seals, opens and verifies a model on
the instance.

Its folders go on from there:

| Folder | What it is |
| --- | --- |
| [`kms-live`](kms-live/README.md) | the KMS client against AWS KMS itself |
| [`sealer-e2e`](sealer-e2e/README.md) | secrets sealed to an image, opened inside its enclave through KMS |
| [`crosscloud-e2e`](crosscloud-e2e/README.md) | a genome key released into an enclave from another cloud |
| [`iam`](iam/README.md) | the two roles that `sealer-e2e` and `crosscloud-e2e` run under |
| [`vsock-attest`](vsock-attest/README.md) | the program in this kit's enclave |

## What it needs

- AWS credentials that Terraform can read, for an identity that may create EC2
  instances and security groups
- an EC2 key pair in the region, and its private key
- a quota of 4 vCPUs ("Running On-Demand Standard instances") for each instance
  that runs at once
- `terraform` 1.5 or later, `ssh`, `scp`, `rsync` and `curl`
- `python3` with `cryptography` and `cbor2`, `jq` and `acpctl`, to check the document
- one `m5.xlarge` ($0.192 an hour) for 10 to 45 minutes

## Run it

```bash
export TF_VAR_ssh_key_name="my-aws-keypair"
export SSH_KEY="$HOME/.ssh/my-aws-keypair"     # default: ~/.ssh/<name>.pem
export TF_VAR_create_iam_role=false            # the run needs no role
export EVIDENCE_OUT="$HOME/nitro-runs"         # default: the current folder
scripts/hardware-test/aws-nitro/examples/full-test-run.sh
```

The instance is in `us-east-2a`; `TF_VAR_region` and `TF_VAR_availability_zone`
name another zone. Port 22 is open to your computer's address alone, as
`checkip.amazonaws.com` sees it; `SSH_FROM=<address>/32` names another.

## What it does

Terraform creates the instance, and the tree is copied to it. These scripts of
`scripts/` run there in turn:

| Script | What it does |
| --- | --- |
| `01-bootstrap-vm.sh` | installs `nitro-cli`, Docker and Go, and sets memory and 2 vCPUs aside for enclaves |
| `02-build-enclave-image.sh` | writes the build manifest and its SHA-512 |
| `02d-build-enclave-image-prod.sh` | builds the enclave image and reads its PCR0, PCR1 and PCR2 with `nitro-cli describe-eif` |
| `02e-capture-attestation-prod.sh` | starts the enclave without `--debug-mode`, receives its document over vsock and compares the three PCRs |
| `02c-fetch-nitro-root-ca.sh` | fetches AWS's Nitro root certificate and holds it to its published hashes |
| `03-demo1-single-bundle.sh` | seals, opens and verifies Llama 3.2 3B, and tries a copy with one byte changed, which does not open |
| `04-demo2-chain.sh` | seals a chain of six generations, walks it to its first and rewinds to the middle |
| `05-inference-test.sh` | compares the model's output before and after the restore |
| `06-pack-evidence.sh` | packs the record |

The record is downloaded and the instance destroyed, after a failure too. Run by
hand, the first script needs a new login after it, for the groups `ne` and
`docker`.

## Check the document

This needs no AWS account and runs anywhere:

```bash
VM=records/01-VM1-us-east-2a
mkdir -p "$VM" && tar xzf <archive> --strip-components=1 -C "$VM"
scripts/hardware-test/aws-nitro/scripts/08-normalize-attestation-output.py "$VM"
acpctl attest nitro --doc "$VM/04-attestation-document.bin" \
  --expected-pcr0 "$(jq -r .expected_pcr0 "$VM/02d-expected-pcrs.json")"
```

The first check is the kit's own: it exits 0 when `06-chain-validation.json` says
`production_grade: true`, which means that the certificate chain, AWS's root, the
signature, `user_data` and PCR0 all hold. The second is the daemons' verifier: it
prints `VERIFIED at <capture time>` and exits 0. It checks the chain at the
document's own time, since the signing certificate lives three hours.

The PCRs identify the image; `user_data` is the hash of the build manifest. The
document carries no nonce. A key release sends one and refuses a document
without it.

For several machines, run the kit once in each zone and unpack each archive into
a folder named like the one above. `07-cross-vm-matrix.sh`, given `records`,
writes `CROSS-VM-MATRIX.md` there, every check side by side.

## Evidence files

`EVIDENCE_OUT` gets the archive, with the document, the PCRs, the certificates
and the demos' output, and `terraform-outputs.json`.

The runs on record are in
[`runs/aws-nitro`](https://github.com/vault-genome/evidence/tree/main/runs/aws-nitro),
and claim [C49](../../../VERIFIABLE-CLAIMS.md#c49) stands on them. A document to
try the check on is in
[`internal/shared/tee/testdata/aws-nitro`](../../../internal/shared/tee/testdata/aws-nitro/README.md).
