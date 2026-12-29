# An attestation document of the AWS Nitro hypervisor

`2026-05-08-vm1-us-east-2a-attestation-document.bin` is the raw COSE_Sign1
document the hypervisor issued to a production-mode enclave, one started without
`--debug-mode`.

| | |
|---|---|
| Size and SHA-256 | 4,523 bytes, `86a0e43d1d4c307e52fd6393b5c8edfd3864b4a782580771f9e95af8e98d3566` |
| Enclave | on instance `i-0e35190ae3157095d` (m5.xlarge, us-east-2a) |
| Its own timestamp | `2026-05-08T00:52:52.755Z`; its signing certificate lives three hours |
| What it carries | the module id, the timestamp, sixteen PCRs, the signing certificate, the CA bundle up to AWS's root and a 64-byte `user_data` |
| What it does not | a nonce and a public key: the kit asked the NSM for neither |
| Record of the run | [`runs/aws-nitro/01-VM1-us-east-2a`](https://github.com/vault-genome/evidence/tree/main/runs/aws-nitro/01-VM1-us-east-2a) |

The PCRs the hypervisor measured identify the image the enclave ran. They equal
what `nitro-cli describe-eif` reported for the production image
(`02d-expected-pcrs.json` in the record):

- PCR0 `69d556eff8606bd9828baaac20612f03851f29ddd989387ce5ab3a9cde8917add48d78f1f84c53dc2aafedb9ecb8734e`
- PCR1 `4b4d5b3661b3efc12920900c80e126e4ce783c522de6c02a2a5bf7af3a2b9327b86776f188e4be1c1c404a129dbda493`
- PCR2 `a841e2a12857318dfabc1b2f610a812016052adad6f9b42aabf7bf332472cf07dfd7582d9664bc35f0a0cd010290fd73`

## What `user_data` binds, and what it does not

`2026-05-08-vm1-us-east-2a-build-manifest.json` is the file whose SHA-512 the
enclave sent to the NSM as `user_data`. The hypervisor signed it, and that binds
the manifest's bytes to the document, nothing more.

The PCRs the manifest names (`enclave_image_sha384_pcr0` `c7e271f9…0ece`,
`enclave_application_pcr2` `5b088687…624c`) are not those of the image the
enclave ran. The kit writes the manifest when it builds the debug-mode image
(`02-build-enclave-image.sh`) and puts the same file into the production image
(`02d-build-enclave-image-prod.sh`), which measures differently; PCR1, the
kernel, is the same in both. No manifest built into an image can name that
image's PCR0: the digest would have to contain itself.

So the image is known by the PCRs above and never by the manifest. Freshness and
the binding of a key come from the verifier's challenge in `nonce` (or
`public_key`), which this document does not carry and the daemons' key-release
path always does.

## What reads it

`TestAWSNitro_GenuineProductionCaptures` verifies the document with the shipping
verifier at the document's own timestamp, and checks the PCRs above and the
manifest's SHA-512. The same from the command line:
`acpctl attest nitro --doc <this file> --expected-pcr0 <PCR0>`. See
[ADR 0035](../../../../../docs/adr/0035-the-aws-nitro-verifier-from-the-specification.md)
and [C49](../../../../../VERIFIABLE-CLAIMS.md#c49).
