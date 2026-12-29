# ADR 0036 — The Nitro enclave as a key-release destination

**Status:** Accepted, 2026-10-23. Extends ADR 0035 ([the AWS Nitro verifier, from
the specification](0035-the-aws-nitro-verifier-from-the-specification.md)).

## Context

An AWS Nitro enclave is a virtual machine carved out of an EC2 instance, its
parent. It has no persistent storage and no network interface, not even loopback:
vsock is its only channel, and the parent is always CID 3. It attests through the
Nitro Secure Module (NSM), a device with one ioctl, and it has no sealing key of
its own. AWS KMS can release a key to an enclave by its attestation document, and
a key policy can hold that document to an image. A genome key released to an
enclave therefore needs an attester, a way in, and a place for the daemon's
secrets.

The document states these measurements and nothing about the hypervisor's version:

| Register | What it measures |
| --- | --- |
| PCR0 | the image |
| PCR1 | the kernel and the boot ramfs |
| PCR2 | the application |
| PCR3 | the parent's IAM role |
| PCR4 | the parent instance |
| PCR8 | the image's signing certificate |

## Decision

1. **The producer speaks the NSM from its interface**, with the standard library:
   `/dev/nsm` and `NSM_IOCTL_RAW` through the `syscall` package. The request is
   encoded byte for byte as AWS's NSM API encodes it, the answer goes through the
   strict decoder of ADR 0035, and an NSM error is named in the refusal. The bounds
   are the device's: 4096 bytes of request, 12288 of response, 1024 for each
   optional field. The verifier's challenge goes into `nonce`. At start the producer
   attests itself: a document over a random nonce, verified up to the pinned root,
   gives it its PCR0. A device that answers wrongly stops the daemon before it
   serves.

2. **`acp-bootstrap` is reached over vsock.** It listens on
   `http.listen_vsock_port`, under the rules of a non-loopback address, and has no
   health listener. TLS terminates inside the enclave; the parent forwards bytes
   from a TCP port and sees ciphertext. The enclave dials only the parent's ports
   that its configuration names:

   | Setting | What it carries |
   | --- | --- |
   | `tee.secret_files_vsock_port` | the sealed key files, once, at start |
   | `tee.aws_kms.kms_vsock_port` | TLS to KMS |
   | `tee.aws_kms.imds_vsock_port` | HTTP to the instance metadata service |
   | `log.vsock_port` | the daemon's log |

   The ports are distinct, and none is 9000, where nitro-cli takes the enclave's
   boot heartbeat.

3. **The bundle travels into the enclave over the same authenticated API**,
   `POST /v1/genome/bundles`, sealed, at most `genome.max_bundle_bytes`. Its header
   must be a genome bundle's (v3 or v4), a key has one bundle, and the file stays in
   the enclave's memory. The key comes only from the release, and the receipt names
   the bundle's digest, which the source holds to its own: a bundle swapped on the way
   is caught. Nothing of a genome is in the image, so PCR0 does not change with the
   genome.

4. **What is not secret is in the image; what is secret is released by KMS only to
   the image.** The daemon, its configuration, the authority's public key, the TLS
   certificate and the CA are in the image, under PCR0. The TLS server key and the
   bearer token are sealed outside the enclave (`acp-bootstrap seal-keys -pcr0`):
   AES-256-GCM under a data key from KMS, whose encryption context names the image's
   PCR0 and the secret. To open one, the enclave makes a fresh RSA-3072 key, takes a
   document carrying it, and asks KMS to `Decrypt` with that document as the
   `Recipient`. It signs the request itself (Signature Version 4) with the parent
   role's credentials, over TLS 1.3 verified against Amazon Trust Services' four
   roots and no others. The key policy does the protecting:

   | Call | Who may make it |
   | --- | --- |
   | `GenerateDataKey` | the operator's role |
   | `Decrypt` | the instance's role, only when `kms:RecipientAttestation:ImageSha384` is the image's PCR0 |
   | `Decrypt` without an attestation document | nobody: an explicit deny |

   KMS answers in CMS with AES-256-CBC, which authenticates nothing. What it carries
   is a key, and what that key opens is authenticated.

5. **The source admits an enclave by a policy, and the record says what it read.**
   In the registry `expected_measurement_hex` is PCR0, and it is required;
   `nitro.pcrs` pins PCR1, PCR2, PCR3, PCR4 and PCR8, and
   `nitro.max_clock_skew_seconds` bounds the document's age (five minutes by
   default). A pin on PCR0, on a PCR the document does not define, of another length
   or of zeros is refused. An enclave in debug mode is refused by its zero PCR0. It
   keeps its parent's PCR3 and PCR4, so pins on the parent narrow a policy and never
   replace PCR0. `CROSS_CLOUD_ATTESTATION_VERIFIED` carries the module, the
   hypervisor's timestamp, the PCRs and the pins in `destination_detail`.

6. **The proof is across clouds.** The kit
   `scripts/hardware-test/aws-nitro/crosscloud-e2e` releases a genome key from an
   authority on a GCP SEV-SNP machine to `acp-bootstrap` in a production-mode
   enclave, over the Internet. The genome is restored inside and confirmed from the
   receipt the NSM signed. An image off the allow-list, another value of PCR2, the
   operator's stop and a debug-mode enclave are refused on the record, and the audit
   log verifies under `acpctl` and under the auditor's own tool.

## Consequences

- The operator runs four forwarders on the parent. The reference is
  `scripts/hardware-test/aws-nitro/crosscloud-e2e/parent`, and the steps are in
  [Cross-cloud restore](../operator/06_cross_cloud_restore.md).
- A new image has a new PCR0: its key files are sealed again, and the key policy
  and the registry name the new value.
- The parent can hand in an older sealed file of the same secret for the same image,
  such as a bearer token from before a rotation. Those files guard the channel; the
  bundle and the receipt are checked on their own. To make an old file useless, seal
  under a new KMS key: the image names the key, so that is a new image.
- PCR3 is SHA-384 over 48 zero bytes and the ARN of the parent's role. Whoever holds
  a document can find the AWS account number in it by a search of twelve digits, and
  the receipt carries the whole document.
- The hypervisor's version is not in the document, so no policy can hold it.
- The enclave's clock drifts by seconds from its parent's. The source judges a
  document's age by the hypervisor's timestamp.
- An image built from scratch carries the directories `/dev`, `/proc`, `/sys`, `/run`
  and `/tmp`, on which the enclave's init mounts.
- The [differential corpus](0034-the-differential-corpus.md) has no Nitro documents:
  no outside verifier has read them. Other limits are in
  [Known limits](../../KNOWN_ISSUES.md#chips-and-clouds).
- Measured: the KMS client and its signatures against KMS
  ([C50](../../VERIFIABLE-CLAIMS.md#c50)), the sealer in an enclave
  ([C51](../../VERIFIABLE-CLAIMS.md#c51)), the release across clouds
  ([C52](../../VERIFIABLE-CLAIMS.md#c52)).

## Alternatives

- **AWS's SDKs.** The interfaces are small and specified; the trust base stays the
  standard library.
- **`DescribePCR` for the measurement.** A document the producer verifies itself
  checks more.
- **The bundle or the secrets in the image.** PCR0 would change with each genome, and
  anyone holding the image file could read the secrets.
- **The parent calling KMS for the enclave.** It could tamper with an answer that
  carries no authentication.
- **NitroTPM instead of enclaves.** It isolates the whole instance and not a machine
  carved out of it.
