# Decision records

A decision record says what was decided about the design of the product, why,
and what holds today. Each one below is accepted and in force. Where a later
decision changed an earlier one, the Status line of the earlier page names it.

| ADR | Decision | Tags |
| --- | --- | --- |
| [0001](0001-frozen-producer-verifier-sealer-interface.md) | Frozen Producer/Verifier/Sealer interface | tee, interface-contract |
| [0002](0002-multi-tee-adapter-dispatch.md) | Multi-TEE adapter dispatch by provider | tee, factory-pattern |
| [0003](0003-agpl-commercial-dual-licensing.md) | AGPL-3.0-or-later and a commercial license | licensing, business |
| [0004](0004-doctrine-invariants-as-tests.md) | Doctrinal invariants enforced by Go tests | doctrine, ci |
| [0005](0005-mock-based-integration-testing.md) | Mock-based integration testing for hardware adapters | testing, tee |
| [0006](0006-cross-cloud-kms-mediated-restore.md) | Cross-cloud KMS-mediated restore | restore, kms, crosscloud |
| [0007](0007-measurement-variable-length.md) | A measurement has the length its TEE gives it | tee, measurement |
| [0008](0008-equivalence-gate.md) | The equivalence gate | reconstruction, equivalence, determinism |
| [0009](0009-x25519-kem-cross-cloud-key-delivery.md) | X25519 for a key sent across clouds | crosscloud, kms, crypto |
| [0010](0010-operator-stop-and-recorded-refusals.md) | The operator's stop, and refusals on the record | crosscloud, audit, governance |
| [0011](0011-genome-v3-and-attested-self-restore.md) | Genome v3 and attested self-restore | genome, crosscloud, restore, doctrine |
| [0012](0012-sentinel-and-policy-driven-failover.md) | The sentinel and policy-driven failover | genome, failover, crosscloud, audit, governance |
| [0013](0013-worker-restores-the-genome.md) | The worker restores the genome | worker, returnpath, genome, equivalence |
| [0014](0014-return-path-on-the-record-and-on-hardware.md) | The Return Path on the record and on hardware | audit, returnpath, tee, sev-snp |
| [0015](0015-one-binary-drives-the-nine-stages.md) | One binary drives the nine stages | orchestration, sagvd, audit, trust, release |
| [0016](0016-escrow-key-sealed-to-the-release-host.md) | The escrow key is sealed to the release host | escrow, tee, sev-snp, sagvd, custody |
| [0017](0017-limits-on-the-primarys-word.md) | Limits on the primary's word | failover, sentinel, tee, attestation, governance |
| [0018](0018-intel-tdx-on-the-return-path.md) | Intel TDX on the Return Path | tee, tdx, returnpath, attestation |
| [0019](0019-a-confidential-gpu-worker-on-azure.md) | A confidential GPU worker on Azure | tee, gpu, azure, sev-snp, vtpm, attestation |
| [0020](0020-the-integer-door-for-the-lora-worker.md) | The integer door for the LoRA worker | genome, gate, determinism, integer, cross-hardware |
| [0021](0021-the-verifiers-own-evaluation-of-the-gpu.md) | The verifier's own evaluation of the GPU's report | tee, gpu, nvidia, attestation, azure |
| [0022](0022-the-escrow-key-sealed-to-the-vtpm.md) | The escrow key sealed to the vTPM | tee, tdx, azure, vtpm, escrow, sealing |
| [0023](0023-the-daemons-key-files-sealed-to-the-host.md) | The daemons' key files sealed to the host | keys, sealing, tee, sagvd, acp-compute |
| [0024](0024-vendor-trust-anchors-pinned-in-the-binary.md) | Vendor trust anchors pinned in the binary | tee, attestation, amd, sev-snp, azure-cgpu, trust-anchors |
| [0025](0025-any-hardware-rats-roles-not-cloud-adapters.md) | Any hardware: the daemons are RATS roles, not cloud adapters | tee, attestation, rats, cmw, ear, verifier, configfs-tsm, tpm, portability |
| [0026](0026-the-job-queue-on-disk.md) | The job queue on disk | sagvd, queue, durability, restart, bbolt, audit |
| [0027](0027-the-audit-log-in-closed-segments.md) | The audit log in closed segments | sagvd, audit, retention, bbolt, acpctl, disk |
| [0028](0028-provisioning-across-two-hosts.md) | Provisioning across two hosts | acpctl, provision, deployment, keys, pins, two-hosts |
| [0029](0029-kem-suites-and-the-cryptographic-profile.md) | KEM suites and the cryptographic profile | crypto, kms, escrow, crosscloud, fips, post-quantum, profile |
| [0030](0030-the-fips-140-3-build.md) | The FIPS 140-3 build | crypto, fips, build, release, aead, bundle, hkdf, assessment |
| [0031](0031-the-signature-suite.md) | The signature suite | crypto, signatures, audit, profile, fips, x9, cnsa, post-quantum |
| [0032](0032-the-protocols-in-proverif.md) | The protocols in ProVerif | formal, protocol, verification |
| [0033](0033-the-attack-record-in-the-policy.md) | The attack record in the verifier's policy | tee, sev-snp, policy |
| [0034](0034-the-differential-corpus.md) | The differential corpus | tee, sev-snp, testing |
| [0035](0035-the-aws-nitro-verifier-from-the-specification.md) | The AWS Nitro verifier, from the specification | tee, aws-nitro, cbor, cose, verifier, acpctl |
| [0036](0036-the-nitro-enclave-as-a-key-release-destination.md) | The Nitro enclave as a key-release destination | tee, aws-nitro, nsm, vsock, kms, crosscloud |
| [0037](0037-the-boot-chain-on-sev-snp-without-a-paravisor.md) | The boot chain on SEV-SNP without a paravisor | tee, sev-snp, vtpm, gcp, sealing, policy |
| [0038](0038-ec2-sev-snp-under-a-vlek.md) | EC2 on AMD SEV-SNP under a VLEK | tee, sev-snp, aws, vlek, policy, sealing |
| [0039](0039-the-console-a-persons-hands-verified-on-their-computer.md) | The console: a person's hands on a deployment | console, sagvd, audit, operator stop, escrow |
| [0040](0040-a-genome-carries-the-state-training-stood-in.md) | A genome carries the state training stood in | genome, worker, training, failover, determinism |
| [0041](0041-a-standby-goes-on-by-itself.md) | A standby goes on by itself | acp-bootstrap, sentinel, failover policy, audit, worker, answers |
| [0042](0042-the-authority-is-a-set-of-custodians.md) | The authority is a set of custodians | authority, custody, escrow, failover policy, sentinel, audit, shares |
| [0043](0043-the-sentinels-arming-is-on-the-record.md) | The sentinel's arming is on the record | sentinel, tripwires, failover policy, heartbeat, authority, custody |
| [0044](0044-a-fleet-and-a-rule-the-ring.md) | A fleet and a rule | failover policy, fleet, custody, sentinel, acp-bootstrap, audit, console |
| [0045](0045-the-stop-halts-the-ring.md) | The operator's stop halts the ring | operator stop, sentinel, custody, acp-bootstrap, worker, answers, console |
| [0046](0046-a-persons-console-asks-the-fleets-custodians.md) | A person's console asks the fleet's custodians | console, custody, fleet, operator stop, sagvd, vgconsole |

## Adding a decision

1. Take the next number. A number is never used twice, and no record is deleted:
   one that a later decision replaces stays, and its Status line names the later
   one, so that whoever considers the old way again reads why it was left.
2. Write the page in the form of the others: Status (Proposed while it is
   reviewed, Accepted with the day once it is merged), Context, Decision in
   numbered points, Consequences, Alternatives.
3. Add its row to the table above.
4. If it changes an earlier decision, name it in the Status line of the earlier
   page, and make that page's Decision say what holds.
5. If it adds or changes an invariant, add the test `TestInvariant_NN_…` to
   [`test/doctrine/`](../../test/doctrine/) (ADR 0004).
6. Send it as a pull request of its own, before the code that carries it out, so
   that it is reviewed for its intent.
