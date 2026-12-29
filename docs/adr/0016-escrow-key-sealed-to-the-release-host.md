# ADR 0016 — The escrow key is sealed to the release host

**Status:** Accepted, 2026-09-16. Amended by ADR 0022
([the escrow key sealed to the vTPM](0022-the-escrow-key-sealed-to-the-vtpm.md)),
ADR 0023
([the daemons' key files sealed to the host](0023-the-daemons-key-files-sealed-to-the-host.md)),
ADR 0029
([KEM suites and the cryptographic profile](0029-kem-suites-and-the-cryptographic-profile.md)),
ADR 0037
([the boot chain on SEV-SNP without a paravisor](0037-the-boot-chain-on-sev-snp-without-a-paravisor.md))
and ADR 0038
([EC2 on AMD SEV-SNP under a VLEK](0038-ec2-sev-snp-under-a-vlek.md)).
Superseded in part by ADR 0042
([the authority is a set of custodians](0042-the-authority-is-a-set-of-custodians.md)):
custodians replace a lost machine without a person.

## Context

Escrow puts every genome's key behind one: the authority's escrow private key. A
file on the release host's disk would give it to anybody with a disk image, a
snapshot, a backup or root. AMD SEV-SNP derives a key inside the chip that no
other chip and no other launch measurement can derive. A key sealed under it
dies with its chip, so the way to recover it belongs to the design.

## Decision

1. **The chip seals.** The sealer asks the firmware, through `/dev/sev-guest`,
   for a derived key (`SNP_GET_DERIVED_KEY`): from the chip's VCEK root, with
   the guest's `MEASUREMENT` and `GUEST_POLICY` mixed in, at VMPL 0. The guest
   SVN and the TCB version are left out, so a firmware update on the same chip
   still opens what was sealed before it. HKDF-SHA-256 makes an AES-256-GCM key
   of it, for each call anew, and it is zeroed after use.

   | Host | What the key is sealed to |
   | --- | --- |
   | `gcp-sev-snp` | the chip's derived key; with `tee.sealer: both`, that key and the boot the vTPM measured |
   | `gcp-sev-snp-vtpm` | the chip and the boot, by default |
   | `gcp-tdx`, `azure-sev-snp`, `azure-cgpu` | the boot, by the vTPM |
   | `aws-sev-snp` | the derived key under a VLEK: the same for every EC2 guest of one measurement and guest policy ([known limits](../../KNOWN_ISSUES.md#chips-and-clouds)) |

   On a Compute Engine Confidential VM the launch measurement covers Google's
   UEFI and not the kernel on the disk: there only a seal to the boot tells one
   kernel from another.

2. **The escrow key is born sealed.** `sagvd escrow-provision` makes the key in
   its own process, seals it, proves that the seal opens, and only then writes:
   the sealed file (`vault-genome/sealed-escrow-key/v2`, mode 0600, never
   overwritten) and the public key in PEM. The file says in clear the TEE, the
   measurement, the key's tag, its suite and its public half, and the seal is
   bound to them. `sagvd` unseals it in memory at start. On a hardware TEE it
   refuses a plaintext key at `key_escrow_path`; under `tee.insecure_simulation`
   it takes one, and the log says `PLAINTEXT ESCROW KEY`. `sagvd identity`
   prints `key_escrow_storage`: `sealed:` and the TEE, `plaintext`, or
   `destroyed` where a custodian destroyed its key.

3. **The key outlives its chip through the operator.** With `-recovery-to` the
   key is also encapsulated to the operator's recovery public key, whose private
   half (`acpctl escrow recovery-keygen`) is kept off the host. The envelope is
   `vault-genome/escrow-recovery/v2`, bound to the tags of both keys. On a new
   host the ceremony is a pipe, and the key never touches that host's disk in
   clear:

   ```bash
   acpctl escrow recover --in escrow.recovery --key recovery.seed \
     | ssh release-host sagvd escrow-provision -config sagvd.json -out escrow.sealed -pub escrow.pem -stdin
   ```

   The key and its tag stay the same, so nobody who pins the public half changes
   anything.

4. **The other key files are sealed as well** (ADR 0023).

## Consequences

- A disk image of the release host opens no genome by itself.
- Where the seal does not open, `sagvd` refuses to start, says why (another
  measurement, another chip, a changed file) and points to the recovery
  envelope. A cloud machine that is stopped and started may land on another
  host, so keep the recovery key where a restart can reach it.
- Nothing seals the key again by itself: a key that does so is one an intruder
  can ask for.
- While `sagvd` runs, the key is in its memory, so the authority belongs on a
  confidential machine ([known limits](../../KNOWN_ISSUES.md#keys)).
- Measured in a failover whose escrow key was sealed to the chip
  ([C14](../../VERIFIABLE-CLAIMS.md#c14)).

## Alternatives

- **A cloud's KMS with an attestation policy.** The provider's verifier, not the
  operator's own, would have the last word.
- **Shares held by several operators.** A ceremony that most would not run for
  one host.
- **A key derived from the chip in place of a sealed one.** It would change with
  every image, and the public key the sentinels pin has to outlive a host.
