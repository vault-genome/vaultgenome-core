# failover-tdx-authority: the release authority on Intel TDX

This is the [TDX drill](../failover-tdx/README.md) with the authority in a Trust
Domain too. TDX gives a guest no sealing key of its own, so `sagvd` seals its
escrow key to the guest's vTPM, under a policy that only this boot's PCRs satisfy
([ADR 0022](../../../docs/adr/0022-the-escrow-key-sealed-to-the-vtpm.md)). The kit
seals the key, opens it, seals it again through the operator's recovery ceremony,
and moves a model with it from an AMD SEV-SNP primary to another Trust Domain. From
the tripwire's alarm to a restored, gated and confirmed model took 20.27 s
([C23](../../../VERIFIABLE-CLAIMS.md#c23)).

## What it needs

- A Google Cloud project with room for three Confidential VMs, for about
  15 minutes and a few cents each: one `n2d-standard-8` with AMD SEV-SNP (Milan)
  and two `c3-standard-4` with Intel TDX. The kit tries the zones it was given,
  then others in Europe and America, in rounds until one has room.
- `gcloud`, signed in; Go and `python3`.

## Run it

```bash
bash scripts/hardware-test/failover-tdx-authority/run.sh <gcp-project> [n2d-zone] [tdx-zone]
```

The primary's zone is `europe-west4-a` and that of the two Trust Domains
`us-central1-a` unless given.

## What it does

1. The authority ([`authority-tdx.sh`](authority-tdx.sh)) installs `tpm2-tools` and
   writes down what its vTPM says of itself and its PCRs. `sagvd seal-keys` seals
   its key files to the vTPM. `sagvd escrow-provision` makes the escrow key in its
   own process, seals it and opens it once to prove it.
2. The recovery ceremony: `acpctl escrow recover` opens the operator's envelope
   with the recovery key, and `sagvd escrow-provision -stdin` seals the same key to
   the vTPM again.
3. The primary ([`primary.sh`](../gcp-failover/primary.sh)) and the standby
   ([`destination-tdx.sh`](../failover-tdx/destination-tdx.sh)) set themselves up
   as in the TDX drill, and the operator signs a policy that pins both.
4. `sagvd failover` opens its escrow key from the vTPM and attests as `gcp-tdx`.
   From here the drill is the TDX drill: the primary is attacked, and the authority
   verifies its report to AMD's root and the standby's quote to Intel's, releases
   the key and confirms the standby's receipt.
5. The three machines and the bucket are deleted, also when a step has failed.

## Evidence files

The kit writes to `evidence/<stamp>/`, which git leaves out. The runs kept are
in [`runs/failover-tdx-authority`](https://github.com/vault-genome/evidence/tree/main/runs/failover-tdx-authority).

| | |
| - | - |
| `authority/` | `escrow-provision.json`, `escrow-reprovision.json`: the key sealed, and the same key sealed again. `escrow-sealed-shape.txt`: what the sealed file is made of, without its bytes. `authority-identity.json`: `key_escrow_storage: sealed:gcp-tdx`. `vtpm.txt`, `vtpm-pcrs.txt`: the vTPM and the PCRs of this boot. `report.json`, `audit-verify.json`: the failover and its log |
| `primary/`, `destination/` | as in the [TDX drill](../failover-tdx/README.md#evidence-files) |

A good run ends with `PASS:`, what it has shown and the folder of its record.
`check.sh <record>` judges a record brought back earlier in the same way. It asks
that the escrow key is sealed to the authority's own machine and the recovery
ceremony gave the same key again, that the primary reported the break-in itself,
that the genome's key went only to the standby of the signed policy, after its chip
had been proven, that the generation the primary sealed last came back there and
passed the gate, and that the audit log verifies and has the steps of the failover
in their order. The record holds no key, seed, token or configuration, and not the
sealed key's bytes.

## Scope

- The sealing rests on the guest's vTPM, a device Google virtualizes inside the
  Trust Domain; the attestation is Intel's. An operator who does not accept the
  provider's vTPM as a root has no sealed escrow key on a TDX host.
- A kernel or firmware update changes the PCRs. The key is then sealed again from
  the recovery envelope
  ([Known limits](../../../KNOWN_ISSUES.md#keys)).
- The same sealer on an Azure machine with a confidential GPU is in
  [`azure-cgpu`](../azure-cgpu/README.md).
