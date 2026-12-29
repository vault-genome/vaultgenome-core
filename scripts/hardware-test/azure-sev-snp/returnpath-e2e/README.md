# azure-sev-snp/returnpath-e2e: the Return Path between two daemons on Azure

`sagvd` and `acp-compute` meet on one Azure Confidential VM and attest to each
other as `azure-sev-snp`: with the chip's report, which Azure keeps in the vTPM,
and a quote of the vTPM over the handshake's challenge. The worker restores a
fine-tuned model, and the authority finds its answer EXACT. The kit has shown:

- a thief's copy of the sealed key files that opens nothing for a process without
  the chip, and a worker of another attestation refused
  ([C36](../../../../VERIFIABLE-CLAIMS.md#c36));
- a worker refused because the authority's policy names another boot
  ([C54](../../../../VERIFIABLE-CLAIMS.md#c54)).

The same on Google Cloud is
[`gcp-sev-snp/returnpath-e2e`](../../gcp-sev-snp/returnpath-e2e/README.md).

## What it needs

- `az`, signed in to a subscription with quota for one `Standard_DC4as_v5` (DCasv5
  family), for about 15 minutes
- Go, `python3`, `curl`, `ssh` and `scp`
- an ssh key pair, `~/.ssh/id_ed25519` unless `VG_SSH_PUB` names another public
  key

## Run it

```bash
scripts/hardware-test/azure-sev-snp/returnpath-e2e/run.sh [resource-group] [location]
```

| Argument or variable | Default | What it sets |
| --- | --- | --- |
| `resource-group` | `vg-asnp-weu` | the resource group, created if it is missing |
| `location` | `westeurope` | the region |
| `VG_SIZE` | `Standard_DC4as_v5` | the VM's size |
| `VG_SSH_FROM` | this computer, as `api.ipify.org` sees it | who may reach port 22 of the VM, as `<address>/32` |
| `VG_KEEP_ON_FAILURE` | unset | set to anything, it leaves the VM of a failed run for a look, and prints the command that deletes it |

## What it does

1. The kit builds the binaries and creates the VM, with secure boot and a vTPM, and
   ssh open to your address only.
2. On the VM it reads the chip's product, Milan or Genoa, from the report, and
   fetches that product's chain from AMD, which `acpctl` checks against the roots
   built into it.
3. Each daemon prints its identity: its launch measurement and its boot, the
   vTPM's PCR digest. Each pins the other's. The boot is required, because the
   launch measurement is Azure's firmware and does not see the operating system
   ([ADR 0037](../../../../docs/adr/0037-the-boot-chain-on-sev-snp-without-a-paravisor.md)).
4. Every key file is sealed to the vTPM.
5. `vg_genome` fine-tunes a tiny model, and `acpctl` seals it as a genome.
6. Three workers are refused:

   | Worker | Why |
   | --- | --- |
   | one with the sealed key files and no chip | the files do not open |
   | one with the plain key files and a simulated attestation | its evidence is not of the pinned family |
   | the real one, at a second authority whose policy names another boot | its PCR digest is not in the policy |

7. The real worker opens its session. A gate job goes over the Return Path and must
   come back EXACT, and `acpctl audit verify` must accept the audit log.
8. The VM, its disk and its network are deleted. The resource group stays.

Each daemon accepts the other's chip without the AMD bulletins whose fixes
Azure's hosts do not show yet. `deploy/azure/accept-without.txt` names them, and
the record of each attestation carries them
([ADR 0033](../../../../docs/adr/0033-the-attack-record-in-the-policy.md)).

## Evidence files

`evidence/<UTC time>/` holds, among others:

- `steps.txt`: every step with its result, the two measurements, the two boots and
  the verdict
- `sagvd-identity.json`, `acp-compute-identity.json` and `sealed-files.txt`
- `rogue-sealed-worker.log`, `rogue-worker.log` and `sagvd-otherboot.log`: the
  three refusals
- `job.json`, `audit-verify.json`, `audit-events.jsonl` and
  `audit-public-key.pem`

A good run ends with `PASS:`, what it has shown and the folder of its record.
`check.sh <record>` judges a record brought back earlier in the same way. It
asks that both daemons proved this machine's chip and its boot, that the job was
EXACT, that the three refusals are there, each for its own reason, and that the
audit log verifies and has the refusal before the release. Keys, tokens and
configurations stay on the VM and end with it.

The runs on record are in
[`runs/azure-sev-snp/returnpath-e2e`](https://github.com/vault-genome/evidence/tree/main/runs/azure-sev-snp/returnpath-e2e).
