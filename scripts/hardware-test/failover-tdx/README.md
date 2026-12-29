# failover-tdx: a model leaves AMD and comes back on Intel

This is the [failover drill](../gcp-failover/README.md) with the standby on the
other family of CPU TEE. The primary and the authority run on AMD SEV-SNP, the
standby in an Intel TDX Trust Domain, and one policy of the operator's spans both.
The authority takes the primary's word under a report it verifies to AMD's root.
It releases the key on a quote it verifies to Intel's root, with Intel's current
word on the platform, the TDX module and the Quoting Enclave. From the tripwire's
alarm to a restored, gated and confirmed model took 24.09 s
([C21](../../../VERIFIABLE-CLAIMS.md#c21)).

The design is [ADR 0012](../../../docs/adr/0012-sentinel-and-policy-driven-failover.md)
with [ADR 0018](../../../docs/adr/0018-intel-tdx-on-the-return-path.md); the
operator's guides are [Failover](../../../docs/operator/07_failover.md) and
[Intel TDX](../../../docs/operator/runbooks/real-tee-tdx.md).

## What it needs

- A Google Cloud project with room for three Confidential VMs, for about
  15 minutes and a few cents each: `n2d-standard-8` and `n2d-standard-4` with AMD
  SEV-SNP (Milan), and `c3-standard-4` with Intel TDX. The kit tries the zones it
  was given, then others in Europe and America, in rounds until one has room.
- `gcloud`, signed in; Go and `python3`.

## Run it

```bash
bash scripts/hardware-test/failover-tdx/run.sh <gcp-project> [n2d-zone] [tdx-zone]
```

The zone of the AMD machines is `europe-west4-a` and that of the Intel machine
`us-central1-a` unless given.

## What it does

1. The authority ([`authority.sh`](authority.sh)) makes its escrow key and seals
   it, with its other key files, to its own chip.
2. The standby ([`destination-tdx.sh`](destination-tdx.sh)) runs `acp-bootstrap`
   with `tee.provider: "gcp-tdx"`, its TLS key and token sealed to its vTPM. It
   answers the authority over mutual TLS inside the VPC and copies the primary's
   sealed bundles from the bucket itself.
3. The primary ([`primary.sh`](../gcp-failover/primary.sh) of the failover drill)
   fine-tunes Qwen2.5-0.5B-Instruct. The sentinel seals generation 0, then 1. A
   tripwire is touched and the adapter overwritten, and the sentinel signs a
   compromise report that names generation 1 as the last good one.
4. The authority acts under the policy the operator signed before the attack. The
   policy pins the primary's sentinel key and launch measurement and the standby's
   TDX measurement, and requires a gate of EQUIVALENT.
5. The authority records `FAILOVER_DECIDED` and asks the standby for a quote over
   its challenge. It verifies the quote to the Intel SGX Root CA pinned in the
   binary, with Intel's signed TCB info and QE identity, and its measurement
   against the pin. It refuses a domain in debug mode. Then it releases the key.
6. The standby restores the genome, runs the door on its CPUs and signs a receipt
   that carries its quote. The authority confirms it on the record.
7. The three machines and the bucket are deleted, also when a step has failed.

What the machines hand each other goes through the run's private bucket.

## Evidence files

The kit writes to `evidence/<stamp>/`, which git leaves out. The runs kept are
in [`runs/failover-tdx`](https://github.com/vault-genome/evidence/tree/main/runs/failover-tdx).

| | |
| - | - |
| `authority/` | `report.json`: the failover, with its trigger, generation, gate and times. `failover-policy.json`, `verifiers.json`: the signed policy and the pins. `cache-pcs-tdx-*.json`: Intel's TCB info and QE identity as fetched. `audit-events.jsonl`, `audit-verify.json`: the log, verified offline |
| `primary/` | `sentinel.json`: the compromise report under the chip's report. `attack-at.txt` |
| `destination/` | the signed receipt with the TDX quote. `destination-identity.json`: the measurement, with MRTD and RTMRs. `acp-bootstrap.log` |

A good run ends with `PASS:`, what it has shown and the folder of its record.
`check.sh <record>` judges a record brought back earlier in the same way. It asks
that the primary reported the break-in itself, that the genome's key went only to
the standby of the signed policy, after its chip had been proven, that the
generation the primary sealed last came back there and passed the gate, that the
audit log verifies and has the steps of the failover in their order, and that
Intel's documents are kept. The record holds no key, seed, token or
configuration.

## Scope

- The gate is EQUIVALENT, not EXACT: float32 is not byte-identical between AMD's
  processors and Intel's. The way to the same bytes is
  [`integer-door`](../integer-door/README.md).
- The verifier asks Intel's PCS for its word. Without it and without a cache it
  refuses.
- The pin is the image's. A kernel update changes it, and the operator pins the
  standby anew.
- An authority on Intel TDX is
  [`failover-tdx-authority`](../failover-tdx-authority/README.md).
