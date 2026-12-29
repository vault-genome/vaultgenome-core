# gcp-failover: a model leaves a machine under attack

This kit fine-tunes a model on one AMD SEV-SNP machine, attacks that machine,
and has the model come back on a second one: as it was just before the attack,
at the place the operator had named in a signed policy. It has shown:

- From the tripwire's alarm to a restored, gated and confirmed model took
  16.81 s. What was lost is the 9.0 s since the last sealed state
  ([C8](../../../VERIFIABLE-CLAIMS.md#c8)).
- The escrow key is on disk only sealed to the authority's chip, and the
  authority takes the primary's word only with a chip's report of the launch
  measurement the policy pins ([C14](../../../VERIFIABLE-CLAIMS.md#c14)).
- The authority's key files and the sentinel's seed are sealed to their chips,
  and open on no other ([C24](../../../VERIFIABLE-CLAIMS.md#c24),
  [C25](../../../VERIFIABLE-CLAIMS.md#c25)).

The design is [ADR 0012](../../../docs/adr/0012-sentinel-and-policy-driven-failover.md)
with [ADR 0016](../../../docs/adr/0016-escrow-key-sealed-to-the-release-host.md) and
[ADR 0017](../../../docs/adr/0017-limits-on-the-primarys-word.md); the
operator's guide is [Failover](../../../docs/operator/07_failover.md).

## What it needs

- A Google Cloud project with room for two Confidential VMs with AMD SEV-SNP
  (Milan) in one zone, `n2d-standard-8` and `n2d-standard-4`, for about
  15 minutes.
- `gcloud`, signed in; Go and `python3`.

## Run it

```bash
bash scripts/hardware-test/gcp-failover/run.sh <gcp-project> [zone]   # us-central1-c unless given
```

## What it does

1. The standby ([`standby.sh`](standby.sh)) sets up the release authority,
   `sagvd`, and the destination, `acp-bootstrap`, with their key files sealed
   to its chip. The authority makes its escrow key, seals it and wraps it to
   the operator's recovery key; the recovery ceremony is played once.
2. The primary ([`primary.sh`](primary.sh)) seals the sentinel's seed to its own
   chip, fine-tunes generation 0 (Qwen2.5-0.5B-Instruct, LoRA of rank 8, 120
   steps) and starts the sentinel, which seals it. Each genome's key is
   encapsulated to the authority alone, each record carries the chip's report,
   and the outbox is copied to a bucket every 3 s.
3. The operator signs a policy that pins the primary's sentinel key and launch
   measurement and the standby's measurement, and requires a gate of EQUIVALENT.
   `sagvd failover` watches the copy.
4. The primary trains on, to generation 1 (160 steps), and it is sealed.
5. The attack: a tripwire file is touched and the adapter overwritten. The
   sentinel looks at its wires before it seals, so the tampered state is never
   sealed. It signs a compromise report that names generation 1 as the last
   good one, and must exit with 3.
6. The authority records `FAILOVER_DECIDED` and releases that generation's key
   to the standby, which attests with its chip, restores the genome, recomputes
   the sealed fixtures and signs a receipt. `sagvd failover` must exit with 0.
7. The thief: the standby, a machine of another type, plays one who holds the
   sentinel's bare seed. It arms a sentinel there, sends a heartbeat and seals a
   generation 2. Under a second policy the authority must refuse these records
   by the measurement (`MEASUREMENT … not in acceptable set`), take the primary's
   silence as the trigger and decline: exit 3, and no key moves. The *sealed*
   seed file must not open there: `acpctl sentinel identity` exits with 2.
   Machines of one type and firmware have the same launch measurement; among them
   only the sentinel's key tells the primary.
8. Both VMs and the bucket are deleted, also when a step has failed.

The thief's program, [`thief/`](thief/), is built with the kit and is in no
release.

## Evidence files

The kit writes to `evidence/<stamp>/`, which git leaves out. The runs kept are
in [`runs/gcp-failover`](https://github.com/vault-genome/evidence/tree/main/runs/gcp-failover).

| | |
| - | - |
| `standby/` | `report.json`: the failover, with its trigger, generation, gate and times. `audit-events.jsonl`, `audit-verify.json`: the log, verified offline. `escrow-provision.json`, `seal-keys.json`, `failover-verify.txt`: the sealed keys and the signed policy. `rogue-report.json`, `rogue-failover.log`, `stolen-sealed-identity.err`: the thief, refused |
| `primary/` | `sentinel.json`: the compromise report, with the chip's report on it. `sentinel-identity.json`, `sentinel-seal-key.json`: the chip's measurement and the sealed seed. `attack-at.txt` |
| both | `steps.txt`: each step with its exit code and the one wanted. `tsm.txt`, `system.txt`, `console.log` |

A good run ends with `PASS:`, what it has shown and the folder of its record.
`check.sh <record>` judges a record brought back earlier in the same way. It
asks that the primary reported the break-in itself, that the genome's key went
only to the standby of the signed policy, after its chip had been proven, that
the generation the primary sealed last came back there and passed the gate,
that the recovery ceremony gave the authority the same escrow key again, that
the thief got nothing, and that the audit log verifies and, where the record
has its events, shows the steps of the failover in their order. The record
holds no key, seed, token or configuration.

## Scope

Neither machine has a GPU, and one of them is authority and destination
together. A standby with a confidential GPU, one on Intel TDX and the loss of a
whole region have kits of their own:
[`failover-cgpu`](../failover-cgpu/README.md),
[`failover-tdx`](../failover-tdx/README.md),
[`failover-region-loss`](../failover-region-loss/README.md). An intruder with
root on the primary holds the seed and the chip together, and only the
tripwires tell ([Known limits](../../../KNOWN_ISSUES.md#one-standby)).
