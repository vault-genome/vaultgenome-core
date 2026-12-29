# reference-design-01: a bank's model moves to a second region, with the proof

One command plays
[reference design 01](../../../docs/reference-designs/01-tier1-bank-model-continuity.md),
a bank that keeps a fine-tuned model alive across two sites, on two AMD SEV-SNP
Confidential VMs in two regions of Google Cloud. It goes from the seal of the model
to a third party's check of the log. Its report puts what the run measured beside the
figures on record. Only the two rogues it must refuse carry a simulated attestation.
The kit has shown:

- the design from end to end, with four refusals, each with its reason on the
  record ([C41](../../../VERIFIABLE-CLAIMS.md#c41));
- the same on the certified Go Cryptographic Module v1.0.0 with enforcement on
  ([C42](../../../VERIFIABLE-CLAIMS.md#c42)), and with every signature under
  `ecdsa-p384-sha384` ([C43](../../../VERIFIABLE-CLAIMS.md#c43)).

## What it needs

- a Google Cloud project with the Compute and Storage APIs on and room for one
  `n2d-standard-4` and one `n2d-standard-2` Confidential VM (AMD Milan), for about
  ten minutes
- `gcloud`, signed in; Go, `git` and `python3`

## Run it

```bash
./scripts/hardware-test/reference-design-01/run.sh <gcp-project> [zone-a] [zone-b] [profile]
```

| Argument or variable | Default | What it sets |
| --- | --- | --- |
| `zone-a` | `us-central1-c` | the bank's zone |
| `zone-b` | `europe-west4-b,us-east4-b,us-west1-b` | the standby's zone, or a list to try in order |
| `profile` | `general` | the cryptographic profile: `general`, `fips` or `cnsa` ([ADR 0029](../../../docs/adr/0029-kem-suites-and-the-cryptographic-profile.md)) |
| `VG_SIGSUITE` | the profile's | the signature suite: `ed25519`, `ecdsa-p384-sha384` or `ml-dsa-87`, if the profile accepts it |
| `VG_FIPS` | unset | `1` builds every program on the certified module and runs each under `GODEBUG=fips140=only`; the profile is then `fips` or `cnsa` |
| `VG_KEEP_ON_FAILURE` | unset | `1` keeps the machines, the firewall rule and the bucket after a failed run. Delete them yourself |

Not every zone creates an `n2d` guest with SEV-SNP: `us-central1-b`,
`us-central1-c` and `europe-west4-b` do, `us-east1-b`, `us-east4-b` and
`us-west1-b` have refused.

## What it does

The bank ([`bank.sh`](bank.sh)) is `sagvd` and `acp-compute` on one machine, the
standby ([`standby.sh`](standby.sh)) `acp-bootstrap` on the other, and the third
party the machine that runs the kit, with `acpctl`. Files pass through a private
bucket. The one port opened is the standby's 8443, to the bank's internal address.

1. The bank seals its key files to its chip, trains a small model and seals it.
2. Two rogues are refused: a process that has the sealed files but not the chip, and
   a worker with the keys in the clear and the wrong attestation.
3. The operator's job runs over the Return Path. The worker restores the model in
   memory, and the gate is EXACT.
4. The standby's chip attests to the bank, whose allow-list names its measurement.
   `sagvd crosscloud-restore` verifies the report and only then releases the model's
   key.
5. The standby restores the model and signs a receipt with its chip.
   `sagvd crosscloud-confirm` verifies it. `acpctl genome gate` computes every
   sealed fixture again on the standby and finds it EXACT.
6. A release to a machine the allow-list does not name is refused, and so is one
   under the operator's stop.
7. The third party verifies both audit logs with the bank's published key and
   `acpctl` alone, and queries the job's events and its lineage.
8. The machines, the firewall rule and the bucket are deleted, after a failure too.

## Evidence files

`evidence/<UTC time>/` holds `a/` (the bank), `b/` (the standby), `third-party/`,
and `REPORT.md`: the design's steps, the refusals and the figures, each with the
file it comes from.

The kit prints a line that begins with
`PASS: reference design 01 end to end on SEV-SNP` and names the profile, or one that
begins with `FAIL:`. To pass, steps 1 to 7 must be on the record, under the suites
and the module asked for. The record holds no key, seed, token or configuration. Two
TLS keys and the token pass once through the run's private bucket.

The runs on record are in
[`runs/reference-design-01`](https://github.com/vault-genome/evidence/tree/main/runs/reference-design-01).

## Scope

- The bank's authority and worker share one machine;
  [`provision-two-hosts`](../provision-two-hosts/README.md) has two.
- The standby is in a second region, not in a second cloud. Across clouds a model
  moves in [`failover-cgpu`](../failover-cgpu/README.md).
- The bank decides the move. A move after an attack or on silence is a failover:
  [`gcp-failover`](../gcp-failover/README.md),
  [`authority-loss`](../authority-loss/README.md).
- The operator's stop key is made on the bank's machine; in production the operator
  keeps it.
