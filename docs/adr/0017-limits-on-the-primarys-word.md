# ADR 0017 — Limits on the primary's word

**Status:** Accepted, 2026-09-16. Extends ADR 0012 ([The sentinel and policy-driven
failover](0012-sentinel-and-policy-driven-failover.md)).

## Context

The release authority trusts the primary's sentinel by its key: a record that
verifies under the pinned key counts, and nothing else does (ADR 0012). That keeps
an outsider from adding a genome. It does not limit what the key itself can say.
Whoever holds the sentinel's seed, on the primary or off it, could keep the
heartbeats coming, so that no failover happens; report `stopped`, so that the
authority stands down for good; or put records in the outbox that the authority
takes as the sentinel's.

## Decision

Three limits, each in the operator's signed policy and each on the record.

1. **The chip's word over every record.** With `--tee` the sentinel asks the
   primary's TEE for a report over every record it writes. `REPORT_DATA` is bound to
   the record's canonical form without signature and report, and the signature then
   covers the report too. A policy that pins the primary (`primary.kind`,
   `primary.measurements`; for a simulated one also its attestation key) takes from
   the outbox only records whose report verifies under the authority's own anchors
   for that kind, at a pinned measurement. Any other record is ignored, noted once,
   and does not count as a sign of life.

   | Record | Where the chip does not vouch for it |
   | --- | --- |
   | heartbeat | it is not written |
   | seal record | the seal is not committed |
   | compromise report | it is written all the same: the silence that follows fails over anyway |

   `acpctl sentinel identity` prints what the operator pins, and
   `acpctl failover issue` takes it (`--primary-kind`, `--primary-measurement`,
   `--primary-attestor-pub`). `FAILOVER_DECIDED` records the measurement
   (`primary_measurement_hex`).

2. **`stopped` stands the authority down only for a grace.** A sentinel that said
   `stopped` and is not back watching within `triggers.stopped_grace_seconds`
   (`--stopped-grace`) is a trigger of its own, `stopped-overdue`. With 0 `stopped`
   is honored indefinitely.

3. **Nothing past the sentinel's last word.** The trigger's own record, the
   compromise report or the last heartbeat, names the last generation the sentinel
   sealed and its bundle digest. A record past that generation is set aside. Where
   the outbox holds that generation as another bundle, nothing in it is trusted, and
   the failover is declined on the record. Under a policy that pins the primary, the
   chosen seal record must carry the chip's report as well. So the chip pins the tip
   of the chain, and the hash chain pins every generation before it.

## Consequences

- A stolen seed used on a machine of another measurement is silence, and silence
  is a trigger. On two SEV-SNP machines of different types a rogue sentinel with
  the stolen seed, attesting with the standby's real chip, was declined on the
  record ([C14](../../VERIFIABLE-CLAIMS.md#c14)). Machines of one type and
  firmware share the measurement: among them only the seed tells the primary
  ([One standby](../../KNOWN_ISSUES.md#one-standby)). A fleet's policy pins the
  chip as well ([ADR 0044](0044-a-fleet-and-a-rule-the-ring.md)).
- An intruder with root inside the primary's guest holds the seed and the chip, and
  is believed until a wire fires or they stop. The wires, the quarantine and the
  standby's gate are the defenses against what they seal ([One
  standby](../../KNOWN_ISSUES.md#one-standby)).
- A maintenance stop longer than the grace is a failover, unless the operator issues
  a policy that allows it.
- Generations sealed without `--tee` have no report and are set aside under a policy
  that pins the primary. Start the sentinel with `--tee` on a fresh chain
  (`--parent`) before pinning.
- On SEV-SNP each record carries a report of 1,184 bytes, base64 in JSON. The
  authority verifies one for each new heartbeat, from the VCEK cache after the first.
  The verifier is the registry's entry for the primary's kind.
- With the VCEK cache empty and AMD's KDS out of reach the authority counts no
  heartbeat. A watch that has counted none waits for its first: it sees neither a loss
  nor a report of an intrusion. One that has counted some takes the primary for silent
  when its chip comes back at another firmware, whose certificate has to be fetched.
  Fill the cache when the policy is armed ([Failover](../operator/07_failover.md)).

## Alternatives

- **Attesting the sentinel's key once, when it is pinned.** That says nothing about
  who uses it later.
- **A challenge from the authority for each heartbeat.** The primary would have to
  be reachable, and the outbox is a replicated directory by design. A report bound
  to the record's content, with a rising sequence number and the primary's
  timestamp, is enough for a record that is only read forward.
- **`stopped` as a trigger at once.** It punishes every maintenance stop.
- **Declining whenever the chain holds anything past the last word.** Whoever writes
  the replica can always hide a generation, never add one. Setting the extra records
  aside keeps continuity; trust ends where the named generation is replaced.
