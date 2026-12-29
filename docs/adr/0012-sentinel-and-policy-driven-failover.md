# ADR 0012 — The sentinel and policy-driven failover

**Status:** Accepted, 2026-09-15. Extended by ADR 0017, 0041, 0042 and 0043; amended
by ADR 0044 ([A fleet and a rule](0044-a-fleet-and-a-rule-the-ring.md)) for a policy
that names a fleet.

## Context

A machine that runs a model is attacked, or dies, when nobody is at the keyboard.
What it held must come back somewhere else, as it was before anything went wrong,
and nowhere the operator did not choose. Four answers to who decides that are wrong:

- **The model.** One that can move itself is a worm.
- **The machine under attack.** Once it is compromised, its words are the
  attacker's.
- **The release authority, on its own judgement.** A standing capability to move
  keys anywhere is the most valuable thing an attacker could take over.
- **Whoever can write to shared storage.** Escrow public keys are public, so anyone
  can write a genome encrypted to the authority.

## Decision

The operator decides, in advance and in writing, by a signed failover policy. A
sentinel on the primary keeps the state sealed and says when the machine cannot be
trusted any more. The release authority's executor only carries the policy out.

### The sentinel (`acpctl sentinel watch`)

It watches one state, a directory or an Ollama model, and writes to an outbox
directory that the operator replicates. At every tick, in this order, it:

1. **Checks its tripwires.** A path wire fires on any change to a file or tree:
   content, mode, symlink target, an entry added or removed, the path gone. A probe
   wire fires when a command stops exiting 0, fails to run or runs past its timeout.
   The sentinel does not start with a wire it cannot arm.
2. **Seals the state, if it settled into something new.** The state has to stay
   unchanged for `--settle`. Each new state is the next generation of a genome
   chain, whose header names its parent. Its key is encapsulated only to the
   authority's escrow key: the primary keeps nothing that opens what it sealed. The
   signed seal record is the commit point.
3. **Writes a signed heartbeat:** a sequence number that rises across restarts, the
   status (`watching`, `stopped` or `compromised`), the newest generation sealed and
   the number of armed wires.

When a wire fires, the tick seals nothing. The sentinel writes a signed compromise
report (which wires, what they found, when, the newest generation sealed before) and
a last heartbeat, and exits 3; the outbox is closed for good. On SIGINT or SIGTERM
it writes a `stopped` heartbeat and exits 0. Started again it goes on with its
chain, but not in an outbox that holds records it did not sign, or whose newest
genome does not check out. `--parent` continues a restored genome's chain.

### The policy (`acpctl failover issue`, `acpctl failover verify`)

Canonical JSON of schema `vault-genome/failover-policy/v1`, signed with the operator
key that signs the stop list (ADR 0010):

| Field | Meaning |
| --- | --- |
| `serial`, `issued_at`, `not_after` | which policy, and how long it stands |
| `sentinel_public_key` | only records under this key count |
| `standby` | the one destination: TEE kind, endpoint (https), the measurements it must attest |
| `triggers` | `compromise_report`, `heartbeat_timeout_seconds`, or both |
| `quarantine_seconds` | genomes sealed this close to the trigger are not trusted: an intrusion can begin before a wire sees it |
| `max_rpo_seconds` | a genome older than this is not restored |
| `require_gate` | the verdict the standby's receipt must carry: `EQUIVALENT` or `EXACT` |

Later schemas add the standby's own sentinel (v2, ADR 0041), custodians (v3,
ADR 0042), the sentinel's arming (v4, ADR 0043) and a fleet (v5, ADR 0044).

### The executor (`sagvd failover`)

1. **Arms.** It verifies the policy under the operator key pinned in
   `crosscloud.operator_stop`. The policy must stand and be unspent on the verified
   audit log, and the authority must have a verifier for the standby's TEE kind.
2. **Watches the outbox.** Only what verifies under the pinned sentinel key counts.
   Anything else is noted in the report, as is an older heartbeat put back.
   - The timeout runs on the authority's clock, from when it last saw the sequence
     number rise, so no clock skew moves it.
   - The last heartbeat counted is kept beside the audit log. An authority started
     again goes on from it, counts the time from its own start, and counts no lower
     number.
   - A heartbeat further from its own time than the timeout (thirty seconds where
     there is none) is named in the log and moves nothing: the copy of the outbox
     runs late, or two clocks are apart.
   - After a `stopped` heartbeat the executor stands down.
3. **Chooses the genome.** The chain of verified seal records ends at its first gap
   or break. The cutoff is the trigger's time less the quarantine. The newest
   generation sealed by the cutoff whose bundle, header and escrow envelope check
   out is taken; the others are set aside with the reason.
4. **Records the decision** (`FAILOVER_DECIDED`) before any key moves: `failover`,
   or `declined` with the reason (no trustworthy genome, the RPO bound exceeded, the
   policy expired).
5. **Releases the key**, opened from escrow only now, by an attested release
   (ADR 0009) under `stop list ⟶ failover policy ⟶ allow-list`. All three have to
   admit the standby, and the failover policy admits nothing else. The recorded
   policy version reads `…;failover=<serial>;revocation=<serial>`.
6. **Confirms** the standby's TEE-signed receipt against the release, the genome and
   the required gate (ADR 0011). A failed restore is final once the standby's TEE
   signs for it; an unsigned answer is asked again until `-confirm-wait` runs out.
7. **Reports** the release, restore and gate times; `detect_seconds`, from the last
   heartbeat seen, or the sentinel's detection, to the trigger observed;
   `failover_seconds`, from there to the restore confirmed; `rto_seconds`, the sum
   of the two; and `rpo_seconds`, from the genome's sealing to the trigger.

**One policy serial performs at most one failover.** Moving again, including back,
takes a new policy with a higher serial. A declined trigger does not spend a policy.
A serial older than one the host was started under (`POLICY_IN_FORCE`) or acted
under is refused. Under a policy that names a fleet the rule holds for each turn of
the ring.

The standby holds a replica of the outbox in its `genome.bundle_dir`. All of it is
ciphertext, so at a failover only the key moves.

## Consequences

- **No autonomous hop.** Every move to a standby takes a signature the operator made
  in advance. Neither the model nor the primary can choose the destination.
- Whoever can write to the outbox can hide genomes and cut the chain short. They
  cannot plant one, nor forge a report.
- A stop list that stops everything, or revokes the standby's measurement, halts a
  failover on the way, on the record.
- A compromised primary holds its sentinel's key and can lie. ADR 0017 bounds that,
  and the operator can always release a genome by hand
  (`sagvd crosscloud-restore -key-escrow`).
- The sentinel cannot tell a malicious change from training, and what did not reach
  the replica does not exist for the executor: [One
  standby](../../KNOWN_ISSUES.md#one-standby).
- Measured on hardware: a model under attack ([C8](../../VERIFIABLE-CLAIMS.md#c8)),
  a primary gone silent ([C35](../../VERIFIABLE-CLAIMS.md#c35)), policies refused
  for seven reasons ([C22](../../VERIFIABLE-CLAIMS.md#c22)).

## Alternatives

- **Sealing the state at the moment of compromise.** An intruder may have touched
  it.
- **Failing over on any trigger, as often as needed.** That is the standing
  capability an attacker would aim for.
