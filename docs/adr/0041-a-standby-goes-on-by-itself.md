# ADR 0041 — A standby goes on by itself

**Status:** Accepted, 2026-11-18. Extends ADR 0012 ([The sentinel and policy-driven
failover](0012-sentinel-and-policy-driven-failover.md)). Under a policy with a
fleet, ADR 0044 ([A fleet and a rule](0044-a-fleet-and-a-rule-the-ring.md)) and
ADR 0045 take the place of decisions 1 and 4.

## Context

After a failover the standby holds the last generation, restored, judged by its gate
and at rest. For the work to go on, something has to start the training there and
seal what it produces, the model has to answer while it trains, and the authority
has to know that what the standby seals continues the chain it released.

## Decision

1. **The destination runs one command after a restore its gate passed.** It is
   `genome.after_restore` in the configuration of `acp-bootstrap`:

   ```json
   "after_restore": {"command": ["/usr/local/bin/go-on", "{genome}", "{bundle}", "{generation}"],
                     "env": ["KEY=VALUE"], "timeout_seconds": 60}
   ```

   `{genome}` is the restored tree, `{bundle}` the bundle in `bundle_dir` it was
   restored from, `{generation}` its number.
   - The command runs once, after the receipt is signed and kept, so the authority's
     confirmation does not wait for it. A daemon that restarts does not run it
     again.
   - A restore that failed, or whose gate said FAIL, runs nothing. The section is
     refused unless `genome.gate` is set and `required`.
   - Its exit status, start and duration stand on the restore's record
     (`GET /v1/genome/restores`) while the daemon runs, not in the receipt.
   - What it leaves running is not waited for. A command that ended with status 0 is
     done; `left_running` says that a process it started still held its output open
     a few seconds later.
   - It has the standing of the gate's command, and gets no key. Whoever can edit
     this configuration decides what both of them run.

2. **A sentinel started with a parent does not seal the parent's state again.**
   Under `--parent` a new state is held to the parent's payload digest as well as to
   the last generation of its own outbox. The digest covers paths and bytes and
   nothing else, so a restored tree has its parent's. The first generation of a
   standby's outbox is the first state that differs from what was restored.

3. **The model answers on the machine it lives on.**
   `vg-genome answer --genome DIR --base BASE --listen HOST:PORT --token-file FILE`
   is a process beside the training, on the primary and on a standby that has become
   one. It opens the genome as the gate's door does: the fixtures and the adapter
   against `genome.json`, the base against the manifest, the recipe's seed and
   thread count pinned. It does not start on a genome that fails any of it.

   | Call | What it does |
   | --- | --- |
   | `POST /v1/answer` with `prompt` and `max_new_tokens` | continues the prompt greedily and returns the text, the token ids and the genome they came from: the adapter's SHA-256 and the step training stood at |
   | `GET /v1/answer/genome` | names the genome the next answer comes from |
   | `vg-genome answer --genome DIR --base BASE --prompt P` | gives the same answer once, without a listener |

   When training puts the next genome in the directory, the process opens it under
   the same checks. A state that fails them is not served: the one before it goes on
   answering, and its answers carry `stale`.

   On one pinned runtime and one arithmetic the same prompt and genome give the same
   tokens, so an answer can be recomputed from the sealed generation that holds its
   adapter. The idle threads of the process sleep and leave the cores to the
   training (`OMP_WAIT_POLICY=PASSIVE`, unless the operator set the variable).
   `sagvd` holds no model and takes no prompt.

4. **The policy names the standby's sentinel, and the authority records the chain it
   continues.** The schema `vault-genome/failover-policy/v2` adds
   `standby.sentinel`: the key the standby's own sentinel signs under, and the
   measurements its records must be attested at by the standby's TEE. Machines of
   one image attest one measurement. So the report says that such a machine made the
   record, and the key, sealed to the standby's chip and never the primary's, says
   which one. It is made on the standby before the operator signs
   (`acpctl failover issue`, `--standby-sentinel-pub`,
   `--standby-sentinel-measurement`).

   Under such a policy `sagvd failover` goes on after the confirmed restore. In the
   standby's outbox (`-standby-outbox`, a replica like the primary's) it reads one
   record, the seal record of the generation after the one released, and takes it
   when all of this holds:
   - it verifies under the standby sentinel's key
   - it names the released bundle as its parent
   - it carries a report of the standby's TEE at a pinned measurement
   - under one authority, its bundle and escrow envelope check out, and the key is
     escrowed to it
   - under custodians, its shares check out: a custodian does not look for the bundle

   The audit log gets `CHAIN_CONTINUED`, once: the policy, the failover's decision,
   the standby's sentinel and measurement, the generation, its bundle and its
   parent, and the record's digest. A record that fails a check is set aside, noted
   once and waited past. The authority watches the standby's heartbeat as it watched
   the primary's. A trigger there is recorded as `FAILOVER_DECIDED`, `declined`: it
   releases nothing and ends the run with exit code 3.

5. **What stays the operator's.** Every key that moves still moves under a policy
   the operator signed and under the stop list. One policy serial performs at most
   one failover: the standby that has become the primary is watched, and is not
   moved from, until a policy with a higher serial names where to. The standby's
   sentinel key, its worker's key and the pins of both exist before the failure.

## Consequences

- After a failover a person is needed for the next policy and for nothing else.
- An authority that restarts after the failover goes on from its audit log, under
  the same policy only (its serial and digest) and only where the log confirms the
  restore.
- If the standby's sentinel never starts, the authority waits for its first
  heartbeat and says so. A command that failed is on the standby's record, not on
  the authority's.
- What the standby trains before its first seal is as unprotected as any state
  between two generations: a standby lost then comes back from the generation it
  restored.
- Answers equal the primary's token for token where the gate says EXACT. Where it
  says EQUIVALENT they may part where two tokens are close. The answer names the
  genome, not the machine.
- An answer is computed without a cache, in the arithmetic of the fixtures: the
  longer the text, the more its next token costs.
- `answer` speaks plain HTTP and does not start off loopback without a token.
  Accounts, limits and TLS are the deployment's.
- The stop list stops keys and gate jobs. It does not stop a training process, a
  sentinel or `answer` that already run on a standby ([One
  standby](../../KNOWN_ISSUES.md#one-standby)).
- Measured on three SEV-SNP machines in two regions:
  [C62](../../VERIFIABLE-CLAIMS.md#c62).

## Alternatives

- **A unit of the host that watches for the receipt and starts the rest.** The rule
  "not when the gate failed" would live in a script nobody tests.
- **The authority's gate job as the answer.** It asks the genome's own prompts and
  takes no question a person has.
- **The standby's sentinel under the primary's key.** The key would have to leave
  the chip it is sealed to, and a record would not say which machine sealed it.
