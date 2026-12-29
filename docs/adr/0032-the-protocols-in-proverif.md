# ADR 0032 — The protocols in ProVerif

**Status:** Accepted, 2026-10-22. Extended by the decisions whose protocols are
modelled with these: ADR 0042
([the authority is a set of custodians](0042-the-authority-is-a-set-of-custodians.md)),
[a fleet and a rule](0044-a-fleet-and-a-rule-the-ring.md) and
[the operator's stop halts the ring](0045-the-stop-halts-the-ring.md).

## Context

Tests of the code and runs on hardware show that each check is there and refuses
what it should. They do not show which substitution a binding stops, which
guarantee a key carries, or that no sequence of messages gets past all the
checks together. A model in ProVerif does. The method is that of
[tacra-verification](https://github.com/TWI-Unified-Model/tacra-verification),
the models of the TACRA protocol.

## Decision

1. **The protocols are modelled in ProVerif, in the tree, under `formal/`.** One
   generator, `formal/gen.py`, writes every model from one template per protocol,
   so that two models differ only in the lines that change. For each protocol
   there is the model of what the daemons run, and one variant for each
   protection removed or key leaked. [`formal/README.md`](../../formal/README.md)
   names the function behind every line.

2. **The verdicts are recorded and checked.** `formal/verdicts.txt` holds the
   tool's `RESULT` lines, and the evidence repository its
   [whole output](https://github.com/vault-genome/evidence/tree/main/proofs),
   unedited. `make formal-check` and the `formal` workflow run ProVerif 2.05 on
   the models and compare, query by query; any difference fails them. A change to
   a protocol changes its model and its verdicts in the same request, or it does
   not merge.

3. **Assumptions and omissions stand beside the verdicts.** The attacker is the
   network and composes any message; no primitive breaks; a chip's quote is a
   signature under one key, which stands for the vendor's root. Not modelled: the
   TLS between the daemons in the key release (the channel there is the
   attacker's), TLS's own handshake on the Return Path, the hash chain of the
   audit log, timeouts, the sizes of tables.

4. **The claim is narrow.** A model proves the protocol as written, not the code
   as shipped. What ties the code to it are the tests that remove each check
   ([ADR 0009](0009-x25519-kem-cross-cloud-key-delivery.md)) and the runs on
   hardware.

### What is modelled

| Protocol | Decided in | Models |
| --- | --- | --- |
| The release of a key across clouds | ADR 0009, 0010, 0011, 0029 | 8 |
| The handshake of the Return Path | ADR 0014, 0025 | 9 |
| The sentinel and the failover | ADR 0012, 0017 | 6 |
| Release by two of three custodians: the shares, the life of a decision, the standby that steps back, the sentinel's last word | ADR 0042 | 21 |
| The word of a custodian, which offers a key for its next share | ADR 0042 | 11 |
| The word of the standby, before a custodian destroys a key | ADR 0042 | 6 |
| The chain a standby continues, and the custodian that follows it | ADR 0042, [a standby goes on by itself](0041-a-standby-goes-on-by-itself.md) | 20 |
| The replacement of a lost custodian by the rest | ADR 0042 | 38 |
| The ring: a server chosen, the copies, the stop, the lease, the next policy | [a fleet and a rule](0044-a-fleet-and-a-rule-the-ring.md), [the operator's stop](0045-the-stop-halts-the-ring.md) | 41 |

Together they are 160 models with 1035 verdicts.

### What each protection carries

In the first three protocols the model of what the daemons run holds every one of
its queries, and the variants say what each guarantee rests on.

| The key release: removed or leaked | What falls |
| --- | --- |
| the recipient key in the chip's challenge | the source releases to a key the destination did not make, and the released key leaks |
| the suite in the challenge | the key leaks under a suite swapped on the wire |
| a new recipient key for each handshake | a later leak exposes the released key, and one token opens on every host |
| the rule that a stop list never goes back | the operator's earlier list lifts the stop |
| the decision in the receipt | an earlier receipt confirms a later decision |
| the chips' key | the released key, the binding and the confirmation |
| the authority's signing key | the destination opens a token of the attacker's; what the authority itself released stays secret |

| The Return Path: removed or leaked | What falls |
| --- | --- |
| the TLS | the candidate's secrecy, the keys of the frame MAC, and one job per session; the admission, the pins and the sealed material stand |
| the TLS, and the nonces in the challenges | the admission and the worker's check of the vault too: a quote serves another session |
| the TLS, and the session sealing key | the sealed material too |
| the TLS, and the worker's registry key | the verdict too: it can be of a candidate the worker did not make |
| the sealing key or the registry key alone | nothing |
| the vault's TLS key | the same as without the TLS |
| the chips' key | the admission |

| The failover: removed or leaked | What falls |
| --- | --- |
| the sentinel's seed | nothing: every record carries the chip's quote |
| the seed, and the policy's pin of the primary's measurement | triggers and generations can be forged |
| the primary itself | it triggers a failover and names the generation; the key still goes only to the standby the policy names, and stays secret |
| the primary, and the standby taken from its report | the key goes where the primary points |
| the chips' key | an impostor stands in for the standby and gets the key |

Two rules of the failover are held by the authority's audit log and are not
established by a model: one failover for one policy serial, and no older serial.

## Consequences

- The `formal` workflow builds ProVerif from its tarball, pinned by digest, and
  checks every push. `make vault-gate` needs no ProVerif; who changes a protocol
  does.
- The models are a specification that a second implementer can write to, with the
  queries as acceptance tests.
- The models are the authors' and have had no outside review
  ([known limits](../../KNOWN_ISSUES.md#maturity)).
- [C45](../../VERIFIABLE-CLAIMS.md#c45) is the claim.

## Alternatives

- **Tamarin.** It serves equally for these properties. The IETF group's models
  are in ProVerif, and the same people read both.
- **A repository of their own.** The model, the verdicts and the code move
  together only in one tree.
- **Models extracted from the code.** There is no practical way to do so for Go.
