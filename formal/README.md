# The protocols in ProVerif: what is proven, and under which assumptions

Vault Genome's daemons send each other keys, orders and proofs over networks an
attacker may own. This directory models those protocols for ProVerif 2.05, which
proves for each property that no sequence of messages breaks it, or shows the
attack. There are 160 models with 1035 verdicts, and
[the whole output](https://github.com/vault-genome/evidence/blob/main/proofs/proverif-20261225T111010Z.txt)
is on record. Each protocol has one model of what the daemons run and a variant
for each protection removed or key leaked, which shows what a guarantee rests on.

The decision is [ADR 0032](../docs/adr/0032-the-protocols-in-proverif.md), the
claim [C45](../VERIFIABLE-CLAIMS.md#c45), the method that of
[tacra-verification](https://github.com/TWI-Unified-Model/tacra-verification).

## What is proven

What holds in the model of what the daemons run:

| Part | What is proven |
|---|---|
| [One: the release of a key across clouds](#part-one-the-release-of-a-key-across-clouds) | The key stays secret. It is released only to a key that the destination's verified chip vouched for, is opened once for each release, and is not released after the operator's stop |
| [Two: the Return Path](#part-two-the-return-path) | Vault and worker each admit only the other's chip, for this session. The material and the candidate stay secret, and a verdict is of a candidate that worker made for that job |
| [Three: the sentinel and the failover](#part-three-the-sentinel-and-the-failover) | The key goes only to the standby the operator's policy names, on a report and a generation the sentinel signed and the primary's chip quoted |
| [Four: release by two of three custodians](#part-four-release-by-two-of-three-custodians) | One custodian in the attacker's hands gives no key and sends no standby back to an older generation. A key comes from two decisions open at one time |
| [Five: the word of a custodian](#part-five-the-word-of-a-custodian) | A share goes only to a key the policy names for its custodian, or one that custodian made on its chip. A custodian taken later gives no share whose key it has destroyed |
| [Six: the word of the standby](#part-six-the-word-of-the-standby) | With one standby, a custodian destroys a key only on the standby's answer to its own question |
| [Seven: the chain a standby continues](#part-seven-the-chain-a-standby-continues) | A custodian goes on only with a generation that the standby's sentinel sealed on its chip, after the one restored |
| [Eight: the replacement of a lost custodian](#part-eight-the-replacement-of-a-lost-custodian) | Only the machine the operator named beforehand comes in. The key stays the same and stays secret, though the lost machine's share is the attacker's |
| [Nine: the ring of a fleet](#part-nine-the-ring-of-a-fleet) | The key goes only to servers the operator's policy names, one server goes on in a turn, and nothing is released once the stop has reached the custodians |

## What is assumed

What a part assumes or leaves out beside this stands in that part.

- The attacker is the network: it reads, keeps back, replays and composes any
  message. No primitive breaks; HPKE is an ideal public-key encryption with
  additional data.
- A chip's quote is a signature over the measurement and the challenge. One key,
  `tk`, signs for every genuine chip and stands for the vendor's root. A chip at
  the pinned measurement runs the deployment's code as it was configured.
- A machine in the attacker's hands gives it every key it then holds. Any other
  party is *sound*: it follows the protocol.
- There is no clock. Where time matters a model has phases, one after another;
  the code holds how long they last.
- A model is of the protocol, not of the code. Tests that take each check away,
  and the runs on hardware, tie the two. Nobody outside has reviewed the models
  ([known limits](../KNOWN_ISSUES.md#maturity)).

## How to run it

With ProVerif 2.05 on `PATH`, or named by `PROVERIF=/path/to/proverif`:

    make formal-check    # the models are what gen.py writes, the tables are the run's, the verdicts are the recorded ones
    make formal          # everything ProVerif prints is kept in formal/results/, which git leaves out

The whole takes about eleven minutes: parts one to three under a minute, part
four about six, parts five to eight seconds, part nine about three. The
[`formal` workflow](../.github/workflows/formal.yml) does the same on every push.

| File | What it does |
|---|---|
| `gen.py` | writes every model (`*.pv`) from one template per family, so that two models differ only in the lines that change |
| `verdicts.txt` | holds the tool's `RESULT` lines of the recorded run |
| `check_results.py` | runs ProVerif and compares its verdicts with those, query by query |
| `check_readme.py` | holds each row of the tables below to those, cell by cell; needs no ProVerif |

The tool is built with `./build -nointeract`, which needs only an OCaml compiler,
from `https://proverif.inria.fr/proverif2.05.tar.gz`, sha256
`4871f53c32ab4a04669a060c4886ba5d9080496963fb980a9a62d2c429ceabc4`. The opam
project keeps the same bytes:
`https://opam.ocaml.org/cache/sha256/48/4871f53c32ab4a04669a060c4886ba5d9080496963fb980a9a62d2c429ceabc4`.

## How to read the tables

Each family of models has a table of what stands for what in the code, one of the
queries and one of the verdicts. The letters of the queries belong to their own
family. The first row of verdicts is the protocol as the daemons run it.

| In a table | Means |
|---|---|
| true | proved: no sequence of messages breaks the property |
| false | the tool shows a sequence that does |
| not proved | the tool says `cannot be proved` |
| A ⇒ B | whenever A happens, B has happened before |
| inj A ⇒ inj B | each A has a B of its own: no replay |
| unreachable | the event never happens |
| expected false | the query asks whether the protocol gets that far; false says it does, so the other verdicts are not true of an empty model |
| bold | the verdict the row is there to show |
| (below) | explained in the text under the table |
| (vacuous) | true because the event the query speaks of does not happen in that model |
| (refused) | an alternative the design refuses; the row shows why |

## Part one: the release of a key across clouds

[ADR 0009](../docs/adr/0009-x25519-kem-cross-cloud-key-delivery.md),
[ADR 0010](../docs/adr/0010-operator-stop-and-recorded-refusals.md),
[ADR 0011](../docs/adr/0011-genome-v3-and-attested-self-restore.md),
[ADR 0029](../docs/adr/0029-kem-suites-and-the-cryptographic-profile.md).

| In the model | In the code |
|---|---|
| The source signs a request with a fresh nonce `n` and a decision id | `kms.Coordinator.CoordinateRestore`, `cross_cloud_handshake_request` |
| The destination makes a key pair for that request alone; its chip quotes over the suite, the key and the nonce | `crosscloud.Receiver.HandleHandshakeRequest`, `kms.RecipientChallengeV2` (`"vault-genome xcc-kem-bind v2"`) |
| The source verifies the quote against the challenge it computes itself | `tee.VerifyDetailed` |
| The operator's stop list: signed, with a serial and `stop_all`; one older than the newest on record is refused | `crosscloud.operator_stop`; the policy version `…;revocation=<serial>` |
| The allow-list: `meas_ok` is listed, `meas_bad` is a genuine chip that is not | `kms.AllowListPolicy` |
| The authorization is on the record before the token leaves | `KindKeyReleaseAuthorized` |
| The token, signed: the key encapsulated to the destination's key under the suite it named, the binding as additional data | `key_release_token`, `kms.canonicalWrapAAD` |
| The destination opens it with the key of that request, once, after it has checked the decision and the binding | `Receiver.HandleKeyReleaseToken`, `take` |
| The receipt, quoted by the destination's chip; the source confirms the measurement it released to, the decision and the key id | `receipt.Challenge` (`"vault-genome restore-receipt v1"`), `kms.ConfirmRestore` |

`suite_weak` is any suite the source accepts and the destination made no key for;
the attacker opens it. Not modelled: TLS between the daemons (the channel is the
attacker's), the audit log's hash chain, the life and size of the handshake
table, the allow-list's shape, the gate's verdict in the receipt, the escrow of
the key.

| | Query | Reads |
|---|---|---|
| **S** | `attacker(dek)` | the released key stays secret |
| **A1** | `Opened(d, k) ⇒ Authorized(d, m, p)` | a key the destination opened was authorized for that decision |
| **A2** | `inj Authorized(d, m, p) ⇒ inj Generated(p, n)` | the source authorizes only to a key the destination made for the request, once for each |
| **A3** | `inj Opened(d, k) ⇒ inj Released(t, d, k)` | each opening has a release of its own |
| **P** | `AuthorizedIn(ph1)` unreachable | no authorization once the operator's stop is on the record |
| **R** | `inj Confirmed(d, kid, m) ⇒ inj Restored(d, kid, m)` | each confirmation has a restore the chip vouched for |
| **M** | `Authorized(d, meas_bad, p)` unreachable | no authorization to a chip that is not listed |

| model | what changes | S | A1 | A2 | A3 | P | R | M |
|---|---|---|---|---|---|---|---|---|
| `keyrelease-base.pv` | the release as the daemons run it | true | true | true | true | true | true | true |
| `keyrelease-nobind.pv` | the chip's challenge covers the nonce alone | **false** | true | **false** | true | true | true | true |
| `keyrelease-nosuitebind.pv` | the challenge covers the key and the nonce, not the suite | **false** | true | true | true | true | true | true |
| `keyrelease-sharedkey.pv` | one recipient key for every handshake, leaked after the release | **false** | true | true | **false** | true | true | true |
| `keyrelease-stop-rollback.pv` | the source accepts any stop list the operator ever signed | true | true | true | true | **false** | true | true |
| `keyrelease-receipt-nodecision.pv` | the receipt names no decision | true | true | true | true | true | **false** | true |
| `keyrelease-tee-key-leaked.pv` | the chips' key leaked | **false** | true | **false** | true | true | **false** | true |
| `keyrelease-authority-key-leaked.pv` | the authority's signing key leaked | true | **false** | true | **false** | true | true | true |

Without the key in the challenge the source releases to a key of the attacker's;
without the suite it wraps under one swapped on the wire. A key made for one
handshake leaves a later leak nothing and makes a token good for one opening.
Were an older stop list accepted, the one signed before the stop would lift it.
Without the decision in the receipt, an earlier receipt confirms a later decision.
With the chips' key the attacker is any chip. With the authority's signing key it
feeds the destination a token of its own (A1, A3), and what the authority itself
released stays secret (S).

## Part two: the Return Path

[ADR 0014](../docs/adr/0014-return-path-on-the-record-and-on-hardware.md),
[ADR 0025](../docs/adr/0025-any-hardware-rats-roles-not-cloud-adapters.md).

| In the model | In the code |
|---|---|
| Mutual TLS, which the vault requires: a fresh connection key under the vault's certificate key, authenticated by the worker's | `cmd/sagvd/daemon.go` (`tls.RequireAndVerifyClientCert`); the client certificates of `acp-keygen` |
| HELLO_CLIENT: a fresh nonce and a proposed challenge | `transport.HelloClient` |
| HELLO_SERVER: both nonces, a quote of the vault's chip over the client's nonce and challenge, the derivation context | `transport.HelloServer`, `transcriptServerChallenge` (`"rp-wire-v1.0 SERVER-ATT"`) |
| The worker verifies that quote at the vault's pinned measurement | `verifyPeerRecord` with the client's `Verifier` |
| ATTEST_CLIENT: a quote of the worker's chip over both nonces and the context; the vault verifies it at the worker's pinned measurement and admits the session | `transcriptClientChallenge` (`"rp-wire-v1.0 CLIENT-ATT"`), `server.Config.Verifier` |
| The keys of the frame MAC, from the two nonces and the context | `deriveSessionKeys`, `Conn.Write`, `Conn.Read` |
| The job: the manifest, and the material sealed under the session sealing key with the manifest as additional data | `transport.JobRequest`, `SealedMaterialRef`, `client.Opener`; `keys.session_sealing` |
| The candidate, signed under the worker's registry key | `CandidateOutputFrame.CoverBytes`, `server.Session.verifyWorkerSignature` |
| The verdict, signed by the authority, naming the candidate by digest | `signVerdict` over `Verdict.CanonicalBytes()` |

The attacker holds a certificate the vault accepts. The gate's judgement is the
event `Judged`. Not modelled: TLS's own handshake and record numbers, the
heartbeat and shutdown frames, the audit events, the registry's shape (one key,
`kidW`), the session's deadline.

| | Query | Reads |
|---|---|---|
| **S** | `attacker(payload)` | the sealed material stays secret |
| **C** | `attacker(new cand)` | the candidate stays secret |
| **K** | `attacker(new probe)` | a value sealed under the MAC key stays secret: the MAC keys are not the attacker's |
| **W** | `inj Admitted(mw, nc, ns, ctx) ⇒ inj WorkerQuoted(nc, ns, ctx)` | each admission has a quote of the worker's chip over that session |
| **M** | `Admitted(meas_bad, …)` unreachable | a chip that is not listed is not admitted |
| **V** | `inj VaultVerified(mv, nc, prop) ⇒ inj VaultQuoted(nc, prop)` | each acceptance of the vault has a quote of its chip for that nonce |
| **J** | `inj Judged(mf, cand) ⇒ inj Produced(mf, cand)` | each verdict has a candidate the worker produced for that manifest |
| **I** | `inj Produced(mf, cand) ⇒ inj Issued(mf)` | each candidate has a job the vault issued |

| model | what changes | S | C | K | W | M | V | J | I |
|---|---|---|---|---|---|---|---|---|---|
| `returnpath-base.pv` | the handshake over mutual TLS, as the daemons run it | true | true | true | true | true | true | true | true |
| `returnpath-notls.pv` | the same on an open channel | true | **false** | **false** | true | true | true | true | **false** |
| `returnpath-notls-nononce.pv` | open channel, no nonces in the chips' challenges | true | **false** | **false** | **false** | true | **false** | true | **false** |
| `returnpath-notls-sealing-key-leaked.pv` | open channel, the session sealing key leaked | **false** | **false** | **false** | true | true | true | true | **false** |
| `returnpath-notls-worker-signing-key-leaked.pv` | open channel, the worker's registry key leaked | true | **false** | **false** | true | true | true | **false** | **false** |
| `returnpath-sealing-key-leaked.pv` | the session sealing key leaked | true | true | true | true | true | true | true | true |
| `returnpath-worker-signing-key-leaked.pv` | the worker's registry key leaked | true | true | true | true | true | true | true | true |
| `returnpath-vault-tls-key-leaked.pv` | the vault's TLS certificate key leaked | true | **false** | **false** | true | true | true | true | **false** |
| `returnpath-tee-key-leaked.pv` | the chips' key leaked | true | true | true | **false** | true | true | true | true |

Attestation does not rest on TLS: on an open channel each side still accepts only
the other's chip, and the nonces tie that to this session (W, M, V). TLS gives the
secrecy of the candidate and of the MAC keys, and one job for each session (C, K,
I). The sealing key and TLS each keep the material without the other. The registry
key ties a verdict to the worker on an open channel (J). The chips' key breaks the
admission and nothing that TLS carries.

## Part three: the sentinel and the failover

[ADR 0012](../docs/adr/0012-sentinel-and-policy-driven-failover.md),
[ADR 0017](../docs/adr/0017-limits-on-the-primarys-word.md).

| In the model | In the code |
|---|---|
| The operator's signed failover policy: its serial, the sentinel's key, the primary's measurement, the one standby's measurement | `vault-genome/failover-policy/v1` (`acpctl failover issue`): `serial`, `sentinel_public_key`, `primary.kind`, `primary.measurements`, `standby.measurements` |
| The sentinel seals a generation: the genome key encapsulated to the authority's escrow key, the seal record signed by the sentinel and quoted by the primary's chip | `acpctl sentinel watch --tee`: the escrow envelope, the seal record and its `attestation` |
| The compromise report names the last generation sealed, signed and quoted the same way; it carries a standby, which the executor ignores | the sentinel's compromise report |
| The executor verifies the policy, takes from the outbox only records under the policy's sentinel key with a chip's quote of the primary's measurement, acts on the trigger, and chooses the generation the report names whose bundle hashes to its record | `sagvd failover`: `failover.Parse`, `failover.NewWatcher`, `Choose` |
| The decision is on the record; the key is opened from escrow and released as in part one to the standby the policy names, under the operator's stop list | `FAILOVER_DECIDED`; the release policy `stop list ⟶ failover policy ⟶ allow-list` |
| The standby: the destination of part one | `acp-bootstrap`, `crosscloud.Receiver` |

One generation, one policy serial, one report. Not modelled: the executor's clock
(the quarantine, the RPO bound, the heartbeat timeout, the `stopped` grace, the
policy's validity), the tripwires and how they were armed
([ADR 0043](../docs/adr/0043-the-sentinels-arming-is-on-the-record.md)), and the
word an authority goes on from when it is started again. Two rules are held by the
audit log and by no model: a policy serial performs at most one failover, and an
older serial is refused.

| | Query | Reads |
|---|---|---|
| **G** | `attacker(kg)` | the genome key stays secret |
| **F1** | `Decided(ser, g) ⇒ PolicyIssued(ser)` | each failover is under a policy the operator issued |
| **F2** | `Released(ser, m) ⇒ PolicyNames(ser, m)` | the key is released only to the measurement the policy names |
| **F3** | `Decided(ser, g) ⇒ SentinelReported(g)` | each trigger acted on is a report the sentinel wrote on its chip |
| **F4** | `Chosen(g) ⇒ SentinelSealed(g)` | each generation chosen is one the sentinel sealed on its chip |
| **F5** | `Opened(ser, k) ⇒ Decided(ser, g)` | each opening on the standby follows a decision |
| **P** | `AuthorizedIn(ph1)` unreachable | no release once the operator's stop is on the record |

| model | what changes | G | F1 | F2 | F3 | F4 | F5 | P |
|---|---|---|---|---|---|---|---|---|
| `failover-base.pv` | the sentinel and the failover as the daemons run them | true | true | true | true | true | true | true |
| `failover-seed-leaked.pv` | the sentinel's seed leaked and used off the chip | true | true | true | true | true | true | true |
| `failover-seed-leaked-nopin.pv` | the same, and the policy does not pin the primary's measurement | true | true | true | **false** | **false** | true | true |
| `failover-primary-compromised.pv` | the primary is the attacker's: the seed and its chip's quotes | true | true | true | **false** | **false** | true | (vacuous) |
| `failover-primary-compromised-worm.pv` | the same, and the executor takes the standby from the report | **false** | true | **false** | **false** | **false** | true | (vacuous) |
| `failover-tee-key-leaked.pv` | the chips' key leaked | **false** | true | true | true | true | true | true |

Every record carries a chip's quote of the measurement the policy pins, so a stolen
seed is worth nothing on a machine of another one; without the pin, triggers and
generations can be forged. The attacker of these models has no machine of the
primary's own measurement ([One standby](../KNOWN_ISSUES.md#one-standby)).
A primary in the attacker's hands can trigger a failover and name the generation
(F3, F4), and the key still goes only where the policy says and stays secret. With
the standby taken from the report it would go wherever the primary points. With the
chips' key an impostor stands in for the standby. The models of a primary in the
attacker's hands have no phase after the stop, so their P is vacuous.

## Part four: release by two of three custodians

[ADR 0042](../docs/adr/0042-the-authority-is-a-set-of-custodians.md). In parts
four to eight a decision with a number alone is one of ADR 0042.

### The release of the shares

| In the model | In the code |
|---|---|
| The policy of part three; the standby has the custodians' signing keys | decision 7; `failover.Policy.Custody`, `crosscloud.Config.Custody` |
| The sentinel splits the genome key in three, puts the commitment `commit(k, r)` into the seal record, and seals each share to its custodian's escrow key, bound to the generation, the index and the commitment | decisions 1 to 4; `keyshare.Split`, `escrow.SealShares` |
| A custodian verifies policy, report and seal record, holds its share to the commitment, records its decision, and releases the share as in part one, in a token that names the index and the commitment | decisions 5 and 10; `failover.Executor.custodianFailover`, `vouch`; `CoordinationRequest.Share` |
| The standby holds the shares of two custodians to the one commitment their tokens name, combines them, and holds the key to it | decision 6; `crosscloud.Receiver.takeShares`, `openShare`, `assemble`; `keyshare.Combine` |

Assumed, as Shamir's and Pedersen's theorems give it: two shares of one sharing
give the key; one share, or the commitment, gives nothing. One generation, one
sharing.

| | Query | Reads |
|---|---|---|
| **G** | `attacker(kg)` | the genome key stays secret |
| **F1** | `DecidedBy(i, ser, g) ⇒ PolicyIssued(ser)` | a custodian decides only under a policy the operator issued |
| **F2** | `ReleasedBy(i, ser, m) ⇒ PolicyNames(ser, m)` | it releases its share only to the measurement the policy names |
| **F3** | `DecidedBy(i, ser, g) ⇒ SentinelReported(g)` | it acts only on a report the sentinel wrote on its chip |
| **F4** | `ChosenBy(i, g) ⇒ SentinelSealed(g)` | it chooses only a generation the sentinel sealed on its chip |
| **Q1** | `Opened(ser, k, i, j) ⇒ DecidedBy(i, ser, g) ∧ DecidedBy(j, ser, g′)` | an opening follows a decision of both custodians whose shares were combined |
| **Q2** | `Opened(ser, k, i, j) ⇒ DecidedBy(one, ser, g) ∨ DecidedBy(two, ser, g)` | … of custodian one or two: what is left of Q1 when three is the attacker's |
| **P** | `AuthorizedIn(ph1)` unreachable | no custodian authorizes a release after the stop |
| **P2** | `OpenedIn(ph1)` unreachable | no key is opened after the stop |
| **L** | `OpenedIn(ph0)` unreachable — expected false | a key is opened before it |

| model | what changes | G | F1 | F2 | F3 | F4 | Q1 | Q2 | P | P2 | L |
|---|---|---|---|---|---|---|---|---|---|---|---|
| `custody-base.pv` | the release as the daemons run it | true | true | true | true | true | true | true | true | true | false |
| `custody-one-custodian-compromised.pv` | custodian three is the attacker's: its escrow key and its signing key | true | true | true | true | true | **false** | true | true | true | false |
| `custody-two-custodians-compromised.pv` | custodians two and three are the attacker's | **false** | true | true | true | true | **false** | **false** | true | **not proved** (below) | false |
| `custody-whole-key-to-each.pv` | the whole key escrowed to each custodian (refused), and three the attacker's | **false** | true | true | true | true | **false** | true | true | true | false |
| `custody-stop-reached-two.pv` | the stop has reached custodians one and two, not three | true | true | true | true | true | true | true | **false** | true | false |
| `custody-stop-reached-one.pv` | the stop has reached custodian one only | true | true | true | true | true | true | true | **false** | **false** | false |
| `custody-tee-key-leaked.pv` | the chips' key leaked | **false** | true | true | true | true | true | true | true | true | false |
| `custody-primary-compromised.pv` | the primary is the attacker's: the seed and its chip's quotes | true | true | true | **false** | **false** | true | true | true | true | false |

One custodian in the attacker's hands does not give the key. Its share moves
without a decision on record (Q1), and no key is opened without a sound
custodian's decision (Q2). Two are the threshold, and give everything; a whole key
at each custodian is lost with one. The stop holds a release once it has reached
n − k + 1 custodians, two of three: the third still authorizes (P), and nothing is
opened (P2).

The cell that is not proved claims nothing: with the threshold in the attacker's
hands no stop holds. The tool derives an opening after the stop and does not
rebuild its trace; the same derivation before the stop is L, and there it does.

### The life of a decision

A custodian's decision is open for the span its policy names, and the standby keeps
its share for that span only. So two custodians that each lost sight of the
primary, at different times, do not add up to a failover.

| In the model | In the code |
|---|---|
| A span is a phase, the same for every party: `t0`, then `t1`. A custodian decides (`DecidedIn`) and releases its share in one span | decision 5; `failover.Executor.carryOut`, `closes`, `releaseShare` |
| The standby combines the shares of two custodians in one span (`OpenedIn`) | decision 6; `crosscloud.Receiver.keptUntil`, `expireLocked` |

In the code each party counts by its own clock. That the standby drops a share no
later than its custodian closes the decision rests on the two clocks running at one
rate. Not modelled: a custodian started again, which goes on with the decision on
its log; a share brought again to a standby started again; which of a custodian's
releases a receipt may name.

| | Query | Reads |
|---|---|---|
| **G** | `attacker(kg)` | the genome key stays secret |
| **S** | `OpenedIn(ser, i, j, s) ⇒ DecidedIn(i, ser, s) ∧ DecidedIn(j, ser, s)` | a key assembled in a span is of two custodians that decided in that span |
| **L** | `OpenedIn(ser, i, j, t0)` unreachable — expected false | a key is assembled in the first span |

| model | what changes | G | S | L |
|---|---|---|---|---|
| `custody-life-base.pv` | the life of a decision as the daemons run it | true | true | false |
| `custody-life-share-kept.pv` | the standby keeps a share past its span (refused) | true | **false** | true (below) |
| `custody-life-decision-kept.pv` | a custodian releases in a later span under an earlier decision (refused) | true | **false** | true (below) |

Without the life on either side a key is assembled from two decisions about two
events. L is true in these two rows because the first span ends before two shares
meet; the opening they reach is in the second.

### The standby steps back

The standby names the newest generation it holds whole. A custodian that does not
vouch for it signs a refusal. When so many have refused that the threshold cannot
be reached, two of three, the standby names the generation before.

| In the model | In the code |
|---|---|
| Two generations, `g1` and `g2` after it. In the first span the sentinel's last word names `g1`, so nobody sound vouches for `g2`; in the second a later word names `g2` | decisions 5 and 6 |
| A custodian releases its share of a generation it vouches for (`Custodian`), or signs a refusal that names its request and the key of the standby's handshake (`Refuser`, `RefusedIn`) | `failover.Executor.vouch`, whose finding is a `kms.NotVouched`; `internal/contracts/release_refusal` |
| The standby takes the refusals of two custodians, each bound to its handshake, steps back (`BackIn`), and takes two shares of the generation before (`OpenedIn`) | `crosscloud.Receiver.HandleKeyReleaseRefusal`, `steppedBackLocked`, `name` |

The relation `beyond` — sealed after the sentinel's last word — stands for every
reason not to vouch; what a custodian could not check is no refusal (ADR 0042, *The
generation the standby names*). Not modelled: that a custodian has one word on a
generation, the bound of eight generations, the receipt's account of the step back.
The tests hold these: `step_back_test.go` in `internal/bootstrap/crosscloud`,
`custodian_step_back_test.go` in `internal/vault/failover`.

| | Query | Reads |
|---|---|---|
| **G1**, **G2** | `attacker(kg1)`, `attacker(kg2)` | the keys of both generations stay secret |
| **B1** | `BackIn(g, i, j, s) ⇒ RefusedIn(i, g, s) ∧ RefusedIn(j, g, s)` | the standby steps back only on the refusals of two custodians, each given in that span |
| **B2** | `BackIn(g, i, j, s) ⇒ RefusedIn(one, g, s) ∨ RefusedIn(two, g, s)` | … never without a sound one's: what is left of B1 when custodian three is the attacker's |
| **R** | `OpenedIn(g1, i, j, s) ⇒ BackIn(g2, i′, j′, s)` | the older generation is restored only after a step back in that span |
| **N** | `OpenedIn(g2, i, j, t0)` unreachable | the newer one is not assembled in the first span |
| **L1** | `OpenedIn(g1, i, j, t0)` unreachable — expected false | the older one is restored in the first span |
| **L2** | `OpenedIn(g2, i, j, t1)` unreachable — expected false | the newer one in the second |

| model | what changes | G1 | G2 | B1 | B2 | R | N | L1 | L2 |
|---|---|---|---|---|---|---|---|---|---|
| `custody-back-base.pv` | the step back as the daemons run it | true | true | true | true | true | true | false | false |
| `custody-back-one-custodian-compromised.pv` | one span, in which the sound custodians vouch for both generations; three is the attacker's | true | true | true | true | true | false (below) | **true** | true (below) |
| `custody-back-one-refusal.pv` | the same, and one refusal is enough (refused) | true | true | **false** | **false** | true | false (below) | **false** | true (below) |
| `custody-back-refusal-not-bound.pv` | a refusal names no handshake (refused) | true | true | **false** | **false** | true | true | false | true (below) |

One custodian in the attacker's hands cannot send the standby back: `g2` is
restored, and `g1` never is (L1). Were one refusal enough, it could. A refusal bound
to no handshake would count again in a later span, where nobody refused.

The cells marked "below": the second and third models have one span, in which `g2`
is vouched for, so N is false as it should be, and L2 is true of a span that is not
there. The second span of the fourth model holds the standby alone, because with
custodians in it the tool does not finish; nothing is released there, and L2 is
true. An attack found in a part of a system is an attack on the whole.

### The sentinel's last word, as the standby names it

A custodian's own copy of the outbox may be behind. So the standby names, in every
handshake and under its chip's quote, the latest word of the sentinel's that it
holds; the custodian fetches that file, checks it as its own, and goes by the later
of the two.

| In the model | In the code |
|---|---|
| Two generations in one span; the sentinel's first word names `g1`, a later one `g2`. The attacker chooses which reached each custodian; the standby's comes on a private channel (`sb`) | decision 6 |
| The standby holds its word to the sentinel's key and names the file's digest beside the generation (`Opens`, `Back`) | `restorer.Words`, `kms.RecipientChallengeV3` |
| A custodian takes the file of that digest. If the word in it passes, the custodian vouches or refuses by the later of the two (`last_of`); if not, by its own. Without the file it does neither | `failover.Executor.lastWord`, `kms.HTTPTransport.FetchOutboxWord` |

A word is the generation it names and a sequence number; in the code, a heartbeat
or a compromise report.

| | Query | Reads |
|---|---|---|
| **G1**, **G2** | `attacker(kg1)`, `attacker(kg2)` | the keys of both generations stay secret |
| **W** | `RefusedIn(i, g2, s)` unreachable | no sound custodian refuses the newest generation |
| **B** | `BackIn(g2, i, j, s)` unreachable | the standby does not step back from it |
| **R** | `OpenedIn(g1, i, j, s)` unreachable | the older one is not restored in its place |
| **L** | `OpenedIn(g2, i, j, s)` unreachable — expected false | the newest generation is restored |

| model | what changes | G1 | G2 | W | B | R | L |
|---|---|---|---|---|---|---|---|
| `custody-last-word-base.pv` | the later word reached the standby; which word reached each custodian is the attacker's choice | true | true | true | true | true | false |
| `custody-last-word-one-custodian-compromised.pv` | the same, and custodian three is the attacker's | true | true | true | true | true | false |
| `custody-last-word-not-attested.pv` | the standby gives a word that no chip vouches for, and a custodian given none goes by its own (refused) | true | true | **false** | **false** | **false** | false |
| `custody-last-word-withheld-from-standby.pv` | the later word reached neither the custodians nor the standby | true | true | false | false | false | false |
| `custody-last-word-tee-key-leaked.pv` | the chips' key leaked, and `g2` was sealed after the sentinel's last word | false (below) | true | false (below) | false (below) | false (below) | **true** |
| `custody-last-word-not-the-sentinels.pv` | the same, and the named word is not held to the sentinel's key (refused) | false | **false** | false | false | false | **false** |

While the standby holds the later word, nobody sound refuses the newest
generation. Without the chip's quote an attacker with no key at all turns the
failover back to the older one. The fourth row is the bound: a word withheld from
two custodians and from the standby is not told apart from a word never said.

In the fifth row the refusals and the step back are right (W, B, R): `g2` was sealed
after the last word, is not restored (L), and its key stays secret (G2); the chips'
key gives the key of `g1`, which that word names (G1). In the last row the attacker
names a word of its own and has the key of `g2`.

## Part five: the word of a custodian

Each share is dealt to a key of its own, which the custodian offers in a signed
word and destroys when the share is not needed (decision 4).

| In the model | In the code |
|---|---|
| The policy names the custodian's signing key, its chip's measurement and its standing escrow key | decision 7; `failover.Policy.Custody` |
| The custodian makes a key pair on its chip and names it in a word: the policy's serial, its index, the key the word is signed under, the key offered; signed, and quoted by its chip | `sentinel.Word`, `AttestWord`, `SignWord` |
| The sentinel holds a word to the custodian's signing key and to its chip's report at the pinned measurement, and deals the share to the key offered; with no word, to the standing key | `sentinel.ParseWord` |
| The custodian is taken whole in a later phase: every key it then holds goes to the attacker, a key it destroyed does not | decision 9 |
| Another machine of its image offers keys of its own under another signing key; a genuine chip the policy does not name quotes anything | ADR 0042, *What a word is held to* |

Three shares stand for the three ages of a share: `sh_first`, dealt to the
standing key; `sh_old`, to a key since destroyed; `sh_now`, to a key still held. An
old word put back is among those the sentinel takes. Assumed: a destroyed key cannot
be had back. Not modelled: a word's sequence number, the policy's digest in it, the
suite of the key, what it says the custodian holds, sealing anew after a fault.

| | Query | Reads |
|---|---|---|
| **N1** | `attacker(sh_first)` | the share dealt to the standing key stays secret |
| **N2** | `attacker(sh_old)` | the share dealt to a key since destroyed stays secret |
| **N3** | `attacker(sh_now)` | the share dealt to a key still held stays secret |
| **A** | `Dealt(k) ⇒ Named(k)` | the sentinel deals only to a key the policy names for the custodian, or that custodian named on its chip |
| **L** | `Held(s)` unreachable — expected false | the custodian opens a share dealt to the key of its word |

| model | what changes | N1 | N2 | N3 | A | L |
|---|---|---|---|---|---|---|
| `word-base.pv` | the custodian is taken later, the standing key and the old share's key destroyed | true | true | **false** | true | false |
| `word-key-not-destroyed.pv` | taken later, the old share's key not destroyed | true | **false** | **false** | true | false |
| `word-standing-key-kept.pv` | taken later, the standing key not destroyed | **false** | true | **false** | true | false |
| `word-signing-key-stolen.pv` | never taken; its signing key stolen | true | true | true | true | false |
| `word-signing-key-stolen-nochip.pv` | the same, and no chip's report is asked on a word (refused) | true | **false** | **false** | **false** | false |
| `word-tee-key-leaked.pv` | never taken; the chips' key leaked | true | true | true | true | false |
| `word-tee-key-leaked-nosig.pv` | the same, and no signature is asked on a word (refused) | true | **false** | **false** | **false** | false |
| `word-both-leaked.pv` | the chips' key leaked and the signing key stolen | true | **false** | **false** | **false** | false |

A custodian taken whole gives the one share whose key it still holds: N3 is false
in the first row, as it must be, and one share says nothing of the genome key. The
signature and the chip's report each hold when the other is broken; ask for one,
and breaking that one is enough. The word names the key it is signed under, or the
word of another machine of the image, signed again with the stolen key, would pass.

### A word under the operator's next policy

A share dealt under the policy before stays good under the next. A custodian holds
the word beside it to the custodian that the policy in force names in that place,
its signing key and its chip, not to the serial it was given under
(`failover.Policy.dealtTo`). A sentinel takes a word under its own policy
only.

| | Query | Reads |
|---|---|---|
| **N** | `attacker(sh_old)` | the share dealt under the policy before stays secret |
| **M** | `Matched(k) ⇒ Offered(k)` | a share counts as dealt to the custodian of the policy in force only at a key it made on its chip and offered |
| **L1** | `Matched(k)` unreachable — expected false | a dealing is matched |
| **L2** | `Before(k)` unreachable | false when a word given under the policy before is taken under the next |

| model | what changes | N | M | L1 | L2 |
|---|---|---|---|---|---|
| `word-next-policy.pv` | the next policy names the same custodian | true | true | false | false |
| `word-next-policy-another-machine.pv` | the next policy names another machine in its place | true | true | false | **true** |
| `word-next-policy-another-machine-any-signer.pv` | the same, and a word is taken under the signing key it names itself (refused) | true | **false** | false | false |

With another machine in its place, no word of the first counts: that machine
reports the share it cannot take, and the sentinel seals anew. A word taken under
whatever key it names would make the first machine's key the new custodian's (M).

## Part six: the word of the standby

A custodian destroys the key of a share only when the standby holds a later
generation whole (decision 9). It asks, and the standby answers.

| In the model | In the code |
|---|---|
| The custodian asks under its signing key, with a number of its own, naming the policy and itself | `sentinel.HoldingQuery`, `kms.HTTPTransport.FetchHolding` |
| The standby answers with the newest generation it holds whole; its chip quotes over the policy, who asked, the number and the generation | `sentinel.Holding`, `AttestHolding`; `crosscloud.Receiver.HandleHoldingQuery` |
| The custodian holds the answer to the standby's pinned measurement, to the policy, to itself and to its number | `sentinel.ParseHolding` |
| The endpoint is reached under a certificate of the deployment: the private channel `tls` | the custodian's `crosscloud.transport_tls`; the standby's `http.tls` |
| Another machine of the standby's image says, truly, what the attacker put on its disk; a genuine chip the policy does not name quotes anything | ADR 0042, *What the standby's word is held to* |

One custodian. That "whole" means the bundle's digest is the seal record's is the
standby's own check. Not modelled: how often a custodian may ask, the time in the
answer, the policy's digest, and the count of a fleet's servers by which a custodian
of a ring destroys instead (ADR 0044, decision 8).

| | Query | Reads |
|---|---|---|
| **H1** | `inj Takes(n, g) ⇒ inj SaysStandby(n, g)` | the standby the policy names gave that answer to that number: which machine |
| **H2** | `inj Takes(n, g) ⇒ inj SaysProgram(n, g)` | a machine at the pinned measurement gave it to that number: which program, and now |
| **R** | `Takes(n, g)` unreachable — expected false | a custodian takes an answer |

| model | what changes | H1 | H2 | R |
|---|---|---|---|---|
| `holding-base.pv` | the question and the answer as the daemons exchange them | true | true | false |
| `holding-endpoint-taken.pv` | the attacker holds a certificate the custodian accepts for the standby's endpoint | **false** | true | false |
| `holding-endpoint-taken-nochip.pv` | the same, and no chip's report is asked on the answer (refused) | **false** | **false** | false |
| `holding-endpoint-taken-nononce.pv` | the same, and the answer is not held to the number (refused) | **false** | **false** | false |
| `holding-endpoint-taken-tee-key-leaked.pv` | the same, and the chips' key leaked | **false** | **false** | false |
| `holding-tee-key-leaked.pv` | the chips' key leaked; the endpoint is the standby's own | true | true | false |

Which machine answers rests on the endpoint's certificate alone: a report says
which program answered, not where. Which program, and that it answered this
question, rests on the report and the number. So whoever holds both an accepted
certificate and a machine of the standby's image can have a custodian destroy keys
the standby still needs, and at a failover would be given the shares themselves.

## Part seven: the chain a standby continues

After a failover the standby goes on by itself
([ADR 0041](../docs/adr/0041-a-standby-goes-on-by-itself.md)). Its own sentinel
deals every new key to the custodians in shares, and each custodian records on its
own log the generation that continues the chain (decision 11).

### The custodian that confirmed the restore

| In the model | In the code |
|---|---|
| The policy names the primary's sentinel and measurement, the standby's measurement, and the standby's own sentinel under a key of its own | `failover.Policy`: `standby.sentinel` beside `custody`; one key for both sentinels is refused (`validateStandbySentinel`) |
| A record names the key it is signed under, and the chip quotes over it | `AttestRecord` |
| The standby's sentinel seals the generation after the one released, which is its parent, and deals its key in shares | `acpctl sentinel watch --policy --tee --parent`, once it holds the words of k custodians (`WordsBeforeFirstSeal`) |
| A custodian that decided the failover holds that record to the key of the standby's sentinel, to its chip's report and to the parent it decided for, and records it | `failover.FindCustodianContinuation`; `Executor.RecordContinuation` writes `CHAIN_CONTINUED`, only from a restore the log confirms (`ReadProgress`) |
| It takes its own share of that generation, or reports it | `failover.Keeper` |
| The standby's sentinel has an earlier chain under the same key; another machine of its image seals on the same parent; a genuine chip the policy does not name quotes anything | a machine that was a primary before; what a measurement covers ([C53](../VERIFIABLE-CLAIMS.md#c53), [C54](../VERIFIABLE-CLAIMS.md#c54)) |

The failover ends here at the custodian's decision, the shares go to the escrow
keys, and there is one continuation.

| | Query | Reads |
|---|---|---|
| **G2** | `attacker(kg2)` | the key of the generation the standby's sentinel sealed stays secret |
| **K1** | `ContinuedBy(i, ser, g, p, cm) ⇒ PolicyIssued(ser)` | a continuation is under a policy the operator issued |
| **K2** | `ContinuedBy(i, ser, g, p, cm) ⇒ StandbySealed(g, p, cm)` | the standby's sentinel sealed that generation on its chip, on that parent, under that commitment |
| **K3** | `ContinuedBy(i, ser, g, p, cm) ⇒ DecidedOn(i, ser, p)` | the parent is the bundle that custodian decided for |
| **L** | `Went(ok)` unreachable — expected false | a continuation is recorded |

| model | what changes | G2 | K1 | K2 | K3 | L |
|---|---|---|---|---|---|---|
| `continued-base.pv` | the record as each custodian holds it | true | true | true | true | false |
| `continued-primary-compromised.pv` | the primary is the attacker's: its seed, and its chip's quotes | true | true | true | true | false |
| `continued-primary-compromised-one-image.pv` | the same, and the standby is of the primary's image: one measurement, two sentinel keys | true | true | true | true | false |
| `continued-primary-compromised-one-key.pv` | the same, and the policy gives both sentinels one key (refused) | true | true | **false** | true | false |
| `continued-standby-seed-leaked.pv` | the standby sentinel's seed leaked and used off the chip | true | true | true | true | false |
| `continued-standby-seed-leaked-nochip.pv` | the same, and no chip's report is asked on the record (refused) | true | true | **false** | true | false |
| `continued-tee-key-leaked.pv` | the chips' key leaked | true | true | true | true | false |
| `continued-seed-and-tee-key-leaked.pv` | the seed and the chips' key both leaked | true | true | **false** | true | false |
| `continued-parent-not-checked.pv` | the record's parent is not checked (refused) | true | true | true | **false** | false |
| `continued-one-custodian-compromised.pv` | custodian three's escrow key is the attacker's | true | true | true | true | false |
| `continued-two-custodians-compromised.pv` | the escrow keys of custodians two and three are the attacker's | **false** | true | true | true | false |

A record is the standby sentinel's by its signature and its chip's report
together: K2 falls when both are broken, or when the report is not asked for and
the seed is stolen. A primary in the attacker's hands continues nothing, also with a
standby of its image, because the key tells the two sentinels apart. Without the
parent, an earlier chain under the same key would pass (K3).

### The custodian that follows the others

A custodian that released nothing confirmed no restore. It follows by the words
that stand beside the record's shares: a custodian gives the standby's sentinel a
word only after a restore it confirmed.

| In the model | In the code |
|---|---|
| Custodians one and two carry the failover out and take the standby's receipt (`Confirmed`); only then does each give its sentinel a word. Before any failover each gave one to the primary's | parts four and five |
| The standby's sentinel seals the next generation once it holds both words: each of the two shares to the key its word offers, the third to that custodian's escrow key | `WordsBeforeFirstSeal` |
| Custodian three follows (`FollowedBy`) when the record is under the key and the chip of the standby's sentinel, its parent is a generation of the primary's that it holds the record of, and the words of one and two stand beside the shares: under this policy, each custodian's key and chip, addressed to the standby's sentinel, offering the key its share is dealt to | `failover.FindFollowing`, `Executor.Follow`, `Policy.wordsBeside` |

The roles are the same for any two custodians and the third. The primary's chain
has two generations, and the report names the second.

| | Query | Reads |
|---|---|---|
| **G2** | `attacker(kg2)` | the key of the generation the standby's sentinel sealed stays secret |
| **F1** | `FollowedBy(j, ser, g, p, cm) ⇒ PolicyIssued(ser)` | the follower is under a policy the operator issued |
| **F2** | `FollowedBy(j, ser, g, p, cm) ⇒ StandbySealed(g, p, cm)` | the standby's sentinel sealed that generation on its chip, on that parent, under that commitment |
| **F6** | `FollowedBy(j, ser, g, p, cm) ⇒ PrimarySealed(p)` | the primary's sentinel sealed the parent |
| **F3** | `FollowedBy(j, ser, g, p, cm) ⇒ Confirmed(one, ser, p1) ∧ Confirmed(two, ser, p2)` | custodians one and two each confirmed a restore under that policy |
| **F4** | `FollowedBy(j, ser, g, p, cm) ⇒ Confirmed(one, ser, p) ∧ Confirmed(two, ser, p)` | … of that parent |
| **F5** | `FollowedBy(j, ser, g, p, cm) ⇒ Confirmed(two, ser, p2)` | custodian two confirmed one |
| **L** | `Went(ok)` unreachable — expected false | the follower follows |

| model | what changes | G2 | F1 | F2 | F6 | F3 | F4 | F5 | L |
|---|---|---|---|---|---|---|---|---|---|
| `follows-base.pv` | the follower's checks as they are | true | true | true | true | true | true | true | false |
| `follows-standby-seed-leaked.pv` | the standby sentinel's seed leaked and used off the chip | true | true | true | true | true | true | true | false |
| `follows-tee-key-leaked.pv` | the chips' key leaked | true | true | true | true | true | true | true | false |
| `follows-standby-compromised.pv` | the standby is the attacker's: its seed, and its chip's quotes | true | true | **false** | true | true | **false** | true | false |
| `follows-standby-compromised-words-not-asked.pv` | the same, and the follower takes the record alone (refused) | true | true | false | true | **false** | false | **false** | false |
| `follows-standby-compromised-addressee-not-asked.pv` | the same, and a word counts whichever sentinel it is addressed to (refused) | true | true | false | true | **false** | false | **false** | false |
| `follows-standby-compromised-parent-not-checked.pv` | the same, and the parent is not checked (refused) | true | true | false | **false** | true | false | true | false |
| `follows-standby-and-one-custodian-compromised.pv` | the standby and custodian one are the attacker's | true | true | false | true | false (below) | false | true | false |
| `follows-standby-and-one-custodian-compromised-one-word.pv` | the same, and one custodian's word is enough (refused) | true | true | false | true | false | false | **false** | false |

A standby that is the attacker's altogether can show the follower a record its
sentinel never sealed (F2), on another generation than the one restored (F4); such
a standby holds what was restored anyway. It cannot lead the follower alone: two
custodians confirmed a restore (F3), and the primary sealed the parent (F6). With
custodian one the attacker's too, F3 is false because its word is the attacker's,
and the follower still waits for custodian two, which is sound (F5).

## Part eight: the replacement of a lost custodian

Decision 8, in six families in the order of the act. A name in italics is a
heading of that decision.

### A custodian hears another

| In the model | In the code |
|---|---|
| Custodian two asks with a number of its own; custodian one's answer names the policy, itself, who asked and the number, signed and under its chip's report. Custodian two holds it to the signing key and the measurement the policy names and to its number, whatever policy and place the answer names | `internal/vault/redeal/hearing` |
| Custodian one answers in the first phase and is gone in the second | the loss |

How long a silence has to last is a clock, and not modelled. The attacker can keep
an answer from arriving, so a custodian that lives can be held lost.

| | Query | Reads |
|---|---|---|
| **H** | `Heard(n) ⇒ Answered(n)` | custodian two hears an answer to its number only if custodian one gave it |
| **L0** | `HeardIn(ph0)` unreachable — expected false | it hears custodian one while it is there |
| **L1** | `HeardIn(ph1)` unreachable | it does not once custodian one is gone |

| model | what changes | H | L0 | L1 |
|---|---|---|---|---|
| `heard-base.pv` | the answer as it is | true | false | true |
| `heard-no-number.pv` | an answer names no number and nobody who asked (refused) | **false** | false | **false** |
| `heard-signing-key-stolen.pv` | the lost custodian's signing key was stolen | true | false | true |
| `heard-signing-key-stolen-nochip.pv` | the same, and no chip's report is asked on an answer (refused) | **false** | false | **false** |
| `heard-tee-key-leaked.pv` | the chips' key leaked | true | false | true |

Without the number an old answer would count for ever, and without the report a
stolen key would speak for the dead and keep its place from being filled.

### Who decides, and which machine comes in

| In the model | In the code |
|---|---|
| The policy names the custodians and the next machine of the reserve, by its signing key and its measurement | `custody.reserve` |
| Custodian two holds custodian one lost itself, asks custodian three with a number of its own, and takes its signed and quoted statement that it does too | *Lost*: k holdings by k custodians decide |
| The machine that comes in makes an offer to that number: the policy, the place, the custodian it is for, and a key made on its chip, signed and quoted | *Who comes in* |
| Custodian two deals `ss` to the key offered and to no other | *Re-dealing* |

One sub-share stands for what is dealt and one machine for the reserve. Not
modelled: the order of a longer reserve, the operator's stop before each step.

| | Query | Reads |
|---|---|---|
| **N** | `attacker(ss)` | the sub-share dealt to the machine that comes in stays secret |
| **W1** | `Dealt(i, ser, kr, kn, n) ⇒ PolicyIssued(ser) ∧ Reserve(ser, kr)` | a custodian deals only to the machine the policy names as the next of its reserve |
| **W2** | `Dealt(i, ser, kr, kn, n) ⇒ Offered(kr, kn, n)` | … to a key that machine made on its chip, for that number |
| **D1** | `Dealt(two, ser, kr, kn, n) ⇒ HoldsLost(two, ser, one)` | … when it holds custodian one lost itself |
| **D2** | `Dealt(two, ser, kr, kn, n) ⇒ SaysLost(three, ser, one, n)` | … and custodian three said so too, to that number |
| **L** | `Dealt(i, ser, kr, kn, n)` unreachable — expected false | custodian two deals |

| model | what changes | N | W1 | W2 | D1 | D2 | L |
|---|---|---|---|---|---|---|---|
| `replace-base.pv` | the checks as they are | true | true | true | true | true | false |
| `replace-one-custodian-compromised.pv` | custodian three is the attacker's: its signing key, and its chip's quotes | true | true | true | true | **false** | false |
| `replace-one-custodian-compromised-one-statement-enough.pv` | the same, and another's statement is enough (refused) | true | true | true | **false** | false | false |
| `replace-any-machine-of-the-image.pv` | any machine at the reserve's measurement is taken (refused) | true | **false** | true | true | true | false |
| `replace-reserve-signing-key-stolen.pv` | the reserve machine's signing key was stolen | true | true | true | true | true | false |
| `replace-reserve-signing-key-stolen-nochip.pv` | the same, and no chip's report is asked on an offer (refused) | **false** | true | **false** | true | true | false |
| `replace-tee-key-leaked.pv` | the chips' key leaked | true | true | true | true | true | false |
| `replace-any-number.pv` | a statement and an offer count whatever number they name (refused) | true | true | **false** | true | **false** | false |

A machine the operator did not name does not become a custodian: the signing key
turns away another machine of the image, and the chip turns away whoever stole that
key. One custodian that lies starts nothing (D1). The number makes a statement and
an offer good for now only.

### The operator removes a custodian that answers

A custodian the attacker holds whole goes on answering, so nobody holds it lost.
The operator removes it in the stop list, by its policy, its place and its signing
key.

| In the model | In the code |
|---|---|
| The stop list removes custodian one under its policy, and beside it custodian one under the policy before and another machine of its place, which a reader must not take for it | `internal/vault/revocation` |
| Custodians two and three each read the removal and hold custodian one lost on it; the rest is the family above | *Removed by the operator* |
| Custodian one is the attacker's: its signing key, and its chip's quotes | the case the removal is for |

Not modelled: when a holding on the operator's signature ends, and that a removed
custodian's statement counts in no decision.

| | Query | Reads |
|---|---|---|
| **N**, **W1**, **W2**, **D2**, **L** | the same | as in the family above |
| **O1** | `Dealt(two, ser, kr, kn, n) ⇒ Removed(ser, one, k1)` | custodian two deals only when the operator removed that machine (`k1` is its signing key), in its place, under that policy |
| **O2** | `SaysLost(three, ser, one, n) ⇒ Removed(ser, one, k1)` | custodian three says that it holds custodian one lost only then |

| model | what changes | N | W1 | W2 | O1 | O2 | D2 | L |
|---|---|---|---|---|---|---|---|---|
| `remove-base.pv` | the removal and the checks as they are | true | true | true | true | true | true | false |
| `remove-custodian-three-compromised-too.pv` | custodian three is the attacker's too | true | true | true | true | true | **false** | false |
| `remove-only-elsewhere.pv` | the operator removes only under the policy before, and another machine of the place | true | (vacuous) | (vacuous) | (vacuous) | (vacuous) | (vacuous) | **true** |
| `remove-only-elsewhere-any-signer.pv` | the same, and a removal is taken under whatever key comes with it (refused) | true | true | true | **false** | **false** | true | false |
| `remove-only-elsewhere-any-policy.pv` | the same, and a removal is taken whatever policy it names (refused) | true | true | true | **false** | **false** | true | false |
| `remove-only-elsewhere-any-machine.pv` | the same, and a removal is taken whatever machine it names in the place (refused) | true | true | true | **false** | **false** | true | false |
| `remove-tee-key-leaked.pv` | the chips' key leaked | true | true | true | true | true | true | false |

Only the operator removes: with two of the three custodians the attacker's,
custodian two still deals only on that removal (O1). In the third row nothing is
dealt: L is true, and W1 to D2 are vacuous.

### The shares

| In the model | In the code |
|---|---|
| `share(k, t, p, i)` and `commit(k, t, p)` name the sharing `p`; the first commitment `e0(k, t)` is the same for every sharing of one key | decisions 1 to 3 |
| Custodians two and three each deal their share anew: commitments, and a sub-share for each of the two others, sealed to the key it offered, in one signed message | *Re-dealing* |
| A member checks each sub-share against its dealer's commitments and the commitment to the dealer's share, joins them into its new share, and holds the first of the new commitments to the old first | *Re-dealing* |
| An acceptance names both dealings by digest and the new commitments. A custodian puts its new share in force and destroys the old one when it holds the acceptances of all three | *When the new shares stand*; `replace.Member.Stand` |
| A member gives the standby every share it holds and has checked; the standby takes two of one sharing from two members and holds the key to the first commitment | *A failover during a replacement* |
| Three phases: the old shares held and the dealing done; custodian two's new share in force; custodian three's old share destroyed, and three then taken whole | the order of decision 8 |
| The lost machine's share is the attacker's from the start | NIST SP 800-152, section 10.1 |

The arithmetic is assumed, as the theorems give it: shares of two sharings give
nothing (Wong, Wang and Wing 2002); the sub-shares of two dealers join into a share
of a new sharing of the same key (Desmedt and Jajodia 1997); a sub-share checks only
against its own dealing (Pedersen 1991); two sub-shares of one dealing give the
share dealt.

One generation and one re-dealing, in which a `restriction` has each custodian
accept one new sharing. That at most one of several re-dealings comes to stand, and
that no key is lost on the way, is not modelled: a test of `internal/vault/redeal`
walks every order of acts of small deployments. The code deals every generation a
dealer holds in one dealing, and puts each in force by itself. Not modelled either:
time, the operator's stop.

| | Query | Reads |
|---|---|---|
| **G** | `attacker(kg)` | the genome key stays secret |
| **K** | `Opened(g, x, i, j) ⇒ x = kg` | a key the standby assembles is the key of the generation |
| **C** | `InForce(i, g, cm, n) ⇒ Accepted(one, g, cm, n) ∧ Accepted(two, g, cm, n) ∧ Accepted(three, g, cm, n)` | a custodian puts a new share in force, and destroys the old, only when all three hold checked shares of that sharing |
| **C23** | `InForce(i, g, cm, n) ⇒ Accepted(two, g, cm, n) ∧ Accepted(three, g, cm, n)` | … when two and three do: what is left of C when the machine that came in is the attacker's |
| **C12** | `InForce(i, g, cm, n) ⇒ Accepted(one, g, cm, n) ∧ Accepted(two, g, cm, n)` | … when one and two do: what is left of C when custodian three is the attacker's |
| **U** | `InForce(i, g, cm, n) ∧ InForce(j, g, cm, n′) ⇒ n = n′` | the new sharings put in force are one |
| **L0** | `OpenedOld(ph0)` unreachable — expected false | in the first phase a key is assembled from two old shares |
| **L23** | `OpenedNew(ph1, two, three)` unreachable — expected false | in the second, from the new shares of two and three |
| **L21** | `OpenedNew(ph1, two, one)` unreachable — expected false | … of two and the machine that came in |
| **L31** | `OpenedNew(ph1, three, one)` unreachable — expected false | … of three and the machine that came in |

| model | what changes | G | K | C | C23 | C12 | U | L0 | L23 | L21 | L31 |
|---|---|---|---|---|---|---|---|---|---|---|---|
| `redeal-base.pv` | the replacement as it is; custodian three is taken whole at the end, with its new share | true | true | true | true | true | true | false | false | false | false |
| `redeal-old-share-kept.pv` | custodian three, taken then, still holds its old share | **false** | true | true | true | true | true | false | false | false | false |
| `redeal-sub-share-key-kept.pv` | custodian three, taken then, still holds the key its sub-share came to | true | true | true | true | true | true | false | false | false | false |
| `redeal-taken-before-in-force.pv` | custodian three is taken before it destroys its old share | **false** | true | true | true | true | true | false | false | false | false |
| `redeal-only-the-share-in-force-given.pv` | a member gives the standby only the share it has in force (refused) | true | true | true | true | true | true | false | **true** | **true** | **true** |
| `redeal-sub-share-shown.pv` | an accusation shows everybody the sub-share custodian two dealt the machine that comes in | true | true | true | true | true | true | false | false | false | false |
| `redeal-newcomer-compromised.pv` | the machine that comes in is the attacker's, and no custodian is taken later | true | true | **false** | true | **false** | true | false | false | false | false |
| `redeal-dealer-compromised.pv` | custodian three is the attacker's from the start, and the lost machine's share is nobody's | true | true | **false** | **false** | true | true | false | false | false | false |
| `redeal-dealer-compromised-acceptance-names-no-dealing.pv` | the same, and an acceptance names neither the dealings nor the new commitments (refused) | true | true | false | false | **false** | **false** | false | false | false | false |
| `redeal-in-force-at-once.pv` | a custodian puts its new share in force as soon as it has checked it (refused) | true | true | **false** | **false** | **false** | true | false | false | false | false |

An old share and a new one open nothing (G). The destruction of the old share gives
that; until it, one more custodian taken gives the key.

Whatever the standby assembles is the key of the generation (K), before the new
shares are in force and after, from any two members (L0, L23, L21, L31). That is why
a member gives every share it has checked: with only the one in force, no two would
be of one sharing in the second phase, and a failover would wait.

An old share is destroyed only when all three hold one new sharing (C, U), so a
failure leaves two good shares of one sharing. With the machine that came in, or one
dealer, the attacker's, the key stays secret and the sound members hold one sharing
(C23, C12). An accusation shows one sub-share, which says nothing; at a threshold of
two, a second of the same dealing gives the dealer's share.

### A sub-share that does not check

| In the model | In the code |
|---|---|
| Custodian two's dealing names the offer it deals to, and seals the sub-share to that offer's key | *Re-dealing* |
| A member whose envelope does not open, or whose sub-share does not check, accuses under its signing key: the dealing, and the key it offered. A reader holds that key to the offer, and the offer to the dealing, opens the envelope and checks. A sub-share that checks names the accuser; anything else names the dealer | *A sub-share that does not check* |

One dealer, one member, one sub-share.

| | Query | Reads |
|---|---|---|
| **A1** | `NamedDealer(d)` unreachable | the dealer is not named: true while it is sound |
| **A2** | `NamedAccuser(d)` unreachable | the accuser is not named: true while it is sound |
| **L** | `Took(d)` unreachable — expected false | a sub-share is taken |

| model | what changes | A1 | A2 | L |
|---|---|---|---|---|
| `accuse-base.pv` | the dealer and the member as they are | true | true | false |
| `accuse-dealer-compromised.pv` | the dealer is the attacker's: its signing key and its share | **false** | true | false |
| `accuse-newcomer-compromised.pv` | the member is the attacker's: its signing key, and its chip's quotes | true | **false** | false |
| `accuse-newcomer-compromised-nothing-shown.pv` | the same, and the dealer is named on the accuser's word (refused) | **false** | true | false |
| `accuse-newcomer-compromised-offer-not-named.pv` | the same, and a dealing does not name its offer (refused) | **false** | false | false |

Whoever is named is the one at fault, and the party accused cannot hold the naming
up by silence.

### A re-dealing under the operator's next policy

What a re-dealing made stays good under a policy that names the set it left. A
custodian holds the sharing to the acceptance of every member, each held to the
machine the policy in force names in that place, not to the serial it was given
under (`replace.Named.Inherited`, `failover.InheritedRedealings`).

Not modelled: what a custodian then releases (`failover.Executor.shares`), a
re-dealing that is under way when the policy changes, and that a later re-dealing
deals the chains before the policy anew too. Tests in
`test/integration/custody_next_policy_test.go` hold the last two.

| | Query | Reads |
|---|---|---|
| **M** | `Taken(s) ⇒ Named(i, k) ∧ Accepted(i, k, s)`, in each place | a sharing counts only on the acceptance, in each place, of the machine the policy in force names there |
| **L1** | `Taken(s)` unreachable — expected false | a sharing is taken |
| **L2** | `Before(s)` unreachable | false when a sharing accepted under the policy before is taken under the next |

| model | what changes | M | L1 | L2 |
|---|---|---|---|---|
| `redeal-next-policy.pv` | the next policy names the set the re-dealing left | true | false | false |
| `redeal-next-policy-another-machine.pv` | the next policy names another machine in place one | true | false | **true** |
| `redeal-next-policy-another-machine-any-signer.pv` | the same, and an acceptance is taken under the signing key it names itself (refused) | **false** | false | false |

With another machine in a place, nothing the first accepted counts: those
generations are not released under that policy, the custodians say so in their
words, and the sentinel seals anew.

## Part nine: the ring of a fleet

[ADR 0044](../docs/adr/0044-a-fleet-and-a-rule-the-ring.md),
[ADR 0045](../docs/adr/0045-the-stop-halts-the-ring.md). The policy names a fleet,
here three servers A, B and C, each by its chip and by a sentinel key of its own,
and three custodians hold the genome key in shares.

The tool neither counts nor tells time. That a custodian gives its word to one
server in a turn is a restriction on the traces it considers, and one model takes
that away. That a turn is spent once and a lower serial refused, and the seconds of
the lease and of a silence, are the code's.

A decision with a number alone is one of ADR 0044; in the families of the stop and
of the lease it is one of ADR 0045.

### Choosing and going on, in one turn

| In the model | In the code |
|---|---|
| The policy names A, B and C; A is the primary of the turn | decision 1: `fleet.servers` with `pin` and `sentinel`, `fleet.primary` |
| A's sentinel seals a generation in shares and reports a compromise; a custodian decides on both and on its own share, for this turn (`DecidedBy`) | decision 5 |
| A custodian asks a server, which answers with its chip's quote over a key just made, bound to the custodian's number and the turn, and with a statement under its sentinel key. The custodian holds both to a fleet entry and releases its share to that key (`ReleasedTo`). The attacker says which entry: what holds, holds for every choice | decisions 3 to 5; `sentinel.StatementQuery`, `sentinel.Statement`; the choice is `failover.Board`'s |
| A server that holds one share alone gives it up and says so under its sentinel key and its chip (`GaveUp`); on that the custodian releases the share again, to a fleet server (`ReleasedAgain`) | decision 5; `sentinel.GiveUpAsk`, `sentinel.GaveUp` |
| A server that assembled the key says so under its chip (`Opened`). On that receipt a custodian gives it its word: the policy, the turn, the server, the generation (`WordGiven`), to one server a turn | decision 5; `sentinel.Word` |
| The server goes on when it holds the words of the two custodians whose shares it assembled (`WentOn`) | decision 5; `WordsBeforeFirstSeal` |
| X, a machine of the fleet's image on a chip the policy does not name, runs the server's code with a sentinel key of its own | the `pin` |

One turn, one generation. A server here may still assemble with a share it gave up;
what holds for it holds for one that destroyed the share. Not modelled: that one
decision is open at a time and how long it lives, a custodian's word under its chip
(part five), a server that halts when it hears of another. The template sets
`traceBacktracking` to false, which speeds the search for traces and touches no
proof.

| | Query | Reads |
|---|---|---|
| **G** | `attacker(kg)` | the genome key stays secret |
| **F1** | `DecidedBy(i, ser, t, g) ⇒ PolicyIssued(ser)` | a custodian decides only under a policy the operator issued |
| **F2** | `DecidedBy(i, ser, t, g) ⇒ SentinelReported(t, g)` | … on a report the turn's primary wrote on its chip, for that turn and generation |
| **R** | `ReleasedTo(i, ser, t, x) ⇒ FleetNames(ser, x)` | a share is released, the first time or the second, only to a server the fleet names |
| **O1** | `Opened(ser, t, x, g, k, i, j) ⇒ FleetNames(ser, x)` | a key is assembled only on such a server |
| **O2** | `Opened(ser, t, x, g, k, i, j) ⇒ DecidedBy(i, ser, t, g) ∧ DecidedBy(j, ser, t, g)` | … from the shares of two custodians that each decided on that generation |
| **U** | `ReleasedAgain(i, ser, t, x, y) ⇒ GaveUp(x, i, t)` | a share is released again only when its server said it gave it up |
| **K** | `WordGiven(i, ser, t, x, g) ⇒ Opened(ser, t, x, g, k, a, b)` | a custodian gives its word only to a server that assembled that key in that turn |
| **W1** | `WentOnWith(ser, t, x, g, one) ⇒ WordGiven(one, ser, t, x, g)` | a server goes on with custodian one's word only if one gave it to that server, for that turn and generation |
| **W2** | `WentOnWith(ser, t, x, g, two) ⇒ WordGiven(two, ser, t, x, g)` | the same for custodian two |
| **W** | `WentOn(ser, t, x) ∧ WentOn(ser, t, y) ⇒ x = y` | one server goes on in a turn |
| **L** | `WentOn(ser, t, x)` unreachable — expected false | a server goes on |
| **LU** | `ReleasedAgain(i, ser, t, x, y)` unreachable — expected false | a share is released a second time |

| model | what changes | G | F1 | F2 | R | O1 | O2 | U | K | W1 | W2 | W | L | LU |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `ring-base.pv` | the ring as it is | true | true | true | true | true | true | true | true | true | true | true | false | false |
| `ring-server-seeds-leaked.pv` | the sentinel seeds of B and C leaked and used off their chips | true | true | true | true | true | true | true | true | true | true | true | false | false |
| `ring-stranger-stolen-seed.pv` | X runs with B's seed, stolen | true | true | true | true | true | true | true | true | true | true | true | false | false |
| `ring-stranger-same-image.pv` | the same, and the fleet entry pins no chip (refused) | true | true | true | **false** | **false** | true | true | true | true | true | true | false | false |
| `ring-primary-names-next.pv` | the primary's report, not the policy, names the next server, and it names X (refused) | true | true | true | **false** | **false** | true | true | true | true | true | true | false | false |
| `ring-one-custodian-compromised.pv` | custodian three is the attacker's: its escrow key and its signing key | true | true | true | true | true | false (below) | true | true | true | true | **false** | false | false |
| `ring-word-to-every-server.pv` | a custodian gives its word to every server that shows it a receipt (refused) | true | true | true | true | true | true | true | true | true | true | **false** | false | false |
| `ring-word-not-bound.pv` | a word names no server (refused) | true | true | true | true | true | true | true | true | **false** | **false** | **false** | false | false |

A stolen seed changes nothing, and neither does a stranger of the fleet's image,
because everything a custodian acts on is under the chip the fleet entry pins.
Without the pin, or with the next server named by the primary, the key is assembled
on a machine the operator never named.

One custodian in the attacker's hands is within the threshold for the key (G) and
not for the turn. Its share is used without a decision (O2), and when the two sound
custodians chose different servers each of these holds two words, and two go on (W).
So a server's statement carries the words it went on with, and a server that hears
of another gone on in the same turn at a lower index, or in a later turn, halts.
That they hear of each other in time is the code's.

### A share released twice

The second release alone, with a statement that names the server, the custodian,
the turn and the custodian's decision. The queries U, R and LU are those above. Not
modelled: that the server destroys the share, and a second release after the
decision's life has run out.

| model | what changes | U | R | LU |
|---|---|---|---|---|
| `ring-second-release.pv` | the second release as it is | true | true | false |
| `ring-second-release-seeds-leaked.pv` | the sentinel seeds of B and C leaked and used off their chips | true | true | false |
| `ring-give-up-without-chip.pv` | the same, and the statement is under the sentinel key alone (refused) | **false** | true | false |
| `ring-give-up-forged.pv` | a statement no server signed and no chip reported is taken (refused) | **false** | true | false |

A stolen seed does not give a share up for its server: the statement is under the
chip. In every row the second release goes to a server of the fleet.

### The copies

| In the model | In the code |
|---|---|
| The primary's sentinel seals a generation: the record names the turn, the generation and the bundle's digest (`SealedBundle`) | decision 2; `sentinel.RingTurn` |
| A fleet server keeps a bundle as that generation when the record verifies under the key and the chip of that turn's primary, and the digest is the record's (`CopyKept`) | decision 7; `copies.Copier`, `sentinel.TakeBundle` |

Whoever serves the file is the attacker. Not modelled: that copying removes
nothing, and which files a custodian takes.

| | Query | Reads |
|---|---|---|
| **C** | `CopyKept(t, g, b) ⇒ SealedBundle(t, g, b)` | a fleet server keeps only the bundle that turn's primary sealed as that generation |
| **LC** | `CopyKept(t, g, b)` unreachable — expected false | a copy is kept |

| model | what changes | C | LC |
|---|---|---|---|
| `ring-copy.pv` | the copy as it is | true | false |
| `ring-copy-primary-seed-leaked.pv` | the primary sentinel's seed leaked and used off the chip | true | false |
| `ring-copy-forged.pv` | the bundle is not held to the record's digest (refused) | **false** | false |

### The ring under the stop

| In the model | In the code |
|---|---|
| A custodian releases a share (`AuthorizedIn`), and gives its word on a server's receipt (`WordIn`), only under a stop list of the serial it holds that stops nothing | decisions 3 and 7; `internal/vault/revocation` |
| The sentinel stops on a list that stops everything, verified under the operator's key, whoever brought it (`SentinelStopped`) | decisions 2 and 3; `takeStop` |
| In the second phase the operator has signed the stop, and the custodians it has reached hold its serial | decision 7 |

The turn is that of the first family, with no second release and no server going
on. Not modelled: what a stopped sentinel and hand do, and the lift.

| | Query | Reads |
|---|---|---|
| **G** | `attacker(kg)` | the genome key stays secret |
| **S** | `SentinelStopped(s) ⇒ StopSigned(s)` | the sentinel stops only on a stop the operator signed |
| **P** | `AuthorizedIn(ph1)` unreachable | no custodian authorizes a release after the stop |
| **P2** | `OpenedIn(ph1)` unreachable | no key is assembled after the stop |
| **P3** | `WordIn(ph1)` unreachable | no custodian gives its word after the stop |
| **L** | `WordIn(ph0)` unreachable — expected false | before the stop a custodian gives its word |
| **LS** | `SentinelStopped(s)` unreachable — expected false | the sentinel stops |

| model | what changes | G | S | P | P2 | P3 | L | LS |
|---|---|---|---|---|---|---|---|---|
| `ring-stop.pv` | the stop has reached the three custodians | true | true | true | true | true | false | false |
| `ring-stop-one-custodian-compromised.pv` | custodian three is the attacker's and keeps no stop | true | true | true | true | true | false | false |
| `ring-stop-reached-one.pv` | the stop has reached custodian one only | true | true | **false** | **false** | **false** | false | false |
| `ring-stop-forged.pv` | the sentinel takes one custodian's word for the stop, and custodian three is the attacker's (refused) | true | **false** | true | true | true | false | false |

A move the stop caught in the middle is not completed, also when one custodian
keeps no stop. Where the stop has reached one of three, the other two complete it.
On a custodian's word alone, one in the attacker's hands could stop the ring at
will.

### A later turn, and the operator's next policy

| In the model | In the code |
|---|---|
| What a turn's primary writes names the turn and the policy it stands under; it is of the ring when that policy is the one in force or the one the ring began under (`ofring`) | decisions 1 and 2: `fleet.goes_on`; `sentinel.RingTurn`, `Policy.RingChain` |
| A custodian, in a turn by its own log and under one policy, decides on a report and a generation under that turn's primary's key and chip (`DecidedBy`) | decisions 2, 5 and 6; `ReadProgress` |

What a primary wrote in an earlier turn, under the policy before or in another ring
stays on the wire. The model ends at the decision. Not modelled: that one turn or
serial is later than another, and the policies between the ring's first and the one
in force.

| | Query | Reads |
|---|---|---|
| **F2** | `DecidedBy(i, ser, t, x, g) ⇒ SentinelReported(t, x, g) ∧ PrimaryOf(t, x)` | a custodian decides only on a report the primary of that turn wrote on its chip in that turn |
| **PF** | `DecidedBy(i, ser, t, x, g) ⇒ InForce(ser)` | … under the policy in force |
| **L** | `DecidedBy(i, ser, t, x, g)` unreachable — expected false | a custodian decides |

| model | what changes | F2 | PF | L |
|---|---|---|---|---|
| `ring-second-turn.pv` | the second turn: its primary is B, and A is the attacker's | true | true | false |
| `ring-old-primary-reports.pv` | the same, and every report is held to the server the ring started on (refused) | **false** | true | false |
| `ring-turn-again.pv` | a later turn whose primary is A again | true | true | false |
| `ring-turn-replayed.pv` | the same, and what the primary writes names no turn (refused) | **false** | true | false |
| `ring-next-policy.pv` | the next policy goes on with the ring, on B, and takes A out; A is the attacker's | true | true | false |
| `ring-policy-rolled-back.pv` | the same, and a custodian takes any policy the operator signed (refused) | **false** | **false** | false |
| `ring-next-policy-another-ring.pv` | the same, and a report counts by its turn, whatever policy it names (refused) | **false** | true | false |
| `ring-next-policy-again.pv` | the next policy goes on with the ring in its third turn, on A again | true | true | false |
| `ring-next-policy-turns-anew.pv` | the same, and the policy numbers its turns anew (refused) | **false** | true | false |

Each refused row lets in a report of another turn, under another policy or of
another ring. A policy that numbered its turns anew would have two turns of one
number.

### The lease, and a turn that moved

| In the model | In the code |
|---|---|
| A sentinel at work writes a heartbeat with a number it has not used, under its key and its chip | decision 5; `Heartbeat.Nonce` |
| A custodian answers the heartbeat of its turn's primary with a word: the policy, the turn, the primary, the heartbeat's number (`LeaseWord`) | decisions 2 and 5; `sentinel.Word` |
| The sentinel holds the lease on the words of two custodians that name its policy, its turn, itself and a heartbeat of its own (`Extended`) | decision 5 |
| Shown the words of two custodians that name a later turn, or its own turn and a server before it in the operator's order, it stands down (`StoodDown`) | decision 6; `ParseMovedWord`, `StandDown` |
| In the first phase the custodians are in the first turn, on A; in the second they have taken up the next, on B. A's sentinel still runs then, as if cut off, and so does one on C, after B in that order | decision 5 |

A word counts from the heartbeat it names, not from its arrival. Not modelled: what
a server that stood down does next.

| | Query | Reads |
|---|---|---|
| **E1** | `ExtendedWith(x, t, n, one) ⇒ LeaseWord(one, t, x, n)` | a sentinel counts custodian one's word only if one gave it, in that turn, to that server, for that heartbeat |
| **E2** | `ExtendedWith(x, t, n, two) ⇒ LeaseWord(two, t, x, n)` | the same for custodian two |
| **OP** | `Extended(A, zero, ph1)` unreachable | the first turn's primary holds no lease once the custodians took up the next |
| **SD** | `StoodDown(x, t, tl, y) ⇒ LeaseWord(one, tl, y, n) ∨ LeaseWord(two, tl, y, n)` | a sentinel stands down only for a turn and a server that custodian one or two named |
| **L** | `Extended(A, zero, ph0)` unreachable — expected false | A holds the lease in the first turn |
| **LB** | `Extended(B, next, ph1)` unreachable — expected false | B holds it in the next |
| **LS** | `StoodDown(A, zero, next, B)` unreachable — expected false | A stands down for B and the next turn |
| **LC** | `StoodDown(C, next, next, B)` unreachable — expected false | C stands down for B in the turn they share |

| model | what changes | E1 | E2 | OP | SD | L | LB | LS | LC |
|---|---|---|---|---|---|---|---|---|---|
| `ring-lease.pv` | the lease as it is | true | true | true | true | false | false | false | false |
| `ring-lease-one-custodian-compromised.pv` | custodian three is the attacker's; one and two hold different servers, B and C, for the next primary | true | true | true | true | false | false | false | false |
| `ring-lease-one-behind.pv` | custodian three is the attacker's, and two has not heard that the turn moved | true | true | false (below) | true | false | false | false | false |
| `ring-lease-one-word.pv` | as the second row, and one custodian's word is enough, for the lease and for standing down (refused) | true | true | **false** | **false** | false | false | false | false |
| `ring-lease-replayed.pv` | a word names no heartbeat (refused) | **false** | **false** | **false** | true | false | false | false | false |
| `ring-old-primary.pv` | a word names no turn and no primary, and answers whichever fleet server asks (refused) | **false** | **false** | **false** | (vacuous) | false | false | true (below) | true (below) |

Where two servers went on in one turn, C is shown B's words and stands down (LC).
The third row is the bound: a custodian that has not heard that the turn moved
keeps A at work, with the attacker's word beside its own (OP false), until that
custodian or A is given the words B holds (LS).

With one word enough, the attacker's custodian keeps A at work and stands a primary
down at will. A word that names no heartbeat counts again after the move. A word
that names no turn is given to A by custodians that moved to B, and tells no
sentinel that the turn moved: LS and LC are true, and SD is vacuous.

### A replacement the ring goes on with

| In the model | In the code |
|---|---|
| Custodian one was lost, the next machine of the reserve took its place, and the new sharing is in force | part eight |
| The lost machine is the attacker's from the start: its keys and its old share. Custodian three is taken whole after the re-dealing stood and before the move: its keys and its new share, the old one destroyed | NIST SP 800-152, section 10.1; ADR 0042, *One custodian at a time* |
| B, the primary of the next turn, takes two shares of one sharing, each in a token that names the policy, the turn, the server, the generation, its place and the commitments, and holds the key to the first commitment of the generation's record | decisions 2 and 5; `crosscloud.Receiver` |
| A token carries the lineage of its custodian's set in force. B holds each step of it to the policy, takes the furthest it is shown, and takes a token only from the machine that set has at its place | decision 9; `CustodyLineage`, `Receiver.bring` |
| B's sentinel deals the key of the next generation to the escrow keys of that set | decision 9 |

One move and one re-dealing. A step of a lineage is the acceptances of its three
members; the records that it stands are left out. Not modelled: a re-dealing that
comes to stand within a turn, and what a server does that learns the lineage after
it went on.

| | Query | Reads |
|---|---|---|
| **G1** | `attacker(kg1)` | the key of the generation the move restores stays secret |
| **G2** | `attacker(kg2)` | the key of the next generation stays secret |
| **D2** | `Dealt(e, two) ⇒ e = pk(skE4)` | a server that went on with custodian two's share deals the share of place one only to the machine that came in there |
| **L** | `Dealt(e, two)` unreachable — expected false | such a server deals |

| model | what changes | G1 | G2 | D2 | L |
|---|---|---|---|---|---|
| `ring-redeal.pv` | the next turn as it is | true | true | true | false |
| `ring-redeal-set-resets.pv` | the server and its sentinel hold the policy's own set, so the set does not outlive the turn (refused) | true | **false** | **false** | false |
| `ring-redeal-mid-move.pv` | the ring moves before the re-dealing can be shown, no token carries a lineage, and custodian three is taken after the move | true | false (below) | false (below) | false |
| `ring-redeal-two-of-the-old-set.pv` | custodian three is the attacker's with its old share as well, and the server's copies stop before the replacement | false (below) | false (below) | true | false |
| `ring-redeal-two-of-the-old-set-copy.pv` | the same, and the server's copies reach past the replacement | false (below) | true | true | false |
| `ring-redeal-two-of-the-old-set-copy-goes-back.pv` | the same, and a token that shows the policy's own set takes the server back to it (refused) | false (below) | **false** | **false** | false |
| `ring-redeal-two-of-the-old-set-copy-on-its-face.pv` | the same, and a step a token shows is not held to the policy (refused) | false (below) | **false** | **false** | false |

The set in force outlives the turn: B deals place one to the machine that came in.
Were each turn to deal to the set its policy names, the lost machine would be dealt
its place again.

The third row is a window. A move before the threshold of members has recorded that
the re-dealing stands deals to the set before, the lost machine in it (D2), and
whoever then takes custodian three has that generation (G2), until the custodians
destroy its shares as of any other.

The last four rows are past the threshold: two shares of the old sharing are the
attacker's, and so is the generation the move restores (G1). A server that knows
nothing past the old set seals the next one to it too (fourth row, G2); with
custodian two's share it deals to the set in force (D2). A server whose copies reach
past the replacement keeps the next generation secret even so, because a lineage
moves it forward only, and only as the policy holds it.
