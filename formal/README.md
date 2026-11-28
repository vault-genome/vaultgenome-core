# The protocols in ProVerif: the proofs, the attacks and the assumptions

The formal models of the protocols the daemons run, written for ADR 0032 the way the TWI SIG's
[tacra-verification](https://github.com/TWI-Unified-Model/tacra-verification) holds the models of
TACRA: `gen.py` writes every model from one template, so that the variants differ only in the lines
that change between them; `results/` holds the ProVerif 2.05 output, unedited, of the recorded
run; `check_results.py` runs the tool and compares its verdicts, query by query, with that run;
`check_readme.py` holds every row of the tables below, cell by cell, to that run.
A change to a protocol that changes a verdict fails `make formal-check` and the `formal` workflow,
and so does a table that says something else than the run.

Eight parts, in this directory: the cross-cloud key release of ADR 0009, 0029, 0010 and 0011
(eight models), the Return Path handshake of ADR 0014 and 0025 (nine models), the sentinel and
the failover of ADR 0012 and 0017 (six models), the custody of ADR 0042 — the release of a
genome key by two of three custodians (eight models), the life of a custodian's decision
(three), the standby that steps back from a generation the custodians do not vouch for (four)
and the sentinel's last word as the standby names it (six) — the
word of a custodian, by which each of its shares goes to a key of its own (eight models, and
three of a word under the operator's next policy), the word of the standby, by which a custodian
destroys no key the standby could still need (six models), the chain a standby continues
under custodians, as each of them records it (eleven models) and as a custodian that released
nothing follows it (nine), and the replacement of a lost custodian by the rest — a custodian
hears another (five models), who decides and which machine comes in (eight), the operator removes
a custodian that answers (seven), the shares made anew (ten), a sub-share that does not check
(five) and the shares made anew under the operator's next policy (three): one hundred and
nineteen models, 782 recorded verdicts (`results/proverif-20261122T160349Z.txt`; the runs of
2026-10-22 over the first three parts, which claim C45 names, of 2026-11-18 14:55Z, 17:55Z and
19:39Z over the first four, five and six, of 2026-11-19 14:12Z over the seven, 15:17Z with the
word under the next policy and 17:57Z with the life of a decision and the step back, of
2026-11-20 04:44Z with the sentinel's last word, 06:11Z with the custodian that follows, 11:48Z
with the replacement, its acceptances then in an order, 13:35Z with an answer that a custodian is
there still held to the asker's own policy and 15:05Z with that answer held under whatever policy
it names, and of 2026-11-22 13:23Z with the shares made anew under the operator's next policy,
are kept beside it, and their 185, 265, 305, 330, 385, 397, 438, 474, 546, 724, 724, 724 and 733
verdicts are in the new run line for line).

## The key release: what is modelled, and where it is in the code

| In the model | In the code |
|---|---|
| The source signs a request with a fresh nonce `n` and a decision id | `cross_cloud_handshake_request` (`HandshakeNonce`, `DecisionID`, `RequestID`, `KEMSuites`), signed by the authority's key; `kms.Coordinator.CoordinateRestore` |
| The destination generates a recipient key `hk` for that request alone, and its chip quotes over `h((label_bind, suite, pk, n))` | `crosscloud.Receiver.HandleHandshakeRequest`: `suite.GenerateRecipientKey`, `remember(RequestID, …)`, `localTEE.Quote(kms.RecipientChallengeV2(suite, pub, nonce))` — SHA-512 over `"vault-genome xcc-kem-bind v2"`, the suite, the key and the nonce |
| The source verifies the quote under the challenge it recomputes from the key and suite it received and its own nonce | `tee.VerifyDetailed(verifier, evidence, RecipientChallengeV2(suite, recipientPub, nonce))` |
| The operator's stop list: signed, a serial, `stop_all`; the source refuses a list older than the newest serial on its record | ADR 0010; `crosscloud.operator_stop`; the policy version `…;revocation=<serial>` |
| The allow-list on the verified measurement: `meas_ok` listed, `meas_bad` a genuine chip the operator did not list | `kms.AllowListPolicy.AuthorizeKeyRelease` |
| The authorization on the record before the token leaves | `KindKeyReleaseAuthorized`, emitted before dispatch |
| The token: signed; the key encapsulated to `pk` under the suite the answer named, with the binding as additional data | `key_release_token`: `WrappedKey.Suite`, `Ciphertext`, `AAD = SHA-256(TokenID ‖ DestinationMeasurement ‖ KeyID)`; `kms.canonicalWrapAAD` |
| The destination opens under the key of that request only, once, after the decision and the binding check | `Receiver.HandleKeyReleaseToken`: `VerifySignature`, `take(RequestID)` (single use), the `DecisionID` check, the AAD recomputed, `suite.Unwrap` |
| The receipt, quoted by the destination's chip over `h((label_rcpt, receipt))`; the source confirms the measurement it released to, the decision and the key id | `receipt.Challenge` — SHA-512 over `"vault-genome restore-receipt v1"` and the receipt; `kms.ConfirmRestore` |

Abstractions: the symbolic model (the attacker is the network and composes messages, and no
primitive breaks); a chip's quote is a signature with the chips' key `tk` — one key for every
genuine chip, standing for the vendor root — over the measurement and the challenge; HPKE is an
ideal public-key encryption with additional data; `suite_weak` is any suite the source accepts and
the destination did not generate its key for, and the attacker opens it. Not modelled: the TLS
between the daemons (the channel is the attacker's here, which is stronger than the deployment),
the hash chain of the audit log, the handshake table's TTL and size, the allow-list's shape, the
gate verdict the receipt carries, the escrow of the key before the release.

## The queries, in the order the tool prints them

| | Query | Reads |
|---|---|---|
| **S** | `attacker(dek)` | the released key stays secret |
| **A1** | `Opened(d, k) ⇒ Authorized(d, m, p)` | a key the destination opened was authorized by the source for that decision |
| **A2** | `inj Authorized(d, m, p) ⇒ inj Generated(p, n)` | the source authorizes only to a key the honest destination generated for the request, once per key |
| **A3** | `inj Opened(d, k) ⇒ inj Released(t, d, k)` | every opening corresponds to one release: no replay |
| **P** | `AuthorizedIn(ph1)` unreachable | no authorization once the operator's stop is on the record |
| **R** | `inj Confirmed(d, kid, m) ⇒ inj Restored(d, kid, m)` | every confirmation corresponds to one restore the chip vouched for |
| **M** | `Authorized(d, meas_bad, p)` unreachable | no authorization to the unlisted chip |

## The verdicts: the key-release models

| model | what changes | S | A1 | A2 | A3 | P | R | M |
|---|---|---|---|---|---|---|---|---|
| `keyrelease-base.pv` | the release as the daemons run it | true | true | true | true | true | true | true |
| `keyrelease-nobind.pv` | the challenge covers the nonce alone (the derivation ADR 0009 replaced) | **false** | true | **false** | true | true | true | true |
| `keyrelease-nosuitebind.pv` | the v1 challenge of ADR 0009: the key and the nonce, not the suite | **false** | true | true | true | true | true | true |
| `keyrelease-sharedkey.pv` | one recipient key for every handshake, leaked after the release | **false** | true | true | **false** | true | true | true |
| `keyrelease-stop-rollback.pv` | the source accepts any list the operator ever signed | true | true | true | true | **false** | true | true |
| `keyrelease-receipt-nodecision.pv` | the receipt names the key and the measurement, not the decision | true | true | true | true | true | **false** | true |
| `keyrelease-tee-key-leaked.pv` | the chips' attestation key has leaked | **false** | true | **false** | true | true | **false** | true |
| `keyrelease-authority-key-leaked.pv` | the authority's signing key has leaked | true | **false** | true | **false** | true | true | true |

What the rows show. The key binding in the challenge is what keeps the released key from a
network attacker (second row: without it, the attacker puts its own key in the destination's
answer and the source releases to it). The suite in the challenge is what keeps a suite the source
accepts from being swapped in on the wire (third row: the key is still the destination's, and the
key still leaks — the source wraps under a suite the destination did not generate its key for;
ADR 0029 bound the suite for this). A recipient key made for one handshake and dropped after it
is what gives a later leak nothing (fourth row), and it is also what makes a token good for one
opening: with one key on every host, one token opens on each (A3). The stop list's no-rollback
rule is the whole of the stop (fifth row: without it the list the operator signed before the stop
lifts it). The decision in the receipt is what ties a confirmation to one restore (sixth row:
without it a receipt of an earlier restore of the same key confirms a later decision). The two
last rows are the assumptions: a leaked chip key breaks everything, which is what the protocol
rests on; a leaked authority key lets the attacker feed the destination a token of its own (A1,
A3) and does not expose the key the honest authority released (S).

## The Return Path handshake: what is modelled, and where it is in the code

| In the model | In the code |
|---|---|
| The worker opens a mutual-TLS connection to the vault with its certificate; the vault requires one | `cmd/sagvd/daemon.go` (`tls.RequireAndVerifyClientCert`), the client certificates of `acp-keygen`; abstracted as a fresh connection key sent under the vault's certificate key, authenticated by the worker's |
| HELLO_CLIENT: a fresh nonce and a proposed challenge | `transport.HelloClient` (`ClientNonce`, `ProposedChallenge`) |
| HELLO_SERVER: the nonce echoed, the vault's nonce, the vault's chip quote over `h((labelS, nc, prop))`, the derivation context | `transport.HelloServer`; `transcriptServerChallenge` — SHA-256 over `"rp-wire-v1.0 SERVER-ATT"`, the client nonce and the proposed challenge |
| The worker verifies the vault's quote at the vault's pinned measurement | `verifyPeerRecord` with the client's `Verifier` configured for the vault's family and measurement |
| ATTEST_CLIENT: the worker's chip quote over `h((labelC, nc, ns, ctx))`; the vault verifies it at the worker's pinned measurement and admits the session | `transcriptClientChallenge` — `"rp-wire-v1.0 CLIENT-ATT"`, both nonces and the context; `server.Config.Verifier`, "configured with the worker's expected Measurement" |
| The frame MAC keys: HKDF over the two nonces and the context | `deriveSessionKeys` (IKM = client nonce ‖ server nonce, salt `"rp-wire-v1.0 hkdf-salt"`, info `"rp-wire-v1.0 session-mac"` ‖ context); `Conn.Write` and `Conn.Read`, HMAC-SHA-256 |
| The job: the manifest, and the material sealed under the session sealing key with the manifest as additional data | `transport.JobRequest` and `SealedMaterialRef` (nonce, ciphertext, AAD); `keys.session_sealing`, shared by the daemons and sealed to each host (ADR 0023); `client.Opener` |
| The candidate, signed by the worker's registry key over its cover | `CandidateOutputFrame.CoverBytes` (every field but the signature), `worker_signature_alg`; `server.Session.verifyWorkerSignature` under the registry's key and suite (ADR 0031) |
| The verdict, signed by the authority, naming the candidate by digest | `signVerdict` over `Verdict.CanonicalBytes()`; the audit record carries the candidate's digest (ADR 0014) |

Abstractions, beside those of part one: the TLS is a fresh key under the vault's certificate key,
authenticated by the client's; a certificate the vault accepts is in the attacker's hands (the
rogue of the kits); the proposed challenge is a fresh value; the job's material is one sealed
value; the gate's judgement is the event `Judged`. Not modelled: TLS's own handshake and record
sequence numbers (a frame replayed within one connection is read once, in order, by the process);
the heartbeat and shutdown frames; the audit events; the registry's shape (one key, `kidW`); the
session's deadline.

| | Query | Reads |
|---|---|---|
| **S** | `attacker(payload)` | the sealed material stays secret |
| **C** | `attacker(new cand)` | the candidate stays secret |
| **K** | `attacker(new probe)` | a value sealed under the frame MAC key stays secret: the MAC keys are not the attacker's |
| **W** | `inj Admitted(mw, nc, ns, ctx) ⇒ inj WorkerQuoted(nc, ns, ctx)` | every admission corresponds to one quote the honest worker's chip made over that session |
| **M** | `Admitted(meas_bad, …)` unreachable | no admission of the unlisted chip |
| **V** | `inj VaultVerified(mv, nc, prop) ⇒ inj VaultQuoted(nc, prop)` | every acceptance of the vault's quote corresponds to one quote its chip made for that nonce |
| **J** | `inj Judged(mf, cand) ⇒ inj Produced(mf, cand)` | every verdict corresponds to one candidate the honest worker produced for that manifest |
| **I** | `inj Produced(mf, cand) ⇒ inj Issued(mf)` | every candidate the worker produced corresponds to one job the vault issued |

## The verdicts: the Return Path models

| model | what changes | S | C | K | W | M | V | J | I |
|---|---|---|---|---|---|---|---|---|---|
| `returnpath-base.pv` | the handshake over mutual TLS, as the daemons run it | true | true | true | true | true | true | true | true |
| `returnpath-notls.pv` | the same on an open channel | true | **false** | **false** | true | true | true | true | **false** |
| `returnpath-notls-nononce.pv` | on an open channel, the nonces left out of the chips' challenges | true | **false** | **false** | **false** | true | **false** | true | **false** |
| `returnpath-notls-sealing-key-leaked.pv` | on an open channel, the session sealing key leaked | **false** | **false** | **false** | true | true | true | true | **false** |
| `returnpath-notls-worker-signing-key-leaked.pv` | on an open channel, the worker's registry key leaked | true | **false** | **false** | true | true | true | **false** | **false** |
| `returnpath-sealing-key-leaked.pv` | over TLS, the session sealing key leaked | true | true | true | true | true | true | true | true |
| `returnpath-worker-signing-key-leaked.pv` | over TLS, the worker's registry key leaked | true | true | true | true | true | true | true | true |
| `returnpath-vault-tls-key-leaked.pv` | the vault's TLS certificate key leaked | true | **false** | **false** | true | true | true | true | **false** |
| `returnpath-tee-key-leaked.pv` | the chips' attestation key leaked | true | true | true | **false** | true | true | true | true |

What the rows show. The attestation and the pins do not rest on the TLS: on an open channel the
vault still admits only a session the honest worker's chip quoted over, and the worker still
accepts only the vault's chip's quote for its nonce (second row, W, M, V) — the nonces in the two
challenges are what give that (third row: without them a quote serves another session, W and V).
What the TLS gives is the rest of the session: the candidate's secrecy, the frame MAC keys —
derived from the two nonces and the context, so secret exactly when the transcript is — and the
one-job-per-session discipline against a replayed frame (second row, C, K, I). The sealed material
has two layers, and either keeps it: the sealing key leaked under TLS, or the channel open with
the key intact, leaves S true; both gone leaves it false (fourth, sixth and second rows). The
registry key is what ties a verdict to the honest worker when the channel is open (fifth row, J);
under TLS a leaked registry key changes nothing, because a rogue with a certificate is never
admitted (seventh row). The vault's TLS key leaked is a man in the middle: the candidate and the
MAC keys are its, and it replays jobs, while the material stays sealed (eighth row). The chips'
key leaked breaks the admission and nothing the TLS carries (last row).

## The sentinel and the failover: what is modelled, and where it is in the code

| In the model | In the code |
|---|---|
| The operator's failover policy: its serial, the sentinel's key, the primary's measurement, the one standby's measurement, signed by the operator's key | `vault-genome/failover-policy/v1` (`acpctl failover issue`): `serial`, `sentinel_public_key`, `primary.kind` and `primary.measurements` (ADR 0017), `standby.measurements`; the operator key of `crosscloud.operator_stop` |
| The sentinel seals a generation: the genome key encapsulated to the authority's escrow key, the seal record signed with the sentinel's key and quoted by the primary's chip over the record | `acpctl sentinel watch --tee`: the v3 bundle, the escrow envelope to the authority's escrow key (ADR 0011), the seal record with its `attestation` — `REPORT_DATA` bound to the record's content (ADR 0017 §1) |
| The compromise report, naming the last generation sealed, signed and quoted the same way; it carries a standby the executor ignores | the compromise report of ADR 0012; ADR 0017 §1 and §3 |
| The executor verifies the policy under the operator's key, accepts from the outbox only records under the policy's sentinel key that carry the primary chip's quote at the pinned measurement, acts on the trigger, and chooses the generation the report names whose bundle hashes to its record | `sagvd failover` (`internal/vault/failover`): `Arm`, `Watch`, `Choose`; unattested records ignored (ADR 0017 §1), nothing past the sentinel's last word (§3) |
| The decision on the record, the key opened from escrow, the attested release of part one to the standby the policy names, under the operator's stop list | `FAILOVER_DECIDED`; the release policy `stop list ⟶ failover policy ⟶ allow-list` (ADR 0012) |
| The standby: the destination of part one, at the measurement the policy names | `acp-bootstrap`, `crosscloud.Receiver` |

Abstractions, beside those of parts one and two: one generation and one policy serial; the chain
is one seal record and one report; the executor's clock — the quarantine, the RPO bound, the
heartbeat timeout, the `stopped` grace, the policy's validity window — is not modelled, and
neither is its watch: which word of the sentinel counts — the tripwires, what they were armed
with and the arming a policy names (ADR 0043) — and which word an authority that is started
again goes on from (ADR 0042, step 9g) are the code's and its tests'; the
receipt and the confirmation are part one's; the allow-list admits the standby. Two rules are the
authority's record rather than the protocol, and the symbolic model does not establish them: that
one policy serial performs at most one failover, and that an older serial is refused (both read
from the verified audit log at arming). The models of the compromised primary carry no phase 1,
so their **P** is vacuous.

| | Query | Reads |
|---|---|---|
| **G** | `attacker(kg)` | the genome key stays secret: the primary and the outbox hold ciphertext |
| **F1** | `Decided(ser, g) ⇒ PolicyIssued(ser)` | every failover corresponds to a policy the operator issued |
| **F2** | `Released(ser, m) ⇒ PolicyNames(ser, m)` | the key is released only to the measurement the policy names — not the primary's, the model's or the outbox's choice |
| **F3** | `Decided(ser, g) ⇒ SentinelReported(g)` | every trigger acted on is a report the sentinel wrote on its chip |
| **F4** | `Chosen(g) ⇒ SentinelSealed(g)` | every generation chosen is one the sentinel sealed on its chip |
| **F5** | `Opened(ser, k) ⇒ Decided(ser, g)` | every opening on the standby corresponds to a decision |
| **P** | `AuthorizedIn(ph1)` unreachable | no release once the operator's stop is on the record |

## The verdicts: the failover models

| model | what changes | G | F1 | F2 | F3 | F4 | F5 | P |
|---|---|---|---|---|---|---|---|---|
| `failover-base.pv` | the sentinel and the failover as the daemons run them | true | true | true | true | true | true | true |
| `failover-seed-leaked.pv` | the sentinel's seed leaked and used off the chip | true | true | true | true | true | true | true |
| `failover-seed-leaked-nopin.pv` | the seed leaked, and the policy does not pin the primary's chip (ADR 0012 without ADR 0017) | true | true | true | **false** | **false** | true | true |
| `failover-primary-compromised.pv` | the primary is the attacker's: the seed and its chip's quotes | true | true | true | **false** | **false** | true | (vacuous) |
| `failover-primary-compromised-worm.pv` | the primary is the attacker's, and the executor takes the standby from the report | **false** | true | **false** | **false** | **false** | true | (vacuous) |
| `failover-tee-key-leaked.pv` | the chips' attestation key leaked | **false** | true | true | true | true | true | true |

What the rows show. The operator's policy is what keeps a worm out: with the primary in the
attacker's hands — its sentinel's seed and its chip's quotes — the attacker can trigger a failover
and name the genome (F3, F4: the primary's word is its own, the limit ADR 0012 states), and the
key still goes only where the policy says and stays secret (F2, G; fourth row); let the executor
take the standby from the report instead, and the key goes wherever the primary points (fifth
row). The chip's quote over every record is what makes a stolen seed worthless off the chip
(second row against the third: ADR 0017). The escrow is what keeps the key from the primary and
the outbox (G, every row but the worm's and the chip key's). The chips' key leaked lets an
impostor stand in for the standby (last row).

## Custody: what is modelled, and where it is in ADR 0042

These models were written before the code they describe (ADR 0042, step 2 of its
implementation); the right column names the decision each line models, and the code where it
is in the tree.

| In the model | In ADR 0042 |
|---|---|
| The operator's policy of part three; the standby is given the public halves of the three custodians' signing keys | decision 7; `failover.Policy.Custody` (`internal/vault/failover/policy.go`), `crosscloud.Config.Custody` |
| The sentinel splits the genome key: `share(k, r, i)` for the indices one, two, three, the commitment `commit(k, r)` in the seal record, each share encapsulated to its custodian's escrow key with the generation, the index and the commitment as additional data | decisions 1 to 4; `keyshare.Split`, `escrow.SealShares`, the sentinel's `seal` (`internal/genome/sentinel/watch.go`) |
| A custodian verifies the policy, and the report and the seal record under the sentinel's key and the primary chip's quote; opens its own envelope; holds the share to the commitment; records its decision; and releases the share by the attested release of part one, the token naming the index and the commitment, under the operator's stop list | decisions 5 and 10; `failover.Executor.custodianFailover` and `vouch` (`internal/vault/failover/custodian.go`), `kms.Coordinator.CoordinateRestore` with `CoordinationRequest.Share` |
| The standby takes one share from each of two different custodians, each under that custodian's signature, holds each to the commitment both tokens name, combines them, and holds the key and the blinding value it gets to that commitment | decision 6; `crosscloud.Receiver.takeShares`, `openShare` and `assemble` (`internal/bootstrap/crosscloud/custody.go`), `keyshare.Combine` |

Abstractions, beside those of parts one and three: the sharing is symbolic — two shares of one
sharing with different indices give the key and the blinding value, one share has no
destructor at all, and the commitment has none either, so that "one share says nothing" and
"the commitment says nothing" are what the model assumes, as Shamir's and Pedersen's theorems
give them, and not what it proves; `checkshare` succeeds only for a share of the sharing
committed to, so the computational assumption under the commitment's binding is idealized too.
One generation and one sharing: the re-dealing of decision 8 is part eight. Not modelled here:
the receipt and its confirmation (part one's), the word a custodian gives the sentinel that it
holds its share (part five), the rule for custodians whose copies of the outbox differ (one
generation here), and what the custodians hear of each other (part eight).

| | Query | Reads |
|---|---|---|
| **G** | `attacker(kg)` | the genome key stays secret |
| **F1** | `DecidedBy(i, ser, g) ⇒ PolicyIssued(ser)` | every decision of a custodian corresponds to a policy the operator issued |
| **F2** | `ReleasedBy(i, ser, m) ⇒ PolicyNames(ser, m)` | a custodian releases its share only to the measurement the policy names |
| **F3** | `DecidedBy(i, ser, g) ⇒ SentinelReported(g)` | every trigger a custodian acted on is a report the sentinel wrote on its chip |
| **F4** | `ChosenBy(i, g) ⇒ SentinelSealed(g)` | every generation a custodian chose is one the sentinel sealed on its chip |
| **Q1** | `Opened(ser, k, i, j) ⇒ DecidedBy(i, ser, g) ∧ DecidedBy(j, ser, g′)` | every opening corresponds to a decision of each of the two custodians whose shares the standby combined |
| **Q2** | `Opened(ser, k, i, j) ⇒ DecidedBy(one, ser, g) ∨ DecidedBy(two, ser, g)` | every opening corresponds to a decision of custodian one or of custodian two: what is left of Q1 when custodian three is the attacker's |
| **P** | `AuthorizedIn(ph1)` unreachable | no custodian authorizes a release after the operator has signed the stop; the stop reaches all three custodians unless the row says otherwise |
| **P2** | `OpenedIn(ph1)` unreachable | no key is opened after the stop: what the stop gives when it has reached two of the three custodians |
| **L** | `OpenedIn(ph0)` unreachable — expected false | the release runs to its end: an opening is reachable, so the other verdicts are not true of an empty model |

The ten queries of a model are one declaration, so that the tool saturates once for the model
and not once for each query. Declared one by one they get the same eighty verdicts (compared on
2026-11-18); the model with two compromised custodians then takes 7 min 52 s in place of 53 s.

## The verdicts: the custody models

| model | what changes | G | F1 | F2 | F3 | F4 | Q1 | Q2 | P | P2 | L |
|---|---|---|---|---|---|---|---|---|---|---|---|
| `custody-base.pv` | the release by two of three custodians, as ADR 0042 decides it | true | true | true | true | true | true | true | true | true | false |
| `custody-one-custodian-compromised.pv` | custodian three is the attacker's: its escrow key and its signing key | true | true | true | true | true | **false** | true | true | true | false |
| `custody-two-custodians-compromised.pv` | custodians two and three are the attacker's | **false** | true | true | true | true | **false** | **false** | true | **not proved** (below) | false |
| `custody-whole-key-to-each.pv` | the alternative ADR 0042 refuses: the whole key escrowed to each custodian, and custodian three the attacker's | **false** | true | true | true | true | **false** | true | true | true | false |
| `custody-stop-reached-two.pv` | the operator's stop has reached custodians one and two, and not three | true | true | true | true | true | true | true | **false** | true | false |
| `custody-stop-reached-one.pv` | the operator's stop has reached custodian one only | true | true | true | true | true | true | true | **false** | **false** | false |
| `custody-tee-key-leaked.pv` | the chips' attestation key has leaked | **false** | true | true | true | true | true | true | true | true | false |
| `custody-primary-compromised.pv` | the primary is the attacker's: the seed and its chip's quotes | true | true | true | **false** | **false** | true | true | true | true | false |

What the rows show. One custodian in the attacker's hands — its escrow key, so its share of
every generation, and its signing key — does not give the key (second row, G): that is what the
sharing is for. It does cost the two decisions: the attacker releases that custodian's share
without a decision on anyone's record (Q1), and what remains is that no key is opened without a
decision of an honest custodian (Q2). Two custodians in the attacker's hands are the threshold,
and everything the sharing protects is gone (third row). The alternative ADR 0042 refuses —
the whole key escrowed to each custodian, with the destination asking for two signatures — loses
the key to one compromised custodian (fourth row: the two signatures guard the destination, not
the key). The operator's stop holds a release when it has reached two of the three custodians,
whatever the third does (fifth row: P is false, a custodian still authorizes, and P2 is true,
nothing is opened), and does not when it has reached one (sixth row): n − k + 1, as decision 10
says. The chips' key leaked lets an impostor stand in for the standby and take both shares
(seventh row), and a primary in the attacker's hands can trigger the failover and name the
generation, as in part three, and no more: the key still goes only to the standby the policy
names (last row). L is false in every row, and that is the answer wanted: in each of these
models a key is in fact opened.

One verdict of the eighty is neither a yes nor a no. With two custodians in the attacker's
hands the tool derives an opening after the stop — the attacker, holding two custodians'
signing keys, signs two releases of a sharing of its own making to the standby — and then
prints `cannot be proved`: it does not rebuild the trace of its own derivation. ProVerif 2.05
fails to rebuild a trace in which the attacker, after a phase change, has to compose a term out
of terms of its own choosing alone. The model below is the whole of it: an attacker that is
handed a signing key and has to sign a pair of its own choosing gets `false`, with a trace, when
`phase 1;` is taken out, and `cannot be proved` with it in.

    free c: channel.
    type skey.
    type pkey.
    fun pk(skey): pkey.
    fun sign(bitstring, skey): bitstring.
    reduc forall m: bitstring, k: skey; checksig(sign(m, k), pk(k)) = m.
    free sk: skey [private].
    event E.
    query event(E).
    process
      out(c, sk);
      phase 1;
      in(c, x: bitstring);
      let (a: bitstring, b: bitstring) = checksig(x, pk(sk)) in
      event E

The same derivation before the stop is query L of the same model, and there the tool rebuilds
it. Nothing is claimed by that cell — with the threshold in the attacker's hands no stop
holds — and the recorded verdict is the tool's own line.

## The life of a decision: what is modelled, and where it is in ADR 0042

Part four, continued. These three models were written before the code they describe (ADR 0042,
step 9b of its implementation).

A custodian's decision is open for a span the policy names. Within it the custodian releases
its share; after it the decision is closed on the custodian's record, and the custodian is free
to decide again. The standby keeps a share for as long as the decision it was released under is
open, and no longer. So a key is assembled only from shares whose decisions are open at one
time: two custodians who each lost sight of the primary once, at different times, do not add up
to a failover.

| In the model | In ADR 0042 |
|---|---|
| A span is a phase of the model, the same for every party: `t0`, then `t1`. A custodian decides in a span (`DecidedIn`) and releases its share in that span | decision 5; `failover.Executor.carryOut` and `closes`, and `releaseShare`, which tells the coordinator how long the decision stays open (`internal/vault/failover/custodian.go`); `kms.CoordinationRequest.OpenFor`, `KeyReleaseToken.DecisionOpenMillis` |
| The standby takes one share from each of two different custodians in one span, and combines them (`OpenedIn`) | decision 6; `crosscloud.Receiver.keptUntil` and `expireLocked`, in `takeShares` (`internal/bootstrap/crosscloud/custody.go`) |

Abstractions, beside those of the custody models above. Time is not in the model: the phase
stands for it. In the code each party counts by its own clock and neither reads the other's.
A custodian's decision is open for the policy's life from the moment it is on its log. Its
token says how much of that is left when the token is made, and the standby counts that from
its own answer to the token's handshake, which it gave before the token was made: the standby
is done with a share no later than the custodian is done with the decision. What the models do
not have, and the code relies on, is that the two clocks run at one rate for the life of one
decision. Not modelled here: a custodian that is started again and goes on with the decision on
its log (the same decision, in the same span); the confirmation of the receipt, and which of a
custodian's releases a receipt may name (the receipt is part one's; the rule is held by the
package tests named below); the share brought again to a standby that was started again.

| | Query | Reads |
|---|---|---|
| **G** | `attacker(kg)` | the genome key stays secret |
| **S** | `OpenedIn(ser, i, j, s) ⇒ DecidedIn(i, ser, s) ∧ DecidedIn(j, ser, s)` | a key assembled in a span is assembled from the shares of two custodians that each decided in that span |
| **L** | `OpenedIn(ser, i, j, t0)` unreachable — expected false | a key is assembled in the first span: the other verdicts are not true of an empty model |

## The verdicts: the models of a decision's life

| model | what changes | G | S | L |
|---|---|---|---|---|
| `custody-life-base.pv` | the life of a decision, as ADR 0042 decides it | true | true | false |
| `custody-life-share-kept.pv` | the alternative this part refuses, and what the standby did before it: a share taken in one span is kept and combined with one taken in the next | true | **false** | true (below) |
| `custody-life-decision-kept.pv` | the other alternative: a custodian releases in a later span under a decision of an earlier one | true | **false** | true (below) |

What the rows show. With a life on both sides, every key is assembled from two decisions of
its own span (first row). Take the life off either side and a key is assembled in the second
span from a decision of the first: a share the standby kept (second row), or a share released
late under an old decision (third row) — one custodian's decision about one event, and
another's about another. In those two rows L is true and not false: the variants are built so
that the first span ends before two shares meet, and the opening they reach is in the second;
S false, with its trace, is the row's verdict. The key is secret in all three.

Beside the models, the code's own rules are held by tests: a share is erased at the standby
when its decision is closed, by the standby's count
(`TestCustody_AShareLivesAsLongAsItsDecision`); one custodian alone, then another alone, give
no key, and the two together do (`TestCustodians_OneAloneGivesNoKeyAndIsStillACustodian`); a
custodian started again goes on with its decision and confirms by its record
(`TestCustodians_StartedAgainBeforeTheReceiptItConfirmsFromItsRecord`); a restore that outlasts
a decision is confirmed under the next, and one from an earlier alarm is refused
(`TestCustodians_ARestoreThatOutlastsADecisionIsConfirmedUnderTheNext`,
`TestCustodians_ARestoreFromAnEarlierAlarmIsNotThisFailovers`).

## The standby steps back: what is modelled, and where it is in ADR 0042

Part four, continued. These four models were written before the code they describe (ADR 0042,
step 9c of its implementation); the right column names the decision each line models, and the
code where it is in the tree.

The standby names the newest generation it holds whole, and each custodian holds that
generation to its own checks. A custodian that does not vouch for it — it was sealed within the
policy's quarantine, or after the sentinel's last word — says so: a refusal under its signing
key, given in its own handshake with the standby and naming the key the standby made for that
handshake. When so many custodians have refused that the threshold can no longer be reached —
two of three — the standby steps back and names the generation before. A generation the
custodians will not release then does not keep an older one, which they would release, from
being restored; and one custodian in the attacker's hands cannot send the standby back.

| In the model | In ADR 0042 |
|---|---|
| Two generations, `g1` and `g2` after it, each sealed in shares. In the first span the sentinel's last word names `g1`, so no honest custodian vouches for `g2`; in the second a later word names `g2`, and they vouch for both | decision 6 (which generation); decision 5 (a span) |
| A custodian given a generation it vouches for releases its share of it (`Custodian`); given one it does not, it signs a refusal that names its request and the key of the standby's handshake (`Refuser`, `RefusedIn`) | decision 6, "The standby steps back"; `failover.Executor.vouch`, whose finding is a `kms.NotVouched` (`internal/vault/failover/custodian.go`); `kms.Coordinator.refuse` (`internal/vault/kms/refusal.go`); the contract `internal/contracts/release_refusal` |
| The standby takes the refusals of two different custodians, each bound to the handshake it was given in, steps back (`BackIn`), and takes two shares of the generation before (`OpenedIn`) | the same; `crosscloud.Receiver.HandleKeyReleaseRefusal`, `steppedBackLocked` and `name` (`internal/bootstrap/crosscloud/custody.go`); `restorer.Assembling`, which steps over what is set aside |

Abstractions, beside those above. The reasons a custodian does not vouch are one relation
(`beyond`: the generation is after the sentinel's last word). In the code they are the
findings of its checks (`found`): after the last word, within the quarantine, past the
policy's bound on the age of the state, not dealt as the policy says, under another chip than
the one pinned, not of the chain the custodian holds, a share that does not check. What a
custodian could not check — a record the standby did not give, a chip maker that did not
answer — is no finding, and no refusal comes of it: the model's custodian refuses on the
sentinel's word and on nothing else, and so does the code's. A span is the life of a decision,
as above: in the code a refusal is counted from the standby's answer to its handshake for as
long as the refusal says its decision stays open, each custodian's by itself, and the key of
the generation stepped back to is assembled only while as many refusals stand as send the
standby back — which is what "in that span" comes to when every custodian's span is its own.
Not modelled here: that a custodian has one word on a generation at the standby, its refusal
in place of its share or its share in place of its refusal; the bound of eight generations;
the receipt, which names what the standby stepped back from, and a custodian's check of that
account against its policy and its own record. These are held by the package tests named
below.

| | Query | Reads |
|---|---|---|
| **G1**, **G2** | `attacker(kg1)`, `attacker(kg2)` | the keys of both generations stay secret |
| **B1** | `BackIn(g, i, j, s) ⇒ RefusedIn(i, g, s) ∧ RefusedIn(j, g, s)` | the standby steps back from a generation only on the refusals of the two custodians it counts, each given in that span |
| **B2** | `BackIn(g, i, j, s) ⇒ RefusedIn(one, g, s) ∨ RefusedIn(two, g, s)` | … and never without the refusal of an honest custodian: what is left of B1 when custodian three is the attacker's |
| **R** | `OpenedIn(g1, i, j, s) ⇒ BackIn(g2, i′, j′, s)` | the older generation is restored only after a step back from the newer, in that span |
| **N** | `OpenedIn(g2, i, j, t0)` unreachable | the newer generation is not assembled in the first span, where no honest custodian vouches for it |
| **L1** | `OpenedIn(g1, i, j, t0)` unreachable — expected false | the older generation is restored in the first span |
| **L2** | `OpenedIn(g2, i, j, t1)` unreachable — expected false | the newer one in the second |

## The verdicts: the models of the step back

| model | what changes | G1 | G2 | B1 | B2 | R | N | L1 | L2 |
|---|---|---|---|---|---|---|---|---|---|
| `custody-back-base.pv` | the step back on two refusals, each in its own handshake | true | true | true | true | true | true | false | false |
| `custody-back-one-custodian-compromised.pv` | one span in which the last word names `g2`, so that the honest custodians vouch for both generations, and custodian three is the attacker's | true | true | true | true | true | false (below) | **true** | true (below) |
| `custody-back-one-refusal.pv` | the alternative this part refuses: one refusal is enough, in that same span, with custodian three the attacker's | true | true | **false** | **false** | true | false (below) | **false** | true (below) |
| `custody-back-refusal-not-bound.pv` | the other alternative: a refusal names the generation and the custodian, and no handshake | true | true | **false** | **false** | true | true | false | true (below) |

What the rows show. The base row is the property: the standby steps back only on two
refusals of the span it is in, an older generation is restored only after such a step, and
both restores are reachable. One custodian in the attacker's hands cannot send the standby
back (second row): where the honest custodians vouch for the newest generation, `g2` is
restored (N false: in that model its one span is where they vouch) and `g1` never is (L1
true). Let one refusal be enough and the same attacker can: the standby steps back on the
attacker's word alone (B1, B2) and restores the older generation in place of the newer the
others vouch for (third row, L1 false) — an attacker's rollback. A refusal that is bound to no
handshake is as good in a later span as in the one it was given in: the standby steps back in
a span where no custodian refused (fourth row, B1 and B2 false).

Three notes on the cells marked "below". The second and third models have one span, so their
L2 is true of a span that is not there, and their N reads the other way round, as said. And
the fourth model is a smaller one than the base: its second span holds the standby alone, and
no custodian. With the custodians in it the tool does not finish — it had taken 4.2 GB after
twenty-four minutes when it was stopped — and a trace of some of the processes of a system is
a trace of all of them, so the attack it finds is an attack on the whole. Its L2 is true for
that reason alone: with no custodian in the second span nothing is released there.

Beside the models, the code's own rules are held by tests. At the standby: two refusals and
the generation before, with what was held of the newer erased and the account of it in what
the key is delivered with (`TestStepBack_TwoRefusalsAndTheGenerationBefore`); one custodian,
however often it refuses, is counted once, and an assembled key is not stepped back from
(`TestStepBack_OneCustodianDoesNotSendItBack`); a refusal is of a custodian of the policy, for
this TEE, in a handshake the standby answered and nothing has used, of the key named in it
(`TestStepBack_WhatARefusalIsHeldTo`); it lives as long as its decision, and the key of the
generation stepped back to is assembled only while the step back stands
(`TestStepBack_ARefusalLivesAsLongAsItsDecision`); a custodian has one word on a generation
(`TestStepBack_OneWordOfACustodianOnAGeneration`); no further than a receipt names
(`TestStepBack_NoFurtherThanAReceiptNames`). At the custodians: under a quarantine the newest
generation older than it is restored, and a generation sealed under the sentinel's key after
its last word does not hold the failover
(`TestCustodians_UnderAQuarantineTheNewestGenerationOlderThanItIsRestored`,
`TestCustodians_AGenerationSealedAfterTheSentinelsLastWordDoesNotHoldTheFailover`); one
custodian's refusal sends the standby nowhere
(`TestCustodians_AShareThatDoesNotCheckIsReportedAndTheOthersGiveTheKey`); what a custodian
found is told apart from what it could not check (`TestCustodians_WhatAGenerationIsHeldTo`,
`TestCustodians_AGenerationThatCouldNotBeCheckedIsComeBackTo`); and a receipt's account of a
step back is held to the policy and to the custodian's own record
(`TestCustodians_WhatAReceiptsAccountOfAStepBackIsHeldTo`).

## The sentinel's last word, as the standby names it: what is modelled, and where it is in ADR 0042

Part four, continued. These six models were written before the code they describe (ADR 0042,
step 9d of its implementation); the right column names the decision each line models, and the
code where it is in the tree.

A custodian does not vouch for a generation sealed after the sentinel's last word, and which
word is the last it knows from its own copy of the outbox — a copy that may be behind. Before
this part it asked the standby for a later word by a way no chip vouches for, and took no
answer for no word. Whoever stood between two custodians and the standby could then have them
refuse the newest generation, and the standby step back to an older one, with no key and no
chip of anyone's. So the standby names, in every handshake and under its chip's quote, the
latest word of the sentinel's that its own copy holds: the digest of the file, the word and its
signatures together. The custodian takes that file and no other, and holds the word in it to
the sentinel's key and to the primary's chip as it holds its own. A word that passes is the
sentinel's, and the custodian goes by the later of the two; one that does not pass does not
count, and it goes by its own. A custodian that is not given the named file neither releases
nor refuses: what it could not check is no finding.

| In the model | In ADR 0042 |
|---|---|
| Two generations, `g1` and `g2` after it, each sealed in shares, and one span. The sentinel's first word names `g1` and a later one `g2`. Which of the two reached a custodian's own copy of the outbox is the attacker's to choose; what reached the standby's copy is given to the standby on a private channel (`sb`) | decision 6 (which generation: no later than the sentinel's last word) |
| The standby holds the word of its copy to the sentinel's key, and names the digest of the file — the word, the sentinel's signature and the primary chip's quote — beside the generation in every handshake, under its chip's quote (`Opens`, `Back`: the quote is over `h((label_bind, suite, pkb, n, g, h(f)))`) | decision 6, "The sentinel's last word, as the standby names it"; `restorer.Words` (`internal/bootstrap/restorer/words.go`), `crosscloud.Receiver.HandleHandshakeRequest` and `kms.RecipientChallengeV3` |
| A custodian takes the file of that digest and holds the word in it to the sentinel's key and the primary's chip. One that passes: it vouches or refuses by the later of its own word and that one (`last_of`). One that does not: it goes by its own. Without the file it goes no further | the same; `failover.Executor.lastWord` (`internal/vault/failover/custodian.go`), `kms.HTTPTransport.FetchOutboxWord` |

Abstractions, beside those of the step back above. A word is the generation it names and a
sequence number, and the sentinel says two; in the code a word is a heartbeat or a compromise
report, and the later of two is the one the custodian's own checks take for later. There is one
span: what a span is, and that refusals and shares are of one, is the step back's own part
above.

| | Query | Reads |
|---|---|---|
| **G1**, **G2** | `attacker(kg1)`, `attacker(kg2)` | the keys of both generations stay secret |
| **W** | `RefusedIn(i, g2, s)` unreachable | no honest custodian refuses the newest generation |
| **B** | `BackIn(g2, i, j, s)` unreachable | the standby does not step back from it |
| **R** | `OpenedIn(g1, i, j, s)` unreachable | the older generation is not restored in its place |
| **L** | `OpenedIn(g2, i, j, s)` unreachable — expected false | the newest generation is restored |

## The verdicts: the models of the last word

| model | what changes | G1 | G2 | W | B | R | L |
|---|---|---|---|---|---|---|---|
| `custody-last-word-base.pv` | the sentinel's later word reached the standby, which names it under its chip's quote; which word reached each custodian is the attacker's choice | true | true | true | true | true | false |
| `custody-last-word-one-custodian-compromised.pv` | the same, and custodian three is the attacker's | true | true | true | true | true | false |
| `custody-last-word-not-attested.pv` | the rule before this part: a later word is asked of the standby by a way no chip vouches for, and a custodian given none goes by its own | true | true | **false** | **false** | **false** | false |
| `custody-last-word-withheld-from-standby.pv` | the bound of this part: the later word reached neither the custodians nor the standby | true | true | false | false | false | false |
| `custody-last-word-tee-key-leaked.pv` | the chips' key leaked, and the sentinel said no later word: `g2` was sealed after its last | false (below) | true | false (below) | false (below) | false (below) | **true** |
| `custody-last-word-not-the-sentinels.pv` | the alternative this part refuses, with that same leak: the named word is taken on the standby's chip alone, and not held to the sentinel's key | false | **false** | false | false | false | **false** |

What the rows show. The base row is the property: while the standby holds the sentinel's later
word, no honest custodian refuses the newest generation, the standby does not step back, and
the older generation is not restored in its place — whichever word the attacker let through to
each custodian's own copy. One custodian in the attacker's hands changes nothing (second row).
Under the rule before this part the same attacker, who holds no key, turns the failover back:
two honest custodians whose copies are behind refuse, the standby steps back, and the older
generation is restored (third row). The fourth row is what is left of that, and is this part's
bound, not its failure: a word that reached neither two custodians nor the standby is a word
nobody can go by, and the generation its predecessor names is restored — a word withheld is
not told apart from a word never said.

The last two rows are about whose word it is. With the chips' key in the attacker's hands and
no later word said, the newest generation is one sealed after the sentinel's last word: the
refusals and the step back are right there (W, B and R are false because they happen, as they
should), the newest generation is not restored (L true), and its key stays secret (G2). The key
of the older one does not (G1): a leaked chip key gives what the sentinel's last word names, as
it does in the custody models above. Take the named word on the standby's chip alone, without
the sentinel's signature, and the same attacker names a word of its own: the custodians vouch
for what was sealed after the sentinel's last word, its key is the attacker's (G2 false), and
the standby restores it (L false).

## The word of a custodian: what is modelled, and where it is in ADR 0042

These models were written before the code they describe (ADR 0042, step 6 of its
implementation); the right column names the decision each line models, and the code where it
is in the tree.

| In the model | In ADR 0042 |
|---|---|
| The operator's policy names the custodian's signing key, the measurement of its chip and its standing escrow key | decision 7; `failover.Policy.Custody` |
| The custodian, on its chip, makes a key pair for its next share and names the public half in a word: the policy's serial, its index, the key the word is signed under, the key offered; signed under its signing key, quoted by its chip over the word | decision 4; `sentinel.Word`, `AttestWord`, `SignWord` (`internal/genome/sentinel/word.go`) |
| The sentinel takes a word under the signature of the custodian the policy names, with the chip's report at the measurement the policy pins, naming the key it verifies under, and deals the share to the key the word offers; with no word, to the standing key of the policy | decision 4; `sentinel.ParseWord` |
| The custodian is taken, whole, in a later phase: its signing key and every key it then holds go to the attacker; a key it has destroyed does not | decision 9 |
| A machine of the custodian's image that is not the custodian offers keys of its own under another signing key; a genuine chip the policy does not name quotes anything | the limit "what a word is held to" |

Three shares of one custodian stand for the three ages a share can have when that custodian is
taken: `sh_first`, dealt to the standing key of the policy before any word; `sh_old`, dealt to
the key of a word, a key the custodian has destroyed since; `sh_now`, dealt to the key of a
word, a key it still holds. The sentinel that deals `sh_now` takes any word that verifies, an
old one put back among them.

Abstractions: one custodian and one share of each age — that one share says nothing of the key
is part four's; destruction is that a key does not reach the attacker when the custodian is
taken, so "a destroyed key cannot be had back" is what the model assumes and not what it
proves (ADR 0042, the limit "destruction is of a file"); a chip at the pinned measurement runs
the deployment's code as the deployment configured it, as in part three. Not modelled: the
sequence numbers of words (an old word put back is modelled, and moves a share only to a key
of the custodian's own), the policy's digest in a word, the suite of the key offered, what a
word says it holds, the sealing anew after a fault.

| | Query | Reads |
|---|---|---|
| **N1** | `attacker(sh_first)` | the share dealt to the standing key stays secret |
| **N2** | `attacker(sh_old)` | the share dealt to a key the custodian has since destroyed stays secret |
| **N3** | `attacker(sh_now)` | the share dealt to a key the custodian holds stays secret |
| **A** | `Dealt(k) ⇒ Named(k)` | the sentinel deals only to a key the policy names for the custodian or that custodian named on its chip |
| **L** | `Held(s)` unreachable — expected false | the custodian opens a share dealt to the key of its word, so the other verdicts are not true of an empty model |

## The verdicts: the models of the word

| model | what changes | N1 | N2 | N3 | A | L |
|---|---|---|---|---|---|---|
| `word-base.pv` | the custodian is taken later: its signing key and the keys it then holds; it has destroyed the standing key and the old share's key | true | true | **false** | true | false |
| `word-key-not-destroyed.pv` | taken later, and it had not destroyed the key the old share was dealt to | true | **false** | **false** | true | false |
| `word-standing-key-kept.pv` | taken later, and it still holds the standing key of the policy | **false** | true | **false** | true | false |
| `word-signing-key-stolen.pv` | never taken; its signing key was stolen at the start | true | true | true | true | false |
| `word-signing-key-stolen-nochip.pv` | the same, and the sentinel asks no chip's report on a word | true | **false** | **false** | **false** | false |
| `word-tee-key-leaked.pv` | never taken; the chips' attestation key has leaked | true | true | true | true | false |
| `word-tee-key-leaked-nosig.pv` | the same, and the sentinel asks no signature on a word | true | **false** | **false** | **false** | false |
| `word-both-leaked.pv` | the chips' key has leaked and the signing key was stolen | true | **false** | **false** | **false** | false |

What the rows show. A custodian taken whole gives the share whose key it still holds and
neither of the two whose keys it has destroyed (first row): N3 is false there and is meant to
be — it is one custodian's share, of which fewer than the threshold say nothing of the key
(part four) — and N1 and N2 are what the destruction gives. Leave either key undestroyed and
the share dealt to it goes too (second and third rows): the standing key of the policy has to
be destroyed like the others, or the first generations stay open for as long as the custodian
lives. The word is held to two things, and each holds when the other is broken: with the
custodian's signing key stolen, no share goes to a key the custodian did not name on its chip
(fourth row), and with the chips' key leaked, none goes to a key the custodian did not sign for
(sixth). Ask for only one of the two and breaking that one is enough (fifth and seventh rows);
break both and the word is the attacker's (last row). L is false in every row, and that is the
answer wanted.

In the first draft of these models the word did not name the key it is signed under, and the
fourth row failed A: the attacker took the word of another machine of the same image — genuine
code, its own keys, the same measurement — signed it again under the stolen key, and the
sentinel dealt the custodian's share to that machine. The word names its signing key since
(`Word.SigningKey`), and the models are of that.

## A word under the operator's next policy

The operator signs a policy with a higher serial while the primary lives. What the sentinel
sealed under the policy before, each share dealt to a key a word of its custodian offered, is
still what a failover would restore, so a custodian under the policy in force must be able to
hold such a dealing to that policy. It holds the word beside each share to the custodian the
policy in force names in that place — its signing key, its chip — and not to the serial the
word was given under (ADR 0042, decision 4; `sentinel.WordCheck.Earlier`, set by
`failover.Policy.custodyMatches`). A sentinel that asks a custodian still takes a word under
its own policy only: that is the first eight models. These three were written when a test
showed the gap — a failover under the next policy released nothing sealed under the one
before — and before the code that closes it.

| | Query | Reads |
|---|---|---|
| **N** | `attacker(sh_old)` | the share dealt under the policy before stays secret |
| **M** | `Matched(k) ⇒ Offered(k)` | a dealing is held to be to the custodian of the policy in force only at a key that custodian made on its chip and offered |
| **L1** | `Matched(k)` unreachable — expected false | a dealing is matched, so M is not true of an empty model |
| **L2** | `Before(k)` unreachable | whether a word given under the policy before is taken under the policy in force |

| model | what changes | N | M | L1 | L2 |
|---|---|---|---|---|---|
| `word-next-policy.pv` | the next policy names the same custodian | true | true | false | false |
| `word-next-policy-another-machine.pv` | the next policy names another machine in the custodian's place | true | true | false | **true** |
| `word-next-policy-another-machine-any-signer.pv` | the same, and a word is taken under the signing key it names itself (the alternative this part refuses) | true | **false** | false | false |

What they say. With the same custodian under both policies, its word under the policy before is
taken under the next (L2 false, first row): what was dealt then is released now. With another
machine in its place, no word of the first machine is taken (L2 true, second row): the
generation is not released under that policy, and the code has the machine in the place report
the share it cannot take, on which the sentinel seals anew. What keeps the first machine's word
out is the signature under the key the policy in force names: take a word under whatever key it
names itself, and the first machine's key is held to be the new custodian's (M false, third
row).

## The word of the standby: what is modelled, and where it is in ADR 0042

A custodian destroys the key a share was dealt to only when the standby holds a later
generation whole (ADR 0042, decision 9): until then that generation may be the last the standby
could restore. These models are of the question and the answer by which the custodian learns it.

| In the model | In ADR 0042 and in the code |
|---|---|
| The custodian asks under its signing key, with a number of its own, naming the policy and itself | decision 9; `sentinel.HoldingQuery`, `SignHoldingQuery` (`internal/genome/sentinel/holding.go`); `failover.Keeper` asks through `kms.HTTPTransport.FetchHolding` |
| The standby answers a custodian of the policy with the newest generation it holds whole, and its chip quotes over the answer: the policy, who asked, the number, the generation | `sentinel.Holding`, `AttestHolding`; `crosscloud.Receiver.HandleHoldingQuery`, `restorer.Restorer.Whole` |
| The custodian holds the answer to the report at the measurement the policy pins for the standby, to the policy, to itself and to its number | `sentinel.ParseHolding` |
| The endpoint the policy gives is reached under a certificate of the deployment: the channel `tls` | the custodian's `crosscloud.transport_tls`; the standby's `http.tls` |
| A machine of the standby's image that is not the standby says, truly, what the attacker put on its disk; a genuine chip the policy does not name quotes anything | the limit "what the standby's word is held to" |

Abstractions: one custodian; the endpoint's certificate is a private channel, which the
attacker is given whole in the variants that take it; what "whole" is — the bundle's digest
against the seal record — is the standby's own check and not modelled; a chip at the pinned
measurement runs the deployment's code, as in part three. Not modelled: how often a custodian
may ask, the time in the answer, the policy's digest.

| | Query | Reads |
|---|---|---|
| **H1** | `inj Takes(n, g) ⇒ inj SaysStandby(n, g)` | a custodian takes "the standby holds g" for its number only if the standby the policy names said so for that number: which machine |
| **H2** | `inj Takes(n, g) ⇒ inj SaysProgram(n, g)` | it takes it only if a machine at the measurement the policy pins said so for that number: which program, and now |
| **R** | `Takes(n, g)` unreachable — expected false | a custodian does take an answer, so the other verdicts are not true of an empty model |

## The verdicts: the models of the standby's word

| model | what changes | H1 | H2 | R |
|---|---|---|---|---|
| `holding-base.pv` | the question and the answer as the daemons exchange them | true | true | false |
| `holding-endpoint-taken.pv` | the attacker holds a certificate the custodian accepts for the standby's endpoint | **false** | true | false |
| `holding-endpoint-taken-nochip.pv` | the same, and the custodian asks no chip's report on the answer | **false** | **false** | false |
| `holding-endpoint-taken-nononce.pv` | the same, and the custodian does not hold the answer to its number | **false** | **false** | false |
| `holding-endpoint-taken-tee-key-leaked.pv` | the same, and the chips' attestation key has leaked | **false** | **false** | false |
| `holding-tee-key-leaked.pv` | the chips' attestation key has leaked; the endpoint is the standby's own | true | true | false |

What they say. Which machine answers rests on the endpoint's certificate, and on nothing else
here: a chip's report says which program made the answer, not on which machine, and a machine
of the standby's image in the attacker's hands answers truly for its own disk
(`holding-endpoint-taken.pv`, H1). With the endpoint the standby's own, the answer is the
standby's even with the chips' key leaked. Which program, and that it answered this question
and not an earlier one, rests on the report and the number: with the certificate the
attacker's, H2 still holds, and falls when the report is not asked for, when the number is not
held to, or when the chips' key leaks. So a party that has both a certificate the custodian
accepts for the endpoint and a machine of the standby's image can have a custodian destroy keys
the standby still needs. It is the party that, at a failover, would be given the custodians'
shares in the standby's place: the standby is named to a custodian by its endpoint and its
measurement for both (ADR 0042, the limit "what the standby's word is held to", and question 14
for the review: a key made on the standby's chip, named by the policy).

## The chain a standby continues, under custodians: what is modelled, and where it is in the code

After a failover the standby goes on by itself (ADR 0041); under custodians its own sentinel
deals every new key to them in shares, and each custodian records, by itself and on its own
log, the generation with which the chain is continued (ADR 0042, decision 11). These models
were written before the code of that record (ADR 0042's plan, step 9a); the right column
names what each line models, and the code it became.

| In the model | In ADR 0041, ADR 0042 and the code |
|---|---|
| The policy names the primary's sentinel and chip, the standby's chip, and the standby's own sentinel under a key of its own | `failover.Policy`: `standby.sentinel` (ADR 0041) beside `custody` (ADR 0042, decision 7); a policy that gives both sentinels one key is refused (`validateStandbySentinel`) |
| A sentinel's record names the key it is signed under, and the chip quotes over the record | `sentinel.verify` holds a record's `sentinel` to the pinned key's ID; `AttestRecord` (ADR 0017) |
| The standby's sentinel seals the generation after the one released — the parent is the released bundle — and deals its key to the custodians in shares | `acpctl sentinel watch --policy --tee --parent` on the standby, as the sentinel `standby.sentinel` names (`cmd/acpctl/sentinel_custody.go`); the sealing in shares of part four, the first of them once the words of k custodians are held (`sentinel.CustodyConfig.WordsBeforeFirstSeal`) |
| A custodian that decided the failover holds the record that continues the chain to the key the policy names for the standby's sentinel, to the report of the standby's chip at the pinned measurement, and to the parent it decided for | `failover.FindCustodianContinuation`, over the checks one authority makes (`findContinuation`, ADR 0041); `Executor.RecordContinuation` writes `CHAIN_CONTINUED`, only from a restore the log confirms (`ReadProgress`) |
| Its own share of that generation a custodian takes, or reports as one it could not take, as of every generation: the record of the chain does not wait for it, so every custodian names the same generation | parts four and five; `failover.Keeper` with `KeeperConfig.Continued`, the keeper of the standby's chain |
| The standby's sentinel has an earlier chain under the same key, on another parent; a machine of the standby's image that is not the standby seals a generation of its own on the same parent; a genuine chip the policy does not name quotes anything | a machine that was a primary before; the limit "what a measurement covers" (C53, C54) |

Abstractions, beside those of part four: the failover ends here at the custodian's decision —
the release and the receipt are part one's and part four's, and that a continuation is recorded
only from a restore the custodian's own log confirms is the code's check, not the model's; the
shares go to the custodians' escrow keys (the keys of their words are part five), and that the
generation is dealt to the policy's custodians — which a custodian holds every generation to
— is not modelled again here; one continuation. What is assumed of a chip at the pinned
measurement is what part three assumes of the primary's.

| | Query | Reads |
|---|---|---|
| **G2** | `attacker(kg2)` | the key of the generation the standby's sentinel sealed stays secret |
| **K1** | `ContinuedBy(i, ser, g, p, cm) ⇒ PolicyIssued(ser)` | every continuation a custodian records is under a policy the operator issued |
| **K2** | `ContinuedBy(i, ser, g, p, cm) ⇒ StandbySealed(g, p, cm)` | it is a generation the standby's sentinel sealed on its chip: that generation, on that parent, under that commitment |
| **K3** | `ContinuedBy(i, ser, g, p, cm) ⇒ DecidedOn(i, ser, p)` | it follows the bundle that custodian decided the failover for |
| **L** | `Went(ok)` unreachable — expected false | a continuation is recorded, so the other verdicts are not true of an empty model |

## The verdicts: the models of the continued chain

| model | what changes | G2 | K1 | K2 | K3 | L |
|---|---|---|---|---|---|---|
| `continued-base.pv` | the record as each custodian holds it | true | true | true | true | false |
| `continued-primary-compromised.pv` | the primary is the attacker's: its seed, and its chip's quotes over anything | true | true | true | true | false |
| `continued-primary-compromised-one-image.pv` | the same, and the standby is a machine of the primary's image: one measurement, two sentinel keys | true | true | true | true | false |
| `continued-primary-compromised-one-key.pv` | the same, and the policy gives both sentinels one key (the alternative ADR 0041 refuses) | true | true | **false** | true | false |
| `continued-standby-seed-leaked.pv` | the standby sentinel's seed has leaked and is used off the chip | true | true | true | true | false |
| `continued-standby-seed-leaked-nochip.pv` | the same, and a custodian asks no chip's report on the record | true | true | **false** | true | false |
| `continued-tee-key-leaked.pv` | the chips' attestation key has leaked | true | true | true | true | false |
| `continued-seed-and-tee-key-leaked.pv` | the seed and the chips' key have both leaked | true | true | **false** | true | false |
| `continued-parent-not-checked.pv` | a custodian does not hold the record's parent to the bundle it decided for (the alternative this part refuses) | true | true | true | **false** | false |
| `continued-one-custodian-compromised.pv` | custodian three's escrow key is the attacker's | true | true | true | true | false |
| `continued-two-custodians-compromised.pv` | custodians two and three's escrow keys are the attacker's | **false** | true | true | true | false |

What they say. A record is the standby sentinel's when two things hold together: the signature
under the key the policy names for it, which the record itself names, and the report of the
standby's chip over that record. With the seed stolen and used off the chip, K2 holds; it falls
when the report is not asked for. With the chips' key leaked it holds; it falls when the seed
is stolen too. A primary in the attacker's hands — its seed, its chip's quotes — continues
nothing, also when the standby is a machine of the same image and attests the measurement the
primary does: only the key says which of them sealed a record. Given one key for both it does
(`continued-primary-compromised-one-key.pv`), which is why a policy may not give them one. The
parent ties a continuation to the failover a custodian carried out: unchecked, an earlier chain
under the standby sentinel's key is recorded as the continuation
(`continued-parent-not-checked.pv`, K3). And the new key is as secret as part four's: one
custodian in the attacker's hands learns nothing of it, two learn it.

## A custodian that released nothing follows the others: what is modelled, and where it is in ADR 0042

Part seven, continued. These nine models were written before the code they describe (ADR 0042,
step 9e of its implementation); the right column names the decision each line models, and the
code where it is in the tree.

A custodian goes on with the standby's chain from a restore it confirmed itself, and only a
custodian that released a share confirms one: its confirmation is the standby's receipt held to
its own release. One whose share did not open, or that refused the generation the two others
released, confirmed nothing. Before this part it stayed with a primary that was gone, and the
chain that went on had two custodians of three. What it can go by is in the standby's chain
already: the standby's sentinel seals nothing until it holds the words of as many custodians as
the threshold, and a custodian addresses a word to that sentinel only after a restore it
confirmed. So the third custodian holds the record that continues the chain as the two did,
holds its parent to a generation of the primary's chain whose record it holds itself, and holds
the words of two custodians of the policy that stand beside the record's shares — and follows.

| In the model | In ADR 0042 |
|---|---|
| The policy names the primary's sentinel and chip, the standby's chip and its own sentinel, and the three custodians: their signing keys, and the chip their words are held to | `failover.Policy`: `custody.custodians` beside `standby.sentinel` (decisions 7 and 11) |
| Custodians one and two carry the failover out: the trigger and the generation under the primary sentinel's key and chip, a release under the custodian's signing key, and the standby's receipt of that restore under the standby's chip (`Confirmed`). Only then does each address a word to the standby's sentinel; before any failover each gave one to the primary's sentinel | decisions 5 and 6, and parts four and five; a custodian's keeper of the standby's chain is started from a restore its own log confirms (decision 11) |
| The standby restores from the releases of those two, and its sentinel seals the generation after the one restored only once it holds their two words: each of the two shares to the key its custodian's word offers, the third to that custodian's escrow key of the policy | `sentinel.CustodyConfig.WordsBeforeFirstSeal`, the threshold for a sentinel that goes on after a failover (decision 11) |
| Custodian three, which confirmed nothing, follows when: the record is under the key the policy names for the standby's sentinel and under the standby chip's report; its parent is a generation of the primary's chain whose record it holds; and beside its shares stand the words of custodians one and two — each under this policy, under its custodian's signing key and chip, addressed to the standby's sentinel, offering the key the record deals that custodian's share to (`FollowedBy`) | decision 11, "A custodian that released nothing of the generation restored follows the others"; `failover.FindFollowing` and `Executor.Follow` (`internal/vault/failover/follow.go`), `Policy.wordsBeside`; the custodian looks for it before it decides, while its decision is open (`carryOut`) and beside its watch (`sagvd failover`, `watchOrFollow`) |

Abstractions, beside those of part seven. Custodians one and two carry the failover out and
custodian three follows: the roles are the same for any two and the third. The failover ends at
the standby's receipt, which stands for the restore; the shares of the generation restored, and
that it is dealt to the policy's custodians, are part four's. A word offers one key and says
nothing of what its custodian holds (part five). The primary's chain has two generations, and
the compromise report names the second. One continuation.

| | Query | Reads |
|---|---|---|
| **G2** | `attacker(kg2)` | the key of the generation the standby's sentinel sealed stays secret |
| **F1** | `FollowedBy(j, ser, g, p, cm) ⇒ PolicyIssued(ser)` | the follower follows under a policy the operator issued |
| **F2** | `FollowedBy(j, ser, g, p, cm) ⇒ StandbySealed(g, p, cm)` | what it follows is a generation the standby's sentinel sealed on its chip: that generation, on that parent, under that commitment |
| **F6** | `FollowedBy(j, ser, g, p, cm) ⇒ PrimarySealed(p)` | the parent is a generation the primary's sentinel sealed |
| **F3** | `FollowedBy(j, ser, g, p, cm) ⇒ Confirmed(one, ser, p1) ∧ Confirmed(two, ser, p2)` | custodians one and two each confirmed a restore under that policy |
| **F4** | `FollowedBy(j, ser, g, p, cm) ⇒ Confirmed(one, ser, p) ∧ Confirmed(two, ser, p)` | ... the restore of that parent |
| **F5** | `FollowedBy(j, ser, g, p, cm) ⇒ Confirmed(two, ser, p2)` | custodian two confirmed a restore under that policy |
| **L** | `Went(ok)` unreachable — expected false | the follower follows, so the other verdicts are not true of an empty model |

## The verdicts: the models of the custodian that follows

| model | what changes | G2 | F1 | F2 | F6 | F3 | F4 | F5 | L |
|---|---|---|---|---|---|---|---|---|---|
| `follows-base.pv` | the follower's checks as they are | true | true | true | true | true | true | true | false |
| `follows-standby-seed-leaked.pv` | the standby sentinel's seed has leaked and is used off the chip | true | true | true | true | true | true | true | false |
| `follows-tee-key-leaked.pv` | the chips' attestation key has leaked | true | true | true | true | true | true | true | false |
| `follows-standby-compromised.pv` | the standby is the attacker's: its sentinel's seed, and its chip's quotes at its measurement | true | true | **false** | true | true | **false** | true | false |
| `follows-standby-compromised-words-not-asked.pv` | the same, and the follower takes the record alone (the alternative this part refuses) | true | true | false | true | **false** | false | **false** | false |
| `follows-standby-compromised-addressee-not-asked.pv` | the same, and a word counts whichever sentinel it is addressed to (the alternative this part refuses) | true | true | false | true | **false** | false | **false** | false |
| `follows-standby-compromised-parent-not-checked.pv` | the same, and the follower does not hold the record's parent to a generation of the primary's it holds (the alternative this part refuses) | true | true | false | **false** | true | false | true | false |
| `follows-standby-and-one-custodian-compromised.pv` | the standby and custodian one are the attacker's: fewer custodians than the threshold | true | true | false | true | false (below) | false | true | false |
| `follows-standby-and-one-custodian-compromised-one-word.pv` | the same, and one custodian's word is enough (the alternative this part refuses) | true | true | false | true | false | false | **false** | false |

What they say. With the standby as the policy pins it, the follower follows one thing: the
generation the standby's sentinel sealed on its chip, on the bundle that custodians one and two
each confirmed the restore of, under a policy the operator issued (the first row). The seed of
the standby's sentinel, stolen and used off the chip, changes nothing, and neither does the
chips' key in the attacker's hands: the record needs the seed and the chip together, and the
words need the custodians' signing keys.

A standby that is the attacker's altogether — the seed, and the chip's quotes at the pinned
measurement — can show the follower a record its sentinel never sealed (F2), on another
generation of the primary's chain than the one that was restored (F4). That is the bound of
this part, and it is the standby's, not the follower's: such a standby holds whatever was
restored there, and the chain it makes is on a machine that is the attacker's already. What it
cannot do is lead the follower alone. Two custodians of the policy each confirmed a restore
under that policy before the follower moved (F3), and the parent is still a generation the
primary's sentinel sealed (F6). Each of the follower's checks is what holds one of those: take
the words away, or count a word addressed to another sentinel — every custodian gives the
primary's sentinel such words before any failover — and the same standby leads the follower
with no custodian having confirmed anything (F3 and F5 fall); leave the parent unchecked and it
names a parent nobody sealed (F6 falls).

The last two rows are the threshold. With the standby and one custodian in the attacker's
hands, F3 is false because custodian one is the attacker — its word counts, as its share
does — and the follower still does not move until custodian two, which is not, has confirmed a
restore (F5). Ask for one word in place of two, and it moves on the attacker's word alone.

## A lost custodian is replaced by the rest: what is modelled, and where it is in ADR 0042

Part eight. These thirty-eight models were written before the code they describe (ADR 0042,
steps 10 and 11 of its implementation); the right column names what of decision 8 each line
models. Six families, in the order of the act: a custodian hears another, or does not
(`heard-`); who decides that one is lost, and which machine comes in (`replace-`); the operator
removes a custodian that answers (`remove-`); the shares, made anew (`redeal-`); a sub-share that
does not check (`accuse-`); and the shares made anew, under the operator's next policy
(`redeal-next-policy`). Each family takes from the one
before what that one shows: the second starts from a loss the first shows to be no replay, the
third starts the second from the operator's removal in place of a loss, and the shares are dealt
to keys the second shows to be the right machine's.

### A custodian hears another

| In the model | In ADR 0042 |
|---|---|
| The policy names custodian one's signing key and the measurement its chip must attest | decision 7 |
| Custodian two asks with a number of its own; custodian one's answer names the policy, itself, who asked and the number, under its signing key and its chip's report at the measurement the policy pins. Custodian two holds it to that signing key, that measurement and its own number, under whatever policy and in whatever place the answer says | decision 8, *Lost* |
| Custodian one answers in the first stage and is gone in the second | the loss itself |

Abstractions. "For longer than the policy says" is a clock, and a clock is outside the symbolic
model, as the watch's is in part three: two stages stand for "there" and "gone". The attacker is
the network. It can keep any answer from arriving, so a custodian that lives can be held lost:
that is the limit "Dead or cut off" of ADR 0042, and no check ends it. What is assumed of a chip
at the pinned measurement is what part five assumes: it runs the deployment's code, which
answers under the key made on that machine and no other.

| | Query | Reads |
|---|---|---|
| **H** | `Heard(n) ⇒ Answered(n)` | custodian two hears custodian one to its number only if custodian one answered that number |
| **L0** | `HeardIn(ph0)` unreachable — expected false | it hears it while it is there, so the other verdicts are not true of an empty model |
| **L1** | `HeardIn(ph1)` unreachable | it does not hear it once it is gone |

| model | what changes | H | L0 | L1 |
|---|---|---|---|---|
| `heard-base.pv` | the answer as decision 8 has it | true | false | true |
| `heard-no-number.pv` | an answer names no number and nobody who asked (the alternative this part refuses) | **false** | false | **false** |
| `heard-signing-key-stolen.pv` | the signing key of the custodian that is gone was stolen | true | false | true |
| `heard-signing-key-stolen-nochip.pv` | the same, and no chip's report is asked on an answer (the alternative this part refuses) | **false** | false | **false** |
| `heard-tee-key-leaked.pv` | the chips' attestation key has leaked | true | false | true |

What the rows show. A custodian that is gone is not heard again, whoever holds the network and
whatever it kept of the answers given before (L1). Take the number out — a signed "I am here" —
and any old answer is heard for ever (second row): whoever destroyed a custodian would keep its
place from being filled. The signing key alone, copied off the machine before it went, answers
nothing: the report is of a chip at the measurement the policy pins, and a machine of that image
answers under its own key (third row). Without the report the stolen key speaks for the dead
(fourth). The chips' key alone does not (fifth): the answer is under the custodian's signing key.
None of it rests on the policy the answer names. That a custodian is there does not depend on
the policy it is under, and the code takes the answer of a custodian that the operator's next
policy has reached already, or has not reached yet (`internal/vault/redeal/hearing`); what a
custodian holds lost, and an offer, are taken under the reader's own policy, as the second
family has them.

### Who decides, and which machine comes in

| In the model | In ADR 0042 |
|---|---|
| The policy names the custodians' signing keys and their measurement, and the next machine of the reserve: its signing key and its measurement | decision 7: `custody.reserve` (`failover.Policy`) |
| Custodian two holds custodian one lost itself; asks custodian three with a number of its own; and takes custodian three's statement that it holds custodian one lost — the policy, the custodian lost, itself and the number, under its signing key and its chip's report | decision 8, *Lost*: k holdings, by k custodians of the current set, are the decision |
| The machine that comes in answers with an offer: the policy, the place it takes, the custodian it is for and that custodian's number, and a key it made on its chip, under the signing key the policy names for it and its chip's report at the measurement the policy pins for it | decision 8, *Who comes in* |
| Custodian two deals `ss` to the key offered, and to no other | decision 8, *Re-dealing*; the shares themselves are the third family |

Abstractions. One sub-share stands for what is dealt. One machine is the reserve, so "the next,
in the operator's order" is that machine, and the order of a longer reserve is not modelled.
The operator's signature that removes a custodian is the next family's. Not modelled: the
operator's stop before each step (decision 10) — the stop list is part four's.

| | Query | Reads |
|---|---|---|
| **N** | `attacker(ss)` | the sub-share dealt to the machine that comes in stays secret |
| **W1** | `Dealt(i, ser, kr, kn, n) ⇒ PolicyIssued(ser) ∧ Reserve(ser, kr)` | a custodian deals only to the machine the operator's policy names as the next of its reserve |
| **W2** | `Dealt(i, ser, kr, kn, n) ⇒ Offered(kr, kn, n)` | ... and to a key that machine made on its chip, for that number |
| **D1** | `Dealt(two, ser, kr, kn, n) ⇒ HoldsLost(two, ser, one)` | custodian two deals only when it holds custodian one lost itself |
| **D2** | `Dealt(two, ser, kr, kn, n) ⇒ SaysLost(three, ser, one, n)` | ... and when custodian three said that it does, to custodian two's number |
| **L** | `Dealt(i, ser, kr, kn, n)` unreachable — expected false | custodian two deals, so the other verdicts are not true of an empty model |

| model | what changes | N | W1 | W2 | D1 | D2 | L |
|---|---|---|---|---|---|---|---|
| `replace-base.pv` | the checks as decision 8 has them | true | true | true | true | true | false |
| `replace-one-custodian-compromised.pv` | custodian three is the attacker's: its signing key, and its chip's quotes | true | true | true | true | **false** | false |
| `replace-one-custodian-compromised-one-statement-enough.pv` | the same, and a custodian deals on another's statement alone (the alternative this part refuses) | true | true | true | **false** | false | false |
| `replace-any-machine-of-the-image.pv` | the offer of any machine at the reserve's measurement is taken (the alternative this part refuses) | true | **false** | true | true | true | false |
| `replace-reserve-signing-key-stolen.pv` | the reserve machine's signing key was stolen | true | true | true | true | true | false |
| `replace-reserve-signing-key-stolen-nochip.pv` | the same, and no chip's report is asked on an offer (the alternative this part refuses) | **false** | true | **false** | true | true | false |
| `replace-tee-key-leaked.pv` | the chips' attestation key has leaked | true | true | true | true | true | false |
| `replace-any-number.pv` | a statement and an offer are taken whatever number they name (the alternative this part refuses) | true | true | **false** | true | **false** | false |

What the rows show. A machine of an attacker's does not become a custodian. A sub-share goes
only to the machine the operator named beforehand (W1), to a key that machine made on its chip
for this replacement (W2), and nobody else reads it (N). A machine of the same image that the
policy does not name is turned away by the signing key (fourth row: without that check W1
falls, and the sub-share goes to a machine the operator never chose); the signing key stolen is
turned away by the chip (fifth row), and without the chip's report the thief reads the sub-share
(sixth). And one custodian does not change the set. With custodian three in the attacker's
hands its statement is the attacker's (D2 falls), and custodian two still deals only when it
holds custodian one lost itself (D1): one custodian that lies starts nothing. Let one statement
be enough and it does (third row). The number is what makes a statement and an offer of now
(last row): without it a holding that custodian three once had and has no longer counts again,
and so does an offer whose key its machine has since destroyed.

### The operator removes a custodian that answers

A custodian an attacker holds whole answers as it always did: its silence never comes, and no
custodian holds it lost by silence. The operator's signature removes it (ADR 0042, decision 8:
"The operator's signature removes a custodian too"). The removal is in the operator's stop list
of ADR 0010, under the operator's key, and names a policy, a place and the signing key of the
machine there, and nothing else. The operator gains by it nothing it does not have already: it
signs the policy that names the set. These seven were written before the code.

| In the model | In ADR 0042 |
|---|---|
| The operator's stop list removes custodian one under its policy: the policy, the place, the signing key of the machine there, under the operator's key | decision 8, *Lost*; the stop list of ADR 0010 (`internal/vault/revocation`) |
| Beside it the list has two removals that are not of custodian one under this policy: of custodian one under the policy before, and of another machine of place one under this policy (the machine custodian one replaced, say) | the removals a reader must not take for this one |
| Custodians two and three each read the removal — under the operator's key, of their own policy, of the machine their set has in that place — and hold custodian one lost on it | decision 8, *Lost*: a holding whose ground is the operator's signature |
| From there on, the second family: custodian two asks custodian three with a number of its own and takes its statement that it holds custodian one lost, then the offer of the next machine of the reserve, and deals to its key | decision 8, *Lost* and *Who comes in* |
| Custodian one is the attacker's, whole: its signing key, and its chip's quotes at the custodians' measurement | the case the removal is for |

Abstractions. As in the second family, one sub-share stands for what is dealt and one machine is
the reserve. The set a custodian hears is the policy's own; a set with a replacement behind it
names, in a place, the machine that came in, and a removal of the machine it replaced is the one
the model gives the attacker as "another machine of place one". That custodian one answers is
not in the model, which has no clock and no silence: here nothing but a removal makes a custodian
hold another lost. Three rules of the code are outside it: a holding on the operator's signature
does not end when the machine answers, and outlives a restart of the custodian that holds it; it
ends when a newer stop list of the operator's no longer removes that machine, or when a
re-dealing replaced it; and the statement of a custodian the operator removed counts in no
decision about another. A stop list older than one already read is refused (part one,
`keyrelease-stop-rollback.pv`).

| | Query | Reads |
|---|---|---|
| **N** | `attacker(ss)` | the sub-share dealt to the machine that comes in stays secret |
| **W1** | `Dealt(i, ser, kr, kn, n) ⇒ PolicyIssued(ser) ∧ Reserve(ser, kr)` | a custodian deals only to the machine the operator's policy names as the next of its reserve |
| **W2** | `Dealt(i, ser, kr, kn, n) ⇒ Offered(kr, kn, n)` | ... and to a key that machine made on its chip, for that number |
| **O1** | `Dealt(two, ser, kr, kn, n) ⇒ Removed(ser, one, k1)` | custodian two deals only when the operator removed custodian one — that machine, in its place — under that policy (`k1` is custodian one's signing key) |
| **O2** | `SaysLost(three, ser, one, n) ⇒ Removed(ser, one, k1)` | custodian three says it holds custodian one lost only when the operator removed it so |
| **D2** | `Dealt(two, ser, kr, kn, n) ⇒ SaysLost(three, ser, one, n)` | custodian two deals only when custodian three said that it holds custodian one lost, to custodian two's number |
| **L** | `Dealt(i, ser, kr, kn, n)` unreachable — expected false | custodian two deals, so the other verdicts are not true of an empty model |

| model | what changes | N | W1 | W2 | O1 | O2 | D2 | L |
|---|---|---|---|---|---|---|---|---|
| `remove-base.pv` | the removal and the checks as decision 8 has them | true | true | true | true | true | true | false |
| `remove-custodian-three-compromised-too.pv` | custodian three is the attacker's too: its signing key, and its chip's quotes | true | true | true | true | true | **false** | false |
| `remove-only-elsewhere.pv` | the operator removes custodian one only elsewhere: under the policy before, and another machine of its place under this policy | true | (vacuous) | (vacuous) | (vacuous) | (vacuous) | (vacuous) | **true** |
| `remove-only-elsewhere-any-signer.pv` | the same, and a removal is taken under whatever key comes with it (the alternative this part refuses) | true | true | true | **false** | **false** | true | false |
| `remove-only-elsewhere-any-policy.pv` | the same, and a removal is taken whatever policy it names (the alternative this part refuses) | true | true | true | **false** | **false** | true | false |
| `remove-only-elsewhere-any-machine.pv` | the same, and a removal of a place is taken whatever machine it names there (the alternative this part refuses) | true | true | true | **false** | **false** | true | false |
| `remove-tee-key-leaked.pv` | the chips' attestation key has leaked | true | true | true | true | true | true | false |

What the rows show. The removal is the operator's, and only the operator's: with custodian one
the attacker's whole, a custodian holds it lost only on the operator's removal of that machine
under its own policy (O1, O2), and from there the replacement is the second family's — to the
machine the operator named, to a key it made on its chip (W1, W2), read by nobody else (N). With
custodian three the attacker's too, two of the three custodians are the attacker's: its statement
is the attacker's (D2 falls), and custodian two still deals only on the operator's removal (O1).
What the operator removed elsewhere removes nothing here (third row: nothing is dealt). Take a
removal under whatever key comes with it, and the attacker removes whom it likes (fourth row);
take it whatever policy it names, and a removal under the policy before takes the machine out of
the next (fifth); take a place's removal whatever machine it names there, and the removal that
took out the machine custodian one replaced takes out custodian one as well (sixth) — and, read
so, every machine that comes into that place after it, until the reserve is spent. The
chips' key leaked removes nothing (last row): the removal is under the operator's key, and the
rest is held as the second family holds it.

### The shares

| In the model | In ADR 0042 |
|---|---|
| The sentinel's sharing of part four, with one thing more: `share(k, t, p, i)` and `commit(k, t, p)` name the sharing `p`, and the first commitment `e0(k, t)` is the same for every sharing of one key | decisions 1 to 3 |
| Custodians two and three each deal their own share: commitments to a fresh dealing, and a sub-share for each of the two others in an envelope to the key that one offered for it, in one signed message | decision 8, *Re-dealing* |
| A member checks each sub-share against the dealer's commitments and against the commitment to the dealer's share, which it computes from the commitments of the sharing being replaced; joins its sub-shares into its new share; computes the new commitments, and holds their first to the old first | decision 8, *Re-dealing*: the two checks, and "the key is the same and anyone can see that it is" |
| The acceptance names both dealings by digest and the new commitments, and binds nobody. A custodian puts its new share in force and destroys the old one when it holds the acceptances of all three | decision 8, *When the new shares stand* |
| A member gives the standby every share of the generation it holds and has checked, each named by the commitments of its sharing. The standby takes two shares of one sharing from two different members, to a number of its own; holds each to the commitments named; and holds what it assembles to the first of those commitments. It takes the commitments from the members and holds nothing to the sentinel's record, as in part four | decision 8, *A failover during a replacement*; decision 6 (`crosscloud.Receiver`: shares count together only when their tokens name the same commitments) |
| Three stages of one replacement: the old shares held and the dealing done; custodian two with its new share in force and the two others not yet; custodian three with its old share destroyed, and then taken whole | the order of decision 8 |
| The lost machine's share is the attacker's from the start | NIST SP 800-152 §10.1: what a lost site held is treated as disclosed |

Abstractions, beside those of part four. The arithmetic is symbolic. That two shares of one
sharing give the key and one gives nothing; that shares of two sharings of one key give nothing
(Wong, Wang and Wing 2002, Theorem 2); that the sub-shares two dealers deal one member join into
a share of a new sharing of the same key, which the two dealings determine (Desmedt and Jajodia
1997); that a sub-share checks only against the commitments of its own dealing and the
commitment to the share dealt (Pedersen 1991); and that two sub-shares of one dealing give the
share that was dealt — these are what the models assume, as the theorems give them, and not
what they prove. The arithmetic that has to give them is the code's, with its own tests. The
keys the sub-shares go to are the second family's. One generation; custodian one lost and
custodians two and three dealing: the roles are the same for any one lost and the two that stay.

One re-dealing. The tool does not count how many times a process that runs once takes a step,
and with a dealer in the attacker's hands it would have custodian two accept two dealings of
custodian three's. A `restriction` tells it what each process here does: in one re-dealing a
custodian accepts one new sharing — a second, different dealing of one dealer in a re-dealing is
that dealer's fault on the record. That of several re-dealings of a set at most one comes to
stand, and that no key is lost on the way — the machine that was to come in never answers and
the next of the reserve is taken; a renewal is under way when a custodian is lost — is the rule
of putting in force (decision 8, *More than one re-dealing of a set*). It is not modelled
here: `internal/vault/redeal` holds it and walks every order of acts — fourteen scenarios,
among them two replacements that name different custodians lost, a machine of the reserve
into two places, and four custodians with two places, under the rule of one side (decision 8,
*Of re-dealings that replace different machines*); the walk holds that no two re-dealings can
each be shown to stand, and reaches the limit of the rules — no replacement stands where the
custodians that stay chose two sides; nothing is destroyed — and finds it to be all there is
past what can finish.

One generation, too. The models put a generation in force on its own certificate
(`InForce(i, g, cm, n)`). The code deals the generations a dealer holds in one dealing, whose
acceptances are one certificate of all of them, and puts in force each generation of it whose
share the member still holds: one whose share the policy's count took — the generation being
past what the policy keeps — holds back none of the others (`replace.Member.Stand`), so what C
and U say of one generation holds of each.

The stages are a scenario, as the spans of part four are: what each member holds in each stage
is set by the model, and the verdicts say what follows from it. Renewal without a change of the
set (decision 8, "the same act with the same members") is the same model read with the machine
at index one being the custodian that was there: nothing in it depends on that machine being
new. Not modelled: time, the operator's stop, and the accusation, which is the fourth family.

| | Query | Reads |
|---|---|---|
| **G** | `attacker(kg)` | the genome key stays secret |
| **K** | `Opened(g, x, i, j) ⇒ x = kg` | a key the standby assembles is the key of the generation |
| **C** | `InForce(i, g, cm, n) ⇒ Accepted(one, g, cm, n) ∧ Accepted(two, g, cm, n) ∧ Accepted(three, g, cm, n)` | a custodian puts a new share in force, and destroys the old one, only when all three of the new set hold their shares of that sharing, checked |
| **C23** | `InForce(i, g, cm, n) ⇒ Accepted(two, g, cm, n) ∧ Accepted(three, g, cm, n)` | ... when custodians two and three do: what is left of C when the machine that came in is the attacker's |
| **C12** | `InForce(i, g, cm, n) ⇒ Accepted(one, g, cm, n) ∧ Accepted(two, g, cm, n)` | ... when the machine that came in and custodian two do: what is left of C when custodian three is the attacker's |
| **U** | `InForce(i, g, cm, n) ∧ InForce(j, g, cm, n′) ⇒ n = n′` | the new sharings of one sharing that custodians put in force are one sharing |
| **L0** | `OpenedOld(ph0)` unreachable — expected false | in the first stage a key is assembled from two old shares |
| **L23** | `OpenedNew(ph1, two, three)` unreachable — expected false | in the second, from the new shares of custodians two and three |
| **L21** | `OpenedNew(ph1, two, one)` unreachable — expected false | ... of custodian two and the machine that came in |
| **L31** | `OpenedNew(ph1, three, one)` unreachable — expected false | ... of custodian three and the machine that came in |

| model | what changes | G | K | C | C23 | C12 | U | L0 | L23 | L21 | L31 |
|---|---|---|---|---|---|---|---|---|---|---|---|
| `redeal-base.pv` | the replacement as decision 8 has it; custodian three is taken whole in the third stage, with its new share | true | true | true | true | true | true | false | false | false | false |
| `redeal-old-share-kept.pv` | custodian three, taken then, still holds its old share | **false** | true | true | true | true | true | false | false | false | false |
| `redeal-sub-share-key-kept.pv` | custodian three, taken then, still holds the key its sub-share came to | true | true | true | true | true | true | false | false | false | false |
| `redeal-taken-before-in-force.pv` | custodian three is taken in the second stage, before it has destroyed its old share | **false** | true | true | true | true | true | false | false | false | false |
| `redeal-only-the-share-in-force-given.pv` | a member gives the standby only the share it has in force (the alternative this part refuses) | true | true | true | true | true | true | false | **true** | **true** | **true** |
| `redeal-sub-share-shown.pv` | an accusation was made: the sub-share custodian two dealt the machine that comes in is shown to everybody | true | true | true | true | true | true | false | false | false | false |
| `redeal-newcomer-compromised.pv` | the machine that comes in is the attacker's, and no custodian is taken later | true | true | **false** | true | **false** | true | false | false | false | false |
| `redeal-dealer-compromised.pv` | custodian three is the attacker's from the start, and the lost machine's share is nobody's | true | true | **false** | **false** | true | true | false | false | false | false |
| `redeal-dealer-compromised-acceptance-names-no-dealing.pv` | the same, and an acceptance names neither the dealings nor the new commitments (the alternative this part refuses) | true | true | false | false | **false** | **false** | false | false | false | false |
| `redeal-in-force-at-once.pv` | a custodian puts its new share in force as soon as it has checked it (the alternative this part refuses) | true | true | **false** | **false** | **false** | true | false | false | false | false |

What the rows show. An old share with a new one opens nothing: the attacker holds the lost
machine's share from the start, reads every message of the replacement, afterwards takes
custodian three whole with its new share, and does not have the key (first row, G). What does
that is the erasure: leave custodian three its old share and the key is gone (second row). And
it is the erasure of the share, not of everything near it: the key its sub-share came to, left
on the machine, gives the attacker one sub-share of a dealing, and one says nothing (third
row). Between the loss and the erasure the old shares are two of three with one in the
attacker's hands, so a custodian taken then gives the key (fourth row). That is the limit ADR
0042 states — from a loss until the certificate both that remain must work correctly — and a
replacement is the faster the better.

The key is the same, and a failover in the middle restores the same generation. Whatever the
standby assembles is the key of the generation (K, in every row), though it takes the
commitments from the members that give it shares: a member names only a sharing it holds a
checked share of, it has itself held the first commitment of a new sharing to the first of the
one the sentinel sealed, and of the two that give, one is honest. The standby assembles the
key from the old shares before the new ones are checked, and from the new shares of any two of
the three once custodian two has destroyed its old one (L0, L23, L21, L31), though two of the
three have not seen the acceptances yet. That last is why a member gives every share it has
checked and not only the one it has in force. With the other rule (fifth row) nothing is
assembled in the second stage: custodian two gives a new share, custodian three an old one, the
machine that came in none, and no two are of one sharing. The failover would wait for the three
acceptances to reach a second member.

A failure leaves two valid shares of one sharing. A custodian destroys its old share only when
all three hold their shares of one new sharing, checked (C), and there is one such sharing (U):
until then custodians two and three hold the old shares, and from then on all three hold the
new. With the machine that came in the attacker's, its acceptance is the attacker's word, and
custodians two and three still hold theirs (C23); it reads its own new share and both
sub-shares, has the lost machine's old share beside them, and does not have the key (seventh
row, G). With custodian three the attacker's — dealing what it likes, to each as it likes — the
key stays secret and the same, the machine that came in and custodian two hold one sharing
(C12), and nothing else is put in force (U) (eighth row). What holds them to one sharing is
what the acceptance names. Leave the dealings and the new commitments out of it (ninth row) and
custodian three deals one dealing to custodian two and another to the machine that comes in:
each accepts, custodian two destroys its old share, and the two hold shares of two sharings,
which give nothing. And a custodian that puts its share in force as soon as it has checked it
(last row) destroys the old one while the others may hold nothing.

An accusation costs nothing (sixth row): the sub-share it shows to everybody is one of a
dealing, and one says nothing. A second of the same dealing — a member's own, read by whoever
holds that member — is not in this model: at a threshold of two the two give the dealer's
share (ADR 0042, the limit "What an accusation shows"; question 29 of its review).

### A sub-share that does not check

| In the model | In ADR 0042 |
|---|---|
| The offer of the machine that comes in, under its signing key and its chip's report, with a key for custodian two's sub-share | decision 8, *Who comes in* |
| Custodian two's dealing: its commitments, the offer it deals to, and the sub-share in an envelope to that offer's key | decision 8, *Re-dealing* |
| The member opens the envelope and checks the sub-share. If either fails it accuses: the dealing, and the key it offered, under its signing key | decision 8, *A sub-share that does not check* |
| A reader of the three messages holds the key shown to the key the offer named, and the offer to the one the dealing names; opens the envelope; checks the sub-share as the member did. One that checks names the accuser; one that does not, or an envelope that does not open, names the dealer | the same |

Abstractions. One dealer, one member, one sub-share. What the naming is for — nothing of that
re-dealing is put in force, and the party named is in every custodian's record — is not
modelled: the first is query C of the third family, and the second is a record.

| | Query | Reads |
|---|---|---|
| **A1** | `NamedDealer(d)` unreachable | the dealer is not named: expected true while the dealer is honest |
| **A2** | `NamedAccuser(d)` unreachable | the accuser is not named: expected true while the member is honest |
| **L** | `Took(d)` unreachable — expected false | a sub-share is taken, so the other verdicts are not true of an empty model |

| model | what changes | A1 | A2 | L |
|---|---|---|---|---|
| `accuse-base.pv` | the dealer and the member as they are | true | true | false |
| `accuse-dealer-compromised.pv` | the dealer is the attacker's: its signing key and its share | **false** | true | false |
| `accuse-newcomer-compromised.pv` | the machine that comes in is the attacker's: its signing key, and its chip's quotes | true | **false** | false |
| `accuse-newcomer-compromised-nothing-shown.pv` | the same, and the dealer is named on the accuser's word (the alternative this part refuses) | **false** | true | false |
| `accuse-newcomer-compromised-offer-not-named.pv` | the same, and a dealing does not name the offer it deals to (the alternative this part refuses) | **false** | false | false |

What the rows show. Whoever is named is the one that is wrong. A dealer in the attacker's hands
that deals what does not check is named, and the member it dealt to is not (second row). A
member in the attacker's hands that accuses a good dealing names itself, and the dealer is not
named (third row). Both rest on what is shown and what the dealing names. Name the dealer on
the accuser's word (fourth row), or let the dealing leave out the offer it deals to, so that
the accuser can show the key of another offer of its own (fifth), and an honest dealer is
named. Nothing in it waits for an answer of the party accused: a dealer that is the attacker's
cannot hold the naming up by keeping silent.

### A re-dealing under the operator's next policy

After a failover the operator signs the next policy, and it names the custodians in force: the set
a re-dealing left. What that re-dealing made — the shares of each generation it dealt anew, and
the record of each generation the sentinel then dealt to that set — is still what a failover under
the next policy would restore, so a custodian under the policy in force must be able to hold that
sharing to that policy. It holds it by its certificate: the acceptance of every member of the set
the re-dealing left, each held to the machine the policy in force names in that place — its signing
key, its chip — and not to the serial the acceptance was given under (ADR 0042, decisions 4 and 8).
The standby needs nothing of it: it holds the key the shares give to the first commitment and the
tag in the key's own ID, whichever sharing gave it. A policy that names another machine in a place
does not inherit what the first machine accepted. These three were written before the code.

| | Query | Reads |
|---|---|---|
| **M** | `Taken(s) ⇒ Named(i, k) ∧ Accepted(i, k, s)`, in each place | a sharing is held to the policy in force only on the acceptance, in each place, of the machine that policy names there |
| **L1** | `Taken(s)` unreachable — expected false | a sharing is taken, so M is not true of an empty model |
| **L2** | `Before(s)` unreachable | whether a sharing accepted under the policy before is taken under the policy in force |

| model | what changes | M | L1 | L2 |
|---|---|---|---|---|
| `redeal-next-policy.pv` | the next policy names the set the re-dealing left | true | false | false |
| `redeal-next-policy-another-machine.pv` | the next policy names another machine in place one | true | false | **true** |
| `redeal-next-policy-another-machine-any-signer.pv` | the same, and an acceptance is taken under the signing key it names itself (the alternative this part refuses) | **false** | false | false |

What they say. With the set the re-dealing left named by the next policy, the sharing it made is
taken under the next (L2 false, first row): what the re-dealing dealt anew is released now. With
another machine in place one, nothing the first machine accepted is taken (L2 true, second row):
the generations of that sharing are not released under that policy, the custodians say so in
their words, and the sentinel seals anew for the set it names. What keeps the first machine's
acceptance out is the signature under the key the policy in force names: take an acceptance under
whatever key it names itself, and a machine the policy in force does not name — the one it
replaced, or a machine of the same image — makes the sharing look the set's (M false, third row).

In the code, the next policy holds a sharing so (`replace.Named.Inherited`,
`failover.InheritedRedealings`), and a custodian under it releases what the re-dealing dealt
anew of a generation whose record names a set before the step it inherits, and nothing of the
sentinel's dealing of it (`failover.Executor.shares`); it goes on so with a re-dealing of the
policy before that it finds under way — one that left the set it names, and that the machine
took part in under that
policy: every statement of it held to the machine the next policy names in that place, under the
policy it was made under (`failover.Replacing.seat`). That such a re-dealing is finished at all is
liveness, which these models do not state; the tests on the release binaries hold it
(`TestLiveCustody_UnderTheNextPolicyAReplacementLeftUnfinishedIsFinished`).

A re-dealing under the next policy deals the chains before it anew with that policy's own. In the
code a member holds a dealing of a generation to the commitments of the sharing it is dealt from,
which the sentinel's record of the generation gives (`replace.Member.Dealt`); of a chain before, to
that chain's records as a keeper of the chain holds them (`failover.ChainRecords`), and a machine
that came in under the next policy, in no set the chain was dealt to, takes those records from its
dealers' copies, each file authenticating itself as it is taken (`failover.ChainCopy`). The keeper of the chain before
reads what such a re-dealing put in force for its machine, and destroys the key of the share it
replaced once C and U hold of every generation that key opens, as of any other
(`failover.KeeperConfig.Under`): the lost machine's old share gives nothing of the chain before
either (G). That a dealer gives its copy at all is liveness again; the test on the release
binaries holds it (`TestLiveCustody_UnderTheNextPolicyAReplacementDealsTheChainBefore`).

## Reproduce

ProVerif 2.05 on PATH, or `PROVERIF=/path/to/proverif` (built from
`https://proverif.inria.fr/proverif2.05.tar.gz`, sha256
`4871f53c32ab4a04669a060c4886ba5d9080496963fb980a9a62d2c429ceabc4`, with `./build -nointeract`,
which needs only an OCaml compiler; on the machine of the recorded run the whole of it takes
about eight minutes: the models of parts one to three under a minute, those of part four about
six, and those of parts five to eight seconds):

    make formal-check        # the models are what gen.py writes; the tables are the run's; the verdicts are the recorded ones
    make formal              # a new recorded run in formal/results/

The `formal` workflow (`.github/workflows/formal.yml`) does the same on every push, with the tool
built from the tarball by digest.
