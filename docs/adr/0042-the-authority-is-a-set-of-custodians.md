# ADR 0042 — The authority is a set of custodians: a genome key in shares, released by two of them, and a lost custodian replaced by the rest

- **Status:** Proposed (2026-11-18) — decided; of the steps under "Implementation", 1 to 8 are in the tree: the shares, the policy, the word a custodian gives the sentinel that it holds its share, the heartbeat that names what each holds, a key for each share and its destruction on the standby's word, the release by two custodians, the standby that checks and combines, and all of it on the release binaries. Of step 9 the kit is in the tree and has run as its dry run, the machines' own scripts on a workstation with a simulated TEE; the record of its runs on real chips is step 14's, in a pull request of its own. Of step 9a — a standby that goes on by itself under custodians (decision 11) — the models are in the tree (`formal/README.md`, part seven), and so are a custodian's record of the chain the standby continues, its keeper of the standby's generations (`internal/vault/failover`), and the commands that go on with them: `sagvd failover` as a custodian, after the restore and when it is started again, and `acpctl sentinel watch` as the standby's own sentinel, with their test on the release binaries (`test/integration`: the standby goes on, and the chain moves again under the next policy), and the kit's acceptance, in which the standby goes on (`scripts/hardware-test/authority-quorum`; in the tree as it runs in its dry run, its record on real chips is step 14's). Of step 9b — the life of a custodian's decision, and of a share at the standby (decisions 5 and 6) — the models (`formal/README.md`, part four) and the code are in the tree, with their test on the release binaries (`test/integration`: one custodian alone and then two; a custodian killed in the middle of a failover and started again), and the kit's mode for it (`alone`; in the tree as it runs in its dry run, its record on real chips is step 14's). Of step 9c — the standby steps back (decision 6) — the models and the code are in the tree, with their test on the release binaries (`test/integration`: under a quarantine the two custodians refuse the newest generation and the standby restores the one before), and the kit's mode for it (`quarantine`; in the tree as it runs in its dry run, its record on real chips is step 14's). Of step 9d — the sentinel's last word, as the standby names it (decision 6) — the models (`formal/README.md`, part four) and the code are in the tree, with their test on the release binaries (`test/integration`: two custodians whose copies end a generation before the sentinel's last word take that word as the standby names it), and the kit's mode for it (`word`; in the tree as it runs in its dry run, its record on real chips is step 14's). Of step 9e — a custodian that released nothing of the generation restored follows the others (decision 11) — the models (`formal/README.md`, part seven, continued) and the code are in the tree, with their tests on the release binaries (`test/integration`: a custodian whose share does not check, and one that sees no trigger, each follow the two that restored), and the kit's mode for it (`follows`: all three custodians alive, one with its share spoiled; in the tree as it runs in its dry run, its record on real chips is step 14's). Of step 9g — a custodian started again goes on from the sentinel's last word that it counted (decision 5) — the code is in the tree, with its tests on the release binaries (`test/integration`: custodians killed and started again while the sentinel speaks on an arming no policy names, with an older heartbeat put back, and while they watch the standby), and the kit's run of it: in the mode `rearmed` the two custodians are killed and started again while the sentinel speaks on the arming no policy names, and in every mode a custodian's record holds what it kept (in the tree as it runs in its dry run, its record on real chips is step 14's). Of step 10 — the replacement of a lost custodian (decision 8) — the models are in the tree (`formal/README.md`, part eight): a custodian hears another, who decides and which machine comes in, the shares made anew, and a sub-share that does not check. Of step 11, its code, the arithmetic is in the tree (`internal/genome/keyshare`: a holder deals its own share, a sub-share is held to its dealing, the commitments of the new sharing are computed and the sub-shares joined), with re-dealings in the vectors file that the second reader deals again; and so are the rules for more than one re-dealing of a set — a re-dealing stands on the acceptances of its openings, and a generation is put in force only in the one that stands — (`internal/vault/redeal`), walked over every order of acts, and the question and the answers the machines of a policy give each other (`internal/vault/redeal/statement`), and how the custodians of a set hear each other, one comes to hold another lost and k of them decide that it is (`internal/vault/redeal/hearing`), with `sagvd failover` as a custodian asking the others and answering them, and its test on the release binaries (`test/integration`: a custodian that goes silent is held lost by the others, and heard again), and the envelope a sub-share travels in (`internal/genome/escrow`), and what the members of a re-dealing say of it — the dealing, with the offers it is dealt by, and the opening, with what its dealer holds by sharings that re-dealings made; the acceptance, the record that it is in force, and the accusation with the judgment of who is wrong (`internal/vault/redeal/statement`), and what a machine keeps of a re-dealing where a restart finds it — the keys it offered, what was said, its own sub-shares and its new shares (`internal/vault/redeal/kept`), and the first acts of a member on it: the key it offers a dealer, and what it does with a dealing — it takes it, accuses, or records what shows the dealer wrong —, and what it joins and accepts then: its share of each new sharing, kept, and its acceptance of the dealings the shares are joined from —, and how a re-dealing comes to stand for it and its generations come in force: the acceptances and the records of the other members, each taken as its member's, the record it signs of each certificate, and its shares of a generation in the other re-dealings of the set destroyed when the generation is in force —, and the acts of a custodian that deals: the question it asks each other member for a key, the offer it takes only as the answer to a question it signed, its opening of the re-dealing, and its dealing of each share it holds, once, in as many dealings as that takes —, and what every member does with the accusation of another: it judges by the accusation and the dealing alone, keeps both, and names on its log whichever of the two is wrong —, and what the machines give each other: a parcel of a machine's own statements, each taken as its maker's or not at all, and a machine's turn, which is everything it does in a re-dealing of its own accord —, and the destruction of the share a replacement replaces, where the machine keeps that share of the replacement before: one replacement follows another —, and the lineage of a set in force, by which whoever was no part of a re-dealing holds the set and its sharings to the policy —, and what a re-dealing deals anew: by the sentinel's sharing what no opening names, and by a sharing that a re-dealing made what the opening of every dealer names alike (`internal/vault/redeal/replace`); a custodian's keeper reads the records of a re-dealing on its own log, its word names the new sharing of a generation in force, it destroys the key of an envelope whose shares are all replaced, it keeps the shares re-dealings made for as long as the policy has it keep their generations — every share it keeps of one, in force or not —, the machine that came in has a keeper in its place, and a keeper says what it holds by re-dealings and gives the sets of its lineage; a machine is wired into the re-dealings of its policy's custodians and carries one out round by round: a first replacement, from the policy's own set, and a second, from the set the first left, whose machine that comes in is shown how that set came to be and holds the dealings to the sets it was shown; every point of failure of a machine of three is walked in both, and ten custodians lost one after another are replaced one after another (`internal/vault/failover`); a machine gives the part of its lineage it can show, and a custodian whose set a re-dealing made carries that lineage in its handshake with the standby, which takes it, and bounds how long a handshake's body takes and how many long ones it reads at once (`internal/bootstrap/crosscloud`); and `sagvd failover` hosts replace a lost custodian by themselves, a machine of the reserve among them, and a second one after it (`cmd/sagvd`); and what a re-dealing made outlives its policy for the operator's next — modelled first (`formal/README.md`, part eight, fifth family), held to the next policy's machines (`internal/vault/redeal/replace`), taken by a custodian's keeper and host under the next policy, and released in a failover under it (`internal/vault/failover`, `cmd/sagvd`); and the removal of a custodian by the operator's signature — modelled first (`formal/README.md`, part eight, the `remove-` family), carried in the operator's stop list (`internal/vault/revocation`), taken by a custodian's hearing, which holds the custodian removed lost however it answers (`internal/vault/redeal/hearing`), by `sagvd failover` hosts that replace a custodian the operator removed while it answers (`cmd/sagvd`), and signed by the operator's command (`acpctl stop issue --remove-custodian`). Of step 12 — the replacement on the release binaries — the rig and its first checks are in the tree (`test/integration`: a custodian lost while the primary lives is replaced by the two that stay; and the plan's acceptance, after which the set is made whole again by the two that stayed and the machine of the reserve, the primary's chain kept closed beside the standby's and the generations of both dealt anew, every key of an old share destroyed), and so is the destruction of the keys of replaced shares after a failover (`internal/vault/failover`, `cmd/sagvd`), the second loss under the operator's next policy and what the custodians refuse (`test/integration`: the key released to the next standby by the machine that came in and a custodian that stayed; one custodian alone brings no machine in; a machine no policy names, one on a chip not its own, one on another image are not heard), and what the next policy finds of a replacement under way: the machines go on with a replacement of the policy before that left the set it names, each custodian keeps its own copy of the chains it tends and tends a chain before closed from it, a generation comes in force on its own certificate, and what opens a generation the next policy no longer keeps goes by its count, the key of the share the sentinel dealt by what the copy shows it to open (`internal/vault/redeal/replace`, `internal/vault/failover`, `cmd/sagvd`; `test/integration`: the next policy signed before the two custodians that stayed put the replacement's shares in force, and after), and a replacement under the next policy, which deals the chain before with the next policy's own: the custodians give their copies of the chains they tend, the machine that comes in takes the chain before from its dealers and holds what it is dealt of it to those records, and the keeper of the chain before takes what the replacement put in force for its machine and counts nothing, the count of the chain before being the next policy's, after its failover too (`internal/vault/failover`, `cmd/sagvd`; `test/integration`: the primary lost alone, the next policy signed, a custodian lost under it and replaced by a machine of its reserve, and the key then given to the next standby, EXACT), and ten losses in a row on the release binaries — the primary and a custodian lost at once, the place lost going round, each lost machine replaced by the next of the reserve and the operator's next policy signed once the three hold the newest generation by one sharing, and at the end the primary alone lost and the key given, EXACT, by the three machines that came in by replacements —, with the opening of a machine that holds more than one chain, the release under the next policy of what the replacement dealt anew, and a record that names the machine in each place of the set its shares are dealt to, which a re-dealing holds a generation to (`internal/genome/sentinel`, `internal/vault/redeal/replace`, `internal/vault/failover`, `cmd/sagvd`; `test/integration`). Step 13 is not in the tree yet. This line changes with the steps
- **Date:** 2026-11-18
- **Deciders:** Serhii Nikolaichuk, Rodion Sorokin
- **Extends:** ADR 0010 (the operator's stop), ADR 0011 (key escrow), ADR 0012 (the sentinel and the failover policy), ADR 0017 (the chip's word over every record), ADR 0029 and ADR 0030 (the KEM suites; the FIPS build), ADR 0032 (the protocols in ProVerif), ADR 0041 (a standby goes on by itself)
- **Supersedes in part:** ADR 0016 — its consequence "Automatic re-provisioning is not offered" and its alternative "Threshold custody can wrap the same envelope later". How a custodian's own keys are sealed to its host (ADR 0016, 0022, 0037, 0038) stands
- **Amends:** the seal record (`vault-genome/seal-record/v2`: the custody of the key); the sentinel's heartbeat (`vault-genome/heartbeat/v2`: what each custodian holds); a custodian's word to the sentinel (`vault-genome/custody-word/v1`); a custodian's question to the standby and the standby's word of what it holds whole (`vault-genome/standby-holding-query/v1`, `vault-genome/standby-holding/v1`); what the machines of a policy ask and answer each other when a custodian is replaced (`vault-genome/custody-question/v1`, `vault-genome/custody-here/v1`, `vault-genome/custody-lost/v1`, `vault-genome/custody-offer/v1`), and what the members of a re-dealing say of it (`vault-genome/custody-dealing/v1`, `vault-genome/custody-acceptance/v1`, `vault-genome/custody-in-force/v1`, `vault-genome/custody-accusation/v1`); what stands beside a bundle in place of one escrow envelope (`vault-genome/key-shares/v1`); the failover policy (`vault-genome/failover-policy/v3`: the custodians, the threshold, the reserve); the key release token (a share as a purpose); the restore receipt (the releases it used); the handshake request a custodian sends the standby (`cross-cloud-handshake-request` schema 3: the lineage of the set in force for it); `sagvd failover` (a custodian); `acp-bootstrap` (it verifies and combines); `acpctl`; the audit log (new kinds)

## Context

One machine holds what opens every genome. The release authority's escrow
key opens the key of each generation, it is sealed to the authority's host
(ADR 0016), and when that host is gone a person brings the authority back
from the operator's recovery envelope (C28). ADR 0016 says why: "Automatic
re-provisioning is not offered: a key that reseals itself unattended is a
key an intruder can ask for."

Four facts of the code are what this record changes.

- `escrow.Seal` encapsulates the whole key of a generation to one escrow
  public key (`vault-genome/key-escrow/v2`); the seal record names that
  key's tag (`escrow_key`).
- `failover.Executor.Failover` is one process: it chooses the generation,
  records `FAILOVER_DECIDED`, opens the envelope and hands the key itself
  to `kms.Coordinator.CoordinateRestore` under `PurposeSealing`.
- `crosscloud.Receiver.HandleKeyReleaseToken` verifies one token under
  the source authority's key and registers the key it unwraps; a standby
  holds the whole key after one release.
- A lost authority is restored by `acpctl escrow recover` piped into
  `sagvd escrow-provision -stdin`: the same key, sealed to a new chip, by
  a person who holds the recovery key.

What is asked of the authority now (the plan of 2026-11-08, stage 1, and
its additions of 2026-11-18): no one machine may be enough to take the
key; the loss of one machine may not stop a failover; a lost custodian is
replaced by the protocol, without a person; and only a person stops it.

What the standards require of such a design is collected, requirement by
requirement, in "What this rests on" below. In short: a key outside the
device that uses it exists only as shares, each of which gives no
knowledge of the key, at least two are needed, and no holder ever has
enough of them (NIST SP 800-57 Part 1 Rev. 5 §8.1.5.2.1; NIST SP 800-152
§6.7.4–§6.7.5; FIPS 140-3 as the Implementation Guidance gives it in
9.5.A; PCI PIN Security Requirements v3.1, Requirements 6 and 21); what a
damaged or lost site held is treated as disclosed and replaced (NIST SP
800-152 §10.1); and the recovery policy, the lifetimes and the
dependencies of the keys are written down (NIST SP 800-152 §6.4.17 and
§6.8.1; NIST SP 800-57 Part 1 Appendix B.5).

No standard read for this record describes a set of custodians that
replaces one of its members and makes the shares anew without assembling
the key. NIST describes the operation — "the shareholders can perform
resharing without a dealer … without ever reconstructing the secret",
also "for new threshold structures", citing Desmedt and Jajodia (NIST IR
8214 §3.1.3) — and in January 2026 called for submissions of threshold
schemes (NIST IR 8214C); it has approved none. The method is in the
published work this record names where it uses it.

## Decision

1. **The key of each generation is split when it is sealed.** The
   sentinel, having sealed a generation under a fresh key, splits that key
   into shares, one for each custodian the policy names, and erases the
   key and everything the splitting used. There is no long-lived key that
   the custodians share: each generation has its own key, as before, and
   its own shares. The primary still keeps nothing that opens what it
   sealed.

2. **The scheme is Shamir's, with a threshold of at least two; the default
   is 2 of 3.** The field is the field of scalars of NIST P-384, of prime
   order q. The key, thirty-two bytes, is the integer K below 2²⁵⁶ they
   spell, big-endian, and is shared as it is: no key is derived from
   another. For a threshold k and n custodians the sentinel draws two
   polynomials of degree k − 1 over that field, F with F(0) = K and G with
   G(0) = t for a uniformly random t, every other coefficient uniformly
   random; the share of the custodian with index i (1 ≤ i ≤ n) is the pair
   (F(i), G(i)). Any k shares give K by interpolation at zero; k − 1 give
   nothing: every value of the key is equally likely (Shamir 1979). The
   formats carry k and n; a policy with k below two is refused, and so is
   one whose k is not more than half of n (decision 7). The scheme's name
   in the formats is `shamir-pedersen-p384-v1`.

3. **Every share can be checked by whoever holds it, and the check tells
   nothing about the key.** The seal record carries commitments to the
   coefficients of the two polynomials, E_j = f_j·P + g_j·H for j from 0
   to k − 1, where P is the base point of P-384 and H a second point whose
   logarithm to the base P nobody knows: the output of RFC 9380's
   `P384_XMD:SHA-384_SSWU_RO_` on a fixed label of this product. A share
   (s, t) with index i is valid when s·P + t·H equals the sum of i^j·E_j.
   These are Pedersen's commitments (Pedersen 1991, §3–§4): E_0 is
   uniformly distributed whatever the key is, so the record reveals
   nothing of it, and a party that could open a commitment two ways would
   know the logarithm of H. The record is signed by the sentinel and
   quoted by the primary's chip like every record since ADR 0017, so the
   commitments have the standing the record has.

   Feldman's commitments, which RFC 9591 uses, are not taken: they publish
   K·P, and a commitment to the key itself is information about the key
   (Herzberg et al. 1995, §2.2).

4. **Each share goes to its custodian in an envelope of its own, to a key
   that custodian named for it.** Beside the bundle, in place of the one
   escrow envelope, the sentinel writes `vault-genome/key-shares/v1`: for
   each custodian, its index and its share encapsulated to a key of that
   custodian's under that key's suite (ADR 0029, ADR 0030), bound to the
   key ID, the digest of the commitments, the index, the threshold and
   the number of shares. The document is written compact, each word
   beside a share as it came, and is at most what the bounds the policy is
   held to make it — as many shares as custodians, each envelope under the
   longest encapsulation of a suite, each word at its own bound
   (`escrow.MaxSharesBytes`): the writer writes no longer a file, and
   every reader and route of a shares file takes one as long (finding
   A1-7).

   A custodian that receives its envelope opens it, checks the share
   against the seal record, records `KEY_SHARE_HELD`, and answers the
   sentinel with a word (`vault-genome/custody-word/v1`): the policy it
   carries out, the generations whose shares it holds, those whose shares
   it could not take, and the public half of a key pair it made on its
   own machine for its next share. The word is signed under the
   custodian's signing key, names that key, and carries the report of
   the custodian's TEE over its content, as a sentinel's record carries
   the primary's (ADR 0017).

   The sentinel asks each custodian for its word at the endpoint the
   policy gives. It takes a word only under the signature of the
   custodian the policy names, with the report at a measurement the
   policy pins for that custodian, under the policy the sentinel deals
   by, with a higher sequence number than the word it holds, and offering
   a key of the suite of that custodian's escrow key in the policy. A key
   is named everywhere by its tag, 64 bits of its digest (`escrow_key`):
   a word whose key has the tag of another custodian's key, which the
   sentinel compares whole, would be taken, and every sealing to it
   refused, for two shares to one tag are one custodian's. That takes a
   second preimage of 64 bits against a key already named, and gives no
   more than a custodian that withholds its word has; the length of the
   tag is the format's (finding A1-10). It
   deals a custodian's share to the key of the newest word it holds of
   that custodian, and to the escrow key of the policy while it holds
   none: the first generations, and those of a custodian that has not
   answered yet. Beside each share dealt to a word's key the shares
   document carries that word, so that whoever holds the policy sees
   that every share went to a key its custodian named. The sentinel keeps
   the newest word of each custodian in its outbox, and its heartbeat
   (`vault-genome/heartbeat/v2`) names, for each custodian, the newest
   generation that custodian holds, and the word the sentinel holds of
   it: by its number and by the digest of its bytes.

   A sentinel that is started again knows the words it took by that. A
   word of its outbox that is the one its own last heartbeat names — by
   the digest, under the sentinel's signature — is held as it was taken:
   to its custodian's signature and the policy, and not to its chip's
   maker a second time. That maker may not answer at the moment of a
   start, and the sentinel then dropped the word and dealt the next
   share to the custodian's escrow key of the policy, which the
   custodian has destroyed by then: a generation nobody could open. Any
   other word found in the outbox is held to all a word is held to. And
   a sentinel that continues a chain seals nothing until its first
   asking of the custodians has ended — each asked once, answered or
   not —, so that a word said while it was down is taken before a share
   is dealt. Each custodian that does not answer delays that first seal
   by an answer's bound, and no longer.

   The sentinel holds a word to its custodian's signature and to the
   report of its chip under no lock that its heartbeat or a seal takes.
   A report is verified for as long as the chip's maker takes to answer,
   and whoever holds one custodian's signing key can name a chip whose
   certificates are slow to come: the heartbeat is what every custodian
   watches, and it does not wait on the report of one custodian's chip.

   A word beside a share outlives the policy it was given under. When
   the operator signs the next policy, the generations sealed under the
   one before are still what a failover would restore, and their shares
   were dealt to keys that words under that policy offered. So whoever
   holds a dealing to the policy in force — a custodian that takes its
   share, one that vouches for a generation before it releases — holds
   the word beside each share to the custodian that policy names in that
   place: its signing key, what the report of its TEE claims — a
   measurement that policy pins (*What a later reader cannot check*) —,
   the sentinel whose record it stands beside. The serial
   the word was given under may be the policy's or one before it; a word
   under the policy's own serial is under that policy, and none is taken
   under a later one. A policy that puts another machine in a custodian's
   place does not inherit the first machine's words: a generation with a
   share at that machine's key is not released under it, the custodians
   say so in their words, and the sentinel seals the state anew for the
   new set. What a sentinel asks of a custodian, to deal by, it takes
   under its own policy only.

   What the sentinel verifies a word's report with is what the custodians
   verify one another's words with: one registry of verifiers, the same
   file on the primary and on every custodian. A word the sentinel takes
   is then a word the custodians take, and no share is dealt to a key
   that those who must check it would refuse.

   A machine the policy pins is held to the policy's measurements by its
   family's own verifier (`tee.VerifierSpec.Pinned`), on the SEV-SNP
   families: `gcp-sev-snp`, `gcp-sev-snp-vtpm`, `aws-sev-snp`,
   `azure-sev-snp`. The policy gives the launch measurement. The
   registry's entry of that kind gives the rest — the chain, the floor,
   the provider a VLEK must be of — and, for a family whose vTPM measures
   the system, the boots it accepts (ADR 0037). A policy that pins a
   machine on another family is refused before anything runs.

   The sentinel's record of a generation names the file of its shares by
   that file's digest, under its signature and its chip's report with the
   rest. A custodian holds its share to that file and to no other.
   Whoever carries a custodian's copy of the outbox can put another
   envelope in the place of one — to the same key, which is public —,
   and the file is then another than the one the record names: not what
   the sentinel dealt. The custodian finds nothing against the sentinel
   by it. It records no fault and its word reports none; it says that it
   could not hold its share to the record, holds it again at every pass,
   and at a failover takes the file the record names from the standby. A
   standby whose own copy holds another file does not hold that
   generation whole, names the one before it, and says why in its log.

   A share that does not check is refused, recorded as `CUSTODY_FAULT`,
   and reported in the custodian's word. The sentinel has erased the key
   by then and cannot deal it again: it seals the state anew, as the next
   generation under a new key. It does so once for a fault. A custodian
   whose share of that next generation fails too causes no further
   sealing until it has held a generation again. And once the state was
   sealed anew for a fault of its own, a custodian's next fault waits: a
   minute from then, twice as long after each one that follows, a day at
   the most; after two days with none it is as a custodian that never
   had one. A word costs its custodian nothing, and "I hold it" followed
   by "I could not take it" would otherwise have the sentinel seal the
   whole state again at every second asking: a faulty custodian cannot
   keep the primary sealing. The heartbeat names the fault while it
   waits. The wait is of one run of the sentinel, which answers each
   custodian's next fault at once after it is started again.

   So with a share a custodian took and can give no more. A custodian
   reads its keys when it starts. One that is started again without the
   key it took a share with — the key's file is gone from its keys, and
   its log holds no destruction of it — records the fault of that share,
   and its word reports the fault in the place of the holding: the
   sentinel seals the state anew for it as for a share it could not
   take. Without that its word said only that it held nothing of the
   generation, and the generation stood on one custodian fewer with
   nothing on any log. A fault is on a custodian's log once: what its
   keeper recorded at a pass is not recorded again when the custodian
   finds it opening the envelope at a failover.

   A fault is what a custodian finds against what it was dealt: a shares
   file of its copy that is not what the record says, a dealing that is
   not what the set the record names is, an envelope dealt to a key it
   has destroyed or never had, a share that does not open with its key or
   does not check. What it could not find out is none — the maker of a
   chip that did not answer, a file of its copy or a key of its own that
   it could not read, a set of custodians it does not know yet (decision
   9): it records nothing, says why in its own log when the reason
   changes, and holds the dealing again at its next pass. In a failover
   the same holds for what it refuses: a key of its own it could not read
   is no word on the generation, and it comes again.

5. **A custodian is a release authority that holds shares.** It is a
   `sagvd` with its own signing key, its own escrow key made and sealed on
   its host, its own audit log and its own copy of the outbox. It watches
   the primary as the authority does today and decides by itself: the
   records under the sentinel key the policy names and the chip the policy
   pins, the trigger, the quarantine, the policy's window, the stop list.
   It records `FAILOVER_DECIDED` before anything moves, and what it then
   releases to the standby, by the attested release of ADR 0009 and ADR
   0029 as it is, is its share: a wrapped key of a new purpose, a share,
   whose plaintext is the index and the pair. No custodian sees another's
   share, and none ever holds the key.

   Its watch waits on nothing else it does. What it does between
   failovers — taking its shares, asking the standby, destroying keys
   (decision 9) — goes on beside the watch. So an answer it is waiting
   for, from the standby or from the maker of a chip it sees for the
   first time, does not put off the moment it sees the primary fail: that
   stays the heartbeat's timeout and one look. And once it has seen it,
   nothing more of that is begun: a record being written is finished,
   and an answer that arrives afterwards changes neither its log, nor
   its keys, nor its word.

   A decision has a life. The policy names it (`custody.decision_seconds`;
   fifteen minutes unless it says otherwise), and a custodian counts it
   from the moment the decision is on its log, by its own clock. While
   the decision is open the custodian carries it out: it releases its
   share and waits for the standby's receipt. A custodian that is
   started again finds the open decision on its own log and goes on
   with that decision before it does anything else; it decides nothing
   anew. The sentinel's last word is on its record too: each heartbeat
   it counts it keeps beside its log, as the sentinel signed it, and
   started again it goes on from the one it kept — held to the policy
   as any heartbeat is, the silence counted from its start, and nothing
   older taken for the sentinel's word. So a custodian is not kept from
   deciding by being started again while its copy of the outbox holds
   something that does not count, and is not led to an older generation
   by an older heartbeat put back there. It confirms the standby's
   receipt by the releases its log records, whether or not it sees the
   primary's failure at that moment — what it released before it
   stopped may have given the key — and it releases its share again
   only on a trigger it sees then. A standby
   that was started again holds no share any more, and names no key
   until a custodian comes: a custodian whose decision is open sees, in
   what the standby says of the key it is assembling, that its share is
   not there, or that no key is named at all, and comes again — it
   brings its share again, of whichever key the standby then names —
   each time after twice the wait, since what the standby says there is
   not attested. So a standby that is killed in the middle of a restore
   and started again is brought the shares again by the custodians that
   had released them, under the decisions they stand under, and
   restores. When the life has run out and no restore is confirmed, the
   custodian records that the failover was not completed
   (`FAILOVER_NOT_COMPLETED`) and goes back to what it did before: it
   tends its shares and watches the primary, and a trigger that still
   stands, or a later one, is a new decision on new evidence. A decision
   whose life ran out while the custodian was not running is closed on
   the record the same way when it is back. What spends the policy for
   a custodian is a restore it confirmed, and nothing less. So a
   custodian that alone saw a failure, or whose process was restarted
   in the seconds between its decision and the receipt, is still a
   custodian; and one policy serial still performs at most one failover.

   The receipt names, for each custodian, the release its share came by
   (decision 6), and a custodian may have released more than once. A
   release it made under the decision that is open is this failover's.
   One it made under an earlier decision of its own, since closed, is
   this failover's when the two decisions are about one alarm: the
   standby had the key and took longer to restore than a decision lives,
   and the custodian, with the primary still silent, decided again. The
   test is the sentinel's own clock: the word of the sentinel the later
   decision was taken on — its last heartbeat, or its report — lies no
   further from the word the earlier one was taken on than a decision
   lives. The restore is then recorded under the open decision, with
   the request and the token the share came by. A sentinel that spoke
   on for longer than that after the earlier alarm was alive: what the
   standby restored then is no restore of the failover decided now. The
   custodian refuses that receipt, records no restore, and says that
   moving to that standby takes a new policy.

6. **The standby checks each share, combines k of them from k different
   custodians, and says which releases it used.** `acp-bootstrap` accepts
   a share only under the signature of a custodian the policy names, under
   that custodian's own handshake and with that custodian's index, and
   takes from one custodian one share of each sharing of a key: during a
   re-dealing a custodian holds a share of the old sharing and of the new
   (decision 8), and releases each. A later release of a sharing takes the
   place of the custodian's earlier one of it; a share of a further
   sharing than a re-dealing's opening names (four) is refused, and so is
   a token that carries one sharing twice. It holds each share to
   the commitments its token names — the commitments of the seal record,
   as the custodian that signed the token read them under the policy's
   sentinel key and chip — and counts shares together only when their
   tokens name the same commitments: with fewer than k custodians in an
   attacker's hands, one of any k tokens is an honest custodian's, and the
   commitments are the record's. The standby takes no commitment from a
   record it holds itself; the models of step 2 are of exactly this. With
   k valid
   shares of one sharing it interpolates K and t, requires K below 2²⁵⁶,
   E_0 = K·P + t·H, and the key's tag in its ID, and restores as it does
   today. The receipt (`vault-genome/restore-receipt/v2`) names every
   release it used — custodian, decision, request, token, index — and each
   custodian confirms it as the authority does today; a custodian whose
   share came after the key was assembled finds a receipt of the others'
   releases, of the sharing its own share was of, and records that its
   share was not needed. A share that fails its check is on the standby's
   record with the custodian that signed it — in the receipt, and in what
   the standby shows of the keys it is assembling — and the standby goes
   on with the others. Shares that all check and give another key than
   the ID names put their sharing on record as one that gives no key. A
   standby under such a policy takes no whole key from anyone: a custodian
   holds none.

   Which generation: the custodians and the standby each hold a copy of
   the primary's outbox, the copies come by different ways, and when the
   primary is lost they can differ by a generation; custodians that each
   released the share of their own newest generation could give the
   standby shares of two keys and no key. So the standby restores the
   newest generation it holds whole — the seal record under the policy's
   sentinel key, the shares that record commits to, and the bundle, with
   the digest that record names — and for which k custodians release a
   share. A bundle that is here in part, or damaged, is not its
   generation's bundle, and the generation before it is the newest held
   whole: the standby names nothing it could not restore. Its answer to
   a custodian's handshake names the key it is assembling, and its
   chip's quote commits
   to the name with the handshake key, so that the name is the attested
   standby's own; a custodian releases its share of that key when the
   generation passes its own checks — the seal record under the policy's
   sentinel key and chip, the share valid, the generation no newer than
   the sentinel's last word as the custodian knows it, the policy's bound
   on the age of the state. What a custodian found by those checks is its
   word on the generation. What it could not find out is not: a record
   the standby did not give, bytes that came by the way to the standby's
   copy and are not the sentinel's — that way is not attested — a file it
   could not read, the maker of a chip that did not answer
   (`tee.ErrUnreachable`). A generation it could not hold to its checks
   it has not found wanting: it releases nothing, records that and why
   (`KEY_RELEASE_DENIED`), and comes again, each time after twice the
   wait. The name does not stay with what the standby
   was first sent: when a newer generation comes to be held whole before
   a key is assembled, the standby names that one from then on and drops
   the shares of the older key, so that a share sent long before cannot
   hold a restore to an old generation; a custodian that has released
   comes again and is told the new name. Once a key is assembled the name
   stays with it. A custodian whose copy of the outbox does not reach the
   generation named — it is behind, or it has lost its oldest records — is
   given the records it lacks by the standby (`GET /v1/genome/outbox`), and
   a file of its copy that does not verify gives way to the standby's that
   does: records and envelopes authenticate themselves, and each record
   is held to the one beside it in the custodian's own chain. Where the
   policy pins the primary's chip, a record goes into the custodian's copy
   only under that chip, at a measurement the policy pins, and only when
   every one the standby gave before it on that way went in; the shares go
   in with their record. One under the sentinel's key alone — whoever holds
   the key outside the primary can make one — does not stand in the copy in
   the place of the sentinel's: of the generation named, the checks hold it
   as they hold any record, and refuse it; on a generation reached past it
   the custodian has no word, for a link that is not the sentinel's says
   nothing of the generation following its chain, and it vouches only for a
   generation its copy holds. Where the copy holds another file in the place
   of a record it takes, one under the key alone gives way to the standby's
   under the chip. A custodian needs no bundle: the
   record, signed and quoted, says which bundle the key opens. A
   custodian may so release its shares of more than one generation under
   one decision, to that standby and to no one else, and the restore is
   confirmed once. One policy serial still performs at most one failover.

   The sentinel's last word, as the standby names it. Which word of the
   sentinel's is the last, a custodian knows from its own copy of the
   outbox, and that copy may be behind: the standby's may hold a later
   one. So the standby's answer to a handshake names, beside the key, the
   words of the sentinel's that its copy holds — its latest heartbeat and
   its report of a compromise, each by its file's name and the SHA-256 of
   the file, the word and its signatures together — and its chip's quote
   commits to them as it commits to the key's name
   (`RecipientChallengeV3`). The standby names a file only when it is the
   sentinel's under the policy's key, and the heartbeat it names is the
   latest it has read: an earlier one put back into its copy does not
   take its place while the standby runs. A custodian takes each word
   named, that file and no other (`GET
   /v1/genome/outbox?name=FILE&sha256=DIGEST`; the standby gives the file
   of a digest it named also when its copy has moved on), and holds it as
   it holds the words of its own copy: under the sentinel's key, on the
   arming the policy names, under the primary's chip when the policy pins
   it. A word that passes, and is later than its own, is the sentinel's
   last word. One that does not pass does not count, as it would not in
   the custodian's own copy. A later heartbeat that says the sentinel was
   stopped by its operator is a word that there is no failover: the
   custodian stands down on it as its own watch would — under
   `stopped_grace_seconds` 0 for as long as the standby names it, under a
   grace until the grace has passed since the custodian first learned of
   the stop, and then the stop is overdue — unless a report of a
   compromise is the last word beside it; standing down is no word on the
   generation, and refuses nothing. And a word the standby named that the
   custodian could not have — the file did not come, what came is
   another, the maker of the primary's chip did not answer for the
   report on it — is what it could not find out: the custodian does not
   go by its own, earlier word while the standby's chip says that a
   later one stands. It refuses nothing, records that it could not hold
   the generation to its checks, and comes again. Whoever stands between
   a custodian and the standby can so delay a failover, and cannot turn
   it back to an older generation (`formal/README.md`, part four: the
   models of the last word).

   The standby answers a handshake once, and each signer's in a part of
   its table of its own. A request it answered before, sent again, is
   refused; one its signer says was made further from the standby's
   clock than the life of a handshake (five minutes) is not answered,
   and the signer asks again, made anew. The signer's clock bounds that
   alone: how long a share is kept is counted by the standby's (below).
   It remembers what it answered for twice that life, of each signer no
   more than a bound, past which that signer's next requests wait. And
   each signer has a number of handshakes outstanding there, past which
   its own oldest gives way to its newest: one signer — faulty, or whose
   key is another's — keeps no other from a handshake, and the table is
   bounded by the signers the policy names.

   A share has the life of the decision it was released under. The
   custodian's token says for how many more milliseconds its decision
   stays open, counted down when the token was made (`decision_open_ms`,
   under the custodian's signature), and the standby keeps the share for
   that long by its own clock, counted from its answer to the token's
   handshake — which it gave before the token was made — and for no
   longer than `custody.decision_seconds`, whatever a token says. So the
   standby is done with a share no later than the custodian is done
   with the decision, and neither reads the other's clock. A key is
   therefore assembled only at a moment when the decisions of k
   custodians are open at once: decisions made at different times,
   about different events, do not add up to a failover. A later release
   by the same custodian takes the place of its earlier one — a
   custodian has one share of a key — with the life of the decision it
   comes under; one that comes after the key was assembled is checked
   and not needed, and the receipt names it as late — the latest of its
   custodian —, the standby signing the receipt again as one comes. A
   custodian whose share was not needed confirms the restore by a
   receipt that names its own release so, by its decision, request and
   token, or among the shares refused by its token, and by no other: an
   earlier receipt of the same key on the same chip names none of its
   releases of this alarm (finding A6-9); and a token that arrives
   when, by the standby's count, its decision is closed brings nothing,
   with nothing held
   against the custodian for it. A token under the ID of another
   custodian's release of the key held there is taken for none of it,
   and is on record against its custodian: the receipt names each
   release by its token, one token to a release, and the standby takes
   only what its receipt can name — else the key would be given and the
   receipt not signed. A key that is assembled stays while one of the
   decisions it was released under is open: the standby restores it,
   and tries again a restore that failed, while one of them can still
   take the receipt. When the last of them closes the key is erased with
   what was assembled of it — a restore after that is one no custodian
   takes the receipt of —, and a later release, under decisions open
   then, assembles it anew (finding A8-10). It keeps the name, also
   when it was assembled while the standby read its chain to name a key
   and found a newer generation held whole: nothing of it is dropped for
   that one, and there is one key, one restore. The shares are combined
   and the key registered as one step, with nothing in between that a
   handshake or a refusal could see; and a share whose custodian's
   decision is closed is erased before the shares are chosen, never
   after.

   What is final for a custodian comes under the standby's TEE: its
   receipt, or its TEE's word that the restore failed (the bundle did not
   open, a gate the policy requires could not be run), signed as a
   receipt is under a challenge of its own, which the custodian verifies
   as it verifies a receipt — under the standby's TEE family, by the
   measurement the key was released to, of the key it asked of. Anything
   else the standby answers in place of a receipt is no word on the
   restore, whatever its status or the category it names: the custodian
   asks again until its decision closes, and its run does not end on an
   answer nobody signed. The custodian reads an answer up to 4 MiB, the
   most the standby takes of what it is sent, and follows no redirect.

   Under a policy with a quarantine the standby names, of what it holds
   whole, the newest generation a failover may restore that was sealed
   no later than the cutoff — the sentinel's last word in its copy of
   the outbox, the later of its heartbeat and its report of a
   compromise, less the quarantine. A failover may restore the first of
   every run, the newest `retain_generations` and the standby's own
   window (decision 9): so it restores the anchor — the first of the run
   the newest generation sealed by the cutoff is in, less than a segment
   of time older than what a failover under one authority chooses (ADR
   0012) —, or, when the standby is behind, one of its window. Every
   custodian keeps and names these, and a machine a re-dealing brought
   in holds them; the newest generation sealed by the cutoff may be none
   of them. The custodians
   refuse every generation sealed after the cutoff; a standby that named
   those, the newest first, stepped back from one at a time, and with
   more of them than a receipt names stepped back no further and
   restored nothing — whoever can change the state the primary watches
   had it seal as many, without its key. What it says it holds whole, by
   which a custodian destroys keys (decision 9), is the newest it holds
   whole still.

   The standby steps back. A custodian that has found the generation
   the standby names wanting — sealed within the policy's quarantine, or
   after the sentinel's last word as the custodian knows it, or past the
   policy's bound on the age of the state, or not dealt as the policy
   says, or not of the chain the custodian holds, or with a share that
   does not check — releases nothing of it, and says so: a refusal (the
   contract `release_refusal`, schema version 1) under its signing key,
   given in its own handshake. It names the request and the decision of that
   handshake, the key the standby made for it, the standby's
   measurement, the generation, the custodian's index and the reason,
   and it says, as a token of shares does, how much longer the
   custodian's decision stays open. The custodian records it on its own
   log (`KEY_RELEASE_DENIED`, with the refusal's ID) before it sends it.
   A refusal that did not reach the standby the custodian gives again,
   in a new handshake; what it could not find out it does not refuse
   (above).

   Of a generation the sentinel dealt under a policy after the
   custodian's own — the operator's next policy reaches the custodians
   one after another, and the sentinel may hold it first — the
   custodian knows what its policy says of one place: its own. It holds
   the dealing to that, and gives its share when its place is dealt to
   a key of its own; the other places are their custodians' to hold to
   the policy, and the threshold and the number of places the
   standby's to count by. Its own place not its own, or none, it
   refuses, naming the later policy. So a custodian under the policy
   before neither refuses a generation for a machine the next policy put
   in another place — enough such refusals would send the standby back
   from what as many as the threshold hold — nor says nothing of it,
   which would leave the standby nothing to step back by when a
   sentinel put a later serial on a record it should not have.

   The standby holds a refusal to what it is before it counts it: the
   signature of a custodian the policy names, under that custodian's
   index; its own measurement; a handshake it answered and that nothing
   has used — the request, the decision and the key it made for it; the
   key it named in that handshake; a reason that says something, more
   than spaces; and an ID that no other custodian's refusal of that
   generation counted there has, as the receipt names each refusal of a
   generation stepped back from by its ID. The handshake is used up by the
   refusal given in it, as by a token: one custodian's refusal, sent
   again or sent in another's handshake, is not two. It counts refusals
   as it keeps shares: one for a custodian, for the life of a decision —
   from its own answer to the handshake, for as long as the refusal
   says, and for no longer than `custody.decision_seconds`. And a
   custodian has one word on a generation there: its refusal takes the
   place of a share of that generation it released before, and its
   share that of a refusal.

   When the refusals of n − k + 1 custodians stand at once of the
   generation the standby is assembling, k releases of it can no longer
   come. The standby then erases what it holds of that generation,
   names it no more while those refusals stand, and at its next
   handshake names the newest generation before it that it holds whole.
   The custodians see, in what the standby says of the key it is
   assembling, that it names another or none, come again, are told the
   new name, and those that vouch for it release. The key of a
   generation the standby stepped back to is assembled only while the
   step back stands: when one of those refusals has run out before the
   last share comes, shares enough give no key — they are erased, and
   the next handshake names anew. So a step back, like a key, comes only
   of decisions that are open at once, and when the refusals have run
   out the newest generation is named again. A key that is assembled is
   not stepped back from.

   Its receipt names every generation it stepped back from, the newest
   first, with the refusals that stood when the key was assembled —
   custodian, decision, request, refusal, reason
   (`custody.stepped_back`). A custodian that confirms the receipt holds
   that account to what it knows. By its policy and its set: each such
   generation is refused by as many custodians as send a standby back,
   each a machine of the set in force for the custodian — the policy's
   own, or the one a re-dealing left (decision 8) —, in its place and
   under its signing key. The standby counts so: it hears the set in
   force, and a machine that was replaced has no word there. By
   its own record: a refusal named as its own is one its log holds —
   that refusal, of that generation, in that handshake, given to the
   TEE that signed the receipt — under a decision about this alarm, as
   a release is (decision 5). Its report of the failover says what was
   stepped back from: what was sealed after the generation restored is
   not in the restore. The standby steps back from no more generations
   than a receipt names — eight. From the ninth it names nothing, and
   the failover waits for the operator. With 2 of 3 it takes two
   custodians to send the standby back, as it takes two to give a key.

7. **The operator's policy names the custodians, the threshold and the
   reserve.** `vault-genome/failover-policy/v3` is a policy with one
   section more, `custody`: the threshold; for each custodian its index,
   its signing key, its escrow key, its TEE and the measurements it must
   attest, its endpoint and the place it stands in; and the reserve, in
   order — machines provisioned the same way, their keys made and sealed
   on them before the operator signs. It says how many generations'
   shares a custodian keeps (`retain_generations`, decision 9), and how
   long a custodian's decision and a share at the standby live
   (`decision_seconds`, decisions 5 and 6), and how long a custodian
   goes without an answer of another before it holds it lost
   (`lost_seconds`, decision 8). No two
   machines share a signing
   key, an escrow key or an address, and none has the primary's or the
   standby's. The threshold is more than half the custodians: 2 of 3, 3
   of 4, 3 of 5, and not 2 of 4. The custodians decide by themselves, each
   on what it sees (decision 5), and two sets of them that can each give a
   key must share a custodian — or one set could move the genome to the
   standby and go on with it there while another, which still sees the
   primary, goes on with the primary, and each chain would have custodians
   enough to be sealed for and released. Two sets of k among n share a
   member exactly when 2k is more than n. A policy is refused when k or more machines are of a family
   whose sealing key is not one machine's (`aws-sev-snp`, ADR 0038;
   `aws-nitro`, ADR 0036), or when k or more name one place. Both rules
   count the reserve with the custodians: any machine of the reserve may
   come to stand beside any custodian, so the rules hold for every set a
   replacement can make, and a replacement never has to choose. A reserve
   is refused for k of k custodians: with one of them lost, fewer than k
   remain to deal its replacement a share (decision 8). A policy without
   the section is the v1 or the v2 it was, to the byte: one authority,
   one escrow envelope, as before.

8. **A lost custodian is replaced by the rest, and every share is made
   anew.** This is what stands in place of ADR 0016's "not offered".

   *Lost.* Each custodian asks every other, at the endpoint the policy
   gives, with a number of its own. The answer names the policy, who
   answers, who asked and the number, under the answering custodian's
   signing key and the report of its TEE. What a custodian counts is its
   own questions: the silence of another begins at the first it did not
   answer, and at a later one, still unanswered, asked longer after that
   first than the policy says, the custodian records that it holds the
   other lost. A custodian that did not ask heard nothing: when more
   than half that time lies between two of its questions, the count
   begins again. So it does at an answer whose report could not be
   checked because the maker of the chip was not reached — that is
   neither an answer nor a silence, or one outage of a chip maker would
   have every custodian hold every other lost. A refusal over HTTP is
   silence: it is signed by nobody, and whoever stands between two
   custodians could give one for a machine that is gone and keep it from
   being held lost; taken as silence it gives them nothing they lack, for
   they can drop the answer. And a question is answered once, and in its
   round: one dated more than a round from the clock of the custodian
   asked is not taken, nor one of a number it answered — whoever recorded
   a question cannot present it again to spend its asker's pace, and so
   have the asker's own question of the round refused. The holding is on the
   custodian's log before it says so to anyone, and so is its end: the
   other answered again; the custodian was started again and counts from
   its start; or a re-dealing replaced the other. A holding does not
   outlive the run that made it, nor the set it is of: once a re-dealing
   stands for a custodian, it asks and answers the members of the set in
   force for it — the machine that came in, and not the one it replaced
   —, and of each member that stays it counts on as it counted. That a
   custodian is there does not depend on the policy it is under:
   custodians under the operator's next policy and under the one before
   it hear each other — the signing key and a measurement the asker's
   policy names for that machine, the asker's number — while the policy
   reaches them one after another.

   A custodian starts nothing on its own holding. When it is to act, it
   asks the other custodians, each with a new number, whether they hold
   the same one lost, and a custodian's statement that it does — under
   its signing key and its TEE's report, under the same policy, to that
   number — counts beside its own. k such holdings, by k custodians of
   the current set, are the decision: taken on statements to numbers made
   for it, and on none kept from before. The operator's signature removes
   a custodian too.

   *Removed by the operator.* A custodian an attacker holds whole
   answers as it always did, and its silence never comes; the
   operator's signature removes it. The removal is in the operator's
   stop list (ADR 0010), under the operator's key: the policy, by its
   serial and digest, a place in its set, and the signing key ID of the
   machine there, and nothing else. A list that removes custodians is of
   the second version of the list's format; one that removes none is of
   the first, byte for byte as before. Every custodian reads the list at
   every round and holds lost a member of its set that a removal of its
   own policy names, in that place, by that key; the holding is on its
   log first, and names the list. From there the decision is as after a
   silence: k holdings, by k custodians of the set, and the next machine
   of the reserve comes in. Such a holding is not ended by the machine's
   answers, and it outlives a restart: it stands on the operator's list,
   and as long as that list does. It ends when a newer list no longer
   removes the machine, or when a re-dealing replaced the machine. A
   list older than the one a custodian went by — in this run, or as its
   log names it — is not taken, nor another list of that serial, nor a
   list that cannot be read: what a custodian holds stays as it is. What
   a custodian the operator removed says counts in no decision about
   another: it is not asked. The operator gains nothing by a removal that
   it does not have, as it signs the policy that names the set. The
   machine removed keeps what it holds: shares of a sharing whose other
   shares the members destroy once the replacement stands, and which
   give nothing alone. The models of it (`formal/README.md`, part eight,
   the `remove-` family) were written before the code.

   *A re-dealing held back.* A member that answers and takes no part —
   a dealer that does not open or does not deal, a member that does not
   accept — holds a re-dealing back for as long as it does: the
   generations it deals anew do not come in force, and each custodian
   holds its share of them by the sharing the re-dealing replaces, which
   the share of the machine replaced opens with it. Each machine says
   so: once the policy's time (`lost_after`) has passed since its first
   round in a re-dealing in this run, and a generation it holds is not in
   force for it by that re-dealing, it says, once for each change, which
   generations, and what holds each back — the machines whose opening,
   whose acceptance of the openings, whose dealing or whose acceptance of
   the generation it has not seen, by name and place. Nothing is said
   before that time: a re-dealing every member takes part in comes in
   force within seconds, and a member that does not answer is held lost
   in that time. What the operator does then is the removal above — but
   where a custodian that stays had accepted the openings of the
   re-dealing held back, a replacement of another custodian is of another
   side, which that custodian takes no part in (below): then the
   operator's next policy.

   *Who comes in.* The next machine of the policy's reserve, in the
   operator's order; the custodians choose nothing. It answers a
   custodian that asks with an offer: the re-dealing the offer is made
   in — the policy, the set whose shares are dealt anew and the set they
   are dealt to, where it has the place it takes —, the custodian the
   offer is for and that custodian's number, the envelope the key is
   for — the custodian's sub-share of the generation the question names
   by its genome key's ID, or, of none, the custodian's opening, which
   seals nothing —, and a key it made on its own machine for that one
   envelope, under the signing key the policy names for it and the
   report of its TEE at a measurement the policy pins for it. A
   custodian deals a generation to it only by such an offer for that
   generation, and only to that key. It takes an offer as the answer
   to a question it signed itself — the question is held to its own key,
   and the offer to that question's number —, so that an offer made to
   another custodian, or to no question at all, is none to it. An offer
   made in one re-dealing
   is none in another: not in that of the next machine of the reserve,
   and not in a later one of the same place. The custodians that stay
   offer each other keys the same way. A member holds one such key for
   each envelope a custodian asks it for in a re-dealing — the opening,
   and each generation the custodian deals —, the same each time the
   custodian asks for that envelope, and none past what one dealer deals
   by: its opening and 64 generations (`statement.MaxGenerations`); its
   key destroyed, an envelope has none again. As first built a member
   held one key for a custodian through a re-dealing, and an accusation,
   which gives the key up, opened the accuser's sub-share of every
   generation that custodian dealt it (finding A1-5). The keys of a
   generation go once that generation can come to the member there no
   more: its share made there destroyed — past its count, or the
   generation in force for it by another re-dealing of the set or a
   later one —, or, of one it made no share of there, the generation in
   force for it elsewhere; each on its log first. Every key goes once
   the re-dealing is over for it. It is over for the member when no share it made there is kept
   and nothing it is to keep can come to it there any more: another
   re-dealing of the same set has come to stand for it, which leaves
   this one standing for it never, whether it made a share here or not;
   a re-dealing of a later set has, and it made a share here; or every
   generation that the set this one dealt anew held — dealt to it, or
   dealt anew to it — is past what the member keeps. While no
   re-dealing stands for it, one whose shares the count took may stand
   for it yet, and is over by the count alone. The member then destroys
   every key it offered there, each on its log first
   (`KEY_SHARES_REDEALT`, act `spent`, naming the dealer and the
   envelope: joined, where an acceptance of its own there joins the
   dealing that carries the key's offer — the openings, for the key of
   an opening; the dealer's dealing of the generation, for the key of a
   generation —; over, where none does),
   and with the keys go the sub-shares sealed to them in the dealings
   it keeps, from which a share of its own there could be made — one it
   destroyed, or one it never made. A dealing that comes there after it
   takes nothing of, and nobody is shown wrong by it. As first built
   the keys stayed for good.

   *Re-dealing.* For every generation they hold shares of, the custodians
   of the old set that stay — k of them at the least — each deal their own
   share to the members of the new set, by two fresh polynomials of the
   new threshold whose values at zero are the two halves of that share,
   each sub-share in an envelope to the key its recipient offered for
   that envelope alone, with commitments to the fresh coefficients, in
   one signed message that carries with each generation the offers of
   its keys as they came (Desmedt and Jajodia 1997, §4). A
   custodian that deals opens the re-dealing with such a message that
   deals no generation and names the generations it holds by sharings
   that re-dealings made, each with that sharing (below), and the offers
   of the opening's keys; and then deals its generations in as many
   messages as that takes, each generation in one of them, as soon as
   the offers of its keys are all there.
   Whoever reads the message holds each envelope to a key its recipient
   signed for, and a message with an offer nobody made shows by itself
   who made it. A custodian deals its share of a generation
   once in a re-dealing: a second, different dealing of it under its
   signature in the same one is its fault on the record. What makes two
   dealings different is what their dealer signed, and nothing a carrier
   can do to them: every statement of a re-dealing is written in one
   form, the canonical form its signature is over, and bytes that say
   the same in another form are no statement; and a statement is named
   — where it is kept, in what a member accepts, in an accusation — by
   the digest of what was signed, so that the same words under another
   signature of the dealer's key, which some suites let anyone make of
   the first, are the same dealing. The commitment to an old
   share is not taken from the
   custodian that holds it: every party computes it from the commitments
   of the sharing being replaced. A member of the new set checks every
   sub-share it receives against the dealer's commitments and that
   computed value, and when all k check it holds its new share —
   the combination of the sub-shares by the interpolation weights of the
   dealers — and can compute the commitments of the new sharing, whose
   first is the old E_0: the key is the same and anyone can see that it
   is. These are the two checks of Wong, Wang and Wing (2002, §4), the
   subshares and the shares they are subshares of, with the second made by
   construction, and Pedersen's linear combinations (1991, §5.1), to which
   Desmedt and Jajodia point for this (§6).

   *When the new shares stand.* A member that has checked signs an
   acceptance naming the dealing messages by digest — one of each
   custodian that deals — and, for every generation those messages all
   deal, the commitments of its new sharing. An acceptance says that its
   signer holds its share of each of those sharings, checked, and binds
   nobody. The acceptances of all members of the new set that say the
   same are the certificate of those sharings. The members accept the
   openings of the custodians that deal the same way, naming no
   generation: that certificate is of the set, and on it the re-dealing
   stands (below). A member with a fault on its record of the re-dealing
   — a message it did not take, or an accusation — accepts nothing more
   of it. A member puts its new share of a generation in force, destroys
   its share of the old sharing and records both only when the
   re-dealing stands for it and it has seen that generation's
   certificate with its own acceptance in it; until then it keeps both.
   The generations one dealing deals share one certificate, and each
   comes in force on it by itself: one whose share the member holds no
   more there — the policy's count took it, the generation being past
   what the policy keeps (decision 9) — is put in force for nothing, and
   holds back none of the others. The member's record names the
   generations it puts in force, and what is destroyed for it is
   destroyed for those alone.

   *More than one re-dealing of a set.* The sharings of a set may be
   dealt anew more than once before any re-dealing stands: to the next
   machine of the reserve when the one that was to come in does not
   answer, or by the same custodians, as a renewal, while one of them is
   being lost. Each makes shares of other sharings of the same keys.
   Custodians that destroyed their old shares of a generation for two of
   them would leave its key with nobody; and custodians that put one
   generation in force in one re-dealing and another in a second would
   be the custodians of no one set. So a re-dealing is of the set first,
   and of its generations then. It stands for a member on the
   acceptances, by all members of the new set, of the openings of all
   its dealers: a certificate that is the same when the set holds no
   share yet. The re-dealings of a set are in an order — a renewal
   first, then the machines of the reserve in the operator's order — and
   a custodian keeps to this: a re-dealing comes to stand for it on that
   certificate, when none stands for it yet, unless it has opened a
   later one; then only when, for every later one it opened, it holds
   the signed record of another dealer of that later one that the
   earlier one stands for that dealer. Once a re-dealing stands for it,
   it takes part in no other of the set. It puts the new shares of a
   generation in force only in the re-dealing that stands for it, on
   that generation's certificate, and destroys then — not before — its
   share of the generation's old sharing and its shares of that
   generation in every other re-dealing. A re-dealing stands only on the
   opening of every one of its dealers, and the first of them for whom
   an earlier one stands had nobody to go behind: it had not opened the
   later one, and never opens it after. So among those who deal in the
   later of two re-dealings, at most one comes to stand, and every
   generation they put in force is in that one. No rule asks for a
   record to be absent, so the order in which records arrive makes no
   custodian break one.

   *Of re-dealings that replace different machines.* Two re-dealings of a
   set may leave different custodians out: the replacements of two
   machines held lost — a custodian astray names one and the others
   another, or two losses overlap. The order does not keep them apart:
   each could come to stand for one of the custodians, and a reader be
   shown two lineages of one set. So of the re-dealings that leave
   different custodians out a custodian accepts the openings of those
   that leave one custodian out, and of no other, for good. An acceptance
   it gave it does not take back — whoever holds it may stand on it —,
   and a record that another machine gave one up frees nothing: from a
   loose machine it may be a lie. One whose openings it can accept no
   more it does not open, and one it opened before holds nothing back: it
   stands for nobody, as it stands only on the acceptances of all its
   members. The machine that comes in accepts the openings after every
   custodian that deals: of two re-dealings that would bring it into two
   places the custodians choose, and it follows them. A machine knows,
   and takes part in, more than one re-dealing of a rank of the reserve —
   one that a custodian began alone among them —, and only its own
   decision opens one (finding A4-1).

   The machines of the reserve are gone through in the operator's order:
   once the machine a replacement brings in has kept silent to a
   custodian that stays for longer than `lost_after` — since its last
   answer, its offer or the contents of its parcel, or since the
   custodian's first round in it when none came; a machine that answers
   only that it has nothing yet is silent —, the next replacement it
   opens is into the same place by the machine after it, and it says
   so. Of two such re-dealings one comes to stand, by the order. Past
   the last machine of the reserve there is none: the operator's next
   policy brings one in.

   *What the rules do not give.* Where the custodians that stay in two
   such re-dealings have accepted the openings of different sides — each
   of three named lost by the two others, or two custodians of four that
   stay in both and chose two sides —, none of them comes to stand.
   Nothing is destroyed: a share is destroyed only once a re-dealing
   stands, so the set opens every generation by its old sharing, and a
   failover gives the key as before. The set is not made whole by itself
   then; the operator's next policy carries it on (below). Each custodian
   says in its log that it takes no part in the re-dealing of the other
   side. A given acceptance cannot be taken back safely, and no machine
   can tell one that is lost from one that will answer later. The walk of
   the rules (`internal/vault/redeal`, `explore_test.go`) reaches this
   limit, and finds it to be all there is past what can finish.

   *How the statements travel.* Every statement of a re-dealing is under
   its maker's signature and the report of its TEE, and is taken as its
   maker's or not at all, whoever carries it. So a machine has its own
   statements for every other member of the new set, as it keeps them
   and after each is on its log — its dealings, its acceptances, its
   records that something is in force, its accusations each with the
   dealing accused —, and with them the dealings of the other dealers
   it keeps, taken or kept apart, and has them again after its next
   turn. A dealer that gives one member one dealing and another a second
   — two openings, or two dealings of one generation — is so shown wrong
   by every member: each comes to hold both under the dealer's
   signature, and a custodian opens a re-dealing once and deals its
   share of a generation once; nobody need take another member's word
   for it. The order
   in which they arrive, how often, and what is lost on the way change
   nothing but the time it takes; a key is asked for and offered apart,
   and is asked for again by a custodian that was started again. They
   are fetched by what a machine's parcel holds: its contents name each
   statement by kind, digest and length, and are no longer than the
   statements one machine of the re-dealing makes, and the dealings it
   keeps of the others, can take — a dealer opens once and deals each
   generation once, a member accepts and records each set of dealings
   once, and accuses, of each other member, no more dealings than that
   member deals; of each dealer a machine keeps no more dealings, taken
   and apart, than a dealer makes. Whoever fetches asks for the
   statements it does not keep, each by its digest, and reads no more of
   one than its contents name, within what a statement of its kind may
   be. Of the dealings of other dealers it fetches no more bytes of one
   parcel at a time than one dealing may be: a dealing is what shows a
   dealer wrong, what it keeps of them as any dealer's it does not fetch
   again, and a machine that names what nobody dealt costs a round no
   more than that. And of all one parcel holds that it does not keep, a
   fetch brings the first statement and no more in all than the largest
   statement may be — an accusation with the dealing it accuses —: a
   round holds what it fetches of every member until all have answered,
   and checks a signature only then, so whoever answers for a parcel
   costs it no more than that; the rest comes at the rounds after.
   Nothing comes off the wire past what the protocol bounds, and what a
   machine has taken is not fetched again. What a
   machine keeps is bounded as what it fetches is: of one machine, of
   one kind, it keeps no more statements than a machine makes of that
   kind in one re-dealing — the numbers a parcel's contents are held to
   —, however many parcels it is given. Each is kept under its maker's
   signature, so only that machine fills its own count. One that makes
   more — a
   dealer that deals a generation again and again, each dealing a new
   statement that shows it wrong — is shown wrong by the first, and what
   it sends past the count is neither kept nor put on the log. Nor does a machine
   wait on another past what the policy bounds: it asks every other
   member at once, and waits for each — for its offer, its contents and
   every statement it fetches of it, together — no longer than a
   custodian's hearing waits for an answer, a sixth of the time after
   which a silent custodian is held lost. A machine that answers slowly,
   or not at all, costs a round that time and keeps nothing of the
   others from coming in it; what did not come comes with the next
   round. A machine asked into a set it was not shown waits for its
   lineage as long.

   A machine takes part in the re-dealings the policy lets custodians
   make: a replacement by the machine the reserve has at the rank named,
   to a set the machine is of — and of a set the machine knows to have
   been in force. That is the policy's own set; a set that a re-dealing
   which stands for the machine left, by its own log; or, for the
   machine that comes in by the re-dealing, a set it was shown the
   lineage of. A custodian that stays knows its set by its own log and
   asks nobody. The machine that comes in was no part of the re-dealings
   that made the set: asked for a key in a re-dealing of a set it does
   not know, it answers nothing, and asks the custodian whose question
   it was — a question under the key the policy names for that custodian
   — how the set came to be. It holds the lineage it is given to the
   policy as anybody does (decision 9), holds the set it ends in to the
   set it is asked into, and keeps it where a restart finds it; then it
   answers. It gives the lineage in its turn, to whoever asks: what it
   was shown of the re-dealings before it came in, and after them the
   re-dealings that stand for it, each as it keeps it. And a re-dealing
   is to a later machine of the reserve than the replacement that made
   the set it deals anew: the reserve is gone through in the operator's
   order, and a set made the other way no lineage would show. A rank
   names one machine, and that machine comes into one place: of two
   re-dealings of the set to the machine at one rank, a machine takes
   part in the one it came to keep first. It comes to keep a re-dealing
   by its own first round — a
   custodian that stays opens one with it, once it has itself decided
   that the custodian replaced is lost — or by the question for a key of
   a custodian that deals in it, held to the signing key the policy
   names for that custodian before anything is made for it. Nothing
   else has a machine keep anything: what is under no signature begins
   nothing. A question for a key is answered at once. What a machine
   does in a re-dealing it does in its rounds, one after another: in a
   round a custodian that deals asks the members it holds no offer of
   for a key; the machine fetches the statements of every other member
   and takes each as its maker's or not at all; and it takes its turn.
   A round does not hold the machine while it waits for another: what
   it asks is made first, the machine answers what reaches it while it
   asks, and what came is taken when the asking is over — two machines
   that ask each other at one moment answer each other. Its own
   statements are there for whoever asks, and nothing that reaches it
   between its rounds waits to be looked at.

   *What a re-dealing deals anew.* A generation is dealt anew from one
   sharing: every dealer deals its share of that one, and every member
   holds what it is dealt to that one. Which sharing it is has to be one
   thing for all of them, whatever has reached each and in whatever
   order. What the sentinel dealt of a generation is that by itself: one
   sharing, the same for every reader of its record. What a re-dealing
   made is not. A machine joins its share of the new sharing, checks it,
   and signs that it holds it; the sharing comes in force for it when
   the same word of every member has reached it — one moment for one
   custodian and another for the custodian beside it, and none at all
   when a member was lost before its word left it.

   In force says that the shares a sharing replaces may go, and nothing
   else. The share a machine joined and checked is its share of that
   sharing from the moment it checked it: two custodians that each hold
   a checked share of one sharing hold two shares of it, whichever of
   them it is in force for, and whether or not the third member ever
   said its word. So a custodian that is lost when every member has
   signed for its share is replaced as one that is lost a month later:
   nothing hangs on whom the certificate had reached.

   Which sharings a custodian holds a share of is its own to say, and it
   says so in its opening: before anything is dealt, under its
   signature, once. For each generation of which it holds a share of a
   sharing that a re-dealing made, it names every sharing it holds a
   checked share of — the one in force for it, the ones it has joined in
   the re-dealings that stand for it and that are not in force yet, what
   the sentinel dealt among them when it holds that too — and gives the
   commitments of each. A generation it holds by what the sentinel dealt
   and by nothing else it does not name. The name of a sharing is a
   digest of its commitments, and no others pass under it: whoever is
   dealt a share of a sharing anew — the machine that comes in, which
   was no part of the re-dealing that made it — holds each sub-share to
   what the opening carries, and is shown nothing beside the openings.

   A re-dealing deals a generation anew from the newest sharing that
   every dealer holds a share of: of the sharings the dealer in the
   lowest place names, in its order, the last that every other dealer
   names too, a dealer that names nothing of the generation holding it
   by what the sentinel dealt. That is a function of the openings and of
   the sentinel's record, and of nothing a machine supposes. A dealer
   deals what its own opening does not name when it has opened, and what
   it names when it holds the opening of every other dealer; it deals
   its share of the sharing dealt anew, in force for it or not. A
   generation of which the dealers hold no sharing in common is not
   dealt anew: it stays with those who hold it, and nobody is at fault.
   That is the case of a custodian lost before the two that remain held
   their shares of a generation — two lost within one replacement, which
   is beyond what a replacement mends ("One custodian at a time", under
   the limits). A dealer deals what it can, generation by generation,
   and says of the rest why not.

   A re-dealing deals nothing of a generation the sentinel dealt to the
   set it deals to. The sentinel's record names the set it dealt each
   generation to, the machine in each place by its signing key ID
   (`custody.custodians[].custodian`), and the re-dealing that set came
   by (`in_force`): none for a policy's own set, or the re-dealing whose
   set it is. Whether a re-dealing deals a generation anew is held to
   both: the record names the machines of the set the re-dealing
   leaves, each in its place, and either names that re-dealing, under
   its policy, or names none, under a policy after the re-dealing's.
   The operator's next policy names the set a re-dealing of the policy
   before left and goes on with it, and the sentinel deals to that set
   as the next policy's own, by no re-dealing: the re-dealing it goes on
   with deals nothing of such a generation anew either. A record of
   those machines in those places made before the re-dealing is none of
   that: since then a re-dealing may have put a sharing of its own in
   force for them, and their shares of the sentinel's gone — a set comes
   back to machines it had before when a policy's reserve names one —,
   and such a generation is dealt anew as any other. A generation dealt
   to the set this re-dealing leaves is that set's already — every
   member holds its share of the sentinel's sharing, the machine that
   came in among them —, and to deal it anew would only put another
   sharing in the place of the one the record names, and destroy that
   one. The rounds
   of a re-dealing go on after it stands, to deal anew what the sentinel
   deals to the set as it was until it hears of the new one; so it is
   the record, and not what reached whom first, that says whether a
   generation the sentinel deals meanwhile is dealt anew. A dealer deals
   nothing of such a generation and asks no key for it.

   A member takes a dealing by the opening of its own dealer, and waits
   for no other. Of a generation the opening names, the dealing deals
   one of the sharings named, by the commitments the opening carries; of
   a generation it does not name, what the sentinel dealt. Nothing of a
   generation is taken without the sentinel's record of it: the first
   commitment of the sharing dealt anew is the first of that record, or
   the sharing is of another key. A dealer is on the record as wrong for
   the sharing its dealing names in three cases, and every reader finds
   each the same: the dealing names a sharing of a generation that is
   none of those the dealer's own opening names for it, whichever of the
   two statements came first; the opening does not name the generation,
   and the dealing names another sharing than the sentinel's record has;
   or the opening names, and the dealing deals, a sharing of another key
   than the one the sentinel sealed. And a dealer is on the record as
   wrong for a generation its dealing deals that the sentinel's record
   names as dealt to the set the re-dealing deals to, whatever sharing
   the dealing names and whether its opening is here or not: the dealing
   and the record show it, and nothing else. Until a dealer's opening is
   here, a dealing of that dealer which names anything but the
   sentinel's sharing is not taken, and shows nothing. A generation is
   joined when every dealer has dealt it from one sharing. What two
   dealers deal from different sharings, each from one its own opening
   names, is joined into nothing and keeps nothing else from being
   joined; no reader can say from it which of them is wrong, and none is
   recorded. The dealing of another re-dealing of the same set, which
   arrives after one of them stands, names the sharing they both deal
   anew and is nobody's fault.

   When a generation comes in force in a re-dealing, a member destroys
   what it keeps of that generation in the re-dealings before this one:
   its share of the sharing replaced, where a re-dealing made that, and
   a share it made there of a sharing that never came in force for it.
   The generation is held by a later set; an earlier re-dealing, in
   which the member then holds no share of it, puts it in force no more.

   The acts of a member go by this (`internal/vault/redeal/replace`),
   and a custodian's keeper says what its custodian holds a checked
   share of (`internal/vault/failover`): the sharing in force for it —
   what the sentinel dealt until a re-dealing put the generation in
   force, what that re-dealing made from then on — and then what the
   custodian joined, and keeps, in the re-dealings that stand for it
   after that one, in the order they came to stand for the machine: by
   the serial of the policy each was made under — one the policy in
   force inherits before the policy's own; for the keeper of a chain
   before the policy in force, one of a policy after the chain's after
   the chain's own —, and then by the place on the machine's log of its
   record that it stands there. What it keeps of a re-dealing that does
   not stand for it is no sharing of its set, and what it keeps of a
   re-dealing before the one by which it holds the generation comes in
   force no more: neither is named. A machine with more than one keeper
   — after a failover, of the standby's chain and of the primary's
   closed; under a policy after the one a chain was dealt under, of that
   chain — names what they hold together, as one machine holds it: of
   each generation the sentinel's sharing first, which only the keeper
   of the generation's chain holds the record of, then the sharings
   re-dealings made, in that order, which every keeper of the machine
   gives alike, as they read one log. Keepers that would name one sharing
   at two places, or two sharings of the sentinel's of one generation,
   make no opening: it is made once, and not of what the machine cannot
   say exactly. The acts of a
   machine are given this by its keeper, and what the machine keeps of
   the re-dealings of its lineage before the one it takes part in, so
   that a generation in force in that one has what was kept of it before
   destroyed. So a second custodian that is lost is replaced as the
   first was, by the two that remain — one of them, it may be, the
   machine that came in for the first — and the next machine of the
   reserve; and so is the next.

   *A failover during a replacement.* A custodian gives the standby every
   share of the generation that it holds and has checked, each named by
   the commitments of its sharing: the old one until it destroys it, the
   new one from the moment it has checked it. The standby combines shares
   of one sharing, as it does without a replacement (decision 6). Whoever
   dealt, the key is the generation's: a custodian names only a sharing it
   holds a checked share of, it has itself held the first commitment of a
   new sharing to the first of the seal record, and the key the shares
   give is held to the tag in its ID. An old share is destroyed only on a
   certificate, and a certificate says that every member holds its new
   share. So at every moment of a replacement two custodians that work
   hold shares of one sharing, and a failover waits for no certificate to
   reach anyone.

   *A sub-share that does not check.* A member that is dealt a sub-share
   which does not open, or does not check, accuses the dealer and shows
   what it was dealt: it names the dealing and the generation, and
   gives up, under its signing key and the report of its TEE, the key it
   offered for that one envelope. Whoever reads the dealing — the offer
   is in it — and the accusation opens that envelope and checks the
   sub-share as the member did: one that checks names the accuser, and
   one that does not, or an envelope that does not open, names the
   dealer; so does a dealing that shows its dealer wrong by itself. Nothing
   waits for an answer of the party accused. An accusation that gives up
   another key than that of the accuser's offer for that generation
   shows nothing, and names nobody; nor is anybody named on a sharing
   that whoever judges does not hold the commitments of. One that names a
   generation the dealing does not deal names the accuser: it accuses
   what it was never dealt. What is shown is the accuser's own sub-share
   of that one generation — one point of the dealer's share of it —,
   and fewer than k points say nothing of the share that was dealt;
   nothing of another generation of that dealer is shown. A point more is
   another member's own sub-share of that generation: where the envelope
   was right — the dealer's commitments were wrong, or the accuser's own
   check was — a member that reads the accusation holds two points,
   which give the dealer's share at a threshold of two (limit "What an
   accusation shows"). Whoever is shown wrong is named in the record of
   every custodian, nothing of that re-dealing is put in force, and the
   old shares stay (Herzberg et al. 1995, §3.4). A member keeps what it
   finds of a dealing before anything else of it, and until the rest is
   done — the dealing kept, the accusation kept, the fault on its log,
   the key given up destroyed —: what a restart, or a log that did not
   take the record, left undone is done at its next turn, and a dealing
   is kept as showing a fault only with what was found of it.

   *What it gives.* The key is assembled nowhere. A share of the old
   sharing combines with no share of the new one (Wong, Wang and Wing
   2002, Theorem 2), and once the old shares of the remaining custodians
   are destroyed the lost machine's share opens nothing (Desmedt and
   Jajodia 1997, Corollary 3). A custodian is never restored: no recovery
   envelope of a custodian's escrow key exists, and nothing existing is
   copied or re-sealed. Renewal without a change of the set is the same
   act with the same members, when the policy says.

   The reason of ADR 0016 stands and is met another way: no key reseals
   itself, and nobody can ask for one. What enters is a machine the
   operator named and provisioned in advance, after it has attested, and
   what it receives is a new share that fewer than k custodians cannot
   make.

9. **The next generation goes to the new set under a new key, and what is
   no longer needed is destroyed.** The sentinel deals to the set in force
   as the custodians' signed records show it. Keys of generations are
   independent of one another, as they are today.

   What shows the set in force is its lineage: the custodians the policy
   names, and every re-dealing that has come to stand since — each of the
   set the one before it left, each with the acceptances of its openings
   by every member of its new set, and a replacement with the machine
   the policy's reserve has at its rank in the one place that changes,
   the reserve gone through in the operator's order. Nobody signs a new
   policy for it. That a re-dealing came to stand, its acceptances do
   not show: an acceptance binds nobody, a custodian that stays accepts
   the openings of every re-dealing of the set it is dealt in, and at
   most one of them stands (decision 8). Which one, each member says for
   itself, in its record that it put that certificate in force; a step
   of the lineage carries such records of as many members of the new
   set as the policy's threshold. Fewer custodians than can give a key
   do not show anybody a set that never came to be. Any member of a set
   gives the lineage as far as it can show it: every step before the
   first that does not carry such records. A re-dealing stands
   for a member by its own record first and by the others' as they come,
   and a step short of them would have nobody take the steps before it
   either. Whoever is given the lineage — the sentinel, the standby, a
   custodian that was no part of a re-dealing — holds it to the policy
   the same way, and takes the machine that came in for a custodian only
   then. The new sharing of a
   generation is held to the lineage likewise: by its certificate in the
   re-dealing that made it, and as a sharing of the key that the sharing
   before it shared.

   *What a re-dealing made outlives its policy for the operator's next.*
   After a failover the operator signs the next policy, and what a
   re-dealing made under the policy before — the shares of each
   generation it dealt anew, and the set a generation's record names —
   is what a failover under the next must release. The next policy
   inherits a re-dealing that stood under the one before when the set it
   left is the next policy's custodians, each in its place, and the
   re-dealing stands to the next policy's machines: the acceptances of
   its openings by every member, and the records of as many members as
   the next policy's threshold that it stands for them, each held, as
   the statement it is — made under the policy before, and read long
   after —, to the signing key the next policy names in that place and
   to the measurement the report under that signature claims, which is
   one the next policy pins there (*What a later reader cannot check*).
   Such a re-dealing is no step of the next policy's lineage: the set it
   left is that policy's own, a record that names it is held to that set,
   and the shares it made are its members' under the next policy. A next
   policy that names another machine in a place, or another key for the
   one there, or pins another measurement for it, inherits nothing of
   what the machine there before accepted: what that re-dealing dealt
   anew is no share under it. Where the set it names has other machines
   in its places than the newest record names, the sentinel seals anew
   for it; where it has those machines, each releases in its own place
   what the sentinel dealt it (decision 9). Of a lineage of more than one
   step under the policy before, the next
   inherits the step whose set it names. A generation whose record names
   a set before that step — the policy before's own, or one an earlier
   step left — is held under the next policy by no set: nothing of the
   sentinel's dealing of it is released under it. What the step the next
   policy inherits dealt anew of it is: each custodian releases its share
   of that sharing, and nothing of the dealing to a set the next policy
   does not name. A custodian holds the record to the set of the policy
   in force all the same, place by place: where the record names another
   machine than that set has there, what was dealt there is none of the
   set's; in every other place a dealing that does not hold is refused,
   as any record's is; and it releases nothing of a generation whose
   record names another machine in a place and that no re-dealing it
   counts made it a share of. So the newest generation is restored when
   the sentinel dealt it to the set in force, and when it sealed it
   before the replacement stood, to the set the replacement dealt anew;
   a generation the inherited step did not deal anew is not released
   under the next policy. The models of it (`formal/README.md`, part
   eight, fifth family) were written before the code.

   *A re-dealing the next policy finds under way.* The operator may sign
   the next policy while a re-dealing of the one before that left the
   set the next policy names is still under way: it stands for its
   members, and not every member has put its generations in force. The
   next policy goes on with it for each member that took part in it
   under the policy before, as a restart under that policy would: its
   statements held to the machine the next policy names in each place,
   under the policy they were made under, as a step of it is held
   (above); none of the next policy's reserve asked of it; and the
   re-dealings of that policy that stand for the machine by what it
   keeps, each leaving the set the next deals anew, are those its shares
   of a generation are destroyed in when the generation comes in force
   there. A machine goes on with no re-dealing it took no part in under
   that policy — nothing it holds shows that the set such a re-dealing
   deals anew was ever in force —, and a lineage it was shown under the
   policy before is that policy's, held to no later one. The generations
   such a re-dealing deals anew are those of every chain its dealers
   held: after a failover, the primary's chain closed beside the
   standby's, which the next policy's custodians tend on from their own
   copies of it (decision 11). A re-dealing under the next policy deals
   them anew as well, with the next policy's own; the machine that comes
   in by it holds what it is dealt of them to the records it takes of
   those chains from its dealers (decision 11).

   A custodian's word names the set in force for it by the re-dealing it
   came by (`in_force`): the last that stands for it on its own log
   whose step of the lineage it can show — one that carries the records
   of as many members of the new set as the policy's threshold —; none
   while that set is the policy's own, or while it can show no such
   step. The word is under its signature and its chip's report with the
   rest of it. A word names no set its maker cannot show: the sentinel
   asks a custodian for its lineage once for each word, and after a
   replacement a custodian's word changes by nothing but what it can
   show, so a word that named a re-dealing before its maker kept the
   records of it that a reader takes would be asked of once, refused,
   and not asked of again.

   The sentinel learns the set in force from those words. A word that
   names a re-dealing the sentinel does not know has it ask that
   custodian for the lineage of its set; it holds what it is given to the
   policy as anybody does, and takes it only when it carries the lineage
   it deals by further. It keeps the lineage in its outbox before it
   deals to the set it shows, and from then on asks the machines of that
   set for their words and deals to them. A
   machine that came into a place starts over: its shares go to its
   escrow key in the policy until it gives its word, and neither the word
   nor the faults of the custodian before it count for it. The record of
   every generation names the set its shares were dealt to, by the
   re-dealing that set came by (`in_force`), and the operator's policy it
   dealt them under, by serial and digest (`policy_serial`,
   `policy_sha256`), under the sentinel's signature and its chip's report
   with the rest of the record; so does the heartbeat. The set a record
   names is of that policy: under the operator's next policy, a record of
   the policy before names a set of that policy, whose machines may not
   be the next policy's in a place. What the heartbeat says a custodian holds counts the
   sentinel's own dealings alone: a share a re-dealing made is none the
   sentinel dealt. A custodian that gave a lineage is not asked for one
   again until it says another word, and two askings run one after the
   other. That holds for a lineage that was judged: taken, or refused
   for what it is. One that could not be judged — it holds and the
   outbox could not be written — is asked for again a minute later: the
   custodian's word stays what it is until the sentinel deals to the
   set it names, so a lineage asked for once and never again left the
   sentinel dealing to the set it had left for as long as that took.

   A sentinel that is started again does not go back to the policy's own
   set by itself: it deals to the set the lineage in its outbox shows,
   and where that lineage is gone, or does not show the re-dealing its
   own last heartbeat and its newest record name under this policy, it
   does not start (ADR 0043, decision 6).
   Its heartbeat names the lineage it deals by — the re-dealing it ends
   in (`in_force`) and the digest of its bytes (`lineage_sha256`) —, and
   the sentinel knows the lineage it held by that. The lineage of its
   outbox that its own last heartbeat names, under the sentinel's
   signature, it reads for the set it shows: each re-dealing under this
   policy, of the set the one before it left, the reserve gone through
   in the operator's order. No statement of that lineage is held to its
   maker a second time. Held again at every start, a lineage kept the
   sentinel from starting in its own outbox whenever a chip's maker did
   not answer at that moment, or a certificate had run out since the
   lineage was taken: its heartbeat stopped, and the custodians took the
   silence for the loss of the primary. Any other lineage found in the
   outbox — one put there by another hand, or one the sentinel took and
   had named in no heartbeat when it stopped — is held to the policy as
   one a custodian gives, each statement to its maker's signature and
   to what its report claims (*What a later reader cannot check*), and a
   sentinel that cannot hold it does not start.

   The standby hears the set in force too. The operator copies the whole
   outbox to where the custodians and the standby read it, the lineage
   the sentinel keeps with it; the standby holds the lineage its copy
   keeps to the policy as the sentinel does, each statement to its
   maker's signature and to what its report claims, every machine named
   by the same registry the custodians verify one another with — a
   policy that names a reserve has `acp-bootstrap` given that registry
   (`custody.custodian_verifiers`), or it does not start —, and takes it
   only when it carries the lineage held further. From then on it takes
   shares, refusals and questions from the machines of that set, place by
   place, and from no other: the machine that was replaced has no word
   there any more, and what it released or refused there is dropped. A
   machine that was lost, and may be in other hands, can then neither
   bring a share nor, with one more machine in those hands, send the
   standby back with refusals.

   After the primary is lost the copying stops, and the copy the standby
   reads may hold the record of a generation dealt to a set a re-dealing
   left without the lineage of that set. So a custodian whose set a
   re-dealing made carries its lineage in each handshake with the standby
   (`custody_lineage`, the handshake request of schema 3), under its
   signature — as an endpoint in TLS conveys its certificate chain to
   the peer (RFC 9846, Section 4.5.1). A request that carries no lineage
   is written as schema 2, to the byte, so a standby that has not moved
   reads what a single authority sends as it did; schema 3 is the
   request that carries one. The standby reads it only once the signature
   verifies, the signer a machine the policy names: a signature is cheap,
   and a lineage is held to the signature of every member whose statement
   it carries. It holds the lineage to
   the policy as it holds its copy's; one that carries the lineage held
   further it keeps in its copy before it hears the set it shows, so that
   a restart hears that set still, and the machine that came in is heard
   in the handshake that showed how. A lineage that shows the set heard,
   or one before it, has nothing to take; one that does not hold changes
   nothing and is said. A standby that follows no set in force refuses a
   handshake that carries a lineage.

   What the standby knows of a lineage it neither holds to the policy
   again nor keeps anybody waiting for: the lineage it holds; for each
   machine, the last bytes it carried that had nothing to take — each
   machine gives its own records that the re-dealings stand, and comes
   again with them —; and the last its copy kept that held to the policy
   and did not carry the lineage held further. A machine the policy names,
   which may have been lost and be in other hands, can then neither have
   the standby verify the same lineage over and over nor hold the
   custodians up while it has another verified. Other bytes of the lineage
   held, in the copy — the sentinel's over a custodian's —, are no fault.
   Nor can such a machine fill the standby's memory with lineages: a
   handshake's body is read within the time the standby gives its answer,
   and no more than two of more than 4 MiB at once — a third is refused,
   as one to come again, before more of it is read.

   A custodian holds a dealing of the sentinel's to the set its record
   names (`in_force`), and to that set alone: the policy's, or one a
   re-dealing left in force — the set in force for it or one before it,
   as its own log has them, or, for a machine that came into a set a
   re-dealing left, one of the lineage it was shown when it came in,
   which its keeper holds to the policy again, as anybody does, and to
   the set the first re-dealing on its own log deals anew. What was
   dealt to a set before it changed is its custodians' still, and is
   dealt anew by the re-dealing. The machine that came in keeps shares
   in the place the re-dealing gives it. Of a generation dealt to a set
   in which the machine it replaced had that place, the share lies at a
   key of that machine: none of its own to take and nobody's fault, and
   the generation comes to it by the re-dealing or not at all. So it is of
   a record of a policy before the custodian's own that is dealt to a set
   of that policy, which the custodian's policy does not inherit: the
   custodian holds it by its own place alone — its share, dealt to a key
   of its own, opened and checked against the record —, never by the set
   of its own policy; dealt to a key it has no record of, the share is
   that of the machine that had the place under that policy, nothing of
   its own and no fault, when a re-dealing brought it into the place
   (it is a machine of its policy's reserve, or its log has a re-dealing
   stand for it with another machine in that place before). When the
   operator's policy alone named it there, with no re-dealing (decision
   4), it says it cannot take its share, and the sentinel seals the state
   anew for the set the policy names now. A record of a policy after the
   custodian's it holds to no set yet. A set it
   does not know yet — of a re-dealing that has not come to stand for
   it, or of one before it came in that it was not shown — it cannot
   hold the dealing to: it records nothing of it, says so once, and
   holds it to that set once it knows it. The sentinel can know a set
   before a member does: it moves to the set a re-dealing left once as
   many members as the threshold say the re-dealing stands for them. And
   it seals the state anew for that set, though the state has not
   changed: a generation dealt to the set before may be held, once the
   set changed, by fewer machines of one sharing than the threshold — one
   still being dealt anew when a dealer of it was lost leaves each of its
   sharings with too few, and no re-dealing can deal it anew from any —,
   and the state it holds would wait for its next change to be dealt to
   the set in force. Sealed anew, the newest state is the set's own, the
   machine that came in among its holders. It seals it once the set has
   been asked once since the machine came in, answered or not — as a
   sentinel started again asks its custodians before it seals —, so that
   the share of a machine that answers goes to the key its word offers
   and not to its escrow key in the policy; a state that changed is
   sealed when it settles, to the set in force, and nothing is sealed
   anew for it. Under the operator's next policy a record of the policy
   before names a set of that policy (decision 4): when the next policy's
   set has other machines in its places than the newest record names, the
   sentinel seals the state anew for it likewise, after its first asking,
   and when it has those machines it holds the state already, and nothing
   is sealed anew. So it is when the next policy pins another measurement
   for a machine there under the same key, and inherits nothing the
   machine accepted at the one before (decision 8): a custodian of the
   next policy knows no set that re-dealing left, and in a failover holds
   the record in its own place (below); the machine opens its share where
   its TEE opens at the new measurement what it sealed at the one before,
   and where it does not, it is a lost custodian, and is replaced as one
   (*What a silence is*). So the newest generation is always dealt to the
   machines of the set in force, in their places, and under the policy
   it was dealt under by the re-dealing that set came by. Each seal anew
   costs one generation of the state as it was, which counts in
   `retain_generations` as any generation does. So
   does the machine that was replaced, should it still run: the sets
   after it are none it knows. A fault is what a custodian finds against
   the set the record names.

   A failover holds the generation the standby names to the same set:
   the one its record names, as the custodian's log has it when the
   standby asks — not as its keeper last read it: a re-dealing may have
   come to stand for it since. The custodian releases every share of the
   generation it holds checked, in one release, all of its place: the
   one the sentinel dealt it, where that set has it in its own place, and
   each a re-dealing made it — one of each sharing, no more than four,
   the newest. A machine of the reserve releases in the place it took.
   An envelope whose key went when a re-dealing's shares came in force is
   no fault; what the custodian releases of that generation is what the
   re-dealings made. A record dealt to a set it does not know — no
   re-dealing it knows, or was shown, left it in force — it holds in its
   own place in the set in force for it, as it holds a record of a policy
   after its own: the dealing to it there, its place its own. The others
   are their own custodians' to hold, and the threshold is the standby's
   to count. Were such a record no word, a sentinel that names a set no
   re-dealing left — by the hand of whoever holds its key — would have
   every custodian say nothing of the generation, and the standby nothing
   to step back by; so would a re-dealing of the policy before that the
   next policy does not inherit. A custodian that holds no share of the
   generation at all
   says so, under its signature, and the standby counts it: while as many
   custodians as the threshold hold a share of one sharing, no more than
   those beyond the threshold can say it, so it never keeps a generation
   from being restored; and once a generation can no longer be put
   together, those words let the standby step back to one that can.

   A custodian keeps what opens its shares of the newest generations, as
   many as the policy's `retain_generations` says (two unless it says
   otherwise), and of every generation a failover under the policy could
   still choose. A failover restores the newest generation the standby
   holds whole (decision 6), and a standby's copy of the outbox can be
   behind: records and shares are small and reach the custodians at
   once, bundles are large and reach the standby later. So nothing is
   destroyed that opens the generation the standby holds whole, the
   `retain_generations` − 1 before it, or any later one, however far
   behind the standby is. Those before it are counted among the
   generations the custodian trusts, and by their numbers where its copy
   of the outbox does not reach that far back. And the policy may
   distrust what was sealed within its quarantine before the trigger, so
   nothing sealed since the anchor is destroyed either: the first of the
   run — what the sentinel sealed one generation after another within
   one segment of time (below) — that the newest generation older than
   that quarantine at the sentinel's last word is in. The rest a
   custodian destroys, and it records
   `KEY_SHARE_DESTROYED` before it does.

   A quarantine is a span of time, and what the protocol carries is a
   count of generations: a word names at most 64, and so does an opening
   of a re-dealing. So under a quarantine time is cut into segments of
   one width, counted from the Unix epoch and the same for every reader:
   the quarantine over 62 − 2 × `retain_generations`, rounded up to the
   nanosecond. A run is what the sentinel seals one generation after
   another within one segment, and its first stands for it: a failover
   under the quarantine restores the anchor (decision 6), and so goes
   back from the newest generation older than the quarantine by less
   than a segment. A custodian keeps everything from the anchor on, so
   that a standby whose copy knows an earlier last word of the sentinel
   than the custodian's — and so an earlier cutoff, within the run —
   finds what it names kept. The anchor moves on with the cutoff and
   never back, whatever the sentinel's clock did between two seals: the
   newest sealed by the cutoff only moves on, and so does the first of
   its run. A custodian that holds more generations than a word names —
   while the standby is behind or silent nothing is destroyed — names in
   its word, in what a re-dealing deals of it and in an opening the
   generations of one rule: the newest `retain_generations`; the
   generation the standby last said it holds whole and the
   `retain_generations` − 1 before it; and under the quarantine the
   anchor and the first of every later run — of every run, while nothing
   is sealed by the cutoff yet. That is every generation a failover
   under the quarantine may restore at that cutoff or a later one: a
   machine a re-dealing brings in holds what a later failover restores.
   The window from the cutoff to the sentinel's last word touches no
   more segments than their count and one, so while the sentinel's clock
   runs on that is never more than a word names; were it set back, or to
   date records past its last word, the runs latest in time are left
   out. A custodian with two chains after a failover names all of the
   one its sentinel deals on and, of the closed one, the newest that
   fit. As first built a word
   named the newest 64 it held, which left out the generation a failover
   under the quarantine restores; and a re-dealing dealt all it held, so
   that an opening of the next named more than 64, which every reader
   refuses. Under a quarantine `retain_generations` is at most 30, so
   that segments have room in a word.

   What it destroys is the private key the envelope was dealt to. The
   envelope is in every copy of the outbox and cannot be called back, so
   a share is gone only when nothing opens its envelope. That is why a
   share goes to a key of its own (decision 4). A custodian destroys a
   key when four things hold: every generation the key may open is past
   what the custodian keeps by the sentinel's records; the sentinel has
   since dealt to a later key of that custodian; the custodian itself
   first recorded a generation that went to a later key since at least
   the policy's quarantine ago, by its own clock and on its own log; and
   the standby holds whole a generation late enough that none the key
   may open is among those kept for it. No key goes without the
   standby's word, but the one below. The escrow key of the policy is
   one of those keys, and goes the same way once the sentinel deals to
   the keys of words. From then on the custodian, taken whole, gives
   the shares it still keeps and none of the older ones. A sentinel
   that deals again to a key its custodian has destroyed is told so in
   that custodian's word, as a fault.

   One key goes otherwise: a key that opens nothing but shares of
   sharings a re-dealing has replaced. Decision 8 has a custodian
   destroy its share of the old sharing once the new one is in force,
   and of a share the sentinel dealt that is the key of its envelope.
   Nothing is lost with it that a failover could choose: every
   generation the key opens is held still, by the re-dealing, on a
   certificate that says every member of the new set holds its share.
   So neither the policy's count of generations nor its quarantine nor
   the standby's word is asked. What is asked is that the custodian
   knows the key to open nothing else, and it knows that when three
   things hold. Its copy of the outbox shows everything the sentinel
   dealt to the key. A sentinel goes through a custodian's keys in the
   order of its words and comes back to none, so what it dealt to one
   key is one run of generations; the copy shows where the run began —
   the sentinel's first generation is in it and is the key's first, or
   an earlier generation in it deals the custodian a share; a
   sentinel's first generation is 0, or, for one that continues a chain
   after a failover, the one the custodian's own log has the chain
   continued with (decision 11) — and that
   it is over: a later generation in it deals to a later key of the
   custodian's, or the sentinel's heartbeat names a word of the
   custodian's that offers a later key and the copy holds the chain up
   to the heartbeat's last link, so that every generation sealed before
   the sentinel took that word is in it. Both ends are read from
   records that are the sentinel's as a failover would hold them; what
   lies between, from every record under the sentinel's key and from
   the custodian's own log. Every generation in that run is in force by
   a re-dealing on the custodian's own log. And the share each
   re-dealing made is where the custodian keeps it: this destruction
   leaves the custodian with that share alone. The record
   (`KEY_SHARE_DESTROYED`) names, for each generation, the re-dealing
   and the new sharing it rests on, in place of a standby's word.

   The key is not destroyed at the moment the new share comes in force.
   A sentinel that still holds the word that offered the key deals the
   next generation to it; the custodians that stay would have destroyed
   their keys at one moment, on one certificate, and nobody would open
   that generation. So the key waits for the sentinel's own records to
   show that it deals elsewhere — which a heartbeat shows within the
   sentinel's next asking, whether or not anything is sealed. A copy
   that records were taken out of shows less than the whole run, and
   the key stays for the four conditions above: what is taken out of a
   copy destroys nothing here either.

   What a key may open is not read from the custodian's copy of the
   outbox alone. A copy can lose its oldest records — to whoever can
   write to it, or to a tool that mirrors an outbox whose old
   generations were removed — and the chain read from it then begins
   later, as if the keys those records dealt to had been dealt nothing.
   So a key may open every generation that a record under the
   sentinel's key in the copy deals to it, trusted or not; every
   generation the custodian's own log says it holds a share of under
   that key; and, when neither names one and the copy does not begin at
   generation 0, the last generation before the copy begins. For the
   same reason a copy that shows no generation older than the policy's
   quarantine does not show the one a failover would choose, and while
   it does not, every key that may open anything is kept. What can only
   delay a destruction is taken on less than what brings one about.

   What a custodian keeps of a re-dealing is held to the same count.
   After a re-dealing, what opens a generation is the share the
   re-dealing made, where the custodian keeps the re-dealing, and a
   count that left it there would have the custodians, taken whole long
   after a replacement, give every generation that was in force at it.
   The share is destroyed, `KEY_SHARE_DESTROYED` on the log first, when
   the conditions of a key hold for it, less the one that is of a key
   alone: its generation is past what the custodian keeps by the
   sentinel's records; the custodian itself first recorded a later
   generation — a share taken, or one put in force by a re-dealing — at
   least the policy's quarantine ago; and the standby holds whole a
   generation late enough. The operator's stop keeps it as it keeps a
   key. The record names the re-dealing, the sharing and the standby's
   word. The generation counted is the one on the custodian's own log,
   so a copy of the outbox that has lost that generation's record keeps
   nothing alive here.

   The count is of every share a custodian keeps of a re-dealing, and
   not only of the one it holds a generation by. A share it made in a
   re-dealing that never put it in force — the re-dealing did not come
   to stand, or a later one put the generation in force before its
   certificate arrived — opens the generation as much as the other
   does, with enough of its kind, and nothing else has it destroyed. It
   goes by the same conditions, under the generation its genome key
   names, with the same record.

   A destruction that is on the custodian's log and was not carried out
   — the custodian stopped between the record and the act — is carried
   out before anything else at its next pass, whatever its copy of the
   outbox, the standby and the operator's stop say then: the record
   stands, on the word it was made on. So it is with a share kept of a
   re-dealing — the one by which the custodian held the generation,
   whoever recorded its destruction, and any share whose destruction is
   the keeper's own, on the standby's word. What a re-dealing records of
   another share it destroyed is that re-dealing's to finish.

   What the standby holds is the standby's to say. The custodian asks it
   (`vault-genome/standby-holding-query/v1`), under its own signing key
   and with a number of its own, at the endpoint the policy gives for the
   standby; the standby answers a custodian of its policy, and no one
   else, with the newest generation it holds whole
   (`vault-genome/standby-holding/v1`) — the policy, who asked, the
   number, the generation, its key and the digest of its bundle — under
   the report of its TEE. The custodian takes the answer only with that
   report at a measurement the policy pins for the standby, under its
   own policy, to itself and to its number, and only when the generation
   named is one of the sentinel's it holds a trusted record of: the same
   key, the same bundle. A standby that does not answer, holds nothing
   whole, or names a generation the custodian does not know destroys
   nothing: the keys stay. The record of a destruction names the word it
   rests on. Each record is dated when it is made: a share's once the
   share is taken and checked, a destruction's once the standby's word
   is in hand, the standby's answer once it has read what it says it
   holds. So a destruction is not dated before its word, the difference
   between the two machines' clocks aside. A custodian asks only when a
   key is otherwise due, and no more often than it is set to; the
   standby answers each custodian no more often than once a second, so
   that one that asks without pause does not keep the others from an
   answer.

   That the sentinel has moved on, and how far, is read from the
   sentinel's records, and only from records that are the sentinel's as
   a failover would hold them: under its key, no newer than its last
   heartbeat, and under the primary chip's report when the policy pins
   it. Whoever writes to a custodian's copy of the outbox without the
   sentinel's key puts nothing into it that counts, and what such a one
   takes out of it destroys nothing: the custodian's own log, and the
   bound above, stand where a record is missing. A primary in an
   attacker's hands does write such records: it
   can seal many generations at once and date them as it likes, and by
   the records alone the generations sealed before it was taken would be
   past what a custodian keeps at once. The third condition is what it
   cannot move: when a custodian first saw a generation is on the
   custodian's log and by the custodian's clock. So what was sealed
   before the primary was taken stays with the custodians for the
   policy's quarantine after they first see what followed it, whatever
   the primary writes. The fourth is not the primary's to say at all.
   Destruction is the one thing here that cannot be undone, and it is
   the custodian's own act on its own evidence and the standby's word.

10. **Only a person stops it.** Every custodian applies the operator's
    stop list (ADR 0010) before every release and before every step of a
    replacement. A release needs k custodians, so a stop that has reached
    n − k + 1 of them stops every release. And a custodian destroys no
    key while the stop list it holds stops everything, or refuses the
    standby whose word the destruction would rest on: the list is read
    anew before every destruction, and one that cannot be read destroys
    nothing. It is read anew before every release as well: a custodian's
    decision stays open for as long as the policy says, and a stop
    issued in that time stops its next release — the one in progress. A
    list that cannot be read then releases nothing, and the custodian
    comes again. One reader of the list serves all a custodian does by
    it — its releases, its keepers' destructions, the rounds of its
    re-dealings, its hearing of removals —, with one memory: a list
    older than one any of them has gone by is no list to any of them,
    so a stop is not lifted by putting an earlier list back. What a stop
    finds is still there when it is lifted.

11. **After a failover the standby continues the chain, and each
    custodian goes on with it.** A policy may name the standby's own
    sentinel as ADR 0041 has it: a key of its own, pinned to the
    standby's TEE. Once its restore has passed the gate, the standby
    starts that sentinel on the restored generation as its parent, and
    the sentinel deals every new key to the custodians of the same
    policy as decision 4 has the primary's do. It seals no generation
    before it holds the words of k custodians: by the time of a failover
    the custodians have left the escrow keys of the policy and may have
    destroyed them (decision 9), and a generation dealt to those keys
    would be one nobody opens. The share of a custodian that does not
    answer goes to its escrow key of the policy, where nobody takes it;
    the set is made whole by decision 8.

    A custodian's work does not end with the restore it confirmed. It
    records on its own log the generation with which the chain is
    continued (`CHAIN_CONTINUED`, once), and only from a restore that log
    confirms. The generation is the one after that it released its share
    of. Its seal record is under the key the policy names for the
    standby's sentinel, which the record names itself; carries the report
    of the standby's chip at a measurement the policy pins for that
    sentinel; names the restored bundle as its parent; and deals the key
    to the set of custodians in force at the policy's threshold — the
    policy's own, or the set a re-dealing left (decision 8) —, each share
    to a key that is its machine's. The custodian holds that dealing to
    the set the record names as its own lineage holds that set, as it
    holds a record of the primary's when it releases from it; a set it
    does not know yet is waited for. The models of part seven are of these
    checks, each with the alternative that drops it. The record does not
    wait for the custodian's own share. A custodian that had not yet
    answered the new sentinel is dealt that generation's share at its
    escrow key of the policy, which it may no longer have; it records
    the chain all the same, and its share by the rule of every
    generation: `KEY_SHARE_HELD`, or `CUSTODY_FAULT` and the sentinel
    seals anew (decision 4). So every custodian names the same
    generation, and none is left without the record.

    From the confirmed restore on, the custodian tends the standby's
    chain: it takes the shares the standby's sentinel deals it, and its
    word is addressed to that sentinel. Its first word there offers a
    key no share has gone to, since the key its last word to the
    primary's sentinel offered may have been dealt to by a generation
    whose record never reached this custodian. It destroys no key of
    that chain on the policy's count: such a destruction rests on the
    word of a standby that holds a later generation whole (decision 9),
    and after a failover the policy names no such machine, so those keys
    are kept until the operator's next policy names one. The key of a
    share that a re-dealing replaced rests on no standby's word, and it
    goes as decision 9 has it, under the operator's stop, in this chain
    as in the primary's; where what the standby's sentinel dealt to the
    key began, the custodian's own record of the chain it continues says
    — that chain begins at the generation the record names. A
    destruction recorded before the failover and not carried out is
    still carried out. A custodian that is started again reads from its
    own log that the failover was carried out and its restore confirmed,
    and goes on from there; it decides nothing and releases nothing a
    second time. It is the custodian it was: it tends the standby's
    chain, keeps the primary's closed beside it with the chains before
    the policy, takes its part in the re-dealings of its set with all it
    holds of those chains, and hears the set in force for it — a machine
    of the reserve that a re-dealing brought into a place, in that place.
    No pass of an open keeper of the primary's chain is taken on the way:
    what the primary's sentinel dealt since the failover is no generation
    of the chain. And it watches the standby's sentinel as it watched the
    primary's: a trigger there is declined on the record, since one
    policy serial still performs one failover.

    The primary's chain is closed by the failover, and not let go. What
    the custodian holds of it — the generations the policy's count has
    it keep — it keeps beside the standby's chain. The chain ends at the
    generation the standby went on from, which the custodian's own
    record of the continuation names. Nothing its sentinel signs after
    that generation is taken, and its sentinel is given no word: that is
    no generation of the chain the standby continues. What was sealed up
    to it is: each generation names the one before as its parent, up to
    the one restored. A custodian may have released its share of the
    newest of them from a record that reached it by the standby — the
    primary sealed it and was lost —, its keeper never having taken it;
    so a share of those generations that reaches the custodian's copy
    late is taken still, and held as the others are. The custodian
    destroys the chain's keys by the rules of decision 9, the count on
    the standby's word among them. When its set is dealt anew (decision
    8), those generations are dealt with the standby's, and the keys of
    their old shares go once the new ones are in force: of a closed
    chain, what the sentinel dealt to a key is over — which a copy shows
    only when it reaches the generation the standby went on from, since
    one that ends before it may lack a generation dealt to that key. So
    the lost machine's share opens nothing with another, of either
    chain. A record that the primary's sentinel signs after the failover
    moves no destruction here: the count goes by generations the
    custodian took, and it takes none sealed after the one restored; and
    a key goes as replaced only when every generation it may open is in
    force by a re-dealing.

    The count of a chain is of that chain's generations. The standby's
    chain begins at the generation after the one restored, a number the
    primary's chain may have reached before it was closed: a
    generation's number, which its key's ID carries, says how old it is
    in its own chain, and in no other. A re-dealing deals the
    generations of both chains in one, so each machine says on its own
    log which chain a generation is of, by the ID of the sentinel that
    sealed it. The record of a share it took names the sentinel that
    dealt it. A dealer names the chain of each generation in its
    dealing, from its own log. A machine's records of a re-dealing —
    that it accepted its shares, and that it put them in force — name
    the chain again: by its own log, or, of a generation it comes to
    hold by the re-dealing, the chain that every dealing its share is
    joined from names, all the same. Those are as many dealers as the
    threshold, so what they name with one voice is named by an honest
    one while fewer than the threshold are not; where a dealer names
    none, or two name two, the machine names none. The keeper of the
    closed chain counts a share that a re-dealing made when the
    custodian's own log has the generation of that chain, or of a chain
    before the policy. It counts none of the chain the standby
    continues, whatever the number: the standby's word that it holds a
    generation of the primary's whole says nothing of it, and what
    opens a generation of that chain is kept until the operator's next
    policy names a standby. A generation the log gives no chain, or
    two, is counted by nobody, and its share stays. No record under a
    sentinel's key read at the time of the count says which chain a
    generation is of: the primary's sentinel signs what it likes after
    the failover. And a sentinel's record names the key of its own
    generation; one that names the key of another is no record.

    For the same reason a re-dealing names a generation by its genome
    key, and never by its number alone. When the standby restored a
    generation older than the newest the custodians hold — it was
    behind, or the policy's quarantine set the newest aside — the set
    holds two keys of one number: the primary's, of the chain now
    closed, and the standby's, of the chain it continues. The statements
    of a re-dealing name generations in one order — by the number, the
    older first, and two of one number by the key's ID —, each key
    once; both are dealt anew, accepted and put in force as any two
    generations are, and the lost machine's share opens neither.

    A key of a custodian's is for one share, and its escrow key of the
    policy is the exception: every sentinel that holds no word of the
    custodian deals to it — the primary's at its first generation, the
    standby's after the failover while the custodian has not answered
    it, those of the chains before the policy. So one key may open
    shares of more than one chain, and the custodian's own log says
    which: the record of each share it took names the key it was dealt
    to and the sentinel that dealt it. A key that took a share of the
    chain the standby continues goes on no count of the closed chain,
    whatever else it opens, as no share of that chain does. A key that
    took shares of more than one chain goes as replaced only when every
    one of them, of every chain, is in force by a re-dealing, and then
    by the keeper of the chain the custodian tends: that chain's
    sentinel alone may deal to the key still, and the custodian's copy
    of that chain shows whether it does. The keeper of a closed chain
    leaves such a key to it. The record of the destruction names every
    generation the key opened, each by its key.

    The custodian's log is every keeper's of its chains, and its
    re-dealings': each keeper has read it as far as its last look. What
    a keeper destroys it decides by that log, and a destruction cannot
    be undone, so nothing is destroyed on a log read short. With the
    log open and the custodian's one act at a time in hand, the keeper
    that is to destroy looks whether it has read the log to its end;
    when it has not, it reads it on, destroys nothing, and decides again
    at its next pass. And the custodian tells its keepers when one of
    them has put something on the log, so that each reads it on before
    its own pass.

    Under the operator's next policy the chain before is tended on from
    the custodian's own copy of it. Every keeper of a chain keeps that
    copy, in `crosscloud.custody.keys_dir/chains`: the record and the
    shares of each generation as the custodian read them — each held
    again where it is read as it is copied, a record to the sentinel's
    key and to the record the custodian read, a shares file to its
    record, so that what the copy holds of a generation never changes and
    nothing put where the custodian reads stands in it —, the sentinel's
    latest heartbeat, forward only, and each policy it tended the chain
    under. The outbox the operator copied the chain into is nobody's to
    keep up once the chain is closed. Under a policy after the one a chain
    was dealt under, the custodian tends that chain closed, under the
    policy it was dealt under, beside the chain of the policy in force, in
    the place it held there. What it holds of the chain is dealt anew with
    the rest when its set is (decision 8) — by a re-dealing under the
    policy in force, or under any policy after the chain's up to it —,
    and the keys of its old shares go once the new ones are in force, as
    before: what such a re-dealing put in force of the chain's
    generations for this machine, its record on the custodian's own log
    says, when the record names this machine, by its signing key, in its
    place in the set the re-dealing deals to. What opens a generation of
    the chain that the policy in force no longer keeps goes by that
    policy's count, on its standby's word. The keeper of the chain before
    counts nothing, and is given no way to a standby: the standby of the
    policy before answers for nothing under the policy in force. The
    keeper of the policy's chain — and after the policy's failover the
    keeper of that chain closed — counts the shares a re-dealing made of
    the chain's generations by their generations, each a generation its
    own log has of that chain, and the keys of its
    shares by what the copy shows them to open, of a key whose run there
    the copy shows whole; the guess of the last generation before a copy
    begins is for a key nothing says anything of. So the key of such a
    generation's old share goes with its new ones, on one word. A chain
    before that the failover of its own policy closed ends where that
    failover left it, by the custodian's record of that continuation, as
    the chain of the policy in force does once its failover is carried
    out: a share of it that reaches the custodian's copy late is taken
    up to that generation, and a key's run is over only by a copy that
    reaches it. A chain before with no such record was closed by no
    failover — the operator's next policy named another primary —, and
    all its sentinel dealt is over.

    A custodian gives its copy of the chains it tends to whoever asks
    (`GET /v1/custody/chains`, which names each chain by its sentinel and
    the files of it given, and `GET
    /v1/custody/chain?sentinel=SENTINEL&name=FILE`): the policies, the
    records and the heartbeat, each of which authenticates itself — a
    policy under the operator's key, a record and a heartbeat under the
    key of the sentinel that policy names —, and not the shares files,
    each sealed to its custodians. Who gives a file does not matter, as
    of the files of an outbox (decision 6). A machine that comes into its
    place by a re-dealing under a policy after the one a chain was dealt
    under was in no set that chain was dealt to: it holds nothing of the
    chain by the sentinel's sharing, and has no other way to the records
    a dealing of the chain's generations is held to (decision 8). It
    takes the chain from the dealers of that re-dealing into its own
    copy, each file held as it is taken — a policy the operator signed,
    of a serial before the one in force, that names that chain's sentinel
    as the primary's; a record under that sentinel's key, of the
    generation its name says; a heartbeat under that key, forward only —,
    and holds what it is dealt of the chain's generations to those
    records, as a keeper of the chain holds them: under the sentinel's
    key, no newer than its last heartbeat, attested as the policy the
    chain was dealt under has it. A dealer that does not give the chain
    holds the re-dealing of its generations back, as a dealer that does
    not deal does. Every dealer is asked at once, and waited for no
    longer than the policy's time for an answer, all its questions
    together, as a round waits on its members: one that answers slowly,
    or not at all, costs the round that time and keeps nothing of the
    others from coming. What did not come is asked for at the next
    round, and only what is not here yet: the policies, which are few,
    the records the copy does not hold, and the heartbeat. As first built
    the dealers were asked one after another, with no deadline, between
    the keeper's passes, and a dealer that answered nothing held them up
    for good.

    A custodian that released nothing of the generation restored follows
    the others. Its share did not open, or it refused the generation and
    the others did not: it confirmed no restore, and a confirmation is of
    a release. It is not left with a primary that is gone. Beside the
    shares of the record that continues the chain stand the words of the
    custodians that carried the failover out: the standby's sentinel
    sealed nothing before it held the words of k of them, and a
    custodian addresses a word to that sentinel only after a restore it
    confirmed. The custodian holds the record as the others did — the
    key the policy names for the standby's sentinel, the report of the
    standby's chip, the dealing to the set the record names. It holds the
    record's parent to a generation of the primary's chain whose record
    it holds in its own copy of the outbox, under the primary's chip
    when the policy pins it. And it holds the words: of no fewer
    machines than the threshold, each the word of the machine in that
    place of the set the record was dealt to — its signing key, its chip
    — given under this policy and no other, addressed to the standby's
    sentinel, naming the record's parent as the generation restored, and
    offering the key the record deals that machine's share to. A word to
    the standby's sentinel names the generation that sentinel's chain
    goes on from (`restored`: its number and its bundle's SHA-256, under
    the custodian's signature): one that confirmed the restore names the
    one it released, and one that follows names the parent of the record
    it followed; and that sentinel takes no word that names another than
    its own parent. So a record that goes on from another generation of
    the primary's chain than the one the custodians confirmed has no
    words beside it that a follower counts. And a machine that came into
    the set by a replacement before the failover, and released its share
    in it, counts for a follower as the
    custodian it replaced would have. Then it
    records the chain, once, with the custodians whose words it went by
    in place of a decision of its own (`CHAIN_CONTINUED` with
    `followed_by`); a decision of its own that is open is closed on the
    record first. From there it is as the others: it decides nothing
    more under that policy, answers the standby's sentinel for its word,
    and takes its shares from the next generation on — the one it
    followed by was dealt before its word. What it found of its own
    share stays on its record. It looks for such a chain before it
    decides, while a decision of its own is open, and beside its watch:
    a custodian that still sees the primary follows all the same, since
    k custodians that have gone leave no k behind (decision 7). What it
    could not find out — a file not read, the maker of a chip not
    answering — is nothing to follow yet, and it looks again. The models
    of part seven, continued, are of these checks, each with the
    alternative that drops it; a standby whose chip and sentinel key are
    both the attacker's is their bound (under "What it assumes, and its
    limits").

### Functions that need more than one party (NIST SP 800-152 FR 6.98–6.99)

| Function | Parties | Why fewer cannot |
|---|---|---|
| Releasing a generation's key to a standby | k of n custodians, each by its own decision | k − 1 shares leave every key equally likely; the standby combines only k valid shares of one sharing from k custodians |
| Holding a custodian lost | k custodians of the set in force | one record starts nothing |
| Re-dealing: replacement or renewal | every custodian of the old set that stays deals, k at the least; every member of the new set accepts | fewer than k dealers do not determine a new share; without every acceptance nothing is put in force and nothing is destroyed |
| Naming custodians, threshold and reserve; removing a custodian, whom k custodians of the set in force then hold lost on the removal and replace; the stop | the operator's signature | as today (ADR 0010, ADR 0012) |
| Sealing and dealing a generation | the sentinel on the attested primary; after a failover, the standby's own on the attested standby (decision 11) | it is where the key is made and used |

### Lifetimes (FR 6.102) and what depends on what (FR 6.103–6.104)

| Key | Lives | If it is compromised |
|---|---|---|
| A generation's key | from its sealing until its generation is past `retain_generations`; one sealed after a failover, until the operator's next policy names a standby and that standby holds a later generation whole (decision 11) | by k shares of one sharing: that generation is disclosed; the operator is told by the custodians' records; nothing later depends on it |
| A share | one sharing: from a dealing to the certificate of the next | one or up to k − 1: nothing is learned; the custodian is held lost and the shares are made anew |
| A key a custodian's word offers for a share | from the word until every generation it may open is past what the custodian keeps, the sentinel has dealt to a later key, the policy's quarantine has passed, by the custodian's clock, since the custodian first recorded a generation that went to a later key, and the standby has said, under its chip's report, that it holds a late enough generation whole | the shares dealt to it, as above |
| A custodian's escrow key in the policy | from its provisioning until the same, for the generations dealt to it before the sentinel held a word; a machine of the reserve keeps its own until it takes a place; never accepted after the custodian's membership | the shares dealt to it, as above |
| A custodian's signing key | the same | it can sign as that custodian and so stall a re-dealing or lie in one, and be named; it cannot release a share it does not hold or reach a threshold alone; a word also needs the chip's report, so the key alone does not move that custodian's next shares to another machine |
| The sentinel's key; the operator's key | as today | as ADR 0012 and ADR 0017 say |

### The recovery policy (NIST SP 800-57 Part 1, Appendix B.5)

1. *What is saved.* The key of each generation within `retain_generations`, as shares, and the seal record with the commitments.
2. *How and where.* One share for each custodian, in an envelope that only a key sealed to that custodian's host opens; the custodians in places the policy names, without common administration.
3. *Who protects it.* Each custodian, a machine attested at a measurement the operator pinned.
4. *Who may have it, and when.* The standby the policy names, attested at the measurement the policy pins, after a trigger the policy allows, when k custodians have each decided; no one else.
5. *Who changes the policy.* The operator, by a signature and a higher serial.
6. *Audit.* Each custodian's signed log: shares held, decisions, releases, custodians held lost, re-dealings, destructions, faults; `acpctl audit verify`.
7. *Aged strength.* Every envelope names its suite; a re-dealing puts the new shares under the suites of the keys in the policy then in force.
8. *Who is told.* Every release, loss, replacement and fault is an audit event and a line of the custodian's report.
9. *If the recovery system is itself compromised.* One custodian: it is held lost — on the operator's removal, when it answers as it did — and the shares are made anew. k custodians of one sharing: the keys they held shares of are disclosed; the operator stops, signs a new policy with a new set, and generations sealed from then on are under new keys.

## What this rests on

| Requirement | Where it is met |
|---|---|
| A key outside the module that uses it exists only as shares; each gives no knowledge; k − 1 give nothing but the length (NIST SP 800-57 Part 1 Rev. 5, glossary and §8.1.5.2.1; NIST SP 800-152 §6.7.5, FR 6.100–6.101; PCI PIN v3.1, Requirements 6 and 21) | Decisions 1, 2 |
| At least two components; each entered or output under its own authentication (FIPS 140-3 Implementation Guidance 9.5.A, [09.22], [09.23]) | Decisions 2, 5, 6 |
| The split-knowledge provision "can for example be satisfied by implementations of the Shamir and Blakley secret sharing schemes" (NIST IR 8214 §6.2, of FIPS 140-2 §4.7.4); a recognised secret-sharing scheme (PCI PIN v3.1, Requirements 8 and 21) | Decision 2 |
| Each share is distributed separately to its recipient, encrypted under an approved scheme to the recipient's key; receipt is confirmed (NIST SP 800-57 Part 1 §8.1.5.2.2; NIST SP 800-152 §6.6.3, PR 6.71) | Decision 4; decision 11: after a failover no generation is sealed before k custodians have named the keys their shares go to |
| The integrity of key information is verified in transit and in storage (NIST SP 800-57 Part 1 §6.2.1.2, §6.2.2.2; NIST SP 800-152 §6.5, §10.7) | Decisions 3, 4, 6, 8 |
| Functions under multiparty control, with k, n and the reason (NIST SP 800-152 §6.7.4, FR 6.98–6.99) | The table above |
| No custodian ever has, or has had, shares enough for the threshold; custodians who together reach it are not under one authority (PCI PIN v3.1, Requirements 21 and 25) | Decisions 7, 8 |
| Backup in separate places, protected as the operational copy is, under multiparty control (NIST SP 800-152 §6.4.15, §10.1; NIST SP 800-57 Part 1 §8.2.2.1, §8.3.1) | Decisions 4, 7 |
| What a damaged site held is treated as compromised and replaced; a compromised key is replaced by one independent of it (NIST SP 800-152 §10.1; NIST SP 800-57 Part 1 §8.2.3.1; NIST SP 800-133 Rev. 2 §6.5; PCI PIN v3.1, Requirement 22) | Decisions 8, 9 |
| Keys and shares no longer needed are destroyed, all copies and all traces, and the destruction is recorded (NIST SP 800-57 Part 1 §8.3.4; PCI PIN v3.1, Requirement 24) | Decisions 4, 8, 9; the limit below |
| The life of a key is bounded so that less is exposed when one key is compromised; the same is had by limiting what one key protects (NIST SP 800-57 Part 1 §5.3, items 2 and 5; §5.5) | Decisions 4, 9: a key for each share |
| A departed entity is de-registered and its keys are not accepted again (NIST SP 800-57 Part 1 §8.3.2–§8.3.5) | Decision 8 |
| The recovery policy, the lifetimes and the dependencies are specified (NIST SP 800-152 §6.4.17, §6.8.1; NIST SP 800-57 Part 1 Appendix B.5) | The tables above |
| The recovery policy addresses the continued accessibility of what is saved, and says under what conditions it is modified and by whom (NIST SP 800-57 Part 1 Appendix B.5, its opening and item 5) | Decision 4: what was dealt under one policy stays its custodians' to release under the operator's next — a word beside a share is held to the custodian the policy in force names, whichever of the operator's policies it was given under |
| Every use of key material is logged (PCI PIN v3.1, Requirement 26; NIST SP 800-57 Part 1 Appendix B.4) | Decisions 4, 5, 8, 9 |
| A record of an event says when the event occurred, by the system's own clock (NIST SP 800-53 Rev. 5, AU-3 b and AU-8; NIST SP 800-57 Part 1 Appendix B.4, item 10; NIST SP 800-152 §8.2.4, FR 8.12 and its note) | Decision 9: each record is dated when it is made |
| The system is recovered to a known state within a time set beforehand, after a disruption, compromise or failure (NIST SP 800-53 Rev. 5, CP-10) | Decision 5: a custodian's watch waits on nothing else it does, so the time until it sees a failure is the heartbeat's timeout and one look |
| After recovery the system is returned to a fully operational state: its monitoring is established again, and it is prepared for the next failure (NIST SP 800-53 Rev. 5, CP-10, on reconstitution) | Decision 11: the standby's own sentinel watches the machine that took over, every key sealed there is in shares with the custodians, and each custodian watches it as it watched the primary |
| A component that fails leaves a known state, and the state information its restart needs is preserved (NIST SP 800-53 Rev. 5, SC-24) | Decisions 5, 9, 11: what a custodian holds, what it has destroyed or recorded to destroy, its open decision, and how far its failover went are read from its own log when it is started again; the sentinel's last word that it counted, from the record it keeps beside that log |

Where it does not rest on a standard, said plainly:

- The re-dealing of decision 8 is a composition of published results, not
  a standard: Shamir 1979 (new pieces under the same free term); Pedersen
  1991 (the commitments and their linear combinations); Herzberg, Jarecki,
  Krawczyk and Yung 1995 (the adversary that takes places one at a time,
  the erasure of old shares, accusations with signed evidence); Desmedt
  and Jajodia 1997 (redistribution to a new set); Wong, Wang and Wing 2002
  (the two checks). None of them puts Pedersen's commitments into a
  redistribution, and Wong, Wang and Wing cannot name a faulty dealer:
  "In the absence of a trusted information repository, the new members
  must rely on the old shareholders to deliver this information." Here
  the commitments come from a record the sentinel signed and the chip
  quoted.
  That composition is ours to prove: the models, the tests and the
  hardware named under "Implementation".
- The life of a decision and of a share at the standby, and the number
  of refusals on which the standby steps back, are in no standard read
  for this record. The standards give multiparty control with k and n
  and its rationale (NIST SP 800-152 §6.7.4), and recovery to a known
  state within a set time (NIST SP 800-53 Rev. 5, CP-10); that the k
  decisions be about one event, and that a generation the custodians
  will not release give way to one they will, are ours. The models of
  part four, continued, are of both.
- A threshold above half the custodians is in no standard read for this
  record either. The standard has a design name its k and n and say why k
  suffice where k − 1 do not (NIST SP 800-152 §6.7.4), and sets neither.
  It is what custodians that decide by themselves need, and it is
  arithmetic: two sets of k among n share a member exactly when 2k is
  more than n.
- A key of its own for each share, named in the custodian's word and
  destroyed with the share, is in no standard read for this record. The
  standards give the requirement — a key no longer needed is destroyed,
  with every copy — and the reason for a short life; an envelope that
  cannot be called back leaves this way to meet it, and it is the usual
  one of protocols that keep old traffic secret after a later compromise.
  The models of step 6 are of it.
- The standby's word of what it holds whole, on which every destruction
  of a key a generation was dealt to waits, is in no standard read for
  this record either. The standard gives the requirement — a key is
  destroyed as soon as it is no longer required (NIST SP 800-57 Part 1
  §8.3.4) — and a key is required for as long as the generation it opens
  may be the last the standby could restore. How a custodian learns
  that it is not is ours; the models of step 6, part six, are of it.
  After a failover no machine can say it, and nothing is destroyed until
  the next policy names one (decision 11).
- PCI PIN's custodians are people. Ours are machines that have attested.
  Its principles are kept; conformance to it is not claimed for them.
- A confidential VM is not a secure cryptographic device in PCI's sense,
  and it is not a FIPS 140 module. The rule that is kept is that the
  whole key exists only in the memory of a machine that attested, while
  it uses it. The cryptographic module is the Go Cryptographic Module
  (ADR 0030), at level 1, where the split-knowledge requirements of level
  3 are not mandatory; they are followed.
- The arithmetic of shares and commitments is this product's code and not
  a service of the module. Under the `fips` and `cnsa` profiles the claim
  of ADR 0030 — only approved services of the module are invoked — is
  about the module's services, and the record of the FIPS build will say
  that the splitting is done beside it.
- The strength of the whole is that of the suite each share travels under
  (ADR 0029): X25519 under `general`, P-384 under `fips`, ML-KEM-1024 with
  P-384 under `cnsa`. This record changes none of that.

## What it assumes, and its limits

- **A re-dealing's oldest generations, while it lasts — closed by a key
  for each envelope.** A member keeps the dealings of a re-dealing for as
  long as the re-dealing lasts for it (decision 8, *Who comes in*). As
  first built it kept one key a dealer as long, for the generations
  dealt later by it; so while one share it made there was kept, the
  share of a generation which it destroyed as past its count could be
  made again from the key and the dealing, and whoever held k such
  members held that generation. With a key for each envelope the keys of
  a generation go with what they were offered for — its share made
  there destroyed, past the count or by the generation in force
  elsewhere, or the generation in force for it elsewhere —, each on the
  log first: the dealings kept make that share again nowhere
  (`replace.SpendGeneration`). What stays openable while a re-dealing
  lasts is what the member was dealt there of a generation it holds no
  share of yet and that may come in force there: what it is to join.
- **What an accusation shows.** An accusation gives up the key of one
  envelope (decision 8, *A sub-share that does not check*), and whoever
  reads it reads the accuser's sub-share of that generation: one point of
  the dealer's share of it. Where the envelope was right and the
  accusation came of a fault — the dealer's commitments wrong, the
  accuser's check wrong —, a member that holds its own sub-share of that
  generation holds a second point; at a threshold of two the two give
  the dealer's share, and a custodian that stays holds its own beside
  it: two shares of the sharing in force. So one custodian compromised
  and one machine at fault give that one generation's key — in a
  renewal, where nothing is lost and one compromise is what the
  threshold bears; in a replacement, inside the time in which both
  custodians that remain must work correctly already ("One custodian at
  a time"). As first built, every generation the dealer dealt the
  accuser. The models show one sub-share given nothing, and leave the
  second out (`formal/README.md`, part eight). A judgment
  inside the members' TEEs, with the key given up to them alone, or a
  proof that the sub-share does not check made without showing it,
  would show no point; which, if either, is for the review of the
  protocol (question 29).
- **One custodian at a time.** With k of n, fewer than k custodians of one
  sharing may be compromised, and a re-dealing needs every custodian of
  the old set that stays, k at the least, and every member of the new
  one. With 2 of 3: one
  custodian may be lost or compromised; from a loss until every member
  of the new set holds its share of the new sharing — has joined it and
  checked it —, both that remain must work correctly. From then on the
  next loss is survived as the first was, whomever the certificate of
  the new sharing has reached, and whether it has reached anyone
  (decision 8, "What a re-dealing deals anew"). Two lost at once is
  beyond 2 of 3: a larger set (the same formats, stage 5 of the plan) or
  a new policy signed by the operator.
- **How many it takes to send the standby back.** n − k + 1 custodians
  that refuse a generation make the standby step back from it, so that
  many in an attacker's hands can have an older generation restored in
  place of a newer one the others vouch for — never one the policy's
  checks would refuse. With 2 of 3 that is two, the number that gives a
  key. With a threshold further above half — 4 of 5 — it is fewer than
  the threshold (two), and with k of k it is one: the operator who
  chooses such a threshold chooses that with it. How far back is
  bounded twice: by the policy's bound on the age of the state
  (`max_rpo_seconds`, when the policy sets one), which every honest
  custodian holds a generation to, and by the eight generations a
  standby steps back from at most. A quarantine is not stepped back
  through: under one the standby names a generation by the cutoff, less
  than a segment of time older than the newest sealed by it (decision
  6).
- **A word of the sentinel that is kept from the custodians and from
  the standby.** A custodian vouches for nothing sealed after the
  sentinel's last word, and takes that word from its own copy of the
  outbox or, when the standby's copy holds a later one, from the
  standby, which names it under its chip's quote (decision 6). Whoever
  keeps the sentinel's later words from n − k + 1 custodians alone —
  their copies of the outbox held behind, or their reading of the word
  at the standby cut — delays the failover and does not turn it back:
  those custodians refuse nothing until they have read the word the
  standby named. A word that reached neither them nor the standby is
  one nobody can go by. The custodians then refuse what was sealed
  after the word they know, and the standby restores the generation
  that word names: the state as all of them last knew the sentinel to
  speak of it. No check tells a word that was withheld from a word that
  was never said. The same is true of a standby that was started again
  after an earlier heartbeat was put back into its copy: the latest
  word it had read it does not keep across a restart, and it names what
  its copy holds.
- **A custodian that released nothing of the generation restored.** Its
  own share did not check, or it refused the generation and the others
  did not. It confirms no restore: a confirmation is of a release, and
  it has none of that key. It follows the others by their words
  (decision 11), and the chain has it back from the generation sealed
  after its own word: its share of the standby's first generation went
  to its escrow key of the policy, which it may have destroyed, and
  that one generation rests on the shares of the others. What it goes
  by is the standby's record and the custodians' words, each naming the
  restore its custodian confirmed: a standby whose chip and sentinel key
  are both the attacker's can show it a record of its own making, and
  still not one on another generation of the primary's chain than the
  one k custodians confirmed. Such a standby holds what was restored
  there in any case. As first built a word did not say which restore
  its custodian confirmed, and such a record was followed. The
  custodian's record says why it released nothing, and whose words it
  went by.
- **The reserve.** Losses one after another are survived for as long as
  the policy's reserve lasts; when it is used up the operator signs a
  policy with more.
- **Checks are computational, secrecy is not.** A share's check holds
  unless the logarithm of H to the base P is found; a party that could
  find it at the time of a re-dealing could deal shares that check and do
  not combine. The secrecy of the key against fewer than k custodians
  does not depend on any such problem.
- **The primary's word.** A compromised primary can seal what it likes
  and deal shares of a key that opens nothing; that was so before (ADR
  0012, ADR 0017) and the standby's check of the key's tag and its gate
  are what catch it. A record that names a set no re-dealing left comes
  to the same: each custodian holds it in its own place (decision 9), and
  either refuses it there or releases its share of whatever key the
  primary dealt.
- **What a silence is.** A custodian counts the questions it asked
  itself, and holds another lost on a run of them unanswered that spans
  more than `lost_seconds`; what it could not ask, and what it could not
  check because the maker of a chip did not answer, it does not count. So
  a custodian that is stopped and started more often than that holds
  nobody lost. While it carries out a failover, a custodian records
  nothing of what it hears: its log is the failover's until the restore
  is confirmed or the decision has run out its life, and a loss in that
  time is recorded, and acted on, after it. And whoever holds the signing key of a custodian that is
  gone, and can keep the maker of its chip from being reached, can keep
  it from being held lost for as long: its place stays unfilled, and no
  key is given by that. Custodians under two policies of the operator
  hear each other and decide nothing together until they are under one.
  A custodian whose measurement changes — its image, or the firmware
  under it — does not open the keys that were sealed at the measurement
  before (decision 4; ADR 0016), and the others do not hear it at a
  measurement their policy does not pin for it: it is a lost custodian,
  and is replaced as one.
- **What a later reader cannot check.** The report of a TEE is checked
  against its chip maker's certificates as they are at the moment of the
  check, and some of those live for hours. So a statement is taken by
  the machines of a policy when it is made, and what they record of it
  is their own, on their own logs: whoever reads the record long after
  verifies the signatures and the logs, and not the reports again. So
  does whoever holds a lineage to the policy — a custodian it is shown
  to, the standby a handshake carries it to, a sentinel that learns its
  set, a machine that came in and is started again —; so does the
  operator's next policy, which inherits what a re-dealing under the one
  before made (decision 8); and so does a custodian that holds the word
  beside a share, which says whose key the share went to — in a failover
  above all, which may come long after the sentinel took the word. So
  does a custodian at a failover with the record of a generation it took
  its share by: its keeper held the record's report to the chip as it
  read it, and its log names that record by its digest (`record_sha256`
  on `KEY_SHARE_HELD`, the record whole); a record it did not take, or
  took before its log named records so, is held to its report as the
  failover finds it, which is the limit (finding N10). Each
  statement, and each word, is held to the policy it was made under, to
  the machine the reader's policy names in its place, to that machine's
  signature, which covers the report of its TEE, and to what that report
  claims — the measurement it names, over that statement or word, is one
  the reader's policy pins for the machine; on Azure the vTPM's quote by
  the key the report names binds it —; the report is not checked against
  its chip maker again, and one no verifier here reads claims of has not
  been checked. What a report claims holds as far as its maker's
  signature does: a step of a lineage read so, or a re-dealing a next
  policy inherits, is made up by nobody who does not hold the signing
  key of every member of its new set, and a word by nobody who does not
  hold its custodian's. An
  SEV-SNP report is held to the certificate of its chip's key in that
  certificate's validity at the moment of the check, to the TCB the
  verifier accepts at that moment, and, where the certificate is not at
  hand, to an answer of AMD's service. For
  the same reason a reader of a dealing holds the offers it carries to
  the signatures of their members and not to their reports — the dealer
  checked each when it took the offer —, and nothing that one reader
  could find otherwise than another is held against a dealer.
- **What one process cannot check.** A process under fips140=only reads
  no key of the X25519 families, and a build does not know every suite a
  later one writes. What a process cannot check as another would, it
  holds against nobody: a dealing that carries an offer under a suite it
  does not have it refuses, and says nothing of the dealer; and a
  sub-share's envelope is under the suite a build writes for the family
  of its key and under no earlier one, so that whether it opens is the
  same wherever it is opened. Custodians that are to replace one another
  have to have each other's suites: a dealer seals to a key of the family
  the policy names for each member, and one that does not have that
  family deals nothing.
- **Dead or cut off.** A custodian that the others cannot reach is held
  lost though it lives; when it comes back it finds a set it is not in,
  and its share combines with nothing. A primary that k custodians cannot
  see is failed over though it lives (C35); k observers in different
  places narrow that, and do not end it. What the threshold above half
  gives then (decision 7) is that those k are not answered by another k
  that stay: fewer custodians than give a key back are left with the
  primary, and the chain that goes on is the standby's. One case is left
  to a person. If the decisions of those k run out before the standby
  has restored — it took longer than a decision lives — and the primary
  is then seen again, nobody confirms that restore: the custodians are
  back with the primary, and the standby holds a restore of an alarm
  that is over. At a later alarm the custodians whose shares gave that
  key refuse it (decision 5), and the others are fewer than the
  threshold: nobody takes that standby's chain on, and moving takes a
  new policy and a standby that has restored nothing. A decision's life
  longer than the standby's restore keeps it from coming to that.
- **What a quarantine keeps, and what it does not decide.** With no
  quarantine in the policy a custodian keeps what opens its shares of
  the newest `retain_generations` generations and nothing older: whoever
  can have the primary seal that many generations — by changing the
  state it watches, without its key — has the keys of every earlier one
  destroyed. An operator who wants what was sealed before an intrusion
  to stay recoverable for some time after it sets a quarantine of that
  time; the custodians then keep it for that long by their own clocks
  (decision 9). Which generation a failover chooses is still decided by
  the dates on the sentinel's records, as before (ADR 0012): a primary
  whose sentinel key is in an attacker's hands can date what it seals so
  that a failover chooses it. Custody does not change that. It adds that
  such a primary cannot make the custodians destroy what opens the
  earlier generations sooner than the quarantine, so the operator, with
  a new policy, still has them to choose.
- **What the standby's word is held to.** The report says that a machine
  at a measurement the policy pins for the standby made the answer, to
  this question and not an earlier one. Which machine it was, the
  certificate of the endpoint says, and nothing else here: a machine of
  the standby's image in other hands answers truly for its own disk.
  A party that holds a certificate the custodians accept for the
  standby's endpoint and can start that image on a genuine chip can so
  have the custodians destroy keys the standby still needs (the models
  of step 6, part six). It is the party that at a failover would be
  given the custodians' shares in the standby's place: a standby is
  named to a custodian by its endpoint and its measurement for both.
  Question 14 is about naming it by a key made on its chip.
- **Whole when it was read.** The standby reads a bundle once, when the
  file is as long as its seal record says, and holds that digest for as
  long as the file's size and time stay what they were. A bundle that rots on the standby's disk afterwards is found at
  the restore, by the bundle's own authentication, and not before.
  `retain_generations` of two or more keeps the generation before it
  openable; the operator who has it at one has no generation to fall
  back to.
- **A standby that is behind keeps keys alive.** For as long as the
  standby does not hold a later generation whole, or does not answer,
  the custodians destroy no key. That is the cost of never destroying
  what it could need, and it is paid in the exposure a destruction was
  to end: an operator watches how far behind the standby is.
- **A copy of the outbox that does not begin at generation 0 keeps keys
  alive.** A custodian whose copy has lost its oldest records keeps the
  keys of the generations before it until the standby holds whole a
  generation of the copy late enough, and, under a quarantine, keeps
  every key until the copy shows a generation older than the
  quarantine. A chain that begins after generation 0 for another reason
  — a sentinel started on a standby from its parent (ADR 0041) — is
  held to the same: a custodian cannot tell the two apart, and is not
  asked to.
- **A set is renewed once.** A re-dealing is named by its policy, the
  set whose shares are dealt anew, the set they are dealt to, and its
  rank in the reserve. A replacement never has the name of an earlier
  one: the set changes with each, and the reserve is gone through one
  way. A renewal, which leaves the set, has one name for a set: under a
  policy a set renews its shares once, and a replacement that was begun
  beside a renewal and overtaken by it is not begun again — the next
  machine of the reserve is taken. Renewing on a schedule needs a
  re-dealing to name the one it follows. That is not built, and nothing
  here starts a renewal: the policy has no word for when.
- **The key of a replaced share waits for the sentinel.** A custodian
  destroys what opens a share that a re-dealing replaced when its copy
  of the outbox shows everything the sentinel dealt to that key
  (decision 9). A sentinel that falls silent before its records show
  that it has left the key — no later generation at a later key, no
  heartbeat that names the custodian's later word — leaves the key with
  the custodian, and with it the share that the lost machine's share
  could still be put together with, until the sentinel speaks again. A
  copy that begins inside what the sentinel dealt to a key shows no
  beginning for it, and that key waits for the policy's count and the
  standby's word. After a failover it is so in the chain the standby
  continues; of the primary's chain, closed, what the sentinel dealt to
  any key is over (decision 11). What a re-dealing gives — that the lost
  machine's share opens nothing (decision 8) — is whole, for a
  generation, once every custodian that stays has destroyed that key;
  each says so on its log (`KEY_SHARE_DESTROYED` with `replaced`).
- **Destruction is of a file.** A custodian destroys a key by overwriting
  and removing the file that holds it, sealed to its chip: the record of
  the key's public half is written first, then the file is moved out of
  its name, and nothing of it is overwritten before that move — and the
  record with it — is on the disk. A machine stopped on the way finds the
  file whole under its name or under the one it was moved to, never half
  destroyed where a key is read, and finishes the destruction when it
  next starts; from its record on, the key opens nothing. A copy of the
  disk taken before — a snapshot, a backup — still holds that file, and
  it opens on the same chip at the same measurement. The directory of a
  custodian's keys is kept on storage that is neither snapshotted nor
  backed up; the requirement is all copies and all traces (NIST SP
  800-57 Part 1 §8.3.4), and that part of it is the operator's.
- **What a word is held to.** The signature says which custodian; the
  report says that the word was made on a machine at a measurement the
  policy pins for it. Each holds when the other is broken — a stolen
  signing key, or the chips' key leaked — and neither when both are (the
  models of step 6). What a measurement covers is the provider's to say
  (C53, C54), as for the primary's (ADR 0017).
- **Common causes.** Custodians of one chip family share that family's
  flaws. The policy can name custodians on AMD SEV-SNP and on Intel TDX
  (ADR 0022); it does not require it.

## Alternatives considered

- **One authority and its recovery ceremony (ADR 0016).** One machine
  holds what opens every generation, and its loss waits for a person.
- **Three authorities, each with the whole key, and a destination that
  wants two signatures.** Any one of them, compromised, has the key; the
  two signatures guard the destination and not the key.
- **One long-lived key that the custodians hold in shares and decrypt
  with together.** There is no threshold decapsulation for ML-KEM in the
  toolchain, so the `cnsa` and post-quantum suites would be out; one
  secret would stand behind every generation ever sealed; and NIST has
  approved no threshold scheme (NIST IR 8214C).
- **Shamir's scheme over GF(2⁸), as KMIP 2.1 lists it, without
  commitments.** Simple, and enough for release. But a share cannot be
  checked before it is used, and in a re-dealing "a compromised old
  shareholder … can undetectably distribute 'subshares' of some random
  value" (Wong, Wang and Wing 2002): the key would be destroyed in
  silence by one faulty machine.
- **Feldman's commitments (RFC 9591, Appendix C).** They publish K·P. For
  a key known to lie below 2²⁵⁶ that is a target for a search of about
  2¹²⁸ group operations (the kangaroo method on an interval of that
  width; our estimate, question 3 below), half the strength of the key,
  and a sufficiently large quantum computer reads K from it. Pedersen's
  reveal nothing.
- **Recover the lost custodian's share for its replacement and leave the
  others as they are (Herzberg et al. 1995, §4).** The lost machine's
  share stays valid, and each replacement adds one more valid share to
  those that exist; a machine that held one share would be followed by
  one that holds another of the same sharing.
- **Assemble the key in one place and split it again.** Then "an
  adversary that compromises the recovery server immediately gains the
  ability to see all secrets" (Wong, Wang and Wing 2002, the archive
  paper, §1).
- **Re-key only: let the next generation go to the new set and re-deal
  nothing.** That is decision 9 and it is kept; alone it leaves the
  newest generation at k of k until the next sealing, and it needs a
  server that holds the model to be alive.

## Consequences

- A policy with `custody` is refused by a release authority and a
  destination of an earlier release; a policy without it works as it
  did. A sentinel under such a policy writes seal record v2 and
  `key-shares/v1`; an earlier reader refuses both.
- A chain may pass from one authority's escrow to custodians, and back:
  each seal record says where its own key went. A release authority that
  is one authority sets a generation held in shares aside and says why,
  as it does a generation escrowed to another authority, and so may fall
  back to the newest generation whose key it holds, within the bound its
  policy sets on the age of the state. An operator who moves a chain to
  custodians retires that authority's policy.
- A share is two values of forty-eight bytes, a hundred bytes with its
  index, and a commitment forty-nine; a generation under 2 of 3 costs
  three envelopes and two commitments. A release needs k handshakes
  instead of one. The time of a failover is measured on hardware with the
  rest.
- A custodian keeps shares of `retain_generations` generations. Today the
  one escrow key opens every generation ever sealed to it; under custody
  an older generation's bundle can no longer be opened once its shares
  are destroyed. An operator who needs older generations to open raises
  the number, and every re-dealing then covers that many keys.
- The standby gains a duty and a question to answer: it reads every
  bundle once, to hold it to its seal record's digest before it says
  that it holds the generation whole, and it answers the custodians of
  its policy under its chip's report (`POST /v1/crosscloud/holding`). A
  custodian gains a way to the standby between failovers; it had one at
  a failover. `KEY_SHARE_DESTROYED` names the standby's word a
  destruction rests on: the generation, the time of the answer, the
  measurement it was attested at and the digest of the report. The
  answer's time is the standby's clock once it had read what it holds;
  the destruction's, the custodian's once it had the answer.
- A custodian destroys its escrow key of the policy with the others,
  once the sentinel deals to the keys of its words and the standby has
  said what it holds. The policy still
  names the custodian by that key's public half, which the record left
  in its place keeps. Whatever else that host opened with the key — an
  escrow envelope beside a bundle, for a gate job or a release by hand —
  it opens no longer, and says that the key is destroyed.
- A custodian whose host restarts on another chip cannot unseal its keys
  and is replaced. Where cloud instances land on another host as a matter
  of course, replacements are routine, and the reserve is sized for it.
- The primary gains a path to the custodians that it did not need to the
  one authority: it learns the set in force and their word that they hold
  each generation's shares. It holds the operator's policy, and what
  verifies the report of each custodian's chip. A sentinel under such a
  policy writes heartbeat v2; an earlier reader refuses it.
- The audit schema gains kinds and moves on: `KEY_SHARE_HELD`,
  `CUSTODIAN_LOST`, `CUSTODIAN_HEARD`, `CUSTODY_SET_CHANGED`,
  `KEY_SHARES_REDEALT`,
  `KEY_SHARE_DESTROYED`, `CUSTODY_FAULT`, `FAILOVER_NOT_COMPLETED`,
  `POLICY_IN_FORCE`; a share's release is a `KEY_RELEASE_AUTHORIZED` with
  the share's purpose. A host records its start under a policy
  (`POLICY_IN_FORCE`) the first time, and refuses one of a lower serial
  than any record of its own shows it ran under — a start, a decision of
  either kind, a decision closed, a share held, a key destroyed, a fault
  found, a chain taken: an older signed policy file put back on a host
  does not take the place of the newer, quiet as the host may have been
  under it.
- Field arithmetic on secret values has to run in constant time, which
  `math/big` does not. `internal/genome/keyshare` has its own, and it is
  small: every product in the scheme has one public factor — an index, a
  power of an index, an interpolation weight — so a secret value meets
  only modular addition, on six fixed words with no branch on a value,
  and a product is a chain of such additions shaped by the public factor
  alone. The points of P-384 are the standard library's. No dependency is
  added.

## Implementation

One step, one commit; the record on hardware in a pull request of its
own. The release by two custodians is built and run on hardware before
the replacement is: everything in it rests on a standard, and the plan's
acceptance — an authority and the primary destroyed at once, the key
released by two signatures, the restore EXACT — needs nothing else.

| Step | What | Proven by |
|---|---|---|
| 1 | This record | review |
| 2 | ProVerif: the release by k custodians — the key secret with one custodian in the attacker's hands; no opening without k decisions; the assumption row with k compromised | `make formal-check`: eight models, eighty verdicts (`formal/README.md`, part four) |
| 3 | The package of shares, `internal/genome/keyshare`: Shamir over the scalars of P-384, Pedersen's commitments, H from RFC 9380, constant time | RFC 9591's vectors on P-256 for the field arithmetic, RFC 9380's for H; every k of n give the key and k − 1 leave every key equally likely, exhaustively on small fields for 2 of 3 and 3 of 5; a second reader in Python (`tools/keyshare/reader.py`) on recorded sharings, in the `differential` workflow |
| 4 | The sentinel and `acpctl genome seal` deal shares (`--custodian-key`, `--threshold`); `key-shares/v1`; seal record v2 | package tests: every pair of three custodians opens what was sealed and one does not; the shares in the outbox held to the signed record; the chip's report over the commitments; what a sentinel wrote before this record read and written again to the byte (`testdata/sentinel-v1-documents.json`); one authority releasing no key held in shares |
| 5 | Policy v3: the threshold, the custodians, the reserve, and what a set is held to; `acpctl failover issue` takes each machine from the file `sagvd identity` printed on it | package tests: the section under the operator's signature; each refusal by name, when the policy is signed and when it is read; the recorded v1 and v2 policies read to the digests their failovers were recorded under; `sagvd failover` refusing such a policy before it unseals a key |
| 6 | A custodian holds its share and says so in a word its chip quotes, naming the key of its next share; the sentinel deals to that key, and its heartbeat names what each custodian holds; a custodian destroys the keys the policy no longer has it keep, on the standby's word that it holds a later generation whole and never under the operator's stop; a custodian releases its share | ProVerif, the word of a custodian: eight models, forty verdicts, and three of a word under the operator's next policy, twelve verdicts (`formal/README.md`, part five); the word of the standby: six models, twenty-five verdicts (part six); package tests |
| 7 | The standby checks, combines, and names the releases; receipt v2; it holds a generation whole only with the bundle's digest, and says under its chip's report what it holds | package tests |
| 8 | On the release binaries: the plan's acceptance and the refusals — one custodian alone, two shares from one custodian, a spoiled share named; and of step 6: a key for each share and the old keys destroyed, a standby that is behind losing nothing, and a standby that catches up letting the keys go | `test/integration` |
| 9 | The kit `scripts/hardware-test/authority-quorum`, part one, on real chips: the acceptance; one custodian alone; a standby that is behind and a custodian whose copy of the outbox lost its oldest record | the kit's checks, first on its dry run |
| 9a | The standby goes on by itself under custodians (decision 11; ADR 0041): its own sentinel, under the key the policy names for it, deals each new key to the custodians in shares; each custodian records, on its own log, the generation that continues the chain, and holds its shares of the standby's generations; after a failover no key is destroyed on the policy's count until a new policy names a standby, the key of a replaced share goes as it does before a failover, and the primary's chain is kept closed beside the standby's | ProVerif, the continued chain: eleven models, fifty-five verdicts (`formal/README.md`, part seven), written before the code; package tests; `test/integration`; the kit's acceptance |
| 9b | The life of a custodian's decision, and of a share at the standby (decisions 5 and 6): the policy says how long a decision is open; a custodian that is started again goes on with the decision on its own log; one that runs out is closed on the record, and the custodian watches again; a token of shares says how long its decision stays open, and the standby keeps the share no longer; a receipt is confirmed by the release the share came by, when that release is of the same alarm | ProVerif, the life of a decision: three models, nine verdicts (`formal/README.md`, part four), written before the code; package tests; `test/integration`; the kit's `alone`, with its second act |
| 9c | The standby steps back (decision 6): a custodian's refusal under its signing key, bound to its handshake; on the refusals of n − k + 1 custodians the standby names the generation before; its receipt names what it stepped back from | ProVerif, the step back: four models, thirty-two verdicts (`formal/README.md`, part four), written before the code; package tests; `test/integration`; the kit's `quarantine` |
| 9d | The sentinel's last word, as the standby names it (decision 6): the standby's answer to a handshake names, under its chip's quote, the words of the sentinel's that its copy holds; a custodian takes the word named and no other, and a word it could not read is no finding | ProVerif, the last word: six models, thirty-six verdicts (`formal/README.md`, part four), written before the code; package tests; `test/integration`; the kit's `word` |
| 9e | A custodian that released nothing of the generation restored follows the others (decision 11): by the record that continues the chain and, beside its shares, the words of k custodians of the policy addressed to the standby's sentinel; it records the chain once, with whose words it went by, and decides nothing more under that policy | ProVerif, the custodian that follows: nine models, seventy-two verdicts (`formal/README.md`, part seven, continued), written before the code; package tests; `test/integration`; the kit's `follows` |
| 9g | A custodian started again goes on from the sentinel's last word that it counted (decision 5; ADR 0012; closes the limit "The watch's memory" of ADR 0043): each heartbeat it counts is kept beside its audit log, as the sentinel signed it; started again, it holds the one kept to the policy as it holds any, counts the silence and the grace of a `stopped` from its start, and takes nothing older for the sentinel's word — of the primary's sentinel and, after a failover, of the standby's | package tests, each rule with a break that a test catches; `test/integration`; the kit's `rearmed`, in which the two custodians are killed and started again, and `word`. No model: the watch and its clock are outside the symbolic model (`formal/README.md`, part three) |
| 10 | ProVerif: the replacement — an attacker's machine does not become a custodian; one custodian does not change the set; an old share with a new one opens nothing; the key is the same; a failover in the middle of a replacement assembles the key of the generation; a custodian destroys its old share only when every member holds its share of one new sharing; and whoever is named in a dispute is the one that is wrong | `make formal-check`: twenty-eight models, 178 verdicts (`formal/README.md`, part eight), written before the code |
| 11 | The replacement: what the custodians hear of each other, the loss, the offers, the re-dealing, the acceptances and the certificate, the accusation | the arithmetic (`internal/genome/keyshare`): every k of a new set give the key, whichever holder is lost, for 2 of 3, 3 of 4 and 3 of 5; what an adversary of this record holds of a re-dealing leaves every key equally likely, exhaustively on small fields; recorded re-dealings that the second reader deals again (`tools/keyshare/reader.py`, in the `differential` workflow). The rules for more than one re-dealing of a set (`internal/vault/redeal`): every order of acts in eight deployments — of one generation, of two dealt apart, of a set that holds no share yet — keeps k shares of one sharing of every generation with the custodians that work, has no two dealers of a re-dealing stand in two and no generation in force but where the re-dealing stands, and leaves a re-dealing able to stand whole; thirty-seven rules of the code have each a break that the walk or a test catches. How the custodians hear each other and decide that one is lost (`internal/vault/redeal/hearing`): package tests over sets of three and of four, with the network, the clock and the audit log in the test's hands; sixty-four rules of the code have each a break that a test catches. The rest: package tests; every crash point for three custodians; ten losses in a row |
| 12 | On the release binaries: a replacement, a second loss after it, the refusals | `test/integration` |
| 13 | The kit, part two: a custodian and the primary destroyed, the restore, the set made whole without a person, a second custodian destroyed, a release by the two that remain; first in one cloud, then in places without common administration | the kit's checks |

## Questions for the review

1. The field and the curve: the scalars of P-384, so that a 256-bit key is
   a field element as it is; the alternative is P-256 with the key derived
   from the shared scalar.
2. H from `P384_XMD:SHA-384_SSWU_RO_` on a fixed label, and the wording
   of the label.
3. The estimate under "Feldman's commitments": about 2¹²⁸ group
   operations for a key below 2²⁵⁶ on a curve of 384 bits.
4. The rule of decision 6 for custodians whose copies of the outbox
   differ: the standby names the key, each custodian holds it to its own
   checks.
5. The order of decision 8 — offer, deal, check, accept, certificate, in
   force, destroy — and what a custodian that has accepted does before it
   sees the certificate: it gives the standby both its shares, each named
   by its sharing, and destroys nothing (the models of part eight). And
   the rule for more than one re-dealing of a set, which the models do
   not show because the tool does not count: an acceptance binds
   nobody; a re-dealing stands for a custodian on the acceptances of its
   openings, and for one that has opened a later re-dealing only behind
   another dealer of the later one; a generation is put in force only in
   the re-dealing that stands. `internal/vault/redeal` holds it, and
   walks every order of acts for eight deployments — two machines of the
   reserve and three, a renewal under way when a custodian is lost or
   comes back, two replacements that name different custodians lost,
   three of four; of one generation, of two dealt apart, and of a set
   that holds no share yet — with every key held at every state, the
   set in one piece, and a re-dealing able to stand whole from every
   state. It is of the set, and not of each sharing by itself, because
   custodians deal their generations in several messages: held to each
   generation apart, the rule would let two generations come to stand in
   two re-dealings.
6. `retain_generations`, two as its default, and the rule that nothing a
   failover could still choose under the policy's quarantine is destroyed.
7. The sentence about the FIPS build under "What this rests on".
8. The arithmetic of step 3: addition only on secret values, written in
   the package, and the group law of P-384 from `crypto/elliptic`, whose
   methods the library marks deprecated for those who want ECDH and which
   is the only exported point arithmetic of P-384 in the toolchain.
9. The shape of receipt v2.
10. Decision 6 as built: the standby takes the commitments from the
    custodians' tokens, and holds the sentinel's records only to say
    which generation it holds whole. Holding each share to the seal
    record itself, under the policy's sentinel key and chip, would
    hold what is restored to the primary's word even with k custodians in
    an attacker's hands — a case outside this record's assumptions, where
    the key is disclosed already; it needs a verifier for the primary's
    chip on the standby.
11. The word of decision 4: what it is held to — the signature, the
    chip's report, the policy's digest, the suite — the key of its own
    for each share, and when a key is destroyed, the escrow key of the
    policy among them (decision 9).
12. The bound on sealing anew after a fault: once for a fault, and not
    again for that custodian until it has held a generation.
13. The third condition of a destruction (decision 9): the custodian's
    own clock and its own log, against a primary that seals many
    generations at once and dates them as it likes. And what it leaves
    as it was: a failover still chooses its generation by the dates on
    the sentinel's records (ADR 0012), on every custodian alike. Holding
    the quarantine to each custodian's own first sight of a generation
    would take that from a primary whose sentinel key is taken, and
    custodians whose first sights fall on either side of the bound would
    then choose different generations; it is not done here.
14. The fourth condition of a destruction: the standby's word of what it
    holds whole, the bound kept for it — the generation it names and
    `retain_generations` − 1 before it — and that a standby that is
    silent destroys nothing. And the limit it has: the report names the
    program and the endpoint's certificate the machine. Naming the
    standby in the policy by a key made and sealed on its chip, as ADR
    0041 names a standby's sentinel, would bind the word, and a release,
    to the machine; it changes the policy, and is not done here.
15. A custodian destroys nothing while the operator's stop stands
    (decision 10).
16. A custodian's copy of the outbox is not its memory. What a key may
    open when the copy does not say (decision 9): the custodian's own log of the shares it holds;
    for a key with no record, the last generation before the copy
    begins; no key without the standby's word; and every key kept while
    the copy shows no generation older than the quarantine. It was found
    by reading the code as first built: a copy whose oldest records were
    taken out had the custodian destroy, without the standby's word, the
    keys those records had dealt to. And at a failover (decision 6) such
    a custodian takes from the standby the records before its first, and
    replaces a file that does not verify: without that it kept the key
    and refused the share.
17. The life of a decision (decisions 5 and 6): fifteen minutes unless
    the policy says otherwise; each party counts by its own clock from
    an event of its own, and neither reads the other's; a receipt that
    names an earlier release of the same custodian counts when both
    decisions are about one alarm, by the sentinel's own clock.
18. The threshold above half (decision 7): 2k > n, so that no two sets
    of custodians that can each give a key decide apart.
19. The step back (decision 6): n − k + 1 refusals standing at once; a
    refusal bound to its handshake and counted for the life of its
    decision; the key of the generation stepped back to assembled only
    while the step back stands; eight generations at most. And what a
    refusal may rest on: what the custodian found on records under the
    sentinel's key, the chips the policy pins, the policy and its own
    keys — and never what it could not check, since a chip maker that
    does not answer does not answer any custodian.
20. The sentinel's last word, as the standby names it (decision 6):
    what the quote of a handshake now commits to — the key, and the
    words of the sentinel's by file and digest; that a word named and
    not had is no finding, while a word that does not pass the
    custodian's own checks does not count; that the standby names the
    latest heartbeat it has read, and keeps that only while it runs; and
    the bound that is left, a word kept from the standby as well (under
    "What it assumes, and its limits").
21. A custodian that released nothing of the generation restored
    follows the others (decision 11): what it holds the record and the
    words to; that a word counts only under the policy in force and to
    the standby's sentinel; that it follows also while it still sees the
    primary; and that a word to that sentinel names the restore its
    custodian confirmed (`restored`), which the record's parent is held
    to — as first built it did not, and a standby that is the attacker's
    altogether named the parent.
22. How a custodian comes to hold another lost (decision 8, *Lost*): the
    silence counted over its own questions, begun again after a pause of
    its own and at an answer it could not check because a chip's maker
    did not answer; a holding that is ended on the log and does not
    outlive its run; the decision taken on statements to numbers made
    for it; and that custodians under two policies of the operator hear
    each other while they decide nothing together.
23. That a dealing carries the offers it is dealt by, each made in that
    re-dealing, and that its reader holds them to the signatures of
    their members and not to the reports of their TEEs again (decision
    8, *Who comes in* and *Re-dealing*; the limit "What a later reader
    cannot check"): what shows a dealer wrong is then only what every
    reader of the dealing finds alike, whenever it reads it.
24. The judgment of a dispute (decision 8, *A sub-share that does not
    check*): the dealer is named on an envelope that does not open, or a
    sub-share that does not check, under the key of the accuser's offer
    for that generation in the dealing; the accuser when its sub-share of
    that generation opens and checks, or the dealing deals no such
    generation; nobody on another key, or on a sharing whoever judges
    does not hold.
    And that the key decides nothing by being given: under ML-KEM the
    second half of a private key's seed is not in its public half, so a
    member can give up another key that names the same public half — it
    opens what the offered key opens, the half that differs being read
    only when what was encapsulated is not well formed.
25. That a member holds a key for each envelope of a dealer in a
    re-dealing — its opening, which seals nothing, and each generation it
    deals, asked for by the generation's key ID —, one for each, the
    opening and `statement.MaxGenerations` generations at the most, and
    none again for an envelope whose key it destroyed (decision 8, *Who
    comes in*; finding A1-5): so that an accusation, which gives a key
    up, opens one envelope — the accuser's sub-share of one generation —,
    and the keys of a generation go with its share. As first built a
    member held one key for a dealer through a re-dealing, and an
    accusation opened every envelope that dealer sealed to it. And that
    an acceptance is of one dealing of each dealer and the generations
    they all deal (*When the new shares stand*), so that a re-dealing of
    many generations — a dealer deals each as soon as the offers of its
    keys are there — has a certificate for each such set of dealings.
26. That a re-dealing is of the set first (decision 8, *More than one
    re-dealing of a set*): every dealer opens it with a message that
    deals no generation, it stands for a member on the acceptances of
    those openings, and the rules for more than one re-dealing are kept
    there and not for each sharing by itself — so that the generations
    of a set, dealt in several messages, come to stand in one re-dealing
    or in none. The evidence is the walk over every order of acts
    (`internal/vault/redeal`); no symbolic model has it.
27. What a re-dealing deals anew (decision 8, *What a re-dealing deals
    anew*): that a share a machine has joined and checked is dealt anew
    whether its sharing is in force for the machine or not — in force
    deciding only when the shares it replaces are destroyed —, so that a
    sharing whose certificate never came to be, a member having been
    lost with its word, is dealt anew by the two that hold checked
    shares of it. That the sharing is chosen by the openings alone: each
    dealer names every sharing it holds a share of, with the
    commitments, and the newest that all of them name is dealt, the
    order being that of the dealer in the lowest place. That a member
    takes a dealing by the opening of its own dealer, holds the first
    commitment of the sharing to the first of the sentinel's record, and
    is shown no certificate of the sharing dealt anew. And that dealers
    which deal one generation from two sharings, each named in its own
    opening, are neither of them recorded wrong. The evidence is the
    tests of the acts and of the machines: every moment of a second
    replacement at which the certificate of the first may reach each of
    the two that remain — before it opens, once opened, once dealt, once
    accepted, once in force, never; thirty-six orders —, and ten
    custodians lost one after another, each as soon as every member
    holds its share, with the replacement before still going on between
    the two that remain. No symbolic model has it, and no walk over
    every order of every statement. And that a re-dealing deals nothing
    of a generation the sentinel dealt to the set it deals to, the same
    for every member whatever reached it first: the evidence is the tests
    of the acts — the dealer's, which deals the rest and asks no key for
    it, and the member's, which finds such a dealing's dealer wrong with
    the opening here and not — and of the machines: two generations the
    sentinel deals to the set a replacement left, each taken first by
    another machine while the rounds go on, and nothing re-dealt,
    destroyed or held against anyone.
28. The removal of a custodian by the operator's signature (decision 8,
    *Removed by the operator*): that the carrier is the operator's stop
    list, of a second version only when it removes a custodian; that a
    removal names the policy by its serial and digest, a place and the
    machine's signing key ID, and is taken only of a custodian's own
    policy and of the machine its set has in that place; that a holding
    on it is not ended by an answer, outlives a restart, and ends when a
    newer list no longer has the removal or a re-dealing replaced the
    machine; that a list older than the one a custodian went by, or
    another of that serial, changes nothing; and that a custodian the
    operator removed counts in no decision about another. The evidence
    is the models (`formal/README.md`, part eight, the `remove-`
    family: a custodian deals only on the operator's removal of that
    machine under that policy, with two of the three custodians the
    attacker's), the package tests of the list and of the hearing, each
    rule with a break that a test catches, and the hosts replacing a
    custodian the operator removed while it answers.
29. What an accusation shows (decision 8, *A sub-share that does not
    check*; the limit "What an accusation shows"): the accuser's
    sub-share of one generation, a point of the dealer's share of it.
    Where the envelope was right and the accusation came of a fault, a
    member that holds its own point of that dealing holds, at a
    threshold of two, the dealer's share, and as a custodian that stays
    its own beside it. Whether that stays as it is, the damage one
    generation and the path one custodian compromised with one machine
    at fault; or the accusation is judged inside the members' TEEs, the
    key given up sealed to them alone; or the accuser proves that its
    sub-share does not check without showing it — of which ML-KEM's
    decapsulation gives no ready form.

## References

Standards. NIST SP 800-57 Part 1 Rev. 5 (glossary; §6.2; §8.1.5.2;
§8.2.2–§8.2.3; §8.3; Appendix B); NIST SP 800-152 (§6.4.15, §6.4.17,
§6.5–§6.8, §8.2.4, §10); NIST SP 800-130 (the same sections); NIST SP
800-53 Rev. 5 (AU-3, AU-8, CP-10); NIST SP 800-133 Rev. 2 (§6.3, §6.5); FIPS
140-3 and its Implementation Guidance (3.4.A, 9.5.A); PCI PIN Security
Requirements and Testing Procedures v3.1 (Requirements 6, 8, 9, 10, 12,
13, 21, 22, 24–28), by number only: the document is licensed; OASIS
KMIP 2.1 (§2.8, §13.1); RFC 9180; RFC 9380; RFC 9591 (Appendices C and
D). ISO/IEC 19592-2:2017 specifies Shamir's scheme; it is named here
and was not read.

NIST reports, not standards. NIST IR 8214 (March 2019) §2.2, §2.3, §3.1.3,
§6.2; NIST IR 8214A (July 2020) §5.3.1; NIST IR 8214C (January 2026)
§9.2.4.3, §11.7.

Published work. A. Shamir, "How to Share a Secret", Communications of the
ACM 22(11), 1979. P. Feldman, "A Practical Scheme for Non-interactive
Verifiable Secret Sharing", FOCS 1987. T. P. Pedersen, "Non-Interactive
and Information-Theoretic Secure Verifiable Secret Sharing", CRYPTO '91.
A. Herzberg, S. Jarecki, H. Krawczyk, M. Yung, "Proactive Secret Sharing
Or: How to Cope With Perpetual Leakage", CRYPTO '95. Y. Desmedt, S.
Jajodia, "Redistributing secret shares to new access structures and its
applications", 1997. T. M. Wong, C. Wang, J. M. Wing, "Verifiable Secret
Redistribution for Threshold Sharing Schemes", CMU-CS-02-114, 2002, and
"Verifiable Secret Redistribution for Archive Systems", IEEE SISW 2002.

Each is held byte for byte in the project library with its hash, and what
each is cited for is there with the line it is on.
