# ADR 0043 — The sentinel's arming is on the record: what its tripwires were armed with is written once, a start holds them to it, and the operator's policy names it

- **Status:** Accepted (2026-11-28) — implemented: the arming record, the start that holds the tripwires to it, `acpctl sentinel arm` and `rearm`, the heartbeat and the compromise report that name the arming, the policy that pins it, and the watch, the custodian's keeper and the custodian's failover that count nothing said on another; and the start that is held to the sentinel's last word (decision 6). On real hardware with ADR 0042's record (`scripts/hardware-test/authority-quorum/`, `VERIFIABLE-CLAIMS.md` C63): every mode's policy names the arming its primary made; in `rearmed` (three clouds, 99 checks) the tripwire was armed again with the sentinel's key under no policy, what the sentinel sealed from then on was refused by the two custodians, which counted none of its words, and the standby stepped back and restored the generation before
- **Date:** 2026-11-19
- **Deciders:** Serhii Nikolaichuk, Rodion Sorokin
- **Extends:** ADR 0012 (the sentinel and the failover policy), ADR 0017 (the chip's word over every record; nothing past the sentinel's last word), ADR 0041 (a standby goes on by itself), ADR 0042 (the authority is a set of custodians)
- **Amends:** the sentinel's outbox (`arming.json`, `vault-genome/sentinel-arming/v1`); the heartbeat (`vault-genome/heartbeat/v3`: the arming it stands on); the compromise report (`vault-genome/compromise/v2`: the same); the failover policy (`vault-genome/failover-policy/v4`: `sentinel_arming`); `acpctl sentinel` (`arm`, `rearm`; what a `watch` does at its start); `acpctl failover issue` (`--sentinel-arming`) and `verify`; `sagvd failover`'s watch, as the one authority and as a custodian

## Context

The primary's sentinel watches tripwires: files and directories nothing
legitimate changes, and commands that exit 0 while the machine is sound
(ADR 0012). A path wire fires when the path is no longer what it was when
the wire was armed.

As first built, the wires were armed at every start: the sentinel took
what it found for the baseline. So a sentinel that was down — a crash, a
reboot, a hand that stopped it — came back blind to whatever was changed
meanwhile. The canary that was read and rewritten, the binary that was
replaced, the key file that was touched: each became the new baseline,
no wire fired, and the heartbeat went on. What counts as intact was
decided by the machine under watch, silently, at each start. ADR 0012's
doctrine is the opposite: the operator decides, in advance and in
writing, and the machine under attack decides nothing.

It was found by reading `sentinel.New` and `PathWire.Arm`, and shown by a
test before anything was changed: the sentinel is stopped, a canary and
the model are changed, the sentinel is started; no report, and the
changed model is sealed as the next generation.

The operator's guide could say "do not restart the sentinel
automatically; look at what changed first". That is a caution in a
document, and it needs a person at every restart. A primary that is to
live without one has to restart its sentinel by itself, and safely.

## Decision

1. **The arming is written once.** When a sentinel is first armed in an
   outbox it arms every wire on what it finds and writes the arming
   record, `arming.json`: who armed (the sentinel's key ID), when, and
   every wire — a path by its absolute name and the digest it had, a
   probe by its command, word by word. The record is under the sentinel's
   signature and, when the sentinel attests, its chip's report. With a
   chip, a sentinel is armed under the chip's report or not at all.

   The digest of a path is of what the path is: its type; its mode —
   the permission bits with the setuid, setgid and sticky bits —; the
   user and the group it belongs to; of a file its size and its content,
   of a symlink its target, and of a directory every entry beneath it. A
   binary made setuid, or a credential given to another user, is no
   longer what was armed, with every byte as it was. As first built the
   digest took the nine permission bits alone.

   On Linux, where a sentinel runs, a file and a directory are hashed
   with two kinds of extended attribute as well: a file's capabilities
   (`security.capability`) and its access-control lists
   (`system.posix_acl_access`, `system.posix_acl_default`). They say the
   same two things by other means — a capability on a binary is a setuid
   bit under another name, and an access-control list gives a path to a
   user its mode does not name. No attribute is read through a symlink,
   and a path whose attributes cannot be read is one a wire is not armed
   on. Other attributes — a security label, a digest the system keeps
   for itself, an application's own — are not in the digest: a probe
   watches those where they matter.

   The arming is named by its digest: the SHA-256 of the record's
   canonical form without signature and without the report. The moment
   is part of it: an arming made again is another arming, whatever the
   wires were.

2. **A start holds the wires to the record.** A sentinel started in an
   outbox that holds its arming record takes every baseline from the
   record and none from what is there now. What was changed while it was
   down fires at its first tick, the way it would have fired had the
   sentinel been running: a compromise report that names the wire, no
   seal after it, and the failover the policy has for a report. A probe
   that passed when the sentinel was armed and does not pass now is a
   trip at the first tick too, not a start that fails.

3. **A start changes nothing of the arming.** The sentinel does not start

   - in an outbox it has run in — it holds a seal record, a heartbeat or
     a compromise report — whose arming record is gone, or does not
     verify under its key;
   - with a wire the record does not name, or without one it names. The
     order they are given in does not matter; which they are does.

   A sentinel that does not start is silent, and silence is a trigger.
   That is the intended end: where the baseline cannot be known, the
   state goes to the standby as it was last sealed.

4. **The arming is changed by the operator, with one command and one
   signature.** `acpctl sentinel rearm` arms the wires given to it on what
   they are now and replaces the record; the one replaced is kept beside
   it (`arming-<digest>.json`), and the new one names it. It is refused
   unless the sentinel is stopped — the newest heartbeat says `stopped`,
   or there is none — and in an outbox a compromise report closed.
   `acpctl sentinel watch` has no flag that does this: a service cannot
   be left configured to do it.

   `rearm` is also how an outbox the sentinel has run in, and that holds
   no arming record, comes to hold one: the record is gone and the
   operator has looked at what changed, or the outbox is of a release
   that kept none. The new arming then names none before it. A file that
   stands where the record should and does not verify is kept beside the
   new one (`arming-unverified-<sha256>.json`). A sentinel that died
   without a word — its last heartbeat says `watching` — is not armed
   again in its outbox: the authority fails over on its silence, and
   what runs on that machine next starts an outbox of its own.

   `acpctl sentinel arm` is the first arming without the watch, so that
   the policy can name the arming before the sentinel runs under it. A
   watch started in an outbox that was never armed arms it the same way.

5. **Every word names the arming, and the policy pins it.** The heartbeat
   (v3) and the compromise report (v2) carry the digest of the arming the
   sentinel stands on. A policy may name it (`sentinel_arming`, v4), as
   it names the primary's measurement (ADR 0017): then a heartbeat or a
   compromise report counts only on that arming. One on another arming,
   or on none, is noted once and moves nothing — not the alive clock, not
   the sentinel's last word. This holds wherever a word of the sentinel
   is counted: the authority's watch; a custodian's keeper, which takes
   shares by the heartbeat; and a custodian's failover, which may take a
   later word from the standby's copy of the outbox (ADR 0042, decision
   6).

   So tripwires armed anew without a new policy — by a start in an
   outbox that was emptied, or by `rearm` in the hands of whoever holds
   the sentinel's key — make the sentinel, to every authority, one that
   has gone silent after its last word on the arming the operator signed
   for. What it seals afterwards comes after that word, and ADR 0017's
   rule sets it aside; under custodians the standby steps back from it
   (ADR 0042, decision 6).

   The arming the policy names is the primary sentinel's. The standby's
   own sentinel (ADR 0041) is armed on the standby after the restore;
   decisions 1 to 4 hold for it, and the policy names no arming for it.

6. **A start is held to the sentinel's last word.** A sentinel that is
   started again takes nothing that is gone from its outbox, and no
   older file put in the place of a later one, for the state. It holds
   what it finds to what it said there last under its own signature —
   its newest heartbeat, and the record of its newest generation — and
   does not start

   - where that heartbeat says that a tripwire fired, with the compromise
     report or without it: the outbox is closed;
   - where the generation that heartbeat names is not in the outbox as
     the record it names. With its newest records gone the sentinel
     would seal the next state under a number it has used: a second
     record of one generation under its signature. A chain that is ahead
     of the heartbeat — the sentinel stopped between a seal and the
     heartbeat that names it — is no loss, and it goes on from it;
   - where the lineage in the outbox does not show the re-dealing the
     heartbeat names, or the one its newest record names, under the
     policy it runs under: with none there, or an earlier one in its
     place, it would deal to a set of custodians it has left, the
     machine that was replaced among them (ADR 0042, decision 9);
   - where the arming record is neither the one the heartbeat names nor
     one that names it as the arming it replaces, and is older than that
     heartbeat: an arming the operator replaced, put back;
   - where the outbox holds generations of the sentinel and no heartbeat
     of its own, or a heartbeat that is another's. Its last word is gone
     there, and nobody counts a heartbeat whose number starts over. So
     that this says what it says, nothing is sealed before the
     sentinel's first heartbeat is in its outbox: an outbox that holds a
     generation holds a heartbeat.

   A sentinel that runs holds itself to the same. Before it writes
   anything of the next generation it looks at the name that
   generation's record goes under. Its own record of that generation,
   after the one it goes on from, with the genome whole, is a seal whose
   record stood though writing it said an error — the record renamed
   into place, the directory not synced —: it is the generation sealed,
   and nothing of it is written again, for what it names is what the
   custodians may have copied. Anything else there is no record of its
   chain, and the sentinel stops: it writes nothing over it, nothing of
   the generation and no more heartbeats. And one sentinel runs in an
   outbox at a time: a run takes its outbox by a lock the system keeps
   and lets go when the process ends, however it ends; a second is
   refused after waiting ten seconds for the first.

   As first built a start took what it found: a closed outbox whose
   report was removed opened again, generations were sealed a second
   time, and a sentinel whose lineage was removed went back to the
   custodians the policy names. A sentinel that does not start is
   silent, and silence is a trigger, as under decision 3.

The seal record does not name the arming. A generation counts by the
sentinel's last word, and that word does.

## What it rests on

- **NIST SP 800-53 Rev. 5, SI-7(1):** an integrity check at transitional
  states; the discussion names startup, restart, shutdown and abort.
  Decision 2 is that check for what the sentinel itself watches.
- **SI-7(6):** unauthorized changes are detected by cryptographic
  mechanisms — the record is signed and, with a chip, attested.
  **SI-7(7), SI-7(8):** the detection is part of the response to an
  incident, and the event can be audited — the compromise report and the
  failover.
- **CM-3:** changes are reviewed and approved, and records of them are
  kept — `rearm`, the record it keeps, and the policy that names the new
  arming. **CM-5:** access restrictions for change are enforced — by the
  policy's signature, not by a rule in a guide.
- **ADR 0012 and ADR 0017:** the operator decides, in advance; the
  primary's word is limited by what the policy pins. The arming is pinned
  the way the chip is.

No new cryptography: SHA-256 over a canonical record, and the signatures
and reports the records already carry.

## What it assumes, and its limits

- **Root in the primary's guest.** An intruder who holds the sentinel's
  seed and the chip can sign and attest anything, a new arming among it;
  ADR 0017 says so of every record. Against such a one the tripwires are
  nothing by definition. What still limits them: the primary holds no key
  that opens what it sealed, where a genome may go is the operator's to
  sign, and the standby gates what it restores. The pin makes one thing
  theirs no longer: to change the baseline and keep the authority's ear.
  Under the policy that names the arming they must keep every wire as it
  was armed, or be silent.
- **A policy that names no arming.** Decisions 1 to 4 hold without the
  pin; decision 5 does not. A sentinel started in an outbox that was
  emptied — records, heartbeat and arming all gone — arms itself anew,
  and an authority that was not told which arming to expect counts its
  heartbeats. Name the arming.
- **Changed and put back.** A wire that is changed while the sentinel is
  down and put back exactly as it was armed fires nothing: a tripwire
  sees a state, not a history. The heartbeat's timeout bounds how long
  that can take unseen.
- **A change the operator makes costs a policy.** Updating the sentinel's
  binary, rotating a watched credential, adding a wire: stop the
  sentinel, `rearm`, sign a policy that names the new arming, start. The
  policy's `stopped_grace_seconds` bounds how long that may take before
  the authority fails over. That is the control, not a side effect.
- **The whole outbox put back as it was.** Decision 6 holds a start to
  the sentinel's last word in its outbox. Whoever puts the whole outbox
  back as it was at an earlier moment — heartbeat, records, lineage and
  arming together — has put that word back too, and the sentinel starts:
  nothing in the outbox says otherwise. Its heartbeats then go on from a
  number its readers have counted past, and a reader counts no heartbeat
  whose number does not rise: to the authority and to every custodian
  the sentinel is silent from its last word on, and what it seals
  afterwards comes after that word (ADR 0017). Against that stands each
  reader's own record of the last heartbeat it counted (below), and not
  the outbox.
- **The watch's memory.** An authority counts silence from the last word
  it saw count. When that word was in its memory alone, one that was
  started again while the outbox held only a word that does not count —
  another arming, another chip, bytes that are not the sentinel's — had
  seen none, and waited for a first heartbeat without a term. It was so
  before this decision, for a report the pinned chip did not sign. It is
  closed since, by step 9g of ADR 0042: an authority keeps the last
  heartbeat it counted on its own record, beside its audit log, and one
  that is started again goes on from it. What is left is that record:
  whoever removes it from an authority's host as the authority is started
  again has an authority that has seen none — and has that host. Against
  the host of one custodian stands the threshold. An authority that is
  started for the first time when the outbox holds only such a word has
  seen none either, and nothing was lost by it: it waits for the sentinel
  the operator's policy names.

## Consequences

- The sentinel can run as a service that restarts by itself, and should.
- Every heartbeat and every compromise report of a sentinel of this
  build is of the new schema. An authority of an earlier release reads
  neither: upgrade the authority and the custodians before the primary.
- An outbox of an earlier release holds no arming record, and the
  sentinel of this build does not start in it. Stop the sentinel, install
  this build, `acpctl sentinel rearm`, name the digest in the next
  policy, start.
- A policy without `sentinel_arming` is the v1, v2 or v3 it was, to the
  byte, and counts words as before. An authority of an earlier release
  refuses a v4 policy.
- The outbox holds one file more, and one more for each arming replaced.
  They are public records, like the rest: the paths of the wires and the
  digests they had are in every compromise report already.

## Implementation

`internal/genome/sentinel/arming.go` (the record, `Arm`, `Rearm`, what a
start does), `wires.go` (`Armed`, `Adopt`), `watch.go`, `records.go`;
`internal/vault/failover/policy.go` (`sentinel_arming`, `CountsArming`),
`watch.go`, `keeper.go`, `custodian.go`; `cmd/acpctl/sentinel.go`,
`cmd/acpctl/failover.go`. Tests: `internal/genome/sentinel/arming_test.go`,
`internal/vault/failover/arming_test.go`, `cmd/acpctl/sentinel_arming_test.go`,
and on the release binaries `TestLiveCustody_ATripwireChangedWhileTheSentinelWasDown`
and `TestLiveFailover_AttestedPrimary` (the shipped sentinel does not
start in a copy of the primary's outbox whose last heartbeat closed it,
nor without its tripwires). Decision 6: `watch.go` (`New`, `heldToLast`,
the first heartbeat before the first seal), `custody.go`
(`notAnEarlierSet`); tests in `internal/genome/sentinel/start_held_test.go`.
