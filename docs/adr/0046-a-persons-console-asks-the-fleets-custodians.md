# ADR 0046 — A person's console asks the fleet's custodians

**Status:** Accepted, 2026-12-27. For a policy that names a fleet. The console of
one server is ADR 0039 ([The console: a person's hands on a
deployment](0039-the-console-a-persons-hands-verified-on-their-computer.md)).

## Context

What there is to know of a fleet is kept by its custodians (ADR 0044), and none of
them can be believed alone: a machine that is not well would say that all is well.
They decide by as many of them as give a key back, and a person's screen can go by
the same rule.

## Decision

### 1. Every machine of the custody has a console's door

`crosscloud.custody.console` (`listen_address`, `dir`) opens a mutual TLS 1.3
listener in a custodian's `sagvd failover`. Empty, the default, opens none. A
machine of the reserve opens it too, before it has a place.

Behind it are the people of ADR 0039: a list of keys, single-use codes, the roles
`viewer` and `owner`. The operator is an owner with no invitation, by the key that
signs the policy and the stop list (`crosscloud.operator_stop`). A custodian whose
operator's key is not Ed25519 does not start with a console. The console changes two
things at a custodian: its people, and the stop list it goes by. It takes that list
from the operator alone.

### 2. The machine issues its listener's certificate itself

The listener's key is made at each start and never leaves the process. The machine
issues the certificate under the signing key the policy names for it. A console that
holds the policy accepts that issuer and no list of authorities: whoever stands
between the two is sent nothing. The certificate names no term, since a person's
clock may be far off and the key ends with the process.

### 3. The view

A console asks with 32 random bytes. The machine answers with
`vault-genome/fleet-view/v1`, signed under its own key. It names the policy, the
machine and its place, the person's key and that number, and carries:

- its count of the ring: the turn and its primary; the latest moves, eight at most,
  with the time of each step; the move under way, or until when it decides none;
  every server's score, its parts, and the filter it failed
- the last heartbeat of the primary it counted, as the sentinel signed it, and since
  when it counts the primary's silence
- the stop list in force, as the operator signed it, or why it can read none

The custodian counts at most once a second. While another act has the log it tells
an older count, with its time, for up to 15 seconds. A machine under another policy
says so under its key, with that policy's number and the stop list it holds.

### 4. The pass of a fleet

`acpctl console fleet-pass` makes `vault-genome/fleet-pass/v1` on the operator's
computer: the signed policy, which names the machines' keys, the operator's public
key, and the address each machine answers a console at. `vgconsole invite` adds a
code of every machine for one person, and the first to open that pass is whom the
machines admit. One data directory keeps one fleet. A pass under another operator's
key, or with an older policy than the open one, is refused.

### 5. The fleet is put together on the person's computer

While its page is open the console asks every machine once a second. It holds the
view to the machine's key, the heartbeat to the primary's sentinel and the stop list
to the operator. An answer counts for 10 seconds.

| On the screen | By whose word |
| --- | --- |
| the turn, its primary, a move and each of its steps | as many custodians as give a key back |
| a score | the median of the custodians' |
| the primary's silence | what as many as give a key back have counted at least |
| the server that is next | the one the custodians would choose by the rule |
| **Stopped** | the primary's own sentinel; or the primary is silent longer than its lease could last, and the custodians hold the stop |

Where they do not agree, or too few answer, that is what is shown.

### 6. The stop of everything is one signature

The operator is asked once. One list, signed on their computer by the key that signs
the policy, goes to every machine of the custody, the reserve too, and to one that
does not answer as soon as it does. The custodians' words carry it to the primary.

| | A stop | A lift |
| --- | --- | --- |
| needs | nobody's answer | that as many custodians as give a key back have told within 10 seconds which list they hold |
| has arrived | when fewer custodians lack it than give a key back | when as many as give a key back hold it |
| at a custodian | is in force first and on the record after | is on the record first |

- A list replaces the one before it whole, and carries on what that one revokes and
  removes.
- When a list signed elsewhere turns up, the later of the two counts, and in the
  same second the stop; a lift signed there before any machine had the stop does not
  lift it. Where the two differ the console signs a list over both.
- Where the primary stands under a number above the stop's, the stop is signed again
  over that number, at most 16 past the newest list the custodians told of.
- A custodian whose record does not have the stop yet says so in its answer and its
  view (`not_recorded`, with the reason), keeps a note of it, and records it as soon
  as it can. Where the disk took neither the answer is `stop_not_kept`, and the
  custodian goes on trying.
- A stop in force by its file alone is put on the record as found there
  (`found_in_place`) before the console answers anybody, so an earlier file put back
  does not undo it.

### 7. The program and its window

`vgconsole` is one Go binary for macOS, Windows and Linux with the page in it, and
the page opens in any browser. The installed application (a disk image, a Windows
installer, a Debian package, made by `.github/workflows/apps.yml`) puts a window
around it, on the engine the system has: WebKit, WebView2 or WebKitGTK. The window
verifies nothing and decides nothing. It asks no address but the program's for a
page, and on Windows SmartScreen's lookups and the engine's crash dumps are off.
When the window is gone the program ends by itself, and not before a list signed
here has arrived.

`vgconsole check` asks every machine once and prints what the page draws, with the
turn and the primary that the operator's next policy names. It fails when a machine
did not prove itself, or when the custodians do not agree on where the model is.

## Consequences

- One lying custodian of three changes no state on the screen: it cannot sign
  another's view. Two times are the latest that any of them tells: when a move was
  first said, and when the model runs again.
- The screen proves no chip: the custodians verified each server's evidence before
  they gave it a share.
- Each machine keeps its people for itself: an invitation and a removal are done at
  every one ([Console](../../KNOWN_ISSUES.md#console)).
- A custodian with a console has one more port in front of Go's TLS. Without one the
  operator brings the same stop list to it by hand.
- Measured on a fleet in three clouds: [C64](../../VERIFIABLE-CLAIMS.md#c64).
