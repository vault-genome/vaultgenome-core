# ADR 0046 — A person's console asks the fleet's custodians, and puts the fleet together on their computer

- **Status:** Accepted (2026-12-27) — implemented; the operator of the fleet in three clouds sat at this console, and what it showed was held to the machines' own logs ([C64](../../VERIFIABLE-CLAIMS.md#c64))
- **Date:** 2026-12-24
- **Deciders:** Serhii Nikolaichuk, Rodion Sorokin
- **Extends:** ADR 0010 (the operator's stop list), ADR 0039 (the console), ADR 0042 (custodians), ADR 0044 (a fleet and a rule), ADR 0045 (the stop halts the ring)
- **Amends:** ADR 0039, decision 1 (the application has a window of its own beside the browser's page)
- **New:** `crosscloud.custody.console`; the documents `vault-genome/fleet-view/v1` and `vault-genome/fleet-pass/v1`

## Context

Under a policy that names a fleet the genome moves by itself (ADR 0044),
and the operator's stop halts the ring (ADR 0045). The person who answers
for it has no screen of it. The console of ADR 0039 speaks with one
server's authority; a fleet has none. What there is to know of a fleet is
kept by its custodians: which turn it is, on which server, what each
server's score is and why, who hears the primary, which stop list is in
force. The stop is a file that has to reach each of them.

ADR 0039's rule holds here too: if a server says that all is well, a
server that is not well says it too. A fleet has more than one machine
that knows, and what the custodians decide takes as many of them as give a
key back. A screen can go by the same rule.

## Decision

### 1. Every machine of the custody has a console's door

`crosscloud.custody.console` (`listen_address`, `dir`) opens, in a
custodian's `sagvd failover`, a mutual TLS 1.3 listener beside the one the
sentinels and the other custodians ask at. Empty, the default, opens none.
A machine of the reserve opens it too, before it has a place. It answers
for as long as the host runs, through a move as well.

Behind it are the people of ADR 0039: a list of keys, single-use codes,
the roles `viewer` and `owner`. It is the same door as the daemon's, by the
same code. The operator is an owner with no invitation: the policy the
machine stands under and the stop list are signed by that one key, and the
machine has it already (`crosscloud.operator_stop`). A machine whose
operator's key is not Ed25519 refuses to start a console (ADR 0039's limit
under `cnsa`).

The console decides nothing for the custodian. It reads beside the
custodian's acts, and changes two things: its people, and the stop list
the custodian goes by.

### 2. The machine issues its listener's certificate itself

The listener's key is made at each start and never leaves the process. Its
certificate is issued by the machine, under the signing key the operator's
policy names for it. A person's console that holds the policy accepts that
issuer and no list of authorities. Whoever stands between the two has no
certificate of that issuer, and the connection does not come about: no
question, code or stop is sent to anyone else.

The certificate names no term: the clock of a person's computer may be far
off, and the key lives no longer than the process.

### 3. The view

A console asks with 32 random bytes, and the machine answers with a
document signed under its own key, `vault-genome/fleet-view/v1`, that
names the policy it stands under, itself and its place, the person's key
and that number. It carries

- its count of the ring: the turn and its primary; the latest moves, eight
  at most, with the time of each step, and the one under way, or until when
  it decides none after a stop in the middle of one (ADR 0045, decision 7);
  every server's score, its parts, and the filter it failed;
- the last heartbeat of the primary it counted, as the sentinel signed it,
  and since when it counts the primary's silence;
- the stop list in force, as the operator signed it, or why it can read
  none.

Nothing in it is a new belief: each fact is one the custodian already
holds and acts on. The count is made at most once a second, whoever asks.
While another act of the custodian has the log, an older one is told for
up to 15 seconds, with the moment it was made; after that the machine says
that it cannot tell.

A machine under another policy than the person's says so, under its key,
with that policy's number and the stop list it holds.

### 4. The pass of a fleet

`acpctl console fleet-pass` makes, on the operator's computer, a file with
the signed policy, the operator's public key, and the address each machine
of the custody answers a console at. The keys to check the machines by are
in the policy, so the pass carries no certificate. With `vgconsole invite`
the operator, or another owner, adds a code of every machine for one
person; the first to open that pass is whom the machines admit.

One data directory keeps one fleet. A pass under another operator's key,
or with an older policy than the one that is open, is refused.

### 5. The fleet is put together on the person's computer

While its page is open the console asks every machine of the custody once a
second, checks each answer — the view to the machine's key, the heartbeat
to the sentinel the policy names, the stop list to the operator — and shows

- the turn, its primary, a move and each of its steps once as many
  custodians say it as give a key back;
- a score as the median of theirs, and as next the server the custodians
  would choose by the rule;
- the primary's silence as the median of their counts, and how long is
  left until they act on it;
- **Stopped** only on the word of the primary's own sentinel, or when the
  primary is silent longer than its lease could last and the custodians
  hold the stop. That a list was sent stops nothing yet, and the screen
  says how many of them have it.

Where they do not agree, or too few answer, that is what is shown. An
answer counts for 10 seconds.

### 6. The stop of everything is one signature

The operator presses, is asked once, and one list is signed on their
computer by the key that signs the policy. The console brings it to every
machine of the custody, the reserve too, and to one that does not answer
as soon as it does. A list that stops nothing goes to a machine once that
has said which one it holds: it may be the very one that is there, and
the machine's log would have an act of the operator's that nobody did. A
stop waits for no answer. The words of the custodians carry it to the primary
(ADR 0045). A stop has arrived when fewer custodians lack it than give a
key back: without one that holds it they can move nothing. A lift has
arrived when as many as give a key back hold it. A custodian holds a list
once its log has it: one that goes by a stop and could not record it yet
says so, and is asked and shown as that (*Not recorded yet*).

- Pressing it needs nobody's answer. A list replaces the one before it as
  a whole, so it carries on what that one revokes and removes.
- Lifting it needs that as many custodians as give a key back have told
  within 10 seconds which list they hold.
- The operator may sign lists elsewhere too. When one turns up that was
  not known here, the later of the two says whether the fleet is stopped,
  and in the same second the stop does. A lift signed there before any
  machine had the stop cannot have known of it, and does not lift it. Where
  the two differ a list is signed over both, with what the one from
  elsewhere revokes and removes: the console itself does neither.
- A sentinel takes a list only of a higher number than the one it holds.
  Where the primary says it stands under a number above the stop's, the
  stop is signed again over that number. One more than 16 past the newest
  list the custodians told of is not believed.
- A machine that says it can read no list gives nothing out. The operator's
  open window brings it the newest one again, which the machine takes where
  its log has that list whole.

A custodian takes a list from the operator's console and from nobody else's:
an owner who was let in there watches, and keeps the people. On a custodian a
stop is in force first and on the record after: one whose record could not be
written yet is kept beside, and recorded as soon as it can be. The answer to it
says so, and so does what the custodian signs of itself from then on, until the
record has it (`not_recorded`, with the reason). What is kept
beside is the signed list and nothing else, and it is held to the operator's
key when it is read back: whoever writes to that file puts nothing on the
record that the operator did not sign. A stop that the disk took in neither
place is answered as not kept (`stop_not_kept`): it is in force while the
custodian runs, which goes on trying for both, and after that by its file alone,
where the disk took that. A custodian that starts, or looks again, and finds a stop
in force that nothing but its file has, puts it on the record as found there
(`found_in_place`), before the console answers anybody: whoever puts the file before
it back undoes it no more. A lift is on the record first.

Whoever is on the list waits at a custodian's door for nobody. A pass that was
being made waited there for the log, and kept everybody else out meanwhile: the
operator's stop came into force only after the passes that had been asked for
before it.

### 7. The program and its window

`vgconsole` stays one Go binary for macOS, Windows and Linux with the page
in it, and the page still opens in any browser. The application a person
installs puts a window around it, on the engine the system has: WebKit on
macOS, WebView2 on Windows, WebKitGTK on Linux. The window runs the
program, shows its page, and gives it the files a person opens; it
verifies nothing and decides nothing. ADR 0039's reasons against Electron
and Tauri stand: no engine is shipped, and no dependency of theirs.

Each application is made on a machine of its system, installed there as a
person installs it, run and watched from outside, on every change and at
every release (`.github/workflows/apps.yml`): a disk image, an installer
that asks for no administrator, a Debian package.

A file the page gives a person is saved by the system's dialog. Windows and
macOS hide a file's kind at first: a name given there without one gets the
file's own.

The window has its engine ask no address but the program's for a page, and
a page runs no script but its own. On Windows two things the engine sends
to Microsoft by itself are off: the addresses and files its SmartScreen
looks up, and its crash dumps. No application can turn off the engine's
diagnostic data; what is optional of them follows the person's setting for
diagnostic data in Windows.

The window reads the page's address from the program and holds the
program's standard input open. When it is gone, the program leaves by
itself, and not before a list signed here has arrived.

The fleet's screen is in English, in one design with the site: one word
for the state, the servers, one button.

From a terminal `vgconsole check` asks every machine once and prints what
the page draws, for a script, and for the operator, who signs the fleet's
next policy with the turn and the primary it says (ADR 0044, decision 2). It
fails when a machine did not prove itself, or the custodians do not agree
on where the model is; and it leaves the stop lists to the program whose
page is open.

## What this does not do

- **It proves no chip.** The custodians verified each server's evidence
  before they gave it a share, and score it by evidence they verified
  (ADR 0042, ADR 0044). The screen shows what as many of them say as give
  a key back; that many together can release the genome's key as well, and
  no screen can do better than that.
- **It drives no move.** The rule does (ADR 0044). A person can stop the
  ring, and lift the stop.
- **The people are kept by each machine for itself.** An invitation and a
  removal are done on every one of them, and the program says which did
  not. One that was away is asked again by the operator.
- **It shows one fleet at a time**, and no log of a custodian's; its
  audit log is read as before.
- **The person's key is a 0600 file**, as in ADR 0039; the operator's is
  the key that signs their policy.
- **The page of a single server** (ADR 0039) stays as it is.

## Consequences

A custodian that opens a console has one more port in front of Go's TLS.
Whoever takes over one custodian can lie in its own view and cannot sign
another's, so one lying custodian of three changes no word on the screen.
Whoever holds the operator's computer holds the stop and the policy, as
they do without the console.

An operator who has no console brings the stop list to every custodian by
hand, as before: the file is the same.
