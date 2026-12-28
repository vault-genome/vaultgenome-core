# ADR 0039 — The console: a person's hands on a deployment, verified on their own computer

- **Status:** Accepted (2026-10-30), amended by ADR 0046 (2026-12-24) and below (2026-12-26) — implemented: `cmd/vgconsole`, `internal/console`, `cmd/sagvd/console_api.go`, `acpctl console invite`, `acpctl provision --console-listen`; on real hardware in `scripts/hardware-test/console/` (C60)
- **Date:** 2026-10-30
- **Deciders:** Serhii Nikolaichuk, Rodion Sorokin
- **Extends:** ADR 0010 (the operator's stop list), ADR 0014 (the audit log), ADR 0023 (key files sealed to the host), ADR 0027 (the log in segments)
- **Amends:** audit_event schema v8 → v9 (new kind `CONSOLE_ACTION`)
- **Amended by:** ADR 0046 — the application has a window of its own, on the
  engine the system has (decision 1); under a policy that names a fleet a
  person's console asks the custodians, and the stop halts the model

## Context

Everything the product does is reachable from a terminal on the authority's
host: `acpctl`, a REST API on loopback with one bearer token, an audit log
that can only be read by pausing both daemons. A bank buys the product and the
person who answers for it — a manager, a clerk, an auditor — has none of those
and should need none of them. They have to be able to see that the model is
safe, see what was done and by whom, and press stop.

A dashboard on the server would answer the wrong question. If the server says
"all is well" on a page, a server that is not well says it too. What this
product proves is worth something only when the check is made by the one who
relies on it: on their computer, against the chip, with a question the server
could not have prepared for.

## Decision

1. **An application on the person's computer.** `vgconsole` is one Go binary
   for macOS, Windows and Linux. It serves one page, embedded in the binary,
   to the person's own browser on loopback, under a random token and a checked
   Host header, with nothing loaded from anywhere else. No Electron or Tauri:
   they bring dependencies this repository's allow-list has refused and a
   runtime nobody here has reviewed, for a window a browser already gives. The
   binary is built, hashed and signed with the release like `acpctl`.

2. **One listener on the authority.** `console.listen_address` starts a mutual
   TLS 1.3 listener in `sagvd`; empty, the default, starts nothing and changes
   nothing. Its certificate is made on the first start, its key sealed to the
   host (ADR 0023), so a restart keeps its identity. A person's key is checked
   against `console.dir/people.json`, not against a CA; a key on no list gets
   nothing past the door. The REST API stays on loopback, as it was.

3. **A pass.** A person is sent a file, `acpctl console invite` on the host or
   an owner's console having made it. It says where the server is, pins the
   listener's certificate, carries the chip's pin as the deployment's own worker
   holds it (`tee.peer`, files inline) and the audit key, and holds a single-use
   code whose hash is what the server keeps. The console makes the person's key
   on their computer; the first to open the pass is who the server admits, and
   a person who finds their pass used knows at once. A pass read by someone else
   before it is opened is that person's way in, and the record names the key.

4. **The check.** The console sends 32 random bytes. The listener answers with
   the state as bytes and the chip's evidence over the SHA-512 of a domain, the
   challenge, the listener's certificate and the state. The console verifies it
   with the same verifier code the daemons use. So the answer is fresh, comes
   from the holder of that listener's key and says exactly that state. The
   console trusts nothing of the state until this has passed, and shows a failure
   above everything it remembers.

5. **The journal.** The listener serves the live segment from the daemon's own
   open log, so nothing pauses; ADR 0027's rule stays true for `acpctl`, which
   still reads closed segments and a stopped daemon's file. The console verifies
   every record it receives: its signature under the pass's audit key, its link
   to the one before. The record the chip's last answer named must be the one
   the walk finds at that index, which a shortened journal cannot do. Records
   are shown in plain words; the steps inside a restore only when asked.

6. **People and roles.** `viewer` looks, `operator` also starts a restore check,
   `owner` also invites and removes people. The listener enforces this; the page
   only hides what would be refused. A restore check is a gate job like any other
   with `requester_identity` `person:<name>`. Whatever a person changes is a
   `CONSOLE_ACTION` event, on the chain before it takes effect; if it cannot be
   written, nothing changes.

7. **The emergency stop is ADR 0010's, unchanged in what it means.** A signed list,
   re-read at every admission, that refuses every gate job on the record. The key
   that signs it is made on the first owner's computer, and its public half is
   written when they join. The daemon verifies lists and cannot make one. Before
   that first owner, nobody holds the stop and nothing is refused for it; from
   that moment ADR 0010's rule holds: without a valid list nothing is released, an
   older serial is refused. The first owner's console signs a first list that stops
   nothing as soon as they join. (What holds a list to the newest one is in the
   amendment of 2026-12-26 below, and in ADR 0010's; and in the one below, what
   becomes of the first list where the server cannot be checked at that moment.)

8. **A planned move is a signed order, carried out by the source and proved by
   the target.** ADR 0012 asks who decides that a model moves and answers: the
   operator, in writing. That holds here at the moment of the move. The holder
   signs an order on their computer, with the key that signs the stop list,
   naming this server, this sealed model, that server and the pin it must show;
   it is good for fifteen minutes and for one move (over a restart of the server
   too: the amendment below). Their console first asks both
   chips itself. The source then does not take the console's word for the target:
   it asks the target's chip with a challenge of its own and verifies the answer
   with the pin in the order. It wraps the model's key to the escrow key that
   answer names (the key's private half sealed to that chip, ADR 0016), puts the
   release on its record, and sends the bundle, which is ciphertext, and the
   envelope. Nothing moves while the stop is on at either end, and a name already
   on the target is not replaced. (Since 2026-12-26 the stop
   list is asked again, and the release recorded, when the target takes the key,
   which goes last: the amendment below.) The target then brings the model back by its
   own worker, under its own gate, on its own record, with the key opened from
   the envelope alone: that restore, and not the transfer, is what the person is
   shown as the move's result. For the transfer the source's listener is on the
   target's list as a `peer`, with a time limit, which may ask the chip and hand
   over a model and nothing else; the console takes it off again. `acpctl
   provision --console-listen` makes the escrow key, so any deployment with a
   console can receive.

9. **Plain words are a requirement, and a test.** No word on the page needs a
   technician. `cmd/vgconsole/console_test.go` walks every record kind, stage and
   refusal in both languages against a list of the words a person would have to
   ask about. What a platform cannot prove is shown beside what it can: on EC2 the
   chip vouches for the firmware and not for the operating system (ADR 0038), and
   the page says so and does not count it against the server.

## What this does not do

- **A move needs the old server alive.** It is for the failure known in advance.
  A server already dead or attacked is ADR 0012's: a sentinel, a replica of its
  outbox, a standby armed by a signed policy, which this console does not drive.
- **A move does not switch the bank's clients.** The model comes back on the new
  server and is proved there; the bank's traffic is the bank's to switch, and the
  dialog says so before anyone presses it. The old server keeps releasing until
  the holder stops it, which the page asks for as the last step.
- **Both servers need the same base model** for the restore to pass the gate.
- **The sealed model moves whole**, however large, over the two servers' own link;
  there is no resume yet. A move that breaks off leaves nothing under the model's
  name on the target, or the sealed model without its key, which opens nothing:
  pressed again, it goes on.
- **The stop does not switch off the bank's model.** It refuses key releases and
  gate jobs. The dialog says so before anyone presses it. The Vault is not a model
  server (`docs/operator/00_overview.md`).
- **No second person.** One holder of the stop, no dual control, no login to a
  bank's identity provider: those wait for a buyer's own requirements.
- **The person's key is a 0600 file**, as the operator's key already is. Anyone
  with their account on that computer has their access.
- **Only the live segment is read** in the console; closed segments stay
  `acpctl`'s. The page says how many older records the server keeps.
- **Under `cnsa`** the console's Ed25519 keys are refused; it serves the general
  and `fips` profiles for now. A daemon whose configuration has both does not
  start.
- **The pin comes in the pass.** Whoever can replace a pass before it arrives can
  point a person at another server; a table of known measurements in the binary
  would narrow that and is not here.

## Consequences

A deployment that sets `console.listen_address` has one more port open to whoever
the firewall lets through, in front of Go's TLS and the people list. `sagvd` gains
no authority it did not have: the stop key is not on the host, the journal is what
the log already says. Audit schema v9 means a v8 reader refuses new events; the
independent auditor (`tools/auditor`) reads v9 as it read v8, because it verifies
signatures and links and does not interpret kinds.

## Amendment (2026-12-26): no pass that the console could not hold to

`acpctl console invite` copied the worker's `tee.peer` into the pass and left it
to the person's console to find what was wrong with it. It passed over what it
did not know: a misspelt setting was left out of the pass, and so was an outside
Verifier that appraises the authority (`tee.peer.verifier.mode: rats`, ADR
0025). It now reads the section as the daemons do, and builds the verifier from
the pin before it writes anything. It makes no pass, and leaves no invite on the
server, in three cases: the verifier cannot be built; the configuration has a
setting that the authority's kind of TEE does not read; a Verifier outside
appraises the authority. A pass has no place for that one, and the console would
hold the chip to something else than the worker does. A console also refuses a
pin with a setting its kind does not read, whoever made the pass.

## Amendment (2026-12-26): a stop outlives its file, its page and the middle of a move, and the journal only goes on

**The stop.** A list a person puts in force is on the record whole, and the
record is what the server goes by: an older file put back in its place undoes
nothing, while the daemon runs or after it was started again (ADR 0010,
amendment of the same day). Where the list cannot be read, and the record has the
newest one whole, the state of a check gives that one beside the reason, and the
holder's console signs the next over it.

- It is taken from the person who holds the stop, and from no other owner.
- A server's lists are signed under a name of its own (ADR 0010, amendment, point
  6). The state of a check gives it (`sign_as`), and the console signs under no
  name that is another server's, whatever a server asks for.
- The record that gives a person the stop has their key and the name that the
  lists go by, and the server takes lists by no other key under that name (ADR
  0010, amendment, points 7 and 8). A key file that is gone is put back from the
  record: the next owner to join was given the stop when it was gone. Where the
  key cannot be read, or is another than the record's, or is gone where the record
  does not have it and an owner is on the people list, somebody holds the stop
  and the server cannot tell who. Nobody else is given it, and nobody is taken off
  the list, until it can (`stop_key_unreadable`). The page goes by whoever held it
  before: they have the button, and are told what is wrong at the server.
- The first list, which stops nothing, is signed at the first check that the
  server passes. It was signed while the pass was being opened and at no other
  time. Where the service of the chip's maker did not answer just then, the server
  had a holder of the stop and no list, and released nothing.
- The program signs it by itself only where there never was one: the server has
  no list and names none, it has read its whole log, and this computer knows of
  none there. A list that is gone may have been a stop. Then the page says that
  there is no decision on the emergency stop, nothing is released, and the holder
  presses. (A server of v0.15.0 does not say whether it has read its whole log:
  its journal has to begin with its first record, and name no list.)
- While this computer cannot read the file of its fleet, it signs nothing for a
  single server under a name that may be the fleet's.

**A stop outlives its page.** The program on the person's computer carries it out,
and no page does: one that was closed, or loaded anew, before the server had
answered took the stop with it.

- To a server that does not answer the stop goes out again and again, for two
  minutes. It waits for no check, and needs none: only the server of the pass
  answers under its certificate, the list that is followed is held to the person's
  own key, and all that a signed stop can do in anybody's hands is to stop. A lift
  goes to a server that has proved itself, and lifts the list the person saw and no
  other. A stop that is pressed over a lift ends it, goes out at once, and has its
  two minutes from there: it had waited for the lift, which waits for the service
  of the chip's maker.
- So the button is there from the start: whoever held the stop when that was last
  known can press it. A program that had just been started showed none until a
  check had passed.
- Where another list came in between, the stop is signed anew over what the server
  says of itself, with no proof of that either. One request is waited for ten
  seconds: a connection may be dead, and nothing says so. Each goes to the address
  of the newest pass for that server.
- An answer that was lost is no refusal. Where a list went out, and nothing has
  shown since whether it was taken, the order ends as not known, whatever the last
  answer was.
- A server of v0.15.0 whose disk takes no list goes on by the one before it, with
  the refused one on its record (`list_not_written`). The order is told as refused,
  and every one after it is numbered above all that were refused there, however
  often it was pressed, and over a restart of the program: the server names only
  the list it goes by, and after six presses no stop could be set there any more. A
  server of this release goes by the list, and is told as one that has not saved
  it. Which of the two it is, the program asks it: one that was upgraded meanwhile
  goes by the list too. Where it does not say, the order ends as not known.
- What came of an order that was refused, or not answered, stays on every page
  until the person closes it, over a restart of the program too.
- What the server took is shown as it took it, also where the check after it does
  not come through: the page had gone on to say that the stop was ready to be
  pressed.

**No page waits for a server.** An engine gives one address six connections, in
whatever number of tabs, and a request that waited for a server held one of them.
With a check and a test of bringing the model back pressed at each of three
servers that did not answer, a stop pressed at a fourth, which was well, waited in
the engine for most of a minute, and was lost where the window was closed before.

- The program carries out a check and a test of bringing the model back too. Every
  page shows how they go, and what the test came to, with the time. A page waits
  for a check one second, which is enough where a server answers as it should.
- A check has a minute and a half, whatever the service of the chip's maker does,
  and says that it was that service which did not answer.
- What does wait for a server is a pass that is opened, an invitation, and an
  access that is closed: three of them at once, from all pages together. The next
  is told so.
- What a person pressed is shown from the press on. A stop, a lift and a move get
  to the program also where the page is closed right after.

**The move.** The source asked for the stop once, at the beginning, and recorded
the release of the key there and then. The bundle, which is ciphertext, goes
before the key, and may take hours: a stop pressed meanwhile did not keep the
key.

- The key leaves when the target has said that it takes it. At that moment, and not
  before, the source asks its stop list again, records the release
  (`model_released`) and sends the key. No list comes into force in between, so
  that on the source's log no move has released a key after a stop.
- A stop ends the move under way: its connections are closed, and what they had not
  sent is dropped. Where the key had left by then, whoever ordered the move is told
  that it may have arrived (`key_on_its_way`), for only the target's own stop
  reaches it there.
- The list is asked for what the target's chip has shown, too. A model does not go
  to a machine whose measurement the list revokes (`target_revoked`).
- A target takes nothing in while its own stop is on, or cannot be read. It is
  asked before a file is sent and again when one has arrived, and a stop ends the
  arrival of one that is on its way.
- What is there without its key opens nothing. The state of a check names such
  models (`keyless`), the restore check passes them over, and the next order goes
  on from there without sending the bundle a second time.
- An order is good for one move over a restart of the server too: the orders
  carried out are read from the log as far back as an order lives. Where a
  segment was closed within that time, an order signed before the closing is not
  taken (`order_too_early`), for it may be one of those.
- A server hands over one model at a time, and says so to whoever orders another
  (`move_under_way`). No arrival waits for a move: two servers that handed each
  other a model at one time waited for each other.
- The target lets the source in for seven hours: a move may take six, and the key
  goes last. It was one hour, and a model that was longer on its way arrived
  without its key, which was refused. A new code gives a server a new time, also
  where an older place of it still holds.
- An arrived file is on the disk before it has its name. What a cut-off transfer
  left is removed at the next start.
- A model that has arrived is told as arrived, also where the source could not
  record that (`not_recorded` in the answer). It was told as a move that had
  failed.
- The program carries the move out as it does a stop, with the restore check that
  proves it. A page asks how it goes. One request of the page had waited for the
  whole move: a page that was closed ended it, a page that waited kept the stop's
  button shut, and in a browser the application went after twenty minutes with no
  other question. A move that the program did not live to see the end of is told as
  cut off when it is started again.

**What cannot be checked now.** A chip's report is held to certificates of its
maker, which are fetched from the maker's service. Where that does not answer
nothing is proved, and nothing is disproved: the page says that the server cannot
be checked now, and a source refuses the move as `target_unverified`. It had been
told as a server that is not genuine.

**The journal.** The state of a check names the number of records, where the live
segment begins and the last record's hash at one moment. The page reads on from
where it was, and says what it finds:

- the journal is shorter than it was: records are missing from it;
- a record's signature or link fails, or the last record is not the one the
  server named: it is damaged;
- it could not be read just now: that, and not that it is intact.

A server of v0.15.0 names the number and the last record at two moments. Where
only these two do not agree the page asks once more, and warns: it calls nothing
damaged for it.

How far it was verified, the number of records and the last one's hash, is kept
on the person's computer and outlives the program. A journal that was put back as
it was is known for one at the next start too: by its length, and by that record
once it has grown past it. The mark only goes up, also where two programs keep it
in one directory. What was found wrong is kept beside it, and is told until a new
pass for the server begins both anew: a journal that had been put back read as
intact again as soon as a segment was closed behind the mark. Where this computer's
disk does not take that, it is written at the next reading. A new pass is one
that was not opened here before, has not run out, and was good until now at the
server, which says so when it is opened (`used_up`).

Where segments were closed since the page last looked, it begins again at the
live segment. The records between are in the archive, which `acpctl audit verify`
reads with the live file.

**Two servers in one window.** The page's buttons act on the server that it
shows. A press on the other one's tab had changed at once which server they acted
on, and what was shown only when that server had answered: an emergency stop
pressed meanwhile went to the other server. With two servers the question before a
stop names the one it is about, and says that it stops no other. A server that is
slow to answer shuts nothing at another, and a check or a restore under way does
not shut the stop. What came of an order is told on both servers' pages. Of two
checks the one that was begun later is shown, whichever answers last; an answer
that proves nothing is told whenever it comes.

A person of a fleet who has single servers too finds each page from the other, and
the fleet's says when there is something to read on theirs. A server, or the
fleet, whose file on this computer does not open is told of there, and keeps
nobody from the others: one such file had ended the program. A file is read as the
server it is named for, and as no other: a copy that somebody had left beside it
took the server's place, with the address and the people of another day. One answer that is
lost closes no page. It says that the program is closed when nothing has answered
for three seconds, or when it is turned away, and a press that was lost it tells.

**Who did it, and under which list.** A name may be given to two people. A
`CONSOLE_ACTION` has the key it was done under beside the name (`by_key_hex`), and
the serial and the digest of the stop list that the server went by, with the name
and the key that list is signed under (`stop_serial`, `stop_sha256`, `stop_key_id`,
`stop_key_sha256`).

**Who is taken off the list.** Nothing more is done for them, nor what they had
asked for before and what is still being read, or waits: a pass, somebody else's
access closed, a test of bringing the model back, the file of a model. The server
looks at the list once more when it is about to do it.

**The pass.** One that is opened by a person who is on the list already changes
nothing of who they are, and is used up like any other: it had stayed good until
it ran out, for whoever else had read it. Opened during a move, a pass for the
same server changes how that is called, and ends nothing.

**The profile.** The configuration took a console under `cnsa`. The first owner
to join was then given the stop, and their Ed25519 key, once it was the
operator's, was one that the profile does not accept: nothing was released from
there on. It is refused at the start now (`Config.Validate`), a custodian's
console too.
