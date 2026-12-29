# ADR 0039 — The console: a person's hands on a deployment

**Status:** Accepted, 2026-10-30. Amended by ADR 0046 ([A person's console asks the
fleet's custodians](0046-a-persons-console-asks-the-fleets-custodians.md)): the
application's window, and a fleet.

## Context

The person who answers for a deployment has no terminal on the authority's host, and
should need none to see that the model is safe, to see what was done and by whom,
and to press stop. A dashboard on the server would answer the wrong question: a
server that is not well says that all is well too. The check is worth something when
the one who relies on it makes it, on their own computer, against the chip, with a
question the server could not have prepared for.

## Decision

1. **An application on the person's computer.** `vgconsole` is one Go binary for
   macOS, Windows and Linux. It serves its page on loopback, under a random token
   and a checked Host header, with nothing loaded from anywhere else. The program,
   not the page, carries out what a person ordered: a stop or a move goes on with
   the page closed, and how it ended is shown until the person closes it.

2. **One listener on the authority.** `console.listen_address` starts a mutual TLS
   1.3 listener in `sagvd`. Empty, the default, starts nothing. Its certificate is
   made at the first start and its key sealed to the host, so a restart keeps its
   identity. A person's key is checked against `people.json` in `console.dir`, not
   against a CA. A key on no list gets nothing past the door. The REST API stays on
   loopback.

3. **A pass.** `acpctl console invite` on the host, or an owner's console, makes a
   file for one person: the server's address, its pinned certificate, the chip's pin
   as the deployment's own worker holds it (`tee.peer`), the audit key and a
   single-use code, of which the server keeps the hash. The person's key is made on
   their computer. The server admits the first to open the pass, and a person who
   finds theirs used knows at once. No pass is made where no verifier can be built
   from the pin, where it has a setting that the authority's kind of TEE does not
   read, or where an outside Verifier appraises the authority.

4. **The check.** The console sends 32 random bytes. The listener answers with its
   state and the chip's evidence over the SHA-512 of a domain, the challenge, the
   listener's certificate and that state. The console verifies it by the daemons'
   own verifier code and believes nothing of the state before. So the answer is
   fresh, and is that listener's. Where the service of the chip's maker is silent,
   nothing is proved or disproved, and the page says so.

5. **The journal.** The listener serves the current segment from the daemon's open
   log, so nothing pauses. The console verifies each record's signature, under the
   audit key of the pass, and its link to the one before. The last record has to be
   the one the chip's answer named. How far it was verified is kept on the person's
   computer. So the page sees a journal that is damaged, or shorter than it was.

6. **People and roles.** The listener enforces the roles.

   | Role | May |
   | --- | --- |
   | `viewer` | look |
   | `operator` | also start a restore check, a gate job under `person:<name>` |
   | `owner` | also invite and remove people |
   | `peer` | another server, for the time of a move: ask the chip and hand over a model |

   What a person changes is a `CONSOLE_ACTION` event on the chain before it takes
   effect. If it cannot be written, nothing changes. It has the person's key beside
   the name (`by_key_hex`) and the stop list the server went by. Right before an act
   the server looks once more whether the person is on its list. The list's file,
   `people.json`, is read when the server starts.

7. **The emergency stop is ADR 0010's list.** The key that signs it is made on the
   first owner's computer. The server records the public half when they join. It
   takes a list from that person alone, under a name of its own (`sign_as`), and
   cannot make one. The first list, which stops nothing, the program signs by itself
   at the first check the server passes, and only where there never was one.
   - A stop waits for no check: a signed stop can do nothing but stop. To a server
     that is silent it goes out again for two minutes.
   - A lift goes to a server that has proved itself, and lifts the list the person
     saw.
   - Where the server's list cannot be read, or is refused as another server's, the
     holder signs the next one over the newest the server can show.
   - Where the server cannot tell who holds the stop, nobody else is given it
     (`stop_key_unreadable`).

8. **A planned move is a signed order, carried out by the source and proved by the
   target.** The holder of the stop signs it with the same key, after their computer
   has asked both chips. It names this server, this sealed model, that server and
   the pin it must show, and is good for fifteen minutes and one move. Then:
   1. The source asks the target's chip with a challenge of its own and verifies the
      answer under the pin in the order. Where the maker's service is silent it
      refuses the move (`target_unverified`).
   2. It sends the bundle, which is ciphertext, and wraps the model's key to the
      escrow key that answer names, whose private half is sealed to that chip.
   3. The key goes last. When the target says that it takes it, the source asks its
      stop list again, for the target's measurement too (`target_revoked`), records
      `model_released` and sends the key.
   4. The target asks its own stop before and after, then brings the model back by
      its own worker, under its own gate. That restore is the move's result.

   A stop at either end ends the move. Where the key had left by then, the person is
   told that it may have arrived (`key_on_its_way`). A model that arrived without
   its key opens nothing, and the next order goes on from there. A server hands over
   one model at a time (`move_under_way`).

9. **Plain words are a requirement, and a test.** No word on the page needs a
   technician: `cmd/vgconsole/console_test.go` holds every record kind, stage and
   refusal to that, in both languages. What a platform cannot prove is shown beside
   what it can.

## Consequences

- The host has one more port, in front of Go's TLS and the people list. `sagvd`
  gains no authority: the stop's key is not there, and the journal is what the log
  already says.
- The stop refuses key releases and gate jobs. It does not switch off a running
  model; in a fleet it does ([ADR 0045](0045-the-stop-halts-the-ring.md)).
- A move needs the old server alive and the same base model on both. It does not
  switch the clients over, and the old server keeps releasing until its holder stops
  it.
- The console's keys are Ed25519: a configuration with a console under `cnsa` is
  refused at the start. The other limits: [Console](../../KNOWN_ISSUES.md#console).
- Setup and screens: [The console](../operator/10_console.md). Measured on real
  machines, a move included: [C60](../../VERIFIABLE-CLAIMS.md#c60).

## Alternatives

- **Electron or Tauri.** They bring dependencies this repository's allow-list
  refuses, and a runtime nobody here has reviewed.
