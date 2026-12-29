# ADR 0043 — The sentinel's arming is on the record

**Status:** Accepted, 2026-11-28. Extends ADR 0012, 0017, 0041 and 0042.

## Context

The primary's sentinel watches tripwires: paths nothing legitimate changes, and
commands that exit 0 while the machine is sound
([ADR 0012](0012-sentinel-and-policy-driven-failover.md)). With baselines taken
at every start, the watched machine would decide what is intact: a change made
while the sentinel was down would fire nothing.

## Decision

1. **The arming is written once.** `acpctl sentinel arm`, or the first `watch` in
   an outbox, arms every wire on what it finds and writes `arming.json`
   (`vault-genome/sentinel-arming/v1`): the sentinel's key ID, the time, and up
   to 1,024 wires, a path by its absolute name and digest, a probe by the words
   of its command. The sentinel signs it. One that attests writes it under its
   chip's report or not at all.

   The digest of a path covers its type, user, group, and mode with the setuid,
   setgid and sticky bits; a file's size and content; a symlink's target; every
   entry beneath a directory. For files and directories on Linux it also covers
   `security.capability`, `system.posix_acl_access` and
   `system.posix_acl_default`; a path whose attributes cannot be read is not
   armed. Other attributes are a probe's to watch.

   The arming is named by the SHA-256 of the record's canonical form without
   signature and report. It includes the time: arming again makes another arming.

2. **A start holds the wires to the record.** What changed while the sentinel was
   down fires at the first tick, as does a failing probe.

3. **A start changes nothing of the arming.** The sentinel does not start where
   the record does not verify; where it is gone and a seal record, a heartbeat or
   a compromise report is there; or with other wires than the record's. It is
   then silent, and silence is a trigger.

4. **The operator changes the arming, with `acpctl sentinel rearm`.** It arms the
   wires as they are now. The new record names the one it replaces, which is kept
   as `arming-<digest>.json`; a file that did not verify, as
   `arming-unverified-<sha256>.json` (the first 16 hex digits of each). An outbox
   that lost its record gets one the same way. `rearm` is refused unless the
   newest heartbeat says `stopped` without a halt (ADR 0045), or there is none; in
   an outbox a compromise report closed; and in one that holds neither an arming
   record nor a word of the sentinel, which `arm` is for.

5. **Every word names the arming, and the policy pins it.** The heartbeat (v3)
   and the compromise report (v2) carry its digest in `arming`. Under a policy
   with `sentinel_arming` (v4; `acpctl failover issue --sentinel-arming`) a word
   on another arming, or on none, is noted once and moves nothing: neither an
   authority's watch, nor the shares a custodian takes, nor the last word it reads
   at the standby (ADR 0042, decision 6). To them the sentinel is silent, and what
   it seals is set aside (ADR 0017). The seal record names no arming.

   The policy names none for the standby's own sentinel (ADR 0041). With a fleet
   it names each server's (ADR 0044).

6. **A start is held to the sentinel's last word,** its newest heartbeat and
   record. It does not start where

   - the heartbeat says that a wire fired, even with the report gone;
   - the generation the heartbeat names is gone, or its record is another;
   - the lineage does not show the re-dealing that either names under this policy
     (ADR 0042, decision 9);
   - the arming record is older than the heartbeat, and neither the one it names
     nor one that replaces that;
   - the heartbeat is another's, or is gone while generations are there. Nothing
     is sealed before the first heartbeat.

   Before a running sentinel writes a generation, it looks where its record goes.
   Its own complete record there counts as sealed. Anything else stops it with
   nothing written. One sentinel runs in an outbox at a time, by a system lock;
   a second is refused after ten seconds.

## What it assumes, and its limits

- **Root in the primary's guest** can sign and attest a new arming. Under a policy
  that names one, it keeps every wire as armed or is silent.
- **A policy that names no arming** counts a sentinel armed anew in an emptied
  outbox.
- **Changed and put back** while the sentinel is down, a wire fires nothing. The
  heartbeat's timeout bounds that time.
- **A whole outbox put back** starts and is silent: nobody counts a heartbeat
  whose number does not rise.
- **The watch's memory.** An authority keeps the last heartbeat it counted beside
  its audit log (ADR 0042, decision 5). Started again without that file, it may
  wait for a first word without end.

## Consequences

- The sentinel runs as a service that restarts by itself.
- A change to what a wire watches takes a stop, `rearm`, a policy and a start,
  within `stopped_grace_seconds`.
- Upgrade the authority and custodians before the primary: a release before
  0.15.0 reads neither these words nor a v4 policy.
- A policy without `sentinel_arming` is v1, v2 or v3 to the byte.
- Arming records are public, and show what is watched.

It rests on NIST SP 800-53 Rev. 5 SI-7(1), (6), (7) and (8), CM-3 and CM-5.

## Alternatives

- **Baselines taken at every start.** The machine under attack decides.
- **A rule to look before each restart.** It needs a person.
