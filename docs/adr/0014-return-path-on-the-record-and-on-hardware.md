# ADR 0014 — The Return Path on the record and on hardware

**Status:** Accepted, 2026-09-16. Amended by ADR 0015
([one binary drives the nine stages](0015-one-binary-drives-the-nine-stages.md)):
the events. Extended by ADR 0024
([vendor trust anchors pinned in the binary](0024-vendor-trust-anchors-pinned-in-the-binary.md)),
ADR 0025 ([any hardware](0025-any-hardware-rats-roles-not-cloud-adapters.md))
and ADR 0027
([the audit log in closed segments](0027-the-audit-log-in-closed-segments.md)).

## Context

On the Return Path the authority admits a worker, hands it the model side of a
genome and judges what comes back. Two things make that worth anything to an
auditor. Every decision is on a record they can verify, and stood there before
it took effect: doctrine invariant 08. And both ends prove what they run on with
their own hardware, not with a key read from a file.

## Decision

### Every decision is on the record first

`sagvd` keeps the log of the Return Path in the file that `audit.log_path`
names. It has the format, the hash chain and the signing key
(`keys.audit_signing`) of the cross-cloud log. Gate jobs cannot be served
without it. It is verified at every start, and a log that does not verify stops
the daemon.

Decisions about a job are events of the nine stages (ADR 0015), each with the
job's request, session and manifest. Two decisions are taken before any job is
there, and both are `TRUST_EVALUATED` with the outcome `deny`:

| What happened | What the record says |
| --- | --- |
| a peer's TLS or Return Path handshake was refused | the phase, the peer's address and TEE kind, the code and the reason |
| a peer's Evidence was too old for a job that waits | its measurement, the age and the bound |

A log that cannot take an event stops the decision. A job that the log did not
record is not queued: the API answers 503 with `audit_unavailable`. A candidate
that it did not record is not judged. A verdict that it did not record is not
shown, and the job fails with `audit_unavailable`.

`acpctl audit verify` checks the log under the key that `sagvd identity`
publishes. `acpctl audit query --json` prints every payload with its event.
`sagvd_audit_events_total{kind}` counts what was written.

### Both daemons attest with the hardware they run on

`sagvd` and `acp-compute` each take a `tee.provider`, their own TEE, and a
`tee.peer`, the one identity the other end has to prove. The simulated TEE runs
only under `tee.insecure_simulation: true`, and says so at start.

| `tee.peer.provider` | What the pin names beside the measurement |
| --- | --- |
| `gcp-sev-snp` | `amd_cert_chain_path`: AMD's ASK and ARK |
| `gcp-sev-snp-vtpm`, `azure-sev-snp`, `azure-cgpu` | that chain, and `pcr_digests`: the boots the peer may run |
| `aws-sev-snp` | the chain of a VLEK, ASVK and ARK |
| `gcp-tdx` | nothing: a quote chains to Intel's root |
| `simulated` | `public_key_path` |

A pin that lacks what its kind needs, or carries what belongs to another, is
refused at start. The verifier of each kind checks the Evidence to the vendor's
root and to the handshake's own challenge, which binds both nonces.

`sagvd identity` and `acp-compute identity` print what the other end pins: the
keys, the TEE kind and the measurement.

## Consequences

- An operator has two logs: the daemon's `audit.log_path` and the subcommands'
  `crosscloud.audit_log_path`. One process holds a log at a time, so the
  configuration refuses one path for both. `acpctl audit verify` reads either.
- The log holds digests, identifiers, measurements and verdicts. It holds
  nothing of a genome.
- The authority accepts one worker identity: every worker it serves shows the
  same TEE kind and measurement.
- Measured on AMD SEV-SNP with both ends attesting, and a worker without the
  chip refused and recorded ([C12](../../VERIFIABLE-CLAIMS.md#c12)).

## Alternatives

- **One log for the daemon and the subcommands.** A bbolt file has one writer:
  the subcommands could not run while the daemon is up.
- **A new kind of event for each step of the Return Path.** The kinds of the
  release side name these decisions already.
- **Trust recorded at the handshake.** A session opens before a job is chosen.
  The decision that matters is to hand a job to it, and it is recorded there,
  with the job.
