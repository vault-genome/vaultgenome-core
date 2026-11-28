// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Package audit_event defines the AuditEvent canonical contract —
// the structured, binder-attached evidence record of an authority decision.
//
// # Doctrinal role
//
// Audit is first-class, not a log line. Every authority decision emits
// AuditEvent records BEFORE the decision becomes visible to its callers.
// VALIDATION_FINDING events in particular must be written before a fail or
// conditional_fail ValidationResult is returned — un-evidenced decisions
// are not governed decisions (docs/doctrine/validation-thresholds.md §9).
//
// AuditEvent records form a hash-chained append-only log. The chain is
// implemented in /internal/audit/chain; this contract is the record shape.
//
// Canonical term: "Audit Event" — docs/doctrine/terminology.md §2, §3.
package audit_event

import (
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
)

const (
	// SchemaVersionMin is held at 1 to keep v1 readers compatible with v1
	// writers. v2 readers MUST be able to consume v1 events; a v1 reader
	// that encounters a v2 event MUST refuse — the new Kind values added
	// at v2 are uninterpretable by a v1 reader, and silently dropping
	// them would break the receive-side audit-first-class invariant.
	SchemaVersionMin uint16 = 1

	// SchemaVersionCurrent / SchemaVersionMax bumped three times:
	//   v1 → v2: Stage F.2 added KindDisclosureReceived and
	//            KindReconstitutionDecided.
	//   v2 → v3: Stage G added KindRecvValidationStarted and
	//            KindRecvValidationCompleted — the audit slots for the
	//            receive-side validator's operational-only dimension
	//            verdict. The struct shape is unchanged; this is purely
	//            a Kind-set extension.
	//   v3 → v4: Phase 4 added four cross-cloud KMS-mediated restore
	//            kinds — KindCrossCloudHandshakeInitiated,
	//            KindCrossCloudAttestationVerified,
	//            KindKeyReleaseAuthorized, KindCrossCloudRestoreCompleted.
	//            These are emitted by the new internal/vault/kms
	//            Coordinator package. Struct shape unchanged.
	//   v4 → v5: ADR 0010 added KindKeyReleaseDenied, so a refused
	//            key release is on the record as a decision of its own,
	//            not only as the absence of an authorisation. Struct
	//            shape unchanged.
	//   v5 → v6: ADR 0012 added KindFailoverDecided: the release
	//            authority's decision, under an operator-signed failover
	//            policy, to move a genome to the standby — or to decline.
	//            Struct shape unchanged.
	//   v6 → v7: ADR 0027 added KindAuditSegmentClosed: the daemon's
	//            record, as the first event of a fresh segment of its
	//            log, of the segment it closed — name, indices, tip,
	//            length and SHA-256 of the archived file. Struct shape
	//            unchanged.
	//   v7 → v8: ADR 0031 added the optional alg field beside
	//            signing_key_id and signature: the signature suite the
	//            event was signed under, absent for ed25519 (what every
	//            event before v8 carried) and named for
	//            ecdsa-p384-sha384 and ml-dsa-87. Kind set unchanged.
	//            A v7 reader refuses a v8 event; a v8 reader verifies
	//            every earlier event as it did.
	//   v8 → v9: ADR 0039 added KindConsoleAction: what a person did
	//            through the console — joined, was removed, set or lifted
	//            the emergency stop — on the record before it takes
	//            effect. Struct shape unchanged.
	//   v9 → v10: ADR 0041 added KindChainContinued: the release
	//            authority's record that the standby of a failover went
	//            on by itself — the generation after the one released,
	//            sealed under the sentinel key and the TEE the operator's
	//            policy names for the standby. Struct shape unchanged.
	//   v10 → v11: ADR 0042 added eight kinds of a custodian's log: a
	//            share held, a share destroyed, a fault found in what
	//            it was dealt, a failover that was not completed, a
	//            custodian held lost, a custodian held lost no longer,
	//            the shares dealt anew, and the set of custodians
	//            changed. Struct shape unchanged.
	// See docs/doctrine/bootstrap-contracts.md §5 (contract-frozen
	// discipline), the Stage F.2 / Stage G doctrine notes in
	// docs/internal/status-journal.md, ADR 0006 (cross-cloud KMS-mediated
	// restore) and ADR 0010 (operator stop and recorded refusals).
	SchemaVersionMax     uint16 = 11
	SchemaVersionCurrent uint16 = 11

	// HashSize is the length in bytes of PrevHash and Hash (SHA-256).
	HashSize = 32
)

// Kind enumerates the event types. The list is frozen at any given
// SchemaVersion; new kinds require a schema-version bump (see the
// SchemaVersion constants above) and a migration plan.
//
// Kinds are partitioned into three families:
//
//   - Release-side (v1, stages 1–8 + incident arcs): the Vault's
//     terminal-authority audit slots — REQUEST_RECEIVED through
//     INCIDENT_TERMINATED.
//   - Receive-side envelope/decision (v2, Stage F): the recipient
//     environment's bootstrap-and-reconstitution audit slots —
//     DISCLOSURE_RECEIVED and RECONSTITUTION_DECIDED. See
//     docs/doctrine/bootstrap-contracts.md.
//   - Receive-side validator (v3, Stage G): the receive-side
//     operational-only validator's audit slots — RECV_VALIDATION_STARTED
//     and RECV_VALIDATION_COMPLETED. These are distinct from the
//     release-side VALIDATION_* kinds because an observer cross-checking
//     the two sides' ledgers must be able to tell release verdicts and
//     receive verdicts apart at the Kind level.
//   - The three families share the AuditEvent envelope contract but are
//     written into separate hash-chained logs (release-side chain vs
//     receive-side chain). The shared envelope keeps the schema small
//     and the cross-side cross-checks straightforward.
type Kind string

const (
	// Release-side Kinds (SchemaVersion 1).
	KindRequestReceived      Kind = "REQUEST_RECEIVED"
	KindTrustEvaluated       Kind = "TRUST_EVALUATED"
	KindSessionIssued        Kind = "SESSION_ISSUED"
	KindSessionInvalidated   Kind = "SESSION_INVALIDATED"
	KindDisclosureAuthorized Kind = "DISCLOSURE_AUTHORIZED"
	KindManifestIssued       Kind = "MANIFEST_ISSUED"
	KindCandidateReceived    Kind = "CANDIDATE_RECEIVED"
	KindValidationStarted    Kind = "VALIDATION_STARTED"
	KindValidationDimension  Kind = "VALIDATION_DIMENSION_EVALUATED"
	KindValidationFinding    Kind = "VALIDATION_FINDING"
	KindValidationCompleted  Kind = "VALIDATION_COMPLETED"
	KindReleaseDecided       Kind = "RELEASE_DECIDED"
	KindIncidentDetected     Kind = "INCIDENT_DETECTED"
	KindIncidentTerminated   Kind = "INCIDENT_TERMINATED"

	// Receive-side Kinds (SchemaVersion 2). Added in Stage F.2 to make
	// receive-side audit a first-class artifact, mirroring release-side
	// invariant #8. See docs/doctrine/bootstrap-contracts.md §2.2 and §2.3.
	//
	// KindDisclosureReceived records the bootstrap orchestrator's
	// acceptance of one DisclosureMessage as a ReceivedDisclosure. The
	// audit record MUST be appended BEFORE the ReceivedDisclosure is
	// surfaced to the caller — the same audit-event-before-message-surface
	// discipline the StagedSequencer applies on the release side.
	KindDisclosureReceived Kind = "DISCLOSURE_RECEIVED"

	// KindReconstitutionDecided records the receive-side terminal
	// ReconstitutionDecision (accept / reassembly_failed / validation_failed).
	// It is the receive-side mirror of KindReleaseDecided and is bound
	// one-to-one to a ReconstitutionDecision via AuditEventID.
	KindReconstitutionDecided Kind = "RECONSTITUTION_DECIDED"

	// Receive-side validator Kinds (SchemaVersion 3). Added in Stage G
	// to bind the receive-side operational-only validator's verdict
	// into the receive-side audit chain. The release-side validator
	// emits VALIDATION_STARTED / VALIDATION_DIMENSION_EVALUATED /
	// VALIDATION_FINDING / VALIDATION_COMPLETED into the release-side
	// chain; the receive-side validator emits only the two terminal
	// markers (start + complete) because its dimension set is a
	// singleton — operational. Per-finding records live inside the
	// completed payload's DimensionVerdict.Details; no separate FINDING
	// kind is introduced.
	//
	// KindRecvValidationStarted is appended BEFORE the validator begins
	// running its six sub-checks. It pins the BootstrapManifest ID,
	// ManifestID, SessionID, and PolicyVersion into the audit chain so
	// an observer can replay the pre-flight binding without seeing the
	// verdict payload itself.
	KindRecvValidationStarted Kind = "RECV_VALIDATION_STARTED"

	// KindRecvValidationCompleted is appended AFTER the validator
	// finalises the DimensionVerdict and BEFORE the verdict is surfaced
	// to the orchestrator (which consumes it to drive MarkValidated or
	// MarkValidationFailed). Its payload carries the ValidationResult
	// ID, overall verdict, and score so cross-ledger observers can
	// confirm the receive-side outcome matches what the decision record
	// cites under ValidationResultID.
	KindRecvValidationCompleted Kind = "RECV_VALIDATION_COMPLETED"

	// Cross-cloud KMS-mediated restore Kinds (SchemaVersion 4). Added
	// in Phase 4 to bind cross-cloud authority decisions into the
	// release-side audit chain. Each cross-cloud restore emits four
	// kinds in strict order:
	//
	//   1. KindCrossCloudHandshakeInitiated — appended BEFORE the
	//      handshake request is dispatched to the destination. Pins
	//      DecisionID, DestinationTEEKind, DestinationEndpoint, and the
	//      handshake nonce into the audit chain so an observer can
	//      verify the cross-cloud flow began without seeing the
	//      destination's response.
	//
	//   2. KindCrossCloudAttestationVerified — appended AFTER local
	//      verification of the destination's Evidence (via the
	//      tee.Registry-resolved verifier) and BEFORE the
	//      KeyReleasePolicy is consulted. Pins the verified
	//      DestinationMeasurement so cross-ledger observers can
	//      confirm the policy decision was made against the same
	//      measurement that was attested.
	//
	//   3. KindKeyReleaseAuthorized — appended AFTER policy approval
	//      and BEFORE the KeyReleaseToken is dispatched. Pins the
	//      destination measurement, the set of KeyIDs released, and
	//      the policy version applied. This is the audit-first-class
	//      slot for the new authority decision introduced by Phase 4
	//      (key release across vendor TEEs).
	//
	//   4. KindCrossCloudRestoreCompleted — appended AFTER the
	//      destination signals successful restore via out-of-band
	//      confirmation. Pins the byte hash of the restored genome
	//      and the destination's local validation outcome.
	//
	// All four kinds are release-side; the receive-side chain records
	// its existing KindDisclosureReceived / KindRecvValidationStarted /
	// KindRecvValidationCompleted / KindReconstitutionDecided as today
	// — the cross-cloud handshake adds NO new receive-side kinds
	// because the receive-side decision points are unchanged (DEKs are
	// simply unwrapped before disclosure messages flow).
	//
	// See ADR 0006 (cross-cloud KMS-mediated restore) §"Audit Kinds (v4)"
	// and §"Detailed Design — Protocol Flow".
	KindCrossCloudHandshakeInitiated  Kind = "CROSS_CLOUD_HANDSHAKE_INITIATED"
	KindCrossCloudAttestationVerified Kind = "CROSS_CLOUD_ATTESTATION_VERIFIED"
	KindKeyReleaseAuthorized          Kind = "KEY_RELEASE_AUTHORIZED"
	KindCrossCloudRestoreCompleted    Kind = "CROSS_CLOUD_RESTORE_COMPLETED"

	// KindKeyReleaseDenied (v5, ADR 0010) closes a cross-cloud flow that
	// did not release: the destination could not prove its key or its
	// TEE, or the operator's policy (allow-list, operator stop) refused
	// it. Appended BEFORE the refusal is returned, so every flow that
	// began with KindCrossCloudHandshakeInitiated and reached a decision
	// ends with exactly one of KEY_RELEASE_AUTHORIZED or
	// KEY_RELEASE_DENIED. Pins the stage, the reason and the policy
	// version (which carries the operator-stop serial).
	KindKeyReleaseDenied Kind = "KEY_RELEASE_DENIED"

	// KindFailoverDecided (v6, ADR 0012) records the release authority's
	// decision on a failover trigger — a compromise report or a lost
	// heartbeat from the primary's sentinel — under the operator-signed
	// failover policy in force: fail over (to the standby the policy names,
	// with the genome it chose) or decline (and why). Appended BEFORE any
	// key moves; a failover then continues as an ordinary cross-cloud
	// release under the decision ID it names, so the handshake, attestation,
	// authorisation and restore that follow link back to it. At most one
	// failover is decided per policy serial.
	KindFailoverDecided Kind = "FAILOVER_DECIDED"
	// KindAuditSegmentClosed (v7, ADR 0027) is the first event of every
	// segment of a daemon's log after the first: the segment it closed —
	// the archive's file name, the indices of its first and last events,
	// its tip, its length and the SHA-256 of the file. Appended under the
	// chain's lock before any other writer, so that the live file alone
	// names the file it continues and what that file must hash to.
	KindAuditSegmentClosed Kind = "AUDIT_SEGMENT_CLOSED"

	// KindConsoleAction is what a person did through the console (ADR
	// 0039): who, what and the list or key it concerned, written before
	// the change takes effect.
	KindConsoleAction Kind = "CONSOLE_ACTION"

	// KindChainContinued (v10, ADR 0041) is what the release authority saw
	// after a failover it carried out: the standby's own sentinel sealed
	// the generation after the one released. The record verified under the
	// sentinel key the operator's policy names for the standby, carried a
	// report of the standby's TEE at a measurement the policy pins, named
	// the released bundle as its parent, and its bundle and escrow envelope
	// checked out. It names the failover's decision ID. It releases
	// nothing and decides nothing: no key moves under it.
	KindChainContinued Kind = "CHAIN_CONTINUED"

	// The kinds of a custodian's log (v11, ADR 0042). A custodian is a
	// release authority that holds shares of genome keys, never a key;
	// its decision on a trigger is a FAILOVER_DECIDED and its release of
	// a share a KEY_RELEASE_AUTHORIZED, as a single authority's are.

	// KindKeyShareHeld: the custodian opened the envelope the sentinel
	// dealt it for a generation and its share checked against the
	// commitments of that generation's seal record — the record under
	// the sentinel key the policy names and the chip the policy pins.
	// From this event the custodian answers for that share.
	KindKeyShareHeld Kind = "KEY_SHARE_HELD"
	// KindKeyShareDestroyed: the custodian destroyed its share of a
	// generation — one the policy no longer has it keep, or one of a
	// sharing that a new dealing replaced. Appended before the share
	// is destroyed.
	KindKeyShareDestroyed Kind = "KEY_SHARE_DESTROYED"
	// KindCustodyFault: something a custodian was dealt, or was sent in
	// a dealing, does not check — a share against its commitments, an
	// envelope that is not for it, a dealer's message against what the
	// dealer signed — with who signed it and what was wrong; or the
	// custodian judged the accusation of another member, and names
	// whichever of the two is wrong: the dealer, or the member that
	// accused it. Nothing is put in force on a fault.
	KindCustodyFault Kind = "CUSTODY_FAULT"
	// KindFailoverNotCompleted: a custodian's decision to fail over ran
	// out its life, as the policy names it, with no restore confirmed —
	// fewer custodians than the threshold decided, or the standby did
	// not restore in time. The decision is closed by this record, and
	// the custodian watches again: what spends a policy for it is a
	// restore it confirmed (decision 5).
	KindFailoverNotCompleted Kind = "FAILOVER_NOT_COMPLETED"
	// KindCustodianLost: this custodian holds another custodian lost —
	// not heard from for longer than the policy says, or removed by the
	// operator's signature: its stop list, which the record names by
	// serial and digest. One such record starts nothing; as many as
	// the threshold, by custodians of the set in force, are the
	// decision to replace it.
	KindCustodianLost Kind = "CUSTODIAN_LOST"
	// KindCustodianHeard: this custodian holds another lost no longer —
	// that one answered it again; this custodian was started again and
	// counts the other's silence from its start; a re-dealing replaced
	// that one; or the operator's newer stop list, which the record
	// names, no longer removes it. It ends the KindCustodianLost before
	// it of the same custodian, and what it stands on is said in full on
	// the log. A holding on silence is of one run; one on the operator's
	// removal is not ended by an answer, nor by a restart.
	KindCustodianHeard Kind = "CUSTODIAN_HEARD"
	// KindKeySharesRedealt: this custodian opened a re-dealing, dealt
	// its shares of the generations named anew to the members of a new
	// set, or checked and accepted what the dealers sent it: its payload
	// names the act. No key is assembled.
	KindKeySharesRedealt Kind = "KEY_SHARES_REDEALT"
	// KindCustodySetChanged: a re-dealing stands for this custodian — it
	// saw the acceptances of the dealers' openings by every member of the
	// new set, its own among them —, or it put the new shares of the
	// generations named in force in the re-dealing that stands, on the
	// acceptances of every member for them. Appended before a share of a
	// sharing they replace, or of another re-dealing, is destroyed.
	KindCustodySetChanged Kind = "CUSTODY_SET_CHANGED"
	// KindPolicyInForce: this host was started under the failover policy
	// the record names — by serial and digest —, the first time its log
	// names that policy so. A start under a policy of a lower serial than
	// one its log shows it ran under is refused: an older signed policy
	// file put back does not take the place of a newer one.
	KindPolicyInForce Kind = "POLICY_IN_FORCE"
)

// AuditEvent is one record in the hash-chained audit log.
type AuditEvent struct {
	SchemaVersion uint16           `json:"schema_version"`
	EventID       ids.AuditEventID `json:"event_id"`

	Kind Kind `json:"kind"`

	// OccurredAt is the vault-side monotonic timestamp projected to wall-clock.
	OccurredAt time.Time `json:"occurred_at"`

	// SessionID, ManifestID, RequestID — correlators. Any may be empty if
	// not applicable to the event kind.
	SessionID  ids.SessionID  `json:"session_id,omitempty"`
	ManifestID ids.ManifestID `json:"manifest_id,omitempty"`
	RequestID  ids.RequestID  `json:"request_id,omitempty"`

	// Payload is the event-kind-specific structured body. Stage C stores
	// it as an opaque byte slice so the contract shape is stable; Stage D
	// introduces one typed body per Kind.
	Payload []byte `json:"payload"`

	// PrevHash is the SHA-256 of the prior event's canonical-form bytes.
	// The chain's genesis entry has PrevHash of 32 zero bytes.
	PrevHash []byte `json:"prev_hash"`

	// Hash is the SHA-256 of this event's canonical-form bytes
	// (including PrevHash, excluding Signature).
	Hash []byte `json:"hash"`

	SigningKeyID ids.KeyID `json:"signing_key_id"`
	// Alg is the signature suite the signature was made under (ADR
	// 0031): absent for ed25519, the suite id otherwise.
	Alg       crypto.SignatureSuite `json:"alg,omitempty"`
	Signature []byte                `json:"signature"`
}
