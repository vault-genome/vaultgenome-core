// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later
//
// Package audit_event defines the AuditEvent canonical contract: the record
// of an authority's decision, and of what the decision rests on.
//
// The audit log is a part of the decision (invariant 8, ADR 0004). An event
// is on the log before what it records is told to the caller: a release
// decision, a disclosure, a refused key release. The findings of a
// validation that does not pass are recorded before its ValidationResult is
// returned.
//
// The events make a log that is only appended to, each holding the hash of
// the one before it. internal/audit/chain writes and checks the chain. This
// package holds the shape of one record.
package audit_event

import (
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
)

const (
	// SchemaVersionMin is 1: every reader verifies the events of every
	// earlier version. A reader refuses an event of a later version than
	// its own. It does not know the kinds that came with it, and an event
	// left out in silence would break the audit-first-class invariant.
	SchemaVersionMin uint16 = 1

	// SchemaVersionCurrent is what this build writes, and SchemaVersionMax
	// the latest it reads. The shape of the record is one for all versions
	// but for alg. What each version knows beyond the one before it:
	//
	//   - v2: KindDisclosureReceived and KindReconstitutionDecided.
	//   - v3: KindRecvValidationStarted and KindRecvValidationCompleted.
	//   - v4: the four kinds of a restore across clouds (ADR 0006).
	//   - v5: KindKeyReleaseDenied (ADR 0010).
	//   - v6: KindFailoverDecided (ADR 0012).
	//   - v7: KindAuditSegmentClosed (ADR 0027).
	//   - v8: the optional field alg, the signature suite of the event
	//     (ADR 0031). It is absent for ed25519, which every event before
	//     v8 is signed under, and named for ecdsa-p384-sha384 and
	//     ml-dsa-87.
	//   - v9: KindConsoleAction (ADR 0039).
	//   - v10: KindChainContinued (ADR 0041).
	//   - v11: the eight kinds of a custodian's log, and
	//     KindPolicyInForce, which every host that runs a failover policy
	//     writes (ADR 0042).
	SchemaVersionMax     uint16 = 11
	SchemaVersionCurrent uint16 = 11

	// HashSize is the length in bytes of PrevHash and Hash (SHA-256).
	HashSize = 32
)

// Kind enumerates the event types. The list is fixed for a SchemaVersion:
// a new kind comes with a new version (see the SchemaVersion constants
// above).
//
// Kinds are partitioned into two families:
//
//   - Release-side (v1, stages 1–8 + incident arcs): the Vault's
//     terminal-authority audit slots — REQUEST_RECEIVED through
//     INCIDENT_TERMINATED.
//   - Receive-side (v2 and v3): the slots of a recipient that takes the
//     disclosures of a genome, validates what they reassemble to and
//     decides — DISCLOSURE_RECEIVED, RECONSTITUTION_DECIDED,
//     RECV_VALIDATION_STARTED and RECV_VALIDATION_COMPLETED. No program
//     writes them. They are part of schema versions 2 and 3, so every
//     reader knows them.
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

	// Receive-side Kinds (SchemaVersion 2 and 3). No program writes them;
	// every reader knows them.
	//
	// KindDisclosureReceived records that the recipient accepted one
	// DisclosureMessage.
	KindDisclosureReceived Kind = "DISCLOSURE_RECEIVED"

	// KindReconstitutionDecided records the recipient's terminal decision:
	// it accepts the genome, or it does not and why.
	KindReconstitutionDecided Kind = "RECONSTITUTION_DECIDED"

	// KindRecvValidationStarted and KindRecvValidationCompleted open and
	// close the recipient's own validation. They are distinct from the
	// VALIDATION_* kinds, so a release verdict and a receive verdict are
	// told apart at the Kind level.
	KindRecvValidationStarted   Kind = "RECV_VALIDATION_STARTED"
	KindRecvValidationCompleted Kind = "RECV_VALIDATION_COMPLETED"

	// The kinds of a restore across clouds (v4, ADR 0006), all on the
	// release side. A restore puts them on the log in this order:
	//
	//   1. KindCrossCloudHandshakeInitiated, before the handshake request
	//      is sent to the destination. It holds the decision, the
	//      destination's TEE kind and endpoint, and the hash of the
	//      handshake nonce: the log shows that the flow began, whatever
	//      the destination answers.
	//
	//   2. KindCrossCloudAttestationVerified, after the destination's
	//      Evidence verified and before the KeyReleasePolicy is asked. It
	//      holds the verified measurement, which is the one the policy is
	//      asked about.
	//
	//   3. KindKeyReleaseAuthorized, after the policy allowed the release
	//      and before the KeyReleaseToken is sent. It holds the
	//      destination's measurement, the IDs of the keys released and the
	//      policy's version.
	//
	//   4. KindCrossCloudRestoreCompleted, after the destination's signed
	//      receipt verified (ADR 0011). It holds the digests of the
	//      restored genome and the gate's verdict.
	KindCrossCloudHandshakeInitiated  Kind = "CROSS_CLOUD_HANDSHAKE_INITIATED"
	KindCrossCloudAttestationVerified Kind = "CROSS_CLOUD_ATTESTATION_VERIFIED"
	KindKeyReleaseAuthorized          Kind = "KEY_RELEASE_AUTHORIZED"
	KindCrossCloudRestoreCompleted    Kind = "CROSS_CLOUD_RESTORE_COMPLETED"

	// KindKeyReleaseDenied (v5, ADR 0010) closes a cross-cloud flow that
	// did not release: the destination could not prove its key or its
	// TEE, the operator's policy (allow-list, operator stop) refused it,
	// or a custodian releases no share of the key it is assembling (ADR
	// 0042, decision 6). Appended BEFORE the refusal is returned, so every
	// flow that began with KindCrossCloudHandshakeInitiated and reached a
	// decision ends with exactly one of KEY_RELEASE_AUTHORIZED or
	// KEY_RELEASE_DENIED. Pins the stage, the reason and the policy
	// version (which carries the operator-stop serial).
	KindKeyReleaseDenied Kind = "KEY_RELEASE_DENIED"

	// KindFailoverDecided (v6, ADR 0012) records the release authority's
	// decision on a failover trigger (a compromise report from the primary's
	// sentinel, a lost heartbeat, or an announced stop that outlasted its
	// time) under the operator-signed failover policy in force: fail over
	// (to the standby the policy names, with the genome it chose) or decline
	// (and why). Appended BEFORE any key moves; a failover then continues as
	// an ordinary cross-cloud release under the decision ID it names, so the
	// handshake, attestation, authorisation and restore that follow link
	// back to it. The one release authority decides at most one failover
	// under a policy's serial, since the whole key goes with it. A
	// custodian's decision that comes to nothing is closed by
	// KindFailoverNotCompleted.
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

	// OccurredAt is when the authority made the event, by its own clock.
	OccurredAt time.Time `json:"occurred_at"`

	// SessionID, ManifestID, RequestID — correlators. Any may be empty if
	// not applicable to the event kind.
	SessionID  ids.SessionID  `json:"session_id,omitempty"`
	ManifestID ids.ManifestID `json:"manifest_id,omitempty"`
	RequestID  ids.RequestID  `json:"request_id,omitempty"`

	// Payload is the event's body. It is opaque here: the package that
	// writes a kind defines its form.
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
