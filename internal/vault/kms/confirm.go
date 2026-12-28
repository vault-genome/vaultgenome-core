// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package kms

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	krt "github.com/vault-genome/vaultgenome-core/internal/contracts/key_release_token"
	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/genome/receipt"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// ReceiptFetcher fetches a destination's signed restore receipt.
// HTTPTransport implements it.
type ReceiptFetcher interface {
	FetchRestoreReceipt(ctx context.Context, endpoint string, kid ids.KeyID) (receipt.Signed, error)
}

// failedOrNot is what an answer of the destination in place of a receipt
// comes to: final — the restore failed — when it carries the TEE's word on
// that, which verifies under the destination's TEE family, is signed by
// the measurement the key was released to and names the key asked of;
// and otherwise what it was, an Operational error the source meets by
// asking again until its decision closes.
func (c *Coordinator) failedOrNot(err error, verifier tee.Verifier, rel AuthorizedRelease, req ConfirmRequest) error {
	var failed *RestoreFailed
	if !errors.As(err, &failed) {
		return onItsAnswer(err)
	}
	f, m, verr := receipt.VerifyFailure(failed.Signed, verifier)
	switch {
	case verr != nil:
		return onItsAnswer(shared_errors.Operational(shared_errors.CodeResourceExhausted,
			fmt.Sprintf("kms.ConfirmRestore: the destination says its restore failed, and its TEE's word on that does not verify (%v): no word", verr), err))
	case !bytes.Equal(m, rel.DestinationMeasurement):
		return onItsAnswer(shared_errors.Operational(shared_errors.CodeResourceExhausted,
			fmt.Sprintf("kms.ConfirmRestore: the failure beside the destination's answer is signed by TEE measurement %x, and the key was released to %x: no word", []byte(m), rel.DestinationMeasurement), err))
	case f.KeyID != string(req.KeyID):
		return onItsAnswer(shared_errors.Operational(shared_errors.CodeResourceExhausted,
			fmt.Sprintf("kms.ConfirmRestore: the failure beside the destination's answer is of key %q, not %q: no word", f.KeyID, req.KeyID), err))
	}
	return onItsTEE(shared_errors.Integrity(receipt.CodeRestoreFailed, "kms.ConfirmRestore: under the destination's TEE: restore failed: "+f.Reason, nil))
}

// AuthorizedRelease is what the audit log recorded when a key release was
// authorized. A restore confirmation is checked against these facts and
// nothing else: the destination's receipt has to agree with them.
type AuthorizedRelease struct {
	DecisionID             ids.DecisionID
	RequestID              ids.RequestID
	TokenID                ids.DecisionID
	DestinationKind        tee.Provider
	DestinationMeasurement []byte
	KeyIDs                 []ids.KeyID
	// Shares, when what was released is a custodian's shares of those keys
	// and not the keys (ADR 0042): which share of which sharing.
	Shares []ReleasedShare
	// Ring, when the shares were released in a turn of a fleet's ring (ADR
	// 0044, decision 2): that turn. The receipt of the restore has to name
	// the same.
	Ring          *krt.Ring
	PolicyVersion string
	AuthorizedAt  time.Time
	AuditID       ids.AuditEventID
}

// shares returns the shares of key kid this release was of — one of each
// sharing the custodian released —; none when the release was of whole
// keys.
func (r AuthorizedRelease) shares(kid ids.KeyID) ([]ReleasedShare, error) {
	if len(r.Shares) == 0 {
		return nil, nil
	}
	var out []ReleasedShare
	for _, s := range r.Shares {
		if s.KeyID == kid {
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return nil, shared_errors.Integrity(shared_errors.CodeCrossFieldInconsistent,
			fmt.Sprintf("kms.ConfirmRestore: the recorded release under decision %q is of shares and names none of key %q", r.DecisionID, kid), nil)
	}
	return out, nil
}

// AuthorizedReleases returns every release the audit log records, the
// latest first. Pass the events of a log that has been verified.
func AuthorizedReleases(events []audit_event.AuditEvent) ([]AuthorizedRelease, error) {
	var out []AuthorizedRelease
	for i := len(events) - 1; i >= 0; i-- {
		e := events[i]
		if e.Kind != audit_event.KindKeyReleaseAuthorized {
			continue
		}
		var p keyReleaseAuthorizedPayload
		if err := json.Unmarshal(e.Payload, &p); err != nil {
			return nil, shared_errors.Integrity(shared_errors.CodeFieldValueInvalid,
				fmt.Sprintf("kms.AuthorizedReleases: audit event %s does not decode", e.EventID), err)
		}
		out = append(out, AuthorizedRelease{
			DecisionID:             p.DecisionID,
			RequestID:              p.RequestID,
			TokenID:                p.TokenID,
			DestinationKind:        p.DestinationKind,
			DestinationMeasurement: p.DestinationMeasurement,
			KeyIDs:                 p.KeyIDs,
			Shares:                 p.Shares,
			Ring:                   p.Ring,
			PolicyVersion:          p.PolicyVersion,
			AuthorizedAt:           p.AuthorizedAt,
			AuditID:                e.EventID,
		})
	}
	return out, nil
}

// FindAuthorizedRelease returns the release the audit log recorded for
// decisionID — the latest, if the decision was released more than once.
// Pass the events of a log that has been verified.
func FindAuthorizedRelease(events []audit_event.AuditEvent, decisionID ids.DecisionID) (AuthorizedRelease, error) {
	all, err := AuthorizedReleases(events)
	if err != nil {
		return AuthorizedRelease{}, err
	}
	for _, rel := range all {
		if rel.DecisionID == decisionID {
			return rel, nil
		}
	}
	return AuthorizedRelease{}, shared_errors.Authority(shared_errors.CodeRequiredFieldMissing,
		fmt.Sprintf("kms.FindAuthorizedRelease: the audit log records no authorized release for decision %q", decisionID), nil)
}

// ExpectedGenome is the genome the operator released the key for, read
// from the bundle they hold. With it, ConfirmRestore also requires the
// destination to have restored exactly that genome.
//
// A custodian holds the sentinel's signed record of a generation and not
// its bundle (ADR 0042): it expects the bundle and the payload the record
// names and leaves TreeSHA256 empty, which is then not compared. The
// bundle's digest is always required: it is what says which genome.
type ExpectedGenome struct {
	BundleSHA256  string // hex, of the bundle file
	PayloadSHA256 string // "sha256:<hex>", from its header
	TreeSHA256    string // hex: tree.Digest(tree.Files(header)); may be empty
}

// FindAuthorizedReleaseOf is FindAuthorizedRelease for a decision under
// which more than one release was made: it returns the latest that
// released kid, or a share of it. A custodian may release its shares of
// more than one generation under one decision (ADR 0042, decision 6), and
// confirms the restore of the one that was assembled.
func FindAuthorizedReleaseOf(events []audit_event.AuditEvent, decisionID ids.DecisionID, kid ids.KeyID) (AuthorizedRelease, error) {
	all, err := AuthorizedReleases(events)
	if err != nil {
		return AuthorizedRelease{}, err
	}
	for _, rel := range all {
		if rel.DecisionID == decisionID && slices.Contains(rel.KeyIDs, kid) {
			return rel, nil
		}
	}
	return AuthorizedRelease{}, shared_errors.Authority(shared_errors.CodeRequiredFieldMissing,
		fmt.Sprintf("kms.FindAuthorizedReleaseOf: the audit log records no authorized release of key %q for decision %q", kid, decisionID), nil)
}

// ConfirmRequest asks for a released genome's restore to be confirmed.
type ConfirmRequest struct {
	Release             AuthorizedRelease
	DestinationEndpoint string
	// Verifier, when set, is what the receipt's Evidence is held to, in
	// place of the registry's verifier for the destination's kind: the
	// verifier of the one machine the share was released to
	// (CoordinationRequest.Verifier).
	Verifier tee.Verifier
	KeyID    ids.KeyID
	Expect   *ExpectedGenome
	// RequireGate, when set (receipt.GateEquivalent or receipt.GateExact),
	// requires the destination to have gated the restored model and the
	// verdict to be at least that.
	RequireGate string
	SessionID   ids.SessionID
	ManifestID  ids.ManifestID

	// Own, with a Release of a share (ADR 0042, decision 5), answers for a
	// release the receipt names under this authority's index or signing
	// key and that is not Release itself: the recorded release it is, or
	// why it does not count. A custodian may have released its share of a
	// key more than once — it was started again, or an earlier decision of
	// its own ran out — and the destination's receipt names the one release
	// the share it used came by. What Own returns is held to the receipt in
	// every part, as Release is. Nil: only Release counts. An error refuses
	// the receipt; one of the Operational category says that the restore is
	// none to confirm yet, and the receipt is asked for again.
	Own func(named receipt.Release) (AuthorizedRelease, error)

	// SteppedBack, with a Release of a share, holds what the receipt says
	// of the generations the destination stepped back from (ADR 0042,
	// decision 6) to what this authority knows: its policy — how many
	// custodians send a destination back, and who they are — and its own
	// record, for a refusal the receipt names as its own. An error refuses
	// the receipt, or puts it off, as one of Own's does. A receipt that
	// names a step back is refused when SteppedBack is nil: nothing was
	// given to hold it to.
	SteppedBack func(back []receipt.SteppedBack) error
}

// ConfirmResult is a confirmed restore.
type ConfirmResult struct {
	Receipt       receipt.Receipt
	ReceiptSHA256 []byte
	// MatchedOperatorBundle is true when the request carried an
	// ExpectedGenome and the receipt matched it.
	MatchedOperatorBundle bool
	// ShareUsed, for a release of a share (ADR 0042), says whether the
	// share was among those the destination assembled the key from: a key
	// needs only as many as its threshold, and other custodians' may have
	// reached the destination first. Nil for a release of a whole key.
	ShareUsed *bool
	// By is this authority's release the restore was confirmed by, as its
	// audit log records it: the request's Release — or, when ShareUsed is
	// true and the share came by another release of this authority's, the
	// one its Own answered with.
	By          AuthorizedRelease
	ConfirmedAt time.Time
	AuditID     ids.AuditEventID
}

// restoreConfirmedPayload is the JSON payload of a
// KindCrossCloudRestoreCompleted audit event: the destination's receipt,
// checked, and what it was checked against.
type restoreConfirmedPayload struct {
	DecisionID             ids.DecisionID `json:"decision_id"`
	RequestID              ids.RequestID  `json:"request_id"`
	TokenID                ids.DecisionID `json:"token_id"`
	KeyID                  ids.KeyID      `json:"key_id"`
	ReleaseAuditID         string         `json:"release_audit_id"`
	DestinationKind        tee.Provider   `json:"destination_kind"`
	DestinationMeasurement []byte         `json:"destination_measurement"`
	BundleSHA256           string         `json:"bundle_sha256"`
	Generation             uint64         `json:"generation"`
	PayloadSHA256          string         `json:"payload_sha256"`
	TreeSHA256             string         `json:"tree_sha256"`
	Files                  int            `json:"files"`
	Bytes                  int64          `json:"bytes"`
	KeyReceivedAt          time.Time      `json:"key_received_at"`
	RestoredAt             time.Time      `json:"restored_at"`
	RestoreSeconds         float64        `json:"restore_seconds"`
	ReceiptSHA256          []byte         `json:"receipt_sha256"`
	EvidenceSHA256         []byte         `json:"evidence_sha256"`
	MatchedOperatorBundle  bool           `json:"matched_operator_bundle"`
	Gate                   *receipt.Gate  `json:"gate,omitempty"`
	RequiredGate           string         `json:"required_gate,omitempty"`
	// Custody and ShareUsed, when what this authority released was its
	// share of the key (ADR 0042): the sharing and the releases as the
	// receipt names them, and whether this authority's share was among
	// those that gave the key. The decision above is the one the restore
	// is confirmed under; the request, the token and the release's event
	// are those of the release the share came by — which, for a custodian
	// that released more than once, the receipt names and Custody shows.
	Custody     *receipt.Custody `json:"custody,omitempty"`
	ShareUsed   *bool            `json:"share_used,omitempty"`
	ConfirmedAt time.Time        `json:"confirmed_at"`
}

// ConfirmRestore fetches the destination's receipt for a released
// genome, verifies the Evidence over it with the verifier for the
// destination's TEE family, and requires it to agree with the recorded
// release: the same TEE measurement the key went to, and the same
// decision, request, token and key. With req.Expect it also requires the
// restored genome to be the operator's. Only then does it record the
// restore as completed (KindCrossCloudRestoreCompleted). Nothing is
// recorded for a receipt that fails.
//
// A release of a share (ADR 0042) is confirmed by a receipt that names
// the releases the key was assembled from (shareConfirmed): the sharing
// has to be the one this authority's share was of, and a release named
// under this authority's index or key has to be this authority's own —
// req.Release, or one req.Own answers for. A receipt of one release does
// not confirm a release of a share, nor a receipt of shares the release of
// a key.
func (c *Coordinator) ConfirmRestore(ctx context.Context, req ConfirmRequest) (ConfirmResult, error) {
	if c.receipts == nil {
		return ConfirmResult{}, shared_errors.Structural(shared_errors.CodeRequiredFieldMissing, "kms.ConfirmRestore: no ReceiptFetcher configured", nil)
	}
	rel := req.Release
	if rel.DecisionID.IsZero() || rel.RequestID.IsZero() || rel.TokenID.IsZero() || len(rel.DestinationMeasurement) == 0 {
		return ConfirmResult{}, shared_errors.Structural(shared_errors.CodeRequiredFieldMissing, "kms.ConfirmRestore: the recorded release is incomplete", nil)
	}
	if req.DestinationEndpoint == "" {
		return ConfirmResult{}, shared_errors.Structural(shared_errors.CodeRequiredFieldMissing, "kms.ConfirmRestore: DestinationEndpoint required", nil)
	}
	if req.RequireGate != "" && req.RequireGate != receipt.GateEquivalent && req.RequireGate != receipt.GateExact {
		return ConfirmResult{}, shared_errors.Structural(shared_errors.CodeFieldValueInvalid,
			fmt.Sprintf("kms.ConfirmRestore: RequireGate %q (want %s or %s)", req.RequireGate, receipt.GateEquivalent, receipt.GateExact), nil)
	}
	if !slices.Contains(rel.KeyIDs, req.KeyID) {
		return ConfirmResult{}, shared_errors.Authority(shared_errors.CodeAttestationDenied,
			fmt.Sprintf("kms.ConfirmRestore: key %q was not released under decision %q", req.KeyID, rel.DecisionID), nil)
	}
	if e := req.Expect; e != nil && (e.BundleSHA256 == "" || e.PayloadSHA256 == "") {
		return ConfirmResult{}, shared_errors.Structural(shared_errors.CodeRequiredFieldMissing,
			"kms.ConfirmRestore: an expected genome names its bundle and its payload", nil)
	}
	shares, err := rel.shares(req.KeyID)
	if err != nil {
		return ConfirmResult{}, err
	}
	verifier := req.Verifier
	if verifier == nil {
		if verifier, err = c.verifiers.Resolve(rel.DestinationKind); err != nil {
			return ConfirmResult{}, err
		}
	}

	signed, err := c.receipts.FetchRestoreReceipt(ctx, req.DestinationEndpoint, req.KeyID)
	if err != nil {
		return ConfirmResult{}, c.failedOrNot(err, verifier, rel, req)
	}
	rc, measurement, err := receipt.Verify(signed, verifier)
	if err != nil {
		return ConfirmResult{}, onItsAnswer(shared_errors.Integrity(shared_errors.CodeAttestationDenied, "kms.ConfirmRestore: receipt refused", err))
	}
	if !bytes.Equal(measurement, rel.DestinationMeasurement) {
		return ConfirmResult{}, onItsAnswer(shared_errors.Integrity(shared_errors.CodeAttestationDenied,
			fmt.Sprintf("kms.ConfirmRestore: the receipt is signed by TEE measurement %x, but the key was released to %x", []byte(measurement), rel.DestinationMeasurement), nil))
	}
	held, err := c.hold(rc, measurement, req, shares)
	switch {
	case shared_errors.Is(err, shared_errors.CategoryOperational):
		// A restore of an earlier move, which this authority waits out: no
		// word of the destination's on the one it asked for.
		return ConfirmResult{}, err
	case err != nil:
		return ConfirmResult{}, onItsTEE(err)
	}
	by := held.by

	receiptSum := sha256.Sum256(signed.Receipt)
	evidenceSum := sha256.Sum256(signed.Evidence)
	confirmedAt := c.clock.Now().UTC()
	payload, err := json.Marshal(restoreConfirmedPayload{
		DecisionID:             rel.DecisionID,
		RequestID:              by.RequestID,
		TokenID:                by.TokenID,
		KeyID:                  req.KeyID,
		ReleaseAuditID:         string(by.AuditID),
		DestinationKind:        rel.DestinationKind,
		DestinationMeasurement: rel.DestinationMeasurement,
		BundleSHA256:           rc.BundleSHA256,
		Generation:             rc.Generation,
		PayloadSHA256:          rc.PayloadSHA256,
		TreeSHA256:             rc.TreeSHA256,
		Files:                  rc.Files,
		Bytes:                  rc.Bytes,
		KeyReceivedAt:          rc.KeyReceivedAt,
		RestoredAt:             rc.RestoredAt,
		RestoreSeconds:         rc.RestoreSeconds,
		ReceiptSHA256:          receiptSum[:],
		EvidenceSHA256:         evidenceSum[:],
		MatchedOperatorBundle:  held.matched,
		Gate:                   rc.Gate,
		RequiredGate:           req.RequireGate,
		Custody:                rc.Custody,
		ShareUsed:              held.shareUsed,
		ConfirmedAt:            confirmedAt,
	})
	if err != nil {
		return ConfirmResult{}, shared_errors.Structural(shared_errors.CodeFieldValueInvalid, "kms.ConfirmRestore: payload marshal failed", err)
	}
	auditID, err := c.auditChain.Emit(audit_event.KindCrossCloudRestoreCompleted, payload, req.SessionID, req.ManifestID, rel.RequestID)
	if err != nil {
		return ConfirmResult{}, err
	}
	return ConfirmResult{Receipt: rc, ReceiptSHA256: receiptSum[:], MatchedOperatorBundle: held.matched, ShareUsed: held.shareUsed, By: by, ConfirmedAt: confirmedAt, AuditID: auditID}, nil
}

// heldReceipt is what a destination's receipt comes to once it holds to
// what this authority recorded: the release the restore is recorded as the
// confirmation of; whether this authority's share gave the key, nil where
// it released the key itself; and whether what was restored was held to the
// genome the request expected.
type heldReceipt struct {
	by        AuthorizedRelease
	shareUsed *bool
	matched   bool
}

// hold holds a receipt the destination's TEE signed, by the measurement the
// key was released to, to the recorded release and to what the request asks
// of the restore: of that key and that release, of the genome expected,
// with the gate verdict required.
func (c *Coordinator) hold(rc receipt.Receipt, measurement []byte, req ConfirmRequest, shares []ReleasedShare) (heldReceipt, error) {
	rel := req.Release
	agree := []struct{ field, got, want string }{
		{"key_id", rc.KeyID, string(req.KeyID)},
		{"destination_kind", rc.DestinationKind, string(rel.DestinationKind)},
	}
	// A genome key's ID names its generation (bundle.GenerationOf): a
	// receipt of another generation is not the key's restore, and what it
	// says was restored goes on this authority's record (finding A6-9). An
	// ID that is no genome key's names no generation to hold it to.
	if g, ok := bundle.GenerationOf(string(req.KeyID)); ok {
		agree = append(agree, struct{ field, got, want string }{"generation", strconv.FormatUint(rc.Generation, 10), strconv.FormatUint(g, 10)})
	}
	var shareUsed *bool
	// by is the release the restore is recorded as the confirmation of:
	// the one the receipt names, when this authority's share gave the key.
	by := rel
	switch {
	case len(shares) > 0:
		named, err := c.shareConfirmed(rc, measurement, req, shares)
		if err != nil {
			return heldReceipt{}, err
		}
		used := named != nil
		shareUsed = &used
		if used {
			by = *named
		}
	case rc.Custody != nil:
		return heldReceipt{}, shared_errors.Integrity(shared_errors.CodeAttestationDenied,
			fmt.Sprintf("kms.ConfirmRestore: the receipt is of a key assembled from custodians' shares; decision %q released the key itself", rel.DecisionID), nil)
	default:
		agree = slices.Concat([]struct{ field, got, want string }{
			{"decision_id", rc.DecisionID, string(rel.DecisionID)},
			{"request_id", rc.RequestID, string(rel.RequestID)},
			{"token_id", rc.TokenID, string(rel.TokenID)},
		}, agree)
	}
	for _, m := range agree {
		if m.got != m.want {
			return heldReceipt{}, shared_errors.Integrity(shared_errors.CodeAttestationDenied,
				fmt.Sprintf("kms.ConfirmRestore: receipt %s %q, the recorded release says %q", m.field, m.got, m.want), nil)
		}
	}
	matched := false
	if e := req.Expect; e != nil {
		for _, m := range []struct{ field, got, want string }{
			{"bundle_sha256", rc.BundleSHA256, e.BundleSHA256},
			{"payload_sha256", rc.PayloadSHA256, e.PayloadSHA256},
			{"tree_sha256", rc.TreeSHA256, e.TreeSHA256},
		} {
			if m.field == "tree_sha256" && m.want == "" {
				continue // expected by one who holds the record and not the bundle
			}
			if m.got != m.want {
				return heldReceipt{}, shared_errors.Integrity(shared_errors.CodeAttestationDenied,
					fmt.Sprintf("kms.ConfirmRestore: the destination restored %s %s, the operator's genome has %s", m.field, m.got, m.want), nil)
			}
		}
		matched = true
	}

	if req.RequireGate != "" && !rc.Gate.Meets(req.RequireGate) {
		got := "no gate verdict"
		if rc.Gate != nil {
			got = "gate verdict " + rc.Gate.Level
		}
		return heldReceipt{}, shared_errors.Integrity(shared_errors.CodeAttestationDenied,
			fmt.Sprintf("kms.ConfirmRestore: the destination signed %s; %s or better is required", got, req.RequireGate), nil)
	}

	return heldReceipt{by: by, shareUsed: shareUsed, matched: matched}, nil
}

// shareConfirmed holds the receipt of a key assembled from shares to this
// authority's recorded release of its share. The sharing must be the one
// the share was of: its scheme, its threshold and the ID of its
// commitments. What it says of generations stepped back from is the
// request's SteppedBack to hold, of whatever sharing the key came of. A
// release the receipt names under this authority's index,
// or under its signing key, must be this authority's own in every part —
// index, key, decision, request and token: the request's Release, or a
// release its Own answers for, made to the TEE that signed the receipt
// and of the same share. It returns that release; nil for a receipt in
// whose key the share was not needed — which names the request's release
// as late, by its decision, request and token (receipt.Custody.Late), or,
// of a share of another sharing, among the shares refused by its token:
// the receipt is bound to this authority's alarm by its own release, by
// the destination's signature, and an earlier receipt of the same key on
// the same TEE is not (finding A6-9). One that names none of this
// authority's releases yet is no word: the destination signs its receipt
// again as a late release comes, and the authority asks again.
//
// A custodian may have released a share of more than one sharing of the
// key (ADR 0042, decision 8), and the key comes of one sharing. A receipt
// of a sharing it released one of is held to that share; a receipt of a
// sharing it released none of names no release of its own, or is
// refused: its share of that sharing is none it gave.
func (c *Coordinator) shareConfirmed(rc receipt.Receipt, measurement []byte, req ConfirmRequest, shares []ReleasedShare) (*AuthorizedRelease, error) {
	rel := req.Release
	cu := rc.Custody
	if cu == nil {
		return nil, shared_errors.Integrity(shared_errors.CodeAttestationDenied,
			fmt.Sprintf("kms.ConfirmRestore: the receipt names one release of the whole key; decision %q released a share of it, and a share alone gives no key", rel.DecisionID), nil)
	}
	for _, m := range []struct{ field, got, want string }{
		{"scheme", cu.Scheme, keyshare.Scheme},
		{"threshold", strconv.Itoa(cu.Threshold), strconv.Itoa(shares[0].Threshold)},
	} {
		if m.got != m.want {
			return nil, shared_errors.Integrity(shared_errors.CodeAttestationDenied,
				fmt.Sprintf("kms.ConfirmRestore: receipt custody %s %q, the recorded release says %q", m.field, m.got, m.want), nil)
		}
	}
	// The turn the receipt says the key's shares were released in is the
	// turn this authority released in, or none when it released in none
	// (ADR 0044, decision 2): held before a share is said not to have been
	// needed, so that a restore of another turn is no word on this
	// authority's decision either way.
	if !sameRing(cu.Ring, rel.Ring) {
		return nil, shared_errors.Integrity(shared_errors.CodeAttestationDenied,
			fmt.Sprintf("kms.ConfirmRestore: the receipt says its key's shares were released in %s; the recorded release was made in %s", receiptRing(cu.Ring), releaseRing(rel.Ring)), nil)
	}
	// What the receipt says of the generations stepped back from is held
	// whatever sharing the key came of, and before a share is said not to
	// have been needed: a restore this authority records is one whose step
	// back it holds (finding A6-9).
	if len(cu.SteppedBack) > 0 {
		if req.SteppedBack == nil {
			return nil, shared_errors.Integrity(shared_errors.CodeAttestationDenied,
				fmt.Sprintf("kms.ConfirmRestore: the receipt says the destination stepped back from %d generations to this one, and this confirmation was given nothing to hold that to", len(cu.SteppedBack)), nil)
		}
		switch err := req.SteppedBack(cu.SteppedBack); {
		case shared_errors.Is(err, shared_errors.CategoryOperational):
			return nil, err
		case err != nil:
			return nil, shared_errors.Integrity(shared_errors.CodeAttestationDenied,
				"kms.ConfirmRestore: what the receipt says of the generations the destination stepped back from", err)
		}
	}
	// Every share of one release is of the custodian's place (a release is
	// held to it: ofOneCustodian); whether one of them is of the sharing
	// the key came of.
	index := shares[0].Index
	ofSharing := func(s ReleasedShare) bool { return s.Sharing == cu.Sharing && s.Index == index }
	if !slices.ContainsFunc(shares, ofSharing) {
		for _, r := range cu.Releases {
			if r.Index == index || r.Custodian == string(c.signingKID) {
				return nil, shared_errors.Integrity(shared_errors.CodeAttestationDenied,
					fmt.Sprintf("kms.ConfirmRestore: receipt custody sharing %q names the release of share %d by custodian %q; the recorded release says this authority released no share of that sharing", cu.Sharing, r.Index, r.Custodian), nil)
			}
		}
		if !slices.ContainsFunc(cu.Refused, func(f receipt.RefusedShare) bool {
			return f.Index == index && f.Custodian == string(c.signingKID) && f.TokenID == string(rel.TokenID)
		}) {
			return nil, notNamedYet(rel, cu.Sharing)
		}
		return nil, nil
	}
	is := func(r receipt.Release, own AuthorizedRelease) bool {
		return r.DecisionID == string(own.DecisionID) && r.RequestID == string(own.RequestID) && r.TokenID == string(own.TokenID)
	}
	for _, r := range cu.Releases {
		byIndex, byKey := r.Index == index, r.Custodian == string(c.signingKID)
		switch {
		case !byIndex && !byKey:
			continue
		case byIndex && byKey && is(r, rel):
			return &rel, nil
		case byIndex && byKey && req.Own != nil:
			own, err := req.Own(r)
			switch {
			case shared_errors.Is(err, shared_errors.CategoryOperational):
				return nil, err
			case err != nil:
				return nil, shared_errors.Integrity(shared_errors.CodeAttestationDenied,
					fmt.Sprintf("kms.ConfirmRestore: the receipt names the release of share %d by custodian %q under decision %q, request %q and token %q, which does not count for decision %q",
						r.Index, r.Custodian, r.DecisionID, r.RequestID, r.TokenID, rel.DecisionID), err)
			}
			// What Own answers with is held to the receipt as Release is: the
			// release the receipt names, of a share of the sharing the key came
			// of, at this custodian's place.
			ownShares, err := own.shares(req.KeyID)
			switch {
			case err != nil:
				return nil, err
			case !is(r, own) || !slices.ContainsFunc(ownShares, ofSharing) || !slices.Contains(own.KeyIDs, req.KeyID):
				return nil, shared_errors.Integrity(shared_errors.CodeCrossFieldInconsistent,
					fmt.Sprintf("kms.ConfirmRestore: the release answered for (decision %q, request %q, token %q) is not the release the receipt names (decision %q, request %q, token %q) of share %d of key %q of sharing %q",
						own.DecisionID, own.RequestID, own.TokenID, r.DecisionID, r.RequestID, r.TokenID, index, req.KeyID, cu.Sharing), nil)
			case !sameRing(cu.Ring, own.Ring):
				return nil, shared_errors.Integrity(shared_errors.CodeAttestationDenied,
					fmt.Sprintf("kms.ConfirmRestore: the receipt says its key's shares were released in %s; the release it names (token %q) was made in %s", receiptRing(cu.Ring), own.TokenID, releaseRing(own.Ring)), nil)
			case own.DestinationKind != rel.DestinationKind || !bytes.Equal(own.DestinationMeasurement, measurement):
				return nil, shared_errors.Integrity(shared_errors.CodeAttestationDenied,
					fmt.Sprintf("kms.ConfirmRestore: the receipt is signed by TEE measurement %x; the release it names (token %q) was made to %s %x", measurement, own.TokenID, own.DestinationKind, own.DestinationMeasurement), nil)
			}
			return &own, nil
		}
		return nil, shared_errors.Integrity(shared_errors.CodeAttestationDenied,
			fmt.Sprintf("kms.ConfirmRestore: the receipt names the release of share %d by custodian %q under decision %q, request %q and token %q; this authority, %q, released share %d under decision %q, request %q and token %q",
				r.Index, r.Custodian, r.DecisionID, r.RequestID, r.TokenID, c.signingKID, index, rel.DecisionID, rel.RequestID, rel.TokenID), nil)
	}
	// The share was not needed: the receipt names the request's release as
	// late, or it is no word yet.
	if !slices.ContainsFunc(cu.Late, func(r receipt.Release) bool {
		return r.Index == index && r.Custodian == string(c.signingKID) && is(r, rel)
	}) {
		return nil, notNamedYet(rel, cu.Sharing)
	}
	return nil, nil
}

// sameRing says whether the turn a receipt names is the turn a release was
// made in: the same policy, by serial and digest, and the same turn — or
// none on both sides.
func sameRing(got *receipt.Ring, want *krt.Ring) bool {
	if got == nil || want == nil {
		return got == nil && want == nil
	}
	return got.PolicySerial == want.PolicySerial && got.PolicySHA256 == hex.EncodeToString(want.PolicySHA256) && got.Turn == want.Turn
}

// receiptRing and releaseRing name a turn as a refusal names it.
func receiptRing(r *receipt.Ring) string {
	if r == nil {
		return "no turn of a ring"
	}
	return ringName(r.PolicySerial, r.PolicySHA256, r.Turn)
}

func releaseRing(r *krt.Ring) string {
	if r == nil {
		return "no turn of a ring"
	}
	return ringName(r.PolicySerial, hex.EncodeToString(r.PolicySHA256), r.Turn)
}

func ringName(serial uint64, digest string, turn uint64) string {
	if len(digest) > 12 {
		digest = digest[:12] + "…"
	}
	return fmt.Sprintf("turn %d under policy serial %d (%s)", turn, serial, digest)
}

// notNamedYet is the word on a receipt that names none of this authority's
// releases, in whose key its share was not needed: none on the restore
// yet. The destination names a release that came late when it signs its
// receipt again; nothing is held against anybody for it.
func notNamedYet(rel AuthorizedRelease, sharing string) error {
	return shared_errors.Operational(shared_errors.CodeResourceExhausted,
		fmt.Sprintf("kms.ConfirmRestore: the receipt, of sharing %q, names the release of decision %q, request %q and token %q neither among those its key came of nor among those that came late or were refused: it is no word on this authority's alarm yet", sharing, rel.DecisionID, rel.RequestID, rel.TokenID), nil)
}
