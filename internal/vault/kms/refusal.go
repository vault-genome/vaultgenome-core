// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package kms

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	rr "github.com/vault-genome/vaultgenome-core/internal/contracts/release_refusal"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/genome/receipt"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// NotVouched is the reason a custodian's Share gives when it has held the
// generation the destination is assembling to its own checks and the
// generation does not pass: the custodian's word on that generation (ADR
// 0042, decision 6). The Coordinator then tells the destination so, in a
// refusal under this authority's signature, given in this handshake, with the
// reason but for where this host keeps its files (errors.ForPeer): when
// so many custodians have refused a generation that as many as the
// threshold can no longer release it, the destination steps back to the
// one before.
//
// Any other reason Share gives — the custodian could not find out, or it
// has released its share of that key already — is on this authority's
// record and is not sent: it is no word on the generation.
type NotVouched struct {
	// KeyID is the key the destination named, and Index the custodian's
	// place among the policy's custodians: the index its shares carry.
	KeyID ids.KeyID
	Index uint32
	Why   error
}

func (n *NotVouched) Error() string {
	return fmt.Sprintf("custodian does not vouch for key %s: %v", n.KeyID, n.Why)
}
func (n *NotVouched) Unwrap() error { return n.Why }

// refuse gives the destination the custodian's refusal of the key it is
// assembling: recorded on this authority's log first (KEY_RELEASE_DENIED,
// with the refusal's ID), then signed and sent. It returns refusal — what
// CoordinateRestore answers its caller with — once the destination has
// taken it. A refusal that could not be recorded is not sent. One that
// was recorded and did not reach the destination, or that the destination
// did not take, is an Operational error: the destination counts nothing,
// and the custodian comes again.
//
// The refusal says, as a token of shares does, for how many more
// milliseconds the custodian's decision stays open: the destination
// counts it for that long. With no whole millisecond left nothing is
// refused under the decision either.
func (c *Coordinator) refuse(ctx context.Context, req CoordinationRequest, requestID ids.RequestID, measurement, recipientKeySHA256 []byte, kid ids.KeyID, nv *NotVouched, refusal error) (ids.DecisionID, error) {
	reason := ""
	if nv.Why != nil {
		reason = receipt.Reason(shared_errors.ForPeer(nv.Why)) // refusal has it whole, for this authority's own record
	}
	if nv.KeyID != kid || nv.Index < 1 || nv.Index > keyshare.MaxShares || reason == "" {
		return "", shared_errors.Structural(shared_errors.CodeCrossFieldInconsistent,
			fmt.Sprintf("kms.CoordinateRestore: the destination is assembling key %q; the custodian's word is of key %q, under index %d: a refusal is of the key named, by a custodian of an index from 1 to %d, with its reason", kid, nv.KeyID, nv.Index, keyshare.MaxShares), nil)
	}
	openFor := int64(req.OpenFor() / time.Millisecond)
	switch {
	case openFor < 1:
		return "", c.deny(req, requestID, denialCustody, measurement, shared_errors.Operational(
			shared_errors.CodeResourceExhausted,
			fmt.Sprintf("kms.CoordinateRestore: the decision has run out: key %q is neither released nor refused under it", kid),
			refusal,
		))
	case openFor > rr.MaxDecisionOpenMillis:
		return "", shared_errors.Structural(
			shared_errors.CodeFieldValueInvalid,
			fmt.Sprintf("kms.CoordinateRestore: a decision open for %d more milliseconds; a refusal says at most %d", openFor, rr.MaxDecisionOpenMillis),
			nil,
		)
	}
	refusalID, err := c.idGenerator.NewDecisionID()
	if err != nil {
		return "", shared_errors.Structural(shared_errors.CodeFieldValueInvalid, "kms.CoordinateRestore: refusal id generation failed", err)
	}
	refusedAt := c.clock.Now().UTC()
	auditID, err := c.record(req, requestID, keyReleaseDeniedPayload{
		Stage: denialCustody, DestinationMeasurement: measurement, Reason: refusal.Error(), DeniedAt: refusedAt,
		RefusalID: refusalID, KeyID: kid, RefusalReason: reason, RecipientKeySHA256: recipientKeySHA256, DecisionOpenMillis: openFor,
	})
	if err != nil {
		return "", errors.Join(refusal, fmt.Errorf("kms.CoordinateRestore: recording the refusal failed, and it was not sent: %w", err))
	}
	out := rr.ReleaseRefusal{
		SchemaVersion:          rr.SchemaVersionCurrent,
		RefusalID:              refusalID,
		DecisionID:             req.DecisionID,
		RequestID:              requestID,
		RecipientKeySHA256:     recipientKeySHA256,
		DestinationMeasurement: measurement,
		KeyID:                  kid,
		Index:                  nv.Index,
		Reason:                 reason,
		DecisionOpenMillis:     openFor,
		RefusedAt:              refusedAt,
		SigningKeyID:           c.signingKID,
		AuditEventID:           auditID,
		Signature:              []byte{0x00},
	}
	if err := out.SignWith(c.keySigner); err != nil {
		return "", err
	}
	if err := c.transport.SendKeyReleaseRefusal(ctx, req.DestinationEndpoint, out); err != nil {
		return "", onItsAnswer(shared_errors.Operational(
			shared_errors.CodeResourceExhausted,
			fmt.Sprintf("kms.CoordinateRestore: the refusal of key %q (%s) is on this authority's record and the destination did not take it", kid, refusalID),
			err,
		))
	}
	return refusalID, refusal
}

// RecordedRefusal is a refusal a custodian gave a destination, as its
// audit log records it (KEY_RELEASE_DENIED with a refusal's ID): what a
// destination's receipt that names the refusal is held to.
type RecordedRefusal struct {
	RefusalID              ids.DecisionID
	DecisionID             ids.DecisionID
	RequestID              ids.RequestID
	KeyID                  ids.KeyID
	DestinationKind        tee.Provider
	DestinationMeasurement []byte
	Reason                 string
	RefusedAt              time.Time
	AuditID                ids.AuditEventID
}

// RecordedRefusals returns every refusal the audit log records that was
// to be given to a destination, the latest first. Pass the events of a
// log that has been verified.
func RecordedRefusals(events []audit_event.AuditEvent) ([]RecordedRefusal, error) {
	var out []RecordedRefusal
	for i := len(events) - 1; i >= 0; i-- {
		e := events[i]
		if e.Kind != audit_event.KindKeyReleaseDenied {
			continue
		}
		var p keyReleaseDeniedPayload
		if err := json.Unmarshal(e.Payload, &p); err != nil {
			return nil, shared_errors.Integrity(shared_errors.CodeFieldValueInvalid,
				fmt.Sprintf("kms.RecordedRefusals: audit event %s does not decode", e.EventID), err)
		}
		if p.RefusalID.IsZero() {
			continue // nothing was released, and nothing was said to the destination
		}
		out = append(out, RecordedRefusal{
			RefusalID: p.RefusalID, DecisionID: p.DecisionID, RequestID: p.RequestID, KeyID: p.KeyID,
			DestinationKind: p.DestinationKind, DestinationMeasurement: p.DestinationMeasurement,
			Reason: p.RefusalReason, RefusedAt: p.DeniedAt, AuditID: e.EventID,
		})
	}
	return out, nil
}
