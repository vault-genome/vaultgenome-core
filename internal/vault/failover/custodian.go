// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	krt "github.com/vault-genome/vaultgenome-core/internal/contracts/key_release_token"
	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/receipt"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/genome/tree"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// Under a policy that names custodians (ADR 0042) the executor is one of
// them. It holds no key: for every generation the sentinel deals it one
// share. It watches the primary and decides by itself, as one authority
// does — the policy, the trigger, the records under the sentinel's key
// and the primary's chip, the operator's stop — and what it then releases
// to the standby, by the attested release as it is, is its share.
//
// Which generation is not for one custodian to choose (decision 6): the
// custodians' copies of the outbox can differ, and shares of two keys
// give no key. The standby names the key it is assembling under its
// chip's quote; the custodian holds that generation to its own checks and
// releases its share of it, or records why it releases none. A custodian
// whose copy is behind takes the records it lacks from the standby and
// holds them to the same checks.

// StandbyReader reads what a standby under custody gives a custodian
// beside the release itself. *kms.HTTPTransport implements it.
type StandbyReader interface {
	// FetchAssembling returns the key the standby last said it is
	// assembling. It is not attested: it tells a waiting custodian whether
	// to come again with a handshake, whose answer is.
	FetchAssembling(ctx context.Context, endpoint string) (ids.KeyID, error)
	// FetchOutboxFile returns one of the sentinel's records or shares
	// files the standby holds, as it stands there.
	FetchOutboxFile(ctx context.Context, endpoint, name string) ([]byte, error)
}

// CustodianFor returns this authority's place among the policy's
// custodians: nil under a policy of one authority, the custodian whose
// shares are encapsulated to escrowKey under a policy that names
// custodians — and the reason this authority cannot carry such a policy
// out, when it is none of them, when that custodian signs under another
// key than signingKeyID, or when the policy asks of custodians what this
// build does not do yet.
func (p Policy) CustodianFor(escrowKey escrow.PublicKey, signingKeyID ids.KeyID) (*Custodian, error) {
	if p.Custody == nil {
		return nil, nil
	}
	if p.ContinuesChain() {
		return nil, fmt.Errorf("failover: policy serial %d names custodians and the standby's own sentinel; the custodians' record of the chain a standby continues is a later step of ADR 0042's plan, and this build carries out the failover only", p.Serial)
	}
	m, err := p.custodianOf(escrowKey, signingKeyID)
	if err != nil {
		return nil, err
	}
	return &m, nil
}

// custodianOf finds, among the policy's custodians, the one this
// authority is: the one whose shares are encapsulated to its escrow key.
// That custodian's signing key must be the key this authority signs
// under, or the standby would count its share under another index.
func (p Policy) custodianOf(escrowKey escrow.PublicKey, signingKeyID ids.KeyID) (Custodian, error) {
	tag := escrow.KeyTag(escrowKey)
	for _, m := range p.Custody.Custodians {
		if m.escrowTag() != tag {
			continue
		}
		if m.SigningKeyID != string(signingKeyID) {
			return Custodian{}, fmt.Errorf("failover: policy serial %d names this escrow key (%s) as custodian %d's, who signs under %q; this authority signs under %q",
				p.Serial, tag, m.Index, m.SigningKeyID, signingKeyID)
		}
		return m, nil
	}
	return Custodian{}, fmt.Errorf("failover: policy serial %d names %d custodians, and this authority's escrow key (%s) is none of theirs", p.Serial, len(p.Custody.Custodians), tag)
}

// escrowTag is the tag of the custodian's escrow key, as seal records and
// shares files name the key a share is encapsulated to. A policy is
// signed and read only with escrow keys that parse (validateCustody).
func (m Custodian) escrowTag() string {
	pub, err := m.EscrowKey()
	if err != nil {
		return ""
	}
	return escrow.KeyTag(pub)
}

// custodyMatches holds a generation's custody, as its seal record states
// it and its shares document carries it, to the policy's: the same
// threshold, and every share encapsulated to a key of the custodian the
// policy gives that index — its escrow key in the policy, or the key a
// word of that custodian offers. The word is beside the share (decision
// 4), and is held to what the sentinel held it to: the custodian's
// signature, its chip's report, this policy and that sentinel.
func (p Policy) custodyMatches(c *sentinel.Custody, doc escrow.Shares, sentinelID string, verifiers CustodianVerifiers) error {
	pc := p.Custody
	if c.Threshold != pc.Threshold || len(c.Custodians) != len(pc.Custodians) {
		return fmt.Errorf("dealt %d of %d; the policy's custody is %d of %d", c.Threshold, len(c.Custodians), pc.Threshold, len(pc.Custodians))
	}
	for i, m := range pc.Custodians {
		tag := c.Custodians[i].EscrowKey
		switch {
		case c.Custodians[i].Index != m.Index:
			return fmt.Errorf("share %d stands in the place of the policy's custodian %d", c.Custodians[i].Index, m.Index)
		case tag == m.escrowTag():
			continue
		case len(doc.Shares[i].Word) == 0:
			return fmt.Errorf("share %d is encapsulated to the key %s; the policy's custodian %d has the escrow key %s, and no word of it offers another", m.Index, tag, m.Index, m.escrowTag())
		}
		check, err := p.WordCheck(m, sentinelID, verifiers)
		if err != nil {
			return err
		}
		_, next, err := sentinel.ParseWord(doc.Shares[i].Word, check)
		if err != nil {
			return fmt.Errorf("share %d is encapsulated to the key %s, and the word beside it is not custodian %d's: %w", m.Index, tag, m.Index, err)
		}
		if offered := escrow.KeyTag(next); offered != tag {
			return fmt.Errorf("share %d is encapsulated to the key %s; the word beside it offers %s", m.Index, tag, offered)
		}
	}
	return nil
}

// CustodyReport is a custodian's part in a failover.
type CustodyReport struct {
	// Index is this custodian's; Threshold and Custodians the policy's.
	Index      uint32 `json:"index"`
	Threshold  int    `json:"threshold"`
	Custodians int    `json:"custodians"`
	// Released are the keys this custodian released its share of, in the
	// order it released them; the last is the one the standby assembled.
	Released []ids.KeyID `json:"released,omitempty"`
	// ShareUsed says whether this custodian's share was among those the
	// key was assembled from; Releases and Refused are what the standby's
	// receipt names.
	ShareUsed *bool                  `json:"share_used,omitempty"`
	Sharing   string                 `json:"sharing,omitempty"`
	Releases  []receipt.Release      `json:"releases,omitempty"`
	Refused   []receipt.RefusedShare `json:"refused,omitempty"`
}

// custodyFaultPayload is the JSON payload of a KindCustodyFault audit
// event: a share that is not what its record says it is.
type custodyFaultPayload struct {
	PolicySerial uint64 `json:"policy_serial"`
	// Sentinel is the sentinel whose generation the share is of.
	Sentinel   string    `json:"sentinel,omitempty"`
	Index      uint32    `json:"index"`
	Generation uint64    `json:"generation"`
	KeyID      ids.KeyID `json:"key_id"`
	Sharing    string    `json:"sharing"`
	Reason     string    `json:"reason"`
	FoundAt    time.Time `json:"found_at"`
}

// vouched is a generation that passed this custodian's own checks, and
// its share of that generation's key.
type vouched struct {
	rec      sentinel.SealRecord
	share    kms.KeyMaterial
	expected kms.ExpectedGenome
	bundle   string // the bundle in this custodian's copy of the outbox, when it holds one
}

// errReleased says that this custodian released its share of the key
// already.
var errReleased = errors.New("this custodian has released its share of that key already")

// custodianFailover acts on a trigger as a custodian: record the
// decision, release this custodian's share of the generation the standby
// is assembling, confirm the standby's receipt.
func (e *Executor) custodianFailover(ctx context.Context, t Trigger) (Report, error) {
	p := e.cfg.Policy
	_, sid := p.Sentinel()
	evidence := sha256.Sum256(t.Evidence)
	rep := newReport(p, sid, t, evidence[:], t.Ignored)
	rep.Custody = &CustodyReport{Index: e.me.Index, Threshold: p.Custody.Threshold, Custodians: len(p.Custody.Custodians)}
	if err := CheckNotSpent(p, e.cfg.Events()); err != nil {
		return rep.fail(err), err
	}

	// The decision is on the trigger and the policy. Which generation is
	// the standby's to name and this custodian's to vouch for, after it.
	why := ""
	if err := p.ActiveAt(e.cfg.Clock.Now()); err != nil {
		why = err.Error()
	}
	decidedAt := e.cfg.Clock.Now().UTC()
	payload := decidedPayload{
		Decision: DecisionFailover, PolicySerial: p.Serial, PolicySHA256: p.Digest(), Sentinel: sid,
		Trigger: t.Kind, TriggerAt: t.At, EvidenceSHA256: evidence[:],
		StandbyKind: tee.Provider(p.Standby.Kind), StandbyEndpoint: p.Standby.Endpoint, DecidedAt: decidedAt,
	}
	if len(t.PrimaryMeasurement) > 0 {
		payload.PrimaryMeasurementHex = hex.EncodeToString(t.PrimaryMeasurement)
	}
	if l := t.reportedLast(); l != nil {
		g := l.Generation
		payload.ReportedLast = &g
	}
	var err error
	if why != "" {
		payload.Decision, payload.Reason = DecisionDeclined, why
	} else {
		if payload.DecisionID, err = e.cfg.IDs.NewDecisionID(); err != nil {
			return rep.fail(err), err
		}
		payload.Reason = fmt.Sprintf("%s under failover policy serial %d: release custodian %d's share of the generation the standby assembles", t.Kind, p.Serial, e.me.Index)
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return rep.fail(err), err
	}
	auditID, err := e.cfg.Audit.Emit(audit_event.KindFailoverDecided, raw, "", "", "")
	if err != nil {
		return rep.fail(err), err
	}
	rep.Decision = &DecisionReport{Decision: payload.Decision, Reason: payload.Reason, DecisionID: payload.DecisionID, AuditID: auditID, DecidedAt: decidedAt}
	if payload.Decision == DecisionDeclined {
		e.log.Warn("failover declined", slog.String("reason", why))
		rep.Status = StatusDeclined
		return rep, nil
	}
	e.log.Warn("failover decided", slog.String("decision_id", string(payload.DecisionID)), slog.Uint64("custodian", uint64(e.me.Index)))

	released := map[ids.KeyID]vouched{}
	deadline := time.Now().Add(e.cfg.ConfirmWait)
	wait := e.cfg.Poll
	follow := true        // whether the standby's unattested word is still followed
	var refused ids.KeyID // the key last named that this custodian did not vouch for
	var last error
	for {
		// Release, when there is a reason to come to the standby: at the
		// start, and whenever it says it is assembling another key than
		// those this custodian has answered for.
		named, come := ids.KeyID(""), len(released) == 0 && refused == ""
		if !come && follow {
			if named, err = e.cfg.Standby.FetchAssembling(ctx, p.Standby.Endpoint); err == nil && named != "" {
				_, done := released[named]
				come = !done && named != refused
			}
		}
		if come {
			v, res, err := e.releaseShare(ctx, payload.DecisionID, t, released)
			switch {
			case err == nil:
				released[v.share.KeyID] = v
				rep.Custody.Released = append(rep.Custody.Released, v.share.KeyID)
				rep.Genome = e.genomeOf(v)
				rep.Release = &ReleaseReport{
					RequestID: res.HandshakeRequestID, TokenID: res.TokenID, DestinationKind: p.Standby.Kind,
					DestinationMeasurement: hex.EncodeToString(res.DestinationMeasurement), PolicyVersion: res.PolicyVersion,
					AuthorizedAt: res.DispatchedAt, AuditID: res.KeyReleaseAuditID,
				}
				refused, wait, last = "", e.cfg.Poll, nil
				e.log.Info("this custodian's share released to the standby", slog.String("key_id", string(v.share.KeyID)), slog.Uint64("generation", v.rec.Generation))
			case errors.Is(err, errReleased):
				// The standby's attested word is a key already answered
				// for; its unattested word said otherwise, and is not
				// followed again.
				follow = false
			case shared_errors.Is(err, shared_errors.CategoryOperational):
				// The standby could not be reached, or holds nothing whole
				// yet, or moved on between the handshake and the token.
				last, wait = err, min(2*wait, 30*time.Second)
			case errors.As(err, new(*notVouched)):
				// Not this custodian's generation to release; it comes
				// again when the standby names another.
				var nv *notVouched
				errors.As(err, &nv)
				refused, last = nv.kid, err
				e.log.Warn("no share released", slog.String("key_id", string(nv.kid)), slog.String("reason", nv.Error()))
			default:
				return rep.fail(err), err // the operator's stop, a standby that does not attest: final
			}
		}

		// Confirm: the receipt of any key this custodian released a share of.
		for kid, v := range released {
			confirmed, err := e.confirmShare(ctx, payload.DecisionID, kid, v)
			if err == nil {
				rc := confirmed.Receipt
				rep.Genome = e.genomeOf(v)
				rep.Restore = restoreReport(confirmed, p.RequireGate)
				rep.Custody.ShareUsed, rep.Custody.Sharing = confirmed.ShareUsed, rc.Custody.Sharing
				rep.Custody.Releases, rep.Custody.Refused = rc.Custody.Releases, rc.Custody.Refused
				rep.Status = StatusRestored
				rep.Timing = timing(t, Choice{Record: v.rec, RPO: t.At.Sub(v.rec.SealedAt)}, rep.Release.AuthorizedAt, confirmed)
				e.log.Info("failover complete: the standby restored the genome", slog.Bool("share_used", *confirmed.ShareUsed),
					slog.Float64("failover_seconds", rep.Timing.FailoverSeconds))
				return rep, nil
			}
			if !shared_errors.Is(err, shared_errors.CategoryOperational) {
				return rep.fail(err), err
			}
			if last == nil {
				last = err
			}
		}

		if !time.Now().Add(wait).Before(deadline) {
			// last is set by now: a release that failed, or a receipt
			// that has not come.
			err := fmt.Errorf("failover: custodian %d: no confirmed restore within %s: %w", e.me.Index, e.cfg.ConfirmWait, last)
			return rep.fail(err), err
		}
		select {
		case <-ctx.Done():
			return rep.fail(ctx.Err()), ctx.Err()
		case <-time.After(wait):
		}
	}
}

// notVouched is the reason this custodian releases no share of a key the
// standby is assembling: the generation does not pass its checks.
type notVouched struct {
	kid ids.KeyID
	why error
}

func (n *notVouched) Error() string {
	return fmt.Sprintf("custodian does not vouch for key %s: %v", n.kid, n.why)
}
func (n *notVouched) Unwrap() error { return n.why }

// releaseShare runs one attested release: the standby says which key it
// is assembling, this custodian holds that generation to its own checks
// and releases its share of it.
func (e *Executor) releaseShare(ctx context.Context, decision ids.DecisionID, t Trigger, released map[ids.KeyID]vouched) (vouched, kms.CoordinationResult, error) {
	p := e.cfg.Policy
	var (
		v      vouched
		reason error
	)
	res, err := e.cfg.Coordinator.CoordinateRestore(ctx, kms.CoordinationRequest{
		DecisionID:          decision,
		DestinationKind:     tee.Provider(p.Standby.Kind),
		DestinationEndpoint: p.Standby.Endpoint,
		Share: func(assembling ids.KeyID) (kms.KeyMaterial, error) {
			if _, done := released[assembling]; done {
				reason = errReleased
				return kms.KeyMaterial{}, reason
			}
			var err error
			if v, err = e.vouch(ctx, t, assembling); err != nil {
				reason = &notVouched{kid: assembling, why: err}
				return kms.KeyMaterial{}, reason
			}
			return v.share, nil
		},
	})
	if v.share.Plaintext != nil {
		defer clear(v.share.Plaintext)
	}
	if reason != nil {
		return vouched{}, res, reason
	}
	if err != nil {
		return vouched{}, res, err
	}
	v.share.Plaintext = nil
	return v, res, nil
}

// confirmShare asks for the standby's receipt of kid once and holds it
// to this custodian's recorded release of its share.
func (e *Executor) confirmShare(ctx context.Context, decision ids.DecisionID, kid ids.KeyID, v vouched) (kms.ConfirmResult, error) {
	release, err := kms.FindAuthorizedReleaseOf(e.cfg.Events(), decision, kid)
	if err != nil {
		return kms.ConfirmResult{}, err
	}
	return e.cfg.Coordinator.ConfirmRestore(ctx, kms.ConfirmRequest{
		Release: release, DestinationEndpoint: e.cfg.Policy.Standby.Endpoint, KeyID: kid,
		Expect: &v.expected, RequireGate: e.cfg.Policy.RequireGate,
	})
}

// vouch holds the generation whose key the standby is assembling to this
// custodian's own checks, and opens its share of that key: the seal
// record in the verified chain of its copy of the outbox, no newer than
// the sentinel's last word, sealed at or before the cutoff and within
// the policy's bound on the age of the state, under the primary's chip
// when the policy pins it, dealt to the policy's custodians, and the
// share valid. A copy that is behind is first brought up from the
// standby's.
func (e *Executor) vouch(ctx context.Context, t Trigger, kid ids.KeyID) (vouched, error) {
	p := e.cfg.Policy
	generation, ok := bundle.GenerationOf(string(kid))
	if !ok {
		return vouched{}, fmt.Errorf("%q is not a genome key's ID", kid)
	}
	chain, err := e.catchUp(ctx, generation)
	if err != nil {
		return vouched{}, err
	}
	// The sentinel's last word, as this custodian now knows it: its own
	// trigger's, or a later one the standby holds.
	last, at := e.lastWord(ctx, t)
	if last == nil {
		return vouched{}, errors.New("the sentinel's last word, as this custodian knows it, names no sealed generation: nothing is vouched for")
	}
	var rec sentinel.SealRecord
	for _, r := range chain {
		if r.Generation == generation {
			rec = r
		}
	}
	cutoff := at.Add(-time.Duration(p.QuarantineSeconds) * time.Second)
	switch {
	case rec.KeyID == "":
		return vouched{}, fmt.Errorf("generation %d is not in the verified chain of this custodian's copy of the outbox", generation)
	case rec.KeyID != string(kid):
		return vouched{}, fmt.Errorf("generation %d is sealed under key %s in the sentinel's chain, not %s", generation, rec.KeyID, kid)
	case rec.Generation > last.Generation:
		return vouched{}, fmt.Errorf("generation %d is after generation %d, the last the sentinel names", generation, last.Generation)
	case rec.Generation == last.Generation && rec.BundleSHA256 != last.BundleSHA256:
		return vouched{}, fmt.Errorf("the sentinel's last word names bundle %s for generation %d; the record says %s", last.BundleSHA256, generation, rec.BundleSHA256)
	case rec.SealedAt.After(cutoff):
		return vouched{}, fmt.Errorf("generation %d was sealed at %s, after the cutoff %s", generation, rec.SealedAt.Format(time.RFC3339Nano), cutoff.Format(time.RFC3339Nano))
	case rec.Custody == nil:
		return vouched{}, fmt.Errorf("generation %d's key is escrowed to one authority, not held in shares", generation)
	}
	if limit := time.Duration(p.MaxRPOSeconds) * time.Second; limit > 0 && at.Sub(rec.SealedAt) > limit {
		return vouched{}, fmt.Errorf("generation %d was sealed %s before the sentinel's last word; the policy allows at most %s", generation, at.Sub(rec.SealedAt).Round(time.Millisecond), limit)
	}
	if p.PinsPrimary() {
		m, err := rec.Attested(e.cfg.Primary)
		if err == nil && !p.PrimaryAllows(m) {
			err = fmt.Errorf("attested by %s measurement %x, which the policy does not pin as the primary", p.Primary.Kind, m)
		}
		if err != nil {
			return vouched{}, err
		}
	}
	doc, err := sentinel.CheckShares(e.cfg.Outbox, rec)
	if err != nil {
		return vouched{}, err
	}
	_, sid := p.Sentinel()
	if err := p.custodyMatches(rec.Custody, doc, sid, e.cfg.Custodian.Verifiers); err != nil {
		return vouched{}, fmt.Errorf("generation %d: %w", generation, err)
	}
	// The record names, share by share, the policy's custodians and the
	// keys their shares went to: this custodian opens the envelope under
	// its own index with the key of its own it was dealt to.
	share, err := openShare(e.cfg.Custodian.Keys, doc, e.me.Index)
	if err != nil {
		// A share that is not what its record says is refused and reported.
		e.fault(rec, err)
		return vouched{}, err
	}
	v := vouched{
		rec: rec,
		share: kms.KeyMaterial{
			KeyID: kid, Purpose: krt.PurposeSealingShare, Plaintext: share.Bytes(),
			Share: &krt.Share{Scheme: rec.Custody.Scheme, Index: share.Index, Commitments: rec.Custody.Commitments},
		},
		expected: kms.ExpectedGenome{BundleSHA256: rec.BundleSHA256, PayloadSHA256: rec.PayloadSHA256},
	}
	// A custodian that also holds the bundle expects the restored tree too.
	if id, err := bundle.Identify(filepath.Join(e.cfg.Outbox, rec.Bundle)); err == nil && id.SHA256 == rec.BundleSHA256 {
		if files, err := tree.Files(id.Header); err == nil {
			v.expected.TreeSHA256, v.bundle = tree.Digest(files), rec.Bundle
		}
	}
	return v, nil
}

// fault puts a share that does not check on this custodian's record.
func (e *Executor) fault(rec sentinel.SealRecord, reason error) {
	_, sid := e.cfg.Policy.Sentinel()
	raw, err := json.Marshal(custodyFaultPayload{
		PolicySerial: e.cfg.Policy.Serial, Sentinel: sid, Index: e.me.Index, Generation: rec.Generation, KeyID: ids.KeyID(rec.KeyID),
		Sharing: rec.Custody.Commitments.ID(), Reason: reason.Error(), FoundAt: e.cfg.Clock.Now().UTC(),
	})
	if err == nil {
		_, err = e.cfg.Audit.Emit(audit_event.KindCustodyFault, raw, "", "", "")
	}
	if err != nil {
		e.log.Error("a custody fault could not be recorded", slog.String("err", err.Error()))
	}
	e.log.Error("this custodian's share does not check", slog.Uint64("generation", rec.Generation), slog.String("reason", reason.Error()))
}

// catchUp returns the verified chain of this custodian's copy of the
// outbox, brought to generation from the standby's when the copy does not
// reach it: the seal records it lacks, up to that generation when the
// copy is behind and down to it when the copy has lost its oldest
// records, and that generation's shares. Each record is held to the
// sentinel's key, to the generation it is given as and to the record
// beside it in the custodian's own chain — the one before it names its
// parent, the one after it names it as its parent — and the shares to
// their record, before it is taken in; the checks of vouch are held over
// all of it afterwards. A file of the copy that does not verify — it
// never was the sentinel's — gives way to the standby's that does.
func (e *Executor) catchUp(ctx context.Context, generation uint64) ([]sentinel.SealRecord, error) {
	p := e.cfg.Policy
	pub, _ := p.Sentinel()
	chain, _, err := sentinel.ReadChain(e.cfg.Outbox, pub)
	if err != nil {
		return nil, err
	}
	// A copy that has lost its oldest records begins after the generation
	// the standby names. The records before its first come newest first,
	// so that the copy is one chain at every moment.
	for len(chain) > 0 && generation < chain[0].Generation {
		g := chain[0].Generation - 1
		raw, err := e.cfg.Standby.FetchOutboxFile(ctx, p.Standby.Endpoint, sentinel.RecordName(g))
		if err != nil {
			return nil, fmt.Errorf("this custodian's copy of the outbox begins after generation %d, and the standby gave no record of generation %d: %w", generation, g, err)
		}
		r, err := sentinel.ParseRecord(raw, pub)
		switch {
		case err != nil:
		case r.Generation != g:
			err = fmt.Errorf("it says generation %d", r.Generation)
		case chain[0].ParentBundleSHA256 != r.BundleSHA256:
			err = fmt.Errorf("generation %d of this custodian's chain does not name it as its parent", chain[0].Generation)
		default:
			err = e.adopt(sentinel.RecordName(g), raw, recordOf(pub, g))
		}
		if err != nil {
			return nil, fmt.Errorf("the standby's record of generation %d: %w", g, err)
		}
		chain = append([]sentinel.SealRecord{r}, chain...)
		e.log.Info("this custodian's copy of the outbox had lost its oldest records; a seal record came from the standby", slog.Uint64("generation", g))
	}
	next := uint64(0)
	if len(chain) > 0 {
		next = chain[len(chain)-1].Generation + 1
	}
	var rec sentinel.SealRecord
	for _, r := range chain {
		if r.Generation == generation {
			rec = r
		}
	}
	for g := next; g <= generation; g++ {
		raw, err := e.cfg.Standby.FetchOutboxFile(ctx, p.Standby.Endpoint, sentinel.RecordName(g))
		if err != nil {
			return nil, fmt.Errorf("this custodian's copy of the outbox ends before generation %d, and the standby gave no record of generation %d: %w", generation, g, err)
		}
		r, err := sentinel.ParseRecord(raw, pub)
		switch {
		case err != nil:
		case r.Generation != g:
			err = fmt.Errorf("it says generation %d", r.Generation)
		case len(chain) > 0 && r.ParentBundleSHA256 != chain[len(chain)-1].BundleSHA256:
			err = fmt.Errorf("it does not follow generation %d of this custodian's chain", chain[len(chain)-1].Generation)
		default:
			err = e.adopt(sentinel.RecordName(g), raw, recordOf(pub, g))
		}
		if err != nil {
			return nil, fmt.Errorf("the standby's record of generation %d: %w", g, err)
		}
		rec, chain = r, append(chain, r)
		e.log.Info("this custodian's copy of the outbox was behind; a seal record came from the standby", slog.Uint64("generation", g))
	}
	if rec.Custody == nil {
		return chain, nil // vouch says what is wrong with it
	}
	sharesOf := func(have []byte) bool {
		_, err := sentinel.CheckSharesBytes(rec, have)
		return err == nil
	}
	if have, err := sentinel.ReadPublicFile(e.cfg.Outbox, sentinel.SharesName(generation)); err == nil && sharesOf(have) {
		return chain, nil
	}
	raw, err := e.cfg.Standby.FetchOutboxFile(ctx, p.Standby.Endpoint, sentinel.SharesName(generation))
	if err == nil {
		_, err = sentinel.CheckSharesBytes(rec, raw)
	}
	if err == nil {
		err = e.adopt(sentinel.SharesName(generation), raw, sharesOf)
	}
	if err != nil {
		return nil, fmt.Errorf("the standby's shares of generation %d: %w", generation, err)
	}
	e.log.Info("this custodian's copy of the outbox was behind; the shares came from the standby", slog.Uint64("generation", generation))
	return chain, nil
}

// recordOf says whether a file is the sentinel's seal record of that
// generation: under its key, and of that number.
func recordOf(pub crypto.SuitePublicKey, generation uint64) func([]byte) bool {
	return func(have []byte) bool {
		r, err := sentinel.ParseRecord(have, pub)
		return err == nil && r.Generation == generation
	}
}

// adopt takes a record or a shares file that came from the standby, and
// was held to what it must be, into this custodian's copy of the outbox.
// A file of that name that is there already and is not what valid holds
// such a file to — it does not verify — is replaced: it never was the
// sentinel's. One that is valid and differs stays, and is reported: the
// sentinel writes a record once.
func (e *Executor) adopt(name string, raw []byte, valid func(have []byte) bool) error {
	err := sentinel.AdoptPublicFile(e.cfg.Outbox, name, raw)
	if err == nil {
		return nil
	}
	have, rerr := sentinel.ReadPublicFile(e.cfg.Outbox, name)
	if rerr != nil || valid(have) {
		return err
	}
	e.log.Warn("a file of this custodian's copy of the outbox did not verify; the standby's takes its place", slog.String("file", name))
	return sentinel.ReplacePublicFile(e.cfg.Outbox, name, raw)
}

// lastWord is the sentinel's last word as this custodian knows it: the
// last generation it names and when it was said. It starts from the
// record the custodian's own trigger fired on, and moves to a later word
// the standby holds — a compromise report, or a heartbeat with a higher
// sequence number — when that word verifies as the custodian's own
// records must: under the sentinel's key and, when the policy pins the
// primary, its chip. A copy of the outbox that is behind saw the sentinel
// fall silent at an earlier word than its last; what was sealed between
// the two is the sentinel's, and the later word says so. A standby that
// gives no later word changes nothing.
func (e *Executor) lastWord(ctx context.Context, t Trigger) (*sentinel.Link, time.Time) {
	p := e.cfg.Policy
	pub, _ := p.Sentinel()
	last, at := t.reportedLast(), t.At
	attested := func(rec attestedRecord) bool {
		if !p.PinsPrimary() {
			return true
		}
		m, err := rec.Attested(e.cfg.Primary)
		return err == nil && p.PrimaryAllows(m)
	}
	if t.Compromise == nil {
		if raw, err := e.cfg.Standby.FetchOutboxFile(ctx, p.Standby.Endpoint, sentinel.HeartbeatFile); err == nil {
			if h, err := sentinel.ParseHeartbeat(raw, pub); err == nil && h.Last != nil && (t.Heartbeat == nil || h.Seq > t.Heartbeat.Seq) && attested(h) {
				last, at = h.Last, h.At
			}
		}
		if raw, err := e.cfg.Standby.FetchOutboxFile(ctx, p.Standby.Endpoint, sentinel.CompromiseFile); err == nil {
			if c, err := sentinel.ParseCompromise(raw, pub); err == nil && c.Last != nil && attested(c) {
				last, at = c.Last, c.DetectedAt
			}
		}
	}
	return last, at
}

// genomeOf is the report of a generation this custodian vouched for.
func (e *Executor) genomeOf(v vouched) *GenomeReport {
	return &GenomeReport{
		Generation: v.rec.Generation, Bundle: v.rec.Bundle, BundleSHA256: v.rec.BundleSHA256, BundleBytes: v.rec.BundleBytes,
		KeyID: v.rec.KeyID, PayloadSHA256: v.rec.PayloadSHA256, TreeSHA256: v.expected.TreeSHA256, SealedAt: v.rec.SealedAt,
	}
}
