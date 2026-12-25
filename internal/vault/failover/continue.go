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
	"io/fs"
	"log/slog"
	"slices"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// After a failover the standby goes on by itself (ADR 0041): it trains
// from the generation it restored, and its own sentinel seals what it
// produces as the chain's next generation. Under a policy that names that
// sentinel, the release authority reads the standby's outbox and records
// the generation that continues the chain (CHAIN_CONTINUED). It releases
// nothing for it: the record says what the authority saw and checked.
// Under a policy that names custodians as well, each custodian that
// carried the failover out does the same, by itself and on its own log
// (ADR 0042, step 9a).

// ContinuesChain reports whether the policy names the standby's own
// sentinel, and so has a chain for the authority to record after a
// failover.
func (p Policy) ContinuesChain() bool { return p.Standby.Sentinel != nil }

// StandbySentinelAllows reports whether measurement is one the policy pins
// the standby sentinel's records at.
func (p Policy) StandbySentinelAllows(measurement tee.Measurement) bool {
	s := p.Standby.Sentinel
	return s != nil && slices.Contains(s.Measurements, hex.EncodeToString(measurement))
}

// Released is the generation a failover released to the standby and the
// standby restored: what the first generation the standby seals must
// follow.
type Released struct {
	// DecisionID is the failover's, as FAILOVER_DECIDED recorded it.
	DecisionID ids.DecisionID
	// KeyID is the key the generation is sealed under, by the record of the
	// restore; empty when it is not known.
	KeyID        ids.KeyID
	Generation   uint64
	BundleSHA256 string
	// RestoredAt is when the standby restored it, by the standby's clock;
	// zero when it is not known.
	RestoredAt time.Time
}

// ReleasedBy returns what rep's failover released, for a report whose
// restore on the standby was confirmed.
func ReleasedBy(rep Report) (Released, error) {
	if rep.Status != StatusRestored || rep.Decision == nil || rep.Decision.DecisionID.IsZero() || rep.Genome == nil || rep.Restore == nil {
		return Released{}, errors.New("failover: there is no confirmed restore for the standby to go on from")
	}
	return Released{DecisionID: rep.Decision.DecisionID, KeyID: ids.KeyID(rep.Genome.KeyID), Generation: rep.Genome.Generation, BundleSHA256: rep.Genome.BundleSHA256, RestoredAt: rep.Restore.RestoredAt}, nil
}

// Continuation is the generation the standby's own sentinel sealed after
// the one released, as found in its outbox and checked.
type Continuation struct {
	Record sentinel.SealRecord
	// RecordSHA256 is the SHA-256 of the seal record as it was read.
	RecordSHA256 []byte
	// Measurement is what the record's TEE report attests.
	Measurement tee.Measurement
}

// FindContinuation reads, from the standby's outbox, the one record that
// can continue the chain — the seal record of the generation after the
// one released — and accepts it only when all of this holds:
//
//   - it verifies under the standby sentinel's key the policy names, and
//     says the generation its file name says;
//   - it names the released bundle as its parent;
//   - it carries a report of the standby's TEE, verified under verifier,
//     at a measurement the policy pins for the standby's sentinel;
//   - the outbox holds the bundle and the escrow envelope it describes,
//     and the key is escrowed to this authority (escrowTag).
//
// It returns the continuation; or, for a record that is there and fails a
// check, the file and the reason; or neither while the outbox holds no
// record of that generation. Nothing else in the outbox is looked at: an
// earlier chain under the same key, or a later generation that arrived
// first, is not what the authority waits for.
func FindContinuation(outbox string, p Policy, released Released, escrowTag string, verifier tee.Verifier) (*Continuation, *sentinel.Rejected, error) {
	own := p.standby().Sentinel
	if own == nil {
		return nil, nil, errors.New("failover: the policy names no standby sentinel")
	}
	return findContinuation(outbox, *own, released, verifier, func(rec sentinel.SealRecord) (bool, error) {
		_, env, err := sentinel.CheckGenome(outbox, rec)
		if err == nil && env.EscrowKey != escrowTag {
			err = fmt.Errorf("its key is escrowed to %s, not to this authority's %s", env.EscrowKey, escrowTag)
		}
		return false, err
	})
}

// SetResolver gives the set of custodians a re-dealing left in force for
// this machine, by the re-dealing's ID — the policy's own for none —, with
// the verifiers of its machines' TEEs, as this machine's lineage holds it;
// false when this machine does not know that set yet (Keeper.SetIn,
// Holder.SetIn). A record of the primary's chain, and of the chain the
// standby continues, is held by it to the set the record names
// (sentinel.Custody.InForce).
type SetResolver func(redealing string) ([]Custodian, CustodianVerifiers, bool)

// OwnSet is the SetResolver of a machine whose set no re-dealing has
// changed: the policy's own custodians, their TEEs verified by verifiers,
// and no other set.
func OwnSet(p Policy, verifiers CustodianVerifiers) SetResolver {
	return func(by string) ([]Custodian, CustodianVerifiers, bool) {
		if by != "" || p.Custody == nil {
			return nil, nil, false
		}
		return p.Custody.Custodians, verifiers, true
	}
}

// FindCustodianContinuation is FindContinuation as a custodian reads its
// copy of the standby's outbox (ADR 0042, step 9a). The record is held to
// the same: the standby sentinel's key, the released bundle as its parent,
// the report of the standby's TEE at a measurement the policy pins. And in
// place of one authority's escrow envelope, the generation's key must be
// held in shares dealt to the set of custodians the record names — the
// policy's own, or the set a re-dealing left in force, as this machine's
// lineage holds it (sets) —: each to that machine's escrow key in the
// policy or to the key a word of its own offers, the word beside the share
// and addressed to the standby's sentinel, as the primary's records are
// held when a failover releases from them. A record dealt to a set this
// machine does not know yet is waited for: nothing it holds says whether
// that dealing is right.
//
// Whether this custodian can open its own share is not asked here: it
// takes that share, or records that it could not, as it does of every
// generation (Keeper), and the record of the chain does not wait for it —
// every custodian names the same generation. A custodian's copy holds the
// records and the shares, not the bundles: the bundle is not looked for.
// Shares that have not reached the copy yet are waited for, as a record is.
func FindCustodianContinuation(outbox string, p Policy, released Released, sets SetResolver, verifier tee.Verifier) (*Continuation, *sentinel.Rejected, error) {
	if p.Custody == nil {
		return nil, nil, fmt.Errorf("failover: policy serial %d names no custodians", p.Serial)
	}
	own := p.standby().Sentinel
	if own == nil {
		return nil, nil, errors.New("failover: the policy names no standby sentinel")
	}
	return findCustodianContinuation(outbox, p, *own, nil, released, sets, verifier)
}

// findCustodianContinuation is FindCustodianContinuation for the sentinel
// own, the destination's: the sentinel that goes on with the chain where
// the genome went.
//
// Under a policy that names a fleet the record is the first of a turn of
// the ring, in (ADR 0044, decision 2): it names that turn of this policy,
// and beside its shares stand the words of as many custodians as give a
// key back, each of that turn and naming the generation released as the one
// restored — the move of the turn before is done by a generation sealed
// under those words, and by no other.
func findCustodianContinuation(outbox string, p Policy, own SentinelPin, in *sentinel.RingTurn, released Released, sets SetResolver, verifier tee.Verifier) (*Continuation, *sentinel.Rejected, error) {
	sid := own.ID
	return findContinuation(outbox, own, released, verifier, func(rec sentinel.SealRecord) (bool, error) {
		if rec.Custody == nil {
			return false, errors.New("its key is escrowed to one authority, not held in shares by the policy's custodians")
		}
		if in != nil {
			if err := sealedIn(rec, *in); err != nil {
				return false, err
			}
		}
		doc, err := sentinel.CheckShares(outbox, rec)
		switch {
		case errors.Is(err, fs.ErrNotExist):
			return true, nil
		case err != nil:
			return false, err
		}
		set, verifiers, known := sets(rec.Custody.InForce)
		if !known {
			return true, nil
		}
		if err := p.dealtTo(set, rec.Custody, doc, sid, verifiers); err != nil || in == nil {
			return false, err
		}
		by, err := p.wordsBeside(set, rec.Custody, doc, sid, verifiers, &sentinel.RestoredGeneration{Generation: released.Generation, BundleSHA256: released.BundleSHA256})
		if err == nil && len(by) < p.Custody.Threshold {
			err = fmt.Errorf("the words of %d custodian(s) of turn %d, naming generation %d as the one restored, stand beside its shares; the move is done under the words of %d",
				len(by), in.Turn, released.Generation, p.Custody.Threshold)
		}
		return false, err
	})
}

// sealedIn holds a record to the turn of the ring it is to be sealed in:
// it names that turn, under that policy.
func sealedIn(rec sentinel.SealRecord, in sentinel.RingTurn) error {
	switch named := rec.Turn(); {
	case named == nil:
		return fmt.Errorf("names no turn; it is to be sealed in turn %d of policy serial %d", in.Turn, in.PolicySerial)
	case *named != in:
		return fmt.Errorf("is sealed in turn %d of policy serial %d (policy %.12s); it is to be sealed in turn %d of policy serial %d (policy %.12s)",
			named.Turn, named.PolicySerial, named.PolicySHA256, in.Turn, in.PolicySerial, in.PolicySHA256)
	}
	return nil
}

// turnAfter is the turn the move of this executor's turn makes: the one the
// server it goes to seals in. None under a policy that names one standby.
func (e *Executor) turnAfter() *sentinel.RingTurn {
	if e.ring == nil {
		return nil
	}
	return &sentinel.RingTurn{PolicySerial: e.cfg.Policy.Serial, PolicySHA256: hex.EncodeToString(e.cfg.Policy.Digest()), Turn: e.ring.Turn + 1}
}

// ErrDidNotGoOn is what Continue returns under a policy that names a fleet
// when the server a move went to did not go on within the life of the
// decision: the decision is closed on this custodian's record, the move of
// the turn is not done, and the turn is still to be moved (ADR 0044,
// decision 2).
var ErrDidNotGoOn = errors.New("failover: the server the move went to did not go on within the life of the decision: the decision is closed, and the turn is still to be moved")

// findContinuation reads the record that can continue the chain and holds
// it to what does not depend on who reads it: the key of the sentinel that
// goes on where the genome went (own), the generation, the parent, the
// chip. held then says whether the generation's key is held as the reader
// needs it — or, with wait, that what would say so has not arrived yet.
func findContinuation(outbox string, own SentinelPin, released Released, verifier tee.Verifier, held func(sentinel.SealRecord) (wait bool, err error)) (*Continuation, *sentinel.Rejected, error) {
	generation := released.Generation + 1
	setAside := func(reason string) (*Continuation, *sentinel.Rejected, error) {
		return nil, &sentinel.Rejected{File: sentinel.RecordName(generation), Reason: reason}, nil
	}
	rec, raw, err := sentinel.ReadRecord(outbox, generation, own.Key)
	switch {
	case errors.Is(err, sentinel.ErrAbsent):
		return nil, nil, nil
	case err != nil:
		return setAside(err.Error())
	case rec.ParentBundleSHA256 != released.BundleSHA256:
		return setAside(fmt.Sprintf("names bundle %s as its parent; generation %d was released as bundle %s", rec.ParentBundleSHA256, released.Generation, released.BundleSHA256))
	}
	m, err := rec.Attested(verifier)
	if err == nil && !own.Allows(m) {
		err = fmt.Errorf("attested by %s measurement %x, which the policy does not pin for the standby's sentinel", own.Kind, m)
	}
	if err != nil {
		return setAside(err.Error())
	}
	wait, err := held(rec)
	switch {
	case wait:
		return nil, nil, nil
	case err != nil:
		return setAside(err.Error())
	}
	sum := sha256.Sum256(raw)
	return &Continuation{Record: rec, RecordSHA256: sum[:], Measurement: m}, nil, nil
}

// continuedPayload is the JSON payload of a KindChainContinued audit event.
type continuedPayload struct {
	PolicySerial uint64 `json:"policy_serial"`
	PolicySHA256 []byte `json:"policy_sha256"`
	// DecisionID is the failover the chain continues from.
	DecisionID ids.DecisionID `json:"decision_id"`
	// Sentinel is the standby sentinel's key ID; MeasurementHex is what
	// its record's TEE report attests.
	Sentinel       string       `json:"sentinel"`
	StandbyKind    tee.Provider `json:"standby_kind"`
	MeasurementHex string       `json:"measurement_hex"`
	Generation     uint64       `json:"generation"`
	BundleSHA256   string       `json:"bundle_sha256"`
	KeyID          ids.KeyID    `json:"key_id"`
	SealedAt       time.Time    `json:"sealed_at"`
	// The generation it follows: the one the failover released.
	ParentGeneration   uint64    `json:"parent_generation"`
	ParentBundleSHA256 string    `json:"parent_bundle_sha256"`
	RecordSHA256       []byte    `json:"record_sha256"`
	RecordedAt         time.Time `json:"recorded_at"`
	// FollowedBy, in the record of a custodian that confirmed no restore
	// of its own (decision 11; follow.go), are the custodians whose words
	// beside the record's shares it went by. Such a record has no
	// DecisionID: the custodian carried no failover out.
	FollowedBy []FollowedWord `json:"followed_by,omitempty"`
	// Turn and Server, under a policy that names a fleet (ADR 0044,
	// decision 2): the turn of the ring whose move the record completes, and
	// the index of the fleet server the genome went to, whose sentinel
	// Sentinel is. With this record the custodian is in the next turn, and
	// that server is its primary. Absent under a policy that names one
	// standby.
	Turn   *uint64 `json:"turn,omitempty"`
	Server uint32  `json:"server,omitempty"`
}

// ContinuationReport is the chain the standby continued, as recorded.
type ContinuationReport struct {
	Sentinel           string    `json:"sentinel"`
	MeasurementHex     string    `json:"measurement_hex"`
	Generation         uint64    `json:"generation"`
	BundleSHA256       string    `json:"bundle_sha256"`
	KeyID              string    `json:"key_id"`
	SealedAt           time.Time `json:"sealed_at"`
	ParentGeneration   uint64    `json:"parent_generation"`
	ParentBundleSHA256 string    `json:"parent_bundle_sha256"`
	// SealedAfterRestoreSeconds: from the restore the standby signed for to
	// the generation it sealed, both by the standby's clock.
	SealedAfterRestoreSeconds *float64         `json:"sealed_after_restore_seconds,omitempty"`
	RecordedAt                time.Time        `json:"recorded_at"`
	AuditID                   ids.AuditEventID `json:"audit_id"`
	// FollowedBy are the custodians whose words this custodian went by,
	// when it follows the chain without a restore of its own.
	FollowedBy []FollowedWord `json:"followed_by,omitempty"`
	// SetAside lists what the standby's outbox held as that generation and
	// did not count, and why.
	SetAside []sentinel.Rejected `json:"set_aside,omitempty"`
}

// report is the record as a report; restoredAt, when known, is when the
// standby restored the generation it follows.
func (p continuedPayload) report(auditID ids.AuditEventID, restoredAt time.Time) ContinuationReport {
	r := ContinuationReport{
		Sentinel: p.Sentinel, MeasurementHex: p.MeasurementHex, Generation: p.Generation, BundleSHA256: p.BundleSHA256,
		KeyID: string(p.KeyID), SealedAt: p.SealedAt, ParentGeneration: p.ParentGeneration, ParentBundleSHA256: p.ParentBundleSHA256,
		RecordedAt: p.RecordedAt, AuditID: auditID, FollowedBy: p.FollowedBy,
	}
	if !restoredAt.IsZero() {
		s := p.SealedAt.Sub(restoredAt).Seconds()
		r.SealedAfterRestoreSeconds = &s
	}
	return r
}

// continuedOnRecord returns the continuation the audit log holds for a
// failover's decision ID, if any. The record of a custodian that follows
// the others is under no decision, and is read by followedOnRecord.
func continuedOnRecord(events []audit_event.AuditEvent, decisionID ids.DecisionID) (*continuedPayload, ids.AuditEventID, error) {
	for _, e := range events {
		if e.Kind != audit_event.KindChainContinued {
			continue
		}
		var p continuedPayload
		if err := json.Unmarshal(e.Payload, &p); err != nil {
			return nil, "", fmt.Errorf("failover: audit event %s does not decode", e.EventID)
		}
		if p.DecisionID == decisionID {
			return &p, e.EventID, nil
		}
	}
	return nil, "", nil
}

// RecordContinuation puts c on the audit log as the chain the standby
// continues from released (CHAIN_CONTINUED) — once, and only from a restore
// the log itself confirms. A continuation already on record for that
// failover is returned as it was recorded and nothing is appended; one on
// record as another bundle is an error, not a second record.
func (e *Executor) RecordContinuation(c Continuation, released Released) (ContinuationReport, error) {
	p := e.cfg.Policy
	own := e.to.Sentinel
	switch {
	case own == nil:
		return ContinuationReport{}, errors.New("failover: the policy names no standby sentinel")
	case released.DecisionID.IsZero():
		return ContinuationReport{}, errors.New("failover: a continuation is recorded under the decision ID of its failover")
	case c.Record.Generation != released.Generation+1 || c.Record.ParentBundleSHA256 != released.BundleSHA256:
		return ContinuationReport{}, fmt.Errorf("failover: generation %d does not follow the released generation %d", c.Record.Generation, released.Generation)
	}
	events, err := e.cfg.Events()
	if err != nil {
		return ContinuationReport{}, err
	}
	pr, err := ReadProgress(p, events)
	if err != nil {
		return ContinuationReport{}, err
	}
	if e.ring != nil {
		// The move of this executor's turn, when the log has it as done: the
		// ring is in a later turn by it.
		if n := e.ring.Turn; uint64(len(pr.Ring.Moves)) > n {
			was := pr.Ring.Moves[n]
			if was.DecisionID != released.DecisionID || was.Continued.BundleSHA256 != c.Record.BundleSHA256 {
				return ContinuationReport{}, fmt.Errorf("failover: audit event %s already records the move of turn %d as done with generation %d (bundle %s) on fleet server %d; this is another", was.Continued.AuditID, n, was.Continued.Generation, was.Continued.BundleSHA256, was.To)
			}
			return was.Continued, nil
		}
		if err := sealedIn(c.Record, *e.turnAfter()); err != nil {
			return ContinuationReport{}, fmt.Errorf("failover: generation %d %w", c.Record.Generation, err)
		}
	}
	switch {
	case pr.Released == nil || pr.Released.DecisionID != released.DecisionID || pr.Released.Generation != released.Generation || pr.Released.BundleSHA256 != released.BundleSHA256:
		return ContinuationReport{}, fmt.Errorf("failover: the audit log holds no confirmed restore of generation %d under decision %s for the standby to go on from", released.Generation, released.DecisionID)
	}
	if was := pr.Continued; was != nil {
		if was.BundleSHA256 != c.Record.BundleSHA256 {
			return ContinuationReport{}, fmt.Errorf("failover: audit event %s already records generation %d as bundle %s; the standby's outbox now holds %s", was.AuditID, was.Generation, was.BundleSHA256, c.Record.BundleSHA256)
		}
		return *was, nil
	}
	payload := continuedPayload{
		PolicySerial:       p.Serial,
		PolicySHA256:       p.Digest(),
		DecisionID:         released.DecisionID,
		Sentinel:           own.ID,
		StandbyKind:        tee.Provider(e.to.Kind),
		MeasurementHex:     hex.EncodeToString(c.Measurement),
		Generation:         c.Record.Generation,
		BundleSHA256:       c.Record.BundleSHA256,
		KeyID:              ids.KeyID(c.Record.KeyID),
		SealedAt:           c.Record.SealedAt,
		ParentGeneration:   released.Generation,
		ParentBundleSHA256: released.BundleSHA256,
		RecordSHA256:       c.RecordSHA256,
		RecordedAt:         e.cfg.Clock.Now().UTC(),
		Turn:               e.turnOf(),
		Server:             e.to.Server,
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return ContinuationReport{}, err
	}
	auditID, err := e.cfg.Audit.Emit(audit_event.KindChainContinued, raw, "", "", "")
	if err != nil {
		return ContinuationReport{}, err
	}
	e.log.Info("the standby continues the chain", slog.String("decision_id", string(released.DecisionID)), slog.String("standby_sentinel", own.ID),
		slog.Uint64("generation", c.Record.Generation), slog.String("bundle_sha256", c.Record.BundleSHA256))
	return payload.report(auditID, pr.Released.RestoredAt), nil
}

// Continue waits for the standby to seal the generation after the one
// released, and records it. It returns the record made — or, when ctx ends
// first, ctx's error. A record of that generation that fails a check is
// noted once, in the log and in the report, and waited past: a file still
// being copied checks out when it is whole. It looks as ContinueOnce does,
// once each poll.
func (e *Executor) Continue(ctx context.Context, released Released) (ContinuationReport, error) {
	var setAside []sentinel.Rejected
	seen := map[string]bool{}
	for {
		cr, done, rejected, err := e.ContinueOnce(released)
		switch {
		case errors.Is(err, ErrDidNotGoOn):
			return ContinuationReport{SetAside: setAside}, err
		case err != nil:
			return ContinuationReport{}, err
		case done:
			cr.SetAside = setAside
			return cr, nil
		}
		if rejected != nil && !seen[rejected.Reason] {
			seen[rejected.Reason] = true
			setAside = append(setAside, *rejected)
			e.log.Warn("a record in the standby's outbox does not continue the chain", slog.String("file", rejected.File), slog.String("reason", rejected.Reason))
		}
		select {
		case <-ctx.Done():
			return ContinuationReport{}, ctx.Err()
		case <-time.After(e.cfg.Poll):
		}
	}
}

// ContinueOnce is one look of Continue: done says the generation after
// the one released is on the log as continuing the chain — recorded now
// from the standby's outbox, or as it was recorded before —; otherwise
// nothing continues the chain yet, and aside is a record there that does
// not, with why. Under a policy that names a fleet the move is waited for
// as long as its decision lives, and no longer: a decision whose life has
// run out with the server not gone on is closed on the record, and the
// error is ErrDidNotGoOn.
//
// A custodian's host that holds its log open for nothing while it waits —
// the words that let the server go on are acts on that log (KeeperConfig.
// Acts) — looks outside it (FindRingContinuation, FindCustodianContinuation)
// and opens it for this alone: to record what it found, and to close the
// decision when its life has run out (OpenDecision.Closes).
func (e *Executor) ContinueOnce(released Released) (cr ContinuationReport, done bool, aside *sentinel.Rejected, err error) {
	p := e.cfg.Policy
	own := e.to.Sentinel
	switch {
	case own == nil:
		return ContinuationReport{}, false, nil, errors.New("failover: the policy names no standby sentinel: there is no chain to wait for")
	case e.cfg.StandbyOutbox == "" || e.cfg.StandbySentinel == nil:
		return ContinuationReport{}, false, nil, errors.New("failover: the standby's outbox and a verifier for its TEE are required to record the chain it continues")
	case released.DecisionID.IsZero():
		return ContinuationReport{}, false, nil, errors.New("failover: there is no confirmed restore for the standby to go on from")
	}
	if e.ring != nil {
		events, err := e.cfg.Events()
		if err != nil {
			return ContinuationReport{}, false, nil, err
		}
		pr, err := ReadProgress(p, events)
		switch {
		case err != nil:
			return ContinuationReport{}, false, nil, err
		case uint64(len(pr.Ring.Moves)) > e.ring.Turn:
			// The move is on the log as done: under this decision, as it was
			// recorded — or by the words of the others, elsewhere.
			was := pr.Ring.Moves[e.ring.Turn]
			if was.DecisionID != released.DecisionID {
				return ContinuationReport{}, false, nil, fmt.Errorf("failover: this custodian's log has the move of turn %d done on fleet server %d (audit event %s), and not under decision %s", e.ring.Turn, was.To, was.Continued.AuditID, released.DecisionID)
			}
			return was.Continued, true, nil, nil
		case pr.Open == nil || pr.Open.DecisionID != released.DecisionID || pr.Released == nil:
			return ContinuationReport{}, false, nil, fmt.Errorf("failover: this custodian's log holds no open decision %s with a confirmed restore: there is nothing for fleet server %d to go on from", released.DecisionID, e.to.Server)
		case !e.cfg.Clock.Now().Before(pr.Open.Closes(p)):
			if err := e.closeDecision(*pr.Open, e.didNotGoOn(*pr.Open, *pr.Released), FaultNotGoneOn); err != nil {
				return ContinuationReport{}, false, nil, err
			}
			return ContinuationReport{}, false, nil, ErrDidNotGoOn
		}
	}
	// One authority looks for a generation escrowed to it; a custodian, for
	// one dealt to the set of custodians the record names, as its log has
	// that set now.
	var c *Continuation
	switch {
	case e.me == nil:
		c, aside, err = FindContinuation(e.cfg.StandbyOutbox, p, released, escrow.KeyTag(e.cfg.Escrow.PublicKey()), e.cfg.StandbySentinel)
	case e.ring != nil:
		var sets SetResolver
		if sets, err = e.setsNow(); err == nil {
			c, aside, err = p.FindRingContinuation(e.cfg.StandbyOutbox, e.ring.Turn, e.to.Server, released, sets, e.cfg.StandbySentinel)
		}
	default:
		var sets SetResolver
		if sets, err = e.setsNow(); err == nil {
			c, aside, err = findCustodianContinuation(e.cfg.StandbyOutbox, p, *own, nil, released, sets, e.cfg.StandbySentinel)
		}
	}
	switch {
	case err != nil:
		return ContinuationReport{}, false, nil, err
	case c == nil:
		return ContinuationReport{}, false, aside, nil
	}
	if cr, err = e.RecordContinuation(*c, released); err != nil {
		return ContinuationReport{}, false, nil, err
	}
	return cr, true, nil, nil
}

// FindRingContinuation is FindCustodianContinuation under a policy that
// names a fleet: in outbox, this custodian's copy of the outbox fleet
// server to has in the turn after turn, the first record of that turn —
// the record that does the move of turn, going on from released —, held
// to the set of custodians it names as sets has it, and its reports to the
// server's sentinel by verifier (Policy.FleetVerifiers). It is what a
// custodian's host looks for outside its log while the move is under way,
// before it records it (Executor.ContinueOnce).
func (p Policy) FindRingContinuation(outbox string, turn uint64, to uint32, released Released, sets SetResolver, verifier tee.Verifier) (*Continuation, *sentinel.Rejected, error) {
	if !p.NamesFleet() {
		return nil, nil, fmt.Errorf("failover: policy serial %d names no fleet: its move goes to the standby it names (FindCustodianContinuation)", p.Serial)
	}
	own, err := p.sentinelOf(to)
	if err != nil {
		return nil, nil, err
	}
	after := sentinel.RingTurn{PolicySerial: p.Serial, PolicySHA256: hex.EncodeToString(p.Digest()), Turn: turn + 1}
	return findCustodianContinuation(outbox, p, own, &after, released, sets, verifier)
}
