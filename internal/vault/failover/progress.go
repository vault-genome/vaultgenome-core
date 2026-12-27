// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// Under a policy that names the standby's sentinel the authority's work
// does not end with the failover (ADR 0041): it records the chain the
// standby continues, and watches the standby as it watched the primary. An
// authority that restarts in the middle reads how far it got from its own
// audit log, and goes on from there.

// Progress is how far the audit log shows the failover of one policy went.
type Progress struct {
	// DecisionID is the failover's; empty while the policy has carried
	// none out.
	DecisionID ids.DecisionID
	// Released is what the failover released, once the standby's restore
	// of it was confirmed; nil before.
	Released *Released
	// Continued is the chain the standby continued, once it is on record.
	Continued *ContinuationReport
	// Followed are the custodians whose words a custodian went by when it
	// took the standby's chain for the one that goes on without a restore
	// of its own (ADR 0042, decision 11; follow.go); nil otherwise. Released
	// is then the generation of the primary's chain the standby went on
	// from, under no decision of this custodian's, and Continued the
	// record it follows.
	Followed []FollowedWord
	// Open is a custodian's decision under this policy that is on its log
	// with neither a confirmed restore nor the record that it was not
	// completed (ADR 0042, decision 5); nil when there is none, and always
	// for the one release authority.
	Open *OpenDecision
	// Ring, under a policy that names a fleet, is the state of the ring as
	// the log holds it (ADR 0044, decision 2): the turn the custodian is in,
	// the primary of that turn, and the moves that are done. Everything
	// above is then of that turn, and of no turn before it: Open is the
	// decision of the turn that is neither closed nor carried out as its
	// move — it stays open until the server it moves to goes on, which is
	// the next turn —, DecisionID and Released say that its restore is
	// confirmed, and Continued and Followed are never set: a continuation
	// ends the turn (Ring.Moves). Nil under a policy that names one standby.
	Ring *Ring
	// RestoredIn is, with Released under a policy that names a fleet, the TEE
	// that restore was done in: the one its receipt was signed by, as the
	// record of the restore names it.
	RestoredIn RestoredIn
	// Bound, under a policy that names a fleet, is the decision of the turn
	// the ring is in that binds this custodian still, though it is closed
	// (ADR 0044, decision 5): a share was released under it, it was closed
	// before its life ran out, and on no statement of the server it went to
	// that the server gave the share up. Until that life has run out the
	// custodian decides nothing in the turn, and so releases nothing more
	// for it. In the turn this policy took the ring up in it may be a
	// decision of a policy before (boundBefore). Nil when no decision binds
	// so.
	Bound *BoundDecision
}

// RestoredIn is the TEE of a fleet server a restore was confirmed on, by its
// kind and what it attested. Nothing, where the record names nothing.
type RestoredIn struct {
	Kind        tee.Provider
	Measurement []byte
}

// BoundDecision is a decision that binds its custodian still, closed or left
// under a policy before (Progress.Bound): Server is the fleet server its
// share was released to, as the policy of PolicySerial numbers it, and Until
// when its life runs out — by which time that server has destroyed what it
// held.
type BoundDecision struct {
	DecisionID   ids.DecisionID
	PolicySerial uint64
	Server       uint32
	Until        time.Time
}

// OpenDecision is a custodian's decision that is still to be carried out
// or closed: a custodian that is started again takes it up from here.
type OpenDecision struct {
	DecisionID ids.DecisionID
	DecidedAt  time.Time
	// TriggerAt is when the sentinel said the word the decision was taken
	// on — its last heartbeat, or its compromise report — by the
	// sentinel's own clock.
	TriggerAt time.Time
	AuditID   ids.AuditEventID
	// Server, under a policy that names a fleet, is the index of the fleet
	// server the decision's move goes to.
	Server uint32
	// Trigger is the sign of failure the decision was taken on, Sentinel
	// the sentinel it came from, and EvidenceSHA256 the digest of that
	// sentinel's record it stood on; PrimaryMeasurementHex and
	// ReportedLast, what that record said of the primary, where it said
	// it. A decision that moves within its turn (ADR 0044, decision 5) is
	// taken on the same trigger.
	Trigger               TriggerKind
	Sentinel              string
	EvidenceSHA256        []byte
	PrimaryMeasurementHex string
	ReportedLast          *uint64
}

// Closes is when the decision is closed under policy p: the policy's
// decision life after it was recorded, by the custodian's clock (ADR 0042,
// decision 5).
func (o OpenDecision) Closes(p Policy) time.Time {
	return o.DecidedAt.Add(p.Custody.DecisionLife())
}

// cause is the alarm the decision was taken on, as the custodian's word in
// the turn after names it (sentinel.Word.Cause).
func (o OpenDecision) cause() *sentinel.MoveCause {
	return &sentinel.MoveCause{Trigger: string(o.Trigger), Sentinel: o.Sentinel, EvidenceSHA256: hex.EncodeToString(o.EvidenceSHA256)}
}

// measurement is what the record the decision stood on attests of the
// primary (PrimaryMeasurementHex): nothing, where it said nothing.
func (o OpenDecision) measurement() ([]byte, error) {
	m, err := hex.DecodeString(o.PrimaryMeasurementHex)
	if err != nil {
		return nil, fmt.Errorf("failover: decision %s names the primary's measurement as %q, which is not hex", o.DecisionID, o.PrimaryMeasurementHex)
	}
	return m, nil
}

// notCompletedPayload is the JSON payload of a KindFailoverNotCompleted
// audit event: a custodian's decision that ran out its life with no
// restore confirmed.
type notCompletedPayload struct {
	DecisionID   ids.DecisionID `json:"decision_id"`
	PolicySerial uint64         `json:"policy_serial"`
	PolicySHA256 []byte         `json:"policy_sha256"`
	Index        uint32         `json:"index"`
	Reason       string         `json:"reason"`
	DecidedAt    time.Time      `json:"decided_at"`
	ClosedAt     time.Time      `json:"closed_at"`
	// Turn, under a policy that names a fleet, is the turn of the ring the
	// decision was of (ADR 0044, decision 2): the turn is still to be moved.
	Turn *uint64 `json:"turn,omitempty"`
	// GaveUp, where the decision is closed because the server it went to
	// gave this custodian's share up (ADR 0044, decision 5), is that
	// server's statement as it came: on it, and on nothing else, the
	// custodian decides again in the turn before the decision's life has
	// run out.
	GaveUp *GaveUpStatement `json:"gave_up,omitempty"`
	// Under, where the operator's stop list was in force for the ring when
	// the decision was closed (ADR 0045, decision 7), is that list: a move
	// the stop came in the middle of, or one whose server did not go on under
	// it. The turn is not spent.
	revocation.Under
	// ServerFault, under a policy that names a fleet, is what the move came
	// to on the server it went to, where it came to nothing by that server's
	// doing: the custodian leaves the server out for as long as a decision
	// lives (ADR 0044, decision 5).
	ServerFault ServerFault `json:"server_fault,omitempty"`
}

// policyInForcePayload is the JSON payload of a KindPolicyInForce audit
// event: the host was started under the policy it names.
type policyInForcePayload struct {
	PolicySerial uint64    `json:"policy_serial"`
	PolicySHA256 []byte    `json:"policy_sha256"`
	Since        time.Time `json:"since"`
}

// ranUnder are the kinds of record that name the policy their host ran
// under when it wrote them, or one before it — the keeper of a closed
// chain names that chain's policy, a re-dealing the host inherited names
// its own —, and never a later one: the host's starts under a policy, what
// it decided, closed, held, destroyed and found, and the chain it took for
// the one that goes on. A re-dealing of a later policy is refused before
// anything of it is written (replacing.go). The hearing's records are not
// among them: one can carry the serial of an operator's list.
var ranUnder = map[audit_event.Kind]bool{
	audit_event.KindPolicyInForce: true, audit_event.KindFailoverDecided: true, audit_event.KindFailoverNotCompleted: true,
	audit_event.KindKeyShareHeld: true, audit_event.KindKeyShareDestroyed: true, audit_event.KindCustodyFault: true,
	audit_event.KindChainContinued: true,
}

// notRolledBack refuses p where the host's log shows it ran under a policy
// of a higher serial (ranUnder): a newer serial retires the older ones,
// and an older signed policy file put back on the host does not take the
// place of the newer (finding A6-8). The refusal names the record.
func notRolledBack(p Policy, events []audit_event.AuditEvent) error {
	var (
		highest uint64
		by      ids.AuditEventID
	)
	for _, e := range events {
		if !ranUnder[e.Kind] {
			continue
		}
		var s struct {
			PolicySerial uint64 `json:"policy_serial"`
		}
		if json.Unmarshal(e.Payload, &s) != nil {
			return fmt.Errorf("failover: audit event %s does not decode", e.EventID)
		}
		if s.PolicySerial > highest {
			highest, by = s.PolicySerial, e.EventID
		}
	}
	if p.Serial < highest {
		return fmt.Errorf("failover: policy serial %d is older than serial %d already applied in the audit log (audit event %s, %s; rollback refused)", p.Serial, highest, by, kindOf(events, by))
	}
	return nil
}

// kindOf is the kind of the record id names.
func kindOf(events []audit_event.AuditEvent, id ids.AuditEventID) audit_event.Kind {
	for _, e := range events {
		if e.EventID == id {
			return e.Kind
		}
	}
	return ""
}

// StartedUnder records that this host was started under the policy, the
// first time its log, which holds events, names that policy so
// (KindPolicyInForce): a start under an older one is refused by that record
// from then on (notRolledBack), even on a log the host wrote nothing else to
// under this policy. The host records it as it starts, once it has found that
// the policy may run there: it may be quiet for weeks, and has an executor
// only from an alarm on.
func (p Policy) StartedUnder(events []audit_event.AuditEvent, log kms.AuditEmitter, now time.Time) error {
	digest := p.Digest()
	for _, ev := range events {
		if ev.Kind != audit_event.KindPolicyInForce {
			continue
		}
		var was policyInForcePayload
		if json.Unmarshal(ev.Payload, &was) != nil {
			return fmt.Errorf("failover: audit event %s does not decode", ev.EventID)
		}
		if was.PolicySerial == p.Serial && bytes.Equal(was.PolicySHA256, digest) {
			return nil
		}
	}
	raw, err := json.Marshal(policyInForcePayload{PolicySerial: p.Serial, PolicySHA256: digest, Since: now.UTC()})
	if err == nil {
		_, err = log.Emit(audit_event.KindPolicyInForce, raw, "", "", "")
	}
	if err != nil {
		return fmt.Errorf("failover: the start under policy serial %d could not be recorded: %w", p.Serial, err)
	}
	return nil
}

// inForce records the start of the executor's host, where the host has not
// (StartedUnder).
func (e *Executor) inForce() error {
	events, err := e.cfg.Events()
	if err != nil {
		return err
	}
	return e.cfg.Policy.StartedUnder(events, e.cfg.Audit, e.cfg.Clock.Now())
}

// Spent reports whether the policy carried out its failover. For the one
// release authority that is its decision: the whole key goes with it. For
// a custodian it is a restore it confirmed, and nothing less: a decision
// that came to nothing is closed on its record, and the custodian watches
// again.
//
// A custodian that follows the others (Followed) has carried nothing out,
// and the policy is spent for it all the same: the failover was carried
// out by as many custodians as give a key, and it decides nothing more.
func (pr Progress) Spent() bool { return !pr.DecisionID.IsZero() || pr.Followed != nil }

// ReadProgress reads, from a verified audit log, how far p's failover
// went: decided, restored and confirmed, continued. It refuses a log that
// shows the host ran under a policy of a higher serial than p
// (notRolledBack), one that holds a failover under another policy of p's
// serial — as CheckNotSpent does —, and one whose records of the failover
// do not agree with each other.
func ReadProgress(p Policy, events []audit_event.AuditEvent) (Progress, error) {
	if err := notRolledBack(p, events); err != nil {
		return Progress{}, err
	}
	if p.NamesFleet() {
		return readRingProgress(p, events)
	}
	if p.Custody != nil {
		return readCustodianProgress(p, events)
	}
	var (
		pr      Progress
		decided decidedPayload
	)
	for _, e := range events {
		if e.Kind != audit_event.KindFailoverDecided {
			continue
		}
		var d decidedPayload
		if json.Unmarshal(e.Payload, &d) != nil {
			return Progress{}, fmt.Errorf("failover: audit event %s does not decode", e.EventID)
		}
		if d.PolicySerial != p.Serial || d.Decision != DecisionFailover {
			continue
		}
		switch {
		case !bytes.Equal(d.PolicySHA256, p.Digest()):
			return Progress{}, fmt.Errorf("failover: policy serial %d already carried out a failover (audit event %s) as another policy than this one; moving again needs a new policy", p.Serial, e.EventID)
		case d.DecisionID.IsZero() || d.Generation == nil:
			return Progress{}, fmt.Errorf("failover: audit event %s records a failover without its decision ID or its generation", e.EventID)
		case pr.Spent():
			return Progress{}, fmt.Errorf("failover: the audit log holds two failovers under policy serial %d (%s and audit event %s)", p.Serial, pr.DecisionID, e.EventID)
		}
		pr.DecisionID, decided = d.DecisionID, d
	}
	if !pr.Spent() {
		return pr, nil
	}
	for _, e := range events {
		if e.Kind != audit_event.KindCrossCloudRestoreCompleted {
			continue
		}
		var c struct {
			DecisionID   ids.DecisionID `json:"decision_id"`
			KeyID        ids.KeyID      `json:"key_id"`
			BundleSHA256 string         `json:"bundle_sha256"`
			Generation   uint64         `json:"generation"`
			RestoredAt   time.Time      `json:"restored_at"`
		}
		if json.Unmarshal(e.Payload, &c) != nil {
			return Progress{}, fmt.Errorf("failover: audit event %s does not decode", e.EventID)
		}
		if c.DecisionID != pr.DecisionID {
			continue
		}
		if c.Generation != *decided.Generation || c.BundleSHA256 != decided.BundleSHA256 {
			return Progress{}, fmt.Errorf("failover: audit event %s confirms the restore of generation %d (%s); decision %s was to restore generation %d (%s)",
				e.EventID, c.Generation, c.BundleSHA256, pr.DecisionID, *decided.Generation, decided.BundleSHA256)
		}
		pr.Released = &Released{DecisionID: pr.DecisionID, KeyID: c.KeyID, Generation: c.Generation, BundleSHA256: c.BundleSHA256, RestoredAt: c.RestoredAt}
	}
	was, auditID, err := continuedOnRecord(events, pr.DecisionID)
	if err != nil {
		return Progress{}, err
	}
	if was != nil {
		if pr.Released == nil || was.ParentBundleSHA256 != pr.Released.BundleSHA256 {
			return Progress{}, fmt.Errorf("failover: audit event %s records a chain continued from a restore that is not on record", auditID)
		}
		r := was.report(auditID, pr.Released.RestoredAt)
		pr.Continued = &r
	}
	return pr, nil
}

// readCustodianProgress is ReadProgress for a custodian's log (ADR 0042,
// decision 5). A custodian may have decided more than once under one
// policy: a decision that ran out its life with no restore confirmed is
// closed by a record of its own, and the custodian watches again. What
// spends the policy is a restore the custodian confirmed. At most one
// decision is open: on the log with neither.
func readCustodianProgress(p Policy, events []audit_event.AuditEvent) (Progress, error) {
	if err := p.noRingOn(events); err != nil {
		return Progress{}, err
	}
	type decision struct {
		d       decidedPayload
		auditID ids.AuditEventID
	}
	type restore struct {
		rel     Released
		auditID ids.AuditEventID
	}
	var (
		decisions []decision
		closed    = map[ids.DecisionID]bool{}
		restored  = map[ids.DecisionID]restore{}
	)
	for _, e := range events {
		switch e.Kind {
		case audit_event.KindFailoverDecided:
			var d decidedPayload
			if json.Unmarshal(e.Payload, &d) != nil {
				return Progress{}, fmt.Errorf("failover: audit event %s does not decode", e.EventID)
			}
			if d.PolicySerial != p.Serial || d.Decision != DecisionFailover {
				continue
			}
			switch {
			case !bytes.Equal(d.PolicySHA256, p.Digest()):
				return Progress{}, fmt.Errorf("failover: policy serial %d already carried out a failover (audit event %s) as another policy than this one; moving again needs a new policy", p.Serial, e.EventID)
			case d.DecisionID.IsZero():
				return Progress{}, fmt.Errorf("failover: audit event %s records a failover without its decision ID", e.EventID)
			}
			decisions = append(decisions, decision{d, e.EventID})
		case audit_event.KindFailoverNotCompleted:
			var c notCompletedPayload
			if json.Unmarshal(e.Payload, &c) != nil {
				return Progress{}, fmt.Errorf("failover: audit event %s does not decode", e.EventID)
			}
			if c.PolicySerial == p.Serial {
				closed[c.DecisionID] = true
			}
		case audit_event.KindCrossCloudRestoreCompleted:
			var c struct {
				DecisionID   ids.DecisionID `json:"decision_id"`
				KeyID        ids.KeyID      `json:"key_id"`
				BundleSHA256 string         `json:"bundle_sha256"`
				Generation   uint64         `json:"generation"`
				RestoredAt   time.Time      `json:"restored_at"`
			}
			if json.Unmarshal(e.Payload, &c) != nil {
				return Progress{}, fmt.Errorf("failover: audit event %s does not decode", e.EventID)
			}
			// A custodian's decision names no generation — the standby names
			// the key it assembles, and the custodian vouches for it after —
			// so what was restored is what the restore's own record says: once.
			if was, ok := restored[c.DecisionID]; ok && (was.rel.Generation != c.Generation || was.rel.BundleSHA256 != c.BundleSHA256) {
				return Progress{}, fmt.Errorf("failover: audit event %s confirms the restore of generation %d (%s) under decision %s, which the log already holds as the restore of generation %d (%s)",
					e.EventID, c.Generation, c.BundleSHA256, c.DecisionID, was.rel.Generation, was.rel.BundleSHA256)
			}
			restored[c.DecisionID] = restore{Released{DecisionID: c.DecisionID, KeyID: c.KeyID, Generation: c.Generation, BundleSHA256: c.BundleSHA256, RestoredAt: c.RestoredAt}, e.EventID}
		}
	}
	var pr Progress
	for _, dec := range decisions {
		id := dec.d.DecisionID
		switch r, done := restored[id]; {
		case done && !pr.DecisionID.IsZero() && pr.DecisionID != id:
			return Progress{}, fmt.Errorf("failover: the audit log holds two failovers carried out under policy serial %d (%s and %s)", p.Serial, pr.DecisionID, id)
		case done:
			rel := r.rel
			pr.DecisionID, pr.Released = id, &rel
		case closed[id]:
		case pr.Open != nil:
			return Progress{}, fmt.Errorf("failover: the audit log holds two open decisions under policy serial %d (%s and %s): one of them was to be closed before the other was taken", p.Serial, pr.Open.DecisionID, id)
		default:
			pr.Open = &OpenDecision{DecisionID: id, DecidedAt: dec.d.DecidedAt, TriggerAt: dec.d.TriggerAt, AuditID: dec.auditID}
		}
	}
	followed, followedID, err := followedOnRecord(p, events)
	switch {
	case err != nil:
		return Progress{}, err
	case followed != nil && pr.Spent():
		return Progress{}, fmt.Errorf("failover: audit event %s records that this custodian follows the others under policy serial %d, and the log holds a restore it confirmed itself (decision %s)", followedID, p.Serial, pr.DecisionID)
	case followed != nil:
		// It follows the chain the others moved to: nothing of its own is
		// open, and what the standby went on from is what that record names.
		r := followed.report(followedID, time.Time{})
		pr.Open, pr.Followed, pr.Continued = nil, followed.FollowedBy, &r
		pr.Released = &Released{Generation: followed.ParentGeneration, BundleSHA256: followed.ParentBundleSHA256}
		return pr, nil
	}
	if !pr.Spent() {
		return pr, nil
	}
	// The failover was carried out: nothing of it is left open.
	pr.Open = nil
	was, auditID, err := continuedOnRecord(events, pr.DecisionID)
	if err != nil {
		return Progress{}, err
	}
	if was != nil {
		if was.ParentBundleSHA256 != pr.Released.BundleSHA256 {
			return Progress{}, fmt.Errorf("failover: audit event %s records a chain continued from a restore that is not on record", auditID)
		}
		r := was.report(auditID, pr.Released.RestoredAt)
		pr.Continued = &r
	}
	return pr, nil
}

// followedOnRecord returns the record that this custodian follows the
// others under policy p — the chain continued, with the custodians whose
// words it went by — if its log holds one. Two that name different
// generations are an error: a custodian follows once.
func followedOnRecord(p Policy, events []audit_event.AuditEvent) (*continuedPayload, ids.AuditEventID, error) {
	var (
		found   *continuedPayload
		auditID ids.AuditEventID
	)
	for _, e := range events {
		if e.Kind != audit_event.KindChainContinued {
			continue
		}
		var c continuedPayload
		if err := json.Unmarshal(e.Payload, &c); err != nil {
			return nil, "", fmt.Errorf("failover: audit event %s does not decode", e.EventID)
		}
		if len(c.FollowedBy) == 0 || c.PolicySerial != p.Serial || !bytes.Equal(c.PolicySHA256, p.Digest()) {
			continue
		}
		if found != nil && (found.BundleSHA256 != c.BundleSHA256 || found.Generation != c.Generation) {
			return nil, "", fmt.Errorf("failover: the audit log holds two records that this custodian follows the others under policy serial %d (audit events %s and %s), of different generations", p.Serial, auditID, e.EventID)
		}
		if found == nil {
			found, auditID = &c, e.EventID
		}
	}
	return found, auditID, nil
}

// decisionOnRecord returns the decision to fail over with that ID, as
// this log records it under policy p; ok is false when it records none.
func decisionOnRecord(p Policy, events []audit_event.AuditEvent, id ids.DecisionID) (d decidedPayload, ok bool, err error) {
	for _, e := range events {
		if e.Kind != audit_event.KindFailoverDecided {
			continue
		}
		var was decidedPayload
		if json.Unmarshal(e.Payload, &was) != nil {
			return decidedPayload{}, false, fmt.Errorf("failover: audit event %s does not decode", e.EventID)
		}
		if was.DecisionID == id && was.Decision == DecisionFailover && was.PolicySerial == p.Serial && bytes.Equal(was.PolicySHA256, p.Digest()) {
			return was, true, nil
		}
	}
	return decidedPayload{}, false, nil
}

// Resume builds the executor of a policy that already carried out its
// failover and names the standby's sentinel. What is left for it is the
// standby's chain and the watch on the standby: Failover refuses, as the
// policy is spent. It returns how far the log shows the failover went,
// and records the host's start under the policy the first time, as New
// does (inForce). A policy that has not failed over is New's to arm; one
// whose restore was never confirmed, or that names no standby sentinel,
// has nothing left to do, and moving again takes a new policy; one older
// than a policy the host ran under is refused (notRolledBack).
func Resume(cfg Config) (*Executor, Progress, error) {
	e, err := wire(cfg)
	if err != nil {
		return nil, Progress{}, err
	}
	p := cfg.Policy
	if e.to.Sentinel == nil {
		events, err := cfg.Events()
		if err != nil {
			return nil, Progress{}, err
		}
		if err := CheckNotSpent(p, events); err != nil {
			return nil, Progress{}, err
		}
		if e.ring != nil {
			return nil, Progress{}, fmt.Errorf("failover: turn %d of policy serial %d has no decision open: there is nothing to go on with", e.ring.Turn, p.Serial)
		}
		return nil, Progress{}, fmt.Errorf("failover: policy serial %d has not carried out a failover: there is nothing to go on with", p.Serial)
	}
	events, err := cfg.Events()
	if err != nil {
		return nil, Progress{}, err
	}
	pr, err := ReadProgress(p, events)
	switch {
	case err != nil:
		return nil, Progress{}, err
	case !pr.Spent():
		return nil, Progress{}, fmt.Errorf("failover: policy serial %d has not carried out a failover: there is nothing to go on with", p.Serial)
	case pr.Released == nil:
		return nil, Progress{}, fmt.Errorf("failover: policy serial %d already carried out a failover (decision %s), and the standby's restore was never confirmed; moving again needs a new policy", p.Serial, pr.DecisionID)
	case e.cfg.StandbyOutbox == "" || e.cfg.StandbySentinel == nil:
		return nil, Progress{}, errors.New("failover: the standby's outbox and a verifier for its TEE are required to go on after the failover")
	}
	if err := e.inForce(); err != nil {
		return nil, Progress{}, err
	}
	return e, pr, nil
}

// NewStandbyWatcher watches the standby's own outbox after a failover the
// way NewWatcher watched the primary's: only what verifies under the
// standby sentinel's key and carries the standby TEE's report, under
// verifier, counts; the policy's triggers are the same. The standby is the
// primary by then, and one serial performs one failover: a trigger it
// returns is for DeclineStandbyTrigger.
func NewStandbyWatcher(p Policy, outbox string, now func() time.Time, verifier tee.Verifier) (*Watcher, error) {
	to := p.standby()
	if to.Sentinel == nil {
		return nil, errors.New("failover: the policy names no standby sentinel")
	}
	return newWatcher(p, *to.Sentinel, "standby", outbox, now, verifier), nil
}

// StandbyTriggerReport is a sign of failure on the standby after the
// failover, and the decision recorded for it.
type StandbyTriggerReport struct {
	Trigger  *TriggerReport  `json:"trigger"`
	Decision *DecisionReport `json:"decision"`
	Ignored  []string        `json:"ignored,omitempty"`
}

// DeclineStandbyTrigger records a trigger from the standby, where this
// policy's failover went, as a failover declined (FAILOVER_DECIDED): one
// serial performs one failover, and the policy names nowhere further to
// go. Once: a trigger already declined — the same evidence, under the same
// policy and sentinel — is returned as it was recorded, and nothing is
// appended.
func (e *Executor) DeclineStandbyTrigger(t Trigger) (StandbyTriggerReport, error) {
	p := e.cfg.Policy
	if e.ring != nil {
		// Under a fleet the server a move went to is the primary of the next
		// turn, and a trigger on it is decided on as every trigger is: the
		// ring moves again (ADR 0044, decision 2).
		return StandbyTriggerReport{}, fmt.Errorf("failover: policy serial %d names a fleet: a trigger on the primary of a turn is decided on, and none is declined for being after a move", p.Serial)
	}
	if e.to.Sentinel == nil {
		return StandbyTriggerReport{}, errors.New("failover: the policy names no standby sentinel")
	}
	sid := e.to.Sentinel.ID
	evidence := sha256.Sum256(t.Evidence)
	rep := StandbyTriggerReport{Trigger: newReport(p, sid, t, evidence[:], t.Ignored).Trigger, Ignored: t.Ignored}
	events, err := e.cfg.Events()
	if err != nil {
		return rep, err
	}
	pr, err := ReadProgress(p, events)
	switch {
	case err != nil:
		return rep, err
	case pr.Released == nil:
		return rep, errors.New("failover: the standby is watched only after a failover whose restore there was confirmed")
	}
	for _, ev := range events {
		if ev.Kind != audit_event.KindFailoverDecided {
			continue
		}
		var d decidedPayload
		if json.Unmarshal(ev.Payload, &d) != nil {
			return rep, fmt.Errorf("failover: audit event %s does not decode", ev.EventID)
		}
		if d.Decision == DecisionDeclined && d.PolicySerial == p.Serial && d.Sentinel == sid && bytes.Equal(d.EvidenceSHA256, evidence[:]) {
			rep.Decision = &DecisionReport{Decision: d.Decision, Reason: d.Reason, AuditID: ev.EventID, DecidedAt: d.DecidedAt}
			return rep, nil
		}
	}
	decidedAt := e.cfg.Clock.Now().UTC()
	payload := decidedPayload{
		Decision: DecisionDeclined,
		Reason: fmt.Sprintf("%s on the standby, where failover policy serial %d already moved the genome: one serial performs one failover, and this policy names nowhere further to go",
			t.Kind, p.Serial),
		PolicySerial:    p.Serial,
		PolicySHA256:    p.Digest(),
		Sentinel:        sid,
		Trigger:         t.Kind,
		TriggerAt:       t.At,
		EvidenceSHA256:  evidence[:],
		StandbyKind:     tee.Provider(e.to.Kind),
		StandbyEndpoint: e.to.Endpoint,
		DecidedAt:       decidedAt,
	}
	if len(t.PrimaryMeasurement) > 0 {
		payload.PrimaryMeasurementHex = hex.EncodeToString(t.PrimaryMeasurement)
	}
	if l := t.reportedLast(); l != nil {
		g := l.Generation
		payload.ReportedLast = &g
	}
	raw, err := json.Marshal(payload)
	if err != nil {
		return rep, err
	}
	auditID, err := e.cfg.Audit.Emit(audit_event.KindFailoverDecided, raw, "", "", "")
	if err != nil {
		return rep, err
	}
	rep.Decision = &DecisionReport{Decision: payload.Decision, Reason: payload.Reason, AuditID: auditID, DecidedAt: decidedAt}
	e.log.Warn("a trigger on the standby is declined", slog.String("trigger", string(t.Kind)), slog.String("standby_sentinel", sid), slog.String("reason", payload.Reason))
	return rep, nil
}
