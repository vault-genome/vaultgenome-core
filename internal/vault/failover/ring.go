// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/replace"
)

// Under a policy that names a fleet the genome moves turn after turn (ADR
// 0044, decision 2). The ring's state is a turn, counted from 0 where the
// ring begins, and the server that is the primary in it: the server the
// policy takes the ring up on in the turn it takes it up in (RingFrom), and
// after each move the server it went to. One turn performs at most
// one move. A move is done when its restore is confirmed and the sentinel
// of the server it went to has sealed the generation after — which a
// custodian puts on its own log (CHAIN_CONTINUED), by a restore it
// confirmed itself or by the words of the custodians that did —, and from
// then the custodian is in the next turn.
//
// A custodian reads the ring's state from its own log, and from nothing
// else: every decision, every decision that came to nothing and every
// continuation names the turn it is of.

// Ring is the state of a fleet's ring as a custodian's log holds it. A
// custodian reports it (`sagvd failover -report`), and the operator reads the
// turn and its primary there to sign the next policy with.
type Ring struct {
	// Turn is the turn the custodian is in, and Primary the index of the
	// fleet server whose sentinel is in force in it.
	Turn    uint64 `json:"turn"`
	Primary uint32 `json:"primary"`
	// Since is the turn the policy takes the ring up in (Policy.RingFrom),
	// and Moves are the moves that are done under it, in their order: the
	// move of turn Since, and of each after it (moveOf).
	Since uint64 `json:"since"`
	Moves []Move `json:"moves"`
}

// moveOf is the move of a turn that is done under the policy. Nil for a turn
// that is still to be moved, and for one before the policy took the ring up.
func (r Ring) moveOf(turn uint64) *Move {
	if turn < r.Since || turn-r.Since >= uint64(len(r.Moves)) {
		return nil
	}
	return &r.Moves[turn-r.Since]
}

// Move is a move of the ring that is done.
type Move struct {
	Turn uint64 `json:"turn"`
	// From is the server that was the primary of the turn, and To the
	// server the genome went to: the primary of the next.
	From uint32 `json:"from"`
	To   uint32 `json:"to"`
	// DecisionID is this custodian's decision the move was carried out
	// under; empty when it confirmed no restore of its own and follows the
	// custodians that did.
	DecisionID ids.DecisionID `json:"decision_id,omitempty"`
	// Continued is the generation the sentinel of To sealed first, as this
	// custodian recorded it.
	Continued ContinuationReport `json:"continued"`
	// Cause is the alarm the move was made on, as this custodian's log has
	// it (ADR 0044, decision 6): its own decision's, where the move was
	// carried out under one; and where the custodian followed the others,
	// the one their words named (causeNamed). Nil where it followed, and
	// no word named an alarm.
	Cause *sentinel.MoveCause `json:"cause,omitempty"`
}

// causeNamed is the alarm the words a custodian followed say the move was
// made on: a compromise, if any of them names one — one word is enough for
// a custodian to keep away from a server —, and otherwise the first alarm
// named. Nil when no word names one.
func causeNamed(by []FollowedWord) *sentinel.MoveCause {
	var named *sentinel.MoveCause
	for _, w := range by {
		switch {
		case w.Cause == nil:
		case TriggerKind(w.Cause.Trigger) == TriggerCompromise:
			return w.Cause
		case named == nil:
			named = w.Cause
		}
	}
	return named
}

// sentinelOf is the sentinel of the fleet's server of that index as the
// policy pins it: under the server's chip always, and on the arming the
// policy names for it when it names one.
func (p Policy) sentinelOf(server uint32) (SentinelPin, error) {
	s, ok := p.FleetServer(server)
	if !ok {
		return SentinelPin{}, fmt.Errorf("failover: policy serial %d names no fleet server of index %d", p.Serial, server)
	}
	key, id := s.SentinelKey()
	return SentinelPin{Key: key, ID: id, Pinned: true, Kind: s.Kind, Measurements: s.Sentinel.Measurements,
		AttestorPublicKey: s.Sentinel.AttestorPublicKey, Arming: s.Sentinel.Arming}, nil
}

// destinationOf is the fleet's server of that index as the destination of
// a move: its TEE, where it is reached, and its own sentinel.
func (p Policy) destinationOf(server uint32) (Destination, error) {
	s, ok := p.FleetServer(server)
	if !ok {
		return Destination{}, fmt.Errorf("failover: policy serial %d names no fleet server of index %d", p.Serial, server)
	}
	own, err := p.sentinelOf(server)
	if err != nil {
		return Destination{}, err
	}
	return Destination{Server: server, Kind: s.Kind, Endpoint: s.Endpoint, Measurements: s.Measurements, Sentinel: &own}, nil
}

// readRingProgress is ReadProgress for the log of a custodian under a
// policy that names a fleet. The moves that are done make the turn the log
// is in: each continuation on the log is the move of the turn after the
// one before it, from the primary of that turn to a server of the fleet
// that is not it. What is left is the turn the custodian is in: at most
// one decision of it is open — neither closed as not completed nor
// carried out as the turn's move —, and Released says whether that
// decision's restore is confirmed, with the continuation still to come.
//
// Under the operator's next policy of a ring that goes round, the ring is in
// the turn the policy says from the start: the policy is held to what the log
// has of the ring under the policies before it (takesUp), and a decision of one
// of those that binds the custodian still binds it under this one
// (boundBefore).
//
// A log that does not hold together is refused: a record of a move with
// no turn, a continuation out of its turn or to a server the fleet does
// not have, a decision of a turn the log has not reached, a decision of a
// turn before that is neither closed nor that turn's move, two open
// decisions in one turn, and a decision of a turn taken while another of
// that turn bound the custodian still: closed before its life ran out,
// with a share released under it, on no statement of its server that it
// gave the share up (boundUntil), or left so under a policy before.
func readRingProgress(p Policy, events []audit_event.AuditEvent) (Progress, error) {
	if err := p.takesUp(events); err != nil {
		return Progress{}, err
	}
	type decision struct {
		d       decidedPayload
		auditID ids.AuditEventID
	}
	type restore struct {
		rel     Released
		in      RestoredIn
		auditID ids.AuditEventID
	}
	type continuation struct {
		c       continuedPayload
		auditID ids.AuditEventID
	}
	var (
		decisions []decision
		of        = map[ids.DecisionID]decidedPayload{}
		closed    = map[ids.DecisionID]notCompletedPayload{}
		// inForce is the set in force as the log has it so far, and
		// closedIn the set in force when each decision was closed.
		inForce   = p.Custody.Custodians
		closedIn  = map[ids.DecisionID][]Custodian{}
		restored  = map[ids.DecisionID]restore{}
		continued []continuation
		digest    = p.Digest()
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
			case !bytes.Equal(d.PolicySHA256, digest):
				return Progress{}, fmt.Errorf("failover: the audit log holds a move decided under policy serial %d (audit event %s) as another policy than this one; a ring is carried out under one policy", p.Serial, e.EventID)
			case d.DecisionID.IsZero():
				return Progress{}, fmt.Errorf("failover: audit event %s records a failover without its decision ID", e.EventID)
			case d.Turn == nil:
				return Progress{}, fmt.Errorf("failover: audit event %s records a move under a policy that names a fleet, and no turn", e.EventID)
			}
			if _, ok := p.FleetServer(d.Server); !ok {
				return Progress{}, fmt.Errorf("failover: audit event %s records a move to fleet server %d, which policy serial %d does not name", e.EventID, d.Server, p.Serial)
			}
			if _, twice := of[d.DecisionID]; twice {
				return Progress{}, fmt.Errorf("failover: the audit log holds decision %s twice (audit event %s)", d.DecisionID, e.EventID)
			}
			decisions, of[d.DecisionID] = append(decisions, decision{d, e.EventID}), d
		case audit_event.KindFailoverNotCompleted:
			var c notCompletedPayload
			if json.Unmarshal(e.Payload, &c) != nil {
				return Progress{}, fmt.Errorf("failover: audit event %s does not decode", e.EventID)
			}
			if c.PolicySerial == p.Serial {
				closed[c.DecisionID], closedIn[c.DecisionID] = c, inForce
			}
		case audit_event.KindCustodySetChanged:
			// A re-dealing that stands for this machine puts in force the set
			// it left (Keeper): a decision closed after it was closed by the
			// machine in its place in that set, a machine of the reserve too.
			var sp replace.StoodPayload
			if json.Unmarshal(e.Payload, &sp) != nil {
				return Progress{}, fmt.Errorf("failover: audit event %s does not decode", e.EventID)
			}
			if len(sp.Generations) == 0 && sp.PolicySerial == p.Serial {
				set, err := p.InForce(sp.To)
				if err != nil {
					return Progress{}, fmt.Errorf("failover: audit event %s puts in force a set policy serial %d does not hold: %w", e.EventID, p.Serial, err)
				}
				inForce = set
			}
		case audit_event.KindCrossCloudRestoreCompleted:
			var c struct {
				DecisionID   ids.DecisionID `json:"decision_id"`
				KeyID        ids.KeyID      `json:"key_id"`
				BundleSHA256 string         `json:"bundle_sha256"`
				Generation   uint64         `json:"generation"`
				RestoredAt   time.Time      `json:"restored_at"`
				Kind         tee.Provider   `json:"destination_kind"`
				Measurement  []byte         `json:"destination_measurement"`
			}
			if json.Unmarshal(e.Payload, &c) != nil {
				return Progress{}, fmt.Errorf("failover: audit event %s does not decode", e.EventID)
			}
			// One decision may confirm more than one restore: the server it
			// went to destroys what it restored when the decisions the key
			// came under end and it did not go on, and restores anew under
			// those open then (ADR 0045, decision 7; CarryOutAgain). The one
			// confirmed last is the decision's. Two records of one restore,
			// by when the server finished it, agree on what it is of.
			if was, ok := restored[c.DecisionID]; ok && was.rel.RestoredAt.Equal(c.RestoredAt) && (was.rel.Generation != c.Generation || was.rel.BundleSHA256 != c.BundleSHA256) {
				return Progress{}, fmt.Errorf("failover: audit event %s confirms the restore of generation %d (%s) under decision %s, which the log already holds as the restore of generation %d (%s)",
					e.EventID, c.Generation, c.BundleSHA256, c.DecisionID, was.rel.Generation, was.rel.BundleSHA256)
			}
			restored[c.DecisionID] = restore{Released{DecisionID: c.DecisionID, KeyID: c.KeyID, Generation: c.Generation, BundleSHA256: c.BundleSHA256, RestoredAt: c.RestoredAt},
				RestoredIn{Kind: c.Kind, Measurement: c.Measurement}, e.EventID}
		case audit_event.KindChainContinued:
			var c continuedPayload
			if json.Unmarshal(e.Payload, &c) != nil {
				return Progress{}, fmt.Errorf("failover: audit event %s does not decode", e.EventID)
			}
			if c.PolicySerial != p.Serial || !bytes.Equal(c.PolicySHA256, digest) {
				continue
			}
			if c.Turn == nil {
				return Progress{}, fmt.Errorf("failover: audit event %s records a chain continued under a policy that names a fleet, and no turn", e.EventID)
			}
			continued = append(continued, continuation{c, e.EventID})
		}
	}

	// The moves that are done, turn after turn.
	ring := Ring{Since: p.RingFrom(), Turn: p.RingFrom(), Primary: p.Fleet.Primary}
	moved := map[ids.DecisionID]bool{}
	for _, k := range continued {
		c := k.c
		if *c.Turn != ring.Turn {
			return Progress{}, fmt.Errorf("failover: audit event %s records the move of turn %d as done; by the moves on this log before it, it is turn %d that is to be moved", k.auditID, *c.Turn, ring.Turn)
		}
		to, ok := p.FleetServer(c.Server)
		switch {
		case !ok:
			return Progress{}, fmt.Errorf("failover: audit event %s records a chain continued on fleet server %d, which policy serial %d does not name", k.auditID, c.Server, p.Serial)
		case c.Server == ring.Primary:
			return Progress{}, fmt.Errorf("failover: audit event %s records the move of turn %d as one to fleet server %d, the primary of that turn", k.auditID, ring.Turn, c.Server)
		}
		if _, sid := to.SentinelKey(); sid != c.Sentinel {
			return Progress{}, fmt.Errorf("failover: audit event %s records %s as the sentinel that goes on at fleet server %d, whose sentinel is %s", k.auditID, c.Sentinel, c.Server, sid)
		}
		var restoredAt time.Time
		cause := causeNamed(c.FollowedBy)
		switch own, followed := !c.DecisionID.IsZero(), len(c.FollowedBy) > 0; {
		case own == followed:
			return Progress{}, fmt.Errorf("failover: audit event %s records a chain continued under a decision of this custodian's or by the words of the custodians it followed: one of the two", k.auditID)
		case own:
			d, known := of[c.DecisionID]
			r, done := restored[c.DecisionID]
			switch {
			case !known || *d.Turn != ring.Turn:
				return Progress{}, fmt.Errorf("failover: audit event %s records the move of turn %d under decision %s, which is no decision of that turn on this log", k.auditID, ring.Turn, c.DecisionID)
			case d.Server != c.Server:
				return Progress{}, fmt.Errorf("failover: audit event %s records a chain continued on fleet server %d; decision %s was to move to server %d", k.auditID, c.Server, c.DecisionID, d.Server)
			case !done || r.rel.BundleSHA256 != c.ParentBundleSHA256:
				return Progress{}, fmt.Errorf("failover: audit event %s records a chain continued from a restore that is not on record", k.auditID)
			}
			restoredAt, moved[c.DecisionID] = r.rel.RestoredAt, true
			cause = &sentinel.MoveCause{Trigger: string(d.Trigger), Sentinel: d.Sentinel, EvidenceSHA256: hex.EncodeToString(d.EvidenceSHA256)}
		}
		ring.Moves = append(ring.Moves, Move{Turn: ring.Turn, From: ring.Primary, To: c.Server, DecisionID: c.DecisionID, Continued: c.report(k.auditID, restoredAt), Cause: cause})
		ring.Primary, ring.Turn = c.Server, ring.Turn+1
	}

	// The decisions a share was released under, by the releases on the log.
	releases, err := kms.AuthorizedReleases(events)
	if err != nil {
		return Progress{}, err
	}
	released := map[ids.DecisionID]bool{}
	for _, r := range releases {
		released[r.DecisionID] = true
	}

	// What is left: the turn the custodian is in.
	pr := Progress{Ring: &ring}
	left, err := p.boundBefore(events, released)
	if err != nil {
		return Progress{}, err
	}
	before := map[uint64]decidedPayload{} // the decision of a turn that came before the one at hand
	for _, dec := range decisions {
		id, turn := dec.d.DecisionID, *dec.d.Turn
		// A decision of a turn that another of that turn came before (ADR
		// 0044, decision 5): it was taken when the first bound the custodian
		// no more — the first ran out its life, or was closed on its
		// server's statement that it gave the share up.
		if first, again := before[turn]; again {
			if closing, was := closed[first.DecisionID]; was {
				if until, why := p.boundUntil(first, closing, released[first.DecisionID], closedIn[closing.DecisionID]); dec.d.DecidedAt.Before(until) {
					return Progress{}, fmt.Errorf("failover: audit event %s records decision %s of turn %d after another of that turn, and before the life of that one ran out: %w", dec.auditID, id, turn, why)
				}
			}
		} else if left != nil && turn == ring.Since && dec.d.DecidedAt.Before(left.Until) {
			// Or it came before under a policy before this one.
			return Progress{}, fmt.Errorf("failover: audit event %s records decision %s of turn %d while decision %s of that turn, under policy serial %d, bound this custodian: a share was released under it to fleet server %d, and it stood open until %s",
				dec.auditID, id, turn, left.DecisionID, left.PolicySerial, left.Server, left.Until.UTC().Format(time.RFC3339))
		}
		before[turn] = dec.d
		_, done := closed[id]
		switch {
		case turn > ring.Turn:
			return Progress{}, fmt.Errorf("failover: the audit log holds a decision of turn %d (%s, audit event %s); by the moves it records as done the ring is in turn %d", turn, id, dec.auditID, ring.Turn)
		case moved[id], done:
			// The move of its turn, or a decision that came to nothing.
		case turn < ring.Turn:
			return Progress{}, fmt.Errorf("failover: the audit log holds decision %s of turn %d (audit event %s) neither closed nor carried out as that turn's move, and the ring is in turn %d", id, turn, dec.auditID, ring.Turn)
		case pr.Open != nil:
			return Progress{}, fmt.Errorf("failover: the audit log holds two open decisions in turn %d of policy serial %d (%s and %s): one of them was to be closed before the other was taken", turn, p.Serial, pr.Open.DecisionID, id)
		default:
			pr.Open = &OpenDecision{DecisionID: id, DecidedAt: dec.d.DecidedAt, TriggerAt: dec.d.TriggerAt, AuditID: dec.auditID, Server: dec.d.Server,
				Trigger: dec.d.Trigger, Sentinel: dec.d.Sentinel, EvidenceSHA256: dec.d.EvidenceSHA256, PrimaryMeasurementHex: dec.d.PrimaryMeasurementHex, ReportedLast: dec.d.ReportedLast}
			if r, done := restored[id]; done {
				rel := r.rel
				pr.DecisionID, pr.Released, pr.RestoredIn = id, &rel, r.in
			}
		}
	}
	// A decision of the turn the ring is in that is closed, and binds the
	// custodian still; before any under this policy, one of a policy before.
	switch last, taken := before[ring.Turn]; {
	case taken:
		if closing, was := closed[last.DecisionID]; was {
			if until, _ := p.boundUntil(last, closing, released[last.DecisionID], closedIn[closing.DecisionID]); !until.IsZero() {
				pr.Bound = &BoundDecision{DecisionID: last.DecisionID, PolicySerial: p.Serial, Server: last.Server, Until: until}
			}
		}
	case ring.Turn == ring.Since:
		pr.Bound = left
	}
	return pr, nil
}
