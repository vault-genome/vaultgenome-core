// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// A person who looks at a fleet asks its custodians (ADR 0046): each says
// what it knows of the ring itself — the turn and its primary by its own
// log, the primary's last heartbeat as its watch counted it, the servers
// as its own board has them, and the moves with the times its log gives
// them —, and nothing here is counted anew for the person.

// MaxMovesSeen is how many moves a custodian tells of: the latest that are
// done. Every move is on its log.
const MaxMovesSeen = 8

// RingSeen is what one custodian knows of its ring at a moment.
type RingSeen struct {
	// CountedAt is when the custodian counted the turn, the servers and the
	// moves, by its own clock. While another act has its log it tells what
	// it counted before that act.
	CountedAt time.Time `json:"counted_at"`
	// Turn and Primary are the ring as the custodian's log has it.
	Turn    uint64 `json:"turn"`
	Primary uint32 `json:"primary"`
	// Heartbeat is the last heartbeat of the turn's primary the
	// custodian's watch counted, as the sentinel signed it, and HeardAt the
	// moment that watch counts the primary's silence from, by the
	// custodian's clock (Watcher.Heard). Both absent while it has counted
	// none in this turn.
	Heartbeat []byte    `json:"heartbeat,omitempty"`
	HeardAt   time.Time `json:"heard_at,omitzero"`
	// Servers are the servers of the fleet as the custodian's own board has
	// them, each once, in the order of their indices.
	Servers []ServerSeen `json:"servers"`
	// Moves are the latest moves that are done under the policy, in their
	// order, and Moving the move of this turn while it is under way.
	Moves  []MoveSeen `json:"moves,omitempty"`
	Moving *MoveSeen  `json:"moving,omitempty"`
	// BoundUntil is until when the custodian decides no move in this turn,
	// by its own clock: a decision of it that was closed before its end
	// binds it so long (Progress.Bound). Absent where none does.
	BoundUntil time.Time `json:"bound_until,omitzero"`
}

// ServerSeen is one server of the fleet on the custodian's board: its
// score with what it is made of, or the filter it did not pass.
type ServerSeen struct {
	Server uint32     `json:"server"`
	Score  int        `json:"score"`
	Failed string     `json:"failed,omitempty"`
	Parts  *PartsSeen `json:"parts,omitempty"`
	// AskedAt is when the custodian asked for the last statement of the
	// server it holds, by its own clock: one that stopped answering has said
	// nothing since. Zero where the line did not come to a statement.
	AskedAt time.Time `json:"asked_at,omitzero"`
	// TookMillis is how long the server's last answer took, and LagMillis
	// how long before the newest generation the one it holds was sealed;
	// zero where the line did not come to them.
	TookMillis int64 `json:"took_ms,omitempty"`
	LagMillis  int64 `json:"lag_ms,omitempty"`
}

// PartsSeen are the four parts of a score, in thousandths of a point
// (ScoreParts).
type PartsSeen struct {
	Copy      int `json:"copy"`
	Answer    int `json:"answer"`
	Headroom  int `json:"headroom"`
	Processor int `json:"processor"`
}

// MoveSeen is a move of the ring as the custodian's log has it: from which
// server to which, on what sign, and when each step of it was done. A
// custodian that followed the others knows the sign their words named and
// when the server went on, and no more.
type MoveSeen struct {
	Turn    uint64      `json:"turn"`
	From    uint32      `json:"from"`
	To      uint32      `json:"to"`
	Trigger TriggerKind `json:"trigger,omitempty"`
	// SaidAt is when the primary's sentinel said the word the decision was
	// taken on, by its own clock.
	SaidAt time.Time `json:"said_at,omitzero"`
	// DecidedAt is when the custodian decided, and ReleasedAt when it first
	// released a share under that decision, by its own clock.
	DecidedAt  time.Time `json:"decided_at,omitzero"`
	ReleasedAt time.Time `json:"released_at,omitzero"`
	// RestoredAt is when the server restored the genome and passed its
	// gate, by the server's clock, as the receipt the custodian confirmed
	// says; ContinuedAt, when the server's own sentinel sealed the first
	// generation after it.
	RestoredAt  time.Time `json:"restored_at,omitzero"`
	ContinuedAt time.Time `json:"continued_at,omitzero"`
}

// Seen is what this custodian knows of its ring now, by its log as events
// has it: its board counted by that log (View), and what heard says its
// watch held at its last look (Hears).
func (b *Board) Seen(events []audit_event.AuditEvent, heard *Heard) (RingSeen, error) {
	view, err := b.viewBy(events)
	if err != nil {
		return RingSeen{}, err
	}
	seen := RingSeen{CountedAt: view.At.UTC(), Turn: view.Turn, Primary: view.Primary}
	for _, l := range view.Lines {
		s := ServerSeen{Server: l.Server, Score: l.Score, Failed: l.Failed, AskedAt: l.AskedAt.UTC(), TookMillis: l.Took.Milliseconds(), LagMillis: l.Lag.Milliseconds()}
		if l.Failed == "" {
			parts := PartsSeen(l.Parts)
			s.Parts = &parts
		}
		seen.Servers = append(seen.Servers, s)
	}
	if err := seen.moves(b.p, events); err != nil {
		return RingSeen{}, err
	}
	return b.Hears(seen, heard), nil
}

// Hears is what the custodian tells of its ring with the primary's last
// heartbeat as heard says its watch held it at its last look: a watch looks
// beside the custodian's acts on its log, and what it heard is told as it
// stands. Nothing is taken of a watch of another turn than the one told, or
// of another server's sentinel.
func (b *Board) Hears(seen RingSeen, heard *Heard) RingSeen {
	if heard != nil && heard.Turn == seen.Turn && heard.Sentinel == b.pins[seen.Primary].ID {
		seen.Heartbeat, seen.HeardAt = heard.Heartbeat, heard.Since.UTC()
	}
	return seen
}

// moves tells of the latest moves of the ring that are done and of the one
// that is under way, with the times the log gives them, or else of until
// when the custodian decides none.
func (r *RingSeen) moves(p Policy, events []audit_event.AuditEvent) error {
	pr, err := ReadProgress(p, events)
	if err != nil {
		return err
	}
	// Of each decision, what the log has beside the ring's state: ReadProgress
	// has read every one of these records, and each decodes.
	var (
		decided  = map[ids.DecisionID]decidedPayload{}
		restored = map[ids.DecisionID]time.Time{}
	)
	for _, e := range events {
		switch e.Kind {
		case audit_event.KindFailoverDecided:
			var d decidedPayload
			if err := json.Unmarshal(e.Payload, &d); err != nil {
				return fmt.Errorf("failover: audit event %s does not decode", e.EventID)
			}
			if d.Decision == DecisionFailover {
				decided[d.DecisionID] = d
			}
		case audit_event.KindCrossCloudRestoreCompleted:
			var receipt struct {
				DecisionID ids.DecisionID `json:"decision_id"`
				RestoredAt time.Time      `json:"restored_at"`
			}
			if err := json.Unmarshal(e.Payload, &receipt); err != nil {
				return fmt.Errorf("failover: audit event %s does not decode", e.EventID)
			}
			restored[receipt.DecisionID] = receipt.RestoredAt
		}
	}
	releases, err := kms.AuthorizedReleases(events)
	if err != nil {
		return err
	}
	released := map[ids.DecisionID]time.Time{}
	for _, release := range releases { // the latest first: what stays is the first
		released[release.DecisionID] = release.AuthorizedAt
	}
	under := func(m MoveSeen, id ids.DecisionID) MoveSeen {
		if d, own := decided[id]; own {
			m.Trigger, m.SaidAt, m.DecidedAt, m.ReleasedAt, m.RestoredAt = d.Trigger, d.TriggerAt.UTC(), d.DecidedAt.UTC(), released[id].UTC(), restored[id].UTC()
		}
		return m
	}
	for _, m := range pr.Ring.Moves[max(0, len(pr.Ring.Moves)-MaxMovesSeen):] {
		s := MoveSeen{Turn: m.Turn, From: m.From, To: m.To, ContinuedAt: m.Continued.SealedAt.UTC()}
		if m.Cause != nil {
			s.Trigger = TriggerKind(m.Cause.Trigger)
		}
		r.Moves = append(r.Moves, under(s, m.DecisionID))
	}
	switch {
	case pr.Open != nil:
		moving := under(MoveSeen{Turn: pr.Ring.Turn, From: pr.Ring.Primary, To: pr.Open.Server}, pr.Open.DecisionID)
		r.Moving = &moving
	case pr.Bound != nil && r.CountedAt.Before(pr.Bound.Until):
		r.BoundUntil = pr.Bound.Until.UTC()
	}
	return nil
}

// Heard is the primary's last heartbeat as the custodian tells of it, held
// to the policy the reader has: signed by the sentinel the policy pins for
// that server, and of that turn (Policy.RingChain). ok is false where the
// custodian's watch has counted none.
//
// What the sentinel's chip attests is not verified here: the custodian's
// watch counted the heartbeat by it, and the policy pins the key it is
// signed under.
func (r RingSeen) Heard(p Policy) (h sentinel.Heartbeat, ok bool, err error) {
	if len(r.Heartbeat) == 0 {
		return sentinel.Heartbeat{}, false, nil
	}
	pin, err := p.sentinelOf(r.Primary)
	if err != nil {
		return sentinel.Heartbeat{}, false, err
	}
	h, err = sentinel.ParseHeartbeat(r.Heartbeat, pin.Key)
	if err != nil {
		return sentinel.Heartbeat{}, false, err
	}
	if of, chain := saidBy(h), p.RingChain(r.Turn); !chain.Has(of.in()) {
		return sentinel.Heartbeat{}, false, fmt.Errorf("failover: the heartbeat of fleet server %d is of %s; the custodian tells of %s", r.Primary, of, chain)
	}
	return h, true, nil
}

// form holds what a custodian says of its ring to the policy: a primary and
// servers of its fleet, each server once and in their order, scores and
// filters as a board has them, and the moves that brought the ring to its
// primary, each once.
func (r RingSeen) form(p Policy) error {
	if _, ok := p.FleetServer(r.Primary); !ok {
		return fmt.Errorf("failover: fleet server %d is the primary of turn %d; policy serial %d names no such server", r.Primary, r.Turn, p.Serial)
	}
	if r.CountedAt.IsZero() {
		return errors.New("failover: a custodian says when it counted what it tells of its ring")
	}
	if (len(r.Heartbeat) == 0) != r.HeardAt.IsZero() {
		return errors.New("failover: a heartbeat and when it was heard are told together")
	}
	if r.Moving != nil && !r.BoundUntil.IsZero() {
		return errors.New("failover: a custodian that has a move under way is bound by no decision before it")
	}
	lines := make([]SignedLine, len(r.Servers))
	for i, s := range r.Servers {
		if (s.Parts != nil) != (s.Failed == "") || s.TookMillis < 0 || s.LagMillis < 0 {
			return fmt.Errorf("failover: fleet server %d: a score comes with what it is made of, and a filter with nothing", s.Server)
		}
		lines[i] = SignedLine{Server: s.Server, Score: s.Score, Failed: s.Failed}
	}
	if err := linesForm(r.Primary, lines); err != nil {
		return err
	}
	if err := linesOfFleet(p, lines); err != nil {
		return err
	}
	return r.movesForm(p)
}

// movesForm holds the moves a custodian tells of to one another: they are
// the latest of its ring under the policy, one of each turn from the one it
// takes the ring up in on, each from the server the one before it went to, the
// last to the turn's primary; and the move under way is of this turn, from its
// primary.
func (r RingSeen) movesForm(p Policy) error {
	if r.Turn < p.RingFrom() {
		return fmt.Errorf("failover: a ring told in turn %d; policy serial %d takes it up in turn %d", r.Turn, p.Serial, p.RingFrom())
	}
	if told := min(r.Turn-p.RingFrom(), MaxMovesSeen); uint64(len(r.Moves)) != told {
		return fmt.Errorf("failover: %d moves told in turn %d; a custodian tells of the latest %d", len(r.Moves), r.Turn, told)
	}
	// Where every move under the policy is told, they begin on the server the
	// policy takes the ring up on.
	turn, at := r.Turn-uint64(len(r.Moves)), p.Fleet.Primary
	if turn > p.RingFrom() {
		at = r.Moves[0].From
	}
	next := func(m MoveSeen) error {
		_, from := p.FleetServer(m.From)
		_, to := p.FleetServer(m.To)
		if !from || !to || m.From == m.To || m.Turn != turn || m.From != at {
			return fmt.Errorf("failover: a move of turn %d from fleet server %d to %d, told in turn %d where one of turn %d from fleet server %d is", m.Turn, m.From, m.To, r.Turn, turn, at)
		}
		at, turn = m.To, turn+1
		return nil
	}
	for _, m := range r.Moves {
		if err := next(m); err != nil {
			return err
		}
	}
	switch {
	case at != r.Primary && len(r.Moves) == 0:
		return fmt.Errorf("failover: policy serial %d takes the ring up in turn %d on fleet server %d, and fleet server %d is told as its primary", p.Serial, r.Turn, at, r.Primary)
	case at != r.Primary:
		return fmt.Errorf("failover: the last move went to fleet server %d, and fleet server %d is the primary of turn %d", at, r.Primary, r.Turn)
	case r.Moving != nil:
		return next(*r.Moving)
	}
	return nil
}
