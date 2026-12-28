// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
)

// At a trigger a custodian chooses, by itself, the server the move of the
// turn goes to (ADR 0044, decision 5): it takes its order, asks each server
// of it for a statement now, and chooses among the servers that pass its
// own filters now — the one that already holds another custodian's share
// of this turn, the lowest index if there are two; if none does, the first
// in its order. What the choice stood on goes on the decision's record
// before anything is released.

// How a server came to be chosen, as a decision's record says it.
const (
	// ChosenFirst: it is the first server of the custodian's order that
	// passes the custodian's filters now.
	ChosenFirst = "first-in-order"
	// ChosenHolds: it already holds another custodian's share of this turn.
	ChosenHolds = "holds-a-share"
)

// Chosen is where a custodian's move goes at a trigger, and what the
// choice stood on.
type Chosen struct {
	// Server is the fleet server chosen.
	Server uint32
	// Record is what the decision's record keeps of the choice: also of
	// one that found no server.
	Record *ChosenRecord
}

// ChosenRecord is what a decision's record keeps of the choice it was
// made by: the custodian's order at the trigger with every board's score,
// the facts each filter stood on for every server of the fleet, and which
// server was chosen, by which rule.
type ChosenRecord struct {
	At      time.Time `json:"at"`
	Turn    uint64    `json:"turn"`
	Primary uint32    `json:"primary"`
	// Newest is the newest generation in the custodian's own copy of the
	// primary's outbox, which a server's copy was counted behind.
	Newest *ChosenNewest `json:"newest,omitempty"`
	// Boards are the other custodians' boards as the custodian held them.
	Boards []ChosenBoard `json:"boards,omitempty"`
	// Servers are the servers of the fleet, in the order of their indices.
	Servers []ChosenServer `json:"servers"`
	// Server is the server chosen and By the rule it was chosen by; both
	// absent when no server could be chosen.
	Server uint32 `json:"server,omitempty"`
	By     string `json:"by,omitempty"`
}

// ChosenNewest names a generation in a choice's record.
type ChosenNewest struct {
	Generation   uint64    `json:"generation"`
	KeyID        string    `json:"key_id"`
	BundleSHA256 string    `json:"bundle_sha256"`
	SealedAt     time.Time `json:"sealed_at"`
}

// ChosenBoard is another custodian's board in a choice's record: whether
// it counted in the order, and why not.
type ChosenBoard struct {
	Custodian uint32     `json:"custodian"`
	Counted   bool       `json:"counted"`
	Why       string     `json:"why,omitempty"`
	AskedAt   *time.Time `json:"asked_at,omitempty"`
}

// ChosenServer is one fleet server in a choice's record.
type ChosenServer struct {
	Server uint32 `json:"server"`
	// Place is the server's place in the custodian's order at the trigger,
	// from 1, with its rank there and its score on every board that
	// counted; absent for a server that was not in the order.
	Place  int          `json:"place,omitempty"`
	Rank   int          `json:"rank,omitempty"`
	Scores []BoardScore `json:"scores,omitempty"`
	// Now says that the statement the line below stands on was asked for
	// at this trigger. The line is the server's on the custodian's own
	// board after the asking: its score, or the filter it did not pass and
	// the fact; when the statement was asked for and how long the answer
	// took; the report it came under; the generation the server holds
	// whole and how far behind it was sealed.
	Now            bool        `json:"now,omitempty"`
	Score          int         `json:"score"`
	Failed         string      `json:"failed,omitempty"`
	Why            string      `json:"why,omitempty"`
	Parts          *ScoreParts `json:"parts,omitempty"`
	AskedAt        *time.Time  `json:"asked_at,omitempty"`
	TookMillis     int64       `json:"took_ms,omitempty"`
	EvidenceSHA256 string      `json:"evidence_sha256,omitempty"`
	Whole          *uint64     `json:"whole,omitempty"`
	LagMillis      int64       `json:"lag_ms,omitempty"`
	// Holds are the other custodians whose shares of this turn the
	// server's statement says it holds.
	Holds []uint32 `json:"holds,omitempty"`
}

var _ Chooser = (*Board)(nil)

// ErrNoServerToChoose: at a trigger no server of the custodian's order
// answered now and passed its filters. The decision is declined on the
// record, with what was found, and the turn is still to be moved.
var ErrNoServerToChoose = errors.New("failover: no server of this custodian's order answered now and passes its filters")

// Choose chooses the server a move goes to now (ADR 0044, decision 5). It
// takes the custodian's order as it stands (Order); asks every server of
// it for a statement now, all at once, and waits for an answer no longer
// than the rule's answer_seconds — a server asked within the second before
// is not asked again, for a server answers one asker once in that time, and
// one that gives none is asked again while the time lasts —;
// counts its own board again; and chooses among the servers of the order
// whose statement was asked for now and that pass its own filters: the one
// whose statement says it holds another custodian's share of this turn,
// the lowest index if there are two, and otherwise the first in the order.
// The choice comes with its record, also when no server could be chosen
// (ErrNoServerToChoose).
func (b *Board) Choose(ctx context.Context) (Chosen, error) { return b.choose(ctx, 0) }

// Elsewhere says whether the turn is coming together on another server
// than from, the one this custodian's open decision went to (ADR 0044,
// decision 5: a share released twice): a server of the custodian's order
// lower in index than from, that answers now and passes the custodian's
// filters now, and whose statement says it holds another custodian's
// share of this turn — the lowest index of such. It comes with the record
// of that choice, as Choose's does. Only the servers lower in index are
// asked.
func (b *Board) Elsewhere(ctx context.Context, from uint32) (Chosen, bool, error) {
	chosen, err := b.choose(ctx, from)
	switch {
	case errors.Is(err, ErrNoServerToChoose):
		return Chosen{}, false, nil
	case err != nil:
		return Chosen{}, false, err
	}
	return chosen, true, nil
}

// GiveUp asks the server this custodian's decision went to to give up the
// share the custodian released to it in that turn under that decision, and
// returns the server's statement (StatementAsk.GiveUp).
func (b *Board) GiveUp(ctx context.Context, server uint32, turn uint64, decision ids.DecisionID) (AskedStatement, error) {
	return b.cfg.Ask.GiveUp(ctx, server, turn, decision)
}

// choose is Choose among every server of the order, when below is 0; and
// otherwise among the servers of the order lower in index than below, of
// which only one that holds another custodian's share of the turn is
// chosen (Elsewhere).
func (b *Board) choose(ctx context.Context, below uint32) (Chosen, error) {
	started := b.cfg.Ask.Clock.Now().UTC()
	order, err := b.Order()
	if err != nil {
		return Chosen{}, err
	}
	among := func(server uint32) bool { return below == 0 || server < below }
	within, done := context.WithTimeout(ctx, b.answer)
	var asking sync.WaitGroup
	for _, ranked := range order.Ranked {
		if !among(ranked.Server) {
			continue
		}
		asking.Add(1)
		go func() {
			defer asking.Done()
			b.askNow(within, ranked.Server, started)
		}()
	}
	asking.Wait()
	done()
	view, err := b.View()
	if err != nil {
		return Chosen{}, err
	}

	rec := &ChosenRecord{At: view.At, Turn: view.Turn, Primary: view.Primary}
	if n := view.Newest; n != nil {
		rec.Newest = &ChosenNewest{Generation: n.Generation, KeyID: n.KeyID, BundleSHA256: n.BundleSHA256, SealedAt: n.SealedAt}
	}
	for _, held := range order.Others {
		of := ChosenBoard{Custodian: held.Custodian, Counted: held.Counted, Why: held.Why}
		if !held.AskedAt.IsZero() {
			at := held.AskedAt
			of.AskedAt = &at
		}
		rec.Boards = append(rec.Boards, of)
	}
	var candidates, holding []uint32
	for _, line := range view.Lines {
		s := ChosenServer{Server: line.Server, Score: line.Score, Failed: line.Failed, Why: line.Why,
			TookMillis: line.Took.Milliseconds(), EvidenceSHA256: line.EvidenceSHA256, Whole: line.Whole, LagMillis: line.Lag.Milliseconds()}
		if line.Failed == "" {
			parts := line.Parts
			s.Parts = &parts
		}
		if !line.AskedAt.IsZero() {
			at := line.AskedAt
			s.AskedAt = &at
			s.Now = !at.Before(started.Add(-sentinel.StatementEvery))
		}
		// What it holds is what its statement of now says, and no older one.
		if said, ok := b.Statement(line.Server); ok && s.Now {
			s.Holds = sharesOfOthers(said.Statement, view.Turn, b.me.Index)
		}
		rec.Servers = append(rec.Servers, s)
	}
	for place, ranked := range order.Ranked {
		s := &rec.Servers[slices.IndexFunc(rec.Servers, func(s ChosenServer) bool { return s.Server == ranked.Server })]
		s.Place, s.Rank, s.Scores = place+1, ranked.Rank, ranked.Scores
		if s.Now && s.Failed == "" && among(s.Server) {
			candidates = append(candidates, s.Server)
			if len(s.Holds) > 0 {
				holding = append(holding, s.Server)
			}
		}
	}
	if below != 0 {
		// Elsewhere: the first of the order is no reason to move.
		candidates = nil
	}
	if rec.Server, rec.By = chosenAmong(candidates, holding); rec.Server == 0 {
		return Chosen{Record: rec}, fmt.Errorf("%w: %d in its order, asked within %s", ErrNoServerToChoose, len(order.Ranked), b.answer)
	}
	return Chosen{Server: rec.Server, Record: rec}, nil
}

// sharesOfOthers is the custodians, other than the one in place but,
// whose shares of that turn a server's statement says the server holds —
// of whichever key, assembled into it or not —, by their places in rising
// order.
func sharesOfOthers(said sentinel.Statement, turn uint64, but uint32) []uint32 {
	var of []uint32
	for _, a := range said.Assembling {
		for _, custodian := range a.Custodians {
			if a.Turn == turn && custodian != but && !slices.Contains(of, custodian) {
				of = append(of, custodian)
			}
		}
	}
	slices.Sort(of)
	return of
}

// chosenAmong is the choice among the servers that answered now and pass
// the custodian's filters, given in the custodian's order, of which
// holding are those that hold another custodian's share of the turn: the
// lowest index of those, and when there is none the first in the order.
// No server, and no rule, when there is none to choose among.
func chosenAmong(candidates, holding []uint32) (server uint32, by string) {
	switch {
	case len(holding) > 0:
		return slices.Min(holding), ChosenHolds
	case len(candidates) > 0:
		return candidates[0], ChosenFirst
	}
	return 0, ""
}

// askNow has the board hold a statement of the server that was asked for
// now: at started, or within the second before it. A question that is on
// its way is waited for; then, if the statement held is older, the server
// is asked, until it gives one or ctx is done. It is asked no sooner than a
// second after its last question came back: it answers one asker once in
// that time, and counts it from when the last question it answered reached
// it. That is later than the question was sent, so that one sent a second
// after that may come too soon. And a question this custodian gave up may
// have been answered since, to nobody: the next one is refused then, and the
// one after it is not.
func (b *Board) askNow(ctx context.Context, server uint32, started time.Time) {
	for ctx.Err() == nil {
		b.mu.Lock()
		k := b.kept[server]
		now := k.last != nil && !k.last.AskedAt.Before(started.Add(-sentinel.StatementEvery))
		out, early := k.out, sentinel.StatementEvery-b.cfg.Ask.Clock.Now().Sub(k.back)
		b.mu.Unlock()
		switch {
		case now:
			return
		case out != nil:
			select {
			case <-out:
			case <-ctx.Done():
			}
		case early > 0:
			select {
			case <-time.After(early):
			case <-ctx.Done():
			}
		default:
			_ = b.Ask(ctx, server) // the board keeps what it came to
		}
	}
}
