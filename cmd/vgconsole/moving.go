// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/console"
)

// modelMove is a model on its way from one server to another. It may take
// hours.
type modelMove struct {
	To      string    `json:"to"` // the new server, by its id and by its name
	ToLabel string    `json:"to_label"`
	At      time.Time `json:"at"`
	// Arrived says that the new server has the model and its key, and
	// NotRecorded that the old one could not put that in its journal.
	Arrived     bool `json:"arrived,omitempty"`
	NotRecorded bool `json:"not_recorded,omitempty"`
	// Check is the new server's restore check, once that was begun.
	Check *console.JobSummary `json:"check,omitempty"`
	Over  bool                `json:"over,omitempty"`
	// Failed is what stood in the way. Lost says that the program ended before
	// the move did.
	Failed *phrase `json:"failed,omitempty"`
	Lost   bool    `json:"lost,omitempty"`
}

const (
	// moveWithin is the longest a move is waited for here: longer than the old
	// server may take, which says so itself, with the new server's check.
	moveWithin = console.MoveMaxTime + time.Hour
	// unanswered is how long a server may give no answer while it brings a
	// model back. The check goes on there all the same.
	unanswered = 2 * time.Minute
	// untaken is how long the check waits for a worker server to take it.
	untaken = 30 * time.Minute
)

// proved says that the model came back on the new server.
func (m *modelMove) proved() bool { return m.Check != nil && m.Check.Status == "succeeded" }

var (
	// errMoveUnheard says that the old server was asked to hand the model over,
	// and that its answer was lost; errMoveUnrecorded that a record of it could
	// not be written there: one of v0.15.0 says so where the model has arrived
	// too.
	errMoveUnheard    = errors.New("the old server did not say whether the model arrived")
	errMoveUnrecorded = errors.New("the old server could not record the move")
	// errNoWorker says that the server has the model, and nothing to try it on.
	errNoWorker = errors.New("no worker server has taken the check")
)

// startMove has a model move from one server to another, and does not wait for
// it.
func (a *App) startMove(from, to *server) error {
	m := &modelMove{To: to.id, ToLabel: to.pass.ServerLabel, At: time.Now().UTC()}
	var before *modelMove
	under := false
	from.with(func() {
		if under = from.away != nil && !from.away.Over; !under {
			before, from.away = from.away, m
		}
	})
	if under {
		return &apiError{Status: http.StatusConflict, ErrorBody: console.ErrorBody{Code: "move_under_way", Message: "a model is on its way from this server already"}}
	}
	err := a.begin(func() {
		ctx, cancel := context.WithTimeout(a.alive, moveWithin)
		defer cancel()
		from.keepActs()
		out, err := a.Move(ctx, from, to)
		if err == nil {
			from.with(func() { m.Arrived, m.NotRecorded = true, out.NotRecorded != "" })
			from.keepActs()
			// That the model comes back there is what proves the move.
			if err = a.bringBack(ctx, to, out.Bundle, func(check console.JobSummary) { from.with(func() { m.Check = &check }) }); err != nil {
				err = to.says(err)
			}
		}
		from.with(func() {
			m.Over = true
			switch {
			case err == nil:
			case a.alive.Err() != nil:
				m.Lost = true
			default:
				m.Failed = inBoth(func(lang string) string { return plainError(lang, err) })
			}
		})
		from.keepActs()
		look, enough := context.WithTimeout(a.alive, patience)
		defer enough()
		_, _ = to.refresh(look)
		_, _ = from.refresh(look)
	})
	if err != nil {
		from.with(func() { from.away = before })
	}
	return err
}

// modelTrial is a test of bringing a server's model back, which this program
// watches for the pages. The server goes through it by itself, and its journal
// has what came of it.
type modelTrial struct {
	check  *console.JobSummary // as the server tells of it, once it has begun
	over   bool
	at     time.Time // when it was over
	failed error     // what stood in the way
}

// tryBack has a server bring its model back and compare it, and does not wait
// for it. While one is under way it is that one.
func (a *App) tryBack(s *server) error {
	m := &modelTrial{}
	var before *modelTrial
	begins := false
	s.with(func() {
		if begins = s.trial == nil || s.trial.over; begins {
			before, s.trial = s.trial, m
			s.shown++
		}
	})
	if !begins {
		return nil
	}
	err := a.begin(func() {
		err := a.bringBack(a.alive, s, "", func(check console.JobSummary) {
			s.with(func() {
				was := trialLine("en", m)
				if m.check = &check; *trialLine("en", m) != *was {
					s.shown++
				}
			})
		})
		s.note(func() { m.over, m.at, m.failed = a.alive.Err() == nil, time.Now(), err })
		look, enough := context.WithTimeout(a.alive, patience)
		defer enough()
		_, _ = a.newest(s).refresh(look)
	})
	if err != nil {
		s.note(func() { s.trial = before })
	}
	return err
}

// bringBack has a server bring a model back and compare it, and tells how that
// goes until it is over.
func (a *App) bringBack(ctx context.Context, s *server, bundle string, tell func(console.JobSummary)) error {
	begun, err := s.restoreCheck(ctx, bundle)
	if err != nil {
		return err
	}
	for heard, taken := time.Now(), time.Now(); ; {
		check, err := a.newest(s).job(ctx, begun.JobID)
		var refused *apiError
		switch {
		case err == nil:
			tell(check)
			if check.Status == "succeeded" || check.Status == "failed" {
				return nil
			}
			if heard = time.Now(); check.Status != "queued" {
				taken = heard
			}
			if heard.Sub(taken) > untaken {
				return errNoWorker
			}
		case errors.As(err, &refused), time.Since(heard) > unanswered:
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(time.Second):
		}
	}
}
