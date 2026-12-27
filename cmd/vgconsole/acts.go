// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/console"
	"github.com/vault-genome/vaultgenome-core/internal/shared/durable"
)

// What this person orders at a server — a stop, its lifting, a model moved to
// another — this program carries out, whichever page asked for it: a page is
// closed, loaded anew, or gives a request up, and none of that may lose a
// stop. Every page shows what is under way, and what came of it until the
// person has seen it.

// phrase is something told to a person, in both languages of the page: the page
// may be in the other one when it is shown, and it may be shown by a program
// that is started later.
type phrase struct {
	RU string `json:"ru"`
	EN string `json:"en"`
}

func inBoth(say func(lang string) string) *phrase { return &phrase{RU: say("ru"), EN: say("en")} }

func (p *phrase) in(lang string) string {
	if p == nil {
		return ""
	}
	return tr(lang, p.RU, p.EN)
}

// Act is one of the things this person ordered, as every page shows it.
type Act struct {
	Server string `json:"server"`         // where it was ordered
	What   string `json:"what"`           // actStop, actMove or actOpen
	Lift   bool   `json:"lift,omitempty"` // of a stop: that it is to be lifted
	Over   bool   `json:"over"`
	OK     bool   `json:"ok"`
	Title  string `json:"title"`
	Text   string `json:"text,omitempty"`
	// Step of Steps is how far a move is.
	Step  int `json:"step,omitempty"`
	Steps int `json:"steps,omitempty"`
	// CanStopOld says that a model has moved, and that this person can stop
	// the server it left.
	CanStopOld bool `json:"can_stop_old,omitempty"`
}

const (
	actStop = "stop"
	actMove = "move"
	// actOpen was ordered by nobody: a server that this computer keeps could not
	// be opened when the program began. Server is then the name of its file.
	actOpen = "open"
)

// Acts is what every page shows, whichever server it is of. Shown counts, by
// server, what there was to show of it: a page that has shown less asks again.
// Fleet says that this person watches a fleet as well, on a page of its own.
type Acts struct {
	Acts  []Act             `json:"acts"`
	Shown map[string]uint64 `json:"shown"`
	Fleet bool              `json:"fleet,omitempty"`
}

func (a *App) actsNow(lang string) Acts {
	out := Acts{Acts: []Act{}, Shown: map[string]uint64{}, Fleet: a.Fleet() != nil}
	a.mu.Lock()
	for _, u := range a.unopened {
		act := Act{Server: u.file, What: actOpen, Over: true}
		act.Title, act.Text = unopenedText(lang, u)
		out.Acts = append(out.Acts, act)
	}
	a.mu.Unlock()
	for _, s := range a.Servers() {
		s.with(func() {
			if o := s.order; o != nil && (!o.over || o.Ended != "") {
				act := Act{Server: s.id, What: actStop, Lift: !o.Stop, Over: o.over}
				act.Title, act.Text = stopText(lang, s.pass.ServerLabel, o)
				out.Acts = append(out.Acts, act)
			}
			if m := s.away; m != nil {
				act := Act{Server: s.id, What: actMove, Over: m.Over, OK: m.proved()}
				now, _ := s.stopNow()
				if now == nil {
					now = s.stood
				}
				holder, _ := s.holder()
				stopped := now != nil && now.StopAll
				act.CanStopOld = act.OK && !stopped && holder == a.publicKeyHex()
				act.Title, act.Text, act.Step = moveText(lang, s.pass.ServerLabel, m, stopped)
				act.Steps = moveSteps
				out.Acts = append(out.Acts, act)
			}
			out.Shown[s.id] = s.shown
		})
	}
	return out
}

// seen takes what is over off the pages: the person has read what came of it.
func (s *server) seen(what string) {
	s.with(func() {
		switch {
		case what == actStop && s.order != nil && s.order.over:
			s.order = nil
		case what == actMove && s.away != nil && s.away.Over:
			s.away = nil
		}
	})
	s.keepActs()
}

// storedActs is what stays on disk of them, for the program that is started
// next: what the person has not seen, and what was under way when this one
// ended without a word. And how the stop stands there, as far as is known: the
// next one can be ordered before the server has given an answer.
type storedActs struct {
	Stop    *stopOrder         `json:"stop,omitempty"`
	Move    *modelMove         `json:"move,omitempty"`
	InForce *console.StopState `json:"in_force,omitempty"`
	UsedUp  uint64             `json:"used_up,omitempty"`
}

// noActs is how a file reads that has none of them.
var noActs = []byte("{}")

// keepActs has them on disk as they are now. Where they cannot be written they
// are told for as long as this program runs, and each check tries it again.
func (s *server) keepActs() {
	if s.actsPath == "" {
		return // a command takes no orders
	}
	s.keeps.Lock()
	defer s.keeps.Unlock()
	var raw []byte
	s.with(func() {
		acts := storedActs{Move: s.away, InForce: s.stood, UsedUp: s.usedUp}
		if o := s.order; o != nil && (!o.over || o.Ended != "") {
			acts.Stop = o
		}
		raw, _ = json.MarshalIndent(acts, "", "  ") // it is plain data
	})
	if bytes.Equal(raw, s.kept) {
		return
	}
	s.kept = raw
	_ = os.MkdirAll(filepath.Dir(s.actsPath), 0o700) // where it is not there, nothing is written into it
	if err := durable.Replace(s.actsPath, raw, 0o600); err != nil {
		s.kept = nil
		complain("what was ordered at "+s.pass.ServerLabel, err)
	}
}

// takeUp has this program take this person's orders, and go on from what the
// one before it left. A command that only asks something leaves that alone: the
// program of the window may be running beside it.
func (a *App) takeUp() {
	a.ordersIn = filepath.Join(a.dir, "acts")
	for _, s := range a.Servers() {
		s.actsPath = filepath.Join(a.ordersIn, s.id+".json")
		s.takeUp()
	}
}

// takeUp has what the program before this one left there. What that one had
// not brought to an end, it did not live to see the end of.
func (s *server) takeUp() {
	raw, err := os.ReadFile(s.actsPath)
	if errors.Is(err, fs.ErrNotExist) {
		raw, err = noActs, nil
	}
	var acts storedActs
	if err == nil {
		err = json.Unmarshal(raw, &acts)
	}
	if err != nil {
		complain("what was ordered at "+s.pass.ServerLabel+" before", err) // a server can be stopped all the same
		return
	}
	s.kept, s.stood, s.usedUp = raw, acts.InForce, acts.UsedUp
	if o := acts.Stop; o != nil {
		if o.over = true; o.Ended == "" {
			o.Ended, o.Why = endedUnknown, inBoth(func(lang string) string {
				return tr(lang, "Программа закрылась раньше, чем он ответил.", "The program ended before it had answered.")
			})
		}
		s.order = o
	}
	if m := acts.Move; m != nil {
		m.Lost = m.Lost || !m.Over || m.Failed == nil && m.Check == nil
		m.Over = true
		s.away = m
	}
}

// errEnding is what an order comes to that is given while the program ends.
var errEnding = errors.New("the program is closing")

// begin has something go on beside the pages. The program stays until it is
// over, unless it is told to go (finish).
func (a *App) begin(act func()) error {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.ending {
		return errEnding
	}
	a.acts.Go(act)
	return nil
}

// underWay says whether something that this person ordered goes on: a model on
// its way from one of their servers, a stop, or its lifting.
func (a *App) underWay() bool {
	under := false
	for _, s := range a.Servers() {
		s.with(func() {
			under = under || s.away != nil && !s.away.Over || s.order != nil && !s.order.over
		})
	}
	return under
}

// errMoveCut and errStopCut are how the program ends when it is told to go in
// the middle of a move, or of a stop that the server has not answered.
var (
	errMoveCut = errors.New("a model was on its way to another server, and that has ended with this program: open vgconsole again to see where the model is")
	errStopCut = errors.New("a server has not answered what you ordered there: open vgconsole again, and look whether it is stopped")
)

// finish ends what is under way before the program goes: a model on its way is
// given up, with the place its old server had at the new one, and a stop is
// waited for as long as within lasts.
func (a *App) finish(within context.Context) error {
	moves := map[*modelMove]*server{} // those under way, and where from
	for _, s := range a.Servers() {
		s.with(func() {
			if s.away != nil && !s.away.Over {
				moves[s.away] = s
			}
		})
	}
	a.mu.Lock()
	a.ending = true
	a.mu.Unlock()
	a.end()
	over := make(chan struct{})
	go func() {
		defer close(over)
		a.acts.Wait()
	}()
	select {
	case <-over:
	case <-within.Done():
	}
	var cut, unheard error
	for m, from := range moves {
		from.with(func() {
			if !m.Over || m.Lost {
				cut = errMoveCut
			}
		})
	}
	for _, s := range a.Servers() {
		s.with(func() {
			if s.order != nil && !s.order.over {
				unheard = errStopCut
			}
		})
	}
	return errors.Join(cut, unheard)
}

// patience is how long a server is asked again after something was done there.
const patience = 90 * time.Second
