// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	"github.com/vault-genome/vaultgenome-core/internal/console"
	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/shared/durable"
)

// journalWindow is how many of the newest records a console keeps and shows.
const journalWindow = 2000

// journalMark is how far this computer has verified a server's journal: how
// many records it had then, and the last one's hash.
type journalMark struct {
	Events int
	TipHex string
}

// marks are what this computer keeps on its disk of how far a server's journal
// was verified, so that one put back as it was is known for what it is when
// this program is started again too. A mark is a file of its own: its name is
// the number of records and the pass the count began with, and the last
// record's hash is in it. The highest is the one in force, and whoever writes a
// higher one takes away only the lower ones of the same pass. So no order in
// which two programs of this person's do that puts the mark back.
//
// What is found wrong with the journal is a file beside them, and its name says
// what. It stays until a new pass begins the count anew: a journal that was put
// back is not whole again because it has grown on since.
type marks struct {
	dir   string
	since string // the pass the count began with (console.InviteKey)
}

// counted is one of these files: a mark, or what was found wrong.
type counted struct {
	path, since string
	events      int
	wrong       error
}

// each goes over them, of whichever pass.
func (m marks) each(see func(counted)) error {
	entries, err := os.ReadDir(m.dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, e := range entries {
		what, since, ok := strings.Cut(e.Name(), "-")
		number, err := strconv.Atoi(what)
		one := counted{path: filepath.Join(m.dir, e.Name()), since: since, events: number, wrong: wrongNamed(what)}
		if ok && (err == nil || one.wrong != nil) {
			see(one)
		}
	}
	return nil
}

// wrongName is how a file is named that says what was found wrong, and
// wrongNamed is what a name says: nothing where that is no such name.
func wrongName(err error) string {
	var shorter *shorterJournal
	var broken *console.BrokenJournalError
	switch {
	case errors.As(err, &shorter):
		return fmt.Sprintf("shorter.%d.%d", shorter.had, shorter.has)
	case errors.As(err, &broken):
		return fmt.Sprintf("broken.%d", broken.Index)
	}
	return ""
}

func wrongNamed(name string) error {
	var one, two int
	if n, _ := fmt.Sscanf(name, "shorter.%d.%d", &one, &two); n == 2 {
		return &shorterJournal{had: one, has: two}
	}
	if n, _ := fmt.Sscanf(name, "broken.%d", &one); n == 1 {
		return &console.BrokenJournalError{Index: one, Err: errors.New("it was found so before")}
	}
	return nil
}

// wrong is what was found wrong with the journal since the count began, by
// this program or by another of this person's.
func (m marks) wrong() (found error) {
	_ = m.each(func(one counted) {
		if one.since == m.since && one.wrong != nil {
			found = one.wrong
		}
	})
	return found
}

// note has it on the disk.
func (m marks) note(wrong error) error {
	_ = os.MkdirAll(m.dir, 0o700) // where it is not there, nothing is written into it
	return durable.Replace(filepath.Join(m.dir, wrongName(wrong)+"-"+m.since), nil, 0o600)
}

// newest is the mark in force: of no record where there is none.
func (m marks) newest() (journalMark, error) {
	for tries := 0; ; tries++ {
		var top journalMark
		var in string
		err := m.each(func(one counted) {
			if one.since == m.since && one.events > top.Events {
				top.Events, in = one.events, one.path
			}
		})
		if top.Events == 0 {
			return journalMark{}, err
		}
		raw, err := os.ReadFile(in)
		if errors.Is(err, fs.ErrNotExist) && tries < 100 {
			continue // another program has just written a higher one
		}
		if err != nil {
			return journalMark{}, err
		}
		if hash, err := hex.DecodeString(string(raw)); err != nil || len(hash) == 0 {
			return journalMark{}, fmt.Errorf("%s holds no record's hash", in)
		}
		top.TipHex = string(raw)
		return top, nil
	}
}

// raise has a mark on the disk where a lower one is, or none.
func (m marks) raise(to journalMark) error {
	kept, err := m.newest()
	if err != nil || kept.Events >= to.Events {
		return err
	}
	_ = os.MkdirAll(m.dir, 0o700) // where it is not there, nothing is written into it
	if err := durable.Replace(filepath.Join(m.dir, fmt.Sprintf("%012d-%s", to.Events, m.since)), []byte(to.TipHex), 0o600); err != nil {
		return err
	}
	_ = m.each(func(one counted) {
		if one.since == m.since && one.wrong == nil && one.events < to.Events {
			_ = os.Remove(one.path) // one that stays is lower, and counts for nothing
		}
	})
	return nil
}

// begin takes away the counts of the passes before this one.
func (m marks) begin() {
	_ = m.each(func(one counted) {
		if one.since != m.since {
			_ = os.Remove(one.path)
		}
	})
}

// shorterJournal says that records are gone from a server's journal: it has
// fewer than this computer has seen there.
type shorterJournal struct{ had, has int }

func (e *shorterJournal) Error() string {
	return fmt.Sprintf("the journal has %d records and had %d", e.has, e.had)
}

// errNotNoted says that a journal was read and verified, and that how far it
// was is not on this computer's disk.
var errNotNoted = errors.New("how far the journal was verified was not kept")

// errSegmentClosed says that the server does not give the records that its
// chip's answer named: they went to its archive while the journal was read, and
// then the next check names where the journal begins now.
var errSegmentClosed = errors.New("the server does not give the records that it named")

// errNotNamed says that the last record of a server of v0.15.0 is not the one
// that its chip's answer named. Such a server counts its records first and looks
// at the last one then: one that came in between is no fault, and the next
// check tells.
var errNotNamed = errors.New("the journal's last record is not the one that the chip's answer named")

// marked is how far the journal was verified: by this program, or by another
// of this person's, which may have come further. A mark that cannot be read
// holds no check up: the journal's reading says it.
func (s *server) marked() journalMark {
	kept, _ := s.marks.newest()
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.mark.or(kept)
}

// or is the further of two marks.
func (m journalMark) or(other journalMark) journalMark {
	if other.Events > m.Events {
		return other
	}
	return m
}

// refreshJournal reads the journal as far as the last check names it, and
// verifies it here. What was verified stays where the reading ends early, and
// the next one goes on from there. Where it was given up before its end nothing
// is said of the journal: it is being read.
//
// What is found wrong with it stays (marks), and so does the mark. The journal
// is read all the same from there on, as the server has it now: each record is
// held to its signature and to the one before it, and to nothing from before.
func (s *server) refreshJournal(ctx context.Context) error {
	s.mu.Lock()
	last, events, first, wrong := s.last, s.events, s.first, s.wrong
	s.mu.Unlock()
	if last == nil {
		return errors.New("no check has named the journal yet")
	}
	noted := s.marks.wrong()
	if wrong == nil {
		wrong = noted
	}
	held := last.mark
	if wrong != nil {
		held = journalMark{}
		if first+len(events) > last.State.Audit.Events {
			events, first = nil, 0 // they are of a journal that is no longer there
		}
	}
	events, first, err := s.readJournal(ctx, last, held, events, first)
	if wrongName(err) != "" {
		if wrong == nil {
			wrong = err
		}
		now, from, again := s.readJournal(ctx, last, journalMark{}, nil, 0)
		if err = again; err == nil {
			events, first = now, from
		}
	}
	if wrong != nil && noted == nil { // or this computer's disk did not take it before
		if err := s.marks.note(wrong); err != nil {
			complain("what is wrong with the journal of "+s.pass.ServerLabel, err)
		}
	}
	var mark journalMark
	if wrong == nil && len(events) > 0 {
		mark = journalMark{Events: first + len(events), TipHex: hex.EncodeToString(events[len(events)-1].Hash)}
		if noted := s.marks.raise(mark); noted != nil && err == nil {
			err = fmt.Errorf("%w: %w", errNotNoted, noted)
		}
	}
	var unanswered *noAnswer
	givenUp := ctx.Err() != nil && errors.As(err, &unanswered)
	s.note(func() {
		if s.since != s.marks.since {
			return // under an earlier pass
		}
		if s.wrong == nil {
			s.wrong = wrong
		}
		if last.n < s.read {
			return // what a later check names was read already
		}
		s.events, s.first, s.mark = events, first, s.mark.or(last.mark).or(mark)
		if !givenUp {
			s.read, s.journalErr = last.n, err
		}
	})
	return errors.Join(wrong, err)
}

// readJournal goes on from the records given, the first of them at index first
// of the journal, to the last one the check names, and gives the newest. With
// no records it begins at the last one that was verified here before, the one
// marked, where the live segment still has it: all that follows is linked to
// that one. Where the journal is not what it was, what was given stays.
func (s *server) readJournal(ctx context.Context, last *checkResult, mark journalMark, events []audit_event.AuditEvent, first int) ([]audit_event.AuditEvent, int, error) {
	named := last.State.Audit
	switch {
	case named.Events < mark.Events:
		return events, first, &shorterJournal{had: mark.Events, has: named.Events}
	case named.Events <= named.Base:
		// A segment begins with the record that the one before it was closed.
		return events, first, errors.New("the server names a journal with no record in it")
	}
	// Readings beside each other begin with the same records.
	walked, from := slices.Clip(events), first
	if len(walked) == 0 || from+len(walked) < named.Base {
		// Nothing was read here yet, or a segment was closed since, with
		// records that were not read: they are in the server's archive.
		walked, from = nil, max(named.Base, named.Events-journalWindow)
		if marked := mark.Events - 1; marked >= named.Base {
			from = min(from, marked)
		}
	}
	// Two records are known by their hash: the last one that was verified here
	// before, and the one the chip's answer named as the last at its moment.
	another := func(last journalMark) bool {
		i := last.Events - 1 - from
		return i >= 0 && i < len(walked) && hex.EncodeToString(walked[i].Hash) != last.TipHex
	}
	differs := func() error {
		switch {
		case another(mark):
			return &console.BrokenJournalError{Index: mark.Events - 1, Err: errors.New("it is not the record that this computer verified there")}
		case !another(journalMark{Events: named.Events, TipHex: named.TipHex}):
			return nil
		case last.State.Stop.SignAs == "":
			return errNotNamed // of v0.15.0: it tells no name of its own
		}
		return &console.BrokenJournalError{Index: named.Events - 1, Err: errors.New("it is not the record the chip's answer named")}
	}
	if err := differs(); err != nil {
		return events, first, err
	}
	for from+len(walked) < named.Events {
		next := from + len(walked)
		page, err := s.journalFrom(ctx, next, named.Events)
		if err != nil {
			var shorter *shorterJournal
			if len(walked) == 0 || errors.As(err, &shorter) {
				return events, first, err
			}
			return walked, from, err
		}
		var prev []byte
		if len(walked) > 0 {
			prev = walked[len(walked)-1].Hash
		}
		if _, err := console.VerifyEvents(page, next, prev, s.resolver); err != nil {
			return events, first, err
		}
		walked = append(walked, page...)
		if err := differs(); err != nil {
			return events, first, err
		}
		if older := len(walked) - journalWindow; older > 0 {
			walked, from = slices.Clone(walked[older:]), from+older
		}
	}
	return walked, from, nil
}

// journalFrom is a page of the journal, the record at index from the first of
// it. has is how many records the journal has at least.
func (s *server) journalFrom(ctx context.Context, from, has int) ([]audit_event.AuditEvent, error) {
	var page console.JournalPage
	if err := s.call(ctx, http.MethodGet, fmt.Sprintf("/v1/console/journal?from=%d", from), nil, &page); err != nil {
		return nil, err
	}
	switch {
	case page.Total < has:
		return nil, &shorterJournal{had: has, has: page.Total}
	case page.From != from || len(page.Events) == 0:
		return nil, errSegmentClosed
	}
	return page.Events, nil
}
