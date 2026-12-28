// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package fleet

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/bootstrap/restorer"
	"github.com/vault-genome/vaultgenome-core/internal/contentdir"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
)

// closeNotGoneOn closes every restore here of a turn of the ring — under this
// policy or under one before it that the ring went round under — whose move
// did not go on here by the end of the decision its key came under, as this
// server counts that end (ADR 0045, decision 7): this
// server's sentinel of the turn after it sealed nothing in that turn's
// outbox. A sentinel seals only while it holds the words of as many
// custodians as give a key back, and those words name the restore
// (decision 5); a custodian under the operator's stop gives none. What the
// restore gave is destroyed — the outbox of that turn, the model's copy of
// the genome restored, the restored tree; the receiver erased the key at
// the same end —, and the restore is closed (restorer.CloseRing): the hand
// takes it no more, and the server stands by. From the end on nobody is
// told of the restore either (restorer.Config.WentOn), so that no custodian
// confirms under a newer decision what is about to go; and a key delivered
// again meanwhile, under such decisions, is restored anew once the restore
// is closed (Restorer.CloseRing). A sentinel that sealed went on, and what it
// runs on is its custodians' words' to keep or end. A restore whose end
// this server does not keep is not closed, and that is said once.
//
// A restore whose hand can take the turn nowhere — its sentinel could not
// be made, or ended before it sealed (handTry.nowhere) — is closed at once,
// and is from then on one that failed: the custodians that confirmed it are
// told so under this server's TEE (Restorer.CloseRing), and go on without this
// server now, and not when their decisions run out (ADR 0044, decision 5).
//
// A restore that was cut short is none: its daemon was stopped in the middle of
// it, and signed for nothing. What it left of a genome goes at the first look
// too, whatever turn the ring is in by then (restorer.Sweep). In the directory
// that the restorer at work now restores into, that one removed it when it was
// made.
//
// What cannot be read, or cannot be closed, is the error. It keeps nothing else
// from being closed but, where this server runs a model, the restores of the turns
// before one that does not read: whose the model is, is not known then
// (destroyModelOf). Where something does not read, nothing is taken for cut short.
func (s *Server) closeNotGoneOn() error {
	turns, err := s.turns()
	if err != nil {
		return err
	}
	s.mu.Lock()
	at := s.at
	s.mu.Unlock()
	var undone []error
	for _, turn := range turns {
		dir := s.turnDir(turn)
		restores, err := restorer.RingRestores(s.cfg.ofTheRing, dir)
		if atWork := at.restorer != nil && at.turn == turn; err == nil && !atWork {
			err = restorer.Sweep(dir, s.cfg.Logger)
		}
		if err != nil {
			undone = append(undone, fmt.Errorf("fleet: %w", err))
		}
		for _, r := range restores {
			undone = append(undone, s.closeWhereDue(r))
		}
	}
	return errors.Join(undone...)
}

// closeWhereDue closes r where its move did not go on here (closeNotGoneOn). One
// that did is left alone, and is not spoken of, whatever became of the end of its
// decision.
func (s *Server) closeWhereDue(r restorer.RingRestore) error {
	if sealed, err := s.sealedIn(s.cfg.ChainDir(s.cfg.Index, r.Turn+1)); err != nil || sealed {
		return err
	}
	nowhere := ""
	if last := s.lastTry(); last != nil && last.key == r.KeyID {
		nowhere = last.nowhere()
	}
	ends, kept, err := restorer.Ends(r.Dir, r.KeyID)
	switch {
	case err != nil:
		return fmt.Errorf("fleet: %w", err)
	case !kept:
		if at := filepath.Join(r.Dir, r.KeyID); !s.unkept[at] {
			s.unkept[at] = true
			s.cfg.Logger.Error("a restore here keeps no end of the decision its key came under: it is not closed", slog.Uint64("turn", r.Turn), slog.String("key_id", r.KeyID))
		}
	case !s.cfg.Clock.Now().Before(ends):
		why := fmt.Sprintf("the decision its key came under ended at %s, and this server's sentinel of turn %d sealed nothing: the move of turn %d did not go on here",
			ends.UTC().Format(time.RFC3339), r.Turn+1, r.Turn)
		return s.closeOne(r, why, false)
	case nowhere != "":
		why := fmt.Sprintf("the hand of turn %d did not go on from the restore: %s", r.Turn+1, nowhere)
		return s.closeOne(r, why, true)
	}
	return nil
}

// closeOne closes r, for the reason why, unless the sentinel of the turn
// after it went on here; whoever asks for the receipt of one that failed is
// told so (closes). What the restorer of r's turn is at still is closed at
// the next look: every step may be taken again. The hand of that
// turn is stopped before what it runs on goes, so that its sentinel, which
// sealed nothing, seals nothing afterwards; one that sealed in the moment
// between went on, and nothing is destroyed — its hand stands stopped in
// this run. An outbox in which that sentinel reported a compromise stays:
// the report is no part of what the restore gave, the custodians copy it
// from there and keep away from this server on it (ADR 0044, decision 6),
// and no sentinel is made on that outbox again.
func (s *Server) closeOne(r restorer.RingRestore, why string, failed bool) error {
	next := r.Turn + 1
	outbox := s.cfg.ChainDir(s.cfg.Index, next)
	last := s.lastTry()
	if last != nil && last.turn != next {
		last = nil
	}
	last.end()
	if sealed, err := s.sealedIn(outbox); err != nil || sealed {
		if sealed {
			s.cfg.Logger.Warn("the sentinel of the turn went on as its restore was to be closed: nothing of it is destroyed, and its hand stands stopped in this run",
				slog.Uint64("turn", next), slog.String("key_id", r.KeyID))
		}
		return err
	}
	if s.cfg.Hand != nil {
		if err := s.destroyModelOf(r); err != nil {
			return err
		}
	}
	_, _, err := sentinel.ReadCompromise(outbox, s.cfg.SentinelKey.Public())
	reported := !errors.Is(err, sentinel.ErrAbsent)
	if !reported {
		if err := os.RemoveAll(outbox); err != nil {
			return fmt.Errorf("fleet: %w", err)
		}
	}
	if done, err := s.closes(r, why, failed); err != nil || !done {
		return err
	}
	if last != nil {
		s.mu.Lock()
		last.closed, last.reported = true, reported
		s.mu.Unlock()
	}
	s.cfg.Logger.Warn("a restore whose move did not go on here is closed: its tree and the model's copy of it are destroyed, and the turn's outbox unless a compromise was reported in it",
		slog.Uint64("turn", r.Turn), slog.String("key_id", r.KeyID), slog.String("why", why), slog.Bool("compromise_reported", reported))
	return nil
}

// closes closes r on the disk. In the directory of the turn whose move this server
// takes, its restorer does that: it lets go of the key with it, and is not at r then,
// or done is false. Into any other nobody restores.
func (s *Server) closes(r restorer.RingRestore, why string, failed bool) (done bool, err error) {
	s.mu.Lock()
	at := s.at
	s.mu.Unlock()
	if done = true; at.restorer != nil && at.turn == r.Turn {
		done, err = at.restorer.CloseRing(r.KeyID, s.cfg.Clock.Now(), why, failed)
	} else {
		err = restorer.CloseRing(r.Dir, r.KeyID, s.cfg.Clock.Now(), why)
	}
	if err != nil {
		return false, fmt.Errorf("fleet: %w", err)
	}
	return done, nil
}

// destroyModelOf destroys the model's copy of the genome that r restored, which
// the hand put in the model's directory (putModel): the model did not run on it,
// for it runs only once the sentinel went on. Anything else that lies there is not
// r's. Nor is the same genome where another turn's hand runs on it, or where a
// restore of a later turn has it: a model that only answers is the same in every
// turn. That is asked before the model is read, which takes long, and r waits for
// as long as a later turn does not read. A copy that did not get there goes
// whosever it is, for none is on its way while a restore is closed.
func (s *Server) destroyModelOf(r restorer.RingRestore) error {
	dir := s.cfg.Hand.ModelDir
	if err := os.RemoveAll(dir + nextModel); err != nil {
		return fmt.Errorf("fleet: %w", err)
	}
	if s.lastTry().running() {
		return nil
	}
	if later, err := s.restoredLater(r); later || err != nil {
		return err
	}
	switch snap, _, err := contentdir.Capture(dir, io.Discard); {
	case errors.Is(err, fs.ErrNotExist), errors.Is(err, contentdir.ErrNoFiles):
		return nil
	case err != nil:
		return fmt.Errorf("fleet: the model's directory: %w", err)
	case snap.PayloadSHA256 != r.PayloadSHA256:
		return nil
	}
	if err := os.RemoveAll(dir); err != nil {
		return fmt.Errorf("fleet: %w", err)
	}
	return nil
}

// restoredLater says whether a restore of a later turn here has the genome that
// r restored. Where none is found that has it, what could not be read is the
// error.
func (s *Server) restoredLater(r restorer.RingRestore) (bool, error) {
	turns, err := s.turns()
	if err != nil {
		return false, err
	}
	var unread []error
	for _, turn := range turns {
		if turn <= r.Turn {
			break
		}
		later, err := restorer.RingRestores(s.cfg.ofTheRing, s.turnDir(turn))
		if slices.ContainsFunc(later, func(l restorer.RingRestore) bool { return l.PayloadSHA256 == r.PayloadSHA256 }) {
			return true, nil
		}
		if err != nil {
			unread = append(unread, fmt.Errorf("fleet: %w", err))
		}
	}
	return false, errors.Join(unread...)
}
