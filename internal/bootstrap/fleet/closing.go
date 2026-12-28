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
// is closed (restorer.Forget). A sentinel that sealed went on, and what it
// runs on is its custodians' words' to keep or end. A restore whose end
// this server does not keep is not closed, and that is said once.
//
// A restore whose hand can take the turn nowhere — its sentinel could not
// be made, or ended before it sealed (handTry.nowhere) — is closed at once,
// and is from then on one that failed: the custodians that confirmed it are
// told so under this server's TEE (restorer.Fail), and go on without this
// server now, and not when their decisions run out (ADR 0044, decision 5).
//
// What cannot be read, or cannot be closed, is the error, and keeps nothing
// else from being closed.
func (s *Server) closeNotGoneOn() error {
	turns, err := s.turns()
	if err != nil {
		return err
	}
	var undone []error
	for _, turn := range turns {
		restores, err := restorer.RingRestores(s.cfg.ofTheRing, s.turnDir(turn))
		if err != nil {
			undone = append(undone, fmt.Errorf("fleet: %w", err))
		}
		for _, r := range restores {
			undone = append(undone, s.closeWhereDue(r))
		}
	}
	return errors.Join(undone...)
}

// closeWhereDue closes r where its move did not go on here (closeNotGoneOn).
func (s *Server) closeWhereDue(r restorer.RingRestore) error {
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
		return s.closeOne(r, why, (*restorer.Restorer).Forget)
	case nowhere != "":
		why := fmt.Sprintf("the hand of turn %d did not go on from the restore: %s", r.Turn+1, nowhere)
		return s.closeOne(r, why, func(at *restorer.Restorer, kid string) { at.Fail(kid, why, s.cfg.Clock.Now()) })
	}
	return nil
}

// closeOne closes r, for the reason why, unless the sentinel of the turn
// after it went on here; and has the restorer of r's turn, while this
// server takes that turn's move, end what it holds of it. The hand of that
// turn is stopped before what it runs on goes, so that its sentinel, which
// sealed nothing, seals nothing afterwards; one that sealed in the moment
// between went on, and nothing is destroyed — its hand stands stopped in
// this run. An outbox in which that sentinel reported a compromise stays:
// the report is no part of what the restore gave, the custodians copy it
// from there and keep away from this server on it (ADR 0044, decision 6),
// and no sentinel is made on that outbox again.
func (s *Server) closeOne(r restorer.RingRestore, why string, end func(at *restorer.Restorer, kid string)) error {
	next := r.Turn + 1
	outbox := s.cfg.ChainDir(s.cfg.Index, next)
	if sealed, err := s.sealedIn(outbox); err != nil || sealed {
		return err
	}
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
	if h := s.cfg.Hand; h != nil {
		// The model's directory holds the genome restored when the hand put
		// it there and the model did not run on it — it runs only once the
		// sentinel went on. Anything else in it is not this restore's.
		snap, _, err := contentdir.Capture(h.ModelDir, io.Discard)
		switch {
		case errors.Is(err, fs.ErrNotExist):
		case err != nil:
			return fmt.Errorf("fleet: the model's directory: %w", err)
		case snap.PayloadSHA256 == r.PayloadSHA256:
			if err := os.RemoveAll(h.ModelDir); err != nil {
				return fmt.Errorf("fleet: %w", err)
			}
		}
	}
	_, _, err := sentinel.ReadCompromise(outbox, s.cfg.SentinelKey.Public())
	reported := !errors.Is(err, sentinel.ErrAbsent)
	if !reported {
		if err := os.RemoveAll(outbox); err != nil {
			return fmt.Errorf("fleet: %w", err)
		}
	}
	if err := restorer.CloseRing(r.Dir, r.KeyID, s.cfg.Clock.Now(), why); err != nil {
		return fmt.Errorf("fleet: %w", err)
	}
	s.mu.Lock()
	var taking *restorer.Restorer
	if s.at != nil && s.at.turn == r.Turn {
		taking = s.at.restorer
	}
	if last != nil {
		last.closed, last.reported = true, reported
	}
	s.mu.Unlock()
	if taking != nil {
		end(taking, r.KeyID)
	}
	s.cfg.Logger.Warn("a restore whose move did not go on here is closed: its tree and the model's copy of it are destroyed, and the turn's outbox unless a compromise was reported in it",
		slog.Uint64("turn", r.Turn), slog.String("key_id", r.KeyID), slog.String("why", why), slog.Bool("compromise_reported", reported))
	return nil
}
