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
)

// closeNotGoneOn closes every restore here of a turn of the policy's ring
// whose move did not go on here by the end of the decision its key came
// under, as this server counts that end (ADR 0045, decision 7): this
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
func (s *Server) closeNotGoneOn() error {
	dirs, err := s.turnDirs()
	if err != nil {
		return err
	}
	restores, err := restorer.RingRestores(s.cfg.PolicySerial, dirs...)
	if err != nil {
		return fmt.Errorf("fleet: %w", err)
	}
	for _, r := range restores {
		ends, kept, err := restorer.Ends(r.Dir, r.KeyID)
		switch {
		case err != nil:
			return fmt.Errorf("fleet: %w", err)
		case !kept:
			if at := filepath.Join(r.Dir, r.KeyID); !s.unkept[at] {
				s.unkept[at] = true
				s.cfg.Logger.Error("a restore here keeps no end of the decision its key came under: it is not closed", slog.Uint64("turn", r.Turn), slog.String("key_id", r.KeyID))
			}
			continue
		case s.cfg.Clock.Now().Before(ends):
			continue
		}
		if err := s.closeOne(r, ends); err != nil {
			return err
		}
	}
	return nil
}

// closeOne closes r, whose decision ended at ends, unless the sentinel of
// the turn after it went on here. The hand of that turn is stopped before
// what it runs on goes, so that its sentinel, which sealed nothing, seals
// nothing after the end; one that sealed in the moment between went on,
// and nothing is destroyed — its hand stands stopped in this run.
func (s *Server) closeOne(r restorer.RingRestore, ends time.Time) error {
	next := r.Turn + 1
	outbox := s.cfg.ChainDir(s.cfg.Index, next)
	if sealed, err := s.sealedIn(outbox); err != nil || sealed {
		return err
	}
	s.mu.Lock()
	run := s.run
	s.mu.Unlock()
	if run != nil && run.turn == next && run.running() {
		run.stop()
		<-run.done
	}
	if sealed, err := s.sealedIn(outbox); err != nil || sealed {
		if sealed {
			s.cfg.Logger.Warn("the sentinel of the turn went on as the decision of its restore ended: nothing of it is destroyed, and its hand stands stopped in this run",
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
	if err := os.RemoveAll(outbox); err != nil {
		return fmt.Errorf("fleet: %w", err)
	}
	why := fmt.Sprintf("the decision its key came under ended at %s, and this server's sentinel of turn %d sealed nothing: the move of turn %d did not go on here",
		ends.UTC().Format(time.RFC3339), next, r.Turn)
	if err := restorer.CloseRing(r.Dir, r.KeyID, s.cfg.Clock.Now(), why); err != nil {
		return fmt.Errorf("fleet: %w", err)
	}
	s.mu.Lock()
	var taking *restorer.Restorer
	if s.at != nil && s.at.turn == r.Turn {
		taking = s.at.restorer
	}
	if run != nil && run.turn == next {
		run.closed = true
	}
	if s.tried == next+1 {
		s.tried = next
	}
	s.mu.Unlock()
	if taking != nil {
		taking.Forget(r.KeyID)
	}
	s.cfg.Logger.Warn("a restore whose move did not go on here is closed: its tree, the model's copy of it and the turn's outbox are destroyed",
		slog.Uint64("turn", r.Turn), slog.String("key_id", r.KeyID), slog.String("why", why))
	return nil
}
