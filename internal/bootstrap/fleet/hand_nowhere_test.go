// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package fleet

import (
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/bootstrap/restorer"
	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/receipt"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// saidFailed is why the restore of kid failed, as whoever asks the server
// for its receipt is told under the server's TEE; empty when it is told of
// no failure.
func saidFailed(t *testing.T, s *Server, kid string) string {
	t.Helper()
	ask := httptest.NewRequest(http.MethodGet, "/v1/genome/receipt?key_id="+url.QueryEscape(kid), nil)
	ask.Header.Set("Authorization", "Bearer "+s.cfg.BearerToken)
	w := httptest.NewRecorder()
	s.ServeHTTP(w, ask)
	if w.Code != http.StatusUnprocessableEntity {
		return ""
	}
	var said struct {
		Failure *receipt.SignedFailure `json:"failure"`
	}
	must(t, json.Unmarshal(w.Body.Bytes(), &said))
	if said.Failure == nil {
		t.Fatalf("a failure that nobody signed: %s", w.Body.Bytes())
	}
	chip := s.cfg.TEE.(*tee.Simulated)
	failed, _, err := receipt.VerifyFailure(*said.Failure, tee.NewSimulatedVerifier(chip.PublicKey(), chip.Measurement()))
	must(t, err)
	if failed.KeyID != kid {
		t.Fatalf("the failure is of key %q", failed.KeyID)
	}
	return failed.Reason
}

// A server whose hand can take the turn nowhere — its sentinel could not be
// made, ended with an error or reported a compromise, before it sealed —
// has the restore it was to go on from come to nothing at once, and not at
// the end of its decision (ADR 0045, decision 7): what it gave is
// destroyed, and whoever asks for its receipt is told that it failed, under
// the server's TEE, with no error of this machine's in the reason. The
// server stands by, and runs the turn again when its move comes here again;
// after a compromise it is halted, and the outbox with the report stays for
// the custodians to read.
func TestHand_ARestoreItsHandCanTakeNowhereIsClosedAtOnce(t *testing.T) {
	const kid = "genome-0123456789ab-g0-0123456789ab"
	for name, tc := range map[string]struct {
		refuse bool // the sentinel cannot be made
		fails  error
		report bool // it reported a compromise
		says   string
		role   sentinel.ServerRole
	}{
		"its sentinel could not be made":     {refuse: true, says: "the hand of turn 1 did not go on from the restore: it could not be made", role: sentinel.RoleStandingBy},
		"its sentinel ended with an error":   {fails: errors.New("open /var/lib/vault-genome/outbox: no space left on device"), says: "the hand of turn 1 did not go on from the restore: its sentinel ended with an error", role: sentinel.RoleStandingBy},
		"its sentinel reported a compromise": {report: true, says: "the hand of turn 1 did not go on from the restore: its sentinel reported a compromise", role: sentinel.RoleHalted},
	} {
		t.Run(name, func(t *testing.T) {
			c, made, _ := withHand(t, &shown{primary: 1}, 1)
			tree, state, bundlePath := genomeOfTurn(t, c, 0, kid, "the genome of turn 0", time.Now().Add(time.Hour))
			var refuse atomic.Bool
			refuse.Store(tc.refuse)
			c.Hand.Sentinel = func(turn uint64, outbox string, parent *bundle.Identity) (HandSentinel, error) {
				if refuse.Load() {
					return nil, errors.New("open /var/lib/vault-genome/outbox: no space left on device")
				}
				return made.make(turn, outbox, parent)
			}
			s, err := New(c)
			must(t, err)
			defer s.Close()
			outbox := c.ChainDir(2, 1)
			err = s.tend()
			if tc.refuse != (err != nil) {
				t.Fatalf("the hand of turn 1: %v", err)
			}
			if !tc.refuse {
				sn := made.all()[0]
				<-sn.ran
				must(t, s.closeNotGoneOn())
				if got, _ := askedFor(t, s, kid); got != http.StatusOK {
					t.Fatalf("while the hand runs the server answers %d of its restore", got)
				}
				must(t, os.MkdirAll(outbox, 0o700))
				_, err := sentinel.Arm(sentinel.Config{Outbox: outbox, Key: c.SentinelKey})
				must(t, err)
				if tc.report {
					signed, err := sentinel.SignCompromise(sentinel.Compromise{Sentinel: sentinel.KeyID(c.SentinelKey.Public()), DetectedAt: time.Now().UTC(),
						Tripped: []sentinel.Trip{{Wire: "path", Target: "/etc/x", Got: "missing"}}}, c.SentinelKey)
					must(t, err)
					raw, err := json.Marshal(signed)
					must(t, err)
					must(t, os.WriteFile(filepath.Join(outbox, sentinel.CompromiseFile), raw, 0o600))
				}
				sn.fails = tc.fails
				close(sn.end)
				eventually(t, "the hand ends with its sentinel", func() bool { return !s.lastTry().running() })
			}
			if role, _, _ := s.Role(); role != sentinel.RoleHalted {
				t.Fatalf("its turn's hand did not go on, and the server says %q", role)
			}
			if got, _ := askedFor(t, s, kid); got != http.StatusOK {
				t.Fatalf("before the server looked at it, it answers %d of its restore", got)
			}

			must(t, s.closeNotGoneOn())
			if got := saidFailed(t, s, kid); got != tc.says {
				t.Fatalf("the server says of its restore %q; want %q", got, tc.says)
			}
			for _, gone := range []string{tree, c.Hand.ModelDir, filepath.Join(filepath.Dir(tree), kid+".receipt.json")} {
				if _, err := os.Stat(gone); !errors.Is(err, os.ErrNotExist) {
					t.Fatalf("a restore that came to nothing left %s: %v", gone, err)
				}
			}
			if _, _, err := sentinel.ReadCompromise(outbox, c.SentinelKey.Public()); tc.report != (err == nil) || (!tc.report && !errors.Is(err, sentinel.ErrAbsent)) {
				t.Fatalf("the report of a compromise in the turn's outbox: %v", err)
			}
			if role, _, _ := s.Role(); role != tc.role {
				t.Fatalf("its restore closed, the server says %q; want %q", role, tc.role)
			}
			var closed receipt.Closed
			raw, err := os.ReadFile(filepath.Join(filepath.Dir(tree), kid+".closed.json"))
			must(t, err)
			must(t, json.Unmarshal(raw, &closed))
			if closed.Reason != tc.says || !closed.ClosedAt.Before(closed.EndsAt) {
				t.Fatalf("the record of what was closed: %+v", closed)
			}

			// Nothing is tried again on what is closed; and the move that comes
			// here again is run.
			before := len(made.all())
			refuse.Store(false)
			must(t, s.tend())
			must(t, s.closeNotGoneOn())
			if n := len(made.all()); n != before {
				t.Fatalf("%d sentinels made on a restore that is closed", n-before)
			}
			restoredHere(t, c, 0, kid, state, bundlePath)
			must(t, s.tend())
			if sns := made.all(); len(sns) != before+1 || sns[before].turn != 1 {
				t.Fatalf("the sentinels made once the genome was restored again: %+v", sns)
			}
			<-made.all()[before].ran
			must(t, s.closeNotGoneOn())
			if _, ok, err := restorer.LatestRingRestore(c.PolicySerial, filepath.Dir(tree)); err != nil || !ok {
				t.Fatalf("the restore done anew: %v, %v", ok, err)
			}
		})
	}
}

// Of two restores of one turn the hand goes on from the later. Where it can
// take the turn nowhere, that restore comes to nothing, and the other stands
// until the end of its own decision.
func TestHand_TheOtherRestoreOfItsTurnStands(t *testing.T) {
	const older, later = "genome-0123456789ab-g0-0123456789ab", "genome-0123456789ab-g1-0123456789ab"
	c, _, _ := withHand(t, &shown{primary: 1}, 1)
	_, state, bundlePath := genomeOfTurn(t, c, 0, older, "the genome of turn 0", time.Now().Add(time.Hour))
	restoredHere(t, c, 0, later, state, bundlePath)
	c.Hand.Sentinel = func(uint64, string, *bundle.Identity) (HandSentinel, error) {
		return nil, errors.New("open /var/lib/vault-genome/outbox: no space left on device")
	}
	s, err := New(c)
	must(t, err)
	defer s.Close()
	if err := s.tend(); err == nil {
		t.Fatal("the hand of turn 1 was made")
	}
	must(t, s.closeNotGoneOn())
	if said := saidFailed(t, s, later); !strings.Contains(said, "the hand of turn 1 did not go on from the restore") {
		t.Fatalf("the server says %q of the restore its hand was to go on from", said)
	}
	if got, rc := askedFor(t, s, older); got != http.StatusOK || rc.KeyID != older {
		t.Fatalf("the server answers %d of the other restore of the turn", got)
	}
}

// A hand that ended with an error once its sentinel had sealed closes
// nothing: the move was done by that generation, and what was restored is
// the turn's genome, whatever became of the hand after. The server is
// halted, and answers for its restore as before.
func TestHand_OnceItSealedItsEndClosesNothing(t *testing.T) {
	const kid = "genome-0123456789ab-g0-0123456789ab"
	c, made, _ := withHand(t, &shown{primary: 1}, 1)
	tree, _, _ := genomeOfTurn(t, c, 0, kid, "the genome of turn 0", time.Now().Add(time.Hour))
	s, err := New(c)
	must(t, err)
	defer s.Close()
	must(t, s.tend())
	sn := made.all()[0]
	<-sn.ran
	sealIn(t, tree, c.ChainDir(2, 1), c.SentinelKey)
	sn.fails = errors.New("open /var/lib/vault-genome/outbox: no space left on device")
	close(sn.end)
	eventually(t, "the hand ends with its sentinel", func() bool { return !s.lastTry().running() })
	must(t, s.closeNotGoneOn())
	if got, _ := askedFor(t, s, kid); got != http.StatusOK {
		t.Fatalf("the hand sealed and ended: the server answers %d of its restore, and says %q", got, saidFailed(t, s, kid))
	}
	for _, kept := range []string{tree, c.Hand.ModelDir, c.ChainDir(2, 1)} {
		if _, err := os.Stat(kept); err != nil {
			t.Fatalf("a hand that sealed in its turn and ended left nothing of it: %v", err)
		}
	}
	if role, _, _ := s.Role(); role != sentinel.RoleHalted {
		t.Fatalf("its hand ended, and the server says %q", role)
	}
}

// A hand whose sentinel stood down because the ring moved on closes
// nothing before the end of the decision: that the move of its turn went to
// another server is no failure of this one's restore. Nor does one that
// cannot be made in a later turn close the restore of an earlier one.
func TestHand_ARingThatMovedOnHasNoRestoreFail(t *testing.T) {
	const kid = "genome-0123456789ab-g0-0123456789ab"
	view := &shown{primary: 1}
	c, made, _ := withHand(t, view, 1)
	tree, _, _ := genomeOfTurn(t, c, 0, kid, "the genome of turn 0", time.Now().Add(time.Hour))
	s, err := New(c)
	must(t, err)
	defer s.Close()
	must(t, s.tend())
	sn := made.all()[0]
	<-sn.ran
	view.set(1, 3)
	must(t, s.tend())
	eventually(t, "the sentinel stands down", func() bool { return !s.lastTry().running() })
	must(t, s.closeNotGoneOn())
	if _, err := os.Stat(tree); err != nil {
		t.Fatalf("the restore of a move the ring made to another server: %v", err)
	}
	if got := saidFailed(t, s, kid); got != "" {
		t.Fatalf("the server says that its restore failed: %s", got)
	}

	// The move of turn 2 comes here, and its hand cannot be made: that
	// restore comes to nothing, and the one of turn 0 is as it was.
	const later = "genome-0123456789ab-g1-0123456789ab"
	c.Hand.Sentinel = func(uint64, string, *bundle.Identity) (HandSentinel, error) { return nil, errors.New("no space left") }
	next, _, _ := genomeOfTurn(t, c, 2, later, "the genome of turn 2", time.Now().Add(time.Hour))
	view.set(2, 1)
	if err := s.tend(); err == nil || !strings.Contains(err.Error(), "the sentinel of turn 3") {
		t.Fatalf("the hand of turn 3: %v", err)
	}
	must(t, s.closeNotGoneOn())
	if _, err := os.Stat(next); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the restore of turn 2, whose hand could not be made: %v", err)
	}
	if _, err := os.Stat(tree); err != nil {
		t.Fatalf("the restore of turn 0 went with that of turn 2: %v", err)
	}
}
