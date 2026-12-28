// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
)

// askedFor serves a copy of chains as a dealer gives it, and counts what it
// is asked for by name; hang, when set, has it answer no question for a
// file of a chain until the test ends.
type askedFor struct {
	mu    sync.Mutex
	asked map[string]int
	hang  bool
	done  chan struct{}
}

func (c *askedFor) serve(t *testing.T, copies *ChainCopy) *httptest.Server {
	t.Helper()
	c.asked, c.done = map[string]int{}, make(chan struct{})
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+ChainsPath, copies.ServeChains)
	mux.HandleFunc("GET "+ChainPath, func(w http.ResponseWriter, r *http.Request) {
		c.mu.Lock()
		c.asked[r.URL.Query().Get("name")]++
		hang := c.hang
		c.mu.Unlock()
		if hang {
			select {
			case <-c.done:
			case <-r.Context().Done():
			}
			return
		}
		copies.ServeChain(w, r)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(func() { close(c.done); srv.Close() })
	return srv
}

func (c *askedFor) times(name string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.asked[name]
}

func (c *askedFor) total() int {
	c.mu.Lock()
	defer c.mu.Unlock()
	n := 0
	for _, k := range c.asked {
		n += k
	}
	return n
}

// What this machine cannot put into its own copy is its own fault: nothing is said
// of what was given, and each file is asked for again at the next taking.
func TestChainCopy_WhatItsOwnDiskDoesNotTakeIsAskedForAgain(t *testing.T) {
	skipAsRoot(t)
	q, _, copies, sid, gens := givenChain(t)
	var dealer askedFor
	from := []Custodian{{SigningKeyID: "custodian-1", Endpoint: dealer.serve(t, copies).URL}}
	taker, err := OpenChainCopy(filepath.Join(t.TempDir(), "chains"))
	must(t, err)
	outbox, err := taker.Outbox(sid)
	must(t, err)
	t.Cleanup(func() { _ = os.Chmod(outbox, 0o700) })
	policy := filepath.Join(outbox, policyName(q.pol.Serial))
	takings := 0
	takes := func(what string, took bool, problems ...string) {
		t.Helper()
		takings++
		got, later, err := taker.TakeFrom(t.Context(), HTTPCarrier{}, from, ChainsTake{Policy: Policy{Serial: q.pol.Serial + 1},
			Operator: q.operator.Public(), OperatorKID: "operator-1", Wait: 10 * time.Second,
			Say: func(_, said, why string) { t.Errorf("%s: %s: %s", what, said, why) }})
		if got != took || len(later) != 0 || (err == nil) != (len(problems) == 0) {
			t.Fatalf("%s: took a policy: %t, left for later: %v, error: %v", what, got, later, err)
		}
		lines := strings.Split(fmt.Sprint(err), "\n")
		for i, problem := range problems {
			if len(lines) != len(problems) || !strings.Contains(lines[i], problem) {
				t.Fatalf("%s: %v, want %q", what, err, problems)
			}
		}
		for _, name := range []string{policyName(q.pol.Serial), sentinel.RecordName(gens[0].Generation), sentinel.RecordName(gens[1].Generation), sentinel.HeartbeatFile} {
			if n := dealer.times(name); n != takings {
				t.Fatalf("%s: %s was asked for %d times in %d takings", what, name, n, takings)
			}
		}
	}

	must(t, os.Chmod(outbox, 0o500))
	takes("a directory that takes nothing", false, "permission denied")
	must(t, os.Chmod(outbox, 0o755))
	takes("a directory open to others", false, "is open to other users (mode 0755)")
	must(t, os.Chmod(outbox, 0o700))
	must(t, os.WriteFile(policy, []byte("no policy"), 0o600))
	takes("a policy kept that is none", false, fmt.Sprintf("the policy serial %d kept with the chain of %s", q.pol.Serial, sid))
	must(t, os.Remove(policy))
	must(t, taker.KeepPolicy(sid, q.pol))
	must(t, os.Chmod(outbox, 0o500))
	takes("the policy is there, and nothing more goes in", true, "permission denied", "permission denied", "permission denied")
	must(t, os.Chmod(outbox, 0o700))
	takes("all of it goes in", true)
	if files, err := taker.Files(sid); err != nil || len(files) != 4 {
		t.Fatalf("the copy holds %v (%v)", files, err)
	}
}

// Whose fault it is that a file given is not in the copy is told by the error alone.
func TestOfItsOwn(t *testing.T) {
	for name, tc := range map[string]struct {
		err error
		own bool
	}{
		"a file does not open":            {&fs.PathError{Op: "open", Path: "gen-000001.seal.json", Err: syscall.EACCES}, true},
		"one does not get its name":       {&os.LinkError{Op: "rename", Old: ".x.tmp", New: "x", Err: syscall.EIO}, true},
		"the copy is open to other users": {ownFault{errors.New("chmod 700 it")}, true},
		"what was given does not hold":    {errors.New("the signature does not verify"), false},
	} {
		if own := ofItsOwn(fmt.Errorf("failover: %w", tc.err)); own != tc.own {
			t.Errorf("%s: %t", name, own)
		}
	}
	if why := errors.New("chmod 700 it"); !errors.Is(ownFault{why}, why) {
		t.Error("a fault of this machine's does not say what it comes of")
	}
}

// The chains a machine takes from the dealers of a re-dealing it takes part
// in (ADR 0042, decision 11): every dealer is asked at once and waited for
// no longer than the time for an answer, all its questions together. Three
// dealers give the list of their chains and then answer no question for a
// file: each is asked for one, and nothing more once its time ran out; the
// fourth dealer's chain is taken meanwhile, whole, and the taking ends soon
// after the time for an answer — not three times it. A fifth is not there at all.
// As first built the
// dealers were asked one after another, with no deadline, on the goroutine
// that has the custodian's keeper pass: a dealer that answered no question
// held every pass up for good (finding A9-3).
func TestChainCopy_TakesFromEveryDealerAtOnceWithinTheTimeForAnAnswer(t *testing.T) {
	q, _, copies, sid, gens := givenChain(t)
	silent := make([]askedFor, 3)
	var giving askedFor
	var dealers []Custodian
	for i := range silent {
		silent[i].hang = true
		dealers = append(dealers, Custodian{SigningKeyID: fmt.Sprintf("custodian-%d", i+1), Endpoint: silent[i].serve(t, copies).URL})
	}
	b := Custodian{SigningKeyID: "custodian-4", Endpoint: giving.serve(t, copies).URL}
	gone := httptest.NewServer(nil)
	gone.Close()
	dealers = slices.Concat([]Custodian{b}, dealers, []Custodian{{SigningKeyID: "custodian-5", Endpoint: gone.URL}})
	taker, err := OpenChainCopy(filepath.Join(t.TempDir(), "chains"))
	must(t, err)
	how := ChainsTake{Policy: Policy{Serial: q.pol.Serial + 1}, Operator: q.operator.Public(), OperatorKID: "operator-1", Wait: 500 * time.Millisecond}
	type taken struct {
		took  bool
		later []error
		err   error
	}
	done := make(chan taken, 1)
	start := time.Now()
	go func() {
		took, later, err := taker.TakeFrom(context.Background(), HTTPCarrier{}, dealers, how)
		done <- taken{took, later, err}
	}()
	var got taken
	select {
	case got = <-done:
	case <-time.After(10 * time.Second):
		t.Fatalf("the taking did not end in ten seconds; the time for an answer is %s", how.Wait)
	}
	if spent := time.Since(start); spent > 1200*time.Millisecond {
		t.Fatalf("the taking took %s: the time for an answer is %s, for every dealer at once", spent, how.Wait)
	}
	must(t, got.err)
	later := fmt.Sprint(errors.Join(got.later...))
	if !got.took || !errors.Is(errors.Join(got.later...), context.DeadlineExceeded) || strings.Count(later, "gave no more of the chain") != len(silent) || strings.Count(later, "connection refused") != 1 {
		t.Fatalf("took %v, later %s: the chain of the dealer that gives, the silent ones' time out, and that one is not there, said once each", got.took, later)
	}
	want := []string{policyName(q.pol.Serial), sentinel.RecordName(gens[0].Generation), sentinel.RecordName(gens[1].Generation), sentinel.HeartbeatFile}
	if files, err := taker.Files(sid); err != nil || !slices.Equal(files, want) {
		t.Fatalf("the copy holds %v (%v), want %v", files, err, want)
	}
	for i := range silent {
		if n := silent[i].total(); n != 1 {
			t.Fatalf("silent dealer %d was asked for %d files", i+1, n)
		}
	}
	// What is held is not asked for again: the next taking asks the dealer
	// that gives for its policy and its heartbeat alone.
	before := giving.total()
	if _, later, err := taker.TakeFrom(context.Background(), HTTPCarrier{}, []Custodian{b}, how); err != nil || len(later) != 0 {
		t.Fatalf("the next taking: %v, left for later: %v", err, later)
	}
	for _, g := range gens {
		if n := giving.times(sentinel.RecordName(g.Generation)); n != 1 {
			t.Fatalf("record %d was asked for %d times", g.Generation, n)
		}
	}
	if n := giving.total() - before; n != 2 || giving.times(sentinel.HeartbeatFile) != 2 || giving.times(policyName(q.pol.Serial)) != 2 {
		t.Fatalf("the next taking asked for %d files", n)
	}
}
