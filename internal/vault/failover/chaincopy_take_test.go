// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"slices"
	"strings"
	"sync"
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

// The chains a machine takes from the dealers of a re-dealing it takes part
// in (ADR 0042, decision 11): every dealer is asked at once and waited for
// no longer than the time for an answer, all its questions together. Three
// dealers give the list of their chains and then answer no question for a
// file: each is asked for one, and nothing more once its time ran out; the
// fourth dealer's chain is taken meanwhile, whole, and the taking ends soon
// after the time for an answer — not three times it. As first built the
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
	dealers = append(dealers, b)
	taker, err := OpenChainCopy(filepath.Join(t.TempDir(), "chains"))
	must(t, err)
	how := ChainsTake{Policy: Policy{Serial: q.pol.Serial + 1}, Operator: q.operator.Public(), OperatorKID: "operator-1", Wait: 500 * time.Millisecond}
	type taken struct {
		took bool
		err  error
	}
	done := make(chan taken, 1)
	start := time.Now()
	go func() {
		took, err := taker.TakeFrom(context.Background(), HTTPCarrier{}, dealers, how)
		done <- taken{took, err}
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
	took, err := got.took, got.err
	if !took || err == nil || !errors.Is(err, context.DeadlineExceeded) || strings.Count(err.Error(), "gave no more of the chain") != len(silent) {
		t.Fatalf("took %v, err %v: the chain of the dealer that gives, and the silent ones' time out, said once each", took, err)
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
	if _, err := taker.TakeFrom(context.Background(), HTTPCarrier{}, []Custodian{b}, how); err != nil {
		t.Fatalf("the next taking: %v", err)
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
