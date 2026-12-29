// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

func (r *ring) viewConfig(server uint32) RingViewConfig {
	return RingViewConfig{Policy: r.pol, Server: server, Ask: r.serverAsks(server), Every: time.Second, Clock: r.clock, Log: slog.New(slog.DiscardHandler)}
}

// ViewReport is what one pass found: what each server asked said it is,
// in which turn, and why a statement was not taken.
type ViewReport struct {
	Said    map[uint32]sentinel.ServerRole
	Turns   map[uint32]uint64
	Refused map[uint32]string
	// Now is the view after the pass, and Moved whether the pass moved it.
	Now   Shown
	Moved bool
}

// Pass looks once: at this server's own sentinel, and at what every other
// server of the fleet says of itself, each asked beside the others.
func (v *RingView) Pass(ctx context.Context) ViewReport {
	rep := ViewReport{Said: map[uint32]sentinel.ServerRole{}, Turns: map[uint32]uint64{}, Refused: map[uint32]string{}}
	before := v.Primary()
	v.lookAtOwn()
	var (
		mu     sync.Mutex
		asking sync.WaitGroup
	)
	for _, server := range v.others() {
		asking.Go(func() {
			st, err := v.lookAt(ctx, server)
			mu.Lock()
			defer mu.Unlock()
			if err != nil {
				rep.Refused[server] = err.Error()
				return
			}
			rep.Said[server] = st.Role
			if st.Turn != nil {
				rep.Turns[server] = *st.Turn
			}
		})
	}
	asking.Wait()
	rep.Now = v.Primary()
	rep.Moved = rep.Now.Turn != before.Turn || rep.Now.Primary != before.Primary
	return rep
}

// A fleet server views its ring under its policy, as itself: a policy that
// names no fleet, a server the fleet has not, one that asks as another or
// under another policy, and one with no clock, log or pace are refused.
func TestRingView_IsMadeAsItsServer(t *testing.T) {
	r := newRing(t)
	q := newQuorum(t)
	for name, tc := range map[string]struct {
		edit func(*RingViewConfig)
		want string
	}{
		"a policy with no fleet":     {func(c *RingViewConfig) { c.Policy = q.pol }, "names no fleet: a server of no fleet has no ring to view"},
		"no clock":                   {func(c *RingViewConfig) { c.Clock = nil }, "needs a clock, a log and a time between looks"},
		"no log":                     {func(c *RingViewConfig) { c.Log = nil }, "needs a clock, a log and a time between looks"},
		"no pace":                    {func(c *RingViewConfig) { c.Every = 0 }, "needs a clock, a log and a time between looks"},
		"asking as another":          {func(c *RingViewConfig) { c.Ask = r.serverAsks(3) }, "fleet server 2 views its ring asking as itself, not as fleet server 3"},
		"asking under another":       {func(c *RingViewConfig) { c.Ask.Policy = q.pol }, "fleet server 2 asks under another policy than the one it views its ring under"},
		"a server the fleet has not": {func(c *RingViewConfig) { c.Server, c.Ask.Asker = 9, sentinel.Asker{Server: 9} }, "names no fleet server of index 9"},
	} {
		c := r.viewConfig(2)
		tc.edit(&c)
		if _, err := NewRingView(c); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The ring starts where the policy says: on fleet server 2 of a policy
	// that names it so.
	fleet := *r.pol.Fleet
	fleet.Primary = 2
	p := r.pol
	p.Fleet = &fleet
	c := r.viewConfig(3)
	c.Policy, c.Ask.Policy = p, p
	v, err := NewRingView(c)
	must(t, err)
	if at := v.Primary(); at.Turn != 0 || at.Primary != 2 || at.By != "the policy" {
		t.Fatalf("the view of a ring that starts on fleet server 2: %+v", at)
	}
}

// saying is a fleet server's endpoint as the test has it answer: a
// statement of its own — under its sentinel's key and its chip's report,
// to the question it is asked — with what edit puts in it; another
// endpoint answers nothing.
type saying struct {
	r      *ring
	server uint32
	edit   func(*sentinel.Statement)
}

func (s saying) FetchStatement(_ context.Context, endpoint string, query []byte, _ int64) ([]byte, error) {
	at, _ := s.r.pol.FleetServer(s.server)
	if endpoint != at.Endpoint {
		return nil, errors.New("nothing answers there")
	}
	var q sentinel.StatementQuery
	if err := json.Unmarshal(query, &q); err != nil {
		return nil, err
	}
	srv := s.r.servers[s.server-1]
	st := sentinel.Statement{PolicySerial: s.r.pol.Serial, PolicySHA256: hex.EncodeToString(s.r.pol.Digest()), Server: s.server, Sentinel: srv.id(),
		Asker: q.Asker, Nonce: q.Nonce, At: s.r.clock.Now().UTC(), Role: sentinel.RoleStandingBy}
	s.edit(&st)
	st, err := sentinel.AttestStatement(st, srv.chip, tee.ProviderSimulated)
	if err != nil {
		return nil, err
	}
	if st, err = sentinel.SignStatement(st, srv.key); err != nil {
		return nil, err
	}
	return sentinel.EncodeStatement(st)
}

// A view moves on a primary's statement only: a server standing by whose
// records keep a later turn shows nothing — it carries no words. What each
// server said is in the pass's report, and so is one that answered
// nothing. And a pass that moves the view in one turn, to the server of a
// lower index, says that it moved it.
func TestRingView_TakesOnlyAPrimary(t *testing.T) {
	r := newRing(t)
	ctx := context.Background()
	c := r.viewConfig(3)
	c.Ask.Via = saying{r: r, server: 2, edit: func(s *sentinel.Statement) {
		four := uint64(4)
		s.Turn = &four
	}}
	v, err := NewRingView(c)
	must(t, err)
	rep := v.Pass(ctx)
	if rep.Said[2] != sentinel.RoleStandingBy || rep.Turns[2] != 4 || rep.Moved || v.Primary().Turn != 0 || v.Primary().Primary != 1 {
		t.Fatalf("a server standing by, its records at turn 4: said %v, turns %v; the view %+v", rep.Said, rep.Turns, v.Primary())
	}
	if _, asked := rep.Refused[1]; !asked {
		t.Fatalf("fleet server 1, which answers nothing here, is not among those not taken: %v", rep.Refused)
	}

	// A ring that starts on fleet server 2, viewed by fleet server 1 whose
	// own sentinel is the primary of turn 0.
	fleet := *r.pol.Fleet
	fleet.Primary = 2
	p := r.pol
	p.Fleet = &fleet
	c = r.viewConfig(1)
	c.Policy, c.Ask.Policy = p, p
	c.Own = func() (uint64, bool) { return 0, true }
	v, err = NewRingView(c)
	must(t, err)
	if rep := v.Pass(ctx); !rep.Moved || v.Primary().Turn != 0 || v.Primary().Primary != 1 {
		t.Fatalf("a pass that moves the view in turn 0 to fleet server 1: %+v, %+v", rep, v.Primary())
	}
}

// Run looks every Every until its context ends.
func TestRingView_RunsUntilItsContextEnds(t *testing.T) {
	r := newRing(t)
	c := r.viewConfig(1)
	c.Every = 10 * time.Millisecond
	looked := 0
	c.Own = func() (uint64, bool) {
		looked++
		return uint64(looked), true
	}
	v, err := NewRingView(c)
	must(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan struct{})
	go func() { v.Run(ctx); close(ended) }()
	for deadline := time.Now().Add(5 * time.Second); v.Primary().Turn < 3; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("after five seconds the view is %+v", v.Primary())
		}
	}
	cancel()
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not end with its context")
	}
}

// A server that is gone is waited for by its own looks alone: while the
// question to it is still out, the view looks again and again at the others
// and at its own sentinel. A pass asks each beside the others too.
func TestRingView_AServerThatIsGoneHoldsUpNoOther(t *testing.T) {
	r := newRing(t)
	c := r.viewConfig(3)
	c.Every = 10 * time.Millisecond
	asked := &questions{via: c.Ask.Via, sent: map[string]int{}}
	asked.holds(r.pol.Fleet.Servers[0].Endpoint)
	c.Ask.Via = asked
	var looked atomic.Int32
	c.Own = func() (uint64, bool) { looked.Add(1); return 0, false }
	v, err := NewRingView(c)
	must(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	ended := make(chan struct{})
	go func() { defer close(ended); v.Run(ctx) }()
	for deadline := time.Now().Add(5 * time.Second); asked.to(r, 2) < 3 || looked.Load() < 3; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("while fleet server 1 does not answer: fleet server 2 asked %d times, its own sentinel %d times", asked.to(r, 2), looked.Load())
		}
	}
	if n := asked.to(r, 1); n != 1 {
		t.Fatalf("fleet server 1, whose answer is waited for, was asked %d times", n)
	}
	cancel()
	<-ended

	before := asked.to(r, 2)
	ctx, cancel = context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	if rep := v.Pass(ctx); asked.to(r, 2) != before+1 || !strings.Contains(rep.Refused[1], "deadline") {
		t.Fatalf("a pass, while fleet server 1 does not answer: fleet server 2 asked %d times; not taken: %v", asked.to(r, 2)-before, rep.Refused)
	}
}

// A server that gives no statement is in the log of a daemon as it is run —
// once, however many looks it stands for, and with the reason to its end —,
// and that it gives one again.
func TestRingView_SaysWhichServerGivesNoStatement(t *testing.T) {
	r := newRing(t)
	c := r.viewConfig(3)
	c.Every = time.Millisecond
	way := &refusing{via: saying{r: r, server: 1, edit: func(*sentinel.Statement) {}}}
	way.with(errors.New("connect: no route to host"))
	asked := &questions{via: way, sent: map[string]int{}}
	c.Ask.Via = asked
	var log lockedBuffer
	c.Log = slog.New(slog.NewTextHandler(&log, nil))
	v, err := NewRingView(c)
	must(t, err)
	ctx, cancel := context.WithCancel(t.Context())
	ended := make(chan struct{})
	go func() { defer close(ended); v.Run(ctx) }()
	// says waits for a line, and for looks enough after it to see that it is
	// not said again.
	says := func(line string) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); !strings.Contains(log.String(), line); time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatalf("the log does not say %q:\n%s", line, log.String())
			}
		}
		looks := asked.to(r, 1) + 5
		for deadline := time.Now().Add(10 * time.Second); asked.to(r, 1) < looks; time.Sleep(time.Millisecond) {
			if time.Now().After(deadline) {
				t.Fatal("fleet server 1 is asked no more")
			}
		}
		if n := strings.Count(log.String(), line); n != 1 {
			t.Fatalf("the log says %q %d times:\n%s", line, n, log.String())
		}
	}
	says(`level=WARN msg="a fleet server gave this server no statement it takes" server=1 reason="failover: fleet server 1 gave no statement: connect: no route to host"`)
	way.with(nil)
	says(`level=INFO msg="a fleet server gives this server its statement again" server=1`)
	cancel()
	<-ended
	// Server 2 has answered nothing all along, for one reason and then for
	// another: each is said once. That the daemon ends is no trouble of a
	// server's.
	if log := log.String(); strings.Count(log, "server=2") != 2 || strings.Contains(log, "canceled") {
		t.Errorf("the log of server 2, which answers nothing, and of the end:\n%s", log)
	}
}

// refusing is a way to the fleet's servers that fails with an error while it
// has one.
type refusing struct {
	via StatementAsker
	mu  sync.Mutex
	err error
}

func (w *refusing) with(err error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.err = err
}

func (w *refusing) FetchStatement(ctx context.Context, endpoint string, query []byte, limit int64) ([]byte, error) {
	w.mu.Lock()
	err := w.err
	w.mu.Unlock()
	if err != nil {
		return nil, err
	}
	return w.via.FetchStatement(ctx, endpoint, query, limit)
}

// A view goes to a later turn, and in one turn to the server of the lower
// index (ADR 0044, decision 5); it never goes back. Its own sentinel shows
// it too, when no other server answers.
func TestRingView_GoesOnlyForward(t *testing.T) {
	r := newRing(t)
	v, err := NewRingView(r.viewConfig(3))
	must(t, err)
	for _, step := range []struct {
		turn            uint64
		server          uint32
		wantT           uint64
		wantS           uint32
		why             string
		wantBy, wasSeen string
	}{
		{2, 2, 2, 2, "a later turn", "seen 1", "seen 1"},
		{1, 1, 2, 2, "an earlier turn", "seen 2", "seen 1"},
		{2, 3, 2, 2, "the same turn, a higher index", "seen 3", "seen 1"},
		{2, 1, 2, 1, "the same turn, a lower index", "seen 4", "seen 4"},
		{2, 1, 2, 1, "the same turn and server again", "seen 5", "seen 4"},
	} {
		v.see(step.turn, step.server, step.wantBy)
		if at := v.Primary(); at.Turn != step.wantT || at.Primary != step.wantS || at.By != step.wasSeen {
			t.Fatalf("%s: the view is %+v", step.why, at)
		}
	}
	// Its own sentinel, the primary of turn 5, with no other server there
	// to ask.
	own := r.viewConfig(3)
	own.Own = func() (uint64, bool) { return 5, true }
	v, err = NewRingView(own)
	must(t, err)
	rep := v.Pass(context.Background())
	if at := v.Primary(); at.Turn != 5 || at.Primary != 3 || at.By != "this server's sentinel" || !rep.Moved || len(rep.Refused) != 2 {
		t.Fatalf("a view on its own sentinel: %+v, %+v", at, rep)
	}
	// Not the primary: it shows nothing.
	own.Own = func() (uint64, bool) { return 5, false }
	v, err = NewRingView(own)
	must(t, err)
	if rep := v.Pass(context.Background()); rep.Moved || v.Primary().Turn != 0 {
		t.Fatalf("a view on a sentinel that is not the primary: %+v", v.Primary())
	}
}
