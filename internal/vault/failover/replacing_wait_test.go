// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/replace"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// stalls is a carrier by which the machines at the endpoints named answer
// slowly, or not at all: each thing asked of one of them waits slow before
// it goes, and with slow none it goes never, for as long as the asker lets
// it — or until gone closes, when the test is over.
type stalls struct {
	hands
	at   map[string]bool
	slow time.Duration
	gone chan struct{}
	// waits, when set, is told of everything asked.
	waits *waits
}

// waits are what the machines were asked through a carrier, by endpoint.
type waits struct {
	mu sync.Mutex
	of map[string]*waited
}

// waited is when a machine was first asked, and by when each thing asked
// of it was to come: the end of the context it was asked under, zero for
// one with none.
type waited struct {
	first time.Time
	ends  []time.Time
}

func (w *waits) asked(ctx context.Context, endpoint string) {
	if w == nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.of == nil {
		w.of = map[string]*waited{}
	}
	if w.of[endpoint] == nil {
		w.of[endpoint] = &waited{first: time.Now()}
	}
	end, _ := ctx.Deadline()
	w.of[endpoint].ends = append(w.of[endpoint].ends, end)
}

// within holds what was asked to a time for an answer: all that was asked
// of a machine was to come by one end, no later than that time after the
// machine was first asked, and each machine was asked before the wait for
// any other was over: at once, and not one after another. It goes by the
// ends the asker set, and not by how long it took: that has the asker's
// own work in it, a second and more on a machine that had other work.
func (w *waits) within(t *testing.T, wait time.Duration, machines ...*replacer) {
	t.Helper()
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.of) != len(machines) {
		t.Fatalf("%d machines were asked, not %d", len(w.of), len(machines))
	}
	for _, m := range machines {
		a := w.of[m.named.Endpoint]
		if a == nil {
			t.Fatalf("%s was asked nothing", m.c.kid)
		}
		for i, end := range a.ends {
			if end.IsZero() || !end.Equal(a.ends[0]) || end.After(a.first.Add(wait)) {
				t.Fatalf("what was asked of %s in place %d was to come by %s, the first thing by %s, first asked at %s; the time for an answer is %s",
					m.c.kid, i, end.Format(time.RFC3339Nano), a.ends[0].Format(time.RFC3339Nano), a.first.Format(time.RFC3339Nano), wait)
			}
		}
		for other, b := range w.of {
			if !a.first.Before(b.ends[0]) {
				t.Fatalf("%s was asked at %s, once the wait for the machine at %s was over (%s)", m.c.kid, a.first.Format(time.RFC3339Nano), other, b.ends[0].Format(time.RFC3339Nano))
			}
		}
	}
}

func (s stalls) hold(ctx context.Context, to Custodian) error {
	s.waits.asked(ctx, to.Endpoint)
	if !s.at[to.Endpoint] {
		return nil
	}
	var slow <-chan time.Time
	if s.slow > 0 {
		slow = time.After(s.slow)
	}
	select {
	case <-slow:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-s.gone:
		return errors.New("the test is over")
	}
}

func (s stalls) Ask(ctx context.Context, to Custodian, question []byte) ([]byte, error) {
	if err := s.hold(ctx, to); err != nil {
		return nil, err
	}
	return s.hands.Ask(ctx, to, question)
}

func (s stalls) Contents(ctx context.Context, to Custodian, redealing string, n int) ([]byte, error) {
	if err := s.hold(ctx, to); err != nil {
		return nil, err
	}
	return s.hands.Contents(ctx, to, redealing, n)
}

func (s stalls) Statement(ctx context.Context, to Custodian, redealing, digest string, n int) ([]byte, error) {
	if err := s.hold(ctx, to); err != nil {
		return nil, err
	}
	return s.hands.Statement(ctx, to, redealing, digest, n)
}

func (s stalls) Lineage(ctx context.Context, to Custodian) ([]byte, error) {
	if err := s.hold(ctx, to); err != nil {
		return nil, err
	}
	return s.hands.Lineage(ctx, to)
}

// A round waits for a member no longer than the policy's time for an
// answer (Custody.AnswerWait), for all it asks of that member together,
// and asks its members at once. Two members that do not answer cost a
// round that time once; one that does not answer keeps nothing of the
// other from coming in the round; one that answers each thing slowly costs
// it no more. What did not come is said, and comes again with the next
// round. And a machine asked into a set it was not shown waits for the
// lineage of that set no longer either.
func TestReplacing_ARoundWaitsForAMemberNoLongerThanThePolicysTimeForAnAnswer(t *testing.T) {
	x := newReplacingRig(t, 2)
	x.resign(func(p *Policy) { p.Custody.LostSeconds = 12 })
	wait := x.pol.Custody.AnswerWait()
	if wait != 2*time.Second {
		t.Fatalf("the time for an answer of a policy whose custodian goes 12 s before it is held lost is %s", wait)
	}
	one, two, three := x.wire(x.custodians[0], 0, nil), x.wire(x.custodians[1], 0, nil), x.wire(x.custodians[2], 0, nil)
	ks := []*Keeper{one.keeper, two.keeper, three.keeper}
	tend(t, ks...)
	results := x.sentinel(context.Background())
	gen0 := x.next(ks, 1, "weights v1")
	tend(t, ks...)
	delete(x.carrier, three.named.Endpoint)
	r, err := x.pol.Replacement(x.pol.Set(), 3, 1)
	must(t, err)
	in := x.wire(x.reserve[0], 3, nil)
	gone := make(chan struct{})
	t.Cleanup(func() { close(gone) })

	// round is one round of a machine by a carrier that stalls the machines
	// named, and how long it took; what it asked of the two others is held
	// to the time for an answer (within). A round that does not end in ten
	// times that time fails the test, and is let go when it is over.
	round := func(m *replacer, others []*replacer, s stalls) (replace.Turned, time.Duration) {
		t.Helper()
		tend(t, m.keeper)
		held, err := m.keeper.Held()
		must(t, err)
		s.hands, s.gone, s.waits = x.carrier, gone, &waits{}
		var (
			turned replace.Turned
			rerr   error
		)
		done := make(chan struct{})
		began := time.Now()
		go func() {
			defer close(done)
			turned, rerr = m.rs.Round(context.Background(), r, s, held, nil)
		}()
		select {
		case <-done:
		case <-time.After(10 * wait):
			t.Fatalf("the round of %s did not end in ten times the policy's time for an answer", m.c.kid)
		}
		took := time.Since(began)
		must(t, rerr)
		s.waits.within(t, wait, others...)
		return turned, took
	}
	// What a round left for the next, said of one machine.
	of := func(turned replace.Turned, id string) string {
		var said []string
		for _, e := range turned.Later {
			if strings.Contains(e.Error(), id) {
				said = append(said, e.Error())
			}
		}
		return strings.Join(said, "; ")
	}
	at := func(ms ...*replacer) map[string]bool {
		out := map[string]bool{}
		for _, m := range ms {
			out[m.named.Endpoint] = true
		}
		return out
	}

	// Custodian two and the machine of the reserve do not answer: custodian
	// one's round waits for both at once, the time for an answer once.
	others := []*replacer{two, in}
	turned, took := round(one, others, stalls{at: at(two, in)})
	if took < wait*9/10 {
		t.Fatalf("a round with two members that do not answer took %s; the time for an answer is %s", took, wait)
	}
	for _, m := range []*replacer{two, in} {
		if said := of(turned, string(m.c.kid)); !strings.Contains(said, context.DeadlineExceeded.Error()) {
			t.Fatalf("of %s, which did not answer, the round says %q", m.c.kid, said)
		}
	}

	// The machine of the reserve does not answer; custodian two does, and
	// what it gives is taken in the same round: its offer, and its parcel
	// as far as there is one.
	turned, _ = round(one, others, stalls{at: at(in)})
	if said := of(turned, string(two.c.kid)); strings.Contains(said, context.DeadlineExceeded.Error()) || strings.Contains(said, "for a key") {
		t.Fatalf("of custodian two, which answers, the round says %q", said)
	}
	if said := of(turned, string(in.c.kid)); !strings.Contains(said, context.DeadlineExceeded.Error()) {
		t.Fatalf("of the machine of the reserve, which did not answer, the round says %q", said)
	}

	// The machine of the reserve answers each thing it is asked nine
	// tenths of the time for an answer late. It is asked for a key for each
	// envelope (finding A1-5), one after the other: the first, of the
	// opening, comes, and the rest waits no longer than the time for an
	// answer from the start — the key of the generation and the parcel are
	// said, and come with the rounds after.
	turned, _ = round(one, others, stalls{at: at(in), slow: wait * 9 / 10})
	if said := of(turned, string(in.c.kid)); strings.Count(said, "for a key: "+context.DeadlineExceeded.Error()) != 1 || !strings.Contains(said, "for its parcel: "+context.DeadlineExceeded.Error()) || strings.Contains(said, "the offer of") {
		t.Fatalf("of the machine of the reserve, which answered late, the round says %q", said)
	}
	// What came is not asked for again: the round after asks it for the key
	// of the generation alone, which comes; then the parcel is left.
	turned, _ = round(one, others, stalls{at: at(in), slow: wait * 9 / 10})
	if said := of(turned, string(in.c.kid)); strings.Contains(said, "for a key") || !strings.Contains(said, "for its parcel: "+context.DeadlineExceeded.Error()) {
		t.Fatalf("of the machine of the reserve, asked for the key it had not given, the round says %q", said)
	}

	// What did not come comes with the rounds that follow: the replacement
	// stands for all three.
	x.replaced(r, []*replacer{one, two, in}, gen0.KeyID)

	// Custodian one is lost, and the second machine of the reserve comes in.
	// Custodian two asks it for a key before it was shown its set; then the
	// lineage of that set, which custodian two would give, does not come:
	// it waits no longer than the time for an answer.
	delete(x.carrier, one.named.Endpoint)
	r2, err := x.pol.Replacement(r.To, 1, 2)
	must(t, err)
	in2 := x.wire(x.reserve[1], 1, nil)
	asker, err := two.rs.c.member(r2, nil)
	must(t, err)
	question, err := asker.Ask(1, "", bytes.Repeat([]byte{8}, statement.NumberSize))
	must(t, err)
	if _, err := in2.rs.Asked(question); !errors.Is(err, ErrNotShown) {
		t.Fatalf("the machine that comes in, asked before it was shown its set: %v", err)
	}
	learnt, lineage := make(chan error, 1), &waits{}
	go func() {
		later, err := in2.rs.Learn(context.Background(), stalls{hands: x.carrier, at: at(two), gone: gone, waits: lineage}, nil)
		if err != nil {
			later = nil
		}
		learnt <- later
	}()
	select {
	case err = <-learnt:
	case <-time.After(10 * wait):
		t.Fatal("the machine that comes in waited for the lineage of its set past ten times the policy's time for an answer")
	}
	if !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("asked of a machine that does not answer, the lineage came to %v", err)
	}
	lineage.within(t, wait, two)
	_ = results
}
