// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// theStop is the operator's list that stops everything.
func theStop(serial uint64) revocation.List {
	return revocation.List{Serial: serial, StopAll: true, Reason: "incident 12"}
}

// stoppedRig is a set whose custodian three is lost, with one machine in the
// reserve and a generation to deal anew: the replacement, and the machines
// that take part in it.
func stoppedRig(t *testing.T, clock shared_time.Clock) (x *replacingRig, r statement.Redealing, one, two, in *replacer, keyIDs []string) {
	t.Helper()
	x = newReplacingRig(t, 2)
	x.resign(func(p *Policy) { p.Custody.LostSeconds = 12 })
	if clock != nil {
		x.clock = clock
	}
	one, two = x.wire(x.custodians[0], 0, nil), x.wire(x.custodians[1], 0, nil)
	three := x.wire(x.custodians[2], 0, nil)
	ks := []*Keeper{one.keeper, two.keeper, three.keeper}
	tend(t, ks...)
	_ = x.sentinel(context.Background())
	keyIDs = []string{x.next(ks, 1, "weights v1").KeyID}
	tend(t, ks...)
	delete(x.carrier, three.named.Endpoint)
	r, err := x.pol.Replacement(x.pol.Set(), 3, 1)
	must(t, err)
	return x, r, one, two, x.wire(x.reserve[0], 3, nil), keyIDs
}

// While the operator's stop stands a machine takes no step of a re-dealing
// (ADR 0042, decision 10): it opens and deals nothing and asks nobody, it
// makes no offer to a custodian that asks and keeps nothing of what it was
// asked in, and it gives nothing it made before: not what its parcel holds
// and no statement of it, among them the dealing with the shares. A list
// that cannot be read is no leave to go on. What the stop found is there
// when it is lifted, and the replacement comes to stand.
func TestReplacing_NothingGoesOnUnderTheOperatorsStop(t *testing.T) {
	t.Parallel()
	x, r, one, two, in, keyIDs := stoppedRig(t, nil)
	unread := false
	list := one.rs.c.Stop
	one.rs.c.Stop = func() (revocation.List, error) {
		if unread {
			return revocation.List{}, errors.New("the list's signature does not verify")
		}
		return list()
	}

	// Before its first round.
	one.c.stop = theStop(5)
	to := &counted{hands: x.carrier}
	if _, err := one.rs.Round(context.Background(), r, to, keyIDs, nil); !errors.Is(err, ErrStopStands) || !strings.Contains(err.Error(), "incident 12") {
		t.Fatalf("a round under the operator's stop: %v", err)
	}
	if one.kept(t) != 0 || in.kept(t) != 0 || to.contents.Load() != 0 {
		t.Fatalf("under the stop custodian one keeps %d re-dealings, had the machine of the reserve keep %d and asked for %d parcels", one.kept(t), in.kept(t), to.contents.Load())
	}
	unread = true
	if _, err := one.rs.Round(context.Background(), r, to, keyIDs, nil); !errors.Is(err, ErrStopUnread) || !strings.Contains(err.Error(), ErrStopUnread.Error()+": the list's signature does not verify") {
		t.Fatalf("a round with a list that cannot be read: %v", err)
	}
	unread = false

	// The machine that is asked: the stop stands there, and it makes no
	// offer, and keeps nothing.
	one.c.stop, in.c.stop = revocation.List{Serial: 6}, theStop(5)
	member, err := one.rs.c.member(r, nil)
	must(t, err)
	question, err := member.Ask(3, "", bytes.Repeat([]byte{7}, statement.NumberSize))
	must(t, err)
	if _, err := in.rs.Asked(question); !errors.Is(err, ErrStopStands) || in.kept(t) != 0 || len(in.rs.Known()) != 0 {
		t.Fatalf("asked for a key under the stop, the machine of the reserve keeps %d re-dealings and knows of %d: %v", in.kept(t), len(in.rs.Known()), err)
	}
	in.c.stop = revocation.List{Serial: 6}

	// Custodian one opens the replacement and deals; then the stop comes.
	x.round(one, r)
	x.round(two, r)
	x.round(one, r)
	var dealing string
	for digest := range parcelDigests(t, one, r) {
		dealing = digest
	}
	if _, err := one.rs.Statement(r.ID(), dealing); err != nil {
		t.Fatalf("a statement of custodian one's parcel: %v", err)
	}
	withheld := func(what string, want error) {
		t.Helper()
		if _, err := one.rs.Contents(r.ID()); !errors.Is(err, want) {
			t.Fatalf("%s, what custodian one's parcel holds: %v", what, err)
		}
		if _, err := one.rs.Statement(r.ID(), dealing); !errors.Is(err, want) {
			t.Fatalf("%s, a statement of custodian one's parcel: %v", what, err)
		}
	}
	one.c.stop = theStop(7)
	withheld("under the stop", ErrStopStands)
	unread = true
	withheld("with a list that cannot be read", ErrStopUnread)
	unread = false

	one.c.stop = revocation.List{Serial: 8}
	x.replaceToTheEnd(r, keyIDs, one, two, in)
}

// parcelDigests are the digests of the statements this machine's parcel of
// a re-dealing holds.
func parcelDigests(t *testing.T, m *replacer, r statement.Redealing) map[string]bool {
	t.Helper()
	m.rs.mu.Lock()
	defer m.rs.mu.Unlock()
	out := map[string]bool{}
	for _, item := range m.rs.of[r.ID()].given.Contents().Items {
		out[item.Digest] = true
	}
	if len(out) == 0 {
		t.Fatalf("%s has nothing in its parcel", m.c.kid)
	}
	return out
}

// stopping is a carrier under which the operator's stop comes to a machine
// while it waits for the first answer of a round.
type stopping struct {
	hands
	once *sync.Once
	stop func()
}

func (s stopping) Ask(ctx context.Context, to Custodian, question []byte) ([]byte, error) {
	s.once.Do(s.stop)
	return s.hands.Ask(ctx, to, question)
}

func (s stopping) Contents(ctx context.Context, to Custodian, redealing string, n int) ([]byte, error) {
	s.once.Do(s.stop)
	return s.hands.Contents(ctx, to, redealing, n)
}

// A round waits for the others, and the stop may come while it does: it
// ends there. The keys that came are not used: this machine has opened and
// dealt nothing, and has no parcel to give.
func TestReplacing_AStopWhileARoundWaitsForTheOthers(t *testing.T) {
	t.Parallel()
	x, r, one, two, in, keyIDs := stoppedRig(t, nil)
	var mu sync.Mutex
	stands := false
	one.rs.c.Stop = func() (revocation.List, error) {
		mu.Lock()
		defer mu.Unlock()
		if stands {
			return theStop(5), nil
		}
		return revocation.List{Serial: 4}, nil
	}
	set := func(on bool) func() {
		return func() {
			mu.Lock()
			defer mu.Unlock()
			stands = on
		}
	}
	events := len(one.c.audit.events)
	_, err := one.rs.Round(context.Background(), r, stopping{x.carrier, new(sync.Once), set(true)}, keyIDs, nil)
	if !errors.Is(err, ErrStopStands) {
		t.Fatalf("a round that the stop came into: %v", err)
	}
	if opened, err := one.rs.Opened(r); err != nil || opened {
		t.Fatalf("custodian one opened the replacement under the stop (%v)", err)
	}
	if n := len(one.c.audit.events); n != events {
		t.Fatalf("custodian one put %d records on its log under the stop", n-events)
	}
	set(false)()
	if _, err := one.rs.Contents(r.ID()); !errors.Is(err, ErrNoParcel) {
		t.Fatalf("custodian one's parcel after a round that the stop ended: %v", err)
	}
	x.replaceToTheEnd(r, keyIDs, one, two, in)
}

// A machine of the reserve is held silent by the rounds it left without an
// answer, and not by the time in which nobody asked it: a stop that stood
// for an hour, or a failover this custodian carried out. The first round
// after such a time is a question again, and a machine that answers it is
// not gone past.
func TestReplacing_ATimeInWhichNobodyAskedIsNoSilence(t *testing.T) {
	t.Parallel()
	clock := shared_time.NewFakeClock(time.Now())
	x, r, one, _, in, keyIDs := stoppedRig(t, clock)
	next := func() (statement.Redealing, []Silence) {
		t.Helper()
		got, past, err := one.rs.Next(3, string(x.custodians[2].kid))
		must(t, err)
		return got, past
	}
	round := func() {
		t.Helper()
		_, err := one.rs.Round(context.Background(), r, x.carrier, keyIDs, nil)
		must(t, err)
	}
	stays := func(when string) {
		t.Helper()
		if got, past := next(); got.ID() != r.ID() || len(past) != 0 {
			t.Fatalf("%s: custodian one goes past the machine of the reserve: the next is of rank %d, past %+v", when, got.Rank, past)
		}
	}
	// It is not up yet when custodian one first asks.
	delete(x.carrier, in.named.Endpoint)
	round()
	first := clock.Now()
	one.c.stop = theStop(5)
	clock.Step(time.Hour)
	if _, err := one.rs.Round(context.Background(), r, x.carrier, keyIDs, nil); !errors.Is(err, ErrStopStands) {
		t.Fatalf("a round under the stop: %v", err)
	}
	stays("after an hour under the stop")
	one.c.stop = revocation.List{Serial: 6}
	stays("once the stop is lifted")
	round()
	stays("after one question before the stop and one after it")
	x.carrier[in.named.Endpoint] = in.rs
	round()
	stays("once it has answered")

	// It goes away again, and this time it is asked all the while: three
	// rounds without an answer over the policy's time are a silence, since
	// the first of them; two are not, however long they took.
	delete(x.carrier, in.named.Endpoint)
	clock.Step(time.Minute)
	round()
	since := clock.Now()
	clock.Step(13 * time.Second)
	round()
	stays("after two rounds without an answer")
	round()
	got, past := next()
	if got.Rank != 2 || len(past) != 1 || past[0].Redealing.ID() != r.ID() || !past[0].Since.Equal(since) || since.Equal(first) {
		t.Fatalf("after three rounds without an answer, over the policy's time: the next is of rank %d, past %+v, want silent since %v", got.Rank, past, since)
	}

	// A round that was cut off, as every round is when a trigger ends the
	// tending, says nothing of whoever had not answered it yet.
	x.carrier[in.named.Endpoint] = in.rs
	x.round(in, r)
	round()
	stays("once it has taken a round of its own")
	delete(x.carrier, in.named.Endpoint)
	ended, end := context.WithCancel(context.Background())
	end()
	for range 4 {
		_, err := one.rs.Round(ended, r, x.carrier, keyIDs, nil)
		must(t, err)
		clock.Step(13 * time.Second)
	}
	stays("after rounds that were cut off")

	// Nor does one that the stop came into.
	for serial := uint64(7); serial < 11; serial++ {
		comes := stopping{x.carrier, new(sync.Once), func() { one.c.stop = theStop(serial) }}
		if _, err := one.rs.Round(context.Background(), r, comes, keyIDs, nil); !errors.Is(err, ErrStopStands) {
			t.Fatalf("a round that the stop came into: %v", err)
		}
		one.c.stop = revocation.List{Serial: serial + 1}
		clock.Step(13 * time.Second)
	}
	stays("after rounds that the stop came into")
}

// A machine of the reserve at which the operator's stop stands is there: it
// says so, from hand to hand and over HTTP, and is not gone past, however
// long the list that lifts the stop takes to reach it. It says neither the
// operator's reason, nor what is wrong with a list it cannot read.
func TestReplacing_AMachineUnderTheStopIsNotSilent(t *testing.T) {
	t.Parallel()
	clock := shared_time.NewFakeClock(time.Now())
	x, r, one, two, in, keyIDs := stoppedRig(t, clock)
	in.c.stop = theStop(5)
	carriers := map[string]Carrier{"from hand to hand": x.carrier, "over HTTP": HTTPCarrier{Client: &http.Client{Transport: served(t, two, in)}}}
	for how, carrier := range carriers {
		for range 4 {
			turned, err := one.rs.Round(context.Background(), r, carrier, keyIDs, nil)
			must(t, err)
			if !stopsAt(turned.Later, in.named.SigningKeyID) {
				t.Fatalf("%s: what the round left for the next does not say that the stop stands at the machine of the reserve: %v", how, turned.Later)
			}
			clock.Step(13 * time.Second)
		}
		if got, past, err := one.rs.Next(3, string(x.custodians[2].kid)); err != nil || got.ID() != r.ID() || len(past) != 0 {
			t.Fatalf("%s: custodian one goes past a machine of the reserve at which the stop stands: rank %d, past %+v (%v)", how, got.Rank, past, err)
		}
	}
	member, err := one.rs.c.member(r, nil)
	must(t, err)
	question, err := member.Ask(3, "", bytes.Repeat([]byte{7}, statement.NumberSize))
	must(t, err)
	over := carriers["over HTTP"]
	ctx := context.Background()
	says := func(what string, want error, status string) {
		t.Helper()
		_, asked := over.Ask(ctx, in.named, question)
		_, contents := over.Contents(ctx, in.named, r.ID(), 1<<20)
		_, statement := over.Statement(ctx, in.named, r.ID(), strings.Repeat("ab", 32), 1<<20)
		for path, err := range map[string]error{"for a key": asked, "for its parcel": contents, "for a statement": statement} {
			if err == nil || !strings.Contains(err.Error(), status+": "+want.Error()) || strings.Contains(err.Error(), "incident 12") || strings.Contains(err.Error(), "/etc/vault") {
				t.Errorf("%s, asked %s: %v", what, path, err)
			}
			if errors.Is(err, ErrStopStands) != errors.Is(want, ErrStopStands) || errors.Is(err, ErrNoParcel) {
				t.Errorf("%s, asked %s: whether the stop stands there: %v", what, path, err)
			}
		}
	}
	says("under the stop", ErrStopStands, "answered HTTP 423")
	in.rs.c.Stop = func() (revocation.List, error) {
		return revocation.List{}, errors.New("open /etc/vault/stop.json: no such file")
	}
	says("with a list that cannot be read", ErrStopUnread, "answered HTTP 503")
	// A machine that cannot read its list goes on with nothing until a
	// person has seen to it: it is gone past as one that does not answer.
	for range 4 {
		_, err := one.rs.Round(ctx, r, over, keyIDs, nil)
		must(t, err)
		clock.Step(13 * time.Second)
	}
	if got, past, err := one.rs.Next(3, string(x.custodians[2].kid)); err != nil || got.Rank != 2 || len(past) != 1 {
		t.Fatalf("custodian one waits for a machine of the reserve that cannot read its stop list: rank %d, past %+v (%v)", got.Rank, past, err)
	}
}

// stopsAt says whether one of the errors is that the operator's stop stands
// at that machine.
func stopsAt(later []error, machine string) bool {
	for _, err := range later {
		if errors.Is(err, ErrStopStands) && strings.Contains(err.Error(), machine) {
			return true
		}
	}
	return false
}
