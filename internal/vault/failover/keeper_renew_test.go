// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// renewed is custodian 1's keeper of turn 0 of a ring, whose acts wait for
// floor, and beat, which has the turn's primary write its next heartbeat and
// gives its number.
type renewed struct {
	r     *ring
	k     *Keeper
	floor *sync.Mutex
	clock *shared_time.FakeClock
	beat  func() []byte
}

func newRenewed(t *testing.T) renewed {
	t.Helper()
	r := newRing(t)
	s1 := r.servers[0]
	cfg := r.turnKeeperConfig(1, 0, 1)
	floor, clock := new(sync.Mutex), shared_time.NewFakeClock(time.Now().UTC())
	cfg.Clock = clock
	cfg.Acts = func(act func() error) error {
		floor.Lock()
		defer floor.Unlock()
		return act()
	}
	k, err := NewKeeper(cfg)
	must(t, err)
	outbox, seq := r.custodianOutbox(1, 1, 0), uint64(0)
	return renewed{r: r, k: k, floor: floor, clock: clock, beat: func() []byte {
		t.Helper()
		seq++
		s1.heartbeat(t, outbox, seq, clock.Now().UTC(), sentinel.StatusWatching, r.under(0))
		h, _, err := sentinel.ReadHeartbeat(outbox, s1.key.Public())
		must(t, err)
		return h.Nonce
	}}
}

// passes starts a pass of the keeper and gives where it ends.
func (n renewed) passes() <-chan error {
	done := make(chan error, 1)
	go func() { done <- n.k.Tend(context.Background()) }()
	return done
}

// While a pass waits for the custodian's log, which another act holds, a
// renewal answers the primary's newer heartbeats: the lease goes on (ADR
// 0045, decision 5). What the word says stands as the last pass left it;
// the operator's stop list is read anew, and a stop reaches the sentinel
// without the pass. Once the log is free, the pass's word answers no
// heartbeat older than the renewal's did. As first built a word was said by
// a pass alone, at its end, on the log: on servers a custodian in the
// first round of a replacement gave no new word for ten seconds.
func TestRingKeeper_RenewsItsWordWhileItsPassWaitsForTheLog(t *testing.T) {
	n := newRenewed(t)
	n.beat()
	tend(t, n.k)
	before := wordOf(t, n.k.Word())

	n.floor.Lock()
	second := n.beat()
	pass := n.passes() // it reads heartbeat 2, and waits
	must(t, n.k.Renew())
	w := wordOf(t, n.k.Word())
	if !bytes.Equal(w.Answers, second) || w.Seq <= before.Seq || w.NextKeyPEM != before.NextKeyPEM || w.Primary != 1 || *w.Turn != 0 {
		t.Fatalf("the word renewed for heartbeat 2: %+v", w)
	}
	said := n.k.Word()
	must(t, n.k.Renew())
	if !bytes.Equal(n.k.Word(), said) {
		t.Fatal("a word was said again for the heartbeat it answers already")
	}

	n.r.custodians[0].stop = revocation.List{Serial: 3, StopAll: true, Reason: "an intrusion is being looked into"}
	must(t, n.k.Renew())
	if w := wordOf(t, n.k.Word()); w.Stop == nil || w.Stop.Serial != 3 || !w.Stop.StopAll || !bytes.Equal(w.Answers, second) {
		t.Fatalf("the word renewed under a stop issued while the pass waits: %+v", w)
	}

	third := n.beat()
	must(t, n.k.Renew())
	newest := wordOf(t, n.k.Word())
	n.floor.Unlock()
	must(t, <-pass)
	if w := wordOf(t, n.k.Word()); !bytes.Equal(newest.Answers, third) || !bytes.Equal(w.Answers, third) {
		t.Fatalf("after the pass that read heartbeat 2 the word answers %x, want heartbeat 3, %x", w.Answers, third)
	}
}

// A renewal vouches for no more than the passes do. It gives no word before
// a first pass; none once the last pass that was over is older than the
// policy's time to hold a silent custodian lost; none on a stop list that
// does not read, which it says; and none once its host lets it give none
// (KeeperConfig.Renews). The sentinel that hears no newer word halts.
func TestRingKeeper_ARenewalVouchesForNoLongerThanThePasses(t *testing.T) {
	n := newRenewed(t)
	n.beat()
	must(t, n.k.Renew())
	if n.k.Word() != nil {
		t.Fatal("a word was renewed before a first pass gave one")
	}
	tend(t, n.k)

	lost := n.r.pol.Custody.LostAfter()
	n.clock.Step(lost)
	at := n.beat()
	must(t, n.k.Renew())
	if w := wordOf(t, n.k.Word()); !bytes.Equal(w.Answers, at) {
		t.Fatalf("%s after the last pass the word was not renewed", lost)
	}
	said := n.k.Word()
	n.clock.Step(time.Second)
	n.beat()
	must(t, n.k.Renew())
	if !bytes.Equal(n.k.Word(), said) {
		t.Fatalf("a word was renewed more than %s after the last pass", lost)
	}
	tend(t, n.k) // a pass is over: it vouches again
	at = n.beat()
	must(t, n.k.Renew())
	if w := wordOf(t, n.k.Word()); !bytes.Equal(w.Answers, at) {
		t.Fatal("the word was not renewed after a pass")
	}

	said = n.k.Word()
	n.beat()
	stop := n.k.cfg.Stop
	n.k.cfg.Stop = func() (revocation.List, error) { return revocation.List{}, errors.New("the list does not verify") }
	wantErr(t, "a stop list that does not read", n.k.Renew(), "the operator's stop list: the list does not verify")
	n.k.cfg.Stop = stop
	left := errors.New("the custodian has left")
	n.k.cfg.Renews = func(func() error) error { return left }
	if err := n.k.Renew(); !errors.Is(err, left) {
		t.Fatalf("a renewal its host lets it give none of: %v", err)
	}
	if !bytes.Equal(n.k.Word(), said) {
		t.Fatal("a word was given on a stop list that does not read, or after the custodian left")
	}
}

// The operator's list may revoke the server a move goes to, once its
// restore is confirmed: the custodian gives that server's sentinel no word,
// so that the genome does not go on there, and takes back the one it gave.
// A list that revokes another server's measurement takes back nothing.
func TestRingKeeper_AServerTheOperatorWithdrewIsGivenNoWord(t *testing.T) {
	r := newRing(t)
	c := r.custodians[0]
	revokes := func(serial uint64, server int) revocation.List {
		m := r.servers[server-1].chip.Measurement()
		return revocation.List{Serial: serial, RevokedMeasurements: map[string][]string{string(tee.ProviderSimulated): {hex.EncodeToString(m[:])}}, Reason: "image withdrawn"}
	}
	r.decided(c, "d-1", 0, 2)
	r.restoredIn(c, "d-1", sentinel.SealRecord{Generation: 4, BundleSHA256: strings.Repeat("4", 64)}, 2)
	cfg := r.turnKeeperConfig(1, 1, 2)
	cfg.Log = slog.New(slog.NewTextHandler(&c.log, nil))
	k, err := NewKeeper(cfg)
	must(t, err)
	c.stop = revokes(2, 3)
	tend(t, k)
	if w := wordOf(t, k.Word()); w.Stop == nil || w.Stop.Serial != 2 || *w.Turn != 1 {
		t.Fatalf("the word under a list that revokes another server: %+v", w)
	}

	c.stop = revokes(3, 2)
	must(t, k.Renew())
	if k.Word() != nil {
		t.Fatal("a renewal left the server the operator withdrew its word")
	}
	tend(t, k)
	const why = "the operator's stop list serial 3 is in force (it revokes the measurement fleet server 2 attests, which the move of turn 0 goes to: image withdrawn): no word is given to the sentinel of turn 1 the move goes to"
	if k.Word() != nil || strings.Count(c.log.String(), why) != 1 {
		t.Fatalf("a pass gave the server the operator withdrew a word, or said why not other than once: %s", c.log.String())
	}

	c.stop = revokes(4, 3)
	must(t, k.Renew())
	if w := wordOf(t, k.Word()); w.Stop == nil || w.Stop.Serial != 4 || w.Primary != 2 {
		t.Fatalf("the word once the server is withdrawn no more: %+v", w)
	}
}

// A word that was taken back is not renewed: that of a turn that is over
// by the custodian's log; and that of the turn after under the operator's
// stop, which a renewal takes back itself while the pass waits (ADR 0045,
// decision 7), and gives again after the lift.
func TestRingKeeper_AWordTakenBackIsNotRenewed(t *testing.T) {
	r := newRing(t)
	c, ctx := r.custodians[0], context.Background()
	gen := sentinel.SealRecord{Generation: 4, BundleSHA256: "4444444444444444444444444444444444444444444444444444444444444444"}
	r.decided(c, "d-1", 0, 2)
	r.restoredThere(c, "d-1", gen)
	k1 := r.turnKeeper(1, 1, 2)
	tend(t, k1)
	if k1.Word() == nil {
		t.Fatal("the keeper of the turn after gives no word while the move is under way")
	}
	c.stop = revocation.List{Serial: 3, StopAll: true, Reason: "incident review"}
	must(t, k1.Renew())
	if k1.Word() != nil {
		t.Fatal("under the stop a renewal left the server the move goes to its word")
	}
	c.stop = revocation.List{Serial: 4}
	must(t, k1.Renew())
	if w := wordOf(t, k1.Word()); w.Stop == nil || w.Stop.Serial != 4 || *w.Turn != 1 {
		t.Fatalf("the word of the turn after once the stop was lifted: %+v", w)
	}

	// Its turn is over by the log: the pass that reads so takes the word
	// back, and what it said before is renewed no more.
	r.cameToNothing(c, "d-1", 0)
	k1.Changed()
	if err := k1.Tend(ctx); err == nil || k1.Word() != nil {
		t.Fatalf("a keeper whose decision was closed: %v, a word %t", err, k1.Word() != nil)
	}
	must(t, k1.Renew())
	if k1.Word() != nil {
		t.Fatal("the word of a turn that is over was renewed")
	}
}

// Passes and renewals run beside each other, heartbeat after heartbeat: the
// word's number only rises, and the word never answers a heartbeat older
// than the one before it did.
func TestRingKeeper_PassesAndRenewalsBesideEachOther(t *testing.T) {
	n := newRenewed(t)
	numbers := map[string]int{string(n.beat()): 1}
	tend(t, n.k)
	stop := make(chan struct{})
	var beside sync.WaitGroup
	for _, run := range []func() error{func() error { return n.k.Tend(context.Background()) }, n.k.Renew} {
		beside.Go(func() {
			for {
				select {
				case <-stop:
					return
				default:
				}
				if err := run(); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	defer func() {
		close(stop)
		beside.Wait()
	}()
	var seq uint64
	answered := 0
	for i := 2; i <= 40; i++ {
		numbers[string(n.beat())] = i
		for until := time.Now().Add(5 * time.Second); ; time.Sleep(time.Millisecond) {
			w := wordOf(t, n.k.Word())
			at := numbers[string(w.Answers)]
			if w.Seq < seq || at < answered {
				t.Fatalf("word %d answers heartbeat %d, after word %d that answered %d", w.Seq, at, seq, answered)
			}
			if seq, answered = w.Seq, at; answered == i {
				break
			}
			if time.Now().After(until) {
				t.Fatalf("heartbeat %d was not answered in five seconds", i)
			}
		}
	}
}
