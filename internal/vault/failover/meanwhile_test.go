// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// ticking is a Meanwhile that counts the ticks it ran before the wait was
// over, and whether it was told when it was.
type ticking struct {
	every time.Duration
	ticks int
	told  bool
}

func (k *ticking) meanwhile(over <-chan struct{}) {
	tick := time.NewTicker(k.every)
	defer tick.Stop()
	for {
		select {
		case <-over:
			k.told = true
			return
		case <-tick.C:
			k.ticks++
		}
	}
}

// What a machine does while it waits for the others goes on beside the
// wait, and what waited goes on once the wait is over (Meanwhile).
// Custodian two and the machine of the reserve do not answer: custodian
// one's round waits for them the policy's time for an answer, what it was
// given to do meanwhile runs all that time and is told when the wait is
// over, and the round says what did not come. A Meanwhile that returns at
// once does not have the round go on before its time for an answer runs
// out. And a machine asked into a set it was not shown waits for the
// lineage of that set the same way.
func TestReplacing_WhatAMachineDoesWhileItWaitsGoesOnBesideTheWait(t *testing.T) {
	x := newReplacingRig(t, 2)
	x.resign(func(p *Policy) { p.Custody.LostSeconds = 12 })
	wait := x.pol.Custody.AnswerWait()
	one, two, three := x.wire(x.custodians[0], 0, nil), x.wire(x.custodians[1], 0, nil), x.wire(x.custodians[2], 0, nil)
	ks := []*Keeper{one.keeper, two.keeper, three.keeper}
	tend(t, ks...)
	x.sentinel(context.Background())
	gen0 := x.next(ks, 1, "weights v1")
	tend(t, ks...)
	delete(x.carrier, three.named.Endpoint)
	r, err := x.pol.Replacement(x.pol.Set(), 3, 1)
	must(t, err)
	in := x.wire(x.reserve[0], 3, nil)
	gone := make(chan struct{})
	t.Cleanup(func() { close(gone) })
	silent := stalls{hands: x.carrier, at: map[string]bool{two.named.Endpoint: true, in.named.Endpoint: true}, gone: gone}
	tend(t, one.keeper)
	held, err := one.keeper.Held()
	must(t, err)

	k := &ticking{every: wait / 20}
	began := time.Now()
	turned, err := one.rs.Round(context.Background(), r, silent, held, k.meanwhile)
	took := time.Since(began)
	must(t, err)
	if !k.told || k.ticks < 10 || took < wait*9/10 {
		t.Fatalf("a round that waited %s for two members that do not answer — the time for an answer is %s — ran what it was given to do meanwhile for %d ticks of %s, and told it the wait was over: %t",
			took, wait, k.ticks, k.every, k.told)
	}
	for _, m := range []*replacer{two, in} {
		var said []string
		for _, e := range turned.Later {
			if strings.Contains(e.Error(), string(m.c.kid)) {
				said = append(said, e.Error())
			}
		}
		if !strings.Contains(strings.Join(said, "; "), context.DeadlineExceeded.Error()) {
			t.Fatalf("of %s, which did not answer, the round says %q", m.c.kid, said)
		}
	}

	// A Meanwhile that returns at once: the round waits for its time all the
	// same, and takes what came only then.
	began = time.Now()
	_, err = one.rs.Round(context.Background(), r, silent, held, func(<-chan struct{}) {})
	must(t, err)
	if took := time.Since(began); took < wait*9/10 {
		t.Fatalf("a round whose meanwhile returned at once went on after %s, before its time for an answer (%s) ran out", took, wait)
	}

	// The replacement stands for the three, by rounds whose members answer.
	// Then custodian one is lost, and the second machine of the reserve is
	// asked into place 1 before it was shown its set: the lineage of that
	// set, which custodian two would give, does not come, and the machine
	// waits for it as a round waits.
	x.replaced(r, []*replacer{one, two, in}, gen0.KeyID)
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
	k = &ticking{every: wait / 20}
	began = time.Now()
	later, err := in2.rs.Learn(context.Background(), stalls{hands: x.carrier, at: map[string]bool{two.named.Endpoint: true}, gone: gone}, k.meanwhile)
	took = time.Since(began)
	must(t, err)
	if !errors.Is(later, context.DeadlineExceeded) || !k.told || k.ticks < 10 || took < wait*9/10 {
		t.Fatalf("the lineage, asked of a machine that does not answer, came to %v after %s — the time for an answer is %s —, what the machine was given to do meanwhile ran %d ticks of %s, and was told the wait was over: %t",
			later, took, wait, k.ticks, k.every, k.told)
	}
}

// The taker of the chains its dealers keep does what it is given to do
// while it waits for them, and writes to its copy only once the wait is
// over (ChainsTake.Meanwhile). One dealer gives its chain; the other
// answers no question for a file: the taking waits for it the time for an
// answer, what it was given to do runs all that time — the copy holding
// nothing yet of the chain the first gave — and is told when the wait is
// over; then the chain is in the copy, whole.
func TestChainCopy_TheTakerDoesWhatItIsGivenToDoWhileItWaits(t *testing.T) {
	q, _, copies, sid, gens := givenChain(t)
	var silent, giving askedFor
	silent.hang = true
	dealers := []Custodian{
		{SigningKeyID: "custodian-1", Endpoint: silent.serve(t, copies).URL},
		{SigningKeyID: "custodian-2", Endpoint: giving.serve(t, copies).URL},
	}
	taker, err := OpenChainCopy(filepath.Join(t.TempDir(), "chains"))
	must(t, err)
	var (
		ticks int
		told  bool
		early []string
	)
	how := ChainsTake{Policy: Policy{Serial: q.pol.Serial + 1}, Operator: q.operator.Public(), OperatorKID: "operator-1", Wait: 500 * time.Millisecond,
		Meanwhile: func(over <-chan struct{}) {
			tick := time.NewTicker(25 * time.Millisecond)
			defer tick.Stop()
			for {
				select {
				case <-over:
					told = true
					return
				case <-tick.C:
					ticks++
					if files, err := taker.Files(sid); err == nil && len(files) > 0 && early == nil {
						early = files
					}
				}
			}
		}}
	began := time.Now()
	took, later, err := taker.TakeFrom(context.Background(), HTTPCarrier{}, dealers, how)
	must(t, err)
	spent := time.Since(began)
	if !told || ticks < 10 || spent < how.Wait*9/10 || early != nil {
		t.Fatalf("a taking that waited %s for a dealer that does not answer — the time for an answer is %s — ran what it was given to do meanwhile for %d ticks, and told it the wait was over: %t; the copy held %v of the chain while it waited",
			spent, how.Wait, ticks, told, early)
	}
	if !took || !errors.Is(errors.Join(later...), context.DeadlineExceeded) {
		t.Fatalf("took %v, later %v: the chain of the dealer that gives, and the silent one's time out", took, later)
	}
	want := []string{policyName(q.pol.Serial), sentinel.RecordName(gens[0].Generation), sentinel.RecordName(gens[1].Generation), sentinel.HeartbeatFile}
	if files, err := taker.Files(sid); err != nil || !slices.Equal(files, want) {
		t.Fatalf("the copy holds %v (%v), want %v", files, err, want)
	}
}
