// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/shared/trouble"
	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/hearing"
)

// While a round waits for the others, the keeper's passes go on a poll
// apart — the first a poll after the wait begins —, what each came to is
// said, and none is taken once the wait is over. A pass under a tending
// that has ended is not said, and none follows it. A host that tends
// nothing yet takes none (passing).
func TestCustodianHost_ThePassesGoOnWhileARoundWaits(t *testing.T) {
	const poll = 5 * time.Millisecond
	over := make(chan struct{})
	var passes atomic.Int32
	var (
		said  []error
		first time.Duration
	)
	ended := make(chan struct{})
	began := time.Now()
	go func() {
		defer close(ended)
		passesUntil(context.Background(), over, poll, func(context.Context) error {
			switch passes.Add(1) {
			case 1:
				first = time.Since(began)
			case 3:
				return errors.New("the third pass failed")
			}
			return nil
		}, func(err error) { said = append(said, err) })
	}()
	require.Eventually(t, func() bool { return passes.Load() >= 10 }, 10*time.Second, poll, "the passes did not go on while the round waited")
	close(over)
	select {
	case <-ended:
	case <-time.After(10 * time.Second):
		t.Fatal("the passes went on after the wait was over")
	}
	n := passes.Load()
	time.Sleep(10 * poll)
	require.Equal(t, n, passes.Load(), "a pass was taken after the wait was over")
	require.GreaterOrEqual(t, first, poll, "the first pass came before a poll had gone by")
	require.Len(t, said, int(n))
	for i, err := range said {
		if i == 2 {
			require.EqualError(t, err, "the third pass failed")
		} else {
			require.NoError(t, err, "pass %d", i+1)
		}
	}

	ctx, end := context.WithCancel(context.Background())
	var taken atomic.Int32
	said = nil
	ended = make(chan struct{})
	go func() {
		defer close(ended)
		passesUntil(ctx, make(chan struct{}), poll, func(ctx context.Context) error {
			taken.Add(1)
			end()
			return ctx.Err()
		}, func(err error) { said = append(said, err) })
	}()
	select {
	case <-ended:
	case <-time.After(10 * time.Second):
		t.Fatal("the passes went on after the tending had ended")
	}
	require.Equal(t, int32(1), taken.Load(), "a pass followed the one under a tending that had ended")
	require.Empty(t, said, "a pass under a tending that had ended was said")

	require.Nil(t, (&custodianHost{}).passing(context.Background(), nil, poll), "a host that tends nothing took passes while its round waited")
}

// What a custodian takes up again at every poll came to nothing for is said once
// for as long as it stands, and, once, that it is over; and no more than three
// times at once where the reason is another each time. What passes by itself is no
// error of the custodian's.
func TestCustodianHost_WhatStandsIsSaidOnceAndThatItIsOver(t *testing.T) {
	var logged bytes.Buffer
	h := &custodianHost{clock: shared_time.NewFakeClock(time.Now()), logger: slog.New(slog.NewTextHandler(&logged, &slog.HandlerOptions{
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			if a.Key == slog.TimeKey {
				return slog.Attr{}
			}
			return a
		}}))}
	var said trouble.Said
	for _, err := range []error{nil, errors.New("a"), errors.New("a"), nil, nil, errLogTaken, errLogTaken, errors.New("b"), errors.New("c"), errors.New("d")} {
		h.says(&said, "the work", err)
	}
	require.Equal(t, []string{
		`level=ERROR msg="the work" err=a`,
		`level=INFO msg="this is over" what="the work"`,
		fmt.Sprintf(`level=WARN msg="the work" err=%q`, errLogTaken),
		`level=ERROR msg="the work" err=b`,
	}, strings.Split(strings.TrimSpace(logged.String()), "\n"))
}

// A custodian's decision that one it holds lost is lost waits for the
// others' word as long as their answers take, and does meanwhile what it
// is given to do: the keeper's passes go on there (decide). Custodian 3 is
// silent, and held lost; custodian 1 takes every question and answers
// none: the decision waits the time for an answer, what it was given to do
// runs all that time and is told when the wait is over, and nothing is
// decided.
func TestCustodianHost_ItsDecisionWaitsBesideThePasses(t *testing.T) {
	f := newFailoverFixture(t)
	addr := f.asCustodianHost(t)
	mine := f.mine(t, 2)
	// Custodian 1 reads each question — so its server sees the asker go
	// away (net/http starts to watch the connection once a request's body
	// is read) — and answers none.
	mute := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		<-r.Context().Done()
	}))
	t.Cleanup(mute.Close)
	one, three := newNeighbour(t, 1), newNeighbour(t, 3)
	policyPath := f.custodyPolicyWith(t, "failover-custody-decide.json", func(c *failover.Custody) {
		mine(c)
		c.Custodians[1].Endpoint = "http://" + addr
		one.named(c, 1)
		c.Custodians[0].Endpoint = mute.URL
		three.named(c, 3) // nothing answers at its address
		c.LostSeconds = 1
	})
	clock := shared_time.NewSystemClock()
	pol := f.readPolicy(t, policyPath)
	mat, err := LoadMaterials(f.cfg, clock)
	require.NoError(t, err)
	defer func() { mat.Store.Zeroize(); _ = mat.Close() }()
	require.NoError(t, mat.holdCrossCloud(f.cfg, clock))
	keys, err := openCustodianKeys(f.cfg, mat, pol)
	require.NoError(t, err)
	host, err := newCustodianHost(f.cfg, clock, mat, pol, keys, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	require.NoError(t, host.tendPrimary(f.outbox, nil, time.Second))
	require.NoError(t, host.listen())
	defer host.Close()
	require.Eventually(t, func() bool {
		return slices.ContainsFunc(host.hearingNow().Lost(), func(h hearing.Holding) bool { return h.Place == 3 })
	}, 30*time.Second, 20*time.Millisecond, "custodian 3 was never held lost")

	wait := pol.Custody.AnswerWait()
	var (
		ticks int
		told  bool
	)
	began := time.Now()
	err = decide(context.Background(), host.hearingNow(), 3, func(over <-chan struct{}) {
		tick := time.NewTicker(wait / 30)
		defer tick.Stop()
		for {
			select {
			case <-over:
				told = true
				return
			case <-tick.C:
				ticks++
			}
		}
	})
	took := time.Since(began)
	require.ErrorIs(t, err, hearing.ErrUndecided)
	require.True(t, told, "what the decision was given to do meanwhile was not told the wait was over")
	require.GreaterOrEqual(t, ticks, 10, "what the decision was given to do meanwhile ran %d ticks of %s in %s", ticks, wait/30, took)
	require.GreaterOrEqual(t, took, wait*9/10, "the decision waited %s; the time for an answer is %s", took, wait)
}
