// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package hearing

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// A decision does not wait for a round of questions under way past its own
// end: when what it was taken for ends — the custodian's tending, on a
// trigger —, it returns, and the round goes on to its end as before
// (finding A9-4). The round is held by the wire: its questions are
// answered when the test lets them.
func TestDecide_GoesWhenItsContextEndsNotWhenTheRoundUnderWayDoes(t *testing.T) {
	s := newSet(t, 3, 2).startAll()
	h := s.machines[1].h
	held, release := make(chan struct{}, 8), make(chan struct{})
	s.twists(func(from, to *machine, question, answer []byte, err error) ([]byte, error) {
		held <- struct{}{}
		<-release
		return answer, err
	})
	passed := make(chan error, 1)
	go func() { passed <- h.Pass(context.Background()) }()
	<-held

	// Begun while the round is under way, it waits for it; when its
	// context ends, it goes.
	waiting, end := context.WithCancel(context.Background())
	decided := make(chan error, 1)
	go func() {
		_, err := h.Decide(waiting, 3)
		decided <- err
	}()
	select {
	case err := <-decided:
		t.Fatalf("a decision went on beside the round of questions under way: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	end()
	select {
	case err := <-decided:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(5 * time.Second):
		t.Fatal("a decision whose context had ended waited for the round of questions under way")
	}
	// Begun with its context ended, it goes at once.
	ended, endNow := context.WithCancel(context.Background())
	endNow()
	go func() {
		_, err := h.Decide(ended, 3)
		decided <- err
	}()
	select {
	case err := <-decided:
		require.ErrorIs(t, err, context.Canceled)
	case <-time.After(5 * time.Second):
		t.Fatal("a decision whose context had ended waited for the round of questions under way")
	}
	close(release)
	require.NoError(t, <-passed)

	// The round free, a decision whose context has ended takes nothing,
	// every time; one whose context lasts takes the round as before.
	s.twists(nil)
	for range 64 {
		_, err := h.Decide(ended, 3)
		require.ErrorIs(t, err, context.Canceled)
	}
	_, err := h.Decide(context.Background(), 3)
	require.ErrorIs(t, err, ErrNotLost)
}
