// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package sentinel

import (
	"io"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"
)

// The operator's stop is in force while the outbox takes its list, however
// long the disk needs for it, and nobody who asks whether the sentinel is
// halted waits for the disk (ADR 0045, decision 3). The file the list is
// written to is a FIFO here, which opens for writing once somebody reads it.
func TestTakeStop_AStopIsInForceWhileTheDiskTakesItsList(t *testing.T) {
	g := newRingRig(t)
	g.ticks(2)
	g.answer(nil, nil, 1, 2, 3)
	g.ticks(1)
	list, disk := g.list(2, true), filepath.Join(g.outbox, "."+StopListFile+".tmp")
	must(t, syscall.Mkfifo(disk, 0o600))
	taken := make(chan struct{})
	go func() {
		defer close(taken)
		g.s.takeStop(*list, 1)
	}()
	answers := func() {
		f, err := os.Open(disk)
		must(t, err)
		_, _ = io.Copy(io.Discard, f)
		_ = f.Close()
		<-taken
	}
	halted := make(chan Halt)
	go func() {
		for {
			if h, is := g.s.Halted(); is {
				halted <- h
				return
			}
			time.Sleep(time.Millisecond)
		}
	}()
	select {
	case h := <-halted:
		if h.Reason != HaltOperator {
			t.Errorf("halted for %q", h.Reason)
		}
	case <-time.After(5 * time.Second):
		t.Error("the stop is not in force while the disk takes its list")
	}
	select {
	case <-taken:
		t.Error("the disk did not have the list wait: nothing is seen here")
	default:
		answers()
	}
}
