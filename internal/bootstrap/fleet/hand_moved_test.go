// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package fleet

import (
	"testing"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
)

// While a turn's hand runs, a view that shows the ring in a later turn, or
// in this turn on another server, has its sentinel stand down (ADR 0045,
// decision 6): its run ends, and the server stands by — it may be chosen
// again —, and does not run that turn again. A view at this server's turn
// on this server changes nothing. A halted sentinel has the server say it
// is halted while the hand runs; its statement names the stop list the
// hand's sentinel holds.
func TestHand_AHandRunningStandsDownWhenTheRingMovedOn(t *testing.T) {
	view := &shown{turn: 0, primary: 2}
	c, made, _ := withHand(t, view, 2)
	s, err := New(c)
	must(t, err)
	defer s.Close()
	must(t, s.tend())
	sn := made.all()[0]
	<-sn.ran
	sn.goOn("w1", "w2")
	if serial, ok := s.stopSerial(); ok || serial != 0 {
		t.Fatalf("a sentinel that holds no stop list: serial %d", serial)
	}
	sn.setStop(4)
	if serial, ok := s.stopSerial(); !ok || serial != 4 {
		t.Fatalf("the statement's stop serial: %d, %v", serial, ok)
	}

	sn.halt(&sentinel.Halt{Reason: sentinel.HaltOperator})
	if role, _, _ := s.Role(); role != sentinel.RoleHalted {
		t.Fatalf("a sentinel halted under the operator's stop: the server says %q", role)
	}
	sn.halt(nil)
	if role, _, _ := s.Role(); role != sentinel.RolePrimary {
		t.Fatalf("the stop lifted: the server says %q", role)
	}

	must(t, s.tend())
	if got := sn.stoodDown(); got != nil {
		t.Fatalf("a view at the server's own turn on it had the sentinel stand down: %+v", got)
	}
	view.set(0, 1)
	must(t, s.tend())
	if got := sn.stoodDown(); got == nil || *got != (sentinel.RingPlace{Turn: 0, Server: 1}) {
		t.Fatalf("the view shows turn 0 on server 1: the sentinel stood down to %+v", got)
	}
	<-sn.ended
	eventually(t, "the hand ends with its sentinel", func() bool {
		s.mu.Lock()
		defer s.mu.Unlock()
		return !s.run.running()
	})
	if role, _, _ := s.Role(); role != sentinel.RoleStandingBy {
		t.Fatalf("the ring moved on: the server says %q", role)
	}
	view.set(0, 2)
	must(t, s.tend())
	if n := len(made.all()); n != 1 {
		t.Fatalf("the turn the ring moved on from ran again: %d sentinels", n)
	}
}
