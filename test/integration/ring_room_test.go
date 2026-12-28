// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build integration

package integration

import (
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/test/fleettest"
)

// The runbook of a fleet has the operator remove old sealed states from the
// servers' disks while the ring runs. Its own command is run here on every
// server, the primary among them. No server takes again what was removed, the
// primary seals on, and when it is lost the model goes on from its last state.
func TestLiveRing_OldStatesRemovedByTheRunbooksCommand(t *testing.T) {
	r := newRingRig(t, ringOptions{servers: 3})
	r.waitHeld(t, 0, 1)
	states := func(s *fleetServer) []string {
		t.Helper()
		found, err := filepath.Glob(filepath.Join(s.chains, r.chain(1, 0), "gen-*.genome"))
		if err != nil {
			t.Fatal(err)
		}
		slices.Sort(found) // the numbers are written with six digits
		return found
	}
	waitFor(t, 2*time.Minute, "every server to hold eight states of turn 0", func() bool {
		r.alive(t)
		return !slices.ContainsFunc(r.servers, func(s *fleetServer) bool { return len(states(s)) < 8 })
	})
	command := fleettest.PageBlock(t, fleettest.Page(t, "11_fleet.md"), "bash", "tail -n +6")
	removed, newest := map[uint32][]string{}, map[uint32]string{}
	for _, s := range r.servers {
		before := states(s)
		if out, err := exec.Command("sh", "-c", strings.ReplaceAll(command, "/var/lib/acp/chains", s.chains)).CombinedOutput(); err != nil || len(out) > 0 {
			t.Fatalf("the command on fleet server %d: %v\n%s", s.index, err, out)
		}
		left := states(s)
		for _, f := range before {
			if !slices.Contains(left, f) {
				removed[s.index] = append(removed[s.index], f)
			}
		}
		newest[s.index] = left[len(left)-1]
		// A state can come between the reading and the command: five are
		// left of what the command saw, and one more at the most.
		if n := len(left); n < 5 || n > 6 || !slices.Equal(removed[s.index], before[:len(removed[s.index])]) || len(removed[s.index]) < 2 {
			t.Fatalf("fleet server %d had %v, and is left with %v", s.index, before, left)
		}
	}
	// The primary, and a server that waits, start again over what is left.
	r.serverAgain(t, 1)
	r.serverAgain(t, 2)
	waitFor(t, time.Minute, "three states more on every server", func() bool {
		r.alive(t)
		return !slices.ContainsFunc(r.servers, func(s *fleetServer) bool {
			now := states(s)
			return len(now)-1-slices.Index(now, newest[s.index]) < 3
		})
	})
	for _, s := range r.servers {
		for _, f := range removed[s.index] {
			if slices.Contains(states(s), f) {
				t.Errorf("fleet server %d has %s again", s.index, filepath.Base(f))
			}
		}
	}
	r.destroyed(t, 1)
	on := r.moved(t, 0, 1, 90*time.Second)
	r.waitHeld(t, 1, on)
	t.Logf("removed on servers 1, 2 and 3: %d, %d and %d states; the model went on on server %d", len(removed[1]), len(removed[2]), len(removed[3]), on)
}
