// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
)

// The grace of the ring's hand is held to the window the policy leaves
// between a lease that ran out and the heartbeat timeout (ADR 0045,
// decision 4): a grace configured that fits is taken, and one that does
// not is refused; none configured is what the window leaves — the
// sentinel's heartbeat and the hand's look taken off —, thirty seconds at
// the most; and a window those two take whole leaves no grace, and is
// refused.
func TestHandPause_IsHeldToTheWindowThePolicyLeaves(t *testing.T) {
	p := newAFleet(t, nil).fleetPolicy(t)
	at := func(timeout, lease int64) failover.Policy {
		q, fl := p, *p.Fleet
		fl.Rule.LeaseSeconds = lease
		q.Fleet, q.Triggers.HeartbeatTimeoutSeconds = &fl, timeout
		return q
	}
	for name, tc := range map[string]struct {
		policy          failover.Policy
		grace, interval int
		want            time.Duration
		err             string
	}{
		"none configured, a wide window":   {at(60, 20), 0, 3, 30 * time.Second, ""},
		"none configured, a narrow window": {at(30, 20), 0, 3, 6 * time.Second, ""},
		"one configured that fits":         {at(30, 20), 6, 3, 6 * time.Second, ""},
		"one configured past the window": {at(30, 20), 7, 3, 0,
			"genome.ring.grace_seconds: a grace of 7s, and policy serial 9 leaves 10s between a lease that ran out (20s) and the heartbeat timeout (30s): with the sentinel's heartbeat (3s) and the hand's look (1s) the model would answer past it; 6s at the most"},
		"a window the heartbeat and the look take whole": {at(6, 4), 0, 1, 0,
			"policy serial 9 leaves 2s between a lease that ran out (4s) and the heartbeat timeout (6s), and the sentinel's heartbeat (1s) and the hand's look (1s) take it all: no grace is left to stop the model in"},
	} {
		got, err := handPause(&RingConfig{GraceSeconds: tc.grace, Sentinel: RingSentinelConfig{IntervalSeconds: tc.interval}}, tc.policy, time.Second)
		switch {
		case tc.err == "" && (err != nil || got != tc.want):
			t.Errorf("%s: %s, %v; want %s", name, got, err, tc.want)
		case tc.err != "" && (err == nil || !strings.Contains(err.Error(), tc.err)):
			t.Errorf("%s: %s, %v; want %q", name, got, err, tc.err)
		}
	}
}
