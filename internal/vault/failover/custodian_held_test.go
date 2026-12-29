// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// What a custodian takes the standby to hold for certain, the standby
// holds: for every answer of the standby's between the start of a release
// and the custodian's word, and every word between that answer and the
// release's end, the standby's count — from its answer, for the whole
// milliseconds the decision had left at the word, and no longer than the
// decision's life — ends no earlier than heldUntil says. Nor later than it
// by more than the release took and a millisecond: what a standby started
// again lost is not left unbrought for longer than that.
func TestHeldUntilIsNoLaterThanTheStandbysCount(t *testing.T) {
	life := 8 * time.Second
	decided := time.Date(2026, 12, 14, 4, 7, 14, 553414000, time.UTC)
	closes := decided.Add(life)
	steps := []time.Duration{0, 300 * time.Microsecond, time.Millisecond, 7*time.Millisecond + 999*time.Microsecond, 17 * time.Millisecond, 300 * time.Millisecond}
	checked := 0
	for _, from := range []time.Duration{0, 21 * time.Millisecond, life - 400*time.Millisecond, life - 25*time.Millisecond} {
		began := decided.Add(from)
		for _, toAnswer := range steps {
			for _, toWord := range steps {
				for _, toEnd := range steps {
					answered := began.Add(toAnswer)
					word := answered.Add(toWord)
					ended := word.Add(toEnd)
					left := closes.Sub(word).Truncate(time.Millisecond)
					if left < time.Millisecond {
						continue // no whole millisecond left: nothing is given
					}
					count := answered.Add(min(left, life))
					got := heldUntil(began, ended, closes)
					if got.After(count) {
						t.Fatalf("a release from %s into the decision, answered %s later, the word %s after, ended %s after: held until %s; the standby's count ends at %s",
							from, toAnswer, toWord, toEnd, got.Format(time.RFC3339Nano), count.Format(time.RFC3339Nano))
					}
					if slack := count.Sub(got); slack > ended.Sub(began)+time.Millisecond {
						t.Fatalf("a release from %s into the decision that took %s: held until %s before the standby's count ends; at most the release and a millisecond",
							from, ended.Sub(began), slack)
					}
					checked++
				}
			}
		}
	}
	if checked == 0 {
		t.Fatal("no release was checked")
	}
}

// forgetsAtItsCount is a standby that, once its count of the custodian's
// refusal has ended, names no key at all — as one does whose key others
// assembled, when it forgets the key at the end of its count.
type forgetsAtItsCount struct {
	StandbyReader
	index   uint32
	counted atomic.Bool
}

func (f *forgetsAtItsCount) FetchAssembling(ctx context.Context, endpoint string) (kms.Assembling, error) {
	at, err := f.StandbyReader.FetchAssembling(ctx, endpoint)
	switch {
	case err != nil || at.KeyID == "":
	case at.CountsRefusal(at.KeyID, f.index):
		f.counted.Store(true)
	case f.counted.Load():
		return kms.Assembling{}, nil
	}
	return at, err
}

// What a custodian gave the standby — a share, a refusal — the standby
// holds by its own count, which ends before the custodian's decision does:
// by the time between its answer to the handshake and the custodian's
// word. What it lets go at the end of its count a custodian does not take
// for a standby started again: it gives nothing more under that decision,
// and the decision's close names what it did. Here the standby's answer to
// each handshake reaches the custodian 300 ms after the standby gave it, so
// that its count ends that much before the custodian's two-second decision
// does, with the custodian's looks every 20 ms in between; between two
// hosts the gap is a few milliseconds, and a look can fall into it.
func TestCustodians_WhatTheStandbyLetsGoAtTheEndOfItsCountIsNotGivenAgain(t *testing.T) {
	const late = 300 * time.Millisecond
	twoSeconds := func(p *Policy) { p.Custody.DecisionSeconds = 2 }
	times := func(kinds []audit_event.Kind, kind audit_event.Kind) int {
		n := 0
		for _, k := range kinds {
			if k == kind {
				n++
			}
		}
		return n
	}
	// The custodian refuses the newest generation: it is in quarantine.
	for name, standby := range map[string]func(StandbyReader) StandbyReader{
		"a refusal, the standby naming its key": nil,
		"a refusal, the standby naming no key once its count ends": func(s StandbyReader) StandbyReader {
			return &forgetsAtItsCount{StandbyReader: s, index: 1}
		},
	} {
		t.Run(name, func(t *testing.T) {
			q, _, gen1 := quarantinedWith(t, twoSeconds)
			q.answerLate.Store(int64(late))
			trigger := *NewWatcher(q.pol, q.outbox, q.clock.Now, nil).Observe()
			ex, err := q.executorWith(1, func(c *Config) {
				if standby != nil {
					c.Standby = standby(c.Standby)
				}
			})
			must(t, err)
			rep, err := ex.Failover(context.Background(), trigger)
			if err != nil || rep.Status != StatusNotCompleted || len(rep.Custody.Released) != 0 || !strings.Contains(rep.Error, "does not vouch for key") {
				t.Fatalf("the custodian's report: %+v, %v", rep, err)
			}
			kinds := kindsIn(q.custodians[0].audit.acts())
			if n := len(kinds); times(kinds, audit_event.KindCrossCloudHandshakeInitiated) != 1 || times(kinds, audit_event.KindKeyReleaseDenied) != 1 ||
				n == 0 || kinds[n-1] != audit_event.KindFailoverNotCompleted {
				t.Fatalf("its audit log %v: one handshake, its refusal, and the close; its log, to its end:\n%s", kinds, logEnd(q.custodians[0].log.String()))
			}
			refused, err := kms.RecordedRefusals(q.custodians[0].audit.Events())
			must(t, err)
			if len(refused) != 1 || string(refused[0].KeyID) != gen1.KeyID {
				t.Fatalf("its refusals on its record: %+v", refused)
			}
		})
	}
	// The custodian's share checks; the standby waits for a second one,
	// which does not come.
	t.Run("a share", func(t *testing.T) {
		q := newQuorum(t, 1.5, -2)
		q.resign(twoSeconds)
		var err error
		q.verifiers, err = q.pol.CustodianVerifiers(simulatedAnchor)
		must(t, err)
		chain := q.compromised()
		q.answerLate.Store(int64(late))
		reports, errs := q.runThen(nil, 1)
		if rep := reports[0]; errs[0] != nil || rep.Status != StatusNotCompleted || fmt.Sprint(rep.Custody.Released) != fmt.Sprint([]string{chain[1].KeyID}) {
			t.Fatalf("the custodian's report: %+v, %v", rep, errs[0])
		}
		kinds := kindsIn(q.custodians[0].audit.acts())
		if n := len(kinds); times(kinds, audit_event.KindCrossCloudHandshakeInitiated) != 1 || times(kinds, audit_event.KindKeyReleaseAuthorized) != 1 ||
			times(kinds, audit_event.KindKeyReleaseDenied) != 0 || n == 0 || kinds[n-1] != audit_event.KindFailoverNotCompleted {
			t.Fatalf("its audit log %v: one handshake, its share, and the close; its log, to its end:\n%s", kinds, logEnd(q.custodians[0].log.String()))
		}
	})
}
