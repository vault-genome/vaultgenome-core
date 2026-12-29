// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
)

// The standby takes a custodian's share, and its answer is lost on the way;
// or the token itself is, and the standby never had it. Either way the
// release is on the custodian's audit log, so neither its own log nor its
// report says that nothing was released: the log says that no answer came,
// and the report names the key, once. Until a receipt names its release the
// custodian comes again, under the same decision (ADR 0042, decision 5), and
// the restore is confirmed by a release that the standby took.
func TestCustodians_AShareWhoseAnswerIsLost(t *testing.T) {
	const unanswered = "this custodian released its share, and the standby did not say that it took it"
	for name, c := range map[string]struct {
		lost    func(q *quorum) *atomic.Int64
		nowhere int // tokens that never came to the standby
	}{
		"the answer is lost": {func(q *quorum) *atomic.Int64 { return &q.answersLost }, 0},
		"the token is lost":  {func(q *quorum) *atomic.Int64 { return &q.tokensLost }, 1},
	} {
		t.Run(name, func(t *testing.T) {
			q := newQuorum(t, 1.5, -2)
			chain := q.compromised()
			log := func() string { return q.custodians[0].log.String() }
			c.lost(q).Store(1)
			reports, errs := q.runThen(func() {
				q.until("custodian one's word on a release that no answer came to", func() bool { return strings.Contains(log(), unanswered) })
				q.until("custodian one's share at the standby", func() bool { took, _ := q.tokensCame(); return len(took) > 0 })
				others, errs := q.run(2)
				if must(t, errs[0]); others[0].Status != StatusRestored {
					t.Errorf("custodian two: %+v", others[0])
				}
			}, 1)
			must(t, errs[0])
			rep := reports[0]
			if rep.Status != StatusRestored || rep.Genome == nil || rep.Genome.KeyID != chain[1].KeyID || rep.Custody.ShareUsed == nil || !*rep.Custody.ShareUsed {
				t.Fatalf("custodian one's report %+v", rep)
			}
			if got := rep.Custody.Released; len(got) != 1 || string(got[0]) != chain[1].KeyID {
				t.Fatalf("custodian one's report names as released %v, want key %s once", got, chain[1].KeyID)
			}
			if n := strings.Count(log(), unanswered); n != 1 || strings.Contains(log(), "no share released") {
				t.Fatalf("custodian one said %d times that no answer came:\n%s", n, log())
			}
			if n := kindsOf(q.custodians[0])[audit_event.KindFailoverDecided]; n != 1 {
				t.Fatalf("custodian one decided %d times", n)
			}
			// Custodian two's token is one of those the standby took; the
			// others are custodian one's, every release but the token lost.
			took, refused := q.tokensCame()
			var its []string
			for _, rel := range q.releasesOf(1) {
				if slices.Contains(took, string(rel.TokenID)) {
					its = append(its, string(rel.TokenID))
				}
			}
			if n := len(q.releasesOf(1)); len(refused) != 0 || len(its) == 0 || len(its) != len(took)-1 || len(its) != n-c.nowhere {
				t.Fatalf("custodian one released its share %d times; the standby took the tokens %v, %v of them its own, and refused %v", n, took, its, refused)
			}
			if by := q.restoreOf(1).TokenID; !slices.Contains(its, by) {
				t.Fatalf("the restore is confirmed by the release %s; the standby took %v of custodian one", by, its)
			}
		})
	}
}
