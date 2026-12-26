// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/receipt"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
)

// Under a policy with a quarantine, one generation more is sealed within
// it than a receipt can name stepping back from — as many as whoever can
// change the state the sentinel watches has it seal, without its key. The
// failover is to restore the newest generation older than the quarantine,
// as it does with one generation within it.
func TestCustodians_UnderAQuarantineMoreGenerationsWithinItThanAReceiptNamesSteppedBackFrom(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	q.primaryClock = q.clock.Now
	q.resign(func(p *Policy) {
		p.QuarantineSeconds = int64(drillQuarantine / time.Second)
		c := *p.Custody
		c.DecisionSeconds = 30
		p.Custody = &c
	})
	var err error
	q.verifiers, err = q.pol.CustodianVerifiers(simulatedAnchor)
	must(t, err)
	results := q.sentinel(context.Background())
	gen0 := q.waitChain(1)[0]
	q.pass(drillQuarantine + time.Second)
	within := receipt.MaxSteppedBack + 1
	start := time.Now()
	for i := 1; i <= within; i++ {
		writeModel(t, q.state, fmt.Sprintf("weights v%d", i+1), 1.5, -2)
		q.waitChain(i + 1)
	}
	must(t, os.WriteFile(q.canary, []byte("read by an intruder"), 0o600))
	if res := <-results; res.Outcome != sentinel.OutcomeCompromised {
		t.Fatalf("sentinel %+v", res)
	}
	t.Logf("%d generations sealed within %s, then the compromise", within, time.Since(start).Round(time.Millisecond))
	reports, errs := q.run(1, 3)
	for i, err := range errs {
		if err != nil || reports[i].Status != StatusRestored || reports[i].Genome.KeyID != gen0.KeyID {
			t.Fatalf("custodian %d: %+v %v", []int{1, 3}[i], reports[i], err)
		}
		// Named at once: nothing refused, nothing stepped back from.
		if back := reports[i].Custody.SteppedBack; len(back) != 0 {
			t.Fatalf("custodian %d: the standby stepped back from %+v", []int{1, 3}[i], back)
		}
	}
	if got := q.restored(gen0.KeyID); got != "weights v1" {
		t.Fatalf("restored %q", got)
	}
}
