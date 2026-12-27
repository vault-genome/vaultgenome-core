// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"testing"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
)

// The keeper a custodian's host makes for a failover reads the custodian's
// log as the failover has it (Holder.ReadOn), and takes no pass. What its
// policy came to inherit during the run — a replacement of the policy before
// that came to stand for the machine only under this one — it takes then, as
// the keeper that tends takes it at its passes (inheritNow): the shares that
// replacement made are what this custodian holds of its generations, and
// what it releases of them.
func TestKeeper_TheFailoversKeeperTakesWhatItsPolicyCameToInheritInTheRun(t *testing.T) {
	t.Parallel()
	x, was, r, gens, _, _ := unfinished(t, standsForTheNewcomer(t))
	x.nextPolicyOf(r.To)
	members := x.startedAgain(was)
	keyIDs := []string{gens[0].KeyID, gens[1].KeyID}
	done := false
	for rounds := 0; rounds < 20 && !done; rounds++ {
		for _, m := range members {
			x.round(m, r)
		}
		done = true
		for _, m := range members {
			done = done && x.stands(m, r, keyIDs...)
		}
	}
	if !done {
		t.Fatal("under the next policy the replacement did not stand for the three, its generations in force, in 20 rounds")
	}
	for _, m := range members {
		x.round(m, r)
		tend(t, m.keeper)
	}
	for _, m := range members {
		// Made as the host makes it beside the keeper that tends: on that
		// keeper's configuration — given nothing the policy inherits, and the
		// way to ask —, reading nothing of the log until the failover gives
		// it, and keeping no copy.
		cfg := m.keeper.cfg
		cfg.Journal = func(act func([]audit_event.AuditEvent, func(audit_event.Kind, []byte) error) error) error {
			return act(nil, nil)
		}
		cfg.CopyTo = nil
		held, err := NewKeeper(cfg)
		must(t, err)
		must(t, held.ReadOn(m.c.audit.Events()))
		for _, g := range gens {
			tends, err := m.keeper.Redealt(g.KeyID)
			must(t, err)
			got, err := held.Redealt(g.KeyID)
			must(t, err)
			if len(tends.Shares) != 1 || tends.Unopened != nil {
				t.Fatalf("%s: the keeper that tends holds %d shares the replacement made of generation %d (%v)", m.c.kid, len(tends.Shares), g.Generation, tends.Unopened)
			}
			if len(got.Shares) != 1 || got.Unopened != nil || got.Of[0].ID() != tends.Of[0].ID() {
				t.Fatalf("%s: the failover's keeper holds %d shares the replacement made of generation %d (%v); the keeper that tends holds the one of the sharing %.12s",
					m.c.kid, len(got.Shares), g.Generation, got.Unopened, tends.Of[0].ID())
			}
		}
	}
}
