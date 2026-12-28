// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"log/slog"

	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/kept"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/replace"
)

// InheritedRedealings are the re-dealings this machine keeps of a policy
// before p that p inherits (ADR 0042, decisions 4 and 8; the models
// redeal-next-policy*.pv): after a failover the operator signs the next
// policy, and what a re-dealing made under the one before is what a
// failover under the next must release. Each stood for this machine — the
// step it gives of it, as a member of the set it left
// (replace.Member.Standing) — and holds to p as replace.Named.Inherited
// holds it: the set it left is p's custodians, each in its place, and its
// statements are held to the machines p names there, under machines. One
// that does not hold is said, and left out: what it made is no share
// under p. me is this machine's signing key ID.
func InheritedRedealings(p Policy, machines MachineVerifiers, store *kept.Store, me string, log *slog.Logger) ([]string, error) {
	if p.Custody == nil || store == nil {
		return nil, nil
	}
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	all, err := store.Redealings()
	if err != nil {
		return nil, err
	}
	named := p.Named(machines)
	var out []string
	for _, r := range all {
		// A re-dealing of p itself is p's own, and none to inherit.
		if r.PolicySerial >= p.Serial {
			continue
		}
		var place uint32
		for _, s := range r.To {
			if s.ID == me {
				place = s.Place
			}
		}
		k, err := store.Of(r)
		if err != nil {
			return nil, err
		}
		// None, when this machine is no member of the set it left, or the
		// re-dealing does not stand for it.
		step, err := replace.Member{Redealing: r, Place: place, Kept: k}.Standing()
		if err != nil {
			continue
		}
		if err := named.Inherited(step); err != nil {
			log.Info("a re-dealing of a policy before this one is not this policy's: what it made is no share under it",
				slog.String("redealing", r.ID()), slog.Uint64("its_policy_serial", r.PolicySerial), slog.String("reason", err.Error()))
			continue
		}
		out = append(out, r.ID())
	}
	return out, nil
}

// shownBefore says whether a lineage a machine was shown when it came into a
// set is of a policy before the one with that serial: every re-dealing of
// it under an earlier one. It is that policy's: the operator's next policy
// names its own set — the one the re-dealings it inherits leave —, and the
// lineage of a machine under it begins at that set. Such a lineage is held
// to no later policy, and shows no set to have been in force under one.
func shownBefore(l replace.Lineage, serial uint64) bool {
	if len(l.Steps) == 0 {
		return false
	}
	for _, s := range l.Steps {
		if s.Redealing.PolicySerial >= serial {
			return false
		}
	}
	return true
}
