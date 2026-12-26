// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
)

// ChainGiver asks a machine for its copies of chains (HTTPCarrier).
type ChainGiver interface {
	Chains(ctx context.Context, to Custodian) ([]ChainFiles, error)
	ChainFile(ctx context.Context, to Custodian, sentinelID, name string) ([]byte, error)
}

// ChainsTake is how a copy takes the chains dealers keep a copy of
// (ChainCopy.TakeFrom): the policy the taker is under — the chains closed
// before it are taken (Policy.sealedBefore), under the policies before it, and
// its own are not: those the taker tends itself —; the operator's key and its
// ID, which every policy of those chains is signed under; and how long each
// dealer is waited for.
type ChainsTake struct {
	Policy      Policy
	Operator    crypto.SuitePublicKey
	OperatorKID string
	Wait        time.Duration
	// Meanwhile is what the taker does while it waits for the dealers: the
	// copy takes what came once the wait is over.
	Meanwhile Meanwhile
	// Say says a thing once for as long as it stays what it is: what a
	// dealer gave and the copy does not hold.
	Say func(key, what, why string)
}

// given is what one dealer gave in one asking: the chains it keeps a copy
// of, each with the files of it that were asked and came; or why its list
// did not come.
type given struct {
	chains []givenFiles
	err    error
}

// givenFiles is one chain a dealer keeps a copy of, by the files of it that
// came, and what did not.
type givenFiles struct {
	ch    ChainFiles
	files map[string][]byte
	errs  []error
}

// TakeFrom has the copy take, from the dealers named, the chains before the
// taker's policy that they keep a copy of, as ADR 0042, decision 6 has one
// holder of a copy give another. Every dealer is asked at once, and waited
// for no longer than t.Wait for all of it together, as a round of a
// re-dealing waits on its members (Replacements.Round): a dealer that
// answers slowly, or not at all, costs the taking that time and no more,
// and keeps nothing of the others from coming; one whose time ran out is
// asked nothing more; and the taker does what t.Meanwhile has it do while
// it waits. Of each chain it asks for its policies, the few it
// was tended under; for those of its records the copy does not hold yet,
// which may be thousands; and for its heartbeat, which goes on changing.
// What did not come comes with the next taking, which asks only for what
// still is not here. Then it takes what came, dealer by dealer (take), and
// says whether it took a policy. An error says what did not come.
func (c *ChainCopy) TakeFrom(ctx context.Context, giver ChainGiver, dealers []Custodian, t ChainsTake) (bool, error) {
	got := make([]given, len(dealers))
	var asking sync.WaitGroup
	for i, from := range dealers {
		asking.Go(func() {
			dctx, cancel := context.WithTimeout(ctx, t.Wait)
			defer cancel()
			got[i] = c.ask(dctx, giver, from, t.Policy)
		})
	}
	t.Meanwhile.Wait(asking.Wait)
	var errs []error
	took := false
	for _, g := range got {
		if g.err != nil {
			errs = append(errs, g.err)
			continue
		}
		for _, gf := range g.chains {
			ok, err := c.take(gf, t)
			took = took || ok
			if err != nil {
				errs = append(errs, err)
			}
		}
	}
	return took, errors.Join(errs...)
}

// ask asks one dealer, under ctx, for what TakeFrom takes of its chains: of
// those closed before p.
func (c *ChainCopy) ask(ctx context.Context, giver ChainGiver, from Custodian, p Policy) given {
	list, err := giver.Chains(ctx, from)
	if err != nil {
		return given{err: err}
	}
	var g given
	for _, ch := range list {
		if !p.sealedBefore(ch.Sentinel) {
			continue
		}
		held := map[string]bool{}
		if have, err := c.Files(ch.Sentinel); err == nil {
			for _, name := range have {
				held[name] = strings.HasPrefix(name, "gen-")
			}
		}
		gf := givenFiles{ch: ch, files: map[string][]byte{}}
		for _, name := range ch.Files {
			takes := strings.HasPrefix(name, "policy-") || strings.HasPrefix(name, "gen-") || name == sentinel.HeartbeatFile
			if !takes || held[name] {
				continue
			}
			if ctx.Err() != nil {
				gf.errs = append(gf.errs, fmt.Errorf("failover: %s gave no more of the chain of %s in the time for an answer: %w", from.SigningKeyID, ch.Sentinel, ctx.Err()))
				break
			}
			raw, err := giver.ChainFile(ctx, from, ch.Sentinel, name)
			if err != nil {
				gf.errs = append(gf.errs, err)
				continue
			}
			gf.files[name] = raw
		}
		g.chains = append(g.chains, gf)
	}
	return g
}

// take takes into the copy what a dealer gave of one chain: its policies
// first — of those, the ones the operator signed of a serial before the
// taker's that sealed that chain (Policy.sealsChain); a policy of another
// serial or sentinel is one the dealer tended that chain beside, and is none
// of this —, then, under the newest of them, its records and its heartbeat,
// each held to the sentinel as that policy names it, and to the turn of the
// chain where it has one (Policy.of). It says whether it took a policy. What
// the dealer did not give is said; what it gave and the copy does not hold is
// said once (t.Say), and not asked for again at this taking: the dealer gave
// it as it holds it.
func (c *ChainCopy) take(gf givenFiles, t ChainsTake) (bool, error) {
	ch := gf.ch
	say := func(name, why string) {
		if t.Say != nil {
			t.Say("chain "+ch.Sentinel+" "+name, "a file given of a chain before this policy is not taken", why)
		}
	}
	var before *Policy
	for _, name := range ch.Files {
		raw, ok := gf.files[name]
		if !ok || !strings.HasPrefix(name, "policy-") {
			continue
		}
		p, err := Parse(raw, t.Operator, t.OperatorKID)
		if err != nil {
			say(name, err.Error())
			continue
		}
		if p.Serial >= t.Policy.Serial || !p.sealsChain(ch.Sentinel) {
			continue
		}
		if p.NamesFleet() {
			err = t.Policy.sameRing(p)
		}
		if err == nil {
			p, err = c.AdoptPolicy(ch.Sentinel, raw, t.Operator, t.OperatorKID, t.Policy.Serial)
		}
		if err != nil {
			say(name, err.Error())
			continue
		}
		if before == nil || p.Serial > before.Serial {
			before = &p
		}
	}
	if before == nil {
		return false, errors.Join(gf.errs...)
	}
	pub, turn, err := before.of(ch.Sentinel)
	if err != nil {
		return false, errors.Join(append(gf.errs, err)...)
	}
	for _, name := range ch.Files {
		raw, ok := gf.files[name]
		if !ok {
			continue
		}
		var err error
		switch {
		case strings.HasPrefix(name, "gen-"):
			err = c.AdoptRecord(ch.Sentinel, name, raw, pub, turn)
		case name == sentinel.HeartbeatFile:
			err = c.AdoptHeartbeat(ch.Sentinel, raw, pub, turn)
		default:
			continue
		}
		if err != nil {
			say(name, err.Error())
		}
	}
	return true, errors.Join(gf.errs...)
}
