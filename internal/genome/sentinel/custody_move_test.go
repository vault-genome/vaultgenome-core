// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"context"
	"errors"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
)

// moved is a sentinel that sealed generation 0 for the policy's set and
// has moved to the set the first re-dealing left — custodian three lost,
// the first machine of the reserve in its place —, by the asking in which
// custodian one gave the lineage that shows it. The state has not changed.
type moved struct {
	r        *rig
	cfg      Config
	s        *Sentinel
	gen0     SealRecord
	reserve  *testCustodian
	standing []*escrow.PrivateKey
	pubs     []escrow.PublicKey
}

func newMoved(t *testing.T) moved {
	t.Helper()
	r := newRig(t)
	standing, pubs := custodianKeys(t, 4)
	c1, c2 := r.custodian(1, pubs[0]), r.custodian(2, pubs[1])
	r.custodian(3, pubs[2])
	reserve := r.custodian(4, pubs[3])
	sets := map[string]InForce{"one": r.in([]string{firstRedealing}, c1, c2, reserve)}
	cfg, lineages := r.told(2, pubs[:3], sets)
	s, err := New(cfg)
	must(t, err)
	gen0 := r.sealNext(s, "weights v2")
	r.tickFor(s, 4*time.Second)
	if n := len(r.chain()); n != 1 {
		t.Fatalf("a state that stays, with no move, sealed anew: %d generations", n)
	}
	r.sayAt(c1, 1, s.ID(), firstRedealing, holds(gen0))
	r.sayAt(c2, 2, s.ID(), firstRedealing, holds(gen0))
	lineages.put(c1.endpoint(), []byte("one"))
	s.AskCustodians(context.Background())
	if set := s.inForce(); set[2].Custodian != reserve.config().Custodian {
		t.Fatalf("the set the sentinel deals to: %+v", set)
	}
	return moved{r: r, cfg: cfg, s: s, gen0: gen0, reserve: reserve, standing: standing, pubs: pubs}
}

// sealedAnew holds the chain to generation 1 being the state of generation
// 0 sealed anew for the set the first re-dealing left, the share of place
// three dealt to the key named, and returns it.
func (m moved) sealedAnew(to escrow.PublicKey) SealRecord {
	m.r.t.Helper()
	chain := m.r.chain()
	if len(chain) != 2 {
		m.r.t.Fatalf("the chain has %d generations: the state sealed anew for the set the re-dealing left was to be the second", len(chain))
	}
	gen1 := chain[1]
	if gen1.Custody.InForce != firstRedealing || gen1.PayloadSHA256 != m.gen0.PayloadSHA256 {
		m.r.t.Fatalf("generation 1 names the set of %q and payload %s; the state of generation 0 (%s), dealt to the set of %q, was to be", gen1.Custody.InForce, gen1.PayloadSHA256, m.gen0.PayloadSHA256, firstRedealing)
	}
	set := m.s.inForce()
	if got, want := machinesOf(gen1), []string{set[0].Custodian, set[1].Custodian, m.reserve.config().Custodian}; !slices.Equal(got, want) {
		m.r.t.Fatalf("generation 1 names the machines %v; the set the re-dealing left is %v", got, want)
	}
	if got := gen1.Custody.Custodians[2].EscrowKey; got != escrow.KeyTag(to) {
		m.r.t.Fatalf("generation 1, the share of place three is dealt to %s, want %s", got, escrow.KeyTag(to))
	}
	return gen1
}

// Once the sentinel deals to the set a re-dealing left, the state it
// holds is sealed anew for that set, though it has not changed (finding
// A3-4). A generation dealt to the set before may be held by fewer
// machines of one sharing than the threshold once the set changed — one
// still being dealt anew when a dealer of it was lost —, and nothing but
// the next seal would deal the newest state to the set in force. It waits
// for one asking of that set: the machine that came in answers, and its
// share goes to the key its word offers, not to its escrow key in the
// policy. Once, and not again while the set and the state stay.
func TestTheStateIsSealedAnewForTheSetARedealingLeft(t *testing.T) {
	m := newMoved(t)
	m.r.tickFor(m.s, 2*time.Second)
	if n := len(m.r.chain()); n != 1 {
		t.Fatalf("sealed anew before the set that came in was asked: %d generations", n)
	}
	key3 := m.r.sayAt(m.reserve, 3, m.s.ID(), firstRedealing, nil)
	m.s.AskCustodians(context.Background())
	m.r.tickFor(m.s, 2*time.Second)
	gen1 := m.sealedAnew(key3.PublicKey())
	if _, err := m.r.openWith(gen1, key3); err != nil {
		t.Fatalf("the machine that came in cannot open its share of generation 1 with the key its word offers: %v", err)
	}
	if _, err := m.r.openWith(gen1, m.standing[3]); !errors.Is(err, escrow.ErrNoShare) {
		t.Fatalf("its escrow key in the policy on generation 1: %v", err)
	}
	m.r.tickFor(m.s, 4*time.Second)
	if n := len(m.r.chain()); n != 2 {
		t.Fatalf("sealed anew again, the set and the state as they were: %d generations", n)
	}
}

// A machine that came in and does not answer the asking holds the state
// sealed anew for its set by its escrow key in the policy, as any share
// of a custodian whose word the sentinel does not hold: the asking was
// had, and the state waits no longer.
func TestTheStateIsSealedAnewForTheSetAfterTheAskingTheMachineThatCameInDidNotAnswer(t *testing.T) {
	m := newMoved(t)
	m.s.AskCustodians(context.Background())
	m.r.tickFor(m.s, 2*time.Second)
	gen1 := m.sealedAnew(m.pubs[3])
	if _, err := m.r.openWith(gen1, m.standing[3]); err != nil {
		t.Fatalf("the machine that came in cannot open its share of generation 1 with its escrow key: %v", err)
	}
}

// A state that changes as the sentinel moves is sealed by the seal of a
// changed state once it has settled, to the set in force — that one
// generation, and none sealed anew of a state still changing.
func TestAStateThatChangesAsTheSentinelMovesIsSealedOnceForTheSetInForce(t *testing.T) {
	m := newMoved(t)
	m.s.AskCustodians(context.Background())
	write(t, filepath.Join(m.r.state, "adapter.safetensors"), "weights v3")
	m.r.tickFor(m.s, 0)
	if n := len(m.r.chain()); n != 1 {
		t.Fatalf("a state still changing was sealed: %d generations", n)
	}
	m.r.tickFor(m.s, 4*time.Second)
	chain := m.r.chain()
	if len(chain) != 2 || chain[1].PayloadSHA256 == m.gen0.PayloadSHA256 || chain[1].Custody.InForce != firstRedealing {
		t.Fatalf("after the state settled, the chain: %d generations, the newest %+v", len(chain), chain[len(chain)-1])
	}
}

// A sentinel stopped after it moved, before the state was sealed anew for
// the set, and started again, reads the set from its outbox; after its
// first asking it seals the state anew for that set.
func TestStartedAgainAfterAMoveTheSentinelSealsAnewForTheSetItKeeps(t *testing.T) {
	m := newMoved(t)
	again, err := New(m.cfg)
	must(t, err)
	if set := again.inForce(); set[2].Custodian != m.reserve.config().Custodian {
		t.Fatalf("started again, the sentinel deals to %+v", set)
	}
	m.r.tickFor(again, 2*time.Second)
	if n := len(m.r.chain()); n != 1 {
		t.Fatalf("started again, sealed before its first asking: %d generations", n)
	}
	again.AskCustodians(context.Background())
	m.r.tickFor(again, 2*time.Second)
	m.sealedAnew(m.pubs[3])
}

// underTheNextPolicy is cfg under another policy, of that serial and
// digest, its custodians those named, or cfg's when none is.
func underTheNextPolicy(cfg Config, serial uint64, digest string, custodians ...CustodianConfig) Config {
	next := cfg
	custody := *cfg.Custody
	custody.PolicySerial, custody.PolicySHA256 = serial, digest
	if custodians != nil {
		custody.Custodians = custodians
	}
	next.Custody = &custody
	return next
}

// Under the operator's next policy the sentinel deals to that policy's own
// set, and a record of the policy before names a set of that policy (ADR
// 0042, decision 4). A next policy that names another machine in a place
// has the state sealed anew for its set, after the first asking of the
// sentinel started under it, and not again. A policy is named by its serial
// and digest, and another in either is another policy.
func TestUnderANextPolicyThatNamesAnotherMachineTheStateIsSealedAnewForItsSet(t *testing.T) {
	for name, under := range map[string]struct {
		serial uint64
		digest string
	}{
		"the next policy":                 {testPolicySerial + 1, strings.Repeat("cd", 32)},
		"another digest, the same serial": {testPolicySerial, strings.Repeat("cd", 32)},
		"another serial, the same digest": {testPolicySerial + 1, testPolicySHA256},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			_, pubs := custodianKeys(t, 4)
			cfg := r.custody(2, pubs[:3])
			s, err := New(cfg)
			must(t, err)
			gen0 := r.sealNext(s, "weights v2")
			set := slices.Clone(cfg.Custody.Custodians)
			set[2] = r.custodian(4, pubs[3]).config()
			started, err := New(underTheNextPolicy(cfg, under.serial, under.digest, set...))
			must(t, err)
			r.tickFor(started, 2*time.Second)
			if n := len(r.chain()); n != 1 {
				t.Fatalf("started under the next policy, sealed before its first asking: %d generations", n)
			}
			started.AskCustodians(context.Background())
			r.tickFor(started, 2*time.Second)
			chain := r.chain()
			if len(chain) != 2 {
				t.Fatalf("under the next policy the chain has %d generations: the state sealed anew for its set was to be the second", len(chain))
			}
			c, want := chain[1].Custody, []string{set[0].Custodian, set[1].Custodian, set[2].Custodian}
			if chain[1].PayloadSHA256 != gen0.PayloadSHA256 || c.PolicySerial != under.serial || c.PolicySHA256 != under.digest || c.InForce != "" || !slices.Equal(machinesOf(chain[1]), want) {
				t.Fatalf("generation 1: payload %s (generation 0's %s), policy %d %s, the set by %q, the machines %v (want %v)",
					chain[1].PayloadSHA256, gen0.PayloadSHA256, c.PolicySerial, c.PolicySHA256, c.InForce, machinesOf(chain[1]), want)
			}
			r.tickFor(started, 4*time.Second)
			if n := len(r.chain()); n != 2 {
				t.Fatalf("sealed anew again under the next policy, the state as it was: %d generations", n)
			}
		})
	}
	// So does a next policy of one place more, the machines of the record
	// in the places before it.
	r := newRig(t)
	_, pubs := custodianKeys(t, 4)
	cfg := r.custody(2, pubs[:3])
	s, err := New(cfg)
	must(t, err)
	gen0 := r.sealNext(s, "weights v2")
	set := append(slices.Clone(cfg.Custody.Custodians), r.custodian(4, pubs[3]).config())
	started, err := New(underTheNextPolicy(cfg, testPolicySerial+1, strings.Repeat("cd", 32), set...))
	must(t, err)
	started.AskCustodians(context.Background())
	r.tickFor(started, 2*time.Second)
	if chain := r.chain(); len(chain) != 2 || chain[1].PayloadSHA256 != gen0.PayloadSHA256 || len(chain[1].Custody.Custodians) != 4 {
		t.Fatalf("under a next policy of a fourth place: %d generations, the newest dealt to %d places", len(chain), len(chain[len(chain)-1].Custody.Custodians))
	}
}

// A next policy whose set has, place by place, the machines the newest
// record names — the policy's own set before, or the set a re-dealing left
// with the state sealed anew for it — holds that state: nothing is sealed
// anew under it (ADR 0042, decision 4).
func TestUnderANextPolicyOfTheMachinesTheNewestRecordNamesNothingIsSealedAnew(t *testing.T) {
	t.Run("the policy's own set before", func(t *testing.T) {
		r := newRig(t)
		_, pubs := custodianKeys(t, 3)
		cfg := r.custody(2, pubs)
		s, err := New(cfg)
		must(t, err)
		r.sealNext(s, "weights v2")
		started, err := New(underTheNextPolicy(cfg, testPolicySerial+1, strings.Repeat("cd", 32)))
		must(t, err)
		started.AskCustodians(context.Background())
		r.tickFor(started, 4*time.Second)
		if n := len(r.chain()); n != 1 {
			t.Fatalf("under a next policy of the same machines in their places: %d generations", n)
		}
	})
	t.Run("the set a re-dealing left", func(t *testing.T) {
		m := newMoved(t)
		m.s.AskCustodians(context.Background())
		m.r.tickFor(m.s, 2*time.Second)
		m.sealedAnew(m.pubs[3])
		started, err := New(underTheNextPolicy(m.cfg, testPolicySerial+1, strings.Repeat("cd", 32), m.s.inForce()...))
		must(t, err)
		started.AskCustodians(context.Background())
		m.r.tickFor(started, 4*time.Second)
		if n := len(m.r.chain()); n != 2 {
			t.Fatalf("under a next policy whose custodians are the set the re-dealing left: %d generations", n)
		}
	})
}
