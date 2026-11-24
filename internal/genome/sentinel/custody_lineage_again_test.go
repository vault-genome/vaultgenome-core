// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// A lineage a custodian gave that could not be judged is asked for again.
// While a chip's maker does not answer, a lineage cannot be held to the
// policy: that says nothing of the lineage, and the custodian — whose word
// stays the same until the sentinel deals to the set it names — was asked
// for it once and never again, so the sentinel went on dealing to the set
// it had left, the machine that was replaced among it, until a custodian
// said another word. It is asked again now, a minute later and not at
// every round; so is one that holds and that the outbox could not keep.
// A lineage refused for what it is, is asked for once for a word, as
// before.
func TestALineageThatCouldNotBeJudgedIsAskedForAgain(t *testing.T) {
	r := newRig(t)
	_, pubs := custodianKeys(t, 4)
	c1, c2, c3 := r.custodian(1, pubs[0]), r.custodian(2, pubs[1]), r.custodian(3, pubs[2])
	reserve := r.custodian(4, pubs[3])
	sets := map[string]InForce{"one": r.in([]string{firstRedealing}, c1, c2, reserve)}
	cfg, lineages := r.told(2, pubs[:3], sets)
	// The makers of the chips are silent until the test says otherwise.
	silent := true
	holds1 := cfg.Custody.SetOf
	cfg.Custody.SetOf = func(raw []byte) (InForce, error) {
		if silent {
			return InForce{}, fmt.Errorf("the acceptance of the member in place 3: %w", tee.ErrUnreachable)
		}
		return holds1(raw)
	}
	s, err := New(cfg)
	must(t, err)
	gen0 := r.sealNext(s, "weights v2")
	r.sayAt(c1, 1, s.ID(), firstRedealing, holds(gen0))
	lineages.put(c1.endpoint(), []byte("one"))
	asked := func() int { return len(lineages.askedOf()) }
	ask := func(when string, want int) {
		t.Helper()
		before := asked()
		s.AskCustodians(context.Background())
		if got := asked() - before; got != want {
			t.Fatalf("%s: the custodian was asked for its lineage %d times, want %d", when, got, want)
		}
	}
	old := func(when string) {
		t.Helper()
		if set := s.inForce(); set[2].Custodian != c3.config().Custodian || len(s.custody.lineage) != 0 {
			t.Fatalf("%s: the sentinel deals to %+v by %v", when, set, s.custody.lineage)
		}
	}

	ask("under a new word", 1)
	old("with the makers silent")
	// Not at every round: the same answer would be fetched and held again.
	ask("at the next round", 0)
	r.clock.advance(LineageAgainAfter - time.Second)
	ask("a second short of the wait", 0)
	// After the wait, and again after the next while the makers stay silent.
	r.clock.advance(time.Second)
	ask("after the wait", 1)
	old("with the makers still silent")
	ask("at the round after that", 0)
	r.clock.advance(LineageAgainAfter)
	silent = false
	ask("after the wait, with the makers answering", 1)
	if set := s.inForce(); set[2].Custodian != reserve.config().Custodian || s.custody.by() != firstRedealing {
		t.Fatalf("with the makers answering the sentinel deals to %+v by %q", set, s.custody.by())
	}
	// Taken, it is asked for no more.
	r.clock.advance(LineageAgainAfter)
	ask("once the lineage is taken", 0)

	// A lineage that holds and that the outbox cannot keep.
	other := newRig(t)
	_, pubs = custodianKeys(t, 4)
	d1, d2 := other.custodian(1, pubs[0]), other.custodian(2, pubs[1])
	other.custodian(3, pubs[2])
	in := other.custodian(4, pubs[3])
	cfg, lineages = other.told(2, pubs[:3], map[string]InForce{"one": other.in([]string{firstRedealing}, d1, d2, in), "junk": {}})
	s, err = New(cfg)
	must(t, err)
	gen0 = other.sealNext(s, "weights v2")
	file := filepath.Join(other.outbox, LineageFile(testPolicySerial))
	must(t, os.Mkdir(file, 0o700))
	other.sayAt(d1, 1, s.ID(), firstRedealing, holds(gen0))
	lineages.put(d1.endpoint(), []byte("one"))
	ask("under a new word, the outbox not to be written", 1)
	ask("at the next round", 0)
	must(t, os.Remove(file))
	other.clock.advance(LineageAgainAfter)
	ask("after the wait, the outbox to be written", 1)
	if set := s.inForce(); set[2].Custodian != in.config().Custodian {
		t.Fatalf("with the outbox to be written the sentinel deals to %+v", set)
	}

	// A lineage refused for what it is, is asked for once for a word,
	// however long the sentinel waits.
	third := newRig(t)
	_, pubs = custodianKeys(t, 3)
	e1 := third.custodian(1, pubs[0])
	third.custodian(2, pubs[1])
	third.custodian(3, pubs[2])
	cfg, lineages = third.told(2, pubs, map[string]InForce{})
	s, err = New(cfg)
	must(t, err)
	gen0 = third.sealNext(s, "weights v2")
	third.sayAt(e1, 1, s.ID(), firstRedealing, holds(gen0))
	lineages.put(e1.endpoint(), []byte("what does not hold"))
	ask("under a new word, a lineage that does not hold", 1)
	third.clock.advance(2 * LineageAgainAfter)
	ask("after the wait, a lineage that was refused for what it is", 0)
}
