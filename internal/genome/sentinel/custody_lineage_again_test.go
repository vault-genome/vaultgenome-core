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

// A lineage a custodian gave that could not be judged is asked for again:
// one that holds and that the outbox could not keep. The custodian's word
// stays the same until the sentinel deals to the set it names, so a
// lineage asked for once and never again left the sentinel dealing to the
// set it had left, the machine that was replaced among it, until a
// custodian said another word. It is asked again a minute later, and not
// at every round. A lineage refused is refused for what it is, and asked
// for once for a word, as before — whatever the refusal says: holding a
// lineage asks no chip's maker (ADR 0042, "What a later reader cannot
// check"), and a refusal that names one is the lineage's own all the same.
func TestALineageThatCouldNotBeJudgedIsAskedForAgain(t *testing.T) {
	r := newRig(t)
	_, pubs := custodianKeys(t, 4)
	c1, c2, c3 := r.custodian(1, pubs[0]), r.custodian(2, pubs[1]), r.custodian(3, pubs[2])
	reserve := r.custodian(4, pubs[3])
	sets := map[string]InForce{"one": r.in([]string{firstRedealing}, c1, c2, reserve)}
	cfg, lineages := r.told(2, pubs[:3], sets)
	// The lineage is refused, the refusal naming a chip's maker that did not
	// answer, until the test says otherwise.
	refused := true
	holds1 := cfg.Custody.SetOf
	cfg.Custody.SetOf = func(raw []byte) (InForce, error) {
		if refused {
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
	old("with the lineage refused")
	ask("at the next round", 0)
	r.clock.advance(2 * LineageAgainAfter)
	ask("after the wait: the refusal is the lineage's own", 0)
	old("with the lineage refused and not asked for again")
	// Under its next word the custodian is asked again.
	refused = false
	r.sayAt(c1, 1, s.ID(), firstRedealing, holds(gen0))
	ask("under the next word", 1)
	if set := s.inForce(); set[2].Custodian != reserve.config().Custodian || s.custody.by() != firstRedealing {
		t.Fatalf("under the next word the sentinel deals to %+v by %q", set, s.custody.by())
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

// meanwhileBook is a book of lineages under which something happens while a
// custodian is asked for its own.
type meanwhileBook struct {
	*lineageBook
	meanwhile func()
}

func (b *meanwhileBook) Lineage(ctx context.Context, endpoint string) ([]byte, error) {
	if happens := b.meanwhile; happens != nil {
		b.meanwhile = nil
		happens()
	}
	return b.lineageBook.Lineage(ctx, endpoint)
}

// A lineage given is given for the re-dealing the custodian's word named then.
// A word that names another re-dealing has the custodian asked at once: one
// that comes after the lineage was judged, and one that comes while it is
// asked for, which that lineage was not given under.
func TestALineageOfAnotherRedealingIsAskedForAtOnce(t *testing.T) {
	for name, tc := range map[string]struct{ meanwhile bool }{
		"a word that comes after it":  {false},
		"a word that comes meanwhile": {true},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			_, pubs := custodianKeys(t, 4)
			c1, c2 := r.custodian(1, pubs[0]), r.custodian(2, pubs[1])
			r.custodian(3, pubs[2])
			reserve := r.custodian(4, pubs[3])
			cfg, lineages := r.told(2, pubs[:3], map[string]InForce{"two": r.in([]string{secondRedealing}, c1, c2, reserve)})
			book := &meanwhileBook{lineageBook: lineages}
			cfg.Custody.Lineage = book
			s, err := New(cfg)
			must(t, err)
			next := func() {
				r.sayAt(c1, 1, s.ID(), secondRedealing, nil)
				s.askPlace(t.Context(), 0)
			}
			if tc.meanwhile {
				book.meanwhile = next
			}
			r.sayAt(c1, 1, s.ID(), firstRedealing, nil)
			lineages.put(c1.endpoint(), []byte("one that does not hold"))
			s.AskCustodians(t.Context())
			if n := len(lineages.askedOf()); n != 1 || s.custody.by() != "" {
				t.Fatalf("under the first word: asked %d times, and it deals by %q", n, s.custody.by())
			}
			if !tc.meanwhile {
				next()
			}
			lineages.put(c1.endpoint(), []byte("two"))
			s.AskCustodians(t.Context())
			if n := len(lineages.askedOf()); n != 2 || s.custody.by() != secondRedealing || s.inForce()[2].Custodian != reserve.config().Custodian {
				t.Fatalf("under a word that names another re-dealing: asked %d times, and it deals by %q to %+v", n, s.custody.by(), s.inForce())
			}
		})
	}
}

// A sentinel that runs asks how its set came to be beside the words: it comes
// to deal to the set in force by itself.
func TestRunLearnsTheSetInForce(t *testing.T) {
	r := newRig(t)
	_, pubs := custodianKeys(t, 4)
	c1, c2 := r.custodian(1, pubs[0]), r.custodian(2, pubs[1])
	r.custodian(3, pubs[2])
	reserve := r.custodian(4, pubs[3])
	cfg, lineages := r.told(2, pubs[:3], map[string]InForce{"one": r.in([]string{firstRedealing}, c1, c2, reserve)})
	cfg.Clock, cfg.Interval, cfg.Settle = nil, 5*time.Millisecond, 10*time.Millisecond
	s, err := New(cfg)
	must(t, err)
	r.sayAt(c1, 1, s.ID(), firstRedealing, nil)
	lineages.put(c1.endpoint(), []byte("one"))
	runs(t, s)
	within(t, "the set in force to be the one the lineage shows", func() bool { return s.inForce()[2].Custodian == reserve.config().Custodian })
}
