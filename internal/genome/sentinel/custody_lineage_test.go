// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
)

// lineageBook is what the custodians give when they are asked how their
// set came to be: for each endpoint the lineage it gives, or no answer.
type lineageBook struct {
	mu      sync.Mutex
	lineage map[string][]byte
	asked   []string
}

func (b *lineageBook) Lineage(_ context.Context, endpoint string) ([]byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.asked = append(b.asked, endpoint)
	if raw, ok := b.lineage[endpoint]; ok {
		return raw, nil
	}
	return nil, errors.New("no answer")
}

func (b *lineageBook) put(endpoint string, raw []byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.lineage[endpoint] = raw
}

func (b *lineageBook) askedOf() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return slices.Clone(b.asked)
}

// Re-dealings of the test, by the IDs a lineage names them by.
var (
	firstRedealing  = strings.Repeat("1", 64)
	secondRedealing = strings.Repeat("2", 64)
)

// told is the rig's configuration with custodians whose escrow keys in the
// policy are pubs, told of a set in force: what a custodian gives for a
// lineage is held to the sets the test names, by the lineage's bytes, and
// to nothing else.
func (r *rig) told(threshold int, pubs []escrow.PublicKey, sets map[string]InForce) (Config, *lineageBook) {
	r.t.Helper()
	cfg := r.custody(threshold, pubs)
	book := &lineageBook{lineage: map[string][]byte{}}
	cfg.Custody.Lineage = book
	cfg.Custody.SetOf = func(raw []byte) (InForce, error) {
		in, ok := sets[string(raw)]
		if !ok {
			return InForce{}, errors.New("the lineage does not hold")
		}
		return in, nil
	}
	// The set a lineage shows when it is read and not held again: of the
	// test's lineages, the same set.
	cfg.Custody.SetTaken = func(raw []byte) (InForce, error) {
		in, ok := sets[string(raw)]
		if !ok {
			return InForce{}, errors.New("the lineage shows no set")
		}
		return in, nil
	}
	return cfg, book
}

// in is the set of the rig's custodians given, in their places.
func (r *rig) in(redealings []string, custodians ...*testCustodian) InForce {
	out := InForce{Redealings: redealings}
	for _, c := range custodians {
		out.Custodians = append(out.Custodians, c.config())
	}
	return out
}

// sayAt has custodian c answer, from now on, with a word of the place it
// has in the set in force, naming the re-dealing that set came by.
func (r *rig) sayAt(c *testCustodian, place uint32, sid, inForce string, held []HeldShare) *escrow.PrivateKey {
	r.t.Helper()
	w := c.word(sid, held, nil)
	w.Index, w.InForce = place, inForce
	r.book().put(c.endpoint(), c.said(w))
	return c.offered[len(c.offered)-1]
}

// A sentinel deals to the set in force. A custodian's word names the
// re-dealing its set came by; the sentinel does not know it, asks that
// custodian how its set came to be, holds what it is given to the policy,
// keeps it in its outbox, and from then on deals to the set it shows: the
// machine that came in, in place three, is asked for its word, and its
// share goes to its escrow key in the policy until it gives one. A word
// that names a re-dealing the sentinel knows has it ask nothing. Started
// again, it reads the lineage from its outbox and deals to that set.
func TestTheSentinelDealsToTheSetALineageShowsInForce(t *testing.T) {
	r := newRig(t)
	standing, pubs := custodianKeys(t, 4)
	c1, c2, c3 := r.custodian(1, pubs[0]), r.custodian(2, pubs[1]), r.custodian(3, pubs[2])
	reserve := r.custodian(4, pubs[3])
	sets := map[string]InForce{"one": r.in([]string{firstRedealing}, c1, c2, reserve)}
	cfg, lineages := r.told(2, pubs[:3], sets)
	s, err := New(cfg)
	must(t, err)
	gen0 := r.sealNext(s, "weights v2")
	if h := r.heartbeat(); h.Custody.InForce != "" || h.Custody.Holders[2].Custodian != c3.config().Custodian {
		t.Fatalf("before any lineage the heartbeat names %+v", h.Custody)
	}
	if gen0.Custody.InForce != "" {
		t.Fatalf("generation 0, dealt to the policy's custodians, names the set of %q", gen0.Custody.InForce)
	}
	// The record names the set it is dealt to itself, the machine in each
	// place: here the policy's custodians.
	if got, want := machinesOf(gen0), []string{c1.config().Custodian, c2.config().Custodian, c3.config().Custodian}; !slices.Equal(got, want) {
		t.Fatalf("generation 0 names the machines %v; the policy's are %v", got, want)
	}

	// Custodian three is lost; one and two say that their set came by the
	// first re-dealing.
	key1 := r.sayAt(c1, 1, s.ID(), firstRedealing, holds(gen0))
	key2 := r.sayAt(c2, 2, s.ID(), firstRedealing, holds(gen0))
	lineages.put(c1.endpoint(), []byte("one"))
	s.AskCustodians(context.Background())
	if asked := lineages.askedOf(); !slices.Equal(asked, []string{c1.endpoint()}) {
		t.Fatalf("the custodians asked for their lineage: %v", asked)
	}
	kept, err := os.ReadFile(filepath.Join(r.outbox, LineageFile(testPolicySerial)))
	must(t, err)
	if string(kept) != "one" {
		t.Fatalf("the outbox keeps %q as the lineage", kept)
	}
	if set := s.inForce(); set[2].Custodian != reserve.config().Custodian || set[0].Custodian != c1.config().Custodian {
		t.Fatalf("the set the sentinel deals to: %+v", set)
	}
	gen1 := r.sealNext(s, "weights v3")
	if gen1.Custody.InForce != firstRedealing {
		t.Fatalf("generation 1 names the set of %q", gen1.Custody.InForce)
	}
	// And the machines of the set the re-dealing left: the machine of the
	// reserve in place three.
	if got, want := machinesOf(gen1), []string{c1.config().Custodian, c2.config().Custodian, reserve.config().Custodian}; !slices.Equal(got, want) {
		t.Fatalf("generation 1 names the machines %v; the set the re-dealing left is %v", got, want)
	}
	want := []string{escrow.KeyTag(key1.PublicKey()), escrow.KeyTag(key2.PublicKey()), escrow.KeyTag(pubs[3])}
	for i, m := range gen1.Custody.Custodians {
		if m.EscrowKey != want[i] {
			t.Fatalf("generation 1, share %d is dealt to %s, want %s", i+1, m.EscrowKey, want[i])
		}
	}
	// The machine that came in opens its share with its escrow key, and with
	// custodian one's it gives the payload; the share of place three is
	// none of custodian three's.
	if _, err := r.openWith(gen1, standing[3]); err != nil {
		t.Fatalf("the machine that came in cannot open its share of generation 1: %v", err)
	}
	if _, err := r.openWith(gen1, standing[2]); !errors.Is(err, escrow.ErrNoShare) {
		t.Fatalf("custodian three's escrow key on generation 1: %v", err)
	}
	payload, err := r.openByShares(gen1, key1, standing[3])
	must(t, err)
	if !strings.Contains(string(payload), "weights v3") {
		t.Fatal("custodian one's share and the new machine's do not give the payload of generation 1")
	}
	h := r.heartbeat()
	if h.Custody.InForce != firstRedealing || h.Custody.Holders[2].Custodian != reserve.config().Custodian || h.Custody.Holders[2].Word != 0 {
		t.Fatalf("the heartbeat after the set changed: %+v", h.Custody)
	}

	// The machine that came in says its word, of place three: its next share
	// goes to the key it offers. Its word, and those of the others, name the
	// re-dealing the sentinel knows: nobody is asked for a lineage.
	key3 := r.sayAt(reserve, 3, s.ID(), firstRedealing, holds(gen1))
	s.AskCustodians(context.Background())
	if asked := lineages.askedOf(); len(asked) != 1 {
		t.Fatalf("asked for a lineage again with every word naming the one held: %v", asked)
	}
	gen2 := r.sealNext(s, "weights v4")
	if got := gen2.Custody.Custodians[2].EscrowKey; got != escrow.KeyTag(key3.PublicKey()) {
		t.Fatalf("generation 2, share 3 is dealt to %s, want the key the new machine's word offers", got)
	}
	if h := r.heartbeat(); h.Custody.Holders[2].Word != reserve.seq || h.Custody.Holders[2].Held == nil || *h.Custody.Holders[2].Held != gen1.Generation {
		t.Fatalf("the heartbeat names of the machine that came in: %+v", h.Custody.Holders[2])
	}

	// Started again, it reads the lineage from its outbox and the words of the
	// set it shows, and deals to that set.
	r.book().words = map[string][]byte{}
	again, err := New(cfg)
	must(t, err)
	if set := again.inForce(); set[2].Custodian != reserve.config().Custodian {
		t.Fatalf("started again, the sentinel deals to %+v", set)
	}
	// It asks its custodians once before it deals a share (TestStartedAgainTheSentinelAsksBeforeItSeals).
	again.AskCustodians(context.Background())
	gen3 := r.sealNext(again, "weights v5")
	if got := gen3.Custody.Custodians[2].EscrowKey; got != escrow.KeyTag(key3.PublicKey()) || gen3.Custody.InForce != firstRedealing {
		t.Fatalf("started again, generation 3, share 3 is dealt to %s, the set named %q", got, gen3.Custody.InForce)
	}

	// A second re-dealing, of the set the first left: the sentinel follows it
	// as far as it goes, and keeps what it was given in place of the first.
	c5 := r.custodian(5, func() escrow.PublicKey { _, p := custodianKeys(t, 1); return p[0] }())
	sets["two"] = r.in([]string{firstRedealing, secondRedealing}, c5, c2, reserve)
	r.sayAt(c2, 2, again.ID(), secondRedealing, holds(gen3))
	lineages.put(c2.endpoint(), []byte("two"))
	again.AskCustodians(context.Background())
	if set := again.inForce(); set[0].Custodian != c5.config().Custodian || set[2].Custodian != reserve.config().Custodian {
		t.Fatalf("after the second re-dealing the sentinel deals to %+v", set)
	}
	if kept, err := os.ReadFile(filepath.Join(r.outbox, LineageFile(testPolicySerial))); err != nil || string(kept) != "two" {
		t.Fatalf("the outbox keeps %q, %v", kept, err)
	}
	if h := r.heartbeat(); h.Custody.InForce != firstRedealing {
		t.Fatalf("a heartbeat before the next tick names %q", h.Custody.InForce)
	}
	r.tickFor(again, 1)
	if h := r.heartbeat(); h.Custody.InForce != secondRedealing || h.Custody.Holders[0].Custodian != c5.config().Custodian || h.Custody.Holders[0].Word != 0 {
		t.Fatalf("the heartbeat after the second re-dealing: %+v", h.Custody)
	}
	// The word of the custodian that was in place one is no word of the
	// machine there now.
	if again.custody.words[0].ok {
		t.Fatal("the word of the machine replaced in place one is held for the machine that came in")
	}
	// The next generation is dealt to the set the second re-dealing left, and
	// its record names that re-dealing: the share of place one goes to the
	// escrow key the policy names for the machine that came in there.
	gen4 := r.sealNext(again, "weights v6")
	if gen4.Custody.InForce != secondRedealing || gen4.Custody.Custodians[0].EscrowKey != escrow.KeyTag(c5.config().Standing) ||
		gen4.Custody.Custodians[0].Custodian != c5.config().Custodian {
		t.Fatalf("generation 4 names the set of %q, share 1 dealt to %s of %s", gen4.Custody.InForce, gen4.Custody.Custodians[0].EscrowKey, gen4.Custody.Custodians[0].Custodian)
	}
}

// machinesOf are the machines a record names in the places of the set its
// shares are dealt to, in their order.
func machinesOf(rec SealRecord) []string {
	var out []string
	for _, c := range rec.Custody.Custodians {
		out = append(out, c.Custodian)
	}
	return out
}

// What a custodian gives for a lineage and is not taken changes nothing:
// one that does not hold, one that shows a set of another size, one that
// carries the lineage held no further or goes another way, one larger than
// a lineage is, and no answer at all. Each is said, and the sentinel asks
// the next custodian whose word names a re-dealing it does not know. What a
// custodian gave is not fetched again under the same word, nor for a while
// under one it says after that names the same re-dealing, as each does under
// a ring for every heartbeat; one that did not answer is asked again.
func TestALineageThatIsNotTakenChangesNothing(t *testing.T) {
	r := newRig(t)
	_, pubs := custodianKeys(t, 4)
	c1, c2, c3 := r.custodian(1, pubs[0]), r.custodian(2, pubs[1]), r.custodian(3, pubs[2])
	reserve := r.custodian(4, pubs[3])
	sets := map[string]InForce{
		"one":   r.in([]string{firstRedealing}, c1, c2, reserve),
		"small": r.in([]string{firstRedealing}, c1, c2),
		"same":  r.in([]string{firstRedealing}, c1, c2, reserve),
		// Longer than the lineage held, and not beginning with it.
		"another": r.in([]string{secondRedealing, strings.Repeat("3", 64)}, c1, c2, reserve),
		"empty":   r.in(nil, c1, c2, c3),
	}
	cfg, lineages := r.told(2, pubs[:3], sets)
	s, err := New(cfg)
	must(t, err)
	gen0 := r.sealNext(s, "weights v2")
	file := filepath.Join(r.outbox, LineageFile(testPolicySerial))
	for name, c := range map[string]struct {
		given []byte
		want  string
	}{
		"what does not hold":     {[]byte("junk"), "the lineage does not hold"},
		"a set of two":           {[]byte("small"), "it shows a set of 2 custodians; this sentinel deals to 3"},
		"no re-dealing at all":   {[]byte("empty"), "it does not carry further the lineage of the set this sentinel deals to"},
		"more than a lineage is": {make([]byte, MaxLineageBytes+1), "a lineage of"},
		"no answer":              {nil, "no answer"},
	} {
		r.sayAt(c1, 1, s.ID(), firstRedealing, holds(gen0))
		if c.given != nil {
			lineages.put(c1.endpoint(), c.given)
		} else {
			delete(lineages.lineage, c1.endpoint())
		}
		before := len(lineages.askedOf())
		s.AskCustodians(context.Background())
		if asked := len(lineages.askedOf()) - before; asked != 1 {
			t.Fatalf("%s: asked %d times under a new word", name, asked)
		}
		if set := s.inForce(); len(set) != 3 || set[2].Custodian != c3.config().Custodian || len(s.custody.lineage) != 0 {
			t.Fatalf("%s: the sentinel deals to %+v by %v", name, set, s.custody.lineage)
		}
		if _, err := os.Stat(file); !errors.Is(err, os.ErrNotExist) {
			t.Fatalf("%s: a lineage is kept: %v", name, err)
		}
		if got := s.custody.refused[c1.config().Custodian]; !strings.Contains(got, c.want) {
			t.Fatalf("%s: what was said: %q, want %q", name, got, c.want)
		}
		// Asked again under the same word, only when it did not answer.
		want := 0
		if c.given == nil {
			want = 1
		}
		before = len(lineages.askedOf())
		s.AskCustodians(context.Background())
		if asked := len(lineages.askedOf()) - before; asked != want {
			t.Fatalf("%s: asked %d times more under the same word, want %d", name, asked, want)
		}
		// Nor, for a while, under one that names the same re-dealing.
		r.clock.advance(LineageAgainAfter - time.Second)
		r.sayAt(c1, 1, s.ID(), firstRedealing, holds(gen0))
		before = len(lineages.askedOf())
		s.AskCustodians(context.Background())
		if asked := len(lineages.askedOf()) - before; asked != want {
			t.Fatalf("%s: asked %d times under a word said again, want %d", name, asked, want)
		}
		r.clock.advance(time.Second)
	}

	// A lineage that holds and that the outbox cannot keep is not taken: the
	// outbox is what a restart, and whoever copies it, goes by.
	must(t, os.Mkdir(file, 0o700))
	r.sayAt(c1, 1, s.ID(), firstRedealing, holds(gen0))
	lineages.put(c1.endpoint(), []byte("one"))
	s.AskCustodians(context.Background())
	if set := s.inForce(); set[2].Custodian != c3.config().Custodian || len(s.custody.lineage) != 0 {
		t.Fatalf("a lineage the outbox could not keep was taken: %+v by %v", set, s.custody.lineage)
	}
	if got := s.custody.refused[c1.config().Custodian]; !strings.Contains(got, LineageFile(testPolicySerial)) {
		t.Fatalf("a lineage the outbox could not keep: what was said: %q", got)
	}
	must(t, os.Remove(file))

	// The first custodian's lineage is not taken; the second's is.
	r.clock.advance(LineageAgainAfter)
	r.sayAt(c1, 1, s.ID(), firstRedealing, holds(gen0))
	r.sayAt(c2, 2, s.ID(), firstRedealing, holds(gen0))
	lineages.put(c1.endpoint(), []byte("junk"))
	lineages.put(c2.endpoint(), []byte("one"))
	before := len(lineages.askedOf())
	s.AskCustodians(context.Background())
	if asked := lineages.askedOf()[before:]; !slices.Equal(asked, []string{c1.endpoint(), c2.endpoint()}) {
		t.Fatalf("asked, after one lineage was not taken: %v", asked)
	}
	if set := s.inForce(); set[2].Custodian != reserve.config().Custodian {
		t.Fatalf("the second custodian's lineage was not taken: %+v", set)
	}

	// Held, the lineage is carried further or not at all: the same again, or
	// one that goes another way, changes nothing.
	for name, given := range map[string]string{"the same lineage": "same", "a lineage another way": "another"} {
		lineages.put(c1.endpoint(), []byte(given))
		r.clock.advance(LineageAgainAfter)
		r.sayAt(c1, 1, s.ID(), secondRedealing, holds(gen0))
		before := len(lineages.askedOf())
		s.AskCustodians(context.Background())
		if asked := lineages.askedOf()[before:]; !slices.Equal(asked, []string{c1.endpoint()}) {
			t.Fatalf("%s: asked %v", name, asked)
		}
		if !slices.Equal(s.custody.lineage, []string{firstRedealing}) {
			t.Fatalf("%s: the sentinel deals by %v", name, s.custody.lineage)
		}
		if got := s.custody.refused[c1.config().Custodian]; !strings.Contains(got, "does not carry further") {
			t.Fatalf("%s: what was said: %q", name, got)
		}
		if kept, err := os.ReadFile(file); err != nil || string(kept) != "one" {
			t.Fatalf("%s: the outbox keeps %q, %v", name, kept, err)
		}
	}

	// A word that names none, or a re-dealing of the lineage held, has the
	// sentinel ask nobody.
	r.sayAt(c1, 1, s.ID(), "", holds(gen0))
	r.sayAt(c2, 2, s.ID(), firstRedealing, holds(gen0))
	before = len(lineages.askedOf())
	s.AskCustodians(context.Background())
	if asked := lineages.askedOf()[before:]; len(asked) != 0 {
		t.Fatalf("asked with no word naming a re-dealing the sentinel does not know: %v", asked)
	}
}

// gatedLineages gives each custodian's lineage once it is let go, and counts
// how many askings are in at once.
type gatedLineages struct {
	mu      sync.Mutex
	lineage map[string][]byte
	in      int
	most    int
	calls   int
	entered chan struct{}
	release chan struct{}
}

func (g *gatedLineages) Lineage(_ context.Context, endpoint string) ([]byte, error) {
	g.mu.Lock()
	g.in, g.calls = g.in+1, g.calls+1
	g.most = max(g.most, g.in)
	g.mu.Unlock()
	g.entered <- struct{}{}
	<-g.release
	g.mu.Lock()
	defer g.mu.Unlock()
	g.in--
	return g.lineage[endpoint], nil
}

// Two askings at once run one after the other: while the first waits for a
// custodian's lineage, the second does not ask; then it goes by the lineage
// the first took, and asks nobody for what the first learned.
func TestTwoAskingsAtOnceRunOneAfterTheOther(t *testing.T) {
	r := newRig(t)
	_, pubs := custodianKeys(t, 4)
	c1, c2 := r.custodian(1, pubs[0]), r.custodian(2, pubs[1])
	r.custodian(3, pubs[2])
	reserve := r.custodian(4, pubs[3])
	cfg, _ := r.told(2, pubs[:3], map[string]InForce{"one": r.in([]string{firstRedealing}, c1, c2, reserve)})
	gate := &gatedLineages{lineage: map[string][]byte{c1.endpoint(): []byte("one")}, entered: make(chan struct{}, 2), release: make(chan struct{})}
	cfg.Custody.Lineage = gate
	s, err := New(cfg)
	must(t, err)
	gen0 := r.sealNext(s, "weights v2")
	r.sayAt(c1, 1, s.ID(), firstRedealing, holds(gen0))
	done := make(chan struct{}, 2)
	for range 2 {
		go func() {
			s.AskCustodians(context.Background())
			done <- struct{}{}
		}()
	}
	select {
	case <-gate.entered:
	case <-time.After(10 * time.Second):
		close(gate.release)
		t.Fatal("neither asking asked the custodian for its lineage")
	}
	// The second asking has had its time to come in, and has not.
	time.Sleep(200 * time.Millisecond)
	close(gate.release)
	for range 2 {
		select {
		case <-done:
		case <-time.After(10 * time.Second):
			t.Fatal("an asking did not end")
		}
	}
	gate.mu.Lock()
	defer gate.mu.Unlock()
	if gate.calls != 1 || gate.most != 1 {
		t.Fatalf("two askings at once: the custodian was asked %d times, %d at once", gate.calls, gate.most)
	}
	if !slices.Equal(s.custody.lineage, []string{firstRedealing}) {
		t.Fatalf("the sentinel deals by %v", s.custody.lineage)
	}
}

// A machine that comes into a place starts over. The word of the custodian
// before it is not held for it; its own word is held to the set in force —
// it may not offer its own escrow key of the policy as the key of its next
// share —; and the generation the state was sealed anew at for the fault of
// the custodian before it does not keep a fault of its own from being
// answered the same way.
func TestAMachineThatComesIntoAPlaceStartsOver(t *testing.T) {
	r := newRig(t)
	_, pubs := custodianKeys(t, 4)
	c1, c2, c3 := r.custodian(1, pubs[0]), r.custodian(2, pubs[1]), r.custodian(3, pubs[2])
	reserve := r.custodian(4, pubs[3])
	cfg, lineages := r.told(2, pubs[:3], map[string]InForce{"one": r.in([]string{firstRedealing}, c1, c2, reserve)})
	s, err := New(cfg)
	must(t, err)
	gen0 := r.sealNext(s, "weights v2")
	generations := func() int { return len(r.chain()) }

	// Custodian three could not take its share of the newest generation: the
	// state is sealed anew for it.
	r.say(c3, s.ID(), nil, []ShareFault{{Generation: gen0.Generation, KeyID: gen0.KeyID, Reason: "the envelope does not open"}})
	s.AskCustodians(context.Background())
	r.tickFor(s, 2*time.Second)
	if generations() != 2 || s.custody.resealed[2] == nil {
		t.Fatalf("custodian three's fault: %d generations", generations())
	}

	// Custodian three is lost, and the machine of the reserve comes into its
	// place.
	r.sayAt(c1, 1, s.ID(), firstRedealing, holds(r.chain()[1]))
	lineages.put(c1.endpoint(), []byte("one"))
	s.AskCustodians(context.Background())
	if set := s.inForce(); set[2].Custodian != reserve.config().Custodian {
		t.Fatalf("the sentinel deals to %+v", set)
	}
	if s.custody.words[2].ok {
		t.Fatal("the word of custodian three is held for the machine that came into its place")
	}

	// Its word offers its own escrow key of the policy as the key of its next
	// share: not taken.
	w := reserve.word(s.ID(), nil, nil)
	w.Index, w.InForce = 3, firstRedealing
	pemBytes, err := escrow.PublicPEM(pubs[3])
	must(t, err)
	w.NextKeyPEM = string(pemBytes)
	r.book().put(reserve.endpoint(), reserve.said(w))
	s.AskCustodians(context.Background())
	if got := s.custody.words[2]; got.ok || !strings.Contains(got.refused, "offers its escrow key of the policy as the key of its next share") {
		t.Fatalf("a word of the machine that came in offering its own escrow key: taken %v, %q", got.ok, got.refused)
	}

	// The next generation goes to its escrow key; it could not take its share
	// of it, and the state is sealed anew for it.
	gen2 := r.sealNext(s, "weights v3")
	if got := gen2.Custody.Custodians[2].EscrowKey; got != escrow.KeyTag(pubs[3]) {
		t.Fatalf("generation 2, share 3 is dealt to %s", got)
	}
	w = reserve.word(s.ID(), nil, []ShareFault{{Generation: gen2.Generation, KeyID: gen2.KeyID, Reason: "the envelope does not open"}})
	w.Index, w.InForce = 3, firstRedealing
	r.book().put(reserve.endpoint(), reserve.said(w))
	s.AskCustodians(context.Background())
	r.tickFor(s, 2*time.Second)
	if generations() != 4 {
		t.Fatalf("the fault of the machine that came in: %d generations, want 4", generations())
	}
}

// A sentinel that starts holds the lineage its outbox keeps under its
// policy to the policy again. One that does not hold, one of a set of
// another size, one it has no way to hold, and one it cannot read stop it
// from starting: it does not go back to the policy's own set by itself.
// The lineage of another policy is none of its own.
func TestTheLineageInTheOutboxIsHeldAgainAtAStart(t *testing.T) {
	r := newRig(t)
	_, pubs := custodianKeys(t, 4)
	c1, c2, c3 := r.custodian(1, pubs[0]), r.custodian(2, pubs[1]), r.custodian(3, pubs[2])
	reserve := r.custodian(4, pubs[3])
	sets := map[string]InForce{"one": r.in([]string{firstRedealing}, c1, c2, reserve), "small": r.in([]string{firstRedealing}, c1, c2)}
	cfg, _ := r.told(2, pubs[:3], sets)
	must(t, os.MkdirAll(r.outbox, 0o700))
	file := filepath.Join(r.outbox, LineageFile(testPolicySerial))
	for name, c := range map[string]struct {
		kept []byte
		cfg  func(Config) Config
		want string
	}{
		"a lineage that does not hold": {[]byte("junk"), nil, "does not hold: the lineage does not hold"},
		"a set of two":                 {[]byte("small"), nil, "it shows a set of 2 custodians; the policy names 3"},
		"no way to hold it": {[]byte("one"), func(c Config) Config {
			custody := *c.Custody
			custody.Lineage, custody.SetOf, custody.SetTaken = nil, nil, nil
			c.Custody = &custody
			return c
		}, "this sentinel was given no way to hold it to the policy"},
	} {
		must(t, os.WriteFile(file, c.kept, 0o600))
		use := cfg
		if c.cfg != nil {
			use = c.cfg(cfg)
		}
		if _, err := New(use); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s: %v, want %q", name, err, c.want)
		}
	}
	must(t, os.Remove(file))
	must(t, os.Mkdir(file, 0o700))
	if _, err := New(cfg); err == nil || !strings.Contains(err.Error(), "is not a regular file") {
		t.Fatalf("a lineage that cannot be read: %v", err)
	}
	must(t, os.Remove(file))
	// A kept lineage is bounded by what a lineage may be, not by what a
	// record may be: one longer than a record is held to the policy and goes;
	// one longer than a lineage is not read.
	long := strings.Repeat("x", maxRecordBytes+1)
	sets[long] = r.in([]string{firstRedealing}, c1, c2, reserve)
	must(t, os.WriteFile(file, []byte(long), 0o600))
	if s, err := New(cfg); err != nil || s.inForce()[2].Custodian != reserve.config().Custodian {
		t.Fatalf("a lineage longer than a record: %v", err)
	}
	must(t, os.WriteFile(file, make([]byte, MaxLineageBytes+1), 0o600))
	if _, err := New(cfg); err == nil || !strings.Contains(err.Error(), fmt.Sprintf("over %d", MaxLineageBytes)) {
		t.Fatalf("a lineage longer than a lineage may be: %v", err)
	}
	must(t, os.Remove(file))
	// The lineage of the policy before this one.
	must(t, os.WriteFile(filepath.Join(r.outbox, LineageFile(testPolicySerial-1)), []byte("junk"), 0o600))
	s, err := New(cfg)
	must(t, err)
	if set := s.inForce(); set[2].Custodian != c3.config().Custodian {
		t.Fatalf("with the lineage of another policy in the outbox the sentinel deals to %+v", set)
	}
	// And it is told of a set in force by all three, or none: a way to ask
	// for a lineage, one to hold it to the policy, and one to read again the
	// lineage it held.
	for name, change := range map[string]func(c *CustodyConfig){
		"a way to ask, and none to hold":            func(c *CustodyConfig) { c.SetOf = nil },
		"a way to hold, and none to ask":            func(c *CustodyConfig) { c.Lineage = nil },
		"no way to read again the lineage it held":  func(c *CustodyConfig) { c.SetTaken = nil },
		"a way to read again, and none of the rest": func(c *CustodyConfig) { c.Lineage, c.SetOf = nil, nil },
	} {
		custody := *cfg.Custody
		change(&custody)
		use := cfg
		use.Custody = &custody
		if _, err := New(use); err == nil || !strings.Contains(err.Error(), "all three, or none") {
			t.Fatalf("%s: %v", name, err)
		}
	}
}

// A heartbeat names the re-dealing its custodians' set came by by its ID,
// or none.
func TestAHeartbeatNamesItsSetInForceByARedealing(t *testing.T) {
	c := &HeartbeatCustody{PolicySerial: 7, PolicySHA256: strings.Repeat("ab", 32), Holders: []Holder{{Index: 1, Custodian: "custodian-1"}, {Index: 2, Custodian: "custodian-2"}, {Index: 3, Custodian: "reserve-1"}}}
	must(t, c.validate())
	// With the re-dealing it names the lineage that re-dealing is the last
	// of, by the digest of its bytes: both, or neither.
	c.InForce, c.LineageSHA256 = firstRedealing, LineageDigest([]byte("one"))
	must(t, c.validate())
	for _, bad := range []string{"re-dealing-1", strings.Repeat("a", 63), strings.Repeat("A", 64)} {
		c.InForce = bad
		if err := c.validate(); err == nil || !strings.Contains(err.Error(), "names the re-dealing its custodians' set came by") {
			t.Fatalf("a heartbeat naming %q: %v", bad, err)
		}
	}
	for name, edit := range map[string]func(c *HeartbeatCustody){
		"a re-dealing and no lineage": func(c *HeartbeatCustody) { c.LineageSHA256 = "" },
		"a lineage and no re-dealing": func(c *HeartbeatCustody) { c.InForce = "" },
		"a lineage by no digest":      func(c *HeartbeatCustody) { c.LineageSHA256 = "one" },
	} {
		bad := *c
		bad.InForce = firstRedealing
		edit(&bad)
		if err := bad.validate(); err == nil || !strings.Contains(err.Error(), "by the re-dealing it came by and by the lineage's digest, both or neither") {
			t.Fatalf("a heartbeat with %s: %v", name, err)
		}
	}
}
