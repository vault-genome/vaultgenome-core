// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"context"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// noMaker is the verifier of a chip whose maker does not answer.
type noMaker struct{}

func (noMaker) Verify(tee.Evidence, tee.Nonce) (tee.Measurement, error) {
	return nil, fmt.Errorf("%w: the chip's maker did not answer", tee.ErrUnreachable)
}

// A sentinel that is started again deals to the keys of the words it took
// before, whether or not a chip's maker answers at that moment: the words
// are in its outbox, and its own last heartbeat, under its own signature,
// names each of them. Before this was built it held every word of the
// outbox to its chip again when it started, dropped the ones whose maker
// did not answer just then, and dealt the next generation to the escrow
// keys of the policy — which the custodians have destroyed by then: a
// generation nobody could open.
func TestStartedAgainTheSentinelDealsToTheKeysOfTheWordsItTook(t *testing.T) {
	r := newRig(t)
	_, pubs := custodianKeys(t, 3)
	s, err := New(r.custody(2, pubs))
	must(t, err)
	gen0 := r.sealNext(s, "weights v2")
	keys := make([]*escrow.PrivateKey, 3)
	for i := range keys {
		keys[i] = r.say(r.custodians[i+1], s.ID(), holds(gen0), nil)
	}
	s.AskCustodians(context.Background())
	gen1 := r.sealNext(s, "weights v3")
	for i, m := range gen1.Custody.Custodians {
		if m.EscrowKey != escrow.KeyTag(keys[i].PublicKey()) {
			t.Fatalf("generation 1, share %d is dealt to %s, not to the key of its custodian's word", i+1, m.EscrowKey)
		}
	}
	// Its heartbeat names each word it holds by number and by digest: the
	// bytes the outbox holds.
	for i, h := range r.heartbeat().Custody.Holders {
		if file := mustRead(t, filepath.Join(r.outbox, WordFile(uint32(i+1)))); h.Word != r.custodians[i+1].seq || h.WordSHA256 != WordDigest(file) {
			t.Fatalf("the heartbeat names word %d (%s) of custodian %d; the outbox holds word %d (%s)", h.Word, h.WordSHA256, i+1, r.custodians[i+1].seq, WordDigest(file))
		}
	}

	// Started again while no chip's maker answers, and no custodian either.
	unanswered := func() Config {
		cfg := r.custody(2, pubs)
		for i := range cfg.Custody.Custodians {
			cfg.Custody.Custodians[i].Verifier = noMaker{}
		}
		return cfg
	}
	r.book().words = map[string][]byte{}
	again, err := New(unanswered())
	must(t, err)
	again.AskCustodians(context.Background())
	gen2 := r.sealNext(again, "weights v4")
	for i, m := range gen2.Custody.Custodians {
		if m.EscrowKey != escrow.KeyTag(keys[i].PublicKey()) {
			t.Fatalf("started again, generation 2, share %d is dealt to %s; the word the sentinel took before offers %s, and the escrow key of the policy is %s",
				i+1, m.EscrowKey, escrow.KeyTag(keys[i].PublicKey()), escrow.KeyTag(pubs[i]))
		}
	}
	if _, err := r.openWith(gen2, keys[0]); err != nil {
		t.Fatalf("custodian one cannot open its share of generation 2: %v", err)
	}

	// A word in the outbox that is another than the one the heartbeat
	// names — a later word of custodian two, under its signature and its
	// chip's report, put in the place of the one the sentinel took — is
	// held to its chip as a word that comes from a custodian is. With no
	// maker answering it is not taken up, and custodian two's share goes to
	// its escrow key of the policy, as of a custodian the sentinel holds no
	// word of; the two others' go to the keys of their words.
	c2 := r.custodians[2]
	other := c2.said(c2.word(again.ID(), holds(gen0, gen1), nil))
	write(t, filepath.Join(r.outbox, WordFile(2)), string(other))
	third, err := New(unanswered())
	must(t, err)
	if got := r.sentinelWord(third, 1); got != 0 {
		t.Fatalf("started again, the sentinel holds word %d of custodian two: a word its last heartbeat does not name, with no chip's maker to hold it to", got)
	}
	third.AskCustodians(context.Background())
	gen3 := r.sealNext(third, "weights v5")
	want := []string{escrow.KeyTag(keys[0].PublicKey()), escrow.KeyTag(pubs[1]), escrow.KeyTag(keys[2].PublicKey())}
	for i, m := range gen3.Custody.Custodians {
		if m.EscrowKey != want[i] {
			t.Fatalf("generation 3, share %d is dealt to %s, want %s", i+1, m.EscrowKey, want[i])
		}
	}
	// With its chip's maker answering, that word is taken up as one that
	// comes from the custodian is.
	fourth, err := New(r.custody(2, pubs))
	must(t, err)
	if got := r.sentinelWord(fourth, 1); got != c2.seq {
		t.Fatalf("with its chip's maker answering the sentinel holds word %d of custodian two, want %d", got, c2.seq)
	}

	// The word the heartbeat names is held to the policy all the same: a
	// sentinel started under another policy takes up none of them.
	under := unanswered()
	under.Custody.PolicySHA256 = strings.Repeat("cd", 32)
	fifth, err := New(under)
	must(t, err)
	for i := range 3 {
		if got := r.sentinelWord(fifth, i); got != 0 {
			t.Fatalf("under another policy the sentinel holds word %d of custodian %d", got, i+1)
		}
	}
}

// A sentinel that continues a chain seals nothing until its first asking
// of the custodians has ended: a word a custodian said while the sentinel
// was down, or one whose file is gone from the outbox, is taken before a
// share is dealt. Before this was built the first seal after a start could
// come before the first answer, and went by what the outbox happened to
// hold.
func TestStartedAgainTheSentinelAsksBeforeItSeals(t *testing.T) {
	r := newRig(t)
	_, pubs := custodianKeys(t, 3)
	s, err := New(r.custody(2, pubs))
	must(t, err)
	gen0 := r.sealNext(s, "weights v2")
	c1 := r.custodians[1]
	r.say(c1, s.ID(), holds(gen0), nil)
	s.AskCustodians(context.Background())
	gen1 := r.sealNext(s, "weights v3")

	// While the sentinel is down custodian one takes its share of
	// generation 1 and says its next word, with a key for its next share.
	later := r.say(c1, s.ID(), holds(gen0, gen1), nil)
	again, err := New(r.custody(2, pubs))
	must(t, err)
	write(t, filepath.Join(r.state, "adapter.safetensors"), "weights v4")
	r.tickFor(again, 6*time.Second)
	if got := len(r.chain()); got != 2 {
		t.Fatalf("started again, the sentinel sealed before it had asked its custodians once: %d generations, want 2", got)
	}
	// Nor once it has asked some of them: a word said meanwhile may be of
	// one it has still to ask.
	again.askPlace(context.Background(), 1)
	again.askPlace(context.Background(), 2)
	r.tickFor(again, 6*time.Second)
	if got := len(r.chain()); got != 2 {
		t.Fatalf("started again, the sentinel sealed before it had asked custodian one: %d generations, want 2", got)
	}
	again.AskCustodians(context.Background())
	r.tickFor(again, 6*time.Second)
	chain := r.chain()
	if len(chain) != 3 {
		t.Fatalf("once it had asked, the sentinel sealed %d generations, want 3", len(chain))
	}
	if got, want := chain[2].Custody.Custodians[0].EscrowKey, escrow.KeyTag(later.PublicKey()); got != want {
		t.Fatalf("generation 2, share 1 is dealt to %s, want %s, the key of the word custodian one said while the sentinel was down", got, want)
	}

	// Nor is the state sealed anew before that asking. The word the outbox
	// holds of custodian one says a fault on the newest generation; started
	// again, the sentinel asks first, and seals anew once it has.
	gen2 := chain[2]
	r.say(c1, again.ID(), holds(gen0, gen1), []ShareFault{{Generation: gen2.Generation, KeyID: gen2.KeyID, Reason: "the envelope does not open"}})
	again.AskCustodians(context.Background())
	r.tickFor(again, 2*time.Second)
	if got := len(r.chain()); got != 4 {
		t.Fatalf("the fault was not answered: %d generations, want 4", got)
	}
	gen3 := r.chain()[3]
	r.say(c1, again.ID(), holds(gen0, gen1), []ShareFault{{Generation: gen3.Generation, KeyID: gen3.KeyID, Reason: "the envelope does not open"}})
	again.AskCustodians(context.Background())
	r.clock.advance(2 * MinResealWait)
	third, err := New(r.custody(2, pubs))
	must(t, err)
	r.tickFor(third, 6*time.Second)
	if got := len(r.chain()); got != 4 {
		t.Fatalf("started again, the sentinel sealed the state anew before it had asked its custodians once: %d generations, want 4", got)
	}
}
