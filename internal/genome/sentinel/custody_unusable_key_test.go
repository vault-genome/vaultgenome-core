// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"context"
	"encoding/pem"
	"strings"
	"testing"

	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// saidAsItIs is a word as a hand with the custodian's signing key and
// chip gives it without asking whether it is a word: quoted and signed as
// said is, and held to nothing.
func (c *testCustodian) saidAsItIs(w Word) []byte {
	c.t.Helper()
	w.Schema = WordSchema
	nonce, err := attestationNonce(w)
	must(c.t, err)
	ev, err := c.chip.Quote(nonce)
	must(c.t, err)
	w.Attestation, w.Alg = &Attestation{Kind: string(tee.ProviderSimulated), Evidence: ev}, crypto.RecordAlg(c.key.Public().Suite)
	msg, err := crypto.CanonicalJSON(w.unsigned())
	must(c.t, err)
	w.Signature, err = c.key.Sign(msg)
	must(c.t, err)
	raw, err := encode(w)
	must(c.t, err)
	return raw
}

// Under a policy whose custodians' keys are of the hybrid suite, a word
// that offers a key nothing can be dealt to is no word: the X25519 point
// such a key ends in is of low order, and every encapsulation to it is
// refused. A sentinel that took that word could seal nothing from then on —
// every generation's key is dealt to every custodian —, and one custodian,
// with a word, would have stopped the primary sealing. The word is not
// taken; the custodian's share goes where its last word has it, and the
// state is sealed as before.
func TestAWordThatOffersAKeyNothingCanBeDealtToIsNotTaken(t *testing.T) {
	if !kms.SuiteHPKEXWing.Available() {
		t.Skip("the hybrid of ML-KEM-768 and X25519 is unavailable in this build's mode (ADR 0030)")
	}
	hybrid := func() *escrow.PrivateKey {
		t.Helper()
		k, err := escrow.GenerateKey(kms.SuiteHPKEXWing)
		must(t, err)
		return k
	}
	r := newRig(t)
	pubs := make([]escrow.PublicKey, 3)
	for i := range pubs {
		pubs[i] = hybrid().PublicKey()
	}
	s, err := New(r.custody(2, pubs))
	must(t, err)
	gen0 := r.sealNext(s, "weights v2")
	c2 := r.custodians[2]

	// Its word, offering a key of its own of that suite: taken.
	mine := hybrid()
	pemBytes, err := escrow.PublicPEM(mine.PublicKey())
	must(t, err)
	w := c2.word(s.ID(), holds(gen0), nil)
	w.NextKeyPEM = string(pemBytes)
	r.book().put(c2.endpoint(), c2.said(w))
	s.AskCustodians(context.Background())
	if got := r.sentinelWord(s, 1); got != w.Seq {
		t.Fatalf("the sentinel holds word %d of custodian two, want %d", got, w.Seq)
	}

	// Its next word offers a key of the suite whose X25519 point is of low
	// order: the last 32 bytes of the key, zero.
	raw := hybrid().PublicKey().Bytes()
	clear(raw[len(raw)-kms.RecipientKeySize:])
	bad := c2.word(s.ID(), holds(gen0), nil)
	bad.NextKeyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "VAULT GENOME HPKE PUBLIC KEY", Headers: map[string]string{"Suite": string(kms.SuiteHPKEXWing)}, Bytes: raw}))
	r.book().put(c2.endpoint(), c2.saidAsItIs(bad))
	s.AskCustodians(context.Background())
	if got := r.sentinelWord(s, 1); got != w.Seq {
		t.Fatalf("the sentinel took word %d, which offers a key nothing can be dealt to; it held %d", got, w.Seq)
	}
	s.custody.mu.Lock()
	refused := s.custody.words[1].refused
	s.custody.mu.Unlock()
	if !strings.Contains(refused, "low-order point") {
		t.Fatalf("why the word was not taken: %q", refused)
	}

	// The state is sealed as before, custodian two's share to the key of
	// the word the sentinel holds.
	gen1 := r.sealNext(s, "weights v3")
	if got, want := gen1.Custody.Custodians[1].EscrowKey, escrow.KeyTag(mine.PublicKey()); got != want {
		t.Fatalf("generation 1, share 2 is dealt to %s, want %s, the key of the word the sentinel holds", got, want)
	}
	if _, err := r.openWith(gen1, mine); err != nil {
		t.Fatalf("custodian two cannot open its share of generation 1: %v", err)
	}
}
