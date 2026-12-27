// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// The policy the test custodians are under.
const testPolicySerial = 7

var testPolicySHA256 = strings.Repeat("ab", 32)

// testCustodian is one custodian as a policy names it and as it runs: a
// signing key, a chip, its escrow key in the policy, and the keys it has
// offered in its words.
type testCustodian struct {
	t        *testing.T
	index    uint32
	key      *crypto.SigningKey
	chip     *tee.Simulated
	standing escrow.PublicKey
	seq      uint64
	offered  []*escrow.PrivateKey
}

func (c *testCustodian) endpoint() string { return fmt.Sprintf("https://custodian-%d.test", c.index) }

func (c *testCustodian) config() CustodianConfig {
	return CustodianConfig{
		Custodian: fmt.Sprintf("custodian-%d", c.index), Key: c.key.Public(), Standing: c.standing, Endpoint: c.endpoint(),
		Verifier: tee.NewSimulatedVerifier(c.chip.PublicKey(), c.chip.Measurement()), Measurements: []string{hexOf(c.chip.Measurement())},
	}
}

// custodian is the rig's custodian of that index, made once: a sentinel
// started again is given the same custodians.
func (r *rig) custodian(index int, standing escrow.PublicKey) *testCustodian {
	r.t.Helper()
	if r.custodians == nil {
		r.custodians = map[int]*testCustodian{}
	}
	if c, ok := r.custodians[index]; ok && c.standing.Equal(standing) {
		return c
	}
	key, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(r.t, err)
	chip, err := tee.NewSimulated([]byte("custodian-image-v1"), bytes.Repeat([]byte{byte(0x40 + index)}, 32))
	must(r.t, err)
	c := &testCustodian{t: r.t, index: uint32(index), key: key, chip: chip, standing: standing}
	r.custodians[index] = c
	return c
}

// wordBook is what the custodians answer when asked: for each endpoint
// the word it last said, or no answer.
type wordBook struct {
	mu    sync.Mutex
	words map[string][]byte
	asked int
}

func (b *wordBook) Word(_ context.Context, endpoint string) ([]byte, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.asked++
	if raw, ok := b.words[endpoint]; ok {
		return raw, nil
	}
	return nil, errors.New("no answer")
}

func (b *wordBook) put(endpoint string, raw []byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.words[endpoint] = raw
}

func (b *wordBook) rounds() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.asked
}

// AskCustodians is one asking of every custodian for its word, all of them
// at once, as askLoop does it again and again: it returns when each has
// answered or has let its time go by, and has asked how the set came to be
// where a word names a re-dealing the sentinel does not know.
func (s *Sentinel) AskCustodians(ctx context.Context) {
	var asking sync.WaitGroup
	for i := range s.custody.asking {
		asking.Go(func() { s.askPlace(ctx, i) })
	}
	asking.Wait()
	s.learn(ctx)
}

// inForce is the set of custodians the sentinel deals to now.
func (s *Sentinel) inForce() []CustodianConfig {
	s.custody.mu.Lock()
	defer s.custody.mu.Unlock()
	return s.custody.set
}

func (r *rig) book() *wordBook {
	if r.words == nil {
		r.words = &wordBook{words: map[string][]byte{}}
	}
	return r.words
}

// newKey makes the key a custodian offers for its next share.
func (c *testCustodian) newKey() *escrow.PrivateKey {
	c.t.Helper()
	k, err := escrow.GenerateKey(kms.PolicyForThisProcess().Writes())
	must(c.t, err)
	c.offered = append(c.offered, k)
	return k
}

// word is the custodian's next word for the sentinel sid: what it holds,
// what it could not take, and a new key for its next share.
func (c *testCustodian) word(sid string, held []HeldShare, faults []ShareFault) Word {
	c.t.Helper()
	pemBytes, err := escrow.PublicPEM(c.newKey().PublicKey())
	must(c.t, err)
	c.seq++
	return Word{
		PolicySerial: testPolicySerial, PolicySHA256: testPolicySHA256, Sentinel: sid,
		Custodian: fmt.Sprintf("custodian-%d", c.index), SigningKey: SigningKeyDigest(c.key.Public()), Index: c.index,
		Seq: c.seq, At: time.Date(2026, 11, 18, 18, 0, 0, 0, time.UTC).Add(time.Duration(c.seq) * time.Second),
		Held: held, Faults: faults, NextKeyPEM: string(pemBytes),
	}
}

// said is a word as the custodian gives it: quoted by its chip, signed.
func (c *testCustodian) said(w Word) []byte {
	c.t.Helper()
	w, err := AttestWord(w, c.chip, tee.ProviderSimulated)
	must(c.t, err)
	w, err = SignWord(w, c.key.Public(), c.key.Sign)
	must(c.t, err)
	raw, err := EncodeWord(w)
	must(c.t, err)
	return raw
}

// say has the custodian answer with a new word from now on and returns
// the key that word offers.
func (r *rig) say(c *testCustodian, sid string, held []HeldShare, faults []ShareFault) *escrow.PrivateKey {
	r.t.Helper()
	r.book().put(c.endpoint(), c.said(c.word(sid, held, faults)))
	return c.offered[len(c.offered)-1]
}

// holds is what a word says of a generation the sentinel sealed.
func holds(recs ...SealRecord) []HeldShare {
	out := make([]HeldShare, len(recs))
	for i, rec := range recs {
		out[i] = HeldShare{Generation: rec.Generation, KeyID: rec.KeyID, Sharing: rec.Custody.Commitments.ID()}
	}
	return out
}
