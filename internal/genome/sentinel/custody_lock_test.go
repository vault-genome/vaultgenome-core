// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// slowVerifier verifies a report as inner does, once it is let go: a chip
// whose maker takes its time to answer.
type slowVerifier struct {
	inner tee.Verifier
	begun chan struct{} // closed when the first verification begins
	gate  chan struct{} // a verification returns once this is closed
	once  sync.Once
}

func (v *slowVerifier) Verify(e tee.Evidence, n tee.Nonce) (tee.Measurement, error) {
	v.once.Do(func() { close(v.begun) })
	<-v.gate
	return v.inner.Verify(e, n)
}

// While the sentinel holds a custodian's word to its chip — for as long as
// the chip's maker takes to answer — it says its heartbeat and deals as
// before: what every custodian watches for does not wait on the report of
// one custodian's chip. Whoever holds one custodian's signing key can name
// a chip whose certificates are slow to come; before this was built the
// heartbeat stood still for that long, and the other custodians took the
// silence for the loss of the primary.
func TestAWordIsHeldToItsChipOutsideTheLockOfTheHeartbeat(t *testing.T) {
	r := newRig(t)
	_, pubs := custodianKeys(t, 3)
	cfg := r.custody(2, pubs)
	slow := &slowVerifier{inner: cfg.Custody.Custodians[0].Verifier, begun: make(chan struct{}), gate: make(chan struct{})}
	cfg.Custody.Custodians[0].Verifier = slow
	s, err := New(cfg)
	must(t, err)
	gen0 := r.sealNext(s, "weights v2")
	c1 := r.custodians[1]
	r.say(c1, s.ID(), holds(gen0), nil)

	asked := make(chan struct{})
	go func() {
		s.AskCustodians(context.Background())
		close(asked)
	}()
	<-slow.begun
	// The report of custodian one's chip is being verified. What a
	// heartbeat and a seal read of the custodians, meanwhile:
	read := make(chan struct{})
	go func() {
		_ = s.holders()
		_, _, _ = s.recipients()
		close(read)
	}()
	select {
	case <-read:
	case <-time.After(2 * time.Second):
		close(slow.gate)
		<-asked
		t.Fatal("the heartbeat and the seal wait for the report of one custodian's chip to be verified")
	}
	if _, err := os.Stat(filepath.Join(r.outbox, WordFile(1))); !os.IsNotExist(err) {
		t.Fatalf("a word is in the outbox before its chip's report is verified: %v", err)
	}
	close(slow.gate)
	<-asked
	// Verified, the word is taken as ever.
	if _, err := os.Stat(filepath.Join(r.outbox, WordFile(1))); err != nil {
		t.Fatalf("custodian one's word is not in the outbox: %v", err)
	}
	if h := s.holders(); h.Holders[0].Word != c1.seq || h.Holders[0].Held == nil || *h.Holders[0].Held != 0 {
		t.Fatalf("what the heartbeat says of custodian one: %+v", h.Holders[0])
	}
}
