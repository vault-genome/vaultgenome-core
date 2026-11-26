// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// The operator signs the next policy while the primary lives: a higher
// serial, and the same sentinel, the same custodians, the same standby.
// What the sentinel sealed under the policy before it — each share dealt
// to a key its custodian's word offered — is still what a failover under
// the new policy restores: the primary is lost before anything is sealed
// under the new one, and two custodians give the key of the newest
// generation.
func TestCustodians_UnderTheNextPolicyReleaseWhatWasDealtUnderTheOneBefore(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	clock := shared_time.NewSystemClock()
	ks := q.keepers(clock)
	tend(t, ks...)
	results := q.sentinel(context.Background())
	q.next(ks, 1, "weights v1")
	tend(t, ks...)
	gen1 := q.next(ks, 2, "weights v2")
	tend(t, ks...)
	for i, m := range gen1.Custody.Custodians {
		if m.EscrowKey == escrow.KeyTag(q.custodians[i].escrow.PublicKey()) {
			t.Fatalf("generation 1, share %d went to the escrow key of the policy; this test is of shares dealt to the keys of words", i+1)
		}
	}

	q.resign(func(p *Policy) { p.Serial++ })
	var err error
	q.verifiers, err = q.pol.CustodianVerifiers(simulatedAnchor)
	must(t, err)

	must(t, os.WriteFile(q.canary, []byte("read by an intruder"), 0o600))
	if res := <-results; res.Outcome != sentinel.OutcomeCompromised {
		t.Fatalf("sentinel %+v", res)
	}
	// Each share stands beside its custodian's word, and the word — read
	// long after the sentinel took it — is held to that custodian's
	// signature and to what its chip's report claims, and not to the chip's
	// maker again (finding N9): custodian one, asked while the maker of
	// custodian two's chip does not answer, vouches all the same. A
	// verifier of custodian two's chip that reads no claims has not checked
	// its word, and custodian one has found nothing of the generation.
	tr := NewWatcher(q.pol, q.outbox, time.Now, nil).Observe()
	if tr == nil {
		t.Fatal("no trigger")
	}
	with := func(v func(tee.Verifier) tee.Verifier) *Executor {
		t.Helper()
		e, err := q.executorWith(1, func(c *Config) {
			vs := CustodianVerifiers{}
			for i, v := range c.Custodian.Verifiers {
				vs[i] = v
			}
			vs[2] = v(vs[2])
			c.Custodian = &CustodianKeys{Keys: c.Custodian.Keys, Verifiers: vs}
		})
		must(t, err)
		return e
	}
	down := new(atomic.Bool)
	down.Store(true)
	silent := with(func(v tee.Verifier) tee.Verifier { return unanswering{Verifier: v, down: down} })
	if v, err := silent.vouchKey(context.Background(), *tr, ids.KeyID(gen1.KeyID)); err != nil || len(v.shares) != 1 {
		t.Fatalf("custodian one, while the maker of custodian two's chip does not answer: %+v, %v", v.shares, err)
	}
	// Nor is it held to the certificates of the moment it is read: the
	// certificate of the chip's key past its validity, a TCB floor raised
	// since — refused then, the word would have the standby step back from
	// a generation the custodians hold.
	moved := with(func(v tee.Verifier) tee.Verifier { return pastItsMoment{v} })
	if v, err := moved.vouchKey(context.Background(), *tr, ids.KeyID(gen1.KeyID)); err != nil || len(v.shares) != 1 {
		t.Fatalf("custodian one, once the certificates custodian two's word was checked against are gone: %+v, %v", v.shares, err)
	}
	blind := with(func(tee.Verifier) tee.Verifier { return unreachable{} })
	if _, err := blind.vouchKey(context.Background(), *tr, ids.KeyID(gen1.KeyID)); err == nil || !errors.Is(err, tee.ErrUnreachable) || finding(err) || !strings.Contains(err.Error(), "the word beside it could not be held to custodian 2's chip") {
		t.Fatalf("a word whose report no verifier here reads: %v (found: %v)", err, finding(err))
	}
	reports, errs := q.run(1, 3)
	for i, err := range errs {
		if err != nil || reports[i].Status != StatusRestored {
			t.Fatalf("custodian %d under the next policy: %+v %v", []int{1, 3}[i], reports[i], err)
		}
	}
	if got := q.restored(gen1.KeyID); got != "weights v2" {
		t.Fatalf("restored %q", got)
	}
}

// pastItsMoment is the verifier of a chip once the moment its reports were
// checked has passed: the certificate of the chip's key past its validity,
// a TCB floor raised since. It refuses every report; what a report claims
// it reads as the verifier under it does (tee.ClaimerOf).
type pastItsMoment struct{ tee.Verifier }

func (pastItsMoment) Verify(tee.Evidence, tee.Nonce) (tee.Measurement, error) {
	return nil, errors.New("the certificate of the chip's key is past its validity")
}

func (p pastItsMoment) Unwrap() tee.Verifier { return p.Verifier }

// The next policy names another machine in a custodian's place: what the
// sentinel dealt under the policy before went, in that place, to a key
// that is not the new machine's. No custodian vouches for such a
// generation — the word beside the share is not the word of the custodian
// the policy in force names — and nothing is released: each refuses the
// newest generation, the standby steps back to the one before it, which
// was dealt the same way, each refuses that one, and the standby names
// nothing.
func TestCustodians_UnderAPolicyThatNamesAnotherMachineNothingOfTheOldIsReleased(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	clock := shared_time.NewSystemClock()
	ks := q.keepers(clock)
	tend(t, ks...)
	results := q.sentinel(context.Background())
	gen0 := q.next(ks, 1, "weights v1")
	tend(t, ks...)
	gen1 := q.next(ks, 2, "weights v2")
	tend(t, ks...)

	another, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	must(t, err)
	q.resign(func(p *Policy) {
		p.Serial++
		p.Custody.Custodians[1].SigningPublicKey = another.Public().Bytes
		p.Custody.Custodians[1].SigningKeyID = "custodian-2-new"
	})
	q.verifiers, err = q.pol.CustodianVerifiers(simulatedAnchor)
	must(t, err)

	must(t, os.WriteFile(q.canary, []byte("read by an intruder"), 0o600))
	if res := <-results; res.Outcome != sentinel.OutcomeCompromised {
		t.Fatalf("sentinel %+v", res)
	}
	// Neither releases, and each closes its decision when its life is over.
	// The life is let pass when the standby counts every refusal: one that
	// is still on its way then answers a handshake that has run out, and
	// the custodian's report would end on that.
	which := []int{1, 3}
	reports, errs := q.runThen(func() {
		q.until("the refusals of both, of both generations, at the standby", func() bool {
			for _, i := range which {
				if !q.counts(gen1.KeyID, i) || !q.counts(gen0.KeyID, i) {
					return false
				}
			}
			return true
		})
		view, _ := q.receiver.CustodyView()
		if view.Assembling != "" || len(view.Keys) != 0 || len(view.Refused) != 2 || !view.Refused[0].SteppedBack || !view.Refused[1].SteppedBack {
			t.Errorf("the standby, with both generations refused by two of three: %+v", view)
		}
		q.pass(q.life())
	}, which...)
	for n, i := range which {
		// What a report of a decision that ran out ends on is what the
		// custodian was last waiting for; why it released nothing is on its
		// record, once for each generation.
		if errs[n] != nil || reports[n].Status != StatusNotCompleted || !strings.Contains(reports[n].Error, "no confirmed restore within") || len(reports[n].Custody.Released) != 0 {
			t.Fatalf("custodian %d under a policy with another machine in custodian 2's place: %+v %v", i, reports[n], errs[n])
		}
		events := q.custodians[i-1].audit.Events()
		refused, err := kms.RecordedRefusals(events)
		must(t, err)
		of := map[string]int{}
		for _, r := range refused {
			if !strings.Contains(r.Reason, "share 2 is dealt to "+gen1.Custody.Custodians[1].Custodian) {
				t.Fatalf("custodian %d refused key %s for %q", i, r.KeyID, r.Reason)
			}
			of[string(r.KeyID)]++
		}
		if len(of) != 2 || of[gen1.KeyID] == 0 || of[gen0.KeyID] == 0 {
			t.Fatalf("custodian %d's refusals on its record: %v; the generations are %s and %s", i, of, gen1.KeyID, gen0.KeyID)
		}
		if q.did(i, audit_event.KindKeyReleaseAuthorized) {
			t.Fatalf("custodian %d released a share: %v", i, q.custodians[i-1].audit.kinds())
		}
	}
	if entries, err := os.ReadDir(q.restores); err != nil || len(entries) != 0 {
		t.Fatalf("the standby restored %v (%v)", entries, err)
	}
}

// A custodian that was not running when a generation was dealt comes back
// under the operator's next policy: its keeper takes the share dealt to
// the key its word offered under the policy before, and reports no fault.
func TestKeeper_UnderTheNextPolicyTakesWhatWasDealtUnderTheOneBefore(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	clock := shared_time.NewSystemClock()
	ks := q.keepers(clock)
	tend(t, ks...)
	q.sentinel(context.Background())
	q.next(ks, 1, "weights v1")
	tend(t, ks...)
	// Generation 1 is dealt to the keys of the words; custodian one does
	// not take it before the policy changes.
	gen1 := q.next(ks, 2, "weights v2")
	tend(t, ks[1], ks[2])

	q.resign(func(p *Policy) { p.Serial++ })
	var err error
	q.verifiers, err = q.pol.CustodianVerifiers(simulatedAnchor)
	must(t, err)
	k := q.keeper(1, clock)
	must(t, k.Tend(context.Background()))
	w := wordOf(t, k.Word())
	if w.PolicySerial != q.pol.Serial || !equalGenerations(heldGenerations(w), 0, 1) || len(w.Faults) != 0 {
		t.Fatalf("custodian one's word under the next policy: %+v (generation 1 is %s)", w, gen1.KeyID)
	}
	if got := kindsOf(q.custodians[0]); got[audit_event.KindKeyShareHeld] != 2 || got[audit_event.KindCustodyFault] != 0 {
		t.Fatalf("custodian one's log: %v", got)
	}
}

// replaced has the operator's next policy name another machine in
// custodian i's place: a signing key, an escrow key and a chip of its
// own, an empty log, and the first machine's copy of the outbox.
func (q *quorum) replaced(i int) {
	q.t.Helper()
	was := q.custodians[i-1]
	c := &custodian{index: uint32(i), kid: ids.KeyID(fmt.Sprintf("custodian-%d-b", i)), signer: keys.NewInMemoryStore(shared_time.NewSystemClock()),
		audit: &memAudit{}, outbox: was.outbox, stop: revocation.List{Serial: 1}, transport: was.transport}
	var err error
	c.escrow, err = escrow.GenerateKey(kms.PolicyForThisProcess().Writes())
	must(q.t, err)
	c.chip, err = tee.NewSimulated([]byte("custodian-image-v1"), bytes.Repeat([]byte{byte(0x90 + i)}, 32))
	must(q.t, err)
	c.vk, err = c.signer.GenerateSigning(c.kid, keys.PurposeSigningAuthority)
	must(q.t, err)
	pemBytes, err := escrow.PublicPEM(c.escrow.PublicKey())
	must(q.t, err)
	q.custodians[i-1] = c
	q.resign(func(p *Policy) {
		custody := *p.Custody
		custody.Custodians = append([]Custodian(nil), p.Custody.Custodians...)
		m := &custody.Custodians[i-1]
		m.SigningKeyID, m.SigningPublicKey, m.EscrowPublicKeyPEM = string(c.kid), c.vk.PublicKey, string(pemBytes)
		m.Measurements, m.AttestorPublicKey = []string{hex.EncodeToString(c.chip.Measurement())}, c.chip.PublicKey()
		p.Serial, p.Custody = p.Serial+1, &custody
	})
	q.verifiers, err = q.pol.CustodianVerifiers(simulatedAnchor)
	must(q.t, err)
}

// Another machine in a custodian's place costs one generation and needs
// no person (ADR 0042, decision 4). Under the next policy the machine
// that took the place cannot take the share dealt to the first machine's
// key, and says so; the sentinel seals the state anew, once, for the set
// the policy names now; and that generation the custodians release.
func TestCustodians_AnotherMachineInACustodiansPlaceCostsOneGeneration(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	clock := shared_time.NewSystemClock()
	ks := q.keepers(clock)
	tend(t, ks...)
	ctx, stop := context.WithCancel(context.Background())
	results := q.sentinel(ctx)
	q.next(ks, 1, "weights v1")
	tend(t, ks...)
	gen1 := q.next(ks, 2, "weights v2")
	tend(t, ks...)
	stop()
	if res := <-results; res.Outcome != sentinel.OutcomeStopped {
		t.Fatalf("the sentinel under the policy before: %+v", res)
	}

	q.replaced(2)
	ks = q.keepers(clock)
	tend(t, ks...)
	newcomer := q.custodians[1]
	if got := kindsOf(newcomer); got[audit_event.KindCustodyFault] == 0 || got[audit_event.KindKeyShareHeld] != 0 {
		t.Fatalf("the machine in custodian two's place, before anything is sealed for it: %v", got)
	}
	if w := wordOf(t, ks[1].Word()); len(w.Held) != 0 || len(w.Faults) == 0 || w.PolicySerial != q.pol.Serial {
		t.Fatalf("its word: %+v", w)
	}

	// The sentinel under the next policy: the same state, sealed anew.
	results = q.sentinel(context.Background())
	chain := q.waitChain(3)
	gen2 := chain[2]
	if gen2.Generation != gen1.Generation+1 || gen2.PayloadSHA256 != gen1.PayloadSHA256 || gen2.KeyID == gen1.KeyID {
		t.Fatalf("sealed anew as %+v after %+v", gen2, gen1)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		tend(t, ks...)
		if w := wordOf(t, ks[1].Word()); equalGenerations(heldGenerations(w), gen2.Generation) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the machine in custodian two's place does not hold generation %d: %+v", gen2.Generation, wordOf(t, ks[1].Word()))
		}
		time.Sleep(20 * time.Millisecond)
	}
	// Once, and no more: the chain stays at three generations.
	time.Sleep(300 * time.Millisecond)
	if n := len(q.waitChain(3)); n != 3 {
		t.Fatalf("%d generations: the state was sealed anew more than once", n)
	}

	must(t, os.WriteFile(q.canary, []byte("read by an intruder"), 0o600))
	if res := <-results; res.Outcome != sentinel.OutcomeCompromised {
		t.Fatalf("sentinel %+v", res)
	}
	reports, errs := q.run(1, 3)
	for i, err := range errs {
		if err != nil || reports[i].Status != StatusRestored || reports[i].Genome == nil || reports[i].Genome.Generation != gen2.Generation {
			t.Fatalf("custodian %d: %+v %v", []int{1, 3}[i], reports[i], err)
		}
	}
	if got := q.restored(gen2.KeyID); got != "weights v2" {
		t.Fatalf("restored %q", got)
	}
}
