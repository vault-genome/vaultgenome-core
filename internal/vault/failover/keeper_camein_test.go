// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/replace"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// stood puts on a machine's log that a re-dealing stands for it, in a
// place: the set the re-dealing deals to is in force for that machine from
// there on.
func (q *quorum) stood(c *custodian, index uint32, r statement.Redealing) {
	q.t.Helper()
	payload, err := json.Marshal(replace.StoodPayload{PolicySerial: r.PolicySerial, PolicySHA256: r.PolicySHA256, Index: index, Redealing: r.ID(), Rank: r.Rank,
		From: r.From, To: r.To, InForce: strings.Repeat("cd", 32), Says: strings.Repeat("ef", 32), Acceptances: []statement.AcceptanceRef{},
		Generations: []replace.RedealtGeneration{}, At: time.Now().UTC()})
	must(q.t, err)
	_, err = c.audit.Emit(audit_event.KindCustodySetChanged, payload, "", "", "")
	must(q.t, err)
}

// counting is a verifier that counts its checks: of a report, and of what
// a report claims (tee.Claimer).
type counting struct {
	tee.Verifier
	n *atomic.Int64
}

func (c counting) Verify(evidence tee.Evidence, nonce tee.Nonce) (tee.Measurement, error) {
	c.n.Add(1)
	return c.Verifier.Verify(evidence, nonce)
}

func (c counting) Claimed(evidence tee.Evidence, nonce tee.Nonce) (tee.Measurement, error) {
	c.n.Add(1)
	return tee.ClaimerOf(c.Verifier).Claimed(evidence, nonce)
}

// The machine that came in is a custodian in the place it took. Its keeper
// has its place from the re-dealing that deals to it, holds the sentinel's
// dealings to the sets of its lineage — the policy's, and the one the
// re-dealing left in force — and takes what is dealt to its own keys. A
// generation dealt to the set as it was before, with the share of its
// place at a key of the machine it replaced, is none of its own and no
// fault: it holds that generation by the re-dealing, and says so. The
// custodians that stay take the dealings to the new set as they took those
// to the old; the machine that was replaced, should it still run, cannot.
func TestKeeper_OfTheMachineThatCameIn(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	q.withReserve(1)
	clock := shared_time.NewSystemClock()
	words := &keeperWords{keepers: map[string]*Keeper{}}
	q.words = words
	q.holder.set(func(h *holder) { h.fail = context.DeadlineExceeded })
	machines, err := q.pol.MachineVerifiers(simulatedAnchor)
	must(t, err)
	// Each machine keeps what re-dealings made for it in a store of its own.
	kept := map[uint32]redealt{1: {}, 2: {}, 3: {}}
	ks := []*Keeper{q.keeperOf(1, clock, kept[1]), q.keeperOf(2, clock, kept[2]), q.keeperOf(3, clock, redealt{})}
	tend(t, ks...)
	first, stop := context.WithCancel(context.Background())
	results := q.sentinel(first)
	gen0 := q.next(ks, 1, "weights v1")
	tend(t, ks...)
	late := q.next(ks, 2, "weights v2")
	tend(t, ks...)

	// Custodian three is lost, and replaced by the first machine of the
	// reserve: the re-dealing stands for the two that stay and for the
	// machine that came in, and generation 0 is in force by it for each.
	// Generation 1 is not dealt anew yet.
	r, err := q.pol.Replacement(q.pol.Set(), 3, 1)
	must(t, err)
	n := q.reserve[0]
	in0 := map[uint32]string{}
	for place, c := range map[uint32]*custodian{1: q.custodians[0], 2: q.custodians[1], 3: n} {
		q.stood(c, place, r)
		in0[place] = q.inForce(c, place, r.ID(), gen0.Generation, gen0.KeyID, gen0.Custody.Commitments.ID(), kept[place]).ID()
	}
	cameIn := func() *Keeper {
		t.Helper()
		cfg := q.keeperConfigOf(n, clock)
		var k *Keeper
		cfg.Place, cfg.Machines, cfg.Redealt, cfg.Shows = 3, machines, kept[3], showsAll(&k)
		k, err := NewKeeper(cfg)
		must(t, err)
		words.answer(q.pol.Custody.Reserve[0].Endpoint, k)
		return k
	}
	kn := cameIn()
	// Its lineage: the policy's set, and the set the re-dealing deals to —
	// the one in force for it —, by that re-dealing.
	sets, standing := kn.Lineage()
	if len(sets) != 2 || !slices.Equal(sets[0], r.From) || !slices.Equal(sets[1], r.To) || !slices.Equal(standing, []string{r.ID()}) {
		t.Fatalf("the lineage of the machine that came in: the sets %+v, by the re-dealings %v", sets, standing)
	}
	if kn.Index() != 3 || len(kn.sets) != 2 || kn.sets[1].custodians[2].SigningKeyID != "reserve-1" || kn.sets[1].custodians[2].Index != 3 {
		t.Fatalf("the machine that came in: place %d, the sets of its lineage %+v", kn.Index(), kn.sets)
	}
	// The words beside the shares are checked with verifiers that count.
	var checks atomic.Int64
	counted := CustodianVerifiers{}
	for i, v := range kn.cfg.Verifiers {
		counted[i] = counting{Verifier: v, n: &checks}
	}
	kn.cfg.Verifiers = counted
	tend(t, kn)
	// Generations 0 and 1 were dealt to the policy's set, the share of place
	// three to a key of custodian three's: nothing of them is taken, and
	// nothing is at fault. Generation 0 the machine holds by the re-dealing;
	// generation 1 it does not hold. The word is its own, of its place.
	if got := kindsOf(n); got[audit_event.KindKeyShareHeld] != 0 || got[audit_event.KindCustodyFault] != 0 {
		t.Fatalf("its log after its first pass: %v", got)
	}
	w := wordOf(t, kn.Word())
	if w.Index != 3 || w.Custodian != "reserve-1" || !equalGenerations(heldGenerations(w), 0) || w.Held[0].Sharing != in0[3] || len(w.Faults) != 0 {
		t.Fatalf("its word: %+v", w)
	}
	// Its word names the set in force for it by the re-dealing it came by.
	if w.InForce != r.ID() {
		t.Fatalf("the word of the machine that came in names the set in force by %q; the re-dealing is %s", w.InForce, r.ID())
	}
	if held, err := kn.Held(); err != nil || len(held) != 1 || held[0] != gen0.KeyID {
		t.Fatalf("the generations it holds: %v, %v", held, err)
	}
	// That generation 1 is another machine's it has found once: a pass more
	// checks no word again.
	once := checks.Load()
	tend(t, kn)
	if once == 0 || checks.Load() != once || !kn.others[late.KeyID] || kn.others[gen0.KeyID] {
		t.Fatalf("%d checks of the words beside the shares in the first pass, %d after the second; another machine's: %v", once, checks.Load(), kn.others)
	}

	// The sentinel deals to the set in force: the machine that came in, in
	// place three. It is started again with the lineage of that set in its
	// outbox, held to the policy as the test has it — the re-dealing stood on
	// records the test wrote, which no lineage carries —, and it names the
	// re-dealing in every record it makes. The first is the state sealed
	// anew for that set (ADR 0042, decision 8): generation 2.
	stop()
	<-results
	members, err := q.pol.InForce(r.To)
	must(t, err)
	set, err := q.pol.sentinelSet(members, machines)
	must(t, err)
	const lineage = "the lineage of the re-dealing"
	q.dealing = func(c *sentinel.CustodyConfig) {
		c.SetOf = func(raw []byte) (sentinel.InForce, error) {
			if string(raw) != lineage {
				return sentinel.InForce{}, errors.New("not the lineage of the re-dealing")
			}
			return sentinel.InForce{Custodians: set, Redealings: []string{r.ID()}}, nil
		}
	}
	must(t, os.WriteFile(filepath.Join(q.outbox, sentinel.LineageFile(q.pol.Serial)), []byte(lineage), 0o600))
	results = q.sentinel(context.Background())
	// The custodians that stay are told of the re-dealing; each is given the
	// verifiers of every machine the policy names.
	stayed := func(i int) *Keeper {
		t.Helper()
		cfg := q.keeperConfig(i, clock)
		var k *Keeper
		cfg.Machines, cfg.Redealt, cfg.Shows = machines, kept[uint32(i)], showsAll(&k)
		k, err := NewKeeper(cfg)
		must(t, err)
		words.answer(q.pol.Custody.Custodians[i-1].Endpoint, k)
		tend(t, k)
		return k
	}
	k1, k2 := stayed(1), stayed(2)
	gen1 := q.sealedAnewFor(r)
	if gen1.Custody.Custodians[2].EscrowKey == escrow.KeyTag(q.custodians[2].escrow.PublicKey()) || gen1.Custody.InForce != r.ID() {
		t.Fatalf("generation 1 went to the escrow key of the custodian that was replaced, or names the set of %q", gen1.Custody.InForce)
	}
	tend(t, k1, k2, kn)
	for name, k := range map[string]*Keeper{"custodian one": k1, "custodian two": k2} {
		w := wordOf(t, k.Word())
		if !equalGenerations(heldGenerations(w), 0, 1, 2) || w.Held[2].Sharing != gen1.Custody.Commitments.ID() || len(w.Faults) != 0 {
			t.Fatalf("%s after a generation dealt to the new set: %+v, faults %+v", name, w.Held, w.Faults)
		}
		if w.InForce != r.ID() {
			t.Fatalf("%s names the set in force by %q; the re-dealing that stands for it is %s", name, w.InForce, r.ID())
		}
	}
	if w := wordOf(t, kn.Word()); !equalGenerations(heldGenerations(w), 0, 2) || w.Held[1].Sharing != gen1.Custody.Commitments.ID() || len(w.Faults) != 0 {
		t.Fatalf("the machine that came in after a generation dealt to the new set: %+v, faults %+v", w.Held, w.Faults)
	}
	if held, err := kn.Held(); err != nil || len(held) != 2 || held[0] != gen0.KeyID || held[1] != gen1.KeyID {
		t.Fatalf("the generations it holds, the one by the re-dealing first: %v", held)
	}
	if got := kindsOf(n); got[audit_event.KindKeyShareHeld] != 1 || got[audit_event.KindCustodyFault] != 0 {
		t.Fatalf("the log of the machine that came in: %v", got)
	}
	// Its share went to a key of its own, which opens it; started again, it
	// reads its place and what it holds from its log.
	sh, cm, err := kn.Share(gen1.KeyID)
	must(t, err)
	if sh.Index != 3 || cm.ID() != gen1.Custody.Commitments.ID() {
		t.Fatalf("its share of generation 1: index %d of the sharing %s", sh.Index, cm.ID())
	}
	again := cameIn()
	tend(t, again)
	if w := wordOf(t, again.Word()); !equalGenerations(heldGenerations(w), 0, 2) || kindsOf(n)[audit_event.KindKeyShareHeld] != 1 {
		t.Fatalf("started again: %+v", w.Held)
	}

	// The machine that was replaced runs on, with the policy and nothing
	// more: generation 1 was dealt to a set it does not know. It records
	// nothing of it, and says so once, however many passes it makes.
	var said bytes.Buffer
	replaced := func() *Keeper {
		t.Helper()
		cfg := q.keeperConfig(3, clock)
		cfg.Log = slog.New(slog.NewTextHandler(&said, nil))
		k, err := NewKeeper(cfg)
		must(t, err)
		return k
	}()
	tend(t, replaced)
	tend(t, replaced)
	w = wordOf(t, replaced.Word())
	if !equalGenerations(heldGenerations(w), 0, 1) || len(w.Faults) != 0 || kindsOf(q.custodians[2])[audit_event.KindCustodyFault] != 0 {
		t.Fatalf("the machine that was replaced: holds %v, faults %+v, its log %v", heldGenerations(w), w.Faults, kindsOf(q.custodians[2]))
	}
	if n := strings.Count(said.String(), "does not know yet"); n != 1 || !strings.Contains(said.String(), r.ID()) {
		t.Fatalf("the machine that was replaced said %d times that it does not know the set:\n%s", n, said.String())
	}
	// Nothing on its log has a re-dealing stand for it: its word names the
	// policy's set.
	if w.InForce != "" {
		t.Fatalf("the machine that was replaced names the set in force by %q", w.InForce)
	}
	// And a custodian that stays and was not told of the re-dealing takes
	// nothing dealt to the new set either, until it is.
	untold, err := NewKeeper(func() KeeperConfig { cfg := q.keeperConfig(1, clock); cfg.Redealt = kept[1]; return cfg }())
	wantErr(t, "a custodian that stays, with a re-dealing on its log and no verifier for the machine that came in", err, "was given no verifier for the TEE of every machine of the set it deals to")
	if untold != nil {
		t.Fatal("a keeper was made of it")
	}
	_ = results
}

// What a keeper is not made of, and what it does not read: a machine of
// the reserve with no place, or one the set has not; a custodian of the
// policy in another place than its own; and a log on which a re-dealing
// stands for this machine in a place where the set it deals to has
// another.
func TestKeeper_OfAMachineOfTheReserveNeedsItsPlace(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	q.withReserve(1)
	clock := shared_time.NewSystemClock()
	machines, err := q.pol.MachineVerifiers(simulatedAnchor)
	must(t, err)
	n := q.reserve[0]
	of := func(c *custodian, place uint32) error {
		cfg := q.keeperConfigOf(c, clock)
		var k *Keeper
		cfg.Place, cfg.Machines, cfg.Shows = place, machines, showsAll(&k)
		k, err := NewKeeper(cfg)
		return err
	}
	wantErr(t, "a machine of the reserve with no place", of(n, 0), "names reserve-1 in its reserve: it keeps shares in the place it takes, one of 3, and was given the place 0")
	wantErr(t, "a machine of the reserve in a place the set has not", of(n, 4), "one of 3, and was given the place 4")
	must(t, of(n, 2))
	wantErr(t, "a custodian in another place than its own", of(q.custodians[0], 2), "names custodian-1 as custodian 1, and it was given the place 2")
	must(t, of(q.custodians[0], 1))
	must(t, of(q.custodians[0], 0))
	// A machine the policy names nowhere is none, with a place or without.
	stranger := &custodian{kid: "another-machine", escrow: n.escrow, chip: n.chip, vk: n.vk, signer: n.signer, audit: &memAudit{}, outbox: n.outbox}
	wantErr(t, "a machine the policy does not name", of(stranger, 2), "is none of theirs")
	// Nor is a machine that signs as the reserve's and keeps another escrow
	// key than the one the policy names for it.
	other, err := escrow.GenerateKey(kms.PolicyForThisProcess().Writes())
	must(t, err)
	stranger = &custodian{kid: n.kid, escrow: other, chip: n.chip, vk: n.vk, signer: n.signer, audit: &memAudit{}, outbox: n.outbox}
	wantErr(t, "a machine with another escrow key than the reserve's", of(stranger, 2), "is none of theirs")

	// A re-dealing stands for the machine in place two, by its log — and
	// the set it deals to has the machine in place three.
	r, err := q.pol.Replacement(q.pol.Set(), 3, 1)
	must(t, err)
	q.stood(n, 2, r)
	wantErr(t, "a re-dealing that stands for it in another machine's place", of(n, 2), "has a re-dealing stand for this machine in place 2, and the set it deals to has another machine there")
	// In place three the same log reads: the record is of another place.
	must(t, of(n, 3))
	// A set with a machine the policy does not name is no set of the
	// machine's lineage.
	strange := r
	strange.To = append(strange.To[:0:0], r.To...)
	strange.To[1].ID = "another-machine"
	q.stood(n, 3, strange)
	wantErr(t, "a set with a machine the policy does not name", of(n, 3), "names no machine another-machine")
}
