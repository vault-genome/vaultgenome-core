// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// unopened is a custodian's store of re-dealings in which one share does
// not open, and backwards one that lists what it keeps in an order of its
// own: by the re-dealings given, the last of them first.
type unopened struct {
	redealt
	not [2]string
}

type backwards struct {
	redealt
	order []string
}

func (b backwards) Kept() ([]KeptShare, error) {
	out, err := b.redealt.Kept()
	slices.SortFunc(out, func(x, y KeptShare) int {
		return cmp.Or(cmp.Compare(slices.Index(b.order, y.Redealing), slices.Index(b.order, x.Redealing)), cmp.Compare(y.KeyID, x.KeyID))
	})
	return out, err
}

func (u unopened) Share(redealing, keyID string) (keyshare.Share, keyshare.Commitments, error) {
	if u.not == [2]string{redealing, keyID} {
		return keyshare.Share{}, nil, errors.New("the share is sealed to another host")
	}
	return u.redealt.Share(redealing, keyID)
}

// When its set is dealt anew a custodian says, in its opening, which
// sharings it holds a checked share of, and deals its share of the one that
// is dealt anew. Its keeper gives both. A share the custodian joined in a
// re-dealing that stands for it is its share of that sharing whether the
// sharing has come in force for it or not: the keeper names what is in
// force — what the sentinel dealt, until a re-dealing put the generation in
// force, and what that re-dealing made from then on — and after it what the
// custodian joined since, in the order of its lineage. It names nothing of a
// generation held by the sentinel's sharing alone, nothing kept of a
// re-dealing that does not stand, and nothing kept of a re-dealing before
// the one by which the generation is held.
func TestKeeper_NamesEverySharingItHoldsACheckedShareOf(t *testing.T) {
	q := newQuorum(t, 1.5, -2)
	q.withReserve(4)
	clock := shared_time.NewSystemClock()
	words := &keeperWords{keepers: map[string]*Keeper{}}
	q.words = words
	q.holder.set(func(h *holder) { h.fail = context.DeadlineExceeded })
	machines, err := q.pol.MachineVerifiers(simulatedAnchor)
	must(t, err)
	// Each custodian keeps what re-dealings made for it in a store of its
	// own: this is the store of custodian two.
	kept := redealt{}
	// foreign, when set, is what each machine is given that it can show: a
	// re-dealing that stands for none of them.
	foreign := ""
	keeper := func(i int, store RedealtShares) *Keeper {
		t.Helper()
		cfg := q.keeperConfig(i, clock)
		var k *Keeper
		all := showsAll(&k)
		cfg.Machines, cfg.Redealt = machines, store
		cfg.Shows = func() string {
			if foreign != "" {
				return foreign
			}
			return all()
		}
		k, err := NewKeeper(cfg)
		must(t, err)
		words.answer(q.pol.Custody.Custodians[i-1].Endpoint, k)
		return k
	}
	// Its store lists what it keeps in an order of its own: the keeper goes
	// by the lineage.
	listing := &backwards{redealt: kept}
	ks := []*Keeper{keeper(1, redealt{}), keeper(2, listing), keeper(3, redealt{})}
	tend(t, ks...)
	results := q.sentinel(context.Background())
	var gens []sentinel.SealRecord
	for i := 1; i <= 3; i++ {
		gens = append(gens, q.next(ks, i, fmt.Sprintf("weights v%d", i)))
		tend(t, ks...)
	}
	c2, k := q.custodians[1], ks[1]
	sealed := func(g int) string { return gens[g].Custody.Commitments.ID() }

	// joined has custodian two keep a share of a new sharing of a generation
	// where it keeps a re-dealing: joined and checked, and in force by
	// nothing. It returns the new sharing.
	joined := func(redealing string, g int) keyshare.Commitments {
		t.Helper()
		dek := make([]byte, 32)
		_, err := rand.Read(dek)
		must(t, err)
		shares, cm, err := keyshare.Split(dek, 2, 3, rand.Reader)
		must(t, err)
		kept[[2]string{redealing, gens[g].KeyID}] = struct {
			share       keyshare.Share
			commitments keyshare.Commitments
		}{shares[1], cm}
		return cm
	}
	// names holds what the keeper names to the sharings given, by generation
	// and in their order, each with the commitments of the sharing named;
	// and its share of each to the share kept of it.
	names := func(why string, want ...[2]string) {
		t.Helper()
		k.Changed()
		tend(t, k)
		said, err := Keepers{k}.Holdings()
		must(t, err)
		var got [][2]string
		for _, h := range said {
			if h.Commitments.ID() != h.Sharing {
				t.Fatalf("%s: the sharing %.12s of %s is named with the commitments of %.12s", why, h.Sharing, h.KeyID, h.Commitments.ID())
			}
			got = append(got, [2]string{h.KeyID, h.Sharing})
			sh, err := k.ShareOf(h.KeyID, h.Sharing)
			must(t, err)
			if sh.Index != 2 || h.Commitments.Check(sh) != nil {
				t.Fatalf("%s: its share of %s in the sharing %.12s: of place %d, and to the commitments named: %v", why, h.KeyID, h.Sharing, sh.Index, h.Commitments.Check(sh))
			}
		}
		if len(got) != len(want) {
			t.Fatalf("%s: it names %d sharings %v; %d were to be named %v", why, len(got), got, len(want), want)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Fatalf("%s: sharing %d it names is %.12s of %s; %.12s of %s was to be named", why, i+1, got[i][1], got[i][0], want[i][1], want[i][0])
			}
		}
	}
	none := func(why string, g int, sharing string) {
		t.Helper()
		if _, err := k.ShareOf(gens[g].KeyID, sharing); err == nil || !strings.Contains(err.Error(), "this custodian holds no share of "+gens[g].KeyID+" in the sharing "+sharing[:12]) {
			t.Fatalf("%s: its share of generation %d in the sharing %.12s: %v", why, g, sharing, err)
		}
	}
	of := func(g int, cm keyshare.Commitments) [2]string { return [2]string{gens[g].KeyID, cm.ID()} }

	// The set in force for the custodian, as its word names it: by the last
	// re-dealing on its log that stands for it — none while the set is the
	// policy's.
	inForce := func(why, want string) {
		t.Helper()
		if got := wordOf(t, k.Word()).InForce; got != want {
			t.Fatalf("%s: the word names the set in force by %q; %q was to be named", why, got, want)
		}
	}

	// What the sentinel dealt, and nothing else: it names nothing, and gives
	// its share of that sharing — the one it was dealt, held to the record.
	names("by the sentinel's sharings alone")
	inForce("by the sentinel's sharings alone", "")
	for g := range gens {
		sh, err := k.ShareOf(gens[g].KeyID, sealed(g))
		must(t, err)
		if sh.Index != 2 || gens[g].Custody.Commitments.Check(sh) != nil {
			t.Fatalf("its share of generation %d in the sentinel's sharing: place %d, %v", g, sh.Index, gens[g].Custody.Commitments.Check(sh))
		}
	}
	none("a sharing of another generation", 0, sealed(1))

	// Custodian three is lost and replaced: the re-dealing stands for
	// custodian two, and it has joined its share of the new sharing of
	// generation 0. Nothing is in force by the re-dealing yet. It holds two
	// sharings of that generation, and names both: the sentinel's, which is
	// in force for it, and then the one it joined.
	r1, err := q.pol.Replacement(q.pol.Set(), 3, 1)
	must(t, err)
	r2, err := q.pol.Replacement(r1.To, 1, 2)
	must(t, err)
	r3, err := q.pol.Replacement(r2.To, 3, 3)
	must(t, err)
	r4, err := q.pol.Replacement(r3.To, 1, 4)
	must(t, err)
	listing.order = []string{aRedealing, r1.ID(), r2.ID(), r3.ID(), r4.ID()}
	q.stood(c2, 2, r1)
	a0 := joined(r1.ID(), 0)
	names("a share joined in a re-dealing that stands, in force by nothing", [2]string{gens[0].KeyID, sealed(0)}, of(0, a0))
	inForce("one re-dealing stands", r1.ID())
	// Its word names only what stands for it on its own log: given that it
	// can show a re-dealing its log has nothing of, it names none.
	foreign = strings.Repeat("ab", 32)
	tend(t, k)
	inForce("what it can show names a re-dealing that does not stand for it", "")
	foreign = ""
	tend(t, k)
	inForce("one re-dealing stands, and it can show that one", r1.ID())

	// What it keeps of a re-dealing that does not stand for it is none of
	// what it holds: it is not named, and not given.
	apart := joined(aRedealing, 1)
	names("a share kept of a re-dealing that does not stand", [2]string{gens[0].KeyID, sealed(0)}, of(0, a0))
	none("a share kept of a re-dealing that does not stand", 1, apart.ID())

	// The re-dealing puts generation 0 in force for it — the operator's stop
	// keeps the key of the sentinel's envelope where it is. From then on it
	// holds the generation by the new sharing and by no other: the
	// sentinel's is the one replaced, and is named no more and given no
	// more, though its envelope could still be opened.
	c2.stop = revocation.List{Serial: 2, StopAll: true, Reason: "an intrusion is being looked into"}
	b0 := q.inForce(c2, 2, r1.ID(), gens[0].Generation, gens[0].KeyID, sealed(0), kept)
	names("in force by the re-dealing", of(0, b0))
	if key, ok := q.store(c2).Lookup(gens[0].Custody.Custodians[1].EscrowKey); !ok || !key.Held() {
		t.Fatal("the key of the envelope of generation 0 went under the operator's stop")
	}
	none("the sentinel's sharing, which a re-dealing replaced", 0, sealed(0))

	// The custodian in place one is lost and replaced, by a re-dealing of
	// the set the first left. It stands for custodian two, which has joined
	// its shares of generations 0 and 1 in it. Generation 0 it holds by what
	// the first re-dealing made and by what it joined in the second;
	// generation 1 by the sentinel's sharing and by what it joined. The
	// generations are named oldest first.
	q.stood(c2, 2, r2)
	c0, c1 := joined(r2.ID(), 0), joined(r2.ID(), 1)
	names("joined in the second re-dealing", of(0, b0), of(0, c0), [2]string{gens[1].KeyID, sealed(1)}, of(1, c1))

	// The second re-dealing puts generation 0 in force. What custodian two
	// keeps of it in the first re-dealing — the share of the sharing
	// replaced, until it is destroyed — comes in force no more, and is
	// named no more.
	d0 := q.inForce(c2, 2, r2.ID(), gens[0].Generation, gens[0].KeyID, b0.ID(), kept)
	if _, still := kept[[2]string{r1.ID(), gens[0].KeyID}]; !still {
		t.Fatal("the share of the first re-dealing was to be kept still")
	}
	names("in force by the second re-dealing", of(0, d0), [2]string{gens[1].KeyID, sealed(1)}, of(1, c1))
	none("a share kept of a re-dealing before the one by which the generation is held", 0, b0.ID())

	// Two re-dealings more stand, and custodian two has joined a share of
	// generation 2 in each of the four. With the sentinel's that is five
	// sharings it holds a share of; an opening names so many of a generation
	// and no more, and the keeper names the newest of them.
	q.stood(c2, 2, r3)
	q.stood(c2, 2, r4)
	var made [][2]string
	for _, r := range []statement.Redealing{r1, r2, r3, r4} {
		made = append(made, of(2, joined(r.ID(), 2)))
	}
	if statement.MaxHeld != 4 {
		t.Fatalf("an opening names %d sharings of a generation: the test is of four", statement.MaxHeld)
	}
	names("five sharings of one generation", append([][2]string{of(0, d0), {gens[1].KeyID, sealed(1)}, of(1, c1)}, made...)...)
	inForce("four re-dealings stand, one after another", r4.ID())
	// The one it does not name it holds all the same, and gives.
	if sh, err := k.ShareOf(gens[2].KeyID, sealed(2)); err != nil || gens[2].Custody.Commitments.Check(sh) != nil {
		t.Fatalf("its share of generation 2 in the sentinel's sharing, which its opening has no room for: %v", err)
	}
	// The order is that of its lineage, whatever order its store lists
	// them in: the share it joined in the last re-dealing is the newest.
	said, err := Keepers{k}.Holdings()
	must(t, err)
	last, _, err := kept.Share(r4.ID(), gens[2].KeyID)
	must(t, err)
	if sh, err := k.ShareOf(gens[2].KeyID, said[len(said)-1].Sharing); err != nil || !bytes.Equal(sh.Bytes(), last.Bytes()) {
		t.Fatalf("the newest sharing of generation 2 is not the one joined in the last re-dealing: %v", err)
	}

	// What it deals when its set is dealt anew is every generation it holds
	// a checked share of.
	if held, err := k.Held(); err != nil || !slices.Equal(held, []string{gens[0].KeyID, gens[1].KeyID, gens[2].KeyID}) {
		t.Fatalf("the generations custodian two holds a share of: %v, %v", held, err)
	}
	// The machine that came in by the first re-dealing was dealt nothing by
	// the sentinel, and nothing is in force for it: it has joined its share
	// of generation 1, and that is a generation it holds, names and deals.
	n, theirs := q.reserve[0], redealt{}
	q.stood(n, 3, r1)
	dek := make([]byte, 32)
	_, err = rand.Read(dek)
	must(t, err)
	shares, e1, err := keyshare.Split(dek, 2, 3, rand.Reader)
	must(t, err)
	theirs[[2]string{r1.ID(), gens[1].KeyID}] = struct {
		share       keyshare.Share
		commitments keyshare.Commitments
	}{shares[2], e1}
	// What it keeps of a re-dealing that does not stand for it is no
	// generation it holds.
	theirs[[2]string{aRedealing, gens[2].KeyID}] = theirs[[2]string{r1.ID(), gens[1].KeyID}]
	cfg := q.keeperConfigOf(n, clock)
	var kn *Keeper
	cfg.Place, cfg.Machines, cfg.Redealt, cfg.Shows = 3, machines, theirs, showsAll(&kn)
	kn, err = NewKeeper(cfg)
	must(t, err)
	if held, err := kn.Held(); err != nil || !slices.Equal(held, []string{gens[1].KeyID}) {
		t.Fatalf("the generations the machine that came in holds a share of: %v, %v", held, err)
	}
	if said, err := (Keepers{kn}).Holdings(); err != nil || len(said) != 1 || said[0].KeyID != gens[1].KeyID || said[0].Sharing != e1.ID() || said[0].Commitments.ID() != e1.ID() {
		t.Fatalf("what the machine that came in names: %+v, %v", said, err)
	}
	if sh, err := kn.ShareOf(gens[1].KeyID, e1.ID()); err != nil || sh.Index != 3 || e1.Check(sh) != nil {
		t.Fatalf("its share of what it joined: %v", err)
	}
	if _, err := kn.ShareOf(gens[1].KeyID, sealed(1)); err == nil || !strings.Contains(err.Error(), "this custodian holds no share of") {
		t.Fatalf("its share of the sentinel's sharing, which was dealt to the machine it replaced: %v", err)
	}
	kn.cfg.Redealt = unlisted{theirs}
	if _, err := kn.Held(); err == nil || !strings.Contains(err.Error(), "the store is not read") {
		t.Fatalf("the generations it holds with a store that is not read: %v", err)
	}

	// A share that does not open is none it can deal: that sharing is not
	// named, and the others are.
	k.cfg.Redealt = unopened{redealt: kept, not: [2]string{r2.ID(), gens[1].KeyID}}
	names("a share that does not open", append([][2]string{of(0, d0)}, made...)...)
	if _, err := k.ShareOf(gens[1].KeyID, c1.ID()); err == nil || !strings.Contains(err.Error(), "the share is sealed to another host") {
		t.Fatalf("its share of a sharing whose share does not open: %v", err)
	}
	// What is kept where the share in force is to be, and is of another
	// sharing, is not that share: the generation is not named, and the
	// share not given.
	k.cfg.Redealt = listing
	was := kept[[2]string{r2.ID(), gens[0].KeyID}]
	kept[[2]string{r2.ID(), gens[0].KeyID}] = kept[[2]string{r2.ID(), gens[1].KeyID}]
	names("another sharing kept in the place of the one in force", append([][2]string{{gens[1].KeyID, sealed(1)}, of(1, c1)}, made...)...)
	if _, err := k.ShareOf(gens[0].KeyID, d0.ID()); err == nil || !strings.Contains(err.Error(), "as its share of the sharing "+d0.ID()[:12]+" is of the sharing "+c1.ID()[:12]) {
		t.Fatalf("its share of the sharing in force, with another kept in its place: %v", err)
	}
	kept[[2]string{r2.ID(), gens[0].KeyID}] = was

	// A store that cannot say what it keeps: nothing is named and nothing
	// given, and it is said — an opening that named less than its dealer
	// holds would have a generation dealt anew from an older sharing.
	k.cfg.Redealt = unlisted{kept}
	if _, err := (Keepers{k}).Holdings(); err == nil || !strings.Contains(err.Error(), "the store is not read") {
		t.Fatalf("what it names with a store that is not read: %v", err)
	}
	if _, err := k.ShareOf(gens[2].KeyID, sealed(2)); err == nil || !strings.Contains(err.Error(), "the store is not read") {
		t.Fatalf("its share with a store that is not read: %v", err)
	}
	// A keeper that was given no way to a store of re-dealings names
	// nothing, and gives what the sentinel dealt: it is asked for no store.
	k.cfg.Redealt = nil
	func() {
		defer func() {
			if r := recover(); r != nil {
				t.Fatalf("a keeper with no store of re-dealings went to one: %v", r)
			}
		}()
		if said, err := (Keepers{k}).Holdings(); err != nil || len(said) != 0 {
			t.Fatalf("what a keeper with no store of re-dealings names: %+v, %v", said, err)
		}
		if _, err := k.ShareOf(gens[2].KeyID, sealed(2)); err != nil {
			t.Fatalf("its share of the sentinel's sharing, with no store of re-dealings: %v", err)
		}
		if _, err := k.ShareOf(gens[0].KeyID, d0.ID()); err == nil || !strings.Contains(err.Error(), "has no way to what it keeps of re-dealings") {
			t.Fatalf("its share of what a re-dealing put in force, with no store of re-dealings: %v", err)
		}
	}()
	_ = results
}
