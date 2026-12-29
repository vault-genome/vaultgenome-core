// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// When its set is dealt anew, a custodian that stays deals its share of
// each generation in the sharing in force for it, and the sharing dealt
// anew is known by its commitments. The keeper gives both: the share the
// sentinel dealt, opened from its envelope and held to the seal record; or,
// of a generation a re-dealing put in force, the share that re-dealing
// made, with the commitments it is kept with. What the custodian's word
// would not name, the keeper does not give.
func TestKeeper_GivesItsShareOfTheSharingInForce(t *testing.T) {
	r := newReplacing(t)
	r.holder.set(func(h *holder) { h.fail = errors.New("the standby is not reachable") })
	results := r.sentinel(context.Background())
	gen0 := r.next(r.ks, 1, "weights v1")
	tend(t, r.ks...)
	gen1 := r.next(r.ks, 2, "weights v2")
	tend(t, r.ks...)
	c2, k := r.custodians[1], r.ks[1]

	// What the sentinel dealt.
	for _, rec := range []sentinel.SealRecord{gen0, gen1} {
		sh, cm, err := k.Share(rec.KeyID)
		must(t, err)
		if cm.ID() != rec.Custody.Commitments.ID() || sh.Index != 2 || cm.Check(sh) != nil {
			t.Fatalf("generation %d: share %d of the sharing %s, which checks: %v; the record's sharing is %s", rec.Generation, sh.Index, cm.ID(), cm.Check(sh), rec.Custody.Commitments.ID())
		}
	}
	if held, err := k.Held(); err != nil || !slices.Equal(held, []string{gen0.KeyID, gen1.KeyID}) {
		t.Fatalf("the generations custodian two holds: %v, %v", held, err)
	}
	// The sharing the sentinel dealt of a generation is known by its
	// commitments, to a custodian that holds a share of it and to one that
	// does not: custodian three has taken nothing, and its last pass trusted
	// the same records.
	for name, of := range map[string]*Keeper{"a custodian that holds a share": k, "one that holds none": r.keeperOf(3, r.clock, redealt{})} {
		if name == "one that holds none" {
			of.held = map[string]heldShare{}
			if _, _, err := of.trusted(); err != nil {
				t.Fatal(err)
			}
		}
		if s, ok := of.Sealed(gen1.KeyID); !ok || s.Commitments.ID() != gen1.Custody.Commitments.ID() || !slices.Equal(s.To, setOf(gen1)) || !slices.Equal(s.To, r.pol.Set()) ||
			s.InForce != "" || s.PolicySerial != r.pol.Serial {
			t.Fatalf("%s: the sharing the sentinel dealt of generation 1, the set it dealt it to, the re-dealing that set came by and the policy: %v, %+v", name, ok, s)
		}
		if _, ok := of.Sealed("genome-000000000009-g9-000000000000"); ok {
			t.Fatalf("%s: the sharing of a generation it has no record of", name)
		}
	}
	// Two custodians' shares of a generation are of one sharing, and give
	// its key: the one the commitments are of.
	one, _, err := r.ks[0].Share(gen1.KeyID)
	must(t, err)
	two, cm, err := k.Share(gen1.KeyID)
	must(t, err)
	if _, err := keyshare.Combine([]keyshare.Share{one, two}, cm); err != nil {
		t.Fatalf("the shares of custodians one and two of generation 1: %v", err)
	}

	// Generation 0 is in force by a re-dealing: the share that re-dealing
	// made, of its sharing — and the key of the envelope has gone.
	in0 := r.inForce(c2, 2, aRedealing, gen0.Generation, gen0.KeyID, gen0.Custody.Commitments.ID(), r.kept)
	k.Changed()
	tend(t, k)
	if r.keyHeld(2, gen0.Custody.Custodians[1].EscrowKey) {
		t.Fatal("the key of the envelope of generation 0 is held still")
	}
	sh, cm, err := k.Share(gen0.KeyID)
	must(t, err)
	kept := r.kept[[2]string{aRedealing, gen0.KeyID}]
	if cm.ID() != in0.ID() || !bytes.Equal(sh.Bytes(), kept.share.Bytes()) {
		t.Fatalf("generation 0 after the re-dealing: a share of the sharing %s; in force is %s", cm.ID(), in0.ID())
	}
	if held, err := k.Held(); err != nil || !slices.Equal(held, []string{gen0.KeyID, gen1.KeyID}) {
		t.Fatalf("the generations custodian two holds after the re-dealing: %v, %v", held, err)
	}
	// What the sentinel dealt of it is what it was.
	if s, ok := k.Sealed(gen0.KeyID); !ok || s.Commitments.ID() != gen0.Custody.Commitments.ID() || !slices.Equal(s.To, setOf(gen0)) {
		t.Fatalf("the sharing the sentinel dealt of generation 0, after the re-dealing: %v", ok)
	}
	// What it holds by sharings that re-dealings made is generation 0, by
	// that sharing, with the commitments kept with its share: what its
	// opening says when its set is dealt anew. It names nothing of a
	// generation it holds by the sentinel's sharing.
	named := func(h statement.Holding, keyID string, cm keyshare.Commitments) bool {
		return h.KeyID == keyID && h.Sharing == cm.ID() && h.Commitments.ID() == cm.ID()
	}
	holdings := func(k *Keeper) []statement.Holding {
		t.Helper()
		said, err := Keepers{k}.Holdings()
		must(t, err)
		return said
	}
	if said := holdings(k); len(said) != 1 || !named(said[0], gen0.KeyID, in0) {
		t.Fatalf("what custodian two holds by re-dealings: %+v", said)
	}

	// What it does not give, and does not name: an opening says of each
	// sharing what the custodian has a share of to deal.
	wantErr(t, "a generation it holds nothing of", second(k.dealt("genome-000000000009-g9-000000000000")), "this custodian holds no share of")
	delete(r.kept, [2]string{aRedealing, gen0.KeyID})
	wantErr(t, "a share that is not where the re-dealing is kept", second(k.Share(gen0.KeyID)), "no share of that key in that re-dealing")
	if said := holdings(k); len(said) != 0 {
		t.Fatalf("a generation whose share is not where the re-dealing is kept is named as held: %+v", said)
	}
	r.kept[[2]string{aRedealing, gen0.KeyID}] = struct {
		share       keyshare.Share
		commitments keyshare.Commitments
	}{kept.share, gen1.Custody.Commitments}
	wantErr(t, "another sharing kept in its place", second(k.Share(gen0.KeyID)), "as its share of the sharing "+in0.ID()[:12])
	if said := holdings(k); len(said) != 0 {
		t.Fatalf("a generation with another sharing kept in the place of the one in force is named as held: %+v", said)
	}
	r.kept[[2]string{aRedealing, gen0.KeyID}] = kept
	k.cfg.Redealt = nil
	wantErr(t, "no way to what is kept", second(k.Share(gen0.KeyID)), "has no way to what it keeps of re-dealings")
	// A keeper that has not passed has trusted no record of the sentinel's.
	fresh := r.keeperOf(2, r.clock, r.kept)
	wantErr(t, "before its first pass", second(fresh.Share(gen1.KeyID)), "no record of the sentinel's for "+gen1.KeyID)
	tend(t, fresh)
	if _, _, err := fresh.Share(gen1.KeyID); err != nil {
		t.Fatalf("after its first pass: %v", err)
	}

	// A generation in force by a re-dealing while the key of its envelope is
	// there still — the operator's stop keeps it: the share in force is the
	// one the re-dealing made, and that is the one given.
	c2.stop = revocation.List{Serial: 2, StopAll: true, Reason: "an intrusion is being looked into"}
	in1 := r.inForce(c2, 2, aRedealing, gen1.Generation, gen1.KeyID, gen1.Custody.Commitments.ID(), r.kept)
	fresh.Changed()
	tend(t, fresh)
	if _, taken := fresh.held[gen1.KeyID]; !taken || !r.keyHeld(2, gen1.Custody.Custodians[1].EscrowKey) {
		t.Fatal("the key of the envelope of generation 1 went under the operator's stop")
	}
	sh, cm, err = fresh.Share(gen1.KeyID)
	must(t, err)
	if cm.ID() != in1.ID() || !bytes.Equal(sh.Bytes(), r.kept[[2]string{aRedealing, gen1.KeyID}].share.Bytes()) {
		t.Fatalf("generation 1, in force by a re-dealing with its envelope's key there still: a share of the sharing %s; in force is %s", cm.ID(), in1.ID())
	}
	// Both generations are held by sharings that re-dealings made, and are
	// named oldest first.
	if said := holdings(fresh); len(said) != 2 || !named(said[0], gen0.KeyID, in0) || !named(said[1], gen1.KeyID, in1) {
		t.Fatalf("what custodian two holds by re-dealings, with two generations: %+v", said)
	}
	_ = results
}

// Share is this custodian's share of a generation in the sharing in force
// for it, with the commitments of that sharing: of those it holds a checked
// share of (checked), opened as the one it deals is (ShareOf).
func (k *Keeper) Share(keyID string) (keyshare.Share, keyshare.Commitments, error) {
	kept, err := k.listed()
	if err != nil {
		return keyshare.Share{}, nil, err
	}
	in := k.redealt[keyID].redealing
	for _, c := range k.checked(keyID, kept) {
		if c.redealing == in {
			return k.share(keyID, c)
		}
	}
	return keyshare.Share{}, nil, fmt.Errorf("this custodian holds no share of %s in the sharing in force", keyID)
}

// second is the error of a call that returns a share and its commitments.
func second(_ keyshare.Share, _ keyshare.Commitments, err error) error { return err }

// setOf is the set a record names its shares dealt to, the machine in each
// place.
func setOf(rec sentinel.SealRecord) []statement.Seat {
	out := make([]statement.Seat, len(rec.Custody.Custodians))
	for i, m := range rec.Custody.Custodians {
		out[i] = statement.Seat{Place: m.Index, ID: m.Custodian}
	}
	return out
}

// What the keeper gives a re-dealing of a generation's record is what the
// record names (replace.Sealed): of one dealt to the set a re-dealing left,
// the machine in each place, that re-dealing, and the policy it dealt
// under.
func TestSentinelChain_GivesWhatTheRecordNamesOfTheSetItDealtTo(t *testing.T) {
	_, cm, err := keyshare.Split(bytes.Repeat([]byte{7}, 32), 2, 3, rand.Reader)
	must(t, err)
	rec := sentinel.SealRecord{KeyID: "genome-000000000001-g1-000000000000", Custody: &sentinel.Custody{Commitments: cm, InForce: strings.Repeat("cd", 32), PolicySerial: 9,
		Custodians: []sentinel.Custodian{{Index: 1, EscrowKey: "e1", Custodian: "reserve-1"}, {Index: 2, EscrowKey: "e2", Custodian: "custodian-2"}, {Index: 3, EscrowKey: "e3", Custodian: "custodian-3"}}}}
	c := sentinelChain{trusted: []sentinel.SealRecord{rec}}
	s, ok := c.sealed(rec.KeyID)
	want := []statement.Seat{{Place: 1, ID: "reserve-1"}, {Place: 2, ID: "custodian-2"}, {Place: 3, ID: "custodian-3"}}
	if !ok || s.Commitments.ID() != cm.ID() || !slices.Equal(s.To, want) || s.InForce != rec.Custody.InForce || s.PolicySerial != 9 {
		t.Fatalf("what the keeper gives of the record: %v, %+v", ok, s)
	}
}
