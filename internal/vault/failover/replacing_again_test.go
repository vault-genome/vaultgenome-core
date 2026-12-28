// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	mrand "math/rand"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/kept"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/replace"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// kept is how many re-dealings a machine keeps anything of.
func (m *replacer) kept(t *testing.T) int {
	t.Helper()
	all, err := m.store.Redealings()
	must(t, err)
	return len(all)
}

// lineage is the lineage a machine gives, as whoever asks holds it: decoded,
// and the set it ends in by the policy.
func (x *replacingRig) lineage(m *replacer) (replace.Lineage, []statement.Seat) {
	x.t.Helper()
	raw, err := m.rs.Lineage()
	must(x.t, err)
	var l replace.Lineage
	must(x.t, json.Unmarshal(raw, &l))
	set, err := x.pol.Named(x.machines).Set(l)
	must(x.t, err)
	return l, set
}

// shows is a carrier that gives one thing for the lineage of whoever is
// asked for one, and counts how often it was asked.
type shows struct {
	hands
	lineage []byte
	asked   *int
}

func (s shows) Lineage(context.Context, Custodian) ([]byte, error) {
	*s.asked++
	if s.lineage == nil {
		return nil, errors.New("nobody answers")
	}
	return s.lineage, nil
}

// meets is a way to the others on which something happens while a lineage is asked
// for.
type meets struct {
	shows
	does func()
}

func (m meets) Lineage(ctx context.Context, to Custodian) ([]byte, error) {
	m.does()
	return m.shows.Lineage(ctx, to)
}

// The plan's step 11, a second time: of the set the first replacement left,
// a custodian is lost, and the two that remain — one of them the machine
// that came in by the first — replace it with the next machine of the
// reserve, each by its own rounds. The custodians that stay know their set
// by their own logs. The machine that comes in was no part of the
// re-dealing that made the set: asked for a key, it answers nothing until
// it has asked the custodian that asks it how the set came to be, held the
// lineage it is given to the operator's policy, and kept it. Each custodian
// that stays says in its opening what it holds a share of, deals its share
// of the sharing the first replacement made, and when the generations are
// in force in the second, destroys what it kept of the first. Any two of
// the three new shares give each key, the key the sentinel sealed; the
// share of the custodian that was lost fits none; and each of the three
// gives whoever asks the lineage of the set: two re-dealings, which hold to
// the policy.
func TestReplacing_ASecondCustodianIsLostAndReplaced(t *testing.T) {
	t.Parallel()
	x := newReplacingRig(t, 2)
	one, two, three := x.wire(x.custodians[0], 0, nil), x.wire(x.custodians[1], 0, nil), x.wire(x.custodians[2], 0, nil)
	ks := []*Keeper{one.keeper, two.keeper, three.keeper}
	tend(t, ks...)
	results := x.sentinel(context.Background())
	gens := []sentinel.SealRecord{x.next(ks, 1, "weights v1")}
	tend(t, ks...)
	gens = append(gens, x.next(ks, 2, "weights v2"))
	tend(t, ks...)
	keyIDs := []string{gens[0].KeyID, gens[1].KeyID}
	sealed := map[string][]byte{}
	for _, g := range gens {
		a, cm, err := one.keeper.Share(g.KeyID)
		must(t, err)
		b, _, err := two.keeper.Share(g.KeyID)
		must(t, err)
		sealed[g.KeyID], err = keyshare.Combine([]keyshare.Share{a, b}, cm)
		must(t, err)
	}
	// With nothing replaced yet a machine gives the lineage of the policy's
	// own set: no re-dealing.
	if l, set := x.lineage(two); len(l.Steps) != 0 || !slices.Equal(set, x.pol.Set()) {
		t.Fatalf("the lineage of the policy's own set: %d re-dealings, the set %+v", len(l.Steps), set)
	}

	// Custodian three is lost, and the first machine of the reserve takes
	// its place.
	delete(x.carrier, three.named.Endpoint)
	r1, err := x.pol.Replacement(x.pol.Set(), 3, 1)
	must(t, err)
	in1 := x.wire(x.reserve[0], 3, nil)
	x.replaced(r1, []*replacer{one, two, in1}, keyIDs...)
	first, lost := map[string]string{}, map[string]keyshare.Share{}
	for _, g := range gens {
		sh, cm, err := one.keeper.Share(g.KeyID)
		must(t, err)
		first[g.KeyID], lost[g.KeyID] = cm.ID(), sh
	}

	// Custodian one is lost, and the second machine of the reserve is to
	// take its place: a re-dealing of the set the first one left.
	delete(x.carrier, one.named.Endpoint)
	r2, err := x.pol.Replacement(r1.To, 1, 2)
	must(t, err)
	in2 := x.wire(x.reserve[1], 1, nil)
	// The machine that comes in does not know that set to have been in
	// force, and takes no part by itself: its round is refused, and it keeps
	// nothing.
	if _, err := in2.rs.Round(context.Background(), r2, x.carrier, nil, nil); !errors.Is(err, ErrNotShown) {
		t.Fatalf("the round of a machine in a re-dealing of a set it was not shown: %v", err)
	}
	// Nobody has asked it anything: it asks nobody how a set came to be.
	asked := 0
	learns(t, in2.rs, shows{hands: x.carrier, asked: &asked})
	// Nor does a question that is not its asker's have it ask anybody: the
	// question of custodian two for a key, under another signature.
	dealer, err := two.rs.c.member(r2, nil)
	must(t, err)
	question, err := dealer.Ask(1, "", bytes.Repeat([]byte{9}, statement.NumberSize))
	must(t, err)
	var forged map[string]any
	must(t, json.Unmarshal(question, &forged))
	forged["signature"] = "AAAA" + forged["signature"].(string)[4:]
	unsigned, err := json.Marshal(forged)
	must(t, err)
	if _, err := in2.rs.Asked(unsigned); err == nil || errors.Is(err, ErrNotShown) {
		t.Fatalf("a question under another signature than its asker's: %v", err)
	}
	learns(t, in2.rs, shows{hands: x.carrier, asked: &asked})
	if asked != 0 || in2.kept(t) != 0 {
		t.Fatalf("after a question that is nobody's the machine asked for a lineage %d times, and keeps %d re-dealings", asked, in2.kept(t))
	}
	// A custodian that stays asks it for a key: it answers nothing, keeps
	// nothing of the re-dealing, and nobody is at fault.
	turned := x.round(two, r2)
	refused := false
	for _, err := range turned.Later {
		refused = refused || (errors.Is(err, ErrNotShown) && strings.Contains(err.Error(), "ask reserve-2 for a key"))
	}
	if !refused || in2.kept(t) != 0 || asked != 0 {
		t.Fatalf("a machine asked into a set it was not shown: refused %v (%v), it keeps %d re-dealings, asked for a lineage %d times", refused, turned.Later, in2.kept(t), asked)
	}
	// What it is given for a lineage and is none, it does not keep: what
	// does not decode, a lineage that ends in another set than the one it is
	// asked into, one whose re-dealing does not hold to the policy, and one
	// that is too large to be one.
	whole, err := two.rs.Lineage()
	must(t, err)
	var l replace.Lineage
	must(t, json.Unmarshal(whole, &l))
	if len(l.Steps) != 1 || l.Steps[0].Redealing.ID() != r1.ID() {
		t.Fatalf("the lineage custodian two gives: %d re-dealings", len(l.Steps))
	}
	short := l
	short.Steps = nil
	none, err := json.Marshal(short)
	must(t, err)
	spoiled := l
	spoiled.Steps = []replace.Step{{Redealing: l.Steps[0].Redealing, Acceptances: l.Steps[0].Acceptances, Stands: l.Steps[0].Stands[:1]}}
	unstood, err := json.Marshal(spoiled)
	must(t, err)
	tooMany, err := json.Marshal(replace.Lineage{Schema: replace.LineageSchema, Steps: make([]replace.Step, replace.MaxSteps+1)})
	must(t, err)
	for name, c := range map[string]struct {
		lineage []byte
		want    string
	}{
		"what does not decode":                        {[]byte("a lineage"), "does not decode"},
		"more re-dealings than a lineage holds":       {tooMany, "does not decode: replace: a list holds more than its reader takes: more than 255"},
		"the lineage of the policy's own set":         {none, "ends in another set than the one it asks this machine into"},
		"a re-dealing that one member says stands":    {unstood, "failover: the lineage custodian-2 gives: replace: re-dealing 1 of the lineage: replace: 1 members of the new set record that the re-dealing stands for them"},
		"more than a lineage is":                      {make([]byte, kept.MaxLineageBytes+1), "a lineage of"},
		"nobody answers the question for the lineage": {nil, "ask custodian-2 how its set came to be: nobody answers"},
	} {
		asked = 0
		later, err := in2.rs.Learn(context.Background(), shows{hands: x.carrier, lineage: c.lineage, asked: &asked}, nil)
		must(t, err)
		if later == nil || !strings.Contains(later.Error(), c.want) || asked != 1 {
			t.Fatalf("%s: %v (asked %d times), want %q", name, later, asked, c.want)
		}
		if raw, err := in2.store.Lineage(); err != nil || raw != nil {
			t.Fatalf("%s: the machine keeps a lineage: %v", name, err)
		}
		if _, err := in2.rs.Round(context.Background(), r2, x.carrier, nil, nil); !errors.Is(err, ErrNotShown) {
			t.Fatalf("%s: after it, the machine's round: %v", name, err)
		}
	}

	// Given the lineage of the set, it cannot keep it: that is its own fault, and
	// it asks again.
	if os.Geteuid() != 0 {
		asked = 0
		must(t, os.Chmod(in2.dir, 0o500))
		for range 2 {
			later, err := in2.rs.Learn(context.Background(), shows{hands: x.carrier, lineage: whole, asked: &asked}, nil)
			if later != nil || !errors.Is(err, fs.ErrPermission) {
				t.Fatalf("a lineage that this machine cannot keep: %v, left for later: %v", err, later)
			}
		}
		must(t, os.Chmod(in2.dir, 0o700))
		if asked != 2 {
			t.Fatalf("asked %d times for a lineage it could not keep", asked)
		}
	}

	// It is given the lineage of the set: it holds it to the policy, keeps
	// it as it came, and asks no more. From then on it knows the set, and
	// answers the custodian's question for a key — before it has taken a
	// round of its own.
	asked = 0
	asks := in2.rs.unshown
	learns(t, in2.rs, shows{hands: x.carrier, lineage: whole, asked: &asked})
	raw, err := in2.store.Lineage()
	must(t, err)
	if asked != 1 || !bytes.Equal(raw, whole) {
		t.Fatalf("shown the lineage, the machine asked %d times, and keeps what it was shown: %v", asked, bytes.Equal(raw, whole))
	}
	learns(t, in2.rs, shows{hands: x.carrier, asked: &asked})
	if asked != 1 {
		t.Fatalf("a machine that has been shown its set asked for the lineage again: %d times", asked)
	}
	// While it asks about one set it is asked into another: it asks about that next.
	asked, in2.rs.unshown = 0, asks
	learns(t, in2.rs, meets{shows{hands: x.carrier, lineage: whole, asked: &asked}, func() { in2.rs.unshown = &unshown{by: asks.by, from: r1.From} }})
	later, err := in2.rs.Learn(context.Background(), shows{hands: x.carrier, lineage: whole, asked: &asked}, nil)
	must(t, err)
	if want := "failover: the lineage custodian-2 gives ends in another set than the one it asks this machine into"; later == nil || later.Error() != want || asked != 2 {
		t.Fatalf("asked into another set meanwhile: %v (asked %d times), want %q", later, asked, want)
	}
	in2.rs.unshown = nil
	turned = x.round(two, r2)
	for _, err := range turned.Later {
		if errors.Is(err, ErrNotShown) {
			t.Fatalf("the machine was shown the set, and refuses the question still: %v", err)
		}
	}
	if in2.kept(t) != 1 {
		t.Fatalf("after the question of a custodian that deals, the machine keeps %d re-dealings", in2.kept(t))
	}

	// The three carry the replacement through.
	members := []*replacer{two, in1, in2}
	x.replaced(r2, members, keyIDs...)
	for _, m := range members {
		if n := kindsOf(m.c)[audit_event.KindCustodyFault]; n != 0 {
			t.Fatalf("%s recorded %d faults in the second replacement", m.c.kid, n)
		}
	}

	// Each keeper names one new sharing of each generation: not the
	// sentinel's, and not the one the first replacement made.
	second := map[string]string{}
	for _, m := range members {
		w := wordOf(t, m.keeper.Word())
		if !equalGenerations(heldGenerations(w), 0, 1) || len(w.Faults) != 0 {
			t.Fatalf("%s after the second replacement holds %v, faults %+v", m.c.kid, heldGenerations(w), w.Faults)
		}
		for i, g := range gens {
			if w.Held[i].Sharing == g.Custody.Commitments.ID() || w.Held[i].Sharing == first[g.KeyID] {
				t.Fatalf("%s names a sharing of generation %d that the second replacement replaced", m.c.kid, g.Generation)
			}
			if was, ok := second[g.KeyID]; ok && was != w.Held[i].Sharing {
				t.Fatalf("%s names the sharing %s of generation %d; another member names %s", m.c.kid, w.Held[i].Sharing, g.Generation, was)
			}
			second[g.KeyID] = w.Held[i].Sharing
		}
	}
	if in2.keeper.Index() != 1 {
		t.Fatalf("the machine that came in second says its word of the place %d", in2.keeper.Index())
	}
	// Any two of the three new shares give each key — the key the sentinel
	// sealed — and the share of the custodian that was lost, of the sharing
	// the first replacement made, fits none.
	for _, g := range gens {
		shares := map[*replacer]keyshare.Share{}
		var cm keyshare.Commitments
		for _, m := range members {
			var err error
			shares[m], cm, err = m.keeper.Share(g.KeyID)
			must(t, err)
			if cm.ID() != second[g.KeyID] {
				t.Fatalf("%s gives a share of the sharing %s of generation %d", m.c.kid, cm.ID(), g.Generation)
			}
		}
		for _, pair := range [][2]*replacer{{two, in1}, {two, in2}, {in1, in2}} {
			key, err := keyshare.Combine([]keyshare.Share{shares[pair[0]], shares[pair[1]]}, cm)
			must(t, err)
			if !bytes.Equal(key, sealed[g.KeyID]) {
				t.Fatalf("generation %d: the new shares of %s and %s give another key than the sentinel sealed", g.Generation, pair[0].c.kid, pair[1].c.kid)
			}
		}
		if _, err := keyshare.Combine([]keyshare.Share{shares[two], lost[g.KeyID]}, cm); err == nil {
			t.Fatalf("generation %d: the share of the custodian that was lost goes with a new one", g.Generation)
		}
	}
	// The custodians that stayed dealt the sharing the first replacement
	// made, and have destroyed what they kept of it: each names one sharing
	// of a generation, the new one, and has no share of the one before.
	for _, m := range []*replacer{two, in1} {
		said, err := m.keeper.Holdings()
		must(t, err)
		if len(said) != len(gens) {
			t.Fatalf("%s names %d sharings after the second replacement: %+v", m.c.kid, len(said), said)
		}
		for i, g := range gens {
			if said[i].KeyID != g.KeyID || said[i].Sharing != second[g.KeyID] {
				t.Fatalf("%s names the sharing %.12s of generation %d", m.c.kid, said[i].Sharing, g.Generation)
			}
			if _, err := m.keeper.ShareOf(g.KeyID, first[g.KeyID]); err == nil {
				t.Fatalf("%s gives its share of generation %d in the sharing the first replacement made, after the second replaced it", m.c.kid, g.Generation)
			}
		}
		before, err := m.store.Of(r1)
		must(t, err)
		old, err := before.Shares()
		must(t, err)
		if len(old) != len(gens) {
			t.Fatalf("%s keeps the record of %d shares of the first replacement", m.c.kid, len(old))
		}
		for _, s := range old {
			if s.DestroyedAt.IsZero() {
				t.Fatalf("%s keeps its share of %s in the first replacement still", m.c.kid, s.KeyID)
			}
		}
	}

	// Each of the three gives the lineage of the set to whoever asks: the
	// two re-dealings, which hold to the policy and end in the set in
	// force. The machine that came in second gives the first as it was
	// shown it, and the second as it keeps it.
	for _, m := range members {
		l, set := x.lineage(m)
		if len(l.Steps) != 2 || l.Steps[0].Redealing.ID() != r1.ID() || l.Steps[1].Redealing.ID() != r2.ID() || !slices.Equal(set, r2.To) {
			t.Fatalf("the lineage %s gives: %d re-dealings, the set %+v", m.c.kid, len(l.Steps), set)
		}
	}
	if set := r2.To; set[0].ID != "reserve-2" || set[1].ID != "custodian-2" || set[2].ID != "reserve-1" {
		t.Fatalf("the set in force: %+v", set)
	}

	// Started again, the machine that came in second knows what it was
	// shown: it gives the same lineage, and takes its round in the
	// re-dealing.
	again := x.wire(in2.c, 1, in2)
	if l, set := x.lineage(again); len(l.Steps) != 2 || !slices.Equal(set, r2.To) {
		t.Fatalf("the lineage the machine gives after a restart: %d re-dealings, the set %+v", len(l.Steps), set)
	}
	x.round(again, r2)
	if !x.stands(again, r2, keyIDs...) {
		t.Fatal("after a restart the second replacement does not stand for the machine that came in by it")
	}
	// What it keeps as shown to it, and does not end in the set it came
	// into, is no beginning of its lineage: it gives none.
	must(t, again.store.PutLineage(none))
	must(t, again.rs.Refresh())
	if _, err := again.rs.Lineage(); err == nil || !strings.Contains(err.Error(), "does not end in the set it came into") {
		t.Fatalf("the lineage of a machine whose shown lineage ends elsewhere: %v", err)
	}
	// That is this machine's own fault: whoever keeps its log is told, before
	// the one who asks; and also where its word names no set for it.
	var told string
	w := httptest.NewRecorder()
	again.rs.c.Unserved = func(what string, err error) {
		told += fmt.Sprintf("%s: %v (answered %q). ", what, err, w.Body.String())
	}
	again.rs.ServeLineage(w, httptest.NewRequest(http.MethodGet, "/", nil))
	const why = `how its set came to be: failover: what this machine was shown of its set's lineage does not end in the set it came into (answered "%s"). `
	if want := fmt.Sprintf(why, ""); w.Code != http.StatusInternalServerError || told != want {
		t.Fatalf("a lineage that cannot be given: %d, told %q, want %q", w.Code, told, want)
	}
	told, w = "", httptest.NewRecorder()
	if shows := again.rs.Shows(); shows != "" || told != fmt.Sprintf(why, "") {
		t.Fatalf("a word names %q by a lineage that does not read; told %q", shows, told)
	}
	_ = results
}

// The sets a lineage shows to have been in force, each with the rank of the
// reserve its last replacement went to: the policy's own with none, and a
// renewal — which goes to no machine of the reserve — with the rank before
// it.
func TestReplacing_TheSetsALineageShows(t *testing.T) {
	seats := func(ids ...string) []statement.Seat {
		out := make([]statement.Seat, len(ids))
		for i, id := range ids {
			out[i] = statement.Seat{Place: uint32(i + 1), ID: id}
		}
		return out
	}
	policy, second, third := seats("a", "b", "c"), seats("a", "b", "x"), seats("y", "b", "x")
	if got := setsOf(policy); len(got) != 1 || !slices.Equal(got[0].set, policy) || got[0].rank != 0 {
		t.Fatalf("the sets of a policy alone: %+v", got)
	}
	got := setsOf(policy,
		statement.Redealing{Rank: 2, From: policy, To: second},
		statement.Redealing{Rank: 0, From: second, To: second},
		statement.Redealing{Rank: 3, From: second, To: third})
	want := []inForceSet{{policy, 0}, {second, 2}, {second, 2}, {third, 3}}
	if len(got) != len(want) {
		t.Fatalf("the sets of a lineage of three re-dealings: %+v", got)
	}
	for i := range want {
		if !slices.Equal(got[i].set, want[i].set) || got[i].rank != want[i].rank {
			t.Fatalf("set %d of the lineage: %+v at rank %d; %+v at rank %d was to be", i, got[i].set, got[i].rank, want[i].set, want[i].rank)
		}
	}
}

// inForceAt waits for the sentinel's heartbeat to name the set it deals to
// as the one a re-dealing left.
func (x *replacingRig) inForceAt(r statement.Redealing) sentinel.Heartbeat {
	x.t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		h, _, err := sentinel.ReadHeartbeat(x.outbox, x.sentinelKey.Public())
		if err == nil && h.Custody != nil && h.Custody.InForce == r.ID() {
			return h
		}
	}
	x.t.Fatalf("no heartbeat names the set the re-dealing %.12s left", r.ID())
	return sentinel.Heartbeat{}
}

// sealedAnewFor waits for the sentinel to seal the state anew for the set a
// re-dealing left, as it does once it deals to that set with the state
// unchanged (ADR 0042, decision 8; finding A3-4): the newest generation of
// its chain is the state of the one before it, dealt to that set, and its
// heartbeat names it. It returns that generation.
func (q *quorum) sealedAnewFor(r statement.Redealing) sentinel.SealRecord {
	q.t.Helper()
	return sealedAnewIn(q.t, q.outbox, q.sentinelKey.Public(), r)
}

// sealedAnewIn is sealedAnewFor in an outbox, by the key of the sentinel
// that writes there.
func sealedAnewIn(t *testing.T, outbox string, pub crypto.SuitePublicKey, r statement.Redealing) sentinel.SealRecord {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		chain, _, err := sentinel.ReadChain(outbox, pub)
		must(t, err)
		n := len(chain)
		if n < 2 || chain[n-1].Custody == nil || chain[n-1].Custody.InForce != r.ID() {
			continue
		}
		if h, _, err := sentinel.ReadHeartbeat(outbox, pub); err != nil || h.Last == nil || h.Last.Generation != chain[n-1].Generation {
			continue
		}
		if chain[n-1].PayloadSHA256 != chain[n-2].PayloadSHA256 {
			t.Fatalf("generation %d, the first dealt to the set the re-dealing %.12s left, is not the state of generation %d sealed anew", chain[n-1].Generation, r.ID(), chain[n-2].Generation)
		}
		return chain[n-1]
	}
	t.Fatalf("the state was not sealed anew for the set the re-dealing %.12s left", r.ID())
	return sentinel.SealRecord{}
}

// dealtTo holds a generation to the set it was dealt to, place by place,
// and every machine of that set to its share of it: taken, held, and no
// fault on its log.
func (x *replacingRig) dealtTo(rec sentinel.SealRecord, set []*replacer) {
	x.t.Helper()
	for i, m := range set {
		tend(x.t, m.keeper)
		w := wordOf(x.t, m.keeper.Word())
		if !slices.ContainsFunc(w.Held, func(h sentinel.HeldShare) bool {
			return h.Generation == rec.Generation && h.Sharing == rec.Custody.Commitments.ID()
		}) || len(w.Faults) != 0 {
			x.t.Fatalf("place %d (%s) after generation %d was dealt: holds %+v, faults %+v", i+1, m.c.kid, rec.Generation, w.Held, w.Faults)
		}
		if n := kindsOf(m.c)[audit_event.KindCustodyFault]; n != 0 {
			x.t.Fatalf("%s recorded %d faults", m.c.kid, n)
		}
	}
}

// The sentinel deals to the set the machines left. After a replacement the
// words of the custodians name the re-dealing; the sentinel asks one of
// them how its set came to be, holds the lineage to the policy, keeps it in
// its outbox, seals the state anew for the set in force and deals the next
// generation to it: each member takes its share of both, the machine that
// came in among them, and nobody records a fault. After a second
// replacement it follows again. Started again, it deals to the set it
// keeps.
func TestReplacing_TheSentinelDealsToTheSetTheMachinesLeft(t *testing.T) {
	t.Parallel()
	x := newReplacingRig(t, 2)
	x.lineages = lineagesAt(x.carrier)
	one, two, three := x.wire(x.custodians[0], 0, nil), x.wire(x.custodians[1], 0, nil), x.wire(x.custodians[2], 0, nil)
	ks := []*Keeper{one.keeper, two.keeper, three.keeper}
	tend(t, ks...)
	first, stop := context.WithCancel(context.Background())
	results := x.sentinel(first)
	gen0 := x.next(ks, 1, "weights v1")
	tend(t, ks...)
	if h := x.heartbeatNow(); h.Custody.InForce != "" {
		t.Fatalf("before any replacement the heartbeat names the set by %q", h.Custody.InForce)
	}

	// Custodian three is lost, and the first machine of the reserve takes
	// its place.
	delete(x.carrier, three.named.Endpoint)
	r1, err := x.pol.Replacement(x.pol.Set(), 3, 1)
	must(t, err)
	in1 := x.wire(x.reserve[0], 3, nil)
	x.replaced(r1, []*replacer{one, two, in1}, gen0.KeyID)
	tend(t, one.keeper, two.keeper, in1.keeper)
	h := x.inForceAt(r1)
	if h.Custody.Holders[2].Custodian != "reserve-1" || h.Custody.Holders[0].Custodian != "custodian-1" {
		t.Fatalf("the heartbeat after the first replacement: %+v", h.Custody.Holders)
	}
	kept, err := os.ReadFile(filepath.Join(x.outbox, sentinel.LineageFile(x.pol.Serial)))
	must(t, err)
	if l, set := x.lineageOf(kept); len(l.Steps) != 1 || !slices.Equal(set, r1.To) {
		t.Fatalf("the lineage the sentinel keeps: %d re-dealings, the set %+v", len(l.Steps), set)
	}
	set := []*replacer{one, two, in1}
	gen1 := x.sealedAnewFor(r1)
	x.dealtTo(gen1, set)
	gen2 := x.next([]*Keeper{one.keeper, two.keeper, in1.keeper}, 3, "weights v2")
	x.dealtTo(gen2, set)

	// Custodian one is lost, and the second machine of the reserve takes its
	// place: the sentinel follows. The generations in count are 1 and 2.
	delete(x.carrier, one.named.Endpoint)
	r2, err := x.pol.Replacement(r1.To, 1, 2)
	must(t, err)
	in2 := x.wire(x.reserve[1], 1, nil)
	x.replaced(r2, []*replacer{two, in1, in2}, gen1.KeyID, gen2.KeyID)
	tend(t, two.keeper, in1.keeper, in2.keeper)
	h = x.inForceAt(r2)
	if h.Custody.Holders[0].Custodian != "reserve-2" || h.Custody.Holders[2].Custodian != "reserve-1" {
		t.Fatalf("the heartbeat after the second replacement: %+v", h.Custody.Holders)
	}
	set = []*replacer{in2, two, in1}
	x.dealtTo(x.sealedAnewFor(r2), set)
	gen4 := x.next([]*Keeper{in2.keeper, two.keeper, in1.keeper}, 5, "weights v3")
	x.dealtTo(gen4, set)

	// Started again, the sentinel deals to the set it keeps: the newest
	// generation was dealt to it, and nothing is sealed anew.
	stop()
	<-results
	results = x.sentinel(context.Background())
	gen5 := x.next([]*Keeper{in2.keeper, two.keeper, in1.keeper}, 6, "weights v4")
	x.dealtTo(gen5, set)
	if h := x.heartbeatNow(); h.Custody.InForce != r2.ID() {
		t.Fatalf("started again, the heartbeat names the set by %q", h.Custody.InForce)
	}
	// Any two shares of generation 5 give its key, the one in place one the
	// second machine of the reserve's.
	shares := make([]keyshare.Share, 3)
	var cm keyshare.Commitments
	for i, m := range set {
		shares[i], cm, err = m.keeper.Share(gen5.KeyID)
		must(t, err)
	}
	for _, pair := range [][2]int{{0, 1}, {0, 2}, {1, 2}} {
		if _, err := keyshare.Combine([]keyshare.Share{shares[pair[0]], shares[pair[1]]}, cm); err != nil {
			t.Fatalf("generation 5: the shares of places %d and %d: %v", pair[0]+1, pair[1]+1, err)
		}
	}
	_ = results
}

// heartbeatNow is the sentinel's heartbeat as it stands.
func (x *replacingRig) heartbeatNow() sentinel.Heartbeat {
	x.t.Helper()
	h, _, err := sentinel.ReadHeartbeat(x.outbox, x.sentinelKey.Public())
	must(x.t, err)
	return h
}

// lineageOf is a lineage as whoever is given it holds it: decoded, and the
// set it ends in by the policy.
func (x *replacingRig) lineageOf(raw []byte) (replace.Lineage, []statement.Seat) {
	x.t.Helper()
	var l replace.Lineage
	must(x.t, json.Unmarshal(raw, &l))
	set, err := x.pol.Named(x.machines).Set(l)
	must(x.t, err)
	return l, set
}

// The machine that comes into a set an earlier re-dealing left holds the
// sentinel's dealings to that set to the lineage it was shown. What was
// dealt to that set before it came in had the share of its place go to the
// machine it replaces: nobody's fault, and no share for it to take. Before
// it was shown how its set came to be, such a dealing is to a set it does
// not know: it records nothing of it, takes nothing, and holds it to the
// set once it is shown. And a lineage it keeps that does not hold, or that
// ends in another set than the one the re-dealing it came in by deals anew,
// is said, and goes for nothing.
//
// The sentinel here learns the set the replacement left as one started
// again does: from the lineage its outbox keeps, held to the policy.
func TestKeeper_AMachineThatComesInLaterHoldsDealingsToTheSetsItWasShown(t *testing.T) {
	t.Parallel()
	x := newReplacingRig(t, 2)
	one, two, three := x.wire(x.custodians[0], 0, nil), x.wire(x.custodians[1], 0, nil), x.wire(x.custodians[2], 0, nil)
	ks := []*Keeper{one.keeper, two.keeper, three.keeper}
	tend(t, ks...)
	first, stop := context.WithCancel(context.Background())
	results := x.sentinel(first)
	gen0 := x.next(ks, 1, "weights v1")
	tend(t, ks...)

	// Custodian three is lost, and the first machine of the reserve takes
	// its place.
	delete(x.carrier, three.named.Endpoint)
	r1, err := x.pol.Replacement(x.pol.Set(), 3, 1)
	must(t, err)
	in1 := x.wire(x.reserve[0], 3, nil)
	x.replaced(r1, []*replacer{one, two, in1}, gen0.KeyID)
	whole, err := two.rs.Lineage()
	must(t, err)

	// The sentinel, started again with that lineage in its outbox, seals the
	// state anew for the set the replacement left (ADR 0042, decision 8) —
	// the machine that came in, in place three —, and its record names that
	// replacement.
	stop()
	<-results
	must(t, os.WriteFile(filepath.Join(x.outbox, sentinel.LineageFile(x.pol.Serial)), whole, 0o600))
	results = x.sentinel(context.Background())
	gen1 := x.sealedAnewFor(r1)
	if gen1.Custody.InForce != r1.ID() {
		t.Fatalf("generation 1 names the set of %q", gen1.Custody.InForce)
	}
	tend(t, one.keeper, two.keeper, in1.keeper)
	for _, m := range []*replacer{one, two, in1} {
		if w := wordOf(t, m.keeper.Word()); !slices.ContainsFunc(w.Held, func(h sentinel.HeldShare) bool { return h.KeyID == gen1.KeyID }) || len(w.Faults) != 0 {
			t.Fatalf("%s after a generation dealt to the set the replacement left: holds %+v, faults %+v", m.c.kid, w.Held, w.Faults)
		}
	}

	// Custodian one is lost, and the second machine of the reserve is to take
	// its place. Before it is shown how the set came to be, generation 1 was
	// dealt to a set it does not know: it records nothing of it, and takes
	// nothing.
	in2 := x.wire(x.reserve[1], 1, nil)
	tend(t, in2.keeper)
	tend(t, in2.keeper)
	if w := wordOf(t, in2.keeper.Word()); len(w.Faults) != 0 || len(w.Held) != 0 {
		t.Fatalf("the machine that comes in, before it is shown its set: holds %+v, faults %+v", w.Held, w.Faults)
	}
	if got := kindsOf(in2.c); got[audit_event.KindCustodyFault] != 0 || got[audit_event.KindKeyShareHeld] != 0 || in2.keeper.others[gen1.KeyID] || !in2.keeper.unknown[r1.ID()] {
		t.Fatalf("the machine that comes in, before it is shown its set: its log %v", got)
	}
	// It is shown the lineage, as it keeps what it is shown: generation 1
	// went to the set it was shown, the share of place one to custodian
	// one's key. Nobody's fault, and nothing of it to take.
	must(t, in2.store.PutLineage(whole))
	// What a failover asks of it is what it keeps now, not what its keeper's
	// last pass read (ReadOn).
	if _, _, known := in2.keeper.SetIn(r1.ID()); known {
		t.Fatal("before it read what it was shown, the machine that comes in knows the set the first replacement left")
	}
	must(t, in2.keeper.ReadOn(in2.c.audit.Events()))
	if set, _, known := in2.keeper.SetIn(r1.ID()); !known || len(set) != 3 || set[2].SigningKeyID != "reserve-1" {
		t.Fatalf("the set the first replacement left, read on: %v, %+v", known, set)
	}
	tend(t, in2.keeper)
	if w := wordOf(t, in2.keeper.Word()); len(w.Faults) != 0 || len(w.Held) != 0 {
		t.Fatalf("the machine that comes in, shown its set: holds %+v, faults %+v", w.Held, w.Faults)
	}
	if got := kindsOf(in2.c); got[audit_event.KindKeyShareHeld] != 0 || got[audit_event.KindCustodyFault] != 0 || !in2.keeper.others[gen1.KeyID] {
		t.Fatalf("the machine that comes in took a share of a place that was another machine's: %v", got)
	}

	// The second replacement stands for it. Now a lineage it keeps that
	// ends in another set than the one that replacement deals anew — the
	// policy's own, of no re-dealing — is said at its keeper's next pass,
	// and so is one whose re-dealing does not hold.
	delete(x.carrier, one.named.Endpoint)
	r2, err := x.pol.Replacement(r1.To, 1, 2)
	must(t, err)
	x.replaced(r2, []*replacer{two, in1, in2}, gen0.KeyID, gen1.KeyID)
	var l replace.Lineage
	must(t, json.Unmarshal(whole, &l))
	for name, c := range map[string]struct {
		change func(l *replace.Lineage)
		want   string
	}{
		"a lineage of no re-dealing": {func(l *replace.Lineage) { l.Steps = nil }, "ends in another set than the one the first re-dealing that stands for it deals anew"},
		"more re-dealings than a lineage holds": {func(l *replace.Lineage) { l.Steps = make([]replace.Step, replace.MaxSteps+1) },
			"replace: a list holds more than its reader takes: more than 255"},
		"a re-dealing that one member says stands": {func(l *replace.Lineage) {
			l.Steps[0].Stands = l.Steps[0].Stands[:1]
		}, "1 members of the new set record that the re-dealing stands for them"},
	} {
		spoiled := l
		spoiled.Steps = slices.Clone(l.Steps)
		c.change(&spoiled)
		raw, err := json.Marshal(spoiled)
		must(t, err)
		must(t, in2.store.PutLineage(raw))
		if err := in2.keeper.Tend(context.Background()); err == nil || !strings.Contains(err.Error(), "the lineage this machine keeps as shown to it") || !strings.Contains(err.Error(), c.want) {
			t.Fatalf("%s: the keeper's pass: %v, want %q", name, err, c.want)
		}
	}
	// What it was shown, kept again: its keeper goes on.
	must(t, in2.store.PutLineage(whole))
	tend(t, in2.keeper)
	// A lineage it kept and keeps no longer is said: it is not "nothing was
	// shown".
	shown := in2.keeper.cfg.Shown
	in2.keeper.cfg.Shown = func() ([]byte, error) { return nil, nil }
	if err := in2.keeper.Tend(context.Background()); err == nil || !strings.Contains(err.Error(), "is no longer kept") {
		t.Fatalf("a lineage that is no longer kept: %v", err)
	}
	// Nor is one that cannot be read.
	in2.keeper.cfg.Shown = func() ([]byte, error) { return nil, errors.New("the disk does not answer") }
	if err := in2.keeper.Tend(context.Background()); err == nil || !strings.Contains(err.Error(), "the disk does not answer") {
		t.Fatalf("a lineage that cannot be read: %v", err)
	}
	in2.keeper.cfg.Shown = shown
	tend(t, in2.keeper)
	// Started again, its keeper reads what it was shown and its own log, and
	// the two agree: the re-dealing it came by deals anew the set the
	// lineage it was shown ends in.
	again := x.wire(in2.c, 1, in2)
	tend(t, again.keeper)
	if w := wordOf(t, again.keeper.Word()); w.InForce != r2.ID() || len(w.Faults) != 0 {
		t.Fatalf("started again, the machine that came in names the set in force by %q, with faults %+v", w.InForce, w.Faults)
	}
	_ = results
}

// A sentinel that deals to the set a re-dealing left and names the policy's
// in its record — one whose configuration was changed under it, or one in
// an attacker's hands — has every custodian that holds the record find the
// fault: the dealing is not what the set the record names is. That rests on
// the sentinel's signed record, the words beside the shares and the policy;
// it is found, and recorded.
func TestKeeper_ADealingThatIsNotWhatTheSetItNamesIsIsAFault(t *testing.T) {
	t.Parallel()
	x := newReplacingRig(t, 2)
	one, two, three := x.wire(x.custodians[0], 0, nil), x.wire(x.custodians[1], 0, nil), x.wire(x.custodians[2], 0, nil)
	ks := []*Keeper{one.keeper, two.keeper, three.keeper}
	tend(t, ks...)
	first, stop := context.WithCancel(context.Background())
	results := x.sentinel(first)
	gen0 := x.next(ks, 1, "weights v1")
	tend(t, ks...)
	delete(x.carrier, three.named.Endpoint)
	r1, err := x.pol.Replacement(x.pol.Set(), 3, 1)
	must(t, err)
	in1 := x.wire(x.reserve[0], 3, nil)
	x.replaced(r1, []*replacer{one, two, in1}, gen0.KeyID)

	// The sentinel deals to the set the replacement left, and names none.
	stop()
	<-results
	x.dealing = func(c *sentinel.CustodyConfig) {
		m := x.pol.Custody.Reserve[0]
		standing, err := m.EscrowKey()
		must(t, err)
		c.Custodians[2] = sentinel.CustodianConfig{Custodian: m.SigningKeyID, Key: m.SigningKey(), Standing: standing, Endpoint: m.Endpoint,
			Verifier: x.machines[m.SigningKeyID], Measurements: m.Measurements}
	}
	results = x.sentinel(context.Background())
	gen1 := x.next([]*Keeper{one.keeper, two.keeper, in1.keeper}, 2, "weights v2")
	if gen1.Custody.InForce != "" {
		t.Fatalf("generation 1 names the set of %q", gen1.Custody.InForce)
	}
	tend(t, one.keeper, two.keeper, in1.keeper)
	for _, m := range []*replacer{one, two, in1} {
		w := wordOf(t, m.keeper.Word())
		if slices.ContainsFunc(w.Held, func(h sentinel.HeldShare) bool { return h.KeyID == gen1.KeyID }) ||
			!slices.ContainsFunc(w.Faults, func(f sentinel.ShareFault) bool {
				return f.KeyID == gen1.KeyID && strings.Contains(f.Reason, "share 3 is encapsulated to the key")
			}) {
			t.Fatalf("%s after a generation dealt to another set than its record names: holds %+v, faults %+v", m.c.kid, w.Held, w.Faults)
		}
		if n := kindsOf(m.c)[audit_event.KindCustodyFault]; n == 0 {
			t.Fatalf("%s recorded no fault", m.c.kid)
		}
	}
	_ = results
}

// holds says whether a re-dealing stands for a machine and the machine has
// joined its share of the new sharing of every generation named: in force
// for it or not.
func (x *replacingRig) holds(m *replacer, r statement.Redealing, keyIDs ...string) bool {
	x.t.Helper()
	if !x.stands(m, r) {
		return false
	}
	of, err := m.store.Of(r)
	must(x.t, err)
	for _, keyID := range keyIDs {
		if _, _, err := of.Share(keyID); err != nil {
			return false
		}
	}
	return true
}

// The plan's step 11, ten times over, by the machines themselves: ten
// custodians are lost one after another, and each is replaced by the two
// that remain and the next machine of the reserve — whichever place it
// held, the machines that came in before among them. Each machine that
// comes in is shown how the set came to be by a machine that was shown the
// beginning of it in its turn: after the third loss no custodian of the
// policy is left to show it. Once each is lost when the replacement before
// has put every generation in force for every member; and once as soon as
// every member holds its share of the new sharing, whomever the certificate
// has reached, the two that remain going on with the replacement before
// while the next one runs. After the last, any two shares of the set in
// force give every key the sentinel sealed, the lineage each machine gives
// is the ten re-dealings and holds to the policy, and no machine has
// recorded a fault.
func TestReplacing_TenCustodiansAreLostOneAfterAnother(t *testing.T) {
	t.Parallel()
	for name, early := range map[string]bool{
		"each when the replacement before is done":     false,
		"each as soon as every member holds its share": true,
	} {
		t.Run(name, func(t *testing.T) {
			// Under the race detector, three.
			steps := 10
			if raceDetector {
				steps = 3
			}
			x := newReplacingRig(t, steps)
			set := []*replacer{x.wire(x.custodians[0], 0, nil), x.wire(x.custodians[1], 0, nil), x.wire(x.custodians[2], 0, nil)}
			every := slices.Clone(set)
			ks := []*Keeper{set[0].keeper, set[1].keeper, set[2].keeper}
			tend(t, ks...)
			results := x.sentinel(context.Background())
			gens := []sentinel.SealRecord{x.next(ks, 1, "weights v1")}
			tend(t, ks...)
			gens = append(gens, x.next(ks, 2, "weights v2"))
			tend(t, ks...)
			keyIDs := []string{gens[0].KeyID, gens[1].KeyID}
			sealed := map[string][]byte{}
			for _, g := range gens {
				a, cm, err := set[0].keeper.Share(g.KeyID)
				must(t, err)
				b, _, err := set[1].keeper.Share(g.KeyID)
				must(t, err)
				sealed[g.KeyID], err = keyshare.Combine([]keyshare.Share{a, b}, cm)
				must(t, err)
			}

			var (
				r, before statement.Redealing
				still     []*replacer
			)
			from, apart := x.pol.Set(), 0
			rnd := mrand.New(mrand.NewSource(11))
			for n := 1; n <= steps; n++ {
				// The custodian in this place is lost: it answers nobody, and
				// takes no round more — in this replacement or the one before.
				lost := uint32(n%3 + 1)
				delete(x.carrier, set[lost-1].named.Endpoint)
				still = slices.DeleteFunc(slices.Clone(set), func(m *replacer) bool { return m == set[lost-1] })
				before = r
				var err error
				r, err = x.pol.Replacement(from, lost, uint32(n))
				must(t, err)
				set[lost-1] = x.wire(x.reserve[n-1], lost, nil)
				every = append(every, set[lost-1])
				last := n == steps
				for rounds := 0; ; rounds++ {
					if rounds == 40 {
						t.Fatalf("replacement %d did not come as far as it was to in 40 rounds; the machine that comes in could not be shown its set: %v", n, set[lost-1].unlearned)
					}
					// The rounds of the machines fall as they fall: in one order
					// when each custodian is lost with the replacement before
					// done, and in an order of the test's drawing when it is
					// lost early — the two that remain of the replacement before
					// going on with it between the rounds of this one, so that
					// what one has of it, the other is given.
					turns := []func(){}
					for _, m := range set {
						turns = append(turns, func() { x.round(m, r) })
					}
					if n > 1 {
						for _, m := range still {
							turns = append(turns, func() { x.round(m, before) })
						}
					}
					if early {
						rnd.Shuffle(len(turns), func(i, j int) { turns[i], turns[j] = turns[j], turns[i] })
					}
					for _, turn := range turns {
						turn()
					}
					done := true
					for _, m := range set {
						if early && !last {
							done = done && x.holds(m, r, keyIDs...)
						} else {
							done = done && x.stands(m, r, keyIDs...)
						}
					}
					if done {
						break
					}
				}
				if !early || last {
					// A round more, so that every record has reached every member
					// and each keeper has read its log.
					for i := 0; i < 2; i++ {
						for _, m := range set {
							x.round(m, r)
						}
					}
				} else {
					// How often a custodian was lost with a generation in force
					// for some member and not for all.
					for _, m := range set {
						if !x.stands(m, r, keyIDs...) {
							apart++
							break
						}
					}
				}
				from = r.To
			}
			// With ten of them, in the order of rounds drawn here, some
			// custodian is lost with a sharing in force for one member and not
			// for another: that is what losing them early is to show. With the
			// three of a run under the race detector it need not be so.
			if early && apart == 0 && !raceDetector {
				t.Fatal("no custodian was lost with a sharing in force for some and not for all: the test shows nothing of that")
			}

			// Every machine of the set in force came from the reserve — after
			// three losses no custodian of the policy is left —, and each gives
			// the lineage of the set: every re-dealing, held to the policy.
			for i, m := range set {
				if steps >= 3 && !strings.HasPrefix(string(m.c.kid), "reserve-") {
					t.Fatalf("place %d of the set in force is held by %s", i+1, m.c.kid)
				}
				l, of := x.lineage(m)
				if len(l.Steps) != steps || !slices.Equal(of, r.To) {
					t.Fatalf("the lineage %s gives: %d re-dealings, the set %+v", m.c.kid, len(l.Steps), of)
				}
			}
			// Any two shares of the set in force give each key the sentinel
			// sealed.
			for _, g := range gens {
				shares := make([]keyshare.Share, len(set))
				var cm keyshare.Commitments
				for i, m := range set {
					var err error
					shares[i], cm, err = m.keeper.Share(g.KeyID)
					must(t, err)
				}
				for _, pair := range [][2]int{{0, 1}, {0, 2}, {1, 2}} {
					key, err := keyshare.Combine([]keyshare.Share{shares[pair[0]], shares[pair[1]]}, cm)
					must(t, err)
					if !bytes.Equal(key, sealed[g.KeyID]) {
						t.Fatalf("generation %d: the shares of %s and %s give another key than the sentinel sealed", g.Generation, set[pair[0]].c.kid, set[pair[1]].c.kid)
					}
				}
			}
			// Of all the re-dealings a machine was a member of it keeps the
			// shares of the last, and no other: what it kept of a generation
			// before went when the generation came in force after.
			for _, m := range set {
				kept, err := KeptShares(m.store).Kept()
				must(t, err)
				if len(kept) != len(gens) {
					t.Fatalf("%s keeps %d shares of re-dealings after the last replacement: %+v", m.c.kid, len(kept), kept)
				}
				for _, s := range kept {
					if s.Redealing != r.ID() {
						t.Fatalf("%s keeps a share of %s in an earlier re-dealing still", m.c.kid, s.KeyID)
					}
				}
			}
			// Nobody recorded a fault: not the machines of the set, and not
			// those that were lost on the way.
			for _, m := range every {
				if n := kindsOf(m.c)[audit_event.KindCustodyFault]; n != 0 {
					t.Fatalf("%s recorded %d faults", m.c.kid, n)
				}
			}
			_ = results
		})
	}
}

// A custodian that stays knows its set by its own log, and asks nobody how
// a set came to be: a question for a key in a re-dealing of a set it does
// not know is refused, and nothing is asked for it. And a re-dealing to an
// earlier machine of the reserve than the one that made the set is none a
// machine takes part in: the reserve is gone through in the operator's
// order, and a set made the other way no lineage would show.
func TestReplacing_WhatASetIsKnownBy(t *testing.T) {
	t.Parallel()
	x := newReplacingRig(t, 3)
	one, two, three := x.wire(x.custodians[0], 0, nil), x.wire(x.custodians[1], 0, nil), x.wire(x.custodians[2], 0, nil)
	ks := []*Keeper{one.keeper, two.keeper, three.keeper}
	tend(t, ks...)
	results := x.sentinel(context.Background())
	gen0 := x.next(ks, 1, "weights v1")
	tend(t, ks...)

	// Custodian three is lost. The first machine of the reserve never
	// answers, and the second takes the place: a replacement to rank two.
	delete(x.carrier, three.named.Endpoint)
	r1, err := x.pol.Replacement(x.pol.Set(), 3, 2)
	must(t, err)
	in := x.wire(x.reserve[1], 3, nil)
	x.replaced(r1, []*replacer{one, two, in}, gen0.KeyID)

	// A re-dealing of the set it left, to the first machine of the reserve:
	// back in the operator's order. Nobody takes part — not a custodian that
	// stays, not the machine that would come in, which was shown how the set
	// came to be.
	back, err := x.pol.Replacement(r1.To, 1, 1)
	must(t, err)
	if _, err := two.rs.Round(context.Background(), back, x.carrier, nil, nil); !errors.Is(err, ErrNoMember) || !strings.Contains(err.Error(), "it is to the machine at rank 1 of the reserve, and the set it deals anew came by a replacement to rank 2") {
		t.Fatalf("a custodian's round in a re-dealing back in the reserve: %v", err)
	}
	late := x.wire(x.reserve[0], 1, nil)
	whole, err := two.rs.Lineage()
	must(t, err)
	must(t, late.store.PutLineage(whole))
	must(t, late.rs.Refresh())
	if _, err := late.rs.Round(context.Background(), back, x.carrier, nil, nil); !errors.Is(err, ErrNoMember) || !strings.Contains(err.Error(), "the reserve is gone through in the operator's order") {
		t.Fatalf("the round of the machine that would come in by a re-dealing back in the reserve: %v", err)
	}
	if two.kept(t) != 1 || late.kept(t) != 0 {
		t.Fatalf("after a re-dealing back in the reserve: custodian two keeps %d re-dealings, the machine of the reserve %d", two.kept(t), late.kept(t))
	}
	// The third machine of the reserve is the next in that order: a
	// re-dealing to it is one a custodian of the set takes part in.
	next, err := x.pol.Replacement(r1.To, 1, 3)
	must(t, err)
	if _, err := two.rs.Round(context.Background(), next, x.carrier, nil, nil); err != nil {
		t.Fatalf("a custodian's round in a re-dealing to the next machine of the reserve: %v", err)
	}

	// A custodian that stays is asked for a key in a re-dealing of a set it
	// does not know to have been in force — one that a re-dealing to rank
	// one would have left. It refuses, and asks nobody for a lineage: only
	// the machine that comes in by a re-dealing asks how the set came to be.
	never, err := x.pol.Replacement(x.pol.Set(), 3, 1)
	must(t, err)
	of, err := x.pol.Replacement(never.To, 1, 3)
	must(t, err)
	asker := x.wire(x.reserve[0], 3, nil)
	member, err := asker.rs.c.member(of, nil)
	must(t, err)
	number := bytes.Repeat([]byte{7}, statement.NumberSize)
	question, err := member.Ask(2, "", number)
	must(t, err)
	if _, err := two.rs.Asked(question); !errors.Is(err, ErrNotShown) {
		t.Fatalf("a custodian asked for a key in a re-dealing of a set it does not know: %v", err)
	}
	asked := 0
	learns(t, two.rs, shows{hands: x.carrier, asked: &asked})
	if asked != 0 {
		t.Fatalf("a custodian that stays asked for a lineage %d times", asked)
	}

	// What a machine keeps as the lineage it was shown, and does not read,
	// is said: it is not "nothing was shown".
	unread := x.wire(x.reserve[2], 1, nil)
	must(t, unread.store.PutLineage([]byte("a lineage")))
	if err := unread.rs.Refresh(); err == nil || !strings.Contains(err.Error(), "the lineage this machine keeps as shown to it") {
		t.Fatalf("a kept lineage that does not read: %v", err)
	}
	if _, err := unread.rs.Round(context.Background(), next, x.carrier, nil, nil); err == nil || !strings.Contains(err.Error(), "the lineage this machine keeps as shown to it") {
		t.Fatalf("the round of a machine whose kept lineage does not read: %v", err)
	}
	// And a re-dealing that stands for a machine by its log, of which it
	// keeps nothing, is said as well: the machine does not go on as if no
	// re-dealing stood for it.
	bare := x.wire(x.reserve[2], 1, nil)
	x.stood(bare.c, 1, next)
	bare.keeper.Changed()
	tend(t, bare.keeper)
	if err := bare.rs.Refresh(); err == nil || !strings.Contains(err.Error(), "stands for this machine by its log, and it keeps nothing of it") {
		t.Fatalf("a re-dealing that stands by the log and is not kept: %v", err)
	}
	_ = results
}
