// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sharekeys"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/kept"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/replace"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// replacer is one machine of the rig as it takes part in re-dealings: its
// keeper, where it keeps re-dealings, and its part in them.
type replacer struct {
	c      *custodian
	named  Custodian
	keeper *Keeper
	// beside are the keepers of the chains the machine tends closed beside
	// its keeper — under a fleet, those of the turns before —: with it, the
	// machine's keepers (machine).
	beside []*Keeper
	// copies is the machine's own copy of the chains it tends (ChainCopy),
	// where the drill gives it one; records are, by their names, the chains of
	// its copy that were closed before the policy in force (chainsBefore).
	copies  *ChainCopy
	records map[string]*ChainRecords
	dir     string
	store   *kept.Store
	rs      *Replacements
	// stood is how many records that something is in force this machine's
	// last round gave, by re-dealing: when there are more, its keeper is
	// told.
	stood map[string]int
	// out is what brings this machine the others' offers and parcels, where
	// it is not the rig's hands.
	out Carrier
	// unlearned is why the machine, asked into a set it had not been shown,
	// could not be shown it at its last round: none, when it could.
	unlearned error
}

// learns has a machine learn what it lacks of how its set came to be, with nothing
// left for later.
func learns(t *testing.T, rs *Replacements, carrier Carrier) {
	t.Helper()
	later, err := rs.Learn(context.Background(), carrier, nil)
	must(t, err)
	if later != nil {
		t.Fatalf("left for later: %v", later)
	}
}

// machine is what the machine holds by, as its host has it: its keeper and
// those beside it, as one (Keepers) — none for a machine of the reserve
// that no re-dealing has asked in yet.
func (m *replacer) machine() Keepers {
	if m.keeper == nil {
		return Keepers(m.beside)
	}
	return append(Keepers{m.keeper}, m.beside...)
}

// tendMachine is one pass of every keeper of a machine, as its host passes
// them (Keepers.Tend): each is told of what a pass before it put on the log
// they share. The standby may be asked in every pass, as tend has it.
func tendMachine(t *testing.T, machine Keepers) {
	t.Helper()
	for _, k := range machine {
		k.nextAsk = time.Time{}
	}
	defer func() {
		if p := recover(); p != nil {
			t.Fatalf("a pass brought a keeper down: %v", p)
		}
	}()
	must(t, machine.Tend(context.Background()))
}

// hands is a carrier from hand to hand: each machine by the endpoint the
// policy gives it. A machine that is not there does not answer.
type hands map[string]*Replacements

// asked counts the questions for a key that hands carried, by the machine
// asked, and numbers the numbers they carried, by the number.
var asked, numbers sync.Map

func (h hands) Ask(_ context.Context, to Custodian, question []byte) ([]byte, error) {
	rs, ok := h[to.Endpoint]
	if !ok {
		return nil, fmt.Errorf("%s does not answer", to.SigningKeyID)
	}
	n, _ := asked.LoadOrStore(rs, new(atomic.Int64))
	n.(*atomic.Int64).Add(1)
	if q, err := statement.PeekQuestion(question); err == nil {
		once := new(atomic.Int64)
		once.Store(1) // before it is there: the tests beside this one read it then
		if times, again := numbers.LoadOrStore(string(q.Number), once); again {
			times.(*atomic.Int64).Add(1)
		}
	}
	return rs.Asked(question)
}

// lineagesAt is a way to the lineage of each machine's set, from hand to
// hand by the machine's endpoint, as a sentinel asks for it.
type lineagesAt hands

func (h lineagesAt) Lineage(_ context.Context, endpoint string) ([]byte, error) {
	rs, ok := h[endpoint]
	if !ok {
		return nil, fmt.Errorf("%s does not answer", endpoint)
	}
	return rs.Lineage()
}

// offered is a carrier that brings one thing as the offer of whoever is
// asked for a key.
type offered struct {
	hands
	offer []byte
}

func (o offered) Ask(context.Context, Custodian, []byte) ([]byte, error) { return o.offer, nil }

// within holds what is carried to the length the protocol lets it take, as
// a carrier over a network reads no further: every round of the tests
// carries what a machine gives within the protocol's bounds, or the round
// says so.
func within(raw []byte, err error, n int) ([]byte, error) {
	if err == nil && len(raw) > n {
		return nil, fmt.Errorf("%d bytes came, past the %d it may take", len(raw), n)
	}
	return raw, err
}

func (h hands) Contents(_ context.Context, to Custodian, redealing string, n int) ([]byte, error) {
	rs, ok := h[to.Endpoint]
	if !ok {
		return nil, fmt.Errorf("%s does not answer", to.SigningKeyID)
	}
	raw, err := rs.Contents(redealing)
	return within(raw, err, n)
}

func (h hands) Statement(_ context.Context, to Custodian, redealing, digest string, n int) ([]byte, error) {
	rs, ok := h[to.Endpoint]
	if !ok {
		return nil, fmt.Errorf("%s does not answer", to.SigningKeyID)
	}
	raw, err := rs.Statement(redealing, digest)
	return within(raw, err, n)
}

func (h hands) Lineage(_ context.Context, to Custodian) ([]byte, error) {
	rs, ok := h[to.Endpoint]
	if !ok {
		return nil, fmt.Errorf("%s does not answer", to.SigningKeyID)
	}
	return rs.Lineage()
}

// asking is one machine's use of a carrier in a test. A machine does not ask
// itself — from hand to hand that would wait on its own round for ever —
// and whoever it asks is not brought down by what it is asked: either is the
// test's to say.
type asking struct {
	Carrier
	t  *testing.T
	me Custodian
}

func (a asking) held(what string, to Custodian, ask func() ([]byte, error)) (out []byte, err error) {
	if to.Endpoint == a.me.Endpoint {
		a.t.Errorf("%s asks itself for %s", a.me.SigningKeyID, what)
		return nil, errors.New("it asked itself")
	}
	defer func() {
		if p := recover(); p != nil {
			a.t.Errorf("asked for %s, %s was brought down: %v", what, to.SigningKeyID, p)
			err = errors.New("it was brought down")
		}
	}()
	return ask()
}

func (a asking) Ask(ctx context.Context, to Custodian, question []byte) ([]byte, error) {
	return a.held("a key", to, func() ([]byte, error) { return a.Carrier.Ask(ctx, to, question) })
}

func (a asking) Contents(ctx context.Context, to Custodian, redealing string, n int) ([]byte, error) {
	return a.held("the contents of its parcel", to, func() ([]byte, error) { return a.Carrier.Contents(ctx, to, redealing, n) })
}

func (a asking) Statement(ctx context.Context, to Custodian, redealing, digest string, n int) ([]byte, error) {
	return a.held("a statement of its parcel", to, func() ([]byte, error) { return a.Carrier.Statement(ctx, to, redealing, digest, n) })
}

func (a asking) Lineage(ctx context.Context, to Custodian) ([]byte, error) {
	return a.held("the lineage of its set", to, func() ([]byte, error) { return a.Carrier.Lineage(ctx, to) })
}

// counted is a carrier from hand to hand that counts what it brings.
type counted struct {
	hands
	contents, statements atomic.Int64
}

func (c *counted) Contents(ctx context.Context, to Custodian, redealing string, n int) ([]byte, error) {
	c.contents.Add(1)
	return c.hands.Contents(ctx, to, redealing, n)
}

func (c *counted) Statement(ctx context.Context, to Custodian, redealing, digest string, n int) ([]byte, error) {
	c.statements.Add(1)
	return c.hands.Statement(ctx, to, redealing, digest, n)
}

// handed is a carrier that brings one thing as the contents of the parcel
// of whoever is asked, and the statements of one parcel — or, as, one thing
// for each — as its statements.
type handed struct {
	hands
	contents []byte
	from     replace.Parcel
	as       []byte
	// read, when set, are the lengths it was given to read no further
	// than: of contents, and of statements. A round asks its members at
	// once, so they are kept under a lock.
	read *lengths
}

type lengths struct {
	mu                   sync.Mutex
	contents, statements []int
}

func (l *lengths) of(contents bool, n int) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if contents {
		l.contents = append(l.contents, n)
	} else {
		l.statements = append(l.statements, n)
	}
}

func (h handed) Contents(_ context.Context, _ Custodian, _ string, n int) ([]byte, error) {
	h.read.of(true, n)
	return h.contents, nil
}

func (h handed) Statement(_ context.Context, _ Custodian, _, digest string, n int) ([]byte, error) {
	h.read.of(false, n)
	if h.as != nil {
		return h.as, nil
	}
	if raw, ok := h.from.Statement(digest); ok {
		return raw, nil
	}
	return nil, ErrNoStatement
}

// replacingRig is the rig of the tests of a replacement carried out by the
// machines themselves: three custodians and a reserve, the sentinel dealing
// to the policy's custodians, and a standby that does not answer.
type replacingRig struct {
	*quorum
	clock    shared_time.Clock
	words    *keeperWords
	machines MachineVerifiers
	carrier  hands
}

func newReplacingRig(t *testing.T, reserve int) *replacingRig {
	t.Helper()
	x := &replacingRig{quorum: newQuorum(t, 1.5, -2), clock: shared_time.NewSystemClock(), words: &keeperWords{keepers: map[string]*Keeper{}}, carrier: hands{}}
	x.withReserve(reserve)
	x.quorum.words = x.words
	x.holder.set(func(h *holder) { h.fail = errors.New("the standby is not reachable") })
	var err error
	x.machines, err = x.pol.MachineVerifiers(simulatedAnchor)
	must(t, err)
	return x
}

// wire makes a machine of the rig one that takes part in re-dealings: a
// custodian in its place, or a machine of the reserve in the place it is
// to take. Started again, it is wired again on what it keeps.
func (x *replacingRig) wire(c *custodian, place uint32, was *replacer) *replacer {
	x.t.Helper()
	named, ok := x.pol.machine(string(c.kid))
	if !ok {
		x.t.Fatalf("the policy names no machine %s", c.kid)
	}
	m := &replacer{c: c, named: named, stood: map[string]int{}, dir: filepath.Join(x.t.TempDir(), "re-dealings")}
	if was != nil {
		m.dir = was.dir
	}
	var err error
	m.store, err = kept.Open(m.dir, sharekeys.Sealing{Sealer: c.chip, Provider: tee.ProviderSimulated, Measurement: c.chip.Measurement()})
	must(x.t, err)
	cfg := x.keeperConfigOf(c, x.clock)
	cfg.Machines, cfg.Redealt, cfg.Shown = x.machines, KeptShares(m.store), m.store.Lineage
	// What the policy it is wired under inherits, as of each asking, as
	// sagvd's host has it: by what the machine keeps.
	pol, machines, store := x.pol, x.machines, m.store
	cfg.Inherits = func() ([]string, error) { return InheritedRedealings(pol, machines, store, string(c.kid), nil) }
	// Its word names what it can show of its lineage: its re-dealings are
	// wired below, and there is nothing to show before they are.
	cfg.Shows = func() string {
		if m.rs == nil {
			return ""
		}
		return m.rs.Shows()
	}
	if named.Index == 0 {
		cfg.Place = place
	}
	m.keeper, err = NewKeeper(cfg)
	must(x.t, err)
	x.words.answer(named.Endpoint, m.keeper)
	m.rs, err = NewReplacements(Replacing{
		Policy: x.pol, Machines: x.machines, SigningKeyID: c.kid, SigningKey: crypto.SuitePublicKey{Suite: c.vk.Suite, Bytes: c.vk.PublicKey},
		Sign: func(msg []byte) ([]byte, error) { return c.signer.Sign(c.kid, keys.PurposeSigningAuthority, msg) },
		Chip: c.chip, ChipKind: tee.ProviderSimulated, Store: m.store,
		Holds: Keepers{m.keeper}.Holdings, Share: m.keeper.ShareOf, Sealed: m.keeper.Sealed, Lineage: m.keeper.Lineage,
		Chain: m.keeper.ChainOf, Stop: cfg.Stop,
		Journal: cfg.Journal, Clock: x.clock, Unserved: func(string, error) {},
	})
	must(x.t, err)
	x.carrier[named.Endpoint] = m.rs
	return m
}

// round is one pass of a machine's keepers and one round of it in a
// re-dealing: the generations it deals are those its keepers hold
// (machine). Before the round a machine that was asked into a set it has
// not been shown asks how that set came to be; one that has not been shown
// it yet takes no round, and nothing is kept of the re-dealing. It returns
// what the round came to.
func (x *replacingRig) round(m *replacer, r statement.Redealing) replace.Turned {
	x.t.Helper()
	machine := m.machine()
	tendMachine(x.t, machine)
	var carrier Carrier = x.carrier
	if m.out != nil {
		carrier = m.out
	}
	held, err := machine.Held()
	must(x.t, err)
	// What it is given for the lineage may not hold yet — the custodian it
	// asks has not the word of a second member that the set stands —: it
	// asks again at its next round.
	m.unlearned, err = m.rs.Learn(context.Background(), asking{Carrier: carrier, t: x.t, me: m.named}, nil)
	must(x.t, err)
	turned, err := m.rs.Round(context.Background(), r, asking{Carrier: carrier, t: x.t, me: m.named}, held, nil)
	if errors.Is(err, ErrNotShown) {
		return replace.Turned{}
	}
	must(x.t, err)
	if n := len(turned.Parcel.InForce); n != m.stood[r.ID()] {
		m.stood[r.ID()] = n
		machine.Changed()
	}
	return turned
}

// Asked is what a machine answers a question for a key with: its offer, or
// why it makes none (asked).
func (rs *Replacements) Asked(question []byte) ([]byte, error) {
	offer, _, err := rs.asked(question)
	return offer, err
}

// stands says whether a re-dealing stands for a machine with every
// generation named in force.
func (x *replacingRig) stands(m *replacer, r statement.Redealing, keyIDs ...string) bool {
	x.t.Helper()
	member, err := m.rs.c.member(r, nil)
	must(x.t, err)
	if _, err := member.Standing(); err != nil {
		return false
	}
	for _, keyID := range keyIDs {
		if _, err := member.Certificate(keyID); err != nil {
			return false
		}
	}
	return true
}

// A replacement, by the machines themselves (ADR 0042, decision 8). A
// custodian is lost; the two that stay and the first machine of the reserve
// carry the replacement out, each by its own rounds: they ask and offer
// keys, deal, take, accept, have the re-dealing stand and put every
// generation in force — every statement carried from hand to hand as its
// maker made it. Then each keeper names the new sharing; any two of the
// three new shares give each generation's key, the key the old shares gave;
// the share of the custodian that was lost fits none of them; the keys of
// the envelopes that held the shares replaced are destroyed; and whoever
// was no part of it is shown the new set by the lineage any member gives.
func TestReplacing_TheMachinesReplaceACustodianThatIsLost(t *testing.T) {
	t.Parallel()
	x := newReplacingRig(t, 1)
	one, two, three := x.wire(x.custodians[0], 0, nil), x.wire(x.custodians[1], 0, nil), x.wire(x.custodians[2], 0, nil)
	ks := []*Keeper{one.keeper, two.keeper, three.keeper}
	tend(t, ks...)
	results := x.sentinel(context.Background())
	gens := []sentinel.SealRecord{x.next(ks, 1, "weights v1")}
	tend(t, ks...)
	gens = append(gens, x.next(ks, 2, "weights v2"))
	tend(t, ks...)
	// The keys, as two of the old shares give them; and the share of
	// custodian three, which is about to be lost.
	old, lost := map[string][]byte{}, map[string]keyshare.Share{}
	for _, g := range gens {
		a, cm, err := one.keeper.Share(g.KeyID)
		must(t, err)
		b, _, err := two.keeper.Share(g.KeyID)
		must(t, err)
		old[g.KeyID], err = keyshare.Combine([]keyshare.Share{a, b}, cm)
		must(t, err)
		lost[g.KeyID], _, err = three.keeper.Share(g.KeyID)
		must(t, err)
	}

	// Custodian three is lost: it answers nobody. The policy names the
	// re-dealing, and the first machine of the reserve is wired in place
	// three.
	delete(x.carrier, three.named.Endpoint)
	r, err := x.pol.Replacement(x.pol.Set(), 3, 1)
	must(t, err)
	in := x.wire(x.reserve[0], 3, nil)
	keyIDs := []string{gens[0].KeyID, gens[1].KeyID}

	// Custodian one has decided, and custodian two has not yet: the
	// re-dealing stands on the opening of every custodian that deals, and
	// one alone brings nothing in force.
	for i := 0; i < 4; i++ {
		x.round(one, r)
		x.round(in, r)
	}
	if x.stands(one, r) || x.stands(in, r) || kindsOf(one.c)[audit_event.KindCustodySetChanged] != 0 {
		t.Fatal("the re-dealing stands with one of its two dealers having opened it")
	}
	// Custodian two decides, and the three carry it through.
	members := []*replacer{one, two, in}
	for rounds := 0; ; rounds++ {
		if rounds == 20 {
			t.Fatal("the replacement did not come to stand in 20 rounds")
		}
		for _, m := range members {
			x.round(m, r)
		}
		if x.stands(one, r, keyIDs...) && x.stands(two, r, keyIDs...) && x.stands(in, r, keyIDs...) {
			break
		}
	}
	// A round more, so that every record that the re-dealing stands has
	// reached every member, and a pass of each keeper on what its log says.
	for _, m := range members {
		x.round(m, r)
	}
	for _, m := range members {
		x.round(m, r)
	}

	// Each keeper names the new sharing of both generations: one sharing
	// for all three, and not the sentinel's.
	sharing := map[string]string{}
	for _, m := range members {
		w := wordOf(t, m.keeper.Word())
		if !equalGenerations(heldGenerations(w), 0, 1) || len(w.Faults) != 0 {
			t.Fatalf("%s after the replacement holds %v, faults %+v", m.c.kid, heldGenerations(w), w.Faults)
		}
		for i, g := range gens {
			if w.Held[i].Sharing == g.Custody.Commitments.ID() {
				t.Fatalf("%s names the sentinel's sharing of generation %d still", m.c.kid, g.Generation)
			}
			if was, ok := sharing[g.KeyID]; ok && was != w.Held[i].Sharing {
				t.Fatalf("%s names the sharing %s of generation %d; another member names %s", m.c.kid, w.Held[i].Sharing, g.Generation, was)
			}
			sharing[g.KeyID] = w.Held[i].Sharing
		}
		if w.Index != m.keeper.Index() {
			t.Fatalf("%s says its word of the place %d", m.c.kid, w.Index)
		}
	}
	if in.keeper.Index() != 3 || len(in.keeper.sets) != 2 {
		t.Fatalf("the machine that came in: place %d, %d sets in its lineage", in.keeper.Index(), len(in.keeper.sets))
	}
	// Each machine's records of the re-dealing — that it accepted its shares,
	// and that it put them in force — name the chain of each generation, the
	// sentinel's: the two that stay by the shares they took of it, the
	// machine that came in by what both of them name in their dealings. Its
	// keeper has each generation of that chain from then on, and counts by
	// it.
	_, sid := x.pol.Sentinel()
	for _, m := range members {
		named := map[audit_event.Kind]int{}
		for _, e := range m.c.audit.Events() {
			var of []replace.RedealtGeneration
			switch e.Kind {
			case audit_event.KindKeySharesRedealt:
				var p replace.RedealtPayload
				must(t, json.Unmarshal(e.Payload, &p))
				if p.Act == replace.ActAccepted {
					of = p.Generations
				}
			case audit_event.KindCustodySetChanged:
				var p replace.StoodPayload
				must(t, json.Unmarshal(e.Payload, &p))
				of = p.Generations
			}
			for _, g := range of {
				if g.Sentinel != sid {
					t.Fatalf("%s: its %s names the chain %q for generation %d, want %s", m.c.kid, e.Kind, g.Sentinel, g.Generation, sid)
				}
				named[e.Kind]++
			}
		}
		if named[audit_event.KindKeySharesRedealt] != len(gens) || named[audit_event.KindCustodySetChanged] != len(gens) {
			t.Fatalf("%s: its records of the re-dealing name the chain of %v generations, want %d accepted and %d in force", m.c.kid, named, len(gens), len(gens))
		}
		m.keeper.Changed()
		tend(t, m.keeper)
		for _, g := range gens {
			if got := m.keeper.ChainOf(g.KeyID); got != (replace.Chain{Sentinel: sid}) {
				t.Fatalf("%s: its keeper has generation %d of the chain %+v, want %s", m.c.kid, g.Generation, got, sid)
			}
		}
	}
	// Any two of the three new shares give each key — the key the old
	// shares gave — and the share of the custodian that was lost fits none.
	for _, g := range gens {
		shares := map[*replacer]keyshare.Share{}
		var cm keyshare.Commitments
		for _, m := range members {
			var err error
			shares[m], cm, err = m.keeper.Share(g.KeyID)
			must(t, err)
			if cm.ID() != sharing[g.KeyID] {
				t.Fatalf("%s gives a share of the sharing %s of generation %d", m.c.kid, cm.ID(), g.Generation)
			}
		}
		for _, pair := range [][2]*replacer{{one, two}, {one, in}, {two, in}} {
			key, err := keyshare.Combine([]keyshare.Share{shares[pair[0]], shares[pair[1]]}, cm)
			must(t, err)
			if !bytes.Equal(key, old[g.KeyID]) {
				t.Fatalf("generation %d: the new shares of %s and %s give another key than the old shares gave", g.Generation, pair[0].c.kid, pair[1].c.kid)
			}
		}
		if _, err := keyshare.Combine([]keyshare.Share{shares[one], lost[g.KeyID]}, cm); err == nil {
			t.Fatalf("generation %d: the share of the custodian that was lost goes with a new one", g.Generation)
		}
	}
	// The custodians that stay have destroyed the key of the envelope of
	// generation 0: generation 1 went to a later key. Its record names the
	// re-dealing.
	for i, m := range []*replacer{one, two} {
		d := destructions(t, m.c)
		tag := gens[0].Custody.Custodians[i].EscrowKey
		if key, ok := x.store(m.c).Lookup(tag); !ok || key.Held() || len(d) == 0 || len(d[len(d)-1].Replaced) == 0 || d[len(d)-1].Replaced[0].Redealing != r.ID() {
			t.Fatalf("%s: the key of the envelope of generation 0 held still, or destroyed on another ground: %+v", m.c.kid, d)
		}
	}

	// Whoever was no part of it is shown the set by the lineage a member
	// gives, and the new sharing of a generation by its certificate.
	named := x.pol.Named(x.machines)
	for _, m := range members {
		member, err := m.rs.c.member(r, nil)
		must(t, err)
		step, err := member.Standing()
		must(t, err)
		lineage := replace.Lineage{Schema: replace.LineageSchema, Steps: []replace.Step{step}}
		set, err := named.Set(lineage)
		must(t, err)
		if len(step.Stands) != 3 || len(set) != 3 || set[2].ID != "reserve-1" || set[0].ID != "custodian-1" {
			t.Fatalf("the lineage %s gives: %d records that it stands, the set %+v", m.c.kid, len(step.Stands), set)
		}
		for _, g := range gens {
			certificate, err := member.Certificate(g.KeyID)
			must(t, err)
			cm, err := named.Sharing(lineage, 1, certificate, g.KeyID, g.Custody.Commitments)
			must(t, err)
			if cm.ID() != sharing[g.KeyID] {
				t.Fatalf("the certificate %s gives for generation %d is of the sharing %s", m.c.kid, g.Generation, cm.ID())
			}
		}
	}
	if known := in.rs.Known(); len(known) != 1 || known[0].ID() != r.ID() {
		t.Fatalf("the re-dealings the machine that came in knows of: %+v", known)
	}
	// Each custodian that deals asked each other member for a key once for
	// each envelope, in all those rounds — for its opening, and for each
	// generation it deals: the machine that came in was asked by both, each
	// custodian by the other, and it asked nobody.
	count := func(m *replacer) int64 {
		n, ok := asked.Load(m.rs)
		if !ok {
			return 0
		}
		return n.(*atomic.Int64).Load()
	}
	envelopes := int64(1 + len(gens))
	if count(in) != 2*envelopes || count(one) != envelopes || count(two) != envelopes {
		t.Fatalf("questions for a key: the machine that came in was asked %d times, custodian one %d, custodian two %d; each is asked once for each of %d envelopes of each other custodian", count(in), count(one), count(two), envelopes)
	}
	// And each question had a number of its own, drawn for it: in this test
	// and in every other that ran before it, no number came twice.
	numbers.Range(func(number, times any) bool {
		if n := times.(*atomic.Int64).Load(); n != 1 || len(number.(string)) != statement.NumberSize || number.(string) == string(make([]byte, statement.NumberSize)) {
			t.Fatalf("a question's number %x came %d times", number, n)
		}
		return true
	})
	// A machine has its parcel for whoever asks: its own statements of the
	// re-dealing, by what it holds and by each statement's digest. A
	// custodian that dealt has its dealings in it, the machine that came in
	// none.
	for _, m := range members {
		raw, err := m.rs.Contents(r.ID())
		must(t, err)
		c, err := replace.ParseContents(raw, r)
		kinds := map[kept.Kind]int{}
		for _, it := range c.Items {
			kinds[it.Kind]++
			given, err := m.rs.Statement(r.ID(), it.Digest)
			if err == nil {
				err = it.Admit(given)
			}
			if err != nil {
				t.Fatalf("the statement %.12s of the parcel of %s: %v", it.Digest, m.c.kid, err)
			}
		}
		if err != nil || (kinds[kept.Dealing] == 0) != (m == in) || kinds[kept.Acceptance] == 0 || kinds[kept.InForce] == 0 {
			t.Fatalf("the parcel of %s: %v; %d dealings, %d acceptances, %d records that something is in force", m.c.kid, err, kinds[kept.Dealing], kinds[kept.Acceptance], kinds[kept.InForce])
		}
		if _, err := m.rs.Statement(r.ID(), strings.Repeat("ab", 32)); !errors.Is(err, ErrNoStatement) {
			t.Fatalf("a statement of a digest the parcel of %s does not hold: %v", m.c.kid, err)
		}
	}
	// A round fetches the contents of each other member's parcel, and of the
	// statements only those the machine does not keep: once each has taken
	// the others', a round more fetches the contents and no statement.
	for _, m := range members {
		c := &counted{hands: x.carrier}
		m.out = c
		x.round(m, r)
		m.out = nil
		if n, k := c.contents.Load(), c.statements.Load(); n != int64(len(members)-1) || k != 0 {
			t.Fatalf("a round of %s once the replacement stands: the contents of %d parcels and %d statements fetched", m.c.kid, n, k)
		}
	}
	// What the re-dealing replaced, it replaces still: the sentinel's
	// sharing, though another is in force. And of that sharing this machine
	// has no share left to deal.
	member, err := one.rs.c.member(r, nil)
	must(t, err)
	for _, g := range gens {
		if s, ok := member.Sharing(g.KeyID); !ok || s.Commitments.ID() != g.Custody.Commitments.ID() || !slices.Equal(s.To, setOf(g)) ||
			s.InForce != g.Custody.InForce || s.PolicySerial != g.Custody.PolicySerial || s.PolicySerial == 0 {
			t.Fatalf("the sharing of generation %d that the re-dealing replaces, after it: %v, %+v", g.Generation, ok, s)
		}
		// What the sentinel dealt is the sharing replaced: the machine holds
		// the generation by what the re-dealing made, and gives its share of
		// that.
		sealed := g.Custody.Commitments.ID()
		if _, err := member.Held(g.KeyID, sealed); err == nil || !strings.Contains(err.Error(), "this custodian holds no share of "+g.KeyID+" in the sharing "+sealed[:12]) {
			t.Fatalf("the share of generation %d in the sentinel's sharing, after the re-dealing put it in force: %v", g.Generation, err)
		}
		if sh, err := member.Held(g.KeyID, sharing[g.KeyID]); err != nil || sh.Index != one.named.Index {
			t.Fatalf("the share of generation %d in the sharing the re-dealing made: %v", g.Generation, err)
		}
	}
	_ = results
}

// replaced carries a replacement through by the rounds of its members,
// until it stands for each with every generation named in force, and a
// round more so that each has the others' records and its keeper has read
// its log.
func (x *replacingRig) replaced(r statement.Redealing, members []*replacer, keyIDs ...string) {
	x.t.Helper()
	for rounds := 0; ; rounds++ {
		if rounds == 20 {
			x.t.Fatal("the replacement did not come to stand in 20 rounds")
		}
		for _, m := range members {
			x.round(m, r)
		}
		all := true
		for _, m := range members {
			all = all && x.stands(m, r, keyIDs...)
		}
		if all {
			break
		}
	}
	for i := 0; i < 2; i++ {
		for _, m := range members {
			x.round(m, r)
		}
	}
}

// What the sentinel deals to the set as it was, after the set has changed,
// the custodians that stay deal anew in the re-dealing that stands: the
// share of the custodian that was lost is in that dealing too. The machine
// that came in takes nothing of the sentinel's record — the share of its
// place is another machine's — and holds the generation by the re-dealing.
// And a machine that is started again in the middle of a replacement goes
// on with what it keeps: it asks for the keys again, and nothing is done
// twice.
func TestReplacing_AGenerationDealtToTheOldSetIsDealtAnew(t *testing.T) {
	t.Parallel()
	x := newReplacingRig(t, 1)
	one, two, three := x.wire(x.custodians[0], 0, nil), x.wire(x.custodians[1], 0, nil), x.wire(x.custodians[2], 0, nil)
	ks := []*Keeper{one.keeper, two.keeper, three.keeper}
	tend(t, ks...)
	results := x.sentinel(context.Background())
	gen0 := x.next(ks, 1, "weights v1")
	tend(t, ks...)
	delete(x.carrier, three.named.Endpoint)
	r, err := x.pol.Replacement(x.pol.Set(), 3, 1)
	must(t, err)
	in := x.wire(x.reserve[0], 3, nil)

	// The replacement is under way: the two that stay have opened it and
	// dealt, and the machine that came in has taken a turn. Custodian two is
	// started again, and so is the machine that came in.
	x.round(one, r)
	x.round(two, r)
	x.round(in, r)
	two, in = x.wire(two.c, 0, two), x.wire(in.c, 3, in)
	x.replaced(r, []*replacer{one, two, in}, gen0.KeyID)
	for _, m := range []*replacer{one, two, in} {
		if n := kindsOf(m.c)[audit_event.KindCustodyFault]; n != 0 {
			t.Fatalf("%s recorded %d faults in a replacement that a restart fell into", m.c.kid, n)
		}
	}

	// The sentinel deals generation 1 to the policy's custodians still: the
	// two that stay take it, and the machine that came in takes nothing.
	gen1 := x.next([]*Keeper{one.keeper, two.keeper, nil}, 2, "weights v2")
	if gen1.Custody.Custodians[2].EscrowKey == "" {
		t.Fatal("generation 1 deals no share to place three")
	}
	held := kindsOf(in.c)[audit_event.KindKeyShareHeld]
	x.replaced(r, []*replacer{one, two, in}, gen0.KeyID, gen1.KeyID)
	sharing := ""
	for _, m := range []*replacer{one, two, in} {
		w := wordOf(t, m.keeper.Word())
		if !equalGenerations(heldGenerations(w), 0, 1) || w.Held[1].Sharing == gen1.Custody.Commitments.ID() || len(w.Faults) != 0 {
			t.Fatalf("%s after generation 1 was dealt anew: %+v, faults %+v", m.c.kid, w.Held, w.Faults)
		}
		if sharing != "" && w.Held[1].Sharing != sharing {
			t.Fatalf("%s names another new sharing of generation 1 than the member before it", m.c.kid)
		}
		sharing = w.Held[1].Sharing
	}
	if kindsOf(in.c)[audit_event.KindKeyShareHeld] != held || kindsOf(in.c)[audit_event.KindCustodyFault] != 0 {
		t.Fatalf("the machine that came in took something of the sentinel's record, or recorded a fault: %v", kindsOf(in.c))
	}
	a, cm, err := in.keeper.Share(gen1.KeyID)
	must(t, err)
	b, _, err := one.keeper.Share(gen1.KeyID)
	must(t, err)
	if _, err := keyshare.Combine([]keyshare.Share{a, b}, cm); err != nil {
		t.Fatalf("the new shares of generation 1: %v", err)
	}
	_ = results
}

// What the sentinel deals to the set a re-dealing left is that set's
// already: no machine deals it anew in the re-dealing, whatever reaches
// whom first. The rounds of a re-dealing go on after it stands, and deal
// anew what the sentinel deals to the set as it was (above); of a
// generation the sentinel dealt to the set in force they deal nothing —
// every member holds it by the sentinel's sharing, nothing of it is
// destroyed, and nobody is at fault. Generation 1 is taken by the two that
// stay, who take their rounds before the machine that came in has its
// share; generation 2 is taken by the machine that came in first.
func TestReplacing_AGenerationDealtToTheNewSetIsNotDealtAnew(t *testing.T) {
	t.Parallel()
	x := newReplacingRig(t, 1)
	x.lineages = lineagesAt(x.carrier)
	one, two, three := x.wire(x.custodians[0], 0, nil), x.wire(x.custodians[1], 0, nil), x.wire(x.custodians[2], 0, nil)
	ks := []*Keeper{one.keeper, two.keeper, three.keeper}
	tend(t, ks...)
	results := x.sentinel(context.Background())
	gen0 := x.next(ks, 1, "weights v1")
	tend(t, ks...)
	delete(x.carrier, three.named.Endpoint)
	r, err := x.pol.Replacement(x.pol.Set(), 3, 1)
	must(t, err)
	in := x.wire(x.reserve[0], 3, nil)
	set := []*replacer{one, two, in}
	x.replaced(r, set, gen0.KeyID)
	tend(t, one.keeper, two.keeper, in.keeper)
	x.inForceAt(r)
	// What each machine has recorded of re-dealt and destroyed shares once
	// the replacement stands: no more of either comes.
	type kinds struct{ redealt, destroyed int }
	of := func(m *replacer) kinds {
		k := kindsOf(m.c)
		return kinds{k[audit_event.KindKeySharesRedealt], k[audit_event.KindKeyShareDestroyed]}
	}
	stood := map[*replacer]kinds{}
	for _, m := range set {
		stood[m] = of(m)
	}
	rounds := func(ms ...*replacer) {
		for _, m := range ms {
			x.round(m, r)
		}
	}
	held := func(rec sentinel.SealRecord) {
		t.Helper()
		x.dealtTo(rec, set)
		for _, m := range set {
			if got := of(m); got != stood[m] {
				t.Fatalf("%s, after generation %d was dealt to the set in force: %d records of shares re-dealt and %d of shares destroyed, %d and %d when the replacement stood",
					m.c.kid, rec.Generation, got.redealt, got.destroyed, stood[m].redealt, stood[m].destroyed)
			}
		}
	}

	// Generation 1: the two that stay take it, and take three rounds each
	// before the machine that came in takes its share; then all three take
	// their rounds.
	gen1 := x.next([]*Keeper{one.keeper, two.keeper, in.keeper}, 2, "weights v2")
	if gen1.Custody.InForce != r.ID() {
		t.Fatalf("generation 1 is dealt to the set by %q, not to the set the replacement left", gen1.Custody.InForce)
	}
	tend(t, one.keeper, two.keeper)
	for i := 0; i < 3; i++ {
		rounds(one, two)
	}
	for i := 0; i < 3; i++ {
		rounds(in, one, two)
	}
	held(gen1)

	// Generation 2: the machine that came in takes it, and its rounds come
	// first.
	gen2 := x.next([]*Keeper{one.keeper, two.keeper, in.keeper}, 3, "weights v3")
	tend(t, in.keeper)
	for i := 0; i < 3; i++ {
		rounds(in)
	}
	for i := 0; i < 3; i++ {
		rounds(one, two, in)
	}
	held(gen2)
	_ = results
}

// A custodian's word names the re-dealing its set came by only once it can
// show it: once the lineage it gives carries the records that the
// re-dealing stands of as many members of the new set as the policy's
// threshold, which is what whoever asks how its set came to be holds a step
// to. A sentinel asks a custodian for its lineage once for each word, and
// nothing that follows a replacement changes a custodian's word by itself: a
// word that named what its maker could not show yet would be asked of once,
// refused, and never asked of again. Here the first machine for which the
// replacement stands names the policy's set while it keeps its own record
// of it alone, and the lineage it gives shows that set: it gives none of
// the replacement, which it cannot show yet (Replacements.Lineage). The
// next, which keeps both records, names the replacement, and its lineage
// shows the set the replacement left; then the first does too.
func TestReplacing_AWordNamesOnlyAReDealingItsMakerCanShow(t *testing.T) {
	t.Parallel()
	x := newReplacingRig(t, 1)
	one, two, three := x.wire(x.custodians[0], 0, nil), x.wire(x.custodians[1], 0, nil), x.wire(x.custodians[2], 0, nil)
	ks := []*Keeper{one.keeper, two.keeper, three.keeper}
	tend(t, ks...)
	results := x.sentinel(context.Background())
	x.next(ks, 1, "weights v1")
	tend(t, ks...)
	delete(x.carrier, three.named.Endpoint)
	r, err := x.pol.Replacement(x.pol.Set(), 3, 1)
	must(t, err)
	in := x.wire(x.reserve[0], 3, nil)
	// What a machine's word names, once its keeper has read what its last
	// round did and the machine has read that of its keeper.
	names := func(m *replacer) string {
		t.Helper()
		tend(t, m.keeper)
		must(t, m.rs.Refresh())
		tend(t, m.keeper)
		return wordOf(t, m.keeper.Word()).InForce
	}
	// The set whoever is given the lineage a machine gives takes it to show.
	shown := func(m *replacer) ([]statement.Seat, error) {
		t.Helper()
		raw, err := m.rs.Lineage()
		must(t, err)
		var l replace.Lineage
		must(t, json.Unmarshal(raw, &l))
		return x.pol.Named(x.machines).Set(l)
	}
	// Rounds, one machine at a time, until the replacement stands for one of
	// them; nobody has taken a round since.
	var first *replacer
	for i := 0; first == nil; i++ {
		if i == 20 {
			t.Fatal("the replacement never came to stand")
		}
		for _, m := range []*replacer{one, two, in} {
			x.round(m, r)
			if x.stands(m, r) {
				first = m
				break
			}
		}
	}
	if got := names(first); got != "" {
		t.Fatalf("%s, keeping its own record of the replacement alone, names the set by %.12s", first.c.kid, got)
	}
	if set, err := shown(first); err != nil || !slices.Equal(set, x.pol.Set()) {
		t.Fatalf("the lineage %s gives with its own record of the replacement alone shows %v, not the policy's set: %v", first.c.kid, set, err)
	}
	// Another takes its round: it stands too, and keeps the first one's
	// record and its own.
	next := one
	if first == one {
		next = two
	}
	x.round(next, r)
	if !x.stands(next, r) {
		t.Fatalf("the replacement does not stand for %s after its round", next.c.kid)
	}
	if got := names(next); got != r.ID() {
		t.Fatalf("%s, keeping two records of the replacement, names the set by %q", next.c.kid, got)
	}
	if set, err := shown(next); err != nil || !slices.Equal(set, r.To) {
		t.Fatalf("the lineage %s gives, with two records of the replacement, shows %v, not the set the replacement left: %v", next.c.kid, set, err)
	}
	// And the first, a round on, keeps the other's record too.
	x.round(first, r)
	if got := names(first); got != r.ID() {
		t.Fatalf("%s, a round on, names the set by %q", first.c.kid, got)
	}
	if set, err := shown(first); err != nil || !slices.Equal(set, r.To) {
		t.Fatalf("the lineage %s gives, a round on, shows %v, not the set the replacement left: %v", first.c.kid, set, err)
	}
	_ = results
}

// Two re-dealings of one set: to the first machine of the reserve, and to
// the second. Custodian one opens the first and deals in it; then both
// custodians carry the second through, and it stands. What custodian one
// dealt in the first reaches custodian two late. It names the sharing that
// both re-dealings replace — the sentinel's — and custodian two, for which
// the second has put another sharing in force, holds nothing against
// anybody for it; and it takes nothing of it: the first is over for it,
// and the key it offered custodian one there is gone (replace.SpendOffered).
// Neither takes any further part in the first: another re-dealing of the
// set stands for them.
func TestReplacing_ALateDealingOfAnotherReDealingOfTheSetIsNobodysFault(t *testing.T) {
	t.Parallel()
	x := newReplacingRig(t, 2)
	one, two, three := x.wire(x.custodians[0], 0, nil), x.wire(x.custodians[1], 0, nil), x.wire(x.custodians[2], 0, nil)
	ks := []*Keeper{one.keeper, two.keeper, three.keeper}
	tend(t, ks...)
	results := x.sentinel(context.Background())
	gen0 := x.next(ks, 1, "weights v1")
	tend(t, ks...)
	delete(x.carrier, three.named.Endpoint)
	first, err := x.pol.Replacement(x.pol.Set(), 3, 1)
	must(t, err)
	second, err := x.pol.Replacement(x.pol.Set(), 3, 2)
	must(t, err)
	in1, in2 := x.wire(x.reserve[0], 3, nil), x.wire(x.reserve[1], 3, nil)
	// Two re-dealings that custodian one keeps and that are none of this
	// set's: one of the same sets under a policy of another serial, kept
	// from before; and one under this policy of the set the first would
	// leave. Neither is another re-dealing of the policy's custodians, and
	// neither takes a rank among them.
	stale := first
	stale.PolicySerial++
	further, err := x.pol.Replacement(first.To, 2, 2)
	must(t, err)
	for _, o := range []statement.Redealing{stale, further} {
		if _, err := one.store.Of(o); err != nil {
			t.Fatal(err)
		}
	}

	// Custodian one opens the first re-dealing and deals: custodian two and
	// the first machine of the reserve have each given it a key, and know
	// of the re-dealing by its question.
	x.round(one, first)
	x.round(one, first)
	if len(two.rs.Known()) != 1 || kindsOf(one.c)[audit_event.KindKeySharesRedealt] == 0 {
		t.Fatalf("custodian one dealt in the first re-dealing: its log %v; custodian two knows of %d re-dealings", kindsOf(one.c), len(two.rs.Known()))
	}
	// The first machine of the reserve is heard from no more, and the
	// second re-dealing is carried through.
	delete(x.carrier, in1.named.Endpoint)
	x.replaced(second, []*replacer{one, two, in2}, gen0.KeyID)
	if w := wordOf(t, two.keeper.Word()); !equalGenerations(heldGenerations(w), 0) || w.Held[0].Sharing == gen0.Custody.Commitments.ID() {
		t.Fatalf("custodian two after the second re-dealing: %+v", w.Held)
	}

	// Custodian two takes its round in the first: what custodian one dealt
	// there is taken, nobody is at fault, and nothing more comes of it.
	turned := x.round(two, first)
	if n := kindsOf(two.c)[audit_event.KindCustodyFault]; n != 0 || !turned.Elsewhere || turned.Stopped {
		t.Fatalf("custodian two in the first re-dealing, after the second stood: %d faults on its log, elsewhere %v, stopped %v, later %v", n, turned.Elsewhere, turned.Stopped, turned.Later)
	}
	late, err := two.rs.c.member(first, nil)
	must(t, err)
	if said, err := late.Kept.Said(kept.Dealing); err != nil || len(said) != 0 {
		t.Fatalf("custodian two keeps %d dealings of the first re-dealing (%v), over for it", len(said), err)
	}
	// The keys it offered custodian one there — for its opening, and for
	// its dealing of generation 0 — went, each as over.
	spent, err := late.Kept.Spent(1)
	envelopes := map[string]string{}
	for _, s := range spent {
		envelopes[s.KeyID] = s.Why
	}
	if err != nil || len(spent) != 2 || !maps.Equal(envelopes, map[string]string{"": kept.WhyOver, gen0.KeyID: kept.WhyOver}) {
		t.Fatalf("the keys custodian two offered custodian one in the first re-dealing: %+v (%v)", spent, err)
	}
	if turned = x.round(one, first); !turned.Elsewhere || kindsOf(one.c)[audit_event.KindCustodyFault] != 0 {
		t.Fatalf("custodian one in the first re-dealing, after the second stood: elsewhere %v, its log %v", turned.Elsewhere, kindsOf(one.c))
	}
	if x.stands(two, first) || x.stands(one, first) {
		t.Fatal("the first re-dealing stands beside the second")
	}
	// Each keeps the two of the set, and the one that stands has the other
	// beside it — and neither of the two that are none of this set's.
	for _, m := range []*replacer{one, two} {
		member, err := m.rs.c.member(second, nil)
		must(t, err)
		if len(member.Others) != 1 || member.Others[0].Redealing().ID() != first.ID() {
			t.Fatalf("%s: %d other re-dealings of the set beside the second", m.c.kid, len(member.Others))
		}
	}
	_ = results
}

// anotherDigest is a digest of the form of d, and never d: its first hex
// digit is another. (A digest's first digits overwritten with fixed ones
// would be d itself once in 256 policies.)
func anotherDigest(d string) string {
	if d[0] == '0' {
		return "1" + d[1:]
	}
	return "0" + d[1:]
}

// What a machine takes no part in, and what it does not answer: a
// re-dealing under another policy, a renewal, one of a set that an earlier
// re-dealing left, one the policy does not let the set make, one that deals
// to a set this machine is not of; a question that names no re-dealing, one
// that is not its asker's; a parcel that is none, and one that would begin
// something. Of none of them does it keep anything. A second re-dealing to
// the machine at one rank, into another place, it takes part in. And what
// Replacements is not made of.
func TestReplacing_WhatAMachineTakesNoPartIn(t *testing.T) {
	t.Parallel()
	x := newReplacingRig(t, 2)
	one, two, three := x.wire(x.custodians[0], 0, nil), x.wire(x.custodians[1], 0, nil), x.wire(x.custodians[2], 0, nil)
	in := x.wire(x.reserve[0], 3, nil)
	r, err := x.pol.Replacement(x.pol.Set(), 3, 1)
	must(t, err)
	if _, _, err := one.rs.c.seat(r); err != nil {
		t.Fatalf("a custodian that stays is a member of the replacement of another: %v", err)
	}
	keeps := func(m *replacer) int {
		t.Helper()
		all, err := m.store.Redealings()
		must(t, err)
		return len(all)
	}
	// Each case is of r changed, and a change makes another re-dealing than
	// r: one that left r as it was would have the case be of r itself, which
	// the machine takes part in.
	change := func(with func(r *statement.Redealing)) statement.Redealing {
		t.Helper()
		c := r
		c.From, c.To = append(c.From[:0:0], r.From...), append(c.To[:0:0], r.To...)
		with(&c)
		if c.ID() == r.ID() {
			t.Fatal("a case changes nothing of the re-dealing it is of")
		}
		return c
	}
	after, err := x.pol.Replacement(r.To, 2, 2)
	must(t, err)
	for name, c := range map[string]struct {
		of   *replacer
		r    statement.Redealing
		want string
	}{
		"under another policy":                              {one, change(func(r *statement.Redealing) { r.PolicySerial++ }), "it is under policy serial 8"},
		"under a policy of another digest":                  {one, change(func(r *statement.Redealing) { r.PolicySHA256 = anotherDigest(r.PolicySHA256) }), "this machine carries out serial 7"},
		"a renewal":                                         {one, change(func(r *statement.Redealing) { r.To, r.Rank = r.From, 0 }), "nothing here takes part in a renewal"},
		"of a set it does not know to have been in force":   {one, after, "this machine does not know the set that re-dealing deals anew to have been in force"},
		"another machine than the reserve has at that rank": {one, change(func(r *statement.Redealing) { r.To[2].ID = "reserve-2" }), "reserve-2 comes in at rank 1, and is not the machine the policy's reserve has there"},
		"a rank the reserve has not":                        {one, change(func(r *statement.Redealing) { r.Rank = 3 }), "comes in at rank 3"},
		"a machine the policy does not name":                {one, change(func(r *statement.Redealing) { r.To[2].ID = "another-machine" }), "another-machine comes in at rank 1"},
		"no re-dealing at all":                              {one, statement.Redealing{}, "names the policy it is under"},
		"a set this machine is not of":                      {x.wire(x.reserve[1], 3, nil), r, "the set it deals to has no reserve-2"},
		"the place of the custodian it replaces":            {three, r, "the set it deals to has no custodian-3"},
	} {
		// By its own round, which is how a machine begins: nothing is kept of
		// what it takes no part in.
		_, err := c.of.rs.Round(context.Background(), c.r, x.carrier, nil, nil)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
		switch name {
		case "no re-dealing at all":
		case "of a set it does not know to have been in force":
			if !errors.Is(err, ErrNotShown) {
				t.Errorf("%s: %v is not ErrNotShown", name, err)
			}
		default:
			if !errors.Is(err, ErrNoMember) {
				t.Errorf("%s: %v is not ErrNoMember", name, err)
			}
		}
		if n := keeps(c.of); n != 0 {
			t.Errorf("%s: the machine keeps %d re-dealings after it", name, n)
		}
	}
	// A machine that signs under another key than the one the policy names
	// for it, and one with no verifier of its own TEE.
	wrong := one.rs.c
	wrong.SigningKey = crypto.SuitePublicKey{Suite: two.c.vk.Suite, Bytes: two.c.vk.PublicKey}
	if _, err := wrong.member(r, nil); err == nil || !strings.Contains(err.Error(), "names another signing key for custodian-1") {
		t.Errorf("a machine that signs under another key: %v", err)
	}
	wrong = one.rs.c
	wrong.Machines = MachineVerifiers{}
	if _, err := wrong.member(r, nil); err == nil || !strings.Contains(err.Error(), "no verifier for the TEE of custodian-1") {
		t.Errorf("a machine with no verifier of its TEE: %v", err)
	}

	// Asking a machine for its parcel makes nothing and keeps nothing: of a
	// re-dealing it has taken no round in, it has none.
	parcelOf := func(m *replacer, redealing string) (err error) {
		defer func() {
			if p := recover(); p != nil {
				err = fmt.Errorf("it brought the machine down: %v", p)
			}
		}()
		if _, err = m.rs.Statement(redealing, strings.Repeat("ab", 32)); !errors.Is(err, ErrNoParcel) {
			return fmt.Errorf("a statement of it: %w", err)
		}
		_, err = m.rs.Contents(redealing)
		return err
	}
	if err := parcelOf(in, r.ID()); !errors.Is(err, ErrNoParcel) {
		t.Fatalf("the parcel of a machine that has begun nothing in the re-dealing: %v", err)
	}

	// Questions. What is no question, and what is not its asker's, is not
	// answered, and nothing is kept of the re-dealing it names.
	member, err := one.rs.c.member(r, nil)
	must(t, err)
	number := bytes.Repeat([]byte{7}, statement.NumberSize)
	question, err := member.Ask(3, "", number)
	must(t, err)
	// The question to the machine that comes in is no question to custodian
	// two.
	wantErr(t, "a question to another machine", second2(two.rs.Asked(question)), "the question is to reserve-1; this machine is custodian-2")
	wantErr(t, "what is no question", second2(in.rs.Asked([]byte("{"))), "")
	// A machine with no verifier for the TEE of the custodian that asks
	// answers nothing: the question could be anybody's.
	blind := in.rs.c
	blind.Machines = MachineVerifiers{"reserve-1": x.machines["reserve-1"], "custodian-2": x.machines["custodian-2"], "custodian-3": x.machines["custodian-3"]}
	unseeing, err := NewReplacements(blind)
	must(t, err)
	wantErr(t, "a question of a custodian whose TEE this machine cannot verify", second2(unseeing.Asked(question)), "no verifier for the TEE of the custodian in place 1, which asks")
	// A question of custodian two's place under custodian one's key is not
	// custodian two's.
	forged, err := statement.SignQuestion(statement.Question{PolicySerial: r.PolicySerial, PolicySHA256: r.PolicySHA256, From: "custodian-2",
		SigningKey: statement.KeyDigest(one.rs.c.SigningKey), Place: 2, To: "reserve-1", About: statement.AboutOffer, Redealing: &r, Number: number, At: x.clock.Now().UTC()},
		one.rs.c.SigningKey, one.rs.c.Sign)
	must(t, err)
	raw, err := statement.EncodeQuestion(forged)
	must(t, err)
	if _, err := in.rs.Asked(raw); err == nil {
		t.Error("a question under another custodian's key was answered")
	}
	// A question that names no re-dealing.
	bare, err := statement.SignQuestion(statement.Question{PolicySerial: r.PolicySerial, PolicySHA256: r.PolicySHA256, From: "custodian-1",
		SigningKey: statement.KeyDigest(one.rs.c.SigningKey), Place: 1, To: "reserve-1", About: statement.AboutHere, Number: number, At: x.clock.Now().UTC()},
		one.rs.c.SigningKey, one.rs.c.Sign)
	must(t, err)
	raw, err = statement.EncodeQuestion(bare)
	must(t, err)
	wantErr(t, "a question that names no re-dealing", second2(in.rs.Asked(raw)), "the question names no re-dealing")
	if keeps(in) != 0 || keeps(two) != 0 || len(in.rs.Known()) != 0 {
		t.Fatalf("asked for its parcel, and asked questions that are nobody's: the machine that is to come in keeps %d re-dealings and knows of %d, custodian two keeps %d",
			keeps(in), len(in.rs.Known()), keeps(two))
	}
	// The good one: custodian one asks the machine that comes in, and is
	// answered. From here on that machine keeps the re-dealing.
	if _, err := in.rs.Asked(question); err != nil {
		t.Fatalf("a custodian that deals asks the machine that comes in for a key: %v", err)
	}
	if keeps(in) != 1 {
		t.Fatalf("the machine that comes in keeps %d re-dealings after a question that is its asker's", keeps(in))
	}

	// A rank of the reserve names one machine, and two re-dealings of the set
	// may ask it into two places (ADR 0042, decision 8). The first machine of
	// the reserve keeps the re-dealing that has it take place three, and
	// takes part as well in the one that would have it take place two —
	// custodian three asks it for a key in that one, and the question is
	// custodian three's —: of the two it accepts the openings of the one the
	// holders that deal in it have accepted (internal/vault/redeal, the rule
	// of one side).
	elsewhere, err := x.pol.Replacement(x.pol.Set(), 2, 1)
	must(t, err)
	asker, err := three.rs.c.member(elsewhere, nil)
	must(t, err)
	another, err := asker.Ask(2, "", number)
	must(t, err)
	if _, err := in.rs.Asked(another); err != nil {
		t.Fatalf("a question for a key in a second re-dealing to the machine at one rank: %v", err)
	}
	if keeps(in) != 2 || len(in.rs.Known()) != 2 {
		t.Fatalf("the first machine of the reserve keeps %d re-dealings and knows of %d", keeps(in), len(in.rs.Known()))
	}

	// It has answered its questions and taken no round: it has no parcel
	// yet. Started again, it knows of no re-dealing and keeps both.
	if err := parcelOf(in, r.ID()); !errors.Is(err, ErrNoParcel) {
		t.Fatalf("the parcel of a machine that has taken no round: %v", err)
	}
	again := x.wire(in.c, 3, in)
	if len(again.rs.Known()) != 0 || keeps(again) != 2 {
		t.Fatalf("a machine that was started again knows of %d re-dealings and keeps %d", len(again.rs.Known()), keeps(again))
	}

	// What Replacements is not made of. A machine is not brought down by
	// what it is not made of either.
	made := func(c Replacing) (err error) {
		defer func() {
			if p := recover(); p != nil {
				err = fmt.Errorf("it brought the machine down: %v", p)
			}
		}()
		_, err = NewReplacements(c)
		return err
	}
	good := one.rs.c
	for name, c := range map[string]struct {
		with func(c *Replacing)
		want string
	}{
		"no store of re-dealings":        {func(c *Replacing) { c.Store = nil }, "a member of a re-dealing needs where it keeps re-dealings"},
		"no signing key":                 {func(c *Replacing) { c.Sign = nil }, "a member of a re-dealing needs where it keeps re-dealings"},
		"no TEE":                         {func(c *Replacing) { c.Chip = nil }, "a member of a re-dealing needs where it keeps re-dealings"},
		"no kind of TEE":                 {func(c *Replacing) { c.ChipKind = "" }, "a member of a re-dealing needs where it keeps re-dealings"},
		"no audit log":                   {func(c *Replacing) { c.Journal = nil }, "a member of a re-dealing needs where it keeps re-dealings"},
		"no clock":                       {func(c *Replacing) { c.Clock = nil }, "a member of a re-dealing needs where it keeps re-dealings"},
		"no stop list of the operator's": {func(c *Replacing) { c.Stop = nil }, "a member of a re-dealing needs the operator's stop list"},
		"nobody to tell of its faults":   {func(c *Replacing) { c.Unserved = nil }, "a member of a re-dealing needs somebody to tell what it could not give another"},
		"no share of its keeper's":       {func(c *Replacing) { c.Share = nil }, "a member of a re-dealing needs its keeper"},
		"no holdings of its keeper's":    {func(c *Replacing) { c.Holds = nil }, "a member of a re-dealing needs its keeper"},
		"no lineage of its keeper's":     {func(c *Replacing) { c.Lineage = nil }, "a member of a re-dealing needs its keeper"},
		"no record of the sentinel's":    {func(c *Replacing) { c.Sealed = nil }, "a member of a re-dealing needs its keeper"},
		"no chain of a genome key":       {func(c *Replacing) { c.Chain = nil }, "a member of a re-dealing needs its keeper"},
		"no stop list":                   {func(c *Replacing) { c.Stop = nil }, "a member of a re-dealing needs the operator's stop list"},
		"a machine the policy does not":  {func(c *Replacing) { c.SigningKeyID = "another-machine" }, "names no machine another-machine"},
		"a policy with no custodians":    {func(c *Replacing) { c.Policy.Custody = nil }, "names no custodians"},
	} {
		of := good
		c.with(&of)
		if err := made(of); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", name, err, c.want)
		}
	}
	// A source that gives nothing: no question is made, and the round says
	// so.
	dry := good
	dry.Rand = bytes.NewReader(nil)
	drawn, err := NewReplacements(dry)
	must(t, err)
	if _, err := drawn.Round(context.Background(), r, x.carrier, nil, nil); !errors.Is(err, io.EOF) {
		t.Fatalf("a round of a machine whose source gives nothing: %v", err)
	}
	// Made with no source of its own, a machine draws what it deals from the
	// system's.
	sourceless := good
	sourceless.Rand = nil
	if rs, err := NewReplacements(sourceless); err != nil || rs.c.Rand == nil {
		t.Fatalf("what a machine is made of: %v; it draws from nothing: %v", err, rs != nil && rs.c.Rand == nil)
	}
}

// second2 is the error of a call that returns bytes.
func second2(_ []byte, err error) error { return err }

// A round in which the machine cannot tell the keys it is to ask for — a
// generation named by what is no genome key's ID — goes on as a round goes
// on with whatever it cannot do now: it says so, asks for no key, and
// takes its turn, which gives its parcel. What it asks for it reads of
// what it has dealt (replace.Member.Wants: a key for each envelope); what
// it cannot read there now ends no round.
func TestReplacing_ARoundThatCannotTellTheKeysItWantsGoesOn(t *testing.T) {
	x := newReplacingRig(t, 1)
	one, two, three := x.wire(x.custodians[0], 0, nil), x.wire(x.custodians[1], 0, nil), x.wire(x.custodians[2], 0, nil)
	ks := []*Keeper{one.keeper, two.keeper, three.keeper}
	tend(t, ks...)
	x.sentinel(context.Background())
	x.next(ks, 1, "weights v1")
	tend(t, ks...)
	delete(x.carrier, three.named.Endpoint)
	r, err := x.pol.Replacement(x.pol.Set(), 3, 1)
	must(t, err)
	x.wire(x.reserve[0], 3, nil)
	if _, err := one.rs.Contents(r.ID()); !errors.Is(err, ErrNoParcel) {
		t.Fatalf("a parcel before any round: %v", err)
	}
	tend(t, one.keeper)
	turned, err := one.rs.Round(context.Background(), r, x.carrier, []string{"no genome key"}, nil)
	if err != nil {
		t.Fatalf("a round that cannot tell the keys it wants: %v", err)
	}
	said := fmt.Sprint(turned.Later)
	if !strings.Contains(said, `the keys it asks for: replace: "no genome key" names no genome key`) || strings.Contains(said, "for a key") || strings.Contains(said, "the offer of") {
		t.Fatalf("what the round said: %v", turned.Later)
	}
	if turned.Parcel.Schema != replace.ParcelSchema || turned.Parcel.Redealing.ID() != r.ID() {
		t.Fatalf("the turn's parcel: %+v", turned.Parcel)
	}
	if _, err := one.rs.Contents(r.ID()); err != nil {
		t.Fatalf("the parcel of a round that took its turn: %v", err)
	}
}

// A member that does not answer delays a replacement and loses nothing of
// it: a round says what did not get through, and the next one brings it
// again. The replacement stands when the member answers.
func TestReplacing_AMemberThatDoesNotAnswerDelaysAndLosesNothing(t *testing.T) {
	t.Parallel()
	x := newReplacingRig(t, 1)
	one, two, three := x.wire(x.custodians[0], 0, nil), x.wire(x.custodians[1], 0, nil), x.wire(x.custodians[2], 0, nil)
	ks := []*Keeper{one.keeper, two.keeper, three.keeper}
	tend(t, ks...)
	results := x.sentinel(context.Background())
	gen0 := x.next(ks, 1, "weights v1")
	tend(t, ks...)
	delete(x.carrier, three.named.Endpoint)
	r, err := x.pol.Replacement(x.pol.Set(), 3, 1)
	must(t, err)
	in := x.wire(x.reserve[0], 3, nil)

	// The machine that is to come in does not answer yet.
	delete(x.carrier, in.named.Endpoint)
	turned := x.round(one, r)
	said := fmt.Sprint(turned.Later)
	// What was not heard is said, and what the turn could not do for it: the
	// re-dealing is opened with an offer of every member.
	if !strings.Contains(said, "ask reserve-1 for a key: reserve-1 does not answer") || !strings.Contains(said, "ask reserve-1 for its parcel: reserve-1 does not answer") ||
		!strings.Contains(said, "open the re-dealing: ") || len(turned.Parcel.Dealings) != 0 || turned.Stopped || turned.Elsewhere {
		t.Fatalf("a round with a member that does not answer: later %v, %d dealings in its parcel", turned.Later, len(turned.Parcel.Dealings))
	}
	// A member that did not answer gave nothing: no offer and no parcel of
	// it is looked at, and its silence is said once of each thing asked —
	// a key for each envelope, of the opening and of the generation, and its
	// parcel.
	if strings.Contains(said, "the offer of reserve-1") || strings.Contains(said, "the parcel of reserve-1") ||
		strings.Count(said, "ask reserve-1 for a key: reserve-1 does not answer") != 2 || strings.Count(said, "reserve-1 does not answer") != 3 {
		t.Fatalf("what did not come of a member that does not answer was looked at: %v", turned.Later)
	}
	x.round(two, r)
	x.round(one, r)
	if x.stands(one, r) || kindsOf(one.c)[audit_event.KindKeySharesRedealt] != 0 {
		t.Fatal("something was dealt, or stands, with a member that gave no key")
	}
	// What came is not asked for again: custodian one asked custodian two
	// for a key for each envelope — of its opening and of the generation —
	// in its first round, and in none after, though nothing was dealt by
	// them while the machine that comes in gave none.
	if n, ok := asked.Load(two.rs); !ok || n.(*atomic.Int64).Load() != 2 {
		t.Fatalf("custodian two was asked for a key %v times; once for each of two envelopes", n)
	}
	// It answers, and the replacement goes through.
	x.carrier[in.named.Endpoint] = in.rs
	x.replaced(r, []*replacer{one, two, in}, gen0.KeyID)
	if w := wordOf(t, in.keeper.Word()); !equalGenerations(heldGenerations(w), 0) {
		t.Fatalf("the machine that came in holds %v", heldGenerations(w))
	}
	_ = results
}

// What a member gives for its parcel is held to nothing by itself. What is
// no parcel, a parcel of another schema or of another re-dealing, is not
// taken. A statement says of itself what place its maker has, before it is
// held to anything: one that names a place the set has not — none, or one
// past its last — is nobody's. The round says so of each, the machine is
// not brought down, nothing is on its log, and the replacement goes
// through.
func TestReplacing_WhatIsGivenForAParcelAndIsNobodysIsNotTaken(t *testing.T) {
	t.Parallel()
	x := newReplacingRig(t, 1)
	one, two, three := x.wire(x.custodians[0], 0, nil), x.wire(x.custodians[1], 0, nil), x.wire(x.custodians[2], 0, nil)
	ks := []*Keeper{one.keeper, two.keeper, three.keeper}
	tend(t, ks...)
	results := x.sentinel(context.Background())
	gen0 := x.next(ks, 1, "weights v1")
	tend(t, ks...)
	delete(x.carrier, three.named.Endpoint)
	r, err := x.pol.Replacement(x.pol.Set(), 3, 1)
	must(t, err)
	in := x.wire(x.reserve[0], 3, nil)
	encoded := func(c replace.Contents) []byte {
		raw, err := json.Marshal(c)
		must(t, err)
		return raw
	}
	elsewhere, err := x.pol.Replacement(x.pol.Set(), 2, 1)
	must(t, err)
	head := []byte(`{"place":2}`)
	single := replace.Parcel{Schema: replace.ParcelSchema, Redealing: r, Dealings: [][]byte{head}}
	for name, c := range map[string]struct {
		given handed
		want  string
	}{
		"what is no contents":                   {handed{contents: []byte("{")}, "the contents of a parcel"},
		"contents of another schema":            {handed{contents: encoded(replace.Contents{Schema: "vault-genome/custody-parcel-contents/v0", Redealing: r, Items: []replace.Item{}})}, "contents of schema"},
		"contents of another re-dealing":        {handed{contents: encoded(replace.Contents{Schema: replace.ContentsSchema, Redealing: elsewhere, Items: []replace.Item{}})}, "the contents are of another re-dealing's parcel than this one"},
		"a statement that is not the one named": {handed{contents: encoded(single.Contents()), as: []byte(`{"place":12}`)}, "bytes came for a statement of"},
	} {
		c.given.hands = x.carrier
		read := &lengths{}
		c.given.read = read
		in.out = c.given
		turned := x.round(in, r)
		// Each read no further than the protocol lets the thing take: the
		// contents of a parcel of this re-dealing, and a statement of the
		// length its item names.
		for _, n := range read.contents {
			if n != replace.MaxContentsBytes(r) {
				t.Fatalf("%s: contents read as of %d bytes at the most; a parcel's of this re-dealing are %d", name, n, replace.MaxContentsBytes(r))
			}
		}
		for _, n := range read.statements {
			if n != len(head) {
				t.Fatalf("%s: a statement read as of %d bytes at the most; its item names %d", name, n, len(head))
			}
		}
		if len(read.contents) != 2 || (name == "a statement that is not the one named") != (len(read.statements) == 2) {
			t.Fatalf("%s: the contents read %d times, statements %d", name, len(read.contents), len(read.statements))
		}
		if said := fmt.Sprint(turned.Later); strings.Count(said, "the parcel of custodian-") != 2 || strings.Count(said, c.want) != 2 {
			t.Fatalf("%s, given for the parcel of each of the two others: later %v", name, turned.Later)
		}
	}
	in.out = nil

	// What is given for an offer and is none is not taken for the answer
	// to the question, and is said: nothing is opened on it. Each of the
	// two others is asked for a key of each envelope — of the opening and
	// of the generation —, and each answer is said.
	one.out = offered{x.carrier, []byte("{")}
	turned := x.round(one, r)
	if said := fmt.Sprint(turned.Later); strings.Count(said, "the offer of ") != 4 || strings.Count(said, "the offer of custodian-2: ") != 2 || strings.Count(said, "the offer of reserve-1: ") != 2 || len(turned.Parcel.Dealings) != 0 {
		t.Fatalf("with what is no offer given for each: later %v, %d dealings", turned.Later, len(turned.Parcel.Dealings))
	}
	one.out = nil

	// Custodian one opens the re-dealing. Then the two others are each
	// given, for a parcel, statements of places the set has not.
	x.round(one, r)
	places := []uint32{0, 4, 1 << 31}
	parcel := replace.Parcel{Schema: replace.ParcelSchema, Redealing: r}
	for _, place := range places {
		head := []byte(fmt.Sprintf(`{"place":%d}`, place))
		parcel.Dealings = append(parcel.Dealings, head)
		parcel.Acceptances = append(parcel.Acceptances, head)
		parcel.InForce = append(parcel.InForce, head)
		parcel.Charges = append(parcel.Charges, replace.Charge{Accusation: head, Dealing: head})
	}
	for _, m := range []*replacer{two, in} {
		m.out = handed{hands: x.carrier, contents: encoded(parcel.Contents()), from: parcel}
		turned := func() replace.Turned {
			defer func() {
				if p := recover(); p != nil {
					t.Fatalf("statements of places the set has not brought %s down: %v", m.c.kid, p)
				}
			}()
			return x.round(m, r)
		}()
		m.out = nil
		// Each of the two others gave it, and each statement in it is said.
		want := 2 * 4 * len(places)
		if n := strings.Count(fmt.Sprint(turned.Later), "where no other"); n != want || turned.Stopped || kindsOf(m.c)[audit_event.KindCustodyFault] != 0 {
			t.Fatalf("%s, given %d statements of places the set has not: %d said to be nobody's, stopped %v, its log %v; later %v",
				m.c.kid, want, n, turned.Stopped, kindsOf(m.c), turned.Later)
		}
	}
	x.replaced(r, []*replacer{one, two, in}, gen0.KeyID)
	_ = results
}

// meeting is a carrier by which two machines ask each other at one moment:
// the first thing either asks the other is carried only when both have
// asked.
type meeting struct {
	hands
	a, b string

	mu    sync.Mutex
	asked map[string]bool
	both  chan struct{}
}

func (m *meeting) meet(from, to string) error {
	if !(from == m.a && to == m.b) && !(from == m.b && to == m.a) {
		return nil
	}
	m.mu.Lock()
	if !m.asked[from] {
		m.asked[from] = true
		if len(m.asked) == 2 {
			close(m.both)
		}
	}
	m.mu.Unlock()
	select {
	case <-m.both:
		return nil
	case <-time.After(10 * time.Second):
		return errors.New("the other machine did not ask at that moment")
	}
}

// from is the meeting as one machine uses it.
type from struct {
	*meeting
	me string
}

func (f from) Ask(ctx context.Context, to Custodian, question []byte) ([]byte, error) {
	if err := f.meet(f.me, to.Endpoint); err != nil {
		return nil, err
	}
	return f.hands.Ask(ctx, to, question)
}

func (f from) Contents(ctx context.Context, to Custodian, redealing string, n int) ([]byte, error) {
	if err := f.meet(f.me, to.Endpoint); err != nil {
		return nil, err
	}
	return f.hands.Contents(ctx, to, redealing, n)
}

func (f from) Statement(ctx context.Context, to Custodian, redealing, digest string, n int) ([]byte, error) {
	if err := f.meet(f.me, to.Endpoint); err != nil {
		return nil, err
	}
	return f.hands.Statement(ctx, to, redealing, digest, n)
}

// A round does not hold the machine while it waits for another. The two
// custodians that deal take their rounds at one moment, and each asks the
// other — for a key, and for its parcel — while the other is asking it:
// each answers, both rounds end, and the replacement goes through. A
// machine held for the length of its round would have the two wait on each
// other.
func TestReplacing_TwoMachinesThatAskEachOtherAtOneMomentAnswerEachOther(t *testing.T) {
	t.Parallel()
	x := newReplacingRig(t, 1)
	one, two, three := x.wire(x.custodians[0], 0, nil), x.wire(x.custodians[1], 0, nil), x.wire(x.custodians[2], 0, nil)
	ks := []*Keeper{one.keeper, two.keeper, three.keeper}
	tend(t, ks...)
	results := x.sentinel(context.Background())
	gen0 := x.next(ks, 1, "weights v1")
	tend(t, ks...)
	delete(x.carrier, three.named.Endpoint)
	r, err := x.pol.Replacement(x.pol.Set(), 3, 1)
	must(t, err)
	in := x.wire(x.reserve[0], 3, nil)

	m := &meeting{hands: x.carrier, a: one.named.Endpoint, b: two.named.Endpoint, asked: map[string]bool{}, both: make(chan struct{})}
	type ended struct {
		of     *replacer
		turned replace.Turned
		err    error
	}
	done := make(chan ended, 2)
	for _, c := range []*replacer{one, two} {
		held, err := c.keeper.Held()
		must(t, err)
		go func() {
			turned, err := c.rs.Round(context.Background(), r, asking{Carrier: from{m, c.named.Endpoint}, t: t, me: c.named}, held, nil)
			done <- ended{c, turned, err}
		}()
	}
	for i := 0; i < 2; i++ {
		select {
		case e := <-done:
			if e.err != nil {
				t.Fatalf("the round of %s: %v", e.of.c.kid, e.err)
			}
			// Each was asked for a key by the other while it asked the other
			// for one, and each was answered. (Neither had a parcel yet: that
			// is said, and comes with the next round.)
			if said := fmt.Sprint(e.turned.Later); strings.Contains(said, "for a key") || strings.Contains(said, "the offer of") {
				t.Fatalf("the round of %s was not given the key it asked the other custodian for: %v", e.of.c.kid, e.turned.Later)
			}
		case <-time.After(30 * time.Second):
			t.Fatal("two machines that asked each other at one moment wait on each other")
		}
	}
	select {
	case <-m.both:
	default:
		t.Fatal("the two machines did not ask each other at one moment: the test showed nothing")
	}
	x.replaced(r, []*replacer{one, two, in}, gen0.KeyID)
	_ = results
}
