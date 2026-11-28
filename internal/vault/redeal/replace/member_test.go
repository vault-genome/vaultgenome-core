// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package replace

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"runtime/debug"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sharekeys"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/kept"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

const serial = 7

var start = time.Date(2026, 11, 20, 19, 0, 0, 0, time.UTC)

// machine is one machine as the policy names it.
type machine struct {
	id    string
	place uint32
	key   *crypto.SigningKey
	chip  *tee.Simulated
}

func newMachine(t *testing.T, id string, place uint32) *machine {
	t.Helper()
	key, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	chip, err := tee.NewSimulated([]byte("custodian-v1"), bytes.Repeat([]byte{byte(place)}, 32))
	require.NoError(t, err)
	return &machine{id: id, place: place, key: key, chip: chip}
}

func (m *machine) maker() statement.Maker {
	return statement.Maker{Place: m.place, Key: m.key.Public(), Sign: m.key.Sign, Producer: m.chip, Kind: tee.ProviderSimulated}
}

// entry is one record of the audit log of the machine under test.
type entry = audit_event.AuditEvent

// rig is a replacement as the machine that comes in sees it: custodians 1,
// 2 and 3 hold two generations two of three; custodian 1 is lost, and the
// first machine of the reserve — the machine under test — takes its place.
// Custodians 2 and 3 deal.
type rig struct {
	t        *testing.T
	policy   string
	r        statement.Redealing
	machines map[uint32]*machine
	suite    kms.Suite
	kids     []string
	deks     [][]byte
	old      []keyshare.Commitments
	shares   []map[uint32]keyshare.Share
	// sealed are the sharings the sentinel dealt, by genome key, and given
	// the shares of them, by genome key and by the machine the sentinel
	// dealt each to: old is each generation's sharing in force, which is
	// the sentinel's until a re-dealing has made another — and made says of
	// which keys one has.
	sealed  map[string]keyshare.Commitments
	given   map[string]map[string]keyshare.Share
	made    map[string]bool
	clock   *shared_time.FakeClock
	dir     string
	sealing sharekeys.Sealing
	log     []entry
	// broken makes the audit log refuse what is appended to it.
	broken bool
	// offered are the keys the two custodians that stay made for each
	// other, by member, dealer and what each is for — the opening, or a
	// generation —, made when first asked for.
	offered map[offeredAt]*escrow.PrivateKey
	// parts are the parties of the rig (parties), by place, when a test has
	// them: each offers its keys as it keeps them.
	parts map[uint32]*party
	n     byte
	// only are the generations a dealer deals, by their order; all of them
	// when it is nil.
	only []int
}

func newRig(t *testing.T) *rig {
	t.Helper()
	x := &rig{t: t, policy: strings.Repeat("ab", 32), machines: map[uint32]*machine{}, suite: kms.PolicyForThisProcess().Writes(),
		clock: shared_time.NewFakeClock(start), dir: filepath.Join(t.TempDir(), "re-dealings"), offered: map[offeredAt]*escrow.PrivateKey{},
		sealed: map[string]keyshare.Commitments{}, given: map[string]map[string]keyshare.Share{}, made: map[string]bool{}}
	x.machines[1] = newMachine(t, "reserve-1", 1)
	x.machines[2] = newMachine(t, "custodian-2", 2)
	x.machines[3] = newMachine(t, "custodian-3", 3)
	x.r = statement.Redealing{PolicySerial: serial, PolicySHA256: x.policy, Rank: 1,
		From: []statement.Seat{{Place: 1, ID: "custodian-1"}, {Place: 2, ID: "custodian-2"}, {Place: 3, ID: "custodian-3"}},
		To:   []statement.Seat{{Place: 1, ID: "reserve-1"}, {Place: 2, ID: "custodian-2"}, {Place: 3, ID: "custodian-3"}}}
	require.NoError(t, x.r.Validate())
	x.sealing = sharekeys.Sealing{Sealer: x.machines[1].chip, Provider: tee.ProviderSimulated, Measurement: x.machines[1].chip.Measurement()}
	for g := uint64(4); g <= 5; g++ {
		dek := make([]byte, 32)
		_, err := rand.Read(dek)
		require.NoError(t, err)
		payload := sha256.Sum256(dek)
		shares, cm, err := keyshare.Split(dek, 2, 3, rand.Reader)
		require.NoError(t, err)
		x.kids = append(x.kids, bundle.NewKeyID("sha256:"+hex.EncodeToString(payload[:]), g, dek))
		x.deks = append(x.deks, dek)
		x.old = append(x.old, cm)
		x.sealed[x.kids[len(x.kids)-1]] = cm
		x.given[x.kids[len(x.kids)-1]] = map[string]keyshare.Share{"custodian-1": shares[0], "custodian-2": shares[1], "custodian-3": shares[2]}
		x.shares = append(x.shares, map[uint32]keyshare.Share{1: shares[0], 2: shares[1], 3: shares[2]})
	}
	return x
}

// offeredAt names a key a member offers a dealer: for the generation of
// keyID, or, for none, for its opening.
type offeredAt struct {
	member, dealer uint32
	keyID          string
}

// key is the key one of the two custodians that stay offers the other for
// the generation of keyID (none: its opening), made when first asked for.
func (x *rig) key(member, dealer uint32, keyID string) *escrow.PrivateKey {
	x.t.Helper()
	at := offeredAt{member, dealer, keyID}
	if k, ok := x.offered[at]; ok {
		return k
	}
	k, err := escrow.GenerateKey(x.suite)
	require.NoError(x.t, err)
	x.offered[at] = k
	return k
}

func (x *rig) check(place uint32) statement.Check {
	m := x.machines[place]
	return statement.Check{PolicySerial: serial, PolicySHA256: x.policy, From: m.id, Place: place, Key: m.key.Public(),
		Verifier: tee.NewSimulatedVerifier(m.chip.PublicKey(), m.chip.Measurement()), Measurements: []string{hex.EncodeToString(m.chip.Measurement())}}
}

func (x *rig) seats(place uint32) (statement.Check, kms.Suite, bool) {
	if _, ok := x.machines[place]; !ok {
		return statement.Check{}, "", false
	}
	return x.check(place), x.suite, true
}

// sharing is the sentinel's record of a generation's sharing.
func (x *rig) sharing(keyID string) (keyshare.Commitments, bool) {
	cm, ok := x.sealed[keyID]
	return cm, ok
}

// sealedOf is what a member reads of the sentinel's records whose
// commitments f gives: each dealt to the custodians the policy names.
func sealedOf(f func(keyID string) (keyshare.Commitments, bool)) func(string) (Sealed, bool) {
	if f == nil {
		return nil
	}
	return func(keyID string) (Sealed, bool) {
		cm, ok := f(keyID)
		return Sealed{Commitments: cm}, ok
	}
}

// holding is what an opening says of a generation its dealer holds by a
// sharing that a re-dealing made: the key, and that sharing with its
// commitments.
func holding(keyID string, cm keyshare.Commitments) statement.Holding {
	return statement.Holding{KeyID: keyID, Sharing: cm.ID(), Commitments: cm}
}

// another is a sharing of which no machine of a rig holds a share, and of
// another key than any the sentinel of a rig sealed.
// noPanic, deferred first in a test, has a panic of the code under test
// fail that test by its own verdict: what the code is given at an edge —
// what it refuses, or too little to go on — it says, and does not fall
// over on. The tests after it run on.
func noPanic(t *testing.T) {
	if r := recover(); r != nil {
		t.Helper()
		t.Fatalf("a panic in the place of what the code says: %v\n%s", r, debug.Stack())
	}
}

func another(t *testing.T) keyshare.Commitments {
	t.Helper()
	_, cm, err := keyshare.Split(make([]byte, 32), 2, 3, rand.Reader)
	require.NoError(t, err)
	return cm
}

// redealt is a sharing of a generation as a re-dealing makes it: the shares
// the rig has of it, dealt anew by the custodians in places 2 and 3 and
// joined by each of the three — a sharing of the same key, whose first
// commitment is the first of the sharing it was dealt anew from.
func (x *rig) redealt(g int) (map[uint32]keyshare.Share, keyshare.Commitments) {
	x.t.Helper()
	old := x.old[g]
	var dealings []keyshare.Dealing
	subs := map[uint32][]keyshare.SubShare{}
	for _, dealer := range []uint32{2, 3} {
		dealt, dealing, err := keyshare.Deal(x.shares[g][dealer], old, 2, []uint32{1, 2, 3}, rand.Reader)
		require.NoError(x.t, err)
		dealings = append(dealings, dealing)
		for _, ss := range dealt {
			subs[ss.Index] = append(subs[ss.Index], ss)
		}
	}
	shares := map[uint32]keyshare.Share{}
	var made keyshare.Commitments
	for place := uint32(1); place <= 3; place++ {
		share, cm, err := keyshare.Join(old, dealings, subs[place])
		require.NoError(x.t, err)
		shares[place], made = share, cm
	}
	require.Equal(x.t, old[0], made[0])
	require.NotEqual(x.t, old.ID(), made.ID())
	return shares, made
}

// opens is the opening of the dealer of a dealing the rig made, by the
// offers that dealing carries, naming what it is to say its dealer holds.
func (x *rig) opens(dealing []byte, holds ...statement.Holding) []byte {
	x.t.Helper()
	d, err := statement.ReadDealing(dealing)
	require.NoError(x.t, err)
	var offers [][]byte
	for _, s := range x.r.To {
		if s.Place != d.Place {
			offers = append(offers, x.openingOffer(d.Place, s.Place))
		}
	}
	raw, err := x.machines[d.Place].maker().Open(x.r, offers, holds, start)
	require.NoError(x.t, err)
	return raw
}

// openingOffer is the offer the member in a place makes the dealer for its
// opening: by the party of the rig's in that place, as it keeps it, or by
// the machine under test in place 1; by the rig's key for that member
// otherwise.
func (x *rig) openingOffer(dealer, place uint32) []byte {
	x.t.Helper()
	q := x.asks(dealer, place, x.r, "")
	var by *Member
	switch p, ok := x.parts[place]; {
	case ok:
		m := p.member()
		by = &m
	case x.parts == nil && place == 1:
		m := x.member()
		by = &m
	}
	if by != nil {
		raw, err := by.Offer(q)
		require.NoError(x.t, err)
		return raw
	}
	raw, err := x.machines[place].maker().AnswerOffer(q, x.key(place, dealer, "").PublicKey(), start)
	require.NoError(x.t, err)
	return raw
}

// agreeing gives the machine under test the acceptances of the openings it
// holds by each dealer given, as that dealer signs one: the machine that
// comes in accepts the openings after every holder that deals has
// (internal/vault/redeal).
func (x *rig) agreeing(m Member, dealers ...uint32) {
	x.t.Helper()
	joints, err := m.joints()
	require.NoError(x.t, err)
	for _, j := range joints {
		if len(j.keyIDs) != 0 {
			continue
		}
		for _, d := range dealers {
			raw, err := x.machines[d].maker().Accept(x.r, j.refs(), nil, start)
			require.NoError(x.t, err)
			require.NoError(x.t, m.Accepted(raw))
		}
		return
	}
	x.t.Fatal("the machine holds no openings of every dealer")
}

// member is the machine under test as it is when it starts: what it keeps
// is read from its directory.
func (x *rig) member() Member {
	x.t.Helper()
	store, err := kept.Open(x.dir, x.sealing)
	require.NoError(x.t, err)
	k, err := store.Of(x.r)
	require.NoError(x.t, err)
	return Member{Redealing: x.r, Place: 1, Threshold: 2, Suite: x.suite, Maker: x.machines[1].maker(), Machines: x.seats, Sharing: sealedOf(x.sharing), Kept: k, Clock: x.clock,
		Journal: func(act func(events []audit_event.AuditEvent, emit func(audit_event.Kind, []byte) error) error) error {
			return act(x.log, func(kind audit_event.Kind, payload []byte) error {
				if x.broken {
					return errors.New("the audit log does not take the record")
				}
				x.log = append(x.log, entry{Kind: kind, Payload: payload})
				return nil
			})
		}}
}

// asks is the question of a dealer to a member for an offer in a
// re-dealing, with a number of its own, as the member takes it.
func (x *rig) asks(dealer, member uint32, in statement.Redealing, keyID string) statement.Question {
	x.t.Helper()
	d, m := x.machines[dealer], x.machines[member]
	x.n++
	q, err := statement.SignQuestion(statement.Question{PolicySerial: serial, PolicySHA256: x.policy, From: d.id, SigningKey: statement.KeyDigest(d.key.Public()), Place: dealer,
		To: m.id, About: statement.AboutOffer, Redealing: &in, KeyID: keyID, Number: bytes.Repeat([]byte{x.n}, statement.NumberSize), At: start}, d.key.Public(), d.key.Sign)
	require.NoError(x.t, err)
	raw, err := statement.EncodeQuestion(q)
	require.NoError(x.t, err)
	taken, err := statement.ParseQuestion(raw, statement.QuestionCheck{PolicySerial: serial, PolicySHA256: x.policy, To: m.id, From: d.id, Place: dealer, Key: d.key.Public()})
	require.NoError(x.t, err)
	return taken
}

// ours are the offers the machine under test made a dealer — for its
// opening and for each of the rig's generations —, as the dealer took
// them, by the key ID each is for (none: the opening), with the key each
// names.
type ours struct {
	raw map[string][]byte
	key map[string]escrow.PublicKey
}

// offerOf is the machine under test's offers to a dealer, as the dealer
// takes them: one for its opening, and one for each of the rig's
// generations — a key for each envelope.
func (x *rig) offerOf(m Member, dealer uint32) ours {
	x.t.Helper()
	o := ours{raw: map[string][]byte{}, key: map[string]escrow.PublicKey{}}
	for _, keyID := range append([]string{""}, x.kids...) {
		q := x.asks(dealer, 1, x.r, keyID)
		raw, err := m.Offer(q)
		require.NoError(x.t, err)
		_, key, err := statement.ParseOffer(raw, statement.AnswerCheck{Check: x.check(1), Question: q}, x.suite)
		require.NoError(x.t, err)
		o.raw[keyID], o.key[keyID] = raw, key
	}
	return o
}

// deals is the dealing of a dealer by the offers the machine under test
// gave it and those of the other custodian that stays, for each generation
// it deals, after spoil has had its way with what is dealt.
func (x *rig) deals(dealer uint32, mine ours, spoil func(gens []statement.GenerationDealing, where func(g int, d keyshare.Dealing) escrow.SubShareContext)) []byte {
	x.t.Helper()
	other := uint32(5) - dealer
	theirs := func(keyID string) []byte {
		q := x.asks(dealer, other, x.r, keyID)
		raw, err := x.machines[other].maker().AnswerOffer(q, x.key(other, dealer, keyID).PublicKey(), start)
		require.NoError(x.t, err)
		return raw
	}
	where := func(member uint32) func(g int, d keyshare.Dealing) escrow.SubShareContext {
		return func(g int, d keyshare.Dealing) escrow.SubShareContext {
			return escrow.SubShareContext{Redealing: x.r.ID(), KeyID: x.kids[g], Sharing: x.old[g].ID(), Dealer: dealer, Member: member, Dealing: d.ID()}
		}
	}
	var gens []statement.GenerationDealing
	for g := range x.kids {
		if x.only != nil && !slices.Contains(x.only, g) {
			continue
		}
		subs, dealing, err := keyshare.Deal(x.shares[g][dealer], x.old[g], 2, []uint32{1, 2, 3}, rand.Reader)
		require.NoError(x.t, err)
		gd := statement.GenerationDealing{KeyID: x.kids[g], Sharing: x.old[g].ID(), Fresh: dealing.Fresh, Offers: [][]byte{mine.raw[x.kids[g]], theirs(x.kids[g])}}
		for _, ss := range subs {
			key := mine.key[x.kids[g]]
			switch ss.Index {
			case dealer:
				continue
			case other:
				key = x.key(other, dealer, x.kids[g]).PublicKey()
			}
			env, err := escrow.SealSubShare(ss, key, where(ss.Index)(g, dealing))
			require.NoError(x.t, err)
			gd.SubShares = append(gd.SubShares, env)
		}
		gens = append(gens, gd)
	}
	if spoil != nil {
		spoil(gens, where(1))
	}
	raw, err := x.machines[dealer].maker().Deal(x.r, gens, start)
	require.NoError(x.t, err)
	return raw
}

// resigned is a statement changed and signed again under a key.
func resigned(t *testing.T, raw []byte, key *crypto.SigningKey, change func(m map[string]any)) []byte {
	t.Helper()
	var m map[string]any
	require.NoError(t, json.Unmarshal(raw, &m))
	change(m)
	delete(m, "signature")
	msg, err := crypto.CanonicalJSON(m)
	require.NoError(t, err)
	sig, err := key.Sign(msg)
	require.NoError(t, err)
	m["signature"] = sig
	out, err := json.Marshal(m)
	require.NoError(t, err)
	return out
}

func (x *rig) kept(m Member, kind kept.Kind) []kept.Statement {
	x.t.Helper()
	said, err := m.Kept.Said(kind)
	require.NoError(x.t, err)
	return said
}

func (x *rig) faults() []FaultPayload {
	x.t.Helper()
	var out []FaultPayload
	for _, e := range x.log {
		var p FaultPayload
		if e.Kind == audit_event.KindCustodyFault && json.Unmarshal(e.Payload, &p) == nil && p.Dealing != "" {
			out = append(out, p)
		}
	}
	return out
}

// A member is asked for a key by each dealer, and takes what each deals it:
// the envelope of each generation opens with the key it offered that
// dealer for that generation, and every sub-share checks. A key is for
// one dealer and one generation (finding A1-5), the same until what was
// dealt by it is joined, a restart or not; and nothing of a dealing that is
// right is on the log.
func TestMember_TakesWhatItIsDealt(t *testing.T) {
	x := newRig(t)
	m := x.member()
	offers, dealings := map[uint32]ours{}, map[uint32][]byte{}
	for _, dealer := range []uint32{2, 3} {
		offer := x.offerOf(m, dealer)
		again := x.offerOf(m, dealer)
		for keyID, key := range offer.key {
			require.True(t, again.key[keyID].Equal(key), "one key for a dealer and a generation, whichever of its questions is answered")
			require.NotEqual(t, offer.raw[keyID], again.raw[keyID])
			for other, otherKey := range offer.key {
				require.True(t, other == keyID || !otherKey.Equal(key), "a key is for one generation")
			}
		}
		offers[dealer] = offer
		dealing := x.deals(dealer, offer, nil)
		dealings[dealer] = dealing
		// The machine is started again between the offer and the dealing.
		m = x.member()
		out, err := m.Dealt(dealing)
		require.NoError(t, err)
		require.True(t, out.Taken())
		require.Equal(t, Outcome{Dealer: dealer, Digest: statement.Digest(dealing)}, out)
		out, err = m.Dealt(dealing)
		require.NoError(t, err, "the same dealing, as it comes again")
		require.True(t, out.Taken())
	}
	for _, keyID := range x.kids {
		require.False(t, offers[2].key[keyID].Equal(offers[3].key[keyID]), "a key is for one dealer")
	}
	// What custodian 3 dealt is joined, and the keys that opened it are
	// destroyed: the dealing, as it comes again, is the one that was taken —
	// what it came to lies with it, and is not asked of it again.
	for _, keyID := range x.kids {
		require.NoError(t, m.Kept.Spend(3, escrow.KeyTag(offers[3].key[keyID]), kept.WhyJoined, x.clock.Now()))
	}
	m = x.member()
	again3, err := m.Dealt(dealings[3])
	require.NoError(t, err)
	require.Equal(t, Outcome{Dealer: 3, Digest: statement.Digest(dealings[3])}, again3)
	said := x.kept(m, kept.Dealing)
	require.Len(t, said, 2)
	require.Equal(t, []uint32{2, 3}, []uint32{said[0].Place, said[1].Place})
	require.Empty(t, x.kept(m, kept.Refused))
	require.Empty(t, x.log)
	require.Empty(t, x.kept(m, kept.Accusation))
	for _, keyID := range x.kids {
		_, err = m.Kept.Offered(2, keyID, escrow.KeyTag(offers[2].key[keyID]))
		require.NoError(t, err, "the key is held until what was dealt by it is joined")
	}
	none, err := m.Resume()
	require.NoError(t, err)
	require.Empty(t, none)

	// An offer is made only to a question for one in this re-dealing.
	next := x.r
	next.Rank, next.To = 2, []statement.Seat{{Place: 1, ID: "reserve-2"}, {Place: 2, ID: "custodian-2"}, {Place: 3, ID: "custodian-3"}}
	here := x.asks(2, 1, x.r, "")
	here.About, here.Redealing = statement.AboutHere, nil
	odd := x.asks(2, 1, x.r, "")
	odd.About = statement.AboutHere
	for name, q := range map[string]statement.Question{"for another re-dealing": x.asks(2, 3, next, ""), "whether it is there": here, "whether it is there, and of this re-dealing": odd} {
		_, err := m.Offer(q)
		require.ErrorContains(t, err, "the question asks for no offer in this re-dealing", name)
	}
	// And only with a key it has made and kept, of the family of its escrow
	// key in the policy.
	keyless := x.member()
	keyless.Suite = "no-such-suite"
	_, err = keyless.Offer(x.asks(2, 1, x.r, ""))
	require.ErrorContains(t, err, "the key offered dealer 2 for its opening is under KEM suite")
	lost := *x
	lost.dir = filepath.Join(t.TempDir(), "nothing-kept")
	keyless = lost.member()
	keyless.Suite = "no-such-suite"
	_, err = keyless.Offer(x.asks(3, 1, x.r, x.kids[0]))
	require.ErrorContains(t, err, "make a key to offer")
}

// A sub-share that does not open, or does not check: the member accuses
// its dealer and gives up the key it offered it for that generation —
// that key alone (finding A1-5). The dealing and the accusation are kept,
// the fault is on the log, the key is destroyed — and whoever reads the
// two finds the dealer wrong. The dealer's other generation, dealt by the
// key offered for it, is taken.
func TestMember_AccusesTheDealerOfWhatDoesNotCheck(t *testing.T) {
	for name, c := range map[string]struct {
		spoil  func(x *rig, to escrow.PublicKey) func([]statement.GenerationDealing, func(int, keyshare.Dealing) escrow.SubShareContext)
		reason string
	}{
		"the envelope of another member in the place of this machine's": {func(*rig, escrow.PublicKey) func([]statement.GenerationDealing, func(int, keyshare.Dealing) escrow.SubShareContext) {
			return func(gens []statement.GenerationDealing, _ func(int, keyshare.Dealing) escrow.SubShareContext) {
				gens[0].SubShares[0].Ciphertext = bytes.Clone(gens[0].SubShares[1].Ciphertext)
			}
		}, "open the sub-share of dealer 2 for member 1"},
		"a sub-share of another dealing of the dealer's share": {func(x *rig, to escrow.PublicKey) func([]statement.GenerationDealing, func(int, keyshare.Dealing) escrow.SubShareContext) {
			return func(gens []statement.GenerationDealing, where func(int, keyshare.Dealing) escrow.SubShareContext) {
				subs, _, err := keyshare.Deal(x.shares[1][2], x.old[1], 2, []uint32{1, 2, 3}, rand.Reader)
				require.NoError(x.t, err)
				env, err := escrow.SealSubShare(subs[0], to, where(1, keyshare.Dealing{Dealer: 2, Fresh: gens[0].Fresh}))
				require.NoError(x.t, err)
				gens[0].SubShares[0] = env
			}
		}, "the sub-share of "},
	} {
		t.Run(name, func(t *testing.T) {
			x := newRig(t)
			m := x.member()
			offer := x.offerOf(m, 2)
			kid := x.kids[1]
			tag := escrow.KeyTag(offer.key[kid])
			// The dealer deals the later of its two generations first.
			x.only = []int{1}
			dealing := x.deals(2, offer, c.spoil(x, offer.key[kid]))
			x.clock.Step(time.Minute)
			out, err := m.Dealt(dealing)
			require.NoError(t, err)
			require.False(t, out.Taken())
			require.NotNil(t, out.Accusation)
			require.NoError(t, out.Fault)

			// Kept, both — the dealing apart from those it took —; the key
			// destroyed; one record of it.
			require.Empty(t, x.kept(m, kept.Dealing))
			require.Len(t, x.kept(m, kept.Refused), 1)
			accusations := x.kept(m, kept.Accusation)
			require.Len(t, accusations, 1)
			require.Equal(t, out.Accusation, accusations[0].Raw)
			require.EqualValues(t, 1, accusations[0].Place)
			_, err = m.Kept.Offered(2, kid, tag)
			require.ErrorIs(t, err, kept.ErrSpent)
			spent, err := m.Kept.Spent(2)
			require.NoError(t, err)
			require.Len(t, spent, 1)
			require.Equal(t, kept.WhyGivenUp, spent[0].Why)
			require.Equal(t, kid, spent[0].KeyID)
			faults := x.faults()
			require.Len(t, faults, 1)
			require.Contains(t, faults[0].Reason, c.reason)
			faults[0].Reason = ""
			require.Equal(t, FaultPayload{PolicySerial: serial, PolicySHA256: x.policy, Index: 1, Redealing: x.r.ID(), Wrong: 2, WrongMachine: "custodian-2", AsDealer: true,
				Dealing: statement.Digest(dealing), Accusation: statement.Digest(out.Accusation), FoundAt: start.Add(time.Minute)}, faults[0])

			// Whoever reads the dealing and the accusation finds the dealer
			// wrong: this machine's word is not what it rests on.
			v, err := statement.Dispute{Redealing: x.r, Threshold: 2, Machine: x.seats, Sharing: func(keyID, sharing string) (keyshare.Commitments, bool) {
				cm, ok := x.sharing(keyID)
				return cm, ok && cm.ID() == sharing
			}}.Judge(dealing, out.Accusation)
			require.NoError(t, err)
			require.Equal(t, statement.Verdict{Place: 2, ID: "custodian-2", Dealer: true, Reason: v.Reason}, v)

			// The key it gave up is offered no more, and no other for its
			// envelope: an envelope has one key. The keys of the dealer's
			// opening and of its other generation, which the accusation did
			// not give up, are the ones it offered, and what the dealer deals
			// by them — rightly — is taken.
			m = x.member()
			_, err = m.Offer(x.asks(2, 1, x.r, kid))
			require.ErrorIs(t, err, kept.ErrSpent, "the key given up is offered no more, and none other for its envelope")
			for _, keyID := range []string{"", x.kids[0]} {
				q := x.asks(2, 1, x.r, keyID)
				raw, err := m.Offer(q)
				require.NoError(t, err)
				_, key, err := statement.ParseOffer(raw, statement.AnswerCheck{Check: x.check(1), Question: q}, x.suite)
				require.NoError(t, err)
				require.True(t, key.Equal(offer.key[keyID]), "the key of another envelope stays what it was: %q", keyID)
			}
			x.only = []int{0}
			took, err := m.Dealt(x.deals(2, offer, nil))
			require.NoError(t, err)
			require.True(t, took.Taken(), "the dealer's other generation, dealt by the key offered for it")
			// The dealing it accused comes again: it comes to the same
			// accusation, and to nothing more.
			same, err := m.Dealt(dealing)
			require.NoError(t, err)
			require.Equal(t, out, same)
			require.Len(t, x.kept(m, kept.Accusation), 1)
			// And the generation it was accused of, dealt again by the offers
			// it was dealt by: a custodian deals a generation once, and the
			// second dealing of it shows the dealer wrong with the first,
			// right as it may be in itself.
			x.only = []int{1}
			dup := x.deals(2, offer, nil)
			twice, err := m.Dealt(dup)
			require.NoError(t, err)
			require.ErrorIs(t, twice.Fault, statement.ErrDealerFault)
			require.Equal(t, statement.Digest(dealing), twice.With)
			require.Len(t, x.faults(), 2)
			// That dealing comes again: it comes to its fault, and to no
			// accusation — not the one this machine made of the other
			// dealing, and not one another member made of this.
			theirs, err := json.Marshal(statement.Accusation{Dealer: 2, Dealing: statement.Digest(dup)})
			require.NoError(t, err)
			_, err = m.Kept.Put(kept.Accusation, 3, theirs)
			require.NoError(t, err)
			came, err := m.Dealt(dup)
			require.NoError(t, err)
			require.Nil(t, came.Accusation)
			require.Equal(t, twice.Fault.Error(), came.Fault.Error())
			require.Equal(t, twice.With, came.With)
			require.Len(t, x.faults(), 2)
			again, err := m.Resume()
			require.NoError(t, err)
			require.Equal(t, [][]byte{out.Accusation}, again, "the accusation is sent again after a restart")
			require.Len(t, x.log, 2, "and what was finished is not done twice")
		})
	}
}

// A restart between the accusation and the destruction of the key: the
// accusation is kept, and what follows it is finished when the machine
// starts again — the fault as it was found, when it was found (finding
// A2-5).
func TestMember_FinishesAnAccusationARestartInterrupted(t *testing.T) {
	x := newRig(t)
	m := x.member()
	offer := x.offerOf(m, 2)
	dealing := x.deals(2, offer, func(gens []statement.GenerationDealing, _ func(int, keyshare.Dealing) escrow.SubShareContext) {
		gens[1].SubShares[0].Ciphertext = bytes.Clone(gens[1].SubShares[1].Ciphertext)
	})
	// The log does not take the record: the act stops there, with the
	// accusation kept and the key still held — what a restart leaves.
	x.broken = true
	_, err := m.Dealt(dealing)
	require.ErrorContains(t, err, "the audit log does not take the record")
	accusations := x.kept(m, kept.Accusation)
	require.Len(t, accusations, 1)
	_, err = m.Kept.Offered(2, x.kids[1], escrow.KeyTag(offer.key[x.kids[1]]))
	require.NoError(t, err)
	require.Empty(t, x.log)
	_, err = m.Resume()
	require.ErrorContains(t, err, "the audit log does not take the record")

	x.broken = false
	x.clock.Step(time.Hour)
	m = x.member()
	sent, err := m.Resume()
	require.NoError(t, err)
	require.Equal(t, [][]byte{accusations[0].Raw}, sent)
	_, err = m.Kept.Offered(2, x.kids[1], escrow.KeyTag(offer.key[x.kids[1]]))
	require.ErrorIs(t, err, kept.ErrSpent)
	faults := x.faults()
	require.Len(t, faults, 1)
	require.Contains(t, faults[0].Reason, "the sub-share of "+x.kids[1]+":")
	faults[0].Reason = ""
	require.Equal(t, FaultPayload{PolicySerial: serial, PolicySHA256: x.policy, Index: 1, Redealing: x.r.ID(), Wrong: 2, WrongMachine: "custodian-2", AsDealer: true,
		Dealing: statement.Digest(dealing), Accusation: statement.Digest(accusations[0].Raw), FoundAt: start}, faults[0])
	_, err = m.Resume()
	require.NoError(t, err)
	require.Len(t, x.log, 1)
	v, err := statement.Dispute{Redealing: x.r, Threshold: 2, Machine: x.seats, Sharing: func(keyID, _ string) (keyshare.Commitments, bool) { return x.sharing(keyID) }}.Judge(dealing, accusations[0].Raw)
	require.NoError(t, err)
	require.True(t, v.Dealer)
}

// A fault the log did not take is put there at the machine's next turn.
// What the machine found of a dealing is kept before anything else of it,
// and the dealing, kept as refused, is not fetched again: before, nothing
// put the fault on the log ever after (finding A2-5). It is put there as
// it was found, when it was found, and once — whether the next turn comes
// first or the dealing comes again first.
func TestMember_PutsOnTheLogAFaultTheLogDidNotTake(t *testing.T) {
	for name, next := range map[string]func(t *testing.T, m Member, dealing []byte){
		"the next turn first": func(t *testing.T, m Member, _ []byte) {
			_, err := m.Resume()
			require.NoError(t, err)
		},
		"the dealing first": func(t *testing.T, m Member, dealing []byte) {
			out, err := m.Dealt(dealing)
			require.NoError(t, err)
			require.False(t, out.Taken())
			require.Nil(t, out.Accusation)
			require.ErrorContains(t, out.Fault, "a sharing of threshold 3 takes 2")
		},
	} {
		t.Run(name, func(t *testing.T) {
			x := newRig(t)
			m := x.member()
			offer := x.offerOf(m, 2)
			good := x.deals(2, offer, nil)
			m.Threshold = 3
			x.broken = true
			_, err := m.Dealt(good)
			require.ErrorContains(t, err, "the audit log does not take the record")
			require.Empty(t, x.log)
			require.Len(t, x.kept(m, kept.Refused), 1)
			// Kept as refused, the dealing is not fetched again.
			missing, err := m.Missing(2, Contents{Schema: ContentsSchema, Redealing: x.r, Items: []Item{{Kind: kept.Dealing, Digest: statement.Digest(good), Bytes: len(good)}}})
			require.NoError(t, err)
			require.Empty(t, missing)

			// An hour later, started again, with a log that takes the record.
			x.broken = false
			x.clock.Step(time.Hour)
			m = x.member()
			m.Threshold = 3
			next(t, m, good)
			faults := x.faults()
			require.Len(t, faults, 1)
			require.Contains(t, faults[0].Reason, "a sharing of threshold 3 takes 2")
			faults[0].Reason = ""
			require.Equal(t, FaultPayload{PolicySerial: serial, PolicySHA256: x.policy, Index: 1, Redealing: x.r.ID(), Wrong: 2, WrongMachine: "custodian-2", AsDealer: true,
				Dealing: statement.Digest(good), FoundAt: start}, faults[0], "as it was found, when it was found")
			pending, err := m.Kept.Faults()
			require.NoError(t, err)
			require.Empty(t, pending)
			// Once, whatever comes after.
			_, err = m.Resume()
			require.NoError(t, err)
			out, err := m.Dealt(good)
			require.NoError(t, err)
			require.ErrorContains(t, out.Fault, "a sharing of threshold 3 takes 2")
			require.Len(t, x.log, 1)
			for _, keyID := range x.kids {
				_, err = m.Kept.Offered(2, keyID, escrow.KeyTag(offer.key[keyID]))
				require.NoError(t, err, "no key is given up for it")
			}
		})
	}
}

// A stop that falls after the dealing is kept as refused and before the
// accusation is: the machine keeps the accusation it made, puts the fault
// on the log as it was found, destroys the key the accusation gives up and
// sends the accusation — at its next turn, or when the dealing comes again
// first, which comes to that accusation. Before, the accusation was never
// kept nor sent, the key never given up, and the fault never on the log
// (finding A2-5).
func TestMember_FinishesAnAccusationStoppedBeforeItWasKept(t *testing.T) {
	// What accuse leaves when the stop falls there: what it found, with the
	// accusation it made, and then the dealing.
	stopped := func(t *testing.T, x *rig, m Member, dealing []byte, given *escrow.PrivateKey) ([]byte, []byte) {
		digest := statement.Digest(dealing)
		accusation, err := m.Maker.Accuse(x.r, 2, digest, x.kids[1], given, start)
		require.NoError(t, err)
		record, err := json.Marshal(FaultPayload{PolicySerial: serial, PolicySHA256: x.policy, Index: 1, Redealing: x.r.ID(), Wrong: 2, WrongMachine: "custodian-2", AsDealer: true,
			Dealing: digest, Accusation: statement.Digest(accusation), Reason: "the sub-share of " + x.kids[1] + ": it does not open", FoundAt: start})
		require.NoError(t, err)
		require.NoError(t, m.Kept.PutFault(kept.Fault{Dealer: 2, Dealing: digest, Record: record, Accusation: accusation}))
		_, err = m.Kept.Put(kept.Refused, 2, dealing)
		require.NoError(t, err)
		require.Empty(t, x.kept(m, kept.Accusation))
		return accusation, record
	}
	spoilt := func(gens []statement.GenerationDealing, _ func(int, keyshare.Dealing) escrow.SubShareContext) {
		gens[1].SubShares[0].Ciphertext = bytes.Clone(gens[1].SubShares[1].Ciphertext)
	}
	for name, first := range map[string]func(t *testing.T, m Member, dealing, accusation []byte){
		"the next turn first": func(t *testing.T, m Member, _, accusation []byte) {
			sent, err := m.Resume()
			require.NoError(t, err)
			require.Equal(t, [][]byte{accusation}, sent, "the accusation is sent")
		},
		"the dealing first": func(t *testing.T, m Member, dealing, accusation []byte) {
			out, err := m.Dealt(dealing)
			require.NoError(t, err)
			require.Equal(t, accusation, out.Accusation, "the dealing comes to the accusation that was made")
			require.NoError(t, out.Fault)
		},
	} {
		t.Run(name, func(t *testing.T) {
			x := newRig(t)
			m := x.member()
			offer := x.offerOf(m, 2)
			dealing := x.deals(2, offer, spoilt)
			held, err := m.Kept.Offered(2, x.kids[1], escrow.KeyTag(offer.key[x.kids[1]]))
			require.NoError(t, err)
			accusation, record := stopped(t, x, m, dealing, held)
			held.Clear()

			x.clock.Step(time.Hour)
			m = x.member()
			first(t, m, dealing, accusation)
			accusations := x.kept(m, kept.Accusation)
			require.Len(t, accusations, 1, "the accusation it made is kept")
			require.Equal(t, accusation, accusations[0].Raw)
			require.Len(t, x.log, 1)
			require.Equal(t, audit_event.KindCustodyFault, x.log[0].Kind)
			require.Equal(t, record, x.log[0].Payload, "the fault as it was found")
			_, err = m.Kept.Offered(2, x.kids[1], escrow.KeyTag(offer.key[x.kids[1]]))
			require.ErrorIs(t, err, kept.ErrSpent, "the key it gave up is destroyed")
			pending, err := m.Kept.Faults()
			require.NoError(t, err)
			require.Empty(t, pending)
			// Once, whatever comes after.
			sent, err := m.Resume()
			require.NoError(t, err)
			require.Equal(t, [][]byte{accusation}, sent)
			out, err := m.Dealt(dealing)
			require.NoError(t, err)
			require.Equal(t, accusation, out.Accusation)
			require.Len(t, x.log, 1)
		})
	}

	// An accusation that gives up a key this machine holds no more and has
	// no record of — destroyed so long ago that the record is no longer
	// kept: what follows it is finished all the same.
	t.Run("a key destroyed long ago", func(t *testing.T) {
		x := newRig(t)
		m := x.member()
		offer := x.offerOf(m, 2)
		dealing := x.deals(2, offer, spoilt)
		y := *x
		y.dir = filepath.Join(t.TempDir(), "long-ago")
		ym := y.member()
		gone, err := escrow.GenerateKey(x.suite)
		require.NoError(t, err)
		accusation, record := stopped(t, &y, ym, dealing, gone)
		sent, err := y.member().Resume()
		require.NoError(t, err)
		require.Equal(t, [][]byte{accusation}, sent)
		require.Len(t, y.log, 1)
		require.Equal(t, record, y.log[0].Payload)
		pending, err := ym.Kept.Faults()
		require.NoError(t, err)
		require.Empty(t, pending)
	})
}

// What a machine found of a dealing is on its log as the record of that
// finding — of that dealing, by that accusation or by none —, and a
// verdict on another member's accusation of the same dealing is another
// record. A machine that kept its accusation with the dealing, stopped,
// and judged another member's accusation of that dealing before its next
// turn, the verdict naming that member wrong, puts its own record beside
// the verdict: its log names the dealer its finding shows wrong (finding
// A2-5).
func TestMember_PutsItsOwnFindingBesideAVerdictOnTheSameDealing(t *testing.T) {
	x := newRig(t)
	m := x.member()
	offer := x.offerOf(m, 2)
	dealing := x.deals(2, offer, func(gens []statement.GenerationDealing, _ func(int, keyshare.Dealing) escrow.SubShareContext) {
		gens[1].SubShares[0].Ciphertext = bytes.Clone(gens[1].SubShares[1].Ciphertext)
	})
	digest := statement.Digest(dealing)
	held, err := m.Kept.Offered(2, x.kids[1], escrow.KeyTag(offer.key[x.kids[1]]))
	require.NoError(t, err)
	accusation, err := m.Maker.Accuse(x.r, 2, digest, x.kids[1], held, start)
	held.Clear()
	require.NoError(t, err)
	record, err := json.Marshal(FaultPayload{PolicySerial: serial, PolicySHA256: x.policy, Index: 1, Redealing: x.r.ID(), Wrong: 2, WrongMachine: "custodian-2", AsDealer: true,
		Dealing: digest, Accusation: statement.Digest(accusation), Reason: "the sub-share of " + x.kids[1] + ": it does not open", FoundAt: start})
	require.NoError(t, err)
	require.NoError(t, m.Kept.PutFault(kept.Fault{Dealer: 2, Dealing: digest, Record: record, Accusation: accusation}))
	_, err = m.Kept.Put(kept.Refused, 2, dealing)
	require.NoError(t, err)
	// The verdict on another member's accusation of the dealing, as Judge
	// puts it on the log: that member is wrong.
	verdict, err := json.Marshal(FaultPayload{PolicySerial: serial, PolicySHA256: x.policy, Index: 1, Redealing: x.r.ID(), Wrong: 3, WrongMachine: "custodian-3",
		Dealing: digest, Accusation: statement.Digest([]byte("the accusation of custodian-3")), Reason: "the sub-share of custodian-3 checks", FoundAt: start})
	require.NoError(t, err)
	x.log = append(x.log, entry{Kind: audit_event.KindCustodyFault, Payload: verdict})

	x.clock.Step(time.Minute)
	m = x.member()
	sent, err := m.Resume()
	require.NoError(t, err)
	require.Equal(t, [][]byte{accusation}, sent)
	require.Len(t, x.log, 2, "its own record beside the verdict")
	require.Equal(t, verdict, x.log[0].Payload)
	require.Equal(t, record, x.log[1].Payload)
	// Once.
	_, err = m.Resume()
	require.NoError(t, err)
	out, err := m.Dealt(dealing)
	require.NoError(t, err)
	require.Equal(t, accusation, out.Accusation)
	require.Len(t, x.log, 2)
}

// A stop that falls after what was found is kept and before the dealing
// is: nothing else of it was kept, and nothing of it left the machine. The
// next turn takes it off and puts nothing on the log, and the dealing,
// when it comes again, is checked anew — as it is when it comes before
// that turn: what follows is what is found then (finding A2-5).
func TestMember_TakesOffAFaultWhoseDealingIsNotKept(t *testing.T) {
	for name, first := range map[string]bool{"the next turn first": true, "the dealing first": false} {
		t.Run(name, func(t *testing.T) {
			x := newRig(t)
			m := x.member()
			offer := x.offerOf(m, 2)
			good := x.deals(2, offer, nil)
			digest := statement.Digest(good)
			stale, err := json.Marshal(FaultPayload{PolicySerial: serial, PolicySHA256: x.policy, Index: 1, Redealing: x.r.ID(), Wrong: 2, WrongMachine: "custodian-2", AsDealer: true,
				Dealing: digest, Reason: "what was found before the stop", FoundAt: start})
			require.NoError(t, err)
			require.NoError(t, m.Kept.PutFault(kept.Fault{Dealer: 2, Dealing: digest, Record: stale}))
			x.clock.Step(time.Hour)
			m = x.member()
			m.Threshold = 3
			if first {
				_, err := m.Resume()
				require.NoError(t, err)
				require.Empty(t, x.log)
				pending, err := m.Kept.Faults()
				require.NoError(t, err)
				require.Empty(t, pending)
			}
			out, err := m.Dealt(good)
			require.NoError(t, err)
			require.ErrorContains(t, out.Fault, "a sharing of threshold 3 takes 2")
			faults := x.faults()
			require.Len(t, faults, 1)
			require.Equal(t, out.Fault.Error(), faults[0].Reason)
			require.Equal(t, start.Add(time.Hour), faults[0].FoundAt)
			pending, err := m.Kept.Faults()
			require.NoError(t, err)
			require.Empty(t, pending)
		})
	}
}

// Nothing that shows a fault is kept without what was found of it: a
// machine that cannot keep that keeps nothing of the dealing, accuses
// nobody, and puts nothing on the log; the dealing is checked anew when it
// comes again (finding A2-5).
func TestMember_KeepsNothingOfADealingBeforeWhatWasFound(t *testing.T) {
	for name, c := range map[string]struct {
		spoil     func(gens []statement.GenerationDealing, _ func(int, keyshare.Dealing) escrow.SubShareContext)
		threshold int
	}{
		"a dealing that shows its dealer wrong by itself": {nil, 3},
		"a dealing whose sub-share does not open": {func(gens []statement.GenerationDealing, _ func(int, keyshare.Dealing) escrow.SubShareContext) {
			gens[1].SubShares[0].Ciphertext = bytes.Clone(gens[1].SubShares[1].Ciphertext)
		}, 2},
	} {
		t.Run(name, func(t *testing.T) {
			x := newRig(t)
			m := x.member()
			offer := x.offerOf(m, 2)
			dealing := x.deals(2, offer, c.spoil)
			// As many faults kept of the dealer as it may have dealings kept
			// as refused, of dealings that are not kept.
			for n := range kept.Refused.Most(len(x.r.To)) {
				digest := statement.Digest(fmt.Appendf(nil, "a dealing %d", n))
				record, err := json.Marshal(FaultPayload{Dealing: digest, Reason: "found before"})
				require.NoError(t, err)
				require.NoError(t, m.Kept.PutFault(kept.Fault{Dealer: 2, Dealing: digest, Record: record}))
			}
			m.Threshold = c.threshold
			_, err := m.Dealt(dealing)
			require.ErrorIs(t, err, kept.ErrMost)
			require.Empty(t, x.kept(m, kept.Refused))
			require.Empty(t, x.kept(m, kept.Accusation))
			require.Empty(t, x.log)
			_, err = m.Kept.Offered(2, x.kids[1], escrow.KeyTag(offer.key[x.kids[1]]))
			require.NoError(t, err, "no key is given up")
		})
	}
}

// A dealing that shows its dealer wrong by itself: it is kept as what shows
// it, the fault is on the log, and no key is given up for it.
func TestMember_RecordsADealingThatShowsItsDealerWrong(t *testing.T) {
	x := newRig(t)
	m := x.member()
	offer := x.offerOf(m, 2)
	good := x.deals(2, offer, nil)
	// The dealer carries in its opening, for the other custodian, an offer
	// that custodian did not sign.
	forged := func() []byte {
		changed := resigned(t, x.openingOffer(2, 3), x.machines[2].key, func(map[string]any) {})
		empty, err := x.machines[2].maker().Open(x.r, [][]byte{offer.raw[""], changed}, nil, start)
		require.NoError(t, err)
		return empty
	}()
	// What else a custodian's log holds: a share it took, and a fault of
	// another kind — a share of its own that did not check.
	before := []entry{{Kind: audit_event.KindKeyShareHeld, Payload: []byte(`{"generation":4}`)}, {Kind: audit_event.KindCustodyFault, Payload: []byte(`{"policy_serial":7,"index":1,"generation":4,"reason":"a share"}`)},
		{Kind: audit_event.KindCustodyFault, Payload: []byte("no payload")}}
	for name, c := range map[string]struct {
		dealing []byte
		member  func(m *Member)
		says    string
		itself  bool
	}{
		"an offer its member did not sign":                   {forged, nil, "the offer of custodian-3 that the dealing carries", true},
		"commitments of another threshold than the policy's": {good, func(m *Member) { m.Threshold = 3 }, "a sharing of threshold 3 takes 2", true},
	} {
		// And a record of another kind that names the same dealing: that the
		// dealing was taken is not that it shows a fault.
		named, err := json.Marshal(map[string]string{"dealing": statement.Digest(c.dealing)})
		require.NoError(t, err)
		x.log = append(append([]entry(nil), before...), entry{Kind: audit_event.KindKeySharesRedealt, Payload: named})
		m := x.member()
		if c.member != nil {
			c.member(&m)
		}
		out, err := m.Dealt(c.dealing)
		require.NoError(t, err, name)
		require.False(t, out.Taken(), name)
		require.Nil(t, out.Accusation, name)
		require.ErrorContains(t, out.Fault, c.says, name)
		require.Equal(t, c.itself, errors.Is(out.Fault, statement.ErrDealerFault), name)
		faults := x.faults()
		require.Len(t, faults, 1, name)
		require.Equal(t, out.Fault.Error(), faults[0].Reason, name)
		faults[0].Reason = ""
		require.Equal(t, FaultPayload{PolicySerial: serial, PolicySHA256: x.policy, Index: 1, Redealing: x.r.ID(), Wrong: 2, WrongMachine: "custodian-2", AsDealer: true,
			Dealing: statement.Digest(c.dealing), FoundAt: start}, faults[0], name)
		found := false
		for _, s := range x.kept(m, kept.Refused) {
			found = found || s.Digest == statement.Digest(c.dealing)
		}
		require.Empty(t, x.kept(m, kept.Dealing), name)
		require.True(t, found, name)
		require.Empty(t, x.kept(m, kept.Accusation), name)
		_, err = m.Kept.Offered(2, x.kids[1], escrow.KeyTag(offer.key[x.kids[1]]))
		require.NoError(t, err, name)
		// A record of another kind that names the dealing comes after the
		// fault too: what the dealing came to is the fault, whichever record
		// names it last.
		x.log = append(x.log, entry{Kind: audit_event.KindKeySharesRedealt, Payload: named})
		// It comes again, and again after a restart: the fault is on the log
		// once.
		for _, again := range []Member{m, x.member()} {
			if c.member != nil {
				c.member(&again)
			}
			same, err := again.Dealt(c.dealing)
			require.NoError(t, err, name)
			require.Equal(t, out.Fault.Error(), same.Fault.Error(), name)
			require.Len(t, x.log, len(before)+3, name)
		}
	}
	// Two dealings that each show the dealer wrong are two faults on the
	// log.
	x.log = nil
	two := x.member()
	two.Threshold = 3
	for _, dealing := range [][]byte{forged, good} {
		_, err := two.Dealt(dealing)
		require.NoError(t, err)
	}
	require.Len(t, x.faults(), 2)
	// A dealing kept as what shows its dealer wrong was not taken, and is
	// not taken later: it comes to the fault that is on the log, whatever
	// the member that reads it again would hold it to.
	same, err := x.member().Dealt(good)
	require.NoError(t, err)
	require.ErrorContains(t, same.Fault, "a sharing of threshold 3 takes 2")
	require.Len(t, x.faults(), 2)
	// What the machine kept is lost, and its log is not: the dealing comes
	// again, shows the fault again, and the fault is on the log as it was —
	// once.
	bare := *x
	bare.dir = filepath.Join(t.TempDir(), "kept-anew")
	anew := bare.member()
	anew.Threshold = 3
	found, err := anew.Dealt(good)
	require.NoError(t, err)
	require.ErrorIs(t, found.Fault, statement.ErrDealerFault)
	require.Len(t, bare.faults(), 2)
	require.Len(t, bare.kept(anew, kept.Refused), 1)
	// The log does not take the record: the act says so, and is done again.
	y := *x
	y.dir = filepath.Join(t.TempDir(), "another")
	x = &y
	m = x.member()
	offer = x.offerOf(m, 2)
	good = x.deals(2, offer, nil)
	x.log, x.broken = nil, true
	bad := x.member()
	bad.Threshold = 3
	_, err = bad.Dealt(good)
	require.ErrorContains(t, err, "the audit log does not take the record")
	x.broken = false
	out, err := bad.Dealt(good)
	require.NoError(t, err)
	require.Error(t, out.Fault)
	require.Len(t, x.log, 1)
}

// A custodian deals its share of a generation once in a re-dealing. A
// dealer with many generations deals them in several dealings, and a
// member takes each; a second dealing of a generation it has dealt shows
// the dealer wrong together with the first, and is kept beside it.
func TestMember_RecordsAGenerationDealtTwice(t *testing.T) {
	x := newRig(t)
	m := x.member()
	offer := x.offerOf(m, 2)
	var first, second []byte
	for g, raw := range []*[]byte{&first, &second} {
		x.only = []int{g}
		*raw = x.deals(2, offer, nil)
		out, err := m.Dealt(*raw)
		require.NoError(t, err)
		require.True(t, out.Taken(), "a dealing of another generation, by the same offer")
	}
	require.Len(t, x.kept(m, kept.Dealing), 2)
	require.Empty(t, x.log)
	// What lies among the dealings it keeps and cannot be read as one is no
	// dealing to hold another to.
	_, err := m.Kept.Put(kept.Dealing, 2, []byte("what is no dealing"))
	require.NoError(t, err)

	x.only = []int{1}
	anew := x.deals(2, offer, nil)
	x.clock.Step(time.Minute)
	out, err := m.Dealt(anew)
	require.NoError(t, err)
	require.False(t, out.Taken())
	require.Nil(t, out.Accusation)
	require.ErrorIs(t, out.Fault, statement.ErrDealerFault)
	require.ErrorContains(t, out.Fault, "custodian-2 deals its share of "+x.kids[1]+" in two dealings of one re-dealing")
	require.Equal(t, statement.Digest(second), out.With)
	faults := x.faults()
	require.Len(t, faults, 1)
	require.Equal(t, FaultPayload{PolicySerial: serial, PolicySHA256: x.policy, Index: 1, Redealing: x.r.ID(), Wrong: 2, WrongMachine: "custodian-2", AsDealer: true,
		Dealing: statement.Digest(anew), With: statement.Digest(second), Reason: out.Fault.Error(), FoundAt: start.Add(time.Minute)}, faults[0])
	require.Len(t, x.kept(m, kept.Dealing), 3, "what it took is as it was")
	refused := x.kept(m, kept.Refused)
	require.Len(t, refused, 1, "the second dealing of the generation is kept, apart")
	require.Equal(t, statement.Digest(anew), refused[0].Digest)
	_, err = m.Kept.Offered(2, x.kids[1], escrow.KeyTag(offer.key[x.kids[1]]))
	require.NoError(t, err, "no key is given up for it")
	// Whoever reads the two finds the same.
	check := statement.DealingCheck{Check: x.check(2), Redealing: x.r, Threshold: 2, Members: m.seated}
	require.ErrorIs(t, check.Twice(second, anew), statement.ErrDealerFault)
	require.NoError(t, check.Twice(first, anew))

	// It comes again, and after a restart: the same, once. And what was
	// taken is as it was.
	for _, again := range []Member{m, x.member()} {
		same, err := again.Dealt(anew)
		require.NoError(t, err)
		require.Equal(t, out.Fault.Error(), same.Fault.Error())
		require.Len(t, x.faults(), 1)
		for _, taken := range [][]byte{first, second} {
			was, err := again.Dealt(taken)
			require.NoError(t, err)
			require.True(t, was.Taken())
		}
	}
	// The other dealer deals the same generations, as it must: that is no
	// second dealing of anybody's.
	x.only = nil
	offer3 := x.offerOf(m, 3)
	out, err = m.Dealt(x.deals(3, offer3, nil))
	require.NoError(t, err)
	require.True(t, out.Taken())
	require.Len(t, x.faults(), 1)
}

// What a member takes nothing of, with nobody shown wrong and nothing
// kept: a dealing that is not its dealer's, or of another re-dealing; one
// dealt by an offer whose key this machine does not hold; one that names a
// generation the machine has no record of yet.
func TestMember_WhatItTakesNothingOf(t *testing.T) {
	x := newRig(t)
	m := x.member()
	offer := x.offerOf(m, 2)
	good := x.deals(2, offer, nil)
	// An offer of this machine's signing key that this machine's store has
	// no key of: made where what it keeps is another directory.
	elsewhere := *x
	elsewhere.dir = filepath.Join(t.TempDir(), "elsewhere")
	strange := elsewhere.offerOf(elsewhere.member(), 2)
	next := x.r
	next.Rank, next.To = 2, []statement.Seat{{Place: 1, ID: "reserve-2"}, {Place: 2, ID: "custodian-2"}, {Place: 3, ID: "custodian-3"}}
	for name, c := range map[string]struct {
		dealing []byte
		member  func(m *Member)
		is      error
		says    string
	}{
		"dealt by an offer whose key it does not hold": {x.deals(2, strange, nil), nil, ErrNotMine, "this machine offered no such key"},
		"of a generation it has no record of yet": {good, func(m *Member) {
			m.Sharing = sealedOf(func(keyID string) (keyshare.Commitments, bool) {
				cm, ok := x.sharing(keyID)
				return cm, ok && keyID == x.kids[0]
			})
		}, ErrNotYet, x.kids[1]},
		"with no record of any generation":   {good, func(m *Member) { m.Sharing = nil }, ErrNotYet, x.kids[0]},
		"that another machine signed":        {resigned(t, good, x.machines[3].key, func(map[string]any) {}), nil, nil, "does not verify"},
		"changed after its chip reported":    {resigned(t, good, x.machines[2].key, func(d map[string]any) { d["at"] = "2026-11-21T00:00:00Z" }), nil, nil, "does not verify"},
		"of another re-dealing":              {good, func(m *Member) { m.Redealing = next }, nil, "is of another re-dealing than this one"},
		"said to be of this machine's place": {resigned(t, good, x.machines[2].key, func(d map[string]any) { d["place"] = 1 }), nil, nil, "a dealing of place 1"},
		"of a place past the set":            {resigned(t, good, x.machines[2].key, func(d map[string]any) { d["place"] = 4 }), nil, nil, "a dealing of place 4"},
		"with nobody known to the machine":   {good, func(m *Member) { m.Machines = nil }, nil, "a dealing of place 2"},
		"of a place past the set, where the policy is said to have a machine": {resigned(t, good, x.machines[2].key, func(d map[string]any) { d["place"] = 4 }), func(m *Member) {
			m.Machines = func(place uint32) (statement.Check, kms.Suite, bool) {
				if place == 4 {
					return x.check(2), x.suite, true
				}
				return x.seats(place)
			}
		}, nil, "a dealing of place 4, where no other machine of this re-dealing deals to this one"},
		"that is no statement":     {[]byte("a dealing"), nil, nil, "replace: a dealing:"},
		"longer than a dealing is": {bytes.Repeat([]byte(" "), statement.MaxDealingBytes+1), nil, nil, "one is at most 4194304"},
	} {
		m := x.member()
		if c.member != nil {
			c.member(&m)
		}
		var (
			out Outcome
			err error
		)
		require.NotPanics(t, func() { out, err = m.Dealt(c.dealing) }, name)
		require.ErrorContains(t, err, c.says, name)
		if c.is != nil {
			require.ErrorIs(t, err, c.is, name)
		}
		require.Equal(t, Outcome{}, out, name)
		require.Empty(t, x.kept(m, kept.Dealing), name)
		require.Empty(t, x.kept(m, kept.Refused), name)
		require.Empty(t, x.kept(m, kept.Accusation), name)
		require.Empty(t, x.log, name)
		_, err = m.Kept.Offered(2, x.kids[1], escrow.KeyTag(offer.key[x.kids[1]]))
		require.NoError(t, err, name)
	}
	// A sub-share does not open, and the accusation cannot be made — the
	// key does not sign: nothing is kept, nothing is on the log, and the key
	// offered is not given up.
	spoiled := x.deals(2, offer, func(gens []statement.GenerationDealing, _ func(int, keyshare.Dealing) escrow.SubShareContext) {
		gens[0].SubShares[0].Ciphertext = bytes.Clone(gens[0].SubShares[1].Ciphertext)
	})
	mute := x.member()
	mute.Maker.Sign = func([]byte) ([]byte, error) { return nil, errors.New("the key does not sign") }
	_, err := mute.Dealt(spoiled)
	require.ErrorContains(t, err, "the key does not sign")
	require.Empty(t, x.kept(mute, kept.Dealing))
	require.Empty(t, x.kept(mute, kept.Refused))
	require.Empty(t, x.kept(mute, kept.Accusation))
	require.Empty(t, x.log)
	_, err = mute.Kept.Offered(2, x.kids[0], escrow.KeyTag(offer.key[x.kids[0]]))
	require.NoError(t, err)

	// What lies in the place of the key it offered and is no key: the
	// machine does not go on as if it had offered none.
	broken := *x
	broken.dir = filepath.Join(t.TempDir(), "broken")
	bm := broken.member()
	theirOffer := broken.offerOf(bm, 2)
	require.NoError(t, os.WriteFile(filepath.Join(broken.dir, x.r.ID(), "offer-002-"+x.kids[0]+".json"), []byte("{}"), 0o600))
	_, err = bm.Dealt(broken.deals(2, theirOffer, nil))
	require.ErrorContains(t, err, "offer-002-"+x.kids[0]+".json")
	require.NotErrorIs(t, err, ErrNotMine)

	// The maker of the dealer's chip does not answer: the dealing could not
	// be checked, which is not that it does not check.
	deaf := x.member()
	deaf.Machines = func(place uint32) (statement.Check, kms.Suite, bool) {
		c, s, ok := x.seats(place)
		c.Verifier = unreachable{}
		return c, s, ok
	}
	_, err = deaf.Dealt(good)
	require.ErrorIs(t, err, tee.ErrUnreachable)
	require.Empty(t, x.log)
}

// What a machine keeps as its own accusation and is none stops it when it
// starts: it does not go on as if it had accused nobody. The accusations
// of the other members are theirs to send.
func TestMember_ResumeReadsOnlyItsOwnAccusations(t *testing.T) {
	x := newRig(t)
	m := x.member()
	_, err := m.Kept.Put(kept.Accusation, 3, []byte("the accusation of another member"))
	require.NoError(t, err)
	sent, err := m.Resume()
	require.NoError(t, err)
	require.Empty(t, sent)
	require.Empty(t, x.log)
	given, err := escrow.GenerateKey(x.suite)
	require.NoError(t, err)
	past, err := json.Marshal(statement.Accusation{Dealer: 9, Key: escrow.PrivatePEM(given)})
	require.NoError(t, err)
	for name, c := range map[string]struct{ raw, says string }{
		"what is no statement":        {"an accusation", "an accusation this machine keeps as its own:"},
		"one that gives up no key":    {`{"dealer": 2, "key": "bm8ga2V5"}`, "an accusation this machine keeps as its own:"},
		"one of a place past the set": {string(past), "an accusation this machine keeps as its own is of place 9"},
	} {
		y := *x
		y.dir = filepath.Join(t.TempDir(), "kept")
		m := y.member()
		_, err := m.Kept.Put(kept.Accusation, 1, []byte(c.raw))
		require.NoError(t, err, name)
		_, err = m.Resume()
		require.ErrorContains(t, err, c.says, name)
	}
}

// unreachable is a verifier whose chip maker does not answer.
type unreachable struct{}

func (unreachable) Verify(tee.Evidence, tee.Nonce) (tee.Measurement, error) {
	return nil, errors.Join(tee.ErrUnreachable, errors.New("no route to the chip maker"))
}

// What a dealing may name for the sharing it deals anew is said by its
// dealer's opening and by the sentinel's record, and by nothing a member
// supposes. Of a generation the opening names, the dealing deals one of the
// sharings named: another shows the dealer wrong by its own two
// statements, whichever of them came first. Of a generation the opening
// does not name it deals what the sentinel dealt: another shows the dealer
// wrong to whoever holds the sentinel's record. A sharing the opening
// names, and that is of another key than the sentinel sealed, shows the
// dealer wrong the same way when it deals it. And until the opening is
// here a dealing that names anything but the sentinel's sharing shows
// nothing: it is not taken, and nobody is at fault.
func TestMember_ADealingIsHeldToItsDealersOpening(t *testing.T) {
	// fresh is the machine that comes in with nothing kept, the dealing of
	// custodian two as the rig has it — each generation by the sharing the
	// sentinel dealt —, and the dealing of custodian three.
	fresh := func(t *testing.T) (*rig, Member, []byte, []byte) {
		x := newRig(t)
		m := x.member()
		offer := x.offerOf(m, 2)
		two := x.deals(2, offer, nil)
		offer = x.offerOf(m, 3)
		three := x.deals(3, offer, nil)
		return x, m, two, three
	}
	foreign := another(t)
	taken := func(t *testing.T, m Member, raw []byte) {
		t.Helper()
		out, err := m.Dealt(raw)
		require.NoError(t, err)
		require.True(t, out.Taken())
	}
	wrong := func(t *testing.T, x *rig, m Member, raw, with []byte, says string, itself bool) {
		t.Helper()
		out, err := m.Dealt(raw)
		require.NoError(t, err)
		require.ErrorContains(t, out.Fault, says)
		require.Equal(t, itself, errors.Is(out.Fault, statement.ErrDealerFault))
		require.Equal(t, statement.Digest(with), out.With)
		faults := x.faults()
		require.Len(t, faults, 1)
		require.Equal(t, FaultPayload{PolicySerial: serial, PolicySHA256: x.policy, Index: 1, Redealing: x.r.ID(), Wrong: 2, WrongMachine: "custodian-2", AsDealer: true,
			Dealing: statement.Digest(raw), With: statement.Digest(with), Reason: out.Fault.Error(), FoundAt: start}, faults[0])
		require.Len(t, x.kept(m, kept.Refused), 1)
		// It comes again, and after a restart: the fault that is on the log.
		again, err := x.member().Dealt(raw)
		require.NoError(t, err)
		require.Equal(t, out.Fault.Error(), again.Fault.Error())
		require.Len(t, x.faults(), 1)
	}

	t.Run("the opening names a generation, and the dealing deals another sharing of it", func(t *testing.T) {
		x, m, two, _ := fresh(t)
		opening := x.opens(two, holding(x.kids[0], foreign))
		taken(t, m, opening)
		wrong(t, x, m, two, opening, "custodian-2 says in its opening which sharings of "+x.kids[0]+" it holds a share of, and deals the sharing "+x.old[0].ID()[:12]+" of it, which is none of them", true)
	})
	t.Run("the same, the dealing first", func(t *testing.T) {
		x, m, two, _ := fresh(t)
		taken(t, m, two)
		wrong(t, x, m, x.opens(two, holding(x.kids[0], foreign)), two, "custodian-2 says in its opening which sharings of "+x.kids[0]+" it holds a share of", true)
		// What it took before the opening came is kept as it was taken.
		require.Len(t, x.kept(m, kept.Dealing), 1)
	})
	t.Run("the opening names nothing, and the dealing names another sharing than the sentinel's record has", func(t *testing.T) {
		x, m, two, _ := fresh(t)
		opening := x.opens(two)
		taken(t, m, opening)
		m.Sharing = sealedOf(func(string) (keyshare.Commitments, bool) { return x.old[0], true })
		// Whoever holds another record of the sentinel's than the dealer dealt
		// by finds the dealer wrong: the record is the sentinel's, and one.
		out, err := m.Dealt(two)
		require.NoError(t, err)
		require.ErrorContains(t, out.Fault, "the dealing of "+x.kids[1]+" by custodian-2 names the sharing "+x.old[1].ID()[:12]+"; the one this machine holds of that key under the sentinel's record is "+x.old[0].ID()[:12])
		require.NotErrorIs(t, out.Fault, statement.ErrDealerFault)
		require.Equal(t, statement.Digest(opening), out.With, "the opening, which names no other sharing, is what the dealing is held to")
		require.Len(t, x.faults(), 1)
	})
	// The sentinel dealt the second generation to the set this re-dealing
	// leaves, as that set — by this re-dealing under its policy, or as the
	// own set of the policy after it: a dealing of it shows its dealer wrong,
	// by itself and the record — with the opening here or not, and whatever
	// the opening says.
	dealtAs := func(x *rig, as func(r statement.Redealing) Sealed) func(string) (Sealed, bool) {
		return func(keyID string) (Sealed, bool) {
			s, ok := sealedOf(x.sharing)(keyID)
			if keyID == x.kids[1] {
				cm := s.Commitments
				s = as(x.r)
				s.Commitments = cm
			}
			return s, ok
		}
	}
	here := map[string]func(r statement.Redealing) Sealed{
		"by this re-dealing": func(r statement.Redealing) Sealed {
			return Sealed{To: r.To, InForce: r.ID(), PolicySerial: r.PolicySerial}
		},
		"as the next policy's own set": func(r statement.Redealing) Sealed { return Sealed{To: r.To, PolicySerial: r.PolicySerial + 1} },
	}
	for as, sealed := range here {
		for name, opened := range map[string]bool{"the opening here": true, "the opening not come": false} {
			t.Run("a dealing of a generation the sentinel dealt to the set this re-dealing leaves "+as+", "+name, func(t *testing.T) {
				x, m, two, _ := fresh(t)
				if opened {
					taken(t, m, x.opens(two))
				}
				m.Sharing = dealtAs(x, sealed)
				out, err := m.Dealt(two)
				require.NoError(t, err)
				require.ErrorContains(t, out.Fault, "custodian-2 deals "+x.kids[1]+" anew in a re-dealing to the set the sentinel dealt it to, which holds it already")
				require.NotErrorIs(t, out.Fault, statement.ErrDealerFault)
				require.Empty(t, out.With, "the dealing and the sentinel's record show it, and no other statement of the dealer's")
				require.Len(t, x.faults(), 1)
				// It comes again to the fault on the log, and to nothing more.
				again, err := m.Dealt(two)
				require.NoError(t, err)
				require.Equal(t, out.Fault.Error(), again.Fault.Error())
				require.Len(t, x.faults(), 1)
			})
		}
	}
	// The sentinel dealt it to these machines in these places before this
	// re-dealing, under its policy, as the policy's own set: a re-dealing
	// may have put another sharing in force for them since, and a dealing of
	// it is taken as any other.
	t.Run("a dealing of a generation the sentinel dealt to these machines before this re-dealing", func(t *testing.T) {
		x, m, two, _ := fresh(t)
		taken(t, m, x.opens(two))
		m.Sharing = dealtAs(x, func(r statement.Redealing) Sealed { return Sealed{To: r.To, PolicySerial: r.PolicySerial} })
		taken(t, m, two)
		require.Empty(t, x.faults())
	})
	t.Run("the opening has not come, and the dealing names another sharing than the sentinel's record has", func(t *testing.T) {
		x, m, two, _ := fresh(t)
		m.Sharing = sealedOf(func(string) (keyshare.Commitments, bool) { return x.old[0], true })
		_, err := m.Dealt(two)
		require.ErrorIs(t, err, ErrNotYet)
		require.ErrorContains(t, err, "the opening of the dealer in place 2 has not come")
		require.Empty(t, x.faults())
		require.Empty(t, x.kept(m, kept.Dealing))
		require.Empty(t, x.kept(m, kept.Refused))
	})

	// A sharing that a re-dealing made: the custodians hold the first
	// generation by one, and deal their shares of that.
	anew := func(t *testing.T) (*rig, Member, []byte, []byte, statement.Holding) {
		x := newRig(t)
		shares, cm := x.redealt(0)
		x.old[0], x.shares[0], x.made[x.kids[0]] = cm, shares, true
		m := x.member()
		offer := x.offerOf(m, 2)
		two := x.deals(2, offer, nil)
		offer = x.offerOf(m, 3)
		three := x.deals(3, offer, nil)
		return x, m, two, three, holding(x.kids[0], cm)
	}
	t.Run("a dealing of a sharing a re-dealing made is taken by the opening of its dealer", func(t *testing.T) {
		x, m, two, three, holds := anew(t)
		// Until its dealer's opening is here it is the opening that says
		// whether the dealer holds a share of that sharing.
		_, err := m.Dealt(two)
		require.ErrorIs(t, err, ErrNotYet)
		require.ErrorContains(t, err, "the opening of the dealer in place 2 has not come, and says which sharings of "+x.kids[0]+" it holds a share of")
		require.Empty(t, x.kept(m, kept.Dealing))
		// The opening names two sharings of the generation — what the sentinel
		// dealt, which is in force for the dealer, and what it joined — and the
		// dealing deals the second: it is taken, by that opening alone.
		taken(t, m, x.opens(two, holding(x.kids[0], x.sealed[x.kids[0]]), holds))
		// The machine that comes in was no part of the re-dealing that made
		// the sharing, and is shown nothing beside the openings: they carry
		// its commitments, and each sub-share is held to those.
		openings, err := m.openings()
		require.NoError(t, err)
		cm, held := m.sharing(openings, x.kids[0], holds.Sharing)
		require.True(t, held)
		require.Equal(t, x.old[0], cm)
		_, held = m.sharing(openings, x.kids[1], holds.Sharing)
		require.False(t, held, "of the generation the opening names it for")
		_, held = m.sharing(openings, x.kids[0], foreign.ID())
		require.False(t, held, "by its ID: what the openings carry of that generation is another sharing")
		taken(t, m, two)
		// The other dealer names it alone, and deals it too.
		taken(t, m, x.opens(three, holds))
		taken(t, m, three)
		require.Empty(t, x.faults())
		require.Len(t, x.kept(m, kept.Dealing), 4)
		// Both generations are joined: the first from the sharing the
		// openings carry, the second from the sentinel's.
		x.agreeing(m, 2, 3)
		accepted, err := m.Join()
		require.NoError(t, err)
		require.Len(t, accepted, 2, "the openings, and the two generations of the one dealing of each dealer")
		_, in, err := m.Kept.Share(x.kids[0])
		require.NoError(t, err)
		require.Equal(t, x.sealed[x.kids[0]][0], in[0], "the same key")
	})
	t.Run("with no record of the sentinel's nothing of the generation is taken", func(t *testing.T) {
		x, m, two, _, holds := anew(t)
		taken(t, m, x.opens(two, holds))
		m.Sharing = sealedOf(func(keyID string) (keyshare.Commitments, bool) { return x.sealed[keyID], keyID != x.kids[0] })
		_, err := m.Dealt(two)
		require.ErrorIs(t, err, ErrNotYet)
		require.ErrorContains(t, err, x.kids[0])
		require.Empty(t, x.faults())
		require.Len(t, x.kept(m, kept.Dealing), 1, "the opening")
	})
	t.Run("the opening names a sharing of another key, and the dealing deals it", func(t *testing.T) {
		x := newRig(t)
		// A sharing of a key that is none of the sentinel's, of which the
		// custodians hold shares all the same.
		shares, alien, err := keyshare.Split(make([]byte, 32), 2, 3, rand.Reader)
		require.NoError(t, err)
		x.old[0], x.shares[0] = alien, map[uint32]keyshare.Share{1: shares[0], 2: shares[1], 3: shares[2]}
		m := x.member()
		offer := x.offerOf(m, 2)
		two := x.deals(2, offer, nil)
		opening := x.opens(two, holding(x.kids[0], alien))
		// The opening by itself is taken: what it names is held to the
		// sentinel's record when something is dealt of it.
		taken(t, m, opening)
		wrong(t, x, m, two, opening, "the opening of custodian-2 names the sharing "+alien.ID()[:12]+" of "+x.kids[0]+", which its dealing deals anew, and that is a sharing of another key than the one this machine holds under the sentinel's record", false)
	})
	t.Run("what the dealers deal from different sharings is joined into nothing, and keeps nothing else from being joined", func(t *testing.T) {
		x := newRig(t)
		m := x.member()
		// Custodian three deals both generations from what the sentinel
		// dealt, and names nothing.
		offer := x.offerOf(m, 3)
		three := x.deals(3, offer, nil)
		// Custodian two holds the first generation by a sharing a re-dealing
		// made as well, says so, and deals that.
		shares, cm := x.redealt(0)
		x.old[0], x.shares[0] = cm, shares
		offer = x.offerOf(m, 2)
		two := x.deals(2, offer, nil)
		taken(t, m, x.opens(two, holding(x.kids[0], x.sealed[x.kids[0]]), holding(x.kids[0], cm)))
		taken(t, m, x.opens(three))
		taken(t, m, two)
		taken(t, m, three)
		x.agreeing(m, 2, 3)
		for range 2 {
			accepted, err := m.Join()
			require.NoError(t, err)
			require.Len(t, accepted, 2, "the openings, and the second generation")
			for _, raw := range accepted {
				var a statement.Acceptance
				require.NoError(t, json.Unmarshal(raw, &a))
				for _, g := range a.Generations {
					require.Equal(t, x.kids[1], g.KeyID)
				}
			}
			_, _, err = m.Kept.Share(x.kids[0])
			require.ErrorIs(t, err, kept.ErrNoShare, "of the first generation it has joined nothing")
			_, _, err = m.Kept.Share(x.kids[1])
			require.NoError(t, err)
		}
		require.Empty(t, x.faults())
		require.Empty(t, x.kept(m, kept.Refused))
		require.Empty(t, x.kept(m, kept.Accusation))
	})
}

// The sharing a re-dealing deals a generation anew from is the newest that
// every dealer holds a share of, by the openings: of what the dealer in the
// lowest place names, in its order, the last that every other dealer names
// too — a dealer that names nothing of the generation holding it by what
// the sentinel dealt. Until the opening of every dealer is here there is
// none to say, and dealers that hold nothing in common deal nothing anew.
func TestBase_TheNewestSharingThatEveryDealerHoldsAShareOf(t *testing.T) {
	// The sharings by their order here: what the sentinel dealt, and two
	// that re-dealings made.
	const (
		sealed = iota
		a
		b
		notHere = -1
		notYet  = -2
	)
	type names = []int
	for name, c := range map[string]struct {
		two, three names
		// absent is a dealer whose opening has not come, and unsealed says
		// that this machine has no record of the sentinel's.
		absent   uint32
		unsealed bool
		want     int
	}{
		"nobody names the generation":                        {nil, nil, 0, false, sealed},
		"both name one sharing":                              {names{a}, names{a}, 0, false, a},
		"both name two, in one order":                        {names{a, b}, names{a, b}, 0, false, b},
		"both name two, each in its order":                   {names{a, b}, names{b, a}, 0, false, b},
		"the same, the other way round":                      {names{b, a}, names{a, b}, 0, false, a},
		"the first holds one more":                           {names{a, b}, names{a}, 0, false, a},
		"the second holds one more":                          {names{a}, names{a, b}, 0, false, a},
		"the newest of the first is the oldest of the other": {names{sealed, a, b}, names{b, sealed}, 0, false, b},
		"one holds the sentinel's and another, one nothing":  {names{sealed, a}, nil, 0, false, sealed},
		"the same, the other way round (2)":                  {nil, names{sealed, a}, 0, false, sealed},
		"one holds what it joined alone, one the sentinel's": {names{a}, nil, 0, false, notHere},
		"the same, the other way round (3)":                  {nil, names{a}, 0, false, notHere},
		"each holds another":                                 {names{a}, names{b}, 0, false, notHere},
		"the opening of the first has not come":              {names{a}, names{a}, 2, false, notYet},
		"the opening of the second has not come":             {names{a}, names{a}, 3, false, notYet},
		"one names nothing, and the record has not come":     {names{sealed, a}, nil, 0, true, notYet},
		"both name it, and the record has not come":          {names{a, b}, names{b}, 0, true, b},
	} {
		x := newRig(t)
		m := x.member()
		keyID := x.kids[0]
		of := []keyshare.Commitments{x.sealed[keyID], another(t), another(t)}
		for _, dealer := range []uint32{2, 3} {
			offer := x.offerOf(m, dealer)
			dealing := x.deals(dealer, offer, nil)
			var holds []statement.Holding
			for _, i := range map[uint32]names{2: c.two, 3: c.three}[dealer] {
				holds = append(holds, holding(keyID, of[i]))
			}
			if dealer != c.absent {
				out, err := m.Dealt(x.opens(dealing, holds...))
				require.NoError(t, err, name)
				require.True(t, out.Taken(), name)
			}
		}
		if c.unsealed {
			m.Sharing = nil
		}
		openings, err := m.openings()
		require.NoError(t, err, name)
		cm, err := m.base(openings, keyID)
		switch c.want {
		case notHere:
			require.ErrorIs(t, err, ErrNotHere, name)
			require.ErrorContains(t, err, "its dealers hold no share of one sharing of "+keyID+" in common", name)
		case notYet:
			require.ErrorIs(t, err, ErrNotYet, name)
			if c.absent != 0 {
				require.ErrorContains(t, err, fmt.Sprintf("the opening of the dealer in place %d has not come", c.absent), name)
			}
		default:
			require.NoError(t, err, name)
			require.Equal(t, of[c.want].ID(), cm.ID(), name)
		}
		// Of another generation, which nobody names: what the sentinel dealt,
		// whatever the openings say of this one — once they are all here.
		if c.absent == 0 && !c.unsealed {
			cm, err := m.base(openings, x.kids[1])
			require.NoError(t, err, name)
			require.Equal(t, x.sealed[x.kids[1]].ID(), cm.ID(), name)
		}
	}
}

// The openings a machine goes by are those it keeps as the openings of the
// dealers of this re-dealing. What lies among its dealings and is none —
// what does not read, an opening that does not hold to its form, the
// opening of one dealer under the place of another, an opening of another
// re-dealing, a dealing of generations — is the opening of nobody.
func TestOpenings_WhatIsKeptAndIsNoOpeningOfThatDealer(t *testing.T) {
	x := newRig(t)
	m := x.member()
	offer := x.offerOf(m, 2)
	two := x.deals(2, offer, nil)
	// Custodian 3 deals the second generation, by the sentinel's sharing,
	// and holds the first by a sharing that a re-dealing made.
	offer = x.offerOf(m, 3)
	x.only = []int{1}
	three := x.deals(3, offer, nil)
	x.only = nil
	holds := holding(x.kids[0], another(t))
	// An opening of custodian 3 that names what it holds newest first: it
	// decodes, and is none.
	disordered := resigned(t, x.opens(three, holds), x.machines[3].key, func(m map[string]any) {
		named := m["holds"].([]any)[0].(map[string]any)
		m["holds"] = []any{map[string]any{"key_id": x.kids[1], "sharing": named["sharing"], "commitments": named["commitments"]}, named}
	})
	_, err := statement.ReadDealing(disordered)
	require.ErrorContains(t, err, "are in order — oldest first, and two of one number by their keys —, the sharings of each together")
	// An opening of custodian 3 in the re-dealing to the next machine of the
	// reserve.
	y := *x
	y.machines = maps.Clone(x.machines)
	y.machines[1] = newMachine(t, "reserve-2", 1)
	y.r.Rank, y.r.To = 2, []statement.Seat{{Place: 1, ID: "reserve-2"}, {Place: 2, ID: "custodian-2"}, {Place: 3, ID: "custodian-3"}}
	require.NoError(t, y.r.Validate())
	y.dir = filepath.Join(t.TempDir(), "elsewhere")
	other := y.member()
	offer = y.offerOf(other, 3)
	elsewhere := y.opens(y.deals(3, offer, nil), holds)

	for name, raw := range map[string][]byte{
		"what does not read":                              []byte("an opening"),
		"an opening that does not hold to its form":       disordered,
		"the opening of custodian 2":                      x.opens(two, holds),
		"an opening of custodian 3 in another re-dealing": elsewhere,
		"a dealing of generations by custodian 3":         three,
	} {
		_, err := m.Kept.Put(kept.Dealing, 3, raw)
		require.NoError(t, err, name)
		got, err := m.openings()
		require.NoError(t, err, name)
		require.Empty(t, got, name)
	}
	// And the opening of custodian 3, as it came.
	opening := x.opens(three, holds)
	out, err := m.Dealt(opening)
	require.NoError(t, err)
	require.True(t, out.Taken())
	got, err := m.openings()
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Equal(t, statement.Digest(opening), got[3].digest)
	require.Equal(t, []statement.Holding{holds}, got[3].d.Holds)
}
