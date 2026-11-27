// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package replace

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sharekeys"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/kept"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// box is what one machine has, whichever re-dealing it acts in: what it
// keeps, and its audit log.
type box struct {
	dir    string
	log    []entry
	broken bool
	// refuses is the kind of record the audit log does not take, when it
	// takes the others.
	refuses audit_event.Kind
}

// party is one machine of the new set of a re-dealing, with what it keeps
// and its audit log. In the tests of joining every member takes part: the
// machine that comes in, and the two custodians that stay and deal.
type party struct {
	x     *rig
	place uint32
	*box
	// knows are the other re-dealings of the set that the machine keeps
	// something of, and earlier those by which the set came to hold what is
	// dealt anew.
	knows   []statement.Redealing
	earlier []statement.Redealing
	// mute has the machine's signing key refuse to sign.
	mute bool
	// sharing stands in the place of the rig's record of the sharings, and
	// dealtTo says of a generation what else its record names: the set the
	// sentinel dealt it to, each machine in its place, the re-dealing that
	// set came by, and the policy it dealt under — none, the policy's own
	// set as the rig has it. The commitments are the rig's.
	sharing func(keyID string) (keyshare.Commitments, bool)
	dealtTo map[string]Sealed
	// spoil has its way with what the machine deals, before it signs.
	spoil func(gens []statement.GenerationDealing)
	// holds stands in the place of the shares the machine holds: what it
	// deals as a dealer, by the genome key and the sharing dealt anew.
	holds func(keyID, sharing string) (keyshare.Share, error)
	// names stands in the place of what the machine's opening says: the
	// sharings it holds a checked share of.
	names func() ([]statement.Holding, error)
	// chain stands in the place of the machine's own log: which chain it
	// has a genome key's generation of. Nothing, when nil.
	chain func(keyID string) string
}

// inForce says whether the machine's log has a re-dealing put a generation
// in force for it, and stands whether it has a re-dealing stand for it.
func (p *party) inForce(keyID string) bool {
	for _, e := range p.log {
		var s StoodPayload
		if e.Kind != audit_event.KindCustodySetChanged || json.Unmarshal(e.Payload, &s) != nil {
			continue
		}
		for _, g := range s.Generations {
			if g.KeyID == keyID {
				return true
			}
		}
	}
	return false
}

func (p *party) stands(r statement.Redealing) bool {
	for _, e := range p.log {
		var s StoodPayload
		if e.Kind == audit_event.KindCustodySetChanged && json.Unmarshal(e.Payload, &s) == nil && s.Redealing == r.ID() && len(s.Generations) == 0 {
			return true
		}
	}
	return false
}

func (x *rig) party(place uint32) *party {
	return &party{x: x, place: place, box: &box{dir: filepath.Join(x.t.TempDir(), "re-dealings")}}
}

func (x *rig) parties() map[uint32]*party {
	x.parts = map[uint32]*party{1: x.party(1), 2: x.party(2), 3: x.party(3)}
	return x.parts
}

// member is the machine as it is when it starts: what it keeps is read from
// its directory.
func (p *party) member() Member {
	x := p.x
	x.t.Helper()
	mc := x.machines[p.place]
	store, err := kept.Open(p.dir, sharekeys.Sealing{Sealer: mc.chip, Provider: tee.ProviderSimulated, Measurement: mc.chip.Measurement()})
	require.NoError(x.t, err)
	k, err := store.Of(x.r)
	require.NoError(x.t, err)
	var others, earlier []*kept.Redealing
	for _, r := range p.knows {
		o, err := store.Of(r)
		require.NoError(x.t, err)
		others = append(others, o)
	}
	for _, r := range p.earlier {
		o, err := store.Of(r)
		require.NoError(x.t, err)
		earlier = append(earlier, o)
	}
	maker := mc.maker()
	if p.mute {
		maker.Sign = func([]byte) ([]byte, error) { return nil, errors.New("the key does not sign") }
	}
	sharing := x.sharing
	if p.sharing != nil {
		sharing = p.sharing
	}
	read := sealedOf(sharing)
	if p.dealtTo != nil {
		read = func(keyID string) (Sealed, bool) {
			s := p.dealtTo[keyID]
			var ok bool
			s.Commitments, ok = sharing(keyID)
			return s, ok
		}
	}
	// What the machine holds a checked share of, as its keeper has it: what
	// the sentinel dealt it, until a re-dealing has put the generation in
	// force for it; and what it keeps of the re-dealings before this one
	// that stand for it — the share in force for it, and those it joined
	// that are not.
	var standing []*kept.Redealing
	for i, r := range p.earlier {
		if p.stands(r) {
			standing = append(standing, earlier[i])
		}
	}
	holds := func(keyID, sharing string) (keyshare.Share, error) {
		if x.sealed[keyID].ID() == sharing {
			if sh, given := x.given[keyID][mc.id]; given {
				return sh, nil
			}
		}
		for _, k := range standing {
			if sh, cm, err := k.Share(keyID); err == nil && cm.ID() == sharing {
				return sh, nil
			}
		}
		return keyshare.Share{}, errors.New("no share of that sharing of the key on this machine")
	}
	if p.holds != nil {
		holds = p.holds
	}
	// What its opening says: every sharing it holds a share of, for each
	// generation of which it holds a share of a sharing a re-dealing made —
	// the generations oldest first, the sharings of each in the order they
	// were made.
	says := func() ([]statement.Holding, error) {
		var out []statement.Holding
		for _, kid := range x.kids {
			var of []statement.Holding
			if _, given := x.given[kid][mc.id]; given && !p.inForce(kid) {
				of = append(of, holding(kid, x.sealed[kid]))
			}
			for _, k := range standing {
				_, cm, err := k.Share(kid)
				switch {
				case err == nil:
					of = append(of, holding(kid, cm))
				case !errors.Is(err, kept.ErrNoShare) && !errors.Is(err, kept.ErrShareDestroyed):
					return nil, err
				}
			}
			if len(of) == 1 && of[0].Sharing == x.sealed[kid].ID() {
				continue
			}
			// An opening names so many sharings of a generation and no more:
			// the newest of them.
			if len(of) > statement.MaxHeld {
				of = of[len(of)-statement.MaxHeld:]
			}
			out = append(out, of...)
		}
		return out, nil
	}
	if p.names != nil {
		says = p.names
	}
	return Member{Redealing: x.r, Place: p.place, Threshold: 2, Suite: x.suite, Maker: maker, Machines: x.seats, Sharing: read, Chain: p.chain, Held: holds, Holds: says, Rand: rand.Reader, Kept: k, Others: others, Earlier: earlier, Clock: x.clock,
		Journal: func(act func(events []audit_event.AuditEvent, emit func(audit_event.Kind, []byte) error) error) error {
			return act(p.log, func(kind audit_event.Kind, payload []byte) error {
				if p.broken || kind == p.refuses {
					return errors.New("the audit log does not take the record")
				}
				p.log = append(p.log, entry{Kind: kind, Payload: payload})
				return nil
			})
		}}
}

// deal has the custodian in this place deal the generations given, by their
// order in the rig, to the other members — each by the key it offers this
// dealer for that generation — and keep the dealing as a dealer does: with
// the sub-shares it dealt itself. Of no generation given, it is the
// dealer's opening.
func (p *party) deal(others map[uint32]*party, only ...int) []byte {
	x := p.x
	x.t.Helper()
	// The offers of each other member for the generation of keyID, each the
	// answer to a question of the dealer's own, with the key of each.
	offersFor := func(keyID string) ([][]byte, map[uint32]escrow.PublicKey) {
		var offers [][]byte
		keys := map[uint32]escrow.PublicKey{}
		for place := uint32(1); place <= 3; place++ {
			if place == p.place {
				continue
			}
			q := x.asks(p.place, place, x.r, keyID)
			raw, err := others[place].member().Offer(q)
			require.NoError(x.t, err)
			_, key, err := statement.ParseOffer(raw, statement.AnswerCheck{Check: x.check(place), Question: q}, x.suite)
			require.NoError(x.t, err)
			offers, keys[place] = append(offers, raw), key
		}
		return offers, keys
	}
	var gens []statement.GenerationDealing
	own := map[string]keyshare.SubShare{}
	for _, g := range only {
		offers, keys := offersFor(x.kids[g])
		subs, dealing, err := keyshare.Deal(x.shares[g][p.place], x.old[g], 2, []uint32{1, 2, 3}, rand.Reader)
		require.NoError(x.t, err)
		gd := statement.GenerationDealing{KeyID: x.kids[g], Sharing: x.old[g].ID(), Fresh: dealing.Fresh, Offers: offers}
		for _, ss := range subs {
			if ss.Index == p.place {
				own[x.kids[g]] = ss
				continue
			}
			env, err := escrow.SealSubShare(ss, keys[ss.Index], escrow.SubShareContext{Redealing: x.r.ID(), KeyID: x.kids[g], Sharing: x.old[g].ID(), Dealer: p.place, Member: ss.Index, Dealing: dealing.ID()})
			require.NoError(x.t, err)
			gd.SubShares = append(gd.SubShares, env)
		}
		gens = append(gens, gd)
	}
	if p.spoil != nil {
		p.spoil(gens)
	}
	// Of no generation, it is the dealer's opening, by the offers of each
	// member for it.
	var (
		raw []byte
		err error
	)
	if len(gens) == 0 {
		offers, _ := offersFor("")
		raw, err = x.machines[p.place].maker().Open(x.r, offers, nil, x.clock.Now())
	} else {
		raw, err = x.machines[p.place].maker().Deal(x.r, gens, x.clock.Now())
	}
	require.NoError(x.t, err)
	_, err = p.member().Kept.Deal(raw, own)
	require.NoError(x.t, err)
	return raw
}

// copy is the machine with a copy of what it keeps, and a log of its own:
// what is done to the one is not done to the other.
func (p *party) copy() *party {
	t := p.x.t
	t.Helper()
	dst := filepath.Join(t.TempDir(), "re-dealings")
	require.NoError(t, filepath.WalkDir(p.dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(p.dir, path)
		if err != nil {
			return err
		}
		if d.IsDir() {
			return os.MkdirAll(filepath.Join(dst, rel), 0o700)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		return os.WriteFile(filepath.Join(dst, rel), raw, 0o600)
	}))
	return &party{x: p.x, place: p.place, box: &box{dir: dst}, knows: p.knows, earlier: p.earlier}
}

// takes has the machine take a dealing of another member, which it does.
func (p *party) takes(dealings ...[]byte) {
	p.x.t.Helper()
	for _, raw := range dealings {
		out, err := p.member().Dealt(raw)
		require.NoError(p.x.t, err)
		require.True(p.x.t, out.Taken())
	}
}

// redealt are the records of the machine's log that it accepted.
func (p *party) redealt() []RedealtPayload {
	p.x.t.Helper()
	out := []RedealtPayload{}
	for _, e := range p.log {
		if e.Kind != audit_event.KindKeySharesRedealt {
			continue
		}
		var r RedealtPayload
		require.NoError(p.x.t, json.Unmarshal(e.Payload, &r))
		if r.Act == ActAccepted {
			out = append(out, r)
		}
	}
	return out
}

func (p *party) said(kind kept.Kind) []kept.Statement {
	p.x.t.Helper()
	said, err := p.member().Kept.Said(kind)
	require.NoError(p.x.t, err)
	return said
}

func (p *party) held() []kept.Held {
	p.x.t.Helper()
	held, err := p.member().Kept.Shares()
	require.NoError(p.x.t, err)
	return held
}

// gives holds the new shares of a generation, as the three machines keep
// them, to the key that was shared: any two give it.
func (x *rig) gives(p map[uint32]*party, g int, cm keyshare.Commitments) {
	x.t.Helper()
	shares := make([]keyshare.Share, 3)
	for place := uint32(1); place <= 3; place++ {
		sh, held, err := p[place].member().Kept.Share(x.kids[g])
		require.NoError(x.t, err)
		require.Equal(x.t, cm.ID(), held.ID())
		require.Equal(x.t, place, sh.Index)
		shares[place-1] = sh
	}
	for _, two := range [][2]int{{0, 1}, {0, 2}, {1, 2}} {
		key, err := keyshare.Combine([]keyshare.Share{shares[two[0]], shares[two[1]]}, cm)
		require.NoError(x.t, err)
		require.Equal(x.t, x.deks[g], key)
	}
	// A share of the sharing replaced is none of the new one, and gives
	// nothing with one.
	var bad *keyshare.BadShareError
	require.ErrorAs(x.t, cm.Check(x.shares[g][2]), &bad)
	_, err := keyshare.Combine([]keyshare.Share{x.shares[g][2], shares[2]}, cm)
	require.ErrorAs(x.t, err, &bad)
}

func refs(dealt map[uint32][]byte) []statement.DealingRef {
	return []statement.DealingRef{{Place: 2, SHA256: statement.Digest(dealt[2])}, {Place: 3, SHA256: statement.Digest(dealt[3])}}
}

// Every member of the new set joins what the dealers dealt it — a dealer
// its own sub-share among them — and accepts. The acceptances say the same:
// they are the certificate of the new sharings. Any two of the new shares
// give the key that was shared, and a share of the sharing replaced is none
// of the new one.
func TestJoin_TheMembersJoinAndAccept(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	dealt := map[uint32][]byte{2: p[2].deal(p, 0, 1), 3: p[3].deal(p, 0, 1)}
	// Of one dealer's dealing alone nothing is joined, whichever dealer's it
	// is: the first dealer's, and the second's.
	first := p[1].copy()
	first.takes(dealt[2])
	require.NotPanics(t, func() {
		joined, err := first.member().Join()
		require.NoError(t, err)
		require.Empty(t, joined)
	}, "the first dealer's dealing alone")
	p[1].takes(dealt[3])
	none, err := p[1].member().Join()
	require.NoError(t, err)
	require.Empty(t, none)
	require.Empty(t, p[1].held())
	require.Empty(t, p[1].said(kept.Acceptance))
	require.Empty(t, p[1].log)

	p[1].takes(dealt[2])
	p[2].takes(dealt[3])
	p[3].takes(dealt[2])
	acceptances := make([]statement.Acceptance, 3)
	for place := uint32(1); place <= 3; place++ {
		x.clock.Step(time.Minute)
		at := x.clock.Now()
		got, err := p[place].member().Join()
		require.NoError(t, err)
		require.Len(t, got, 1)
		a, err := statement.ParseAcceptance(got[0], statement.RedealingCheck{Check: x.check(place), Redealing: x.r})
		require.NoError(t, err)
		require.Equal(t, refs(dealt), a.Dealings)
		require.Equal(t, at, a.At)
		acceptances[place-1] = a
		// Kept as it leaves, and on the log.
		said := p[place].said(kept.Acceptance)
		require.Len(t, said, 1)
		require.Equal(t, got[0], said[0].Raw)
		require.Equal(t, place, said[0].Place)
		want := RedealtPayload{PolicySerial: serial, PolicySHA256: x.policy, Index: place, Redealing: x.r.ID(), Act: ActAccepted,
			Acceptance: statement.Digest(got[0]), Says: a.Says(), Dealings: refs(dealt), AcceptedAt: at}
		for g, keyID := range x.kids {
			want.Generations = append(want.Generations, RedealtGeneration{Generation: uint64(4 + g), KeyID: keyID, Sharing: x.old[g].ID(), NewSharing: a.Generations[g].Commitments.ID()})
		}
		require.Equal(t, []RedealtPayload{want}, p[place].redealt())
		require.Len(t, p[place].log, 1)
		// Done again, later and after a restart: the same acceptance, once.
		x.clock.Step(time.Second)
		again, err := p[place].member().Join()
		require.NoError(t, err)
		require.Equal(t, got, again)
		require.Len(t, p[place].log, 1)
		require.Len(t, p[place].said(kept.Acceptance), 1)
	}
	says, err := statement.Certificate(x.r, acceptances)
	require.NoError(t, err)
	require.Equal(t, acceptances[0].Says(), says)
	for g, keyID := range x.kids {
		gen := acceptances[0].Generations[g]
		require.Equal(t, keyID, gen.KeyID)
		require.Equal(t, x.old[g].ID(), gen.Sharing)
		require.Equal(t, x.old[g][0], gen.Commitments[0], "the new sharing is of the same key")
		require.NotEqual(t, x.old[g].ID(), gen.Commitments.ID())
		require.Equal(t, 2, gen.Commitments.Threshold())
		x.gives(p, g, gen.Commitments)
	}
	// What a dealer dealt itself is wiped once it is joined. The key a member
	// offered a dealer stays: a later dealing of that dealer may be dealt by
	// an offer that names it.
	for _, place := range []uint32{2, 3} {
		_, err := p[place].member().Kept.Own(statement.Digest(dealt[place]))
		require.ErrorIs(t, err, kept.ErrNoShare)
	}
	for _, dealer := range []uint32{2, 3} {
		d, err := statement.ReadDealing(dealt[dealer])
		require.NoError(t, err)
		for _, g := range d.Generations {
			_, offered, ok := d.Offer(1, g.KeyID)
			require.True(t, ok)
			key, err := p[1].member().Kept.Offered(dealer, g.KeyID, escrow.KeyTag(offered))
			require.NoError(t, err)
			key.Clear()
		}
		spent, err := p[1].member().Kept.Spent(dealer)
		require.NoError(t, err)
		require.Empty(t, spent)
	}
	// The acceptances of the other members, kept beside its own, are theirs:
	// not what this machine sends, and not what it has on its log.
	own := p[1].said(kept.Acceptance)
	for _, place := range []uint32{2, 3} {
		_, err := p[1].member().Kept.Put(kept.Acceptance, place, p[place].said(kept.Acceptance)[0].Raw)
		require.NoError(t, err)
	}
	require.Len(t, p[1].said(kept.Acceptance), 3)
	sent, err := p[1].member().Join()
	require.NoError(t, err)
	require.Equal(t, [][]byte{own[0].Raw}, sent)
	require.Len(t, p[1].log, 1)
}

// What a restart may fall into: the shares are kept before the acceptance
// is made, the acceptance before it is on the log, and it is on the log
// before the caller has it.
func TestJoin_ARestartFallsBetween(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	dealt := map[uint32][]byte{2: p[2].deal(p, 0, 1), 3: p[3].deal(p, 0, 1)}
	p[1].takes(dealt[2], dealt[3])
	p[2].takes(dealt[3])

	// The key does not sign: the shares are kept, and nothing is accepted.
	p[1].mute = true
	_, err := p[1].member().Join()
	require.ErrorContains(t, err, "the key does not sign")
	require.Len(t, p[1].held(), 2)
	require.Empty(t, p[1].said(kept.Acceptance))
	require.Empty(t, p[1].log)
	before := map[string][]byte{}
	for _, keyID := range x.kids {
		sh, _, err := p[1].member().Kept.Share(keyID)
		require.NoError(t, err)
		before[keyID] = sh.Bytes()
	}

	// The log does not take the record: the acceptance is kept, and the
	// caller does not have it.
	p[1].mute, p[1].broken = false, true
	x.clock.Step(time.Minute)
	_, err = p[1].member().Join()
	require.ErrorContains(t, err, "the audit log does not take the record")
	made := p[1].said(kept.Acceptance)
	require.Len(t, made, 1)
	require.Empty(t, p[1].log)

	// Started again: the same acceptance and no second, on the log once, and
	// the shares as they were.
	p[1].broken = false
	x.clock.Step(time.Hour)
	got, err := p[1].member().Join()
	require.NoError(t, err)
	require.Equal(t, [][]byte{made[0].Raw}, got)
	records := p[1].redealt()
	require.Len(t, records, 1)
	require.Equal(t, statement.Digest(made[0].Raw), records[0].Acceptance)
	require.Equal(t, start.Add(time.Minute), records[0].AcceptedAt)
	for _, keyID := range x.kids {
		sh, _, err := p[1].member().Kept.Share(keyID)
		require.NoError(t, err)
		require.Equal(t, before[keyID], sh.Bytes())
	}

	// What else a log holds is not that record: a record of another kind with
	// the same payload, and one of the same kind that is of another act.
	mine := p[1].log[0]
	var other map[string]any
	require.NoError(t, json.Unmarshal(mine.Payload, &other))
	other["act"] = "dealt"
	dealtPayload, err := json.Marshal(other)
	require.NoError(t, err)
	p[1].log = []entry{{Kind: audit_event.KindCustodyFault, Payload: mine.Payload}, {Kind: audit_event.KindKeySharesRedealt, Payload: dealtPayload},
		{Kind: audit_event.KindKeySharesRedealt, Payload: []byte("no payload")}}
	_, err = p[1].member().Join()
	require.NoError(t, err)
	require.Len(t, p[1].log, 4)
	require.Equal(t, mine, p[1].log[3])
	_, err = p[1].member().Join()
	require.NoError(t, err)
	require.Len(t, p[1].log, 4)

	// A dealer whose log does not take the record keeps what it dealt itself:
	// it is wiped when the acceptance is on the log.
	p[2].broken = true
	_, err = p[2].member().Join()
	require.ErrorContains(t, err, "the audit log does not take the record")
	own, err := p[2].member().Kept.Own(statement.Digest(dealt[2]))
	require.NoError(t, err)
	require.Len(t, own, 2)
	p[2].broken = false
	got, err = p[2].member().Join()
	require.NoError(t, err)
	require.Len(t, got, 1)
	_, err = p[2].member().Kept.Own(statement.Digest(dealt[2]))
	require.ErrorIs(t, err, kept.ErrNoShare)
	// And with what it dealt itself wiped, it is what it was: the acceptance
	// it keeps, and nothing joined again.
	again, err := p[2].member().Join()
	require.NoError(t, err)
	require.Equal(t, got, again)
}

// A member that kept its shares of a set of dealings and stopped before it
// accepted it, and whose share of one of its generations was destroyed
// since — the generation in force by another re-dealing, or no longer
// kept —, accepts that set no more, joins nothing more of it, and accepts
// the sets after it: one set is no stop for the others (finding A3-10).
func TestJoin_ASetWhoseShareIsDestroyedKeepsNoOtherFromBeingAccepted(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	// Two sets: custodian 2 deals generation 0 and generation 1 in a dealing
	// each; custodian 3 deals both in one dealing.
	a1, a2, b := p[2].deal(p, 0), p[2].deal(p, 1), p[3].deal(p, 0, 1)
	p[1].takes(a1, a2, b)

	// The key does not sign: the share of the generation of the set taken
	// first — the sets are taken in the order of the dealings' digests — is
	// kept, and the set is not accepted.
	p[1].mute = true
	_, err := p[1].member().Join()
	require.ErrorContains(t, err, "the key does not sign")
	require.Empty(t, p[1].said(kept.Acceptance))
	held := p[1].held()
	require.Len(t, held, 1)
	first, other, otherDealing := held[0].KeyID, x.kids[1], a2
	if first == x.kids[1] {
		other, otherDealing = x.kids[0], a1
	}
	// Its share of that generation is destroyed.
	require.NoError(t, p[1].member().Kept.DestroyShare(first, start))

	p[1].mute = false
	x.clock.Step(time.Minute)
	got, err := p[1].member().Join()
	require.NoError(t, err, "a set whose share is destroyed stopped the other sets")
	require.Len(t, got, 1)
	a, err := statement.ParseAcceptance(got[0], statement.RedealingCheck{Check: x.check(1), Redealing: x.r})
	require.NoError(t, err)
	require.Equal(t, refs(map[uint32][]byte{2: otherDealing, 3: b}), a.Dealings)
	require.Len(t, a.Generations, 1)
	require.Equal(t, other, a.Generations[0].KeyID)
	// Nothing more of the first set is joined or kept.
	shares, err := p[1].member().Kept.Shares()
	require.NoError(t, err)
	require.Len(t, shares, 2)
	for _, s := range shares {
		if s.KeyID == first {
			require.False(t, s.DestroyedAt.IsZero(), "the share destroyed was joined again")
		}
	}
	again, err := p[1].member().Join()
	require.NoError(t, err)
	require.Equal(t, got, again)
}

// A dealer with many generations deals them in several dealings, and each
// dealer as it holds them. What a member accepts is one dealing of each
// dealer and the generations they have in common, and it accepts as often
// as there is such a set.
func TestJoin_DealingsOfDifferentGenerations(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	// Custodian 2 deals its two generations one at a time; custodian 3 deals
	// both in one dealing.
	a1, b := p[2].deal(p, 0), p[3].deal(p, 0, 1)
	p[1].takes(b, a1)
	p[2].takes(b)
	p[3].takes(a1)
	first := map[uint32][]byte{}
	firstOf := make([]statement.Acceptance, 3)
	for place := uint32(1); place <= 3; place++ {
		// A generation one dealer has not dealt is no joint's: generation 1
		// is not joined yet, and nothing of it is read.
		var (
			got [][]byte
			err error
		)
		require.NotPanics(t, func() { got, err = p[place].member().Join() }, "place %d", place)
		require.NoError(t, err)
		require.Len(t, got, 1)
		a, err := statement.ParseAcceptance(got[0], statement.RedealingCheck{Check: x.check(place), Redealing: x.r})
		require.NoError(t, err)
		require.Equal(t, refs(map[uint32][]byte{2: a1, 3: b}), a.Dealings)
		require.Len(t, a.Generations, 1)
		require.Equal(t, x.kids[0], a.Generations[0].KeyID)
		first[place], firstOf[place-1] = got[0], a
		require.Len(t, p[place].held(), 1)
	}
	_, err := statement.Certificate(x.r, firstOf)
	require.NoError(t, err)
	x.gives(p, 0, firstOf[0].Generations[0].Commitments)
	// The dealing of custodian 2 is joined whole, and what it dealt itself in
	// it is wiped; custodian 3's dealing holds a generation that is not
	// joined yet, and what it dealt itself stays.
	_, err = p[2].member().Kept.Own(statement.Digest(a1))
	require.ErrorIs(t, err, kept.ErrNoShare)
	own, err := p[3].member().Kept.Own(statement.Digest(b))
	require.NoError(t, err)
	require.Len(t, own, 2)

	a2 := p[2].deal(p, 1)
	p[1].takes(a2)
	p[3].takes(a2)
	x.clock.Step(time.Minute)
	secondOf := make([]statement.Acceptance, 3)
	for place := uint32(1); place <= 3; place++ {
		got, err := p[place].member().Join()
		require.NoError(t, err)
		require.Len(t, got, 2)
		require.Contains(t, got, first[place], "what it accepted before is as it was")
		for _, raw := range got {
			if bytes.Equal(raw, first[place]) {
				continue
			}
			a, err := statement.ParseAcceptance(raw, statement.RedealingCheck{Check: x.check(place), Redealing: x.r})
			require.NoError(t, err)
			require.Equal(t, refs(map[uint32][]byte{2: a2, 3: b}), a.Dealings)
			require.Len(t, a.Generations, 1)
			require.Equal(t, x.kids[1], a.Generations[0].KeyID)
			secondOf[place-1] = a
		}
		require.Len(t, p[place].redealt(), 2)
		require.Len(t, p[place].held(), 2)
		again, err := p[place].member().Join()
		require.NoError(t, err)
		require.ElementsMatch(t, got, again)
		require.Len(t, p[place].log, 2)
	}
	_, err = statement.Certificate(x.r, secondOf)
	require.NoError(t, err)
	require.NotEqual(t, firstOf[0].Says(), secondOf[0].Says())
	x.gives(p, 1, secondOf[0].Generations[0].Commitments)
	for place, dealing := range map[uint32][]byte{2: a2, 3: b} {
		_, err = p[place].member().Kept.Own(statement.Digest(dealing))
		require.ErrorIs(t, err, kept.ErrNoShare)
	}
}

// Custodians that hold no share yet say so, each in a dealing that deals no
// generation, and the members accept those: the acceptance names no
// generation. A dealer that deals none and one that deals a generation have
// nothing in common to accept.
func TestJoin_NoGenerationToDeal(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	e2, b1 := p[2].deal(p), p[3].deal(p, 0)
	p[1].takes(e2, b1)
	p[2].takes(b1)
	p[3].takes(e2)
	for place := uint32(1); place <= 3; place++ {
		// One dealer's dealing of none is no joint of the dealings of none:
		// nothing of the other's is read in its place.
		var (
			got [][]byte
			err error
		)
		require.NotPanics(t, func() { got, err = p[place].member().Join() }, "place %d", place)
		require.NoError(t, err)
		require.Empty(t, got)
		require.Empty(t, p[place].log)
		require.Empty(t, p[place].held())
	}
	own, err := p[2].member().Kept.Own(statement.Digest(e2))
	require.NoError(t, err, "what a dealer keeps of a dealing that is not accepted stays")
	require.Empty(t, own)

	// Custodian 3 says so too: its dealing of none and custodian 2's are
	// accepted — by the two that deal first, and by the machine that comes
	// in after them: it accepts the openings after every custodian that
	// deals (internal/vault/redeal, finding A4-1).
	e3 := p[3].deal(p)
	p[1].takes(e3)
	p[2].takes(e3)
	before, err := p[1].member().Join()
	require.NoError(t, err)
	require.Empty(t, before, "the machine that comes in accepts the openings before the custodians that deal")
	of := make([]statement.Acceptance, 3)
	opened := map[uint32][]byte{}
	for _, place := range []uint32{2, 3, 1} {
		if place == 1 {
			// It takes the acceptances of the two that deal; with one of them
			// it accepts nothing still.
			require.NoError(t, p[1].member().Accepted(opened[2]))
			none, err := p[1].member().Join()
			require.NoError(t, err)
			require.Empty(t, none, "with the acceptance of one custodian that deals, and not of the other")
			require.NoError(t, p[1].member().Accepted(opened[3]))
		}
		got, err := p[place].member().Join()
		require.NoError(t, err)
		require.Len(t, got, 1)
		require.Contains(t, string(got[0]), `"generations":[]`)
		a, err := statement.ParseAcceptance(got[0], statement.RedealingCheck{Check: x.check(place), Redealing: x.r})
		require.NoError(t, err)
		require.Equal(t, refs(map[uint32][]byte{2: e2, 3: e3}), a.Dealings)
		require.Empty(t, a.Generations)
		of[place-1] = a
		records := p[place].redealt()
		require.Len(t, records, 1)
		require.Equal(t, []RedealtGeneration{}, records[0].Generations)
		require.Contains(t, string(p[place].log[0].Payload), `"generations":[]`)
		require.Empty(t, p[place].held())
		opened[place] = got[0]
	}
	_, err = statement.Certificate(x.r, of)
	require.NoError(t, err)
	for place, dealing := range map[uint32][]byte{2: e2, 3: e3} {
		_, err = p[place].member().Kept.Own(statement.Digest(dealing))
		require.ErrorIs(t, err, kept.ErrNoShare)
	}

	// Custodian 2 comes to hold the generation custodian 3 dealt, and deals
	// it: that is accepted beside.
	a1 := p[2].deal(p, 0)
	p[1].takes(a1)
	p[3].takes(a1)
	for place := uint32(1); place <= 3; place++ {
		got, err := p[place].member().Join()
		require.NoError(t, err)
		require.Len(t, got, 2)
		records := p[place].redealt()
		require.Len(t, records, 2)
		require.Equal(t, refs(map[uint32][]byte{2: a1, 3: b1}), records[1].Dealings)
		require.Len(t, records[1].Generations, 1)
		require.Equal(t, x.kids[0], records[1].Generations[0].KeyID)
	}
}

// With a fault on its record of the re-dealing — a dealing it did not take,
// or an accusation — a machine accepts nothing of it: not what it could
// have accepted before the fault, and not again what it did.
func TestJoin_AcceptsNothingAfterAFault(t *testing.T) {
	for name, fault := range map[string]func(t *testing.T, x *rig, p map[uint32]*party){
		"a sub-share of a later dealing that does not open, and its accusation": func(t *testing.T, x *rig, p map[uint32]*party) {
			p[2].spoil = func(gens []statement.GenerationDealing) {
				gens[0].SubShares[0].Ciphertext = bytes.Clone(gens[0].SubShares[1].Ciphertext)
			}
			out, err := p[1].member().Dealt(p[2].deal(p, 1))
			require.NoError(t, err)
			require.NotNil(t, out.Accusation)
		},
		"a second dealing of a generation by its dealer": func(t *testing.T, x *rig, p map[uint32]*party) {
			// The dealer deals as one that keeps nothing of what it dealt.
			out, err := p[1].member().Dealt(x.party(2).deal(p, 0))
			require.NoError(t, err)
			require.ErrorIs(t, out.Fault, statement.ErrDealerFault)
		},
		"the accusation of another member": func(t *testing.T, x *rig, p map[uint32]*party) {
			_, err := p[1].member().Kept.Put(kept.Accusation, 3, []byte("the accusation of custodian 3, as this machine took it"))
			require.NoError(t, err)
		},
	} {
		for _, after := range []bool{false, true} {
			t.Run(fmt.Sprintf("%s (after it accepted: %v)", name, after), func(t *testing.T) {
				x := newRig(t)
				p := x.parties()
				p[1].takes(p[2].deal(p, 0), p[3].deal(p, 0))
				var before [][]byte
				if after {
					var err error
					before, err = p[1].member().Join()
					require.NoError(t, err)
					require.Len(t, before, 1)
				}
				shares, records := len(p[1].held()), len(p[1].redealt())
				fault(t, x, p)
				got, err := p[1].member().Join()
				require.ErrorIs(t, err, ErrStopped)
				require.Nil(t, got)
				require.Len(t, p[1].said(kept.Acceptance), len(before))
				require.Len(t, p[1].held(), shares, "what it holds, it holds")
				require.Len(t, p[1].redealt(), records)
			})
		}
	}
}

// What a machine cannot join here and now, with nobody shown wrong and
// nothing accepted.
func TestJoin_WhatItCannotJoinNow(t *testing.T) {
	type world struct {
		x     *rig
		p     map[uint32]*party
		dealt map[uint32][]byte
	}
	// tag is the tag of the key the machine under test offered a dealer for
	// the first generation its dealing deals.
	tag := func(t *testing.T, w world, dealer uint32) string {
		d, err := statement.ReadDealing(w.dealt[dealer])
		require.NoError(t, err)
		_, offered, ok := d.Offer(1, d.Generations[0].KeyID)
		require.True(t, ok)
		return escrow.KeyTag(offered)
	}
	for name, c := range map[string]struct {
		place uint32
		set   func(t *testing.T, w world, m *Member)
		is    error
		says  string
		// shares are the shares kept all the same: of the generations before
		// the one that could not be joined.
		shares int
	}{
		"a generation it has no record of any more": {1, func(t *testing.T, w world, m *Member) {
			m.Sharing = sealedOf(func(keyID string) (keyshare.Commitments, bool) {
				cm, ok := w.x.sharing(keyID)
				return cm, ok && keyID == w.x.kids[0]
			})
		}, ErrNotYet, "", 1},
		"no record of any generation": {1, func(t *testing.T, w world, m *Member) { m.Sharing = nil }, ErrNotYet, "", 0},
		"another record of the sentinel's than the dealings name, before the openings came": {1, func(t *testing.T, w world, m *Member) {
			m.Sharing = sealedOf(func(string) (keyshare.Commitments, bool) { return w.x.old[1], true })
		}, ErrNotYet, "the opening of the dealer in place 2 has not come", 0},
		"the key it offered a dealer is destroyed": {1, func(t *testing.T, w world, m *Member) {
			require.NoError(t, m.Kept.Spend(3, tag(t, w, 3), kept.WhyOver, w.x.clock.Now()))
		}, kept.ErrSpent, "", 0},
		"what it dealt itself is not kept": {2, func(t *testing.T, w world, m *Member) {
			require.NoError(t, m.Kept.DropOwn(statement.Digest(w.dealt[2])))
		}, kept.ErrNoShare, "", 0},
		"a share of another sharing of a key is kept in the re-dealing": {1, func(t *testing.T, w world, m *Member) {
			shares, cm, err := keyshare.Split(w.x.deks[0], 2, 3, rand.Reader)
			require.NoError(t, err)
			require.NoError(t, m.Kept.PutShare(w.x.kids[0], shares[0], cm))
		}, nil, "a share of another sharing of", 1},
		"an acceptance it keeps as its own, and is none": {1, func(t *testing.T, w world, m *Member) {
			_, err := m.Kept.Put(kept.Acceptance, 1, []byte("an acceptance"))
			require.NoError(t, err)
		}, nil, "an acceptance this machine keeps as its own:", 0},
		"an acceptance it keeps as its own, and is another machine's": {1, func(t *testing.T, w world, m *Member) {
			theirs, err := json.Marshal(statement.Acceptance{Head: statement.Head{Place: 3}, Redealing: w.x.r.ID()})
			require.NoError(t, err)
			_, err = m.Kept.Put(kept.Acceptance, 1, theirs)
			require.NoError(t, err)
		}, nil, "is another machine's, or of another re-dealing", 0},
		"an acceptance it keeps as its own, and is of another re-dealing": {1, func(t *testing.T, w world, m *Member) {
			elsewhere, err := json.Marshal(statement.Acceptance{Head: statement.Head{Place: 1}, Redealing: w.x.policy})
			require.NoError(t, err)
			_, err = m.Kept.Put(kept.Acceptance, 1, elsewhere)
			require.NoError(t, err)
		}, nil, "is another machine's, or of another re-dealing", 0},
		"a dealing kept as taken, and an opening of its dealer that names other sharings of what it deals": {1, func(t *testing.T, w world, m *Member) {
			_, err := m.Kept.Put(kept.Dealing, 2, w.x.opens(w.dealt[2], holding(w.x.kids[0], another(t))))
			require.NoError(t, err)
		}, nil, ", which its opening does not", 0},
		"two dealings of a dealer that deal one generation, both kept as taken": {1, func(t *testing.T, w world, m *Member) {
			_, err := m.Kept.Put(kept.Dealing, 2, w.x.party(2).deal(w.p, 1))
			require.NoError(t, err)
		}, nil, "two dealings of place 2 of which it takes one", 0},
	} {
		t.Run(name, func(t *testing.T) {
			x := newRig(t)
			w := world{x: x, p: x.parties()}
			w.dealt = map[uint32][]byte{2: w.p[2].deal(w.p, 0, 1), 3: w.p[3].deal(w.p, 0, 1)}
			w.p[1].takes(w.dealt[2], w.dealt[3])
			w.p[2].takes(w.dealt[3])
			q := w.p[c.place]
			m := q.member()
			c.set(t, w, &m)
			was := len(q.said(kept.Acceptance))
			var (
				got [][]byte
				err error
			)
			require.NotPanics(t, func() { got, err = m.Join() })
			require.Error(t, err)
			require.NotErrorIs(t, err, ErrStopped)
			if c.is != nil {
				require.ErrorIs(t, err, c.is)
			}
			require.ErrorContains(t, err, c.says)
			require.Nil(t, got)
			require.Len(t, q.said(kept.Acceptance), was)
			require.Empty(t, q.log)
			require.Len(t, q.held(), c.shares)
			require.Empty(t, q.said(kept.Refused), "nobody is shown wrong")
			require.Empty(t, q.said(kept.Accusation))
		})
	}

	// With the openings here, what the dealings name is held to the record
	// of the sentinel's that this machine has: where that is another, the
	// openings are accepted, and nothing of a generation is.
	z := newRig(t)
	zp := z.parties()
	two, three := zp[2].deal(zp, 0, 1), zp[3].deal(zp, 0, 1)
	zp[1].takes(two, three, z.opens(two), z.opens(three))
	other := zp[1].member()
	other.Sharing = sealedOf(func(string) (keyshare.Commitments, bool) { return z.old[1], true })
	z.agreeing(other, 2, 3)
	_, err := other.Join()
	require.ErrorContains(t, err, "the dealing of "+z.kids[0]+" by custodian-2 names the sharing")
	require.NotErrorIs(t, err, ErrNotYet)
	own := 0
	for _, s := range zp[1].said(kept.Acceptance) {
		if s.Place == 1 {
			own++
		}
	}
	require.Equal(t, 1, own, "of the openings")
	require.Empty(t, zp[1].held())
	require.Empty(t, zp[1].said(kept.Refused), "nobody is shown wrong")

	// The record of the generation comes: what was kept of the one before is
	// kept as it is, and the rest is joined and accepted.
	x := newRig(t)
	p := x.parties()
	p[1].takes(p[2].deal(p, 0, 1), p[3].deal(p, 0, 1))
	p[1].sharing = func(keyID string) (keyshare.Commitments, bool) {
		cm, ok := x.sharing(keyID)
		return cm, ok && keyID == x.kids[0]
	}
	_, err = p[1].member().Join()
	require.ErrorIs(t, err, ErrNotYet)
	require.ErrorContains(t, err, x.kids[1])
	p[1].sharing = nil
	got, err := p[1].member().Join()
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Len(t, p[1].held(), 2)
}

// What lies among the dealings a machine took and is none of them — no
// dealing, a dealing kept under another place than its dealer's, a dealing
// of another re-dealing — is nothing it joins from.
func TestJoin_JoinsOnlyFromWhatItTook(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	dealt := map[uint32][]byte{2: p[2].deal(p, 0, 1), 3: p[3].deal(p, 0, 1)}
	// The same custodians and the same generations in the re-dealing of the
	// next machine of the reserve: custodian 2's dealing there.
	y := *x
	y.machines = maps.Clone(x.machines)
	y.machines[1] = newMachine(t, "reserve-2", 1)
	y.r.Rank, y.r.To = 2, []statement.Seat{{Place: 1, ID: "reserve-2"}, {Place: 2, ID: "custodian-2"}, {Place: 3, ID: "custodian-3"}}
	require.NoError(t, y.r.Validate())
	elsewhere := y.party(2).deal(y.parties(), 0, 1)
	foreign, err := statement.ReadDealing(elsewhere)
	require.NoError(t, err)
	require.NotEqual(t, x.r.ID(), foreign.Redealing.ID())

	// And custodian 2's dealing here with the offers its first generation is
	// dealt by taken out: of that place, in this re-dealing, and not in the
	// form of one.
	var formless map[string]any
	require.NoError(t, json.Unmarshal(dealt[2], &formless))
	generations, ok := formless["generations"].([]any)
	require.True(t, ok)
	first, ok := generations[0].(map[string]any)
	require.True(t, ok)
	first["offers"] = []any{}
	offerless, err := json.Marshal(formless)
	require.NoError(t, err)
	_, err = statement.ReadDealing(offerless)
	require.ErrorContains(t, err, "the dealing of "+x.kids[0]+" carries 0 offers")

	for name, lies := range map[string]struct {
		place uint32
		raw   []byte
	}{
		"a dealing of that place that is not in the form of one": {2, offerless},
		"what is no dealing":                                   {2, []byte("what is no dealing")},
		"a dealing kept under another place than its own":      {3, dealt[2]},
		"a dealing of that dealer in another re-dealing":       {2, elsewhere},
		"what has the shape of a dealing of none, and is none": {2, []byte(`{"generations":[]}`)},
	} {
		q := p[1].copy()
		q.takes(dealt[3])
		_, err := q.member().Kept.Put(kept.Dealing, lies.place, lies.raw)
		require.NoError(t, err, name)
		got, err := q.member().Join()
		require.NoError(t, err, name)
		require.Empty(t, got, name)
		require.Empty(t, q.held(), name)
		require.Empty(t, q.log, name)
		// And beside what it did take, it is in nobody's way.
		q.takes(dealt[2])
		got, err = q.member().Join()
		require.NoError(t, err, name)
		require.Len(t, got, 1, name)
		a, err := statement.ParseAcceptance(got[0], statement.RedealingCheck{Check: x.check(1), Redealing: x.r})
		require.NoError(t, err, name)
		require.Equal(t, refs(dealt), a.Dealings, name)
	}
}

// What a machine joins it holds to its dealing again: a sub-share that lies
// among those it took and does not open, or does not check, joins into
// nothing — and shows nobody wrong, for the machine did not take it.
func TestJoin_HoldsWhatItJoinsToItsDealing(t *testing.T) {
	for name, c := range map[string]struct {
		spoil func(x *rig) func([]statement.GenerationDealing)
		says  string
		bad   bool
	}{
		"an envelope that does not open": {func(*rig) func([]statement.GenerationDealing) {
			return func(gens []statement.GenerationDealing) {
				gens[0].SubShares[0].Ciphertext = bytes.Clone(gens[0].SubShares[1].Ciphertext)
			}
		}, "a sub-share this machine took", false},
		"a sub-share of another dealing of the dealer's share": {func(x *rig) func([]statement.GenerationDealing) {
			return func(gens []statement.GenerationDealing) {
				// To the key member 1 offered dealer 2 for that generation.
				to, err := x.parts[1].member().Kept.Offer(2, x.kids[0], x.suite)
				require.NoError(x.t, err)
				subs, _, err := keyshare.Deal(x.shares[0][2], x.old[0], 2, []uint32{1, 2, 3}, rand.Reader)
				require.NoError(x.t, err)
				env, err := escrow.SealSubShare(subs[0], to, escrow.SubShareContext{Redealing: x.r.ID(), KeyID: x.kids[0], Sharing: x.old[0].ID(), Dealer: 2, Member: 1,
					Dealing: keyshare.Dealing{Dealer: 2, Fresh: gens[0].Fresh}.ID()})
				require.NoError(x.t, err)
				gens[0].SubShares[0] = env
			}
		}, "join the share of", true},
	} {
		x := newRig(t)
		p := x.parties()
		p[2].spoil = c.spoil(x)
		spoiled := p[2].deal(p, 0, 1)
		p[1].takes(p[3].deal(p, 0, 1))
		_, err := p[1].member().Kept.Put(kept.Dealing, 2, spoiled)
		require.NoError(t, err, name)
		got, err := p[1].member().Join()
		require.ErrorContains(t, err, c.says, name)
		var bad *keyshare.BadSubShareError
		require.Equal(t, c.bad, errors.As(err, &bad), name)
		require.NotErrorIs(t, err, ErrStopped, name)
		require.Nil(t, got, name)
		require.Empty(t, p[1].held(), name)
		require.Empty(t, p[1].said(kept.Acceptance), name)
		require.Empty(t, p[1].said(kept.Refused), name)
		require.Empty(t, p[1].said(kept.Accusation), name)
		require.Empty(t, p[1].log, name)
	}
}

// What a machine accepts it holds, dealing by dealing, to the sharing the
// generation is dealt anew from — the one the first dealer's dealing names,
// as the openings hold it —, whatever set of dealings it is given: a
// dealing of another dealer that names another sharing of the key is
// refused there too. No set the machine makes of what it took holds one:
// it holds such dealings apart (joints), and they show their dealer wrong
// when they come (Dealt). This is the last of the three.
func TestJoin_AcceptHoldsEveryDealingToTheSharingDealtAnew(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	dealt := map[uint32][]byte{2: p[2].deal(p, 0), 3: p[3].deal(p, 0)}
	p[1].takes(dealt[2], dealt[3])
	// Custodian 3's dealing, signed again, naming another sharing of the key.
	other := resigned(t, dealt[3], x.machines[3].key, func(m map[string]any) {
		m["generations"].([]any)[0].(map[string]any)["sharing"] = another(t).ID()
	})
	read := func(raw []byte) took {
		d, err := statement.ReadDealing(raw)
		require.NoError(t, err)
		tk := took{digest: statement.Digest(raw), d: d, deals: map[string]statement.GenerationDealing{}}
		for _, g := range d.Generations {
			tk.deals[g.KeyID] = g
		}
		return tk
	}
	j := joint{dealings: []took{read(dealt[2]), read(other)}, keyIDs: []string{x.kids[0]}}
	m := p[1].member()
	var err error
	require.NotPanics(t, func() { err = m.accept(j) })
	require.ErrorContains(t, err, "the dealing of "+x.kids[0]+" by place 3 names the sharing")
	require.Empty(t, p[1].said(kept.Acceptance))
	require.Empty(t, p[1].held())
}

// Nothing in the directory is taken on its word: a file that is not the
// statement its name says stops the machine, of whichever kind it is.
func TestJoin_AFileThatIsNotWhatItsNameSays(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	p[1].takes(p[2].deal(p, 0, 1), p[3].deal(p, 0, 1))
	for _, kind := range []kept.Kind{kept.Dealing, kept.Refused, kept.Accusation, kept.Acceptance} {
		q := p[1].copy()
		name := string(kind) + "-002-" + strings.Repeat("0", 64) + ".json"
		require.NoError(t, os.WriteFile(filepath.Join(q.dir, x.r.ID(), name), []byte("not what its name says"), 0o600))
		got, err := q.member().Join()
		require.ErrorContains(t, err, name+" is not the statement its name says", kind)
		require.NotErrorIs(t, err, ErrStopped, kind)
		require.Nil(t, got, kind)
		require.Empty(t, q.held(), kind)
		require.Empty(t, q.log, kind)
	}
}

// The store refuses what is to be written or wiped: the machine stops
// where it is, and goes on from there when the store takes it.
func TestJoin_TheStoreRefuses(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes where the mode of a directory forbids it")
	}
	x := newRig(t)
	p := x.parties()
	dealt := map[uint32][]byte{2: p[2].deal(p, 0, 1), 3: p[3].deal(p, 0, 1)}
	p[2].takes(dealt[3])
	dir := filepath.Join(p[2].dir, x.r.ID())
	t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
	refuses := func(refuse bool) {
		mode := os.FileMode(0o700)
		if refuse {
			mode = 0o500
		}
		require.NoError(t, os.Chmod(dir, mode))
	}

	// No share can be written: nothing is accepted.
	refuses(true)
	_, err := p[2].member().Join()
	require.ErrorContains(t, err, "keep the share of "+x.kids[0])
	require.Empty(t, p[2].held())
	require.Empty(t, p[2].said(kept.Acceptance))
	require.Empty(t, p[2].log)

	// The shares are kept, and the acceptance cannot be: it is not on the
	// log, and the caller does not have it.
	refuses(false)
	p[2].mute = true
	_, err = p[2].member().Join()
	require.ErrorContains(t, err, "the key does not sign")
	require.Len(t, p[2].held(), 2)
	p[2].mute = false
	refuses(true)
	got, err := p[2].member().Join()
	require.Error(t, err)
	require.Nil(t, got)
	require.Empty(t, p[2].said(kept.Acceptance))
	require.Empty(t, p[2].log)

	// The acceptance is kept and on the log, and what the dealer dealt itself
	// cannot be wiped: the caller does not have the acceptance until it is.
	refuses(false)
	p[2].broken = true
	_, err = p[2].member().Join()
	require.ErrorContains(t, err, "the audit log does not take the record")
	require.Len(t, p[2].said(kept.Acceptance), 1)
	p[2].broken = false
	refuses(true)
	got, err = p[2].member().Join()
	require.Error(t, err)
	require.Nil(t, got)
	require.Len(t, p[2].log, 1)
	refuses(false)
	got, err = p[2].member().Join()
	require.NoError(t, err)
	require.Len(t, got, 1)
	require.Len(t, p[2].log, 1)
	_, err = p[2].member().Kept.Own(statement.Digest(dealt[2]))
	require.ErrorIs(t, err, kept.ErrNoShare)
}
