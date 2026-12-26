// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package replace

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/kept"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// A custodian that holds a share and stays deals (ADR 0042, decision 8,
// "Re-dealing").
//
// It asks every other member of the new set for a key for its opening, and
// for a key for each generation it deals — one key for one envelope
// (finding A1-5) —, and takes each offer as the answer to a question of
// its own: under that member's signature and its TEE's report, for that
// generation, of a key of the family of the member's escrow key in the
// policy. With an offer of each for its opening it opens the re-dealing —
// a dealing that deals no generation and says that this machine deals in
// it — and then deals its share of each generation it holds: to every
// member of the new set, itself among them, a sub-share, each of the
// others' in an envelope to the key of that member's offer for that
// generation, which the generation carries. A dealing
// names at most statement.MaxGenerations generations and is of at most
// statement.MaxDealingBytes, so a custodian with more to deal deals in
// several.
//
// A dealing is kept, with the sub-shares this machine dealt itself, before
// it is on the log, and is on the log before the caller has it to send.
// Of what was drawn for a dealing that was never kept nothing has left the
// machine: after a restart the share is dealt anew, and once.

// The acts a KindKeySharesRedealt audit event of a dealer records.
const (
	// ActOpened: it opened the re-dealing, with a dealing of no generation.
	ActOpened = "opened"
	// ActDealt: it dealt its shares of the generations named.
	ActDealt = "dealt"
)

// ErrUnopened says that this machine has not opened the re-dealing, and
// deals nothing in it.
var ErrUnopened = errors.New("replace: this machine has not opened the re-dealing, and deals nothing in it")

// DealtGeneration is one generation of a DealtPayload: the genome key, the
// sharing of it that is replaced, and the ID of the dealer's fresh dealing
// of its share (keyshare.Dealing).
type DealtGeneration struct {
	Generation uint64 `json:"generation"`
	KeyID      string `json:"key_id"`
	Sharing    string `json:"sharing"`
	Fresh      string `json:"fresh"`
}

// DealtPayload is the JSON payload of a KindKeySharesRedealt audit event of
// a dealer: which dealing it made, and of which generations.
type DealtPayload struct {
	PolicySerial uint64 `json:"policy_serial"`
	PolicySHA256 string `json:"policy_sha256"`
	// Index is the place of the machine that records.
	Index     uint32 `json:"index"`
	Redealing string `json:"redealing"`
	// Act is ActOpened for the dealing that deals no generation, and
	// ActDealt for any other.
	Act string `json:"act"`
	// Dealing is the digest of the dealing, and Generations the keys whose
	// shares it deals, oldest first.
	Dealing     string            `json:"dealing"`
	Generations []DealtGeneration `json:"generations"`
	DealtAt     time.Time         `json:"dealt_at"`
}

// Bid is the offer of a member of the new set as this dealer took it
// (Member.Bid): the answer to a question of its own, for the key of one
// generation's envelope or of this dealer's opening.
type Bid struct {
	place uint32
	keyID string
	raw   []byte
	key   escrow.PublicKey
}

// Place is the place of the member whose offer it is.
func (b Bid) Place() uint32 { return b.place }

// KeyID is the genome key ID of the generation the offer is for; none for
// an offer for this dealer's opening.
func (b Bid) KeyID() string { return b.keyID }

// deals says whether this machine deals in the re-dealing: it holds a share
// of the set whose shares are dealt anew, and stays.
func (m Member) deals() error {
	if !seat(m.Redealing, m.Place) || !slices.ContainsFunc(m.Redealing.Dealers(), func(s statement.Seat) bool { return s.Place == m.Place }) {
		return fmt.Errorf("replace: the machine in place %d does not deal in this re-dealing: a custodian deals when it holds a share and stays", m.Place)
	}
	return nil
}

// Ask makes this machine's question to the member in a place of the new
// set, for a key to deal its sub-share of the generation of keyID to — for
// none, a key for its opening, which seals nothing. A key is asked for one
// envelope (finding A1-5). number is this machine's, new for every
// question: the offer that answers it names it, and answers no other. A
// machine that deals nothing more — a fault is on its record of the
// re-dealing, or another re-dealing of the set stands for it — asks
// nothing.
func (m Member) Ask(to uint32, keyID string, number []byte) ([]byte, error) {
	if err := m.deals(); err != nil {
		return nil, err
	}
	if err := m.stopped(); err != nil {
		return nil, err
	}
	if err := m.elsewhere(); err != nil {
		return nil, err
	}
	r := m.Redealing
	if to == m.Place || !seat(r, to) {
		return nil, fmt.Errorf("replace: no other member of this re-dealing's new set in place %d", to)
	}
	q, err := statement.SignQuestion(statement.Question{PolicySerial: r.PolicySerial, PolicySHA256: r.PolicySHA256,
		From: m.me(), SigningKey: statement.KeyDigest(m.Maker.Key), Place: m.Place, To: r.To[to-1].ID,
		About: statement.AboutOffer, Redealing: &r, KeyID: keyID, Number: number, At: m.Clock.Now().UTC()}, m.Maker.Key, m.Maker.Sign)
	if err != nil {
		return nil, err
	}
	return statement.EncodeQuestion(q)
}

// Bid takes the answer to a question of this machine's (Ask), as the
// question went and as the answer came: it is the offer of the member
// asked — under its signature and its TEE's report, for that question and
// this re-dealing, of a key of the family of its escrow key in the policy
// — or it is not taken. The question is held to this machine's own key: an
// offer is the answer to a question this machine signed, and to no one
// else's.
func (m Member) Bid(question, offer []byte) (Bid, error) {
	if err := m.deals(); err != nil {
		return Bid{}, err
	}
	r := m.Redealing
	peek, err := statement.PeekQuestion(question)
	if err != nil {
		return Bid{}, err
	}
	q, err := statement.ParseQuestion(question, statement.QuestionCheck{PolicySerial: r.PolicySerial, PolicySHA256: r.PolicySHA256,
		To: peek.To, From: m.me(), Place: m.Place, Key: m.Maker.Key})
	if err != nil {
		return Bid{}, err
	}
	if q.About != statement.AboutOffer || q.Redealing == nil || q.Redealing.ID() != r.ID() {
		return Bid{}, errors.New("replace: the question asked for no offer in this re-dealing")
	}
	var to uint32
	for _, s := range r.To {
		if s.ID == q.To && s.Place != m.Place {
			to = s.Place
		}
	}
	var (
		check statement.Check
		suite kms.Suite
		ok    bool
	)
	if m.Machines != nil && to != 0 {
		check, suite, ok = m.Machines(to)
	}
	if !ok {
		return Bid{}, fmt.Errorf("replace: the question was to %s, where this machine knows no other member of the new set", q.To)
	}
	_, key, err := statement.ParseOffer(offer, statement.AnswerCheck{Check: check, Question: q}, suite)
	if err != nil {
		return Bid{}, err
	}
	return Bid{place: to, keyID: q.KeyID, raw: bytes.Clone(offer), key: key}, nil
}

// offers puts the bids for the generation of keyID — for none, for the
// opening — in the order a dealing carries them: one of each other member
// of the new set, in the order of their places, with the key of each by
// place. Of two bids of one member for one generation the later counts.
func (m Member) offers(bids []Bid, keyID string) ([][]byte, map[uint32]escrow.PublicKey, error) {
	by := map[uint32]Bid{}
	for _, b := range bids {
		if b.raw == nil {
			return nil, nil, errors.New("replace: a bid that this machine did not take")
		}
		if b.keyID == keyID {
			by[b.place] = b
		}
	}
	what := "the opening"
	if keyID != "" {
		what = keyID
	}
	var out [][]byte
	keys := map[uint32]escrow.PublicKey{}
	for _, s := range m.Redealing.To {
		if s.Place == m.Place {
			continue
		}
		b, ok := by[s.Place]
		if !ok {
			return nil, nil, fmt.Errorf("replace: no offer of the member in place %d for %s: a dealing carries one of each other member of the new set for each generation, and its opening for none", s.Place, what)
		}
		out, keys[s.Place] = append(out, b.raw), b.key
	}
	return out, keys, nil
}

// mine is a dealing of this machine's own as it keeps it.
type mine struct {
	raw    []byte
	digest string
	d      statement.Dealing
}

// dealt reads this machine's own dealings in the re-dealing from where they
// are kept: the opening, when there is one, and the others in the order of
// the generations they begin with. One it keeps as its own and that is none
// stops the machine: it does not go on as if it had dealt nothing.
func (m Member) dealt() (*mine, []mine, error) {
	said, err := m.Kept.Said(kept.Dealing)
	if err != nil {
		return nil, nil, err
	}
	var (
		opening *mine
		rest    []mine
	)
	for _, s := range said {
		if s.Place != m.Place {
			continue
		}
		d, err := statement.ReadDealing(s.Raw)
		if err != nil {
			return nil, nil, fmt.Errorf("replace: a dealing this machine keeps as its own: %w", err)
		}
		if d.Place != m.Place || d.Redealing.ID() != m.Redealing.ID() {
			return nil, nil, errors.New("replace: a dealing this machine keeps as its own is another machine's, or of another re-dealing")
		}
		x := mine{raw: s.Raw, digest: s.Digest, d: d}
		if len(d.Generations) == 0 {
			opening = &x
			continue
		}
		rest = append(rest, x)
	}
	sort.Slice(rest, func(a, b int) bool {
		return statement.Order(rest[a].d.Generations[0].KeyID, rest[b].d.Generations[0].KeyID) < 0
	})
	return opening, rest, nil
}

// recordDealt puts a dealing of this machine's own on the log — once: one
// that is kept and comes to be recorded again, after a restart, is on the
// log already.
func (m Member) recordDealt(x mine) error {
	p := DealtPayload{PolicySerial: m.Redealing.PolicySerial, PolicySHA256: m.Redealing.PolicySHA256, Index: m.Place, Redealing: m.Redealing.ID(),
		Act: ActDealt, Dealing: x.digest, Generations: []DealtGeneration{}, DealtAt: x.d.At}
	if len(x.d.Generations) == 0 {
		p.Act = ActOpened
	}
	for _, g := range x.d.Generations {
		n, _ := bundle.GenerationOf(g.KeyID)
		p.Generations = append(p.Generations, DealtGeneration{Generation: n, KeyID: g.KeyID, Sharing: g.Sharing, Fresh: keyshare.Dealing{Dealer: m.Place, Fresh: g.Fresh}.ID()})
	}
	payload, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return m.Journal(func(events []audit_event.AuditEvent, emit func(audit_event.Kind, []byte) error) error {
		for _, e := range events {
			var was DealtPayload
			if e.Kind == audit_event.KindKeySharesRedealt && json.Unmarshal(e.Payload, &was) == nil && was.Dealing == x.digest {
				return nil
			}
		}
		return emit(audit_event.KindKeySharesRedealt, payload)
	})
}

// Open opens the re-dealing for this machine: by the offers it took of
// every other member of the new set it makes its dealing of no generation,
// keeps it, and puts it on the log. It returns the dealing, which the
// caller sends to every other member. A re-dealing is opened once: opened
// before, Open returns the opening this machine keeps, whatever bids it is
// given, with its record on the log.
//
// With a fault on this machine's record of the re-dealing it does nothing,
// and says ErrStopped; with another re-dealing of the set standing for it,
// ErrElsewhere.
func (m Member) Open(bids []Bid) ([]byte, error) {
	if err := m.deals(); err != nil {
		return nil, err
	}
	if err := m.stopped(); err != nil {
		return nil, err
	}
	h, _, rank, err := m.family()
	if err != nil {
		return nil, err
	}
	opening, _, err := m.dealt()
	if err != nil {
		return nil, err
	}
	if opening != nil {
		return opening.raw, m.recordDealt(*opening)
	}
	if err := h.MayOpen(rank); err != nil {
		return nil, refused(err)
	}
	offers, _, err := m.offers(bids, "")
	if err != nil {
		return nil, err
	}
	// Which sharings it holds a share of, it says now: a generation is
	// dealt anew from the newest that every dealer holds a share of
	// (replaces.go).
	var holds []statement.Holding
	if m.Holds != nil {
		if holds, err = m.Holds(); err != nil {
			return nil, err
		}
	}
	raw, err := m.Maker.Open(m.Redealing, offers, holds, m.Clock.Now())
	if err != nil {
		return nil, err
	}
	x, err := m.keepDealt(raw, map[string]keyshare.SubShare{})
	if err != nil {
		return nil, err
	}
	return raw, m.recordDealt(x)
}

// keepDealt keeps a dealing this machine has just made, with the sub-shares
// it dealt itself, and reads it as it is kept.
func (m Member) keepDealt(raw []byte, own map[string]keyshare.SubShare) (mine, error) {
	digest, err := m.Kept.Deal(raw, own)
	if err != nil {
		return mine{}, err
	}
	d, err := statement.ReadDealing(raw)
	if err != nil {
		return mine{}, err
	}
	return mine{raw: raw, digest: digest, d: d}, nil
}

// roomLeft is what a dealing keeps free beside its generations: its head,
// its maker's signature and the report of its TEE are of the size they are
// in the opening, give or take this much.
const roomLeft = 64 << 10

// besides is what a dealing of this dealer carries beside its generations,
// as its opening shows it: the opening less the offers of no generation and
// the sharings held that it carries, and a dealing of generations does not
// (each of its generations carries its own offers).
func besides(opening mine) (int, error) {
	offers, err := json.Marshal(opening.d.Offers)
	if err != nil {
		return 0, err
	}
	holds, err := json.Marshal(opening.d.Holds)
	if err != nil {
		return 0, err
	}
	return max(0, len(opening.raw)-len(offers)-len(holds)), nil
}

// plan divides the generations a dealer has dealt, in their order, into
// dealings: each of at most statement.MaxGenerations generations, and of at
// most statement.MaxDealingBytes with what a dealing of this dealer carries
// beside them (besides). Each generation counts as what it carries: its
// commitments, the offers of its key and its envelopes. It returns, for
// each dealing, the first generation of it and the one after its last.
func plan(gens []statement.GenerationDealing, beside int) ([][2]int, error) {
	room := statement.MaxDealingBytes - beside - roomLeft
	var (
		out   [][2]int
		from  int
		taken int
	)
	for i, g := range gens {
		body, err := json.Marshal(g)
		if err != nil {
			return nil, err
		}
		size := len(body) + 1 // and the comma before the next
		if size > room {
			return nil, fmt.Errorf("replace: the dealing of %s is of %d bytes, and a dealing of this dealer has room for %d", g.KeyID, size, room)
		}
		if i-from == statement.MaxGenerations || taken+size > room {
			out, from, taken = append(out, [2]int{from, i}), i, 0
		}
		taken += size
	}
	if from < len(gens) {
		out = append(out, [2]int{from, len(gens)})
	}
	return out, nil
}

// toDeal are the keys named that this machine still deals in the
// re-dealing, each once, in the order a statement names generations
// (statement.Order): oldest first, and two of one number by their keys —
// those not dealt here before, and of its own to deal.
func (m Member) toDeal(h *redeal.Holder, rank int, keyIDs []string) ([]string, error) {
	var todo []string
	for _, keyID := range keyIDs {
		if _, ok := bundle.GenerationOf(keyID); !ok {
			return nil, fmt.Errorf("replace: %q names no genome key", keyID)
		}
		if h.Seen[rank].Dealt[keyID] || slices.Contains(todo, keyID) {
			continue
		}
		// A generation the sentinel dealt to the set this re-dealing leaves,
		// as that set, is none of its own (replaces.go): nothing is dealt of
		// it, and no offer is asked for it.
		if m.Sharing != nil {
			if s, held := m.Sharing(keyID); held && s.dealtTo(m.Redealing) {
				continue
			}
		}
		todo = append(todo, keyID)
	}
	slices.SortFunc(todo, statement.Order)
	return todo, nil
}

// Wants says which keys this machine, as a dealer, still asks each other
// member of the new set for: the key of its opening — for no generation —
// while it has not opened the re-dealing, and a key for each of the keys
// named that it still deals (toDeal), one for each envelope (finding
// A1-5). With a fault on its record of the re-dealing it wants none, and
// says ErrStopped; with another re-dealing of the set standing for it,
// ErrElsewhere.
func (m Member) Wants(keyIDs []string) ([]string, error) {
	if err := m.deals(); err != nil {
		return nil, err
	}
	if err := m.stopped(); err != nil {
		return nil, err
	}
	if err := m.elsewhere(); err != nil {
		return nil, err
	}
	h, _, rank, err := m.family()
	if err != nil {
		return nil, err
	}
	opening, _, err := m.dealt()
	if err != nil {
		return nil, err
	}
	var out []string
	if opening == nil {
		out = append(out, "")
	}
	todo, err := m.toDeal(h, rank, keyIDs)
	if err != nil {
		return nil, err
	}
	return append(out, todo...), nil
}

// Deal deals this machine's shares of the genome keys named: for each that
// it has not dealt in this re-dealing, its share — which Held gives — of
// the sharing dealt anew (replaces.go), to every member of the new set, by
// the offers it took. A generation its opening does not name it deals from
// the sharing the sentinel dealt, at once; one its opening names, from the
// newest sharing that every dealer holds a share of, once the opening of
// every dealer is here — whether that sharing is in force for this machine
// or not. A generation the sentinel dealt to the set this re-dealing deals
// to it does not deal, and asks no offer for: that set holds it already
// (replaces.go). It returns the dealings it made now, each kept with the
// sub-shares this machine dealt itself and on the log; the caller sends
// each to every other member. There are none when every key named is dealt
// already — a share is dealt once in a re-dealing — or is none of its own,
// and then no offers are needed either.
//
// It deals only in a re-dealing it has opened (ErrUnopened). With a fault
// on its record of the re-dealing it does nothing, and says ErrStopped;
// with another re-dealing of the set standing for it, ErrElsewhere. Any
// other error says what could not be dealt here and now, generation by
// generation — a key this machine has no record of yet, an opening that
// has not come, a share it does not hold, a generation of which the
// dealers hold no sharing in common (ErrNotHere) —, and nobody is shown
// wrong by it: what could be dealt is dealt and returned all the same.
func (m Member) Deal(bids []Bid, keyIDs []string) ([][]byte, error) {
	if err := m.deals(); err != nil {
		return nil, err
	}
	if err := m.stopped(); err != nil {
		return nil, err
	}
	h, _, rank, err := m.family()
	if err != nil {
		return nil, err
	}
	opening, _, err := m.dealt()
	if err != nil {
		return nil, err
	}
	if opening == nil {
		return nil, ErrUnopened
	}
	if m.Held == nil || m.Sharing == nil || m.Rand == nil {
		return nil, errors.New("replace: a machine that deals has its shares, the record of their sharings and a source of what a dealing draws")
	}
	todo, err := m.toDeal(h, rank, keyIDs)
	if err != nil {
		return nil, err
	}
	// With nothing left to deal no offer is asked for: a custodian that was
	// started again after it dealt holds none, and needs none.
	if len(todo) == 0 {
		return nil, nil
	}
	id, members := m.Redealing.ID(), make([]uint32, len(m.Redealing.To))
	for i, s := range m.Redealing.To {
		members[i] = s.Place
	}
	gens := make([]statement.GenerationDealing, 0, len(todo))
	own := make([]keyshare.SubShare, 0, len(todo))
	openings, err := m.openings()
	if err != nil {
		return nil, err
	}
	// What cannot be dealt now is said, generation by generation, and the
	// rest is dealt all the same.
	var later []error
	for _, keyID := range todo {
		// Each generation is dealt by the offers of its own key, and waits
		// for them: one that has not come is said, and the rest is dealt.
		offers, keys, err := m.offers(bids, keyID)
		if err != nil {
			later = append(later, err)
			continue
		}
		// What its opening names nothing of it holds by the sentinel's
		// sharing, whatever the other dealers hold; what it names is dealt
		// anew from the newest sharing they all hold a share of.
		var old keyshare.Commitments
		if len(opening.d.Held(keyID)) == 0 {
			old, err = m.sealed(keyID)
		} else {
			old, err = m.base(openings, keyID)
		}
		if err != nil {
			later = append(later, err)
			continue
		}
		share, err := m.Held(keyID, old.ID())
		if err != nil {
			later = append(later, fmt.Errorf("replace: this machine's share of %s in the sharing %.12s: %w", keyID, old.ID(), err))
			continue
		}
		if share.Index != m.Place {
			later = append(later, fmt.Errorf("replace: the share of %s is of place %d, and this machine's place is %d", keyID, share.Index, m.Place))
			continue
		}
		// What it is given as its share of that sharing is held to the
		// sharing before anything of it is dealt.
		if err := old.Check(share); err != nil {
			later = append(later, fmt.Errorf("replace: what this machine keeps as its share of %s in the sharing %.12s: %w", keyID, old.ID(), err))
			continue
		}
		// It holds the share of the sharing being replaced: the rules are
		// asked whether it may deal it here.
		h.Old[keyID] = true
		if err := h.MayDeal(rank, keyID); err != nil {
			return nil, refused(err)
		}
		subs, dealing, err := keyshare.Deal(share, old, m.Threshold, members, m.Rand)
		if err != nil {
			return nil, fmt.Errorf("replace: deal the share of %s: %w", keyID, err)
		}
		chain := m.chain(keyID)
		g := statement.GenerationDealing{KeyID: keyID, Sentinel: chain.Sentinel, Turn: chain.Turn, Sharing: old.ID(), Fresh: dealing.Fresh, Offers: offers}
		for _, ss := range subs {
			if ss.Index == m.Place {
				own = append(own, ss)
				continue
			}
			env, err := escrow.SealSubShare(ss, keys[ss.Index], escrow.SubShareContext{Redealing: id, KeyID: keyID, Sharing: g.Sharing, Dealer: m.Place, Member: ss.Index, Dealing: dealing.ID()})
			if err != nil {
				return nil, fmt.Errorf("replace: the sub-share of %s for the member in place %d: %w", keyID, ss.Index, err)
			}
			g.SubShares = append(g.SubShares, env)
		}
		gens = append(gens, g)
	}
	beside, err := besides(*opening)
	if err != nil {
		return nil, err
	}
	parts, err := plan(gens, beside)
	if err != nil {
		return nil, err
	}
	out := make([][]byte, 0, len(parts))
	for _, part := range parts {
		raw, err := m.Maker.Deal(m.Redealing, gens[part[0]:part[1]], m.Clock.Now())
		if err != nil {
			return nil, err
		}
		if len(raw) > statement.MaxDealingBytes {
			return nil, fmt.Errorf("replace: a dealing of %d bytes; one is at most %d", len(raw), statement.MaxDealingBytes)
		}
		mineOf := map[string]keyshare.SubShare{}
		for i := part[0]; i < part[1]; i++ {
			mineOf[gens[i].KeyID] = own[i]
		}
		x, err := m.keepDealt(raw, mineOf)
		if err != nil {
			return nil, err
		}
		if err := m.recordDealt(x); err != nil {
			return nil, err
		}
		out = append(out, raw)
	}
	return out, errors.Join(later...)
}

// Dealings returns this machine's dealings in the re-dealing as it keeps
// them, its opening first, each on the log: the caller sends each to every
// other member, again when it was sent before, which changes nothing for a
// member that has it. What a restart interrupted between the keeping of a
// dealing and its record is finished here.
func (m Member) Dealings() ([][]byte, error) {
	opening, rest, err := m.dealt()
	if err != nil {
		return nil, err
	}
	all := rest
	if opening != nil {
		all = append([]mine{*opening}, rest...)
	}
	out := make([][]byte, 0, len(all))
	for _, x := range all {
		if err := m.recordDealt(x); err != nil {
			return nil, err
		}
		out = append(out, x.raw)
	}
	return out, nil
}
