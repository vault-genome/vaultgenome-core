// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package replace is what one machine does in a re-dealing (ADR 0042,
// decision 8), act by act, on what it keeps where a restart finds it
// (internal/vault/redeal/kept).
//
// The statements are internal/vault/redeal/statement's, the arithmetic
// internal/genome/keyshare's, and the order in which re-dealings of one
// sharing may come to stand internal/vault/redeal's. What is here joins
// them into the acts of a machine. Every act is one a restart may fall
// into: what it decides is kept before anything follows from it, and what
// it gives the caller to send is on the machine's audit log first.
//
// A member of the new set — the machine that comes in, or a custodian that
// stays — is asked for a key by each dealer, and is dealt to. Of a dealing
// it comes to one of four things, and to no fifth:
//
//   - It takes it: the dealing is its dealer's, the envelope of each
//     generation for this machine opens with the key it offered that
//     dealer for that generation, and every sub-share checks against the
//     dealer's commitments and the sharing the machine holds for that
//     generation. The dealing is kept, and the offered keys stay until the
//     machine joins: it opens its envelopes again then.
//   - It accuses: an envelope does not open, or a sub-share does not
//     check. It gives up the key it offered that dealer for that
//     generation — one key, which opens that envelope and no other
//     (finding A1-5) —, and whoever reads the dealing and the accusation
//     finds who is wrong (statement.Dispute). The dealing is kept apart
//     from those it took.
//   - It records that the dealing shows its dealer wrong: by itself
//     (statement.ErrDealerFault); together with another dealing of that
//     dealer which this machine keeps — a custodian deals its share of a
//     generation once, and of a generation its opening names it deals one
//     of the sharings named —; or against the sentinel's record, with the
//     dealer's opening: it names, for a generation the opening does not
//     name, another sharing than the one the sentinel dealt, or deals anew
//     a sharing that the opening names and that is of another key.
//   - It takes nothing and says why: the dealing is not its dealer's, or
//     could not be checked here and now; it is dealt by an offer whose key
//     this machine does not hold; or it names a generation the machine has
//     no record of yet, or a sharing of which its dealer's opening, which
//     has not come, is to say whether the dealer holds a share. Nothing is
//     shown by any of these, and none of them is held against anybody.
//
// A custodian that stays deals as well (deal.go): it asks each other member
// for a key, opens the re-dealing by their offers, and deals its share of
// each generation it holds, to every member of the new set and to itself.
//
// The accusation of another member it judges, by the accusation and the
// dealing alone, and names on its log whichever of the two is wrong
// (judge.go).
//
// What it took it joins, and what it holds then it accepts (join.go): for
// every generation that each dealer has dealt, its share of the new
// sharing, kept, and its acceptance of the dealings the shares are joined
// from. With a fault on its record of the re-dealing it accepts nothing of
// it.
//
// The acts of a machine are done one after another: the caller does not
// have two of them run at once.
package replace

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/kept"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// What a member takes nothing of, with nobody shown wrong.
var (
	// ErrNotMine: the dealing is dealt, for this machine, by an offer whose
	// key it does not hold — one it never made, or one whose key it has
	// destroyed.
	ErrNotMine = errors.New("replace: the dealing is not dealt by an offer whose key this machine holds")
	// ErrNotYet: the dealing names a generation whose sharing this machine
	// has no record of yet — the sentinel's record of the generation, or
	// the opening of its dealer.
	ErrNotYet = errors.New("replace: the dealing names a generation this machine has no record of yet")
	// ErrNotHere: the generation is not dealt anew in this re-dealing. Its
	// dealers hold no share of one sharing of it in common, by what their
	// openings say: it stays with those who hold it.
	ErrNotHere = errors.New("replace: the generation is not dealt anew in this re-dealing")
)

// Member is one machine's part in a re-dealing as a member of the set it
// deals to.
type Member struct {
	// Redealing is the re-dealing, Place this machine's place in the set
	// it deals to, and Threshold the threshold of the new sharings: the
	// policy's.
	Redealing statement.Redealing
	Place     uint32
	Threshold int
	// Suite is the KEM suite of this machine's escrow key in the policy:
	// the keys it offers are of its family.
	Suite kms.Suite
	// Maker makes this machine's statements: under its signing key, on
	// its TEE.
	Maker statement.Maker
	// Machines gives, for a place of the new set, what the statements of
	// the machine there are held to and the KEM suite of its escrow key.
	Machines func(place uint32) (statement.Check, kms.Suite, bool)
	// Sharing gives what the sentinel's record of a genome key's generation
	// says, when this machine holds it: the commitments of the sharing the
	// sentinel dealt, and the set it dealt it to. The record is held to the
	// sentinel's key and its chip as the policy names them. It is one
	// sharing for every reader, and what a re-dealing deals anew of a
	// generation that no opening names — unless the set it was dealt to is
	// the one the re-dealing deals to (replaces.go).
	Sharing func(keyID string) (Sealed, bool)
	// Chain gives the chain a genome key's generation is of — by the ID of
	// the sentinel that sealed it and, under a policy that names a fleet,
	// the turn it was sealed in — as this machine's own log has it: none
	// when its log says nothing of the generation, and none from a nil
	// Chain. The record of a share it took from a sentinel names that
	// sentinel and that turn, and its records of the re-dealings since name
	// the chain again. It is what the machine's dealing names for a
	// generation (statement.GenerationDealing.Sentinel and Turn), and what
	// its records of its shares in the re-dealing name (RedealtGeneration;
	// chains).
	Chain func(keyID string) Chain
	// Holds gives the sharings this machine holds a checked share of, for
	// every generation of which it holds a share of a sharing that a
	// re-dealing made: the one in force for it, and those it has joined in
	// the re-dealings that stand for it and that are not in force yet — the
	// generations oldest first, the sharings of each in the order they
	// were made, each with its commitments. It is what its opening says
	// (replaces.go). Held gives its share of a genome key in one of them,
	// or in the sharing the sentinel dealt, by the sharing's ID: what a
	// custodian that deals, deals (deal.go), held to the commitments of
	// that sharing before anything is dealt of it. Rand is the source of
	// what a dealing draws, a cryptographic one. A machine that only comes
	// in has none of the three.
	Held  func(keyID, sharing string) (keyshare.Share, error)
	Holds func() ([]statement.Holding, error)
	Rand  io.Reader
	// Kept is what this machine keeps of the re-dealing, and Others what it
	// keeps of every other re-dealing of the same set: the rules for more
	// than one re-dealing (internal/vault/redeal) are of the set.
	Kept   *kept.Redealing
	Others []*kept.Redealing
	// Earlier is what this machine keeps of the re-dealings before this
	// one in its lineage: those by which the set whose shares are dealt
	// anew came to be. What it keeps there of a generation is destroyed
	// when the generation is in force here (stand.go): its share of the
	// sharing replaced, and a share it made there of a sharing that never
	// came in force for it — which could come in force no more, the
	// generation being held by a later set. A share that the sentinel
	// dealt is in an envelope to a key of the custodian's, and goes with
	// that key, by the custodian's keeper.
	Earlier []*kept.Redealing
	// Journal has act run with what is on the machine's audit log and with
	// the way to append to it, as one: what act finds there and what it
	// appends are of one moment. A fault is on the log once, however often
	// the statement that shows it comes.
	Journal func(act func(events []audit_event.AuditEvent, emit func(audit_event.Kind, []byte) error) error) error
	Clock   shared_time.Clock
}

// FaultPayload is the JSON payload of a KindCustodyFault audit event of a
// re-dealing: which machine is shown wrong, by which statements as this
// machine keeps them, and why.
type FaultPayload struct {
	PolicySerial uint64 `json:"policy_serial"`
	PolicySHA256 string `json:"policy_sha256"`
	// Index is the place of the machine that records.
	Index     uint32 `json:"index"`
	Redealing string `json:"redealing"`
	// Wrong and WrongMachine are the place and the signing key ID of the
	// machine shown wrong, and AsDealer says whether it is as a dealer:
	// otherwise as a member that accused.
	Wrong        uint32 `json:"wrong"`
	WrongMachine string `json:"wrong_machine"`
	AsDealer     bool   `json:"as_dealer"`
	// Dealing is the digest of the dealing, Accusation that of the
	// accusation when there is one, and With that of the earlier dealing of
	// the same dealer when it is the two together that show it wrong.
	Dealing    string    `json:"dealing"`
	Accusation string    `json:"accusation,omitempty"`
	With       string    `json:"with,omitempty"`
	Reason     string    `json:"reason"`
	FoundAt    time.Time `json:"found_at"`
}

// Chain is the chain a genome key's generation is of: the ID of the
// sentinel that sealed it, and — under a policy that names a fleet — the
// turn of the ring it was sealed in (ADR 0044, decision 2). A server may be
// the primary of more than one turn under one sentinel key, and what it seals
// in each is a chain of its own; a turn has one, under every policy the ring
// is in it under.
// The zero Chain is none.
type Chain struct {
	Sentinel string
	Turn     *uint64
}

// Named says whether the chain is one: a sentinel's.
func (c Chain) Named() bool { return c.Sentinel != "" }

// Same says whether c and o are one chain: the same sentinel, in the same
// turn or in none.
func (c Chain) Same(o Chain) bool {
	if c.Sentinel != o.Sentinel || (c.Turn == nil) != (o.Turn == nil) {
		return false
	}
	return c.Turn == nil || *c.Turn == *o.Turn
}

// chain is the chain a genome key's generation is of, as this machine's own
// log has it (Chain).
func (m Member) chain(keyID string) Chain {
	if m.Chain == nil {
		return Chain{}
	}
	return m.Chain(keyID)
}

// chains gives the chain each generation of an acceptance of this machine's
// is of, by the ID of its sentinel and its turn: what the machine's records
// of its shares in the re-dealing name for it (RedealtGeneration), and what
// its keeper's count then goes by. The machine's own log says first (Chain).
// Of a generation its log says nothing of — it comes to hold it by this
// re-dealing — the dealers say: each names the chain in its dealing, from
// its own log, and the machine takes it when every dealing the acceptance
// is of names one, and all the same — the same sentinel, in the same turn.
// Its share is joined from all of them, as many as the threshold: a chain
// they name with one voice is named by an honest dealer while fewer than
// the threshold are not. Where one names none, or two name two, the machine
// names none: the generation is counted by nobody on it, and its share
// stays (failover.Keeper).
func (m Member) chains(a statement.Acceptance) (map[string]Chain, error) {
	out := map[string]Chain{}
	var named map[string][]Chain
	for _, g := range a.Generations {
		if own := m.chain(g.KeyID); own.Named() {
			out[g.KeyID] = own
			continue
		}
		if named == nil {
			var err error
			if named, err = m.named(a); err != nil {
				return nil, err
			}
		}
		// Every dealing the acceptance is of, and one at least: each names
		// what the first names. What they all leave unnamed stays so.
		of := named[g.KeyID]
		if len(of) > 0 && len(of) == len(a.Dealings) && of[0].Named() && !slices.ContainsFunc(of, func(c Chain) bool { return !c.Same(of[0]) }) {
			out[g.KeyID] = of[0]
		}
	}
	return out, nil
}

// named gives, for each generation, the chain that each dealing an
// acceptance is of names for it, as this machine keeps those dealings: one
// entry for each dealing that deals the generation.
func (m Member) named(a statement.Acceptance) (map[string][]Chain, error) {
	said, err := m.Kept.Said(kept.Dealing)
	if err != nil {
		return nil, err
	}
	out := map[string][]Chain{}
	for _, ref := range a.Dealings {
		for _, s := range said {
			if s.Digest != ref.SHA256 {
				continue
			}
			d, err := statement.ReadDealing(s.Raw)
			if err != nil {
				return nil, fmt.Errorf("replace: a dealing this machine keeps, of place %d: %w", ref.Place, err)
			}
			for _, g := range d.Generations {
				out[g.KeyID] = append(out[g.KeyID], Chain{Sentinel: g.Sentinel, Turn: g.Turn})
			}
			break
		}
	}
	return out, nil
}

// seated is a machine of the new set as far as an offer that a dealing
// carries is held to it.
func (m Member) seated(place uint32) (statement.Seated, bool) {
	c, suite, ok := m.Machines(place)
	return statement.Seated{Key: c.Key, Suite: suite}, ok
}

// Offer answers a dealer's question for a key, which the caller has taken
// as that dealer's (statement.ParseQuestion): with the key this machine
// holds for that dealer in this re-dealing for the generation the question
// names — or for the dealer's opening —, made now when it holds none. The
// key is sealed and kept before the answer exists. A machine for which
// another re-dealing of the set stands offers none.
func (m Member) Offer(q statement.Question) ([]byte, error) {
	if q.About != statement.AboutOffer || q.Redealing == nil || q.Redealing.ID() != m.Redealing.ID() {
		return nil, errors.New("replace: the question asks for no offer in this re-dealing")
	}
	if err := m.elsewhere(); err != nil {
		return nil, err
	}
	key, err := m.Kept.Offer(q.Place, q.KeyID, m.Suite)
	if err != nil {
		return nil, err
	}
	return m.Maker.AnswerOffer(q, key, m.Clock.Now())
}

// Outcome is what a member came to of a dealing it did not refuse.
type Outcome struct {
	// Dealer is the place of the dealer, and Digest the digest of the
	// dealing.
	Dealer uint32
	Digest string
	// Accusation is this machine's accusation of the dealer, to send to
	// every member: a sub-share did not open, or did not check. It is
	// kept, and on the log.
	Accusation []byte
	// Fault says that the dealing shows its dealer wrong — by itself,
	// with an earlier dealing of the same dealer, whose digest is With, or
	// against the sentinel's record this machine holds; it is on the log.
	Fault error
	With  string
}

// Taken says whether the dealing was taken: kept, with every sub-share for
// this machine opened and checked.
func (o Outcome) Taken() bool { return o.Accusation == nil && o.Fault == nil }

// dealer reads, from a dealing as it came, the place its maker says it
// deals from: so that the dealing can be held to the machine the policy
// has there. Nothing of it is believed.
func dealer(raw []byte) (uint32, error) {
	if len(raw) > statement.MaxDealingBytes {
		return 0, fmt.Errorf("replace: a dealing of %d bytes; one is at most %d", len(raw), statement.MaxDealingBytes)
	}
	var head struct {
		Place uint32 `json:"place"`
	}
	if err := json.Unmarshal(raw, &head); err != nil {
		return 0, fmt.Errorf("replace: a dealing: %w", err)
	}
	return head.Place, nil
}

// Dealt is what this machine does with a dealing as it came. An error
// says that it took nothing and nobody is shown wrong; the Outcome
// otherwise says which of the three it came to.
//
// A dealing that comes again comes to what it came to before, and to
// nothing more: a dealing this machine took is taken, whatever came after
// it; one it accused gives the accusation it keeps; one that showed a
// fault shows the fault that is on the log — or that is kept until it is
// (kept.Fault), and is put there then. What a dealing came to lies with it
// where it is kept, and is not asked of the dealing again.
func (m Member) Dealt(raw []byte) (Outcome, error) {
	place, err := dealer(raw)
	if err != nil {
		return Outcome{}, err
	}
	var check statement.Check
	ok := false
	if m.Machines != nil {
		check, _, ok = m.Machines(place)
	}
	if !ok || place == m.Place || !seat(m.Redealing, place) {
		return Outcome{}, fmt.Errorf("replace: a dealing of place %d, where no other machine of this re-dealing deals to this one", place)
	}
	out := Outcome{Dealer: place, Digest: statement.Digest(raw)}
	taken, err := m.Kept.Said(kept.Dealing)
	if err != nil {
		return Outcome{}, err
	}
	refused, err := m.Kept.Said(kept.Refused)
	if err != nil {
		return Outcome{}, err
	}
	if has(taken, place, out.Digest) {
		return out, nil
	}
	if has(refused, place, out.Digest) {
		if before, known, err := m.before(out); err != nil || known {
			return before, err
		}
		// Kept as the dealing another member accused (Accused), and
		// nothing of this machine's own of it is kept or on the log: it is
		// checked below as any dealing that comes.
	}
	d, err := statement.ParseDealing(raw, statement.DealingCheck{Check: check, Redealing: m.Redealing, Threshold: m.Threshold, Members: m.seated})
	switch {
	case errors.Is(err, statement.ErrDealerFault):
		out.Fault = err
		return m.fault(out, raw)
	case err != nil:
		return Outcome{}, err
	}
	// A custodian deals its share of a generation once, and of a generation
	// its opening names it deals one of the sharings named: this dealing
	// and another of the same dealer that this machine keeps — one it took,
	// or one it did not — may together show the dealer wrong, whichever of
	// the two came first.
	for _, s := range append(taken, refused...) {
		was, err := statement.ReadDealing(s.Raw)
		if err != nil || s.Digest == out.Digest {
			continue
		}
		err = statement.Twice(was, d)
		switch {
		case errors.Is(err, statement.ErrDealerFault):
		case len(was.Generations) == 0:
			err = statement.Opened(was, d)
		case len(d.Generations) == 0:
			err = statement.Opened(d, was)
		}
		if errors.Is(err, statement.ErrDealerFault) {
			out.Fault, out.With = err, s.Digest
			return m.fault(out, raw)
		}
	}
	// A generation the sentinel dealt to the set this re-dealing leaves, as
	// that set, is none of its own to deal (replaces.go): the dealing and the
	// sentinel's record show the dealer wrong by themselves, whatever else it
	// says.
	if m.Sharing != nil {
		for _, g := range d.Generations {
			if s, held := m.Sharing(g.KeyID); held && s.dealtTo(m.Redealing) {
				out.Fault = fmt.Errorf("replace: %s deals %s anew in a re-dealing to the set the sentinel dealt it to, which holds it already", m.Redealing.To[place-1].ID, g.KeyID)
				return m.fault(out, raw)
			}
		}
	}
	// The keys it offered the dealer — one for each generation the dealing
	// deals, or the one of its opening —, each held before anything is
	// opened: a dealing by a key this machine never offered that dealer
	// for that generation, or destroyed, is not its own.
	keyIDs := []string{""}
	if len(d.Generations) > 0 {
		keyIDs = keyIDs[:0]
		for _, g := range d.Generations {
			keyIDs = append(keyIDs, g.KeyID)
		}
	}
	keys := map[string]*escrow.PrivateKey{}
	defer func() {
		for _, k := range keys {
			k.Clear()
		}
	}()
	for _, keyID := range keyIDs {
		_, offered, _ := d.Offer(m.Place, keyID)
		key, err := m.Kept.Offered(place, keyID, escrow.KeyTag(offered))
		switch {
		case errors.Is(err, kept.ErrNotOffered) || errors.Is(err, kept.ErrSpent):
			return Outcome{}, fmt.Errorf("%w: %w", ErrNotMine, err)
		case err != nil:
			return Outcome{}, err
		}
		keys[keyID] = key
	}
	// The sharing each generation is dealt anew from, before anything is
	// opened: one this machine has no record of is none it can check. Of a
	// generation its opening names, the dealer deals one of the sharings
	// named, and was held to that above; of one it does not name, what the
	// sentinel dealt, which is one sharing for whoever reads its record.
	openings, err := m.openings()
	if err != nil {
		return Outcome{}, err
	}
	id := m.Redealing.ID()
	sharings := make([]keyshare.Commitments, len(d.Generations))
	for i, g := range d.Generations {
		cm, wrong, err := m.anew(openings, place, g.KeyID, g.Sharing)
		if err != nil {
			return Outcome{}, err
		}
		if wrong != nil {
			// It is the dealer's opening that the dealing is held to, with
			// the sentinel's record.
			out.Fault, out.With = wrong, openings[place].digest
			return m.fault(out, raw)
		}
		sharings[i] = cm
	}
	for i, g := range d.Generations {
		dealt := keyshare.Dealing{Dealer: place, Fresh: g.Fresh}
		where := escrow.SubShareContext{Redealing: id, KeyID: g.KeyID, Sharing: g.Sharing, Dealer: place, Member: m.Place, Dealing: dealt.ID()}
		for _, env := range g.SubShares {
			if env.Member != m.Place {
				continue
			}
			ss, err := env.Open(keys[g.KeyID], where)
			if err == nil {
				err = dealt.Check(sharings[i], ss)
			}
			if err != nil {
				return m.accuse(out, raw, g.KeyID, keys[g.KeyID], fmt.Errorf("the sub-share of %s: %w", g.KeyID, err))
			}
		}
	}
	if _, err := m.Kept.Put(kept.Dealing, place, raw); err != nil {
		return Outcome{}, err
	}
	return out, nil
}

// has says whether a statement of the machine in a place is among those
// kept: by its digest, which is of its bytes, as that machine's.
func has(said []kept.Statement, place uint32, digest string) bool {
	for _, s := range said {
		if s.Place == place && s.Digest == digest {
			return true
		}
	}
	return false
}

// before says what a dealing that this machine did not take came to when
// it came before: what it keeps of the fault the dealing showed, which is
// then finished (finish); the accusation it keeps of it; or the fault that
// is on the log. None of them: the dealing is kept as one another member
// accused (Accused).
func (m Member) before(out Outcome) (Outcome, bool, error) {
	faults, err := m.Kept.Faults()
	if err != nil {
		return Outcome{}, false, err
	}
	for _, f := range faults {
		if f.Dealer != out.Dealer || f.Dealing != out.Digest {
			continue
		}
		if err := m.finish(f); err != nil {
			return Outcome{}, false, err
		}
		if len(f.Accusation) > 0 {
			out.Accusation = f.Accusation
			return out, true, nil
		}
		var p FaultPayload
		if err := json.Unmarshal(f.Record, &p); err != nil {
			return Outcome{}, false, fmt.Errorf("replace: the fault this machine keeps of a dealing: %w", err)
		}
		out.Fault, out.With = errors.New(p.Reason), p.With
		return out, true, nil
	}
	accusations, err := m.Kept.Said(kept.Accusation)
	if err != nil {
		return Outcome{}, false, err
	}
	for _, s := range accusations {
		var a statement.Accusation
		if s.Place == m.Place && json.Unmarshal(s.Raw, &a) == nil && a.Dealing == out.Digest {
			out.Accusation = s.Raw
			return out, true, nil
		}
	}
	known := false
	err = m.Journal(func(events []audit_event.AuditEvent, _ func(audit_event.Kind, []byte) error) error {
		for _, e := range events {
			var have FaultPayload
			if e.Kind == audit_event.KindCustodyFault && json.Unmarshal(e.Payload, &have) == nil && have.Dealing == out.Digest {
				out.Fault, out.With, known = errors.New(have.Reason), have.With, true
			}
		}
		return nil
	})
	return out, known, err
}

// accuse makes this machine's accusation of the dealer, of the generation
// of keyID with the key it offered for it, and keeps it with what was
// found (pend), keeps the dealing as refused, and then does what follows
// (finish): the accusation kept, the fault on the log, the key it gave up
// destroyed — in that order. A restart, or a log that does not take the
// record, leaves the fault kept with the dealing, and Resume finishes.
func (m Member) accuse(out Outcome, raw []byte, keyID string, key *escrow.PrivateKey, why error) (Outcome, error) {
	accusation, err := m.Maker.Accuse(m.Redealing, out.Dealer, out.Digest, keyID, key, m.Clock.Now())
	if err != nil {
		return Outcome{}, err
	}
	out.Fault = why
	f, err := m.pend(out, accusation)
	if err != nil {
		return Outcome{}, err
	}
	if _, err := m.Kept.Put(kept.Refused, out.Dealer, raw); err != nil {
		return Outcome{}, err
	}
	if err := m.finish(f); err != nil {
		return Outcome{}, err
	}
	out.Accusation, out.Fault = accusation, nil
	return out, nil
}

// Resume finishes what a restart, or a log that did not take a record,
// left undone, and returns this machine's accusations as it keeps them:
// the caller sends each again, which changes nothing for a member that has
// it. What this machine found of a dealing is kept before anything else of
// it (kept.Fault), and taken off once all that follows it is done (finish):
// each it keeps whose dealing is kept is finished — the accusation kept,
// the fault on the log, the key given up destroyed —, and one whose dealing
// is not kept is taken off: the stop fell before anything else of it was
// kept, nothing of it left the machine, and the dealing is checked anew
// when it comes again (finding A2-5). What it keeps as its own accusation
// and is none stops it. The accusations of the other members are not read
// here: what a restart interrupted of those is finished by Judge
// (judge.go).
func (m Member) Resume() ([][]byte, error) {
	faults, err := m.Kept.Faults()
	if err != nil {
		return nil, err
	}
	// The dealings kept as refused — of each dealer as many as 65, of
	// 4 MiB each — are read only when a fault is kept.
	var refused []kept.Statement
	if len(faults) > 0 {
		if refused, err = m.Kept.Said(kept.Refused); err != nil {
			return nil, err
		}
	}
	for _, f := range faults {
		if !has(refused, f.Dealer, f.Dealing) {
			if err := m.Kept.DropFault(f.Dealer, f.Dealing); err != nil {
				return nil, err
			}
			continue
		}
		if err := m.finish(f); err != nil {
			return nil, err
		}
	}
	said, err := m.Kept.Said(kept.Accusation)
	if err != nil {
		return nil, err
	}
	var out [][]byte
	for _, s := range said {
		if s.Place != m.Place {
			continue
		}
		a, _, err := givenUp(s.Raw)
		if err != nil {
			return nil, err
		}
		if !seat(m.Redealing, a.Dealer) {
			return nil, fmt.Errorf("replace: an accusation this machine keeps as its own is of place %d", a.Dealer)
		}
		out = append(out, s.Raw)
	}
	return out, nil
}

// givenUp reads an accusation of this machine's own, with the tag of the
// key it gives up.
func givenUp(raw []byte) (statement.Accusation, string, error) {
	var a statement.Accusation
	if err := json.Unmarshal(raw, &a); err != nil {
		return statement.Accusation{}, "", fmt.Errorf("replace: an accusation this machine keeps as its own: %w", err)
	}
	given, err := escrow.ParsePrivate(a.Key)
	if err != nil {
		return statement.Accusation{}, "", fmt.Errorf("replace: an accusation this machine keeps as its own: %w", err)
	}
	defer given.Clear()
	return a, escrow.KeyTag(given.PublicKey()), nil
}

// seat says whether a place is one of the re-dealing's new set.
func seat(r statement.Redealing, place uint32) bool {
	return place >= 1 && int(place) <= len(r.To)
}

// fault keeps what a dealing shows of its dealer (pend), then the dealing
// as refused, and then does what follows (finish) — in that order: a
// restart, or a log that does not take the record, leaves the fault kept
// with the dealing, and the machine's next turn puts it on the log
// (Resume). It is on the log once: a dealing is one dealer's, in one
// re-dealing, and what this machine found of it is on its log already when
// the dealing comes again.
func (m Member) fault(out Outcome, dealing []byte) (Outcome, error) {
	f, err := m.pend(out, nil)
	if err != nil {
		return Outcome{}, err
	}
	if _, err := m.Kept.Put(kept.Refused, out.Dealer, dealing); err != nil {
		return Outcome{}, err
	}
	if err := m.finish(f); err != nil {
		return Outcome{}, err
	}
	return out, nil
}

// pend keeps what this machine found of a dealing before anything else of
// it (kept.Fault): the record by which the fault is on the log, and the
// accusation, when the machine makes one.
func (m Member) pend(out Outcome, accusation []byte) (kept.Fault, error) {
	p := FaultPayload{PolicySerial: m.Redealing.PolicySerial, PolicySHA256: m.Redealing.PolicySHA256, Index: m.Place, Redealing: m.Redealing.ID(),
		Wrong: out.Dealer, WrongMachine: m.Redealing.To[out.Dealer-1].ID, AsDealer: true, Dealing: out.Digest, With: out.With, Reason: out.Fault.Error(), FoundAt: m.Clock.Now().UTC()}
	if accusation != nil {
		p.Accusation = statement.Digest(accusation)
	}
	payload, err := json.Marshal(p)
	if err != nil {
		return kept.Fault{}, err
	}
	f := kept.Fault{Dealer: out.Dealer, Dealing: out.Digest, Record: payload, Accusation: accusation}
	if err := m.Kept.PutFault(f); err != nil {
		return kept.Fault{}, err
	}
	return f, nil
}

// finish does what follows a fault kept with its dealing: the accusation
// kept, when the machine makes one; the fault on the log, unless the record
// of that finding is there — of that dealing, by that accusation or by
// none: a verdict on another member's accusation of the dealing is another
// record (judge.go); the key the accusation gives up destroyed; and the
// fault taken off — in that order, each changing nothing when it was done
// before.
func (m Member) finish(f kept.Fault) error {
	accused := ""
	if len(f.Accusation) > 0 {
		accused = statement.Digest(f.Accusation)
		if _, err := m.Kept.Put(kept.Accusation, m.Place, f.Accusation); err != nil {
			return err
		}
	}
	err := m.Journal(func(events []audit_event.AuditEvent, emit func(audit_event.Kind, []byte) error) error {
		for _, e := range events {
			var have FaultPayload
			if e.Kind == audit_event.KindCustodyFault && json.Unmarshal(e.Payload, &have) == nil && have.Dealing == f.Dealing && have.Accusation == accused {
				return nil
			}
		}
		return emit(audit_event.KindCustodyFault, f.Record)
	})
	if err != nil {
		return err
	}
	if len(f.Accusation) > 0 {
		_, tag, err := givenUp(f.Accusation)
		if err != nil {
			return err
		}
		// A key destroyed so long ago that its record is no longer kept is
		// one this machine offered no more (kept.MaxSpentKept).
		if err := m.Kept.Spend(f.Dealer, tag, kept.WhyGivenUp, m.Clock.Now()); err != nil && !errors.Is(err, kept.ErrNotOffered) {
			return err
		}
	}
	return m.Kept.DropFault(f.Dealer, f.Dealing)
}
