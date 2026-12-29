// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package statement

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// What the members of a re-dealing say of it (ADR 0042, decision 8), each
// under its signing key and its chip's report as an answer is. A dealer's
// dealing: its commitments to a fresh dealing of its own share of each
// generation, and each sub-share in an envelope to the key the member
// offered for it — in one statement that carries those offers as they
// came. A member's acceptance: that it holds its share of each new
// sharing, checked, naming the dealings it was joined from and the new
// commitments. And a member's record that it has put the new shares in
// force, naming the acceptances of all the members: the certificate it
// went by.
//
// These carry no asker's number: they are read by every member, by the
// sentinel and by whoever audits. What makes a dealing one of this
// re-dealing and no replay is what it carries — the offers, each made in
// this re-dealing, to this dealer, to a number of the dealer's own.
//
// A dealing carries the offers, and does not only name them, so that
// whoever reads it can hold every envelope to a key its member signed for:
// a dealing with an offer nobody made is refused by all who read it, and
// by its own bytes shows who made it. Had it named the offers by digest, a
// member dealt to by an offer that is not its own could say so and show
// nothing.

// The schemas of what is said in a re-dealing.
const (
	DealingSchema    = "vault-genome/custody-dealing/v1"
	AcceptanceSchema = "vault-genome/custody-acceptance/v1"
	InForceSchema    = "vault-genome/custody-in-force/v1"
)

// Bounds of a re-dealing's statements.
const (
	// MaxGenerations bounds the generations one re-dealing deals anew.
	MaxGenerations = 64
	// MaxDealingBytes bounds a dealing: for each generation the dealer's
	// commitments and an envelope for each other member of the new set.
	MaxDealingBytes = 4 << 20
	// MaxHeld bounds the sharings an opening names for one generation: the
	// one in force for its dealer, and those the dealer has joined a share
	// of that are not in force yet.
	MaxHeld = 4
)

const redealingLabel = "vault-genome custody re-dealing v1\x00"

// Digest names a statement: the hex SHA-256 of what its maker signed, its
// bytes without the signature. A statement is written in one form (decode),
// so its name is a function of what it says and of nothing else: the same
// statement under a signature made a second time — or made over by another
// hand, where a suite lets a signature be made over — has the same name,
// and what two machines keep of it they keep, and accept, under one name.
// Bytes that are no JSON object, or one that carries no signature, are named
// by all of them.
func Digest(raw []byte) string {
	sum := sha256.Sum256(unsigned(raw))
	return hex.EncodeToString(sum[:])
}

// Seat is one place of a set of custodians and the machine in it, by the
// signing key ID the operator's policy names it with.
type Seat struct {
	Place uint32 `json:"place"`
	ID    string `json:"id"`
}

// Redealing names one re-dealing: under which policy, the shares of which
// set are dealt anew, and to which set. A renewal deals to the set that
// holds them: Rank is zero and To is From. A replacement deals to that set
// with one seat changed: the machine of the policy's reserve at Rank,
// from 1, in the place of the custodian that is lost. The seats of each
// set are in the order of their places, from 1.
type Redealing struct {
	PolicySerial uint64 `json:"policy_serial"`
	PolicySHA256 string `json:"policy_sha256"`
	From         []Seat `json:"from"`
	To           []Seat `json:"to"`
	Rank         uint32 `json:"rank"`
}

func checkSet(what string, set []Seat) error {
	if len(set) < keyshare.MinThreshold || len(set) > keyshare.MaxShares {
		return fmt.Errorf("statement: %s of %d custodians; a set is of %d to %d", what, len(set), keyshare.MinThreshold, keyshare.MaxShares)
	}
	seen := map[string]bool{}
	for i, s := range set {
		if s.Place != uint32(i+1) {
			return fmt.Errorf("statement: %s is not in the order of its places from 1", what)
		}
		if err := checkMachine("a custodian of "+what, s.ID); err != nil {
			return err
		}
		if seen[s.ID] {
			return fmt.Errorf("statement: %s names %s in two places", what, s.ID)
		}
		seen[s.ID] = true
	}
	return nil
}

// Validate holds a re-dealing to its form.
func (r Redealing) Validate() error {
	if r.PolicySerial == 0 || !hexDigestRE.MatchString(r.PolicySHA256) {
		return errors.New("statement: a re-dealing names the policy it is under, by serial and digest")
	}
	if err := checkSet("the set whose shares are dealt anew", r.From); err != nil {
		return err
	}
	if err := checkSet("the set they are dealt to", r.To); err != nil {
		return err
	}
	if len(r.To) != len(r.From) {
		return fmt.Errorf("statement: a re-dealing from %d custodians to %d; a re-dealing keeps the number of places", len(r.From), len(r.To))
	}
	changed, held := 0, map[string]bool{}
	for _, s := range r.From {
		held[s.ID] = true
	}
	for i, s := range r.To {
		if s.ID == r.From[i].ID {
			continue
		}
		changed++
		if held[s.ID] {
			return fmt.Errorf("statement: %s moves from one place to another; a custodian keeps its place", s.ID)
		}
	}
	switch {
	case r.Rank == 0 && changed != 0:
		return errors.New("statement: a renewal deals to the set that holds the shares")
	case r.Rank > 0 && changed != 1:
		return fmt.Errorf("statement: a replacement changes one seat, and this one changes %d", changed)
	case len(r.From)-changed < keyshare.MinThreshold:
		return fmt.Errorf("statement: a re-dealing by %d custodians; at least %d deal", len(r.From)-changed, keyshare.MinThreshold)
	}
	return nil
}

// ID names the re-dealing: the hex SHA-256 of its canonical form.
func (r Redealing) ID() string {
	body, err := crypto.CanonicalJSON(r)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(append([]byte(redealingLabel), body...))
	return hex.EncodeToString(sum[:])
}

// Dealers are the custodians that deal: the seats of the set whose shares
// are dealt anew that stay.
func (r Redealing) Dealers() []Seat {
	var out []Seat
	for i, s := range r.From {
		if i < len(r.To) && r.To[i].ID == s.ID {
			out = append(out, s)
		}
	}
	return out
}

// deals says whether the custodian in that place deals: it holds a share
// and stays.
func (r Redealing) deals(place uint32) bool {
	return place >= 1 && int(place) <= len(r.From) && int(place) <= len(r.To) && r.From[place-1].ID == r.To[place-1].ID
}

// Comes returns the seat that changes, with the machine that comes in;
// false for a renewal.
func (r Redealing) Comes() (Seat, bool) {
	for i, s := range r.To {
		if i < len(r.From) && r.From[i].ID != s.ID {
			return s, true
		}
	}
	return Seat{}, false
}

// others are the seats of the new set but the one in that place.
func (r Redealing) others(place uint32) []Seat {
	var out []Seat
	for _, s := range r.To {
		if s.Place != place {
			out = append(out, s)
		}
	}
	return out
}

func seated(set []Seat, place uint32, id string) bool {
	return place >= 1 && int(place) <= len(set) && set[place-1].ID == id
}

// asks holds a question for an offer to the re-dealing it names: under
// the question's policy, asked by a custodian that deals in it, of another
// member of the set it deals to.
func (r Redealing) asks(serial uint64, digest string, place uint32, asker, asked string) error {
	if err := r.Validate(); err != nil {
		return err
	}
	switch {
	case r.PolicySerial != serial || r.PolicySHA256 != digest:
		return errors.New("statement: a question for an offer is under the policy of its re-dealing")
	case !r.deals(place) || r.From[place-1].ID != asker:
		return fmt.Errorf("statement: %s in place %d does not deal in the re-dealing it asks an offer for", asker, place)
	}
	for _, s := range r.others(place) {
		if s.ID == asked {
			return nil
		}
	}
	return fmt.Errorf("statement: %s is no other member of the set that re-dealing deals to", asked)
}

// Order is the order in which the statements of a re-dealing name
// generations, by their genome keys, and every machine deals them: by the
// generation's number, the older first, and two of one number by the key's
// ID. A number is a generation's in its own chain, and after a failover a
// set holds generations of two — the standby's chain begins at the number
// after the one restored, which the primary's may have reached (ADR 0042,
// decision 11) —, so a number does not name a generation: its key does.
// It returns a negative number when a comes before b, zero when they are
// one key, and a positive number when a comes after b. What is no genome
// key's ID is ordered as of generation 0: a statement's form refuses it
// before it is ordered.
func Order(a, b string) int {
	na, _ := bundle.GenerationOf(a)
	nb, _ := bundle.GenerationOf(b)
	return cmp.Or(cmp.Compare(na, nb), cmp.Compare(a, b))
}

// GenerationDealing is a dealer's dealing of its share of one
// generation's key.
type GenerationDealing struct {
	KeyID string `json:"key_id"`
	// Sentinel is the chain the generation is of, by the ID of the sentinel
	// that sealed it, as the dealer's own log has it — none when its log
	// says nothing of it. A generation's number, which its key's ID carries,
	// says how old it is in its own chain, and after a failover a set holds
	// generations of two. A member that comes to hold the generation by the
	// re-dealing has it of the chain that every dealing its share is joined
	// from names (replace.Member); nothing else of the re-dealing goes by
	// it.
	Sentinel string `json:"sentinel,omitempty"`
	// Turn is, under a policy that names a fleet, the turn of the ring the
	// generation was sealed in, under the policy the re-dealing names (ADR
	// 0044, decision 2): a server may be the primary of more than one turn
	// under one sentinel key, and what it seals in each is a chain of its
	// own, in an outbox of its own, which a machine that comes in takes the
	// records of. None under a policy that names no fleet, and none without
	// a sentinel.
	Turn *uint64 `json:"turn,omitempty"`
	// Sharing is the ID of the commitments of the sharing being replaced.
	Sharing string `json:"sharing"`
	// Fresh are the dealer's commitments to its fresh dealing
	// (keyshare.Dealing).
	Fresh [][]byte `json:"fresh"`
	// Offers are the offers this generation's sub-shares are sealed to,
	// each as it came: one of each other member of the new set in the
	// order of their places, made in this re-dealing to this dealer for
	// this generation's key ID. A key is offered for one envelope: an
	// accusation, which gives a key up, opens that envelope and no other.
	Offers [][]byte `json:"offers"`
	// SubShares are the envelopes, one for each other member of the new
	// set in the order of their places, each to the key of that member's
	// offer of this generation.
	SubShares []escrow.SealedSubShare `json:"sub_shares"`
}

// Holding is a sharing of a generation that a dealer holds a checked share
// of: the genome key, the ID of that sharing, and the sharing's
// commitments. Whoever reads the opening may be dealt a share of that
// sharing anew, and holds each sub-share to these: the ID is a digest of
// the commitments, so nobody need show them a second time, and nobody can
// show others under that name.
type Holding struct {
	KeyID       string               `json:"key_id"`
	Sharing     string               `json:"sharing"`
	Commitments keyshare.Commitments `json:"commitments"`
}

// Dealing is one dealer's dealing in a re-dealing.
type Dealing struct {
	Head
	Redealing Redealing `json:"redealing"`
	// Offers are, of the dealing by which a dealer opens the re-dealing,
	// the offers of its opening, each as it came: one of each other member
	// of the new set in the order of their places, made in this re-dealing
	// to this dealer for no generation. They bind the opening to each
	// member's answer; nothing is sealed to them. A dealing of generations
	// carries none: each generation carries its own (GenerationDealing).
	Offers [][]byte `json:"offers,omitempty"`
	// Holds are, in the dealing by which a dealer opens the re-dealing —
	// the one that deals no generation —, the sharings it holds a checked
	// share of, for every generation of which it holds a share of a
	// sharing that a re-dealing made: the generations in order (Order), and
	// under each its sharings in the dealer's order, the newest last, each
	// with its commitments. A share that a machine has joined and checked
	// is its share of that sharing whether the sharing has come in force
	// for it or not — in force says only that the shares it replaces may
	// go —, and a sharing comes in force for one custodian before another.
	// So a dealer names all of them, before anything is dealt, and the
	// generation is dealt anew from the newest that every dealer names. A
	// generation it holds by what the sentinel dealt and by nothing else
	// it does not name: that sharing is one for every reader.
	Holds []Holding `json:"holds,omitempty"`
	// Generations are the generations whose shares the dealer deals anew
	// in this statement, in order (Order). There may be none.
	Generations []GenerationDealing `json:"generations"`
	Seal
}

func (d *Dealing) head() *Head { return &d.Head }
func (d *Dealing) seal() *Seal { return &d.Seal }
func (d *Dealing) form() error {
	if err := d.Head.form(DealingSchema); err != nil {
		return err
	}
	if err := d.Redealing.Validate(); err != nil {
		return err
	}
	switch {
	case d.Redealing.PolicySerial != d.PolicySerial || d.Redealing.PolicySHA256 != d.PolicySHA256:
		return errors.New("statement: a dealing is under the policy of its re-dealing")
	case !seated(d.Redealing.From, d.Place, d.From) || !seated(d.Redealing.To, d.Place, d.From):
		return fmt.Errorf("statement: %s in place %d does not deal in this re-dealing: a custodian deals when it holds a share and stays", d.From, d.Place)
	case len(d.Generations) > MaxGenerations:
		return fmt.Errorf("statement: a dealing of %d generations; at most %d", len(d.Generations), MaxGenerations)
	case len(d.Holds) > 0 && len(d.Generations) > 0:
		return errors.New("statement: a dealing that deals a generation says nothing of what its dealer holds: its opening does")
	}
	// The generations in order (Order), and under each the sharings its
	// dealer holds a share of: each once, and no more than may be.
	var (
		key   string
		named int
		of    []string
	)
	for _, h := range d.Holds {
		_, ok := bundle.GenerationOf(h.KeyID)
		switch {
		case !ok || !hexDigestRE.MatchString(h.Sharing):
			return fmt.Errorf("statement: an opening names %q as held, which is no genome key, or names no sharing of it", h.KeyID)
		case h.Commitments.Validate() != nil || h.Commitments.ID() != h.Sharing:
			return fmt.Errorf("statement: an opening names the sharing %.12s of %s, and what it carries with it are not the commitments of that sharing", h.Sharing, h.KeyID)
		}
		if h.KeyID != key {
			if named > 0 && Order(key, h.KeyID) >= 0 {
				return errors.New("statement: the generations an opening names as held are in order — oldest first, and two of one number by their keys —, the sharings of each together")
			}
			if named++; named > MaxGenerations {
				return fmt.Errorf("statement: an opening that names more generations its dealer holds than %d", MaxGenerations)
			}
			key, of = h.KeyID, nil
		}
		if slices.Contains(of, h.Sharing) || len(of) == MaxHeld {
			return fmt.Errorf("statement: an opening names each sharing of %s that its dealer holds a share of once, and at most %d of them", h.KeyID, MaxHeld)
		}
		of = append(of, h.Sharing)
	}
	members := d.Redealing.others(d.Place)
	switch {
	case len(d.Generations) == 0:
		if _, err := d.offerTags(d.Offers, members, ""); err != nil {
			return err
		}
	case len(d.Offers) > 0:
		return errors.New("statement: a dealing of generations carries the offers of each generation with it, and none besides")
	}
	// A key of one member seals one envelope of the dealing: under one
	// key, a key given up would open two.
	sealed := map[string]bool{}
	last, seen := "", false
	for _, g := range d.Generations {
		_, ok := bundle.GenerationOf(g.KeyID)
		switch {
		case !ok || !hexDigestRE.MatchString(g.Sharing):
			return fmt.Errorf("statement: a dealing of %q names no genome key, or no sharing of it", g.KeyID)
		case g.Sentinel != "" && !sentinel.IsKeyID(g.Sentinel):
			return fmt.Errorf("statement: the dealing of %s names its chain by what is no sentinel's ID", g.KeyID)
		case g.Turn != nil && g.Sentinel == "":
			return fmt.Errorf("statement: the dealing of %s names a turn of the ring and no sentinel whose chain of that turn it is", g.KeyID)
		case seen && Order(last, g.KeyID) >= 0:
			return errors.New("statement: the generations of a dealing are in order — oldest first, and two of one number by their keys —, each once")
		case len(g.Fresh) < keyshare.MinThreshold-1:
			return fmt.Errorf("statement: the dealing of %s carries no commitments", g.KeyID)
		case len(g.SubShares) != len(members):
			return fmt.Errorf("statement: the dealing of %s carries %d sub-shares; one for each of the %d other members", g.KeyID, len(g.SubShares), len(members))
		}
		last, seen = g.KeyID, true
		keys, err := d.offerTags(g.Offers, members, g.KeyID)
		if err != nil {
			return err
		}
		for i, ss := range g.SubShares {
			if ss.Member != members[i].Place || ss.Key != keys[i] {
				return fmt.Errorf("statement: sub-share %d of %s is not for the member in place %d, to the key of its offer of %s", i+1, g.KeyID, members[i].Place, g.KeyID)
			}
			if sealed[keys[i]] {
				return fmt.Errorf("statement: the member in place %d offered one key for two generations of the dealing (%s is the second): a key seals one envelope", members[i].Place, g.KeyID)
			}
			sealed[keys[i]] = true
		}
	}
	return nil
}

// offerTags holds the offers an opening or a generation of a dealing
// carries to what they are: one of each other member of the new set in the
// order of their places, made in this re-dealing to this dealer, attested,
// and for keyID — the generation's, or none of an opening —; and returns
// the tags of their keys.
func (d *Dealing) offerTags(offers [][]byte, members []Seat, keyID string) ([]string, error) {
	what := "the opening"
	if keyID != "" {
		what = "the dealing of " + keyID
	}
	if len(offers) != len(members) {
		return nil, fmt.Errorf("statement: %s carries %d offers; one of each of the %d other members of the new set", what, len(offers), len(members))
	}
	id, keys := d.Redealing.ID(), make([]string, len(members))
	for i, raw := range offers {
		o, err := peekOffer(raw)
		if err != nil {
			return nil, fmt.Errorf("statement: offer %d of %s: %w", i+1, what, err)
		}
		switch {
		case o.Place != members[i].Place || o.From != members[i].ID:
			return nil, fmt.Errorf("statement: the offers of %s are not one of each other member of the new set in the order of their places (at %d)", what, i+1)
		case o.PolicySerial != d.PolicySerial || o.PolicySHA256 != d.PolicySHA256 || o.Redealing != id:
			return nil, fmt.Errorf("statement: offer %d of %s is made in another re-dealing than the dealing's", i+1, what)
		case o.Asked.To != d.From:
			return nil, fmt.Errorf("statement: offer %d of %s is to %s, and not to its dealer", i+1, what, o.Asked.To)
		case o.KeyID != keyID:
			return nil, fmt.Errorf("statement: offer %d of %s is for the key of another generation (%q)", i+1, what, o.KeyID)
		case o.Attestation == nil:
			return nil, fmt.Errorf("statement: offer %d of %s: %w", i+1, what, ErrUnattested)
		}
		key, _ := o.Key() // the offer's form has held it
		keys[i] = escrow.KeyTag(key)
	}
	return keys, nil
}

// say fills in what every statement of a re-dealing takes from the
// re-dealing and its maker, has the maker's TEE report over it, and signs
// it. The maker is the machine the re-dealing seats in its place: among
// the dealers when dealer is asked for, in the new set otherwise.
func (m Maker) say(s said, schema string, r Redealing, dealer bool, at time.Time) error {
	if err := r.Validate(); err != nil {
		return err
	}
	set := r.To
	if dealer {
		set = r.From
	}
	if m.Place < 1 || int(m.Place) > len(set) {
		return fmt.Errorf("statement: no seat %d in this re-dealing", m.Place)
	}
	h := s.head()
	h.Schema, h.PolicySerial, h.PolicySHA256 = schema, r.PolicySerial, r.PolicySHA256
	h.From, h.SigningKey, h.Place, h.At = set[m.Place-1].ID, KeyDigest(m.Key), m.Place, at.UTC()
	*s.seal() = Seal{}
	if err := attest(s, m.Producer, m.Kind); err != nil {
		return err
	}
	return sign(s, m.Key, m.Sign)
}

// Deal makes this machine's dealing in a re-dealing: for each generation
// its commitments, the offers of that generation it deals by, as they
// came, and the sub-shares in their envelopes. The caller took each offer
// as an answer to a question of its own for that generation
// (ParseOffer), dealt each share (keyshare.Deal), sealed each sub-share to
// the key of that member's offer of that generation (escrow.SealSubShare),
// and keeps the dealing where a restart finds it before it leaves: a
// second dealing of a generation in one re-dealing is this machine's
// fault on the record.
func (m Maker) Deal(r Redealing, generations []GenerationDealing, at time.Time) ([]byte, error) {
	if generations == nil {
		generations = []GenerationDealing{}
	}
	d := &Dealing{Redealing: r, Generations: generations}
	if err := m.say(d, DealingSchema, r, true, at); err != nil {
		return nil, err
	}
	return encode(d)
}

// Open makes the dealing by which this machine opens a re-dealing: the
// offers of its opening (for no generation), no generation, and the
// sharings it holds a checked
// share of at this moment (Dealing.Holds), each with its commitments. It
// opens a re-dealing once: a second opening under its signature is its
// fault on the record, and so is a dealing of a generation its opening
// names that deals none of the sharings named for it (Opened).
func (m Maker) Open(r Redealing, offers [][]byte, holds []Holding, at time.Time) ([]byte, error) {
	d := &Dealing{Redealing: r, Offers: offers, Holds: holds, Generations: []GenerationDealing{}}
	if err := m.say(d, DealingSchema, r, true, at); err != nil {
		return nil, err
	}
	return encode(d)
}

// Seated is a member of a re-dealing's new set as the policy names it, as
// far as an offer that a dealing carries is held to it: its signing key,
// and the KEM suite of its escrow key.
type Seated struct {
	Key   crypto.SuitePublicKey
	Suite kms.Suite
}

// here says whether this process can hold an offer to what the policy
// names for that member: verify under its signature suite, and read a key
// of the family of its escrow key. A process under fips140=only cannot for
// every suite, and a build does not know every suite a policy may name.
func (s Seated) here() error {
	if err := s.Key.Suite.Available(); err != nil {
		return err
	}
	if !s.Suite.Latest().Available() {
		return fmt.Errorf("statement: this process reads no key under KEM suite %q", s.Suite)
	}
	return nil
}

// DealingCheck is what a reader holds a dealing to: the dealer as the
// policy names it, the re-dealing the reader takes part in, the threshold
// of the new sharings — the policy's — and the other members of the new
// set, by place, as the policy names them.
type DealingCheck struct {
	Check
	Redealing Redealing
	Threshold int
	Members   func(place uint32) (Seated, bool)
}

// ErrDealerFault says of a dealing that it is its dealer's — under the
// dealer's signature and its TEE's report — and that no dealer which
// keeps to the rules makes it. What shows the dealer wrong is the dealing
// itself, as it came: every reader that holds it to the same policy comes
// to the same, whenever it reads it. So nothing a reader could find
// otherwise than another is among its grounds: no report of a TEE but the
// dealer's own, which had to check before anything was held against it.
var ErrDealerFault = errors.New("statement: the dealing is its dealer's, and no dealer that keeps to the rules makes it")

func dealerFault(err error) error { return fmt.Errorf("%w: %w", ErrDealerFault, err) }

// ParseDealing decodes a dealing and accepts it only as the dealing of
// that dealer — under its signature and its TEE's report at a measurement
// the policy pins — in that re-dealing, with commitments of the
// threshold's size for every generation, and with an offer of every other
// member of the new set that the member signed: made in this re-dealing,
// to this dealer, of a key of the family of its escrow key. Each sub-share
// is still to be opened and held to the dealer's commitments by the member
// it is for.
//
// The reports of the TEEs over the offers are not checked again: the
// dealer checked each when it took the offer, and a report is checked
// against its chip maker's certificates as they are at that moment, so
// that a later reader's finding would be no ground against the dealer.
// Nor is anything held against the dealer that this process cannot check
// as another would: under a suite it does not have, the dealing is
// refused and shows nothing. An error that wraps ErrDealerFault says that
// the dealing shows its dealer wrong.
func ParseDealing(raw []byte, c DealingCheck) (Dealing, error) {
	var d Dealing
	if err := decodeWithin(raw, &d, MaxDealingBytes); err != nil {
		return Dealing{}, err
	}
	if err := made(&d, c.Check); err != nil {
		return Dealing{}, err
	}
	id := c.Redealing.ID()
	if d.Redealing.ID() != id {
		return Dealing{}, fmt.Errorf("statement: the dealing of %s is of another re-dealing than this one", c.From)
	}
	others := c.Redealing.others(c.Place)
	members := make([]Seated, len(others))
	for i, s := range others {
		ok := false
		if c.Members != nil {
			members[i], ok = c.Members(s.Place)
		}
		if !ok {
			return Dealing{}, fmt.Errorf("statement: the reader does not know what the policy holds the member in place %d to", s.Place)
		}
		if err := members[i].here(); err != nil {
			return Dealing{}, fmt.Errorf("statement: this process cannot hold an offer of the member in place %d to what the policy names for it: %w", s.Place, err)
		}
	}
	if err := d.form(); err != nil {
		return Dealing{}, dealerFault(err)
	}
	for _, g := range d.Generations {
		if len(g.Fresh) != c.Threshold-1 {
			return Dealing{}, dealerFault(fmt.Errorf("statement: the dealing of %s by %s carries %d commitments; a sharing of threshold %d takes %d", g.KeyID, c.From, len(g.Fresh), c.Threshold, c.Threshold-1))
		}
	}
	carried := [][][]byte{d.Offers}
	if len(d.Generations) > 0 {
		carried = carried[:0]
		for _, g := range d.Generations {
			carried = append(carried, g.Offers)
		}
	}
	for _, offers := range carried {
		for i, s := range others {
			o, _ := peekOffer(offers[i]) // the dealing's form has held it
			if err := signed(&o, s.ID, members[i].Key); err != nil {
				return Dealing{}, dealerFault(fmt.Errorf("statement: the offer of %s that the dealing carries: %w", s.ID, err))
			}
			if key, _ := o.Key(); !key.Suite().SameFamily(members[i].Suite) {
				return Dealing{}, dealerFault(fmt.Errorf("statement: the offer of %s that the dealing carries is of a key under KEM suite %q; its escrow key in the policy is under %q", s.ID, key.Suite(), members[i].Suite))
			}
		}
	}
	return d, nil
}

// ReadDealing decodes a dealing that its reader has taken before
// (ParseDealing) and kept: nothing of it is verified again. A report of a
// TEE is checked against its chip maker's certificates as they are at the
// moment of the check, and what a machine took when it came is not to be
// lost to it because it reads it again later.
func ReadDealing(raw []byte) (Dealing, error) {
	var d Dealing
	if err := decodeWithin(raw, &d, MaxDealingBytes); err != nil {
		return Dealing{}, err
	}
	return d, d.form()
}

// Twice holds two dealings of one dealer in one re-dealing to the rule
// that a custodian deals its share of a generation once (decision 8). Each
// is one the caller has taken as that dealer's, and they are two: not the
// same statement. When both deal a generation — or both say that the
// dealer deals none — the two together show the dealer wrong, whichever of
// them a member took: the error wraps ErrDealerFault. Two that deal
// different generations show nothing.
func Twice(a, b Dealing) error {
	switch {
	case a.From != b.From || a.Place != b.Place || a.Redealing.ID() != b.Redealing.ID():
		return errors.New("statement: the two dealings are not of one dealer in one re-dealing")
	case len(a.Generations) == 0 && len(b.Generations) == 0:
		return dealerFault(fmt.Errorf("statement: %s says in two dealings of one re-dealing that it deals no generation", a.From))
	}
	dealt := map[string]bool{}
	for _, g := range a.Generations {
		dealt[g.KeyID] = true
	}
	for _, g := range b.Generations {
		if dealt[g.KeyID] {
			return dealerFault(fmt.Errorf("statement: %s deals its share of %s in two dealings of one re-dealing", a.From, g.KeyID))
		}
	}
	return nil
}

// Held returns the sharings of a generation that the dealer of an opening
// says it holds a share of, in the opening's order, the newest last: none,
// when the opening does not name the generation.
func (d Dealing) Held(keyID string) []Holding {
	var out []Holding
	for _, h := range d.Holds {
		if h.KeyID == keyID {
			out = append(out, h)
		}
	}
	return out
}

// Opened holds a dealing to the opening of its dealer in the same
// re-dealing. Each is one the caller has taken as that dealer's. Of a
// generation that the opening names, a dealing deals one of the sharings
// the opening names for it — those are the sharings its dealer holds a
// share of —: one that names another shows the dealer wrong by its own two
// statements, whoever reads them, and the error wraps ErrDealerFault. Of a
// generation the opening does not name, the two say nothing of each other:
// what such a dealing may name is the sentinel's sharing, which its reader
// holds or does not.
func Opened(opening, d Dealing) error {
	switch {
	case opening.From != d.From || opening.Place != d.Place || opening.Redealing.ID() != d.Redealing.ID():
		return errors.New("statement: the opening and the dealing are not of one dealer in one re-dealing")
	case len(opening.Generations) != 0:
		return errors.New("statement: what is given for an opening deals a generation")
	}
	for _, g := range d.Generations {
		held := opening.Held(g.KeyID)
		if len(held) > 0 && !slices.ContainsFunc(held, func(h Holding) bool { return h.Sharing == g.Sharing }) {
			return dealerFault(fmt.Errorf("statement: %s says in its opening which sharings of %s it holds a share of, and deals the sharing %.12s of it, which is none of them", d.From, g.KeyID, g.Sharing))
		}
	}
	return nil
}

// Twice takes two dealings as they came as that dealer's, in that
// re-dealing (ParseDealing), and holds them to the rule that a custodian
// deals its share of a generation once. The same statement twice shows
// nothing. An error that wraps ErrDealerFault says that one of them, or
// the two together, show the dealer wrong.
//
// It is for tests: a program holds two dealings it has read to the rule
// with Twice.
func (c DealingCheck) Twice(a, b []byte) error {
	first, err := ParseDealing(a, c)
	if err != nil {
		return err
	}
	second, err := ParseDealing(b, c)
	if err != nil {
		return err
	}
	if Digest(a) == Digest(b) {
		return nil
	}
	return Twice(first, second)
}

// Offer returns the offer the dealing carries of the member in a place,
// with its key: of the generation of keyID, or, for none, of the opening.
func (d Dealing) Offer(place uint32, keyID string) (Offer, escrow.PublicKey, bool) {
	offers := d.Offers
	if keyID != "" {
		offers = nil
		for _, g := range d.Generations {
			if g.KeyID == keyID {
				offers = g.Offers
				break
			}
		}
	}
	for i, s := range d.Redealing.others(d.Place) {
		if s.Place != place || i >= len(offers) {
			continue
		}
		o, err := peekOffer(offers[i])
		if err != nil {
			return Offer{}, escrow.PublicKey{}, false
		}
		key, _ := o.Key()
		return o, key, true
	}
	return Offer{}, escrow.PublicKey{}, false
}

// DealingRef names a dealing by its dealer's place and its digest.
type DealingRef struct {
	Place  uint32 `json:"place"`
	SHA256 string `json:"sha256"`
}

// AcceptedGeneration is one generation of an acceptance: the sharing that
// is replaced, and the commitments of the new one, computed from the
// dealings. Their first is the first of the sharing replaced: the key is
// the same.
type AcceptedGeneration struct {
	KeyID       string               `json:"key_id"`
	Sharing     string               `json:"sharing"`
	Commitments keyshare.Commitments `json:"commitments"`
}

// Acceptance is a member's statement that it holds its share of every new
// sharing of a re-dealing, checked: joined from the dealings it names, and
// held to the commitments it names. It binds nobody; the acceptances of
// all the members of the new set, saying the same, are the certificate of
// the new sharings.
type Acceptance struct {
	Head
	// Redealing is the ID of the re-dealing.
	Redealing string `json:"redealing"`
	// Dealings are the dealings the shares were joined from: one of each
	// dealer, in the order of their places.
	Dealings []DealingRef `json:"dealings"`
	// Generations are the generations every dealer dealt, in order (Order).
	Generations []AcceptedGeneration `json:"generations"`
	Seal
}

func (a *Acceptance) head() *Head { return &a.Head }
func (a *Acceptance) seal() *Seal { return &a.Seal }
func (a *Acceptance) form() error {
	if err := a.Head.form(AcceptanceSchema); err != nil {
		return err
	}
	switch {
	case !hexDigestRE.MatchString(a.Redealing):
		return errors.New("statement: an acceptance names its re-dealing by a digest")
	case len(a.Dealings) < keyshare.MinThreshold || len(a.Dealings) > keyshare.MaxShares:
		return fmt.Errorf("statement: an acceptance names %d dealings; at least %d custodians deal", len(a.Dealings), keyshare.MinThreshold)
	case len(a.Generations) > MaxGenerations:
		return fmt.Errorf("statement: an acceptance of %d generations; at most %d", len(a.Generations), MaxGenerations)
	}
	for i, d := range a.Dealings {
		if d.Place < 1 || d.Place > keyshare.MaxShares || !hexDigestRE.MatchString(d.SHA256) || (i > 0 && d.Place <= a.Dealings[i-1].Place) {
			return errors.New("statement: the dealings of an acceptance are named by dealer and digest, in the order of the dealers' places")
		}
	}
	last, seen := "", false
	for _, g := range a.Generations {
		_, ok := bundle.GenerationOf(g.KeyID)
		switch {
		case !ok || !hexDigestRE.MatchString(g.Sharing):
			return fmt.Errorf("statement: an acceptance of %q names no genome key, or no sharing of it", g.KeyID)
		case seen && Order(last, g.KeyID) >= 0:
			return errors.New("statement: the generations of an acceptance are in order — oldest first, and two of one number by their keys —, each once")
		}
		if err := g.Commitments.Validate(); err != nil {
			return fmt.Errorf("statement: the new commitments of %s: %w", g.KeyID, err)
		}
		last, seen = g.KeyID, true
	}
	return nil
}

// Says is what an acceptance accepts — the re-dealing, the dealings and
// the new commitments — as a digest: two acceptances are of one
// certificate when they say the same.
func (a Acceptance) Says() string {
	generations := a.Generations
	if generations == nil {
		generations = []AcceptedGeneration{}
	}
	body, err := crypto.CanonicalJSON(struct {
		Redealing   string               `json:"redealing"`
		Dealings    []DealingRef         `json:"dealings"`
		Generations []AcceptedGeneration `json:"generations"`
	}{a.Redealing, a.Dealings, generations})
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(append([]byte("vault-genome custody acceptance v1\x00"), body...))
	return hex.EncodeToString(sum[:])
}

// Accept makes this machine's acceptance. The caller holds its share of
// every new sharing named, checked: it opened each dealer's sub-share,
// held it to that dealer's commitments, joined them (keyshare.Join), and
// keeps the shares where a restart finds them before the acceptance
// leaves.
func (m Maker) Accept(r Redealing, dealings []DealingRef, generations []AcceptedGeneration, at time.Time) ([]byte, error) {
	if generations == nil {
		generations = []AcceptedGeneration{}
	}
	a := &Acceptance{Redealing: r.ID(), Dealings: dealings, Generations: generations}
	if err := m.say(a, AcceptanceSchema, r, false, at); err != nil {
		return nil, err
	}
	return encode(a)
}

// RedealingCheck is what a reader holds an acceptance, or a record that
// a re-dealing was put in force, to: the member as the policy names it,
// and the re-dealing.
type RedealingCheck struct {
	Check
	Redealing Redealing
}

func (c RedealingCheck) member(h Head, id string) error {
	switch {
	case id != c.Redealing.ID():
		return fmt.Errorf("statement: the statement of %s is of another re-dealing than this one", c.From)
	case !seated(c.Redealing.To, h.Place, h.From):
		return fmt.Errorf("statement: %s in place %d is no member of the set this re-dealing deals to", h.From, h.Place)
	}
	return nil
}

// ParseAcceptance decodes an acceptance and accepts it only as that
// member's — under its signature and its TEE's report — of that
// re-dealing, naming a dealing of each of its dealers and of no one else.
func ParseAcceptance(raw []byte, c RedealingCheck) (Acceptance, error) {
	var a Acceptance
	if err := decodeWithin(raw, &a, MaxDealingBytes); err != nil {
		return Acceptance{}, err
	}
	if err := held(&a, c.Check); err != nil {
		return Acceptance{}, err
	}
	if err := c.member(a.Head, a.Redealing); err != nil {
		return Acceptance{}, err
	}
	dealers := c.Redealing.Dealers()
	if len(a.Dealings) != len(dealers) {
		return Acceptance{}, fmt.Errorf("statement: the acceptance of %s names %d dealings; this re-dealing has %d dealers", c.From, len(a.Dealings), len(dealers))
	}
	for i, d := range a.Dealings {
		if d.Place != dealers[i].Place {
			return Acceptance{}, fmt.Errorf("statement: the acceptance of %s names a dealing of place %d, where no custodian of this re-dealing deals", c.From, d.Place)
		}
	}
	return a, nil
}

// Certificate holds acceptances to the certificate of a re-dealing: one
// of every member of the new set, all saying the same. It returns what
// they say. Each acceptance is one the caller has parsed, of the member it
// is given as.
func Certificate(r Redealing, acceptances []Acceptance) (string, error) {
	if len(acceptances) != len(r.To) {
		return "", fmt.Errorf("statement: %d acceptances; the certificate is the acceptances of all %d members of the new set", len(acceptances), len(r.To))
	}
	says := ""
	for i, a := range acceptances {
		switch {
		case !seated(r.To, a.Place, a.From) || a.Place != uint32(i+1):
			return "", fmt.Errorf("statement: acceptance %d is not that of the member in place %d", i+1, i+1)
		case a.Redealing != r.ID():
			return "", fmt.Errorf("statement: the acceptance of %s is of another re-dealing", a.From)
		case i > 0 && a.Says() != says:
			return "", fmt.Errorf("statement: the acceptance of %s says another thing than that of %s: other dealings, or other commitments", a.From, acceptances[0].From)
		}
		says = a.Says()
	}
	return says, nil
}

// AcceptanceRef names an acceptance by its member's place and its digest.
type AcceptanceRef struct {
	Place  uint32 `json:"place"`
	SHA256 string `json:"sha256"`
}

// InForce is a member's record that it has put the new shares of a
// re-dealing in force, and destroyed its shares of the sharings replaced
// and of every other re-dealing of them. It names the certificate it went
// by. A dealer of a later re-dealing puts an earlier one in force only
// behind such a record of another dealer of the later one
// (internal/vault/redeal).
type InForce struct {
	Head
	Redealing string `json:"redealing"`
	// Says is what every acceptance of the certificate says
	// (Acceptance.Says), and Acceptances are those acceptances: one of
	// every member of the new set, in the order of their places.
	Says        string          `json:"says"`
	Acceptances []AcceptanceRef `json:"acceptances"`
	Seal
}

func (f *InForce) head() *Head { return &f.Head }
func (f *InForce) seal() *Seal { return &f.Seal }
func (f *InForce) form() error {
	if err := f.Head.form(InForceSchema); err != nil {
		return err
	}
	if !hexDigestRE.MatchString(f.Redealing) || !hexDigestRE.MatchString(f.Says) {
		return errors.New("statement: a record that a re-dealing is in force names the re-dealing, and what its certificate says, by digests")
	}
	if len(f.Acceptances) < keyshare.MinThreshold || len(f.Acceptances) > keyshare.MaxShares {
		return fmt.Errorf("statement: a certificate of %d acceptances", len(f.Acceptances))
	}
	for i, a := range f.Acceptances {
		if a.Place != uint32(i+1) || !hexDigestRE.MatchString(a.SHA256) {
			return errors.New("statement: a certificate names the acceptance of every member of the new set, in the order of their places, by its digest")
		}
	}
	return nil
}

// PutInForce makes this machine's record that it has put a re-dealing in
// force on the certificate named. The caller holds every acceptance of it
// (Certificate), may put it in force by the rules (redeal.Holder), and
// has the record on its audit log before it destroys a share.
func (m Maker) PutInForce(r Redealing, says string, acceptances []AcceptanceRef, at time.Time) ([]byte, error) {
	f := &InForce{Redealing: r.ID(), Says: says, Acceptances: acceptances}
	if err := m.say(f, InForceSchema, r, false, at); err != nil {
		return nil, err
	}
	return encode(f)
}

// ParseInForce decodes a record that a re-dealing was put in force, and
// accepts it only as that member's — under its signature and its TEE's
// report — of that re-dealing, naming an acceptance of every member.
func ParseInForce(raw []byte, c RedealingCheck) (InForce, error) {
	var f InForce
	if err := decode(raw, &f); err != nil {
		return InForce{}, err
	}
	if err := held(&f, c.Check); err != nil {
		return InForce{}, err
	}
	if err := c.member(f.Head, f.Redealing); err != nil {
		return InForce{}, err
	}
	if len(f.Acceptances) != len(c.Redealing.To) {
		return InForce{}, fmt.Errorf("statement: the record of %s names %d acceptances; the new set has %d members", c.From, len(f.Acceptances), len(c.Redealing.To))
	}
	return f, nil
}
