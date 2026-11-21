// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"cmp"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"slices"
	"sync"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/kept"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/replace"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// Replacing is what makes a machine a member of the re-dealings of its
// policy's custodians (ADR 0042, decision 8): a custodian that stays, or
// the machine of the reserve that comes in. What one machine does in a
// re-dealing is internal/vault/redeal/replace's, act by act; this gives
// each act what is the machine's own — who it is in the new set, what the
// statements of the others are held to, what it keeps of the re-dealing and
// of the others of its set, and what it holds of the sharings dealt anew.
type Replacing struct {
	Policy Policy
	// Machines verify the reports of every machine the policy names, the
	// reserve with the custodians.
	Machines MachineVerifiers
	// SigningKeyID, SigningKey and Sign are the key the policy names for
	// this machine, and Chip its TEE: its statements are under both.
	SigningKeyID ids.KeyID
	SigningKey   crypto.SuitePublicKey
	Sign         func(msg []byte) ([]byte, error)
	Chip         tee.Producer
	ChipKind     tee.Provider
	// Store is where this machine keeps re-dealings.
	Store *kept.Store
	// Share gives this machine's share of a genome key in the sharing in
	// force for it, with the commitments of that sharing, and Sealed the
	// commitments of the sharing the sentinel dealt of it. They are its
	// keeper's (Keeper.Share, Keeper.Sealed).
	Share  func(keyID string) (keyshare.Share, keyshare.Commitments, error)
	Sealed func(keyID string) (keyshare.Commitments, bool)
	// Journal opens this machine's audit log for the time of act, and Clock
	// is its clock. Rand is what a dealing draws from: the system's when
	// nil.
	Journal func(act func(events []audit_event.AuditEvent, emit func(audit_event.Kind, []byte) error) error) error
	Clock   shared_time.Clock
	Rand    io.Reader
}

// ErrNoMember says that a re-dealing is none this machine takes part in.
// ErrNoParcel says that this machine has no parcel of a re-dealing: it has
// taken no round in it since it was started.
var (
	ErrNoMember = errors.New("failover: this machine is no member of that re-dealing")
	ErrNoParcel = errors.New("failover: this machine has no parcel of that re-dealing: it has taken no round in it")
)

// seat holds a re-dealing to what this machine takes part in, and finds
// the machine's place in it and what the statements of the machine in each
// place are held to. The re-dealing is one the policy lets its own
// custodians make: a replacement, by the machine the reserve has at the
// rank named, that deals to this machine. Nothing here renews a set, and no
// machine takes part in a renewal: every custodian of a set would have to
// open one, and none does. Nor is a re-dealing of a set that an earlier one
// left carried out yet. Which sharing such a one replaces is no one record's
// to say — the earlier re-dealing may have put a generation in force for
// one custodian and not yet for another — and a member records a dealer
// wrong whose dealing names another sharing than the one replaced
// (replace.Member.Dealt): until the custodians that deal say what each of
// them holds, before any of them deals, a machine would hold a dealing to
// what it supposes. A re-dealing of the policy's own set replaces what the
// sentinel dealt, which is one sharing for every reader, whatever has come
// in force since.
//
// seat reads nothing of what the machine keeps, and keeps nothing: it is
// what a question or a parcel is held to before anything is made for it.
func (c Replacing) seat(r statement.Redealing) (uint32, func(place uint32) (statement.Check, kms.Suite, bool), error) {
	p := c.Policy
	if err := r.Validate(); err != nil {
		return 0, nil, err
	}
	come, replaces := r.Comes()
	switch {
	case r.PolicySerial != p.Serial || r.PolicySHA256 != hex.EncodeToString(p.Digest()):
		return 0, nil, fmt.Errorf("%w: it is under policy serial %d (%.12s), and this machine carries out serial %d", ErrNoMember, r.PolicySerial, r.PolicySHA256, p.Serial)
	case !slices.Equal(r.From, p.Set()):
		return 0, nil, fmt.Errorf("%w: it deals anew the shares of another set than the custodians the policy names", ErrNoMember)
	case !replaces:
		return 0, nil, fmt.Errorf("%w: it renews the shares of a set, and nothing here takes part in a renewal", ErrNoMember)
	}
	if named, err := p.Replacement(r.From, come.Place, r.Rank); err != nil || named.ID() != r.ID() {
		return 0, nil, fmt.Errorf("%w: %s comes in at rank %d, and is not the machine the policy's reserve has there", ErrNoMember, come.ID, r.Rank)
	}
	var place uint32
	for _, s := range r.To {
		if s.ID == string(c.SigningKeyID) {
			place = s.Place
		}
	}
	if place == 0 {
		return 0, nil, fmt.Errorf("%w: the set it deals to has no %s", ErrNoMember, c.SigningKeyID)
	}
	named := p.Named(c.Machines)
	seated := func(place uint32) (statement.Check, kms.Suite, bool) {
		// A statement says of itself what place its maker has, and is held
		// to nothing before this: a place the set has not is nobody's.
		if place < 1 || int(place) > len(r.To) {
			return statement.Check{}, "", false
		}
		id := r.To[place-1].ID
		check, ok := named.Machine(id, place)
		if !ok {
			return statement.Check{}, "", false
		}
		// The policy is one that reads: the escrow key of each machine it
		// names parses.
		m, _ := p.machine(id)
		pub, _ := m.EscrowKey()
		return check, pub.Suite(), true
	}
	check, _, ok := seated(place)
	if !ok {
		return 0, nil, fmt.Errorf("failover: no verifier for the TEE of %s", c.SigningKeyID)
	}
	if check.Key.Suite != c.SigningKey.Suite || string(check.Key.Bytes) != string(c.SigningKey.Bytes) {
		return 0, nil, fmt.Errorf("failover: the policy names another signing key for %s than the one this machine signs under", c.SigningKeyID)
	}
	return place, seated, nil
}

// member is this machine as a member of a re-dealing it takes part in
// (seat), with what it keeps of it: made, when it kept nothing of it yet.
// What it keeps of the other re-dealings of the same set goes with it: the
// rules of more than one re-dealing are of the set, and at most one of them
// stands. A rank of the reserve names one machine, and that machine comes
// into one place: of two re-dealings of the set to the machine at one rank,
// this machine takes part in the one it came to keep first, and in the
// other not at all.
func (c Replacing) member(r statement.Redealing) (replace.Member, error) {
	place, seated, err := c.seat(r)
	if err != nil {
		return replace.Member{}, err
	}
	all, err := c.Store.Redealings()
	if err != nil {
		return replace.Member{}, err
	}
	var others []statement.Redealing
	for _, o := range all {
		if o.ID() == r.ID() || o.PolicySerial != r.PolicySerial || o.PolicySHA256 != r.PolicySHA256 || !slices.Equal(o.From, r.From) {
			continue
		}
		if o.Rank == r.Rank {
			return replace.Member{}, fmt.Errorf("%w: this machine takes part in another re-dealing of the set to the machine at rank %d of the reserve, and that machine comes into one place", ErrNoMember, r.Rank)
		}
		others = append(others, o)
	}
	own, err := c.Store.Of(r)
	if err != nil {
		return replace.Member{}, err
	}
	_, suite, _ := seated(place)
	m := replace.Member{
		Redealing: r, Place: place, Threshold: c.Policy.Custody.Threshold, Suite: suite,
		Maker:    statement.Maker{Place: place, Key: c.SigningKey, Sign: c.Sign, Producer: c.Chip, Kind: c.ChipKind},
		Machines: seated, Rand: c.Rand, Kept: own, Journal: c.Journal, Clock: c.Clock,
		// What the re-dealing replaces is what the sentinel dealt.
		Sharing: c.Sealed,
	}
	m.Held = func(keyID string) (keyshare.Share, error) {
		sh, of, err := c.Share(keyID)
		if err != nil {
			return keyshare.Share{}, err
		}
		// The share in force for this machine is the sentinel's, or it is
		// none this re-dealing deals anew: one that a re-dealing made — this
		// one, once it has put the generation in force — is of another
		// sharing. Where the machine has no record of the sentinel's, the
		// ID is that of no sharing.
		if sealed, _ := c.Sealed(keyID); of.ID() != sealed.ID() {
			return keyshare.Share{}, fmt.Errorf("failover: this machine's share of %s is of the sharing %.12s, and not of the one the sentinel dealt, which this re-dealing replaces", keyID, of.ID())
		}
		return sh, nil
	}
	for _, o := range others {
		k, err := c.Store.Of(o)
		if err != nil {
			return replace.Member{}, err
		}
		m.Others = append(m.Others, k)
	}
	return m, nil
}

// Carrier brings this machine what another member of a re-dealing has for
// it: over the custodians' listeners in a deployment, from hand to hand in a
// test. Every statement carried is under its maker's signature and its TEE's
// report, and is taken as its maker's or not at all: a carrier is trusted
// with nothing.
type Carrier interface {
	// Ask gives the member a question for a key and brings back its offer.
	Ask(ctx context.Context, to Custodian, question []byte) ([]byte, error)
	// Parcel brings the member's parcel of the re-dealing of that ID.
	Parcel(ctx context.Context, to Custodian, redealing string) ([]byte, error)
}

// Replacements are the re-dealings a machine takes part in, each carried
// out round by round. What a machine does in a re-dealing it does in its
// rounds, one after another, and what it reads of its keeper it reads
// there: the caller has a round run when no pass of the keeper does. What
// the other members have for it, the machine fetches in its rounds; what
// reaches it between them is a question for a key, answered at once to the
// custodian whose question it is, and a request for its parcel, which
// anybody may have. Nothing that arrives is kept to be looked at later: a
// machine keeps of a re-dealing what its own acts keep.
type Replacements struct {
	c Replacing

	mu sync.Mutex
	of map[string]*replacement
}

// replacement is one re-dealing as this machine carries it out: the offers
// it holds of the other members, by place — asked for again when the
// machine is started again —, and its parcel as of its last turn.
type replacement struct {
	r       statement.Redealing
	members []Custodian
	me      uint32
	deals   bool
	bids    map[uint32]replace.Bid
	parcel  []byte
}

// NewReplacements wires a machine into the re-dealings of its policy's
// custodians.
func NewReplacements(c Replacing) (*Replacements, error) {
	switch {
	case c.Policy.Custody == nil:
		return nil, fmt.Errorf("failover: policy serial %d names no custodians", c.Policy.Serial)
	case c.Store == nil || c.Sign == nil || c.Chip == nil || c.ChipKind == "" || c.Journal == nil || c.Clock == nil:
		return nil, errors.New("failover: a member of a re-dealing needs where it keeps re-dealings, its signing key, its TEE, its audit log and its clock")
	case c.Share == nil || c.Sealed == nil:
		return nil, errors.New("failover: a member of a re-dealing needs its keeper: the share it holds of a genome key, and the sharing the sentinel dealt of it")
	}
	if _, named := c.Policy.machine(string(c.SigningKeyID)); !named {
		return nil, fmt.Errorf("failover: policy serial %d names no machine %s, among its custodians or in its reserve", c.Policy.Serial, c.SigningKeyID)
	}
	if c.Rand == nil {
		c.Rand = rand.Reader
	}
	return &Replacements{c: c, of: map[string]*replacement{}}, nil
}

// the returns this machine's part in a re-dealing, as a member of it. The
// machine keeps the re-dealing from here on: the caller has held whoever
// brought it to that first — the machine's own decision, or a question that
// is its asker's.
func (rs *Replacements) the(r statement.Redealing) (*replacement, replace.Member, error) {
	m, err := rs.c.member(r)
	if err != nil {
		return nil, replace.Member{}, err
	}
	x, ok := rs.of[r.ID()]
	if !ok {
		members, err := rs.c.Policy.InForce(r.To)
		if err != nil {
			return nil, replace.Member{}, err
		}
		x = &replacement{r: r, members: members, me: m.Place, bids: map[uint32]replace.Bid{}}
		for _, dealer := range r.Dealers() {
			x.deals = x.deals || dealer.Place == m.Place
		}
		rs.of[r.ID()] = x
	}
	return x, m, nil
}

// Known are the re-dealings this machine has taken part in since it was
// started — begun itself, or asked into by another member — in the order
// of their IDs.
func (rs *Replacements) Known() []statement.Redealing {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	out := make([]statement.Redealing, 0, len(rs.of))
	for _, id := range slices.Sorted(maps.Keys(rs.of)) {
		out = append(out, rs.of[id].r)
	}
	return out
}

// Round is one round of this machine in a re-dealing. A custodian that
// deals asks every member it holds no offer of for a key. The machine
// fetches the parcel of every other member and takes it, each statement in
// it as its maker's or not at all. Then it takes its turn
// (replace.Member.Turn): keyIDs are the genome keys of the generations it
// deals, when it deals. What the turn made is its parcel, for whoever asks
// (Parcel). What did not get through — a member that did not answer, a
// statement that was not taken — is in what Round returns (Turned.Later),
// and comes again with the next round: nothing is lost by a round that
// fails, and a round done twice does nothing twice.
//
// A custodian that stays calls Round once it has itself decided that the
// custodian replaced is lost: with its first round it opens the re-dealing.
// Until then it answers the questions of the custodians that do deal
// (Asked), and deals nothing.
//
// A round does not hold the machine while it waits for another. What it
// asks is made first; while it asks, the machine answers what reaches it —
// a question for a key, a request for its parcel —; and what came is taken,
// and the turn taken, when the asking is over. Two machines that ask each
// other at one moment would otherwise wait on each other for as long as
// the carrier lets them. The caller does not have two rounds of one machine
// run at once.
func (rs *Replacements) Round(ctx context.Context, r statement.Redealing, carrier Carrier, keyIDs []string) (replace.Turned, error) {
	questions, others, err := rs.asks(r)
	if err != nil {
		return replace.Turned{}, err
	}
	var later []error
	brought := make([]heard, 0, len(others))
	for _, to := range others {
		h := heard{from: to}
		if question, asked := questions[to.Index]; asked {
			if h.offer, err = carrier.Ask(ctx, to, question); err != nil {
				later = append(later, fmt.Errorf("ask %s for a key: %w", to.SigningKeyID, err))
			} else {
				h.question = question
			}
		}
		if h.parcel, err = carrier.Parcel(ctx, to, r.ID()); err != nil {
			later = append(later, fmt.Errorf("ask %s for its parcel: %w", to.SigningKeyID, err))
		} else {
			h.came = true
		}
		brought = append(brought, h)
	}
	return rs.turn(r, brought, keyIDs, later)
}

// heard is what a round brought of one member: its offer for the question
// this machine asked it — the question is there when the offer came —, and
// its parcel, when that came.
type heard struct {
	from            Custodian
	question, offer []byte
	parcel          []byte
	came            bool
}

// asks makes the questions of a round: one for each member this machine
// holds no offer of, when it deals. It returns them by place, with the
// other members of the new set in the order of their places.
func (rs *Replacements) asks(r statement.Redealing) (map[uint32][]byte, []Custodian, error) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	x, m, err := rs.the(r)
	if err != nil {
		return nil, nil, err
	}
	questions, others := map[uint32][]byte{}, make([]Custodian, 0, len(x.members))
	for _, to := range x.members {
		if to.Index == x.me {
			continue
		}
		others = append(others, to)
		if _, held := x.bids[to.Index]; held || !x.deals {
			continue
		}
		number := make([]byte, statement.NumberSize)
		if _, err := io.ReadFull(rs.c.Rand, number); err != nil {
			return nil, nil, err
		}
		question, err := m.Ask(to.Index, number)
		if errors.Is(err, replace.ErrStopped) || errors.Is(err, replace.ErrElsewhere) {
			// The turn says so: no key is asked for.
			continue
		}
		if err != nil {
			return nil, nil, err
		}
		questions[to.Index] = question
	}
	return questions, others, nil
}

// turn takes what a round brought — each offer as the answer to the
// question this machine asked, each parcel statement by statement — and
// takes the machine's turn.
func (rs *Replacements) turn(r statement.Redealing, brought []heard, keyIDs []string, later []error) (replace.Turned, error) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	x, m, err := rs.the(r)
	if err != nil {
		return replace.Turned{}, err
	}
	for _, h := range brought {
		if h.question != nil {
			bid, err := m.Bid(h.question, h.offer)
			if err != nil {
				later = append(later, fmt.Errorf("the offer of %s: %w", h.from.SigningKeyID, err))
			} else {
				x.bids[h.from.Index] = bid
			}
		}
		if h.came {
			for _, err := range take(m, h.parcel) {
				later = append(later, fmt.Errorf("the parcel of %s: %w", h.from.SigningKeyID, err))
			}
		}
	}
	bids := slices.SortedFunc(maps.Values(x.bids), func(a, b replace.Bid) int { return cmp.Compare(a.Place(), b.Place()) })
	turned, err := m.Turn(bids, keyIDs)
	if err != nil {
		return replace.Turned{}, err
	}
	if x.parcel, err = json.Marshal(turned.Parcel); err != nil {
		return replace.Turned{}, err
	}
	turned.Later = append(later, turned.Later...)
	return turned, nil
}

// take takes another member's parcel as it came.
func take(m replace.Member, raw []byte) []error {
	var p replace.Parcel
	if err := json.Unmarshal(raw, &p); err != nil {
		return []error{fmt.Errorf("failover: a parcel that does not decode: %w", err)}
	}
	return m.Take(p)
}

// Asked answers a question for a key, of a custodian that deals in a
// re-dealing this machine is a member of, with this machine's offer. The
// question is held to its asker — the signing key the policy names for the
// custodian in that place — before anything is made for it or kept of the
// re-dealing: a machine comes to keep a re-dealing by its own first round or
// by the question of a custodian that deals in it, and by nothing else.
func (rs *Replacements) Asked(question []byte) ([]byte, error) {
	peek, err := statement.PeekQuestion(question)
	if err != nil {
		return nil, err
	}
	if peek.Redealing == nil {
		return nil, errors.New("failover: the question names no re-dealing")
	}
	_, seated, err := rs.c.seat(*peek.Redealing)
	if err != nil {
		return nil, err
	}
	// A question that reads is of a custodian that deals in the re-dealing
	// it names (statement.Question): the place is one of the new set.
	check, _, known := seated(peek.Place)
	if !known {
		return nil, fmt.Errorf("failover: no verifier for the TEE of the custodian in place %d, which asks", peek.Place)
	}
	q, err := statement.ParseQuestion(question, statement.QuestionCheck{PolicySerial: check.PolicySerial, PolicySHA256: check.PolicySHA256,
		To: string(rs.c.SigningKeyID), From: check.From, Place: peek.Place, Key: check.Key})
	if err != nil {
		return nil, err
	}
	// The question is its asker's: only now is anything kept of the
	// re-dealing it names.
	rs.mu.Lock()
	defer rs.mu.Unlock()
	_, m, err := rs.the(*peek.Redealing)
	if err != nil {
		return nil, err
	}
	return m.Offer(q)
}

// Parcel gives this machine's parcel of the re-dealing of that ID: its own
// statements of it, as of its last round. Anybody may have it — each
// statement in it is under this machine's signature and its TEE's report,
// and a share that is dealt in it lies in an envelope to its recipient's
// key. Asking for it makes nothing and keeps nothing: of a re-dealing this
// machine has taken no round in since it was started, it has none
// (ErrNoParcel).
func (rs *Replacements) Parcel(redealing string) ([]byte, error) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	x, begun := rs.of[redealing]
	if !begun || x.parcel == nil {
		return nil, ErrNoParcel
	}
	return slices.Clone(x.parcel), nil
}
