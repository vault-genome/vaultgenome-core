// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package replace

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sort"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/kept"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// A re-dealing comes to stand for a member, and the new shares of its
// generations come in force (ADR 0042, decision 8, "When the new shares
// stand" and "More than one re-dealing of a set").
//
// The rules are internal/vault/redeal's, and they are of the set: of this
// re-dealing and of every other re-dealing of the same set that this
// machine keeps anything of. What the machine has done in each — what it
// opened, dealt, joined, accepted, has stand, put in force — and what it
// holds of the others' statements there is read from where it is kept
// each time, and remembered nowhere beside: a restart finds the same.
//
// A re-dealing stands for a machine on the acceptances, by every member of
// the new set, of the openings of its dealers: the dealings that deal no
// generation. A generation is put in force, in the re-dealing that stands,
// on the acceptances of every member for the dealings it is dealt in. Of
// each the machine signs a record that names the acceptances it went by.
// The record is kept, and on the audit log, before anything is destroyed
// for it and before the caller has it to send.

// ErrElsewhere says that another re-dealing of the set stands for this
// machine: it takes part in no other.
var ErrElsewhere = errors.New("replace: another re-dealing of the set stands for this machine")

// ErrOtherSide says that this machine has accepted the openings of a
// re-dealing of the set that leaves out another holder than this one does:
// it takes no part in this one, which so stands for nobody
// (internal/vault/redeal, the rule of one side).
var ErrOtherSide = errors.New("replace: this machine accepted the openings of a re-dealing of the set that leaves another holder out")

// refused says what the rules refused this machine: ErrOtherSide when the
// re-dealing leaves out another holder than one whose openings it has
// accepted, ErrElsewhere when another re-dealing stands for it.
func refused(err error) error {
	if errors.Is(err, redeal.ErrOtherSide) {
		return fmt.Errorf("%w: %v", ErrOtherSide, err)
	}
	return fmt.Errorf("%w: %v", ErrElsewhere, err)
}

// StoodPayload is the JSON payload of a KindCustodySetChanged audit event:
// that a re-dealing stands for this machine — when it names no generation
// —, or that this machine has put the new shares of the generations named
// in force in the re-dealing that stands for it.
type StoodPayload struct {
	PolicySerial uint64 `json:"policy_serial"`
	PolicySHA256 string `json:"policy_sha256"`
	// Index is the place of the machine that records.
	Index     uint32 `json:"index"`
	Redealing string `json:"redealing"`
	Rank      uint32 `json:"rank"`
	// From is the set whose shares are dealt anew, and To the set they are
	// dealt to: the set in force for this machine from this record on.
	From []statement.Seat `json:"from"`
	To   []statement.Seat `json:"to"`
	// InForce is the digest of this machine's record, Says what the
	// certificate it went by says, and Acceptances are the acceptances of
	// that certificate: one of every member of the new set.
	InForce     string                    `json:"in_force"`
	Says        string                    `json:"says"`
	Acceptances []statement.AcceptanceRef `json:"acceptances"`
	// Generations are the keys whose new shares are in force by it, oldest
	// first — of those its certificate accepts, each whose share the machine
	// held when it made the record —: none, when the record is that the
	// re-dealing stands.
	Generations []RedealtGeneration `json:"generations"`
	At          time.Time           `json:"at"`
}

// GoneSharePayload is the JSON payload of a KindKeyShareDestroyed audit
// event of a re-dealing: this machine's share of a generation's new
// sharing in one re-dealing, destroyed because the generation is in force
// in another — another of the same set, or one of the set that this
// sharing was dealt to, which replaces it.
type GoneSharePayload struct {
	PolicySerial uint64 `json:"policy_serial"`
	PolicySHA256 string `json:"policy_sha256"`
	Index        uint32 `json:"index"`
	// Redealing is the re-dealing whose share is destroyed, and InForce the
	// one in which the generation is in force.
	Redealing   string    `json:"redealing"`
	InForce     string    `json:"in_force"`
	Generation  uint64    `json:"generation"`
	KeyID       string    `json:"key_id"`
	Sharing     string    `json:"sharing"`
	Reason      string    `json:"reason"`
	DestroyedAt time.Time `json:"destroyed_at"`
}

// part is what this machine keeps of one re-dealing of the set, read for
// the rules.
type part struct {
	kept *kept.Redealing
	r    statement.Redealing
	// own are this machine's acceptances there. agreed is what its
	// acceptance of the openings says, and says what its acceptance of each
	// generation says, by genome key: empty where it has none.
	own    []accepted
	agreed string
	says   map[string]string
	// said are the acceptances kept there, its own among them, by member
	// and by what they say; forced the records kept there that something
	// was put in force, the same way.
	said   map[uint32]map[string]heard
	forced map[uint32]map[string]told
}

// heard is an acceptance as it is kept, and as it reads; told a record
// that something was put in force.
type heard struct {
	kept.Statement
	a statement.Acceptance
}

type told struct {
	kept.Statement
	f statement.InForce
}

// me is this machine as the re-dealing names it.
func (m Member) me() string { return m.Redealing.To[m.Place-1].ID }

func ids(seats []statement.Seat) []redeal.ID {
	out := make([]redeal.ID, len(seats))
	for i, s := range seats {
		out[i] = redeal.ID(s.ID)
	}
	return out
}

func sameSet(a, b []statement.Seat) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// read reads what this machine keeps of one re-dealing of the set into a
// part, and into the Holder under the rank and the place in the order
// given.
func (m Member) read(k *kept.Redealing, rank, order int, h *redeal.Holder) (*part, error) {
	r := k.Redealing()
	p := &part{kept: k, r: r, says: map[string]string{}, said: map[uint32]map[string]heard{}, forced: map[uint32]map[string]told{}}
	a := redeal.Attempt{Rank: rank, Order: order, Dealers: ids(r.Dealers()), Members: ids(r.To)}
	// Its side: the holder it leaves out of the new set — the machine in the
	// place that changes; none, of a renewal.
	if come, ok := r.Comes(); ok {
		a.Leaves = redeal.ID(r.From[come.Place-1].ID)
	}
	if err := h.Add(a); err != nil {
		return nil, err
	}
	me, place := m.me(), uint32(0)
	for _, s := range r.To {
		if s.ID == me {
			place = s.Place
		}
	}
	seen := h.Seen[rank]
	// What it dealt there: its opening, and its generations. The others'
	// dealings it keeps tell nothing of that, and are not read here.
	dealings, err := k.Said(kept.Dealing)
	if err != nil {
		return nil, err
	}
	for _, s := range dealings {
		if s.Place != place {
			continue
		}
		d, err := statement.ReadDealing(s.Raw)
		if err != nil || d.Place != place || d.Redealing.ID() != r.ID() {
			continue
		}
		if len(d.Generations) == 0 {
			seen.Opened = true
		}
		for _, g := range d.Generations {
			seen.Dealt[g.KeyID] = true
		}
	}
	// The shares it holds there.
	held, err := k.Shares()
	if err != nil {
		return nil, err
	}
	for _, s := range held {
		if s.DestroyedAt.IsZero() {
			seen.Share[s.KeyID] = true
		}
	}
	// What was accepted there: by this machine first — the others' count
	// when they say what its own says.
	acceptances, err := k.Said(kept.Acceptance)
	if err != nil {
		return nil, err
	}
	for _, s := range acceptances {
		// One it keeps as its own and that is none stops the machine: it does
		// not go on as if it had accepted nothing. What lies among the
		// others' and is none is nobody's.
		var a statement.Acceptance
		err := json.Unmarshal(s.Raw, &a)
		switch own := s.Place == place && place != 0; {
		case own && err != nil:
			return nil, fmt.Errorf("replace: an acceptance this machine keeps as its own: %w", err)
		case own && (a.Place != s.Place || a.Redealing != r.ID()):
			return nil, errors.New("replace: an acceptance this machine keeps as its own is another machine's, or of another re-dealing")
		case err != nil || a.Place != s.Place:
			continue
		}
		if p.said[s.Place] == nil {
			p.said[s.Place] = map[string]heard{}
		}
		p.said[s.Place][a.Says()] = heard{Statement: s, a: a}
		if s.Place != place {
			continue
		}
		p.own = append(p.own, accepted{raw: s.Raw, digest: s.Digest, a: a})
		if len(a.Generations) == 0 {
			p.agreed = a.Says()
		}
		for _, g := range a.Generations {
			p.says[g.KeyID] = a.Says()
		}
	}
	// The machine that comes in accepts the openings after every holder that
	// deals (internal/vault/redeal): until it has, it counts the acceptance
	// of a holder that deals by what its own would say — of the opening of
	// each of them, as it holds them.
	if k == m.Kept && p.agreed == "" && !slices.ContainsFunc(r.Dealers(), func(s statement.Seat) bool { return s.ID == me }) {
		if would, ok := m.wouldAgree(); ok {
			for _, d := range r.Dealers() {
				if _, ok := p.said[d.Place][would]; ok {
					if err := h.Agreed(rank, redeal.ID(d.ID)); err != nil {
						return nil, err
					}
				}
			}
		}
	}
	for _, seat := range r.To {
		if _, ok := p.said[seat.Place][p.agreed]; ok {
			if err := h.Agreed(rank, redeal.ID(seat.ID)); err != nil {
				return nil, err
			}
		}
		for keyID, says := range p.says {
			if _, ok := p.said[seat.Place][says]; ok {
				if err := h.Accepted(rank, keyID, redeal.ID(seat.ID)); err != nil {
					return nil, err
				}
			}
		}
	}
	// What was put in force there: that the re-dealing stands for a member,
	// by its record of the certificate of the openings; and, of this
	// machine's own records, the generations.
	records, err := k.Said(kept.InForce)
	if err != nil {
		return nil, err
	}
	for _, s := range records {
		var f statement.InForce
		if err := json.Unmarshal(s.Raw, &f); err != nil || f.Place != s.Place {
			continue
		}
		if p.forced[s.Place] == nil {
			p.forced[s.Place] = map[string]told{}
		}
		p.forced[s.Place][f.Says] = told{Statement: s, f: f}
	}
	for _, seat := range r.To {
		if _, ok := p.forced[seat.Place][p.agreed]; ok {
			if err := h.Stood(rank, redeal.ID(seat.ID)); err != nil {
				return nil, err
			}
		}
	}
	for keyID, says := range p.says {
		if _, ok := p.forced[place][says]; ok {
			seen.InForce[keyID] = true
		}
	}
	return p, nil
}

// family reads this machine's part in the re-dealings of the set: the
// Holder the rules are asked of, what it keeps of each re-dealing by the
// rank the Holder has it under, and the rank of this re-dealing. The
// re-dealings are in the order of their policies and, under one policy, of
// their ranks.
func (m Member) family() (*redeal.Holder, map[int]*part, int, error) {
	if !seat(m.Redealing, m.Place) {
		return nil, nil, 0, fmt.Errorf("replace: no place %d in the set this re-dealing deals to", m.Place)
	}
	all := append([]*kept.Redealing{m.Kept}, m.Others...)
	sort.SliceStable(all, func(a, b int) bool {
		ra, rb := all[a].Redealing(), all[b].Redealing()
		if ra.PolicySerial != rb.PolicySerial {
			return ra.PolicySerial < rb.PolicySerial
		}
		return ra.Rank < rb.Rank
	})
	h, err := redeal.NewHolder(redeal.ID(m.me()), nil)
	if err != nil {
		return nil, nil, 0, err
	}
	parts, mine, order := map[int]*part{}, -1, 0
	for rank, k := range all {
		r := k.Redealing()
		if !sameSet(r.From, m.Redealing.From) {
			return nil, nil, 0, fmt.Errorf("replace: the re-dealing %.12s is of another set than this one", r.ID())
		}
		// Its place in the order of the set's re-dealings: by its policy, and
		// by the machine of the reserve it goes to. Two that go to one machine
		// of the reserve — into one place of the set, or into another — have
		// one place in that order (redeal.Attempt.Order).
		if rank > 0 {
			if before := all[rank-1].Redealing(); before.PolicySerial != r.PolicySerial || before.Rank != r.Rank {
				order++
			}
		}
		p, err := m.read(k, rank, order, h)
		if err != nil {
			return nil, nil, 0, err
		}
		parts[rank] = p
		if k == m.Kept {
			mine = rank
		}
	}
	return h, parts, mine, nil
}

// wouldAgree is what this machine's acceptance of the openings would say —
// of the opening of every dealer, as it holds them —; false while it does
// not hold the opening of each.
func (m Member) wouldAgree() (string, bool) {
	joints, err := m.joints()
	if err != nil {
		return "", false
	}
	for _, j := range joints {
		if len(j.keyIDs) == 0 {
			return statement.Acceptance{Redealing: m.Redealing.ID(), Dealings: j.refs()}.Says(), true
		}
	}
	return "", false
}

// elsewhere says ErrElsewhere when another re-dealing of the set stands for
// this machine, and ErrOtherSide when it accepted the openings of one that
// leaves another holder out: in either it takes no part in this one.
func (m Member) elsewhere() error {
	h, _, rank, err := m.family()
	if err != nil {
		return err
	}
	if err := h.MayTakePart(rank); err != nil {
		return refused(err)
	}
	return nil
}

// stopped says ErrStopped when a fault is on this machine's record of the
// re-dealing: a dealing it did not take, or an accusation. One is enough,
// and one is read: every act of the machine asks this first, and what a
// faulty machine had it keep is not read again at each.
func (m Member) stopped() error {
	for _, kind := range []kept.Kind{kept.Refused, kept.Accusation} {
		one, err := m.Kept.Any(kind)
		if err != nil {
			return err
		}
		if one {
			return fmt.Errorf("%w: it keeps a statement of kind %q", ErrStopped, kind)
		}
	}
	return nil
}

// place reads, from a statement as it came, the place its maker says it
// has: so that the statement can be held to the machine the policy has
// there. Nothing of it is believed.
func place(what string, raw []byte, limit int) (uint32, error) {
	if len(raw) > limit {
		return 0, fmt.Errorf("replace: %s of %d bytes; one is at most %d", what, len(raw), limit)
	}
	var head struct {
		Place uint32 `json:"place"`
	}
	if err := json.Unmarshal(raw, &head); err != nil {
		return 0, fmt.Errorf("replace: %s: %w", what, err)
	}
	return head.Place, nil
}

// other returns what the statements of the machine in a place are held to,
// when it is another member of the new set.
func (m Member) other(what string, place uint32) (statement.RedealingCheck, error) {
	var check statement.Check
	ok := false
	if m.Machines != nil {
		check, _, ok = m.Machines(place)
	}
	if !ok || place == m.Place || !seat(m.Redealing, place) {
		return statement.RedealingCheck{}, fmt.Errorf("replace: %s of place %d, where no other member of this re-dealing's new set is", what, place)
	}
	return statement.RedealingCheck{Check: check, Redealing: m.Redealing}, nil
}

// Accepted takes the acceptance of another member as it came: it is that
// member's — under its signature and its TEE's report — and of this
// re-dealing, or it is not taken. It is kept, and counts for a certificate
// when it says what this machine's own says. One that is kept is taken
// when it comes again: a report of a TEE is not checked twice.
func (m Member) Accepted(raw []byte) error {
	from, err := place("an acceptance", raw, statement.MaxDealingBytes)
	if err != nil {
		return err
	}
	check, err := m.other("an acceptance", from)
	if err != nil {
		return err
	}
	said, err := m.Kept.Said(kept.Acceptance)
	if err != nil || has(said, from, statement.Digest(raw)) {
		return err
	}
	if _, err := statement.ParseAcceptance(raw, check); err != nil {
		return err
	}
	_, err = m.Kept.Put(kept.Acceptance, from, raw)
	return err
}

// InForce takes another member's record that it put something of this
// re-dealing in force — that the re-dealing stands for it, or a generation
// — as it came: it is that member's, or it is not taken. It is kept. One
// that is kept is taken when it comes again.
func (m Member) InForce(raw []byte) error {
	from, err := place("a record that the re-dealing is in force", raw, statement.MaxBytes)
	if err != nil {
		return err
	}
	check, err := m.other("a record that the re-dealing is in force", from)
	if err != nil {
		return err
	}
	said, err := m.Kept.Said(kept.InForce)
	if err != nil || has(said, from, statement.Digest(raw)) {
		return err
	}
	if _, err := statement.ParseInForce(raw, check); err != nil {
		return err
	}
	_, err = m.Kept.Put(kept.InForce, from, raw)
	return err
}

// force makes and keeps this machine's record that it put in force what
// the acceptances that say one thing accept — the rules have found one of
// every member of the new set. The certificate is held once more, as
// whoever reads the record will hold it: an acceptance that lies under a
// member's place and is another machine's makes none.
func (m Member) force(p *part, says string) error {
	acceptances, refs := make([]statement.Acceptance, len(p.r.To)), make([]statement.AcceptanceRef, len(p.r.To))
	for i, seat := range p.r.To {
		s := p.said[seat.Place][says]
		acceptances[i], refs[i] = s.a, statement.AcceptanceRef{Place: s.Place, SHA256: s.Digest}
	}
	if _, err := statement.Certificate(m.Redealing, acceptances); err != nil {
		return err
	}
	raw, err := m.Maker.PutInForce(m.Redealing, says, refs, m.Clock.Now())
	if err != nil {
		return err
	}
	_, err = m.Kept.Put(kept.InForce, m.Place, raw)
	return err
}

// Stand does what the rules let this machine do with the certificates it
// holds. The re-dealing comes to stand for it, on the acceptances of the
// openings by every member of the new set — when no re-dealing of the set
// stands for it yet, and behind another dealer when it has opened a later
// one. And, once it stands, the machine puts in force every generation it
// holds its share of and the acceptances of every member for: its shares
// of that generation in the other re-dealings of the set are destroyed
// then, and so is its share of the sharing replaced, where that is one it
// keeps of an earlier re-dealing (Earlier). A generation whose share it
// holds no more is put in force for nothing, and holds back none of the
// others (mayForce).
//
// Each of these is a record this machine signs, keeps and puts on the log
// (CUSTODY_SET_CHANGED) before anything is destroyed for it. Stand returns
// its records as it keeps them, each on the log: the caller sends each to
// every member, again when it was sent before. Done again it does nothing
// twice, and finishes what a restart interrupted. With a fault on this
// machine's record of the re-dealing it puts nothing more in force, and
// says ErrStopped — what it put in force before the fault it finishes; with
// another re-dealing of the set standing for it, ErrElsewhere. That a
// certificate is not whole yet, or that the rules do not let the
// re-dealing stand yet, is no error: there is nothing new to return.
func (m Member) Stand() ([][]byte, error) {
	if err := m.stopped(); err != nil {
		// What it put in force before the fault is finished all the same: its
		// record on the log, and what is destroyed for it.
		if _, serr := m.settle(); serr != nil {
			return nil, serr
		}
		return nil, err
	}
	h, parts, rank, err := m.family()
	if err != nil {
		return nil, err
	}
	if err := h.MayTakePart(rank); err != nil {
		return nil, refused(err)
	}
	p := parts[rank]
	// What it stands on of its own is on its log first: an acceptance kept
	// while the log took no record of it — or before a restart — is recorded
	// before any record that names it, and while the log takes none nothing
	// stands.
	for _, own := range p.own {
		if err := m.record(own); err != nil {
			return nil, err
		}
	}
	if h.Stand(rank) == nil {
		if err := m.force(p, p.agreed); err != nil {
			return nil, err
		}
	}
	for _, own := range p.own {
		// A generation is put in force where the re-dealing stands, once.
		if !m.mayForce(h, rank, own) {
			continue
		}
		if err := m.force(p, own.a.Says()); err != nil {
			return nil, err
		}
	}
	return m.settle()
}

// mayForce says whether the rules let this machine put in force what an
// acceptance of its own accepts of generations: every generation of it
// whose share the machine holds there may be put in force
// (redeal.Holder.MayPutInForce), and there is one. A generation comes in
// force on its own certificate (ADR 0042, decision 8; the models of part
// eight: InForce(i, g, …)), and the generations one dealing deals share
// theirs. One whose share the machine holds no more there — the policy's
// count of generations took it, the generation being past what the policy
// keeps (failover.Keeper) — is put in force for nothing, and holds back none
// of the others: had it, a re-dealing whose certificate came after the
// count would leave every generation dealt with that one by the sharing it
// replaces, for good — and the share of the machine replaced would give
// each again with any one other.
func (m Member) mayForce(h *redeal.Holder, rank int, own accepted) bool {
	some := false
	for _, g := range own.a.Generations {
		if !h.Seen[rank].Share[g.KeyID] {
			continue
		}
		if h.MayPutInForce(rank, g.KeyID) != nil {
			return false
		}
		some = true
	}
	return some
}

// settle finishes what this machine has put in force, and returns its
// records of it as it keeps them: each on the log, and the machine's shares
// of each generation in the other re-dealings of the set destroyed for it.
// What is on the log, what is destroyed, and what the caller has, is what
// is kept: read from there, so that what a restart interrupted is finished
// the same way as what was done now.
func (m Member) settle() ([][]byte, error) {
	h, parts, rank, err := m.family()
	if err != nil {
		return nil, err
	}
	p := parts[rank]
	holds := func(keyID string) bool { return h.Seen[rank].Share[keyID] }
	var out [][]byte
	// That the re-dealing stands first, then its generations.
	for _, set := range []bool{true, false} {
		for _, own := range p.own {
			record, forced := p.forced[m.Place][own.a.Says()]
			if !forced || (len(own.a.Generations) == 0) != set {
				continue
			}
			gens, err := m.stood(own, record, holds)
			if err != nil {
				return nil, err
			}
			if len(own.a.Generations) > 0 && len(gens) == 0 {
				// Every share it accepted there went before its record was on
				// the log: nothing of it is in force, and the record is sent to
				// nobody.
				continue
			}
			for _, g := range gens {
				for r := 0; r < len(parts); r++ {
					if r == rank {
						continue
					}
					if err := m.gone(parts[r].kept, g, goneInTheSet); err != nil {
						return nil, err
					}
				}
				// And what it keeps of the generation in the re-dealings before
				// this one: its share of the sharing replaced, where a
				// re-dealing made that; and a share of another sharing, made
				// there and in force for it never — the generation is held
				// by the set this re-dealing deals to, and nothing earlier
				// puts it in force again.
				for _, earlier := range m.Earlier {
					if err := m.gone(earlier, g, goneBefore(g.Sharing)); err != nil {
						return nil, err
					}
				}
			}
			out = append(out, record.Raw)
		}
	}
	// Once this re-dealing stands for the machine, a re-dealing before it
	// whose every share is gone for it — each generation of it in force
	// here, or past the count — is over for it, and nothing more is dealt
	// to it there that it is to keep: whatever its dealers come to hold of
	// the set it dealt from is held by the members of this one, and dealt
	// here. And so is another re-dealing of the set whose every share is
	// gone for it, or that it made none in: that one stands for it no more
	// (ErrElsewhere). The keys it offered the dealers there go. While no
	// re-dealing of the set stands for it — there is no record that this
	// one does —, none is over for it here: one whose shares the count took
	// may stand for it yet. And one before it made no share in may stand
	// for it yet: that one is over by the count alone (failover.Keeper).
	if len(out) == 0 {
		return out, nil
	}
	for _, o := range m.Earlier {
		if err := m.spendOver(o, true); err != nil {
			return nil, err
		}
	}
	for r := 0; r < len(parts); r++ {
		if r != rank {
			if err := m.spendOver(parts[r].kept, false); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

// spendOver spends the keys this machine offered in a re-dealing other than
// this one, once that is over for it (settle): every share it made there
// gone, and — of one before this one (before) — one made.
func (m Member) spendOver(o *kept.Redealing, before bool) error {
	made, gone, err := Gone(o)
	if err != nil || !gone || (before && !made) {
		return err
	}
	return SpendOffered(o, m.Journal, m.Place, m.Clock.Now())
}

// stood puts this machine's record that it put a certificate in force on
// the log — once — and returns the generations the record puts in force:
// of those the certificate accepts, each whose share the machine holds when
// the record is made (holds); of a record on the log already, those it
// names. A record of generations names one at least: of a certificate whose
// every share went before its record there is none — a record that names no
// generation says that the re-dealing stands.
func (m Member) stood(own accepted, record told, holds func(keyID string) bool) ([]statement.AcceptedGeneration, error) {
	f := record.f
	p := StoodPayload{PolicySerial: m.Redealing.PolicySerial, PolicySHA256: m.Redealing.PolicySHA256, Index: m.Place, Redealing: m.Redealing.ID(), Rank: m.Redealing.Rank,
		From: m.Redealing.From, To: m.Redealing.To, InForce: record.Digest, Says: f.Says, Acceptances: f.Acceptances, At: f.At}
	var gens []statement.AcceptedGeneration
	err := m.Journal(func(events []audit_event.AuditEvent, emit func(audit_event.Kind, []byte) error) error {
		// What the log reads as now, each time the log is read for it.
		gens, p.Generations = nil, []RedealtGeneration{}
		for _, e := range events {
			var was StoodPayload
			if e.Kind == audit_event.KindCustodySetChanged && json.Unmarshal(e.Payload, &was) == nil && was.InForce == record.Digest {
				for _, g := range own.a.Generations {
					if slices.ContainsFunc(was.Generations, func(r RedealtGeneration) bool { return r.KeyID == g.KeyID }) {
						gens = append(gens, g)
					}
				}
				return nil
			}
		}
		// The chain of each generation, as the machine has it when the
		// record is made (chains).
		chains, err := m.chains(own.a)
		if err != nil {
			return err
		}
		for _, g := range own.a.Generations {
			if !holds(g.KeyID) {
				continue
			}
			n, _ := bundle.GenerationOf(g.KeyID)
			gens = append(gens, g)
			p.Generations = append(p.Generations, RedealtGeneration{Generation: n, KeyID: g.KeyID, Sentinel: chains[g.KeyID].Sentinel, Turn: chains[g.KeyID].Turn, Sharing: g.Sharing, NewSharing: g.Commitments.ID()})
		}
		if len(own.a.Generations) > 0 && len(gens) == 0 {
			return nil
		}
		payload, err := json.Marshal(p)
		if err != nil {
			return err
		}
		return emit(audit_event.KindCustodySetChanged, payload)
	})
	return gens, err
}

// goneInTheSet is why a share of a generation that this machine keeps of
// another re-dealing of the set goes, the generation being in force in this
// one: of whichever sharing it is.
func goneInTheSet(string) string {
	return "the generation is in force in another re-dealing of the set"
}

// goneBefore is why a share of a generation that this machine keeps of a
// re-dealing before this one goes, the generation being in force in this
// one, which replaces the sharing named: a share of that sharing is
// replaced, and a share of another, made there and in force for it never,
// comes in force no more.
func goneBefore(replaced string) func(sharing string) string {
	return func(sharing string) string {
		if sharing == replaced {
			return "the sharing is replaced: the generation is in force in a re-dealing of the set that held it"
		}
		return "the generation is in force in a re-dealing of a later set: this share comes in force no more"
	}
}

// gone destroys this machine's shares of a generation in another re-dealing
// that it keeps, the generation being in force in this one — each share
// for the reason why gives of its sharing, the destruction on the log
// first, once —, and with them the keys it offered for that generation
// there, whether it made a share there or not: the generation comes to it
// there no more (SpendGeneration).
func (m Member) gone(o *kept.Redealing, g statement.AcceptedGeneration, why func(sharing string) string) error {
	held, err := o.Shares()
	if err != nil {
		return err
	}
	in := o.Redealing()
	for _, s := range held {
		if s.KeyID != g.KeyID || !s.DestroyedAt.IsZero() {
			continue
		}
		reason := why(s.Sharing)
		// The time of the destruction is the one on the log: when a restart
		// fell between the record and the destruction, that of the record.
		at := m.Clock.Now().UTC()
		n, _ := bundle.GenerationOf(g.KeyID)
		p := GoneSharePayload{PolicySerial: in.PolicySerial, PolicySHA256: in.PolicySHA256, Index: m.Place, Redealing: in.ID(), InForce: m.Redealing.ID(),
			Generation: n, KeyID: g.KeyID, Sharing: s.Sharing, Reason: reason, DestroyedAt: at}
		payload, err := json.Marshal(p)
		if err != nil {
			return err
		}
		err = m.Journal(func(events []audit_event.AuditEvent, emit func(audit_event.Kind, []byte) error) error {
			for _, e := range events {
				var was GoneSharePayload
				if e.Kind == audit_event.KindKeyShareDestroyed && json.Unmarshal(e.Payload, &was) == nil && was.Redealing == p.Redealing && was.KeyID == p.KeyID && was.Sharing == p.Sharing {
					at = was.DestroyedAt
					return nil
				}
			}
			return emit(audit_event.KindKeyShareDestroyed, payload)
		})
		if err != nil {
			return err
		}
		if err := o.DestroyShare(g.KeyID, at); err != nil {
			return err
		}
	}
	return SpendGeneration(o, m.Journal, m.Place, g.KeyID, m.Clock.Now())
}
