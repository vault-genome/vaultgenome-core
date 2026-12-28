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
	"time"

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
	// digest is the policy's, in hex, as every re-dealing under it names
	// it: computed once (NewReplacements), the policy being this machine's
	// for its life (policyDigest).
	digest string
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
	// Store is where this machine keeps re-dealings, and the lineage it was
	// shown when it came into a set.
	Store *kept.Store
	// Holds, Share, Sealed and Chain are its keepers', as one machine has
	// them (Keepers): the sharings this machine holds a checked share of
	// (Keepers.Holdings), its share of a genome key in one of them by the
	// sharing (Keepers.ShareOf), the commitments of the sharing the sentinel
	// dealt of a genome key (Keepers.Sealed), and the chain a genome key's
	// generation is of — the ID of its sentinel and, under a fleet, its turn
	// — as this machine's own log has it (Keepers.ChainOf): none when its log
	// says nothing of the generation. That chain is what its dealings name
	// for a generation, and its records of a re-dealing
	// (replace.Member.Chain). Lineage is the sets of its lineage with the
	// re-dealings that stand for it, as the keeper whose word the machine
	// answers with has them (Keeper.Lineage).
	Holds   func() ([]statement.Holding, error)
	Share   func(keyID, sharing string) (keyshare.Share, error)
	Sealed  func(keyID string) (replace.Sealed, bool)
	Lineage func() ([][]statement.Seat, []string)
	Chain   func(keyID string) replace.Chain
	// Stop reads the operator's stop list, which stops the re-dealings where
	// it stops everything. It is read anew before every step (Stopped): a
	// round waits for the others, and for the log, and a stop may come while
	// it does.
	Stop StopList
	// Journal opens this machine's audit log for the time of act, and Clock
	// is its clock. Rand is what a dealing draws from: the system's when
	// nil.
	Journal func(act func(events []audit_event.AuditEvent, emit func(audit_event.Kind, []byte) error) error) error
	Clock   shared_time.Clock
	Rand    io.Reader
	// Unserved is told what this machine could not give another, for a reason
	// of its own (ServeOffer, ServeLineage, Shows): its log is where that
	// belongs.
	Unserved func(what string, err error)
}

// ErrNoMember says that a re-dealing is none this machine takes part in.
// ErrNotShown says that it is one of a set this machine does not know to
// have been in force: neither the policy's own, nor one that a re-dealing
// which stands for this machine left, nor one it was shown the lineage of.
// ErrNoParcel says that this machine has no parcel of a re-dealing: it has
// taken no round in it since it was started. ErrNoStatement says that its
// parcel holds no statement of that digest. ErrStopStands says that the
// operator's stop stands, here or at the machine that was asked, and
// ErrStopUnread that this machine cannot read the operator's stop list:
// either way it takes no step of a re-dealing, and gives nothing of one.
var (
	ErrNoMember    = errors.New("failover: this machine is no member of that re-dealing")
	ErrNotShown    = errors.New("failover: this machine does not know the set that re-dealing deals anew to have been in force")
	ErrNoParcel    = errors.New("failover: this machine has no parcel of that re-dealing: it has taken no round in it")
	ErrNoStatement = errors.New("failover: this machine's parcel of that re-dealing holds no statement of that digest")
	ErrStopStands  = errors.New("failover: the operator's stop stands, and no re-dealing goes on")
	ErrStopUnread  = errors.New("failover: the operator's stop list could not be read, and no re-dealing goes on")
)

// seat holds a re-dealing to the form of what this machine takes part in,
// and finds the machine's place in it and what the statements of the
// machine in each place are held to. The re-dealing is one the policy lets
// custodians make: under this policy, a replacement, by the machine the
// reserve has at the rank named, that deals to this machine. Or one of a
// policy before this one that left this policy's own set, each machine in
// its place (inherits): this policy names that set, and goes on with it.
// Nothing here renews a set, and no machine takes part in a renewal: every
// custodian of a set would have to open one, and none does.
//
// Whether the set whose shares it deals anew is one this machine knows to
// have been in force is not asked here (Replacements.knows): seat reads
// nothing of what the machine keeps, and keeps nothing. It is what a
// question is held to before anything is made for it — a question is taken
// as its asker's by what seat gives, whatever set it is of.
func (c Replacing) seat(r statement.Redealing) (uint32, func(place uint32) (statement.Check, kms.Suite, bool), error) {
	p, digest := c.Policy, c.policyDigest()
	if err := r.Validate(); err != nil {
		return 0, nil, err
	}
	come, replaces := r.Comes()
	inherited := c.inherits(r)
	switch {
	case !inherited && r.PolicySerial < p.Serial:
		return 0, nil, fmt.Errorf("%w: it is under policy serial %d (%.12s), before the serial %d this machine carries out, and leaves another set than this policy names", ErrNoMember, r.PolicySerial, r.PolicySHA256, p.Serial)
	case !inherited && (r.PolicySerial != p.Serial || r.PolicySHA256 != digest):
		return 0, nil, fmt.Errorf("%w: it is under policy serial %d (%.12s), and this machine carries out serial %d", ErrNoMember, r.PolicySerial, r.PolicySHA256, p.Serial)
	case !replaces:
		return 0, nil, fmt.Errorf("%w: it renews the shares of a set, and nothing here takes part in a renewal", ErrNoMember)
	}
	// The machine that comes in by a re-dealing this policy inherits came by
	// the reserve of the policy it was made under, and this policy names it
	// in its place: it is none of this policy's reserve.
	if !inherited {
		if named, err := p.replacement(digest, r.From, come.Place, r.Rank); err != nil || named.ID() != r.ID() {
			return 0, nil, fmt.Errorf("%w: %s comes in at rank %d, and is not the machine the policy's reserve has there", ErrNoMember, come.ID, r.Rank)
		}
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
	named := p.named(digest, c.Machines)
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
		if inherited {
			// The machine this policy names in that place, under the policy
			// the re-dealing was made under: each of its statements names
			// that policy (statement.Head), as replace.Named.Inherited holds
			// a step of it.
			check.PolicySerial, check.PolicySHA256 = r.PolicySerial, r.PolicySHA256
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

// inherits says whether the re-dealing is one of a policy before this one
// that left this policy's own set, each machine in its place. This policy
// inherits what such a re-dealing made (InheritedRedealings), and each of
// its members goes on with it under this policy — its rounds, its answers —
// until it stands for the member and every generation it deals is in force
// there, as a restart under the policy it was made under would go on with
// it (ADR 0042, decision 8, under the operator's next policy): or what it
// replaced stays in force for one member and not for another, and the
// share of the machine that was lost opens a generation again with that
// member's. Which such re-dealing this machine goes on with is asked of
// what it keeps (Replacements.knows): one it took part in under the policy
// before, and no other.
func (c Replacing) inherits(r statement.Redealing) bool {
	return r.PolicySerial < c.Policy.Serial && slices.Equal(r.To, c.Policy.Set())
}

// member is this machine as a member of a re-dealing it takes part in
// (seat), with what it keeps of it: made, when it kept nothing of it yet.
// What it keeps of the other re-dealings of the same set goes with it: the
// rules of more than one re-dealing are of the set, and at most one of them
// stands. A rank of the reserve names one machine, and that machine comes
// into one place: of two re-dealings of the set to the machine at one rank,
// this machine takes part in the one it came to keep first, and in the
// other not at all. earlier are the re-dealings that stand for this
// machine, by which the set whose shares are dealt anew came to be: what it
// keeps there of a generation goes when the generation is in force here.
// policyDigest is the policy's digest in hex: the one computed when the
// machine was made, or, for a Replacing that was not, the policy's own.
func (c Replacing) policyDigest() string {
	if c.digest != "" {
		return c.digest
	}
	return hex.EncodeToString(c.Policy.Digest())
}

func (c Replacing) member(r statement.Redealing, earlier []statement.Redealing) (replace.Member, error) {
	place, seated, err := c.seat(r)
	if err != nil {
		return replace.Member{}, err
	}
	all, err := c.Store.Redealings()
	if err != nil {
		return replace.Member{}, err
	}
	var others []statement.Redealing
	id := r.ID()
	for _, o := range all {
		if o.PolicySerial != r.PolicySerial || o.PolicySHA256 != r.PolicySHA256 || !slices.Equal(o.From, r.From) || o.ID() == id {
			continue
		}
		// Another re-dealing of the set to the same machine of the reserve, into
		// another place, is of the set's as any other: of those that leave
		// different holders out this machine accepts the openings of one side
		// (internal/vault/redeal, the rule of one side).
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
		Machines: seated, Rand: c.Rand, Kept: own, Journal: c.stoppable, Clock: c.Clock,
		// What the sentinel dealt, which sharings this machine holds a
		// checked share of, and its share of the one dealt anew: its
		// keeper's.
		Sharing: c.Sealed, Holds: c.Holds, Held: c.Share, Chain: c.Chain,
	}
	for _, o := range others {
		k, err := c.Store.Of(o)
		if err != nil {
			return replace.Member{}, err
		}
		m.Others = append(m.Others, k)
	}
	for _, e := range earlier {
		k, err := c.Store.Of(e)
		if err != nil {
			return replace.Member{}, err
		}
		m.Earlier = append(m.Earlier, k)
	}
	return m, nil
}

// Carrier brings this machine what another member of a re-dealing has for
// it: over the custodians' listeners in a deployment, from hand to hand in a
// test. Every statement carried is under its maker's signature and its TEE's
// report, and is taken as its maker's or not at all: a carrier is trusted
// with nothing. What it brings it reads no further than the length it is
// given — the most bytes the protocol lets that thing take.
type Carrier interface {
	// Ask gives the member a question for a key and brings back its offer.
	Ask(ctx context.Context, to Custodian, question []byte) ([]byte, error)
	// Contents brings the contents of the member's parcel of the re-dealing
	// of that ID (replace.Contents), and Statement one statement of that
	// parcel by its digest (statement.Digest), each as it came: no more
	// than n bytes.
	Contents(ctx context.Context, to Custodian, redealing string, n int) ([]byte, error)
	Statement(ctx context.Context, to Custodian, redealing, digest string, n int) ([]byte, error)
	// Lineage brings how the set in force for that machine came to be, as
	// the machine gives it (Replacements.Lineage).
	Lineage(ctx context.Context, to Custodian) ([]byte, error)
}

// Replacements are the re-dealings a machine takes part in, each carried
// out round by round. What a machine does in a re-dealing it does in its
// rounds, one after another, and what it reads of its keeper it reads
// there: the caller has a round run when no pass of the keeper does — but
// while the round waits for the others, when it reads nothing of the
// keeper and the caller may take the keeper's passes (Meanwhile). What the
// other members have for it, the machine fetches in its rounds; what
// reaches it between them is a question for a key, answered at once to the
// custodian whose question it is, and a request for what its parcel holds,
// for a statement of it, or for the lineage of its set, which anybody may
// have. Nothing that arrives is kept
// to be looked at later: a machine keeps of a re-dealing what its own acts
// keep. Of a question it could not answer, for want of knowing the set, it
// remembers whose it was, and asks that custodian how the set came to be
// at its next round (Learn).
type Replacements struct {
	c Replacing

	mu sync.Mutex
	of map[string]*replacement
	// What this machine knows of sets, as of its last round (refresh): the
	// sets it knows to have been in force, each with the rank of the
	// reserve its replacement went to; the re-dealings that stand for it,
	// in the order of its lineage; and the lineage it was shown and keeps.
	// What reaches the machine between its rounds is held to these, and
	// reads nothing of its keeper.
	known    []inForceSet
	standing []statement.Redealing
	shown    replace.Lineage
	// unshown is the custodian whose question this machine could not
	// answer for want of the set's lineage, and the set: the machine asks
	// that custodian how the set came to be (Learn).
	unshown *unshown
}

// inForceSet is a set of custodians this machine knows to have been in
// force, and the rank of the reserve that the last replacement before it
// went to: none, of the policy's own set.
type inForceSet struct {
	set  []statement.Seat
	rank uint32
}

// unshown is a question for a key this machine did not answer: who asked,
// and of which set.
type unshown struct {
	by   Custodian
	from []statement.Seat
}

// replacement is one re-dealing as this machine carries it out: the offers
// it holds of the other members, by place and by what each is for — the
// opening, or a generation: a key for one envelope (finding A1-5) —, asked
// for again when the machine is started again; and its parcel as of its
// last turn.
type replacement struct {
	r       statement.Redealing
	members []Custodian
	me      uint32
	deals   bool
	bids    map[bidAt]replace.Bid
	// given is the machine's parcel as of its last turn, and contents what
	// it holds, as they go to whoever asks; given is nil before the first.
	given    *replace.Parcel
	contents []byte
	// unanswered is how many rounds in a row the machine that comes in left
	// without an answer — its offer, or the contents of its parcel —, first
	// is when this machine took the first of them, and last when it took the
	// last, by its clock. A custodian that stays goes on to the next machine
	// of the reserve, into the same place, once the one this re-dealing
	// brings in has kept silent longer than the policy's time to hold a
	// custodian lost (Next).
	unanswered  int
	first, last time.Time
}

// silentRounds is how many rounds in a row a machine of the reserve leaves
// without an answer before it is held silent, however long they took. A
// custodian takes no rounds while the operator's stop stands, nor while it
// carries a failover out: one round before such a time and one after it say
// nothing of the time between them, in which nobody asked.
const silentRounds = 3

// noted counts a round this machine took at that time, which the machine
// that comes in answered or not.
func (x *replacement) noted(answered bool, at time.Time) {
	if answered {
		x.unanswered = 0
		return
	}
	if x.unanswered++; x.unanswered == 1 {
		x.first = at
	}
	x.last = at
}

// NewReplacements wires a machine into the re-dealings of its policy's
// custodians.
func NewReplacements(c Replacing) (*Replacements, error) {
	switch {
	case c.Policy.Custody == nil:
		return nil, fmt.Errorf("failover: policy serial %d names no custodians", c.Policy.Serial)
	case c.Store == nil || c.Sign == nil || c.Chip == nil || c.ChipKind == "" || c.Journal == nil || c.Clock == nil:
		return nil, errors.New("failover: a member of a re-dealing needs where it keeps re-dealings, its signing key, its TEE, its audit log and its clock")
	case c.Stop == nil:
		return nil, errors.New("failover: a member of a re-dealing needs the operator's stop list, which it asks before every step")
	case c.Unserved == nil:
		return nil, errors.New("failover: a member of a re-dealing needs somebody to tell what it could not give another")
	case c.Holds == nil || c.Share == nil || c.Sealed == nil || c.Lineage == nil || c.Chain == nil:
		return nil, errors.New("failover: a member of a re-dealing needs its keeper: the sharings it holds a share of, its share of one, the sharing the sentinel dealt of a genome key, the chain a genome key is of, and the sets of its lineage")
	}
	if _, named := c.Policy.machine(string(c.SigningKeyID)); !named {
		return nil, fmt.Errorf("failover: policy serial %d names no machine %s, among its custodians or in its reserve", c.Policy.Serial, c.SigningKeyID)
	}
	if c.Rand == nil {
		c.Rand = rand.Reader
	}
	c.digest = hex.EncodeToString(c.Policy.Digest())
	rs := &Replacements{c: c, of: map[string]*replacement{}}
	if err := rs.refresh(); err != nil {
		return nil, err
	}
	return rs, nil
}

// Stopped says why no re-dealing goes on now: the operator's stop stands
// (ErrStopStands), or its list cannot be read (ErrStopUnread), which is no
// leave to go on. Nil when they may go on. The machine asks it before a round
// and again before its turn, once the round has waited for the others; in the
// turn with its log open, before each record (stoppable); and before it gives
// anything it has made in a re-dealing: its offer (Asked), what its parcel
// holds and each statement of it (Contents, Statement), each once a turn
// under way is over. So nothing of a re-dealing leaves it once the stop
// stands, however long before the stop it was made.
func (rs *Replacements) Stopped() error { return rs.c.stopped() }

func (c Replacing) stopped() error {
	stops, why, _, err := c.Stop.Denies("", nil)
	switch {
	case err != nil:
		return fmt.Errorf("%w: %w", ErrStopUnread, err)
	case stops:
		return fmt.Errorf("%w: %s", ErrStopStands, why)
	}
	return nil
}

// stoppable is this machine's log for the steps of a re-dealing: with it open
// the stop is asked once more, and where it stands the step is not taken. A
// custodian's log is held by one act at a time, and a step may wait for it
// longer than a moment.
func (c Replacing) stoppable(act func([]audit_event.AuditEvent, func(audit_event.Kind, []byte) error) error) error {
	return c.Journal(func(events []audit_event.AuditEvent, emit func(audit_event.Kind, []byte) error) error {
		if err := c.stopped(); err != nil {
			return err
		}
		return act(events, emit)
	})
}

// Refresh has this machine read again what it knows of sets: from its
// keeper, which has read its log, and from what it keeps. A round begins
// with it; the caller has it run after a pass of the keeper as well, when
// no round follows, and never while a pass does.
func (rs *Replacements) Refresh() error {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	return rs.refresh()
}

// setsOf are the sets that a policy's custodians and the re-dealings of a
// lineage, in their order, show to have been in force: the policy's own,
// and the set each re-dealing deals to — each with the rank of the reserve
// that the last replacement up to it went to. A renewal deals to the set
// that holds the shares and goes to no machine of the reserve: the rank
// stays (replace.Named holds a lineage to the same).
func setsOf(policy []statement.Seat, lineage ...statement.Redealing) []inForceSet {
	out, rank := []inForceSet{{set: policy}}, uint32(0)
	for _, r := range lineage {
		if r.Rank > 0 {
			rank = r.Rank
		}
		out = append(out, inForceSet{set: r.To, rank: rank})
	}
	return out
}

// refresh reads the sets this machine knows to have been in force: the
// policy's own; those of the lineage it was shown and keeps, each step of
// which it held to the policy before it kept it (Learn); and those that the
// re-dealings standing for it, by its keeper's reading of its log, deal to.
func (rs *Replacements) refresh() error {
	var shown replace.Lineage
	raw, err := rs.c.Store.Lineage()
	if err != nil {
		return err
	}
	if raw != nil {
		if err := json.Unmarshal(raw, &shown); err != nil {
			return fmt.Errorf("failover: the lineage this machine keeps as shown to it: %w", err)
		}
		if shownBefore(shown, rs.c.Policy.Serial) {
			// Shown under a policy before this one: that policy's, and none
			// of this one's lineage, which begins at this policy's own set.
			shown = replace.Lineage{}
		}
	}
	all, err := rs.c.Store.Redealings()
	if err != nil {
		return err
	}
	var lineage, standing []statement.Redealing
	for _, s := range shown.Steps {
		lineage = append(lineage, s.Redealing)
	}
	_, ids := rs.c.Lineage()
	for _, id := range ids {
		i := slices.IndexFunc(all, func(r statement.Redealing) bool { return r.ID() == id })
		if i < 0 {
			return fmt.Errorf("failover: the re-dealing %.12s stands for this machine by its log, and it keeps nothing of it", id)
		}
		lineage, standing = append(lineage, all[i]), append(standing, all[i])
	}
	rs.known, rs.standing, rs.shown = setsOf(rs.c.Policy.Set(), lineage...), standing, shown
	return nil
}

// knows holds a re-dealing to what this machine knows of sets: the set
// whose shares it deals anew is one the machine knows to have been in force
// — the policy's own, one that a re-dealing standing for it left, or one it
// was shown the lineage of (ErrNotShown otherwise) —, and it is to a later
// machine of the reserve than the replacement that made that set: the
// reserve is gone through in the operator's order, and a re-dealing that
// went back in it would make a set no lineage shows (replace.Named).
//
// A re-dealing of a policy before this one that left this policy's own set
// (inherits) was held so under the policy it was made under, when this
// machine came to keep it; this policy names the set it left. The machine
// goes on with such a re-dealing if it keeps it — it took part in it under
// that policy —, and with no other: of one it first hears of now, nothing
// it holds shows that the set it deals anew was ever in force.
func (rs *Replacements) knows(r statement.Redealing) error {
	if rs.c.inherits(r) {
		kept, err := rs.keeps(r)
		if err != nil {
			return err
		}
		if !kept {
			return fmt.Errorf("%w: it is of policy serial %d, before this machine's, and this machine took no part in it under that policy", ErrNoMember, r.PolicySerial)
		}
		return nil
	}
	for _, k := range rs.known {
		if !slices.Equal(k.set, r.From) {
			continue
		}
		if r.Rank <= k.rank {
			return fmt.Errorf("%w: it is to the machine at rank %d of the reserve, and the set it deals anew came by a replacement to rank %d: the reserve is gone through in the operator's order", ErrNoMember, r.Rank, k.rank)
		}
		return nil
	}
	return fmt.Errorf("%w: neither the policy's custodians, nor a set that a re-dealing which stands for this machine left, nor one it was shown the lineage of", ErrNotShown)
}

// keeps says whether this machine keeps anything of the re-dealing.
func (rs *Replacements) keeps(r statement.Redealing) (bool, error) {
	all, err := rs.c.Store.Redealings()
	if err != nil {
		return false, err
	}
	id := r.ID()
	return slices.ContainsFunc(all, func(o statement.Redealing) bool { return o.ID() == id }), nil
}

// earlier are the re-dealings that stand for this machine, in the order of
// its lineage, as far as the one that left the set a re-dealing deals anew:
// none, when that set is the policy's own or one the machine was shown. Of
// a re-dealing of a policy before this one (inherits) they are those of
// that policy that stand for this machine by what it keeps, each the one
// that left the set the next deals anew: this policy's lineage begins at
// the set they all lead to, and has none of them.
func (rs *Replacements) earlier(r statement.Redealing) ([]statement.Redealing, error) {
	if rs.c.inherits(r) {
		return rs.before(r)
	}
	for i, s := range rs.standing {
		if slices.Equal(s.To, r.From) {
			return rs.standing[:i+1], nil
		}
	}
	return nil, nil
}

// before are the re-dealings of the policy a re-dealing r was made under
// that stand for this machine by what it keeps, each the one that left the
// set the next deals anew, as far as the one that left the set r deals
// anew: oldest first.
func (rs *Replacements) before(r statement.Redealing) ([]statement.Redealing, error) {
	all, err := rs.c.Store.Redealings()
	if err != nil {
		return nil, err
	}
	var out []statement.Redealing
	for from := r.From; ; {
		var found *statement.Redealing
		for _, o := range all {
			if o.PolicySerial != r.PolicySerial || o.PolicySHA256 != r.PolicySHA256 || !slices.Equal(o.To, from) || o.ID() == r.ID() {
				continue
			}
			stands, err := rs.standsFor(o)
			if err != nil {
				return nil, err
			}
			if stands {
				found = &o
				break
			}
		}
		if found == nil || slices.ContainsFunc(out, func(e statement.Redealing) bool { return e.ID() == found.ID() }) {
			slices.Reverse(out)
			return out, nil
		}
		out = append(out, *found)
		from = found.From
	}
}

// standsFor says whether a re-dealing this machine keeps stands for it.
func (rs *Replacements) standsFor(r statement.Redealing) (bool, error) {
	var place uint32
	for _, s := range r.To {
		if s.ID == string(rs.c.SigningKeyID) {
			place = s.Place
		}
	}
	if place == 0 {
		return false, nil
	}
	k, err := rs.c.Store.Of(r)
	if err != nil {
		return false, err
	}
	_, err = replace.Member{Redealing: r, Place: place, Kept: k}.Standing()
	return err == nil, nil
}

// the returns this machine's part in a re-dealing, as a member of it. The
// machine keeps the re-dealing from here on: the caller has held whoever
// brought it to that first — the machine's own decision, or a question that
// is its asker's.
func (rs *Replacements) the(r statement.Redealing) (*replacement, replace.Member, error) {
	if _, _, err := rs.c.seat(r); err != nil {
		return nil, replace.Member{}, err
	}
	if err := rs.knows(r); err != nil {
		return nil, replace.Member{}, err
	}
	earlier, err := rs.earlier(r)
	if err != nil {
		return nil, replace.Member{}, err
	}
	m, err := rs.c.member(r, earlier)
	if err != nil {
		return nil, replace.Member{}, err
	}
	x, ok := rs.of[r.ID()]
	if !ok {
		members, err := rs.c.Policy.InForce(r.To)
		if err != nil {
			return nil, replace.Member{}, err
		}
		x = &replacement{r: r, members: members, me: m.Place, bids: map[bidAt]replace.Bid{}}
		for _, dealer := range r.Dealers() {
			x.deals = x.deals || dealer.Place == m.Place
		}
		rs.of[r.ID()] = x
	}
	return x, m, nil
}

// Next is the replacement of the machine id in that place of the set in
// force for this machine — the last set it knows to have been in force, as
// of its last round or Refresh — by the machine the reserve has at the rank
// after the one the replacement that made that set went to: the reserve is
// gone through in the operator's order. It is what a custodian that stays
// opens once it has itself decided that machine lost
// (hearing.Hearing.Decide), and every custodian that stays comes to the
// same one. The policy says whether there is such a machine
// (Policy.Replacement); and when the set in force has another machine in
// that place, there is none: the machine held lost was replaced already.
//
// A machine of the reserve that keeps silent is gone past: once the one a
// replacement this machine takes its rounds in brings in has left them
// without an answer for longer than the policy's time to hold a custodian
// lost (silent), the next is the replacement into the same place by the
// machine at the rank after it; and what Next went past it returns, in the
// order of the ranks, with the error too when none is after them. Of two
// such re-dealings one comes to stand (internal/vault/redeal, the rule of
// the order): the first, should its machine answer again, only behind a
// dealer of the second that it stands for.
func (rs *Replacements) Next(place uint32, id string) (statement.Redealing, []Silence, error) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	last := rs.known[len(rs.known)-1]
	r, err := rs.c.Policy.Replacement(last.set, place, last.rank+1)
	if err != nil {
		return statement.Redealing{}, nil, err
	}
	if at := last.set[place-1].ID; at != id {
		return statement.Redealing{}, nil, fmt.Errorf("failover: place %d of the set in force for this machine is %s's, not %s's: the machine held lost was replaced already", place, at, id)
	}
	var past []Silence
	for {
		x, ok := rs.of[r.ID()]
		if !ok {
			return r, past, nil
		}
		since, silent := rs.silent(x)
		if !silent {
			return r, past, nil
		}
		past = append(past, Silence{Redealing: r, Since: since})
		if r, err = rs.c.Policy.Replacement(last.set, place, r.Rank+1); err != nil {
			return statement.Redealing{}, past, fmt.Errorf("failover: the machine at rank %d of the reserve has kept silent to this machine longer than the policy's time to hold a custodian lost, and none is after it: %w", past[len(past)-1].Redealing.Rank, err)
		}
	}
}

// Silence is a replacement whose machine of the reserve has kept silent to
// this machine, which takes its rounds in it, for longer than the policy's
// time to hold a custodian lost, since Since: the first round it left
// without an answer — its offer, or the contents of its parcel — of those
// since its last one (Next).
type Silence struct {
	Redealing statement.Redealing
	Since     time.Time
}

// silent says whether the machine a replacement brings in has kept silent
// so, and since when: it left at least silentRounds of this machine's rounds
// in a row without an answer, and the last of them came more than the
// policy's time to hold a custodian lost after the first. What is counted is
// from round to round, never up to now: a machine that nobody asked was not
// silent. One that answers that the operator's stop stands there is not
// silent either (Round): it is there, and goes on when the stop is lifted. It
// is asked of the replacements Next goes through: of a place of the set this
// machine holds, by a machine of the reserve.
func (rs *Replacements) silent(x *replacement) (time.Time, bool) {
	return x.first, x.unanswered >= silentRounds && x.last.Sub(x.first) > rs.c.Policy.Custody.LostAfter()
}

// Opened says whether this machine has opened the re-dealing: its opening
// is kept where it keeps the re-dealing. A custodian that stays takes its
// rounds in a re-dealing it opened, or once it has itself decided the
// custodian replaced lost; until then it answers the questions of those
// that deal, and deals nothing (Round). Asking keeps nothing of a
// re-dealing this machine does not keep.
func (rs *Replacements) Opened(r statement.Redealing) (bool, error) {
	place, _, err := rs.c.seat(r)
	if err != nil {
		return false, err
	}
	all, err := rs.c.Store.Redealings()
	if err != nil || !slices.ContainsFunc(all, func(k statement.Redealing) bool { return k.ID() == r.ID() }) {
		return false, err
	}
	k, err := rs.c.Store.Of(r)
	if err != nil {
		return false, err
	}
	dealt, err := k.Said(kept.Dealing)
	if err != nil {
		return false, err
	}
	return slices.ContainsFunc(dealt, func(s kept.Statement) bool { return s.Place == place }), nil
}

// Taking are the re-dealings this machine takes its rounds in, of those it
// keeps — it came to keep each by its own round or by a question of a
// custodian that deals in it, held to the sets it knew (the) —: each of
// this policy that is not behind another, a re-dealing that stands for
// this machine dealing anew the set it made or being another re-dealing of
// the same set; in the order of their IDs. Once the next one stands, the
// one before it has nothing more to do; and of the re-dealings of one set,
// one stands. While a re-dealing is the newest, its rounds go on: a
// generation the sentinel dealt to the set it replaces is dealt anew in it.
func (rs *Replacements) Taking() ([]statement.Redealing, error) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	all, err := rs.c.Store.Redealings()
	if err != nil {
		return nil, err
	}
	var out []statement.Redealing
	for _, r := range all {
		if _, _, err := rs.c.seat(r); err != nil || rs.behind(r) {
			continue
		}
		out = append(out, r)
	}
	return out, nil
}

// behind says whether a re-dealing that stands for this machine deals anew
// the set the re-dealing made, or is another re-dealing of the set it deals
// anew.
func (rs *Replacements) behind(r statement.Redealing) bool {
	for _, s := range rs.standing {
		if slices.Equal(s.From, r.To) || (slices.Equal(s.From, r.From) && s.ID() != r.ID()) {
			return true
		}
	}
	return false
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
// fetches the contents of the parcel of every other member, and of each the
// statements it does not keep, each by its digest and held to the contents
// (replace.Contents); it takes what came, each statement as its maker's or
// not at all. Nothing is read past the most the protocol lets it take, and
// what the machine has taken it does not fetch again. Then it takes its turn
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
// a question for a key, a request for what its parcel holds —; and what
// came is taken, and the turn taken, when the asking is over. Two machines
// that ask each other at one moment would otherwise wait on each other for
// as long as the carrier lets them. It asks every other member at once,
// and waits for each no longer than the policy's time for an answer
// (Custody.AnswerWait): for its offer, the contents of its parcel and every
// statement of it, together. A member that answers slowly, or not at all,
// costs a round that time and no more, and keeps nothing of the others from
// coming in it; what did not come by then comes again with the next round.
// While it waits, the caller does what meanwhile has it do — its keeper's
// passes, at their pace —, and the round takes what came, and its turn,
// once the wait is over. The caller does not have two rounds of one
// machine run at once.
//
// No round is taken while the operator's stop stands (Stopped), and one that
// the stop comes into ends with it: what came is not taken, and no turn, and a
// turn that has begun puts nothing more on the record. A round that ctx ended
// counts for no silence of anybody (silent).
func (rs *Replacements) Round(ctx context.Context, r statement.Redealing, carrier Carrier, keyIDs []string, meanwhile Meanwhile) (replace.Turned, error) {
	if err := rs.Stopped(); err != nil {
		return replace.Turned{}, err
	}
	questions, others, asked, err := rs.asks(r, keyIDs)
	if err != nil {
		return replace.Turned{}, err
	}
	wait := rs.c.Policy.Custody.AnswerWait()
	brought := make([]heard, len(others))
	laters := make([][]error, len(others))
	var asking sync.WaitGroup
	for i, to := range others {
		asking.Go(func() {
			mctx, cancel := context.WithTimeout(ctx, wait)
			defer cancel()
			h := heard{from: to}
			var later []error
			for _, question := range questions[to.Index] {
				offer, err := carrier.Ask(mctx, to, question)
				if err != nil {
					later = append(later, fmt.Errorf("ask %s for a key: %w", to.SigningKeyID, err))
					continue
				}
				h.answers = append(h.answers, answered{question: question, offer: offer})
			}
			h.parcel, h.came, later = rs.fetch(mctx, carrier, r, to, later)
			// A machine that says that the operator's stop stands there has
			// answered.
			h.there = len(h.answers) > 0 || h.came || slices.ContainsFunc(later, func(err error) bool { return errors.Is(err, ErrStopStands) })
			brought[i], laters[i] = h, later
		})
	}
	meanwhile.Wait(asking.Wait)
	later := asked
	for _, l := range laters {
		later = append(later, l...)
	}
	if rs.Stopped() == nil && ctx.Err() == nil {
		rs.note(r, brought)
	}
	return rs.turn(r, brought, keyIDs, later)
}

// note notes whether the machine that comes in by the re-dealing answered
// the round that brought what it did (replacement.noted).
func (rs *Replacements) note(r statement.Redealing, brought []heard) {
	come, _ := r.Comes()
	i := slices.IndexFunc(brought, func(h heard) bool { return h.from.Index == come.Place })
	if i < 0 {
		return // it is this machine
	}
	rs.mu.Lock()
	defer rs.mu.Unlock()
	rs.of[r.ID()].noted(brought[i].there, rs.c.Clock.Now())
}

// fetch fetches, of the parcel of a member, what this machine does not keep:
// its contents, read as the protocol bounds them, and then each statement
// missing by its digest. It returns what came as a parcel to take, and
// whether the contents came; what did not come, or did not hold, is said
// in what it returns of later.
func (rs *Replacements) fetch(ctx context.Context, carrier Carrier, r statement.Redealing, to Custodian, later []error) (replace.Parcel, bool, []error) {
	raw, err := carrier.Contents(ctx, to, r.ID(), replace.MaxContentsBytes(r))
	if err != nil {
		return replace.Parcel{}, false, append(later, fmt.Errorf("ask %s for its parcel: %w", to.SigningKeyID, err))
	}
	c, err := replace.ParseContents(raw, r)
	if err != nil {
		return replace.Parcel{}, false, append(later, fmt.Errorf("the parcel of %s: %w", to.SigningKeyID, err))
	}
	missing, err := rs.missing(r, to.Index, c)
	if err != nil {
		return replace.Parcel{}, false, append(later, fmt.Errorf("the parcel of %s: %w", to.SigningKeyID, err))
	}
	p, not := c.Fetch(missing, func(digest string, n int) ([]byte, error) {
		return carrier.Statement(ctx, to, r.ID(), digest, n)
	})
	for _, err := range not {
		later = append(later, fmt.Errorf("the parcel of %s: %w", to.SigningKeyID, err))
	}
	return p, true, later
}

// missing are the items of a member's contents whose statements this
// machine does not keep (replace.Member.Missing).
func (rs *Replacements) missing(r statement.Redealing, from uint32, c replace.Contents) ([]replace.Item, error) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	_, m, err := rs.the(r)
	if err != nil {
		return nil, err
	}
	return m.Missing(from, c)
}

// heard is what a round brought of one member: its offers for the
// questions this machine asked it, each with its question, what came of its
// parcel, when its contents came, and whether it is there: a round that it
// left without an answer counts for its silence (silent).
type heard struct {
	from    Custodian
	answers []answered
	parcel  replace.Parcel
	came    bool
	there   bool
}

// answered is a question this machine asked and the offer that came for it.
type answered struct{ question, offer []byte }

// bidAt names an offer this machine holds of a member: by the member's
// place and the key ID of the generation it is for — none for the opening.
type bidAt struct {
	place uint32
	keyID string
}

// asks makes the questions of a round, when this machine deals: of each
// other member, for each key it still wants (replace.Member.Wants) — of
// its opening, and of each generation of keyIDs it still deals — that it
// holds no offer of. It returns them by place, with the other members of
// the new set in the order of their places. What it cannot tell now of
// the keys it wants it says in what it returns of later, and asks for
// none: the round goes on, and its turn says what it cannot deal.
func (rs *Replacements) asks(r statement.Redealing, keyIDs []string) (map[uint32][][]byte, []Custodian, []error, error) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	// A round begins with what the machine knows of sets now: its keeper
	// has read its log since the round before.
	if err := rs.refresh(); err != nil {
		return nil, nil, nil, err
	}
	x, m, err := rs.the(r)
	if err != nil {
		return nil, nil, nil, err
	}
	var (
		wants []string
		later []error
	)
	if x.deals {
		wants, err = m.Wants(keyIDs)
		switch {
		case errors.Is(err, replace.ErrStopped) || errors.Is(err, replace.ErrElsewhere):
			// The turn says so: no key is asked for.
			wants = nil
		case err != nil:
			wants, later = nil, append(later, fmt.Errorf("the keys it asks for: %w", err))
		}
	}
	questions, others := map[uint32][][]byte{}, make([]Custodian, 0, len(x.members))
	for _, to := range x.members {
		if to.Index == x.me {
			continue
		}
		others = append(others, to)
		for _, keyID := range wants {
			if _, held := x.bids[bidAt{to.Index, keyID}]; held {
				continue
			}
			number := make([]byte, statement.NumberSize)
			if _, err := io.ReadFull(rs.c.Rand, number); err != nil {
				return nil, nil, nil, err
			}
			question, err := m.Ask(to.Index, keyID, number)
			if errors.Is(err, replace.ErrStopped) || errors.Is(err, replace.ErrElsewhere) || errors.Is(err, replace.ErrOtherSide) {
				// The turn says so: no key is asked for.
				break
			}
			if err != nil {
				return nil, nil, nil, err
			}
			questions[to.Index] = append(questions[to.Index], question)
		}
	}
	return questions, others, later, nil
}

// turn takes what a round brought — each offer as the answer to the
// question this machine asked, each parcel statement by statement — and
// takes the machine's turn, unless the operator's stop has come since the
// round began (Stopped).
func (rs *Replacements) turn(r statement.Redealing, brought []heard, keyIDs []string, later []error) (replace.Turned, error) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if err := rs.Stopped(); err != nil {
		return replace.Turned{}, err
	}
	x, m, err := rs.the(r)
	if err != nil {
		return replace.Turned{}, err
	}
	for _, h := range brought {
		for _, a := range h.answers {
			bid, err := m.Bid(a.question, a.offer)
			if err != nil {
				later = append(later, fmt.Errorf("the offer of %s: %w", h.from.SigningKeyID, err))
				continue
			}
			x.bids[bidAt{h.from.Index, bid.KeyID()}] = bid
		}
		if h.came {
			for _, err := range m.Take(h.parcel) {
				later = append(later, fmt.Errorf("the parcel of %s: %w", h.from.SigningKeyID, err))
			}
		}
	}
	bids := slices.SortedFunc(maps.Values(x.bids), func(a, b replace.Bid) int {
		return cmp.Or(cmp.Compare(a.Place(), b.Place()), cmp.Compare(a.KeyID(), b.KeyID()))
	})
	turned, err := m.Turn(bids, keyIDs)
	if err != nil {
		return replace.Turned{}, err
	}
	contents, err := json.Marshal(turned.Parcel.Contents())
	if err != nil {
		return replace.Turned{}, err
	}
	given := turned.Parcel
	x.given, x.contents = &given, contents
	turned.Later = append(later, turned.Later...)
	return turned, nil
}

// Asked answers a question for a key, of a custodian that deals in a
// re-dealing this machine is a member of, with this machine's offer. The
// question is held to its asker — the signing key the policy names for the
// custodian in that place — before anything is made for it or kept of the
// re-dealing: a machine comes to keep a re-dealing by its own first round or
// by the question of a custodian that deals in it, and by nothing else. No
// offer is made while the operator's stop stands (Stopped).
func (rs *Replacements) Asked(question []byte) ([]byte, error) {
	offer, _, err := rs.asked(question)
	return offer, err
}

// asked is Asked, and says besides whether what kept the offer from being made
// is a fault of this machine's own. What is wrong with a question is none, and
// nobody is told of a fault for a question that is not held to its asker yet:
// anybody may send one.
func (rs *Replacements) asked(question []byte) (offer []byte, fault bool, err error) {
	peek, err := statement.PeekQuestion(question)
	if err != nil {
		return nil, false, err
	}
	if peek.Redealing == nil {
		return nil, false, errors.New("failover: the question names no re-dealing")
	}
	_, seated, err := rs.c.seat(*peek.Redealing)
	if err != nil {
		return nil, false, err
	}
	// A question that reads is of a custodian that deals in the re-dealing
	// it names (statement.Question): the place is one of the new set.
	check, _, known := seated(peek.Place)
	if !known {
		return nil, false, fmt.Errorf("failover: no verifier for the TEE of the custodian in place %d, which asks", peek.Place)
	}
	q, err := statement.ParseQuestion(question, statement.QuestionCheck{PolicySerial: check.PolicySerial, PolicySHA256: check.PolicySHA256,
		To: string(rs.c.SigningKeyID), From: check.From, Place: peek.Place, Key: check.Key})
	if err != nil {
		return nil, false, err
	}
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if err := rs.Stopped(); err != nil {
		return nil, false, err
	}
	// The question is its asker's: only now is anything kept of the
	// re-dealing it names, or of who asked.
	_, m, err := rs.the(*peek.Redealing)
	if errors.Is(err, ErrNotShown) {
		// The machine that comes in by this re-dealing was no part of the
		// re-dealings that made the set: it asks the custodian that asks it
		// how the set came to be (Learn), and answers when it has been
		// shown. A custodian that stays knows its set by its own log, and
		// asks nobody.
		if come, _ := peek.Redealing.Comes(); come.ID == string(rs.c.SigningKeyID) {
			if members, merr := rs.c.Policy.InForce(peek.Redealing.To); merr == nil {
				rs.unshown = &unshown{by: members[peek.Place-1], from: slices.Clone(peek.Redealing.From)}
			}
		}
	}
	if err == nil {
		offer, err = m.Offer(q)
	}
	return offer, err != nil && !byTheRules(err), err
}

// byTheRules says whether err is an answer that the rules of a re-dealing have
// this machine give to a question that is its asker's: what else keeps its offer
// from being made is a fault of its own.
func byTheRules(err error) bool {
	return slices.ContainsFunc([]error{ErrNotShown, ErrNoMember, replace.ErrElsewhere, replace.ErrOtherSide, kept.ErrSpent, kept.ErrMostOffered},
		func(rule error) bool { return errors.Is(err, rule) })
}

// Learn has the machine that comes into a set ask how that set came to be,
// when a question for a key reached it that it could not answer for want of
// that (Asked): it asks the custodian whose question it was for the lineage
// (Carrier.Lineage), holds every re-dealing of it to the policy
// (replace.Named) — each of the set the one before it left, on the word of
// every member of its new set —, holds the set it ends in to the set of the
// question, and keeps it where a restart finds it. From then on it knows
// that set to have been in force, and answers. With no such question
// waiting, Learn does nothing. It waits for the lineage no longer than the
// policy's time for an answer (Custody.AnswerWait).
//
// Whoever is asked for a lineage is a machine the policy names, whose
// question was under its key; what it gives is held to the policy all the
// same, and a lineage that does not hold, or ends in another set, is not
// kept. The caller has Learn run as it has a round run: when no pass of the
// keeper does, but while it waits for the lineage, when the caller does
// what meanwhile has it do.
//
// Later is what kept the lineage from it for now: the machine asked did not
// give it, or gave one that does not hold; it is asked again at the next round.
// An error is of this machine's own.
func (rs *Replacements) Learn(ctx context.Context, carrier Carrier, meanwhile Meanwhile) (later, err error) {
	rs.mu.Lock()
	asked := rs.unshown
	rs.mu.Unlock()
	if asked == nil {
		return nil, nil
	}
	raw, later := rs.lineageOf(ctx, carrier, asked, meanwhile)
	if later != nil {
		return later, nil
	}
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if err := rs.c.Store.PutLineage(raw); err != nil {
		return nil, err
	}
	if rs.unshown == asked {
		rs.unshown = nil
	}
	return nil, rs.refresh()
}

// lineageOf is how the set of that question came to be, as the custodian that
// asked it gives it, held to the policy and to the question (Learn).
func (rs *Replacements) lineageOf(ctx context.Context, carrier Carrier, asked *unshown, meanwhile Meanwhile) ([]byte, error) {
	actx, cancel := context.WithTimeout(ctx, rs.c.Policy.Custody.AnswerWait())
	var (
		raw []byte
		err error
	)
	meanwhile.Wait(func() { raw, err = carrier.Lineage(actx, asked.by) })
	cancel()
	if err != nil {
		return nil, fmt.Errorf("ask %s how its set came to be: %w", asked.by.SigningKeyID, err)
	}
	if len(raw) > kept.MaxLineageBytes {
		return nil, fmt.Errorf("failover: a lineage of %d bytes; one is at most %d", len(raw), kept.MaxLineageBytes)
	}
	l, err := replace.ParseLineage(raw)
	if err != nil {
		return nil, fmt.Errorf("failover: what %s gives for a lineage does not decode: %w", asked.by.SigningKeyID, err)
	}
	set, err := rs.c.Policy.Named(rs.c.Machines).Set(l)
	if err != nil {
		return nil, fmt.Errorf("failover: the lineage %s gives: %w", asked.by.SigningKeyID, err)
	}
	if !slices.Equal(set, asked.from) {
		return nil, fmt.Errorf("failover: the lineage %s gives ends in another set than the one it asks this machine into", asked.by.SigningKeyID)
	}
	return raw, nil
}

// Lineage gives how the set in force for this machine came to be, for
// whoever asks: the re-dealings by which it changed since the policy, in
// their order (replace.Lineage), as far as it can show them (showable).
// Those that stand for this machine it gives as it keeps them — the
// re-dealing, the acceptances of its openings, and the records that it
// stands (replace.Member.Standing) —; those before it came in, as it was
// shown them. Anybody may have it: every statement in it is under its
// maker's signature and its TEE's report, and whoever is given it holds it
// to the policy (replace.Named).
func (rs *Replacements) Lineage() ([]byte, error) {
	shown, standing := rs.lineageNow()
	if lineageRead != nil {
		lineageRead(rs)
	}
	steps, err := rs.c.steps(shown, standing)
	if err != nil {
		return nil, err
	}
	return json.Marshal(replace.Lineage{Schema: replace.LineageSchema, Steps: rs.showable(steps)})
}

// lineageRead, when a test sets it, runs as Lineage reads the store: it
// sees what a round sees then.
var lineageRead func(rs *Replacements)

// lineageNow is what of the lineage this machine shows rs.mu guards: what it
// was shown, and the re-dealings that stand for it, as they are now.
func (rs *Replacements) lineageNow() (replace.Lineage, []statement.Redealing) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	shown := rs.shown
	shown.Steps = slices.Clone(rs.shown.Steps)
	return shown, slices.Clone(rs.standing)
}

// Waiting is what of a re-dealing this machine takes part in keeps the
// generations of keyIDs — those it holds, as a round deals them — from
// coming in force for it, while the re-dealing stands for it
// (replace.Member.Waiting): until they do, it holds its share of each by
// the sharing the re-dealing replaces, and the share of the machine
// replaced opens them with it. Asking keeps nothing of a re-dealing this
// machine does not keep.
func (rs *Replacements) Waiting(r statement.Redealing, keyIDs []string) (replace.Waiting, error) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	all, err := rs.c.Store.Redealings()
	if err != nil || !slices.ContainsFunc(all, func(k statement.Redealing) bool { return k.ID() == r.ID() }) {
		return replace.Waiting{}, err
	}
	_, m, err := rs.the(r)
	if err != nil {
		return replace.Waiting{}, err
	}
	return m.Waiting(keyIDs)
}

// ofItsSet is what a machine could not give when its lineage does not read
// (Replacing.Unserved).
const ofItsSet = "how its set came to be"

// Shows is the last re-dealing of the lineage this machine gives (Lineage):
// the last it can show whoever asks (showable). None when it can show none.
// A custodian's word names its set by this, where it is a re-dealing that
// stands for the custodian (KeeperConfig.Shows): a word names no set its
// maker cannot show, and says another when it can show more.
func (rs *Replacements) Shows() string {
	steps, err := rs.c.steps(rs.lineageNow())
	if err != nil {
		rs.c.Unserved(ofItsSet, err)
		return ""
	}
	if shown := rs.showable(steps); len(shown) > 0 {
		return shown[len(shown)-1].Redealing.ID()
	}
	return ""
}

// showable are the steps of a lineage a reader takes: up to the last whose
// step, and every step before it, carries the records that it stands of as
// many members of its new set as the policy's threshold, which is what a
// reader holds each step to (replace.Named). A re-dealing stands for a
// machine by its own record first, and the others' come with later rounds:
// a step short of them would have the reader take nothing of the lineage,
// the steps before it lost with it — the sentinel would not learn the set
// a replacement left while the next one is under way, nor would the
// standby, which reads the lineage the sentinel keeps
// (sentinel.LineageFile) and the one a custodian carries in its
// handshake (Config.Lineage).
func (rs *Replacements) showable(steps []replace.Step) []replace.Step {
	for i, s := range steps {
		if len(s.Stands) < rs.c.Policy.Custody.Threshold {
			return steps[:i]
		}
	}
	return steps
}

// steps are the steps of the lineage this machine gives: what it was
// shown when it came into a set, and each re-dealing that stands for it,
// with the records of it that it keeps — as the caller took them under the
// rounds' lock (lineageNow). They are read from the store, which holds a
// lock of its own, with the rounds' lock free: anybody may ask for the
// lineage, and a round, or the keeper's pass, does not wait for whoever
// does (finding A4-8).
func (c Replacing) steps(shown replace.Lineage, standing []statement.Redealing) ([]replace.Step, error) {
	// What it was shown ends in the set that the first re-dealing which
	// stands for it deals anew, or the two are no one lineage.
	if len(standing) > 0 {
		end := c.Policy.Set()
		if n := len(shown.Steps); n > 0 {
			end = shown.Steps[n-1].Redealing.To
		}
		if !slices.Equal(end, standing[0].From) {
			return nil, errors.New("failover: what this machine was shown of its set's lineage does not end in the set it came into")
		}
	}
	steps := append([]replace.Step{}, shown.Steps...)
	for i, r := range standing {
		m, err := c.member(r, standing[:i])
		if err != nil {
			return nil, err
		}
		step, err := m.Standing()
		if err != nil {
			return nil, err
		}
		steps = append(steps, step)
	}
	return steps, nil
}

// Contents gives what this machine's parcel of the re-dealing of that ID
// holds — its own statements of it, as of its last round —, each by kind,
// digest and length (replace.Contents); Statement gives one of them by its
// digest, or the dealing one of its accusations accuses. Anybody may have
// them: each statement is under its maker's signature and its TEE's report,
// and a share that is dealt in one lies in an envelope to its recipient's
// key. Asking makes nothing and keeps nothing: of a re-dealing this machine
// has taken no round in since it was started, it has no parcel
// (ErrNoParcel). Neither is given while the operator's stop stands
// (Stopped): a share dealt before the stop stays here until it is lifted.
func (rs *Replacements) Contents(redealing string) ([]byte, error) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if err := rs.Stopped(); err != nil {
		return nil, err
	}
	x, begun := rs.of[redealing]
	if !begun || x.given == nil {
		return nil, ErrNoParcel
	}
	return slices.Clone(x.contents), nil
}

// Statement gives one statement of this machine's parcel of the re-dealing
// of that ID, by its digest (Contents).
func (rs *Replacements) Statement(redealing, digest string) ([]byte, error) {
	rs.mu.Lock()
	defer rs.mu.Unlock()
	if err := rs.Stopped(); err != nil {
		return nil, err
	}
	x, begun := rs.of[redealing]
	if !begun || x.given == nil {
		return nil, ErrNoParcel
	}
	raw, held := x.given.Statement(digest)
	if !held {
		return nil, ErrNoStatement
	}
	return slices.Clone(raw), nil
}
