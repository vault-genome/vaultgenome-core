// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package replace

import (
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/kept"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// What a member has been dealt it joins, and what it holds then it accepts
// (ADR 0042, decision 8, "When the new shares stand").
//
// A generation is dealt when every dealer of the re-dealing has dealt it,
// from one sharing: each in one of its dealings, and a dealer with many
// generations deals them in several. So what a member accepts is one
// dealing of each dealer and the generations all of them deal — the
// dealings an acceptance names. What the dealers deal from different
// sharings — each from one its own opening names — is joined into nothing,
// and keeps nothing else from being joined: nobody is shown wrong by it.
// The dealings this machine took fall into such sets by themselves: a
// dealer deals a generation once, so a generation that every dealer has
// dealt is in one dealing of each, and in one set. For each set the member
// joins, for every generation of it, the sub-shares the dealers dealt it —
// its own, when it is a dealer itself, from where it kept them — into its
// share of the new sharing; keeps the share; and signs that it holds them,
// checked, naming the dealings and the commitments of the new sharings.
// Every dealer opens the re-dealing with a dealing that deals no
// generation. The openings are such a set too, and its acceptance names no
// generation: on the acceptances of the openings by every member the
// re-dealing stands (stand.go), whether the set holds a share yet or not.
//
// An acceptance binds nobody, and nothing is destroyed for it: the share of
// the sharing replaced stays where it is, and so do the keys this machine
// offered each dealer — one for each generation, and one for its opening.

// ErrStopped says that a fault is on this machine's record of the
// re-dealing — a dealing it did not take, or an accusation — and that it
// accepts nothing of the re-dealing: nothing of it is put in force, and the
// shares of the sharings it was to replace stay.
var ErrStopped = errors.New("replace: a fault is on this machine's record of the re-dealing, and it accepts nothing of it")

// ActAccepted is the act a KindKeySharesRedealt audit event of a member
// records: it holds its shares of the new sharings, checked, and has signed
// that it does.
const ActAccepted = "accepted"

// RedealtGeneration is one generation of a RedealtPayload: the genome key,
// the chain it is a generation of, the sharing of it that is replaced, and
// the new one this machine now holds a share of.
type RedealtGeneration struct {
	Generation uint64 `json:"generation"`
	KeyID      string `json:"key_id"`
	// Sentinel is the chain the generation is of, by the ID of the sentinel
	// that sealed it, as this machine had it when it made the record: by
	// its own log, or, of a generation it came to hold by this re-dealing,
	// by what every dealing its share was joined from names
	// (Member.chains); none when neither said. The number in a genome key's
	// ID says how old the generation is in its own chain, and after a
	// failover a custodian tends two: what it counts by generations it
	// counts by the chain its own log names for each (failover.Keeper).
	Sentinel string `json:"sentinel"`
	// Turn is, under a policy that names a fleet, the turn of the ring the
	// chain is of, under the policy the record names (Chain): the sentinel
	// of a server that was the primary of more than one turn seals a chain
	// in each.
	Turn       *uint64 `json:"turn,omitempty"`
	Sharing    string  `json:"sharing"`
	NewSharing string  `json:"new_sharing"`
}

// RedealtPayload is the JSON payload of a KindKeySharesRedealt audit event
// of a member of a re-dealing: which acceptance it signed, of which
// dealings, and the shares of which new sharings it holds by it.
type RedealtPayload struct {
	PolicySerial uint64 `json:"policy_serial"`
	PolicySHA256 string `json:"policy_sha256"`
	// Index is the place of the machine that records.
	Index     uint32 `json:"index"`
	Redealing string `json:"redealing"`
	Act       string `json:"act"`
	// Acceptance is the digest of this machine's acceptance, and Says what
	// it says: what every acceptance of one certificate says.
	Acceptance string `json:"acceptance"`
	Says       string `json:"says"`
	// Dealings are the dealings the shares were joined from, one of each
	// dealer, and Generations the keys they are shares of, oldest first.
	Dealings    []statement.DealingRef `json:"dealings"`
	Generations []RedealtGeneration    `json:"generations"`
	AcceptedAt  time.Time              `json:"accepted_at"`
}

// took is a dealing this machine took — or made, as a dealer — read again
// from where it is kept, with what it deals by genome key.
type took struct {
	digest string
	d      statement.Dealing
	deals  map[string]statement.GenerationDealing
}

// joint is one dealing of each dealer, in the order of the dealers' places,
// and the generations all of them deal, oldest first: what one acceptance
// is of.
type joint struct {
	dealings []took
	keyIDs   []string
}

func (j joint) refs() []statement.DealingRef {
	out := make([]statement.DealingRef, len(j.dealings))
	for i, t := range j.dealings {
		out[i] = statement.DealingRef{Place: t.d.Place, SHA256: t.digest}
	}
	return out
}

// joints returns what this machine can accept of the dealings it took: for
// every generation that each dealer has dealt, the dealings it is dealt in
// — and the dealings in which the dealers each deal none, when every dealer
// has such a one.
func (m Member) joints() ([]joint, error) {
	said, err := m.Kept.Said(kept.Dealing)
	if err != nil {
		return nil, err
	}
	id, dealers := m.Redealing.ID(), m.Redealing.Dealers()
	of := map[uint32][]took{}
	for _, s := range said {
		// What is kept as a dealing of a place and is none — of that place,
		// in this re-dealing — is no dealing to join from.
		d, err := statement.ReadDealing(s.Raw)
		if err != nil || d.Place != s.Place || d.Redealing.ID() != id {
			continue
		}
		t := took{digest: s.Digest, d: d, deals: map[string]statement.GenerationDealing{}}
		for _, g := range d.Generations {
			t.deals[g.KeyID] = g
		}
		of[d.Place] = append(of[d.Place], t)
	}
	// at[key ID][i] is, among the dealings of dealer i, the one that deals
	// the key, counted from 1; 0 while this machine has taken none. The keys
	// are gone through as they are first met: by the dealers in the order of
	// their places, and in a dealing oldest first.
	at := map[string][]int{}
	// from is the sharing the first dealing met of a key deals it anew
	// from, and apart the keys that another dealer deals from another.
	from, apart := map[string]string{}, map[string]bool{}
	var met []string
	none := make([]int, len(dealers))
	for i, seat := range dealers {
		ds := of[seat.Place]
		for a := range ds {
			// Two dealings of one dealer that deal the same generation are
			// never both taken (Dealt); held against each other here again,
			// so that nothing is joined from either.
			for b := a + 1; b < len(ds); b++ {
				if err := statement.Twice(ds[a].d, ds[b].d); err != nil {
					return nil, fmt.Errorf("replace: this machine keeps, as taken, two dealings of place %d of which it takes one: %v", seat.Place, err)
				}
			}
			if len(ds[a].d.Generations) == 0 {
				none[i] = a + 1
			}
			for _, g := range ds[a].d.Generations {
				if at[g.KeyID] == nil {
					at[g.KeyID] = make([]int, len(dealers))
					met = append(met, g.KeyID)
					from[g.KeyID] = g.Sharing
				}
				if g.Sharing != from[g.KeyID] {
					apart[g.KeyID] = true
				}
				at[g.KeyID][i] = a + 1
			}
		}
	}
	pick := func(where []int) joint {
		j := joint{dealings: make([]took, len(dealers))}
		for i, seat := range dealers {
			j.dealings[i] = of[seat.Place][where[i]-1]
		}
		return j
	}
	var out []joint
	if !slices.Contains(none, 0) {
		out = append(out, pick(none))
	}
	// A generation that every dealer has dealt is in one dealing of each:
	// the first dealer's among them, in which the generations are in order.
	index := map[string]int{}
	for _, keyID := range met {
		if slices.Contains(at[keyID], 0) || apart[keyID] {
			continue
		}
		name := fmt.Sprint(at[keyID])
		n, known := index[name]
		if !known {
			n = len(out)
			index[name] = n
			out = append(out, pick(at[keyID]))
		}
		out[n].keyIDs = append(out[n].keyIDs, keyID)
	}
	return out, nil
}

// accepted is an acceptance of this machine's own as it keeps it.
type accepted struct {
	raw    []byte
	digest string
	a      statement.Acceptance
}

// Join joins what this machine has been dealt, and accepts: for every
// generation that each dealer has dealt in a dealing this machine took, it
// joins the sub-shares into its share of the new sharing and keeps the
// share; and for each such set of dealings — one of each dealer — it signs
// its acceptance, keeps it, and puts it on the log. It returns this
// machine's acceptances as it keeps them, each on the log: the caller sends
// each to every member, again when it was sent before. There are none
// while some dealer's dealing is still to come.
//
// Join done again does nothing twice: a share that is kept is kept as it
// is, a set of dealings is accepted once, and its acceptance is on the log
// once. A set with a generation whose share this machine has destroyed in
// this re-dealing since it joined it is accepted no more, and keeps no
// other from being accepted. With a fault on this machine's record of the
// re-dealing it does nothing, and says ErrStopped; with another re-dealing
// of the set standing for it, ErrElsewhere. Any other error says that
// something could not be done here and now — a generation this machine has
// no record of yet, a key it no longer holds —, and nobody is shown wrong
// by it: what a dealing shows of its dealer it showed when it came (Dealt).
func (m Member) Join() ([][]byte, error) {
	if err := m.stopped(); err != nil {
		return nil, err
	}
	h, parts, rank, err := m.family()
	if err != nil {
		return nil, err
	}
	if err := h.MayTakePart(rank); err != nil {
		return nil, refused(err)
	}
	joints, err := m.joints()
	if err != nil {
		return nil, err
	}
	have := parts[rank].own
	destroyed, err := m.destroyedShares()
	if err != nil {
		return nil, err
	}
	for _, j := range joints {
		refs := j.refs()
		if slices.ContainsFunc(have, func(h accepted) bool { return slices.Equal(h.a.Dealings, refs) }) {
			continue
		}
		// A set of dealings with a generation whose share of this re-dealing
		// this machine has destroyed since it joined it — the generation in
		// force by another re-dealing, or no longer kept — is accepted no
		// more: the acceptances of a certificate all say the same, and this
		// machine's can say nothing of that share. Nothing more of it is
		// joined, and it keeps no other set from being accepted (finding
		// A3-10). Its destruction is on the log, with why.
		if slices.ContainsFunc(j.keyIDs, func(keyID string) bool { return destroyed[keyID] }) {
			continue
		}
		// The openings it accepts as the rules let it: the machine that comes
		// in after every holder that deals has (internal/vault/redeal). Until
		// then there is nothing new to accept.
		if len(j.keyIDs) == 0 && h.MayAgree(rank) != nil {
			continue
		}
		if err := m.accept(j); err != nil {
			return nil, err
		}
	}
	// What is on the log, and what the caller has, is what is kept.
	if _, parts, rank, err = m.family(); err != nil {
		return nil, err
	}
	have = parts[rank].own
	out := make([][]byte, 0, len(have))
	for _, h := range have {
		if err := m.record(h); err != nil {
			return nil, err
		}
		out = append(out, h.raw)
	}
	// What this machine dealt itself in a dealing of its own is needed no
	// more when every generation of that dealing is in a share that is kept
	// and accepted: it is wiped. A generation is in one dealing of its
	// dealer, so one that is accepted is accepted by that dealing. Of a
	// dealing of another dealer nothing of this machine's own is kept, and
	// nothing is wiped.
	joined := map[string]bool{}
	for _, h := range have {
		for _, g := range h.a.Generations {
			joined[g.KeyID] = true
		}
	}
	for _, j := range joints {
		for _, t := range j.dealings {
			if slices.ContainsFunc(t.d.Generations, func(g statement.GenerationDealing) bool { return !joined[g.KeyID] }) {
				continue
			}
			if err := m.Kept.DropOwn(t.digest); err != nil {
				return nil, err
			}
		}
	}
	return out, nil
}

// destroyedShares are the genome keys whose share of this re-dealing this
// machine has destroyed.
func (m Member) destroyedShares() (map[string]bool, error) {
	held, err := m.Kept.Shares()
	if err != nil {
		return nil, err
	}
	out := map[string]bool{}
	for _, s := range held {
		if !s.DestroyedAt.IsZero() {
			out[s.KeyID] = true
		}
	}
	return out, nil
}

// accept joins this machine's share of every generation of a joint, keeps
// each, and makes and keeps its acceptance of the joint — in that order: an
// acceptance says of shares that are kept that they are held.
func (m Member) accept(j joint) error {
	openings, err := m.openings()
	if err != nil {
		return err
	}
	id := m.Redealing.ID()
	// The keys this machine offered each dealer of the joint, for each of
	// its generations — or, of a joint of openings, which deals none, the
	// key of each opening —, every one held before anything is joined.
	type offeredAt struct {
		dealing int
		keyID   string
	}
	keys := map[offeredAt]*escrow.PrivateKey{}
	defer func() {
		for _, key := range keys {
			key.Clear()
		}
	}()
	keyIDs := j.keyIDs
	if len(keyIDs) == 0 {
		keyIDs = []string{""}
	}
	own := make([]map[string]keyshare.SubShare, len(j.dealings))
	for i, t := range j.dealings {
		var err error
		if t.d.Place == m.Place {
			if own[i], err = m.Kept.Own(t.digest); err != nil {
				return err
			}
			continue
		}
		for _, keyID := range keyIDs {
			_, offered, _ := t.d.Offer(m.Place, keyID)
			key, err := m.Kept.Offered(t.d.Place, keyID, escrow.KeyTag(offered))
			if err != nil {
				return err
			}
			keys[offeredAt{i, keyID}] = key
		}
	}
	generations := make([]statement.AcceptedGeneration, 0, len(j.keyIDs))
	for _, keyID := range j.keyIDs {
		// The sharing the generation is dealt anew from: the one the first
		// dealer's dealing names, as that dealing was held to it when it
		// came — and every other dealing of the joint names the same.
		first := j.dealings[0]
		old, wrong, err := m.anew(openings, first.d.Place, keyID, first.deals[keyID].Sharing)
		if err != nil {
			return err
		}
		if wrong != nil {
			return wrong
		}
		dealings := make([]keyshare.Dealing, len(j.dealings))
		subs := make([]keyshare.SubShare, len(j.dealings))
		for i, t := range j.dealings {
			g := t.deals[keyID] // a joint's generations are in each of its dealings
			if g.Sharing != old.ID() {
				return fmt.Errorf("replace: the dealing of %s by place %d names the sharing %.12s; the one this machine holds of that key is %.12s", keyID, t.d.Place, g.Sharing, old.ID())
			}
			dealings[i] = keyshare.Dealing{Dealer: t.d.Place, Fresh: g.Fresh}
			if t.d.Place == m.Place {
				subs[i] = own[i][keyID]
				continue
			}
			where := escrow.SubShareContext{Redealing: id, KeyID: keyID, Sharing: g.Sharing, Dealer: t.d.Place, Member: m.Place, Dealing: dealings[i].ID()}
			for _, env := range g.SubShares {
				if env.Member != m.Place {
					continue
				}
				ss, err := env.Open(keys[offeredAt{i, keyID}], where)
				if err != nil {
					return fmt.Errorf("replace: a sub-share this machine took: %w", err)
				}
				subs[i] = ss
			}
		}
		// Every sub-share is held to its dealing again as it is joined: one
		// that is not there, or is not what this machine took, joins into
		// nothing.
		share, commitments, err := keyshare.Join(old, dealings, subs)
		if err != nil {
			return fmt.Errorf("replace: join the share of %s: %w", keyID, err)
		}
		if err := m.Kept.PutShare(keyID, share, commitments); err != nil {
			return err
		}
		generations = append(generations, statement.AcceptedGeneration{KeyID: keyID, Sharing: old.ID(), Commitments: commitments})
	}
	raw, err := m.Maker.Accept(m.Redealing, j.refs(), generations, m.Clock.Now())
	if err != nil {
		return err
	}
	_, err = m.Kept.Put(kept.Acceptance, m.Place, raw)
	return err
}

// record puts an acceptance of this machine's own on the log — once: an
// acceptance that is kept and comes to be recorded again, after a restart,
// is on the log already.
func (m Member) record(h accepted) error {
	p := RedealtPayload{PolicySerial: m.Redealing.PolicySerial, PolicySHA256: m.Redealing.PolicySHA256, Index: m.Place, Redealing: m.Redealing.ID(),
		Act: ActAccepted, Acceptance: h.digest, Says: h.a.Says(), Dealings: h.a.Dealings, Generations: []RedealtGeneration{}, AcceptedAt: h.a.At}
	return m.Journal(func(events []audit_event.AuditEvent, emit func(audit_event.Kind, []byte) error) error {
		for _, e := range events {
			var was RedealtPayload
			if e.Kind == audit_event.KindKeySharesRedealt && json.Unmarshal(e.Payload, &was) == nil && was.Act == ActAccepted && was.Acceptance == h.digest {
				return nil
			}
		}
		// The chain of each generation, as the machine has it when the
		// record is made (chains).
		chains, err := m.chains(h.a)
		if err != nil {
			return err
		}
		for _, g := range h.a.Generations {
			n, _ := bundle.GenerationOf(g.KeyID)
			p.Generations = append(p.Generations, RedealtGeneration{Generation: n, KeyID: g.KeyID, Sentinel: chains[g.KeyID].Sentinel, Turn: chains[g.KeyID].Turn, Sharing: g.Sharing, NewSharing: g.Commitments.ID()})
		}
		payload, err := json.Marshal(p)
		if err != nil {
			return err
		}
		return emit(audit_event.KindKeySharesRedealt, payload)
	})
}
