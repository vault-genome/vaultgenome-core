// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package replace

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/shared/safejson"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// How a set of custodians came to be in force, as whoever was no part of
// its re-dealings holds it (ADR 0042, decisions 8 and 9).
//
// The operator's policy names the custodians and, in the operator's order,
// the machines of the reserve. When a custodian is replaced nobody signs a
// new policy: what says that the set changed is the re-dealing that stands.
// So the set in force is the policy's custodians, and then every
// re-dealing that came to stand since, each of the set the one before it
// left: a lineage. The standby that is given a share, the sentinel that
// deals the next generation, and a custodian that was no member of a
// re-dealing hold a lineage to the policy the same way, and take the set it
// ends in for the custodians — the machine that came in among them — only
// then. The new sharing of a generation can be held to the lineage likewise
// (Named.Sharing): by its certificate in the re-dealing that made it, and to
// the sharing it replaces, whose key it shares. No program asks for that; the
// tests hold by it what the machines of a re-dealing keep.
//
// That a re-dealing stands is not shown by the acceptances of its openings.
// An acceptance binds nobody: a custodian that stays accepts the openings
// of every re-dealing of the set it is dealt in — to the first machine of
// the reserve, and to the second when the first is slow to answer — and at
// most one of them comes to stand for any member (internal/vault/redeal).
// Which one, each member says for itself, in its record that it put the
// certificate of the openings in force (statement.InForce). A step of a
// lineage carries such records of as many members of the new set as the
// policy's threshold: fewer custodians than can give a key cannot show
// whoever was no part of a re-dealing a set that never came to be.

// LineageSchema is the schema of a lineage.
const LineageSchema = "vault-genome/custody-lineage/v1"

// MaxSteps bounds the re-dealings of one lineage: under one policy a set
// changes as often as the policy's reserve has machines.
const MaxSteps = keyshare.MaxShares

// Step is one re-dealing that stands: the re-dealing; the acceptances of
// its openings by every member of the new set, in the order of their
// places; and the records of members of the new set that it stands for
// them — each as it came.
type Step struct {
	Redealing   statement.Redealing `json:"redealing"`
	Acceptances [][]byte            `json:"acceptances"`
	Stands      [][]byte            `json:"stands"`
}

// Lineage is how the set in force came to be: the re-dealings that stand,
// from the custodians the policy names, in their order. None, while the
// policy's own custodians are the set.
type Lineage struct {
	Schema string `json:"schema"`
	Steps  []Step `json:"steps"`
}

// ParseLineage decodes a lineage as it came — from another machine, or
// from where this one keeps it. No list of a lineage holds more than
// MaxSteps: its re-dealings, the custodians of a set, an acceptance and a
// record of each member; what came with a longer one is not decoded
// (safejson). A lineage may be of sixteen megabytes, and one of that
// length made of re-dealings that say nothing had its reader lay out
// some hundred times as much before it found a re-dealing too many.
// Nothing of what is decoded is held to a policy yet (Named.Set).
func ParseLineage(raw []byte) (Lineage, error) {
	if err := safejson.Lists(raw, MaxSteps); err != nil {
		return Lineage{}, fmt.Errorf("replace: %w", err)
	}
	var l Lineage
	if err := json.Unmarshal(raw, &l); err != nil {
		return Lineage{}, fmt.Errorf("replace: %w", err)
	}
	return l, nil
}

// Named is the operator's policy as far as a set in force is held to it.
type Named struct {
	PolicySerial uint64
	PolicySHA256 string
	// Threshold is the policy's: as many members of a new set say that a
	// re-dealing stands for them, before it is a step of the lineage.
	Threshold int
	// Custodians are the custodians the policy names, in their places, and
	// Reserve the machines of its reserve in the operator's order, each by
	// its signing key ID.
	Custodians []statement.Seat
	Reserve    []string
	// Machine gives what the statements of a machine the policy names — a
	// custodian, or a machine of the reserve — are held to in the place it
	// has in a set: its signing key, what verifies the report of its TEE,
	// and the measurements the policy pins for it.
	Machine func(id string, place uint32) (statement.Check, bool)
}

// certificate holds the acceptances given to the certificate of a
// re-dealing: one of every member of the new set, each that member's under
// its signature and its TEE's report, all saying the same. A later reader
// holds each to its signature and to what its report claims, and not to
// the report's chip maker again (statement.Check.Later).
func (n Named) certificate(r statement.Redealing, raws [][]byte, later bool) ([]statement.Acceptance, error) {
	if len(raws) != len(r.To) {
		return nil, fmt.Errorf("replace: %d acceptances; a certificate is the acceptances of all %d members of the new set", len(raws), len(r.To))
	}
	acceptances := make([]statement.Acceptance, len(raws))
	for i, seat := range r.To {
		var check statement.Check
		known := false
		if n.Machine != nil {
			check, known = n.Machine(seat.ID, seat.Place)
		}
		if !known {
			return nil, fmt.Errorf("replace: the policy names no machine %s for the place %d", seat.ID, seat.Place)
		}
		check.Later = later
		a, err := statement.ParseAcceptance(raws[i], statement.RedealingCheck{Check: check, Redealing: r})
		if err != nil {
			return nil, fmt.Errorf("replace: the acceptance of the member in place %d: %w", seat.Place, err)
		}
		acceptances[i] = a
	}
	if _, err := statement.Certificate(r, acceptances); err != nil {
		return nil, err
	}
	return acceptances, nil
}

// step holds one re-dealing to the policy and to the set it is of: under
// this policy, of that set, with the machine of the reserve at its rank in
// the place that changes — a rank later than every one before it.
func (n Named) step(r statement.Redealing, set []statement.Seat, after uint32) error {
	if err := r.Validate(); err != nil {
		return err
	}
	come, replaces := r.Comes()
	switch {
	case r.PolicySerial != n.PolicySerial || r.PolicySHA256 != n.PolicySHA256:
		return fmt.Errorf("replace: the re-dealing is under policy serial %d (%.12s), and the set is held to serial %d (%.12s)", r.PolicySerial, r.PolicySHA256, n.PolicySerial, n.PolicySHA256)
	case !slices.Equal(r.From, set):
		return errors.New("replace: the re-dealing is of another set than the one in force before it")
	case !replaces:
		// A renewal deals to the set that holds the shares: the set stays.
		return nil
	case int(r.Rank) > len(n.Reserve) || n.Reserve[r.Rank-1] != come.ID:
		return fmt.Errorf("replace: %s comes in at rank %d, and is not the machine the policy's reserve has there", come.ID, r.Rank)
	case r.Rank <= after:
		return fmt.Errorf("replace: the re-dealing is to the machine at rank %d of the reserve, after one to rank %d: the reserve is gone through in the operator's order", r.Rank, after)
	}
	return nil
}

// Set holds a lineage to the policy, and returns the set in force by it:
// the policy's custodians, with every re-dealing of the lineage — each of
// the set the one before it left, each standing on the acceptances of its
// openings by every member of its new set. An error says that the lineage
// shows no set: the policy's own custodians are all that whoever asks may
// go by.
func (n Named) Set(l Lineage) ([]statement.Seat, error) {
	set, _, err := n.walk(l, true)
	return set, err
}

// Shown is the set a lineage shows in force by its re-dealings alone: each
// under this policy, of the set the one before it left, the reserve gone
// through in the operator's order. No statement of it is held to its
// maker — no signature, no report of a TEE. It is for whoever held the
// lineage before, as Set holds it, and knows it again by its digest under
// a record of its own: a sentinel that is started again, whose last
// heartbeat names the lineage it deals by. Whoever is given a lineage holds
// it by Set.
func (n Named) Shown(l Lineage) ([]statement.Seat, error) {
	set, _, err := n.walk(l, false)
	return set, err
}

// walk is Set, with the rank the last replacement of the lineage went to;
// without held, it is Shown: the re-dealings are held to the policy and to
// one another, and the statements they stand on to nothing.
func (n Named) walk(l Lineage, held bool) ([]statement.Seat, uint32, error) {
	switch {
	case n.Threshold < keyshare.MinThreshold:
		return nil, 0, fmt.Errorf("replace: a lineage is held to the policy's threshold, and none of at least %d was given", keyshare.MinThreshold)
	case l.Schema != LineageSchema:
		return nil, 0, fmt.Errorf("replace: a lineage of schema %q; this is %q", l.Schema, LineageSchema)
	case len(l.Steps) > MaxSteps:
		return nil, 0, fmt.Errorf("replace: a lineage of %d re-dealings; at most %d", len(l.Steps), MaxSteps)
	}
	set, rank := slices.Clone(n.Custodians), uint32(0)
	for i, s := range l.Steps {
		if err := n.step(s.Redealing, set, rank); err != nil {
			return nil, 0, fmt.Errorf("replace: re-dealing %d of the lineage: %w", i+1, err)
		}
		if held {
			// A lineage is a record, read long after the statements it stands
			// on were made: each is held to its maker's signature and to what
			// its report claims, and not to the report's chip maker again.
			acceptances, err := n.certificate(s.Redealing, s.Acceptances, true)
			if err != nil {
				return nil, 0, fmt.Errorf("replace: re-dealing %d of the lineage: %w", i+1, err)
			}
			// A re-dealing stands on the certificate of its openings: the one
			// that names no generation.
			if len(acceptances[0].Generations) != 0 {
				return nil, 0, fmt.Errorf("replace: re-dealing %d of the lineage: the acceptances are of generations, and not of the openings by which a re-dealing stands", i+1)
			}
			if err := n.stands(s.Redealing, acceptances[0].Says(), s.Stands, true); err != nil {
				return nil, 0, fmt.Errorf("replace: re-dealing %d of the lineage: %w", i+1, err)
			}
		}
		set = slices.Clone(s.Redealing.To)
		if s.Redealing.Rank > 0 {
			rank = s.Redealing.Rank
		}
	}
	return set, rank, nil
}

// Inherited holds a re-dealing that stood under a policy before this one —
// a step of that policy's lineage, as a member of the set it left gives it
// (Member.Standing) — to this policy, the operator's next (ADR 0042,
// decisions 4 and 8; the models redeal-next-policy*.pv, formal/README.md,
// part eight): the set it left is this policy's custodians, each in its
// place, and the re-dealing stands on the acceptances of its openings by
// every member of that set and on the records of as many of them as this
// policy's threshold that it stands for them. Each statement is held, as the
// statement it is — made under the policy before —, to the machine this
// policy names in that place: its signing key, and the measurements this
// policy pins for it, which the report under its signature is to claim. It
// is read long after it was made, and its report is not checked against its
// chip maker's certificates again (statement.Check.Later). What such a
// re-dealing made is this policy's own set's; it is no step of this policy's
// lineage, which begins with that set. A policy that names another machine
// in a place, or pins another measurement for the one there, inherits
// nothing of what the machine there before accepted.
func (n Named) Inherited(s Step) error {
	r := s.Redealing
	if err := r.Validate(); err != nil {
		return err
	}
	switch {
	case n.Threshold < keyshare.MinThreshold:
		return fmt.Errorf("replace: a re-dealing is held to the policy's threshold, and none of at least %d was given", keyshare.MinThreshold)
	case n.Machine == nil:
		return errors.New("replace: a re-dealing is held to the machines the policy names, and none were given")
	case r.PolicySerial >= n.PolicySerial:
		return fmt.Errorf("replace: the re-dealing is under policy serial %d; a policy inherits what a re-dealing made under a policy before it, and this one is serial %d", r.PolicySerial, n.PolicySerial)
	case !slices.Equal(r.To, n.Custodians):
		return fmt.Errorf("replace: the set the re-dealing %.12s left is not this policy's custodians, each in its place", r.ID())
	}
	before := n
	before.Machine = func(id string, place uint32) (statement.Check, bool) {
		c, ok := n.Machine(id, place)
		c.PolicySerial, c.PolicySHA256 = r.PolicySerial, r.PolicySHA256
		return c, ok
	}
	acceptances, err := before.certificate(r, s.Acceptances, true)
	if err != nil {
		return err
	}
	// A re-dealing stands on the certificate of its openings: the one that
	// names no generation.
	if len(acceptances[0].Generations) != 0 {
		return errors.New("replace: the acceptances are of generations, and not of the openings by which a re-dealing stands")
	}
	return before.stands(r, acceptances[0].Says(), s.Stands, true)
}

// stands holds the records given that a re-dealing stands: each a member of
// the new set's own record that it put the certificate of the openings in
// force, under its signature and its TEE's report — a later reader's, under
// its signature and what its report claims (statement.Check.Later). As many
// members as the policy's threshold say so, or the re-dealing is no step.
func (n Named) stands(r statement.Redealing, says string, raws [][]byte, later bool) error {
	stood := map[uint32]bool{}
	for _, raw := range raws {
		at, err := place("a record that the re-dealing stands", raw, statement.MaxBytes)
		if err != nil {
			return err
		}
		if at < 1 || int(at) > len(r.To) {
			return fmt.Errorf("replace: a record that the re-dealing stands names the place %d; the new set has %d", at, len(r.To))
		}
		// The machine in that place is one the policy names: the certificate
		// of the openings has an acceptance of it.
		check, _ := n.Machine(r.To[at-1].ID, at)
		check.Later = later
		f, err := statement.ParseInForce(raw, statement.RedealingCheck{Check: check, Redealing: r})
		if err != nil {
			return fmt.Errorf("replace: the record of the member in place %d that the re-dealing stands: %w", at, err)
		}
		if f.Says != says {
			return fmt.Errorf("replace: the record of the member in place %d is of another certificate than that of the openings", at)
		}
		stood[at] = true
	}
	if len(stood) < n.Threshold {
		return fmt.Errorf("replace: %d members of the new set record that the re-dealing stands for them; fewer than the policy's threshold of %d show it to nobody", len(stood), n.Threshold)
	}
	return nil
}

// Sharing holds the certificate of a generation's new sharing to a lineage:
// raws are the acceptances, by every member of the new set of the
// lineage's re-dealing at step (from 1), of dealings that deal the genome
// key. It returns the commitments of the new sharing. old are the
// commitments of the sharing it replaces, as whoever asks holds them — from
// the seal record of the generation, or from the certificate of an earlier
// step —: the new sharing is of the same key, or it is none. No program calls
// it: it is how the tests hold what the machines of a re-dealing keep.
func (n Named) Sharing(l Lineage, step int, raws [][]byte, keyID string, old keyshare.Commitments) (keyshare.Commitments, error) {
	if _, _, err := n.walk(l, true); err != nil {
		return nil, err
	}
	if step < 1 || step > len(l.Steps) {
		return nil, fmt.Errorf("replace: the lineage has no re-dealing %d", step)
	}
	acceptances, err := n.certificate(l.Steps[step-1].Redealing, raws, true)
	if err != nil {
		return nil, err
	}
	for _, g := range acceptances[0].Generations {
		if g.KeyID != keyID {
			continue
		}
		switch {
		case g.Sharing != old.ID():
			return nil, fmt.Errorf("replace: the certificate replaces the sharing %.12s of %s; the one in force before it is %.12s", g.Sharing, keyID, old.ID())
		case !bytes.Equal(g.Commitments[0], old[0]):
			return nil, fmt.Errorf("replace: the new sharing of %s is of another key than the sharing it replaces", keyID)
		}
		return g.Commitments, nil
	}
	return nil, fmt.Errorf("replace: the certificate names no new sharing of %s", keyID)
}

// Standing returns the step this re-dealing is in a lineage, once it
// stands for this machine: the re-dealing, the acceptances of the openings
// by every member of the new set as this machine keeps them, and the
// records that it stands — this machine's own, and those of the other
// members that it keeps. Any member can give it; whoever is given it holds
// it to the policy (Named), and takes it once as many members as the
// policy's threshold say that it stands for them.
func (m Member) Standing() (Step, error) {
	_, parts, rank, err := m.family()
	if err != nil {
		return Step{}, err
	}
	p := parts[rank]
	if _, stands := p.forced[m.Place][p.agreed]; p.agreed == "" || !stands {
		return Step{}, errors.New("replace: the re-dealing does not stand for this machine")
	}
	s := Step{Redealing: m.Redealing}
	for _, seat := range m.Redealing.To {
		s.Acceptances = append(s.Acceptances, p.said[seat.Place][p.agreed].Raw)
		if f, ok := p.forced[seat.Place][p.agreed]; ok {
			s.Stands = append(s.Stands, f.Raw)
		}
	}
	return s, nil
}

// Certificate returns the acceptances, by every member of the new set, of
// the dealings that deal a genome key in this re-dealing, as this machine
// keeps them — once the generation is in force for it. It is what
// Named.Sharing reads, and no program calls it.
func (m Member) Certificate(keyID string) ([][]byte, error) {
	_, parts, rank, err := m.family()
	if err != nil {
		return nil, err
	}
	p := parts[rank]
	says, accepted := p.says[keyID]
	if _, forced := p.forced[m.Place][says]; !accepted || !forced {
		return nil, fmt.Errorf("replace: %s is not in force for this machine in this re-dealing", keyID)
	}
	var out [][]byte
	for _, seat := range m.Redealing.To {
		out = append(out, p.said[seat.Place][says].Raw)
	}
	return out, nil
}
