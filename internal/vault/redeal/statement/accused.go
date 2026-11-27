// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package statement

import (
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// A sub-share that does not open, or does not check (ADR 0042, decision
// 8). The member it was dealt to accuses the dealer and shows what it was
// dealt: it names the dealing and the generation, and gives up, under its
// signing key and its chip's report, the key of its offer of that
// generation in that dealing. Whoever holds the dealing and the accusation
// opens that envelope as the member did and checks the sub-share as the
// member did: if it does not open or does not check the dealer is named,
// and if it does the accuser is. Nothing waits for an answer of the party
// accused. A key is offered for one envelope (finding A1-5), so what is
// shown is the accuser's one sub-share of that generation from that
// dealer, and fewer than the threshold of them say nothing of the share
// that was dealt: no other generation's envelope opens with it.

// AccusationSchema is the schema of an accusation.
const AccusationSchema = "vault-genome/custody-accusation/v1"

// Accusation is a member's accusation of a dealer.
type Accusation struct {
	Head
	// Redealing is the ID of the re-dealing.
	Redealing string `json:"redealing"`
	// Dealer is the place of the dealer accused, and Dealing the digest of
	// its dealing as it came.
	Dealer  uint32 `json:"dealer"`
	Dealing string `json:"dealing"`
	// KeyID is the genome key ID of the generation whose sub-share does
	// not open or does not check.
	KeyID string `json:"key_id"`
	// Key is the private half of the key of this member's offer of that
	// generation in that dealing, as PEM: given up for whoever judges. It
	// opens that envelope and no other.
	Key []byte `json:"key"`
	Seal
}

func (a *Accusation) head() *Head { return &a.Head }
func (a *Accusation) seal() *Seal { return &a.Seal }
func (a *Accusation) form() error {
	if err := a.Head.form(AccusationSchema); err != nil {
		return err
	}
	switch {
	case !hexDigestRE.MatchString(a.Redealing) || !hexDigestRE.MatchString(a.Dealing):
		return errors.New("statement: an accusation names its re-dealing and the dealing by digests")
	case a.Dealer < 1 || a.Dealer > keyshare.MaxShares || a.Dealer == a.Place:
		return fmt.Errorf("statement: an accusation of the dealer in place %d by the member in place %d", a.Dealer, a.Place)
	case a.KeyID == "":
		return errors.New("statement: an accusation names the generation whose sub-share it shows")
	}
	if err := offeredFor(a.KeyID); err != nil {
		return err
	}
	key, err := escrow.ParsePrivate(a.Key)
	if err != nil {
		return fmt.Errorf("statement: the key an accusation gives up: %w", err)
	}
	key.Clear()
	return nil
}

// Accuse makes this machine's accusation of the dealer in a place: of the
// dealing named and the generation of keyID in it, with the key of this
// machine's offer of that generation. The key is given up: the caller has
// it destroyed where it kept it, and takes nothing more that is dealt to
// it.
func (m Maker) Accuse(r Redealing, dealer uint32, dealing, keyID string, key *escrow.PrivateKey, at time.Time) ([]byte, error) {
	if key == nil {
		return nil, errors.New("statement: an accusation shows the key that was offered")
	}
	a := &Accusation{Redealing: r.ID(), Dealer: dealer, Dealing: dealing, KeyID: keyID, Key: escrow.PrivatePEM(key)}
	if err := m.say(a, AccusationSchema, r, false, at); err != nil {
		return nil, err
	}
	return encode(a)
}

// ParseAccusation decodes an accusation and accepts it only as that
// member's — under its signature and its TEE's report — of a dealer of
// that re-dealing.
func ParseAccusation(raw []byte, c RedealingCheck) (Accusation, error) {
	var a Accusation
	if err := decode(raw, &a); err != nil {
		return Accusation{}, err
	}
	if err := held(&a, c.Check); err != nil {
		return Accusation{}, err
	}
	if err := c.member(a.Head, a.Redealing); err != nil {
		return Accusation{}, err
	}
	if !c.Redealing.deals(a.Dealer) {
		return Accusation{}, fmt.Errorf("statement: the accusation of %s is of place %d, where no custodian of this re-dealing deals", c.From, a.Dealer)
	}
	return a, nil
}

// Verdict is what a dispute comes to: which of the two is wrong, and why.
type Verdict struct {
	// Place and ID are the machine that is wrong, and Dealer says whether
	// it is the dealer; otherwise it is the accuser.
	Place  uint32
	ID     string
	Dealer bool
	Reason string
}

// Dispute is what a dispute is judged by: the re-dealing, the threshold
// of its new sharings, the machines of its new set as the policy names
// them, and the sharings whoever judges holds the commitments of.
type Dispute struct {
	Redealing Redealing
	Threshold int
	// Machine gives, for a place of the new set, what the statements of
	// the machine there are held to, and the KEM suite of its escrow key.
	Machine func(place uint32) (Check, kms.Suite, bool)
	// Sharing gives the commitments of a sharing of a genome key, by the
	// key's ID and the sharing's: from the seal record of its generation,
	// or from the opening of a dealer that names it.
	Sharing func(keyID, sharing string) (keyshare.Commitments, bool)
}

func (j Dispute) machine(place uint32) (Check, kms.Suite, error) {
	if j.Machine != nil {
		if c, suite, ok := j.Machine(place); ok {
			return c, suite, nil
		}
	}
	return Check{}, "", fmt.Errorf("statement: whoever judges does not know what the policy holds the machine in place %d to", place)
}

// Judge says who is wrong in a dispute, from the two statements as they
// came: the dealer's dealing, which carries the accuser's offer, and the
// accusation. It takes each as its maker's — under its signature and its
// TEE's report — and no word of either party beside them.
//
// It opens, with the key the accusation gives up, the envelope the dealing
// carries for the accuser of the generation the accusation names, and
// holds the sub-share to the dealer's commitments and to the sharing the
// dealing says it replaces. The dealer is wrong when it does not open or
// does not check, and when its dealing shows it wrong by itself
// (ErrDealerFault). The accuser is wrong when it opens and checks, and
// when the dealing deals no such generation.
//
// An error says that nobody is shown wrong: a statement is not its
// maker's, or could not be checked here and now; the accusation is of
// another dealing, or gives up another key than that of the accuser's
// offer of that generation; or
// whoever judges does not hold the commitments of the sharing the dealing
// replaces. The key decides nothing by being given: one that names the
// same public half opens what the offered key opens.
func (j Dispute) Judge(dealing, accusation []byte) (Verdict, error) {
	var peeked Accusation
	if err := decode(accusation, &peeked); err != nil {
		return Verdict{}, err
	}
	accuser, _, err := j.machine(peeked.Place)
	if err != nil {
		return Verdict{}, err
	}
	dealer, _, err := j.machine(peeked.Dealer)
	if err != nil {
		return Verdict{}, err
	}
	a, err := ParseAccusation(accusation, RedealingCheck{Check: accuser, Redealing: j.Redealing})
	if err != nil {
		return Verdict{}, err
	}
	if a.Dealing != Digest(dealing) {
		return Verdict{}, errors.New("statement: the accusation is of another dealing than the one shown with it")
	}
	wrong := Verdict{Place: a.Dealer, ID: dealer.From, Dealer: true}
	d, err := ParseDealing(dealing, DealingCheck{Check: dealer, Redealing: j.Redealing, Threshold: j.Threshold, Members: func(place uint32) (Seated, bool) {
		c, suite, err := j.machine(place)
		return Seated{Key: c.Key, Suite: suite}, err == nil
	}})
	switch {
	case errors.Is(err, ErrDealerFault):
		wrong.Reason = err.Error()
		return wrong, nil
	case err != nil:
		return Verdict{}, err
	}
	at := slices.IndexFunc(d.Generations, func(g GenerationDealing) bool { return g.KeyID == a.KeyID })
	if at < 0 {
		return Verdict{Place: a.Place, ID: accuser.From, Reason: fmt.Sprintf("it accuses the dealing of the sub-share of %s, and the dealing deals no such generation", a.KeyID)}, nil
	}
	_, offered, _ := d.Offer(a.Place, a.KeyID)
	key, _ := escrow.ParsePrivate(a.Key) // the accusation's form has held it
	defer key.Clear()
	if !key.PublicKey().Equal(offered) {
		return Verdict{}, fmt.Errorf("statement: the key the accusation gives up is not the key of the accuser's offer of %s in the dealing: nothing is shown by it", a.KeyID)
	}
	id := j.Redealing.ID()
	for _, g := range d.Generations[at : at+1] {
		var old keyshare.Commitments
		held := false
		if j.Sharing != nil {
			old, held = j.Sharing(g.KeyID, g.Sharing)
		}
		if !held || old.ID() != g.Sharing {
			return Verdict{}, fmt.Errorf("statement: whoever judges does not hold the commitments of the sharing of %s that the dealing replaces", g.KeyID)
		}
		dealt := keyshare.Dealing{Dealer: d.Place, Fresh: g.Fresh}
		where := escrow.SubShareContext{Redealing: id, KeyID: g.KeyID, Sharing: g.Sharing, Dealer: d.Place, Member: a.Place, Dealing: dealt.ID()}
		for _, env := range g.SubShares {
			if env.Member != a.Place {
				continue
			}
			ss, err := env.Open(key, where)
			if err != nil {
				wrong.Reason = fmt.Sprintf("the sub-share of %s that it dealt the member in place %d does not open: %v", g.KeyID, a.Place, err)
				return wrong, nil
			}
			if err := dealt.Check(old, ss); err != nil {
				wrong.Reason = fmt.Sprintf("the sub-share of %s that it dealt the member in place %d does not check: %v", g.KeyID, a.Place, err)
				return wrong, nil
			}
		}
	}
	return Verdict{Place: a.Place, ID: accuser.From, Reason: fmt.Sprintf("the sub-share of %s it was dealt in that dealing opens and checks", a.KeyID)}, nil
}
