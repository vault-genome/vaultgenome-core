// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package replace

import (
	"encoding/json"
	"errors"
	"fmt"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/kept"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// Whoever is shown wrong in a re-dealing is named in the record of every
// custodian (ADR 0042, decision 8, "A sub-share that does not check").
//
// A member that is dealt a sub-share which does not open, or does not
// check, accuses the dealer and gives up the key it offered for that
// generation, which opens that envelope alone (member.go).
// Every other member of the new set — the dealer accused among them —
// takes the accusation with the dealing it is of, and judges by the two
// statements alone (statement.Dispute): the dealer is wrong, or the
// accuser is, or nothing is shown and nothing is taken. What is shown is
// kept — the accusation, and the dealing when this machine has it not —
// and on the log; and from then on the machine accepts nothing of the
// re-dealing, deals nothing in it and puts nothing of it in force,
// whichever of the two is wrong.

// dispute is what this machine judges an accusation by.
func (m Member) dispute() (statement.Dispute, error) {
	// The sharing the dealing names, where this machine holds it: the one
	// the sentinel dealt, or one a re-dealing made, which the opening of a
	// dealer that names it carries.
	openings, err := m.openings()
	if err != nil {
		return statement.Dispute{}, err
	}
	return statement.Dispute{Redealing: m.Redealing, Threshold: m.Threshold, Machine: m.Machines,
		Sharing: func(keyID, id string) (keyshare.Commitments, bool) { return m.sharing(openings, keyID, id) }}, nil
}

// judged returns the verdict this machine has on its log for an accusation,
// by the accusation's digest.
func (m Member) judged(accusation string) (statement.Verdict, bool, error) {
	var (
		v     statement.Verdict
		known bool
	)
	err := m.Journal(func(events []audit_event.AuditEvent, _ func(audit_event.Kind, []byte) error) error {
		for _, e := range events {
			var have FaultPayload
			if e.Kind == audit_event.KindCustodyFault && json.Unmarshal(e.Payload, &have) == nil && have.Accusation == accusation && have.Redealing == m.Redealing.ID() {
				v, known = statement.Verdict{Place: have.Wrong, ID: have.WrongMachine, Dealer: have.AsDealer, Reason: have.Reason}, true
			}
		}
		return nil
	})
	return v, known, err
}

// Accused is what this machine does with the accusation of another member
// as it came, and the dealing it is of. An error says that it took nothing
// and nobody is shown wrong: a statement is not its maker's, or could not
// be checked here and now; the accusation is of another dealing, or gives
// up another key than that of the accuser's offer; or this machine has no
// record of a sharing the dealing replaces. Otherwise the verdict says
// which of the two is wrong — the dealer, or the member that accused it —
// and the dealing, the accusation and the verdict are kept, and the
// verdict is on the log.
//
// An accusation that comes again comes to the verdict that is on the log,
// and is not judged a second time: the report of a TEE is not checked
// twice.
func (m Member) Accused(dealing, accusation []byte) (statement.Verdict, error) {
	who, err := place("an accusation", accusation, statement.MaxBytes)
	if err != nil {
		return statement.Verdict{}, err
	}
	if _, err := m.other("an accusation", who); err != nil {
		return statement.Verdict{}, err
	}
	digest := statement.Digest(accusation)
	said, err := m.Kept.Said(kept.Accusation)
	if err != nil {
		return statement.Verdict{}, err
	}
	if has(said, who, digest) {
		v, known, err := m.judged(digest)
		if err != nil || known {
			return v, err
		}
	}
	return m.judge(who, dealing, accusation)
}

// judge judges an accusation of the member in a place, keeps what is shown
// and puts the verdict on the log — in that order: with the accusation
// kept, the machine accepts nothing more of the re-dealing, whether the
// verdict has reached the log or a restart fell before it.
func (m Member) judge(who uint32, dealing, accusation []byte) (statement.Verdict, error) {
	by, err := m.dispute()
	if err != nil {
		return statement.Verdict{}, err
	}
	v, err := by.Judge(dealing, accusation)
	if err != nil {
		return statement.Verdict{}, err
	}
	var a statement.Accusation
	if err := json.Unmarshal(accusation, &a); err != nil {
		return statement.Verdict{}, fmt.Errorf("replace: an accusation: %w", err)
	}
	// The dealing, unless it is among those this machine took or made: kept
	// beside them, for it took nothing of this one. Keeping it again
	// changes nothing.
	took, err := m.Kept.Said(kept.Dealing)
	if err != nil {
		return statement.Verdict{}, err
	}
	if !has(took, a.Dealer, a.Dealing) {
		if _, err := m.Kept.Put(kept.Refused, a.Dealer, dealing); err != nil {
			return statement.Verdict{}, err
		}
	}
	if _, err := m.Kept.Put(kept.Accusation, who, accusation); err != nil {
		return statement.Verdict{}, err
	}
	p := FaultPayload{PolicySerial: m.Redealing.PolicySerial, PolicySHA256: m.Redealing.PolicySHA256, Index: m.Place, Redealing: m.Redealing.ID(),
		Wrong: v.Place, WrongMachine: v.ID, AsDealer: v.Dealer, Dealing: a.Dealing, Accusation: statement.Digest(accusation), Reason: v.Reason, FoundAt: m.Clock.Now().UTC()}
	payload, err := json.Marshal(p)
	if err != nil {
		return statement.Verdict{}, err
	}
	err = m.Journal(func(events []audit_event.AuditEvent, emit func(audit_event.Kind, []byte) error) error {
		for _, e := range events {
			var was FaultPayload
			if e.Kind == audit_event.KindCustodyFault && json.Unmarshal(e.Payload, &was) == nil && was.Accusation == p.Accusation && was.Redealing == p.Redealing {
				return nil
			}
		}
		return emit(audit_event.KindCustodyFault, payload)
	})
	if err != nil {
		return statement.Verdict{}, err
	}
	return v, nil
}

// Judge finishes what a restart interrupted between the keeping of another
// member's accusation and the verdict on the log: each accusation this
// machine keeps of another member, whose verdict is not on its log, is
// judged again by the dealing it keeps with it. One it cannot judge by —
// it does not read, or no dealing is kept with it — is said, and stops the
// finishing: the machine accepts nothing of the re-dealing as it is, and
// its log is to say why.
func (m Member) Judge() error {
	said, err := m.Kept.Said(kept.Accusation)
	if err != nil {
		return err
	}
	for _, s := range said {
		if s.Place == m.Place {
			continue
		}
		if _, known, err := m.judged(s.Digest); err != nil {
			return err
		} else if known {
			continue
		}
		var a statement.Accusation
		if err := json.Unmarshal(s.Raw, &a); err != nil {
			return fmt.Errorf("replace: an accusation this machine keeps of the member in place %d: %w", s.Place, err)
		}
		var dealing []byte
		for _, kind := range []kept.Kind{kept.Dealing, kept.Refused} {
			list, err := m.Kept.Said(kind)
			if err != nil {
				return err
			}
			// By its digest: whose it is, it is held to again when it is
			// judged.
			for _, d := range list {
				if d.Digest == a.Dealing {
					dealing = d.Raw
				}
			}
		}
		if dealing == nil {
			return errors.New("replace: this machine keeps an accusation of another member without the dealing it is of")
		}
		if _, err := m.judge(s.Place, dealing, s.Raw); err != nil {
			return err
		}
	}
	return nil
}
