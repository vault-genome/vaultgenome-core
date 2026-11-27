// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package replace

import (
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/kept"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// ActSpent is the act a KindKeySharesRedealt audit event of a member
// records when it destroys a key it offered a dealer: the re-dealing is
// over for it (SpendOffered).
const ActSpent = "spent"

// SpentPayload is the JSON payload of a KindKeySharesRedealt audit event of
// a key this machine offered a dealer, destroyed: which re-dealing, which
// dealer, which envelope the key was for — KeyID, the generation by its
// genome key ID, or none for the dealer's opening (finding A1-5) —, the
// key by its tag, and why: the dealing that carries its offer is joined by
// an acceptance of the machine's (kept.WhyJoined), or none is
// (kept.WhyOver).
type SpentPayload struct {
	PolicySerial uint64    `json:"policy_serial"`
	PolicySHA256 string    `json:"policy_sha256"`
	Act          string    `json:"act"`
	Index        uint32    `json:"index"`
	Redealing    string    `json:"redealing"`
	Dealer       uint32    `json:"dealer"`
	KeyID        string    `json:"key_id,omitempty"`
	Key          string    `json:"key"`
	Why          string    `json:"why"`
	SpentAt      time.Time `json:"spent_at"`
}

// Journal has act run with what is on the machine's audit log and with
// what appends to it (Member.Journal).
type Journal func(act func(events []audit_event.AuditEvent, emit func(audit_event.Kind, []byte) error) error) error

// SpendOffered destroys every key this machine still holds offered to the
// dealers of a re-dealing that is over for it (ADR 0042, decision 8, *Who
// comes in*: a member keeps such a key until the re-dealing is over for
// it), each on the log first, once: WhyJoined for a key whose dealing an
// acceptance of its own there joins — the key of a generation, where the
// acceptance joins that dealer's dealing of the generation; the key of an
// opening, which seals nothing, where the acceptance of the openings joins
// that dealer's opening —, WhyOver for one of which it joined nothing. Each
// key is for one envelope (finding A1-5), and so is its reason. index is
// this machine's place, as its records of the re-dealing name it. With the
// keys go the sub-shares sealed to them in the dealings kept: a share of a
// sharing the re-dealing made is not to be made from those once the
// machine destroyed it, nor one it never made.
func SpendOffered(o *kept.Redealing, journal Journal, index uint32, at time.Time) error {
	return spend(o, journal, index, at, func(kept.LiveOffer) bool { return true })
}

// SpendGeneration destroys the keys this machine still holds offered in a
// re-dealing for the generation of keyID, to every dealer there, once that
// generation can come to it there no more: its share made there is
// destroyed, past the policy's count (failover.Keeper), or the generation
// is in force for it by another re-dealing of the set or a later one
// (Member.Stand). Each goes on the log first, once, for the reason of its
// envelope, as in SpendOffered. A key for an envelope serves nothing once
// what it was offered for is gone, and with it gone the dealings kept make
// that share again nowhere — not on this machine, and not by whoever comes
// to hold what it keeps (ADR 0042, "What it assumes": a re-dealing's oldest
// generations). The keys of the openings, which seal nothing, go with the
// re-dealing (SpendOffered).
func SpendGeneration(o *kept.Redealing, journal Journal, index uint32, keyID string, at time.Time) error {
	if !bundle.IsKeyID(keyID) {
		return fmt.Errorf("replace: the keys of a generation are spent by the ID of its genome key; %q is none", keyID)
	}
	return spend(o, journal, index, at, func(l kept.LiveOffer) bool { return l.KeyID == keyID })
}

// SpendGone destroys the keys this machine still holds offered in a
// re-dealing for each generation whose share it made there is destroyed
// (SpendGeneration): past the policy's count, or its generation in force by
// another re-dealing.
func SpendGone(o *kept.Redealing, journal Journal, index uint32, at time.Time) error {
	held, err := o.Shares()
	if err != nil {
		return err
	}
	gone := map[string]bool{}
	for _, s := range held {
		if !s.DestroyedAt.IsZero() {
			gone[s.KeyID] = true
		}
	}
	return spend(o, journal, index, at, func(l kept.LiveOffer) bool { return l.KeyID != "" && gone[l.KeyID] })
}

// spend destroys the keys this machine still holds offered in a re-dealing
// that which names, each on the log first, once (SpendOffered).
func spend(o *kept.Redealing, journal Journal, index uint32, at time.Time, which func(kept.LiveOffer) bool) error {
	live, err := o.LiveOffers()
	if err != nil {
		return err
	}
	live = slices.DeleteFunc(live, func(l kept.LiveOffer) bool { return !which(l) })
	if len(live) == 0 {
		return nil
	}
	joined, err := joinedBy(o, index)
	if err != nil {
		return err
	}
	r := o.Redealing()
	for _, l := range live {
		why := kept.WhyOver
		if joined[envelope{l.Dealer, l.KeyID}] {
			why = kept.WhyJoined
		}
		p := SpentPayload{PolicySerial: r.PolicySerial, PolicySHA256: r.PolicySHA256, Act: ActSpent, Index: index, Redealing: r.ID(),
			Dealer: l.Dealer, KeyID: l.KeyID, Key: l.Tag, Why: why, SpentAt: at.UTC()}
		payload, err := json.Marshal(p)
		if err != nil {
			return err
		}
		when := p.SpentAt
		err = journal(func(events []audit_event.AuditEvent, emit func(audit_event.Kind, []byte) error) error {
			for _, e := range events {
				var was SpentPayload
				if e.Kind == audit_event.KindKeySharesRedealt && json.Unmarshal(e.Payload, &was) == nil && was.Act == ActSpent && was.Redealing == p.Redealing && was.Key == p.Key {
					// On the log before a restart fell between: destroyed now,
					// as of then.
					when = was.SpentAt
					return nil
				}
			}
			return emit(audit_event.KindKeySharesRedealt, payload)
		})
		if err != nil {
			return err
		}
		if err := o.Spend(l.Dealer, l.Tag, why, when); err != nil {
			return err
		}
	}
	return nil
}

// envelope names what a key offered a dealer is for: the dealer's place,
// and the generation by its genome key ID, or none for its opening.
type envelope struct {
	dealer uint32
	keyID  string
}

// joinedBy are the envelopes whose dealings an acceptance this machine
// keeps as its own in a re-dealing joins: of each dealer the acceptance
// names, its opening, by the acceptance of the openings, and each
// generation an acceptance of generations names. One it keeps as its own
// and that is none is an error: the machine does not go on as if it had
// joined nothing (Member.read).
func joinedBy(o *kept.Redealing, index uint32) (map[envelope]bool, error) {
	said, err := o.Said(kept.Acceptance)
	if err != nil {
		return nil, err
	}
	out := map[envelope]bool{}
	for _, s := range said {
		if s.Place != index {
			continue
		}
		var a statement.Acceptance
		if err := json.Unmarshal(s.Raw, &a); err != nil {
			return nil, fmt.Errorf("replace: an acceptance this machine keeps as its own: %w", err)
		}
		for _, d := range a.Dealings {
			if len(a.Generations) == 0 {
				out[envelope{d.Place, ""}] = true
			}
			for _, g := range a.Generations {
				out[envelope{d.Place, g.KeyID}] = true
			}
		}
	}
	return out, nil
}

// Gone says what this machine keeps of the shares it made in a re-dealing:
// made, whether it made one there; gone, whether none is kept — each it
// made destroyed, or none made. Whether the re-dealing is over for it
// rests on more: that nothing it is to keep can come to it there (settle;
// failover.Keeper).
func Gone(o *kept.Redealing) (made, gone bool, err error) {
	held, err := o.Shares()
	if err != nil {
		return false, false, err
	}
	for _, s := range held {
		if s.DestroyedAt.IsZero() {
			return true, false, nil
		}
	}
	return len(held) > 0, true, nil
}
