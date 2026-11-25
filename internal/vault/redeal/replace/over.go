// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package replace

import (
	"encoding/json"
	"fmt"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/kept"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// ActSpent is the act a KindKeySharesRedealt audit event of a member
// records when it destroys a key it offered a dealer: the re-dealing is
// over for it (SpendOffered).
const ActSpent = "spent"

// SpentPayload is the JSON payload of a KindKeySharesRedealt audit event of
// a key this machine offered a dealer, destroyed: which re-dealing, which
// dealer, the key by its tag, and why — what was dealt to it is joined
// into a share of the machine's (kept.WhyJoined), or nothing is
// (kept.WhyOver).
type SpentPayload struct {
	PolicySerial uint64    `json:"policy_serial"`
	PolicySHA256 string    `json:"policy_sha256"`
	Act          string    `json:"act"`
	Index        uint32    `json:"index"`
	Redealing    string    `json:"redealing"`
	Dealer       uint32    `json:"dealer"`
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
// it), each on the log first, once: WhyJoined for a dealer whose dealing an
// acceptance of its own there joins, WhyOver for one of which it joined
// nothing. index is this machine's place, as its records of the re-dealing
// name it. With the keys go the sub-shares sealed to them in the dealings
// kept: a share of a sharing the re-dealing made is not to be made from
// those once the machine destroyed it, nor one it never made.
func SpendOffered(o *kept.Redealing, journal Journal, index uint32, at time.Time) error {
	live, err := o.LiveOffers()
	if err != nil {
		return err
	}
	joined, err := joinedBy(o, index)
	if err != nil {
		return err
	}
	r := o.Redealing()
	for _, l := range live {
		why := kept.WhyOver
		if joined[l.Dealer] {
			why = kept.WhyJoined
		}
		p := SpentPayload{PolicySerial: r.PolicySerial, PolicySHA256: r.PolicySHA256, Act: ActSpent, Index: index, Redealing: r.ID(),
			Dealer: l.Dealer, Key: l.Tag, Why: why, SpentAt: at.UTC()}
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

// joinedBy are the places of the dealers whose dealings an acceptance this
// machine keeps as its own in a re-dealing joins. One it keeps as its own
// and that is none is an error: the machine does not go on as if it had
// joined nothing (Member.read).
func joinedBy(o *kept.Redealing, index uint32) (map[uint32]bool, error) {
	said, err := o.Said(kept.Acceptance)
	if err != nil {
		return nil, err
	}
	out := map[uint32]bool{}
	for _, s := range said {
		if s.Place != index {
			continue
		}
		var a statement.Acceptance
		if err := json.Unmarshal(s.Raw, &a); err != nil {
			return nil, fmt.Errorf("replace: an acceptance this machine keeps as its own: %w", err)
		}
		for _, d := range a.Dealings {
			out[d.Place] = true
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
