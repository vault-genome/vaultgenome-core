// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"encoding/hex"
	"fmt"
	"slices"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
)

// A share released twice (ADR 0044, decision 5). A custodian that released
// its share to one server of the fleet and finds the turn coming together
// on another moves only on the first server's statement that it gave the
// share up; without that statement it releases nothing more for the turn
// until its decision's life has run out, by which time the server has
// destroyed what it held. The rule is held where the ring is read from the
// custodian's own log (readRingProgress), so that whatever decides and
// whatever releases by that log is held to it: a log on which a decision
// of a turn was taken while another of that turn still bound the
// custodian (boundUntil) is no log to decide or to release by; and what
// still binds is read from the log with the rest (Progress.Bound), so
// that the custodian decides nothing in the turn before it may.

// GaveUpStatement is, on the record that closes a decision whose share its
// server gave up, that server's statement as it came: whoever reads the
// record holds the statement to the server's sentinel key itself.
type GaveUpStatement struct {
	Server    uint32 `json:"server"`
	Statement []byte `json:"statement"`
}

// boundUntil is until when a closed decision of a turn binds its
// custodian — the custodian decides nothing more in the turn before it —:
// until the decision's life has run out, where a share was released under
// it, it was closed before that, and its closing carries no statement of
// the server it went to that the server gave the share up (gaveUp); why
// the closing carries none is then the error. The zero time, and no
// error, for a decision that does not bind.
func (p Policy) boundUntil(first decidedPayload, closing notCompletedPayload, released bool, in []Custodian) (time.Time, error) {
	end := first.DecidedAt.Add(p.Custody.DecisionLife())
	if !released || !closing.ClosedAt.Before(end) {
		return time.Time{}, nil
	}
	if err := p.gaveUp(first, closing, in); err != nil {
		return end, err
	}
	return time.Time{}, nil
}

// gaveUp holds the closing of a decision to the statement of the server
// the decision went to — under that server's sentinel key as the policy
// names it, under this policy, said to the custodian whose log this is:
// the machine in the closing's place in the set in force then (in) — that
// it gave up that custodian's share of the turn under that decision.
func (p Policy) gaveUp(first decidedPayload, closing notCompletedPayload, in []Custodian) error {
	said := closing.GaveUp
	if said == nil {
		return fmt.Errorf("decision %s was closed before its life of %s ran out, with a share released under it to fleet server %d, and its closing carries no statement of that server that it gave the share up",
			first.DecisionID, p.Custody.DecisionLife(), first.Server)
	}
	server, _ := p.FleetServer(first.Server)
	key, _ := server.SentinelKey()
	s, err := sentinel.ReadStatement(said.Statement, key, p.Custody.Threshold)
	if err != nil {
		return fmt.Errorf("the statement on the closing of decision %s is not one of fleet server %d: %w", first.DecisionID, first.Server, err)
	}
	whose, _ := memberAt(in, closing.Index)
	switch {
	case said.Server != first.Server || s.Server != first.Server:
		return fmt.Errorf("the statement on the closing of decision %s is of fleet server %d; the share was released to fleet server %d", first.DecisionID, s.Server, first.Server)
	case s.PolicySerial != p.Serial || s.PolicySHA256 != hex.EncodeToString(p.Digest()):
		return fmt.Errorf("the statement on the closing of decision %s is under policy serial %d, and not under this policy", first.DecisionID, s.PolicySerial)
	case s.Asker != (sentinel.Asker{Custodian: whose.SigningKeyID, Index: whose.Index}):
		return fmt.Errorf("the statement on the closing of decision %s was said to %s, and not to the custodian in place %d of the set in force", first.DecisionID, s.Asker, closing.Index)
	case !slices.Contains(s.GaveUp, sentinel.GaveUp{Custodian: closing.Index, Turn: *first.Turn, DecisionID: string(first.DecisionID)}):
		return fmt.Errorf("the statement on the closing of decision %s does not say that fleet server %d gave up custodian %d's share of turn %d released under it", first.DecisionID, first.Server, closing.Index, *first.Turn)
	}
	return nil
}
