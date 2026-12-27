// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/receipt"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// A move of a turn that comes to nothing on the server it went to (ADR
// 0044, decision 5). The turn is still to be moved, and the server is as
// likely to fail it again: its gate cannot run, its disk is full, its
// packets do not arrive. So the record that closes the decision says what
// the move came to there, where that was the server's doing, and the
// custodian leaves that server out for as long as a decision lives. After
// that it may be chosen again: a fleet whose every server failed once is
// not left without a server to try.

// ServerFault is what the move of a turn came to on the server it went to,
// on the record that closes the decision (KindFailoverNotCompleted), where
// it came to nothing by that server's doing. Empty where it did not: the
// operator's stop came in the middle, the shares that came to the server
// were too few, the turn came together on another server or was moved by
// the others.
type ServerFault string

// What the server's TEE signed ends the move there at once.
const (
	// FaultRestoreFailed: its restore failed.
	FaultRestoreFailed ServerFault = "restore_failed"
	// FaultRestoreRefused: what it restored is not what this custodian
	// released its share for.
	FaultRestoreRefused ServerFault = "restore_refused"
	// FaultReleaseRefused: it is a machine the policy releases nothing to;
	// or one the operator's stop list revoked since a share went to it.
	FaultReleaseRefused ServerFault = "release_refused"
)

// errWithdrawn is what a kms.DestinationError rests on where the operator's
// stop list revokes what the fleet server attested (withdrawn).
var errWithdrawn = errors.New("the operator's stop list revokes the server's measurement")

// What a custodian finds by time alone: the server did not do what it was
// to while it was waited for.
const (
	// FaultNotTaken: it took no share. It did not answer, or did not prove
	// itself.
	FaultNotTaken ServerFault = "not_taken"
	// FaultNotRestored: it had the key whole, and no restore was confirmed.
	FaultNotRestored ServerFault = "not_restored"
	// FaultNotGoneOn: its restore was confirmed, and its sentinel did not go
	// on from it.
	FaultNotGoneOn ServerFault = "not_gone_on"
)

// byTime says whether the fault was found by time alone.
func (f ServerFault) byTime() bool {
	return f == FaultNotTaken || f == FaultNotRestored || f == FaultNotGoneOn
}

// says is the fault as a board's line says it.
func (f ServerFault) says() string {
	switch f {
	case FaultRestoreFailed:
		return "its restore failed"
	case FaultRestoreRefused:
		return "what it restored is not what was released to it"
	case FaultReleaseRefused:
		return "it is a machine the policy releases nothing to"
	case FaultNotTaken:
		return "it took no share"
	case FaultNotRestored:
		return "it had the key and no restore was confirmed"
	case FaultNotGoneOn:
		return "it did not go on from its restore"
	}
	return string(f)
}

// atServer is what a custodian found, while it carried a decision out, of
// the fleet server the decision went to: whether the move came to nothing
// there before the decision's life ran out, and what the record that closes
// the decision says of the server.
type atServer struct {
	// within is how long a server that takes no share is waited for: as long
	// as what a server says of itself stands (Rule.Fresh), after which no
	// custodian would choose it by that either. Zero under a policy that
	// names one standby, which is waited for as long as the decision lives.
	within time.Duration
	// signed is the error that ends the move there, as it stands on what the
	// server's TEE signed (kms.DestinationError), and fault which of those it
	// is. Nil while it signed nothing of the kind.
	signed error
	fault  ServerFault
	// hadKey says that by its own word, which nobody signed, the server had
	// the key whole.
	hadKey bool
	// untaken is since when, by this custodian's clock, every try to release
	// its share there came to nothing by the server's doing, and tried the
	// last of them. Zero once the server took a share, or this custodian's
	// refusal of the generation.
	untaken time.Time
	tried   error
}

// released notes how a try to release a share to the server ended, at now:
// what its TEE signed ends the move there, and is final; what it answered
// otherwise, or that it did not, may be another thing at the next try.
func (s *atServer) released(err error, now time.Time) {
	var of *kms.DestinationError
	switch {
	case !errors.As(err, &of):
		s.untaken, s.tried = time.Time{}, nil
	case of.Attested:
		s.signed, s.fault = err, FaultReleaseRefused
	case s.untaken.IsZero():
		s.untaken, s.tried = now, err
	default:
		s.tried = err
	}
}

// answered notes what the server answered for the restore of a key this
// custodian released a share of; or that the operator's stop list revokes it
// since, and none of its answers counts (confirmReleased).
func (s *atServer) answered(of *kms.DestinationError) {
	s.hadKey = s.hadKey || kms.HasKey(of)
	if !of.Attested {
		return
	}
	s.signed, s.fault = of, FaultRestoreRefused
	switch {
	case errors.Is(of, errWithdrawn):
		s.fault = FaultReleaseRefused
	case shared_errors.CodeOf(of) == receipt.CodeRestoreFailed:
		s.fault = FaultRestoreFailed
	}
}

// waited is until when a server that takes no share is waited for (within);
// false while it takes them, or is not to be left for that.
func (s *atServer) waited() (time.Time, bool) {
	return s.untaken.Add(s.within), s.within > 0 && !s.untaken.IsZero()
}

// over is why the move came to nothing on the server before the decision's
// life ran out, and which fault that is: what the server's TEE signed, or
// that it took no share for as long as it was waited for. Nil while neither
// is so.
func (s *atServer) over(now time.Time) (ServerFault, error) {
	if s.signed != nil {
		return s.fault, s.signed
	}
	if until, counting := s.waited(); counting && !now.Before(until) {
		return FaultNotTaken, fmt.Errorf("it took no share since %s, for %s and more: %w", s.untaken.UTC().Format(time.RFC3339), s.within, s.tried)
	}
	return "", nil
}

// atTheEnd is the fault of a decision that ran out its life at the server
// with no restore confirmed, or with the one that is gone and no other;
// released says whether a share was released to it under the decision. None,
// where too few shares came to the server, or the fault was this
// custodian's own.
func (s *atServer) atTheEnd(released, gone bool) ServerFault {
	switch {
	case s.signed != nil:
		return s.fault
	case gone:
		return FaultNotGoneOn
	case s.hadKey:
		return FaultNotRestored
	case !released && !s.untaken.IsZero():
		return FaultNotTaken
	}
	return ""
}

// cameToNothing is the fleet servers on which a move of the ring came to
// nothing less than a decision's life ago, by their own doing, as a
// custodian's own log records it (ServerFault), each with what it came to:
// the last such move to that server. The log is one ReadProgress read:
// every such record on it decodes.
func cameToNothing(p Policy, events []audit_event.AuditEvent, now time.Time) map[uint32]string {
	digest, went, found := p.Digest(), map[ids.DecisionID]uint32{}, map[uint32]string{}
	for _, e := range events {
		switch e.Kind {
		case audit_event.KindFailoverDecided:
			var d decidedPayload
			if json.Unmarshal(e.Payload, &d) == nil && d.Decision == DecisionFailover && d.PolicySerial == p.Serial && bytes.Equal(d.PolicySHA256, digest) {
				went[d.DecisionID] = d.Server
			}
		case audit_event.KindFailoverNotCompleted:
			var c notCompletedPayload
			if json.Unmarshal(e.Payload, &c) != nil || c.ServerFault == "" || c.Turn == nil {
				continue
			}
			if server, ok := went[c.DecisionID]; ok && now.Before(c.ClosedAt.Add(p.Custody.DecisionLife())) {
				found[server] = bounded(fmt.Sprintf("the move of turn %d went to it and came to nothing there at %s: %s",
					*c.Turn, c.ClosedAt.UTC().Format(time.RFC3339), c.ServerFault.says()))
			}
		}
	}
	return found
}
