// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"encoding/hex"
	"fmt"
	"slices"

	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// A move takes a genome from the server whose sentinel is in force to
// another (ADR 0012). A policy that names one standby names both ends of
// its one move: the primary's sentinel, and the standby. A policy that
// names a fleet names the servers, and the ends of a move are two of them
// — the primary of the turn, and the server the move goes to (ADR 0044,
// decision 2). What carries a move out reads its two ends here, and no
// field of the policy for them.

// SentinelPin is a sentinel as the operator's policy pins it: the key its
// records are signed under, the TEE whose report they carry when the
// policy pins one, and the arming they stand on when it names one.
type SentinelPin struct {
	// Key is the sentinel's signing key, and ID that key's ID
	// (sentinel.KeyID).
	Key crypto.SuitePublicKey
	ID  string
	// Pinned says that the policy pins the TEE the sentinel's records are
	// attested by — always for the sentinel a standby goes on with, and for
	// a primary's when the policy names its TEE —: its Kind, the
	// Measurements (hex) a report must attest one of, and, for a simulated
	// TEE, its attestation key.
	Pinned            bool
	Kind              string
	Measurements      []string
	AttestorPublicKey []byte
	// Arming is the digest of the arming record the policy names for the
	// sentinel (ADR 0043); empty when it names none.
	Arming string
}

// Allows reports whether measurement is one the policy pins the sentinel's
// records at.
func (s SentinelPin) Allows(measurement tee.Measurement) bool {
	return s.Pinned && slices.Contains(s.Measurements, hex.EncodeToString(measurement))
}

// CountsArming says whether what the sentinel said on the arming of that
// digest counts: nil when the policy names no arming for it, or names this
// one. A heartbeat or a compromise report that names another, or none, is
// no word of the sentinel the operator armed: whoever reads it reads
// silence.
func (s SentinelPin) CountsArming(arming string) error {
	switch {
	case s.Arming == "" || arming == s.Arming:
		return nil
	case arming == "":
		return fmt.Errorf("it names no arming of the sentinel; the policy counts only what is said on the arming %s", s.Arming)
	}
	return fmt.Errorf("it stands on the arming %s; the policy names %s", arming, s.Arming)
}

// Destination is where a move takes the genome, as the policy pins it: its
// TEE and the measurements a release goes to, where it is reached, and the
// sentinel that goes on with the chain there.
type Destination struct {
	// Server is the index of the fleet's server the move goes to; 0 for the
	// one standby of a policy that names no fleet.
	Server   uint32
	Kind     string
	Endpoint string
	// Measurements (hex) the destination's TEE must attest one of.
	Measurements []string
	// Sentinel is the destination's own sentinel (ADR 0041); nil when the
	// policy names none, and the chain is not gone on with there.
	Sentinel *SentinelPin
}

// Allows reports whether a genome may go to measurement on kind there.
func (d Destination) Allows(kind tee.Provider, measurement []byte) bool {
	return string(kind) == d.Kind && slices.Contains(d.Measurements, hex.EncodeToString(measurement))
}

// primarySentinel is the sentinel a policy that names one standby pins as
// the primary's.
func (p Policy) primarySentinel() SentinelPin {
	key, id := p.Sentinel()
	pin := SentinelPin{Key: key, ID: id, Arming: p.SentinelArming}
	if pr := p.Primary; pr != nil {
		pin.Pinned, pin.Kind, pin.Measurements, pin.AttestorPublicKey = true, pr.Kind, pr.Measurements, pr.AttestorPublicKey
	}
	return pin
}

// standby is the destination a policy that names one standby names: the
// standby, with its own sentinel when the policy names it. The arming the
// policy names is the primary sentinel's; the standby's sentinel is armed
// on the standby after the restore, and the policy names none for it.
func (p Policy) standby() Destination {
	d := Destination{Kind: p.Standby.Kind, Endpoint: p.Standby.Endpoint, Measurements: p.Standby.Measurements}
	if key, id, ok := p.StandbySentinel(); ok {
		s := p.Standby.Sentinel
		d.Sentinel = &SentinelPin{Key: key, ID: id, Pinned: true, Kind: p.Standby.Kind, Measurements: s.Measurements, AttestorPublicKey: s.AttestorPublicKey}
	}
	return d
}
