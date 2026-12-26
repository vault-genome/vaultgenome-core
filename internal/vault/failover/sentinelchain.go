// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"sync"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/replace"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// chainSource is where a sentinel's chain is read, and what it is held
// to: a copy of the outbox laid out as the outbox is, the sentinel as the
// policy pins it — the primary's, or the standby's own, going on with the
// chain after this policy's failover —, and what verifies the reports of
// its TEE.
type chainSource struct {
	outbox   string
	pin      SentinelPin
	verifier tee.Verifier
	// turn is, under a policy that names a fleet, the turn of the ring the
	// chain is of (ADR 0044, decision 2): the sentinel's heartbeat and its
	// records are this chain's only when they name it. A server may be the
	// primary of more than one turn, under one sentinel key, and what its
	// sentinel said and sealed in another turn is no part of this one. Nil
	// under a policy that names one standby.
	turn *sentinel.RingChain
	// ended is where the chain ends, of a chain this policy's failover
	// closed, as the custodian's own log has it: the generation the standby
	// went on from (Keeper.ended). The copy's records up to it are the
	// sentinel's as its records up to its last heartbeat are, when the last
	// heartbeat the copy holds is an older one: the custodian held that
	// generation to the sentinel's last word when it released its share of
	// it, or follows the custodians that did, and the restore of it is on
	// its log.
	ended *sentinel.Link
}

// heldToAChip says whether a chain read from this source holds each
// record's report to a chip as it is read (sentinelChain.read): the
// standby's own sentinel's always, the primary's where the policy pins its
// chip. What a keeper takes by a record held so it names on its log
// (shareHeldPayload.RecordSHA256), and nothing else.
func (s chainSource) heldToAChip() bool { return s.pin.Pinned }

// attested says whether a record of the source counts by the report of its
// TEE: under the chip the policy pins, or any, where it pins none.
func (s chainSource) attested(rec attestedRecord) bool {
	if !s.heldToAChip() {
		return true
	}
	m, err := rec.Attested(s.verifier)
	return err == nil && s.pin.Allows(m)
}

// ofTurn says whether what names a turn is of the source's chain.
func (s chainSource) ofTurn(named *sentinel.RingTurn) bool {
	return s.turn == nil || s.turn.Has(named)
}

// heartbeat is the sentinel's last heartbeat as the source holds it now,
// raw as it was read, when one counts: it is under the sentinel's key, of
// the source's turn, armed as the policy counts arming — the primary
// sentinel's is what the policy names; the standby's own sentinel, which
// goes on after a failover, is held to none (Policy.standby) —, and
// attested. One that does not verify is no word of the sentinel's.
func (s chainSource) heartbeat() (sentinel.Heartbeat, []byte, bool) {
	h, raw, err := sentinel.ReadHeartbeat(s.outbox, s.pin.Key)
	if err != nil || !s.ofTurn(h.Turn()) || s.pin.CountsArming(h.Arming) != nil || !s.attested(h) {
		return sentinel.Heartbeat{}, nil, false
	}
	return h, raw, true
}

// sentinelChain is what a copy of a sentinel's outbox holds as the
// sentinel's under a policy (ADR 0042), as it was last read: the
// generations under the sentinel's key, held in shares, no newer than its
// last heartbeat — a heartbeat that verifies, armed as the policy counts
// arming and attested under the primary's chip where the policy pins it
// (the standby's own sentinel's under the chip the policy pins for it,
// always) —, each attested so too. A keeper reads its chain so
// (Keeper.trusted), and so does a machine that holds a chain before its
// policy for the records alone (ChainRecords): one rule, in one place.
type sentinelChain struct {
	// trusted is the sentinel's generations as the copy held them when the
	// sentinel's last link was last and sum, and reached that the copy held
	// the chain up to that link. Every record of the copy is read and
	// verified to make it, so it is made again only when the sentinel has
	// sealed another generation, or while the copy was behind. signed is
	// every generation of the copy that is under the sentinel's key and held
	// in shares, trusted or not: it says what a key may open, and brings no
	// destruction about.
	trusted []sentinel.SealRecord
	signed  []sentinel.SealRecord
	last    uint64
	sum     string
	reached bool
}

// sentinelRead is one read of a sentinelChain: the heartbeat that counts,
// raw as it was read; and, when the records were read anew, every record of
// the copy as it was read then.
type sentinelRead struct {
	heartbeat sentinel.Heartbeat
	raw       []byte
	all       []sentinel.SealRecord
	anew      bool
}

// read reads the chain: false when nothing of it is the sentinel's now —
// no heartbeat of its that counts (none, one that does not verify, is not
// armed or not attested as the policy has it), or the copy contradicts the
// sentinel's last link. What was trusted before stays as it was then. A
// heartbeat that counts and names no generation is read, and nothing of
// the outbox is trusted with it: the sentinel has sealed nothing yet.
func (c *sentinelChain) read(src chainSource) (sentinelRead, bool, error) {
	h, raw, ok := src.heartbeat()
	if !ok {
		return sentinelRead{}, false, nil
	}
	if h.Last == nil {
		// The sentinel speaks and has sealed nothing: its heartbeat counts —
		// the keeper of a ring answers it, and the sentinel's first
		// generation waits for that answer (ADR 0045, decision 5) —, and
		// nothing of the outbox is its chain.
		c.trusted, c.signed, c.last, c.sum, c.reached = nil, nil, 0, "", false
		return sentinelRead{heartbeat: h, raw: raw}, true, nil
	}
	// The sentinel's last link: the one its heartbeat names, or the end of
	// a closed chain where that is later (chainSource.ended).
	last := *h.Last
	if e := src.ended; e != nil && e.Generation > last.Generation {
		last = *e
	}
	if c.reached && c.last == last.Generation && c.sum == last.BundleSHA256 {
		return sentinelRead{heartbeat: h, raw: raw}, true, nil
	}
	chain, _, err := sentinel.ReadChain(src.outbox, src.pin.Key)
	if err != nil {
		return sentinelRead{}, false, err
	}
	var trusted, signed, all []sentinel.SealRecord
	reached := false // the copy holds the chain up to the sentinel's last link
	for _, rec := range chain {
		if src.ofTurn(rec.Turn()) {
			// Every record of this chain, for the custodian's own copy of
			// it: under a fleet, those the sentinel sealed in this turn.
			all = append(all, rec)
		}
		if rec.Custody != nil {
			signed = append(signed, rec)
		}
		switch {
		case rec.Generation > last.Generation:
			continue
		case rec.Generation == last.Generation && rec.BundleSHA256 != last.BundleSHA256:
			// The outbox contradicts the sentinel: nothing in it is trusted.
			return sentinelRead{}, false, nil
		}
		reached = reached || rec.Generation == last.Generation
		if rec.Custody == nil || !src.ofTurn(rec.Turn()) || !src.attested(rec) {
			continue
		}
		trusted = append(trusted, rec)
	}
	// A copy that is still behind the sentinel's last word is read again at
	// the next read: its records are on their way.
	c.trusted, c.signed, c.last, c.sum, c.reached = trusted, signed, last.Generation, last.BundleSHA256, reached
	return sentinelRead{heartbeat: h, raw: raw, all: all, anew: true}, true, nil
}

// sealed is what the sentinel's record of a generation says of its sharing,
// as the last read trusted it: its commitments; the set it dealt it to, the
// machine in each place; the re-dealing that set came by; and the policy
// it dealt under.
func (c *sentinelChain) sealed(keyID string) (replace.Sealed, bool) {
	for _, rec := range c.trusted {
		if rec.KeyID == keyID {
			to := make([]statement.Seat, len(rec.Custody.Custodians))
			for i, m := range rec.Custody.Custodians {
				to[i] = statement.Seat{Place: m.Index, ID: m.Custodian}
			}
			return replace.Sealed{Commitments: rec.Custody.Commitments, To: to, InForce: rec.Custody.InForce, PolicySerial: rec.Custody.PolicySerial}, true
		}
	}
	return replace.Sealed{}, false
}

// ChainRecords are the sentinel's records of a chain before the policy in
// force, as the custodian's own copy of that chain holds them (ChainCopy),
// held to the policy the chain was dealt under as a keeper of it holds
// them (sentinelChain). They are what a machine holds of a chain it holds
// nothing of by its sentinel's sharing — it came into its place under a
// later policy —, and whose generations a re-dealing deals it anew: what it
// is dealt of a generation is held to the sentinel's record of it (Sealed;
// replace.Member, ADR 0042, decision 8). Safe for use by several
// goroutines.
type ChainRecords struct {
	src chainSource
	mu  sync.Mutex
	sc  sentinelChain
}

// NewChainRecords reads the records of a sentinel's chain from dir, a copy
// of its outbox laid out as the outbox is (ChainCopy.Outbox), under the
// policy p the chain was dealt under, the reports of the primary's TEE
// verified by primary.
func NewChainRecords(dir string, p Policy, primary tee.Verifier) *ChainRecords {
	return &ChainRecords{src: chainSource{outbox: dir, pin: p.primarySentinel(), verifier: primary}}
}

// NewTurnRecords is NewChainRecords for the chain a fleet server's sentinel
// sealed in one turn of the ring, under a policy p the turn stood under: the
// sentinel's reports are held to the server as p pins it, with anchors, the
// machine's own verifier configuration (Policy.FleetVerifiers).
func NewTurnRecords(dir string, p Policy, turn uint64, server uint32, anchors func(kind tee.Provider) *tee.VerifierSpec) (*ChainRecords, error) {
	pin, err := p.sentinelOf(server)
	if err != nil {
		return nil, err
	}
	_, verifier, err := p.FleetVerifiers(server, anchors)
	if err != nil {
		return nil, err
	}
	of := p.RingChain(turn)
	return &ChainRecords{src: chainSource{outbox: dir, pin: pin, verifier: verifier, turn: &of}}, nil
}

// Sealed gives what the sentinel's record of a generation says of its
// sharing — the commitments; the set the sentinel dealt it to, the
// re-dealing that set came by, and the policy it dealt under —, as the copy
// holds it now: none when the copy holds no record of it that is the
// sentinel's under the policy.
func (c *ChainRecords) Sealed(keyID string) (replace.Sealed, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok, err := c.sc.read(c.src); err != nil || !ok {
		return replace.Sealed{}, false
	}
	return c.sc.sealed(keyID)
}
