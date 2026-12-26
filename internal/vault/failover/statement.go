// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
)

// StatementAsker carries a question to a server of a fleet and brings its
// answer back as it came (kms.HTTPTransport.FetchStatement). Neither is
// read on the way.
type StatementAsker interface {
	FetchStatement(ctx context.Context, endpoint string, query []byte, limit int64) ([]byte, error)
}

// StatementAsk is one the operator's policy names — a custodian, or a
// server of the fleet — that asks the servers of the fleet what they say
// of themselves (ADR 0044, decision 3). Each asker asks for itself, with a
// number of its own, and holds the answer to the server as the policy pins
// it: nobody's reading of a server stands in for another's.
type StatementAsk struct {
	Policy Policy
	// Asker is who asks, as the policy names it; Key its public key — a
	// custodian's signing key, a server's sentinel key —, and Sign signs
	// under that key.
	Asker sentinel.Asker
	Key   crypto.SuitePublicKey
	Sign  func(msg []byte) ([]byte, error)
	// Anchors gives, for a TEE kind, what verifies a report of that kind
	// whatever it measures: the asker's own verifier configuration. The
	// server asked is verified by its entry in the policy
	// (Policy.FleetVerifiers).
	Anchors func(kind tee.Provider) *tee.VerifierSpec
	// Via carries the question and the answer.
	Via StatementAsker
	// Nonce gives n bytes nobody could guess: the number of a question.
	// The system's randomness when nil.
	Nonce func(n int) ([]byte, error)
	Clock shared_time.Clock
	// Set reads the set in force the custodians' words in a primary's
	// statement are held to, place by place, with what verifies the
	// machine in each place (Keeper.InForce): under a re-dealing a machine
	// of the reserve gives its word in the place it took. Nil is the
	// policy's own set, verified by its entries (Policy.CustodianVerifiers).
	Set func() ([]Custodian, CustodianVerifiers)
}

// AskedStatement is a fleet server's statement as its asker took it:
// under the asker's policy, of the server it asked, to its own question,
// under that server's sentinel key and its chip.
type AskedStatement struct {
	Statement sentinel.Statement
	// Measurement is what the server's TEE attested the statement at.
	Measurement tee.Measurement
	// AskedAt is when the question was signed, by the asker's clock, and
	// Took how long after that the answer was in hand: what the statement
	// says was true no earlier than AskedAt, whatever time the server put
	// on it.
	AskedAt time.Time
	Took    time.Duration
	// Raw is the statement as it came.
	Raw []byte
}

// Of asks the fleet's server of that index what it says of itself, and
// returns its statement when it holds: of that server, under this policy,
// to this question, signed under the sentinel key the policy names for the
// server and attested by the server's own TEE as the policy pins it.
func (a StatementAsk) Of(ctx context.Context, server uint32) (AskedStatement, error) {
	return a.ask(ctx, server, nil)
}

// GiveUp asks the fleet's server of that index to give up the share this
// custodian released to it in a turn of the ring, under a decision of its
// (ADR 0044, decision 5), and returns the statement that answers. Whether
// the server gave the share up is what that statement says
// (AskedStatement.GaveUp): it gives up only a share it has assembled no key
// with, or whose key it let go of because the restore of it failed. Only a
// custodian asks so, and only of its own share: such a question of a fleet
// server is none, and is not signed (sentinel.SignStatementQuery).
func (a StatementAsk) GiveUp(ctx context.Context, server uint32, turn uint64, decision ids.DecisionID) (AskedStatement, error) {
	return a.ask(ctx, server, &sentinel.GiveUpAsk{Turn: turn, DecisionID: string(decision)})
}

// GaveUp reports whether the statement says that its server gave up the
// share of the custodian in that place, of that turn, released under that
// decision: said to that custodian's own question, under the server's chip
// and its sentinel's key.
func (s AskedStatement) GaveUp(custodian uint32, turn uint64, decision ids.DecisionID) bool {
	return slices.Contains(s.Statement.GaveUp, sentinel.GaveUp{Custodian: custodian, Turn: turn, DecisionID: string(decision)})
}

// ask asks the fleet's server of that index for its statement, and — when
// giveUp is set — to give up the asker's share it names before it answers.
func (a StatementAsk) ask(ctx context.Context, server uint32, giveUp *sentinel.GiveUpAsk) (AskedStatement, error) {
	p := a.Policy
	switch {
	case !p.NamesFleet():
		return AskedStatement{}, fmt.Errorf("failover: policy serial %d names no fleet: there is no server to ask what it says of itself", p.Serial)
	case a.Sign == nil || a.Via == nil || a.Anchors == nil || a.Clock == nil:
		return AskedStatement{}, errors.New("failover: to ask a fleet server what it says of itself: the asker's key to sign under, a way to the server, what verifies its report, and a clock")
	case a.Asker.Server == server:
		return AskedStatement{}, fmt.Errorf("failover: fleet server %d does not ask itself", server)
	}
	// The server as the policy pins it: its own TEE is what answers. A
	// server the fleet has not has no verifier, and is not asked.
	machine, _, err := p.FleetVerifiers(server, a.Anchors)
	if err != nil {
		return AskedStatement{}, err
	}
	// Where it is reached, and the key of its sentinel, as the policy has
	// them.
	to, _ := p.FleetServer(server)
	itsSentinel, _ := to.SentinelKey()
	draw := a.Nonce
	if draw == nil {
		draw = func(n int) ([]byte, error) {
			b := make([]byte, n)
			_, err := rand.Read(b)
			return b, err
		}
	}
	nonce, err := draw(tee.NonceMinBytes)
	if err != nil {
		return AskedStatement{}, fmt.Errorf("failover: the number of a question to fleet server %d: %w", server, err)
	}
	digest := hex.EncodeToString(p.Digest())
	askedAt := a.Clock.Now().UTC()
	q, err := sentinel.SignStatementQuery(sentinel.StatementQuery{
		PolicySerial: p.Serial, PolicySHA256: digest, Server: server,
		Asker: a.Asker, SigningKey: sentinel.SigningKeyDigest(a.Key), Nonce: nonce, At: askedAt, GiveUp: giveUp,
	}, a.Key, a.Sign)
	if err != nil {
		return AskedStatement{}, err
	}
	raw, err := sentinel.EncodeStatementQuery(q)
	if err != nil {
		return AskedStatement{}, err
	}
	// A primary's statement carries custodians' words: each is held to the
	// machine in its place in the set in force (Set) — the policy's own set
	// while no re-dealing changed it —, as the policy pins that machine, and
	// the answer is read within what a statement with as many as give a key
	// back is.
	set := p.Custody.Custodians
	custodians, err := p.CustodianVerifiers(a.Anchors)
	if err != nil {
		return AskedStatement{}, err
	}
	if a.Set != nil {
		set, custodians = a.Set()
	}
	words := func(index uint32) (sentinel.WordCheck, bool) {
		m, ok := memberAt(set, index)
		if !ok {
			return sentinel.WordCheck{}, false
		}
		c, err := p.WordCheck(m, "", custodians)
		return c, err == nil
	}
	answer, err := a.Via.FetchStatement(ctx, to.Endpoint, raw, int64(sentinel.StatementBytesFor(p.Custody.Threshold)))
	if err != nil {
		return AskedStatement{}, fmt.Errorf("failover: fleet server %d gave no statement: %w", server, err)
	}
	took := a.Clock.Now().UTC().Sub(askedAt)
	s, measurement, err := sentinel.ParseStatement(answer, sentinel.StatementCheck{
		PolicySerial: p.Serial, PolicySHA256: digest, Server: server, SentinelKey: itsSentinel,
		Asker: a.Asker, Nonce: nonce, Verifier: machine, Words: words, Threshold: p.Custody.Threshold, From: p.RingFrom(),
	})
	if err != nil {
		return AskedStatement{}, fmt.Errorf("failover: what fleet server %d answered is no statement of its own to this question: %w", server, err)
	}
	return AskedStatement{Statement: s, Measurement: measurement, AskedAt: askedAt, Took: took, Raw: answer}, nil
}
