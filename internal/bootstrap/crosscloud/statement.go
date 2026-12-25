// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package crosscloud

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/machine"
)

// DefaultStatementEvery is the least time between two statements to one
// asker when a fleet server is not told: every statement is a report of
// the TEE and a signature, and one that asks without pause is answered at
// this pace, and the others at theirs.
const DefaultStatementEvery = sentinel.StatementEvery

// StatementConfig is what a server of a fleet says of itself with, to one
// the operator's policy names (ADR 0044, decision 3): which server of the
// fleet it is, the key of its sentinel, the servers of the fleet that may
// ask beside the custodians, and what it knows. What it is not given it
// does not say: the statement leaves it out.
type StatementConfig struct {
	// Server is this server's index in the policy's fleet.
	Server uint32
	// SentinelKey is the key of this server's sentinel: its statements are
	// signed under it, over the report of its TEE.
	SentinelKey *crypto.SigningKey
	// FleetServer gives, for the index of a server of the fleet, the key
	// of its sentinel as the policy names it; false for an index the
	// fleet has not. Nil: the custodians are answered, and no server.
	FleetServer func(index uint32) (crypto.SuitePublicKey, bool)
	// Whole says the newest generation this server holds whole, and when
	// its record says it was sealed; false when it holds none.
	Whole func() (sentinel.HeldWhole, bool, error)
	// Machine reads what this server's machine has (machine.Read). Where
	// the system does not say (machine.ErrNotRead) the statement says
	// nothing of the machine.
	Machine func() (machine.Resources, error)
	// StopSerial is the serial of the operator's stop list this server's
	// sentinel holds; false while it holds none.
	StopSerial func() (uint64, bool)
	// Role says what this server is (ADR 0044, decision 3): the primary of
	// the turn its sentinel went on in — with that turn, and custodians'
	// words its sentinel holds there, in the order of their places —;
	// standing by; or halted. A primary that holds the words of fewer
	// custodians than give a key back is answered with no statement: what
	// it would say could not be taken. Nil: standing by — a server that
	// runs no sentinel is no primary.
	Role func() (role sentinel.ServerRole, turn uint64, words [][]byte)
	// Every is the least time between two statements to one asker; zero
	// selects DefaultStatementEvery.
	Every time.Duration
}

// checked returns a copy of s that the Receiver keeps, or why s is not
// what a fleet server says of itself with; nil for nil.
func (s *StatementConfig) checked(ring bool) (*StatementConfig, string) {
	switch {
	case s == nil:
		return nil, ""
	case !ring:
		return nil, "a statement is a fleet server's: a destination of a policy that names no fleet says none of itself"
	case s.Server < 1 || s.Server > sentinel.MaxFleetIndex:
		return nil, fmt.Sprintf("a fleet server says of itself under its index in the fleet, 1 to %d, not %d", sentinel.MaxFleetIndex, s.Server)
	case s.SentinelKey == nil:
		return nil, "a fleet server's statement is signed under its sentinel's key: none was given"
	case s.Every < 0:
		return nil, "the time between two statements to one asker must not be negative"
	}
	out := *s
	if out.Every == 0 {
		out.Every = DefaultStatementEvery
	}
	return &out, ""
}

// others are the other servers of the fleet, each index by the digest of the
// key the policy names for that server's sentinel; none for nil.
func (s *StatementConfig) others() map[string]uint32 {
	if s == nil || s.FleetServer == nil {
		return nil
	}
	out := map[string]uint32{}
	for i := uint32(1); i <= sentinel.MaxFleetIndex; i++ {
		if key, ok := s.FleetServer(i); ok && i != s.Server {
			out[sentinel.SigningKeyDigest(key)] = i
		}
	}
	return out
}

// HandleStatementQuery answers one the policy names — a custodian, or
// another server of the fleet — that asks this server what it says of
// itself (ADR 0044, decision 3). The question is taken only under the
// signature of one the policy names, under that policy and to this
// server; each asker is answered no more often than Every; and the
// statement — the policy, who asked, the question's number, the turn, the
// stop list, the generation held whole, the machine — goes out under the
// TEE's report and the sentinel key's signature. Nothing is changed here
// by a question — but by a custodian's question that asks its own share to
// be given up (ADR 0044, decision 5; giveUpLocked): what was given up, and
// what is held still, the statement that answers it says. Such a question
// has a pace of its own, so that the questions a custodian asks for its
// board do not hold it back.
func (r *Receiver) HandleStatementQuery(raw []byte) ([]byte, error) {
	c := r.custody
	if c == nil || c.Statement == nil {
		return nil, shared_errors.Structural(shared_errors.CodeFieldValueInvalid,
			"crosscloud.HandleStatementQuery: this destination is no server of a fleet, or was not given what it says of itself; it answers no such question", nil)
	}
	st := c.Statement
	q, err := sentinel.ParseStatementQuery(raw, sentinel.StatementQueryCheck{
		PolicySerial: c.PolicySerial, PolicySHA256: c.PolicySHA256, Server: st.Server,
		Custodian: r.custodianKey, FleetServer: st.FleetServer,
	})
	if err != nil {
		return nil, shared_errors.Authority(shared_errors.CodeAttestationDenied,
			"crosscloud.HandleStatementQuery: the question is not of one this server's policy names, to this server, under that policy", err)
	}
	now := r.clock.Now().UTC()
	r.mu.Lock()
	answered := r.statementAsked
	if q.GiveUp != nil {
		answered = r.giveUpAsked
	}
	last, asked := answered[q.Asker]
	if asked && now.Sub(last) < st.Every {
		r.mu.Unlock()
		return nil, shared_errors.Operational(shared_errors.CodeResourceExhausted,
			fmt.Sprintf("crosscloud.HandleStatementQuery: %s was answered %s ago; one asker is answered once in %s", q.Asker, now.Sub(last).Round(time.Millisecond), st.Every), nil)
	}
	answered[q.Asker] = now
	var turn *uint64
	if r.lastTurn != nil {
		in := *r.lastTurn
		turn = &in
	}
	// What is held of shares, as it stands now: without what is done with,
	// and after what this question asks to be given up.
	r.expireLocked(now)
	if q.GiveUp != nil {
		r.giveUpLocked(q.Asker.Index, *q.GiveUp, now)
	}
	assembling, gaveUp := r.sharesSaidLocked(q.Asker)
	r.mu.Unlock()
	// The turn a key was last assembled here in: in this run, or before it,
	// as this server's records keep it. The records have a lock of their
	// own, and are read outside this one.
	if c.LastTurn != nil {
		if kept, known := c.LastTurn(); known && (turn == nil || kept > *turn) {
			turn = &kept
		}
	}
	s := sentinel.Statement{
		PolicySerial: c.PolicySerial, PolicySHA256: c.PolicySHA256, Server: st.Server, Sentinel: sentinel.KeyID(st.SentinelKey.Public()),
		Asker: q.Asker, Nonce: q.Nonce, Turn: turn, Assembling: assembling, GaveUp: gaveUp, Role: sentinel.RoleStandingBy,
	}
	if st.Role != nil {
		role, in, words := st.Role()
		s.Role = role
		if role == sentinel.RolePrimary {
			// What shows it the primary: as many words as give a key back,
			// in the turn its sentinel went on in.
			if len(words) < c.Threshold {
				return nil, shared_errors.Operational(shared_errors.CodeResourceExhausted,
					fmt.Sprintf("crosscloud.HandleStatementQuery: this server says it is the primary of turn %d, with the words of %d custodians; it takes %d", in, len(words), c.Threshold), nil)
			}
			s.Turn, s.Words = &in, words[:c.Threshold]
		}
	}
	if st.StopSerial != nil {
		if serial, held := st.StopSerial(); held {
			s.StopSerial = &serial
		}
	}
	if st.Whole != nil {
		whole, ok, err := st.Whole()
		if err != nil {
			return nil, shared_errors.Operational(shared_errors.CodeResourceExhausted,
				"crosscloud.HandleStatementQuery: what this server holds could not be read", err)
		}
		if ok {
			s.Whole = &whole
		}
	}
	if st.Machine != nil {
		has, err := st.Machine()
		switch {
		case errors.Is(err, machine.ErrNotRead):
			// This system does not say: the statement says nothing of it.
		case err != nil:
			return nil, shared_errors.Operational(shared_errors.CodeResourceExhausted,
				"crosscloud.HandleStatementQuery: what this server's machine has could not be read", err)
		default:
			s.Machine = &has
		}
	}
	// Dated when it is made: what it says was read just now. The pace
	// above is counted from the question.
	s.At = r.clock.Now().UTC()
	if s, err = sentinel.AttestStatement(s, r.localTEE, r.kind); err != nil {
		return nil, shared_errors.Operational(shared_errors.CodeResourceExhausted,
			"crosscloud.HandleStatementQuery: the statement could not be put under the TEE's report", err)
	}
	if s, err = sentinel.SignStatement(s, st.SentinelKey); err != nil {
		return nil, shared_errors.Operational(shared_errors.CodeResourceExhausted,
			"crosscloud.HandleStatementQuery: the statement could not be signed under the sentinel's key", err)
	}
	return sentinel.EncodeStatement(s)
}

// HandleStatement services POST /v1/crosscloud/statement.
func (h *HTTPHandler) HandleStatement(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w, http.MethodPost)
		return
	}
	if !h.checkBearer(r) {
		writeClassifiedError(w, http.StatusUnauthorized, shared_errors.Authority(
			shared_errors.CodeAttestationDenied,
			"crosscloud.HandleStatement: bearer token missing or invalid",
			nil,
		))
		return
	}
	body, err := h.readBody(w, r)
	if err != nil {
		writeClassifiedError(w, http.StatusBadRequest, err)
		return
	}
	answer, err := h.receiver.HandleStatementQuery(body)
	if err != nil {
		h.log.Warn("crosscloud statement question refused", slog.String("err", err.Error()))
		writeClassifiedError(w, classifiedErrorStatus(err), err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(answer)
}
