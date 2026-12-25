// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package crosscloud

import (
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
)

// A server of a fleet gives the files of the copies of outboxes it holds
// to the servers and the custodians of its policy (ADR 0044, decision 7):
// a file at a time, to one the policy names, at its signed question
// (sentinel.CopyQuery). The files authenticate themselves — a record by
// its sentinel's signature and its chip's report, the rest by the digest a
// record names —, and the server holds nothing it gives to anything: who
// takes a file holds it to its record.

// DefaultBundlesAtOnce is how many bundles a server of a fleet gives at
// once when its host says nothing: a bundle is the one large file of an
// outbox.
const DefaultBundlesAtOnce = 2

// CopyQuestionLife is how long after the time it names a question for a
// file is answered, by the server's clock — and how long before it: a
// question signed long ago is no one's asking now.
const CopyQuestionLife = 2 * time.Minute

// ErrNoSuchCopy says that this server holds no such file of that chain.
var ErrNoSuchCopy = errors.New("crosscloud: this server holds no such file of that chain")

// CopiesConfig is what a server of a fleet gives the copies it holds by.
type CopiesConfig struct {
	// Chain gives the directory this server holds a chain in — what the
	// sentinel of that key ID sealed in that turn of the policy's ring: its
	// own sentinel's outbox, for a chain it sealed itself —; false for a
	// chain it holds nothing of.
	Chain func(sentinel string, turn uint64) (dir string, held bool)
	// BundlesAtOnce is how many bundles this server gives at once; zero
	// selects DefaultBundlesAtOnce.
	BundlesAtOnce int
}

// checked returns a copy of c that the Receiver keeps, or why c is not
// what a fleet server gives copies by; nil for nil. A server gives copies
// to those the policy names, as it says of itself to them (Statement):
// who may ask is held alike for both questions.
func (c *CopiesConfig) checked(statement *StatementConfig) (*CopiesConfig, string) {
	switch {
	case c == nil:
		return nil, ""
	case statement == nil:
		return nil, "a server of a fleet gives the copies it holds to those the policy names, as it says of itself to them: Copies needs Statement"
	case c.Chain == nil:
		return nil, "a server that gives copies says which chains it holds, and where: Chain required"
	case c.BundlesAtOnce < 0:
		return nil, "BundlesAtOnce must not be negative"
	}
	out := *c
	if out.BundlesAtOnce == 0 {
		out.BundlesAtOnce = DefaultBundlesAtOnce
	}
	return &out, ""
}

// copyGivingKey is one asker taking files of one chain — the sentinel that
// sealed it, and the turn it sealed it in —, what the sentinel says (beat: its
// heartbeat, and its compromise report, which an asker asks for after it)
// counted apart from the chain's other files: what one file at a time is
// counted by (OpenCopy).
type copyGivingKey struct {
	asker    sentinel.Asker
	sentinel string
	turn     uint64
	beat     bool
}

// askerOf is whose signing key it is of those this server's policy names —
// another fleet server's sentinel's, or a custodian's of the set in force —,
// by the key's digest (sentinel.SigningKeyDigest); false for a key of none of
// them.
func (r *Receiver) askerOf(signingKey string) (crypto.SuitePublicKey, sentinel.Asker, bool) {
	if index, ok := r.servers[signingKey]; ok {
		key, ok := r.custody.Statement.FleetServer(index)
		return key, sentinel.Asker{Server: index}, ok
	}
	r.follow()
	r.mu.Lock()
	inForce := maps.Clone(r.inForce)
	r.mu.Unlock()
	for kid, index := range inForce {
		if key, ok := r.signingKeyOf(kid); ok && sentinel.SigningKeyDigest(key) == signingKey {
			return key, sentinel.Asker{Custodian: string(kid), Index: index}, true
		}
	}
	return crypto.SuitePublicKey{}, sentinel.Asker{}, false
}

// OpenCopy answers one the policy names — a custodian, or another server
// of the fleet — that asks this server for a file of a chain it holds a
// copy of (ADR 0044, decision 7): the file, opened to be given from the
// byte the question names, and what ends the giving. The question is
// taken only under a signing key this server's policy names (askerOf),
// whatever policy the asker is under itself, to this server, and within
// CopyQuestionLife of the time it names. One asker is given, of a chain,
// one file at a time, and beside it the chain's heartbeat or its compromise
// report — it keeps its chains side by side, and asks for what each chain's
// sentinel says on a pace of its own —, and no more than BundlesAtOnce
// bundles are given at once. ErrNoSuchCopy when this server holds no such
// file of that chain.
func (r *Receiver) OpenCopy(raw []byte) (*sentinel.GivenFile, func(), error) {
	c := r.custody
	if c == nil || c.Copies == nil {
		return nil, nil, shared_errors.Structural(shared_errors.CodeFieldValueInvalid,
			"crosscloud.OpenCopy: this destination is no server of a fleet that gives the copies it holds; it answers no such question", nil)
	}
	q, asker, err := sentinel.ParseCopyQuery(raw, sentinel.CopyQueryCheck{Server: sentinel.KeyID(c.Statement.SentinelKey.Public()), Asker: r.askerOf})
	if err != nil {
		return nil, nil, shared_errors.Authority(shared_errors.CodeAttestationDenied,
			"crosscloud.OpenCopy: the question is not of one this server's policy names, to this server", err)
	}
	now := r.clock.Now().UTC()
	if d := now.Sub(q.At); d > CopyQuestionLife || d < -CopyQuestionLife {
		return nil, nil, shared_errors.Authority(shared_errors.CodeAttestationExpired,
			fmt.Sprintf("crosscloud.OpenCopy: %s's question names %s; this server answers one within %s of the time it names, and it is %s by its clock",
				asker, q.At.Format(time.RFC3339), CopyQuestionLife, now.Format(time.RFC3339)), nil)
	}
	bundle := !sentinel.IsPublicFile(q.Name)
	giving := copyGivingKey{asker: asker, sentinel: q.Sentinel, turn: q.Turn, beat: q.Name == sentinel.HeartbeatFile || q.Name == sentinel.CompromiseFile}
	r.mu.Lock()
	switch {
	case r.copyGiving[giving]:
		r.mu.Unlock()
		return nil, nil, shared_errors.Operational(shared_errors.CodeResourceExhausted,
			fmt.Sprintf("crosscloud.OpenCopy: %s is being given a file of the chain %s sealed in turn %d; one asker is given, of a chain, one file at a time, and beside it its heartbeat or its compromise report", asker, q.Sentinel, q.Turn), nil)
	case bundle && r.bundlesGiving >= c.Copies.BundlesAtOnce:
		r.mu.Unlock()
		return nil, nil, shared_errors.Operational(shared_errors.CodeResourceExhausted,
			fmt.Sprintf("crosscloud.OpenCopy: this server gives %d bundles at once, and is giving that many", c.Copies.BundlesAtOnce), nil)
	}
	r.copyGiving[giving] = true
	if bundle {
		r.bundlesGiving++
	}
	r.mu.Unlock()
	var once sync.Once
	release := func() {
		once.Do(func() {
			r.mu.Lock()
			delete(r.copyGiving, giving)
			if bundle {
				r.bundlesGiving--
			}
			r.mu.Unlock()
		})
	}
	refuse := func(err error) (*sentinel.GivenFile, func(), error) {
		release()
		return nil, nil, err
	}
	dir, held := c.Copies.Chain(q.Sentinel, q.Turn)
	if !held {
		return refuse(shared_errors.Operational(shared_errors.CodeResourceExhausted,
			fmt.Sprintf("crosscloud.OpenCopy: this server holds nothing of the chain %s sealed in turn %d", q.Sentinel, q.Turn), ErrNoSuchCopy))
	}
	f, err := sentinel.OpenCopyFile(dir, q.Name)
	switch {
	case errors.Is(err, sentinel.ErrAbsent):
		return refuse(shared_errors.Operational(shared_errors.CodeResourceExhausted,
			fmt.Sprintf("crosscloud.OpenCopy: this server holds no %s of the chain %s sealed in turn %d", q.Name, q.Sentinel, q.Turn), ErrNoSuchCopy))
	case err != nil:
		return refuse(shared_errors.Operational(shared_errors.CodeResourceExhausted,
			fmt.Sprintf("crosscloud.OpenCopy: %s of the chain %s sealed in turn %d could not be opened", q.Name, q.Sentinel, q.Turn), err))
	}
	if err := f.From(q.From); err != nil {
		_ = f.Close()
		return refuse(shared_errors.Structural(shared_errors.CodeFieldValueInvalid, "crosscloud.OpenCopy: "+err.Error(), nil))
	}
	return f, release, nil
}

// HandleCopy services POST /v1/fleet/copy (kms.CopyPath): one file of a
// chain this server holds a copy of, to one its policy names (OpenCopy).
// The answer is the file's bytes, from the byte the question names, with
// their length; a file this server does not hold is answered 404.
func (h *HTTPHandler) HandleCopy(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w, http.MethodPost)
		return
	}
	if !h.checkBearer(r) {
		writeClassifiedError(w, http.StatusUnauthorized, shared_errors.Authority(
			shared_errors.CodeAttestationDenied,
			"crosscloud.HandleCopy: bearer token missing or invalid",
			nil,
		))
		return
	}
	body, err := h.readBody(w, r)
	if err != nil {
		writeClassifiedError(w, http.StatusBadRequest, err)
		return
	}
	f, release, err := h.receiver.OpenCopy(body)
	switch {
	case errors.Is(err, ErrNoSuchCopy):
		writeClassifiedError(w, http.StatusNotFound, err)
		return
	case err != nil:
		h.log.Warn("crosscloud copy question refused", slog.String("err", err.Error()))
		writeClassifiedError(w, classifiedErrorStatus(err), err)
		return
	}
	defer release()
	defer func() { _ = f.Close() }()
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(f.Left(), 10))
	w.WriteHeader(http.StatusOK)
	if n, err := f.WriteTo(w); err != nil {
		h.log.Info("a file of a copy was given in part", slog.Int64("bytes", n), slog.String("err", err.Error()))
	}
}
