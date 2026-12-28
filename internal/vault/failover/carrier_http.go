// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// OfferPath, ContentsPath and StatementPath are where a machine of a
// re-dealing is asked, under the endpoint the operator's policy gives for
// it: for a key, by a custodian that deals (POST, the question); for what
// its parcel of a re-dealing holds (GET, ?redealing=); and for one
// statement of that parcel (GET, ?redealing=&digest=). How its set came to
// be it gives where the sentinel asks a custodian for it
// (sentinel.LineagePath).
const (
	OfferPath     = "/v1/custody/offer"
	ContentsPath  = "/v1/custody/parcel"
	StatementPath = "/v1/custody/parcel/statement"
)

// maxRefusal bounds what is read, and what is written, of why something
// was refused.
const maxRefusal = 512

// HTTPCarrier carries what the machines of a re-dealing give each other over
// HTTP, to the endpoint the operator's policy gives for each. Every
// statement carried is under its maker's signature and its TEE's report and
// is taken as its maker's or not at all, so the transport is believed for
// nothing; what it holds to is the length: nothing is read of an answer past
// the most the protocol lets that thing take — an offer, a statement; the
// contents of a parcel and a statement of it as long as the round says; a
// lineage.
type HTTPCarrier struct {
	// Client makes the requests; http.DefaultClient when nil.
	Client *http.Client
}

// Ask posts a question for a key to the member and returns its offer.
func (c HTTPCarrier) Ask(ctx context.Context, to Custodian, question []byte) ([]byte, error) {
	return c.do(ctx, http.MethodPost, to.Endpoint, OfferPath, nil, question, statement.MaxBytes)
}

// Contents asks the member for what its parcel of the re-dealing holds.
func (c HTTPCarrier) Contents(ctx context.Context, to Custodian, redealing string, n int) ([]byte, error) {
	return c.do(ctx, http.MethodGet, to.Endpoint, ContentsPath, url.Values{"redealing": {redealing}}, nil, n)
}

// Statement asks the member for one statement of its parcel of the
// re-dealing, by its digest.
func (c HTTPCarrier) Statement(ctx context.Context, to Custodian, redealing, digest string, n int) ([]byte, error) {
	return c.do(ctx, http.MethodGet, to.Endpoint, StatementPath, url.Values{"redealing": {redealing}, "digest": {digest}}, nil, n)
}

// Lineage asks the machine how the set in force for it came to be.
func (c HTTPCarrier) Lineage(ctx context.Context, to Custodian) ([]byte, error) {
	return c.do(ctx, http.MethodGet, to.Endpoint, sentinel.LineagePath, nil, nil, sentinel.MaxLineageBytes)
}

// refused is what another machine said when it did not give what it was
// asked for. Under the operator's stop (http.StatusLocked) it is
// ErrStopStands, as the machine has it itself.
type refused struct {
	where  string
	status int
	said   string
}

func (r *refused) Error() string {
	return fmt.Sprintf("failover: %s answered HTTP %d: %s", r.where, r.status, r.said)
}

func (r *refused) Is(target error) bool {
	return target == ErrStopStands && r.status == http.StatusLocked
}

// do makes one request and reads its answer, no more than n bytes. A
// refusal is an error that says the status and what the machine said.
func (c HTTPCarrier) do(ctx context.Context, method, endpoint, path string, query url.Values, body []byte, n int) ([]byte, error) {
	client := c.Client
	if client == nil {
		client = http.DefaultClient
	}
	where := strings.TrimRight(endpoint, "/") + path
	if query != nil {
		where += "?" + query.Encode()
	}
	var in io.Reader
	if body != nil {
		in = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, where, in)
	if err != nil {
		return nil, fmt.Errorf("failover: ask %s: %w", where, err)
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("failover: ask %s: %w", where, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		said, _ := io.ReadAll(io.LimitReader(resp.Body, maxRefusal))
		return nil, &refused{where: where, status: resp.StatusCode, said: strings.TrimSpace(string(said))}
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, int64(n)+1))
	switch {
	case err != nil:
		return nil, fmt.Errorf("failover: read the answer of %s: %w", where, err)
	case len(raw) > n:
		return nil, fmt.Errorf("failover: the answer of %s is longer than %d bytes, the most it may take", where, n)
	}
	return raw, nil
}

// refuse writes the status of a refusal and why, no longer than a refusal
// is read, and without what is for this machine alone.
func refuse(w http.ResponseWriter, status int, err error) {
	http.Error(w, shared_errors.Brief(shared_errors.ForPeer(err), maxRefusal), status)
}

// errUnserved is all that whoever asks is told of a reason of this machine's own:
// anybody may ask, and what is wrong on this machine is for those who mend it.
var errUnserved = errors.New("failover: this machine could not give what it was asked for, for a reason of its own: its log has it")

// unserved refuses what this machine could not give for a reason of its own,
// and tells whoever keeps its log (ChainCopy.Unserved) first.
func unserved(w http.ResponseWriter, what string, err error, tell func(what string, err error)) {
	if tell != nil {
		tell(what, err)
	}
	refuse(w, http.StatusInternalServerError, errUnserved)
}

// answer writes what is asked for.
func answer(w http.ResponseWriter, raw []byte) {
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(raw)
}

// ServeOffer answers a question for a key posted to this machine (Asked):
// its offer, or the status of the refusal and why. A question longer than a
// statement is not read.
//
//	403  the question is not taken
//	404  the re-dealing it names is none this machine takes part in
//	409  this machine does not know yet the set the re-dealing deals anew:
//	     it asks the custodian that asked how that set came to be, and
//	     answers once it has been shown
//	423  the operator's stop stands
//	500  this machine could not make its offer, for a reason of its own,
//	     which its log has (Replacing.Unserved)
//	503  the operator's stop list cannot be read
func (rs *Replacements) ServeOffer(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		http.Error(w, "a question is posted", http.StatusMethodNotAllowed)
		return
	}
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, statement.MaxBytes))
	if err != nil {
		http.Error(w, fmt.Sprintf("a question is at most %d bytes", statement.MaxBytes), http.StatusRequestEntityTooLarge)
		return
	}
	offer, fault, err := rs.asked(raw)
	switch {
	case stopped(w, err):
	case fault:
		unserved(w, "its offer in a re-dealing", err, rs.c.Unserved)
	case errors.Is(err, ErrNotShown):
		refuse(w, http.StatusConflict, err)
	case errors.Is(err, ErrNoMember):
		refuse(w, http.StatusNotFound, err)
	case err != nil:
		refuse(w, http.StatusForbidden, err)
	default:
		answer(w, offer)
	}
}

// ServeContents gives what this machine's parcel of the re-dealing named
// holds (Contents).
//
//	400  the re-dealing is named by no digest
//	404  this machine has no parcel of it
//	423  the operator's stop stands
//	503  the operator's stop list cannot be read
func (rs *Replacements) ServeContents(w http.ResponseWriter, r *http.Request) {
	id, ok := digestParam(w, r, "redealing")
	if !ok {
		return
	}
	raw, err := rs.Contents(id)
	switch {
	case stopped(w, err):
	case err != nil:
		refuse(w, http.StatusNotFound, err)
	default:
		answer(w, raw)
	}
}

// ServeStatement gives one statement of this machine's parcel of the
// re-dealing named, by its digest (Statement).
//
//	400  the re-dealing or the statement is named by no digest
//	404  this machine has no parcel of it, or its parcel no such statement
//	423  the operator's stop stands
//	503  the operator's stop list cannot be read
func (rs *Replacements) ServeStatement(w http.ResponseWriter, r *http.Request) {
	id, ok := digestParam(w, r, "redealing")
	if !ok {
		return
	}
	digest, ok := digestParam(w, r, "digest")
	if !ok {
		return
	}
	raw, err := rs.Statement(id, digest)
	switch {
	case stopped(w, err):
	case err != nil:
		refuse(w, http.StatusNotFound, err)
	default:
		answer(w, raw)
	}
}

// stopped answers whoever asks a machine that the operator's stop keeps
// from giving anything (Replacements.Stopped), and says whether it is one.
// The operator's reason, and what is wrong with a list that cannot be read,
// stay with the machine: its own log says them.
func stopped(w http.ResponseWriter, err error) bool {
	switch {
	case errors.Is(err, ErrStopStands):
		refuse(w, http.StatusLocked, ErrStopStands)
	case errors.Is(err, ErrStopUnread):
		refuse(w, http.StatusServiceUnavailable, ErrStopUnread)
	default:
		return false
	}
	return true
}

// ServeLineage gives how the set in force for this machine came to be
// (Lineage), to whoever asks.
func (rs *Replacements) ServeLineage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "the lineage is got", http.StatusMethodNotAllowed)
		return
	}
	raw, err := rs.Lineage()
	if err != nil {
		unserved(w, ofItsSet, err, rs.c.Unserved)
		return
	}
	answer(w, raw)
}

// digestParam is the digest a GET request names under that key: 405 for
// another method, 400 for what is no digest.
func digestParam(w http.ResponseWriter, r *http.Request, key string) (string, bool) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		http.Error(w, "it is got", http.StatusMethodNotAllowed)
		return "", false
	}
	v := r.URL.Query().Get(key)
	if !statement.IsDigest(v) {
		http.Error(w, fmt.Sprintf("%s names no digest", key), http.StatusBadRequest)
		return "", false
	}
	return v, true
}
