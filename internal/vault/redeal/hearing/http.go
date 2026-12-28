// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package hearing

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"

	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// QuestionPath is where a custodian is asked, under the endpoint the
// operator's policy gives for it.
const QuestionPath = "/v1/custody/question"

// maxRefusal bounds what is read, and what is written, of why a question
// was refused.
const maxRefusal = 512

// HTTP carries questions over HTTP: POST <endpoint>/v1/custody/question.
// A question and an answer authenticate themselves — the asker's
// signature; the answerer's signature and its chip's report, to the
// asker's number — so the transport is believed for nothing: it is the
// policy's rule for every endpoint (https, and plain http only to a
// loopback host), and what it adds is that the path does not read who
// asks whom about whom.
type HTTP struct {
	// Client makes the requests; http.DefaultClient when nil.
	Client *http.Client
}

// Ask sends the question to the custodian at endpoint and returns its
// answer as it came, at most a statement's length. A refusal is an error
// that says the status and what the custodian said.
func (t HTTP) Ask(ctx context.Context, endpoint string, question []byte) ([]byte, error) {
	client := t.Client
	if client == nil {
		client = http.DefaultClient
	}
	url := strings.TrimRight(endpoint, "/") + QuestionPath
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(question))
	if err != nil {
		return nil, fmt.Errorf("hearing: ask %s: %w", url, err)
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("hearing: ask %s: %w", url, err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		said, _ := io.ReadAll(io.LimitReader(resp.Body, maxRefusal))
		return nil, fmt.Errorf("hearing: %s answered HTTP %d: %s", url, resp.StatusCode, strings.TrimSpace(string(said)))
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, statement.MaxBytes+1))
	if err != nil {
		return nil, fmt.Errorf("hearing: read the answer of %s: %w", url, err)
	}
	return raw, nil
}

// ServeHTTP answers a question posted to this custodian: the answer, or
// the status of the refusal and why. A question longer than a statement
// is not read.
//
//	403  the question is not taken
//	404  this custodian answers no question of that kind
//	409  asked whether it holds a custodian lost, it does not
//	429  the asker was answered a question of this kind too recently
//	500  the answer could not be made
//
// An answer that could not be made is this custodian's own fault, its TEE's or
// its key's, and to the others it is one that does not answer. So its own log
// has it, with the reason, at the pace of trouble.Kinds.
func (h *Hearing) ServeHTTP(w http.ResponseWriter, r *http.Request) {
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
	answer, err := h.Answer(raw)
	if err != nil {
		status := http.StatusInternalServerError
		switch {
		case errors.Is(err, ErrNotTaken):
			status = http.StatusForbidden
		case errors.Is(err, ErrNotServed):
			status = http.StatusNotFound
		case errors.Is(err, ErrNotLost):
			status = http.StatusConflict
		case errors.Is(err, ErrTooSoon):
			status = http.StatusTooManyRequests
		default:
			if h.faults.New("answer", err.Error(), h.cfg.Clock.Now()) {
				h.log.Error("this custodian could not make its answer to another; to that one it does not answer, and is held lost in time", slog.String("err", err.Error()))
			}
		}
		http.Error(w, shared_errors.Brief(shared_errors.ForPeer(err), maxRefusal), status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(answer)
}
