// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package hearing

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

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
		}
		said := err.Error()
		if len(said) > maxRefusal {
			said = said[:maxRefusal]
		}
		http.Error(w, said, status)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(answer)
}
