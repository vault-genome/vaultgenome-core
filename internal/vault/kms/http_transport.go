// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package kms

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	cchr "github.com/vault-genome/vaultgenome-core/internal/contracts/cross_cloud_handshake_request"
	krt "github.com/vault-genome/vaultgenome-core/internal/contracts/key_release_token"
	rr "github.com/vault-genome/vaultgenome-core/internal/contracts/release_refusal"
	"github.com/vault-genome/vaultgenome-core/internal/genome/receipt"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
)

// HTTPTransport is a production implementation of the Transport
// interface that delivers handshakes and tokens to a destination's
// HTTP endpoint. JSON bodies; Bearer auth optional.
//
// # Endpoints
//
// HTTPTransport posts to these paths under the supplied destination
// endpoint base URL:
//
//	POST <endpoint>/v1/crosscloud/handshake
//	POST <endpoint>/v1/crosscloud/token
//	POST <endpoint>/v1/crosscloud/refusal
//
// The destination's HTTP handler is implemented by
// /internal/bootstrap/crosscloud.HTTPHandler — the symmetric peer
// that wraps a *crosscloud.Receiver.
//
// # Auth
//
// If BearerToken is non-empty, every request carries an
// "Authorization: Bearer <token>" header. The destination's handler
// checks the token in constant time. Empty token = no transport-
// layer auth (the cryptographic signatures on the wire payloads
// remain the primary authenticator; bearer-token is defence-in-depth
// for transport-layer DoS resistance).
//
// # TLS
//
// HTTPTransport uses the http.Client passed in via Config. For
// production deployments, the operator wires an *http.Client with
// mTLS configured against an operator-supplied CA bundle. For local
// dev / testing, http.DefaultClient (or an httptest.Server-backed
// client) is sufficient.
type HTTPTransport struct {
	httpClient  *http.Client
	bearerToken string
	timeout     time.Duration
}

// HTTPTransportConfig bundles HTTPTransport's dependencies.
type HTTPTransportConfig struct {
	// HTTPClient is the http.Client used for all requests. If nil,
	// http.DefaultClient is used. Production deployments supply a
	// client wired with mTLS.
	HTTPClient *http.Client

	// BearerToken is appended to every request as Authorization:
	// Bearer <token>. Empty = no transport-layer auth.
	BearerToken string

	// RequestTimeout caps individual handshake / token round trips.
	// Zero = no timeout (defer to context cancellation).
	RequestTimeout time.Duration
}

// maxResponseBytes is the most of an answer the transport reads: the
// ceiling the destination puts on what it is sent (4 MiB), and more than
// any answer it gives — a receipt naming every refusal it may carries less
// than one. An answer past it is no answer. A file of the outbox is read
// within the bound its caller gives (FetchOutboxFile): a shares file may be
// longer.
const maxResponseBytes = 4 << 20

// NewHTTPTransport constructs a ready-to-use HTTPTransport. It uses a copy
// of the client it is given — the client itself is not changed — that
// follows no redirect: the destination is the endpoint the policy names,
// and an answer that sends the custodian elsewhere is an answer, not a
// place to go (http.ErrUseLastResponse).
func NewHTTPTransport(cfg HTTPTransportConfig) *HTTPTransport {
	c := http.Client{}
	if cfg.HTTPClient != nil {
		c = *cfg.HTTPClient
	}
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &HTTPTransport{
		httpClient:  &c,
		bearerToken: cfg.BearerToken,
		timeout:     cfg.RequestTimeout,
	}
}

// SendHandshakeRequest dispatches a signed handshake request to
// <endpoint>/v1/crosscloud/handshake and parses the destination's
// reply (Evidence, MeasurementHint, RecipientPublicKey).
func (t *HTTPTransport) SendHandshakeRequest(
	ctx context.Context,
	endpoint string,
	req cchr.CrossCloudHandshakeRequest,
) (HandshakeResponse, error) {
	body, err := json.Marshal(req)
	if err != nil {
		return HandshakeResponse{}, shared_errors.Structural(
			shared_errors.CodeFieldValueInvalid,
			"kms.HTTPTransport.SendHandshakeRequest: marshal request failed",
			err,
		)
	}

	url := joinEndpoint(endpoint, "/v1/crosscloud/handshake")
	respBody, err := t.postJSON(ctx, url, body)
	if err != nil {
		return HandshakeResponse{}, err
	}

	var wire httpHandshakeResponse
	if err := json.Unmarshal(respBody, &wire); err != nil {
		return HandshakeResponse{}, shared_errors.Structural(
			shared_errors.CodeFieldValueInvalid,
			"kms.HTTPTransport.SendHandshakeRequest: decode response failed",
			err,
		)
	}
	if len(wire.Evidence) == 0 {
		return HandshakeResponse{}, shared_errors.Integrity(
			shared_errors.CodeAttestationDenied,
			"kms.HTTPTransport.SendHandshakeRequest: empty Evidence in response",
			nil,
		)
	}
	return HandshakeResponse(wire), nil
}

// SendKeyReleaseToken dispatches a signed token to
// <endpoint>/v1/crosscloud/token.
func (t *HTTPTransport) SendKeyReleaseToken(
	ctx context.Context,
	endpoint string,
	token krt.KeyReleaseToken,
) error {
	body, err := json.Marshal(token)
	if err != nil {
		return shared_errors.Structural(
			shared_errors.CodeFieldValueInvalid,
			"kms.HTTPTransport.SendKeyReleaseToken: marshal token failed",
			err,
		)
	}
	url := joinEndpoint(endpoint, "/v1/crosscloud/token")
	_, err = t.postJSON(ctx, url, body)
	return err
}

// SendKeyReleaseRefusal dispatches a custodian's signed refusal to
// <endpoint>/v1/crosscloud/refusal.
func (t *HTTPTransport) SendKeyReleaseRefusal(ctx context.Context, endpoint string, refusal rr.ReleaseRefusal) error {
	body, err := json.Marshal(refusal)
	if err != nil {
		return shared_errors.Structural(shared_errors.CodeFieldValueInvalid, "kms.HTTPTransport.SendKeyReleaseRefusal: marshal refusal failed", err)
	}
	_, err = t.postJSON(ctx, joinEndpoint(endpoint, "/v1/crosscloud/refusal"), body)
	return err
}

// FetchRestoreReceipt fetches the destination's signed receipt for the
// restore of the genome keyed kid: GET
// <endpoint>/v1/genome/receipt?key_id=<kid>. A restore that has not
// finished answers 409, returned as an Operational error to retry
// (receipt.CodeRestoreInProgress). One that failed answers 422 under
// receipt.CodeRestoreFailed, with the destination's reason and, beside it,
// its TEE's word that the restore failed: returned as an Operational error
// that carries that word as a *RestoreFailed, final once ConfirmRestore
// verifies it. A destination of a release that answered without the
// classified envelope is classified by its status alone
// (classifyHTTPError), and that is no word either.
//
// What is final comes under the destination's TEE: the receipt, or its
// signed word that the restore failed (receipt.SignedFailure), which the
// error carries as a *RestoreFailed for the caller to verify
// (ConfirmRestore). Anything else the destination answers in place of a
// receipt — whatever its status, whatever category it names — is no word
// on the restore, and Operational: the source asks again, and its run does
// not end on an answer nobody signed.
func (t *HTTPTransport) FetchRestoreReceipt(ctx context.Context, endpoint string, kid ids.KeyID) (receipt.Signed, error) {
	u := joinEndpoint(endpoint, "/v1/genome/receipt") + "?key_id=" + url.QueryEscape(string(kid))
	status, body, err := t.exchange(ctx, http.MethodGet, u, nil, maxResponseBytes)
	if err != nil {
		return receipt.Signed{}, err
	}
	if status >= 200 && status < 300 {
		var s receipt.Signed
		if err := json.Unmarshal(body, &s); err != nil || len(s.Receipt) == 0 || len(s.Evidence) == 0 {
			return receipt.Signed{}, shared_errors.Operational(
				shared_errors.CodeResourceExhausted,
				"kms.HTTPTransport.FetchRestoreReceipt: the destination's answer is not a signed receipt",
				err,
			)
		}
		return s, nil
	}
	said := classifyHTTPError(status, body, u)
	var signed struct {
		Failure *receipt.SignedFailure `json:"failure"`
	}
	if status == http.StatusUnprocessableEntity && json.Unmarshal(body, &signed) == nil && signed.Failure != nil {
		return receipt.Signed{}, shared_errors.Operational(shared_errors.CodeResourceExhausted,
			"kms.HTTPTransport.FetchRestoreReceipt: the destination says its restore failed; that is its word once its TEE's signature beside it verifies",
			&RestoreFailed{Signed: *signed.Failure, Said: said})
	}
	if shared_errors.Is(said, shared_errors.CategoryOperational) {
		return receipt.Signed{}, said
	}
	return receipt.Signed{}, shared_errors.Operational(shared_errors.CodeResourceExhausted,
		"kms.HTTPTransport.FetchRestoreReceipt: the destination answered no receipt, and nothing its TEE signed", said)
}

// RestoreGone asks the destination whether the restore of key kid done at
// restoredAt, by its receipt — one this authority confirmed
// (ConfirmRestore) —, is there no more. It is gone when the destination
// gives the receipt of another restore of the key, or says that it restores
// the key now, that this failed, or that no release of the key is here: a
// server of a fleet destroys what it restored once the decisions the key
// came under have ended with it not gone on (ADR 0045, decision 7), and one
// that lost its disk holds nothing. The answer is not attested, and nothing
// rests on it but that this authority comes to the destination again: it
// releases its share to what it verifies, and confirms what that signs.
// Any other answer, and none, says nothing of the restore: that is the
// error.
func (t *HTTPTransport) RestoreGone(ctx context.Context, endpoint string, kid ids.KeyID, restoredAt time.Time) (bool, error) {
	signed, err := t.FetchRestoreReceipt(ctx, endpoint, kid)
	switch {
	case HasKey(err) || says(err, receipt.CodeKeyNotReleased):
		return true, nil
	case err != nil:
		return false, err
	}
	rc, err := receipt.Parse(signed.Receipt)
	if err != nil {
		return false, shared_errors.Operational(shared_errors.CodeResourceExhausted, "kms.HTTPTransport.RestoreGone: the destination's receipt does not read", err)
	}
	return !rc.RestoredAt.Equal(restoredAt), nil
}

// HasKey reports whether err is a destination's answer in place of a
// receipt that says it has the key whole, or had it: that it restores it
// now, or that its restore failed. It is the destination's own word, which
// nobody signed; what is final comes under its TEE (FetchRestoreReceipt).
func HasKey(err error) bool {
	return errors.As(err, new(*RestoreFailed)) || says(err, receipt.CodeRestoreInProgress, receipt.CodeRestoreFailed)
}

// says reports whether err, or what caused it, carries one of codes: what a
// destination's answer in place of a receipt says of itself.
func says(err error, codes ...string) bool {
	for ; err != nil; err = errors.Unwrap(err) {
		if slices.Contains(codes, shared_errors.CodeOf(err)) {
			return true
		}
	}
	return false
}

// RestoreFailed is a destination's answer that its restore failed, with
// what it gave beside it as its TEE's word on that: final once that word
// verifies (ConfirmRestore), and no word before.
type RestoreFailed struct {
	Signed receipt.SignedFailure
	// Said is the destination's answer, classified by what it says of
	// itself — unsigned.
	Said error
}

func (e *RestoreFailed) Error() string { return e.Said.Error() }

// FetchOutboxFile fetches one of the sentinel's records or shares files
// that the destination holds in its copy of the primary's outbox: GET
// <endpoint>/v1/genome/outbox?name=<name> (ADR 0042, decision 6). The
// bytes come as they stand there, unverified: they authenticate
// themselves, and the caller holds them to that. They are read within
// limit, the most such a file can be — the caller knows what it asks for:
// a record, or a shares file of as many shares as its record names
// custodians (finding A1-7); an answer past it is no answer. A destination
// that holds no such file answers 404, returned as an Operational error.
func (t *HTTPTransport) FetchOutboxFile(ctx context.Context, endpoint, name string, limit int64) ([]byte, error) {
	return t.doWithin(ctx, http.MethodGet, joinEndpoint(endpoint, "/v1/genome/outbox")+"?name="+url.QueryEscape(name), nil, limit)
}

// FetchOutboxWord fetches a word of the sentinel's that the destination
// named in a handshake, under its Evidence (HandshakeResponse.Words): GET
// <endpoint>/v1/genome/outbox?name=<name>&sha256=<digest> (ADR 0042,
// decision 6). The destination gives the file of that digest for as long
// as it keeps it, also when its copy has moved on to a later word. What
// comes is returned only when its SHA-256 is the digest named: bytes of
// another digest are not that word, whatever they are, and the error is
// Operational — the word could not be had, which says nothing of it.
func (t *HTTPTransport) FetchOutboxWord(ctx context.Context, endpoint string, word OutboxWord) ([]byte, error) {
	raw, err := t.do(ctx, http.MethodGet, joinEndpoint(endpoint, "/v1/genome/outbox")+"?name="+url.QueryEscape(word.Name)+"&sha256="+url.QueryEscape(word.SHA256), nil)
	if err != nil {
		return nil, err
	}
	if sum := sha256.Sum256(raw); hex.EncodeToString(sum[:]) != word.SHA256 {
		return nil, shared_errors.Operational(shared_errors.CodeResourceExhausted,
			fmt.Sprintf("kms.HTTPTransport.FetchOutboxWord: what the destination gave for %s has the digest %s; the word it named has %s", word.Name, hex.EncodeToString(sum[:]), word.SHA256), nil)
	}
	return raw, nil
}

// Assembling is what a destination that takes a genome key in custodians'
// shares last said of the key it is assembling. It is not attested: it
// tells a custodian that is waiting whether to come again with a
// handshake, whose answer is.
type Assembling struct {
	// KeyID is the key; empty when the destination has named none yet.
	KeyID ids.KeyID
	// Assembled: the destination has the key already, from as many shares
	// as give it.
	Assembled bool
	// Held are the indices of the custodians whose share of the key the
	// destination holds while it waits for the others.
	Held []uint32
	// Refused are, for each key the destination counts refusals of, the
	// indices of the custodians whose refusal of it stands there.
	Refused map[ids.KeyID][]uint32
}

// CountsRefusal reports whether the destination says the refusal of key
// kid by the custodian with that index stands with it. A custodian whose
// refusal does not — the destination was started again — gives it again.
func (a Assembling) CountsRefusal(kid ids.KeyID, index uint32) bool {
	return slices.Contains(a.Refused[kid], index)
}

// Lacks reports whether the destination says it is still collecting the
// key's shares and holds none of the custodian with that index: the
// custodian's share never came, or the destination has let it go — it was
// started again, or the decision the share came under was closed.
func (a Assembling) Lacks(index uint32) bool {
	return a.KeyID != "" && !a.Assembled && !slices.Contains(a.Held, index)
}

// FetchAssembling asks a destination that takes a genome key in
// custodians' shares which key it last said it is assembling, and whose
// shares of it it holds: GET <endpoint>/v1/crosscloud/custody.
func (t *HTTPTransport) FetchAssembling(ctx context.Context, endpoint string) (Assembling, error) {
	body, err := t.do(ctx, http.MethodGet, joinEndpoint(endpoint, "/v1/crosscloud/custody"), nil)
	if err != nil {
		return Assembling{}, err
	}
	var view struct {
		Assembling ids.KeyID `json:"assembling"`
		Keys       []struct {
			KeyID ids.KeyID `json:"key_id"`
			State string    `json:"state"`
			Held  []struct {
				Index uint32 `json:"index"`
			} `json:"held"`
		} `json:"keys"`
		Refused []struct {
			KeyID    ids.KeyID `json:"key_id"`
			Refusals []struct {
				Index uint32 `json:"index"`
			} `json:"refusals"`
		} `json:"refused"`
	}
	if err := json.Unmarshal(body, &view); err != nil {
		return Assembling{}, shared_errors.Structural(shared_errors.CodeFieldValueInvalid,
			"kms.HTTPTransport.FetchAssembling: the destination's answer does not decode", err)
	}
	out := Assembling{KeyID: view.Assembling}
	for _, r := range view.Refused {
		if out.Refused == nil {
			out.Refused = map[ids.KeyID][]uint32{}
		}
		for _, f := range r.Refusals {
			out.Refused[r.KeyID] = append(out.Refused[r.KeyID], f.Index)
		}
	}
	for _, k := range view.Keys {
		if k.KeyID != view.Assembling || view.Assembling == "" {
			continue
		}
		out.Assembled = k.State == "assembled"
		for _, h := range k.Held {
			out.Held = append(out.Held, h.Index)
		}
	}
	return out, nil
}

// FetchHolding sends a custodian's signed question — which is the newest
// generation you hold whole? — to a destination under custody and
// returns its answer as it came: POST <endpoint>/v1/crosscloud/holding
// (ADR 0042, decision 9). Neither is read here. The answer carries the
// report of the destination's TEE over the question's number, and the
// custodian that asked holds it to that (sentinel.ParseHolding).
func (t *HTTPTransport) FetchHolding(ctx context.Context, endpoint string, query []byte) ([]byte, error) {
	return t.postJSON(ctx, joinEndpoint(endpoint, "/v1/crosscloud/holding"), query)
}

// FetchStatement sends a signed question — what do you say of yourself? —
// to a server of a fleet and returns its answer as it came: POST
// <endpoint>/v1/crosscloud/statement (ADR 0044, decision 3). Neither is
// read here. The statement carries the report of the server's TEE and the
// signature of its sentinel's key over the question's number, and whoever
// asked holds it to both (sentinel.ParseStatement). The answer is read
// within limit bytes: the most a statement is under the asker's policy
// (sentinel.StatementBytesFor).
func (t *HTTPTransport) FetchStatement(ctx context.Context, endpoint string, query []byte, limit int64) ([]byte, error) {
	return t.doWithin(ctx, http.MethodPost, joinEndpoint(endpoint, "/v1/crosscloud/statement"), query, limit)
}

// postJSON is the shared POST + classified-error helper.
func (t *HTTPTransport) postJSON(ctx context.Context, url string, body []byte) ([]byte, error) {
	return t.do(ctx, http.MethodPost, url, body)
}

func (t *HTTPTransport) do(ctx context.Context, method, url string, body []byte) ([]byte, error) {
	return t.doWithin(ctx, method, url, body, maxResponseBytes)
}

// doWithin is do with an answer read within limit bytes.
func (t *HTTPTransport) doWithin(ctx context.Context, method, url string, body []byte, limit int64) ([]byte, error) {
	status, respBody, err := t.exchange(ctx, method, url, body, limit)
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		return nil, classifyHTTPError(status, respBody, url)
	}
	return respBody, nil
}

// request makes one request — the transport's bearer on it, within its
// timeout — and returns the answer with its body still to be read; done
// closes the body and ends the request. An error is the request's own: it
// could not be made, or no answer came.
func (t *HTTPTransport) request(ctx context.Context, method, url string, body []byte, accept string) (*http.Response, func(), error) {
	cancel := func() {}
	if t.timeout > 0 {
		ctx, cancel = context.WithTimeout(ctx, t.timeout)
	}
	var reqBody io.Reader
	if body != nil {
		reqBody = bytes.NewReader(body)
	}
	httpReq, err := http.NewRequestWithContext(ctx, method, url, reqBody)
	if err != nil {
		cancel()
		return nil, nil, shared_errors.Structural(
			shared_errors.CodeFieldValueInvalid,
			"kms.HTTPTransport: build request failed",
			err,
		)
	}
	if body != nil {
		httpReq.Header.Set("Content-Type", "application/json")
	}
	httpReq.Header.Set("Accept", accept)
	if t.bearerToken != "" {
		httpReq.Header.Set("Authorization", "Bearer "+t.bearerToken)
	}

	resp, err := t.httpClient.Do(httpReq)
	if err != nil {
		cancel()
		return nil, nil, shared_errors.Operational(
			shared_errors.CodeResourceExhausted,
			fmt.Sprintf("kms.HTTPTransport: %s %s failed", method, url),
			bare(err),
		)
	}
	return resp, func() { _ = resp.Body.Close(); cancel() }, nil
}

// bare is why a request came to nothing without what net/http puts before
// the reason: the method and the address, which the transport says itself.
func bare(err error) error {
	var sent *url.Error
	if errors.As(err, &sent) {
		return sent.Err
	}
	return err
}

// CopyPath is where a server of a fleet gives the files of the copies of
// outboxes it holds (ADR 0044, decision 7).
const CopyPath = "/v1/fleet/copy"

// ErrCopyAbsent says that the server asked holds no such file of that
// chain: there is nothing of it to take from there.
var ErrCopyAbsent = errors.New("kms: the server holds no such file of that chain")

// ErrCopyRefused says that the server asked is at work and answered, and does
// not give the file at this question: why not stands beside it.
var ErrCopyRefused = errors.New("kms: the server does not give the file")

// OpenCopy sends a signed question for one file of a chain (sentinel
// .CopyQuery) to a server of a fleet and returns the answer to be read —
// the file's bytes, from the byte the question names —: POST
// <endpoint>/v1/fleet/copy. Whoever asked reads no more of it than the
// file may be, closes it, and holds what came to the sentinel's record:
// nothing is verified here, and nothing is written. An answer that stops
// short of what the server said it would send ends in an error as it is
// read. ErrCopyAbsent when the server holds no such file, ErrCopyRefused when
// it answered anything else; any other error is a server that gave no answer.
func (t *HTTPTransport) OpenCopy(ctx context.Context, endpoint string, question []byte) (io.ReadCloser, error) {
	url := joinEndpoint(endpoint, CopyPath)
	resp, done, err := t.request(ctx, http.MethodPost, url, question, "application/octet-stream")
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		defer done()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes))
		says := ErrCopyRefused
		if resp.StatusCode == http.StatusNotFound {
			says = ErrCopyAbsent
		}
		return nil, fmt.Errorf("%w: %w", says, classifyHTTPError(resp.StatusCode, body, url))
	}
	return answered{resp.Body, done}, nil
}

// answered is an answer's body as its asker reads it: closing it ends the
// request it came by.
type answered struct {
	io.Reader
	done func()
}

func (a answered) Close() error { a.done(); return nil }

// exchange is one request and its answer: the status and the body, read
// within limit bytes. An error is the request's own — it could not be
// made, or no answer came —, never what the destination answered.
func (t *HTTPTransport) exchange(ctx context.Context, method, url string, body []byte, limit int64) (int, []byte, error) {
	resp, done, err := t.request(ctx, method, url, body, "application/json")
	if err != nil {
		return 0, nil, err
	}
	defer done()

	respBody, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return 0, nil, shared_errors.Operational(
			shared_errors.CodeResourceExhausted,
			"kms.HTTPTransport: read response body failed",
			err,
		)
	}
	if int64(len(respBody)) > limit {
		return 0, nil, shared_errors.Operational(
			shared_errors.CodeResourceExhausted,
			fmt.Sprintf("kms.HTTPTransport: %s %s answered more than %d bytes: no answer is that long", method, url, limit),
			nil,
		)
	}
	return resp.StatusCode, respBody, nil
}

// httpHandshakeResponse is the wire shape the destination's HTTP
// handler returns for /v1/crosscloud/handshake. Carries the same
// fields as kms.HandshakeResponse, JSON-encoded.
type httpHandshakeResponse struct {
	Evidence           []byte       `json:"evidence"`
	MeasurementHint    []byte       `json:"measurement_hint,omitempty"`
	RecipientPublicKey []byte       `json:"recipient_public_key,omitempty"`
	RecipientKeySuite  string       `json:"recipient_key_suite,omitempty"`
	Assembling         ids.KeyID    `json:"assembling,omitempty"`
	Words              []OutboxWord `json:"words,omitempty"`
}

// classifyHTTPError maps a non-2xx HTTP response into the project's
// error taxonomy. The destination may return a structured
// classified-error JSON body; if so, we preserve the category and
// code. Otherwise we fall back to status-code heuristics.
//
// What the destination says here nobody signed, and it goes with the error
// into this authority's log and onto its records: no more of it than what a
// receipt and a signed failure may carry of a reason.
func classifyHTTPError(status int, body []byte, url string) error {
	// Try to decode the destination's classified error envelope.
	type classifiedEnvelope struct {
		Error struct {
			Category string `json:"category"`
			Code     string `json:"code"`
			Message  string `json:"message"`
		} `json:"error"`
	}
	var env classifiedEnvelope
	if json.Unmarshal(body, &env) == nil && env.Error.Code != "" {
		code := receipt.Reason(env.Error.Code)
		msg := fmt.Sprintf("kms.HTTPTransport: destination %s returned %d (%s/%s): %s",
			url, status, receipt.Reason(env.Error.Category), code, receipt.FailureReason(env.Error.Message))
		switch strings.ToLower(env.Error.Category) {
		case "structural":
			return shared_errors.Structural(code, msg, nil)
		case "authority":
			return shared_errors.Authority(code, msg, nil)
		case "operational":
			return shared_errors.Operational(code, msg, nil)
		case "integrity":
			return shared_errors.Integrity(code, msg, nil)
		case "incident":
			return shared_errors.Incident(code, msg, nil)
		}
	}

	// Fallback: status-code heuristics.
	snippet := strings.TrimSpace(string(body))
	if len(snippet) > 256 {
		snippet = snippet[:256] + "..."
	}
	msg := fmt.Sprintf("kms.HTTPTransport: destination %s returned HTTP %d: %s", url, status, snippet)
	switch {
	case status == http.StatusUnauthorized || status == http.StatusForbidden:
		return shared_errors.Authority(shared_errors.CodeAttestationDenied, msg, nil)
	case status == http.StatusBadRequest:
		return shared_errors.Structural(shared_errors.CodeFieldValueInvalid, msg, nil)
	case status == http.StatusUnprocessableEntity:
		return shared_errors.Integrity(shared_errors.CodeSignatureInvalid, msg, nil)
	default:
		return shared_errors.Operational(shared_errors.CodeResourceExhausted, msg, nil)
	}
}

// joinEndpoint joins a base endpoint URL and a path, normalising
// trailing/leading slashes to avoid "//" duplication.
func joinEndpoint(base, path string) string {
	base = strings.TrimRight(base, "/")
	if !strings.HasPrefix(path, "/") {
		path = "/" + path
	}
	return base + path
}
