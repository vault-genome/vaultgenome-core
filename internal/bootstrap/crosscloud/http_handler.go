// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package crosscloud

import (
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"strings"

	cchr "github.com/vault-genome/vaultgenome-core/internal/contracts/cross_cloud_handshake_request"
	krt "github.com/vault-genome/vaultgenome-core/internal/contracts/key_release_token"
	rr "github.com/vault-genome/vaultgenome-core/internal/contracts/release_refusal"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// HTTPHandler wraps a Receiver in an HTTP request handler suitable
// for mounting into the destination's acp-bootstrap daemon HTTP
// server. It implements these routes:
//
//	POST /v1/crosscloud/handshake — accepts a CrossCloudHandshakeRequest,
//	                               returns {evidence, measurement_hint,
//	                               recipient_public_key}. Its body may
//	                               carry the lineage of the custodian's
//	                               set in force (ADR 0042, decision 9),
//	                               and is read up to that much more.
//	POST /v1/crosscloud/token     — accepts a KeyReleaseToken,
//	                               returns {registered: int}.
//	POST /v1/crosscloud/refusal   — on a destination that takes a genome
//	                               key in custodians' shares (ADR 0042,
//	                               decision 6): a custodian's signed
//	                               refusal of the generation named in its
//	                               handshake; returns {counted: int,
//	                               stepped_back: bool}.
//	GET  /v1/crosscloud/custody   — on a destination that takes a genome
//	                               key in custodians' shares (ADR 0042):
//	                               the custodians, and for each key the
//	                               shares held, the releases it was
//	                               assembled from and the shares refused.
//	                               Nothing in it is secret.
//	POST /v1/crosscloud/holding   — on such a destination: a custodian's
//	                               signed question, and under the TEE's
//	                               report the newest generation held
//	                               whole (decision 9).
//
// All responses are JSON. Errors carry the project's classified
// envelope:
//
//	{"error":{"category":"...","code":"...","message":"..."}}
//
// Auth: if BearerToken is non-empty, every request must carry
// "Authorization: Bearer <token>" matched in constant time. Empty =
// no transport-layer auth (cryptographic signatures on the wire
// payloads remain the primary authenticator).
type HTTPHandler struct {
	receiver    *Receiver
	bearerToken string
	log         *slog.Logger
}

// HTTPHandlerConfig bundles HTTPHandler dependencies.
type HTTPHandlerConfig struct {
	Receiver    *Receiver
	BearerToken string
	Logger      *slog.Logger
}

// NewHTTPHandler returns a ready-to-use HTTPHandler.
func NewHTTPHandler(cfg HTTPHandlerConfig) (*HTTPHandler, error) {
	if cfg.Receiver == nil {
		return nil, shared_errors.Structural(
			shared_errors.CodeRequiredFieldMissing,
			"crosscloud.NewHTTPHandler: Receiver required",
			nil,
		)
	}
	log := cfg.Logger
	if log == nil {
		log = slog.Default()
	}
	return &HTTPHandler{
		receiver:    cfg.Receiver,
		bearerToken: cfg.BearerToken,
		log:         log,
	}, nil
}

// Routes returns the (path, handler) pairs callers can register on a
// net/http.ServeMux:
//
//	mux := http.NewServeMux()
//	for path, h := range handler.Routes() {
//	    mux.HandleFunc(path, h)
//	}
func (h *HTTPHandler) Routes() map[string]http.HandlerFunc {
	return map[string]http.HandlerFunc{
		"/v1/crosscloud/handshake": h.HandleHandshake,
		"/v1/crosscloud/token":     h.HandleToken,
		"/v1/crosscloud/refusal":   h.HandleRefusal,
		"/v1/crosscloud/custody":   h.HandleCustody,
		"/v1/crosscloud/holding":   h.HandleHolding,
	}
}

// HandleHolding services POST /v1/crosscloud/holding.
func (h *HTTPHandler) HandleHolding(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w, http.MethodPost)
		return
	}
	if !h.checkBearer(r) {
		writeClassifiedError(w, http.StatusUnauthorized, shared_errors.Authority(
			shared_errors.CodeAttestationDenied,
			"crosscloud.HandleHolding: bearer token missing or invalid",
			nil,
		))
		return
	}
	body, err := readBody(r)
	if err != nil {
		writeClassifiedError(w, http.StatusBadRequest, err)
		return
	}
	answer, err := h.receiver.HandleHoldingQuery(body)
	if err != nil {
		h.log.Warn("crosscloud holding question refused", slog.String("err", err.Error()))
		writeClassifiedError(w, classifiedErrorStatus(err), err)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(answer)
}

// HandleCustody services GET /v1/crosscloud/custody.
func (h *HTTPHandler) HandleCustody(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeMethodNotAllowed(w, http.MethodGet)
		return
	}
	if !h.checkBearer(r) {
		writeClassifiedError(w, http.StatusUnauthorized, shared_errors.Authority(
			shared_errors.CodeAttestationDenied,
			"crosscloud.HandleCustody: bearer token missing or invalid",
			nil,
		))
		return
	}
	view, ok := h.receiver.CustodyView()
	if !ok {
		writeClassifiedError(w, http.StatusNotFound, shared_errors.Structural(
			shared_errors.CodeFieldValueInvalid,
			"crosscloud.HandleCustody: this destination takes whole keys from one authority; it has no custodians",
			nil,
		))
		return
	}
	writeJSON(w, http.StatusOK, view)
}

// HandleHandshake services POST /v1/crosscloud/handshake.
func (h *HTTPHandler) HandleHandshake(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w, http.MethodPost)
		return
	}
	if !h.checkBearer(r) {
		writeClassifiedError(w, http.StatusUnauthorized, shared_errors.Authority(
			shared_errors.CodeAttestationDenied,
			"crosscloud.HandleHandshake: bearer token missing or invalid",
			nil,
		))
		return
	}

	body, err := readBodyUpTo(r, maxHandshakeBody)
	if err != nil {
		writeClassifiedError(w, http.StatusBadRequest, err)
		return
	}

	var req cchr.CrossCloudHandshakeRequest
	if err := json.Unmarshal(body, &req); err != nil {
		writeClassifiedError(w, http.StatusBadRequest, shared_errors.Structural(
			shared_errors.CodeFieldValueInvalid,
			"crosscloud.HandleHandshake: invalid JSON body",
			err,
		))
		return
	}

	resp, err := h.receiver.HandleHandshakeRequest(req)
	if err != nil {
		h.log.Warn("crosscloud handshake rejected", slog.String("err", err.Error()))
		writeClassifiedError(w, classifiedErrorStatus(err), err)
		return
	}

	keyHash := sha256OfBytes(resp.RecipientPublicKey)
	h.log.Info("crosscloud handshake answered",
		slog.String("request_id", logSafe(string(req.RequestID))),
		slog.String("decision_id", logSafe(string(req.DecisionID))),
		slog.String("recipient_key_sha256", hex.EncodeToString(keyHash[:])),
		slog.String("recipient_key_suite", logSafe(resp.RecipientKeySuite)),
	)
	switch {
	case resp.LineageTaken:
		h.log.Info("crosscloud handshake: the lineage the custodian carried is taken, and this destination hears the set in force it shows",
			slog.String("request_id", logSafe(string(req.RequestID))), slog.String("custodian", logSafe(string(req.SigningKeyID))))
	case resp.LineageRefused != "":
		h.log.Warn("crosscloud handshake: the lineage the custodian carried is not taken",
			slog.String("request_id", logSafe(string(req.RequestID))), slog.String("custodian", logSafe(string(req.SigningKeyID))),
			slog.String("reason", logSafe(resp.LineageRefused)))
	}
	wire := struct {
		Evidence           []byte           `json:"evidence"`
		MeasurementHint    []byte           `json:"measurement_hint,omitempty"`
		RecipientPublicKey []byte           `json:"recipient_public_key"`
		RecipientKeySuite  string           `json:"recipient_key_suite"`
		Assembling         ids.KeyID        `json:"assembling,omitempty"`
		Words              []kms.OutboxWord `json:"words,omitempty"`
	}{
		Evidence:           resp.Evidence,
		MeasurementHint:    resp.MeasurementHint,
		RecipientPublicKey: resp.RecipientPublicKey,
		RecipientKeySuite:  resp.RecipientKeySuite,
		Assembling:         resp.Assembling,
		Words:              resp.Words,
	}
	writeJSON(w, http.StatusOK, wire)
}

// HandleToken services POST /v1/crosscloud/token.
func (h *HTTPHandler) HandleToken(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w, http.MethodPost)
		return
	}
	if !h.checkBearer(r) {
		writeClassifiedError(w, http.StatusUnauthorized, shared_errors.Authority(
			shared_errors.CodeAttestationDenied,
			"crosscloud.HandleToken: bearer token missing or invalid",
			nil,
		))
		return
	}

	body, err := readBody(r)
	if err != nil {
		writeClassifiedError(w, http.StatusBadRequest, err)
		return
	}

	var token krt.KeyReleaseToken
	if err := json.Unmarshal(body, &token); err != nil {
		writeClassifiedError(w, http.StatusBadRequest, shared_errors.Structural(
			shared_errors.CodeFieldValueInvalid,
			"crosscloud.HandleToken: invalid JSON body",
			err,
		))
		return
	}

	registered, err := h.receiver.HandleKeyReleaseToken(token)
	if err != nil {
		h.log.Warn("crosscloud token rejected",
			slog.String("err", err.Error()),
			slog.Int("registered_partial", registered),
		)
		writeClassifiedError(w, classifiedErrorStatus(err), err)
		return
	}
	h.log.Info("crosscloud token accepted",
		slog.String("token_id", logSafe(string(token.TokenID))),
		slog.String("request_id", logSafe(string(token.RequestID))),
		slog.String("decision_id", logSafe(string(token.DecisionID))),
		slog.Int("registered_keys", registered),
	)
	writeJSON(w, http.StatusOK, struct {
		Registered int `json:"registered"`
	}{Registered: registered})
}

// HandleRefusal services POST /v1/crosscloud/refusal.
func (h *HTTPHandler) HandleRefusal(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeMethodNotAllowed(w, http.MethodPost)
		return
	}
	if !h.checkBearer(r) {
		writeClassifiedError(w, http.StatusUnauthorized, shared_errors.Authority(
			shared_errors.CodeAttestationDenied,
			"crosscloud.HandleRefusal: bearer token missing or invalid",
			nil,
		))
		return
	}
	body, err := readBody(r)
	if err != nil {
		writeClassifiedError(w, http.StatusBadRequest, err)
		return
	}
	var refusal rr.ReleaseRefusal
	if err := json.Unmarshal(body, &refusal); err != nil {
		writeClassifiedError(w, http.StatusBadRequest, shared_errors.Structural(
			shared_errors.CodeFieldValueInvalid,
			"crosscloud.HandleRefusal: invalid JSON body",
			err,
		))
		return
	}
	outcome, err := h.receiver.HandleKeyReleaseRefusal(refusal)
	if err != nil {
		h.log.Warn("crosscloud refusal not counted", slog.String("err", err.Error()))
		writeClassifiedError(w, classifiedErrorStatus(err), err)
		return
	}
	attrs := []any{
		slog.String("refusal_id", logSafe(string(refusal.RefusalID))),
		slog.String("request_id", logSafe(string(refusal.RequestID))),
		slog.String("decision_id", logSafe(string(refusal.DecisionID))),
		slog.String("key_id", logSafe(string(refusal.KeyID))),
		slog.Uint64("custodian", uint64(refusal.Index)),
		slog.String("reason", logSafe(refusal.Reason)),
		slog.Int("counted", outcome.Counted),
	}
	if outcome.SteppedBack {
		h.log.Warn("crosscloud refusal counted: this destination steps back from the generation, and names the one before at its next handshake", attrs...)
	} else {
		h.log.Info("crosscloud refusal counted", attrs...)
	}
	writeJSON(w, http.StatusOK, outcome)
}

func (h *HTTPHandler) checkBearer(r *http.Request) bool {
	if h.bearerToken == "" {
		return true
	}
	got := r.Header.Get("Authorization")
	const prefix = "Bearer "
	if !strings.HasPrefix(got, prefix) {
		return false
	}
	tok := got[len(prefix):]
	return subtle.ConstantTimeCompare([]byte(tok), []byte(h.bearerToken)) == 1
}

// maxBody is the ceiling of a request body: 4 MiB, tokens and refusals are
// small. A handshake may carry the lineage of its custodian's set in force,
// in base64, and is read up to maxHandshakeBody.
const (
	maxBody          = 4 * 1024 * 1024
	maxHandshakeBody = maxBody + 4*((cchr.MaxCustodyLineageBytes+2)/3)
)

func readBody(r *http.Request) ([]byte, error) { return readBodyUpTo(r, maxBody) }

// readBodyUpTo reads a request body of at most limit bytes.
func readBodyUpTo(r *http.Request, limit int) ([]byte, error) {
	body, err := io.ReadAll(io.LimitReader(r.Body, int64(limit)+1))
	if err != nil {
		return nil, shared_errors.Operational(
			shared_errors.CodeResourceExhausted,
			"crosscloud: read body failed",
			err,
		)
	}
	if len(body) > limit {
		return nil, shared_errors.Structural(
			shared_errors.CodeFieldValueInvalid,
			"crosscloud: request body too large",
			nil,
		)
	}
	return body, nil
}

func writeJSON(w http.ResponseWriter, status int, body interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(body)
}

func writeMethodNotAllowed(w http.ResponseWriter, allowed ...string) {
	w.Header().Set("Allow", strings.Join(allowed, ", "))
	writeClassifiedError(w, http.StatusMethodNotAllowed, shared_errors.Structural(
		shared_errors.CodeFieldValueInvalid,
		"method not allowed",
		nil,
	))
}

// writeClassifiedError serialises a project-classified error into
// the wire envelope the source HTTPTransport understands.
func writeClassifiedError(w http.ResponseWriter, status int, err error) {
	cat := categoryString(err)
	code := shared_errors.CodeOf(err)
	msg := err.Error()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]interface{}{
		"error": map[string]string{
			"category": cat,
			"code":     code,
			"message":  msg,
		},
	})
}

// classifiedErrorStatus maps a project error category to an HTTP
// status code.
func classifiedErrorStatus(err error) int {
	switch {
	case shared_errors.Is(err, shared_errors.CategoryStructural):
		return http.StatusBadRequest
	case shared_errors.Is(err, shared_errors.CategoryAuthority):
		return http.StatusForbidden
	case shared_errors.Is(err, shared_errors.CategoryIntegrity):
		return http.StatusUnprocessableEntity
	case shared_errors.Is(err, shared_errors.CategoryOperational):
		return http.StatusServiceUnavailable
	case shared_errors.Is(err, shared_errors.CategoryIncident):
		return http.StatusServiceUnavailable
	default:
		return http.StatusInternalServerError
	}
}

func categoryString(err error) string {
	switch {
	case shared_errors.Is(err, shared_errors.CategoryStructural):
		return "structural"
	case shared_errors.Is(err, shared_errors.CategoryAuthority):
		return "authority"
	case shared_errors.Is(err, shared_errors.CategoryIntegrity):
		return "integrity"
	case shared_errors.Is(err, shared_errors.CategoryOperational):
		return "operational"
	case shared_errors.Is(err, shared_errors.CategoryIncident):
		return "incident"
	default:
		// Honour a sentinel "no error" case — should not happen on
		// the writeClassifiedError path but defend regardless.
		if errors.Is(err, nil) {
			return ""
		}
		return "unknown"
	}
}

// logSafe keeps a request-supplied identifier on one log line: a carriage
// return or newline inside it would otherwise let a caller forge a record
// in the daemon's log (CodeQL go/log-injection).
func logSafe(s string) string {
	return strings.NewReplacer("\n", " ", "\r", " ").Replace(s)
}
