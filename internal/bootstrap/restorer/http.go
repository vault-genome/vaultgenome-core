// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package restorer

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strings"

	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/receipt"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
)

// Routes returns the Restorer's endpoints, for the daemon's API listener
// (TLS, and mTLS or bearer beyond loopback):
//
//	GET  /v1/genome/restores           — every restore's record
//	GET  /v1/genome/receipt?key_id=ID  — a completed restore's signed receipt
//	POST /v1/genome/bundles            — a sealed bundle, into BundleDir
//	GET  /v1/genome/outbox?name=FILE   — one of the sentinel's records or
//	                                     shares files that BundleDir holds,
//	                                     as it stands: for a custodian whose
//	                                     own copy of the outbox is behind
//	                                     (ADR 0042, decision 6). They
//	                                     authenticate themselves; no bundle
//	                                     is served. With &sha256=DIGEST: a
//	                                     word of the sentinel's this
//	                                     destination named in a handshake,
//	                                     the file of that digest, for as
//	                                     long as it is kept (Words).
//
// With a bearer token set, every request must carry it.
//
// A receipt there is none of is answered with the classified envelope of
// the destination's cross-cloud endpoints, and the restore's record beside
// it: 409 operational/restore_in_progress while the restore runs, 422
// integrity/restore_failed once it has failed, 404
// operational/key_not_released for a key no release brought here.
//
// At a server of a fleet the receipt says that the restore stands. Once the
// decisions its key came under have ended with the server not gone on from
// it, it is one to be closed, and nobody is told of it, nor of one that
// failed: the answer is 404 from that end on, and a custodian that asks
// under a newer decision waits for the restore done under it. The receipt
// of a restore the server went on from is given still when the server takes
// the move of the turn after (Config.Earlier).
func (r *Restorer) Routes(bearerToken string) map[string]http.HandlerFunc {
	guardMethod := func(method string, next http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, req *http.Request) {
			if req.Method != method {
				w.Header().Set("Allow", method)
				writeError(w, http.StatusMethodNotAllowed, "method not allowed")
				return
			}
			if bearerToken != "" {
				got, ok := strings.CutPrefix(req.Header.Get("Authorization"), "Bearer ")
				if !ok || subtle.ConstantTimeCompare([]byte(got), []byte(bearerToken)) != 1 {
					writeError(w, http.StatusUnauthorized, "bearer token missing or invalid")
					return
				}
			}
			next(w, req)
		}
	}
	guard := func(next http.HandlerFunc) http.HandlerFunc { return guardMethod(http.MethodGet, next) }
	return map[string]http.HandlerFunc{
		"/v1/genome/bundles": guardMethod(http.MethodPost, r.receiveBundle),
		"/v1/genome/restores": guard(func(w http.ResponseWriter, _ *http.Request) {
			recs := r.Records()
			for i := range recs {
				recs[i] = recs[i].onTheWire()
			}
			writeJSON(w, http.StatusOK, map[string]any{"restores": recs})
		}),
		"/v1/genome/outbox": guard(func(w http.ResponseWriter, req *http.Request) {
			name := req.URL.Query().Get("name")
			if !sentinel.IsPublicFile(name) {
				writeError(w, http.StatusBadRequest, "name must be a seal record, a shares file, the heartbeat, the compromise report or the lineage of an outbox")
				return
			}
			// A word of the sentinel's this destination named in a handshake
			// is asked for by its digest (ADR 0042, decision 6), and given as
			// it was named for as long as it is kept, also when the copy has
			// moved on to a later one.
			sum := req.URL.Query().Get("sha256")
			if named, ok := r.NamedWord(name, sum); ok && sum != "" {
				w.Header().Set("Content-Type", "application/octet-stream")
				_, _ = w.Write(named)
				return
			}
			raw, err := sentinel.ReadPublicFile(r.cfg.BundleDir, name)
			switch {
			case errors.Is(err, sentinel.ErrAbsent):
				writeError(w, http.StatusNotFound, "this destination holds no "+name)
			case err != nil:
				r.fault("genome outbox: cannot read", err, slog.String("file", logSafe(name)))
				writeError(w, http.StatusInternalServerError, "cannot read "+name)
			case sum != "" && sha256Hex(raw) != sum:
				writeError(w, http.StatusNotFound, "this destination holds no "+name+" of that digest")
			default:
				w.Header().Set("Content-Type", "application/octet-stream")
				_, _ = w.Write(raw)
			}
		}),
		"/v1/genome/receipt": guard(func(w http.ResponseWriter, req *http.Request) {
			kid := req.URL.Query().Get("key_id")
			if kid == "" {
				writeError(w, http.StatusBadRequest, "key_id required")
				return
			}
			signed, rec, ok := r.Receipt(kid)
			rec = rec.onTheWire()
			ended := r.ended(rec)
			var err error
			switch {
			case !ok && r.cfg.Earlier != nil:
				signed, ok, err = r.cfg.Earlier(kid)
			case ended && r.cfg.WentOn != nil:
				ok, err = r.cfg.WentOn()
			}
			switch {
			case err != nil:
				// No word on the restore: whoever asks, asks again.
				r.fault("whether a restore here stands cannot be told", err, slog.String("key_id", logSafe(kid)))
				writeError(w, http.StatusInternalServerError, "cannot tell whether the restore of key "+kid+" stands")
			case !ok && ended:
				writeNoReceipt(w, http.StatusNotFound, shared_errors.CategoryOperational, receipt.CodeKeyNotReleased,
					"the decisions key "+kid+" was released to this destination under have ended, and it did not go on from the restore: it closes it, and restores the key anew once it is released again", nil)
			case !ok:
				writeNoReceipt(w, http.StatusNotFound, shared_errors.CategoryOperational, receipt.CodeKeyNotReleased,
					"no key "+kid+" was released to this destination", nil)
			case signed.Receipt == nil && rec.State == StateFailed:
				// Final: asking again will not bring a receipt. A source believes
				// that on the TEE's word beside it, and on nothing else.
				failed, _ := r.Failure(kid)
				writeNoReceiptWith(w, http.StatusUnprocessableEntity, shared_errors.CategoryIntegrity, receipt.CodeRestoreFailed,
					"restore failed: "+rec.Error, &rec, &failed)
			case signed.Receipt == nil:
				writeNoReceipt(w, http.StatusConflict, shared_errors.CategoryOperational, receipt.CodeRestoreInProgress,
					"restore not complete", &rec)
			default:
				writeJSON(w, http.StatusOK, signed)
			}
		}),
	}
}

// fault tells this host's log what a question at its door came to nothing for,
// where the reason is the host's own. The custodians ask again and again: it is
// said the first few times, and then once a minute (trouble.Kinds).
func (r *Restorer) fault(line string, err error, about ...any) {
	if r.faults.New(line, err.Error(), r.cfg.Clock.Now()) {
		r.log.Error(line, append(about, slog.String("err", logSafe(err.Error())))...)
	}
}

// receiveBundle takes a sealed bundle into BundleDir (ADR 0036) through
// bundle.Store, which owns bundle files: at most MaxBundleBytes, the v3
// header checked, stored as <sha256>.genome by a rename, one bundle per
// key. The key comes only from a release, and the receipt names the
// bundle's SHA-256, which the source holds to its own (ADR 0011): a
// bundle swapped on the way is caught there.
func (r *Restorer) receiveBundle(w http.ResponseWriter, req *http.Request) {
	max := r.cfg.MaxBundleBytes
	if req.ContentLength > max {
		writeError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("a bundle of %d bytes exceeds the %d this destination takes", req.ContentLength, max))
		return
	}
	// The body is read before anything is ordered, within the time the
	// server gives its answer — an upload past it gets none —, so an upload
	// that comes slowly holds no other: only the look for another bundle of
	// the key and the rename are taken one at a time (finding A8-6). The
	// deadline is by the system's clock, as the runtime holds a connection
	// to it.
	if err := http.NewResponseController(w).SetReadDeadline(shared_time.NewSystemClock().Now().Add(r.cfg.BodyReadTimeout)); err != nil && !errors.Is(err, http.ErrNotSupported) {
		r.fault("genome bundle: cannot bound the time it may take to come", err)
		writeError(w, http.StatusInternalServerError, "cannot bound the time the bundle may take")
		return
	}
	staged, err := bundle.Stage(r.cfg.BundleDir, req.Body, max)
	var stored bundle.Stored
	if err == nil {
		r.uploadMu.Lock()
		stored, err = staged.Commit()
		r.uploadMu.Unlock()
	}
	var taken *bundle.KeyTakenError
	switch {
	case errors.Is(err, os.ErrDeadlineExceeded):
		writeError(w, http.StatusRequestTimeout, fmt.Sprintf("the bundle did not come within %s", r.cfg.BodyReadTimeout))
		return
	case errors.Is(err, bundle.ErrStoreCut):
		writeError(w, http.StatusBadRequest, "the bundle did not arrive whole")
		return
	case errors.Is(err, bundle.ErrStoreTooLarge):
		writeError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("the bundle exceeds the %d bytes this destination takes", max))
		return
	case errors.Is(err, bundle.ErrStoreEmpty):
		writeError(w, http.StatusBadRequest, "empty body: a sealed .genome bundle is expected")
		return
	case errors.Is(err, bundle.ErrStoreNotBundle):
		writeError(w, http.StatusBadRequest, "not a v3 genome bundle")
		return
	case errors.As(err, &taken):
		writeError(w, http.StatusConflict, fmt.Sprintf("another bundle for key %s is already here (%s)", taken.KeyID, taken.Existing))
		return
	case err != nil:
		r.fault("genome bundle: cannot store", err)
		writeError(w, http.StatusInternalServerError, "cannot store the bundle")
		return
	}
	if stored.AlreadyHere {
		writeJSON(w, http.StatusOK, map[string]any{"key_id": stored.KeyID, "bundle_sha256": stored.SHA256, "bytes": stored.Bytes, "already_here": true})
		return
	}
	r.log.Info("genome bundle received", slog.String("key_id", stored.KeyID), slog.String("bundle_sha256", stored.SHA256), slog.Int64("bytes", stored.Bytes))
	r.stir() // a key already released for this bundle is restored now
	writeJSON(w, http.StatusCreated, map[string]any{"key_id": stored.KeyID, "bundle_sha256": stored.SHA256, "bytes": stored.Bytes})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// writeNoReceipt answers a request for a receipt there is none of. The
// error is the classified envelope the source's transport reads — its
// category says whether asking again can help, its code says why — so a
// source reports a failed restore as a failed restore, not as whatever
// the HTTP status alone suggests. The restore's record, when there is
// one, goes beside it.
func writeNoReceipt(w http.ResponseWriter, status int, category shared_errors.Category, code, message string, rec *Record) {
	writeNoReceiptWith(w, status, category, code, message, rec, nil)
}

// writeNoReceiptWith is writeNoReceipt with the TEE's word that the restore
// failed beside the answer, when there is one.
func writeNoReceiptWith(w http.ResponseWriter, status int, category shared_errors.Category, code, message string, rec *Record, failed *receipt.SignedFailure) {
	body := map[string]any{"error": map[string]string{"category": category.String(), "code": code, "message": message}}
	if rec != nil {
		body["restore"] = rec
	}
	if failed != nil && len(failed.Failure) > 0 {
		body["failure"] = failed
	}
	writeJSON(w, status, body)
}

// logSafe keeps a name a request gave on one log line: a carriage return
// or a newline inside it would otherwise let a caller forge a record in
// this destination's log (CodeQL go/log-injection).
func logSafe(s string) string {
	return strings.NewReplacer("\n", " ", "\r", " ").Replace(s)
}
