// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"math/big"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/console"
	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
	"github.com/vault-genome/vaultgenome-core/internal/vault/trust"
)

// The console's listener (ADR 0039). A person's console reaches the
// authority here and nowhere else: mutual TLS 1.3, the server's certificate
// pinned by the pass, the person's key listed in console.dir/people.json. A
// check is answered with the state and the chip's evidence over the person's
// challenge, this listener's certificate and the state, verified on the
// person's computer. The journal is read from the daemon's own open log, so
// the services do not pause for it (ADR 0027 stays true of acpctl). Whatever
// a person changes goes on the audit chain before it takes effect.

const (
	consoleKeyName     = "console.tls_key"
	consoleJournalPage = 500
)

// consoleServer is the authority's daemon behind the door of its console.
type consoleServer struct {
	*consoleDoor
	stop      OperatorStopConfig
	sigPol    kms.SignaturePolicy
	genomeDir string
	mat       *materials
	api       *HTTPAPIServer
	queue     *JobQueue
	audit     *returnPathAudit
	started   time.Time

	// stopSerial is the highest serial of a stop list this server put in
	// force, from its audit log when it starts and from each list since: a
	// list in force that cannot be read is not taken for none.
	stopSerial atomic.Uint64

	moveMu    sync.Mutex // one move at a time
	movesDone map[string]bool
	cacheDir  string
}

// newConsoleServer loads or makes the listener's certificate and reads the
// people list. The daemon does not start on a listener it cannot serve.
func newConsoleServer(cfg Config, mat *materials, api *HTTPAPIServer, queue *JobQueue, audit *returnPathAudit, clock shared_time.Clock, logger *slog.Logger) (*consoleServer, error) {
	if audit == nil {
		return nil, errors.New("sagvd: console.listen_address needs the audit log (audit.log_path): what a person does goes on the record")
	}
	sigPol, err := cfg.Crypto.SignaturePolicy()
	if err != nil {
		return nil, fmt.Errorf("sagvd: crypto: %w", err)
	}
	s := &consoleServer{
		stop: cfg.OperatorStop, sigPol: sigPol, genomeDir: cfg.Genome.BundleDir,
		mat: mat, api: api, queue: queue, audit: audit, started: clock.Now(),
		movesDone: map[string]bool{}, cacheDir: filepath.Join(cfg.Console.Dir, "cache"),
	}
	if s.consoleDoor, err = newConsoleDoor(cfg.Console, s, clock, logger); err != nil {
		return nil, err
	}
	if s.cert, err = consoleTLSCertificate(cfg, mat, clock); err != nil {
		return nil, err
	}
	serial, err := s.stopsOnRecord()
	if err != nil {
		return nil, fmt.Errorf("sagvd: console: the stop lists on the audit log: %w", err)
	}
	s.stopSerial.Store(serial)
	return s, nil
}

// stopsOnRecord is the highest serial of a stop list the console put in
// force, as its actions on the audit log say: 0 when it put none. A log
// that cannot be read answers with its error: it does not say that no
// list was put in force.
func (s *consoleServer) stopsOnRecord() (uint64, error) {
	var highest uint64
	for i := s.audit.Base(); i < s.audit.Len(); i++ {
		evt, ok, err := s.audit.EventAt(i)
		if err != nil {
			return 0, err
		}
		if !ok {
			break
		}
		var p console.ActionPayload
		if evt.Kind != audit_event.KindConsoleAction || json.Unmarshal(evt.Payload, &p) != nil {
			continue
		}
		switch p.Action {
		case console.ActionStopReady, console.ActionStopSet, console.ActionStopLifted:
			highest = max(highest, p.Serial)
		}
	}
	return highest, nil
}

// consoleTLSCertificate reads the listener's certificate and key, or makes
// them on the first start: an Ed25519 key sealed to this host (ADR 0023) and
// a certificate the passes pin, so its identity outlives a restart.
func consoleTLSCertificate(cfg Config, mat *materials, clock shared_time.Clock) (tls.Certificate, error) {
	certPath := filepath.Join(cfg.Console.Dir, "tls.crt")
	keyPath := filepath.Join(cfg.Console.Dir, "tls.key")
	if _, err := os.Stat(certPath); err == nil {
		certPEM, err := os.ReadFile(certPath)
		if err != nil {
			return tls.Certificate{}, fmt.Errorf("sagvd: console certificate: %w", err)
		}
		keyPEM, err := readSecret(cfg.TEE, keyPath, 0, consoleKeyName)
		if err != nil {
			return tls.Certificate{}, err
		}
		pair, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return tls.Certificate{}, fmt.Errorf("sagvd: console certificate: %w", err)
		}
		return pair, nil
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("sagvd: console key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("sagvd: console certificate: %w", err)
	}
	now := clock.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial, Subject: pkix.Name{CommonName: console.ServerName}, DNSNames: []string{console.ServerName},
		NotBefore: now.Add(-time.Hour), NotAfter: now.AddDate(20, 0, 0),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("sagvd: console certificate: %w", err)
	}
	pkcs8, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("sagvd: console key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: pkcs8})
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	stored := keyPEM
	if kind, err := mat.SealerKind(); err == nil && kind != tee.SealerKindSimulated {
		sealer, err := mat.TEESealer()
		if err != nil {
			return tls.Certificate{}, fmt.Errorf("sagvd: console key: %w", err)
		}
		stored, err = tee.SealSecretWith(keyPEM, sealer, kind, mat.Provider, mat.Producer.Measurement(), consoleKeyName)
		if err != nil {
			return tls.Certificate{}, fmt.Errorf("sagvd: console key: %w", err)
		}
	}
	if err := writeConsoleFile(keyPath, stored, 0o600); err != nil {
		return tls.Certificate{}, err
	}
	if err := writeConsoleFile(certPath, certPEM, 0o644); err != nil {
		return tls.Certificate{}, err
	}
	return tls.X509KeyPair(certPEM, keyPEM)
}

// Start opens the door, and has the daemon behind it.
func (s *consoleServer) Start() error {
	mux := s.entrance()
	mux.HandleFunc("POST /v1/console/check", s.listed(console.RolePeer, s.handleCheck))
	mux.HandleFunc("GET /v1/console/journal", s.listed(console.RoleViewer, s.handleJournal))
	mux.HandleFunc("GET /v1/console/jobs/{id}", s.listed(console.RoleViewer, s.handleJob))
	mux.HandleFunc("POST /v1/console/restore-check", s.listed(console.RoleOperator, s.handleRestoreCheck))
	mux.HandleFunc("PUT /v1/console/stop", s.listed(console.RoleOwner, s.handleStop))
	mux.HandleFunc("POST /v1/console/move", s.listed(console.RoleOwner, s.handleMove))
	mux.HandleFunc("PUT /v1/console/incoming/{name}", s.listed(console.RolePeer, s.handleIncoming))
	return s.serve(mux)
}

// record implements consoleHouse: on the daemon's own open log.
func (s *consoleServer) record(p console.ActionPayload) error {
	return s.audit.emit(audit_event.KindConsoleAction, p)
}

// knows implements consoleHouse: the daemon knows nobody who has not joined.
func (s *consoleServer) knows(string) (console.Person, bool) { return console.Person{}, false }

// stopFor implements consoleHouse: the first owner's key becomes the operator
// key that signs the stop list. It was made on their computer and has never
// been anywhere else. A key file that is there and cannot be read is
// somebody's: nobody is given the stop over it.
func (s *consoleServer) stopFor(owner ed25519.PublicKey) func() error {
	if s.stop.PublicKeyPath == "" {
		return nil
	}
	if _, err := os.Stat(s.stop.PublicKeyPath); !errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	return func() error {
		pemKey, err := publicKeyPEM(owner)
		if err != nil {
			return err
		}
		return writeConsoleFile(s.stop.PublicKeyPath, pemKey, 0o644)
	}
}

func publicKeyPEM(pub ed25519.PublicKey) ([]byte, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, err
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}), nil
}

// handleCheck is the check: the state as it stands, and the chip's evidence
// over the person's challenge, this listener's certificate and that state.
func (s *consoleServer) handleCheck(w http.ResponseWriter, r *http.Request, p console.Person) {
	challenge, ok := decodeChallenge(w, r)
	if !ok {
		return
	}
	state, err := json.Marshal(s.buildState(p))
	if err != nil {
		consoleError(w, http.StatusInternalServerError, "state_unreadable", "the state could not be encoded")
		return
	}
	evidence, err := s.mat.Producer.Quote(console.BindingNonce(challenge, s.cert.Certificate[0], state))
	if err != nil {
		s.log.Error("sagvd console: the chip did not answer", "err", err.Error())
		consoleError(w, http.StatusServiceUnavailable, "chip_unavailable", "the chip did not answer")
		return
	}
	writeJSON(w, http.StatusOK, console.CheckResponse{State: state, Evidence: evidence})
}

func (s *consoleServer) buildState(p console.Person) console.State {
	st := console.State{
		Schema: console.StateSchema, At: s.clock.Now().UTC(), StartedAt: s.started.UTC(),
		Version: version, Commit: commit, Provider: string(s.mat.Provider),
		MeasurementHex: hex.EncodeToString(s.mat.Producer.Measurement()), You: p,
		QueueDepth: s.queue.Depth(), Genomes: s.bundles(),
	}
	s.mu.Lock()
	st.People = append(st.People, s.people...)
	s.mu.Unlock()
	st.Audit = console.AuditState{Events: s.audit.Len(), Base: s.audit.Base(), TipHex: s.audit.Tip(), KeyID: string(s.audit.KeyID())}
	st.Stop = s.stopState()
	if s.mat.Escrow != nil {
		if raw, err := escrow.PublicPEM(s.mat.Escrow.PublicKey()); err == nil {
			st.EscrowPublicKeyPEM = string(raw)
		}
	}
	return st
}

// stopState reads the stop list as Trust Admission will read it.
func (s *consoleServer) stopState() console.StopState {
	out := console.StopState{KeyID: s.stop.KeyID}
	if s.stop.PublicKeyPath == "" {
		return out
	}
	pub, err := loadSigningPublicKey(s.stop.PublicKeyPath)
	if errors.Is(err, fs.ErrNotExist) {
		return out
	}
	if err != nil {
		out.Error = err.Error()
		return out
	}
	out.HolderPublicKeyHex = hex.EncodeToString(pub.Bytes)
	list, raw, err := readOperatorStop(s.stop, s.sigPol)
	if err != nil {
		// The serial on the record: a list put in force, that cannot be
		// read now, is no first list.
		out.Error, out.Serial = err.Error(), s.stopSerial.Load()
		return out
	}
	out.Serial, out.StopAll, out.Reason, out.IssuedAt, out.List = list.Serial, list.StopAll, list.Reason, list.IssuedAt, raw
	return out
}

// bundles lists the sealed genomes, newest first.
func (s *consoleServer) bundles() []string {
	entries, err := os.ReadDir(s.genomeDir)
	if err != nil {
		return nil
	}
	type bundle struct {
		name string
		at   time.Time
	}
	var found []bundle
	for _, e := range entries {
		if !e.Type().IsRegular() || !strings.HasSuffix(e.Name(), ".genome") {
			continue
		}
		info, err := e.Info()
		if err != nil {
			continue
		}
		found = append(found, bundle{e.Name(), info.ModTime()})
	}
	sort.SliceStable(found, func(i, j int) bool { return found[i].at.After(found[j].at) })
	out := make([]string, 0, len(found))
	for _, b := range found {
		out = append(out, b.name)
	}
	return out
}

// handleJournal serves a run of the live segment: events as they were
// signed. from is an index of the whole log; older events are in closed
// segments, read with acpctl.
func (s *consoleServer) handleJournal(w http.ResponseWriter, r *http.Request, _ console.Person) {
	base, total := s.audit.Base(), s.audit.Len()
	from := base
	if v := r.URL.Query().Get("from"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			consoleError(w, http.StatusBadRequest, "from_invalid", "from must be a record's index")
			return
		}
		from = n
	}
	if from < base {
		from = base
	}
	page := console.JournalPage{Base: base, Total: total, From: from, Events: []audit_event.AuditEvent{}}
	for i := from; i < total && len(page.Events) < consoleJournalPage; i++ {
		evt, ok, err := s.audit.EventAt(i)
		if err != nil {
			consoleError(w, http.StatusInternalServerError, "journal_unread", "the journal could not be read")
			return
		}
		if !ok {
			break
		}
		page.Events = append(page.Events, evt)
	}
	writeJSON(w, http.StatusOK, page)
}

// handleJob shows a job without its model output.
func (s *consoleServer) handleJob(w http.ResponseWriter, r *http.Request, _ console.Person) {
	raw, ok := s.queue.GetRaw(r.PathValue("id"))
	if !ok {
		consoleError(w, http.StatusNotFound, "job_not_found", "no such job")
		return
	}
	var view JobView
	if err := json.Unmarshal(raw, &view); err != nil {
		consoleError(w, http.StatusInternalServerError, "job_unreadable", "the job could not be read")
		return
	}
	out := console.JobSummary{
		JobID: view.ID, RequestID: view.RequestID, Status: string(view.Status), State: view.State,
		SubmittedAt: view.SubmittedAt, StartedAt: view.StartedAt, CompletedAt: view.CompletedAt,
	}
	if view.Genome != nil {
		out.Bundle = view.Genome.Bundle
	}
	if view.Gate != nil {
		out.GateLevel, out.Fixtures = view.Gate.Level, view.Gate.Fixtures
	}
	if view.Error != nil {
		out.ErrorCode, out.ErrorMessage = view.Error.Code, view.Error.Message
	}
	writeJSON(w, http.StatusOK, out)
}

// handleRestoreCheck starts a gate job on the newest sealed genome, the same
// job the REST API takes, under the person's name.
func (s *consoleServer) handleRestoreCheck(w http.ResponseWriter, r *http.Request, p console.Person) {
	bundles := s.bundles()
	if len(bundles) == 0 {
		consoleError(w, http.StatusConflict, "no_genome", "there is no sealed model on this server yet")
		return
	}
	bundle := bundles[0]
	var req console.RestoreRequest
	if raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, consoleMaxBody)); err == nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, &req); err != nil {
			consoleError(w, http.StatusBadRequest, "decode_body", "not one JSON object of this request's shape")
			return
		}
	}
	if req.Bundle != "" {
		i := slices.Index(bundles, req.Bundle)
		if i < 0 {
			consoleError(w, http.StatusNotFound, "no_genome", "this sealed model is not on this server")
			return
		}
		bundle = bundles[i] // the name as this server's directory has it
	}
	ref := genomeRef{Bundle: bundle}
	keyFile := strings.TrimSuffix(bundle, ".genome") + ".key"
	if _, err := os.Stat(filepath.Join(s.genomeDir, keyFile)); err == nil {
		ref.KeyFile = keyFile
	}
	res, aerr := s.api.admit(submitRequest{Genome: ref, RequesterIdentity: "person:" + p.Name}, admitOptions{})
	if aerr != nil {
		consoleError(w, aerr.status, aerr.code, aerr.message)
		return
	}
	s.api.metrics.jobsSubmitted.Inc()
	writeJSON(w, http.StatusAccepted, console.RestoreResponse{JobID: res.jobID, RequestID: res.requestID, Bundle: bundle})
}

// handleStop takes a stop list the holder signed on their own computer: the
// daemon verifies it under the operator key, puts the change on the record,
// and writes it where Trust Admission reads it at every job. The daemon
// cannot make such a list itself (ADR 0010).
func (s *consoleServer) handleStop(w http.ResponseWriter, r *http.Request, p console.Person) {
	raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, consoleMaxBody))
	if err != nil {
		consoleError(w, http.StatusBadRequest, "decode_body", "the list is too long")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	pub, err := loadSigningPublicKey(s.stop.PublicKeyPath)
	if err != nil {
		consoleError(w, http.StatusConflict, "stop_not_held", "nobody holds the emergency stop on this server yet")
		return
	}
	if err := s.sigPol.CheckAcceptedKey("operator key "+s.stop.KeyID, pub.Suite); err != nil {
		consoleError(w, http.StatusConflict, "stop_key_refused", err.Error())
		return
	}
	list, err := revocation.Parse(raw, pub, s.stop.KeyID)
	if err != nil {
		consoleError(w, http.StatusForbidden, "list_refused", "this list is not signed by the holder of the emergency stop")
		return
	}
	onRecord := s.stopSerial.Load()
	current := onRecord
	cur, err := loadOperatorStop(s.stop, s.sigPol)
	switch {
	case err == nil:
		current = max(current, cur.Serial)
	case onRecord > 0 || !errors.Is(err, fs.ErrNotExist):
		// Nothing is released while the list in force cannot be read
		// (ADR 0010); a list taken over it could be older than one its
		// readers went by, and would leave out what it revokes and removes.
		consoleError(w, http.StatusConflict, "list_unreadable", fmt.Sprintf("the stop list in force cannot be read, and nothing is released while it cannot: restore it, or sign the next with acpctl stop issue, its number above %d (%v)", onRecord, err))
		return
	}
	if list.Serial <= current {
		consoleError(w, http.StatusConflict, "list_old", fmt.Sprintf("this list's number %d is not newer than the one in force (%d)", list.Serial, current))
		return
	}
	done := stopAction(p, list, raw)
	if current == 0 && !list.StopAll {
		done.Action = console.ActionStopReady
	}
	if !s.onRecord(w, done) {
		return
	}
	// The record names the list now: so does the server, as a restart
	// reads it back.
	s.stopSerial.Store(max(s.stopSerial.Load(), list.Serial))
	if err := writeConsoleFile(s.stop.ListPath, raw, 0o644); err != nil {
		consoleError(w, http.StatusInternalServerError, "list_not_written", "the list could not be written")
		return
	}
	now := s.stopState()
	s.log.Info("sagvd console: the stop list changed", "person", logSafe(p.Name), "serial", now.Serial, "stop_all", now.StopAll)
	writeJSON(w, http.StatusOK, now)
}

// stopHolder implements consoleHouse: the operator key, once somebody holds
// it.
func (s *consoleServer) stopHolder() string { return stopHolderOf(s.stop) }

// newConsoleStopSource is the stop list where the console gives out the
// operator key: before the first owner has joined nobody holds the stop and
// nothing is refused for it. From the moment the key exists the rule is ADR
// 0010's: without a valid list nothing is released, and an older serial is
// refused.
func newConsoleStopSource(cfg OperatorStopConfig, pol kms.SignaturePolicy) trust.StopListSource {
	var (
		mu    sync.Mutex
		inner trust.StopListSource
	)
	return func() (revocation.List, error) {
		mu.Lock()
		defer mu.Unlock()
		if inner == nil {
			if _, err := os.Stat(cfg.PublicKeyPath); errors.Is(err, fs.ErrNotExist) {
				return revocation.List{}, nil
			}
			src, _, err := newOperatorStopSource(cfg, pol)
			if err != nil {
				return revocation.List{}, err
			}
			inner = src
		}
		return inner()
	}
}
