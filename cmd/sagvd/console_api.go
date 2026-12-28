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
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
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
	consoleCertFile    = "tls.crt"
	consoleKeyFile     = "tls.key"
	consoleJournalPage = 500
)

// consoleServer is the authority's daemon behind the door of its console.
type consoleServer struct {
	*consoleDoor
	stop      *operatorStop // the daemon's one reader of the stop list
	genomeDir string
	mat       *materials
	api       *HTTPAPIServer
	queue     *JobQueue
	audit     *returnPathAudit
	started   time.Time

	moveMu    sync.Mutex // one move from here at a time
	away      atomic.Pointer[moveAway]
	movesDone map[string]bool
	// movesSince is set where the orders carried out before it may be in a
	// closed segment of the log: one issued earlier is not taken.
	movesSince time.Time
	cacheDir   string

	// keepMu is held while a file that has arrived gets its name. While one
	// arrives nothing waits for it: another server's move to this one, or
	// this one's to it.
	keepMu sync.Mutex

	// arriving are the files on their way here, each by what ends its way.
	arriveMu sync.Mutex
	arriving map[*http.ResponseController]bool
}

// newConsoleServer is the console of a daemon that shows cert (its own,
// consoleTLSCertificate): it reads the people list and the orders that were
// carried out. The daemon does not start on a listener it cannot serve.
func newConsoleServer(cfg Config, mat *materials, api *HTTPAPIServer, queue *JobQueue, audit *returnPathAudit, stop *operatorStop, cert tls.Certificate, clock shared_time.Clock, logger *slog.Logger) (*consoleServer, error) {
	if audit == nil {
		return nil, errors.New("sagvd: console.listen_address needs the audit log (audit.log_path): what a person does goes on the record")
	}
	s := &consoleServer{
		stop: stop, genomeDir: cfg.Genome.BundleDir,
		mat: mat, api: api, queue: queue, audit: audit, started: clock.Now(),
		movesDone: map[string]bool{}, cacheDir: filepath.Join(cfg.Console.Dir, "cache"), arriving: map[*http.ResponseController]bool{},
	}
	var err error
	if s.consoleDoor, err = newConsoleDoor(cfg.Console, s, clock, logger); err != nil {
		return nil, err
	}
	s.cert = cert
	if err := s.ordersOnRecord(); err != nil {
		return nil, fmt.Errorf("sagvd: console: the move orders on the audit log: %w", err)
	}
	s.dropPartFiles()
	return s, nil
}

// ordersOnRecord takes the orders this server carried out from its audit
// log: an order is good for one move, whether or not the server was started
// again after it. The log is read back as far as an order lives. The daemon
// is at work already: where the segment is closed while it is read, what was
// not read of it counts as closed.
func (s *consoleServer) ordersOnRecord() error {
	const life = console.MoveOrderMaxAge + console.MoveOrderSkew
	n, base, _ := s.audit.Head()
	for i := n - 1; i >= base; i-- {
		evt, ok, err := s.audit.EventAt(i)
		if err != nil {
			return err
		}
		if !ok {
			s.movesSince = s.clock.Now().Add(console.MoveOrderSkew)
			return nil
		}
		if s.started.Sub(evt.OccurredAt) > life {
			return nil
		}
		var p console.ActionPayload
		if evt.Kind == audit_event.KindConsoleAction && json.Unmarshal(evt.Payload, &p) == nil && p.Action == console.ActionMoveOrdered {
			s.movesDone[p.OrderID] = true
		}
		if i > 0 && i == base {
			s.movesSince = evt.OccurredAt.Add(console.MoveOrderSkew)
		}
	}
	return nil
}

// consoleCertificate reads the listener's certificate and its key: neither
// without the other, for the certificate alone is what everybody is shown.
func consoleCertificate(cfg Config) (tls.Certificate, error) {
	certPEM, err := os.ReadFile(filepath.Join(cfg.Console.Dir, consoleCertFile))
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("sagvd: console certificate: %w", err)
	}
	keyPEM, err := readSecret(cfg.TEE, filepath.Join(cfg.Console.Dir, consoleKeyFile), 0, consoleKeyName)
	if err != nil {
		return tls.Certificate{}, err
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("sagvd: console certificate: %w", err)
	}
	return pair, nil
}

// consoleTLSCertificate reads the listener's certificate and key, or makes
// them on the first start: an Ed25519 key sealed to this host (ADR 0023) and
// a certificate the passes pin, so its identity outlives a restart. By it
// this server's stop lists are named too, so it is read before the first of
// them is.
func consoleTLSCertificate(cfg Config, mat *materials, clock shared_time.Clock) (tls.Certificate, error) {
	if err := os.MkdirAll(cfg.Console.Dir, 0o700); err != nil {
		return tls.Certificate{}, fmt.Errorf("sagvd: console.dir: %w", err)
	}
	certPath := filepath.Join(cfg.Console.Dir, consoleCertFile)
	keyPath := filepath.Join(cfg.Console.Dir, consoleKeyFile)
	if _, err := os.Lstat(certPath); !errors.Is(err, fs.ErrNotExist) {
		// Where it is there and does not read, no other is made: every pass
		// pins this one.
		return consoleCertificate(cfg)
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
	mux.HandleFunc("PUT /v1/console/stop", s.listed(console.RoleOwner, s.takesStop(s.takeStop)))
	mux.HandleFunc("POST /v1/console/move", s.listed(console.RoleOwner, s.handleMove))
	mux.HandleFunc("PUT /v1/console/incoming/{name}", s.listed(console.RolePeer, s.handleIncoming))
	return s.serve(mux)
}

// record implements consoleHouse: on the daemon's own open log.
func (s *consoleServer) record(p console.ActionPayload) error {
	return s.audit.emit(audit_event.KindConsoleAction, s.stop.under(p))
}

// knows implements consoleHouse: the daemon knows nobody who has not joined.
func (s *consoleServer) knows(string) (console.Person, bool) { return console.Person{}, false }

// stopFor implements consoleHouse: the first owner's key becomes the operator
// key that signs the stop list. It was made on their computer and has never
// been anywhere else. A key file that is there and cannot be read is
// somebody's, and so is a stop whose holder the record names, or that has a
// list, here or on the record, or that an owner came in before: nobody is
// given it over any of these (operatorStop.unheld).
func (s *consoleServer) stopFor(owner ed25519.PublicKey) (give func()) {
	if _, held, err := s.stop.operator(); held || err != nil {
		return nil
	}
	return func() { s.stop.give(owner) }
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
		s.fault(w, http.StatusInternalServerError, "state_unreadable", "the state could not be encoded", err)
		return
	}
	evidence, err := s.mat.Producer.Quote(console.BindingNonce(challenge, s.cert.Certificate[0], state))
	if err != nil {
		s.fault(w, http.StatusServiceUnavailable, "chip_unavailable", "the chip did not answer", err)
		return
	}
	writeJSON(w, http.StatusOK, console.CheckResponse{State: state, Evidence: evidence})
}

func (s *consoleServer) buildState(p console.Person) console.State {
	genomes, read := s.bundles()
	st := console.State{
		Schema: console.StateSchema, At: s.clock.Now().UTC(), StartedAt: s.started.UTC(),
		Version: version, Commit: commit, Provider: string(s.mat.Provider),
		MeasurementHex: hex.EncodeToString(s.mat.Producer.Measurement()), You: p,
		QueueDepth: s.queue.Depth(), Genomes: genomes, GenomesUnread: !read,
	}
	for _, name := range st.Genomes {
		if s.keyless(name) {
			st.Keyless = append(st.Keyless, name)
		}
	}
	st.People = append(st.People, *s.people.Load()...)
	st.Audit.KeyID = string(s.audit.KeyID())
	st.Audit.Events, st.Audit.Base, st.Audit.TipHex = s.audit.Head()
	stop, unread := s.stop.read()
	st.Stop = s.stop.told(stop, unread)
	if unread != nil && s.faults.New("stop_unread", unread.Error(), s.clock.Now()) {
		s.log.Error("sagvd console: the operator's stop cannot be read, and nothing is released while it cannot", "err", unread.Error())
	}
	if s.mat.Escrow != nil {
		if raw, err := escrow.PublicPEM(s.mat.Escrow.PublicKey()); err == nil {
			st.EscrowPublicKeyPEM = string(raw)
		}
	}
	return st
}

// bundles lists the sealed genomes, newest first. False where the server
// cannot read what it keeps them in: nobody is told then that it has none.
func (s *consoleServer) bundles() (names []string, read bool) {
	if s.genomeDir == "" { // it keeps none
		return nil, true
	}
	entries, err := os.ReadDir(s.genomeDir)
	if err == nil {
		names, err = sealedAmong(entries)
	}
	if err != nil && s.faults.New("genomes_unread", err.Error(), s.clock.Now()) {
		s.log.Error("sagvd console: the sealed models here cannot be read", "err", err.Error())
	}
	return names, err == nil
}

// sealedAmong names the sealed genomes among the files of a directory, newest
// first. One that has gone since the directory was listed is none.
func sealedAmong(entries []os.DirEntry) ([]string, error) {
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
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, err
		}
		found = append(found, bundle{e.Name(), info.ModTime()})
	}
	sort.SliceStable(found, func(i, j int) bool { return found[i].at.After(found[j].at) })
	out := make([]string, 0, len(found))
	for _, b := range found {
		out = append(out, b.name)
	}
	return out, nil
}

// handleJournal serves a run of the live segment: events as they were
// signed. from is an index of the whole log; older events are in closed
// segments, read with acpctl.
func (s *consoleServer) handleJournal(w http.ResponseWriter, r *http.Request, _ console.Person) {
	total, base, _ := s.audit.Head()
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
			s.fault(w, http.StatusInternalServerError, "journal_unread", "the journal could not be read", err)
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
	raw, ok, err := s.queue.GetRaw(r.PathValue("id"))
	if err == nil && !ok {
		consoleError(w, http.StatusNotFound, "job_not_found", "no such job")
		return
	}
	var view JobView
	if err == nil {
		err = json.Unmarshal(raw, &view)
	}
	if err != nil {
		s.fault(w, http.StatusInternalServerError, "job_unreadable", "the job could not be read", err)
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
	bundles, read := s.bundles()
	if !read {
		consoleError(w, http.StatusInternalServerError, "state_unreadable", "the sealed models here cannot be read")
		return
	}
	// The newest that opens here (State.Newest).
	i := slices.IndexFunc(bundles, func(name string) bool { return !s.keyless(name) })
	if i < 0 {
		consoleError(w, http.StatusConflict, "no_genome", "there is no sealed model on this server yet that opens here")
		return
	}
	bundle := bundles[i]
	var req console.RestoreRequest
	if raw, err := io.ReadAll(http.MaxBytesReader(w, r.Body, consoleMaxBody)); err == nil && len(raw) > 0 {
		if err := json.Unmarshal(raw, &req); err != nil {
			consoleError(w, http.StatusBadRequest, "decode_body", "not one JSON object of this request's shape")
			return
		}
	}
	if req.Bundle != "" {
		if i = slices.Index(bundles, req.Bundle); i < 0 {
			consoleError(w, http.StatusNotFound, "no_genome", "this sealed model is not on this server")
			return
		}
		bundle = bundles[i] // the name as this server's directory has it
	}
	p, ok := s.admits(w, p.PublicKeyHex, console.RoleOperator)
	if !ok {
		return
	}
	ref := genomeRef{Bundle: bundle, KeyFile: s.keyFileOf(bundle)}
	res, aerr := s.api.admit(submitRequest{Genome: ref, RequesterIdentity: "person:" + p.Name}, admitOptions{})
	if aerr != nil {
		consoleError(w, aerr.status, aerr.code, shared_errors.ForPeer(aerr.why))
		return
	}
	s.api.metrics.jobsSubmitted.Inc()
	writeJSON(w, http.StatusAccepted, console.RestoreResponse{JobID: res.jobID, RequestID: res.requestID, Bundle: bundle})
}

// takeStop takes a stop list from its holder (operatorStop.bring): it is on
// the record, and in force, before its file is written where it is kept. A
// move of a model that the list stops ends before the holder is answered:
// nothing of it leaves this server after that (cutMove).
func (s *consoleServer) takeStop(p console.Person, raw []byte) (now console.StopState, refused *stopRefused) {
	s.mu.Lock()
	defer s.mu.Unlock()
	list, again, refused := s.stop.bring(p, raw, s.record)
	if refused != nil {
		return now, refused
	}
	s.cutMove(list)
	if err := s.stop.putBack(); err != nil {
		return now, &stopRefused{http.StatusInternalServerError, "list_not_written", "the list is on the record and in force on this server, and its file could not be written", err}
	}
	now = s.stop.state()
	if !again {
		s.log.Info("sagvd console: the stop list changed", "person", logSafe(p.Name), "serial", now.Serial, "stop_all", now.StopAll)
	}
	return now, nil
}

// stopHolder implements consoleHouse: the operator key, once somebody holds
// it.
func (s *consoleServer) stopHolder() (string, error) { return s.stop.holder() }
