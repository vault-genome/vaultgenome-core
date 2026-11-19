// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sharekeys"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// custodianHost is what `sagvd failover` is beside its watch when the
// operator's policy names this host a custodian (ADR 0042, decisions 4
// and 9): the keys its shares are encapsulated to, the keeper that takes
// the shares a sentinel deals and destroys the keys the policy no longer
// has it keep, and the listener a sentinel asks for its word.
//
// It tends one chain at a time. Before a failover, the primary's: the
// shares the primary's sentinel deals. After a failover whose restore was
// confirmed, under a policy that names the standby's own sentinel, the
// chain the standby continues (ADR 0041; ADR 0042, step 9a): the shares
// the standby's sentinel deals, with nothing destroyed.
type custodianHost struct {
	cfg    Config
	clock  shared_time.Clock
	mat    *materials
	pol    failover.Policy
	logger *slog.Logger
	keys   failover.CustodianKeys

	server *http.Server
	ln     net.Listener
	served chan struct{}

	// floor is held by whatever changes this custodian's log, its keys or
	// its word, one thing at a time: an act of the keeper that tends, or
	// what the run itself records after a failover.
	floor sync.Mutex
	// current is the tending whose word the custodian answers with; nil
	// while there is none.
	mu      sync.Mutex
	current *tending
}

// tending is one keeper of this host, and whether it has left its shares
// — a trigger fired, or its watch was stopped: from then on that keeper
// changes nothing, whatever it was waiting for. A keeper that comes after
// it has a gate of its own, so a pass of the first that is still on its
// way does nothing under the second's.
type tending struct {
	host   *custodianHost
	keeper *failover.Keeper
	left   bool // under host.floor
}

// errLeft is what a keeper is told once this custodian has left the
// shares that keeper tends.
var errLeft = errors.New("failover: this custodian has left the tending of its shares")

// acts is the keeper's Acts: one act at a time on this host, and none once
// the custodian has left this tending.
func (t *tending) acts(act func() error) error {
	t.host.floor.Lock()
	defer t.host.floor.Unlock()
	if t.left {
		return errLeft
	}
	return act()
}

// leave ends the tending: an act under way is let finish, and none is
// begun after it.
func (t *tending) leave() {
	t.host.floor.Lock()
	defer t.host.floor.Unlock()
	t.left = true
}

// tendingNow is the tending whose word is answered with.
func (h *custodianHost) tendingNow() *tending {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.current
}

// openCustodianKeys opens this host's keys as a custodian's: the
// directory crosscloud.custody.keys_dir names, with the escrow key of
// the policy — key_escrow_path — as its first key, and what verifies the
// reports of the custodians' chips, from this authority's verifier
// registry.
func openCustodianKeys(cfg Config, mat *materials, pol failover.Policy) (failover.CustodianKeys, error) {
	h := cfg.CrossCloud.Custody
	if h.KeysDir == "" || h.ListenAddress == "" {
		return failover.CustodianKeys{}, fmt.Errorf("failover: policy serial %d names custodians: crosscloud.custody.keys_dir and crosscloud.custody.listen_address required (a custodian keeps a key for each share, and answers the sentinel that asks what it holds)", pol.Serial)
	}
	sealer, err := mat.TEESealer()
	if err != nil {
		return failover.CustodianKeys{}, err
	}
	store, err := sharekeys.Open(h.KeysDir, sharekeys.Sealing{Sealer: sealer, Provider: mat.Provider, Measurement: mat.Producer.Measurement()}, cfg.EscrowKeyPath())
	if err != nil {
		return failover.CustodianKeys{}, fmt.Errorf("failover: crosscloud.custody.keys_dir: %w", err)
	}
	anchors, err := verifierAnchors(cfg)
	if err != nil {
		return failover.CustodianKeys{}, err
	}
	verifiers, err := pol.CustodianVerifiers(anchors)
	if err != nil {
		return failover.CustodianKeys{}, fmt.Errorf("%w (a custodian verifies the reports on the other custodians' words: this authority's verifier registry needs an entry of each custodian's TEE kind)", err)
	}
	return failover.CustodianKeys{Keys: store, Verifiers: verifiers}, nil
}

// startCustodian is a custodian between failovers: the keeper of the
// primary's chain over this host's keys and its audit log, and the
// listener that answers for its word. Nothing is listened on before the
// keeper stands.
func startCustodian(cfg Config, clock shared_time.Clock, mat *materials, pol failover.Policy, custodianKeys failover.CustodianKeys, outbox string, primary tee.Verifier, askStandbyEvery time.Duration, logger *slog.Logger) (*custodianHost, error) {
	h := newCustodianHost(cfg, clock, mat, pol, custodianKeys, logger)
	if err := h.tendPrimary(outbox, primary, askStandbyEvery); err != nil {
		return nil, err
	}
	if err := h.listen(); err != nil {
		return nil, err
	}
	return h, nil
}

// newCustodianHost is a custodian's host that tends nothing yet and
// answers nobody yet.
func newCustodianHost(cfg Config, clock shared_time.Clock, mat *materials, pol failover.Policy, custodianKeys failover.CustodianKeys, logger *slog.Logger) *custodianHost {
	return &custodianHost{cfg: cfg, clock: clock, mat: mat, pol: pol, logger: logger, keys: custodianKeys, served: make(chan struct{})}
}

// keeperConfig is what every keeper of this host has: the policy, its
// keys, the key it signs its word under, its chip, and its audit log.
func (h *custodianHost) keeperConfig() failover.KeeperConfig {
	cfg, clock, mat := h.cfg, h.clock, h.mat
	return failover.KeeperConfig{
		Policy: h.pol, CustodianKeys: h.keys,
		SigningKeyID: mat.AuthoritySigningKeyID,
		SigningKey:   crypto.SuitePublicKey{Suite: mat.AuthoritySigningSuite, Bytes: mat.AuthoritySigningPublicKey},
		Sign: func(msg []byte) ([]byte, error) {
			return mat.Store.Sign(mat.AuthoritySigningKeyID, keys.PurposeSigningAuthority, msg)
		},
		Chip: mat.Producer, ChipKind: mat.Provider, Clock: clock, Log: h.logger,
		// The log is opened, verified end to end, for each thing there is to
		// record, and closed again: other releases can run meanwhile.
		Journal: func(act func([]audit_event.AuditEvent, func(audit_event.Kind, []byte) error) error) error {
			xcc, err := LoadCrossCloudMaterials(cfg, clock)
			if err != nil {
				return err
			}
			defer func() { _ = xcc.Close() }()
			return act(xcc.AuditChain.Events(), func(kind audit_event.Kind, payload []byte) error {
				_, err := xcc.AuditEmitter.Emit(kind, payload, "", "", "")
				return err
			})
		},
	}
}

// tendPrimary makes this host the keeper of the primary's chain: outbox
// is its copy of the primary's outbox, and primary verifies the primary
// chip's reports when the policy pins it. The keeper asks the standby what
// it holds whole before it destroys a key, no more often than
// askStandbyEvery: by the transport and the verifier a release to that
// standby uses. And it destroys nothing while the operator's stop list,
// read anew each time, stops everything or refuses that standby.
func (h *custodianHost) tendPrimary(outbox string, primary tee.Verifier, askStandbyEvery time.Duration) error {
	registry, err := loadVerifierRegistry(h.cfg.CrossCloud.VerifierRegistryPath, h.cfg.CrossCloud.InsecureSimulatedDestinations)
	if err != nil {
		return err
	}
	standby, err := registry.Resolve(tee.Provider(h.pol.Standby.Kind))
	if err != nil {
		return fmt.Errorf("failover: the policy's standby is %s, and this authority has no verifier for it: %w", h.pol.Standby.Kind, err)
	}
	transport, err := buildHTTPTransport(h.cfg.TEE, h.cfg.CrossCloud)
	if err != nil {
		return err
	}
	sigPol, err := h.cfg.Crypto.SignaturePolicy()
	if err != nil {
		return fmt.Errorf("failover: crypto: %w", err)
	}
	kc := h.keeperConfig()
	kc.Outbox, kc.Primary = outbox, primary
	kc.Standby, kc.StandbyVerifier, kc.AskStandbyEvery = transport, standby, askStandbyEvery
	kc.Stop = operatorStops(h.cfg.CrossCloud.OperatorStop, sigPol)
	return h.take(kc)
}

// tendStandby makes this host the keeper of the chain the standby
// continues, once the standby's restore is confirmed: standbyOutbox is its
// copy of the standby's own outbox, and standbySentinel verifies the
// standby chip's reports on the records of the standby's sentinel. From
// then on the custodian answers that sentinel, and destroys no key.
func (h *custodianHost) tendStandby(standbyOutbox string, standbySentinel tee.Verifier) error {
	kc := h.keeperConfig()
	kc.Continued, kc.Outbox, kc.Primary = true, standbyOutbox, standbySentinel
	return h.take(kc)
}

// take builds a keeper behind a gate of its own and makes it the one whose
// word is answered with.
func (h *custodianHost) take(kc failover.KeeperConfig) error {
	t := &tending{host: h}
	kc.Acts = t.acts
	keeper, err := failover.NewKeeper(kc)
	if err != nil {
		return err
	}
	t.keeper = keeper
	h.mu.Lock()
	h.current = t
	h.mu.Unlock()
	return nil
}

// listen starts answering for the custodian's word at the address its
// configuration names.
func (h *custodianHost) listen() error {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+sentinel.WordPath, h.word)
	h.server = &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, MaxHeaderBytes: 8 << 10}
	hc := h.cfg.CrossCloud.Custody
	var err error
	if h.ln, err = net.Listen("tcp", hc.ListenAddress); err != nil {
		return fmt.Errorf("failover: crosscloud.custody.listen_address %q: %w", hc.ListenAddress, err)
	}
	if hc.TLS.Enabled {
		pair, err := loadCustodianTLS(h.cfg.TEE, hc.TLS)
		if err != nil {
			_ = h.ln.Close()
			return err
		}
		h.ln = tls.NewListener(h.ln, &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13})
	}
	logger := h.logger
	go func() {
		defer close(h.served)
		if err := h.server.Serve(h.ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("the custodian's listener stopped", slog.String("err", err.Error()))
		}
	}()
	return nil
}

// operatorStops says whether the operator's stop list stops everything or
// refuses a destination of that kind at that measurement, and why. The
// list is read, and verified under the pinned operator key, each time it
// is asked: a stop the operator issued since the custodian started counts.
func operatorStops(stop OperatorStopConfig, sigPol kms.SignaturePolicy) func(tee.Provider, []byte) (bool, string, error) {
	return func(kind tee.Provider, measurement []byte) (bool, string, error) {
		list, err := loadOperatorStop(stop, sigPol)
		if err != nil {
			return false, "", err
		}
		stopped, why := list.Denies(kind, measurement)
		return stopped, why, nil
	}
}

// loadCustodianTLS reads the certificate the custodian answers under; the
// key file may be sealed to this host (`sagvd seal-keys`, ADR 0023).
func loadCustodianTLS(teeCfg TEEConfig, cfg TLSConfig) (tls.Certificate, error) {
	certPEM, err := os.ReadFile(cfg.ServerCert)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("failover: crosscloud.custody.tls.server_cert: %w", err)
	}
	keyPEM, err := readSecret(teeCfg, cfg.ServerKey, 0, "crosscloud.custody.tls.server_key")
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("failover: crosscloud.custody.tls.server_key: %w", err)
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("failover: crosscloud.custody.tls: %w", err)
	}
	return pair, nil
}

// word answers the sentinel that asks: the word of the chain this
// custodian tends now, as it stands, or 404 before it has one. A word is
// addressed to one sentinel, so the primary's is no answer to the
// standby's: between a failover and its confirmed restore the standby's
// sentinel is given a word it does not take, and asks again.
func (h *custodianHost) word(w http.ResponseWriter, _ *http.Request) {
	var raw []byte
	if t := h.tendingNow(); t != nil {
		raw = t.keeper.Word()
	}
	if raw == nil {
		http.Error(w, "this custodian has no word yet", http.StatusNotFound)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(raw)
}

// Addr is the address the custodian answers at.
func (h *custodianHost) Addr() string { return h.ln.Addr().String() }

// Close stops answering.
func (h *custodianHost) Close() {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = h.server.Shutdown(ctx)
	<-h.served
}

// watch is the custodian's watch. It looks at the outbox for a trigger at
// every poll, as the one release authority does, and nothing else stands
// in that line: the tending of its shares goes on beside it. So what the
// tending waits for from outside — the standby's answer, the certificate
// of a chip seen for the first time — never keeps the custodian from
// seeing the primary fail. When the watch ends, on a trigger or because
// it was stopped, the tending is over: a question to the standby is
// dropped, an act under way is let finish, and a pass still waiting for
// something changes nothing when it comes.
func (h *custodianHost) watch(ctx context.Context, w *failover.Watcher, poll time.Duration, logger *slog.Logger) (*failover.Trigger, error) {
	t := h.tendingNow()
	tending, stop := context.WithCancel(ctx)
	go h.tend(tending, t, poll, logger)
	trig, err := w.Watch(ctx, poll, logger)
	stop()
	t.leave()
	return trig, err
}

// goOn tends the chain this host has taken up (tendStandby) until ctx
// ends or the returned function is called: that function ends the tending
// as a watch's end does, and returns when the pass under way is over.
func (h *custodianHost) goOn(ctx context.Context, poll time.Duration, logger *slog.Logger) (stop func()) {
	t := h.tendingNow()
	tending, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		h.tend(tending, t, poll, logger)
	}()
	return func() {
		cancel()
		t.leave()
		<-done
	}
}

// tend tends the custodian's shares, a pass and then a poll's rest, until
// ctx ends. A pass that fails is said once and tried again at the next: a
// custodian that cannot record goes on with what it can.
func (h *custodianHost) tend(ctx context.Context, t *tending, poll time.Duration, logger *slog.Logger) {
	trouble := ""
	for {
		err := t.keeper.Tend(ctx)
		switch {
		case ctx.Err() != nil:
			return
		case err == nil:
			trouble = ""
		case err.Error() != trouble:
			trouble = err.Error()
			logger.Error("the custodian could not tend its shares; it will try again", slog.String("err", trouble))
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(poll):
		}
	}
}
