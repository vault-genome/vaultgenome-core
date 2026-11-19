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
// the shares the sentinel deals and destroys the keys the policy no
// longer has it keep, and the listener the sentinel asks for its word.
type custodianHost struct {
	keys   failover.CustodianKeys
	keeper *failover.Keeper
	server *http.Server
	ln     net.Listener
	served chan struct{}

	// floor is held by whatever changes this custodian's log, its keys
	// or its word, one thing at a time. left says the tending is over —
	// a trigger fired, or the watch was stopped: from then on the keeper
	// changes nothing, whatever it was waiting for.
	floor sync.Mutex
	left  bool
}

// errLeft is what the keeper is told once this custodian has left its
// shares.
var errLeft = errors.New("failover: this custodian has left the tending of its shares")

// acts is the keeper's Acts: one act at a time, and none once the
// custodian has left its shares.
func (h *custodianHost) acts(act func() error) error {
	h.floor.Lock()
	defer h.floor.Unlock()
	if h.left {
		return errLeft
	}
	return act()
}

// leave ends the tending: an act under way is let finish, and none is
// begun after it.
func (h *custodianHost) leave() {
	h.floor.Lock()
	defer h.floor.Unlock()
	h.left = true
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

// startCustodian builds the keeper over this host's keys and its audit
// log, and starts answering for its word. The keeper asks the standby
// what it holds whole before it destroys a key, no more often than
// askStandbyEvery: by the transport and the verifier a release to that
// standby uses. And it destroys nothing while the operator's stop list,
// read anew each time, stops everything or refuses that standby.
func startCustodian(cfg Config, clock shared_time.Clock, mat *materials, pol failover.Policy, custodianKeys failover.CustodianKeys, outbox string, primary tee.Verifier, askStandbyEvery time.Duration, logger *slog.Logger) (*custodianHost, error) {
	registry, err := loadVerifierRegistry(cfg.CrossCloud.VerifierRegistryPath, cfg.CrossCloud.InsecureSimulatedDestinations)
	if err != nil {
		return nil, err
	}
	standby, err := registry.Resolve(tee.Provider(pol.Standby.Kind))
	if err != nil {
		return nil, fmt.Errorf("failover: the policy's standby is %s, and this authority has no verifier for it: %w", pol.Standby.Kind, err)
	}
	transport, err := buildHTTPTransport(cfg.TEE, cfg.CrossCloud)
	if err != nil {
		return nil, err
	}
	sigPol, err := cfg.Crypto.SignaturePolicy()
	if err != nil {
		return nil, fmt.Errorf("failover: crypto: %w", err)
	}
	h := &custodianHost{keys: custodianKeys, served: make(chan struct{})}
	keeper, err := failover.NewKeeper(failover.KeeperConfig{
		Policy: pol, Outbox: outbox, CustodianKeys: custodianKeys, Primary: primary,
		SigningKeyID: mat.AuthoritySigningKeyID,
		SigningKey:   crypto.SuitePublicKey{Suite: mat.AuthoritySigningSuite, Bytes: mat.AuthoritySigningPublicKey},
		Sign: func(msg []byte) ([]byte, error) {
			return mat.Store.Sign(mat.AuthoritySigningKeyID, keys.PurposeSigningAuthority, msg)
		},
		Chip: mat.Producer, ChipKind: mat.Provider, Clock: clock, Log: logger,
		Standby: transport, StandbyVerifier: standby, AskStandbyEvery: askStandbyEvery,
		Stop: operatorStops(cfg.CrossCloud.OperatorStop, sigPol),
		Acts: h.acts,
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
	})
	if err != nil {
		return nil, err
	}
	h.keeper = keeper
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+sentinel.WordPath, h.word)
	h.server = &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 10 * time.Second, MaxHeaderBytes: 8 << 10}
	hc := cfg.CrossCloud.Custody
	if h.ln, err = net.Listen("tcp", hc.ListenAddress); err != nil {
		return nil, fmt.Errorf("failover: crosscloud.custody.listen_address %q: %w", hc.ListenAddress, err)
	}
	if hc.TLS.Enabled {
		pair, err := loadCustodianTLS(cfg.TEE, hc.TLS)
		if err != nil {
			_ = h.ln.Close()
			return nil, err
		}
		h.ln = tls.NewListener(h.ln, &tls.Config{Certificates: []tls.Certificate{pair}, MinVersion: tls.VersionTLS13})
	}
	go func() {
		defer close(h.served)
		if err := h.server.Serve(h.ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			logger.Error("the custodian's listener stopped", slog.String("err", err.Error()))
		}
	}()
	return h, nil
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

// word answers the sentinel: this custodian's word as it stands, or 404
// before it has one.
func (h *custodianHost) word(w http.ResponseWriter, _ *http.Request) {
	raw := h.keeper.Word()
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
	tending, stop := context.WithCancel(ctx)
	go h.tend(tending, poll, logger)
	t, err := w.Watch(ctx, poll, logger)
	stop()
	h.leave()
	return t, err
}

// tend tends the custodian's shares, a pass and then a poll's rest, until
// ctx ends. A pass that fails is said once and tried again at the next: a
// custodian that cannot record goes on with what it can.
func (h *custodianHost) tend(ctx context.Context, poll time.Duration, logger *slog.Logger) {
	trouble := ""
	for {
		err := h.keeper.Tend(ctx)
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
