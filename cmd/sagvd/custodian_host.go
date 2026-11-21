// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"sync"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sharekeys"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/hearing"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/kept"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// custodianHost is what `sagvd failover` is beside its watch when the
// operator's policy names this host a custodian (ADR 0042, decisions 4,
// 8 and 9): the keys its shares are encapsulated to, the keeper that takes
// the shares a sentinel deals and destroys the keys the policy no longer
// has it keep, the listener a sentinel asks for its word, and its hearing
// of the other custodians — it asks them whether they are there, at the
// endpoints the policy gives, and answers them at that listener.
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
	// its word, one thing at a time: an act of the keeper that tends, a
	// failover for as long as it is carried out, what the run records
	// after it, or what this custodian records of the others.
	floor sync.Mutex
	// hearing is how this custodian hears the others (decision 8). It asks
	// them from the moment it listens until it is closed — through a
	// failover too — and hears stops that asking and waits for the round
	// under way.
	hearing *hearing.Hearing
	hears   func()
	// current is the tending whose word the custodian answers with; nil
	// while there is none. primary is how tendPrimary last made the keeper
	// of the primary's chain, and tendsPrimary that it did: what a failover
	// builds a keeper of its own from (holding).
	mu           sync.Mutex
	current      *tending
	primary      failover.KeeperConfig
	tendsPrimary bool

	// kept is what this machine keeps of the re-dealings of its set, and
	// machines what verifies every machine the policy names — the reserve
	// with the custodians —, when the policy names a reserve; nil
	// otherwise (openRedealings). replacing is this machine as a member of
	// those re-dealings, when it tends the primary's chain (redeal).
	kept      *kept.Store
	machines  failover.MachineVerifiers
	replacing *failover.Replacements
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
	h, err := newCustodianHost(cfg, clock, mat, pol, custodianKeys, logger)
	if err != nil {
		return nil, err
	}
	if err := h.tendPrimary(outbox, primary, askStandbyEvery); err != nil {
		return nil, err
	}
	if err := h.redeal(); err != nil {
		return nil, err
	}
	if err := h.listen(); err != nil {
		return nil, err
	}
	return h, nil
}

// newCustodianHost is a custodian's host that tends nothing yet, answers
// nobody yet and asks nobody yet. Under a policy that names a reserve it
// opens what it keeps of the re-dealings of its set: every keeper of the
// host reads them.
func newCustodianHost(cfg Config, clock shared_time.Clock, mat *materials, pol failover.Policy, custodianKeys failover.CustodianKeys, logger *slog.Logger) (*custodianHost, error) {
	h := &custodianHost{cfg: cfg, clock: clock, mat: mat, pol: pol, logger: logger, keys: custodianKeys, served: make(chan struct{})}
	if err := h.openRedealings(); err != nil {
		return nil, err
	}
	return h, nil
}

// openRedealings opens, under a policy that names a reserve, where this
// machine keeps the re-dealings of its set — crosscloud.custody.
// redealings_dir, sealed to this host's TEE — and what verifies every
// machine the policy names: this authority's verifier registry, an entry
// for each kind of TEE among the custodians and the reserve.
func (h *custodianHost) openRedealings() error {
	if len(h.pol.Custody.Reserve) == 0 {
		return nil
	}
	dir := h.cfg.CrossCloud.Custody.RedealingsDir
	if dir == "" {
		return fmt.Errorf("failover: policy serial %d names a reserve: crosscloud.custody.redealings_dir required (a custodian keeps there what it says and is dealt when its set is dealt anew)", h.pol.Serial)
	}
	sealer, err := h.mat.TEESealer()
	if err != nil {
		return err
	}
	store, err := kept.Open(dir, sharekeys.Sealing{Sealer: sealer, Provider: h.mat.Provider, Measurement: h.mat.Producer.Measurement()})
	if err != nil {
		return fmt.Errorf("failover: crosscloud.custody.redealings_dir: %w", err)
	}
	anchors, err := verifierAnchors(h.cfg)
	if err != nil {
		return err
	}
	machines, err := h.pol.MachineVerifiers(anchors)
	if err != nil {
		return fmt.Errorf("%w (a machine of a re-dealing verifies the reports of every machine the policy names: this authority's verifier registry needs an entry of each kind of TEE among the custodians and the reserve)", err)
	}
	h.kept, h.machines = store, machines
	return nil
}

// redeal makes this machine, under a policy that names a reserve, a member
// of the re-dealings of its set (ADR 0042, decision 8): what it says there
// is under the key the policy names for it and its chip's report, what it
// holds is what the keeper of the primary's chain says, and what it keeps
// is in crosscloud.custody.redealings_dir. It answers the others at its
// listener. Nothing under a policy without a reserve.
func (h *custodianHost) redeal() error {
	if h.kept == nil {
		return nil
	}
	kc := h.keeperConfig()
	keeper := func() *failover.Keeper { return h.tendingNow().keeper }
	rs, err := failover.NewReplacements(failover.Replacing{
		Policy: h.pol, Machines: h.machines, SigningKeyID: kc.SigningKeyID, SigningKey: kc.SigningKey, Sign: kc.Sign,
		Chip: kc.Chip, ChipKind: kc.ChipKind, Store: h.kept,
		Holds:   func() ([]statement.Holding, error) { return keeper().Holdings() },
		Share:   func(keyID, sharing string) (keyshare.Share, error) { return keeper().ShareOf(keyID, sharing) },
		Sealed:  func(keyID string) (keyshare.Commitments, bool) { return keeper().Sealed(keyID) },
		Lineage: func() ([][]statement.Seat, []string) { return keeper().Lineage() },
		Journal: kc.Journal, Clock: h.clock,
	})
	if err != nil {
		return err
	}
	h.replacing = rs
	return nil
}

// errFloorTaken is what the hearing is told when this custodian's audit
// log is another's for longer than a moment.
var errFloorTaken = fmt.Errorf("%w: a failover is being carried out on it, and what this custodian hears of the others is recorded when the failover has let it go", hearing.ErrLater)

// floorWait is how long the hearing waits for the floor: a second, and no
// more than half the time between two of its rounds, so that waiting never
// keeps it from asking at its pace. An act of the keeper is over in less;
// a failover holds the floor for as long as its decision is open.
func (h *custodianHost) floorWait() time.Duration {
	return min(time.Second, h.hearing.Every()/2)
}

// whenTheFloorIsFree is the hearing's Acts. What this custodian records of
// the others it records when nothing else has its log, and it does not
// stand in line behind a failover: it goes on asking the others, and at a
// later round records what it has heard by then.
func (h *custodianHost) whenTheFloorIsFree(act func() error) error {
	const look = 2 * time.Millisecond
	for waited, wait := time.Duration(0), h.floorWait(); !h.floor.TryLock(); waited += look {
		if waited >= wait {
			return errFloorTaken
		}
		time.Sleep(look)
	}
	defer h.floor.Unlock()
	return act()
}

// hear builds this custodian's hearing of the others (ADR 0042, decision
// 8), and reads from its audit log what an earlier run held lost. The
// set, the threshold and how long a silent custodian goes before it is
// held lost are the policy's, and so is the pace: every custodian of a
// policy asks and answers at one. The questions go to the endpoints the
// policy gives, verified under crosscloud.custody.peer_ca. What it holds
// lost goes on its audit log, when the floor is free.
func (h *custodianHost) hear() error {
	me, err := h.pol.CustodianFor(h.mat.EscrowPublic, h.mat.AuthoritySigningKeyID)
	if err != nil {
		return err
	}
	if me == nil {
		return fmt.Errorf("failover: policy serial %d names no custodians: there is nobody for this host to hear", h.pol.Serial)
	}
	hc, err := h.pol.Hearing(*me, h.keys.Verifiers)
	if err != nil {
		return err
	}
	client, err := peerClient(h.cfg.CrossCloud.Custody)
	if err != nil {
		return err
	}
	kc := h.keeperConfig()
	hc.Sign, hc.Chip, hc.ChipKind = kc.Sign, kc.Chip, kc.ChipKind
	hc.Ask, hc.Clock, hc.Journal, hc.Acts, hc.Log = hearing.HTTP{Client: client}, h.clock, kc.Journal, h.whenTheFloorIsFree, h.logger
	h.hearing, err = hearing.New(hc)
	return err
}

// peerClient is the HTTP client this custodian asks the others with: the
// system's roots, or the bundle crosscloud.custody.peer_ca names. It
// shows no certificate of its own: a question is under its asker's
// signature. How long an answer is waited for is the hearing's to say,
// with each question.
func peerClient(hc CustodianHostConfig) (*http.Client, error) {
	transport := &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13}, MaxIdleConnsPerHost: 2, IdleConnTimeout: 90 * time.Second}
	if hc.PeerCA != "" {
		pemBytes, err := os.ReadFile(hc.PeerCA)
		if err != nil {
			return nil, fmt.Errorf("failover: crosscloud.custody.peer_ca: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pemBytes) {
			return nil, fmt.Errorf("failover: crosscloud.custody.peer_ca: %s holds no certificate", hc.PeerCA)
		}
		transport.TLSClientConfig.RootCAs = pool
	}
	return &http.Client{Transport: transport}, nil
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
	if err := h.take(kc); err != nil {
		return err
	}
	h.mu.Lock()
	h.primary, h.tendsPrimary = kc, true
	h.mu.Unlock()
	return nil
}

// holding is what this custodian holds between failovers, for a failover to
// hold the generation the standby names to (failover.Config.Held): a keeper
// of the primary's chain of its own, as tendPrimary last made one, on this
// host's keys — not the keeper that tends the shares, whose knowledge is
// its passes', and a pass may still be on its way when the watch ends. It
// opens no audit log of its own: the log is one handle's at a time, the
// failover's while it runs, and the failover has it read that log on before
// each thing it asks (failover.Holder.ReadOn). Nil when the host has not
// tended the primary's chain.
func (h *custodianHost) holding() (*failover.Keeper, error) {
	h.mu.Lock()
	kc, ok := h.primary, h.tendsPrimary
	h.mu.Unlock()
	if !ok {
		return nil, nil
	}
	kc.Journal = func(act func([]audit_event.AuditEvent, func(audit_event.Kind, []byte) error) error) error {
		return act(nil, nil)
	}
	return failover.NewKeeper(kc)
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

// listen starts answering at the address the custodian's configuration
// names — a sentinel for its word, the other custodians' questions — and
// starts asking the other custodians whether they are there. Nothing is
// listened on when its hearing of them cannot be built.
func (h *custodianHost) listen() error {
	if err := h.hear(); err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+sentinel.WordPath, h.word)
	mux.Handle("POST "+hearing.QuestionPath, h.hearing)
	if rs := h.replacing; rs != nil {
		// What it says in the re-dealings of its set: an offer for a key,
		// what its parcel holds and each statement of it, and how its set
		// came to be — asked by the other machines, and by the sentinel.
		mux.HandleFunc("POST "+failover.OfferPath, rs.ServeOffer)
		mux.HandleFunc("GET "+failover.ContentsPath, rs.ServeContents)
		mux.HandleFunc("GET "+failover.StatementPath, rs.ServeStatement)
		mux.HandleFunc("GET "+sentinel.LineagePath, rs.ServeLineage)
	}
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
	// It asks only once it answers: a custodian that hears the others and
	// cannot be heard would be held lost by them while it holds none.
	asking, stop := context.WithCancel(context.Background())
	asked := make(chan struct{})
	go func() {
		defer close(asked)
		h.hearing.Run(asking)
	}()
	h.hears = func() {
		stop()
		<-asked
	}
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

// Close stops asking the other custodians, and answering.
func (h *custodianHost) Close() {
	if h.hears != nil {
		h.hears()
	}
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
