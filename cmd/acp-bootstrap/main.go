// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/bootstrap/crosscloud"
	"github.com/vault-genome/vaultgenome-core/internal/bootstrap/restorer"
	"github.com/vault-genome/vaultgenome-core/internal/genome/receipt"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/awskms"
	"github.com/vault-genome/vaultgenome-core/internal/shared/buildinfo"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/idle"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/shared/vsock"
	"github.com/vault-genome/vaultgenome-core/internal/validation/equivalence"
	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// version / commit are populated at link time by the Makefile.
var (
	version = "0.0.0-dev"
	commit  = "none"
)

func main() {
	version, commit = buildinfo.Resolve(version, commit)
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "version", "--version", "-v":
			fips := crypto.FIPSStatus()
			fmt.Printf("acp-bootstrap %s (commit %s) fips140=%s module=%s enforced=%t\n", version, commit, fipsMode(fips), fips.Version, fips.Enforced)
			return
		case "help", "--help", "-h":
			printUsage()
			return
		case "identity":
			if failed("acp-bootstrap identity", runIdentity(os.Args[2:], os.Stdout)) {
				os.Exit(1)
			}
			return
		case "seal-keys":
			// The operator's AWS credentials, read here at startup, seal a
			// Nitro enclave's key files outside it (seal-keys -pcr0).
			creds := awskms.StaticCredentials{
				AccessKeyID:     os.Getenv("AWS_ACCESS_KEY_ID"),
				SecretAccessKey: os.Getenv("AWS_SECRET_ACCESS_KEY"),
				SessionToken:    os.Getenv("AWS_SESSION_TOKEN"),
			}
			if failed("acp-bootstrap seal-keys", runSealKeys(os.Args[2:], os.Stdout, os.Stderr, creds)) {
				os.Exit(1)
			}
			return
		}
	}
	if failed("acp-bootstrap", run(os.Args[1:])) {
		os.Exit(1)
	}
}

// failed says on the log why a command ended with an error. One that was
// asked for its help has printed it, and has not failed.
func failed(command string, err error) bool {
	if err == nil || errors.Is(err, flag.ErrHelp) {
		return false
	}
	slog.New(slog.NewJSONHandler(os.Stderr, nil)).Error(command+": terminated with error", "err", err.Error())
	return true
}

func printUsage() {
	fmt.Printf(`acp-bootstrap %s — destination daemon for Phase 4 cross-cloud restore

USAGE
    acp-bootstrap -config /path/to/config.json
    acp-bootstrap identity -config /path/to/config.json
    acp-bootstrap identity -config /path/to/config.json -fleet [-signature-suite SUITE]
    acp-bootstrap seal-keys -config /path/to/config.json
    acp-bootstrap version
    acp-bootstrap help

    identity prints, as JSON, what the source operator pins for this
    destination: TEE provider, measurement, and (simulated backend) the
    attestation public key. It opens no listener. With -fleet, on a server
    of a fleet (genome.ring), what the operator's failover policy pins the
    server by (acpctl failover issue --fleet-server identity=): its TEE,
    measurement, its sentinel's key, and the chip its reports name or, on
    EC2, the provider whose VLEK signs them.

CONFIG FORMAT
    JSON file with sections: http, tee, source_authority or custody, genome,
    health, log.
    See cmd/acp-bootstrap/config.go for the full schema. With genome.ring the
    machine is a server of the fleet the policy names: it keeps copies of the
    model's sealed states, and runs the model when the custodians move it here.

ENDPOINTS
    POST /v1/crosscloud/handshake — answer a signed handshake with a fresh
                                    X25519 key and Evidence that binds it
    POST /v1/crosscloud/token     — accept a signed key-release token whose
                                    DEKs are encapsulated to that key
    GET  /v1/genome/restores      — (genome section) every released
                                    genome's restore and where it stands
    GET  /v1/genome/receipt?key_id=ID
                                  — a completed restore's receipt, signed
                                    with this TEE's Evidence
    GET  /v1/crosscloud/custody   — (custody section) the custodians, where
                                    each key taken in shares stands, and
                                    the generations custodians refused
    POST /v1/crosscloud/refusal   — (custody section) count a custodian's
                                    signed refusal of the generation named
                                    in its handshake
    POST /v1/crosscloud/holding   — (custody section) answer a custodian's
                                    signed question with the newest
                                    generation held whole, under this
                                    TEE's report
    GET  /v1/genome/outbox?name=FILE[&sha256=DIGEST]
                                  — (genome section) one of the sentinel's
                                    records or shares files held here; with
                                    a digest, the word of the sentinel's
                                    that this destination named under it
    POST /v1/genome/bundles       — (genome section) take a sealed bundle
                                    ahead of its key
    POST /v1/crosscloud/statement — (genome.ring) answer a custodian, or
                                    another server of the fleet, with what
                                    this server holds and is, signed under
                                    its sentinel's key and its TEE's report
    POST /v1/fleet/copy           — (genome.ring) give one whom the policy
                                    names a file of the chains kept here

REFERENCES
    ADR 0006 — Cross-Cloud KMS-Mediated Restore
    ADR 0009 — X25519 KEM for cross-cloud DEK delivery
    ADR 0044 — A fleet and a rule: the ring
    ADR 0045 — The stop halts the ring
    docs/operator/06_cross_cloud_restore.md
`, version)
}

func run(args []string) error {
	fs := flag.NewFlagSet("acp-bootstrap", flag.ContinueOnError)
	var configPath string
	fs.StringVar(&configPath, "config", "", "path to JSON config file (required)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if configPath == "" {
		return errors.New("acp-bootstrap: -config is required (see acp-bootstrap help)")
	}

	cfg, err := LoadConfigFile(configPath)
	if err != nil {
		return err
	}
	if err := cfg.Validate(); err != nil {
		return fmt.Errorf("acp-bootstrap: config validation: %w", err)
	}
	logger := buildLogger(cfg.Log)
	if cfg.Log.VsockPort != 0 {
		// In a production-mode Nitro enclave no one reads stderr: the log,
		// and the reason a start fails, go to the parent (ADR 0036).
		w, err := logToParent(cfg.Log.VsockPort)
		if err != nil {
			return err
		}
		defer func() { _ = w.Close() }()
		logger = buildLoggerTo(cfg.Log, w)
	}
	if err := runDaemon(cfg, logger); err != nil {
		if cfg.Log.VsockPort != 0 {
			logger.Error("acp-bootstrap: terminated with error", "err", err.Error())
		}
		return err
	}
	return nil
}

// runDaemon takes the key files in when the parent hands them over,
// resolves the secrets, builds the daemon and serves until a signal.
func runDaemon(cfg Config, logger *slog.Logger) error {
	if cfg.TEE.SecretFilesVsockPort != 0 {
		if err := fetchSecretFiles(cfg); err != nil {
			return err
		}
		logger.Info("acp-bootstrap: the key files came from the parent", "secret_files_vsock_port", cfg.TEE.SecretFilesVsockPort, "files", len(secretFiles(cfg)))
	}
	if err := cfg.ResolveSecrets(); err != nil {
		return err
	}
	d, err := newDaemon(cfg, logger)
	if err != nil {
		return err
	}
	ctx, cancel := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer cancel()
	return d.serve(ctx)
}

// daemon is a fully wired acp-bootstrap: receiver, keystore and bound
// listeners. newDaemon does everything that can fail on bad
// configuration, so a misconfigured daemon exits before it accepts a
// single connection; serve only serves.
type daemon struct {
	log      *slog.Logger
	receiver *crosscloud.Receiver
	keystore *keys.InMemoryStore
	restorer *restorer.Restorer // nil unless genome restore is configured
	// fleet is a server of a fleet's: its view of the ring, the receiving of
	// each turn's move, its copies (nil unless genome.ring is configured).
	fleet *fleetSide

	api      *http.Server
	apiLn    net.Listener
	health   *http.Server
	healthLn net.Listener
}

func newDaemon(cfg Config, logger *slog.Logger) (*daemon, error) {
	clock := shared_time.NewSystemClock()

	kind, err := tee.ParseProvider(cfg.TEE.Provider)
	if err != nil {
		return nil, fmt.Errorf("acp-bootstrap: tee.provider: %w", err)
	}
	if cfg.TEE.AutoResolvedFrom != "" {
		logger.Info("acp-bootstrap tee.provider auto: the family is the kernel's to say",
			"tsm_provider", cfg.TEE.AutoResolvedFrom, "tee_provider", cfg.TEE.Provider)
	}
	producer, err := buildTEEProducer(cfg.TEE)
	if err != nil {
		return nil, err
	}
	sigPol, err := cfg.Crypto.SignaturePolicy()
	if err != nil {
		return nil, fmt.Errorf("acp-bootstrap: crypto: %w", err)
	}
	// One authority's key, or the custodians of the operator's policy.
	var (
		sourceResolver keys.Resolver
		custody        *crosscloud.Custody
		policy         failover.Policy
	)
	if cfg.Custody.Enabled() {
		policy, sourceResolver, custody, err = loadCustody(cfg.Custody, sigPol, kind, producer.Measurement(), clock)
	} else {
		sourceResolver, err = loadSourceAuthorityResolver(cfg.SourceAuthority, sigPol, clock)
	}
	if err != nil {
		return nil, err
	}
	// A server of a fleet takes each turn's move with a receiver and a
	// restorer of their own; a destination of one standby with one of each.
	switch {
	case policy.NamesFleet() && cfg.Genome.Ring == nil:
		return nil, fmt.Errorf("acp-bootstrap: custody.policy_path: policy serial %d names a fleet; genome.ring says which of its servers this is", policy.Serial)
	case cfg.Genome.Ring != nil && !policy.NamesFleet():
		return nil, errors.New("acp-bootstrap: genome.ring is a server's of a fleet, and the custody policy names none")
	case cfg.Genome.Ring != nil:
		return newFleetDaemon(cfg, logger, policy, sourceResolver, custody, producer, kind, clock)
	}

	// Unwrapped DEKs land here. Each is encapsulated with the X25519 KEM
	// to a key the Receiver generates per handshake and never writes out
	// (ADR 0009); there is no other way in.
	keystore := keys.NewInMemoryStore(clock)

	// With genome restore configured, a released genome key brings its
	// bundle up here, opened with the key where it lies (ADR 0011).
	var (
		rest     *restorer.Restorer
		receiver *crosscloud.Receiver
	)
	if cfg.Genome.Enabled() {
		rest, err = restorer.New(restorer.Config{
			BundleDir:  cfg.Genome.BundleDir,
			RestoreDir: cfg.Genome.RestoreDir,
			Keys:       keystore,
			Erase:      keystore.EraseSealing,
			TEE:        producer,
			Kind:       kind,
			Logger:     logger,
			Clock:      clock,
			Rescan:     time.Duration(cfg.Genome.RescanSeconds) * time.Second,
			// Under custodians: the generation named and assembled under a
			// quarantine is one a failover may restore, sealed by its cutoff
			// (decision 6).
			Retention:      func() sentinel.Retention { return policy.Retention() },
			MaxBundleBytes: cfg.Genome.MaxBundleBytes,
			// A bundle comes within the time the server gives its answer, as
			// a handshake's body does, or it is not waited for.
			BodyReadTimeout: cfg.HTTP.WriteTimeout(),
			Gate:            gateConfig(cfg.Genome.Gate),
			AfterRestore:    afterRestoreConfig(cfg.Genome.AfterRestore),
			// The receipt of a key that came in shares names the shares
			// refused for it, as the receiver knows them when it is signed.
			RefusedShares: func(kid ids.KeyID) []receipt.RefusedShare { return receiver.Refused(kid) },
			LateReleases:  func(kid ids.KeyID) []receipt.Release { return receiver.Late(kid) },
		})
		if err != nil {
			return nil, fmt.Errorf("acp-bootstrap: genome: %w", err)
		}
	}
	suites, err := cfg.Crypto.Policy()
	if err != nil {
		return nil, fmt.Errorf("acp-bootstrap: crypto: %w", err)
	}
	rcfg := crosscloud.Config{
		SourceAuthorityKeys: sourceResolver,
		LocalTEE:            producer,
		Kind:                kind,
		Registrar:           keystore,
		Clock:               clock,
		Logger:              logger,
		Suites:              suites,
		Custody:             custody,
	}
	if rest != nil {
		rcfg.OnDelivery = rest.Delivered
		rcfg.OnLate = rest.LateCame
	}
	if custody != nil {
		// Which key this destination is assembling: the newest generation
		// its copy of the outbox holds whole, under the policy's sentinel
		// key (decision 6).
		sentinelKey, sentinelID := policy.Sentinel()
		custody.Assembling = func(setAside func(ids.KeyID) bool) (ids.KeyID, error) { return rest.Assembling(sentinelKey, setAside) }
		// And which words of the sentinel's its copy holds: named in every
		// handshake under the same quote, so that a custodian whose own
		// copy is behind the sentinel's last word takes it from here, and
		// refuses nothing for want of reading it (decision 6).
		custody.Words = func() ([]kms.OutboxWord, error) { return rest.Words(sentinelKey) }
		// And what it answers a custodian that asks what it holds whole,
		// before that custodian destroys a key (decision 9): the same
		// generation, under the policy it stands under.
		custody.Whole = func() (sentinel.WholeGeneration, bool, error) { return rest.Whole(sentinelKey) }
		custody.PolicySerial, custody.PolicySHA256, custody.Sentinel = policy.Serial, hex.EncodeToString(policy.Digest()), sentinelID
		// And which set of custodians is in force, under a policy whose set
		// can change: the lineage the sentinel keeps beside its records, as
		// this copy of the outbox holds it, and the lineage a custodian
		// carries in its handshake, kept there before its set is heard
		// (decision 9).
		if custody.SetOf != nil {
			custody.Lineage = func() ([]byte, error) { return rest.Lineage(policy.Serial) }
			custody.KeepLineage = func(raw []byte) error { return rest.KeepLineage(policy.Serial, raw) }
		}
	}
	receiver, err = crosscloud.NewReceiver(rcfg)
	if err != nil {
		return nil, err
	}
	handler, err := crosscloud.NewHTTPHandler(crosscloud.HTTPHandlerConfig{
		Receiver:    receiver,
		BearerToken: cfg.HTTP.BearerToken,
		Logger:      logger,
		// A handshake's body comes within the time the server gives its
		// answer, or it is not waited for.
		BodyReadTimeout: cfg.HTTP.WriteTimeout(),
	})
	if err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	for path, h := range handler.Routes() {
		mux.HandleFunc(path, h)
	}
	if rest != nil {
		for path, h := range rest.Routes(cfg.HTTP.BearerToken) {
			mux.HandleFunc(path, h)
		}
	}

	api, apiLn, err := buildHTTPServer(cfg.TEE, cfg.HTTP, mux, logger)
	if err != nil {
		return nil, err
	}
	d := &daemon{log: logger, receiver: receiver, keystore: keystore, restorer: rest, api: api, apiLn: apiLn}
	if err := d.listenHealth(cfg); err != nil {
		return nil, err
	}

	if kind == tee.ProviderSimulated {
		logger.Warn("SIMULATED TEE: no hardware isolation — its Evidence is signed by a key read from a file; development and tests only")
	}
	logger.Info("acp-bootstrap ready",
		"version", version,
		"commit", commit,
		"http_listen", apiLn.Addr().String(),
		"tls", cfg.HTTP.TLS.Enabled,
		"mtls", cfg.HTTP.TLS.ClientCAs != "",
		"bearer_token", cfg.HTTP.BearerToken != "",
		"tee_provider", string(kind),
		"measurement_hex", fmt.Sprintf("%x", producer.Measurement()),
		"source_authority_kid", cfg.SourceAuthority.KeyID,
		"custody", custodyWord(policy),
		"crypto_profile", string(receiver.Suites().Profile()),
		"kem_suites", receiver.Suites().SuiteIDs(),
		"genome_restore", rest != nil,
		"genome_gate", cfg.Genome.Gate != nil,
		"genome_after_restore", cfg.Genome.AfterRestore != nil,
		"genome_bundle_dir", cfg.Genome.BundleDir,
		"genome_restore_dir", cfg.Genome.RestoreDir,
	)
	return d, nil
}

// serve runs the listeners until ctx is cancelled or the API server
// fails, then shuts both down gracefully.
func (d *daemon) serve(ctx context.Context) error {
	errCh := make(chan error, 2)
	go func() { errCh <- d.api.Serve(d.apiLn) }()
	restoreCtx, stopRestorer := context.WithCancel(context.Background())
	restorerDone := make(chan struct{})
	switch {
	case d.restorer != nil:
		go func() { d.restorer.Run(restoreCtx); close(restorerDone) }()
	case d.fleet != nil:
		go func() { <-d.fleet.run(restoreCtx); close(restorerDone) }()
	default:
		close(restorerDone)
	}
	defer func() { stopRestorer(); <-restorerDone }()
	if d.health != nil {
		go func() {
			if err := d.health.Serve(d.healthLn); err != nil && !errors.Is(err, http.ErrServerClosed) {
				d.log.Warn("health server stopped", "err", err.Error())
			}
		}()
	}

	var serveErr error
	select {
	case <-ctx.Done():
		d.log.Info("shutdown signal received")
	case err := <-errCh:
		if err != nil && !errors.Is(err, http.ErrServerClosed) {
			serveErr = err
		}
	}

	shutdownCtx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := d.api.Shutdown(shutdownCtx); err != nil {
		d.log.Warn("http server shutdown error", "err", err.Error())
	}
	if d.health != nil {
		_ = d.health.Shutdown(shutdownCtx)
	}
	d.log.Info("acp-bootstrap stopped")
	return serveErr
}

// listenHealth binds the health port, when one is configured.
func (d *daemon) listenHealth(cfg Config) error {
	if cfg.Health.ListenAddress == "" {
		return nil
	}
	ln, err := net.Listen("tcp", cfg.Health.ListenAddress)
	if err != nil {
		_ = d.apiLn.Close()
		return fmt.Errorf("acp-bootstrap: bind health %s: %w", cfg.Health.ListenAddress, err)
	}
	d.health = &http.Server{ReadHeaderTimeout: 3 * time.Second, IdleTimeout: idle.Server, Handler: buildHealthMux()}
	d.healthLn = ln
	return nil
}

// newFleetDaemon is the daemon of a server of a fleet (ADR 0044): its API
// serves the receiving side of the turn its view of the ring shows.
func newFleetDaemon(cfg Config, logger *slog.Logger, policy failover.Policy, signers keys.Resolver, custody *crosscloud.Custody,
	producer tee.Producer, kind tee.Provider, clock shared_time.Clock) (*daemon, error) {
	keystore := keys.NewInMemoryStore(clock)
	suites, err := cfg.Crypto.Policy()
	if err != nil {
		return nil, fmt.Errorf("acp-bootstrap: crypto: %w", err)
	}
	side, err := newFleetSide(cfg, policy, signers, custody, keystore, producer, kind, suites, clock, logger)
	if err != nil {
		return nil, err
	}
	api, apiLn, err := buildHTTPServer(cfg.TEE, cfg.HTTP, side.receive, logger)
	if err != nil {
		side.receive.Close()
		return nil, err
	}
	d := &daemon{log: logger, keystore: keystore, fleet: side, api: api, apiLn: apiLn}
	if err := d.listenHealth(cfg); err != nil {
		side.receive.Close()
		return nil, err
	}
	if kind == tee.ProviderSimulated {
		logger.Warn("SIMULATED TEE: no hardware isolation — its Evidence is signed by a key read from a file; development and tests only")
	}
	turn, primary := side.receive.Taking()
	logger.Info("acp-bootstrap ready: a server of a fleet",
		"version", version,
		"commit", commit,
		"http_listen", apiLn.Addr().String(),
		"tls", cfg.HTTP.TLS.Enabled,
		"tee_provider", string(kind),
		"measurement_hex", fmt.Sprintf("%x", producer.Measurement()),
		"custody", custodyWord(policy),
		"fleet_server", side.server,
		"turn_taken", turn,
		"its_primary", primary,
		"chains_dir", cfg.Genome.Ring.ChainsDir,
		"restore_dir", cfg.Genome.RestoreDir,
	)
	return d, nil
}

// gateConfig turns the genome.gate section into the restorer's gate.
func gateConfig(g *GateConfig) *restorer.GateConfig {
	if g == nil {
		return nil
	}
	timeout := 1800 * time.Second
	if g.TimeoutSeconds > 0 {
		timeout = time.Duration(g.TimeoutSeconds) * time.Second
	}
	return &restorer.GateConfig{
		Command:     g.Command,
		Env:         g.Env,
		Tolerance:   equivalence.Tolerance{Atol: g.Atol, Rtol: g.Rtol},
		MaxOutliers: g.MaxOutliers,
		Timeout:     timeout,
		Required:    g.Required,
	}
}

// afterRestoreConfig turns the genome.after_restore section into the
// restorer's command.
func afterRestoreConfig(a *AfterRestoreConfig) *restorer.AfterRestoreConfig {
	if a == nil {
		return nil
	}
	return &restorer.AfterRestoreConfig{Command: a.Command, Env: a.Env, Timeout: time.Duration(a.TimeoutSeconds) * time.Second}
}

// buildTEEProducer constructs the local TEE producer per cfg.Provider.
func buildTEEProducer(cfg TEEConfig) (tee.Producer, error) {
	provider := cfg.Provider
	if p, err := tee.ParseProvider(provider); err == nil {
		provider = string(p)
	}
	if provider == string(tee.ProviderAuto) {
		// The kernel names the family (ADR 0025).
		family, _, err := tee.ResolveAuto(cfg.TSMReportDir)
		if err != nil {
			return nil, fmt.Errorf("acp-bootstrap: tee.provider=auto: %w", err)
		}
		provider = string(family)
	}
	switch provider {
	case string(tee.ProviderGCPSEVSNP):
		return tee.NewGCPSEVProducer(tee.GCPSEVProducerConfig{TSMReportDir: cfg.TSMReportDir})
	case string(tee.ProviderAWSSEVSNP):
		return tee.NewAWSSEVSNPProducer(tee.AWSSEVSNPProducerConfig{SEV: tee.GCPSEVProducerConfig{TSMReportDir: cfg.TSMReportDir}})
	case string(tee.ProviderGCPTDX):
		return tee.NewGCPTDXProducer(tee.GCPTDXProducerConfig{TSMReportDir: cfg.TSMReportDir})
	case string(tee.ProviderGCPSEVSNPVTPM):
		var inter []byte
		if cfg.AKIntermediatesPath != "" {
			b, err := os.ReadFile(cfg.AKIntermediatesPath)
			if err != nil {
				return nil, fmt.Errorf("acp-bootstrap: read tee.ak_intermediates_path (%q): %w", cfg.AKIntermediatesPath, err)
			}
			inter = b
		}
		return tee.NewGCPSEVVTPMProducer(tee.GCPSEVVTPMProducerConfig{SEV: tee.GCPSEVProducerConfig{TSMReportDir: cfg.TSMReportDir},
			TPM2ToolsDir: cfg.TPM2ToolsDir, PCRs: cfg.VTPMQuotePCRs, IntermediatesPEM: inter})
	case string(tee.ProviderAzureSEVSNP):
		return tee.NewAzureSEVSNPProducer(tee.AzureSEVSNPProducerConfig{TPM2ToolsDir: cfg.TPM2ToolsDir, AKHandle: cfg.AKHandle, PCRs: cfg.VTPMQuotePCRs})
	case string(tee.ProviderAzureCGPU):
		return tee.NewAzureCGPUProducer(tee.AzureCGPUProducerConfig{GPUAttestCommand: cfg.GPUAttestCommand, TPM2ToolsDir: cfg.TPM2ToolsDir, AKHandle: cfg.AKHandle, PCRs: cfg.VTPMQuotePCRs})
	case string(tee.ProviderAWSNitro):
		// The NSM device; the producer attests itself before it serves.
		return tee.NewAWSNitroProducer(tee.AWSNitroProducerConfig{})
	case string(tee.ProviderSimulated):
		seed, err := readExactly(cfg.SeedPath, crypto.Ed25519SeedSize, "tee.seed_path")
		if err != nil {
			return nil, err
		}
		return tee.NewSimulated([]byte(cfg.WorkloadDescriptor), seed)
	default:
		return nil, fmt.Errorf("acp-bootstrap: tee.provider %q is not available in this build (supported: %v)", cfg.Provider, supportedProviders)
	}
}

// custodyWord says, for the log, whom this destination takes a genome
// key from.
func custodyWord(p failover.Policy) string {
	if p.Custody == nil {
		return "none: one authority releases whole keys"
	}
	return fmt.Sprintf("%d of %d custodians, failover policy serial %d", p.Custody.Threshold, len(p.Custody.Custodians), p.Serial)
}

// custodianKeys resolves the signing keys of the policy's custodians: the
// only keys a destination under custody takes a handshake or a token
// under.
type custodianKeys map[ids.KeyID]keys.VerifyingKey

func (c custodianKeys) Resolve(kid ids.KeyID, want keys.Purpose) (keys.VerifyingKey, error) {
	vk, ok := c[kid]
	if !ok {
		return keys.VerifyingKey{}, fmt.Errorf("acp-bootstrap: kid %q is not a custodian's in the failover policy", kid)
	}
	if want != vk.Purpose {
		return keys.VerifyingKey{}, fmt.Errorf("acp-bootstrap: kid %q registered for purpose %d, requested %d", kid, vk.Purpose, want)
	}
	return vk, nil
}

// loadCustody reads the operator's failover policy under the operator's
// key and takes from it what a destination under custody is given: the
// custodians' signing keys, their shares' indices and the threshold. The
// policy must name custodians, and this destination — its TEE family and
// its measurement — as its standby: a destination does not take shares
// under a policy that sends them elsewhere.
func loadCustody(cfg CustodyConfig, sigPol kms.SignaturePolicy, kind tee.Provider, measurement tee.Measurement, clock shared_time.Clock) (failover.Policy, keys.Resolver, *crosscloud.Custody, error) {
	fail := func(err error) (failover.Policy, keys.Resolver, *crosscloud.Custody, error) {
		return failover.Policy{}, nil, nil, err
	}
	data, err := os.ReadFile(cfg.OperatorPublicKeyPath)
	if err != nil {
		return fail(fmt.Errorf("acp-bootstrap: custody.operator_public_key_path: %w", err))
	}
	operator, err := crypto.ParsePublicKeyFile(data)
	if err != nil {
		return fail(fmt.Errorf("acp-bootstrap: custody.operator_public_key_path %q: %w", cfg.OperatorPublicKeyPath, err))
	}
	if err := sigPol.CheckAcceptedKey("operator key "+cfg.OperatorKeyID, operator.Suite); err != nil {
		return fail(fmt.Errorf("acp-bootstrap: custody.operator_public_key_path: %w", err))
	}
	raw, err := os.ReadFile(cfg.PolicyPath)
	if err != nil {
		return fail(fmt.Errorf("acp-bootstrap: custody.policy_path: %w", err))
	}
	p, err := failover.Parse(raw, operator, cfg.OperatorKeyID)
	if err != nil {
		return fail(fmt.Errorf("acp-bootstrap: custody.policy_path: %w", err))
	}
	if p.Custody == nil {
		return fail(fmt.Errorf("acp-bootstrap: custody.policy_path: policy serial %d names no custodians; a destination of one authority is configured with source_authority", p.Serial))
	}
	if p.NamesFleet() {
		// A server of a fleet (ADR 0044): which of its servers this is, and
		// that this machine is that one, genome.ring says and the policy
		// holds it to (newFleetSide). A reserve changes the set of custodians
		// in force under a fleet as under one standby, and that set is the
		// ring's, not a turn's (ADR 0044, decision 9): it is held below as a
		// standby holds it.
		for _, s := range p.Fleet.Servers {
			k, id := s.SentinelKey()
			if err := sigPol.CheckAcceptedKey(fmt.Sprintf("the sentinel key %s of fleet server %d", id, s.Index), k.Suite); err != nil {
				return fail(fmt.Errorf("acp-bootstrap: custody.policy_path: %w", err))
			}
		}
	} else {
		// The shares of the one failover to the standby the policy names.
		if err := p.OneStandby(); err != nil {
			return fail(fmt.Errorf("acp-bootstrap: custody.policy_path: %w", err))
		}
		if !p.Allows(kind, measurement) {
			return fail(fmt.Errorf("acp-bootstrap: custody.policy_path: policy serial %d names as its standby a %s at %v; this destination is a %s at %x", p.Serial, p.Standby.Kind, p.Standby.Measurements, kind, measurement))
		}
		sentinelKey, sid := p.Sentinel()
		if err := sigPol.CheckAcceptedKey("the policy's sentinel key "+sid, sentinelKey.Suite); err != nil {
			return fail(fmt.Errorf("acp-bootstrap: custody.policy_path: %w", err))
		}
	}
	resolver := custodianKeys{}
	// A share is kept for as long as the policy has a custodian's decision
	// live (ADR 0042, decisions 5 and 6).
	custody := &crosscloud.Custody{Threshold: p.Custody.Threshold, Custodians: map[ids.KeyID]uint32{}, ShareLife: p.Custody.DecisionLife()}
	// The custodians, and the machines of the reserve: a machine of the
	// reserve signs here once a replacement has brought it into the set in
	// force (decision 9).
	for i, m := range append(slices.Clone(p.Custody.Custodians), p.Custody.Reserve...) {
		pub := m.SigningKey()
		what := fmt.Sprintf("custodian %d's signing key %s", m.Index, m.SigningKeyID)
		if i >= len(p.Custody.Custodians) {
			what = fmt.Sprintf("the signing key %s of the machine of the reserve at rank %d", m.SigningKeyID, i-len(p.Custody.Custodians)+1)
		}
		if err := sigPol.CheckAcceptedKey(what, pub.Suite); err != nil {
			return fail(fmt.Errorf("acp-bootstrap: custody.policy_path: %w", err))
		}
		kid := ids.KeyID(m.SigningKeyID)
		resolver[kid] = keys.VerifyingKey{KeyID: kid, Purpose: keys.PurposeSigningAuthority, Suite: pub.Suite, PublicKey: pub.Bytes, CreatedAt: clock.Now().UTC().Unix()}
		if i < len(p.Custody.Custodians) {
			custody.Custodians[kid] = m.Index
		}
	}
	if len(p.Custody.Reserve) == 0 {
		return p, resolver, custody, nil
	}
	// The set in force changes without a new policy: this destination holds
	// the lineage that shows it to the policy as the sentinel does, every
	// machine's TEE verified as the custodians verify one another's.
	anchors, err := cfg.anchors()
	if err != nil {
		return fail(fmt.Errorf("acp-bootstrap: %w", err))
	}
	machines, err := p.MachineVerifiers(anchors)
	if err != nil {
		return fail(fmt.Errorf("acp-bootstrap: custody.custodian_verifiers: policy serial %d names a reserve, and the set in force is held to it with every machine's TEE verified: %w (an entry for each kind of TEE among the custodians and the machines of the reserve; a simulated one's only with custody.insecure_simulated_custodians)", p.Serial, err))
	}
	custody.SetOf = func(raw []byte) (crosscloud.InForce, error) {
		members, redealings, err := p.HoldLineage(machines, raw)
		if err != nil {
			return crosscloud.InForce{}, err
		}
		return inForceOf(members, redealings), nil
	}
	return p, resolver, custody, nil
}

// inForceOf is a set of custodians a lineage showed, as the receiver hears
// it: the signing key ID of the machine in each place, with that place, and
// the lineage's re-dealings.
func inForceOf(members []failover.Custodian, redealings []string) crosscloud.InForce {
	in := crosscloud.InForce{Custodians: make(map[ids.KeyID]uint32, len(members)), Redealings: redealings}
	for _, m := range members {
		in.Custodians[ids.KeyID(m.SigningKeyID)] = m.Index
	}
	return in
}

// pubkeyResolver is a verify-only keys.Resolver wrapping a single
// (kid, purpose, pubkey) triple. The destination needs to verify
// signatures on incoming handshakes / tokens but never signs with
// the source authority key, so a pubkey-only resolver is the right
// shape.
type pubkeyResolver struct {
	kid     ids.KeyID
	purpose keys.Purpose
	pub     crypto.SuitePublicKey
	created int64
}

func (r *pubkeyResolver) Resolve(kid ids.KeyID, want keys.Purpose) (keys.VerifyingKey, error) {
	if kid != r.kid {
		return keys.VerifyingKey{}, fmt.Errorf("acp-bootstrap: kid %q not registered (have %q)", kid, r.kid)
	}
	if want != r.purpose {
		return keys.VerifyingKey{}, fmt.Errorf("acp-bootstrap: kid %q registered for purpose %d, requested %d", kid, r.purpose, want)
	}
	return keys.VerifyingKey{
		KeyID:     r.kid,
		Purpose:   r.purpose,
		Suite:     r.pub.Suite,
		PublicKey: r.pub.Bytes,
		CreatedAt: r.created,
	}, nil
}

// loadSourceAuthorityResolver loads the source-authority public key
// from disk — PEM, whose algorithm names its signature suite (ADR
// 0031), or the raw 32 bytes of an Ed25519 key — and wraps it in a
// verify-only resolver keyed by cfg.KeyID under
// keys.PurposeSigningAuthority.
func loadSourceAuthorityResolver(cfg SourceAuthorityConfig, sigPol kms.SignaturePolicy, clock shared_time.Clock) (keys.Resolver, error) {
	data, err := os.ReadFile(cfg.PublicKeyPath)
	if err != nil {
		return nil, fmt.Errorf("acp-bootstrap: load source authority pubkey: %w", err)
	}
	pub, err := crypto.ParsePublicKeyFile(data)
	if err != nil {
		return nil, fmt.Errorf("acp-bootstrap: source authority pubkey %q: %w", cfg.PublicKeyPath, err)
	}
	// A source whose key the profile does not accept would have every
	// handshake and token refused; it is refused here, with the reason.
	if err := sigPol.CheckAcceptedKey("source authority key "+cfg.KeyID, pub.Suite); err != nil {
		return nil, fmt.Errorf("acp-bootstrap: source authority pubkey %q: %w", cfg.PublicKeyPath, err)
	}
	return &pubkeyResolver{
		kid:     ids.KeyID(cfg.KeyID),
		purpose: keys.PurposeSigningAuthority,
		pub:     pub,
		created: clock.Now().UTC().Unix(),
	}, nil
}

// loadAttestorPubKey reads either a raw 32-byte Ed25519 public key
// file or a PEM-encoded SubjectPublicKeyInfo and returns the
// crypto.PublicKey.
func loadAttestorPubKey(path string) (crypto.PublicKey, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if strings.Contains(string(data), "-----BEGIN") {
		block, _ := pem.Decode(data)
		if block == nil {
			return nil, errors.New("attestor pubkey: invalid PEM")
		}
		key, err := x509.ParsePKIXPublicKey(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("attestor pubkey: parse PKIX: %w", err)
		}
		ed, ok := key.(ed25519.PublicKey)
		if !ok {
			return nil, fmt.Errorf("attestor pubkey: PEM key is %T, want ed25519.PublicKey", key)
		}
		return crypto.PublicKey(ed), nil
	}
	if len(data) != crypto.Ed25519PublicKeySize {
		return nil, fmt.Errorf("attestor pubkey: file %d bytes, want %d (raw Ed25519) or PEM-encoded", len(data), crypto.Ed25519PublicKeySize)
	}
	return crypto.PublicKey(data), nil
}

// buildHTTPServer assembles the http.Server and binds its listener.
// With TLS enabled the listener speaks TLS 1.3 only; the server
// certificate and (for mTLS) the client CA bundle are loaded here, so a
// bad path fails startup instead of the first handshake.
// listenVsock binds the API's vsock listener (ADR 0036). A variable: on a
// platform without AF_VSOCK it always refuses, and the call through it
// keeps that fact from turning the error check into dead code.
var listenVsock = vsock.Listen

func buildHTTPServer(teeCfg TEEConfig, cfg HTTPConfig, handler http.Handler, logger *slog.Logger) (*http.Server, net.Listener, error) {
	var tlsCfg *tls.Config
	if cfg.TLS.Enabled {
		certPEM, err := os.ReadFile(cfg.TLS.ServerCert)
		if err != nil {
			return nil, nil, fmt.Errorf("acp-bootstrap: load tls.server_cert/server_key: %w", err)
		}
		// The key file may be sealed to this host (`acp-bootstrap seal-keys`, ADR 0023).
		keyPEM, err := readSecret(teeCfg, cfg.TLS.ServerKey, 0, "http.tls.server_key")
		if err != nil {
			return nil, nil, fmt.Errorf("acp-bootstrap: load tls.server_cert/server_key: %w", err)
		}
		cert, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return nil, nil, fmt.Errorf("acp-bootstrap: load tls.server_cert/server_key: %w", err)
		}
		tlsCfg = &tls.Config{MinVersion: tls.VersionTLS13, Certificates: []tls.Certificate{cert}}
		if cfg.TLS.ClientCAs != "" {
			caRaw, err := os.ReadFile(cfg.TLS.ClientCAs)
			if err != nil {
				return nil, nil, fmt.Errorf("acp-bootstrap: read tls.client_cas: %w", err)
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(caRaw) {
				return nil, nil, errors.New("acp-bootstrap: tls.client_cas contained no PEM certs")
			}
			tlsCfg.ClientCAs = pool
			tlsCfg.ClientAuth = tls.RequireAndVerifyClientCert
		}
	}

	var (
		ln  net.Listener
		err error
	)
	if cfg.ListenVsockPort != 0 {
		// Inside a Nitro enclave the only way in (ADR 0036).
		ln, err = listenVsock(cfg.ListenVsockPort)
		if err != nil {
			return nil, nil, fmt.Errorf("acp-bootstrap: bind vsock port %d: %w", cfg.ListenVsockPort, err)
		}
	} else {
		ln, err = net.Listen("tcp", cfg.ListenAddress)
		if err != nil {
			return nil, nil, fmt.Errorf("acp-bootstrap: bind %s: %w", cfg.ListenAddress, err)
		}
	}
	if tlsCfg != nil {
		ln = tls.NewListener(ln, tlsCfg)
	}
	srv := &http.Server{
		Handler:           handler,
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: cfg.ReadHeaderTimeout(),
		WriteTimeout:      cfg.WriteTimeout(),
		IdleTimeout:       idle.Server,
		ErrorLog:          slog.NewLogLogger(logger.Handler(), slog.LevelWarn),
	}
	return srv, ln, nil
}

func buildHealthMux() *http.ServeMux {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"status":"ready"}`))
	})
	return mux
}

func buildLogger(cfg LogConfig) *slog.Logger {
	return buildLoggerTo(cfg, os.Stderr)
}

// buildLoggerTo is buildLogger writing to w.
func buildLoggerTo(cfg LogConfig, w io.Writer) *slog.Logger {
	level := slog.LevelInfo
	switch strings.ToLower(cfg.Level) {
	case "debug":
		level = slog.LevelDebug
	case "info":
		level = slog.LevelInfo
	case "warn":
		level = slog.LevelWarn
	case "error":
		level = slog.LevelError
	}
	opts := &slog.HandlerOptions{Level: level}
	if strings.ToLower(cfg.Format) == "text" {
		return slog.New(slog.NewTextHandler(w, opts))
	}
	return slog.New(slog.NewJSONHandler(w, opts))
}

// readExactly reads a file and verifies it is exactly want bytes.
// Used for raw-bytes key files (Ed25519 seeds, AES keys,
// measurements).
func readExactly(path string, want int, label string) ([]byte, error) {
	if path == "" {
		return nil, fmt.Errorf("acp-bootstrap: %s required", label)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("acp-bootstrap: read %s %q: %w", label, path, err)
	}
	if len(data) != want {
		return nil, fmt.Errorf("acp-bootstrap: %s %q: %d bytes, want %d", label, path, len(data), want)
	}
	return data, nil
}

// fipsMode is the word the version line prints for the cryptographic
// module's state (ADR 0030).
func fipsMode(st crypto.FIPS140) string {
	if st.Enforced {
		return "only"
	}
	if st.Enabled {
		return "on"
	}
	return "off"
}
