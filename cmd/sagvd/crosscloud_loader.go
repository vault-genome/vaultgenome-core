// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/audit/chain"
	"github.com/vault-genome/vaultgenome-core/internal/audit/store"
	"github.com/vault-genome/vaultgenome-core/internal/console"
	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/idle"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/safejson"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tlsclient"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// CrossCloudAuditSigningKeyID is the kid under which the cross-cloud
// audit-signing key is registered inside crossCloudMaterials. The
// audit-signing key is private to the cross-cloud subsystem and is
// regenerated at every daemon restart for the Phase 4 MVP — chain
// continuity across restart is a Phase 5 enhancement.
const CrossCloudAuditSigningKeyID ids.KeyID = "xcc-audit-1"

// crossCloudMaterials bundles every Phase 4 cross-cloud dependency
// the daemon assembles at startup. Constructed by
// LoadCrossCloudMaterials when CrossCloud.Enabled is true; nil
// otherwise.
//
// The Coordinator itself is NOT part of this bundle — it is wired
// into the Daemon at the call site (daemon.go) because it needs the
// Daemon's source-authority Signer (already loaded by LoadMaterials)
// alongside the cross-cloud-private dependencies bundled here.
type crossCloudMaterials struct {
	// VerifierRegistry holds one tee.Verifier per cross-cloud
	// destination this authority may release keys to.
	VerifierRegistry *tee.Registry

	// Policy is the release policy: the operator's stop list, read anew at
	// every decision, in front of the allow-list. Its PolicyVersion names
	// both, and is written into every release decision on record.
	Policy kms.KeyReleasePolicy

	// StopSerial is the serial of the operator stop list that was in force
	// when the log was opened.
	StopSerial uint64

	// AllowList is Policy's part, and stop what reads the other, held to the
	// newest list this log names: for callers that put a narrower policy
	// between them (sagvd failover).
	AllowList kms.KeyReleasePolicy
	stop      *operatorStop

	// Transport is the HTTPTransport configured against
	// CrossCloud.TransportTLS / TransportBearerToken /
	// RequestTimeoutSeconds. Used by the Coordinator to dispatch
	// handshakes and tokens to destination acp-bootstrap endpoints.
	Transport *kms.HTTPTransport

	// AuditChain is the durable, verified audit log the Coordinator's
	// chainAuditEmitter appends to, signed under the configured
	// keys.audit_signing key (keys.PurposeSigningAudit).
	AuditChain chain.Chain

	// AuditEmitter is the kms.AuditEmitter implementation the
	// Coordinator uses. Wraps AuditChain + AuditStore + signing kid.
	AuditEmitter kms.AuditEmitter

	// auditStore holds the audit-signing key. Kept private so the
	// daemon doesn't accidentally use it for non-audit signing.
	auditStore *keys.InMemoryStore

	// auditLog is the durable store behind AuditChain; Close releases it.
	auditLog *store.BBoltStore

	// owned are the cross-cloud keys an opening of one act unsealed for
	// itself (LoadCrossCloudMaterials): Close zeroes them. Nil for an
	// opening on the keys a command holds.
	owned *crossCloudKeys

	// IDGenerator produces fresh RequestID / DecisionID per
	// cross-cloud invocation, backed by crypto/rand.
	IDGenerator kms.IDGenerator

	// NonceSource produces fresh handshake nonces for the
	// Coordinator, backed by crypto/rand.
	NonceSource kms.NonceSource
}

// Close releases the audit log, and zeroes the keys an opening of one act
// owns. Safe on a nil receiver.
func (m *crossCloudMaterials) Close() error {
	if m == nil {
		return nil
	}
	var err error
	if m.auditLog != nil {
		err = m.auditLog.Close()
	}
	_ = m.owned.Close()
	return err
}

// record puts one event on the log these materials hold open.
func (m *crossCloudMaterials) record(kind audit_event.Kind, payload []byte) error {
	_, err := m.AuditEmitter.Emit(kind, payload, "", "", "")
	return err
}

// operatorKey is the pinned operator key, of a suite this host accepts.
func operatorKey(cfg OperatorStopConfig, pol kms.SignaturePolicy) (crypto.SuitePublicKey, error) {
	pub, err := loadSigningPublicKey(cfg.PublicKeyPath)
	if err == nil {
		err = pol.CheckAcceptedKey("operator key "+cfg.KeyID, pub.Suite)
	}
	if err != nil {
		return crypto.SuitePublicKey{}, fmt.Errorf("public_key_path %q: %w", cfg.PublicKeyPath, err)
	}
	return pub, nil
}

// allowListFile is the on-disk JSON schema for
// CrossCloud.PolicyAllowListPath.
type allowListFile struct {
	Version string              `json:"version"`
	Allowed map[string][]string `json:"allowed"`
}

// crossCloudKeys are the cross-cloud keys a command holds while it runs,
// as ADR 0023 has a daemon's keys — in memory while the daemon runs,
// unsealed at start, zeroed on exit —: the audit-signing key, in a store
// of its own, and the transport to the destinations, the operator's
// client key in it when mTLS is on. They are unsealed once, where the
// command starts (materials.holdCrossCloud), and every opening of the
// cross-cloud materials after takes them as they are held and unseals
// nothing (openCrossCloudMaterials). As first built each opening unsealed
// both anew: on a host that seals to its chip and its vTPM an act on a
// custodian's log took seconds, and acts in a row held the custodian's
// word to the sentinel back past the sentinel's lease.
type crossCloudKeys struct {
	auditKID   ids.KeyID
	auditStore *keys.InMemoryStore
	// auditPublic is the audit key's public half: what verifies the log,
	// and signs nothing (resolver).
	auditPublic keys.VerifyingKey
	transport   *kms.HTTPTransport
	// stopName is the name of this server's own stop lists, where the
	// command runs beside its console (stopNameBeside).
	stopName string
}

// loadCrossCloudKeys unseals the cross-cloud keys of cfg (crossCloudKeys):
// the transport's client key when mTLS is on, and the audit-signing seed. The
// key of the console's certificate is opened to see that the certificate is
// this server's, and is not kept.
func loadCrossCloudKeys(cfg Config, clock shared_time.Clock) (*crossCloudKeys, error) {
	if clock == nil {
		return nil, errors.New("sagvd: the cross-cloud keys: clock required")
	}
	stopName, err := stopNameBeside(cfg)
	if err != nil {
		return nil, fmt.Errorf("sagvd: crosscloud.operator_stop: %w", err)
	}
	transport, err := buildHTTPTransport(cfg.TEE, cfg.CrossCloud)
	if err != nil {
		return nil, err
	}
	auditKey, err := loadSigningKey(cfg.TEE, cfg.Keys.AuditSigning, "keys.audit_signing")
	if err != nil {
		return nil, err
	}
	auditKID := ids.KeyID(cfg.Keys.AuditSigning.KeyID)
	auditStore := keys.NewInMemoryStore(clock)
	vk, err := auditStore.RegisterSigningKey(auditKID, keys.PurposeSigningAudit, auditKey)
	if err != nil {
		auditKey.Zeroize()
		return nil, fmt.Errorf("sagvd: register audit signing key: %w", err)
	}
	return &crossCloudKeys{auditKID: auditKID, auditStore: auditStore, transport: transport, stopName: stopName,
		auditPublic: keys.VerifyingKey{KeyID: auditKID, Purpose: keys.PurposeSigningAudit, Suite: vk.Suite, PublicKey: vk.PublicKey}}, nil
}

// resolver is the audit key by its public half (auditKeyResolver).
func (k *crossCloudKeys) resolver() keys.Resolver { return auditKeyResolver{key: k.auditPublic} }

// Close zeroes the audit key (keys.InMemoryStore.Zeroize): it signs
// nothing after. The transport's client key is the TLS stack's, held as
// every TLS key of the daemon is. Safe on a nil receiver.
func (k *crossCloudKeys) Close() error {
	if k != nil {
		k.auditStore.Zeroize()
	}
	return nil
}

// LoadCrossCloudMaterials is openCrossCloudMaterials for a command of one
// act — `sagvd crosscloud restore`, `sagvd crosscloud confirm` —: the
// cross-cloud keys unsealed for this one opening, and zeroed when it is
// closed. Returns nil, nil when CrossCloud.Enabled is false.
func LoadCrossCloudMaterials(cfg Config, clock shared_time.Clock) (*crossCloudMaterials, error) {
	if !cfg.CrossCloud.Enabled {
		return nil, nil
	}
	if clock == nil {
		return nil, fmt.Errorf("sagvd: the cross-cloud materials: clock required when crosscloud.enabled=true")
	}
	k, err := loadCrossCloudKeys(cfg, clock)
	if err != nil {
		return nil, err
	}
	m, err := openCrossCloudMaterials(cfg, clock, k)
	if err != nil {
		_ = k.Close()
		return nil, err
	}
	m.owned = k
	return m, nil
}

// openCrossCloudMaterials reads the cross-cloud configuration from disk —
// the verifier registry, the allow-list and the operator's stop list, which
// change while a command runs and are read anew at each opening —, opens
// the audit log under the audit key k holds, builds the audit chain and
// emitter, and returns a fully-wired bundle, the transport k's. It unseals
// nothing. Returns nil, nil when CrossCloud.Enabled is false.
//
// File formats (all JSON):
//
//   - VerifierRegistryPath: see tee.RegistryFile schema.
//     Each entry's attestor_pubkey is loaded as either:
//
//   - a raw 32-byte file (Ed25519 public key), or
//
//   - a PEM-encoded SubjectPublicKeyInfo.
//     The format is auto-detected by checking the file's leading
//     bytes (the BEGIN PEM marker signals PEM; anything else is
//     treated as raw bytes).
//
//   - PolicyAllowListPath: see allowListFile schema. The version
//     in the file MUST equal CrossCloud.PolicyVersion to defend
//     against operator-mismatch (loading an old allow-list under
//     a new version label).
//
// Returns Structural errors for missing/malformed inputs.
func openCrossCloudMaterials(cfg Config, clock shared_time.Clock, k *crossCloudKeys) (*crossCloudMaterials, error) {
	if !cfg.CrossCloud.Enabled {
		return nil, nil
	}
	if clock == nil {
		return nil, fmt.Errorf("sagvd: the cross-cloud materials: clock required when crosscloud.enabled=true")
	}
	if k == nil {
		return nil, errors.New("sagvd: the cross-cloud materials: no cross-cloud keys are held (materials.holdCrossCloud)")
	}

	registry, err := loadVerifierRegistry(cfg.CrossCloud.VerifierRegistryPath, cfg.CrossCloud.InsecureSimulatedDestinations)
	if err != nil {
		return nil, err
	}

	policy, err := loadAllowListPolicy(cfg.CrossCloud.PolicyVersion, cfg.CrossCloud.PolicyAllowListPath)
	if err != nil {
		return nil, err
	}

	// The durable audit log: opened and verified end to end under the
	// stable audit key before anything is appended. A log that does not
	// verify stops every release (fail closed).
	auditKID, auditStore := k.auditKID, k.auditStore
	logStore, err := store.Open(cfg.CrossCloud.AuditLogPath)
	if err != nil {
		return nil, fmt.Errorf("sagvd: open crosscloud.audit_log_path: %w", err)
	}
	auditChain, err := chain.OpenPersistentChain(logStore, auditStore)
	if err != nil {
		_ = logStore.Close()
		return nil, fmt.Errorf("sagvd: crosscloud.audit_log_path %q: %w", cfg.CrossCloud.AuditLogPath, err)
	}
	emitter, err := newChainAuditEmitter(
		auditChain,
		auditStore,
		auditKID,
		clock,
		"xcc-evt-",
	)
	if err != nil {
		_ = logStore.Close()
		return nil, fmt.Errorf("sagvd: build cross-cloud audit emitter: %w", err)
	}
	// Event IDs continue the log rather than restarting with each run.
	emitter.counter = uint64(auditChain.Len())

	// The operator stop: a valid list signed by the operator key is
	// required, and a list older than one already applied (per the
	// verified audit log) is refused, so a stop cannot be rolled back.
	sigPol, err := cfg.Crypto.SignaturePolicy()
	if err != nil {
		return nil, fmt.Errorf("sagvd: crypto: %w", err)
	}
	var stopList revocation.List
	var stop *operatorStop
	events, err := auditChain.Events()
	if err == nil {
		stop = newOperatorStop(cfg.CrossCloud.OperatorStop, sigPol, revocation.OnRecord(events), nil)
		stop.own = k.stopName
		stopList, err = stop.list()
	}
	if err != nil {
		_ = logStore.Close()
		return nil, fmt.Errorf("sagvd: crosscloud.operator_stop: %w", err)
	}

	return &crossCloudMaterials{
		VerifierRegistry: registry,
		Policy:           revocation.NewLiveGate(policy, stopList, stop.list),
		StopSerial:       stopList.Serial,
		AllowList:        policy,
		stop:             stop,
		Transport:        k.transport,
		AuditChain:       auditChain,
		AuditEmitter:     emitter,
		auditStore:       auditStore,
		auditLog:         logStore,
		IDGenerator:      newCryptoRandIDGenerator("xcc-req-", "xcc-dec-"),
		NonceSource:      freshNonceSource(),
	}, nil
}

// stopNameBeside is the name of a server's own stop lists, for a command that
// releases keys beside the server's daemon and goes by the list that a person
// keeps at its console (operatorStop.own). It is empty where the command goes
// by a list of its own, and on a custodian: the operator signs one list for
// all of a policy's. The name is made of the console's certificate, and that
// is taken as the daemon takes it, with its key: by another server's, which
// that server shows to everybody, or by none, the command would go by lists
// that were signed for other hosts.
func stopNameBeside(cfg Config) (string, error) {
	kid := cfg.OperatorStop.KeyID
	if !cfg.Console.Enabled() || cfg.CrossCloud.Custody.Set() ||
		cfg.CrossCloud.OperatorStop.KeyID != kid || cfg.CrossCloud.OperatorStop.ListPath != cfg.OperatorStop.ListPath {
		return "", nil
	}
	shows, err := consoleCertificate(cfg)
	if err != nil {
		return "", fmt.Errorf("this server's stop lists are named by the certificate of its console, which its daemon makes when it starts for the first time: %w", err)
	}
	return console.StopKeyIDAt(kid, shows.Certificate[0]), nil
}

// readAuditEvents is the audit log read alone, for what reads it often — a
// custodian's board, its copier, the ring's progress: the log's file
// opened, its chain verified end to end under resolver — the audit key's
// public half —, and closed again. It reads nothing secret and asks
// nothing of the chip; an act on the log loads LoadCrossCloudMaterials.
func readAuditEvents(cfg CrossCloudConfig, resolver keys.Resolver) ([]audit_event.AuditEvent, error) {
	logStore, err := store.Open(cfg.AuditLogPath)
	if err != nil {
		return nil, fmt.Errorf("sagvd: open crosscloud.audit_log_path: %w", err)
	}
	defer func() { _ = logStore.Close() }()
	c, err := chain.OpenPersistentChain(logStore, resolver)
	if err != nil {
		return nil, fmt.Errorf("sagvd: crosscloud.audit_log_path %q: %w", cfg.AuditLogPath, err)
	}
	// Read before the file is closed: the chain loads its events from it.
	return c.Events()
}

// loadVerifierRegistry reads the JSON file at path and constructs a
// tee.Registry with one Verifier per entry. A simulated entry is
// accepted only with allowSimulated (crosscloud.insecure_simulated_destinations).
func loadVerifierRegistry(path string, allowSimulated bool) (*tee.Registry, error) {
	specs, err := loadVerifierSpecs(path, allowSimulated)
	if err != nil {
		return nil, err
	}
	return tee.NewRegistry(specs)
}

// loadVerifierSpecs reads the registry file into the specs the registry
// is built from: the anchors of each TEE kind (the AMD chain, the KDS
// mirror, the VCEK cache; a simulated attestor's key), which the failover
// executor also borrows to verify a pinned primary of the same kind. The
// file is read by tee.LoadRegistrySpecs, as the sentinel reads it; what
// allows a simulated entry here is said here.
func loadVerifierSpecs(path string, allowSimulated bool) ([]tee.RegistrySpec, error) {
	specs, err := tee.LoadRegistrySpecs(path, allowSimulated)
	switch {
	case errors.Is(err, tee.ErrSimulatedEntry):
		return nil, fmt.Errorf("sagvd: %w: set crosscloud.insecure_simulated_destinations=true to release keys to one, for development and tests only", err)
	case err != nil:
		return nil, fmt.Errorf("sagvd: %w", err)
	}
	return specs, nil
}

// loadAllowListPolicy parses the JSON allow-list file and constructs
// a kms.AllowListPolicy. The file's version field MUST equal the
// configured policyVersion — a mismatch signals operator drift and is
// rejected before any restore can run.
func loadAllowListPolicy(policyVersion, path string) (*kms.AllowListPolicy, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("sagvd: read policy_allow_list_path %q: %w", path, err)
	}
	var file allowListFile
	if err := safejson.Strict(raw, &file); err != nil {
		return nil, fmt.Errorf("sagvd: decode policy_allow_list_path %q: %w", path, err)
	}
	if file.Version != policyVersion {
		return nil, fmt.Errorf("sagvd: policy_allow_list_path %q version %q does not match crosscloud.policy_version %q (operator drift; refusing to load)",
			path, file.Version, policyVersion)
	}
	allowed := make(map[tee.Provider][][]byte, len(file.Allowed))
	for providerStr, hexList := range file.Allowed {
		provider, err := tee.ParseProvider(providerStr)
		if err != nil {
			return nil, fmt.Errorf("sagvd: policy_allow_list_path %q: provider %q invalid: %w", path, providerStr, err)
		}
		out := make([][]byte, 0, len(hexList))
		for i, h := range hexList {
			b, err := hex.DecodeString(h)
			if err != nil {
				return nil, fmt.Errorf("sagvd: policy_allow_list_path %q: %s[%d] hex decode: %w", path, providerStr, i, err)
			}
			if _, err := tee.MeasurementFromBytes(b); err != nil {
				return nil, fmt.Errorf("sagvd: policy_allow_list_path %q: %s[%d] must be a 32-, 48- or 64-byte measurement; got %d bytes", path, providerStr, i, len(b))
			}
			out = append(out, b)
		}
		allowed[provider] = out
	}
	return kms.NewAllowListPolicy(policyVersion, allowed)
}

// buildHTTPTransport constructs a kms.HTTPTransport configured with
// (optional) mTLS and Bearer auth.
func buildHTTPTransport(teeCfg TEEConfig, cfg CrossCloudConfig) (*kms.HTTPTransport, error) {
	token, err := transportToken(teeCfg, cfg)
	if err != nil {
		return nil, err
	}
	httpClient := &http.Client{}
	if cfg.TransportTLS.Enabled {
		tlsConfig, err := buildClientTLSConfig(teeCfg, cfg.TransportTLS)
		if err != nil {
			return nil, err
		}
		httpClient.Transport = &http.Transport{TLSClientConfig: tlsConfig, IdleConnTimeout: idle.Asker}
	}
	httpClient.Timeout = cfg.RequestTimeout() + 5*time.Second // outer ceiling > per-request timeout
	return kms.NewHTTPTransport(kms.HTTPTransportConfig{
		HTTPClient:     httpClient,
		BearerToken:    token,
		RequestTimeout: cfg.RequestTimeout(),
	}), nil
}

// transportToken is the token this host shows to a destination: as its
// configuration has it, or from the file it names, which may be sealed to this
// host (`sagvd seal-keys`, ADR 0023).
func transportToken(teeCfg TEEConfig, cfg CrossCloudConfig) (string, error) {
	if cfg.TransportBearerTokenFile == "" {
		return cfg.TransportBearerToken, nil
	}
	raw, err := readSecret(teeCfg, cfg.TransportBearerTokenFile, 0, "crosscloud.transport_bearer_token_file")
	if err != nil {
		return "", err
	}
	token := strings.TrimSpace(string(raw))
	if token == "" {
		return "", fmt.Errorf("sagvd: crosscloud.transport_bearer_token_file (%q) is empty", cfg.TransportBearerTokenFile)
	}
	return token, nil
}

// buildClientTLSConfig assembles a *tls.Config from the operator-
// supplied client certificate, key, and CA bundle (tlsclient.Build).
func buildClientTLSConfig(teeCfg TEEConfig, cfg TLSClientConfig) (*tls.Config, error) {
	certPEM, err := os.ReadFile(cfg.ClientCert)
	if err != nil {
		return nil, fmt.Errorf("sagvd: load mTLS client cert/key: %w", err)
	}
	// The key file may be sealed to this host (`sagvd seal-keys`, ADR 0023).
	keyPEM, err := readSecret(teeCfg, cfg.ClientKey, 0, "crosscloud.transport_tls.client_key")
	if err != nil {
		return nil, fmt.Errorf("sagvd: load mTLS client cert/key: %w", err)
	}
	caRaw, err := os.ReadFile(cfg.CABundle)
	if err != nil {
		return nil, fmt.Errorf("sagvd: read mTLS ca_bundle %q: %w", cfg.CABundle, err)
	}
	tc, err := tlsclient.Build(tlsclient.Config{CertPEM: certPEM, KeyPEM: keyPEM, CABundlePEM: caRaw, ServerName: cfg.ServerName})
	switch {
	case errors.Is(err, tlsclient.ErrKeyPair):
		return nil, fmt.Errorf("sagvd: load mTLS client cert/key: %w", err)
	case err != nil:
		return nil, fmt.Errorf("sagvd: ca_bundle %q: %w", cfg.CABundle, err)
	}
	return tc, nil
}
