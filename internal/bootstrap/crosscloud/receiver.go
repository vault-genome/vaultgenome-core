// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package crosscloud

import (
	"bytes"
	"crypto/subtle"
	"fmt"
	"log/slog"
	"maps"
	"sync"
	"time"

	cchr "github.com/vault-genome/vaultgenome-core/internal/contracts/cross_cloud_handshake_request"
	krt "github.com/vault-genome/vaultgenome-core/internal/contracts/key_release_token"
	"github.com/vault-genome/vaultgenome-core/internal/genome/receipt"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/shared/trouble"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// HandshakeResponse is the destination's reply to a
// CrossCloudHandshakeRequest. It mirrors the source-side
// kms.HandshakeResponse type but is defined here as a distinct type
// so the receiver package does not appear in source-side import
// graphs (Doctrinal Invariant #1: import-graph enforcement).
type HandshakeResponse struct {
	Evidence        []byte
	MeasurementHint []byte
	// RecipientPublicKey is the key generated for this handshake under
	// RecipientKeySuite. Evidence was quoted over
	// kms.RecipientChallengeV2(suite, RecipientPublicKey, nonce), which
	// is what lets the source trust both.
	RecipientPublicKey []byte
	// RecipientKeySuite is the KEM suite (ADR 0029) this destination chose
	// from the source's list: the first of the source's preferences its
	// own policy accepts.
	RecipientKeySuite string
	// Assembling is the ID of the key this destination is assembling from
	// custodians' shares (ADR 0042, decision 6), when it is such a
	// destination and names one. Evidence was then quoted over
	// kms.RecipientChallengeV3, which commits to the name as well.
	Assembling ids.KeyID
	// Words are the words of the sentinel's that this destination's copy
	// of the outbox holds, when it names a key: kms.RecipientChallengeV3
	// commits to them too, so that a custodian whose own copy is behind
	// takes the word this destination's TEE named, and no other.
	Words []kms.OutboxWord

	// LineageTaken and LineageRefused say what came of the lineage the
	// request carried (cchr.CrossCloudHandshakeRequest.CustodyLineage):
	// taken — this destination hears the set it shows from now on —, or
	// not taken, and why. For the destination's own log, and there beside a
	// refusal of the handshake too; neither goes on the wire.
	LineageTaken   bool
	LineageRefused string
}

// KeyRegistrar is the destination-side keystore abstraction used to
// register unwrapped DEKs. The MVP implementation is
// keys.InMemoryStore (its RegisterSealing and EraseSealing methods
// match this interface). Production deployments wrap a
// hardware-backed keystore (HSM, TEE-bound storage).
type KeyRegistrar interface {
	RegisterSealing(kid ids.KeyID, material []byte) error
	// EraseSealing wipes and forgets a key it registered, and says
	// whether it held it: a key assembled here from custodians' shares,
	// once the decisions it was released under are closed (Custody).
	EraseSealing(kid ids.KeyID) bool
}

// Defaults for the outstanding-handshake table.
const (
	// DefaultPendingTTL is how long a handshake's recipient key waits for
	// its token before it is destroyed. A restore dispatches the token
	// right after verifying the handshake, so minutes are generous.
	DefaultPendingTTL = 5 * time.Minute
	// DefaultMaxPending caps the handshakes one signer has outstanding:
	// past it, a new one of that signer's takes the place of its oldest.
	// Each signer has a part of the table of its own, so that one signer —
	// faulty, or whose key is another's — keeps no other from a handshake;
	// the table is bounded by the signers the destination knows.
	DefaultMaxPending = 64
	// DefaultMaxAnswered caps the requests of one signer this destination
	// remembers having answered, over twice PendingTTL: past it, no more of
	// that signer's are answered until the oldest are forgotten. A
	// custodian asks at most once a second, 600 times in ten minutes.
	DefaultMaxAnswered = 1024
)

// Config bundles the Receiver's dependencies.
type Config struct {
	// SourceAuthorityKeys resolves the source authority's signing
	// public key. The Receiver looks up the SigningKeyID embedded
	// in each incoming handshake / token to verify the Ed25519
	// signature. Required.
	SourceAuthorityKeys keys.Resolver

	// LocalTEE is the destination's TEE producer, used to quote over
	// each handshake's key-binding challenge. Required.
	LocalTEE tee.Producer

	// Kind is the TEE family LocalTEE belongs to. A handshake that
	// declares any other destination_tee_kind is refused: the source
	// would verify our Evidence with the wrong verifier. Required.
	Kind tee.Provider

	// Registrar receives unwrapped DEKs and adds them to the local
	// keystore for subsequent disclosure-message processing. Required.
	Registrar KeyRegistrar

	// PendingTTL and MaxPending bound the outstanding-handshake table —
	// MaxPending of each signer's —, and MaxAnswered what is remembered of
	// the requests answered; zero selects DefaultPendingTTL,
	// DefaultMaxPending, DefaultMaxAnswered. A request is answered within
	// PendingTTL of when its signer says it was made, and once.
	PendingTTL  time.Duration
	MaxPending  int
	MaxAnswered int

	// Clock drives key expiry; nil selects the system clock.
	Clock shared_time.Clock

	// Logger is told what the custody view leaves out of why the lineage of
	// the copy is not taken: where a file of it is on this host. Nil selects
	// slog.Default().
	Logger *slog.Logger

	// OnDelivery, if set, is told about every token whose keys were all
	// registered, before HandleKeyReleaseToken returns. It must not
	// block: it runs on the request's goroutine. acp-bootstrap hands it
	// to the genome restorer.
	OnDelivery func(Delivery)
	// OnLate, if set, is told of a key assembled here from custodians'
	// shares for which a share came after it was assembled: a late
	// release of its sharing (Late), or a share refused (Refused) — of
	// another sharing, or one that did not check —, each of which the
	// key's receipt names (finding A6-9). It must not block: it runs on
	// the request's goroutine. acp-bootstrap hands it to the genome
	// restorer, which signs the receipt again.
	OnLate func(ids.KeyID)

	// Suites is this destination's cryptographic profile as a policy
	// (ADR 0029): the KEM suites it generates a handshake key under,
	// chosen in the source's order of preference from what the source
	// offers. Zero selects the general profile.
	Suites kms.SuitePolicy

	// Custody, when set, makes this a destination that takes a genome key
	// only in custodians' shares and assembles it itself (ADR 0042,
	// decision 6): SourceAuthorityKeys then resolves the custodians'
	// signing keys, and a token of whole keys is refused. Nil: one
	// authority releases whole keys, as before, and a token of shares is
	// refused.
	Custody *Custody
}

// Delivery describes a key the Receiver registered: the key-release token
// it came in, or, for a key assembled here from custodians' shares, the
// releases that gave it.
type Delivery struct {
	DecisionID ids.DecisionID
	RequestID  ids.RequestID
	TokenID    ids.DecisionID
	KeyIDs     []ids.KeyID
	At         time.Time
	// Custody is set for a key assembled from shares (ADR 0042): the
	// sharing, the releases whose shares gave the key, and the shares
	// refused for it until then. DecisionID, RequestID and TokenID are
	// then empty: there is no one release.
	Custody *receipt.Custody
	// Until, for a key assembled from shares, is when the last of the
	// decisions its shares came under ends, by this destination's count
	// (keptUntil): the key is erased then, and at a server of a fleet what
	// a restore from it gave is destroyed then, unless the server went on
	// (ADR 0045, decision 7). Zero for a key of one release.
	Until time.Time
}

// Receiver handles cross-cloud handshake requests and key-release
// tokens on the destination side. Construct via NewReceiver; the
// returned Receiver is safe for concurrent use.
//
// Every handshake gets its own key pair, under the suite the two sides
// settle on, generated here and kept only in memory until the matching
// token consumes it, or until it expires. The DEKs of one restore
// therefore stay confidential even if a later handshake's key, or the
// host after the restore, is compromised.
type Receiver struct {
	sourceKeys  keys.Resolver
	localTEE    tee.Producer
	kind        tee.Provider
	registrar   KeyRegistrar
	clock       shared_time.Clock
	ttl         time.Duration
	maxPending  int
	maxAnswered int
	onDelivery  func(Delivery)
	onLate      func(ids.KeyID)
	suites      kms.SuitePolicy

	// localMeasurement is cached at construction; the local TEE's
	// measurement does not change for the life of the daemon
	// process (a measurement change implies a code-update event,
	// which restarts the daemon).
	localMeasurement tee.Measurement

	mu      sync.Mutex
	pending map[ids.RequestID]*pendingKey
	// answered are the requests this destination answered, by their
	// signers, each with the moment it was answered: remembered for twice
	// PendingTTL, after which a request made before is not answered for
	// being too old. seq orders the handshakes outstanding.
	answered map[ids.KeyID]map[ids.RequestID]time.Time
	seq      uint64

	// delivered remembers, per kid, the SHA-256 of the key this
	// receiver registered, so a retried delivery of the same key (its
	// first answer lost) succeeds instead of tripping the keystore's
	// duplicate check. A different key under that kid still fails.
	delivered map[ids.KeyID][32]byte

	// custody is the set of custodians this destination takes shares
	// from; nil when one authority releases whole keys. assemblies are
	// the keys on their way in shares, and assembling their order of
	// arrival (custody.go).
	custody    *Custody
	assemblies map[ids.KeyID]*assembly
	assembling []ids.KeyID
	// lastTurn is, at a server of a fleet, the latest turn of the ring a
	// key was assembled here in since this daemon was started; nil while
	// none was (custody.go).
	lastTurn *uint64
	// named is the key this destination last said it is assembling; empty
	// before it has named one, and from the moment it steps back from the
	// one it named until its next handshake.
	named ids.KeyID
	// refusals are the custodians' refusals of generations this
	// destination named, by key and by the custodian's index, each until
	// the decision it was given under is closed; back the generations it
	// stepped back from when it last named a key (custody.go).
	refusals map[ids.KeyID]map[uint32]*countedRefusal
	back     []receipt.SteppedBack
	// heldAsked is when each custodian was last answered what this
	// destination holds whole, by its signing key ID.
	heldAsked map[string]time.Time
	// statementAsked is when each asker — a custodian, or a server of the
	// fleet — was last given this server's statement of itself.
	statementAsked map[sentinel.Asker]time.Time
	// giveUpAsked is when each custodian last asked this server to give a
	// share up, and gaveUp the shares it gave up at their custodians'
	// asking: by the custodian's place and the decision the share was
	// released under, for as long as a share may be kept here. While the
	// mark stands no share under that decision is taken (giveUpLocked).
	giveUpAsked map[sentinel.Asker]time.Time
	gaveUp      map[gaveUpKey]gaveUpMark
	// copyGiving is who is being given a file of which chain of the copies
	// this server holds, and bundlesGiving how many bundles are being given
	// (OpenCopy).
	copyGiving    map[copyGivingKey]bool
	bundlesGiving int
	// servers are the other servers of the fleet as the policy numbers them,
	// by the digests of their sentinels' keys: under these their questions
	// for files are signed (askerOf).
	servers map[string]uint32
	// inForce is the set of custodians this destination hears, by the
	// signing key ID of the machine in each place: the policy's, until a
	// lineage its copy of the outbox keeps shows another (Custody.Lineage,
	// follow). lineage are the IDs of that lineage's re-dealings and
	// lineageSum the digest of what it was read from; lineageRefused is why
	// the lineage that a machine carried in its handshake is not taken, and
	// under the empty name the one the copy keeps, for as long as it is so.
	// keptHeld is the digest of the last lineage the copy kept that held to
	// the policy and did not carry the lineage held further, and keptRefused
	// why that is a fault, where it is one (follow); carried is, for each
	// machine that carried a lineage in its handshake, the digest of the last
	// it carried that had nothing to take (bring). followMu has one following
	// run at a time (custody.go).
	inForce        map[ids.KeyID]uint32
	lineage        []string
	lineageSum     [32]byte
	lineageRefused map[ids.KeyID]string
	keptHeld       [32]byte
	keptRefused    error
	carried        map[ids.KeyID][32]byte
	followMu       sync.Mutex
	// log is told why the lineage the copy keeps is not taken, and untaken
	// what it was told: every handshake and question comes by it (follow).
	log     *slog.Logger
	untaken trouble.Said
}

// pendingKey is one handshake's recipient key, waiting for its token.
type pendingKey struct {
	priv       []byte
	suite      kms.Suite
	decisionID ids.DecisionID
	// signer is the key the handshake was signed under: its token comes
	// under the same key or does not use the handshake up.
	signer ids.KeyID
	// assembling is the key this destination named in its answer to the
	// handshake, when it names one (ADR 0042): the token's shares are of
	// that key.
	assembling ids.KeyID
	// answered is when the handshake was taken, just before its answer
	// was given: a share that comes under it is kept from then, for what
	// its token says is left of the custodian's decision (custody.go).
	answered time.Time
	expires  time.Time
	// keySHA256 is the SHA-256 of the public half: what a custodian's
	// refusal given in this handshake names (ADR 0042, decision 6).
	keySHA256 [32]byte
	// seq is the handshake's place among those answered here: the
	// signer's oldest outstanding one is the first to give way.
	seq uint64
}

// NewReceiver validates the Config and returns a ready-to-use
// Receiver.
func NewReceiver(cfg Config) (*Receiver, error) {
	if cfg.SourceAuthorityKeys == nil {
		return nil, shared_errors.Structural(shared_errors.CodeRequiredFieldMissing, "crosscloud.NewReceiver: SourceAuthorityKeys required", nil)
	}
	if cfg.LocalTEE == nil {
		return nil, shared_errors.Structural(shared_errors.CodeRequiredFieldMissing, "crosscloud.NewReceiver: LocalTEE required", nil)
	}
	if cfg.Registrar == nil {
		return nil, shared_errors.Structural(shared_errors.CodeRequiredFieldMissing, "crosscloud.NewReceiver: Registrar required", nil)
	}
	if cfg.Kind == "" {
		return nil, shared_errors.Structural(shared_errors.CodeRequiredFieldMissing, "crosscloud.NewReceiver: Kind required", nil)
	}
	if _, err := tee.ParseProvider(string(cfg.Kind)); err != nil {
		return nil, err
	}
	if cfg.PendingTTL < 0 || cfg.MaxPending < 0 || cfg.MaxAnswered < 0 {
		return nil, shared_errors.Structural(shared_errors.CodeFieldValueInvalid, "crosscloud.NewReceiver: PendingTTL, MaxPending and MaxAnswered must not be negative", nil)
	}
	suites := cfg.Suites
	if suites.IsZero() {
		suites = kms.DefaultSuitePolicy()
	}
	custody, err := cfg.Custody.checked()
	if err != nil {
		return nil, err
	}
	r := &Receiver{
		sourceKeys:       cfg.SourceAuthorityKeys,
		localTEE:         cfg.LocalTEE,
		kind:             cfg.Kind,
		registrar:        cfg.Registrar,
		clock:            cfg.Clock,
		log:              cfg.Logger,
		ttl:              cfg.PendingTTL,
		maxPending:       cfg.MaxPending,
		maxAnswered:      cfg.MaxAnswered,
		onDelivery:       cfg.OnDelivery,
		onLate:           cfg.OnLate,
		suites:           suites,
		localMeasurement: cfg.LocalTEE.Measurement(),
		pending:          make(map[ids.RequestID]*pendingKey),
		answered:         make(map[ids.KeyID]map[ids.RequestID]time.Time),
		delivered:        make(map[ids.KeyID][32]byte),
		custody:          custody,
		assemblies:       make(map[ids.KeyID]*assembly),
		heldAsked:        make(map[string]time.Time),
		statementAsked:   make(map[sentinel.Asker]time.Time),
		giveUpAsked:      make(map[sentinel.Asker]time.Time),
		gaveUp:           make(map[gaveUpKey]gaveUpMark),
		copyGiving:       make(map[copyGivingKey]bool),
		refusals:         make(map[ids.KeyID]map[uint32]*countedRefusal),
	}
	if r.clock == nil {
		r.clock = shared_time.NewSystemClock()
	}
	if r.log == nil {
		r.log = slog.Default()
	}
	if r.ttl == 0 {
		r.ttl = DefaultPendingTTL
	}
	if r.maxPending == 0 {
		r.maxPending = DefaultMaxPending
	}
	if r.maxAnswered == 0 {
		r.maxAnswered = DefaultMaxAnswered
	}
	if custody != nil {
		r.inForce = maps.Clone(custody.Custodians)
		r.servers = custody.Statement.others()
	}
	return r, nil
}

// HandleHandshakeRequest validates a CrossCloudHandshakeRequest from
// a source authority and answers with a fresh recipient key and
// Evidence that binds it.
//
// Steps, in order:
//
//  1. Structural validation via cchr.Validate.
//  2. The declared DestinationTEEKind must be the Kind this Receiver
//     was provisioned with.
//  3. Source signature verified against the source authority's
//     pre-loaded public key. Nothing below runs for an unsigned or
//     forged request.
//  4. A destination under custody takes the lineage the request
//     carries, when it carries one (ADR 0042, decision 9; Receiver.bring),
//     and then holds the signer to the set in force: a custodian that came
//     in by a re-dealing is heard in the handshake that shows how. A
//     destination that follows no set in force refuses a request that
//     carries a lineage.
//  5. The KEM suite is chosen: the first of the source's KEMSuites this
//     destination's policy accepts (ADR 0029). A request naming none,
//     or none this policy accepts, is refused.
//  6. A new key pair under that suite is generated and recorded against
//     the request ID; a request ID already outstanding is a replay and
//     is refused rather than allowed to replace the key.
//  7. Local Evidence is quoted over kms.RecipientChallengeV2(suite, pub,
//     nonce).
//
// The returned HandshakeResponse carries the Evidence, the public key,
// its suite and a MeasurementHint (informational; the source re-derives
// the measurement from the Evidence).
func (r *Receiver) HandleHandshakeRequest(
	req cchr.CrossCloudHandshakeRequest,
) (resp HandshakeResponse, err error) {
	if err := req.Validate(); err != nil {
		return HandshakeResponse{}, err
	}
	if req.DestinationTEEKind != r.kind {
		return HandshakeResponse{}, shared_errors.Structural(
			shared_errors.CodeFieldValueInvalid,
			fmt.Sprintf("crosscloud.HandleHandshakeRequest: request is for a %q destination; this destination runs %q", req.DestinationTEEKind, r.kind),
			nil,
		)
	}
	if err := req.VerifySignature(r.sourceKeys); err != nil {
		return HandshakeResponse{}, shared_errors.Integrity(
			shared_errors.CodeSignatureInvalid,
			"crosscloud.HandleHandshakeRequest: source authority signature invalid",
			err,
		)
	}
	// A request is answered within the life of a handshake of when its
	// signer says it was made, and once (remember): a request answered
	// before, sent again, is no new one. The signer's clock bounds that
	// alone; how long what it releases is kept is counted by this
	// destination's clock (custody.go).
	if apart := r.clock.Now().Sub(req.InitiatedAt); apart > r.ttl || apart < -r.ttl {
		return HandshakeResponse{}, shared_errors.Operational(
			shared_errors.CodeSessionExpired,
			fmt.Sprintf("crosscloud.HandleHandshakeRequest: request %q was made at %s by its signer's clock, %s from this destination's: a request is answered within %s of when it was made",
				req.RequestID, req.InitiatedAt.UTC().Format(time.RFC3339), apart.Round(time.Second), r.ttl),
			nil,
		)
	}

	var (
		taken   bool
		refused error
	)
	if len(req.CustodyLineage) != 0 {
		if r.custody == nil || r.custody.Lineage == nil {
			return HandshakeResponse{}, shared_errors.Structural(
				shared_errors.CodeCrossFieldInconsistent,
				"crosscloud.HandleHandshakeRequest: the request carries the lineage of a set of custodians, and this destination follows no set in force: the policy it was given names no reserve",
				nil,
			)
		}
		taken, refused = r.bring(req.SigningKeyID, req.CustodyLineage)
	}
	// What came of the lineage is said whatever comes of the handshake.
	defer func() {
		resp.LineageTaken = taken
		if refused != nil {
			resp.LineageRefused = oneLine(refused.Error())
		}
	}()
	if _, err := r.custodianOf(req.SigningKeyID, "crosscloud.HandleHandshakeRequest"); err != nil {
		if refused != nil {
			err = fmt.Errorf("%w; the lineage the request carries was not taken: %s", err, oneLine(shared_errors.ForPeer(refused)))
		}
		return HandshakeResponse{}, err
	}

	if len(req.KEMSuites) == 0 {
		return HandshakeResponse{}, shared_errors.Structural(
			shared_errors.CodeRequiredFieldMissing,
			"crosscloud.HandleHandshakeRequest: the source names no KEM suite (ADR 0029: both daemons move together)",
			nil,
		)
	}
	suite, ok := r.suites.Choose(req.KEMSuites)
	if !ok {
		return HandshakeResponse{}, shared_errors.Authority(
			shared_errors.CodeAttestationDenied,
			fmt.Sprintf("crosscloud.HandleHandshakeRequest: none of the KEM suites the source offers (%v) is accepted under this destination's %s profile (%v)", req.KEMSuites, r.suites.Profile(), r.suites.SuiteIDs()),
			nil,
		)
	}
	priv, pub, err := suite.GenerateRecipientKey()
	if err != nil {
		return HandshakeResponse{}, err
	}
	// A destination under custody says which key it is assembling and
	// which words of the sentinel's it holds, and its TEE commits to both
	// with the handshake key.
	assembling, err := r.name()
	if err != nil {
		zeroize(priv)
		return HandshakeResponse{}, err
	}
	words, err := r.words(assembling)
	if err != nil {
		zeroize(priv)
		return HandshakeResponse{}, err
	}
	if err := r.remember(req.RequestID, req.DecisionID, req.SigningKeyID, assembling, suite, priv, pub); err != nil {
		return HandshakeResponse{}, err
	}

	challenge := kms.RecipientChallengeV2(suite, pub, req.HandshakeNonce)
	if !assembling.IsZero() {
		challenge = kms.RecipientChallengeV3(suite, pub, req.HandshakeNonce, assembling, words)
	}
	evidence, err := r.localTEE.Quote(challenge)
	if err != nil {
		r.forget(req.RequestID)
		return HandshakeResponse{}, shared_errors.Operational(
			shared_errors.CodeResourceExhausted,
			"crosscloud.HandleHandshakeRequest: local Quote failed",
			err,
		)
	}
	measurementCopy := make([]byte, len(r.localMeasurement))
	copy(measurementCopy, r.localMeasurement[:])
	return HandshakeResponse{
		Evidence:           evidence,
		MeasurementHint:    measurementCopy,
		RecipientPublicKey: pub,
		RecipientKeySuite:  string(suite),
		Assembling:         assembling,
		Words:              words,
	}, nil
}

// Suites returns the policy this destination chooses suites under.
func (r *Receiver) Suites() kms.SuitePolicy { return r.suites }

// HandleKeyReleaseToken validates a KeyReleaseToken and, on success,
// unwraps each WrappedKey and registers the result in the local
// keystore. The number of newly-registered keys is returned for
// caller diagnostics.
//
// Validation steps (in order):
//
//  1. Structural validation via krt.Validate.
//  2. Source signature verified against pre-loaded source authority key.
//  3. token.DestinationMeasurement byte-equality with local Measurement
//     (the policy gate: the source released to this workload).
//  4. The recipient key of the handshake named by token.RequestID is
//     taken out of the table (single use, whatever happens next); the
//     token must be signed under the key the handshake was signed under —
//     another signer's token does not use the handshake up — and its
//     DecisionID must match that handshake's.
//  5. For each WrappedKey:
//     a. Purpose must equal krt.PurposeSealing.
//     b. AAD must equal the canonical SHA-256(TokenID ||
//     DestinationMeasurement || KeyID) derived locally.
//     c. Suite must be the suite the handshake's key was generated
//     under; the suite opens the ciphertext with that key.
//     d. Plaintext registered via Registrar.RegisterSealing(KeyID).
//
// Keys registered before a later WrappedKey fails are NOT rolled back
// (the keystore allows overwriting, so a partial registration is
// benign — the source-side coordinator will re-issue or surface to
// the operator). The handshake key is destroyed either way, so a
// retry needs a new handshake.
//
// A destination under custody (Config.Custody) takes a token of shares
// instead, by the first four steps and then takeShares (custody.go); the
// number returned is of the keys that token's shares completed. Each kind
// of destination refuses the other's token before the handshake is used
// up.
func (r *Receiver) HandleKeyReleaseToken(token krt.KeyReleaseToken) (int, error) {
	if err := token.Validate(); err != nil {
		return 0, err
	}
	if err := token.VerifySignature(r.sourceKeys); err != nil {
		return 0, shared_errors.Integrity(
			shared_errors.CodeSignatureInvalid,
			"crosscloud.HandleKeyReleaseToken: source authority signature invalid",
			err,
		)
	}
	if !bytes.Equal(token.DestinationMeasurement, r.localMeasurement[:]) {
		return 0, shared_errors.Integrity(
			shared_errors.CodeAttestationDenied,
			"crosscloud.HandleKeyReleaseToken: token DestinationMeasurement does not match local TEE Measurement",
			nil,
		)
	}

	custodian, err := r.custodianOf(token.SigningKeyID, "crosscloud.HandleKeyReleaseToken")
	if err != nil {
		return 0, err
	}
	ofShares := len(token.Wrapped) > 0 && token.Wrapped[0].Share != nil
	switch {
	case r.custody != nil && !ofShares:
		return 0, shared_errors.Authority(
			shared_errors.CodeAttestationDenied,
			"crosscloud.HandleKeyReleaseToken: this destination takes a genome key only in custodians' shares (ADR 0042); the token carries a key",
			nil,
		)
	case r.custody == nil && ofShares:
		return 0, shared_errors.Authority(
			shared_errors.CodeAttestationDenied,
			"crosscloud.HandleKeyReleaseToken: this destination takes whole keys from one authority; the token carries a custodian's share (ADR 0042)",
			nil,
		)
	}

	pk, err := r.take(token.RequestID, token.SigningKeyID, "crosscloud.HandleKeyReleaseToken", "token")
	if err != nil {
		return 0, err
	}
	defer zeroize(pk.priv)
	if token.DecisionID != pk.decisionID {
		return 0, shared_errors.Integrity(
			shared_errors.CodeAttestationDenied,
			fmt.Sprintf("crosscloud.HandleKeyReleaseToken: token decision %q does not match the handshake's decision %q", token.DecisionID, pk.decisionID),
			nil,
		)
	}
	if r.custody != nil {
		return r.takeShares(token, pk, custodian)
	}

	registered := 0
	for i, w := range token.Wrapped {
		if w.Purpose != krt.PurposeSealing {
			return registered, shared_errors.Structural(
				shared_errors.CodeFieldValueInvalid,
				fmt.Sprintf("crosscloud.HandleKeyReleaseToken: wrapped[%d].Purpose must be PurposeSealing", i),
				nil,
			)
		}
		expectedAAD := canonicalWrapAAD(token.TokenID, token.DestinationMeasurement, w.KeyID)
		if !bytes.Equal(w.AAD, expectedAAD) {
			return registered, shared_errors.Integrity(
				shared_errors.CodeSignatureInvalid,
				fmt.Sprintf("crosscloud.HandleKeyReleaseToken: wrapped[%d].AAD does not match canonical derivation", i),
				nil,
			)
		}
		if kms.Suite(w.Suite) != pk.suite {
			return registered, shared_errors.Integrity(
				shared_errors.CodeAttestationDenied,
				fmt.Sprintf("crosscloud.HandleKeyReleaseToken: wrapped[%d] is under KEM suite %q; the handshake's key is under %q", i, w.Suite, pk.suite),
				nil,
			)
		}
		plaintext, err := pk.suite.Unwrap(kms.PurposeCrossCloudDEK, w.Ciphertext, pk.priv, w.AAD)
		if err != nil {
			return registered, err
		}
		if err := r.register(w.KeyID, plaintext); err != nil {
			zeroize(plaintext)
			// Keep the keystore's classification: a conflicting key under
			// an existing kid is the sender's problem, not an outage.
			return registered, fmt.Errorf("crosscloud.HandleKeyReleaseToken: registering wrapped[%d] (kid %q): %w", i, w.KeyID, err)
		}
		registered++
		// Best-effort zeroize of the local plaintext copy. The
		// caller's keystore now owns the material; the local stack
		// frame should not leave plaintext behind.
		zeroize(plaintext)
	}
	if r.onDelivery != nil {
		d := Delivery{DecisionID: token.DecisionID, RequestID: token.RequestID, TokenID: token.TokenID, At: r.clock.Now().UTC()}
		for _, w := range token.Wrapped {
			d.KeyIDs = append(d.KeyIDs, w.KeyID)
		}
		r.onDelivery(d)
	}
	return registered, nil
}

// register hands key to the registrar once per kid; the same key under
// the same kid again is accepted without registering it twice.
func (r *Receiver) register(kid ids.KeyID, key []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.registerLocked(kid, key)
}

// registerLocked is register with the lock held.
func (r *Receiver) registerLocked(kid ids.KeyID, key []byte) error {
	digest := sha256OfBytes(key)
	if prev, ok := r.delivered[kid]; ok && subtle.ConstantTimeCompare(prev[:], digest[:]) == 1 {
		return nil
	}
	if err := r.registrar.RegisterSealing(kid, key); err != nil {
		return err
	}
	r.delivered[kid] = digest
	return nil
}

// LocalMeasurement returns a defensive copy of the destination's
// local TEE Measurement. Useful for diagnostic logs and for
// external tools that need to compare the measurement against
// operator-supplied allow-lists.
func (r *Receiver) LocalMeasurement() []byte {
	out := make([]byte, len(r.localMeasurement))
	copy(out, r.localMeasurement[:])
	return out
}

// Outstanding reports how many handshakes are waiting for their token.
func (r *Receiver) Outstanding() int {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.purgeExpiredLocked()
	return len(r.pending)
}

// remember records a handshake's key. A request answered before is
// refused, not answered again: answering it again would let a replayed
// handshake take a place in the table, or invalidate the key the source
// is about to wrap to. Each signer has MaxPending places: past them, its
// own oldest outstanding handshake gives way, and no other signer's.
func (r *Receiver) remember(id ids.RequestID, decision ids.DecisionID, signer, assembling ids.KeyID, suite kms.Suite, priv, pub []byte) error {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := r.clock.Now()
	r.purgeExpiredLocked()
	r.forgetAnsweredLocked(now)
	seen := r.answered[signer]
	if _, again := seen[id]; again {
		zeroize(priv)
		return shared_errors.Integrity(
			shared_errors.CodeAttestationDenied,
			fmt.Sprintf("crosscloud.HandleHandshakeRequest: request %q was answered here before: a request is answered once (replay?)", id),
			nil,
		)
	}
	if _, dup := r.pending[id]; dup {
		zeroize(priv)
		return shared_errors.Integrity(
			shared_errors.CodeAttestationDenied,
			fmt.Sprintf("crosscloud.HandleHandshakeRequest: request %q already has an outstanding handshake (replay?)", id),
			nil,
		)
	}
	if len(seen) >= r.maxAnswered {
		zeroize(priv)
		return shared_errors.Operational(
			shared_errors.CodeResourceExhausted,
			fmt.Sprintf("crosscloud.HandleHandshakeRequest: %d requests signed under %q answered here in the last %s: no more are answered until the oldest are", len(seen), signer, 2*r.ttl),
			nil,
		)
	}
	var (
		mine   int
		oldest ids.RequestID
	)
	for other, pk := range r.pending {
		if pk.signer != signer {
			continue
		}
		if mine++; oldest == "" || pk.seq < r.pending[oldest].seq {
			oldest = other
		}
	}
	if mine >= r.maxPending {
		zeroize(r.pending[oldest].priv)
		delete(r.pending, oldest)
	}
	if seen == nil {
		seen = map[ids.RequestID]time.Time{}
		r.answered[signer] = seen
	}
	seen[id] = now
	r.seq++
	r.pending[id] = &pendingKey{
		priv:       priv,
		suite:      suite,
		decisionID: decision,
		signer:     signer,
		assembling: assembling,
		answered:   now,
		expires:    now.Add(r.ttl),
		keySHA256:  sha256OfBytes(pub),
		seq:        r.seq,
	}
	// The key is erased when its life ends, whether anything comes for it
	// or not (finding A8-10): a token taken on its way and the key left in
	// memory would open the genome's key, and with no other handshake the
	// purge at the next would not come.
	time.AfterFunc(r.ttl, func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		r.purgeExpiredLocked()
	})
	return nil
}

// forgetAnsweredLocked forgets the requests answered more than twice
// PendingTTL ago: one made before that is too old to be answered.
func (r *Receiver) forgetAnsweredLocked(now time.Time) {
	for signer, seen := range r.answered {
		for id, at := range seen {
			if now.Sub(at) > 2*r.ttl {
				delete(seen, id)
			}
		}
		if len(seen) == 0 {
			delete(r.answered, signer)
		}
	}
}

// take removes and returns the key for id. It is gone afterwards even if
// the caller then fails: a handshake is answered once — its key opens at
// most one token, or a custodian's refusal is given in it and no token
// comes. A token or a refusal under another key than the handshake's is
// refused first and takes nothing: one custodian's word does not use up
// another's handshake. where and what name the caller and what came, for
// the refusal's text.
func (r *Receiver) take(id ids.RequestID, signer ids.KeyID, where, what string) (*pendingKey, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	pk, ok := r.pending[id]
	if ok && pk.signer != signer {
		return nil, shared_errors.Integrity(
			shared_errors.CodeAttestationDenied,
			fmt.Sprintf("%s: the %s is signed under key %q; the handshake of request %q was signed under %q", where, what, signer, id, pk.signer),
			nil,
		)
	}
	delete(r.pending, id)
	if ok && !r.clock.Now().Before(pk.expires) {
		zeroize(pk.priv)
		ok = false
	}
	if !ok {
		return nil, shared_errors.Integrity(
			shared_errors.CodeAttestationDenied,
			fmt.Sprintf("%s: no outstanding handshake for request %q (expired, already used, or never issued)", where, id),
			nil,
		)
	}
	return pk, nil
}

// forget drops the key of a handshake that was not answered after all:
// the request was not answered, and is answered when it comes again.
func (r *Receiver) forget(id ids.RequestID) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if pk, ok := r.pending[id]; ok {
		zeroize(pk.priv)
		delete(r.pending, id)
		delete(r.answered[pk.signer], id)
	}
}

func (r *Receiver) purgeExpiredLocked() {
	now := r.clock.Now()
	for id, pk := range r.pending {
		if !now.Before(pk.expires) {
			zeroize(pk.priv)
			delete(r.pending, id)
		}
	}
}

// canonicalWrapAAD MUST mirror exactly the AAD derivation used on the
// source-side coordinator (kms.canonicalWrapAAD). They are
// independent implementations of the same canonical formula:
//
//	AAD = SHA-256(TokenID || DestinationMeasurement || KeyID)
//
// The duplication is intentional: source and destination derive the
// AAD from independent codepaths and compare byte-for-byte, so a
// drift in either implementation surfaces immediately as an
// Integrity-class rejection at the destination.
func canonicalWrapAAD(tokenID ids.DecisionID, destinationMeasurement []byte, keyID ids.KeyID) []byte {
	buf := make([]byte, 0, len(tokenID)+len(destinationMeasurement)+len(keyID))
	buf = append(buf, []byte(tokenID)...)
	buf = append(buf, destinationMeasurement...)
	buf = append(buf, []byte(keyID)...)
	h := sha256OfBytes(buf)
	return h[:]
}

// zeroize overwrites the slice with zero bytes. Best-effort defense
// against key material lingering in memory after use.
func zeroize(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
