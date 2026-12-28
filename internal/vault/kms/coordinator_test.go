// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package kms

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"testing"
	stdtime "time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	cchr "github.com/vault-genome/vaultgenome-core/internal/contracts/cross_cloud_handshake_request"
	krt "github.com/vault-genome/vaultgenome-core/internal/contracts/key_release_token"
	rr "github.com/vault-genome/vaultgenome-core/internal/contracts/release_refusal"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
)

// --- Test mocks ----------------------------------------------------

type emittedEvent struct {
	Kind       audit_event.Kind
	Payload    []byte
	SessionID  ids.SessionID
	ManifestID ids.ManifestID
	RequestID  ids.RequestID
}

type fakeAuditChain struct {
	events   []emittedEvent
	failKind audit_event.Kind // if non-empty, Emit fails for this kind
	counter  int
}

func newFakeAuditChain() *fakeAuditChain {
	return &fakeAuditChain{events: []emittedEvent{}}
}

func (f *fakeAuditChain) Emit(
	kind audit_event.Kind,
	payload []byte,
	sessionID ids.SessionID,
	manifestID ids.ManifestID,
	requestID ids.RequestID,
) (ids.AuditEventID, error) {
	if f.failKind == kind {
		return "", errors.New("audit chain emit failed (test injection)")
	}
	f.counter++
	f.events = append(f.events, emittedEvent{Kind: kind, Payload: payload, SessionID: sessionID, ManifestID: manifestID, RequestID: requestID})
	return ids.AuditEventID(fmt.Sprintf("audit-%d", f.counter)), nil
}

type fakeIDGen struct {
	reqCounter      int
	decisionCounter int
}

func (g *fakeIDGen) NewRequestID() (ids.RequestID, error) {
	g.reqCounter++
	return ids.RequestID(fmt.Sprintf("xcc-req-%04d", g.reqCounter)), nil
}

func (g *fakeIDGen) NewDecisionID() (ids.DecisionID, error) {
	g.decisionCounter++
	return ids.DecisionID(fmt.Sprintf("xcc-dec-%04d", g.decisionCounter)), nil
}

// producerBackedTransport simulates a destination by holding a real
// tee.Producer. By default it behaves like an honest destination of ADR
// 0009 and ADR 0029 under the general profile: it takes the first suite
// the source offers that the general profile accepts, generates a key
// under it per handshake and quotes over RecipientChallengeV2(suite,
// key, nonce). The remaining knobs model destinations and networks that
// must be refused.
type producerBackedTransport struct {
	producer      tee.Producer
	handshakeErr  error
	tokenErr      error
	emptyEvidence bool // destination returns no Evidence

	withholdKey    bool        // destination presents no recipient key (pre-ADR-0009)
	withholdSuite  bool        // destination presents a key but names no suite (pre-ADR-0029)
	answerSuite    string      // destination labels its answer with this suite instead of the real one
	suites         SuitePolicy // the destination's own policy; zero = general
	quoteBareNonce bool        // destination quotes over the bare nonce, not the challenge
	substituteKey  []byte      // a man in the middle replaces the presented key
	chosenKey      []byte      // the destination itself presents (and quotes over) this key
	assembling     ids.KeyID   // the destination says it is assembling this key, and quotes over the name (ADR 0042)
	renameTo       ids.KeyID   // a man in the middle replaces the name the destination quoted over
	// words are the words of the sentinel's the destination says it holds,
	// and quotes over with the name (ADR 0042, decision 6); rewordTo, when
	// set, is what a man in the middle puts in their place.
	words    []OutboxWord
	rewordTo *[]OutboxWord

	recipientPriv  []byte // private half of the key the destination generated
	recipientPub   []byte // the key the destination presented
	recipientSuite Suite  // the suite the destination generated the key under
	sentTokens     []krt.KeyReleaseToken
	sentHandshakes []cchr.CrossCloudHandshakeRequest

	// What the destination was given in place of a token (ADR 0042,
	// decision 6): a custodian's refusal. refusalErr has it not take one;
	// onRefusal is called as one arrives.
	sentRefusals []rr.ReleaseRefusal
	refusalErr   error
	onRefusal    func()

	onToken func() // called as a token arrives
}

func (t *producerBackedTransport) SendKeyReleaseRefusal(_ context.Context, _ string, refusal rr.ReleaseRefusal) error {
	if t.onRefusal != nil {
		t.onRefusal()
	}
	if t.refusalErr != nil {
		return t.refusalErr
	}
	t.sentRefusals = append(t.sentRefusals, refusal)
	return nil
}

func (t *producerBackedTransport) SendHandshakeRequest(
	ctx context.Context,
	endpoint string,
	req cchr.CrossCloudHandshakeRequest,
) (HandshakeResponse, error) {
	t.sentHandshakes = append(t.sentHandshakes, req)
	if t.handshakeErr != nil {
		return HandshakeResponse{}, t.handshakeErr
	}
	if t.emptyEvidence {
		return HandshakeResponse{}, nil
	}
	policy := t.suites
	if policy.IsZero() {
		policy = PolicyForThisProcess()
	}
	suite, ok := policy.Choose(req.KEMSuites)
	if !ok {
		return HandshakeResponse{}, fmt.Errorf("fake destination: none of %v is accepted under %s", req.KEMSuites, policy.Profile())
	}
	priv, pub, err := suite.GenerateRecipientKey()
	if err != nil {
		return HandshakeResponse{}, err
	}
	t.recipientPriv, t.recipientPub, t.recipientSuite = priv, pub, suite
	if t.chosenKey != nil {
		t.recipientPriv, t.recipientPub = nil, t.chosenKey
	}
	challenge := RecipientChallengeV2(suite, t.recipientPub, req.HandshakeNonce)
	if t.assembling != "" {
		challenge = RecipientChallengeV3(suite, t.recipientPub, req.HandshakeNonce, t.assembling, t.words)
	}
	if t.quoteBareNonce {
		challenge = req.HandshakeNonce
	}
	evidence, err := t.producer.Quote(challenge)
	if err != nil {
		return HandshakeResponse{}, err
	}
	m := t.producer.Measurement()
	resp := HandshakeResponse{Evidence: evidence, MeasurementHint: m[:], RecipientPublicKey: t.recipientPub, RecipientKeySuite: string(suite), Assembling: t.assembling, Words: t.words}
	if t.renameTo != "" {
		resp.Assembling = t.renameTo
	}
	if t.rewordTo != nil {
		resp.Words = *t.rewordTo
	}
	switch {
	case t.withholdKey:
		resp.RecipientPublicKey = nil
	case t.substituteKey != nil:
		resp.RecipientPublicKey = t.substituteKey
	}
	if t.withholdSuite {
		resp.RecipientKeySuite = ""
	}
	if t.answerSuite != "" {
		resp.RecipientKeySuite = t.answerSuite
	}
	return resp, nil
}

func (t *producerBackedTransport) SendKeyReleaseToken(
	ctx context.Context,
	endpoint string,
	token krt.KeyReleaseToken,
) error {
	if t.onToken != nil {
		t.onToken()
	}
	if t.tokenErr != nil {
		return t.tokenErr
	}
	t.sentTokens = append(t.sentTokens, token)
	return nil
}

// deterministicNonceSource returns a fixed-content nonce padded to n
// bytes; lets us assert nonce-related fields without RNG variability.
func deterministicNonceSource(seed byte) NonceSource {
	return func(n int) ([]byte, error) {
		out := make([]byte, n)
		for i := range out {
			out[i] = seed + byte(i)
		}
		return out, nil
	}
}

func failingNonceSource(_ int) ([]byte, error) {
	return nil, errors.New("rng failure (test injection)")
}

func tooShortNonceSource(_ int) ([]byte, error) {
	return []byte{1, 2, 3}, nil
}

// --- Test fixtures -------------------------------------------------

// fixture builds a fully-wired Coordinator with a destination-side
// simulated TEE producer / verifier and an allow-listed measurement.
type fixture struct {
	coord        *Coordinator
	auditChain   *fakeAuditChain
	idGen        *fakeIDGen
	transport    *producerBackedTransport
	keyStore     *keys.InMemoryStore
	sourceKID    ids.KeyID
	destKind     tee.Provider
	destMeasure  tee.Measurement
	destProducer *tee.Simulated
	registry     *tee.Registry
}

func makeFixture(t *testing.T) *fixture {
	t.Helper()
	return makeFixtureWith(t, nil)
}

// makeFixtureUnder builds the fixture with the source under the given
// suite policy (the destination keeps the general profile unless the
// test sets f.transport.suites).
func makeFixtureUnder(t *testing.T, suites SuitePolicy) *fixture {
	t.Helper()
	return makeFixtureWith(t, nil, func(c *Config) { c.Suites = suites })
}

// makeFixtureWith builds the fixture with the destination's verifier
// wrapped — a verifier that says more than the measurement, for the
// audit record tests — or as it is when wrap is nil.
func makeFixtureWith(t *testing.T, wrap func(tee.Verifier) tee.Verifier, tune ...func(*Config)) *fixture {
	t.Helper()
	clock := shared_time.NewFakeClock(stdtime.Date(2026, 5, 9, 12, 0, 0, 0, stdtime.UTC))

	// Source-authority signing key.
	keyStore := keys.NewInMemoryStore(clock)
	sourceKID := ids.KeyID("source-auth-1")
	_, err := keyStore.GenerateSigning(sourceKID, keys.PurposeSigningAuthority)
	require.NoError(t, err)

	// Destination simulated TEE producer + matching verifier in registry.
	destDescriptor := []byte("vault-genome-destination-test")
	destSeed := make([]byte, 32)
	for i := range destSeed {
		destSeed[i] = byte(0x80 + i)
	}
	destProducer, err := tee.NewSimulated(destDescriptor, destSeed)
	require.NoError(t, err)

	destMeasurement := destProducer.Measurement()
	destMeasurementBytes := make([]byte, 32)
	copy(destMeasurementBytes, destMeasurement[:])

	var verifier tee.Verifier = tee.NewSimulatedVerifier(destProducer.PublicKey(), destMeasurement)
	if wrap != nil {
		verifier = wrap(verifier)
	}
	registry := tee.NewRegistryOf(map[tee.Provider]tee.Verifier{tee.ProviderSimulated: verifier})

	policy, err := NewAllowListPolicy("policy-test-v1", map[tee.Provider][][]byte{
		tee.ProviderSimulated: {destMeasurementBytes},
	})
	require.NoError(t, err)

	auditChain := newFakeAuditChain()
	idGen := &fakeIDGen{}
	transport := &producerBackedTransport{producer: destProducer}

	ccfg := Config{
		AuditChain:   auditChain,
		Signer:       keyStore,
		Verifiers:    registry,
		Policy:       policy,
		Transport:    transport,
		IDGenerator:  idGen,
		NonceSource:  deterministicNonceSource(0xA0),
		Clock:        clock,
		SigningKeyID: sourceKID,
	}
	for _, f := range tune {
		f(&ccfg)
	}
	coord, err := NewCoordinator(ccfg)
	require.NoError(t, err)

	return &fixture{
		coord:        coord,
		auditChain:   auditChain,
		idGen:        idGen,
		transport:    transport,
		keyStore:     keyStore,
		sourceKID:    sourceKID,
		destKind:     tee.ProviderSimulated,
		destMeasure:  destMeasurement,
		destProducer: destProducer,
		registry:     registry,
	}
}

func validKeyMaterial() []KeyMaterial {
	return []KeyMaterial{
		{KeyID: ids.KeyID("dek-1"), Purpose: krt.PurposeSealing, Plaintext: []byte("super-secret-DEK-bytes-vault-001")},
		{KeyID: ids.KeyID("dek-2"), Purpose: krt.PurposeSealing, Plaintext: []byte("super-secret-DEK-bytes-vault-002")},
	}
}

func validRequest(f *fixture) CoordinationRequest {
	return CoordinationRequest{
		DecisionID:          ids.DecisionID("dec-vault-0001"),
		DestinationKind:     f.destKind,
		DestinationEndpoint: "https://acp-bootstrap.example.com:8443",
		KeysToRelease:       validKeyMaterial(),
		SessionID:           ids.SessionID("sess-0001"),
		ManifestID:          ids.ManifestID("man-0001"),
	}
}

// --- NewCoordinator constructor tests ------------------------------

func TestNewCoordinator_RequiresAllFields(t *testing.T) {
	t.Parallel()
	clock := shared_time.NewFakeClock(stdtime.Now())
	store := keys.NewInMemoryStore(clock)
	registry, err := tee.NewRegistry(nil)
	require.NoError(t, err)
	policy, err := NewAllowListPolicy("v1", nil)
	require.NoError(t, err)

	full := Config{
		AuditChain:   newFakeAuditChain(),
		Signer:       store,
		Verifiers:    registry,
		Policy:       policy,
		Transport:    &producerBackedTransport{},
		IDGenerator:  &fakeIDGen{},
		NonceSource:  deterministicNonceSource(0),
		Clock:        clock,
		SigningKeyID: ids.KeyID("k1"),
	}

	// Each pruned field must trigger error.
	cases := []struct {
		name   string
		mutate func(c *Config)
	}{
		{"AuditChain", func(c *Config) { c.AuditChain = nil }},
		{"Signer", func(c *Config) { c.Signer = nil }},
		{"Verifiers", func(c *Config) { c.Verifiers = nil }},
		{"Policy", func(c *Config) { c.Policy = nil }},
		{"Transport", func(c *Config) { c.Transport = nil }},
		{"IDGenerator", func(c *Config) { c.IDGenerator = nil }},
		{"NonceSource", func(c *Config) { c.NonceSource = nil }},
		{"Clock", func(c *Config) { c.Clock = nil }},
		{"SigningKeyID", func(c *Config) { c.SigningKeyID = "" }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cp := full
			tc.mutate(&cp)
			_, err := NewCoordinator(cp)
			require.Error(t, err)
			require.True(t, shared_errors.Is(err, shared_errors.CategoryStructural))
		})
	}

	// Full config succeeds.
	_, err = NewCoordinator(full)
	require.NoError(t, err)
}

// --- CoordinateRestore happy path ----------------------------------

func TestCoordinateRestore_HappyPath(t *testing.T) {
	t.Parallel()
	f := makeFixture(t)
	res, err := f.coord.CoordinateRestore(context.Background(), validRequest(f))
	require.NoError(t, err)

	// Result fields populated.
	require.NotEmpty(t, res.HandshakeRequestID)
	require.NotEmpty(t, res.HandshakeAuditID)
	require.NotEmpty(t, res.AttestationAuditID)
	require.NotEmpty(t, res.KeyReleaseAuditID)
	require.Equal(t, []byte(f.destMeasure[:]), []byte(res.DestinationMeasurement))
	require.Equal(t, "policy-test-v1", res.PolicyVersion)
	require.NotEmpty(t, res.TokenID)

	// Three audit events emitted in strict order.
	require.Len(t, f.auditChain.events, 3)
	require.Equal(t, audit_event.KindCrossCloudHandshakeInitiated, f.auditChain.events[0].Kind)
	require.Equal(t, audit_event.KindCrossCloudAttestationVerified, f.auditChain.events[1].Kind)
	require.Equal(t, audit_event.KindKeyReleaseAuthorized, f.auditChain.events[2].Kind)

	// Each event tagged with the same RequestID correlator.
	require.Equal(t, res.HandshakeRequestID, f.auditChain.events[0].RequestID)
	require.Equal(t, res.HandshakeRequestID, f.auditChain.events[1].RequestID)
	require.Equal(t, res.HandshakeRequestID, f.auditChain.events[2].RequestID)

	// One handshake dispatched.
	require.Len(t, f.transport.sentHandshakes, 1)
	hs := f.transport.sentHandshakes[0]
	require.Equal(t, res.HandshakeRequestID, hs.RequestID)
	require.Equal(t, ids.DecisionID("dec-vault-0001"), hs.DecisionID)
	require.Equal(t, f.destKind, hs.DestinationTEEKind)
	require.GreaterOrEqual(t, len(hs.HandshakeNonce), tee.NonceMinBytes)
	require.NotEmpty(t, hs.Signature)
	require.Equal(t, res.HandshakeAuditID, hs.AuditEventID)

	// One token dispatched, with two wrapped keys.
	require.Len(t, f.transport.sentTokens, 1)
	tok := f.transport.sentTokens[0]
	require.Equal(t, res.TokenID, tok.TokenID)
	require.Equal(t, ids.DecisionID("dec-vault-0001"), tok.DecisionID)
	require.Equal(t, res.HandshakeRequestID, tok.RequestID)
	require.Equal(t, []byte(f.destMeasure[:]), []byte(tok.DestinationMeasurement))
	require.Len(t, tok.Wrapped, 2)
	for _, w := range tok.Wrapped {
		require.Equal(t, krt.PurposeSealing, w.Purpose)
		require.NotEmpty(t, w.Ciphertext)
		require.NotEmpty(t, w.AAD)
	}
	require.Equal(t, "policy-test-v1", tok.PolicyVersion)
	require.Equal(t, res.KeyReleaseAuditID, tok.AuditEventID)
	require.NotEmpty(t, tok.Signature)
}

// TestCoordinateRestore_TokenUnwrapsAtDestination exercises the full
// crypto loop: each DEK is encapsulated to the key the destination
// attested, and only that key's private half opens it.
func TestCoordinateRestore_TokenUnwrapsAtDestination(t *testing.T) {
	t.Parallel()
	f := makeFixture(t)
	req := validRequest(f)
	res, err := f.coord.CoordinateRestore(context.Background(), req)
	require.NoError(t, err)
	pubHash := sha256.Sum256(f.transport.recipientPub)
	require.Equal(t, pubHash[:], res.RecipientKeySHA256)

	require.Len(t, f.transport.sentTokens, 1)
	tok := f.transport.sentTokens[0]
	require.Equal(t, DefaultSuitePolicy().Writes(), res.RecipientKeySuite, "a source and a destination of the default profile meet on its first suite")
	require.Equal(t, uint16(2), tok.SchemaVersion)
	otherPriv, _, err := f.transport.recipientSuite.GenerateRecipientKey()
	require.NoError(t, err)
	for i, w := range tok.Wrapped {
		require.Equal(t, string(f.transport.recipientSuite), w.Suite, "wrapped key #%d names the handshake's suite", i)
		plain, err := Suite(w.Suite).Unwrap(PurposeCrossCloudDEK, w.Ciphertext, f.transport.recipientPriv, w.AAD)
		require.NoError(t, err, "wrapped key #%d must open with the attested key", i)
		require.Equal(t, req.KeysToRelease[i].Plaintext, plain, "round-trip plaintext must match")

		_, err = Suite(w.Suite).Unwrap(PurposeCrossCloudDEK, w.Ciphertext, otherPriv, w.AAD)
		require.Error(t, err, "wrapped key #%d opened with a key the destination never attested", i)
	}
}

// Under the fips profile the source offers only the suites the profile
// accepts, the destination meets it on P-384, every wrapped key says so,
// and the audit chain records the profile.
func TestCoordinateRestore_FIPSProfileMeetsOnP384(t *testing.T) {
	t.Parallel()
	fips, err := NewSuitePolicy(ProfileFIPS, nil)
	require.NoError(t, err)
	f := makeFixtureUnder(t, fips)
	res, err := f.coord.CoordinateRestore(context.Background(), validRequest(f))
	require.NoError(t, err)
	require.Equal(t, SuiteHPKEP384, res.RecipientKeySuite)
	require.Len(t, f.transport.sentHandshakes, 1)
	require.Equal(t, uint16(2), f.transport.sentHandshakes[0].SchemaVersion)
	require.Equal(t, fips.SuiteIDs(), f.transport.sentHandshakes[0].KEMSuites)
	require.Len(t, f.transport.recipientPub, SuiteHPKEP384.PublicKeySize())
	for _, w := range f.transport.sentTokens[0].Wrapped {
		require.Equal(t, "hpke-p384-v2", w.Suite)
		plain, err := SuiteHPKEP384.Unwrap(PurposeCrossCloudDEK, w.Ciphertext, f.transport.recipientPriv, w.AAD)
		require.NoError(t, err)
		require.NotEmpty(t, plain)
	}
	var released keyReleaseAuthorizedPayload
	require.NoError(t, json.Unmarshal(f.auditChain.events[2].Payload, &released))
	require.Equal(t, "hpke-p384-v2", released.DeliveryMode)
	require.Equal(t, "fips", released.CryptoProfile)
}

// A destination that answers under a suite the source's profile does not
// accept is refused before anything is verified or wrapped, on the record.
func TestCoordinateRestore_RefusesSuiteOutsideProfile(t *testing.T) {
	t.Parallel()
	fips, err := NewSuitePolicy(ProfileFIPS, nil)
	require.NoError(t, err)
	f := makeFixtureUnder(t, fips)
	f.transport.answerSuite = "hpke-x25519-v2"
	_, err = f.coord.CoordinateRestore(context.Background(), validRequest(f))
	requireRefusedBeforeRelease(t, f, err)
	require.ErrorContains(t, err, "does not accept")
}

// A destination that names no suite — one of an earlier release — is
// refused: both daemons move together (ADR 0029).
func TestCoordinateRestore_RefusesAnswerWithoutSuite(t *testing.T) {
	t.Parallel()
	f := makeFixture(t)
	f.transport.withholdSuite = true
	_, err := f.coord.CoordinateRestore(context.Background(), validRequest(f))
	requireRefusedBeforeRelease(t, f, err)
	require.ErrorContains(t, err, "named no KEM suite")
}

// A suite label swapped in transit for one of another key size is refused
// as a key that is no key of that suite; the challenge commits to the
// label as well, for the day two suites share a key size.
func TestCoordinateRestore_RefusesSwappedSuiteLabel(t *testing.T) {
	t.Parallel()
	f := makeFixture(t)
	// the key was generated, and quoted, under the profile's first suite;
	// the answer labels it with another suite the policy accepts
	swapped := SuiteHPKEP384
	if DefaultSuitePolicy().Writes() == swapped {
		swapped = SuiteHPKEMLKEM768
	}
	f.transport.answerSuite = string(swapped)
	_, err := f.coord.CoordinateRestore(context.Background(), validRequest(f))
	requireRefusedBeforeRelease(t, f, err)
}

// The two sides meet on the hybrid when the source is cnsa and the
// destination fips: the only suite both accept.
func TestCoordinateRestore_CNSASourceMeetsFIPSDestinationOnTheHybrid(t *testing.T) {
	t.Parallel()
	cnsa, err := NewSuitePolicy(ProfileCNSA, nil)
	require.NoError(t, err)
	f := makeFixtureUnder(t, cnsa)
	f.transport.suites, err = NewSuitePolicy(ProfileFIPS, nil)
	require.NoError(t, err)
	res, err := f.coord.CoordinateRestore(context.Background(), validRequest(f))
	require.NoError(t, err)
	require.Equal(t, SuiteHPKEMLKEM1024P384, res.RecipientKeySuite)
	require.Len(t, f.transport.recipientPub, 1665)
}

// TestCoordinateRestore_DefectB_TokenPlusMeasurementRevealsNothing is the
// regression test for defect (b). The old wrap key was
// SHA-256("vault-genome-xcc-wrap-v1" ‖ measurement), and the measurement is
// public, so anyone holding a token could open its DEKs. An eavesdropper
// with the token and the measurement must now learn nothing, whichever way
// they try to use the measurement.
func TestCoordinateRestore_DefectB_TokenPlusMeasurementRevealsNothing(t *testing.T) {
	t.Parallel()
	f := makeFixture(t)
	req := validRequest(f)
	_, err := f.coord.CoordinateRestore(context.Background(), req)
	require.NoError(t, err)
	tok := f.transport.sentTokens[0]
	measurement := tok.DestinationMeasurement // public: it is in the token itself

	oldKey := sha256.Sum256(append([]byte("vault-genome-xcc-wrap-v1"), measurement...))
	for i, w := range tok.Wrapped {
		_, err := aeadOpen(oldKey[:], w.Ciphertext, w.AAD)
		require.Error(t, err, "wrapped key #%d opened under the old measurement-derived key", i)
		_, err = aeadOpen(oldKey[:], w.Ciphertext[RecipientKeySize:], w.AAD)
		require.Error(t, err, "wrapped key #%d opened under the old key past the ephemeral share", i)
		_, err = X25519KeyUnwrapper{}.Unwrap(w.Ciphertext, measurement, w.AAD)
		require.Error(t, err, "wrapped key #%d opened with the measurement as an X25519 key (legacy ECIES)", i)
		_, err = DefaultSuitePolicy().Writes().Unwrap(PurposeCrossCloudDEK, w.Ciphertext, measurement, w.AAD)
		require.Error(t, err, "wrapped key #%d opened with the measurement as a recipient key (HPKE)", i)
		require.NotContains(t, string(w.Ciphertext), string(req.KeysToRelease[i].Plaintext))
	}
}

// --- A destination that cannot prove its key gets nothing ------------

func requireRefusedBeforeRelease(t *testing.T, f *fixture, err error) {
	t.Helper()
	require.Error(t, err)
	require.True(t, shared_errors.Is(err, shared_errors.CategoryIntegrity), "got %v", err)
	require.Empty(t, f.transport.sentTokens, "no token may leave for an unproven key")
	requireDenied(t, f, 1, denialAttestation)
}

// requireDenied checks the flow ended on the record with a refusal at
// stage, after the given number of earlier events and with nothing
// verified-then-authorised in between.
func requireDenied(t *testing.T, f *fixture, before int, stage string) {
	t.Helper()
	require.Len(t, f.auditChain.events, before+1, "the refusal closes the flow on the record")
	require.Equal(t, audit_event.KindCrossCloudHandshakeInitiated, f.auditChain.events[0].Kind)
	last := f.auditChain.events[before]
	require.Equal(t, audit_event.KindKeyReleaseDenied, last.Kind)
	var p keyReleaseDeniedPayload
	require.NoError(t, json.Unmarshal(last.Payload, &p))
	require.Equal(t, stage, p.Stage)
	require.NotEmpty(t, p.Reason)
	require.Equal(t, f.auditChain.events[0].RequestID, last.RequestID)
}

func TestCoordinateRestore_RefusesDestinationWithoutRecipientKey(t *testing.T) {
	t.Parallel()
	f := makeFixture(t)
	f.transport.withholdKey = true
	_, err := f.coord.CoordinateRestore(context.Background(), validRequest(f))
	requireRefusedBeforeRelease(t, f, err)
}

// A man in the middle swaps the destination's key for their own. The
// genuine Evidence was quoted over the real key, so it no longer verifies.
func TestCoordinateRestore_RefusesSubstitutedRecipientKey(t *testing.T) {
	t.Parallel()
	f := makeFixture(t)
	_, attackerPub := newDefaultRecipient(t)
	f.transport.substituteKey = attackerPub
	_, err := f.coord.CoordinateRestore(context.Background(), validRequest(f))
	requireRefusedBeforeRelease(t, f, err)
}

// Evidence over the bare nonce proves the TEE is genuine and fresh but
// says nothing about the key; it is not enough.
func TestCoordinateRestore_RefusesEvidenceNotBoundToKey(t *testing.T) {
	t.Parallel()
	f := makeFixture(t)
	f.transport.quoteBareNonce = true
	_, err := f.coord.CoordinateRestore(context.Background(), validRequest(f))
	requireRefusedBeforeRelease(t, f, err)
}

// A genuine TEE that attests a degenerate key (all-zero, a low-order
// point) passes attestation; the key itself must still be refused before
// anything is verified-on-record or wrapped to it.
func TestCoordinateRestore_RefusesLowOrderRecipientKey(t *testing.T) {
	t.Parallel()
	f := makeFixture(t)
	f.transport.chosenKey = make([]byte, RecipientKeySize)
	_, err := f.coord.CoordinateRestore(context.Background(), validRequest(f))
	requireRefusedBeforeRelease(t, f, err)
}

// The audit chain records which attested key the DEKs went to and how.
func TestCoordinateRestore_AuditRecordsRecipientKey(t *testing.T) {
	t.Parallel()
	f := makeFixture(t)
	_, err := f.coord.CoordinateRestore(context.Background(), validRequest(f))
	require.NoError(t, err)
	want := sha256.Sum256(f.transport.recipientPub)

	var verified attestationVerifiedPayload
	require.NoError(t, json.Unmarshal(f.auditChain.events[1].Payload, &verified))
	require.Equal(t, want[:], verified.RecipientKeySHA256)

	var released keyReleaseAuthorizedPayload
	require.NoError(t, json.Unmarshal(f.auditChain.events[2].Payload, &released))
	require.Equal(t, want[:], released.RecipientKeySHA256)
	require.Equal(t, string(DefaultSuitePolicy().Writes()), released.DeliveryMode)
	require.Equal(t, string(DefaultSuitePolicy().Profile()), released.CryptoProfile)
	require.Equal(t, string(DefaultSuitePolicy().Writes()), verified.RecipientKeySuite)
}

// --- CoordinateRestore error paths ---------------------------------

func TestCoordinateRestore_ValidationErrors(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name string
		mut  func(r *CoordinationRequest)
	}{
		{"DecisionID empty", func(r *CoordinationRequest) { r.DecisionID = "" }},
		{"DestinationKind empty", func(r *CoordinationRequest) { r.DestinationKind = "" }},
		{"DestinationKind unregistered", func(r *CoordinationRequest) { r.DestinationKind = tee.ProviderGCPSEVSNP }},
		{"Endpoint empty", func(r *CoordinationRequest) { r.DestinationEndpoint = "" }},
		{"KeysToRelease empty", func(r *CoordinationRequest) { r.KeysToRelease = nil }},
		{"KeyMaterial KeyID empty", func(r *CoordinationRequest) { r.KeysToRelease[0].KeyID = "" }},
		{"KeyMaterial Plaintext empty", func(r *CoordinationRequest) { r.KeysToRelease[0].Plaintext = nil }},
		{"SourceMeasurement wrong size", func(r *CoordinationRequest) { r.SourceMeasurement = []byte{1, 2, 3} }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := makeFixture(t)
			req := validRequest(f)
			tc.mut(&req)
			_, err := f.coord.CoordinateRestore(context.Background(), req)
			require.Error(t, err)
			require.True(t, shared_errors.Is(err, shared_errors.CategoryStructural))
			require.Empty(t, f.auditChain.events, "no audit emission on input validation failure")
		})
	}
}

func TestCoordinateRestore_NonceSourceFailureIsOperational(t *testing.T) {
	t.Parallel()
	f := makeFixture(t)
	// Replace the coordinator with a failing nonce source.
	bad := *f.coord
	bad.nonceSource = failingNonceSource
	_, err := bad.CoordinateRestore(context.Background(), validRequest(f))
	require.Error(t, err)
	require.True(t, shared_errors.Is(err, shared_errors.CategoryOperational))
	require.Empty(t, f.auditChain.events)
}

func TestCoordinateRestore_NonceTooShortIsStructural(t *testing.T) {
	t.Parallel()
	f := makeFixture(t)
	bad := *f.coord
	bad.nonceSource = tooShortNonceSource
	_, err := bad.CoordinateRestore(context.Background(), validRequest(f))
	require.Error(t, err)
	require.True(t, shared_errors.Is(err, shared_errors.CategoryStructural))
}

func TestCoordinateRestore_HandshakeAuditEmitFailureStopsFlow(t *testing.T) {
	t.Parallel()
	f := makeFixture(t)
	f.auditChain.failKind = audit_event.KindCrossCloudHandshakeInitiated
	_, err := f.coord.CoordinateRestore(context.Background(), validRequest(f))
	require.Error(t, err)
	require.Empty(t, f.transport.sentHandshakes, "no handshake dispatched if audit emission fails")
}

func TestCoordinateRestore_HandshakeTransportFailure(t *testing.T) {
	t.Parallel()
	f := makeFixture(t)
	f.transport.handshakeErr = errors.New("network unreachable")
	res, err := f.coord.CoordinateRestore(context.Background(), validRequest(f))
	require.Error(t, err)
	require.True(t, shared_errors.Is(err, shared_errors.CategoryOperational))
	// Handshake audit event was emitted before dispatch (audit-first-class).
	require.Len(t, f.auditChain.events, 1)
	require.Equal(t, audit_event.KindCrossCloudHandshakeInitiated, f.auditChain.events[0].Kind)
	// Handshake audit ID present in result for diagnostics.
	require.NotEmpty(t, res.HandshakeAuditID)
	// No token dispatched.
	require.Empty(t, f.transport.sentTokens)
}

func TestCoordinateRestore_DestinationReturnsEmptyEvidence(t *testing.T) {
	t.Parallel()
	f := makeFixture(t)
	f.transport.emptyEvidence = true
	_, err := f.coord.CoordinateRestore(context.Background(), validRequest(f))
	require.Error(t, err)
	require.True(t, shared_errors.Is(err, shared_errors.CategoryIntegrity))
	require.Len(t, f.auditChain.events, 1, "only handshake audit emitted before failure")
}

func TestCoordinateRestore_VerifierMismatchFailsAttestation(t *testing.T) {
	t.Parallel()
	f := makeFixture(t)
	// Re-build registry with a verifier expecting a DIFFERENT measurement.
	wrongMeasure := makeMeasurement(0xDD)
	wrongMeasureFixed, err := tee.MeasurementFromBytes(wrongMeasure)
	require.NoError(t, err)
	registry2, err := tee.NewRegistry([]tee.RegistrySpec{{
		Provider: tee.ProviderSimulated,
		Spec: tee.VerifierSpec{
			Provider:            tee.ProviderSimulated,
			AttestorPubKey:      f.destProducer.PublicKey(),
			ExpectedMeasurement: wrongMeasureFixed,
		},
	}})
	require.NoError(t, err)
	bad := *f.coord
	bad.verifiers = registry2

	_, err = bad.CoordinateRestore(context.Background(), validRequest(f))
	require.Error(t, err)
	require.True(t, shared_errors.Is(err, shared_errors.CategoryIntegrity))
	requireDenied(t, f, 1, denialAttestation)
}

func TestCoordinateRestore_PolicyDeniesRelease(t *testing.T) {
	t.Parallel()
	f := makeFixture(t)
	// Replace policy with one that denies any measurement.
	denyAll, err := NewAllowListPolicy("deny-all-v1", map[tee.Provider][][]byte{})
	require.NoError(t, err)
	bad := *f.coord
	bad.policy = denyAll

	_, err = bad.CoordinateRestore(context.Background(), validRequest(f))
	require.Error(t, err)
	require.True(t, shared_errors.Is(err, shared_errors.CategoryAuthority))
	// Handshake and Attestation on record, then the refusal — never an
	// authorisation.
	require.Equal(t, audit_event.KindCrossCloudAttestationVerified, f.auditChain.events[1].Kind)
	requireDenied(t, f, 2, denialPolicy)
	var p keyReleaseDeniedPayload
	require.NoError(t, json.Unmarshal(f.auditChain.events[2].Payload, &p))
	require.Equal(t, "deny-all-v1", p.PolicyVersion)
	require.Equal(t, []byte(f.destMeasure), p.DestinationMeasurement)
	// No token dispatched on policy denial.
	require.Empty(t, f.transport.sentTokens)
}

// heldPolicy is a policy that says when it is asked, and when what would
// change its answer is held back.
type heldPolicy struct {
	KeyReleasePolicy
	did func(what string)
}

func (p heldPolicy) AuthorizeKeyRelease(kind tee.Provider, m []byte, decision ids.DecisionID, keys []ids.KeyID) (PolicyVerdict, error) {
	p.did("asked")
	return p.KeyReleasePolicy.AuthorizeKeyRelease(kind, m, decision, keys)
}

func (p heldPolicy) Hold() func() {
	p.did("held")
	return sync.OnceFunc(func() { p.did("let go") })
}

// recordedAudit tells of the records of a release as they are made.
type recordedAudit struct {
	*fakeAuditChain
	did func(what string)
}

func (a recordedAudit) Emit(kind audit_event.Kind, payload []byte, s ids.SessionID, m ids.ManifestID, r ids.RequestID) (ids.AuditEventID, error) {
	if kind == audit_event.KindKeyReleaseAuthorized || kind == audit_event.KindKeyReleaseDenied {
		a.did("recorded")
	}
	return a.fakeAuditChain.Emit(kind, payload, s, m, r)
}

// What would change the policy's answer, an operator's stop, is held back
// from the last question until the release is on the record, and no longer:
// the way of the token to its destination may take its time, and a stop does
// not wait for that. A release that is refused, or that the record does not
// take, lets it go too.
func TestCoordinateRestore_HoldsThePolicyUntilTheReleaseIsOnTheRecord(t *testing.T) {
	t.Parallel()
	denyAll, err := NewAllowListPolicy("deny-all-v1", map[tee.Provider][][]byte{})
	require.NoError(t, err)
	for name, tc := range map[string]struct {
		change func(*fixture)
		want   []string
	}{
		"released":     {func(*fixture) {}, []string{"held", "asked", "recorded", "let go", "sent"}},
		"refused":      {func(f *fixture) { f.coord.policy = denyAll }, []string{"held", "asked", "recorded", "let go"}},
		"not recorded": {func(f *fixture) { f.auditChain.failKind = audit_event.KindKeyReleaseAuthorized }, []string{"held", "asked", "recorded", "let go"}},
	} {
		f := makeFixture(t)
		tc.change(f)
		var did []string
		note := func(what string) { did = append(did, what) }
		f.coord.policy = heldPolicy{f.coord.policy, note}
		f.coord.auditChain = recordedAudit{f.auditChain, note}
		f.transport.onToken = func() { note("sent") }
		_, err := f.coord.CoordinateRestore(context.Background(), validRequest(f))
		require.Equal(t, name == "released", err == nil, "%s: %v", name, err)
		require.Equal(t, tc.want, did, name)
	}
}

// listedPolicy goes by the operator's list, and by another one each time it is
// asked by which.
type listedPolicy struct {
	KeyReleasePolicy
	asked *int
}

func (p listedPolicy) Under() (version string, list PolicyList) {
	*p.asked++
	return fmt.Sprintf("allow-v1;revocation=%d", *p.asked), theList(*p.asked)
}

// theList is the list that a listedPolicy goes by when it is asked by which
// for that time.
func theList(asked int) PolicyList {
	return PolicyList{StopSHA256: fmt.Sprintf("digest %d", asked), StopKeyID: "operator-1", StopKeySHA256: fmt.Sprintf("key %d", asked)}
}

// The record of a decision names the operator's list by its digest and by who
// signed it, beside the policy's version, which has no more of it than a
// number: all as they were at one moment, and so is what goes to the
// destination.
func TestCoordinateRestore_NamesTheOperatorsList(t *testing.T) {
	t.Parallel()
	f := makeFixture(t)
	f.coord.policy = listedPolicy{f.coord.policy, new(int)}
	res, err := f.coord.CoordinateRestore(context.Background(), validRequest(f))
	require.NoError(t, err)
	var released keyReleaseAuthorizedPayload
	require.NoError(t, json.Unmarshal(f.auditChain.events[2].Payload, &released))
	require.Equal(t, "allow-v1;revocation=1", released.PolicyVersion)
	require.Equal(t, theList(1), released.PolicyList)
	require.Equal(t, released.PolicyVersion, f.transport.sentTokens[0].PolicyVersion)
	require.Equal(t, released.PolicyVersion, res.PolicyVersion)

	denyAll, err := NewAllowListPolicy("deny-all-v1", map[tee.Provider][][]byte{})
	require.NoError(t, err)
	for policy, want := range map[KeyReleasePolicy]struct {
		version string
		list    PolicyList
	}{
		listedPolicy{denyAll, new(int)}: {"allow-v1;revocation=1", theList(1)},
		denyAll:                         {"deny-all-v1", PolicyList{}}, // it goes by no list
	} {
		f := makeFixture(t)
		f.coord.policy = policy
		_, err = f.coord.CoordinateRestore(context.Background(), validRequest(f))
		require.Error(t, err)
		var refused keyReleaseDeniedPayload
		require.NoError(t, json.Unmarshal(f.auditChain.events[2].Payload, &refused))
		require.Equal(t, want.version, refused.PolicyVersion)
		require.Equal(t, want.list, refused.PolicyList)
	}
}

// A refusal that cannot be recorded is still a refusal.
func TestCoordinateRestore_RefusalStandsWhenItCannotBeRecorded(t *testing.T) {
	t.Parallel()
	f := makeFixture(t)
	f.transport.withholdKey = true
	f.auditChain.failKind = audit_event.KindKeyReleaseDenied
	_, err := f.coord.CoordinateRestore(context.Background(), validRequest(f))
	require.Error(t, err)
	require.True(t, shared_errors.Is(err, shared_errors.CategoryIntegrity), "the refusal's own class is kept: %v", err)
	require.ErrorContains(t, err, "recording the refusal failed")
	require.Empty(t, f.transport.sentTokens)
}

func TestCoordinateRestore_TokenTransportFailure(t *testing.T) {
	t.Parallel()
	f := makeFixture(t)
	f.transport.tokenErr = errors.New("destination unreachable mid-flight")
	res, err := f.coord.CoordinateRestore(context.Background(), validRequest(f))
	require.Error(t, err)
	require.True(t, shared_errors.Is(err, shared_errors.CategoryOperational))
	// All three audits emitted before transport failure (audit-first-class).
	require.Len(t, f.auditChain.events, 3)
	// KeyReleaseAuditID present in result for diagnostics.
	require.NotEmpty(t, res.KeyReleaseAuditID)
}

func TestCoordinateRestore_AuditOrderingStrict(t *testing.T) {
	t.Parallel()
	f := makeFixture(t)
	_, err := f.coord.CoordinateRestore(context.Background(), validRequest(f))
	require.NoError(t, err)
	// Verify strict ordering: Handshake → Attestation → KeyRelease.
	require.Equal(t, []audit_event.Kind{
		audit_event.KindCrossCloudHandshakeInitiated,
		audit_event.KindCrossCloudAttestationVerified,
		audit_event.KindKeyReleaseAuthorized,
	}, []audit_event.Kind{
		f.auditChain.events[0].Kind,
		f.auditChain.events[1].Kind,
		f.auditChain.events[2].Kind,
	})
}

// --- Production NonceSource sanity ---------------------------------

// Sanity check that crypto/rand-backed NonceSource yields ≥ NonceMinBytes
// of distinct entropy on consecutive calls.
func TestProductionNonceSource_FreshPerCall(t *testing.T) {
	t.Parallel()
	src := func(n int) ([]byte, error) {
		b := make([]byte, n)
		_, err := rand.Read(b)
		return b, err
	}
	a, err := src(tee.NonceMinBytes)
	require.NoError(t, err)
	b, err := src(tee.NonceMinBytes)
	require.NoError(t, err)
	require.NotEqual(t, a, b)
	require.GreaterOrEqual(t, len(a), tee.NonceMinBytes)
}
