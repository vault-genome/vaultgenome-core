// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package crosscloud

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	stdtime "time"

	"github.com/stretchr/testify/require"

	cchr "github.com/vault-genome/vaultgenome-core/internal/contracts/cross_cloud_handshake_request"
	krt "github.com/vault-genome/vaultgenome-core/internal/contracts/key_release_token"
	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/genome/receipt"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// custodyFixture is a destination under custody and its three custodians:
// each a release authority of its own — its own signing key, its own
// coordinator — releasing to the one receiver, in process.
type custodyFixture struct {
	*receiverFixture
	registered *recordingRegistrar
	deliveries *deliveries
	coords     map[uint32]*kms.Coordinator
}

// recordingRegistrar keeps what was registered, beside the keystore, and
// what was erased.
type recordingRegistrar struct {
	mu     sync.Mutex
	inner  KeyRegistrar
	keys   map[ids.KeyID][]byte
	erased []ids.KeyID
}

func (r *recordingRegistrar) EraseSealing(kid ids.KeyID) bool {
	held := r.inner.EraseSealing(kid)
	r.mu.Lock()
	defer r.mu.Unlock()
	delete(r.keys, kid)
	r.erased = append(r.erased, kid)
	return held
}

func (r *recordingRegistrar) erasures() []ids.KeyID {
	r.mu.Lock()
	defer r.mu.Unlock()
	return append([]ids.KeyID(nil), r.erased...)
}

func (r *recordingRegistrar) RegisterSealing(kid ids.KeyID, material []byte) error {
	if err := r.inner.RegisterSealing(kid, material); err != nil {
		return err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.keys[kid] = append([]byte(nil), material...)
	return nil
}

func (r *recordingRegistrar) key(kid ids.KeyID) []byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.keys[kid]
}

type deliveries struct {
	mu  sync.Mutex
	got []Delivery
}

func (d *deliveries) add(x Delivery) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.got = append(d.got, x)
}

func (d *deliveries) all() []Delivery {
	d.mu.Lock()
	defer d.mu.Unlock()
	return append([]Delivery(nil), d.got...)
}

func custodianKID(index uint32) ids.KeyID { return ids.KeyID(fmt.Sprintf("custodian-%d", index)) }

func makeCustodyFixture(t *testing.T, tune ...func(*Config)) *custodyFixture {
	t.Helper()
	reg := &recordingRegistrar{keys: map[ids.KeyID][]byte{}}
	got := &deliveries{}
	var signers *keys.InMemoryStore
	base := makeReceiverFixture(t, append([]func(*Config){func(c *Config) {
		signers = c.SourceAuthorityKeys.(*keys.InMemoryStore)
		for i := uint32(1); i <= 3; i++ {
			_, err := signers.GenerateSigning(custodianKID(i), keys.PurposeSigningAuthority)
			require.NoError(t, err)
		}
		reg.inner = c.Registrar
		c.Registrar = reg
		c.OnDelivery = got.add
		c.Custody = &Custody{Threshold: 2, Custodians: map[ids.KeyID]uint32{custodianKID(1): 1, custodianKID(2): 2, custodianKID(3): 3}}
	}}, tune...)...)
	f := &custodyFixture{receiverFixture: base, registered: reg, deliveries: got, coords: map[uint32]*kms.Coordinator{}}
	for i := uint32(1); i <= 3; i++ {
		f.coords[i] = f.coordinatorOf(t, custodianKID(i))
	}
	return f
}

// coordinatorOf wires a real release-side Coordinator that signs under
// kid to the fixture's receiver.
func (f *custodyFixture) coordinatorOf(t *testing.T, kid ids.KeyID) *kms.Coordinator {
	t.Helper()
	registry, err := tee.NewRegistry([]tee.RegistrySpec{{
		Provider: tee.ProviderSimulated,
		Spec:     tee.VerifierSpec{Provider: tee.ProviderSimulated, AttestorPubKey: f.destProducer.PublicKey(), ExpectedMeasurement: f.destMeasure},
	}})
	require.NoError(t, err)
	policy, err := kms.NewAllowListPolicy("custody-test-v1", map[tee.Provider][][]byte{tee.ProviderSimulated: {append([]byte(nil), f.destMeasure...)}})
	require.NoError(t, err)
	coord, err := kms.NewCoordinator(kms.Config{
		AuditChain:   &silentAudit{},
		Signer:       f.source,
		Verifiers:    registry,
		Policy:       policy,
		Transport:    &receiverBackedTransport{receiver: f.receiver},
		IDGenerator:  &prefixedIDGen{prefix: string(kid)},
		NonceSource:  func(n int) ([]byte, error) { b := make([]byte, n); _, err := rand.Read(b); return b, err },
		Clock:        f.clock,
		SigningKeyID: kid,
	})
	require.NoError(t, err)
	return coord
}

// prefixedIDGen hands out IDs no other custodian's generator gives.
type prefixedIDGen struct {
	mu     sync.Mutex
	prefix string
	n      int
}

func (g *prefixedIDGen) next(kind string) string {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.n++
	return fmt.Sprintf("%s-%s-%d", g.prefix, kind, g.n)
}

func (g *prefixedIDGen) NewRequestID() (ids.RequestID, error) {
	return ids.RequestID(g.next("req")), nil
}

func (g *prefixedIDGen) NewDecisionID() (ids.DecisionID, error) {
	return ids.DecisionID(g.next("tok")), nil
}

// genomeKey is a genome key dealt two of three, as a sentinel deals it.
type genomeKey struct {
	kid    ids.KeyID
	key    []byte
	shares []keyshare.Share
	cm     keyshare.Commitments
}

func dealGenomeKey(t *testing.T, generation uint64) genomeKey {
	t.Helper()
	key := mustRandomBytes(t, keyshare.KeySize)
	return dealKeyAs(t, key, ids.KeyID(bundle.NewKeyID("sha256:"+strings.Repeat("ab", 32), generation, key)))
}

// dealKeyAs deals key under the ID kid, whether or not kid names it.
func dealKeyAs(t *testing.T, key []byte, kid ids.KeyID) genomeKey {
	t.Helper()
	shares, cm, err := keyshare.Split(key, 2, 3, rand.Reader)
	require.NoError(t, err)
	return genomeKey{kid: kid, key: key, shares: shares, cm: cm}
}

func (g genomeKey) material(index uint32) kms.KeyMaterial {
	return kms.KeyMaterial{
		KeyID: g.kid, Purpose: krt.PurposeSealingShare, Plaintext: g.shares[index-1].Bytes(),
		Share: &krt.Share{Scheme: keyshare.Scheme, Index: index, Commitments: g.cm},
	}
}

// release has the custodian with the given index release its share of
// each key, by the attested release, under one decision of its own with
// ten minutes of its life left.
func (f *custodyFixture) release(index uint32, gs ...genomeKey) (kms.CoordinationResult, error) {
	return f.releaseWith(index, 10*stdtime.Minute, gs...)
}

// releaseWith is release under a decision with that much of its life left.
func (f *custodyFixture) releaseWith(index uint32, left stdtime.Duration, gs ...genomeKey) (kms.CoordinationResult, error) {
	req := kms.CoordinationRequest{
		DecisionID:          ids.DecisionID(fmt.Sprintf("dec-of-custodian-%d", index)),
		DestinationKind:     tee.ProviderSimulated,
		DestinationEndpoint: "https://standby.test",
		OpenFor:             func() stdtime.Duration { return left },
	}
	for _, g := range gs {
		req.KeysToRelease = append(req.KeysToRelease, g.material(index))
	}
	return f.coords[index].CoordinateRestore(context.Background(), req)
}

func (f *custodyFixture) view(t *testing.T) CustodyView {
	t.Helper()
	v, ok := f.receiver.CustodyView()
	require.True(t, ok)
	return v
}

// Two custodians, each by its own release, give the destination the key;
// one gives it nothing. The delivery names both releases, and no one
// release beside them.
func TestCustody_TwoCustodiansGiveTheKey(t *testing.T) {
	t.Parallel()
	f := makeCustodyFixture(t)
	g := dealGenomeKey(t, 3)

	first, err := f.release(1, g)
	require.NoError(t, err)
	require.Nil(t, f.registered.key(g.kid), "one share gives no key")
	require.Empty(t, f.deliveries.all())
	v := f.view(t)
	require.Equal(t, 2, v.Threshold)
	require.Equal(t, []CustodianView{{1, "custodian-1"}, {2, "custodian-2"}, {3, "custodian-3"}}, v.Custodians)
	require.Len(t, v.Keys, 1)
	require.Equal(t, "collecting", v.Keys[0].State)
	require.Equal(t, []HeldView{{Index: 1, Custodian: "custodian-1", Sharing: g.cm.ID(), TokenID: string(first.TokenID),
		KeptUntil: f.clock.Now().Add(10 * stdtime.Minute).UTC()}}, v.Keys[0].Held, "kept until the decision it came under is closed")

	third, err := f.release(3, g)
	require.NoError(t, err)
	require.Equal(t, g.key, f.registered.key(g.kid), "the key the sentinel dealt")
	_, _, err = f.keystore.Seal(g.kid, []byte("ping"), nil)
	require.NoError(t, err, "the keystore holds it")

	got := f.deliveries.all()
	require.Len(t, got, 1)
	require.Equal(t, []ids.KeyID{g.kid}, got[0].KeyIDs)
	require.Empty(t, got[0].DecisionID)
	require.Empty(t, got[0].RequestID)
	require.Empty(t, got[0].TokenID)
	want := &receipt.Custody{
		Scheme: keyshare.Scheme, Threshold: 2, Sharing: g.cm.ID(),
		Releases: []receipt.Release{
			{Index: 1, Custodian: "custodian-1", DecisionID: "dec-of-custodian-1", RequestID: string(first.HandshakeRequestID), TokenID: string(first.TokenID)},
			{Index: 3, Custodian: "custodian-3", DecisionID: "dec-of-custodian-3", RequestID: string(third.HandshakeRequestID), TokenID: string(third.TokenID)},
		},
		Refused: []receipt.RefusedShare{},
	}
	require.Equal(t, want.Releases, got[0].Custody.Releases)
	require.Equal(t, want.Sharing, got[0].Custody.Sharing)
	require.Equal(t, want.Scheme, got[0].Custody.Scheme)
	require.Equal(t, want.Threshold, got[0].Custody.Threshold)
	require.Empty(t, got[0].Custody.Refused)

	v = f.view(t)
	require.Equal(t, "assembled", v.Keys[0].State)
	require.Empty(t, v.Keys[0].Held, "nothing of a share stays once the key is assembled")
	require.Equal(t, want.Releases, v.Keys[0].Custody.Releases)
	require.Zero(t, f.receiver.Outstanding())
}

// Every two of the three give the same key, in either order.
func TestCustody_EveryPairGivesTheKey(t *testing.T) {
	t.Parallel()
	for _, pair := range [][2]uint32{{1, 2}, {2, 1}, {1, 3}, {3, 1}, {2, 3}, {3, 2}} {
		f := makeCustodyFixture(t)
		g := dealGenomeKey(t, 1)
		for _, index := range pair {
			_, err := f.release(index, g)
			require.NoError(t, err, "pair %v", pair)
		}
		require.Equal(t, g.key, f.registered.key(g.kid), "pair %v", pair)
		rel := f.deliveries.all()[0].Custody.Releases
		require.Equal(t, min(pair[0], pair[1]), rel[0].Index, "releases stand in the order of their indices")
		require.Equal(t, max(pair[0], pair[1]), rel[1].Index)
	}
}

// With three custodians alive the third's share finds the key assembled:
// it is checked like the others, kept nowhere, and nothing is delivered a
// second time.
func TestCustody_AThirdShareIsCheckedAndNotNeeded(t *testing.T) {
	t.Parallel()
	f := makeCustodyFixture(t)
	g := dealGenomeKey(t, 3)
	for _, index := range []uint32{1, 2} {
		_, err := f.release(index, g)
		require.NoError(t, err)
	}
	_, err := f.release(3, g)
	require.NoError(t, err)
	require.Len(t, f.deliveries.all(), 1)
	v := f.view(t)
	require.Empty(t, v.Keys[0].Held)
	require.Empty(t, v.Keys[0].Refused)
	require.Len(t, v.Keys[0].Custody.Releases, 2)

	// A custodian whose share was used comes again — it was started again
	// before it had the receipt: its share is checked like the others and
	// not needed, and the key is what it was.
	_, err = f.release(2, g)
	require.NoError(t, err)
	require.Len(t, f.deliveries.all(), 1)
	v = f.view(t)
	require.Empty(t, v.Keys[0].Held)
	require.Empty(t, v.Keys[0].Refused)
	require.Len(t, v.Keys[0].Custody.Releases, 2)
}

// One custodian alone gives no key, however often it releases: a
// custodian has one share of a key, and its later release takes the place
// of its earlier one (ADR 0042, decision 6).
func TestCustody_OneCustodianAloneGivesNothing(t *testing.T) {
	t.Parallel()
	f := makeCustodyFixture(t)
	g := dealGenomeKey(t, 3)
	first, err := f.release(2, g)
	require.NoError(t, err)
	second, err := f.release(2, g)
	require.NoError(t, err)
	require.NotEqual(t, first.TokenID, second.TokenID)
	require.Nil(t, f.registered.key(g.kid))
	require.Empty(t, f.deliveries.all())
	v := f.view(t)
	require.Len(t, v.Keys[0].Held, 1)
	require.Equal(t, uint32(2), v.Keys[0].Held[0].Index)
	require.Empty(t, v.Keys[0].Refused)

	// The key is assembled with another custodian's share, and the receipt
	// names the release that took the place: the later one.
	_, err = f.release(3, g)
	require.NoError(t, err)
	require.Equal(t, g.key, f.registered.key(g.kid))
	rel := f.deliveries.all()[0].Custody.Releases
	require.Len(t, rel, 2)
	require.Equal(t, string(second.TokenID), rel[0].TokenID)
}

// A share has the life of the decision it was released under (ADR 0042,
// decisions 5 and 6): its token says how long that decision stays open,
// and the destination keeps the share for that long by its own clock,
// counted from its answer to the handshake — and no longer than the life
// the policy gives a decision. Two custodians whose decisions are not
// open at once give no key — theirs are decisions about two events — and
// the one that comes again does.
func TestCustody_AShareLivesAsLongAsItsDecision(t *testing.T) {
	t.Parallel()
	f := makeCustodyFixture(t, func(c *Config) { c.Custody.ShareLife = 15 * stdtime.Minute })
	g := dealGenomeKey(t, 3)
	_, err := f.releaseWith(1, 4*stdtime.Minute, g)
	require.NoError(t, err)
	f.clock.Step(4*stdtime.Minute - stdtime.Second)
	v := f.view(t)
	require.Len(t, v.Keys[0].Held, 1, "while its decision is open the share is kept")
	require.Equal(t, f.clock.Now().Add(stdtime.Second).UTC(), v.Keys[0].Held[0].KeptUntil)
	f.clock.Step(stdtime.Second)
	_, err = f.releaseWith(2, 4*stdtime.Minute, g)
	require.NoError(t, err)
	require.Nil(t, f.registered.key(g.kid), "a key assembled from a share whose decision was closed")
	require.Empty(t, f.deliveries.all())
	v = f.view(t)
	require.Len(t, v.Keys[0].Held, 1)
	require.Equal(t, uint32(2), v.Keys[0].Held[0].Index, "what is kept is the share of the decision that is open")

	// Custodian one decides again and releases again, while custodian
	// two's decision is open: two decisions about one event.
	f.clock.Step(stdtime.Minute)
	_, err = f.releaseWith(1, 4*stdtime.Minute, g)
	require.NoError(t, err)
	require.Equal(t, g.key, f.registered.key(g.kid))
	require.Len(t, f.deliveries.all(), 1)
	require.Equal(t, f.clock.Now().Add(4*stdtime.Minute).UTC(), f.deliveries.all()[0].Until,
		"the delivery names when the last of the decisions its shares came under ends, by this destination's count")

	// The life is counted from the destination's answer to the handshake,
	// which it gave before the token was made: thirty seconds between the
	// two are thirty seconds less for the share here.
	f = makeCustodyFixture(t)
	g = dealGenomeKey(t, 4)
	slow := &faulty{f: f, index: 1}
	requestID, decisionID, resp, err := slow.handshake(t)
	require.NoError(t, err)
	answered := f.clock.Now().UTC()
	f.clock.Step(30 * stdtime.Second)
	_, err = f.receiver.HandleKeyReleaseToken(slow.token(t, requestID, decisionID, resp, craft{g: g, open: stdtime.Minute}))
	require.NoError(t, err)
	require.Equal(t, answered.Add(stdtime.Minute), f.view(t).Keys[0].Held[0].KeptUntil)
	f.clock.Step(30 * stdtime.Second)
	require.Empty(t, f.view(t).Keys[0].Held)

	// A token that comes when, by this count, its decision is closed
	// brings nothing: the share is not taken, and nothing is held against
	// the custodian for it.
	requestID, decisionID, resp, err = slow.handshake(t)
	require.NoError(t, err)
	f.clock.Step(stdtime.Minute)
	_, err = f.receiver.HandleKeyReleaseToken(slow.token(t, requestID, decisionID, resp, craft{g: g, open: stdtime.Minute}))
	require.ErrorContains(t, err, "is closed by this destination's count")
	require.True(t, shared_errors.Is(err, shared_errors.CategoryOperational), "%v", err)
	v = f.view(t)
	require.Empty(t, v.Keys[0].Held)
	require.Empty(t, v.Keys[0].Refused)

	// The policy's life of a decision bounds what a token may claim.
	f = makeCustodyFixture(t, func(c *Config) { c.Custody.ShareLife = 2 * stdtime.Minute })
	g = dealGenomeKey(t, 5)
	_, err = f.releaseWith(3, stdtime.Hour, g)
	require.NoError(t, err)
	f.clock.Step(2*stdtime.Minute - stdtime.Second)
	require.Len(t, f.view(t).Keys[0].Held, 1)
	f.clock.Step(stdtime.Second)
	require.Empty(t, f.view(t).Keys[0].Held, "a share kept longer than the policy has a decision live")

	// A later release of the same custodian takes the place of its earlier
	// one, with the life of its own decision.
	f = makeCustodyFixture(t)
	g = dealGenomeKey(t, 6)
	_, err = f.releaseWith(2, stdtime.Minute, g)
	require.NoError(t, err)
	f.clock.Step(50 * stdtime.Second)
	_, err = f.releaseWith(2, 5*stdtime.Minute, g)
	require.NoError(t, err)
	f.clock.Step(4 * stdtime.Minute)
	require.Len(t, f.view(t).Keys[0].Held, 1)
	_, err = f.releaseWith(3, stdtime.Minute, g)
	require.NoError(t, err)
	require.Equal(t, g.key, f.registered.key(g.kid))

	// Zero is the default life, and a negative one is refused (TestCustody_ConfigIsHeldToItsForm).
	d := makeCustodyFixture(t)
	require.Equal(t, DefaultShareLife, d.receiver.custody.ShareLife)
}

// One custodian's shares of two keys — two generations — travel in one
// token; each key is assembled when another custodian's share of it comes.
func TestCustody_SharesOfTwoGenerationsInOneToken(t *testing.T) {
	t.Parallel()
	f := makeCustodyFixture(t)
	newer, older := dealGenomeKey(t, 3), dealGenomeKey(t, 2)
	_, err := f.release(1, newer, older)
	require.NoError(t, err)
	_, err = f.release(2, older)
	require.NoError(t, err)
	require.Equal(t, older.key, f.registered.key(older.kid))
	require.Nil(t, f.registered.key(newer.kid))
	_, err = f.release(3, newer, older) // its share of the older key is not needed
	require.NoError(t, err)
	require.Equal(t, newer.key, f.registered.key(newer.kid))
	require.Len(t, f.deliveries.all(), 2)
}

// faulty is a custodian that does not go by the release's own checks: it
// runs the handshake and signs whatever token it is told to.
type faulty struct {
	f     *custodyFixture
	index uint32
	kid   ids.KeyID // the key it signs under; its own unless set
	n     int
}

type craft struct {
	g        genomeKey
	plain    []byte     // what is wrapped; the custodian's own share unless set
	share    *krt.Share // the share section; an honest one unless set
	purpose  string     // the KEM label; a share's unless set
	suite    string     // the suite the entry names; the handshake's unless set
	aad      func([]byte) []byte
	wholeKey bool             // a token of a whole key in place of a share
	open     stdtime.Duration // what the token says is left of its decision; ten minutes unless set
	tokenID  ids.DecisionID   // the token's ID; one of the custodian's own unless set
}

func (c *faulty) signer() ids.KeyID {
	if c.kid != "" {
		return c.kid
	}
	return custodianKID(c.index)
}

// handshake runs an honest handshake under the custodian's key and
// returns its IDs and the destination's answer.
func (c *faulty) handshake(t *testing.T) (ids.RequestID, ids.DecisionID, HandshakeResponse, error) {
	t.Helper()
	c.n++
	requestID := ids.RequestID(fmt.Sprintf("faulty-%d-req-%d", c.index, c.n))
	decisionID := ids.DecisionID(fmt.Sprintf("faulty-%d-dec", c.index))
	req := cchr.CrossCloudHandshakeRequest{
		SchemaVersion: cchr.SchemaVersionCurrent, RequestID: requestID, DecisionID: decisionID,
		DestinationTEEKind: tee.ProviderSimulated, DestinationEndpoint: "https://standby.test",
		HandshakeNonce: mustRandomBytes(t, tee.NonceMinBytes), KEMSuites: kms.PolicyForThisProcess().SuiteIDs(),
		InitiatedAt: c.f.clock.Now(), SigningKeyID: c.signer(),
		Signature: []byte{0}, AuditEventID: "evt-handshake",
	}
	require.NoError(t, req.SignWith(c.f.source))
	resp, err := c.f.receiver.HandleHandshakeRequest(req)
	return requestID, decisionID, resp, err
}

// token builds and signs the token the crafts describe for a handshake:
// one entry for each craft, the first saying what kind of token it is.
func (c *faulty) token(t *testing.T, requestID ids.RequestID, decisionID ids.DecisionID, resp HandshakeResponse, cr craft, more ...craft) krt.KeyReleaseToken {
	t.Helper()
	tokenID := ids.DecisionID(fmt.Sprintf("faulty-%d-tok-%d", c.index, c.n))
	if cr.tokenID != "" {
		tokenID = cr.tokenID
	}
	schema := krt.SchemaVersionShares
	if cr.wholeKey {
		schema = krt.SchemaVersionCurrent
	}
	var wrapped []krt.WrappedKey
	for _, each := range append([]craft{cr}, more...) {
		wrapped = append(wrapped, c.entry(t, tokenID, resp, each))
	}
	tok := krt.KeyReleaseToken{
		SchemaVersion: schema, TokenID: tokenID, DecisionID: decisionID, RequestID: requestID,
		DestinationMeasurement: c.f.destMeasure, Wrapped: wrapped, PolicyVersion: "custody-test-v1",
		AuthorizedAt: stdtime.Date(2026, 11, 18, 12, 0, 1, 0, stdtime.UTC), SigningKeyID: c.signer(),
		Signature: []byte{0}, AuditEventID: "evt-release",
	}
	if !cr.wholeKey {
		tok.DecisionOpenMillis = (10 * stdtime.Minute).Milliseconds()
		if cr.open != 0 {
			tok.DecisionOpenMillis = cr.open.Milliseconds()
		}
	}
	require.NoError(t, tok.SignWith(c.f.source))
	return tok
}

// entry is one entry of a token, as the craft describes it.
func (c *faulty) entry(t *testing.T, tokenID ids.DecisionID, resp HandshakeResponse, cr craft) krt.WrappedKey {
	t.Helper()
	suite := kms.Suite(resp.RecipientKeySuite)
	w := krt.WrappedKey{KeyID: cr.g.kid, Suite: string(suite)}
	if cr.wholeKey {
		w.Purpose, w.AAD = krt.PurposeSealing, canonicalWrapAAD(tokenID, c.f.destMeasure, cr.g.kid)
		ct, err := suite.Wrap(kms.PurposeCrossCloudDEK, cr.g.key, resp.RecipientPublicKey, w.AAD)
		require.NoError(t, err)
		w.Ciphertext = ct
	} else {
		share := cr.share
		if share == nil {
			share = &krt.Share{Scheme: keyshare.Scheme, Index: c.index, Commitments: cr.g.cm}
		}
		plain := cr.plain
		if plain == nil {
			plain = cr.g.shares[c.index-1].Bytes()
		}
		label := cr.purpose
		if label == "" {
			label = kms.PurposeCrossCloudShare
		}
		w.Purpose, w.Share = krt.PurposeSealingShare, share
		w.AAD = shareWrapAAD(tokenID, c.f.destMeasure, cr.g.kid, share.Scheme, share.Index, keyshare.Commitments(share.Commitments).ID())
		ct, err := suite.Wrap(label, plain, resp.RecipientPublicKey, w.AAD)
		require.NoError(t, err)
		w.Ciphertext = ct
		if cr.aad != nil {
			w.AAD = cr.aad(w.AAD)
		}
	}
	if cr.suite != "" {
		w.Suite = cr.suite
	}
	return w
}

// send runs a handshake and delivers the crafted token: one entry for
// each craft.
func (c *faulty) send(t *testing.T, cr craft, more ...craft) (krt.KeyReleaseToken, error) {
	t.Helper()
	requestID, decisionID, resp, err := c.handshake(t)
	require.NoError(t, err)
	tok := c.token(t, requestID, decisionID, resp, cr, more...)
	_, err = c.f.receiver.HandleKeyReleaseToken(tok)
	return tok, err
}

// A share that fails its check is on the destination's record with the
// custodian that signed it, and the destination goes on with the others:
// the key is assembled from the two that check, and the delivery names
// the one that did not.
func TestCustody_ASpoiledShareIsNamedAndTheOthersGiveTheKey(t *testing.T) {
	t.Parallel()
	f := makeCustodyFixture(t)
	g := dealGenomeKey(t, 3)
	spoiled := g.shares[1].Bytes()
	spoiled[len(spoiled)-1] ^= 1
	tok, err := (&faulty{f: f, index: 2}).send(t, craft{g: g, plain: spoiled})
	requireIntegrity(t, err)
	require.ErrorContains(t, err, "is not a share of the sharing its token names")
	require.ErrorContains(t, err, "the share with index 2 does not check against the commitments")

	v := f.view(t)
	require.Empty(t, v.Keys[0].Held)
	require.Equal(t, []receipt.RefusedShare{{Index: 2, Custodian: "custodian-2", TokenID: string(tok.TokenID),
		Reason: "is not a share of the sharing its token names: keyshare: the share with index 2 does not check against the commitments"}}, v.Keys[0].Refused)
	require.Equal(t, v.Keys[0].Refused, f.receiver.Refused(g.kid))

	for _, index := range []uint32{1, 3} {
		_, err := f.release(index, g)
		require.NoError(t, err)
	}
	require.Equal(t, g.key, f.registered.key(g.kid))
	got := f.deliveries.all()
	require.Len(t, got, 1)
	require.Equal(t, v.Keys[0].Refused, got[0].Custody.Refused, "the delivery names the share that was refused")
	after := f.view(t).Keys[0]
	require.Equal(t, v.Keys[0].Refused, after.Refused)
	require.Empty(t, after.Custody.Refused, "the view has it once, beside the custody")
	require.Equal(t, []uint32{1, 3}, []uint32{got[0].Custody.Releases[0].Index, got[0].Custody.Releases[1].Index})

	// The custodian whose share was refused may still give its true one.
	_, err = f.release(2, g)
	require.NoError(t, err)
}

// What a share is held to, refusal by refusal. Nothing of a refused token
// is kept, and no key comes of it.
func TestCustody_RefusesAShareThatIsNotWhatItHasToBe(t *testing.T) {
	t.Parallel()
	g := dealGenomeKey(t, 3)
	three, cm3, err := keyshare.Split(g.key, 3, 3, rand.Reader)
	require.NoError(t, err)
	notAGenome := dealKeyAs(t, g.key, "dek-1")
	for name, tc := range map[string]struct {
		index    uint32
		craft    craft
		category shared_errors.Category
		want     string
	}{
		"another custodian's index": {2, craft{g: g, plain: g.shares[2].Bytes(), share: &krt.Share{Scheme: keyshare.Scheme, Index: 3, Commitments: g.cm}},
			shared_errors.CategoryIntegrity, "names index 3; the shares of the custodian that signed it carry index 2"},
		"another custodian's share under its own index": {2, craft{g: g, plain: g.shares[0].Bytes()},
			shared_errors.CategoryIntegrity, "the share inside has index 1"},
		"another scheme": {2, craft{g: g, share: &krt.Share{Scheme: "shamir-gf256", Index: 2, Commitments: g.cm}},
			shared_errors.CategoryStructural, `a share of scheme "shamir-gf256"`},
		"commitments that are no points": {2, craft{g: g, share: &krt.Share{Scheme: keyshare.Scheme, Index: 2, Commitments: [][]byte{bytes.Repeat([]byte{2}, 49), bytes.Repeat([]byte{3}, 49)}}},
			shared_errors.CategoryIntegrity, "its commitments are not commitments of a sharing"},
		"a sharing of another threshold": {2, craft{g: g, plain: three[1].Bytes(), share: &krt.Share{Scheme: keyshare.Scheme, Index: 2, Commitments: cm3}},
			shared_errors.CategoryIntegrity, "a sharing with a threshold of 3; the policy's threshold is 2"},
		"additional data of another binding": {2, craft{g: g, aad: func(b []byte) []byte { b = append([]byte(nil), b...); b[0] ^= 1; return b }},
			shared_errors.CategoryIntegrity, "its additional data is not what this token"},
		"another suite than the handshake's": {2, craft{g: g, suite: "p384-hkdf-sha384-aes256gcm-v1"},
			shared_errors.CategoryIntegrity, "the handshake's key is under"},
		"wrapped as a key and not as a share": {2, craft{g: g, purpose: kms.PurposeCrossCloudDEK},
			shared_errors.CategoryIntegrity, "does not open under the handshake's key as a share"},
		"bytes that are no share": {2, craft{g: g, plain: g.key},
			shared_errors.CategoryIntegrity, "a share is 100 bytes"},
		"a share of a key that is not a genome's": {2, craft{g: notAGenome},
			shared_errors.CategoryStructural, "shares are taken of genome keys"},
	} {
		f := makeCustodyFixture(t)
		_, err := (&faulty{f: f, index: tc.index}).send(t, tc.craft)
		require.ErrorContains(t, err, tc.want, name)
		require.Equal(t, tc.category, shared_errors.CategoryOf(err), "%s: %v", name, err)
		require.Empty(t, f.registered.keys, name)
		require.Empty(t, f.deliveries.all(), name)
		for _, k := range f.view(t).Keys {
			require.Empty(t, k.Held, "%s: nothing of a refused token is kept", name)
			require.Len(t, k.Refused, 1, "%s: on record with the custodian that signed it", name)
			require.Equal(t, "custodian-2", k.Refused[0].Custodian, name)
		}
	}
}

// Each kind of destination refuses the other's token, and a signer that
// is no custodian of the policy is refused at the handshake and at the
// token; none of these uses a handshake up.
func TestCustody_TokensOfTheWrongKindAndSignersOfNoStanding(t *testing.T) {
	t.Parallel()
	f := makeCustodyFixture(t)
	g := dealGenomeKey(t, 3)

	// A custodian holds no key, so a token of a whole key under a
	// custodian's signature is a custodian gone wrong.
	c2 := &faulty{f: f, index: 2}
	requestID, decisionID, resp, err := c2.handshake(t)
	require.NoError(t, err)
	_, err = f.receiver.HandleKeyReleaseToken(c2.token(t, requestID, decisionID, resp, craft{g: g, wholeKey: true}))
	require.ErrorContains(t, err, "takes a genome key only in custodians' shares")
	require.True(t, shared_errors.Is(err, shared_errors.CategoryAuthority))
	require.Equal(t, 1, f.receiver.Outstanding(), "the handshake is not used up")
	require.Empty(t, f.registered.keys)
	// The same handshake still takes the custodian's share.
	_, err = f.receiver.HandleKeyReleaseToken(c2.token(t, requestID, decisionID, resp, craft{g: g}))
	require.NoError(t, err)

	// A key the resolver knows, and the policy does not name as a custodian's.
	_, err = f.source.GenerateSigning("not-a-custodian", keys.PurposeSigningAuthority)
	require.NoError(t, err)
	stranger := &faulty{f: f, index: 3, kid: "not-a-custodian"}
	_, _, _, err = stranger.handshake(t)
	require.ErrorContains(t, err, `signing key "not-a-custodian" is not a custodian's`)
	require.True(t, shared_errors.Is(err, shared_errors.CategoryAuthority))
	// Its token on a custodian's handshake: refused, and that handshake stays.
	c3 := &faulty{f: f, index: 3}
	requestID, decisionID, resp, err = c3.handshake(t)
	require.NoError(t, err)
	_, err = f.receiver.HandleKeyReleaseToken(stranger.token(t, requestID, decisionID, resp, craft{g: g}))
	require.ErrorContains(t, err, `signing key "not-a-custodian" is not a custodian's`)
	require.Equal(t, 1, f.receiver.Outstanding())

	// One custodian's token does not use up another's handshake.
	c1 := &faulty{f: f, index: 1}
	_, err = f.receiver.HandleKeyReleaseToken(c1.token(t, requestID, decisionID, resp, craft{g: g}))
	requireIntegrity(t, err)
	require.ErrorContains(t, err, `the token is signed under key "custodian-1"; the handshake of request`)
	require.Equal(t, 1, f.receiver.Outstanding())
	_, err = f.receiver.HandleKeyReleaseToken(c3.token(t, requestID, decisionID, resp, craft{g: g}))
	require.NoError(t, err)
	require.Equal(t, g.key, f.registered.key(g.kid), "custodians two and three gave the key")

	// A destination of one authority takes no share.
	one := makeReceiverFixture(t)
	single := &custodyFixture{receiverFixture: one}
	lone := &faulty{f: single, index: 2, kid: one.sourceKID}
	_, err = lone.send(t, craft{g: g})
	require.ErrorContains(t, err, "takes whole keys from one authority; the token carries a custodian's share")
	require.True(t, shared_errors.Is(err, shared_errors.CategoryAuthority))
	require.Equal(t, 1, one.receiver.Outstanding())
	_, ok := one.receiver.CustodyView()
	require.False(t, ok)
	require.Nil(t, one.receiver.Refused(g.kid))
}

// Shares count together only when their tokens name the same commitments.
// A custodian that deals a sharing of its own under the key's ID gives
// nothing to the key, and is named when the others have given it.
func TestCustody_SharesOfAnotherSharingDoNotCount(t *testing.T) {
	t.Parallel()
	f := makeCustodyFixture(t)
	g := dealGenomeKey(t, 3)
	own := dealKeyAs(t, mustRandomBytes(t, keyshare.KeySize), g.kid) // custodian three's own making
	tok, err := (&faulty{f: f, index: 3}).send(t, craft{g: own})
	require.NoError(t, err, "it checks against the commitments its own token names")

	_, err = f.release(1, g)
	require.NoError(t, err)
	require.Nil(t, f.registered.key(g.kid), "two shares of two sharings give no key")
	require.Empty(t, f.deliveries.all())

	_, err = f.release(2, g)
	require.NoError(t, err)
	require.Equal(t, g.key, f.registered.key(g.kid))
	got := f.deliveries.all()[0].Custody
	require.Equal(t, g.cm.ID(), got.Sharing)
	require.Equal(t, []receipt.RefusedShare{{Index: 3, Custodian: "custodian-3", TokenID: string(tok.TokenID),
		Reason: fmt.Sprintf("is of sharing %s; the key was assembled from sharing %s", own.cm.ID()[:12], g.cm.ID()[:12])}}, got.Refused)
	require.Empty(t, f.view(t).Keys[0].Held)

	// Once the key is assembled, a share of another sharing is refused at the door.
	late := makeCustodyFixture(t)
	for _, index := range []uint32{1, 2} {
		_, err := late.release(index, g)
		require.NoError(t, err)
	}
	_, err = (&faulty{f: late, index: 3}).send(t, craft{g: own})
	requireIntegrity(t, err)
	require.ErrorContains(t, err, "the key was assembled from sharing "+g.cm.ID()[:12])
}

// Shares that all check and give another key than the ID names: the
// sharing is put on record as one that gives no key, nothing is
// registered, and the true sharing still gives the key afterwards.
func TestCustody_ASharingOfAnotherKeyIsPutOnRecordAndTheTrueOneStillWorks(t *testing.T) {
	t.Parallel()
	f := makeCustodyFixture(t)
	g := dealGenomeKey(t, 3)
	other := dealKeyAs(t, mustRandomBytes(t, keyshare.KeySize), g.kid)
	for _, index := range []uint32{1, 2} {
		_, err := (&faulty{f: f, index: index}).send(t, craft{g: other})
		require.NoError(t, err)
	}
	require.Empty(t, f.registered.keys, "a key that is not the one its ID names is not registered")
	require.Empty(t, f.deliveries.all())
	v := f.view(t)
	require.Equal(t, "collecting", v.Keys[0].State)
	require.Empty(t, v.Keys[0].Held, "the shares of a sharing that gives no key are dropped")
	require.Contains(t, v.Keys[0].FailedSharings[other.cm.ID()], "the key its shares give is not the key its ID names")

	_, err := (&faulty{f: f, index: 3}).send(t, craft{g: other})
	requireIntegrity(t, err)
	require.ErrorContains(t, err, "gives no key")

	for _, index := range []uint32{1, 3} {
		_, err := f.release(index, g)
		require.NoError(t, err)
	}
	require.Equal(t, g.key, f.registered.key(g.kid))
	require.Len(t, f.deliveries.all(), 1)
}

// A custodian cannot fill the destination with keys: beyond the bound its
// shares are refused, and the other custodians' are taken as before.
func TestCustody_BoundsTheKeysOfOneCustodian(t *testing.T) {
	t.Parallel()
	f := makeCustodyFixture(t, func(c *Config) { c.Custody.MaxKeys = 2 })
	a, b, c := dealGenomeKey(t, 1), dealGenomeKey(t, 2), dealGenomeKey(t, 3)
	_, err := f.release(1, a, b)
	require.NoError(t, err)
	_, err = f.release(1, c)
	require.ErrorContains(t, err, "custodian 1 has shares of 2 keys here already")
	_, err = (&faulty{f: f, index: 1}).send(t, craft{g: c})
	requireIntegrity(t, err) // as the destination itself classifies it
	require.ErrorContains(t, err, "custodian 1 has shares of 2 keys here already")
	require.Len(t, f.view(t).Keys, 2, "no record is made for a key beyond the bound")

	// A share that fails its check counts against the bound as one taken does.
	bad := c.shares[1].Bytes()
	bad[10] ^= 1
	two := &faulty{f: f, index: 2}
	for _, g := range []genomeKey{a, b} {
		_, err := two.send(t, craft{g: g, plain: bad})
		require.Error(t, err)
	}
	_, err = two.send(t, craft{g: c, plain: bad})
	require.Error(t, err)
	require.Len(t, f.view(t).Keys, 2)

	// Custodian three is under no one else's bound.
	_, err = f.release(3, a, b)
	require.NoError(t, err)
	require.Equal(t, a.key, f.registered.key(a.kid))
	require.Equal(t, b.key, f.registered.key(b.kid))

}

// A key another custodian began does not open the bound for a custodian
// that has reached its own, and the bound of one is not the bound of the
// others.
func TestCustody_TheBoundIsEachCustodiansOwn(t *testing.T) {
	t.Parallel()
	f := makeCustodyFixture(t, func(c *Config) { c.Custody.MaxKeys = 1 })
	a, b := dealGenomeKey(t, 1), dealGenomeKey(t, 2)
	_, err := f.release(1, a)
	require.NoError(t, err)
	_, err = f.release(2, b)
	require.NoError(t, err)
	_, err = f.release(1, b)
	require.ErrorContains(t, err, "custodian 1 has shares of 1 keys here already")
	require.Nil(t, f.registered.key(b.kid))
	_, err = f.release(3, b)
	require.NoError(t, err)
	require.Equal(t, b.key, f.registered.key(b.kid), "custodians two and three gave it")
}

// The checks that stand behind another check: an entry of a token of
// shares that is no share, shares that do not parse or do not combine,
// and a reason longer than a receipt may carry. None is reachable while
// the checks before them hold; each still refuses.
func TestCustody_ChecksBehindChecks(t *testing.T) {
	t.Parallel()
	f := makeCustodyFixture(t)
	g := dealGenomeKey(t, 3)
	_, reason, err := f.receiver.openShare(krt.KeyReleaseToken{}, &pendingKey{}, 2, 0, krt.WrappedKey{KeyID: g.kid, Purpose: krt.PurposeSealing})
	require.ErrorContains(t, err, "a token of shares carries shares only")
	require.Equal(t, "a token of shares carries shares only", reason)

	_, err = combine(g.kid, [][]byte{g.shares[0].Bytes(), []byte("no share")}, g.cm)
	require.ErrorContains(t, err, "a share is 100 bytes")
	other := dealKeyAs(t, mustRandomBytes(t, keyshare.KeySize), g.kid)
	_, err = combine(g.kid, [][]byte{g.shares[0].Bytes(), other.shares[1].Bytes()}, g.cm)
	require.ErrorContains(t, err, "the share with index 2 does not check against the commitments")
	key, err := combine(g.kid, [][]byte{g.shares[2].Bytes(), g.shares[0].Bytes()}, g.cm)
	require.NoError(t, err)
	require.Equal(t, g.key, key)

	long := oneLine(strings.Repeat("a reason\n of many lines ", 40))
	require.Len(t, long, receipt.MaxRefusedReason)
	require.NotContains(t, long, "\n")
	require.Equal(t, "one line", oneLine(" one\n  line "))
}

// The record names the latest refusal of each custodian, in the order of
// their indices: a custodian that sends a share that does not check again
// and again is named once, by its latest token, and grows the record by
// nothing more; another beside it is named too (receipt.MaxRefused).
func TestCustody_BoundsTheRefusedSharesOnRecord(t *testing.T) {
	t.Parallel()
	f := makeCustodyFixture(t)
	g := dealGenomeKey(t, 3)
	spoil := func(index int) []byte {
		bad := g.shares[index].Bytes()
		bad[10] ^= 1
		return bad
	}
	three := &faulty{f: f, index: 3}
	_, err := three.send(t, craft{g: g, plain: spoil(2)})
	require.Error(t, err)
	two := &faulty{f: f, index: 2}
	var last string
	for i := 0; i < 11; i++ {
		_, err := two.send(t, craft{g: g, plain: spoil(1)})
		require.Error(t, err)
		refused := f.receiver.Refused(g.kid)
		require.Len(t, refused, 2, "send %d", i)
		require.NotEqual(t, last, refused[0].TokenID, "the latest token of custodian 2, send %d", i)
		last = refused[0].TokenID
	}
	refused := f.receiver.Refused(g.kid)
	require.Equal(t, []uint32{2, 3}, []uint32{refused[0].Index, refused[1].Index}, "in the order of their indices")
}

// Three custodians releasing at once: the key is assembled once, from two
// of them, and delivered once. Run under -race.
func TestCustody_ConcurrentReleases(t *testing.T) {
	t.Parallel()
	f := makeCustodyFixture(t)
	gs := []genomeKey{dealGenomeKey(t, 1), dealGenomeKey(t, 2), dealGenomeKey(t, 3)}
	var wg sync.WaitGroup
	errs := make(chan error, 9)
	for index := uint32(1); index <= 3; index++ {
		wg.Add(1)
		go func(index uint32) {
			defer wg.Done()
			for _, g := range gs {
				// each custodian's coordinator serves one goroutine
				_, err := f.release(index, g)
				errs <- err
			}
		}(index)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		require.NoError(t, err)
	}
	got := f.deliveries.all()
	require.Len(t, got, len(gs), "each key delivered once")
	for _, g := range gs {
		require.Equal(t, g.key, f.registered.key(g.kid))
	}
	for _, k := range f.view(t).Keys {
		require.Equal(t, "assembled", k.State)
		require.Empty(t, k.Held)
		require.Len(t, k.Custody.Releases, 2)
	}
}

// The set of custodians a destination is given is held to its form.
func TestCustody_ConfigIsHeldToItsForm(t *testing.T) {
	t.Parallel()
	three := func() map[ids.KeyID]uint32 { return map[ids.KeyID]uint32{"a": 1, "b": 2, "c": 3} }
	for name, tc := range map[string]struct {
		custody Custody
		want    string
	}{
		"a threshold of one":         {Custody{Threshold: 1, Custodians: three()}, "a threshold of 1"},
		"fewer than the threshold":   {Custody{Threshold: 4, Custodians: three()}, "3 custodians under a threshold of 4"},
		"a negative bound":           {Custody{Threshold: 2, Custodians: three(), MaxKeys: -1}, "MaxKeys must not be negative"},
		"an index of zero":           {Custody{Threshold: 2, Custodians: map[ids.KeyID]uint32{"a": 0, "b": 2}}, `custodian "a" has index 0`},
		"an index beyond the scheme": {Custody{Threshold: 2, Custodians: map[ids.KeyID]uint32{"a": 256, "b": 2}}, `custodian "a" has index 256`},
		"one index twice":            {Custody{Threshold: 2, Custodians: map[ids.KeyID]uint32{"a": 1, "b": 1, "c": 3}}, `custodians "a" and "b" both have index 1`},
		"a custodian without a key":  {Custody{Threshold: 2, Custodians: map[ids.KeyID]uint32{"": 1, "b": 2}}, "a custodian without a signing key ID"},
	} {
		custody := tc.custody
		clock := makeReceiverFixture(t).clock
		prod, err := tee.NewSimulated([]byte("test"), bytes.Repeat([]byte{7}, 32))
		require.NoError(t, err)
		_, err = NewReceiver(Config{SourceAuthorityKeys: keys.NewInMemoryStore(clock), LocalTEE: prod, Kind: tee.ProviderSimulated,
			Registrar: keys.NewInMemoryStore(clock), Custody: &custody})
		require.ErrorContains(t, err, tc.want, name)
		require.True(t, shared_errors.Is(err, shared_errors.CategoryStructural), name)
	}

	// The Receiver keeps its own copy: the caller's map is not the policy.
	given := &Custody{Threshold: 2, Custodians: three()}
	f := makeCustodyFixture(t, func(c *Config) { c.Custody = given })
	delete(given.Custodians, "a")
	given.Threshold = 3
	v := f.view(t)
	require.Equal(t, 2, v.Threshold)
	require.Len(t, v.Custodians, 3)
}

// The binding of a wrapped share, written here apart from the release
// side's, gives the value neither side computed: the one in the release
// side's own test, from Python's hashlib by the written definition.
func TestShareWrapAAD_IsTheReleaseSidesValue(t *testing.T) {
	t.Parallel()
	cm := keyshare.Commitments{bytes.Repeat([]byte{2}, 49), bytes.Repeat([]byte{3}, 49)}
	require.Equal(t, "1c4e2c9ee7436e39347824420b1c04aadba4fb9dd8020868ff5a388c282da145", cm.ID(), "the sharing's name, by the same computation apart")
	got := shareWrapAAD("tok-1", bytes.Repeat([]byte{0x42}, 48), "genome-aaaaaaaaaaaa-g3-bbbbbbbbbbbb", keyshare.Scheme, 2, cm.ID())
	require.Equal(t, "e1d17f8be3867200337aeedcb160976cb8b1871363d79798ed20b17bed6f881a", hex.EncodeToString(got))
}

// Where the keys stand is served to whoever may ask the daemon, and holds
// nothing secret: no share, no key.
func TestHTTPHandler_Custody(t *testing.T) {
	t.Parallel()
	f := makeCustodyFixture(t)
	g := dealGenomeKey(t, 3)
	_, err := f.release(1, g)
	require.NoError(t, err)
	h, err := NewHTTPHandler(HTTPHandlerConfig{Receiver: f.receiver, BearerToken: "s3cret"})
	require.NoError(t, err)
	mux := http.NewServeMux()
	for path, fn := range h.Routes() {
		mux.HandleFunc(path, fn)
	}
	srv := httptest.NewServer(mux)
	defer srv.Close()

	get := func(method, token string) (*http.Response, []byte) {
		req, err := http.NewRequest(method, srv.URL+"/v1/crosscloud/custody", nil)
		require.NoError(t, err)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := srv.Client().Do(req)
		require.NoError(t, err)
		defer func() { _ = resp.Body.Close() }()
		var buf bytes.Buffer
		_, err = buf.ReadFrom(resp.Body)
		require.NoError(t, err)
		return resp, buf.Bytes()
	}
	resp, body := get(http.MethodGet, "s3cret")
	require.Equal(t, http.StatusOK, resp.StatusCode)
	var v CustodyView
	require.NoError(t, json.Unmarshal(body, &v))
	require.Equal(t, f.view(t), v)
	require.Equal(t, "collecting", v.Keys[0].State)
	share := g.shares[0].Bytes()
	require.NotContains(t, string(body), hex.EncodeToString(share[4:20]))
	sum := sha256.Sum256(body)
	require.NotEmpty(t, sum)

	resp, _ = get(http.MethodGet, "")
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	resp, _ = get(http.MethodPost, "s3cret")
	require.Equal(t, http.StatusMethodNotAllowed, resp.StatusCode)

	// A destination of one authority has no custodians to show.
	one := makeReceiverFixture(t)
	h, err = NewHTTPHandler(HTTPHandlerConfig{Receiver: one.receiver})
	require.NoError(t, err)
	rec := httptest.NewRecorder()
	h.HandleCustody(rec, httptest.NewRequest(http.MethodGet, "/v1/crosscloud/custody", nil))
	require.Equal(t, http.StatusNotFound, rec.Code)
	require.Contains(t, rec.Body.String(), "it has no custodians")
}

// naming is what a destination holds whole, as its restorer would say it:
// the key of the newest generation, which a test moves on, and those of
// the generations held whole before it, the newest first. It names the
// newest the destination has not stepped back from.
type naming struct {
	mu    sync.Mutex
	kid   ids.KeyID
	older []ids.KeyID
	err   error
}

func (n *naming) set(kid ids.KeyID) {
	n.mu.Lock()
	defer n.mu.Unlock()
	n.kid = kid
}

func (n *naming) assembling(setAside func(ids.KeyID) bool) (ids.KeyID, error) {
	n.mu.Lock()
	held, err := append([]ids.KeyID{n.kid}, n.older...), n.err
	n.mu.Unlock()
	if err != nil {
		return "", err
	}
	for _, kid := range held {
		if !setAside(kid) {
			return kid, nil
		}
	}
	return "", fmt.Errorf("it has stepped back from each of the %d generations it holds whole", len(held))
}

// follow has the custodian release as a custodian does: it learns from
// the destination's attested answer which key is being assembled and
// releases its share of that key, if it holds one.
func (f *custodyFixture) follow(index uint32, holds ...genomeKey) (ids.KeyID, error) {
	var asked ids.KeyID
	_, err := f.coords[index].CoordinateRestore(context.Background(), kms.CoordinationRequest{
		DecisionID:          ids.DecisionID(fmt.Sprintf("dec-of-custodian-%d", index)),
		DestinationKind:     tee.ProviderSimulated,
		DestinationEndpoint: "https://standby.test",
		OpenFor:             func() stdtime.Duration { return 10 * stdtime.Minute },
		Share: func(named kms.Named) ([]kms.KeyMaterial, error) {
			assembling := named.KeyID
			asked = assembling
			for _, g := range holds {
				if g.kid == assembling {
					return []kms.KeyMaterial{g.material(index)}, nil
				}
			}
			return nil, fmt.Errorf("custodian %d holds no share of %s", index, assembling)
		},
	})
	return asked, err
}

// The destination says which key it is assembling, under its TEE's quote;
// each custodian releases its share of that key, and two of them give it.
// Which generation is restored is so not for any one custodian to choose.
func TestCustody_TheDestinationNamesTheKeyAndCustodiansFollow(t *testing.T) {
	t.Parallel()
	g4, g5 := dealGenomeKey(t, 4), dealGenomeKey(t, 5)
	n := &naming{kid: g5.kid}
	f := makeCustodyFixture(t, func(c *Config) { c.Custody.Assembling = n.assembling })

	asked, err := f.follow(1, g4, g5)
	require.NoError(t, err)
	require.Equal(t, g5.kid, asked, "the name reached the custodian under Evidence that verified")
	require.Equal(t, string(g5.kid), f.view(t).Assembling)
	// A custodian whose copy is behind holds no share of that key, and releases none.
	_, err = f.follow(2, g4)
	require.ErrorContains(t, err, "custodian 2 holds no share of "+string(g5.kid))
	require.Nil(t, f.registered.key(g5.kid))
	_, err = f.follow(3, g4, g5)
	require.NoError(t, err)
	require.Equal(t, g5.key, f.registered.key(g5.kid))
	require.Nil(t, f.registered.key(g4.kid))
	require.Len(t, f.deliveries.all(), 1)

	// Once a key is assembled the name stays with it, whatever comes to
	// be held afterwards: one policy performs one failover.
	g6 := dealGenomeKey(t, 6)
	n.set(g6.kid)
	asked, err = f.follow(2, g4, g5, g6)
	require.NoError(t, err, "its share of the assembled key is checked and not needed")
	require.Equal(t, g5.kid, asked)
	require.Len(t, f.deliveries.all(), 1)
	require.Nil(t, f.registered.key(g6.kid))
}

// When a newer generation comes to be held whole before the key is
// assembled, the destination names it from then on and drops what it
// held of the older key: a share that came earlier does not hold the
// destination to an older generation. The custodians follow the name.
func TestCustody_TheNameMovesOnAndOlderSharesAreDropped(t *testing.T) {
	t.Parallel()
	g4, g5 := dealGenomeKey(t, 4), dealGenomeKey(t, 5)
	n := &naming{kid: g4.kid}
	f := makeCustodyFixture(t, func(c *Config) { c.Custody.Assembling = n.assembling })

	asked, err := f.follow(1, g4, g5)
	require.NoError(t, err)
	require.Equal(t, g4.kid, asked)
	require.Len(t, f.view(t).Keys[0].Held, 1)

	// A handshake answered while generation 4 was the name, whose token
	// comes after the name has moved on.
	late := &faulty{f: f, index: 3}
	requestID, decisionID, resp, err := late.handshake(t)
	require.NoError(t, err)
	require.Equal(t, g4.kid, resp.Assembling)

	n.set(g5.kid)
	asked, err = f.follow(2, g4, g5)
	require.NoError(t, err)
	require.Equal(t, g5.kid, asked)
	v := f.view(t)
	require.Equal(t, string(g5.kid), v.Assembling)
	require.Len(t, v.Keys, 1, "what was held of the older key is dropped")
	require.Equal(t, string(g5.kid), v.Keys[0].KeyID)

	_, err = f.receiver.HandleKeyReleaseToken(late.token(t, requestID, decisionID, resp, craft{g: g4}))
	require.ErrorContains(t, err, fmt.Sprintf("this destination is now assembling key %q", g5.kid))
	require.True(t, shared_errors.Is(err, shared_errors.CategoryAuthority))
	require.Nil(t, f.registered.key(g4.kid))

	// The first custodian comes again, is told the new name, and its
	// share with the second's gives the newer key.
	asked, err = f.follow(1, g4, g5)
	require.NoError(t, err)
	require.Equal(t, g5.kid, asked)
	require.Equal(t, g5.key, f.registered.key(g5.kid))
	require.Nil(t, f.registered.key(g4.kid))
}

// A token brings shares of the key its handshake named, and of no other;
// and a destination with nothing to assemble answers no handshake.
func TestCustody_OnlyTheKeyNamedInTheHandshake(t *testing.T) {
	t.Parallel()
	g4, g5 := dealGenomeKey(t, 4), dealGenomeKey(t, 5)
	n := &naming{kid: g5.kid}
	f := makeCustodyFixture(t, func(c *Config) { c.Custody.Assembling = n.assembling })

	c2 := &faulty{f: f, index: 2}
	requestID, decisionID, resp, err := c2.handshake(t)
	require.NoError(t, err)
	_, err = f.receiver.HandleKeyReleaseToken(c2.token(t, requestID, decisionID, resp, craft{g: g4}))
	require.ErrorContains(t, err, fmt.Sprintf("is a share of key %q; in this token's handshake the destination said it is assembling %q", g4.kid, g5.kid))
	require.True(t, shared_errors.Is(err, shared_errors.CategoryAuthority))
	require.Empty(t, f.view(t).Keys)

	n.mu.Lock()
	n.err = fmt.Errorf("no generation is held whole")
	n.mu.Unlock()
	_, _, _, err = c2.handshake(t)
	require.ErrorContains(t, err, "this destination has no generation to assemble a key for")
	require.ErrorContains(t, err, "no generation is held whole")
	require.True(t, shared_errors.Is(err, shared_errors.CategoryOperational), "a custodian asks again")
	require.Zero(t, f.receiver.Outstanding(), "no handshake key is left waiting")

	n.mu.Lock()
	n.err, n.kid = nil, "dek-1"
	n.mu.Unlock()
	_, _, _, err = c2.handshake(t)
	require.ErrorContains(t, err, `"dek-1" is not a genome key's ID`)
}
