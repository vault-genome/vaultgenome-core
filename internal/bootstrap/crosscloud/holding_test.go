// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package crosscloud

import (
	"bytes"
	"encoding/hex"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	stdtime "time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
)

const (
	holdingPolicy   = "abababababababababababababababababababababababababababababababab"
	holdingSentinel = "sentinel-0123456789abcdef"
)

// holds is what a destination holds whole, as its restorer would say it,
// and a test changes it.
type holds struct {
	mu    sync.Mutex
	whole *sentinel.WholeGeneration
	err   error
}

func (h *holds) set(whole *sentinel.WholeGeneration, err error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.whole, h.err = whole, err
}

func (h *holds) say() (sentinel.WholeGeneration, bool, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.err != nil || h.whole == nil {
		return sentinel.WholeGeneration{}, false, h.err
	}
	return *h.whole, true, nil
}

// holdingFixture is a destination under custody that says what it holds
// whole, and its custodians.
type holdingFixture struct {
	*custodyFixture
	t       *testing.T
	holds   *holds
	signers *keys.InMemoryStore
}

func makeHoldingFixture(t *testing.T, tune ...func(*Config)) *holdingFixture {
	t.Helper()
	f := &holdingFixture{t: t, holds: &holds{}}
	f.custodyFixture = makeCustodyFixture(t, append([]func(*Config){func(c *Config) {
		f.signers = c.SourceAuthorityKeys.(*keys.InMemoryStore)
		c.Custody.Whole, c.Custody.PolicySerial, c.Custody.PolicySHA256, c.Custody.Sentinel = f.holds.say, 7, holdingPolicy, holdingSentinel
	}}, tune...)...)
	return f
}

// number is a question's number: sixteen bytes of b.
func number(b byte) []byte { return bytes.Repeat([]byte{b}, tee.NonceMinBytes) }

// asks is custodian index's question with that number, signed under its
// key, as edit leaves it.
func (f *holdingFixture) asks(index uint32, nonce []byte, edit ...func(*sentinel.HoldingQuery)) []byte {
	f.t.Helper()
	kid := custodianKID(index)
	vk, err := f.signers.Resolve(kid, keys.PurposeSigningAuthority)
	require.NoError(f.t, err)
	pub := crypto.SuitePublicKey{Suite: vk.Suite, Bytes: vk.PublicKey}
	q := sentinel.HoldingQuery{
		PolicySerial: 7, PolicySHA256: holdingPolicy, Sentinel: holdingSentinel,
		Custodian: string(kid), SigningKey: sentinel.SigningKeyDigest(pub), Index: index,
		Nonce: nonce, At: f.clock.Now().UTC(),
	}
	for _, e := range edit {
		e(&q)
	}
	q, err = sentinel.SignHoldingQuery(q, pub, func(msg []byte) ([]byte, error) {
		return f.signers.Sign(kid, keys.PurposeSigningAuthority, msg)
	})
	require.NoError(f.t, err)
	raw, err := sentinel.EncodeHoldingQuery(q)
	require.NoError(f.t, err)
	return raw
}

// reads is the answer as custodian index holds it to its question.
func (f *holdingFixture) reads(raw []byte, index uint32, nonce []byte) (sentinel.Holding, error) {
	h, _, err := sentinel.ParseHolding(raw, sentinel.HoldingCheck{
		PolicySerial: 7, PolicySHA256: holdingPolicy, Sentinel: holdingSentinel,
		Custodian: string(custodianKID(index)), Nonce: nonce,
		Verifier:     tee.NewSimulatedVerifier(f.destProducer.PublicKey(), f.destProducer.Measurement()),
		Measurements: []string{hex.EncodeToString(f.destMeasure)},
	})
	return h, err
}

// A custodian of the policy asks what the destination holds whole and is
// answered under the TEE's report, to its own question; each custodian is
// answered at its own pace, and nothing here is changed by a question.
func TestHolding_ACustodianIsAnsweredUnderTheReport(t *testing.T) {
	t.Parallel()
	f := makeHoldingFixture(t)
	gen4 := sentinel.WholeGeneration{Generation: 4, KeyID: "genome-aaaaaaaaaaaa-g4-bbbbbbbbbbbb", BundleSHA256: strings.Repeat("4", 64)}
	f.holds.set(&gen4, nil)
	before := f.view(t)

	raw, err := f.receiver.HandleHoldingQuery(f.asks(2, number(1)))
	require.NoError(t, err)
	h, err := f.reads(raw, 2, number(1))
	require.NoError(t, err)
	require.Equal(t, &gen4, h.Whole)
	require.Equal(t, f.clock.Now().UTC(), h.At)
	require.Equal(t, before, f.view(t), "a question changes nothing of what is assembled here")
	// The answer is to that question: another number, or another
	// custodian, does not take it.
	_, err = f.reads(raw, 2, number(2))
	require.ErrorContains(t, err, "does not carry this question's number")
	_, err = f.reads(raw, 3, number(1))
	require.ErrorContains(t, err, "asked")

	// The same custodian again, at once: it is answered once in a second.
	_, err = f.receiver.HandleHoldingQuery(f.asks(2, number(3)))
	require.ErrorContains(t, err, "a custodian is answered once in 1s")
	require.True(t, shared_errors.Is(err, shared_errors.CategoryOperational))
	// Another custodian is answered meanwhile: the pace is each one's own.
	raw, err = f.receiver.HandleHoldingQuery(f.asks(3, number(4)))
	require.NoError(t, err)
	_, err = f.reads(raw, 3, number(4))
	require.NoError(t, err)
	// And the first again once its second has passed, with what is held
	// then: nothing whole.
	f.clock.Step(DefaultHoldingEvery)
	f.holds.set(nil, nil)
	raw, err = f.receiver.HandleHoldingQuery(f.asks(2, number(5)))
	require.NoError(t, err)
	h, err = f.reads(raw, 2, number(5))
	require.NoError(t, err)
	require.Nil(t, h.Whole)
}

// What is not answered: a question that is not a custodian's of this
// policy, a destination that cannot read what it holds or cannot quote,
// and a destination that has no custodians or was not told what to say.
func TestHolding_Refusals(t *testing.T) {
	t.Parallel()
	f := makeHoldingFixture(t)
	gen4 := sentinel.WholeGeneration{Generation: 4, KeyID: "genome-aaaaaaaaaaaa-g4-bbbbbbbbbbbb", BundleSHA256: strings.Repeat("4", 64)}
	f.holds.set(&gen4, nil)

	// A stranger's key, signed well, is no custodian's.
	_, err := f.signers.GenerateSigning("stranger", keys.PurposeSigningAuthority)
	require.NoError(t, err)
	vk, err := f.signers.Resolve("stranger", keys.PurposeSigningAuthority)
	require.NoError(t, err)
	pub := crypto.SuitePublicKey{Suite: vk.Suite, Bytes: vk.PublicKey}
	stranger, err := sentinel.SignHoldingQuery(sentinel.HoldingQuery{
		PolicySerial: 7, PolicySHA256: holdingPolicy, Sentinel: holdingSentinel, Custodian: "stranger",
		SigningKey: sentinel.SigningKeyDigest(pub), Index: 1, Nonce: number(1), At: f.clock.Now().UTC(),
	}, pub, func(msg []byte) ([]byte, error) { return f.signers.Sign("stranger", keys.PurposeSigningAuthority, msg) })
	require.NoError(t, err)
	strangerRaw, err := sentinel.EncodeHoldingQuery(stranger)
	require.NoError(t, err)

	for name, tc := range map[string]struct {
		raw  []byte
		want string
	}{
		"no question":     {[]byte("{"), "decode"},
		"a stranger":      {strangerRaw, `"stranger" is not a custodian's signing key`},
		"another policy":  {f.asks(1, number(1), func(q *sentinel.HoldingQuery) { q.PolicySerial = 8 }), "is under policy serial 8"},
		"another's place": {f.asks(1, number(1), func(q *sentinel.HoldingQuery) { q.Index = 2 }), "the policy gives that key the place 1"},
	} {
		_, err := f.receiver.HandleHoldingQuery(tc.raw)
		require.ErrorContains(t, err, tc.want, name)
		require.ErrorContains(t, err, "is not one of this destination's custodians'", name)
		require.True(t, shared_errors.Is(err, shared_errors.CategoryAuthority), name)
	}
	// None of them used a custodian's turn: custodian 1 is answered now.
	_, err = f.receiver.HandleHoldingQuery(f.asks(1, number(2)))
	require.NoError(t, err)

	// A custodian whose key the resolver does not give is none.
	gone := makeHoldingFixture(t, func(c *Config) { c.Custody.Custodians["custodian-9"] = 9 })
	_, err = gone.receiver.HandleHoldingQuery(gone.asks(1, number(1), func(q *sentinel.HoldingQuery) { q.Custodian, q.Index = "custodian-9", 9 }))
	require.ErrorContains(t, err, `"custodian-9" is not a custodian's signing key`)

	// What it holds cannot be read.
	f.holds.set(nil, errors.New("the bundle directory is gone"))
	_, err = f.receiver.HandleHoldingQuery(f.asks(3, number(3)))
	require.ErrorContains(t, err, "the bundle directory is gone")
	require.True(t, shared_errors.Is(err, shared_errors.CategoryOperational))

	// A generation its restorer names that is none: the TEE is not asked
	// to quote it.
	bad := sentinel.WholeGeneration{Generation: 4, KeyID: "genome-aaaaaaaaaaaa-g5-bbbbbbbbbbbb", BundleSHA256: strings.Repeat("4", 64)}
	f.holds.set(&bad, nil)
	_, err = f.receiver.HandleHoldingQuery(f.asks(2, number(4)))
	require.ErrorContains(t, err, "could not be put under the TEE's report")
	require.True(t, shared_errors.Is(err, shared_errors.CategoryOperational))

	// A destination of one authority, and one under custody that was not
	// given what to say.
	one := makeReceiverFixture(t)
	_, err = one.receiver.HandleHoldingQuery(f.asks(1, number(5)))
	require.ErrorContains(t, err, "it answers no such question")
	require.True(t, shared_errors.Is(err, shared_errors.CategoryStructural))
	silent := makeCustodyFixture(t)
	_, err = silent.receiver.HandleHoldingQuery(f.asks(1, number(6)))
	require.ErrorContains(t, err, "it answers no such question")

	// The configuration is held to its form.
	for name, tc := range map[string]struct {
		edit func(*Custody)
		want string
	}{
		"no policy":       {func(c *Custody) { c.PolicySerial = 0 }, "says it under a policy"},
		"no digest":       {func(c *Custody) { c.PolicySHA256 = "" }, "says it under a policy"},
		"no sentinel":     {func(c *Custody) { c.Sentinel = "" }, "says it under a policy"},
		"a negative pace": {func(c *Custody) { c.HoldingEvery = -1 }, "HoldingEvery must not be negative"},
	} {
		custody := Custody{Threshold: 2, Custodians: map[ids.KeyID]uint32{"a": 1, "b": 2, "c": 3},
			Whole: f.holds.say, PolicySerial: 7, PolicySHA256: holdingPolicy, Sentinel: holdingSentinel}
		tc.edit(&custody)
		prod, err := tee.NewSimulated([]byte("test"), bytes.Repeat([]byte{7}, 32))
		require.NoError(t, err)
		_, err = NewReceiver(Config{SourceAuthorityKeys: keys.NewInMemoryStore(f.clock), LocalTEE: prod, Kind: tee.ProviderSimulated,
			Registrar: keys.NewInMemoryStore(f.clock), Custody: &custody})
		require.ErrorContains(t, err, tc.want, name)
	}
}

// The question and the answer over HTTP, as a custodian's transport sends
// and reads them.
func TestHTTPHandler_Holding(t *testing.T) {
	t.Parallel()
	f := makeHoldingFixture(t, func(c *Config) { c.Custody.HoldingEvery = stdtime.Nanosecond })
	gen4 := sentinel.WholeGeneration{Generation: 4, KeyID: "genome-aaaaaaaaaaaa-g4-bbbbbbbbbbbb", BundleSHA256: strings.Repeat("4", 64)}
	f.holds.set(&gen4, nil)
	h, err := NewHTTPHandler(HTTPHandlerConfig{Receiver: f.receiver, BearerToken: "s3cret"})
	require.NoError(t, err)
	mux := http.NewServeMux()
	for path, fn := range h.Routes() {
		mux.HandleFunc(path, fn)
	}
	srv := httptest.NewServer(mux)
	defer srv.Close()
	send := func(method, token string, body []byte) (int, []byte) {
		req, err := http.NewRequest(method, srv.URL+"/v1/crosscloud/holding", bytes.NewReader(body))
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
		return resp.StatusCode, buf.Bytes()
	}

	f.clock.Step(stdtime.Second)
	status, body := send(http.MethodPost, "s3cret", f.asks(1, number(1)))
	require.Equal(t, http.StatusOK, status, string(body))
	got, err := f.reads(body, 1, number(1))
	require.NoError(t, err)
	require.Equal(t, &gen4, got.Whole)

	status, _ = send(http.MethodPost, "", f.asks(1, number(2)))
	require.Equal(t, http.StatusUnauthorized, status)
	status, _ = send(http.MethodGet, "s3cret", nil)
	require.Equal(t, http.StatusMethodNotAllowed, status)
	status, body = send(http.MethodPost, "s3cret", []byte("not a question"))
	require.Equal(t, http.StatusForbidden, status)
	require.Contains(t, string(body), "is not one of this destination's custodians'")
	status, _ = send(http.MethodPost, "s3cret", make([]byte, 4*1024*1024+1))
	require.Equal(t, http.StatusBadRequest, status)
}

// An answer is dated when it is given: once the destination has read what
// it holds, not when the question came. A bundle that takes forty seconds
// to read to its last byte leaves no answer dated before the reading it
// rests on. The pace of answering is counted from the question.
func TestHolding_AnAnswerIsDatedWhenItIsGiven(t *testing.T) {
	t.Parallel()
	var f *holdingFixture
	f = makeHoldingFixture(t, func(c *Config) {
		say := c.Custody.Whole
		c.Custody.Whole = func() (sentinel.WholeGeneration, bool, error) {
			f.clock.Step(40 * stdtime.Second)
			return say()
		}
	})
	gen4 := sentinel.WholeGeneration{Generation: 4, KeyID: "genome-aaaaaaaaaaaa-g4-bbbbbbbbbbbb", BundleSHA256: strings.Repeat("4", 64)}
	f.holds.set(&gen4, nil)
	asked := f.clock.Now().UTC()

	raw, err := f.receiver.HandleHoldingQuery(f.asks(2, number(1)))
	require.NoError(t, err)
	h, err := f.reads(raw, 2, number(1))
	require.NoError(t, err)
	require.Equal(t, &gen4, h.Whole)
	require.Equal(t, asked.Add(40*stdtime.Second), h.At, "the answer is dated once what it says was read, not when the question came")
	// A second after its question the custodian may ask again, however
	// long the answer took: here it took forty.
	raw, err = f.receiver.HandleHoldingQuery(f.asks(2, number(2)))
	require.NoError(t, err)
	_, err = f.reads(raw, 2, number(2))
	require.NoError(t, err)
}
