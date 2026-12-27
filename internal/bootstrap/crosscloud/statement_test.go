// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package crosscloud

import (
	"bytes"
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
	"github.com/vault-genome/vaultgenome-core/internal/shared/machine"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
)

// knows is what a server of a fleet knows of itself, as its host gives it
// to the receiver, and a test changes it.
type knows struct {
	mu         sync.Mutex
	whole      *sentinel.HeldWhole
	wholeErr   error
	machine    *machine.Resources
	machineErr error
	stop       *uint64
	kept       *uint64 // the turn its records keep from before this start
}

func (k *knows) set(change func(*knows)) {
	k.mu.Lock()
	defer k.mu.Unlock()
	change(k)
}

func (k *knows) heldWhole() (sentinel.HeldWhole, bool, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.wholeErr != nil || k.whole == nil {
		return sentinel.HeldWhole{}, false, k.wholeErr
	}
	return *k.whole, true, nil
}

func (k *knows) has() (machine.Resources, error) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.machineErr != nil || k.machine == nil {
		err := k.machineErr
		if err == nil {
			err = machine.ErrNotRead
		}
		return machine.Resources{}, err
	}
	return *k.machine, nil
}

func (k *knows) stopSerial() (uint64, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.stop == nil {
		return 0, false
	}
	return *k.stop, true
}

func (k *knows) lastTurn() (uint64, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.kept == nil {
		return 0, false
	}
	return *k.kept, true
}

// statementFixture is fleet server 2, a destination under custody that
// says of itself; its three custodians; and fleet server 3, which may ask
// it too, under its sentinel's key.
type statementFixture struct {
	*custodyFixture
	t        *testing.T
	knows    *knows
	signers  *keys.InMemoryStore
	sentinel *crypto.SigningKey // fleet server 2's sentinel key
	third    *crypto.SigningKey // fleet server 3's sentinel key
}

func makeStatementFixture(t *testing.T, tune ...func(*Config)) *statementFixture {
	t.Helper()
	f := &statementFixture{t: t, knows: &knows{}}
	var err error
	f.sentinel, err = crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	f.third, err = crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	f.custodyFixture = makeCustodyFixture(t, append([]func(*Config){func(c *Config) {
		f.signers = c.SourceAuthorityKeys.(*keys.InMemoryStore)
		c.Custody.Ring, c.Custody.PolicySerial, c.Custody.PolicySHA256, c.Custody.LastTurn = true, 7, holdingPolicy, f.knows.lastTurn
		c.Custody.Statement = &StatementConfig{Server: 2, SentinelKey: f.sentinel,
			FleetServer: func(index uint32) (crypto.SuitePublicKey, bool) { return f.third.Public(), index == 3 },
			Whole:       f.knows.heldWhole, Machine: f.knows.has, StopSerial: f.knows.stopSerial}
	}}, tune...)...)
	return f
}

func custodianAsks(index uint32) sentinel.Asker {
	return sentinel.Asker{Custodian: string(custodianKID(index)), Index: index}
}

var thirdServerAsks = sentinel.Asker{Server: 3}

// asks is an asker's question to fleet server 2 with that number, signed
// under the asker's key, as edit leaves it.
func (f *statementFixture) asks(asker sentinel.Asker, nonce []byte, edit ...func(*sentinel.StatementQuery)) []byte {
	f.t.Helper()
	pub, sign := f.third.Public(), f.third.Sign
	if asker.Server == 0 {
		kid := ids.KeyID(asker.Custodian)
		vk, err := f.signers.Resolve(kid, keys.PurposeSigningAuthority)
		require.NoError(f.t, err)
		pub = crypto.SuitePublicKey{Suite: vk.Suite, Bytes: vk.PublicKey}
		sign = func(msg []byte) ([]byte, error) { return f.signers.Sign(kid, keys.PurposeSigningAuthority, msg) }
	}
	q := sentinel.StatementQuery{
		PolicySerial: 7, PolicySHA256: holdingPolicy, Server: 2,
		Asker: asker, SigningKey: sentinel.SigningKeyDigest(pub), Nonce: nonce, At: f.clock.Now().UTC(),
	}
	for _, e := range edit {
		e(&q)
	}
	q, err := sentinel.SignStatementQuery(q, pub, sign)
	require.NoError(f.t, err)
	raw, err := sentinel.EncodeStatementQuery(q)
	require.NoError(f.t, err)
	return raw
}

// reads is the statement as an asker holds it to its question.
func (f *statementFixture) reads(raw []byte, asker sentinel.Asker, nonce []byte) (sentinel.Statement, error) {
	s, _, err := sentinel.ParseStatement(raw, sentinel.StatementCheck{
		PolicySerial: 7, PolicySHA256: holdingPolicy, Server: 2, SentinelKey: f.sentinel.Public(),
		Asker: asker, Nonce: nonce,
		Verifier: tee.NewSimulatedVerifier(f.destProducer.PublicKey(), f.destProducer.Measurement()),
	})
	return s, err
}

func ptrTo(v uint64) *uint64 { return &v }

var (
	wholeGen4 = sentinel.HeldWhole{Generation: 4, KeyID: "genome-aaaaaaaaaaaa-g4-bbbbbbbbbbbb", BundleSHA256: strings.Repeat("4", 64),
		SealedAt: stdtime.Date(2026, 5, 9, 11, 59, 0, 0, stdtime.UTC)}
	eightProcessors = machine.Resources{Processors: 8, ProcessorModel: "AMD EPYC 7B13", MemoryBytes: 32 << 30, MemoryFreeBytes: 24 << 30,
		RoomBytes: 500 << 30, RoomFreeBytes: 400 << 30,
		Accelerators: []machine.Accelerator{{Address: "0000:00:05.0", Class: "030200", Vendor: "bbbb", Device: "0003"}}}
)

// One the policy names — a custodian, or another server of the fleet —
// asks a fleet server what it says of itself, and is answered under the
// TEE's report and the sentinel key's signature, to its own question: the
// turn, the stop list, the generation held whole and when it was sealed,
// and the machine. Each asker is answered at its own pace, and nothing
// here is changed by a question.
func TestStatement_OneThePolicyNamesIsAnswered(t *testing.T) {
	t.Parallel()
	f := makeStatementFixture(t)
	f.knows.set(func(k *knows) { k.whole, k.machine, k.stop, k.kept = &wholeGen4, &eightProcessors, ptrTo(9), ptrTo(3) })
	before := f.view(t)

	raw, err := f.receiver.HandleStatementQuery(f.asks(custodianAsks(2), number(1)))
	require.NoError(t, err)
	s, err := f.reads(raw, custodianAsks(2), number(1))
	require.NoError(t, err)
	require.Equal(t, uint32(2), s.Server)
	require.Equal(t, sentinel.KeyID(f.sentinel.Public()), s.Sentinel)
	require.Equal(t, ptrTo(3), s.Turn)
	require.Equal(t, ptrTo(9), s.StopSerial)
	require.Equal(t, &wholeGen4, s.Whole)
	require.Equal(t, &eightProcessors, s.Machine)
	require.Equal(t, f.clock.Now().UTC(), s.At)
	require.Equal(t, before, f.view(t), "a question changes nothing of what is assembled here")
	// The statement is to that question: another number, or another asker,
	// does not take it; nor does one that holds it to another sentinel key.
	_, err = f.reads(raw, custodianAsks(2), number(2))
	require.ErrorContains(t, err, "does not carry this question's number")
	_, err = f.reads(raw, custodianAsks(3), number(1))
	require.ErrorContains(t, err, "asked")
	_, _, err = sentinel.ParseStatement(raw, sentinel.StatementCheck{PolicySerial: 7, PolicySHA256: holdingPolicy, Server: 2, SentinelKey: f.third.Public(),
		Asker: custodianAsks(2), Nonce: number(1), Verifier: tee.NewSimulatedVerifier(f.destProducer.PublicKey(), f.destProducer.Measurement())})
	require.ErrorContains(t, err, "the pinned sentinel is")

	// The same custodian again, at once: one asker is answered once in a
	// second.
	_, err = f.receiver.HandleStatementQuery(f.asks(custodianAsks(2), number(3)))
	require.ErrorContains(t, err, `custodian 2 ("custodian-2") was answered 0s ago; one asker is answered once in 1s`)
	require.True(t, shared_errors.Is(err, shared_errors.CategoryOperational))
	// Another custodian and another server of the fleet are answered
	// meanwhile: the pace is each one's own.
	raw, err = f.receiver.HandleStatementQuery(f.asks(custodianAsks(3), number(4)))
	require.NoError(t, err)
	_, err = f.reads(raw, custodianAsks(3), number(4))
	require.NoError(t, err)
	raw, err = f.receiver.HandleStatementQuery(f.asks(thirdServerAsks, number(5)))
	require.NoError(t, err)
	s, err = f.reads(raw, thirdServerAsks, number(5))
	require.NoError(t, err)
	require.Equal(t, thirdServerAsks, s.Asker)
	_, err = f.receiver.HandleStatementQuery(f.asks(thirdServerAsks, number(6)))
	require.ErrorContains(t, err, "fleet server 3 was answered 0s ago")

	// And the first again once its second has passed, with what the
	// server knows then: nothing. The statement says none of it.
	f.clock.Step(DefaultStatementEvery)
	f.knows.set(func(k *knows) { k.whole, k.machine, k.stop, k.kept = nil, nil, nil, nil })
	raw, err = f.receiver.HandleStatementQuery(f.asks(custodianAsks(2), number(7)))
	require.NoError(t, err)
	s, err = f.reads(raw, custodianAsks(2), number(7))
	require.NoError(t, err)
	require.Nil(t, s.Turn)
	require.Nil(t, s.StopSerial)
	require.Nil(t, s.Whole)
	require.Nil(t, s.Machine)
	for _, field := range []string{`"turn"`, `"stop_serial"`, `"whole"`, `"machine"`} {
		require.NotContains(t, string(raw), field)
	}
}

// The turn a server says is the latest a genome key was assembled on it
// in: in this run, or before it, as its records keep it — the later of
// the two; turn 0 is a turn.
func TestStatement_TheTurnIsTheLatestAKeyWasAssembledIn(t *testing.T) {
	t.Parallel()
	f := makeStatementFixture(t, func(c *Config) { c.Custody.Statement.Every = stdtime.Nanosecond })
	said := func(n byte) *uint64 {
		f.clock.Step(stdtime.Second)
		raw, err := f.receiver.HandleStatementQuery(f.asks(custodianAsks(1), number(n)))
		require.NoError(t, err)
		s, err := f.reads(raw, custodianAsks(1), number(n))
		require.NoError(t, err)
		return s.Turn
	}
	inThisRun := func(turn *uint64) {
		f.receiver.mu.Lock()
		f.receiver.lastTurn = turn
		f.receiver.mu.Unlock()
	}
	require.Nil(t, said(1))
	f.knows.set(func(k *knows) { k.kept = ptrTo(0) })
	require.Equal(t, ptrTo(0), said(2))
	inThisRun(ptrTo(0))
	f.knows.set(func(k *knows) { k.kept = nil })
	require.Equal(t, ptrTo(0), said(3))
	inThisRun(ptrTo(5))
	f.knows.set(func(k *knows) { k.kept = ptrTo(3) })
	require.Equal(t, ptrTo(5), said(4))
	f.knows.set(func(k *knows) { k.kept = ptrTo(5) })
	require.Equal(t, ptrTo(5), said(5))
	f.knows.set(func(k *knows) { k.kept = ptrTo(6) })
	require.Equal(t, ptrTo(6), said(6))
	// The receiver's own turn is not changed by what its records keep.
	f.receiver.mu.Lock()
	require.Equal(t, ptrTo(5), f.receiver.lastTurn)
	f.receiver.mu.Unlock()
	// A server whose records were given no way to be read says the turn
	// of this run.
	bare := makeStatementFixture(t, func(c *Config) { c.Custody.LastTurn = nil })
	bare.receiver.mu.Lock()
	bare.receiver.lastTurn = ptrTo(2)
	bare.receiver.mu.Unlock()
	raw, err := bare.receiver.HandleStatementQuery(bare.asks(custodianAsks(1), number(7)))
	require.NoError(t, err)
	s, err := bare.reads(raw, custodianAsks(1), number(7))
	require.NoError(t, err)
	require.Equal(t, ptrTo(2), s.Turn)
}

// What is not answered: a question that is not of one this server's policy
// names, to this server; a server that cannot read what it holds or what
// its machine has, or cannot quote; and a destination that is no fleet
// server or was not told what to say.
func TestStatement_Refusals(t *testing.T) {
	t.Parallel()
	f := makeStatementFixture(t)
	f.knows.set(func(k *knows) { k.whole, k.machine = &wholeGen4, &eightProcessors })

	// A stranger's key, signed well, is no custodian's; and a server the
	// fleet has not is no server's.
	_, err := f.signers.GenerateSigning("stranger", keys.PurposeSigningAuthority)
	require.NoError(t, err)
	for name, tc := range map[string]struct {
		raw  []byte
		want string
	}{
		"no question":           {[]byte("{"), "decode"},
		"a stranger":            {f.asks(sentinel.Asker{Custodian: "stranger", Index: 1}, number(1)), `custodian 1 ("stranger") is not one this server's policy names`},
		"a server it has not":   {f.asks(sentinel.Asker{Server: 4}, number(1)), "fleet server 4 is not one this server's policy names"},
		"another policy":        {f.asks(custodianAsks(1), number(1), func(q *sentinel.StatementQuery) { q.PolicySerial = 8 }), "is under policy serial 8"},
		"to another server":     {f.asks(custodianAsks(1), number(1), func(q *sentinel.StatementQuery) { q.Server = 1 }), "the question is to fleet server 1; this is fleet server 2"},
		"another's place":       {f.asks(custodianAsks(1), number(1), func(q *sentinel.StatementQuery) { q.Asker.Index = 2 }), "the policy gives that key the place 1"},
		"a custodian's holding": {(&holdingFixture{custodyFixture: f.custodyFixture, t: t, signers: f.signers}).asks(1, number(1)), "decode"},
	} {
		_, err := f.receiver.HandleStatementQuery(tc.raw)
		require.ErrorContains(t, err, tc.want, name)
		require.ErrorContains(t, err, "is not of one this server's policy names, to this server, under that policy", name)
		require.True(t, shared_errors.Is(err, shared_errors.CategoryAuthority), name)
	}
	// None of them used an asker's turn: custodian 1 is answered now.
	_, err = f.receiver.HandleStatementQuery(f.asks(custodianAsks(1), number(2)))
	require.NoError(t, err)

	// A server that was told of no other server answers the custodians,
	// and no server.
	alone := makeStatementFixture(t, func(c *Config) { c.Custody.Statement.FleetServer = nil })
	_, err = alone.receiver.HandleStatementQuery(alone.asks(thirdServerAsks, number(1)))
	require.ErrorContains(t, err, "fleet server 3 is not one this server's policy names")
	_, err = alone.receiver.HandleStatementQuery(alone.asks(custodianAsks(1), number(1)))
	require.NoError(t, err)

	// What it holds cannot be read.
	f.knows.set(func(k *knows) { k.wholeErr = errors.New("the bundle directory is gone") })
	_, err = f.receiver.HandleStatementQuery(f.asks(custodianAsks(3), number(3)))
	require.ErrorContains(t, err, "what this server holds could not be read")
	require.ErrorContains(t, err, "the bundle directory is gone")
	require.True(t, shared_errors.Is(err, shared_errors.CategoryOperational))
	f.knows.set(func(k *knows) { k.wholeErr = nil })
	f.clock.Step(DefaultStatementEvery)

	// What its machine has cannot be read: no statement with a hole where
	// the machine was. A system that does not say is another matter: the
	// statement says nothing of the machine.
	f.knows.set(func(k *knows) { k.machineErr = errors.New("machine: /proc/meminfo: permission denied") })
	_, err = f.receiver.HandleStatementQuery(f.asks(custodianAsks(3), number(4)))
	require.ErrorContains(t, err, "what this server's machine has could not be read")
	require.ErrorContains(t, err, "permission denied")
	require.True(t, shared_errors.Is(err, shared_errors.CategoryOperational))
	f.clock.Step(DefaultStatementEvery)
	f.knows.set(func(k *knows) { k.machineErr = machine.ErrNotRead })
	raw, err := f.receiver.HandleStatementQuery(f.asks(custodianAsks(3), number(5)))
	require.NoError(t, err)
	s, err := f.reads(raw, custodianAsks(3), number(5))
	require.NoError(t, err)
	require.Nil(t, s.Machine)
	require.Equal(t, &wholeGen4, s.Whole)
	f.clock.Step(DefaultStatementEvery)

	// A generation its host names that is none, and a machine out of its
	// bounds: the TEE is not asked to quote them.
	bad := wholeGen4
	bad.KeyID = "genome-aaaaaaaaaaaa-g5-bbbbbbbbbbbb"
	f.knows.set(func(k *knows) { k.whole, k.machineErr = &bad, nil })
	_, err = f.receiver.HandleStatementQuery(f.asks(custodianAsks(3), number(6)))
	require.ErrorContains(t, err, "could not be put under the TEE's report")
	require.True(t, shared_errors.Is(err, shared_errors.CategoryOperational))
	f.clock.Step(DefaultStatementEvery)
	none := eightProcessors
	none.Processors = 0
	f.knows.set(func(k *knows) { k.whole, k.machine = &wholeGen4, &none })
	_, err = f.receiver.HandleStatementQuery(f.asks(custodianAsks(3), number(7)))
	require.ErrorContains(t, err, "could not be put under the TEE's report")
	require.ErrorContains(t, err, "machine: no processor")

	// A destination of one authority, one under custody that is no fleet
	// server, and a fleet server that was not given what to say.
	one := makeReceiverFixture(t)
	_, err = one.receiver.HandleStatementQuery(f.asks(custodianAsks(1), number(8)))
	require.ErrorContains(t, err, "it answers no such question")
	require.True(t, shared_errors.Is(err, shared_errors.CategoryStructural))
	standby := makeCustodyFixture(t)
	_, err = standby.receiver.HandleStatementQuery(f.asks(custodianAsks(1), number(9)))
	require.ErrorContains(t, err, "it answers no such question")
	silent := makeStatementFixture(t, func(c *Config) { c.Custody.Statement = nil })
	_, err = silent.receiver.HandleStatementQuery(f.asks(custodianAsks(1), number(10)))
	require.ErrorContains(t, err, "it answers no such question")

	// The configuration is held to its form.
	for name, tc := range map[string]struct {
		edit func(*Custody)
		want string
	}{
		"no fleet":              {func(c *Custody) { c.Ring = false }, "a statement is a fleet server's"},
		"no index":              {func(c *Custody) { c.Statement.Server = 0 }, "under its index in the fleet, 1 to 255, not 0"},
		"an index past a fleet": {func(c *Custody) { c.Statement.Server = 256 }, "under its index in the fleet, 1 to 255, not 256"},
		"no sentinel key":       {func(c *Custody) { c.Statement.SentinelKey = nil }, "is signed under its sentinel's key: none was given"},
		"a negative pace":       {func(c *Custody) { c.Statement.Every = -1 }, "the time between two statements to one asker must not be negative"},
	} {
		custody := Custody{Threshold: 2, Custodians: map[ids.KeyID]uint32{"a": 1, "b": 2, "c": 3}, Ring: true, PolicySerial: 7, PolicySHA256: holdingPolicy,
			Statement: &StatementConfig{Server: 2, SentinelKey: f.sentinel}}
		tc.edit(&custody)
		prod, err := tee.NewSimulated([]byte("test"), bytes.Repeat([]byte{7}, 32))
		require.NoError(t, err)
		_, err = NewReceiver(Config{SourceAuthorityKeys: keys.NewInMemoryStore(f.clock), LocalTEE: prod, Kind: tee.ProviderSimulated,
			Registrar: keys.NewInMemoryStore(f.clock), Custody: &custody})
		require.ErrorContains(t, err, tc.want, name)
	}
	// The last server of a fleet says of itself, and what it was given is
	// not changed by the receiver that keeps a copy.
	given := &StatementConfig{Server: sentinel.MaxFleetIndex, SentinelKey: f.sentinel}
	last := Custody{Threshold: 2, Custodians: map[ids.KeyID]uint32{"a": 1, "b": 2, "c": 3}, Ring: true, PolicySerial: 7, PolicySHA256: holdingPolicy, Statement: given}
	prod, err := tee.NewSimulated([]byte("test"), bytes.Repeat([]byte{7}, 32))
	require.NoError(t, err)
	r, err := NewReceiver(Config{SourceAuthorityKeys: keys.NewInMemoryStore(f.clock), LocalTEE: prod, Kind: tee.ProviderSimulated,
		Registrar: keys.NewInMemoryStore(f.clock), Custody: &last})
	require.NoError(t, err)
	require.Equal(t, DefaultStatementEvery, r.custody.Statement.Every)
	require.Zero(t, given.Every)
}

// The question and the statement over HTTP, as an asker's transport sends
// and reads them.
func TestHTTPHandler_Statement(t *testing.T) {
	t.Parallel()
	f := makeStatementFixture(t, func(c *Config) { c.Custody.Statement.Every = stdtime.Nanosecond })
	f.knows.set(func(k *knows) { k.whole = &wholeGen4 })
	h, err := NewHTTPHandler(HTTPHandlerConfig{Receiver: f.receiver, BearerToken: "s3cret"})
	require.NoError(t, err)
	mux := http.NewServeMux()
	for path, fn := range h.Routes() {
		mux.HandleFunc(path, fn)
	}
	srv := httptest.NewServer(mux)
	defer srv.Close()
	send := func(method, token string, body []byte) (int, []byte) {
		req, err := http.NewRequest(method, srv.URL+"/v1/crosscloud/statement", bytes.NewReader(body))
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
	status, body := send(http.MethodPost, "s3cret", f.asks(custodianAsks(1), number(1)))
	require.Equal(t, http.StatusOK, status, string(body))
	got, err := f.reads(body, custodianAsks(1), number(1))
	require.NoError(t, err)
	require.Equal(t, &wholeGen4, got.Whole)

	status, _ = send(http.MethodPost, "", f.asks(custodianAsks(1), number(2)))
	require.Equal(t, http.StatusUnauthorized, status)
	status, _ = send(http.MethodPost, "another", f.asks(custodianAsks(1), number(2)))
	require.Equal(t, http.StatusUnauthorized, status)
	status, _ = send(http.MethodGet, "s3cret", nil)
	require.Equal(t, http.StatusMethodNotAllowed, status)
	status, body = send(http.MethodPost, "s3cret", []byte("not a question"))
	require.Equal(t, http.StatusForbidden, status)
	require.Contains(t, string(body), "is not of one this server's policy names")
	status, _ = send(http.MethodPost, "s3cret", make([]byte, 4*1024*1024+1))
	require.Equal(t, http.StatusBadRequest, status)
}

// A statement is dated when it is made: once the server has read what it
// holds, not when the question came. The pace of answering is counted
// from the question.
func TestStatement_IsDatedWhenItIsMade(t *testing.T) {
	t.Parallel()
	var f *statementFixture
	f = makeStatementFixture(t, func(c *Config) {
		say := c.Custody.Statement.Whole
		c.Custody.Statement.Whole = func() (sentinel.HeldWhole, bool, error) {
			f.clock.Step(40 * stdtime.Second)
			return say()
		}
	})
	f.knows.set(func(k *knows) { k.whole = &wholeGen4 })
	asked := f.clock.Now().UTC()

	raw, err := f.receiver.HandleStatementQuery(f.asks(custodianAsks(2), number(1)))
	require.NoError(t, err)
	s, err := f.reads(raw, custodianAsks(2), number(1))
	require.NoError(t, err)
	require.Equal(t, asked.Add(40*stdtime.Second), s.At, "the statement is dated once what it says was read, not when the question came")
	// A second after its question the asker may ask again, however long
	// the statement took: here it took forty.
	raw, err = f.receiver.HandleStatementQuery(f.asks(custodianAsks(2), number(2)))
	require.NoError(t, err)
	_, err = f.reads(raw, custodianAsks(2), number(2))
	require.NoError(t, err)
}
