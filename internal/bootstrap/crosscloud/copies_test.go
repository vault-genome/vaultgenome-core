// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package crosscloud

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	stdtime "time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/shared/trouble"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// copiesFixture is fleet server 2 as statementFixture has it, giving the
// copies it holds: the chain its own sentinel sealed in turn 3, and the
// chain fleet server 1's sentinel sealed in turn 2. Fleet servers 1 and 3
// may ask it, each under its sentinel's key.
type copiesFixture struct {
	*statementFixture
	first        *crypto.SigningKey // fleet server 1's sentinel key
	own, other   string             // the sentinels of the two chains
	files        map[string][]byte  // what each chain holds, by name
	ownDir, oDir string
}

var firstServerAsks = sentinel.Asker{Server: 1}

func makeCopiesFixture(t *testing.T, tune ...func(*CopiesConfig)) *copiesFixture {
	t.Helper()
	first, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	f := &copiesFixture{first: first, ownDir: t.TempDir(), oDir: t.TempDir(), files: map[string][]byte{
		sentinel.RecordName(4):  []byte(`{"a record": "as it stands"}`),
		sentinel.SharesName(4):  []byte(`{"the shares": "as they stand"}` + "\n"),
		sentinel.HeartbeatFile:  []byte(`{"a heartbeat": "as it stands"}`),
		sentinel.BundleName(4):  bytes.Repeat([]byte("a bundle's ciphertext. "), 3000),
		sentinel.CompromiseFile: []byte(`{"a compromise report": "as it stands"}`),
	}}
	for _, dir := range []string{f.ownDir, f.oDir} {
		for name, raw := range f.files {
			require.NoError(t, os.WriteFile(filepath.Join(dir, name), raw, 0o600))
		}
	}
	f.other = sentinel.KeyID(first.Public())
	f.statementFixture = makeStatementFixture(t, func(c *Config) {
		third := c.Custody.Statement.FleetServer
		c.Custody.Statement.FleetServer = func(index uint32) (crypto.SuitePublicKey, bool) {
			if index == 1 {
				return first.Public(), true
			}
			return third(index)
		}
		own := sentinel.KeyID(c.Custody.Statement.SentinelKey.Public())
		copies := &CopiesConfig{Chain: func(sid string, turn uint64) (string, bool) {
			switch {
			case sid == own && turn == 3:
				return f.ownDir, true
			case sid == f.other && turn == 2:
				return f.oDir, true
			}
			return "", false
		}}
		for _, e := range tune {
			e(copies)
		}
		c.Custody.Copies = copies
	})
	f.own = sentinel.KeyID(f.sentinel.Public())
	return f
}

// signerOf is the key the policy names for an asker of the fixture's, and
// how it signs.
func (f *copiesFixture) signerOf(asker sentinel.Asker) (crypto.SuitePublicKey, func([]byte) ([]byte, error)) {
	f.t.Helper()
	switch asker.Server {
	case 1:
		return f.first.Public(), f.first.Sign
	case 3:
		return f.third.Public(), f.third.Sign
	}
	kid := ids.KeyID(asker.Custodian)
	vk, err := f.signers.Resolve(kid, keys.PurposeSigningAuthority)
	require.NoError(f.t, err)
	return crypto.SuitePublicKey{Suite: vk.Suite, Bytes: vk.PublicKey},
		func(msg []byte) ([]byte, error) { return f.signers.Sign(kid, keys.PurposeSigningAuthority, msg) }
}

// asksFor is an asker's question to fleet server 2 for a file of a chain,
// signed under the asker's key, as edit leaves it.
func (f *copiesFixture) asksFor(asker sentinel.Asker, chain string, turn uint64, name string, from int64, edit ...func(*sentinel.CopyQuery)) []byte {
	f.t.Helper()
	pub, sign := f.signerOf(asker)
	q := sentinel.CopyQuery{
		Server: sentinel.KeyID(f.sentinel.Public()), SigningKey: sentinel.SigningKeyDigest(pub),
		Sentinel: chain, Turn: turn, Name: name, From: from, At: f.clock.Now().UTC(),
	}
	for _, e := range edit {
		e(&q)
	}
	q, err := sentinel.SignCopyQuery(q, pub, sign)
	require.NoError(f.t, err)
	raw, err := sentinel.EncodeCopyQuery(q)
	require.NoError(f.t, err)
	return raw
}

// given is what a question opened, given whole, and its giving ended.
func given(t *testing.T, g *sentinel.GivenFile, release func()) []byte {
	t.Helper()
	var b bytes.Buffer
	n, err := g.WriteTo(&b)
	require.NoError(t, err)
	require.Equal(t, int64(b.Len()), n)
	require.NoError(t, g.Close())
	release()
	return b.Bytes()
}

// A fleet server gives the files of the copies it holds to those its
// policy names (ADR 0044, decision 7): a custodian its records, shares,
// heartbeat and compromise report; another server of the fleet those and
// the bundles, from the byte its taking stopped at.
func TestCopies_OneThePolicyNamesIsGivenAFile(t *testing.T) {
	t.Parallel()
	f := makeCopiesFixture(t)
	bundle := f.files[sentinel.BundleName(4)]
	for _, tc := range []struct {
		asker sentinel.Asker
		chain string
		turn  uint64
		name  string
	}{
		{custodianAsks(1), f.own, 3, sentinel.RecordName(4)},
		{custodianAsks(2), f.other, 2, sentinel.SharesName(4)},
		{custodianAsks(3), f.own, 3, sentinel.HeartbeatFile},
		{custodianAsks(1), f.other, 2, sentinel.CompromiseFile},
		{thirdServerAsks, f.own, 3, sentinel.BundleName(4)},
		{firstServerAsks, f.other, 2, sentinel.RecordName(4)},
	} {
		g, release, err := f.receiver.OpenCopy(f.asksFor(tc.asker, tc.chain, tc.turn, tc.name, 0))
		require.NoError(t, err, "%s for %s", tc.asker, tc.name)
		require.Equal(t, int64(len(f.files[tc.name])), g.Size())
		require.Equal(t, g.Size(), g.Left())
		require.Equal(t, f.files[tc.name], given(t, g, release), "%s for %s", tc.asker, tc.name)
	}
	// A bundle from the byte its taking stopped at, and from its end.
	g, release, err := f.receiver.OpenCopy(f.asksFor(thirdServerAsks, f.own, 3, sentinel.BundleName(4), 1000))
	require.NoError(t, err)
	require.Equal(t, int64(len(bundle)-1000), g.Left())
	require.Equal(t, bundle[1000:], given(t, g, release))
	g, release, err = f.receiver.OpenCopy(f.asksFor(firstServerAsks, f.other, 2, sentinel.BundleName(4), int64(len(bundle))))
	require.NoError(t, err)
	require.Zero(t, g.Left())
	require.Empty(t, given(t, g, release))
}

// What a fleet server does not give, and why.
func TestCopies_WhatIsNotGiven(t *testing.T) {
	t.Parallel()
	f := makeCopiesFixture(t)
	stranger, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	refused := func(raw []byte, category shared_errors.Category, want string) {
		t.Helper()
		g, release, err := f.receiver.OpenCopy(raw)
		require.Error(t, err)
		require.Nil(t, g)
		require.Nil(t, release)
		require.True(t, shared_errors.Is(err, category), "%v", err)
		require.ErrorContains(t, err, want)
	}

	// A question that is not of one the policy names — this server's own
	// key among those —, is not to this server, or has not the form of one.
	asksUnder := func(key *crypto.SigningKey) []byte {
		q := sentinel.CopyQuery{Server: f.own, SigningKey: sentinel.SigningKeyDigest(key.Public()),
			Sentinel: f.own, Turn: 3, Name: sentinel.RecordName(4), At: f.clock.Now().UTC()}
		q, err := sentinel.SignCopyQuery(q, key.Public(), key.Sign)
		require.NoError(t, err)
		raw, err := sentinel.EncodeCopyQuery(q)
		require.NoError(t, err)
		return raw
	}
	refused(asksUnder(stranger), shared_errors.CategoryAuthority, "is of none this server's policy names")
	refused(asksUnder(f.sentinel), shared_errors.CategoryAuthority, "is of none this server's policy names")
	refused(f.asksFor(custodianAsks(1), f.own, 3, sentinel.RecordName(4), 0, func(q *sentinel.CopyQuery) { q.Server = f.other }), shared_errors.CategoryAuthority,
		"the question is to the server of "+f.other+"; this is the server of "+f.own)
	refused([]byte("give me the bundle"), shared_errors.CategoryAuthority, "the question is not of one this server's policy names, to this server")
	refused(f.asksFor(custodianAsks(1), f.own, 3, sentinel.BundleName(4), 0), shared_errors.CategoryAuthority, "a custodian takes records and shares, and no bundle")

	// A question answered within its life of the time it names, and not
	// after it or before it.
	asked := f.asksFor(custodianAsks(1), f.own, 3, sentinel.RecordName(4), 0)
	f.clock.Step(CopyQuestionLife)
	g, release, err := f.receiver.OpenCopy(asked)
	require.NoError(t, err)
	given(t, g, release)
	f.clock.Step(stdtime.Nanosecond)
	refused(asked, shared_errors.CategoryAuthority, "this server answers one within 2m0s of the time it names")
	ahead := f.asksFor(custodianAsks(1), f.own, 3, sentinel.RecordName(4), 0, func(q *sentinel.CopyQuery) { q.At = q.At.Add(CopyQuestionLife) })
	g, release, err = f.receiver.OpenCopy(ahead)
	require.NoError(t, err)
	given(t, g, release)
	ahead = f.asksFor(custodianAsks(1), f.own, 3, sentinel.RecordName(4), 0, func(q *sentinel.CopyQuery) { q.At = q.At.Add(CopyQuestionLife + stdtime.Nanosecond) })
	refused(ahead, shared_errors.CategoryAuthority, "this server answers one within 2m0s of the time it names")

	// A chain this server holds nothing of, and a file it does not hold.
	for raw, want := range map[string]string{
		string(f.asksFor(custodianAsks(1), f.own, 2, sentinel.RecordName(4), 0)):   "this server holds nothing of the chain " + f.own + " sealed in turn 2",
		string(f.asksFor(custodianAsks(1), f.other, 3, sentinel.RecordName(4), 0)): "this server holds nothing of the chain " + f.other + " sealed in turn 3",
		string(f.asksFor(custodianAsks(1), f.own, 3, sentinel.RecordName(5), 0)):   "this server holds no gen-000005.seal.json of the chain " + f.own + " sealed in turn 3",
		string(f.asksFor(thirdServerAsks, f.own, 3, sentinel.BundleName(5), 0)):    "this server holds no gen-000005.genome of the chain " + f.own + " sealed in turn 3",
	} {
		refused([]byte(raw), shared_errors.CategoryOperational, want)
		_, _, err := f.receiver.OpenCopy([]byte(raw))
		require.ErrorIs(t, err, ErrNoSuchCopy)
	}
	// A bundle asked for from past its end: this server holds another file
	// under its name than the one the asker takes.
	bundle := f.files[sentinel.BundleName(4)]
	refused(f.asksFor(thirdServerAsks, f.own, 3, sentinel.BundleName(4), int64(len(bundle))+1), shared_errors.CategoryStructural, "it is not given from byte")
	// What stands under a file's name and is no file.
	require.NoError(t, os.Mkdir(filepath.Join(f.ownDir, sentinel.RecordName(6)), 0o700))
	raw := f.asksFor(custodianAsks(1), f.own, 3, sentinel.RecordName(6), 0)
	refused(raw, shared_errors.CategoryOperational, "could not be opened")
	_, _, err = f.receiver.OpenCopy(raw)
	require.NotErrorIs(t, err, ErrNoSuchCopy)

	// None of the refusals kept a file from anyone.
	for _, asker := range []sentinel.Asker{custodianAsks(1), thirdServerAsks} {
		g, release, err := f.receiver.OpenCopy(f.asksFor(asker, f.own, 3, sentinel.HeartbeatFile, 0))
		require.NoError(t, err)
		given(t, g, release)
	}
	g, release, err = f.receiver.OpenCopy(f.asksFor(thirdServerAsks, f.own, 3, sentinel.BundleName(4), 0))
	require.NoError(t, err)
	g2, release2, err := f.receiver.OpenCopy(f.asksFor(firstServerAsks, f.own, 3, sentinel.BundleName(4), 0))
	require.NoError(t, err)
	given(t, g, release)
	given(t, g2, release2)

	// A server that gives no copies answers no such question.
	plain := makeStatementFixture(t)
	g, release, err = plain.receiver.OpenCopy(f.asksFor(custodianAsks(1), f.own, 3, sentinel.RecordName(4), 0))
	require.Error(t, err)
	require.Nil(t, g)
	require.Nil(t, release)
	require.True(t, shared_errors.Is(err, shared_errors.CategoryStructural))
	require.ErrorContains(t, err, "it answers no such question")
}

// Who asks for a file is whose key the question is signed under, by this
// server's policy: the other servers of the fleet by its numbers, and the
// custodians of the set in force — the machine of the reserve that came into
// place three, once this server holds the lineage that says so, and no more
// the custodian it replaced.
func TestCopies_WhoAsksIsToldByTheKey(t *testing.T) {
	t.Parallel()
	own, first, third := newKey(t), newKey(t), newKey(t)
	l := makeLineageFixture(t, func(c *Config) {
		c.Custody.Ring, c.Custody.PolicySerial, c.Custody.PolicySHA256 = true, 7, holdingPolicy
		c.Custody.Statement = &StatementConfig{Server: 2, SentinelKey: own, FleetServer: func(index uint32) (crypto.SuitePublicKey, bool) {
			key, ok := map[uint32]*crypto.SigningKey{1: first, 2: own, 3: third}[index]
			if !ok {
				return crypto.SuitePublicKey{}, false
			}
			return key.Public(), true
		}}
	})
	of := func(kid ids.KeyID) crypto.SuitePublicKey {
		key, ok := l.receiver.signingKeyOf(kid)
		require.True(t, ok)
		return key
	}
	is := func(key crypto.SuitePublicKey, want sentinel.Asker) {
		t.Helper()
		got, who, ok := l.receiver.askerOf(sentinel.SigningKeyDigest(key))
		require.True(t, ok)
		require.Equal(t, want, who)
		require.Equal(t, key, got)
	}
	isNone := func(key crypto.SuitePublicKey) {
		t.Helper()
		_, who, ok := l.receiver.askerOf(sentinel.SigningKeyDigest(key))
		require.False(t, ok, "%s", who)
	}
	is(first.Public(), sentinel.Asker{Server: 1})
	is(third.Public(), sentinel.Asker{Server: 3})
	isNone(own.Public())
	isNone(newKey(t).Public())
	is(of(custodianKID(1)), custodianAsks(1))
	is(of(custodianKID(3)), custodianAsks(3))
	isNone(of("reserve-1"))

	l.keep([]byte("one"), nil)
	is(of("reserve-1"), sentinel.Asker{Custodian: "reserve-1", Index: 3})
	isNone(of(custodianKID(3)))
	is(of(custodianKID(1)), custodianAsks(1))
	is(third.Public(), sentinel.Asker{Server: 3})
}

// newKey is a signing key made anew.
func newKey(t *testing.T) *crypto.SigningKey {
	t.Helper()
	key, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	return key
}

// One asker is given, of a chain, one file at a time, and beside it the
// chain's heartbeat or its compromise report — a file of another chain too —,
// and no more bundles are given at once than the server's host says; a file
// given ends what it held.
func TestCopies_OneFileAtATimeAndBundlesBounded(t *testing.T) {
	t.Parallel()
	f := makeCopiesFixture(t, func(c *CopiesConfig) { c.BundlesAtOnce = 1 })
	busy := func(raw []byte, want string) {
		t.Helper()
		g, release, err := f.receiver.OpenCopy(raw)
		require.Error(t, err)
		require.Nil(t, g)
		require.Nil(t, release)
		require.True(t, shared_errors.Is(err, shared_errors.CategoryOperational))
		require.ErrorContains(t, err, want)
		require.NotErrorIs(t, err, ErrNoSuchCopy)
	}
	record := sentinel.RecordName(4)

	// Custodian 1 is being given a record of a chain: it is given nothing
	// more of that chain beside it, and a file of another chain it is;
	// custodian 2 is given that record.
	g, release, err := f.receiver.OpenCopy(f.asksFor(custodianAsks(1), f.own, 3, record, 0))
	require.NoError(t, err)
	busy(f.asksFor(custodianAsks(1), f.own, 3, sentinel.SharesName(4), 0), `custodian 1 ("custodian-1") is being given a file of the chain `)
	busy(f.asksFor(custodianAsks(1), f.own, 3, sentinel.SharesName(4), 0), ` sealed in turn 3; one asker is given, of a chain, one file at a time, and beside it its heartbeat or its compromise report`)
	g3, release3, err := f.receiver.OpenCopy(f.asksFor(custodianAsks(1), f.other, 2, record, 0))
	require.NoError(t, err)
	given(t, g3, release3)
	beat, releaseBeat, err := f.receiver.OpenCopy(f.asksFor(custodianAsks(1), f.own, 3, sentinel.HeartbeatFile, 0))
	require.NoError(t, err)
	busy(f.asksFor(custodianAsks(1), f.own, 3, sentinel.HeartbeatFile, 0), `is being given a file of the chain `)
	busy(f.asksFor(custodianAsks(1), f.own, 3, sentinel.CompromiseFile, 0), `is being given a file of the chain `)
	given(t, beat, releaseBeat)
	// The compromise report is asked for after the heartbeat, and is given
	// while the record is being given still.
	report, releaseReport, err := f.receiver.OpenCopy(f.asksFor(custodianAsks(1), f.own, 3, sentinel.CompromiseFile, 0))
	require.NoError(t, err)
	busy(f.asksFor(custodianAsks(1), f.own, 3, sentinel.HeartbeatFile, 0), `is being given a file of the chain `)
	given(t, report, releaseReport)
	g2, release2, err := f.receiver.OpenCopy(f.asksFor(custodianAsks(2), f.own, 3, record, 0))
	require.NoError(t, err)
	given(t, g2, release2)
	given(t, g, release)
	release() // ended twice: once
	g, release, err = f.receiver.OpenCopy(f.asksFor(custodianAsks(1), f.own, 3, sentinel.SharesName(4), 0))
	require.NoError(t, err)
	given(t, g, release)

	// One bundle at once: fleet server 3 is being given one; fleet server 1
	// is given a record, and no bundle, until that one is given.
	g, release, err = f.receiver.OpenCopy(f.asksFor(thirdServerAsks, f.own, 3, sentinel.BundleName(4), 0))
	require.NoError(t, err)
	busy(f.asksFor(firstServerAsks, f.other, 2, sentinel.BundleName(4), 0), "this server gives 1 bundles at once, and is giving that many")
	g2, release2, err = f.receiver.OpenCopy(f.asksFor(firstServerAsks, f.other, 2, record, 0))
	require.NoError(t, err)
	given(t, g2, release2)
	given(t, g, release)
	release() // a bundle's giving ended twice is counted out once
	g, release, err = f.receiver.OpenCopy(f.asksFor(firstServerAsks, f.other, 2, sentinel.BundleName(4), 0))
	require.NoError(t, err)
	busy(f.asksFor(thirdServerAsks, f.own, 3, sentinel.BundleName(4), 0), "this server gives 1 bundles at once, and is giving that many")
	given(t, g, release)

	// By default a server gives two bundles at once.
	two := makeCopiesFixture(t)
	require.Equal(t, DefaultBundlesAtOnce, two.receiver.custody.Copies.BundlesAtOnce)
	require.Equal(t, 2, DefaultBundlesAtOnce)
	g, release, err = two.receiver.OpenCopy(two.asksFor(thirdServerAsks, two.own, 3, sentinel.BundleName(4), 0))
	require.NoError(t, err)
	g2, release2, err = two.receiver.OpenCopy(two.asksFor(firstServerAsks, two.own, 3, sentinel.BundleName(4), 0))
	require.NoError(t, err)
	given(t, g, release)
	given(t, g2, release2)
}

// A question that is refused is asked again every few seconds: the log has a
// line on the first three of each kind of question, and then one a minute,
// however many there were, for one reason or for many.
func TestHTTPHandler_ARefusedQuestionIsSaidOnceAMinute(t *testing.T) {
	t.Parallel()
	f := makeCopiesFixture(t)
	var log bytes.Buffer
	h, err := NewHTTPHandler(HTTPHandlerConfig{Receiver: f.receiver, Logger: slog.New(slog.NewTextHandler(&log, nil))})
	require.NoError(t, err)
	lines := map[string]string{kms.CopyPath: "crosscloud copy question refused",
		"/v1/crosscloud/statement": "crosscloud statement question refused", "/v1/crosscloud/holding": "crosscloud holding question refused"}
	refused := func(path, question string) {
		t.Helper()
		rec := httptest.NewRecorder()
		h.Routes()[path](rec, httptest.NewRequest(http.MethodPost, path, strings.NewReader(question)))
		require.GreaterOrEqual(t, rec.Code, http.StatusBadRequest)
	}
	for minute := 1; minute <= 3; minute++ {
		for i := 0; i < 30; i++ {
			question := "no question"
			if minute == 3 {
				question = fmt.Sprintf(`{"schema":"another at every try: %d"}`, i)
			}
			for path := range lines {
				refused(path, question)
			}
			f.clock.Step(2*stdtime.Second - stdtime.Millisecond)
		}
		for _, line := range lines {
			require.Equal(t, trouble.AtOnce+minute-1, strings.Count(log.String(), line), "%s in minute %d", line, minute)
		}
		f.clock.Step(30 * stdtime.Millisecond)
	}
}

// Copies are given by a fleet server that says of itself: under its
// policy, to whom it names.
func TestCopies_AreAFleetServers(t *testing.T) {
	t.Parallel()
	chain := func(string, uint64) (string, bool) { return "", false }
	key, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	statement := func() *StatementConfig { return &StatementConfig{Server: 2, SentinelKey: key} }
	three := func() map[ids.KeyID]uint32 {
		return map[ids.KeyID]uint32{custodianKID(1): 1, custodianKID(2): 2, custodianKID(3): 3}
	}
	fleet := func(copies *CopiesConfig) Custody {
		return Custody{Threshold: 2, Custodians: three(), Ring: true, PolicySerial: 7, PolicySHA256: holdingPolicy, Statement: statement(), Copies: copies}
	}
	receiver := func(custody Custody) (*Receiver, error) {
		clock := makeReceiverFixture(t).clock
		prod, err := tee.NewSimulated([]byte("test"), bytes.Repeat([]byte{7}, 32))
		require.NoError(t, err)
		return NewReceiver(Config{SourceAuthorityKeys: keys.NewInMemoryStore(clock), LocalTEE: prod, Kind: tee.ProviderSimulated,
			Registrar: keys.NewInMemoryStore(clock), Custody: &custody})
	}
	for name, tc := range map[string]struct {
		custody Custody
		want    string
	}{
		"beside no statement": {Custody{Threshold: 2, Custodians: three(), Ring: true, PolicySerial: 7, PolicySHA256: holdingPolicy,
			Copies: &CopiesConfig{Chain: chain}}, "Copies needs Statement"},
		"under a policy that names no fleet": {Custody{Threshold: 2, Custodians: three(), Copies: &CopiesConfig{Chain: chain}}, "Copies needs Statement"},
		"with no chains":                     {fleet(&CopiesConfig{}), "Chain required"},
		"with fewer bundles than none":       {fleet(&CopiesConfig{Chain: chain, BundlesAtOnce: -1}), "BundlesAtOnce must not be negative"},
	} {
		_, err := receiver(tc.custody)
		require.ErrorContains(t, err, tc.want, name)
		require.True(t, shared_errors.Is(err, shared_errors.CategoryStructural), name)
	}
	// What the host gave is kept as it was given.
	c := &CopiesConfig{Chain: chain, BundlesAtOnce: 3}
	r, err := receiver(fleet(c))
	require.NoError(t, err)
	c.BundlesAtOnce = 9
	require.Equal(t, 3, r.custody.Copies.BundlesAtOnce)
	r, err = receiver(fleet(&CopiesConfig{Chain: chain}))
	require.NoError(t, err)
	require.Equal(t, DefaultBundlesAtOnce, r.custody.Copies.BundlesAtOnce)
}

// The question and the file over HTTP, as an asker's transport sends and
// reads them.
func TestHTTPHandler_Copy(t *testing.T) {
	t.Parallel()
	f := makeCopiesFixture(t)
	h, err := NewHTTPHandler(HTTPHandlerConfig{Receiver: f.receiver, BearerToken: "s3cret"})
	require.NoError(t, err)
	mux := http.NewServeMux()
	for path, fn := range h.Routes() {
		mux.HandleFunc(path, fn)
	}
	srv := httptest.NewServer(mux)
	defer srv.Close()
	ctx := context.Background()
	tx := kms.NewHTTPTransport(kms.HTTPTransportConfig{HTTPClient: srv.Client(), BearerToken: "s3cret"})
	bundle := f.files[sentinel.BundleName(4)]

	read := func(raw []byte) ([]byte, error) {
		body, err := tx.OpenCopy(ctx, srv.URL, raw)
		if err != nil {
			return nil, err
		}
		defer func() { _ = body.Close() }()
		return io.ReadAll(body)
	}
	got, err := read(f.asksFor(thirdServerAsks, f.own, 3, sentinel.BundleName(4), 0))
	require.NoError(t, err)
	require.Equal(t, bundle, got)
	got, err = read(f.asksFor(thirdServerAsks, f.own, 3, sentinel.BundleName(4), 777))
	require.NoError(t, err)
	require.Equal(t, bundle[777:], got)
	// Its giving ended with its answer: the same asker is given the next.
	got, err = read(f.asksFor(thirdServerAsks, f.own, 3, sentinel.RecordName(4), 0))
	require.NoError(t, err)
	require.Equal(t, f.files[sentinel.RecordName(4)], got)

	_, err = read(f.asksFor(custodianAsks(1), f.own, 3, sentinel.RecordName(5), 0))
	require.ErrorIs(t, err, kms.ErrCopyAbsent)
	require.ErrorContains(t, err, "this server holds no gen-000005.seal.json of the chain")
	_, err = read(f.asksFor(custodianAsks(1), f.own, 3, sentinel.RecordName(4), 0, func(q *sentinel.CopyQuery) { q.Server = f.other }))
	require.ErrorIs(t, err, kms.ErrCopyRefused)
	require.NotErrorIs(t, err, kms.ErrCopyAbsent)
	require.True(t, shared_errors.Is(err, shared_errors.CategoryAuthority))

	// The length goes before the bytes; the bearer, and the method, are
	// held as for every route.
	send := func(method, token string, body []byte) *http.Response {
		req, err := http.NewRequest(method, srv.URL+kms.CopyPath, bytes.NewReader(body))
		require.NoError(t, err)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := srv.Client().Do(req)
		require.NoError(t, err)
		_, _ = io.Copy(io.Discard, resp.Body)
		require.NoError(t, resp.Body.Close())
		return resp
	}
	resp := send(http.MethodPost, "s3cret", f.asksFor(firstServerAsks, f.other, 2, sentinel.BundleName(4), 10))
	require.Equal(t, http.StatusOK, resp.StatusCode)
	require.Equal(t, strconv.Itoa(len(bundle)-10), resp.Header.Get("Content-Length"))
	require.Equal(t, "application/octet-stream", resp.Header.Get("Content-Type"))
	require.Equal(t, http.StatusUnauthorized, send(http.MethodPost, "", f.asksFor(firstServerAsks, f.other, 2, sentinel.RecordName(4), 0)).StatusCode)
	require.Equal(t, http.StatusUnauthorized, send(http.MethodPost, "another", f.asksFor(firstServerAsks, f.other, 2, sentinel.RecordName(4), 0)).StatusCode)
	require.Equal(t, http.StatusMethodNotAllowed, send(http.MethodGet, "s3cret", nil).StatusCode)
	require.Equal(t, http.StatusNotFound, send(http.MethodPost, "s3cret", f.asksFor(firstServerAsks, f.other, 3, sentinel.RecordName(4), 0)).StatusCode)
	require.Equal(t, http.StatusForbidden, send(http.MethodPost, "s3cret", []byte("not a question")).StatusCode)
	require.Equal(t, http.StatusBadRequest, send(http.MethodPost, "s3cret", f.asksFor(thirdServerAsks, f.own, 3, sentinel.BundleName(4), int64(len(bundle))+1)).StatusCode)

	// A server that gives no copies.
	plain := makeStatementFixture(t)
	ph, err := NewHTTPHandler(HTTPHandlerConfig{Receiver: plain.receiver})
	require.NoError(t, err)
	psrv := httptest.NewServer(ph.Routes()[kms.CopyPath])
	defer psrv.Close()
	_, err = kms.NewHTTPTransport(kms.HTTPTransportConfig{HTTPClient: psrv.Client()}).OpenCopy(ctx, psrv.URL, f.asksFor(custodianAsks(1), f.own, 3, sentinel.RecordName(4), 0))
	require.Error(t, err)
	require.True(t, shared_errors.Is(err, shared_errors.CategoryStructural))
	require.False(t, errors.Is(err, kms.ErrCopyAbsent))
}
