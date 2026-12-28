// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/shared/trouble"
	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// lines are those of a log that hold what.
func lines(log, what string) []string {
	var out []string
	for line := range strings.Lines(log) {
		if strings.Contains(line, what) {
			out = append(out, line)
		}
	}
	return out
}

const (
	left      = `"msg":"a round in a re-dealing left something for the next"`
	notTended = `"msg":"the custodian could not tend its shares; it will try again"`
	noRounds  = `"msg":"this custodian could not take its rounds in the re-dealings of its set; it takes them again"`
)

// What another machine does not give is no fault of this custodian's, nor of its
// shares: each thing is said once, though every connection breaks and has another
// port of this machine's. What this custodian cannot do itself in its rounds is an
// error, said once, and that it is over: its shares are tended all the while.
func TestCustodianHost_WhatOthersDoNotGiveIsNoFaultOfItsOwn(t *testing.T) {
	f, _, pol, _, one, _ := toReplace(t, "failover-custody-breaks.json", false, 60)
	var logged syncBuffer
	h, tends := hostOf(t, f, pol, &logged)
	var unread atomic.Bool
	reads := h.stopsAll
	h.stopsAll = func() (bool, string, error) {
		if unread.Load() {
			return false, "", errors.New("list.json: permission denied")
		}
		return reads()
	}
	r, err := pol.Replacement(pol.Set(), 3, 1)
	require.NoError(t, err)
	me := pol.Custody.Custodians[1]
	q, err := statement.SignQuestion(statement.Question{PolicySerial: r.PolicySerial, PolicySHA256: r.PolicySHA256, From: "custodian-1",
		SigningKey: statement.KeyDigest(one.key.Public()), Place: 1, To: me.SigningKeyID, About: statement.AboutOffer,
		Redealing: &r, Number: bytes.Repeat([]byte{3}, statement.NumberSize), At: time.Now().UTC()}, one.key.Public(), one.key.Sign)
	require.NoError(t, err)
	question, err := statement.EncodeQuestion(q)
	require.NoError(t, err)
	resp, err := http.Post(me.Endpoint+failover.OfferPath, "application/json", bytes.NewReader(question))
	require.NoError(t, err)
	_, _ = io.Copy(io.Discard, resp.Body)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusOK, resp.StatusCode)

	// Before custodian 1 stands something that takes a connection and resets it.
	front, err := net.Listen("tcp", one.addr)
	require.NoError(t, err)
	defer func() { _ = front.Close() }()
	var broken atomic.Int32
	go func() {
		for {
			c, err := front.Accept()
			if err != nil {
				return
			}
			_, _ = c.Read(make([]byte, 1))
			_ = c.(*net.TCPConn).SetLinger(0)
			_ = c.Close()
			broken.Add(1)
		}
	}()
	ctx, end := context.WithCancel(t.Context())
	defer end()
	done := make(chan struct{})
	go func() { defer close(done); h.tend(ctx, tends, 10*time.Millisecond) }()
	breaks := func(n int32) {
		t.Helper()
		before := broken.Load()
		require.Eventually(t, func() bool { return broken.Load() >= before+n }, 30*time.Second, 5*time.Millisecond, "custodian 1 is asked no more")
	}
	breaks(20)
	log := logged.String()
	require.Empty(t, lines(log, `"level":"ERROR"`))
	said := lines(log, left)
	require.NotEmpty(t, said)
	require.LessOrEqual(t, len(said), 6, "%s", said)
	require.NotRegexp(t, regexp.MustCompile(`:[0-9]+->`), strings.Join(said, "\n"))

	unread.Store(true)
	require.Eventually(t, func() bool { return len(lines(logged.String(), noRounds)) > 0 }, 30*time.Second, 5*time.Millisecond)
	time.Sleep(200 * time.Millisecond)
	unread.Store(false)
	breaks(4)
	end()
	<-done
	unread.Store(true)
	ctx, end = context.WithTimeout(t.Context(), 200*time.Millisecond)
	defer end()
	h.tend(ctx, &tending{host: h, keeper: tends.keeper, after: true}, 10*time.Millisecond) // beside the turn after's no round is taken
	tends.leave()
	h.tend(ctx, tends, time.Millisecond) // and one that is left has nothing more to say
	log = logged.String()
	unable := lines(log, noRounds)
	require.Len(t, unable, 1)
	require.Contains(t, unable[0], `"level":"ERROR"`)
	require.Contains(t, unable[0], "the operator's stop list could not be read, and no re-dealing goes on: list.json: permission denied")
	require.Len(t, lines(log, `"level":"ERROR"`), 1)
	require.Empty(t, lines(log, notTended))
	over := lines(log, `"msg":"this is over"`)
	require.Len(t, over, 1)
	require.Contains(t, over[0], "could not take its rounds in the re-dealings of its set")
}

// A pass over its own shares that fails has its line, once, and the rounds have none:
// at the tending's own pace, and while a round waits for the others.
func TestCustodianHost_WhatItsOwnSharesAreNotTendedFor(t *testing.T) {
	const poll = 10 * time.Millisecond
	f, host, _ := ringWith(t, poll)
	var logged syncBuffer
	host.logger = slog.New(slog.NewJSONHandler(&logged, nil))
	spoils(t, f.cfg.CrossCloud.AuditLogPath)
	tends := host.tendingNow()
	for i, passes := range []func(context.Context){
		func(ctx context.Context) { host.tend(ctx, tends, poll) },
		func(ctx context.Context) { host.passing(ctx, tends, poll)(make(chan struct{})) },
	} {
		tends.failed = trouble.Said{}
		tends.changed()
		ctx, end := context.WithCancel(t.Context())
		done := make(chan struct{})
		go func() { defer close(done); passes(ctx) }()
		said := func() int { return len(lines(logged.String(), notTended)) }
		require.Eventually(t, func() bool { return said() > i }, 30*time.Second, poll)
		time.Sleep(20 * poll)
		end()
		<-done
		require.Equal(t, i+1, said())
	}
}

// What keeps a custodian from renewing its word is said once, and that it is over.
func TestCustodianHost_WhatItsWordIsNotRenewedFor(t *testing.T) {
	const poll = 10 * time.Millisecond
	f, host, primary := ringWith(t, poll)
	var logged syncBuffer
	host.logger = slog.New(slog.NewJSONHandler(&logged, nil))
	first := primary.beats(t, host)
	stop := host.tendBeside(t.Context(), poll)
	require.Eventually(t, func() bool { return bytes.Equal(answers(t, host), first) }, 30*time.Second, poll)

	host.floor.Lock() // its passes wait for the log, and the word is renewed beside them
	list := f.cfg.CrossCloud.OperatorStop.ListPath
	puts := func(raw []byte) { // in one step: it is read all the while
		require.NoError(t, os.WriteFile(list+".new", raw, 0o600))
		require.NoError(t, os.Rename(list+".new", list))
	}
	good, err := os.ReadFile(list)
	require.NoError(t, err)
	puts([]byte("{"))
	const unrenewed = `"msg":"the custodian could not renew its word; it will try again"`
	require.Eventually(t, func() bool { return len(lines(logged.String(), unrenewed)) > 0 }, 30*time.Second, poll)
	time.Sleep(20 * poll)
	puts(good)
	const over = `"msg":"this is over","what":"the custodian could not renew its word; it will try again"`
	require.Eventually(t, func() bool { return len(lines(logged.String(), over)) > 0 }, 30*time.Second, poll)
	host.floor.Unlock()
	stop()
	renewed := host.renewing(t.Context(), host.tendingNow(), poll) // whoever has left renews no word, and that is no fault
	time.Sleep(20 * poll)
	renewed()
	said := lines(logged.String(), unrenewed)
	require.Len(t, said, 1)
	require.Contains(t, said[0], `"level":"ERROR"`)
	require.Contains(t, said[0], "custodian 2's word: the operator's stop list: revocation: decode: unexpected EOF")
	require.Len(t, lines(logged.String(), over), 1)
}

// A machine of the reserve waits in silence until it is asked into the set. How that
// came to be, it asks the custodian that asked it. That one does not answer: this is
// said once, and is no error of the machine's.
func TestCustodianHost_WhatItIsNotToldOfItsSetIsNoFaultOfItsOwn(t *testing.T) {
	f := newFailoverFixture(t)
	addr := f.asCustodianHost(t)
	f.cfg.CrossCloud.Custody.RedealingsDir = filepath.Join(f.dir, "re-dealings")
	f.write(t, "sagvd.json")
	me, one := f.asReserve(t, "site-5"), newNeighbour(t, 1)
	pol := f.readPolicy(t, f.custodyPolicyWith(t, "failover-custody-untold.json", func(c *failover.Custody) {
		one.named(c, 1) // nothing answers at its address
		withOneInReserve(t, c)
		me.Endpoint = "http://" + addr
		c.Reserve = append(c.Reserve, me)
	}))
	clock := shared_time.NewSystemClock()
	mat := holdingMaterials(t, f.cfg, clock)
	keys, err := openCustodianKeys(f.cfg, mat, pol)
	require.NoError(t, err)
	var logged syncBuffer
	h, err := newCustodianHost(f.cfg, clock, mat, pol, keys, slog.New(slog.NewJSONHandler(&logged, nil)))
	require.NoError(t, err)
	h.reserve = true
	require.NoError(t, h.redeal())
	require.NoError(t, h.listen())
	t.Cleanup(h.Close)
	comes := func() []string {
		t.Helper()
		const poll = 5 * time.Millisecond
		ctx, end := context.WithTimeout(t.Context(), 40*poll)
		defer end()
		require.ErrorIs(t, h.comeIn(ctx, poll, func() error { return errors.New("it has no place yet") }), context.DeadlineExceeded)
		return lines(logged.String(), `"msg":"this machine of the reserve has not come in yet"`)
	}
	require.Empty(t, comes(), "nobody has asked it")

	// The machine at rank 1 has replaced custodian 3: this one was not shown that.
	first, err := pol.Replacement(pol.Set(), 3, 1)
	require.NoError(t, err)
	r, err := pol.Replacement(first.To, 2, 2)
	require.NoError(t, err)
	q, err := statement.SignQuestion(statement.Question{PolicySerial: r.PolicySerial, PolicySHA256: r.PolicySHA256, From: "custodian-1",
		SigningKey: statement.KeyDigest(one.key.Public()), Place: 1, To: me.SigningKeyID, About: statement.AboutOffer,
		Redealing: &r, Number: bytes.Repeat([]byte{3}, statement.NumberSize), At: time.Now().UTC()}, one.key.Public(), one.key.Sign)
	require.NoError(t, err)
	question, err := statement.EncodeQuestion(q)
	require.NoError(t, err)
	resp, err := http.Post(me.Endpoint+failover.OfferPath, "application/json", bytes.NewReader(question))
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusConflict, resp.StatusCode)

	require.Empty(t, lines(logged.String(), left))
	for range 2 {
		require.NoError(t, h.rounds(t.Context(), nil, nil))
	}
	said := lines(logged.String(), left)
	require.Len(t, said, 1)
	require.Contains(t, said[0], "connection refused")
	require.Len(t, lines(strings.Join(comes(), ""), "connection refused"), 1)
}

// The copies of the chains that a dealer of a re-dealing keeps are asked for at
// each round until they are here: again where the dealer did not give them, and
// again where this custodian could not put them into its own copy, or does not read
// what that has, which is an error of its own and says nothing of what was given.
// Then nobody is asked more.
func TestCustodianHost_ADealersCopiesAreAskedForUntilTheyAreHere(t *testing.T) {
	f, _, pol, _, one, _ := toReplace(t, "failover-custody-copies.json", false, 60)
	var logged syncBuffer
	h, _ := hostOf(t, f, pol, &logged)
	r, err := pol.Replacement(pol.Set(), 3, 1)
	require.NoError(t, err)
	for range 2 {
		require.NoError(t, h.chainsFrom(t.Context(), r, nil), "nobody is there")
	}
	require.Len(t, lines(logged.String(), left), 1)
	require.Contains(t, logged.String(), "connection refused")

	// Custodian 1 comes, with copies of the chains of two policies before this one;
	// the policy of one of them is here already, and so is a third's.
	copies, err := failover.OpenChainCopy(filepath.Join(t.TempDir(), "chains"))
	require.NoError(t, err)
	other, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	third, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	before := f.readPolicy(t, f.custodyPolicyWith(t, "failover-custody-before.json", nil))
	chains := map[string]failover.Policy{}
	var ours string
	for i, sentinels := range [][]byte{before.SentinelPublicKey, other.Public().Bytes, third.Public().Bytes} {
		p := before
		p.Serial, p.SentinelPublicKey = pol.Serial-1-uint64(i), sentinels
		p, err = failover.Sign(p, f.operator)
		require.NoError(t, err)
		_, sid := p.Sentinel()
		chains[sid], ours = p, sid
		if i < 2 {
			require.NoError(t, copies.KeepPolicy(sid, p))
		}
		if i != 1 {
			require.NoError(t, h.chains.KeepPolicy(sid, p))
		}
	}
	var asked atomic.Int32
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+failover.ChainsPath, copies.ServeChains)
	mux.HandleFunc("GET "+failover.ChainPath, func(w http.ResponseWriter, q *http.Request) {
		asked.Add(1)
		copies.ServeChain(w, q)
	})
	ln, err := net.Listen("tcp", one.addr)
	require.NoError(t, err)
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	defer func() { _ = srv.Close() }()

	if own := filepath.Join(f.cfg.CrossCloud.Custody.KeysDir, chainsDir); os.Geteuid() != 0 { // root writes whatever a directory's mode says
		require.NoError(t, os.Chmod(own, 0o500))
		t.Cleanup(func() { _ = os.Chmod(own, 0o700) })
		for i := range int32(2) {
			require.ErrorIs(t, h.chainsFrom(t.Context(), r, nil), os.ErrPermission)
			require.Equal(t, 2*(i+1), asked.Load())
		}
		require.NoError(t, os.Chmod(own, 0o700))
		require.NotContains(t, logged.String(), "is not taken")
	}
	in, err := h.chains.Outbox(ours)
	require.NoError(t, err)
	files, err := h.chains.Files(ours)
	require.NoError(t, err)
	raw, err := os.ReadFile(filepath.Join(in, files[0]))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(in, files[0]), raw[1:], 0o600))
	for range 2 {
		require.ErrorContains(t, h.chainsFrom(t.Context(), r, nil), "the policy kept with the chain of "+ours)
	}
	require.NoError(t, os.WriteFile(filepath.Join(in, files[0]), raw, 0o600))
	asked.Store(0)
	for range 2 {
		require.NoError(t, h.chainsFrom(t.Context(), r, nil))
	}
	require.EqualValues(t, 2, asked.Load(), "what is here is asked for no more")
	for sid := range chains {
		files, err := h.chains.Files(sid)
		require.NoError(t, err)
		require.Len(t, files, 1)
	}
	require.Len(t, lines(logged.String(), left), 1)
}
