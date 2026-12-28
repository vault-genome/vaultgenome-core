// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/hearing"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
	"github.com/vault-genome/vaultgenome-core/test/audittest"
)

// neighbour is a custodian of the policy that the test runs itself: its
// signing key, its simulated TEE and, once the policy is signed, its
// hearing of the others behind a listener of its own.
type neighbour struct {
	t    *testing.T
	key  *crypto.SigningKey
	chip *tee.Simulated
	addr string
	h    *hearing.Hearing

	mu  sync.Mutex
	srv *http.Server
	log []audit_event.AuditEvent
	// offers, when set before it comes, are the questions for a key posted
	// to it, as they came; it answers none of them.
	offers chan []byte
	// lost counts the questions whether it holds another lost.
	lost atomic.Int32
}

func newNeighbour(t *testing.T, seed byte) *neighbour {
	t.Helper()
	key, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	chip, err := tee.NewSimulated([]byte("a custodian the test runs"), bytes.Repeat([]byte{seed}, 32))
	require.NoError(t, err)
	return &neighbour{t: t, key: key, chip: chip, addr: freeAddr(t)}
}

// named makes the policy's custodian with that index this neighbour.
func (n *neighbour) named(c *failover.Custody, index int) {
	m := &c.Custodians[index-1]
	m.SigningPublicKey, m.SigningAlg = n.key.Public().Bytes, ""
	m.Measurements, m.AttestorPublicKey = []string{hex.EncodeToString(n.chip.Measurement())}, n.chip.PublicKey()
	m.Endpoint = "http://" + n.addr
}

// hears builds the neighbour's hearing under the policy, as its custodian
// with that index, over an audit log of its own in memory.
func (n *neighbour) hears(pol failover.Policy, index int) {
	n.t.Helper()
	verifiers, err := pol.CustodianVerifiers(func(kind tee.Provider) *tee.VerifierSpec { return &tee.VerifierSpec{Provider: kind} })
	require.NoError(n.t, err)
	cfg, err := pol.Hearing(pol.Custody.Custodians, pol.Custody.Custodians[index-1], verifiers)
	require.NoError(n.t, err)
	cfg.Sign, cfg.Chip, cfg.ChipKind = n.key.Sign, n.chip, tee.ProviderSimulated
	cfg.Ask, cfg.Clock = hearing.HTTP{}, shared_time.NewSystemClock()
	cfg.Journal = func(act func([]audit_event.AuditEvent, func(audit_event.Kind, []byte) error) error) error {
		n.mu.Lock()
		defer n.mu.Unlock()
		return act(slices.Clone(n.log), func(kind audit_event.Kind, payload []byte) error {
			n.log = append(n.log, audit_event.AuditEvent{Kind: kind, Payload: payload})
			return nil
		})
	}
	n.h, err = hearing.New(cfg)
	require.NoError(n.t, err)
}

// comes starts the neighbour's listener at its address, and goes stops
// it.
func (n *neighbour) comes() {
	n.t.Helper()
	ln, err := net.Listen("tcp", n.addr)
	require.NoError(n.t, err)
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+hearing.QuestionPath, func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(io.LimitReader(r.Body, statement.MaxBytes))
		if q, err := statement.PeekQuestion(raw); err == nil && q.About == statement.AboutLost {
			n.lost.Add(1)
		}
		r.Body = io.NopCloser(bytes.NewReader(raw))
		n.h.ServeHTTP(w, r)
	})
	if n.offers != nil {
		mux.HandleFunc("POST "+failover.OfferPath, recorded(n.offers))
	}
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	n.mu.Lock()
	n.srv = srv
	n.mu.Unlock()
	go func() { _ = srv.Serve(ln) }()
}

func (n *neighbour) goes() {
	n.mu.Lock()
	srv := n.srv
	n.srv = nil
	n.mu.Unlock()
	if srv != nil {
		_ = srv.Close()
	}
}

// recorded keeps what is posted to it, as it came, and answers that it has
// no answer now.
func recorded(posted chan []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(io.LimitReader(r.Body, statement.MaxBytes))
		select {
		case posted <- raw:
		default:
		}
		http.Error(w, "not now", http.StatusServiceUnavailable)
	}
}

// asks posts a question of this neighbour's to the custodian at addr, and
// returns the status of the answer.
func (n *neighbour) asks(pol failover.Policy, index int, to failover.Custodian, addr, about string, subject uint32) int {
	n.t.Helper()
	number := make([]byte, statement.NumberSize)
	copy(number, time.Now().Format(time.RFC3339Nano))
	q, err := statement.SignQuestion(statement.Question{
		PolicySerial: pol.Serial, PolicySHA256: hex.EncodeToString(pol.Digest()),
		From: pol.Custody.Custodians[index-1].SigningKeyID, SigningKey: statement.KeyDigest(n.key.Public()), Place: uint32(index),
		To: to.SigningKeyID, About: about, Subject: subject, Number: number, At: time.Now().UTC(),
	}, n.key.Public(), n.key.Sign)
	require.NoError(n.t, err)
	raw, err := statement.EncodeQuestion(q)
	require.NoError(n.t, err)
	resp, err := http.Post("http://"+addr+hearing.QuestionPath, "application/json", bytes.NewReader(raw))
	if err != nil {
		return 0
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, resp.Body)
	return resp.StatusCode
}

// heldLost is what a custodian's audit log says of whom it held lost and
// whom no longer, in order: "lost 3 silence", "heard 3 restarted".
func heldLost(t *testing.T, cfg Config) []string {
	t.Helper()
	xcc, err := LoadCrossCloudMaterials(cfg, shared_time.NewSystemClock())
	require.NoError(t, err)
	defer func() { require.NoError(t, xcc.Close()) }()
	var out []string
	for _, e := range audittest.Events(t, xcc.AuditChain) {
		var p struct {
			Subject uint32 `json:"subject"`
			Ground  string `json:"ground"`
		}
		switch e.Kind {
		case audit_event.KindCustodianLost:
			require.NoError(t, json.Unmarshal(e.Payload, &p))
			out = append(out, "lost "+string(rune('0'+p.Subject))+" "+p.Ground)
		case audit_event.KindCustodianHeard:
			require.NoError(t, json.Unmarshal(e.Payload, &p))
			out = append(out, "heard "+string(rune('0'+p.Subject))+" "+p.Ground)
		}
	}
	return out
}

// Under a policy that names this authority a custodian, `sagvd failover`
// hears the other custodians and is heard by them (ADR 0042, decision 8).
// Custodian 1 is run by the test and answers; custodian 3 is not there.
// The command holds custodian 3 lost and says so to custodian 1, which
// holds it lost too: the two of them are the decision. It never holds
// custodian 1 lost while that one answers; it does when custodian 1 goes,
// and no longer when it comes back. And a holding does not outlive the
// run: started again, the command ends what the run before held, on its
// log, and counts anew.
func TestFailoverCmd_ACustodianHearsTheOthers(t *testing.T) {
	f := newFailoverFixture(t)
	addr := f.asCustodianHost(t)
	mine := f.mine(t, 2)
	one, three := newNeighbour(t, 1), newNeighbour(t, 3)
	policy := f.custodyPolicyWith(t, "failover-custody-heard.json", func(c *failover.Custody) {
		mine(c)
		c.Custodians[1].Endpoint = "http://" + addr
		one.named(c, 1)
		three.named(c, 3) // its key asks; nothing answers at its address
		c.LostSeconds = 2
	})
	pol := f.readPolicy(t, policy)
	one.hears(pol, 1)
	one.comes()
	t.Cleanup(one.goes)
	asking, stop := context.WithCancel(context.Background())
	asked := make(chan struct{})
	go func() { defer close(asked); one.h.Run(asking) }()
	t.Cleanup(func() { stop(); <-asked })

	type result struct {
		code int
		err  error
	}
	start := func() (halt func()) {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan result, 1)
		go func() {
			code, err := runFailoverCmd(ctx, []string{"-config", f.cfgPath, "-policy", policy, "-outbox", f.outbox, "-poll", "20ms",
				"-report", filepath.Join(f.dir, "report.json")})
			done <- result{code, err}
		}()
		ask(t, http.DefaultClient, "http://"+addr)
		return func() {
			cancel()
			res := <-done
			require.NoError(t, res.err)
		}
	}
	me := pol.Custody.Custodians[1]
	// says is whether the command, asked whether it holds the custodian in
	// that place lost, answers with that status: asked by custodian 3 about
	// custodian 1, and by custodian 1 about custodian 3 — nobody is asked
	// about the asker.
	says := func(subject uint32, status int) func() bool {
		return func() bool {
			if subject == 1 {
				return three.asks(pol, 3, me, addr, statement.AboutLost, 1) == status
			}
			return one.asks(pol, 1, me, addr, statement.AboutLost, subject) == status
		}
	}
	saysLost := func(subject uint32) func() bool { return says(subject, http.StatusOK) }
	saysNot := func(subject uint32) func() bool { return says(subject, http.StatusConflict) }

	// The first run. Custodian 3 never answers: the command holds it lost
	// after the policy's two seconds, and custodian 1 takes the decision
	// with it — its own holding, and the command's statement to its number.
	halt := start()
	var d hearing.Decision
	require.Eventually(t, func() bool {
		var err error
		d, err = one.h.Decide(context.Background(), 3)
		return err == nil
	}, 30*time.Second, 100*time.Millisecond, "custodian 1 and the command never decided that custodian 3 is lost")
	require.Equal(t, "custodian-3", d.SubjectKey)
	require.Len(t, d.Statements, 1)
	require.EqualValues(t, 2, d.Statements[0].Place)
	// Custodian 1 answered all along, and heard the command all along.
	require.True(t, saysNot(1)())
	require.Equal(t, []hearing.Holding{{Place: 3, ID: "custodian-3", Held: one.h.Lost()[0].Held}}, one.h.Lost())
	// A sentinel's word is still its to ask for, and a question is posted.
	resp, err := http.Get("http://" + addr + hearing.QuestionPath)
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusMethodNotAllowed, resp.StatusCode)
	halt()
	require.Equal(t, []string{"lost 3 silence"}, heldLost(t, f.cfg))

	// Started again: the holding of the run before is ended on the log, and
	// custodian 3's silence is counted from this start. Custodian 1 goes:
	// the command holds it lost too. It comes back: no longer.
	halt = start()
	require.True(t, saysNot(3)(), "a holding outlived the run that made it")
	one.goes()
	require.Eventually(t, saysLost(1), 30*time.Second, 50*time.Millisecond, "the command never held custodian 1 lost")
	require.Eventually(t, saysLost(3), 30*time.Second, 50*time.Millisecond, "the command never held custodian 3 lost again")
	one.comes()
	require.Eventually(t, saysNot(1), 30*time.Second, 50*time.Millisecond, "the command went on holding custodian 1 lost though it answers")
	halt()
	said := heldLost(t, f.cfg)
	require.Len(t, said, 5, "%v", said)
	require.Equal(t, []string{"lost 3 silence", "heard 3 restarted"}, said[:2])
	require.ElementsMatch(t, []string{"lost 1 silence", "lost 3 silence"}, said[2:4])
	require.Equal(t, "heard 1 answered", said[4])
}

// What a custodian hears of the others it records when its audit log is
// free. A failover holds the log for as long as it is carried out; the
// custodian goes on asking the others meanwhile, records nothing and says
// to nobody that it holds one lost; and when the failover lets the log go,
// it records what it has heard by then.
func TestCustodianHost_WhatItHearsIsRecordedWhenTheLogIsFree(t *testing.T) {
	f := newFailoverFixture(t)
	addr := f.asCustodianHost(t)
	mine := f.mine(t, 2)
	three := newNeighbour(t, 3)
	policyPath := f.custodyPolicyWith(t, "failover-custody-floor.json", func(c *failover.Custody) {
		mine(c)
		c.Custodians[1].Endpoint = "http://" + addr
		c.Custodians[0].Endpoint = "http://" + freeAddr(t)
		three.named(c, 3)
		c.LostSeconds = 1
	})
	clock := shared_time.NewSystemClock()
	pol := f.readPolicy(t, policyPath)
	mat, err := LoadMaterials(f.cfg, clock)
	require.NoError(t, err)
	defer func() { mat.Store.Zeroize(); _ = mat.Close() }()
	require.NoError(t, mat.holdCrossCloud(f.cfg, clock))
	keys, err := openCustodianKeys(f.cfg, mat, pol)
	require.NoError(t, err)
	var logged syncBuffer
	logger := slog.New(slog.NewJSONHandler(&logged, nil))

	// The floor is taken before the custodian starts to ask, as a failover
	// that is taken up from its log takes it.
	host, err := newCustodianHost(f.cfg, clock, mat, pol, keys, logger)
	require.NoError(t, err)
	require.NoError(t, host.tendPrimary(f.outbox, nil, time.Second))
	host.floor.Lock()
	require.NoError(t, host.listen())
	defer host.Close()
	me := pol.Custody.Custodians[1]
	// Three times the policy's second: both the others are silent, and
	// nothing of it is on the log or said.
	time.Sleep(3 * time.Second)
	require.Empty(t, host.hearing.Lost())
	require.Equal(t, http.StatusConflict, three.asks(pol, 3, me, addr, statement.AboutLost, 1))
	require.Empty(t, heldLost(t, f.cfg))
	require.Equal(t, 1, bytes.Count(logged.Bytes(), []byte("what this custodian hears of the others waits for its audit log to be free")), logged.String())
	require.NotContains(t, logged.String(), "could not record what it hears")
	host.floor.Unlock()
	require.Eventually(t, func() bool { return len(host.hearing.Lost()) == 2 }, 30*time.Second, 20*time.Millisecond)
	require.Equal(t, http.StatusOK, three.asks(pol, 3, me, addr, statement.AboutLost, 1))
	host.Close()
	require.ElementsMatch(t, []string{"lost 1 silence", "lost 3 silence"}, heldLost(t, f.cfg))

	// The wait for the floor is short, and what comes of it is ErrLater:
	// no trouble of the log's.
	host.floor.Lock()
	began := time.Now()
	err = host.whenTheFloorIsFree(func() error { return errors.New("the act ran") })
	host.floor.Unlock()
	require.ErrorIs(t, err, hearing.ErrLater)
	require.Equal(t, time.Second/6, host.hearing.Every())
	require.Equal(t, time.Second/12, host.floorWait())
	require.GreaterOrEqual(t, time.Since(began), host.floorWait())
	require.Less(t, time.Since(began), time.Second)
	require.EqualError(t, host.whenTheFloorIsFree(func() error { return errors.New("the act ran") }), "the act ran")

	// And a failover is what takes the floor for long: for as long as it
	// has the log open, the floor is its own, and the hearing is told to
	// come later. When it is over the floor is free again.
	run := &failoverRun{cfg: f.cfg, pol: pol, clock: clock, mat: mat, logger: logger, outbox: f.outbox, poll: 20 * time.Millisecond,
		custodianKeys: &keys, host: host, lastWord: lastWordDir(f.cfg)}
	carried := false
	_, err = run.carryOut(func(*failover.Executor) error {
		carried = true
		require.False(t, host.floor.TryLock(), "the floor was free while a failover had the log")
		require.ErrorIs(t, host.whenTheFloorIsFree(func() error { return nil }), hearing.ErrLater)
		return nil
	})
	require.NoError(t, err)
	require.True(t, carried)
	require.NoError(t, host.whenTheFloorIsFree(func() error { return nil }))
}

// The other custodians' endpoints are verified under the bundle the
// configuration names, and a bundle that cannot be read is said before
// anything is listened on.
func TestCustodianHost_ThePeersCertificates(t *testing.T) {
	dir := t.TempDir()
	client, err := peerClient(CustodianHostConfig{})
	require.NoError(t, err)
	require.Nil(t, client.Transport.(*http.Transport).TLSClientConfig.RootCAs, "the system's roots")
	_, err = peerClient(CustodianHostConfig{PeerCA: filepath.Join(dir, "absent.pem")})
	require.ErrorContains(t, err, "crosscloud.custody.peer_ca")
	_, err = peerClient(CustodianHostConfig{PeerCA: writeFile(t, dir, "empty.pem", []byte("no certificate"))})
	require.ErrorContains(t, err, "holds no certificate")
	certPath, _, _ := loopbackCertificate(t, dir)
	client, err = peerClient(CustodianHostConfig{PeerCA: certPath})
	require.NoError(t, err)
	tlsCfg := client.Transport.(*http.Transport).TLSClientConfig
	require.NotNil(t, tlsCfg.RootCAs)
	require.EqualValues(t, 0x0304, tlsCfg.MinVersion)

	f := newFailoverFixture(t)
	f.asCustodianHost(t)
	f.cfg.CrossCloud.Custody.PeerCA = filepath.Join(dir, "absent.pem")
	policyPath := f.custodyPolicyWith(t, "failover-custody-mine.json", f.mine(t, 2))
	clock := shared_time.NewSystemClock()
	pol := f.readPolicy(t, policyPath)
	mat, err := LoadMaterials(f.cfg, clock)
	require.NoError(t, err)
	defer func() { mat.Store.Zeroize(); _ = mat.Close() }()
	require.NoError(t, mat.holdCrossCloud(f.cfg, clock))
	keys, err := openCustodianKeys(f.cfg, mat, pol)
	require.NoError(t, err)
	_, err = startCustodian(f.cfg, clock, mat, pol, keys, f.outbox, nil, time.Second, slog.New(slog.DiscardHandler))
	require.ErrorContains(t, err, "crosscloud.custody.peer_ca")
	ln, err := net.Listen("tcp", f.cfg.CrossCloud.Custody.ListenAddress)
	require.NoError(t, err, "the address was taken though the custodian did not start")
	require.NoError(t, ln.Close())
	// A section that says nothing but whose certificates to believe is
	// half a custodian's.
	f.cfg.CrossCloud.Custody = CustodianHostConfig{PeerCA: certPath}
	require.ErrorContains(t, f.cfg.Validate(), "crosscloud.custody: keys_dir and listen_address go together")
	_ = os.Remove(certPath)
}

// syncBuffer is a buffer a logger writes to while a test reads it.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) Bytes() []byte {
	s.mu.Lock()
	defer s.mu.Unlock()
	return bytes.Clone(s.b.Bytes())
}

func (s *syncBuffer) String() string { return string(s.Bytes()) }
