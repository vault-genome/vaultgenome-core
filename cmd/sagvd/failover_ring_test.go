// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/receipt"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
	"github.com/vault-genome/vaultgenome-core/test/audittest"
	"github.com/vault-genome/vaultgenome-core/test/fleettest"
)

// ringPolicy is the fixture's policy of three custodians as a ring's (ADR
// 0044): the fleet of fleettest stands where the standby stood. edit makes
// one of the custodians this authority, or none when nil; with edits the
// policy once it has its fleet, before the operator signs it.
func (f *failoverFixture) ringPolicy(t *testing.T, name string, edit func(c *failover.Custody), with ...func(p *failover.Policy)) (string, failover.Policy) {
	t.Helper()
	p := f.readPolicy(t, f.custodyPolicyWith(t, name, edit))
	p.Schema, p.Signature = "", nil
	fleettest.Of(t, &p)
	for _, w := range with {
		w(&p)
	}
	signed, err := failover.Sign(p, f.operator)
	require.NoError(t, err)
	require.Equal(t, failover.SchemaV5, signed.Schema)
	raw, err := json.Marshal(signed)
	require.NoError(t, err)
	return writeFile(t, f.dir, name, raw), signed
}

// A server that is reached and gives no answer — its port takes the
// connection still, and nobody is at work behind it — is waited for as long as
// the lease of the policy's rule, and no longer: the transport's own time for a
// request is thirty seconds.
func TestCustodianHost_WaitsForACopyNoLongerThanTheLease(t *testing.T) {
	gone, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = gone.Close() })
	f := newFailoverFixture(t)
	f.asCustodianHost(t)
	_, pol := f.ringPolicy(t, "failover-fleet-gone.json", f.mine(t, 2), func(p *failover.Policy) {
		p.Fleet.Servers[0].Endpoint = "https://" + gone.Addr().String()
		p.Fleet.Rule.LeaseSeconds = 1
	})
	clock := shared_time.NewSystemClock()
	mat := holdingMaterials(t, f.cfg, clock)
	keys, err := openCustodianKeys(f.cfg, mat, pol)
	require.NoError(t, err)
	said := &syncBuffer{}
	host, err := startRing(t.Context(), f.cfg, clock, mat, pol, keys, false, 20*time.Millisecond,
		slog.New(slog.NewTextHandler(said, &slog.HandlerOptions{Level: slog.LevelDebug})))
	require.NoError(t, err)
	t.Cleanup(host.Close)
	require.Eventually(t, func() bool {
		return strings.Contains(said.String(), "copies: fleet server 1 did not begin to answer within 1s")
	}, 15*time.Second, 20*time.Millisecond, "the server that is gone is waited for still")
}

// Under a policy that names a fleet the two ends of a move are fleet
// servers, whose outboxes a custodian copies itself, and it waits for a
// move for as long as its decision lives: what sagvd failover is told of
// one standby is refused, each flag with why, before anything is opened.
func TestFailoverCmd_UnderAFleetTheFlagsOfOneStandbyAreRefused(t *testing.T) {
	f := newFailoverFixture(t)
	path, pol := f.ringPolicy(t, "failover-fleet.json", nil)
	for flag, args := range map[string][]string{
		"-outbox":            {"-outbox", f.outbox},
		"-standby-outbox":    {"-standby-outbox", f.outbox},
		"-confirm-wait":      {"-confirm-wait", "1m"},
		"-ask-standby-every": {"-ask-standby-every", "1m"},
	} {
		code, err := runFailoverCmd(context.Background(), append([]string{"-config", f.cfgPath, "-policy", path}, args...))
		require.Equal(t, failoverExitFailed, code, flag)
		require.ErrorContains(t, err, fmt.Sprintf("policy serial %d names a fleet: %s is not given", pol.Serial, flag), flag)
	}
	// And of one standby, the primary's outbox is what it watches.
	code, err := runFailoverCmd(context.Background(), []string{"-config", f.cfgPath, "-policy", f.custodyPolicy(t)})
	require.Equal(t, failoverExitFailed, code)
	require.ErrorContains(t, err, "-outbox required: the primary's outbox, replicated here")
}

// A custodian of the ring verifies the report of every server of the fleet. One
// that has nothing to do it with for a server, on another cloud, does not start.
func TestFailoverCmd_ACustodianVerifiesEveryServer(t *testing.T) {
	f := newFailoverFixture(t)
	f.asCustodianHost(t)
	path, _ := f.ringPolicy(t, "failover-fleet-clouds.json", f.mine(t, 2), func(p *failover.Policy) {
		s, of := &p.Fleet.Servers[2], strings.Repeat("ab", 48)
		s.Kind, s.Measurements = string(tee.ProviderGCPSEVSNP), []string{of}
		s.Sentinel.Measurements, s.Sentinel.AttestorPublicKey = []string{of}, nil
		s.Pin.ChipID = strings.Repeat("ab", 64)
	})
	code, err := runFailoverCmd(context.Background(), []string{"-config", f.cfgPath, "-policy", path})
	require.Equal(t, failoverExitFailed, code)
	require.ErrorContains(t, err, "fleet server 3 on gcp-sev-snp, and nothing was given to verify a gcp-sev-snp report with")
	require.ErrorContains(t, err, "this authority's verifier registry needs an entry of each server's kind")
}

// A custodian of the ring, started: it gives the primary of turn 0 its
// word of that turn — a key of its own, no share held —, makes the places
// of its copies of the chains of the turn and of the turn after, and gives
// its board at its listener to a question it takes, and to no other. Stopped
// by a signal, it says so.
func TestFailoverCmd_ACustodianOfTheRingStarts(t *testing.T) {
	f := newFailoverFixture(t)
	addr := f.asCustodianHost(t)
	path, pol := f.ringPolicy(t, "failover-fleet-mine.json", f.mine(t, 2))
	report := filepath.Join(f.dir, "report.json")
	ctx, cancel := context.WithCancel(context.Background())
	type result struct {
		code int
		err  error
	}
	done := make(chan result, 1)
	go func() {
		code, err := runFailoverCmd(ctx, []string{"-config", f.cfgPath, "-policy", path, "-poll", "100ms", "-report", report})
		done <- result{code, err}
	}()
	raw := ask(t, http.DefaultClient, "http://"+addr)

	// Its board: a question it does not take is refused, and only a
	// question is posted.
	resp, err := http.Post("http://"+addr+failover.BoardPath, "application/json", bytes.NewReader([]byte("{}")))
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusForbidden, resp.StatusCode)
	resp, err = http.Get("http://" + addr + failover.BoardPath)
	require.NoError(t, err)
	_ = resp.Body.Close()
	require.Equal(t, http.StatusMethodNotAllowed, resp.StatusCode)

	cancel()
	res := <-done
	require.NoError(t, res.err)
	require.Equal(t, failoverExitRestored, res.code)

	// The word is of turn 0, to the sentinel of fleet server 1, offering a
	// key of its own.
	server1, ok := pol.FleetServer(1)
	require.True(t, ok)
	_, sid := server1.SentinelKey()
	verifiers, err := pol.CustodianVerifiers(func(kind tee.Provider) *tee.VerifierSpec { return &tee.VerifierSpec{Provider: kind} })
	require.NoError(t, err)
	check, err := pol.WordCheck(pol.Custody.Custodians[1], sid, verifiers)
	require.NoError(t, err)
	zero := uint64(0)
	check.Turn = &zero
	w, next, err := sentinel.ParseWord(raw, check)
	require.NoError(t, err)
	require.EqualValues(t, 2, w.Index)
	require.Empty(t, w.Held)
	standing, err := pol.Custody.Custodians[1].EscrowKey()
	require.NoError(t, err)
	require.False(t, next.Equal(standing), "the word offers a key of its own, not the escrow key of the policy")

	// The places of its copies: the chain of turn 0 on server 1, and the
	// chains of turn 1 on servers 2 and 3.
	fleet := filepath.Join(f.cfg.CrossCloud.Custody.KeysDir, fleetDir)
	for _, c := range []ringChain{{1, 0}, {2, 1}, {3, 1}} {
		s, ok := pol.FleetServer(c.server)
		require.True(t, ok)
		_, id := s.SentinelKey()
		info, err := os.Stat(filepath.Join(fleet, pol.RingChain(c.turn).Name(id)))
		require.NoError(t, err, "the copy of server %d's chain of turn %d", c.server, c.turn)
		require.True(t, info.IsDir())
	}

	var out failoverOutput
	rep, err := os.ReadFile(report)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(rep, &out))
	require.Equal(t, "stopped", out.Status)
	require.Equal(t, sid, out.Sentinel)
}

// A custodian of the ring starts under no policy that outlives a certificate
// it presents (ADR 0044, decision 2): the one it answers under, or the one it
// comes to the fleet's servers with.
func TestFailoverCmd_ACustodiansCertificateEndsBeforeTheRingsPolicy(t *testing.T) {
	f := newFailoverFixture(t)
	f.asCustodianHost(t)
	path, _ := f.ringPolicy(t, "failover-fleet-mine.json", f.mine(t, 2), func(p *failover.Policy) { p.NotAfter = time.Now().Add(3 * time.Hour).UTC() })
	cert, key, _ := loopbackCertificate(t, f.dir)
	plain := f.cfg.CrossCloud
	for what, edit := range map[string]func(c *CrossCloudConfig){
		"crosscloud.custody.tls.server_cert " + cert: func(c *CrossCloudConfig) {
			c.Custody.TLS, c.Custody.PeerCA = TLSConfig{Enabled: true, ServerCert: cert, ServerKey: key}, cert
		},
		"crosscloud.transport_tls.client_cert " + cert: func(c *CrossCloudConfig) {
			c.TransportTLS = TLSClientConfig{Enabled: true, ClientCert: cert, ClientKey: key, CABundle: cert}
		},
	} {
		f.cfg.CrossCloud = plain
		edit(&f.cfg.CrossCloud)
		f.write(t, "sagvd.json")
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second) // one that starts runs on
		code, err := runFailoverCmd(ctx, []string{"-config", f.cfgPath, "-policy", path})
		cancel()
		require.Equal(t, failoverExitFailed, code, what)
		require.ErrorContains(t, err, what+": the certificate of CN=custodian ends at ")
	}
}

// The operator's next policy of a ring that goes round is held to this
// custodian's log before anything else (ADR 0044, decision 2). One that begins
// a ring anew, or has the ring where this log does not, is refused, with what
// to sign in its place, and leaves nothing: the custodian is as it was. One
// that goes on with the ring from where it is starts it.
func TestFailoverCmd_ACustodianHoldsTheNextPolicyToTheRingOnItsLog(t *testing.T) {
	f := newFailoverFixture(t)
	addr := f.asCustodianHost(t)
	_, first := f.ringPolicy(t, "failover-fleet.json", f.mine(t, 2))
	sid, err := ringSentinel(first, 1)
	require.NoError(t, err)

	// By its log it took a share of what server 1's sentinel sealed in turn 0.
	xcc, err := LoadCrossCloudMaterials(f.cfg, shared_time.NewSystemClock())
	require.NoError(t, err)
	took, err := json.Marshal(map[string]any{"policy_serial": first.Serial, "sentinel": sid, "turn": 0, "index": 2, "generation": 0,
		"key_id": "genome-a-g0-1", "sharing": strings.Repeat("5a", 32), "escrow_key": strings.Repeat("e5", 32), "held_at": time.Now().UTC()})
	require.NoError(t, err)
	require.NoError(t, xcc.record(audit_event.KindKeyShareHeld, took))
	log := len(audittest.Events(t, xcc.AuditChain))
	require.NoError(t, xcc.Close())

	next := func(edit func(p *failover.Policy)) string {
		p, fleet := first, *first.Fleet
		p.Schema, p.Signature, p.Serial, p.Fleet = "", nil, first.Serial+1, &fleet
		edit(&p)
		signed, err := failover.Sign(p, f.operator)
		require.NoError(t, err)
		raw, err := json.Marshal(signed)
		require.NoError(t, err)
		return writeFile(t, f.dir, "failover-fleet-next.json", raw)
	}
	for what, tc := range map[string]struct {
		edit func(p *failover.Policy)
		want string
	}{
		"begins a ring anew": {func(*failover.Policy) {}, "policy serial 6 begins a ring, and this custodian's log holds one: in turn 0 under policy serial 5"},
		"has the ring on another server": {func(p *failover.Policy) {
			require.NoError(t, p.GoOn(first, 0))
			p.Fleet.Primary = 2
		}, "policy serial 6 has fleet server 2"},
	} {
		code, err := runFailoverCmd(context.Background(), []string{"-config", f.cfgPath, "-policy", next(tc.edit)})
		require.Equal(t, failoverExitFailed, code, what)
		require.ErrorContains(t, err, tc.want, what)
	}
	xcc, err = LoadCrossCloudMaterials(f.cfg, shared_time.NewSystemClock())
	require.NoError(t, err)
	require.Len(t, audittest.Events(t, xcc.AuditChain), log, "a policy that was refused is on the custodian's log")
	require.NoError(t, xcc.Close())
	require.NoDirExists(t, filepath.Join(f.cfg.CrossCloud.Custody.KeysDir, fleetDir), "a policy that was refused left the places of its copies")

	path := next(func(p *failover.Policy) { require.NoError(t, p.GoOn(first, 0)) })
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := runFailoverCmd(ctx, []string{"-config", f.cfgPath, "-policy", path, "-poll", "100ms"})
		done <- err
	}()
	ask(t, http.DefaultClient, "http://"+addr)
	cancel()
	require.NoError(t, <-done)
	require.DirExists(t, filepath.Join(f.cfg.CrossCloud.Custody.KeysDir, fleetDir, first.RingChain(0).Name(sid)), "the copy of the chain of the turn the ring is in, by the name it has had from the start")
}

// Under the operator's next policy a custodian of the ring keeps the turns
// before the one the policy takes it up in (ADR 0044, decision 2): each it holds
// a share of by a keeper closed beside the one of the turn the ring is in, and
// one it holds nothing of by none.
func TestCustodianHost_KeepsTheTurnsBeforeThePolicy(t *testing.T) {
	f := newFailoverFixture(t)
	f.asCustodianHost(t)
	_, first := f.ringPolicy(t, "failover-fleet.json", f.mine(t, 2))
	next, fleet := first, *first.Fleet
	next.Schema, next.Signature, next.Serial, next.Fleet = "", nil, first.Serial+1, &fleet
	require.NoError(t, next.GoOn(first, 2))
	next.Fleet.Primary = 3
	next, err := failover.Sign(next, f.operator)
	require.NoError(t, err)

	// The ring went from server 1 to server 2 and on to server 3 under the
	// policy before, whose copies this machine kept; it was away in turn 0,
	// and took a share in each turn after.
	own, err := failover.OpenChainCopy(filepath.Join(f.cfg.CrossCloud.Custody.KeysDir, chainsDir))
	require.NoError(t, err)
	xcc, err := LoadCrossCloudMaterials(f.cfg, shared_time.NewSystemClock())
	require.NoError(t, err)
	for turn := range 3 {
		sid, err := ringSentinel(first, uint32(turn+1))
		require.NoError(t, err)
		require.NoError(t, own.KeepPolicy(first.RingChain(uint64(turn)).Name(sid), first))
		if turn == 0 {
			continue
		}
		took, err := json.Marshal(map[string]any{"policy_serial": first.Serial, "sentinel": sid, "turn": turn, "index": 2, "generation": turn,
			"key_id": fmt.Sprintf("genome-a-g%d-1", turn), "sharing": strings.Repeat("5a", 32), "escrow_key": strings.Repeat("e5", 32), "held_at": time.Now().UTC()})
		require.NoError(t, err)
		require.NoError(t, xcc.record(audit_event.KindKeyShareHeld, took))
	}
	require.NoError(t, xcc.Close())

	clock := shared_time.NewSystemClock()
	mat, err := LoadMaterials(f.cfg, clock)
	require.NoError(t, err)
	defer func() { mat.Store.Zeroize(); _ = mat.Close() }()
	require.NoError(t, mat.holdCrossCloud(f.cfg, clock))
	keys, err := openCustodianKeys(f.cfg, mat, next)
	require.NoError(t, err)
	host, err := startRing(context.Background(), f.cfg, clock, mat, next, keys, false, 100*time.Millisecond, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	defer host.Close()
	tends := host.tendingNow()
	require.Equal(t, uint64(2), *host.primary.Turn, "the turn the ring is in")
	require.Len(t, tends.closed, 1, "the keepers beside it")
	require.True(t, tends.closed[0].HoldsOfItsChain(), "the keeper of turn 1, in which this custodian took a share")
}

// The chains of the ring a custodian copies are its log's: of each turn
// whose move is done its primary's, the primary's of the turn the ring is
// in, and every other server's of the turn after.
func TestChainsOf_TheRingAsTheLogHasIt(t *testing.T) {
	p := failover.Policy{Fleet: &failover.Fleet{Servers: []failover.FleetServer{{Index: 1}, {Index: 2}, {Index: 3}}}}
	require.Equal(t, []ringChain{{1, 0}, {2, 1}, {3, 1}}, chainsOf(p, failover.Ring{Turn: 0, Primary: 1}))
	two := failover.Ring{Turn: 2, Primary: 3, Moves: []failover.Move{{Turn: 0, From: 1, To: 2}, {Turn: 1, From: 2, To: 3}}}
	require.Equal(t, []ringChain{{1, 0}, {2, 1}, {3, 2}, {1, 3}, {2, 3}}, chainsOf(p, two))
}

// What reads a custodian's log beside the acts that change it — its board,
// its copier — reads it through the handle a failover holds open while it
// runs; with the floor free it opens the log for the read alone; held by an
// act that has the log not open, it waits a moment, and says so rather
// than read nothing.
func TestCustodianHost_ReadsItsLogBesideTheActs(t *testing.T) {
	f := newFailoverFixture(t)
	held, err := loadCrossCloudKeys(f.cfg, shared_time.NewSystemClock())
	require.NoError(t, err)
	defer func() { _ = held.Close() }()
	h := &custodianHost{cfg: f.cfg, clock: shared_time.NewSystemClock(), auditKeys: held.resolver()}
	events, err := h.readLog()
	require.NoError(t, err)
	xcc, err := LoadCrossCloudMaterials(f.cfg, h.clock)
	require.NoError(t, err)
	want := audittest.Events(t, xcc.AuditChain)
	require.Equal(t, len(want), len(events))

	// A failover holds the floor with the log open: read through its handle.
	h.floor.Lock()
	h.logOpen.lend(&openLog{events: xcc.AuditChain.Events})
	events, err = h.readLog()
	require.NoError(t, err)
	require.Equal(t, len(want), len(events))

	// An act holds the floor, and nothing open is given to read by: it
	// waits as the hearing waits for the floor, and says so.
	h.logOpen.lend(nil)
	began := time.Now()
	events, err = h.readLog()
	require.ErrorIs(t, err, errLogTaken)
	require.Nil(t, events)
	require.GreaterOrEqual(t, time.Since(began), time.Second)
	h.floor.Unlock()
	require.NoError(t, xcc.Close())

	// The floor free again, the log is read.
	events, err = h.readLog()
	require.NoError(t, err)
	require.Equal(t, len(want), len(events))
}

// A failover that ends does not close the log under what reads it beside: who
// is at the log then reads to its end. As first built it was closed at once, and
// a board or a copier that was about to read it found it gone.
func TestFailoverRun_ItsLogIsNotClosedUnderAReader(t *testing.T) {
	f := newFailoverFixture(t)
	f.asCustodianHost(t)
	_, pol := f.ringPolicy(t, "failover-fleet-mine.json", f.mine(t, 2))
	clock, logger := shared_time.NewSystemClock(), slog.New(slog.DiscardHandler)
	mat, err := LoadMaterials(f.cfg, clock)
	require.NoError(t, err)
	defer func() { mat.Store.Zeroize(); _ = mat.Close() }()
	require.NoError(t, mat.holdCrossCloud(f.cfg, clock))
	keys, err := openCustodianKeys(f.cfg, mat, pol)
	require.NoError(t, err)
	host, err := startRing(context.Background(), f.cfg, clock, mat, pol, keys, false, 100*time.Millisecond, logger)
	require.NoError(t, err)
	defer host.Close()
	r := &failoverRun{cfg: f.cfg, pol: pol, clock: clock, mat: mat, logger: logger, poll: time.Second, confirmWait: time.Second,
		custodianKeys: &keys, host: host}

	at, ends, read := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	_, err = r.carryOut(func(*failover.Executor) error {
		go func() {
			read <- host.besideTheActs(func(open *openLog) error {
				close(at)
				<-ends
				_, err := open.events()
				return err
			})
		}()
		<-at
		time.AfterFunc(200*time.Millisecond, func() { close(ends) })
		return nil
	})
	require.NoError(t, err)
	require.NoError(t, <-read, "who was at the log as the failover ended")
}

// A custodian of the ring reads how far its log has the ring once no other
// act on the log holds it — as its host comes into its place, and from turn
// to turn —, where its board and its copier count nothing that pass. Held
// by an act that has the log not open, for longer than the moment they
// wait, the log is read again at the next poll and the wait is said once:
// the custodian neither stops nor fails, and stopped meanwhile it says so.
// (The rehearsal of the fleet-ring kit on machines of Compute Engine of
// 2026-12-21 ended there: a custodian's run, on a log an act held over
// that moment.)
func TestFailoverRun_ACustodianOfTheRingWaitsOutAnActOnItsLog(t *testing.T) {
	f := newFailoverFixture(t)
	f.asCustodianHost(t)
	_, pol := f.ringPolicy(t, "failover-fleet-mine.json", f.mine(t, 2))
	clock := shared_time.NewSystemClock()
	mat, err := LoadMaterials(f.cfg, clock)
	require.NoError(t, err)
	defer func() { mat.Store.Zeroize(); _ = mat.Close() }()
	require.NoError(t, mat.holdCrossCloud(f.cfg, clock))
	keys, err := openCustodianKeys(f.cfg, mat, pol)
	require.NoError(t, err)
	const poll = 100 * time.Millisecond
	const waits = `"level":"WARN","msg":"this custodian waits for its log: another act on it holds it; it reads the log again at the next poll"`

	// As its host comes into its place: held, it waits; free, it comes in.
	var cameLog syncBuffer
	h, err := newCustodianHost(f.cfg, clock, mat, pol, keys, slog.New(slog.NewJSONHandler(&cameLog, nil)))
	require.NoError(t, err)
	require.NoError(t, h.openRing(poll))
	h.floor.Lock()
	came := make(chan error, 1)
	go func() { came <- h.come(context.Background(), poll) }()
	select {
	case err := <-came:
		h.floor.Unlock()
		t.Fatalf("it came into its place while an act held its log: %v", err)
	case <-time.After(3*h.floorWait() + 3*poll):
	}
	h.floor.Unlock()
	select {
	case err := <-came:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		t.Fatal("it did not come into its place once the log was free")
	}
	h.ring.close()
	require.Equal(t, 1, strings.Count(cameLog.String(), waits), "the wait is said once")

	// From turn to turn: held, it waits and says so once; stopped meanwhile,
	// it says so.
	var turnsLog syncBuffer
	logger := slog.New(slog.NewJSONHandler(&turnsLog, nil))
	host, err := startRing(context.Background(), f.cfg, clock, mat, pol, keys, false, poll, logger)
	require.NoError(t, err)
	defer host.Close()
	report := filepath.Join(f.dir, "report.json")
	r := &failoverRun{cfg: f.cfg, pol: pol, clock: clock, mat: mat, logger: logger, poll: poll, reportPath: report,
		custodianKeys: &keys, lastWord: lastWordDir(f.cfg), host: host}
	host.floor.Lock()
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	type result struct {
		code int
		err  error
	}
	done := make(chan result, 1)
	go func() {
		code, err := r.turns(ctx, host)
		done <- result{code, err}
	}()
	select {
	case res := <-done:
		host.floor.Unlock()
		t.Fatalf("it ended while an act held its log: %d, %v", res.code, res.err)
	case <-time.After(3*host.floorWait() + 3*poll):
	}
	require.Equal(t, 1, strings.Count(turnsLog.String(), waits), "the wait is said once")
	cancel()
	var res result
	select {
	case res = <-done:
	case <-time.After(10 * time.Second):
		host.floor.Unlock()
		t.Fatal("stopped while an act held its log, it did not end")
	}
	host.floor.Unlock()
	require.NoError(t, res.err)
	require.Equal(t, failoverExitRestored, res.code)
	var out failoverOutput
	rep, err := os.ReadFile(report)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(rep, &out))
	require.Equal(t, "stopped", out.Status)
}

// When a custodian decides anew on an alarm it declined and that stands
// (ADR 0044, decision 5; ADR 0045, decision 3): not acted on under the
// operator's stop, once another list is in force; declined while a closed
// decision binds it, at the end of that decision's life; and with no server
// to go to, not while its order has none. Another list has it decide anew
// whatever it declined for, and on a list that cannot be read nothing is
// decided.
func TestFailoverRun_WhenAnAlarmItDeclinedIsDecidedAnew(t *testing.T) {
	f := newFailoverFixture(t)
	f.asCustodianHost(t)
	_, pol := f.ringPolicy(t, "failover-fleet-mine.json", f.mine(t, 2))
	clock := shared_time.NewSystemClock()
	mat, err := LoadMaterials(f.cfg, clock)
	require.NoError(t, err)
	defer func() { mat.Store.Zeroize(); _ = mat.Close() }()
	require.NoError(t, mat.holdCrossCloud(f.cfg, clock))
	keys, err := openCustodianKeys(f.cfg, mat, pol)
	require.NoError(t, err)
	host, err := startRing(context.Background(), f.cfg, clock, mat, pol, keys, false, 100*time.Millisecond, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	defer host.Close()

	at := time.Now().UTC()
	now := shared_time.NewFakeClock(at)
	r := &failoverRun{cfg: f.cfg, pol: pol, clock: now, mat: mat, host: host}
	list := func(serial uint64, stop bool) {
		t.Helper()
		writeStopList(t, f.cfg.CrossCloud.OperatorStop.ListPath, f.operator, revocation.List{Serial: serial, StopAll: stop})
	}
	in, err := host.stops()
	require.NoError(t, err)
	serial := in.Serial
	next := func(stop bool) uint64 { serial++; list(serial, stop); return serial }
	unreadable := func() {
		t.Helper()
		require.NoError(t, os.WriteFile(f.cfg.CrossCloud.OperatorStop.ListPath, []byte("{"), 0o600))
	}

	stopped := next(true)
	over := r.over(failover.DecisionReport{DecidedAt: at, StopSerial: stopped}, stopped)
	require.False(t, over())
	now.Step(24 * time.Hour)
	require.False(t, over(), "under the stop, a day later")
	unreadable()
	require.False(t, over(), "the list cannot be read")
	list(stopped, true)
	require.False(t, over())
	next(false)
	require.True(t, over(), "lifted")
	stopped = next(true)
	now.SetNow(at)
	over = r.over(failover.DecisionReport{DecidedAt: at, StopSerial: stopped, BoundUntil: at.Add(time.Minute)}, stopped)
	now.Step(time.Hour)
	require.False(t, over(), "under the stop, the decision that bound it run out")
	next(false)

	now.SetNow(at)
	over = r.over(failover.DecisionReport{DecidedAt: at, BoundUntil: at.Add(15 * time.Minute)}, serial)
	require.False(t, over())
	now.Step(15*time.Minute - time.Nanosecond)
	require.False(t, over(), "the decision closed binds it still")
	now.Step(time.Nanosecond)
	require.True(t, over(), "its life has run out")
	unreadable()
	require.False(t, over(), "its life has run out, and the list cannot be read")
	now.SetNow(at)
	list(serial, false)
	require.False(t, over())
	next(true)
	require.True(t, over(), "another list, while it binds")

	now.SetNow(at)
	over = r.over(failover.DecisionReport{DecidedAt: at}, serial)
	now.Step(24 * time.Hour)
	require.False(t, over(), "no server is in its order")
	next(false)
	require.True(t, over(), "another list, and no server in its order")

	// Its order is looked at as often as its board asks the fleet, from the
	// time it was declined on, and not at every poll.
	var looked atomic.Int32
	kc := host.keeperConfig()
	board, err := failover.NewBoard(failover.BoardConfig{
		Ask: failover.StatementAsk{Policy: pol, Asker: sentinel.Asker{Custodian: string(mat.AuthoritySigningKeyID), Index: 2}, Key: kc.SigningKey, Sign: kc.Sign,
			Anchors: host.ring.anchors, Via: host.ring.transport, Clock: clock, Set: host.inForceSet},
		Fleet: host.fleetCopy, Stop: failover.StopList(host.stops), Boards: failover.HTTPCarrier{Client: http.DefaultClient}, Every: host.ring.every, Logger: slog.New(slog.DiscardHandler),
		Unserved: host.unserved,
		Events:   func() ([]audit_event.AuditEvent, error) { looked.Add(1); return host.readLog() },
	})
	require.NoError(t, err)
	host.ring.mu.Lock()
	host.ring.board = board
	host.ring.mu.Unlock()
	now.SetNow(at)
	over = r.over(failover.DecisionReport{DecidedAt: at}, serial)
	now.Step(host.ring.every - time.Nanosecond)
	require.False(t, over())
	require.Zero(t, looked.Load(), "looked at before its board asked the fleet again")
	now.Step(time.Nanosecond)
	require.False(t, over())
	once := looked.Load()
	require.NotZero(t, once)
	require.False(t, over())
	require.Equal(t, once, looked.Load(), "looked at twice between two askings of its board")
	now.Step(host.ring.every)
	require.False(t, over())
	require.Greater(t, looked.Load(), once)
}

// An alarm that stands, and that no move can be decided on, is on the
// custodian's log once for each thing it was declined for, however long it
// watches: with no server to go to, under the operator's stop, and with no
// server again once the stop is lifted. The watch of the turn is one through
// it all: made anew, it would count the silence from the start.
func TestFailoverRun_AnAlarmThatStandsIsDeclinedOnceForEachThing(t *testing.T) {
	f := newFailoverFixture(t)
	f.asCustodianHost(t)
	fleet := fleettest.NewRing(t, failover.MinFleetServers, func(p *failover.Policy) {
		for i := range p.Fleet.Servers {
			p.Fleet.Servers[i].Endpoint = fmt.Sprintf("http://127.0.0.1:%d", i+1) // nobody is there
		}
	})
	_, pol := f.ringPolicy(t, "failover-fleet-silent.json", f.mine(t, 2), func(p *failover.Policy) {
		p.Fleet = fleet.Policy.Fleet
		p.Fleet.Rule = failover.Rule{FreshSeconds: 1, LeaseSeconds: 1, AnswerSeconds: 1}
		p.Triggers = failover.Triggers{HeartbeatTimeoutSeconds: 2}
	})
	fleet.Policy = pol // the one the primary's heartbeat names
	clock := shared_time.NewSystemClock()
	mat, err := LoadMaterials(f.cfg, clock)
	require.NoError(t, err)
	defer func() { mat.Store.Zeroize(); _ = mat.Close() }()
	require.NoError(t, mat.holdCrossCloud(f.cfg, clock))
	keys, err := openCustodianKeys(f.cfg, mat, pol)
	require.NoError(t, err)
	const poll = 50 * time.Millisecond
	logger := slog.New(slog.DiscardHandler)
	host, err := startRing(context.Background(), f.cfg, clock, mat, pol, keys, false, poll, logger)
	require.NoError(t, err)
	defer host.Close()
	require.NoError(t, os.WriteFile(filepath.Join(host.fleetCopy(1, 0), sentinel.HeartbeatFile), fleet.Heartbeat(1, 0, 1, time.Now()), 0o600))

	r := &failoverRun{cfg: f.cfg, pol: pol, clock: clock, mat: mat, logger: logger, poll: poll, reportPath: filepath.Join(f.dir, "report.json"),
		custodianKeys: &keys, lastWord: lastWordDir(f.cfg), host: host}
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan error, 1)
	go func() { _, err := r.turns(ctx, host); ended <- err }()
	defer func() { cancel(); require.NoError(t, <-ended) }()

	type declined struct {
		Decision   string `json:"decision"`
		StopSerial uint64 `json:"stop_serial"`
	}
	var said []declined // as the log had them when it was last read
	reads := func() int {
		events, err := host.readLog()
		if err != nil {
			require.ErrorIs(t, err, errLogTaken)
			return len(said)
		}
		said = nil
		for _, e := range events {
			if e.Kind == audit_event.KindFailoverDecided {
				var d declined
				require.NoError(t, json.Unmarshal(e.Payload, &d))
				said = append(said, d)
			}
		}
		return len(said)
	}
	in, err := host.stops()
	require.NoError(t, err)
	lists := []revocation.List{{}, {Serial: in.Serial + 1, StopAll: true}, {Serial: in.Serial + 2}}
	var watch *failover.Watcher
	for n, list := range lists {
		if n > 0 {
			writeStopList(t, f.cfg.CrossCloud.OperatorStop.ListPath, f.operator, list)
		}
		require.Eventually(t, func() bool { return reads() > n }, 20*time.Second, poll, "the alarm, under the list %+v", list)
		for until := time.Now().Add(time.Second); time.Now().Before(until); time.Sleep(poll) {
			require.Equal(t, n+1, reads(), "the alarm stands under the list %+v", list)
		}
		want := declined{Decision: failover.DecisionDeclined}
		if list.StopAll {
			want.StopSerial = list.Serial
		}
		require.Equal(t, want, said[n])
		if n == 0 {
			watch = host.ring.watch.Load()
		}
		require.Same(t, watch, host.ring.watch.Load(), "the watch of the turn, under the list %+v", list)
	}
}

// While the move of its decision is under way a custodian asks the server
// it went to whether the restore it confirmed stands, beside its look for
// what the server seals next (ADR 0045, decision 7). As long as the server
// tells of that restore, gives no answer or says that it cannot tell, the
// custodian waits; once the restore is gone it comes back to the server
// with its decision — and, told so again under the same decision, not
// before the pace it keeps, however often the server says it.
func TestFailoverRun_WaitsForTheServerWhileItsRestoreStands(t *testing.T) {
	const kid = "genome-0123456789ab-g1-0123456789ab"
	restoredAt := time.Now().UTC().Truncate(time.Second)
	machine, err := tee.NewSimulated([]byte("fleet server 2"), bytes.Repeat([]byte{0x52}, 32))
	require.NoError(t, err)
	measurement := machine.Measurement()
	signed, err := receipt.Sign(receipt.Receipt{Schema: receipt.Schema, KeyID: kid, DecisionID: "d", RequestID: "r", TokenID: "t",
		DestinationKind: string(tee.ProviderSimulated), DestinationMeasurement: hex.EncodeToString(measurement[:]), BundleSHA256: strings.Repeat("cd", 32), Generation: 1,
		ContentKind: "dir", PayloadSHA256: "sha256:" + strings.Repeat("ab", 32), TreeSHA256: strings.Repeat("ef", 32), Files: 1, Bytes: 1,
		KeyReceivedAt: restoredAt, RestoredAt: restoredAt}, machine)
	require.NoError(t, err)
	stands, err := json.Marshal(signed)
	require.NoError(t, err)
	var asked atomic.Int64
	var says atomic.Value
	says.Store("stands")
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, q *http.Request) {
		if q.URL.Path != "/v1/genome/receipt" {
			http.NotFound(w, q)
			return
		}
		asked.Add(1)
		switch says.Load() {
		case "stands":
			_, _ = w.Write(stands)
		case "nothing":
			<-q.Context().Done()
		case "cannot tell":
			w.WriteHeader(http.StatusInternalServerError)
		case "gone":
			w.WriteHeader(http.StatusNotFound)
			_, _ = fmt.Fprintf(w, `{"error":{"category":"operational","code":%q,"message":"the decisions have ended"}}`, receipt.CodeKeyNotReleased)
		}
	}))
	defer server.Close()

	f := newFailoverFixture(t)
	f.asCustodianHost(t)
	_, pol := f.ringPolicy(t, "failover-fleet-mine.json", f.mine(t, 2), func(p *failover.Policy) {
		p.Fleet.Servers[1].Endpoint, p.Fleet.Rule.AnswerSeconds = server.URL, 1
	})
	clock := shared_time.NewSystemClock()
	mat, err := LoadMaterials(f.cfg, clock)
	require.NoError(t, err)
	defer func() { mat.Store.Zeroize(); _ = mat.Close() }()
	require.NoError(t, mat.holdCrossCloud(f.cfg, clock))
	keys, err := openCustodianKeys(f.cfg, mat, pol)
	require.NoError(t, err)
	const poll = 20 * time.Millisecond
	now := shared_time.NewFakeClock(time.Now().UTC())
	emit := func(kind audit_event.Kind, payload map[string]any) {
		t.Helper()
		raw, err := json.Marshal(payload)
		require.NoError(t, err)
		xcc, err := LoadCrossCloudMaterials(f.cfg, clock)
		require.NoError(t, err)
		_, err = xcc.AuditEmitter.Emit(kind, raw, "", "", "")
		require.NoError(t, err)
		require.NoError(t, xcc.Close())
	}
	// A decision of turn 0 to fleet server 2, its restore confirmed.
	var open failover.OpenDecision
	var released failover.Released
	confirmed := func(id ids.DecisionID) {
		t.Helper()
		at := now.Now()
		emit(audit_event.KindFailoverDecided, map[string]any{"decision": failover.DecisionFailover, "policy_serial": pol.Serial, "policy_sha256": pol.Digest(),
			"decision_id": id, "decided_at": at, "trigger_at": at, "turn": 0, "server": 2})
		emit(audit_event.KindCrossCloudRestoreCompleted, map[string]any{"decision_id": id, "key_id": kid, "generation": 1, "bundle_sha256": strings.Repeat("cd", 32), "restored_at": restoredAt})
		open = failover.OpenDecision{DecisionID: id, DecidedAt: at, Server: 2}
		released = failover.Released{DecisionID: id, KeyID: kid, Generation: 1, BundleSHA256: strings.Repeat("cd", 32), RestoredAt: restoredAt}
	}
	confirmed("d-1")
	var log syncBuffer
	logger := slog.New(slog.NewJSONHandler(&log, nil))
	host, err := startRing(context.Background(), f.cfg, clock, mat, pol, keys, false, poll, logger)
	require.NoError(t, err)
	defer host.Close()
	r := &failoverRun{cfg: f.cfg, pol: pol, clock: now, mat: mat, logger: logger, poll: poll, custodianKeys: &keys, lastWord: lastWordDir(f.cfg), host: host}
	pr, err := host.ringNow(context.Background(), poll)
	require.NoError(t, err)
	require.Equal(t, open.DecisionID, pr.Open.DecisionID)
	require.Equal(t, released, *pr.Released, "as the log has it")
	var back comesBack
	type result struct {
		gone bool
		e    ended
	}
	waits := func() <-chan result {
		out := make(chan result, 1)
		go func() {
			gone, e := r.moveOn(context.Background(), failover.Ring{Primary: 1}, open, released, &back)
			if e == nil {
				e = &ended{}
			}
			out <- result{gone, *e}
		}()
		return out
	}
	still := func(on <-chan result, what string) {
		t.Helper()
		deadline := time.After(10 * time.Second)
		for before := asked.Load(); asked.Load() < before+2; {
			select {
			case got := <-on:
				t.Fatalf("%s: it waits no more: gone %t, %d, %v", what, got.gone, got.e.code, got.e.err)
			case <-deadline:
				t.Fatalf("%s: the server is not asked again; the log:\n%s", what, log.String())
			case <-time.After(poll):
			}
		}
	}
	comes := func(on <-chan result, what string) {
		t.Helper()
		select {
		case got := <-on:
			require.Equal(t, result{gone: true}, got, what)
		case <-time.After(10 * time.Second):
			t.Fatalf("%s: it waits still", what)
		}
	}

	said := func(what string) int { return strings.Count(log.String(), what) }
	on := waits()
	still(on, "the restore stands")

	// What stands in its copy of the server's outbox and does not go on from what
	// it released is said once for as long as it stands.
	record := filepath.Join(host.fleetCopy(2, 1), sentinel.RecordName(released.Generation+1))
	for i, reads := range []string{"no record", "{}"} {
		require.NoError(t, os.WriteFile(record+".new", []byte(reads), 0o600))
		require.NoError(t, os.Rename(record+".new", record)) // it is read all the while
		none := func() bool { return said("a record in the server's outbox does not continue the chain") == i+1 }
		require.Eventually(t, none, 10*time.Second, poll, reads)
		still(on, reads)
		require.True(t, none(), "%s: said once", reads)
	}
	require.NoError(t, os.Remove(record))
	const unsaid = "did not say whether its restore stands"
	require.Zero(t, said(unsaid))
	for i, answer := range []string{"nothing", "cannot tell", "stands", "cannot tell", "stands"} {
		says.Store(answer)
		still(on, answer)
		still(on, answer)
		require.Equal(t, []int{1, 2, 2, 3, 3}[i], said(unsaid), "%s: said once, and anew once it was over", answer)
	}
	says.Store("gone")
	comes(on, "the restore is gone")
	require.Contains(t, log.String(), "the decision is carried out again")

	// Told so again under the same decision, not before the pace it keeps:
	// until then the server is not asked.
	for _, wait := range []time.Duration{poll, 2 * poll, 4 * poll} {
		now.Step(wait - time.Nanosecond)
		before := asked.Load()
		on = waits()
		select {
		case got := <-on:
			t.Fatalf("%s after the time before: it waits no more: gone %t, %d, %v", wait, got.gone, got.e.code, got.e.err)
		case <-time.After(5 * poll):
		}
		require.Equal(t, before, asked.Load(), "%s after the time before: the server is asked", wait)
		now.Step(time.Nanosecond)
		comes(on, fmt.Sprintf("%s after the time before", wait))
	}
	// Under another decision, at once.
	host.floor.Lock()
	emit(audit_event.KindFailoverNotCompleted, map[string]any{"decision_id": "d-1", "policy_serial": pol.Serial, "policy_sha256": pol.Digest(), "index": 2, "turn": 0,
		"reason": "the server did not go on", "decided_at": open.DecidedAt, "closed_at": now.Now()})
	confirmed("d-2")
	host.floor.Unlock()
	comes(waits(), "under another decision")
}

// A custodian comes back to a server under one decision at once, and then
// after its poll, each time twice as long as before and no longer than
// thirty seconds: in the fifteen minutes a decision lives, some thirty-five
// times.
func TestComesBack_KeepsItsPace(t *testing.T) {
	at := time.Now()
	var b comesBack
	require.False(t, at.Before(b.after("d-1")))
	var waited []time.Duration
	times := 0
	for now := at; now.Before(at.Add(failover.DefaultDecisionLife)); now = b.after("d-1") {
		b.comes("d-1", now, 2*time.Second)
		waited = append(waited, b.after("d-1").Sub(now))
		times++
	}
	require.Equal(t, []time.Duration{2 * time.Second, 4 * time.Second, 8 * time.Second, 16 * time.Second, 30 * time.Second, 30 * time.Second}, waited[:6])
	require.Equal(t, 33, times)
	require.False(t, at.Before(b.after("d-2")), "another decision")
	b.comes("d-2", at, 2*time.Second)
	require.Equal(t, at.Add(2*time.Second), b.after("d-2"))
}
