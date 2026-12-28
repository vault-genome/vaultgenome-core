// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/console"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
	"github.com/vault-genome/vaultgenome-core/test/fleettest"
)

// aPrimary is the sentinel of fleet server 1 as the test's own: its key and
// its chip, which the policy of a ring pins (ringWith).
type aPrimary struct {
	key  *crypto.SigningKey
	chip *tee.Simulated
	pol  failover.Policy
	seq  uint64
}

// ringWith is custodian 2's host of a ring whose first primary is the
// test's, in its place, at poll.
func ringWith(t *testing.T, poll time.Duration, edits ...func(c *failover.Custody)) (*failoverFixture, *custodianHost, *aPrimary) {
	t.Helper()
	f := newFailoverFixture(t)
	f.asCustodianHost(t)
	key, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	chip, err := tee.NewSimulated([]byte("fleet server 1"), bytes.Repeat([]byte{0x51}, 32))
	require.NoError(t, err)
	p := f.readPolicy(t, f.custodyPolicyWith(t, "failover-fleet-renewed.json", func(c *failover.Custody) {
		for _, edit := range append(edits, f.mine(t, 2)) {
			edit(c)
		}
	}))
	p.Schema, p.Signature = "", nil
	fleettest.Of(t, &p)
	p.Fleet.Servers[0].Sentinel = failover.FleetSentinel{PublicKey: key.Public().Bytes,
		Measurements: []string{hex.EncodeToString(chip.Measurement())}, AttestorPublicKey: chip.PublicKey()}
	pol, err := failover.Sign(p, f.operator)
	require.NoError(t, err)
	clock := shared_time.NewSystemClock()
	mat := holdingMaterials(t, f.cfg, clock)
	keys, err := openCustodianKeys(f.cfg, mat, pol)
	require.NoError(t, err)
	host, err := startRing(t.Context(), f.cfg, clock, mat, pol, keys, false, poll, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	t.Cleanup(host.Close)
	return f, host, &aPrimary{key: key, chip: chip, pol: pol}
}

// beats writes the primary's next heartbeat of turn 0 where the host keeps
// its copy of the primary's outbox, as its copier would, and gives the
// heartbeat's number.
func (p *aPrimary) beats(t *testing.T, h *custodianHost) []byte {
	t.Helper()
	p.seq++
	turn, now := uint64(0), time.Now().UTC()
	holders := make([]sentinel.Holder, len(p.pol.Custody.Custodians))
	for i, c := range p.pol.Custody.Custodians {
		holders[i] = sentinel.Holder{Index: c.Index, Custodian: string(c.SigningKeyID)}
	}
	hb := sentinel.Heartbeat{Sentinel: sentinel.KeyID(p.key.Public()), Seq: p.seq, At: now, StartedAt: now, Status: sentinel.StatusWatching, Wires: 1,
		Custody: &sentinel.HeartbeatCustody{PolicySerial: p.pol.Serial, PolicySHA256: h.ring.digest, Turn: &turn, Holders: holders},
		Nonce:   bytes.Repeat([]byte{byte(p.seq)}, sentinel.HeartbeatNonceBytes)}
	hb, err := sentinel.AttestHeartbeat(hb, p.chip, tee.ProviderSimulated)
	require.NoError(t, err)
	hb, err = sentinel.SignHeartbeat(hb, p.key)
	require.NoError(t, err)
	raw, err := json.Marshal(hb)
	require.NoError(t, err)
	at := filepath.Join(h.fleetCopy(1, 0), sentinel.HeartbeatFile)
	require.NoError(t, os.WriteFile(at+".new", raw, 0o600))
	require.NoError(t, os.Rename(at+".new", at))
	return hb.Nonce
}

// answers is the number of the heartbeat the host's word answers now, as
// the sentinel is given it; nil for no word.
func answers(t *testing.T, h *custodianHost) []byte {
	t.Helper()
	rec := httptest.NewRecorder()
	h.word(rec, httptest.NewRequest(http.MethodGet, sentinel.WordPath, nil))
	if rec.Code != http.StatusOK {
		return nil
	}
	var w sentinel.Word
	require.NoError(t, json.Unmarshal(rec.Body.Bytes(), &w))
	return w.Answers
}

// A custodian's word answers its primary's newest heartbeat while an act
// holds the custodian's log, for as long as it takes: the lease the primary
// goes on under stands in no line for the custodian's work. Once the
// custodian has left its tending — as it does before it decides on a
// failover — no word of its answers another heartbeat, whatever the
// primary writes: nothing extends the lease of a primary it decides
// against.
func TestCustodianHost_ItsWordStandsInNoLineForItsLog(t *testing.T) {
	const poll = 50 * time.Millisecond
	_, host, primary := ringWith(t, poll)
	first := primary.beats(t, host)
	stop := host.tendBeside(t.Context(), poll, slog.New(slog.DiscardHandler))
	require.Eventually(t, func() bool { return bytes.Equal(answers(t, host), first) }, 5*time.Second, poll/5)

	host.floor.Lock()
	for range 3 {
		next := primary.beats(t, host)
		require.Eventually(t, func() bool { return bytes.Equal(answers(t, host), next) }, 5*time.Second, poll/5,
			"an act holds the log, and the word does not answer the primary's newest heartbeat")
	}
	host.floor.Unlock()

	last := primary.beats(t, host)
	require.Eventually(t, func() bool { return bytes.Equal(answers(t, host), last) }, 5*time.Second, poll/5)
	stop()
	primary.beats(t, host)
	require.ErrorIs(t, host.tendingNow().keeper.Renew(), errLeft)
	require.Never(t, func() bool { return !bytes.Equal(answers(t, host), last) }, 6*poll, poll/5,
		"a custodian that left its tending answered a newer heartbeat")
}

// Between two decisions of its own a custodian brings what it knows up to
// date, with no watch beside it (between): its word goes on then too, while it
// waits for the others, who are gone here and whose ports still take
// connections, and while an act holds its log.
func TestCustodianHost_ItsWordGoesOnBetweenItsDecisions(t *testing.T) {
	const poll = 50 * time.Millisecond
	gone := map[int]net.Listener{}
	letGo := func() {
		for _, ln := range gone {
			_ = ln.Close()
		}
	}
	t.Cleanup(letGo)
	f, host, primary := ringWith(t, poll, func(c *failover.Custody) {
		for _, i := range []int{0, 2} {
			ln, err := net.Listen("tcp", "127.0.0.1:0")
			require.NoError(t, err)
			gone[i], c.Custodians[i].Endpoint = ln, "https://"+ln.Addr().String()
		}
	})
	first := primary.beats(t, host)
	over := make(chan error, 1)
	go func() { over <- host.between(t.Context(), poll) }()
	require.Eventually(t, func() bool { return bytes.Equal(answers(t, host), first) }, 5*time.Second, poll/5,
		"it waits for the others, and the primary has no word of it")
	host.floor.Lock()
	for range 2 {
		next := primary.beats(t, host)
		require.Eventually(t, func() bool { return bytes.Equal(answers(t, host), next) }, 5*time.Second, poll/5)
	}
	host.floor.Unlock()
	select {
	case err := <-over:
		t.Fatalf("it did not wait for the others: %v", err)
	default:
	}
	letGo()
	require.NoError(t, <-over)
	said := answers(t, host)
	primary.beats(t, host)
	require.Never(t, func() bool { return !bytes.Equal(answers(t, host), said) }, 6*poll, poll/5, "a renewal went on once it was over")

	spoils(t, f.cfg.CrossCloud.AuditLogPath)
	host.tendingNow().changed() // its log is read again at its next pass
	require.Error(t, host.between(t.Context(), poll), "what came to nothing is told")
}

// What brings the primary's heartbeats to a custodian stands in no line
// for its log either: while an act holds it for longer than a moment, its
// copier copies the chains the log last had it copy. A log it cannot read
// is another thing: nothing is copied by it.
func TestCustodianHost_ItsCopierStandsInNoLineForItsLog(t *testing.T) {
	f, host, _ := ringWith(t, time.Hour)
	copied := func() {
		t.Helper()
		chains := host.fleetChains()
		require.Len(t, chains, 3)
		for i, of := range []ringChain{{1, 0}, {2, 1}, {3, 1}} {
			require.Equal(t, host.fleetCopy(of.server, of.turn), chains[i].Dir)
			require.Equal(t, host.pol.RingChain(of.turn), chains[i].Of)
			require.Equal(t, of.server, chains[i].Sources[0].Server, "whose chain it is, is asked first")
		}
	}
	copied()
	host.floor.Lock()
	copied()
	host.floor.Unlock()

	spoils(t, f.cfg.CrossCloud.AuditLogPath)
	require.Empty(t, host.fleetChains(), "chains were copied by a log that does not read")
}

// spoils puts a file that is no log in the place of the one at path, in one step:
// one that is cut short where it lies is taken from under whoever reads it.
func spoils(t *testing.T, path string) {
	t.Helper()
	other := filepath.Join(t.TempDir(), "no-log")
	require.NoError(t, os.WriteFile(other, []byte("ten bytes."), 0o600))
	require.NoError(t, os.Rename(other, path))
}

// What the ring's side of a host could not do is said once for as long as that
// stands, and once more when it comes back.
func TestCustodianHost_WhatComesBackIsSaidAgain(t *testing.T) {
	c := newCustodyConsole(t)
	c.joins(t, "Anna", console.RoleViewer) // the log is there
	c.host.ring.close()                    // its own copier looks at the log as this does
	said := func(what string) int { return bytes.Count(c.log.Bytes(), []byte(what)) }
	const waits, unread = "this custodian waits for its log", "this custodian copies nothing of the fleet this pass"
	for n := range 2 {
		c.host.floor.Lock()
		came := make(chan error, 1)
		go func() {
			_, err := c.host.ringNow(context.Background(), time.Millisecond)
			came <- err
		}()
		require.Eventually(t, func() bool { return said(waits) == n+1 }, 20*time.Second, time.Millisecond)
		c.host.floor.Unlock()
		require.NoError(t, <-came)
		require.Equal(t, n+1, said(waits), "at however many looks")

		if os.Geteuid() != 0 { // root reads a file whatever its mode
			require.NoError(t, os.Chmod(c.f.cfg.CrossCloud.AuditLogPath, 0))
			for range 2 {
				require.Empty(t, c.host.fleetChains())
			}
			require.NoError(t, os.Chmod(c.f.cfg.CrossCloud.AuditLogPath, 0o600))
			require.NotEmpty(t, c.host.fleetChains())
			require.Equal(t, n+1, said(unread))
		}
	}
	require.NotContains(t, c.log.String(), `"msg":""`, "that it is over is no line")
}

// Two reasons pass by themselves, whatever stands before them. All else is an error.
func TestCustodianHost_HowLoudAReasonIs(t *testing.T) {
	for _, of := range []error{errLogTaken, errNoPlaceYet} {
		require.Equal(t, slog.LevelWarn, levelOf(fmt.Errorf("the board: %w", of)))
	}
	require.Equal(t, slog.LevelError, levelOf(errors.New(errLogTaken.Error())))
}
