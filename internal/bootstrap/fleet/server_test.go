// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package fleet

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/vault-genome/vaultgenome-core/internal/bootstrap/restorer"
	"github.com/vault-genome/vaultgenome-core/internal/genome/receipt"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
)

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

// noSigners knows no custodian's key: no handshake comes here.
type noSigners struct{}

func (noSigners) Resolve(ids.KeyID, keys.Purpose) (keys.VerifyingKey, error) {
	return keys.VerifyingKey{}, errors.New("no custodian's key here")
}

// shown is a view the test moves.
type shown struct {
	mu      sync.Mutex
	turn    uint64
	primary uint32
}

func (v *shown) at() (uint64, uint32) {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.turn, v.primary
}

func (v *shown) set(turn uint64, primary uint32) {
	v.mu.Lock()
	defer v.mu.Unlock()
	v.turn, v.primary = turn, primary
}

// config is fleet server 2 of three, its view at turn 0 on fleet server 1,
// its copies of each chain in a directory of their own.
func config(t *testing.T, view *shown) Config {
	t.Helper()
	sentinels := map[uint32]*crypto.SigningKey{}
	for i := uint32(1); i <= 3; i++ {
		k, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
		must(t, err)
		sentinels[i] = k
	}
	chip, err := tee.NewSimulated([]byte("fleet-server-2-v1"), bytes.Repeat([]byte{0x22}, 32))
	must(t, err)
	chains := t.TempDir()
	clock := shared_time.NewSystemClock()
	return Config{
		PolicySerial: 7, PolicySHA256: strings.Repeat("ab", 32), Began: sentinel.PolicyName{Serial: 7, SHA256: strings.Repeat("ab", 32)}, Threshold: 2,
		Custodians: map[ids.KeyID]uint32{"custodian-1": 1, "custodian-2": 2, "custodian-3": 3}, Signers: noSigners{},
		Index: 2, SentinelKey: sentinels[2],
		FleetServer: func(i uint32) (crypto.SuitePublicKey, bool) {
			k, ok := sentinels[i]
			if !ok || i == 2 {
				return crypto.SuitePublicKey{}, false
			}
			return k.Public(), true
		},
		View: view.at,
		SentinelOf: func(i uint32) (crypto.SuitePublicKey, bool) {
			k, ok := sentinels[i]
			if !ok {
				return crypto.SuitePublicKey{}, false
			}
			return k.Public(), true
		},
		ChainDir: func(server uint32, turn uint64) string {
			return filepath.Join(chains, "server-"+string(rune('0'+server))+"-turn-"+string(rune('0'+turn)))
		},
		RestoreRoot: t.TempDir(), Keys: keys.NewInMemoryStore(clock), TEE: chip, Kind: tee.ProviderSimulated,
		Rescan: 20 * time.Millisecond, BearerToken: "fleet-token",
		Every: 10 * time.Millisecond, Clock: clock, Logger: slog.New(slog.DiscardHandler),
	}
}

// A fleet server's receiving side is made of the policy and its
// custodians, the server and the keys of the fleet's sentinels, the view
// and where the copies are, where restores go, its keystore and TEE, and a
// pace, a clock and a log: without any of them it is not made; nor with a
// gate and no least verdict of it, or a verdict and no gate.
func TestServer_IsMadeOfWhatItNeeds(t *testing.T) {
	for name, tc := range map[string]struct {
		edit func(*Config)
		want string
	}{
		"no policy":                          {func(c *Config) { c.PolicySerial = 0 }, "the policy, by serial and digest, and its custodians"},
		"a short digest":                     {func(c *Config) { c.PolicySHA256 = "ab" }, "the policy, by serial and digest"},
		"no ring":                            {func(c *Config) { c.Began = sentinel.PolicyName{} }, "the policy a ring began under is named by its serial and its digest"},
		"a ring that begins in a later turn": {func(c *Config) { c.From = 3 }, "a ring that begins with policy serial 7 begins in turn 0, and not in turn 3"},
		"a ring that began under a later policy": {func(c *Config) {
			c.Began = sentinel.PolicyName{Serial: 8, SHA256: strings.Repeat("cd", 32)}
		}, "a ring under policy serial 7 that began under serial 8, a later one"},
		"no threshold":     {func(c *Config) { c.Threshold = 0 }, "its custodians"},
		"no custodians":    {func(c *Config) { c.Custodians = nil }, "its custodians"},
		"no signers":       {func(c *Config) { c.Signers = nil }, "its custodians"},
		"no index":         {func(c *Config) { c.Index = 0 }, "this server's index in the fleet, its sentinel's key"},
		"no sentinel key":  {func(c *Config) { c.SentinelKey = nil }, "its sentinel's key"},
		"no fleet keys":    {func(c *Config) { c.FleetServer = nil }, "the keys of the others"},
		"no view":          {func(c *Config) { c.View = nil }, "the view of the ring"},
		"no sentinel keys": {func(c *Config) { c.SentinelOf = nil }, "the sentinel key of each server"},
		"no copies":        {func(c *Config) { c.ChainDir = nil }, "where the copies of their chains are"},
		"no restores":      {func(c *Config) { c.RestoreRoot = "" }, "where restores go, the keystore and the TEE"},
		"no keystore":      {func(c *Config) { c.Keys = nil }, "the keystore"},
		"no TEE":           {func(c *Config) { c.TEE = nil }, "the TEE"},
		"no TEE kind":      {func(c *Config) { c.Kind = "" }, "the TEE"},
		"no pace":          {func(c *Config) { c.Every = 0 }, "a pace, a clock and a log"},
		"no clock":         {func(c *Config) { c.Clock = nil }, "a pace, a clock and a log"},
		"no log":           {func(c *Config) { c.Logger = nil }, "a pace, a clock and a log"},
		"no least verdict": {func(c *Config) {
			c.Gate = &restorer.GateConfig{Command: []string{"door"}, Required: true}
		}, "the least verdict of it a move goes on from (RequireGate) go together"},
		"a verdict of no gate": {func(c *Config) { c.RequireGate = receipt.GateExact }, "(RequireGate) go together"},
	} {
		c := config(t, &shown{primary: 1})
		tc.edit(&c)
		if _, err := New(c); err == nil || !strings.Contains(err.Error(), tc.want) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// A view that names a primary the fleet has no sentinel of.
	if _, err := New(config(t, &shown{primary: 9})); err == nil || !strings.Contains(err.Error(), "names fleet server 9 the primary of turn 0, and the fleet has no sentinel of that server") {
		t.Fatalf("a primary the fleet has not: %v", err)
	}
}

// The server takes the move of the turn its view shows, restoring into a
// directory of that turn's own. Looking again at the same view changes
// nothing; another turn — or another primary in one turn — and it takes
// that move instead, the restorer of the one before stopped.
func TestServer_TakesTheTurnItsViewShows(t *testing.T) {
	view := &shown{primary: 1}
	s, err := New(config(t, view))
	must(t, err)
	t.Cleanup(s.Close)
	if turn, primary := s.Taking(); turn != 0 || primary != 1 {
		t.Fatalf("it takes turn %d on fleet server %d", turn, primary)
	}
	if info, err := os.Stat(s.RestoreDir(0)); err != nil || !info.IsDir() || filepath.Base(s.RestoreDir(0)) != "turn-0" {
		t.Fatalf("the restores of turn 0: %v", err)
	}
	first := s.Receiver()
	must(t, s.Look())
	if s.Receiver() != first {
		t.Fatal("a look at the same view made the receiving anew")
	}
	before := s.at
	view.set(1, 3)
	must(t, s.Look())
	if turn, primary := s.Taking(); turn != 1 || primary != 3 || s.Receiver() == first {
		t.Fatalf("after the view moved it takes turn %d on fleet server %d", turn, primary)
	}
	select {
	case <-before.stopped:
	case <-time.After(5 * time.Second):
		t.Fatal("the restorer of the turn before was not stopped")
	}
	if _, err := os.Stat(s.RestoreDir(1)); err != nil {
		t.Fatalf("the restores of turn 1: %v", err)
	}
	// In one turn, another primary.
	view.set(1, 1)
	must(t, s.Look())
	if _, primary := s.Taking(); primary != 1 {
		t.Fatalf("in turn 1 it takes the move of fleet server %d's chain", primary)
	}
	// A view that names a server the fleet has not is not taken: the
	// server goes on taking the move it took.
	view.set(2, 9)
	if err := s.Look(); err == nil {
		t.Fatal("a view on a server the fleet has not was taken")
	}
	if turn, primary := s.Taking(); turn != 1 || primary != 1 {
		t.Fatalf("after a view it could not take it takes turn %d on fleet server %d", turn, primary)
	}
}

// The routes of the turn it takes answer those that bring the token.
func TestServer_ServesTheRoutesOfItsTurn(t *testing.T) {
	s, err := New(config(t, &shown{primary: 1}))
	must(t, err)
	t.Cleanup(s.Close)
	srv := httptest.NewServer(s)
	t.Cleanup(srv.Close)
	for token, want := range map[string]int{"fleet-token": http.StatusOK, "another": http.StatusUnauthorized} {
		req, err := http.NewRequest(http.MethodGet, srv.URL+"/v1/genome/restores", nil)
		must(t, err)
		req.Header.Set("Authorization", "Bearer "+token)
		resp, err := srv.Client().Do(req)
		must(t, err)
		_ = resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("token %q: %d, want %d", token, resp.StatusCode, want)
		}
	}
}

// What it keeps of the turns before it is read when it is made: a receipt
// that does not read stops it, and what is no receipt is passed by.
func TestServer_ReadsTheReceiptsOfTheTurnsBefore(t *testing.T) {
	c := config(t, &shown{primary: 1})
	must(t, os.MkdirAll(filepath.Join(c.RestoreRoot, "turn-3"), 0o700))
	must(t, os.WriteFile(filepath.Join(c.RestoreRoot, "turn-3", "notes.txt"), []byte("not a receipt"), 0o600))
	must(t, os.WriteFile(filepath.Join(c.RestoreRoot, "elsewhere.receipt.json"), []byte("{"), 0o600))
	must(t, os.MkdirAll(filepath.Join(c.RestoreRoot, "kept-aside"), 0o700))
	must(t, os.WriteFile(filepath.Join(c.RestoreRoot, "kept-aside", "genome-y.receipt.json"), []byte("{"), 0o600))
	s, err := New(c)
	must(t, err)
	if turn, known := s.lastTurn(); known {
		t.Fatalf("no receipt of a turn, and the last turn is %d", turn)
	}
	s.Close()
	must(t, os.WriteFile(filepath.Join(c.RestoreRoot, "turn-3", "genome-x.receipt.json"), []byte("{"), 0o600))
	if _, err := New(c); err == nil || !strings.Contains(err.Error(), "receipt") {
		t.Fatalf("a receipt that does not read: %v", err)
	}
}

// The turns that restores are kept of come the latest first, by their numbers.
// What else lies beside them, under a name that this server gives none, is no
// turn: a copy that somebody made, or a file.
func TestServer_TurnsOfItsOwnDirectories(t *testing.T) {
	root := t.TempDir()
	for _, name := range []string{"turn-0", "turn-9", "turn-10", "turn-11.bak", "turn-012", "13"} {
		must(t, os.Mkdir(filepath.Join(root, name), 0o700))
	}
	must(t, os.WriteFile(filepath.Join(root, "turn-14"), nil, 0o600))
	turns, err := (&Server{cfg: Config{RestoreRoot: root}}).turns()
	must(t, err)
	if want := []uint64{10, 9, 0}; !slices.Equal(turns, want) {
		t.Fatalf("the turns of %s: %v, want %v", root, turns, want)
	}
}

// Run looks at the view at its pace, takes the turn it comes to show, and
// stops the restorer of the turn it takes when its context ends.
func TestServer_RunsUntilItsContextEnds(t *testing.T) {
	view := &shown{primary: 1}
	s, err := New(config(t, view))
	must(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan struct{})
	go func() { s.Run(ctx); close(ended) }()
	view.set(4, 3)
	for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(5 * time.Millisecond) {
		if turn, primary := s.Taking(); turn == 4 && primary == 3 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("Run did not take the turn the view came to show")
		}
	}
	s.mu.Lock()
	at := s.at
	s.mu.Unlock()
	cancel()
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("Run did not end with its context")
	}
	select {
	case <-at.stopped:
	default:
		t.Fatal("Run ended and left the restorer of its turn running")
	}
}
