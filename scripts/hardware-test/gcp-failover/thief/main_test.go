// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
)

// thiefRig is a copy of a primary's outbox as the stolen-seed leg has it:
// the primary's last heartbeat, compromised, after generation 1, and the
// thief's arming record in the place of the primary's.
type thiefRig struct {
	outbox, seed, thiefSeed string
	key                     *crypto.SigningKey
	primary, thief          *tee.Simulated
	last                    sentinel.Heartbeat
	arming                  sentinel.Arming
}

func newThiefRig(t *testing.T) thiefRig {
	t.Helper()
	dir := t.TempDir()
	x := thiefRig{outbox: filepath.Join(dir, "rogue-outbox"), seed: filepath.Join(dir, "stolen.seed"), thiefSeed: filepath.Join(dir, "thief-tee.seed")}
	var err error
	x.key, err = crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	file, err := x.key.KeyFileBytes()
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(x.seed, file, 0o600))
	x.primary, err = tee.NewSimulated([]byte("primary-sentinel-v1"), bytes.Repeat([]byte{1}, 32))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(x.thiefSeed, bytes.Repeat([]byte{2}, 32), 0o600))
	x.thief, err = tee.NewSimulated([]byte("thief"), bytes.Repeat([]byte{2}, 32))
	require.NoError(t, err)

	// The thief's arming: a sentinel of their own, armed on the stolen seed
	// and the thief's chip, with a tripwire of their own.
	canary := filepath.Join(dir, "thief-canary")
	require.NoError(t, os.WriteFile(canary, []byte("the thief's own tripwire"), 0o600))
	x.arming, err = sentinel.Arm(sentinel.Config{Outbox: filepath.Join(dir, "thief-arm"), Key: x.key, Attestor: x.thief, AttestorKind: tee.ProviderSimulated,
		Wires: []sentinel.Wire{&sentinel.PathWire{Path: canary}}})
	require.NoError(t, err)
	require.NoError(t, os.MkdirAll(x.outbox, 0o700))
	raw, err := os.ReadFile(filepath.Join(dir, "thief-arm", sentinel.ArmingFile))
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(x.outbox, sentinel.ArmingFile), raw, 0o600))

	// The primary's last word, on its own arming and chip.
	at := time.Date(2026, 11, 26, 17, 0, 0, 0, time.UTC)
	x.last = sentinel.Heartbeat{Schema: sentinel.HeartbeatSchemaV3, Sentinel: sentinel.KeyID(x.key.Public()), Seq: 5, At: at, StartedAt: at.Add(-time.Hour),
		Status: sentinel.StatusCompromised, Last: &sentinel.Link{Generation: 1, BundleSHA256: strings.Repeat("ab", 32), SealedAt: at.Add(-time.Minute)},
		Wires: 2, Arming: strings.Repeat("cd", 32)}
	x.last, err = sentinel.AttestHeartbeat(x.last, x.primary, tee.ProviderSimulated)
	require.NoError(t, err)
	x.last, err = sentinel.SignHeartbeat(x.last, x.key)
	require.NoError(t, err)
	written, err := encode(x.last)
	require.NoError(t, err)
	require.NoError(t, sentinel.KeepHeartbeat(x.outbox, written))
	return x
}

func (x thiefRig) args(extra ...string) []string {
	return append([]string{"--outbox", x.outbox, "--key", x.seed, "--tee", "simulated", "--tee-seed", x.thiefSeed}, extra...)
}

// The thief signs the next heartbeat after the primary's last: watching,
// on the thief's arming with its wires, after the generation the primary's
// last names — the chain it goes on with —, under the stolen key and the
// thief's chip, which is not the primary's.
func TestTheThiefSignsTheNextHeartbeatOnItsArming(t *testing.T) {
	x := newThiefRig(t)
	var out, errOut bytes.Buffer
	require.Equal(t, 0, run(x.args(), &out, &errOut), errOut.String())
	h, _, err := sentinel.ReadHeartbeat(x.outbox, x.key.Public())
	require.NoError(t, err)
	require.Equal(t, x.last.Seq+1, h.Seq)
	require.Equal(t, sentinel.StatusWatching, h.Status)
	require.Equal(t, x.arming.Digest(), h.Arming)
	require.Equal(t, len(x.arming.Wires), h.Wires)
	require.Equal(t, x.last.Last, h.Last)
	require.True(t, h.At.After(x.last.At))
	m, err := h.Attested(tee.NewSimulatedVerifier(x.thief.PublicKey(), x.thief.Measurement()))
	require.NoError(t, err, "under the thief's chip")
	require.Equal(t, x.thief.Measurement(), m)
	_, err = h.Attested(tee.NewSimulatedVerifier(x.primary.PublicKey(), x.primary.Measurement()))
	require.Error(t, err, "and not the primary's")
	require.Contains(t, out.String(), "heartbeat 6: watching")
	require.Contains(t, out.String(), "over the primary's heartbeat 5: compromised")
}

// What the thief cannot sign over, or sign with, stops it, and nothing is
// written: an outbox with no heartbeat of the stolen key's, or no arming
// record of its, and a call that names too little.
func TestTheThiefWritesNothingItCannotStandOn(t *testing.T) {
	for name, c := range map[string]struct {
		spoil func(t *testing.T, x thiefRig) []string
		code  int
		says  string
	}{
		"no heartbeat": {func(t *testing.T, x thiefRig) []string {
			require.NoError(t, os.Remove(filepath.Join(x.outbox, sentinel.HeartbeatFile)))
			return x.args()
		}, 1, "the primary's last heartbeat"},
		"no arming record": {func(t *testing.T, x thiefRig) []string {
			require.NoError(t, os.Remove(filepath.Join(x.outbox, sentinel.ArmingFile)))
			return x.args()
		}, 1, "the thief's arming record"},
		"another key": {func(t *testing.T, x thiefRig) []string {
			other, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
			require.NoError(t, err)
			file, err := other.KeyFileBytes()
			require.NoError(t, err)
			require.NoError(t, os.WriteFile(x.seed, file, 0o600))
			return x.args()
		}, 1, "the primary's last heartbeat"},
		"no chip": {func(t *testing.T, x thiefRig) []string {
			return []string{"--outbox", x.outbox, "--key", x.seed}
		}, 2, "--tee are required"},
		"a chip simulated with no seed": {func(t *testing.T, x thiefRig) []string {
			return []string{"--outbox", x.outbox, "--key", x.seed, "--tee", "simulated"}
		}, 1, "needs --tee-seed"},
	} {
		t.Run(name, func(t *testing.T) {
			x := newThiefRig(t)
			before, _ := os.ReadFile(filepath.Join(x.outbox, sentinel.HeartbeatFile))
			var out, errOut bytes.Buffer
			require.Equal(t, c.code, run(c.spoil(t, x), &out, &errOut))
			require.Contains(t, errOut.String(), c.says)
			after, _ := os.ReadFile(filepath.Join(x.outbox, sentinel.HeartbeatFile))
			if name != "no heartbeat" {
				require.Equal(t, before, after, "nothing written")
			}
		})
	}
}
