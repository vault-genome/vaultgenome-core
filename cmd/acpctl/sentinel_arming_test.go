// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
)

// armed is what `acpctl sentinel arm` and `rearm` print.
type armed struct {
	Sentinel string               `json:"sentinel"`
	Arming   string               `json:"arming"`
	Replaces string               `json:"replaces"`
	Wires    []sentinel.ArmedWire `json:"wires"`
}

// The operator's path (ADR 0043): arm the tripwires, name the arming in
// the policy, watch. The watch stands on that arming — a canary changed
// since fires at its first tick — and only `rearm` changes it.
func TestSentinel_ArmNameInThePolicyWatchRearm(t *testing.T) {
	dir := t.TempDir()
	seed, pub, escrowPEM := sentinelKeys(t, dir)
	state, outbox := filepath.Join(dir, "state"), filepath.Join(dir, "outbox")
	require.NoError(t, os.MkdirAll(state, 0o755))
	require.NoError(t, os.WriteFile(filepath.Join(state, "adapter.safetensors"), []byte("weights"), 0o644))
	canary := filepath.Join(dir, "canary")
	require.NoError(t, os.WriteFile(canary, []byte("quiet"), 0o600))
	wires := []string{"--outbox", outbox, "--key", seed, "--tripwire", canary, "--probe", "true"}

	code, stdout, stderr := runCmd(sentinelRun, append([]string{"arm"}, wires...)...)
	require.Equal(t, 0, code, stderr)
	var first armed
	require.NoError(t, json.Unmarshal([]byte(stdout), &first))
	require.Regexp(t, `^[0-9a-f]{64}$`, first.Arming)
	require.Regexp(t, `^sentinel-[0-9a-f]{16}$`, first.Sentinel)
	require.Empty(t, first.Replaces)
	require.Len(t, first.Wires, 2)
	require.Equal(t, canary, first.Wires[0].Target)
	require.Equal(t, []string{"true"}, first.Wires[1].Argv)
	pk, err := readSigningPublicKey(pub)
	require.NoError(t, err)
	onRecord, _, err := sentinel.ReadArming(outbox, pk)
	require.NoError(t, err)
	require.Equal(t, first.Arming, onRecord.Digest())

	// A sentinel is armed once.
	code, _, stderr = runCmd(sentinelRun, append([]string{"arm"}, wires...)...)
	require.Equal(t, 1, code)
	require.Contains(t, stderr, "holds an arming record already")

	// The operator's policy names the arming.
	opSeed, opPub := filepath.Join(dir, "operator.seed"), filepath.Join(dir, "operator.pem")
	code, _, stderr = runStop("keygen", "-out", opSeed, "-pub", opPub)
	require.Equal(t, 0, code, stderr)
	policy := filepath.Join(dir, "failover.json")
	issue := []string{"issue", "--key", opSeed, "--kid", "operator-1", "--serial", "3", "--sentinel-pub", pub,
		"--standby-kind", "gcp-sev-snp", "--standby-endpoint", "https://standby.example:8443", "--standby-measurement", strings.Repeat("ab", 48),
		"--heartbeat-timeout", "90s", "--out", policy}
	code, stdout, stderr = runCmd(failoverRun, append(append([]string{}, issue...), "--sentinel-arming", strings.ToUpper(first.Arming))...)
	require.Equal(t, 0, code, stderr)
	require.Contains(t, stdout, "armed as "+first.Arming[:16])
	code, stdout, stderr = runCmd(failoverRun, "verify", "--in", policy, "--pubkey", opPub, "--kid", "operator-1")
	require.Equal(t, 0, code, stderr)
	require.Contains(t, stdout, "sentinel arming:  "+first.Arming+" (a heartbeat or a compromise report counts only on it)")
	code, stdout, _ = runCmd(failoverRun, "verify", "--in", policy, "--pubkey", opPub, "--kid", "operator-1", "--json")
	require.Equal(t, 0, code)
	var v struct {
		Policy failover.Policy `json:"policy"`
	}
	require.NoError(t, json.Unmarshal([]byte(stdout), &v))
	require.Equal(t, failover.SchemaV4, v.Policy.Schema)
	require.Equal(t, first.Arming, v.Policy.SentinelArming)

	// A policy that names none says so, and is the v1 it was.
	plain := filepath.Join(dir, "failover-plain.json")
	code, stdout, stderr = runCmd(failoverRun, replace(issue, policy, plain)...)
	require.Equal(t, 0, code, stderr)
	require.NotContains(t, stdout, "armed as")
	code, stdout, stderr = runCmd(failoverRun, "verify", "--in", plain, "--pubkey", opPub, "--kid", "operator-1")
	require.Equal(t, 0, code, stderr)
	require.Contains(t, stdout, "sentinel arming:  not pinned")
	code, _, stderr = runCmd(failoverRun, append(replace(issue, policy, filepath.Join(dir, "x.json")), "--sentinel-arming", "abc")...)
	require.Equal(t, 1, code)
	require.Contains(t, stderr, "64 hex digits")

	// The operator changes the canary and arms again: the record is
	// replaced, kept, and named by the new one. The sentinel has not run
	// yet, so there is no heartbeat to say it is stopped.
	require.NoError(t, os.WriteFile(canary, []byte("rotated"), 0o600))
	code, stdout, stderr = runCmd(sentinelRun, append([]string{"rearm"}, wires...)...)
	require.Equal(t, 0, code, stderr)
	var second armed
	require.NoError(t, json.Unmarshal([]byte(stdout), &second))
	require.Equal(t, first.Arming, second.Replaces)
	require.NotEqual(t, first.Arming, second.Arming)
	kept, err := os.ReadFile(filepath.Join(outbox, "arming-"+first.Arming[:16]+".json"))
	require.NoError(t, err)
	old, err := sentinel.ParseArming(kept, pk)
	require.NoError(t, err)
	require.Equal(t, first.Arming, old.Digest())

	// The watch stands on the arming it finds. The canary is touched
	// before it starts: it fires at its first tick, and seals nothing.
	require.NoError(t, os.WriteFile(canary, []byte("touched before the watch"), 0o600))
	watch := []string{"watch", "--content-dir", state, "--outbox", outbox, "--escrow-to", escrowPEM, "--key", seed,
		"--tripwire", canary, "--probe", "true", "--interval", "20ms", "--settle", "0s"}
	code, stdout, stderr = runCmd(sentinelRun, watch...)
	require.Equal(t, 3, code, stderr)
	var res struct {
		Outcome    string `json:"outcome"`
		Arming     string `json:"arming"`
		Generation int    `json:"generations_sealed"`
		Compromise *struct {
			Arming  string `json:"arming"`
			Tripped []struct {
				Target string `json:"target"`
			} `json:"tripped"`
		} `json:"compromise"`
	}
	require.NoError(t, json.Unmarshal([]byte(stdout), &res))
	require.Equal(t, "compromised", res.Outcome)
	require.Equal(t, second.Arming, res.Arming)
	require.Equal(t, second.Arming, res.Compromise.Arming)
	require.Equal(t, 0, res.Generation)
	require.Equal(t, canary, res.Compromise.Tripped[0].Target)

	// An outbox a compromise report closed is not armed again.
	code, _, stderr = runCmd(sentinelRun, append([]string{"rearm"}, wires...)...)
	require.Equal(t, 1, code)
	require.Contains(t, stderr, "compromise report")
}

// What `arm`, `rearm` and a start refuse.
func TestSentinel_ArmingRefusals(t *testing.T) {
	dir := t.TempDir()
	seed, _, escrowPEM := sentinelKeys(t, dir)
	state := t.TempDir()
	canary := filepath.Join(dir, "canary")
	require.NoError(t, os.WriteFile(canary, []byte("quiet"), 0o600))
	for name, tc := range map[string]struct {
		args []string
		code int
		want string
	}{
		"arm, no outbox":        {[]string{"arm", "--key", seed}, 2, "--outbox and --key are required"},
		"arm, no key":           {[]string{"arm", "--outbox", filepath.Join(dir, "a")}, 2, "--outbox and --key are required"},
		"arm, an empty probe":   {[]string{"arm", "--outbox", filepath.Join(dir, "b"), "--key", seed, "--probe", " "}, 2, "empty --probe"},
		"arm, a missing wire":   {[]string{"arm", "--outbox", filepath.Join(dir, "c"), "--key", seed, "--tripwire", filepath.Join(dir, "absent")}, 1, "tripwire"},
		"arm, a failing probe":  {[]string{"arm", "--outbox", filepath.Join(dir, "d"), "--key", seed, "--probe", "false"}, 1, "does not pass"},
		"arm, a wire twice":     {[]string{"arm", "--outbox", filepath.Join(dir, "e"), "--key", seed, "--tripwire", canary, "--tripwire", canary}, 1, "is given twice"},
		"rearm, nothing there":  {[]string{"rearm", "--outbox", filepath.Join(dir, "f"), "--key", seed}, 1, "has not run in"},
		"rearm, no key":         {[]string{"rearm", "--outbox", filepath.Join(dir, "g")}, 2, "--outbox and --key are required"},
		"arm, an unknown TEE":   {[]string{"arm", "--outbox", filepath.Join(dir, "h"), "--key", seed, "--tee", "abacus"}, 2, "abacus"},
		"arm, an unknown suite": {[]string{"arm", "--outbox", filepath.Join(dir, "i"), "--key", seed, "--signature-suite", "rot13"}, 2, "rot13"},
	} {
		t.Run(name, func(t *testing.T) {
			code, _, stderr := runCmd(sentinelRun, tc.args...)
			require.Equal(t, tc.code, code, stderr)
			require.Contains(t, stderr, tc.want)
		})
	}
	for _, name := range []string{"c", "d", "e"} {
		_, err := os.Stat(filepath.Join(dir, name, sentinel.ArmingFile))
		require.ErrorIs(t, err, os.ErrNotExist, "an arming that was refused left a record in %s", name)
	}

	// A start with other tripwires than those it was armed with, and a
	// start where the record is gone, exit 1 and say what to do.
	outbox := filepath.Join(dir, "outbox")
	code, _, stderr := runCmd(sentinelRun, "arm", "--outbox", outbox, "--key", seed, "--tripwire", canary)
	require.Equal(t, 0, code, stderr)
	watch := []string{"watch", "--content-dir", state, "--outbox", outbox, "--escrow-to", escrowPEM, "--key", seed, "--interval", "20ms"}
	code, _, stderr = runCmd(sentinelRun, watch...)
	require.Equal(t, 1, code)
	require.Contains(t, stderr, "was armed with the path tripwire")
	require.Contains(t, stderr, "acpctl sentinel rearm")
	code, _, stderr = runCmd(sentinelRun, append(watch, "--tripwire", canary, "--probe", "true")...)
	require.Equal(t, 1, code)
	require.Contains(t, stderr, `the probe tripwire "true" is not one this sentinel was armed with`)

	// Where the record is gone the start says what to run, and it runs: the
	// sentinel has not said `watching` there, so nothing says it may run.
	lost := filepath.Join(dir, "lost")
	code, _, stderr = runCmd(sentinelRun, "arm", "--outbox", lost, "--key", seed, "--tripwire", canary)
	require.Equal(t, 0, code, stderr)
	chainOf := func(outbox string) {
		t.Helper()
		// A seal record of the sentinel's stands in the outbox: it has run there.
		require.NoError(t, os.WriteFile(filepath.Join(outbox, "gen-000000.seal.json"), []byte("{}"), 0o644))
	}
	chainOf(lost)
	require.NoError(t, os.Remove(filepath.Join(lost, sentinel.ArmingFile)))
	code, _, stderr = runCmd(sentinelRun, "arm", "--outbox", lost, "--key", seed, "--tripwire", canary)
	require.Equal(t, 1, code)
	require.Contains(t, stderr, "acpctl sentinel rearm")
	code, stdout, stderr := runCmd(sentinelRun, "rearm", "--outbox", lost, "--key", seed, "--tripwire", canary)
	require.Equal(t, 0, code, stderr)
	var made armed
	require.NoError(t, json.Unmarshal([]byte(stdout), &made))
	require.Empty(t, made.Replaces)
	require.Len(t, made.Wires, 1)

	for _, sub := range []string{"arm", "rearm", "watch"} {
		code, _, stderr := runCmd(sentinelRun, sub, "--help")
		require.Equal(t, 2, code)
		require.Contains(t, stderr, "arming")
	}
	code, stdout, _ = runCmd(sentinelRun, "help")
	require.Equal(t, 0, code)
	require.Contains(t, stdout, "arm       arm the tripwires")
	require.Contains(t, stdout, "rearm     replace that record")
}

// Under a policy that names custodians and the arming of its sentinel:
// a sentinel that stands on another arming is told so when it starts —
// it seals and deals all the same, and no custodian counts what it says.
// On the arming the policy names it is told nothing.
func TestSentinel_WatchUnderAPolicyThatNamesAnotherArming(t *testing.T) {
	another := strings.Repeat("e", 64)
	dir := t.TempDir()
	seed, pub, _ := sentinelKeys(t, dir)
	policyPath, operatorPub, _, _ := custodyPolicy(t, dir, pub, func(p *failover.Policy) { p.SentinelArming = another })
	outbox, stderr := watchUnderPolicy(t, dir, seed, policyPath, operatorPub, 1, nil)
	pk, err := readSigningPublicKey(pub)
	require.NoError(t, err)
	arming, _, err := sentinel.ReadArming(outbox, pk)
	require.NoError(t, err)
	require.Contains(t, stderr, "warning: policy serial 3 names the arming "+another+", and this sentinel stands on "+arming.Digest())
	chain, _, err := sentinel.ReadChain(outbox, pk)
	require.NoError(t, err)
	require.Len(t, chain, 1, "it seals all the same")

	// Armed first, and the policy signed for that arming: no warning.
	dir = t.TempDir()
	seed, pub, _ = sentinelKeys(t, dir)
	canary := filepath.Join(dir, "canary")
	require.NoError(t, os.WriteFile(canary, []byte("quiet"), 0o600))
	code, stdout, errOut := runCmd(sentinelRun, "arm", "--outbox", filepath.Join(dir, "outbox"), "--key", seed, "--tripwire", canary)
	require.Equal(t, 0, code, errOut)
	var first armed
	require.NoError(t, json.Unmarshal([]byte(stdout), &first))
	policyPath, operatorPub, _, _ = custodyPolicy(t, dir, pub, func(p *failover.Policy) { p.SentinelArming = first.Arming })
	_, stderr = watchUnderPolicy(t, dir, seed, policyPath, operatorPub, 1, nil)
	require.NotContains(t, stderr, "names the arming")
}
