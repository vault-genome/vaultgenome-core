// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
	"github.com/vault-genome/vaultgenome-core/test/fleettest"
)

// The policy the runbook of a fleet has the operator sign is one the program
// signs, for machines of the families the runbook names; what it says stands
// unless the operator says otherwise is what stands; and the next policy is
// signed after it as the runbook says.
func TestFleetPage_ThePolicies(t *testing.T) {
	page, dir := fleettest.Page(t, "11_fleet.md"), t.TempDir()
	block := fleettest.PageBlock(t, page, "bash", "acpctl failover issue", "--threshold")
	t.Chdir(dir)
	require.NoError(t, os.Mkdir("console", 0o700))
	code, _, stderr := runStop("keygen", "-out", filepath.Join("console", "identity.seed"), "-pub", "operator.pem")
	require.Equal(t, 0, code, stderr)
	args := fleettest.PageCommand(t, block, "acpctl failover issue", "CONSOLE=console")
	for i, a := range args {
		named, isMachine := strings.CutPrefix(a, "identity=")
		if !isMachine {
			continue
		}
		file, _, _ := strings.Cut(named, ",")
		kind := tee.ProviderGCPSEVSNP
		switch {
		case strings.Contains(a, "place=aws-"):
			kind = tee.ProviderAWSSEVSNP
		case strings.Contains(a, "place=azure-"):
			kind = tee.ProviderAzureSEVSNP
		}
		made := ""
		if strings.HasPrefix(file, "server-") {
			made = hardwareIdentity(t, dir, strings.TrimSuffix(file, ".json"), kind)
		} else {
			made = identityFile(t, dir, strings.TrimSuffix(file, ".json"), func(id map[string]any) {
				id["tee_provider"], id["tee_measurement_hex"] = string(kind), strings.Repeat("cd", 48)
				delete(id, "tee_attestor_public_key_pem")
			})
		}
		require.NoError(t, os.Rename(made, file))
		digest := strings.Repeat(string("123456789"[i%9]), 128)
		args[i] = strings.NewReplacer("arming=DIGEST", "arming="+digest[:64], "chip=CHIP", "chip="+digest).Replace(a)
	}
	code, stdout, stderr := runCmd(failoverRun, append([]string{"issue"}, args...)...)
	require.Equal(t, 0, code, stdout+stderr)
	code, stdout, stderr = runCmd(failoverRun, append([]string{"verify"}, fleettest.PageCommand(t, block, "acpctl failover verify")...)...)
	require.Equal(t, 0, code, stderr)
	require.Contains(t, stdout, "stands")

	// Without what the page's command says of the rule, the table's values stand.
	plain := slices.Clone(args)
	for _, said := range []string{"--fleet-lag"} {
		at := slices.Index(plain, said)
		require.GreaterOrEqual(t, at, 0, said)
		plain = slices.Delete(plain, at, at+2)
	}
	plain[slices.Index(plain, "--out")+1] = "plain.json"
	code, _, stderr = runCmd(failoverRun, append([]string{"issue"}, plain...)...)
	require.Equal(t, 0, code, stderr)
	raw, err := os.ReadFile("plain.json")
	require.NoError(t, err)
	var p failover.Policy
	require.NoError(t, json.Unmarshal(raw, &p))
	stands := func(flag string) time.Duration {
		row := regexp.MustCompile("\\| `" + flag + "` \\| ([0-9a-z]+) \\|").FindStringSubmatch(page)
		require.NotNil(t, row, flag)
		d, err := time.ParseDuration(row[1])
		require.NoError(t, err, flag)
		return d
	}
	require.Equal(t, stands("--fleet-lease"), p.Fleet.Rule.Lease())
	require.Equal(t, stands("--fleet-lag"), p.Fleet.Rule.Lag())
	require.Equal(t, stands("--decision-life"), p.Custody.DecisionLife())
	require.Equal(t, stands("--lost-after"), p.Custody.LostAfter())
	require.Equal(t, stands("--valid-for"), p.NotAfter.Sub(p.IssuedAt))
	require.Contains(t, page, "| `--fleet-fresh`, `--fleet-answer` | "+short(p.Fleet.Rule.Fresh())+", "+short(p.Fleet.Rule.Answer())+" |")

	// The next policy, after this one: the ring is on its second server, in
	// turn 3.
	next := slices.Clone(args)
	next[slices.Index(next, "--serial")+1], next[slices.Index(next, "--out")+1] = "2", "policy-2.json"
	after := fleettest.PageBlock(t, page, "bash", "--after policy.json")
	require.Contains(t, after, "--after policy.json --after-turn TURN --fleet-primary PRIMARY")
	next = append(next, "--after", "policy.json", "--after-turn", "3", "--fleet-primary", "2")
	code, stdout, stderr = runCmd(failoverRun, append([]string{"issue"}, next...)...)
	require.Equal(t, 0, code, stdout+stderr)
}

// short is a duration as the page writes it.
func short(d time.Duration) string {
	s := d.String()
	for _, none := range []string{"m0s", "h0m"} {
		if strings.HasSuffix(s, none) {
			s = s[:len(s)-2]
		}
	}
	return s
}
