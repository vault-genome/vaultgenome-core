// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
)

// fleetIdentity makes a server of a fleet in dir/name — a sentinel key and
// a simulated TEE of its own, on the fleet's image — and returns the file
// `acpctl sentinel identity --key` prints on it.
func fleetIdentity(t *testing.T, dir, name string, n byte) string {
	t.Helper()
	sub := filepath.Join(dir, name)
	require.NoError(t, os.MkdirAll(sub, 0o755))
	seed, _, _ := sentinelKeys(t, sub)
	teeSeed := filepath.Join(sub, "tee.seed")
	require.NoError(t, os.WriteFile(teeSeed, bytes.Repeat([]byte{n}, 32), 0o600))
	code, stdout, stderr := runCmd(sentinelRun, "identity", "--tee", "simulated", "--tee-seed", teeSeed, "--workload-descriptor", "fleet-image", "--key", seed)
	require.Equal(t, 0, code, stderr)
	path := filepath.Join(sub, "identity.json")
	require.NoError(t, os.WriteFile(path, []byte(stdout), 0o644))
	return path
}

// hardwareIdentity is what `acpctl sentinel identity --key` prints on a
// server of a hardware family: its TEE, what it attests, its sentinel's
// key, and no attestation key.
func hardwareIdentity(t *testing.T, dir, name string, kind tee.Provider) string {
	t.Helper()
	key, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	pemBytes, err := key.Public().PEM()
	require.NoError(t, err)
	raw, err := json.Marshal(sentinelIdentity{TEE: string(kind), MeasurementHex: strings.Repeat("AB", 48), SentinelPublicKeyPEM: string(pemBytes), SentinelSignatureSuite: "ed25519"})
	require.NoError(t, err)
	path := filepath.Join(dir, name+"-identity.json")
	require.NoError(t, os.WriteFile(path, raw, 0o644))
	return path
}

// The operator's flow with a fleet: each server's own identity file, where
// it is reached, where it stands and what it is called; the policy signed
// is v5, it names no standby and no sentinel of its own, and `failover
// verify` says where the ring starts and what pins every server. The policy
// after it goes on with the same ring.
func TestFailover_IssueVerifyWithAFleet(t *testing.T) {
	dir := t.TempDir()
	opSeed, opPub := filepath.Join(dir, "operator.seed"), filepath.Join(dir, "operator.pem")
	code, _, stderr := runStop("keygen", "-out", opSeed, "-pub", opPub)
	require.Equal(t, 0, code, stderr)
	policy := filepath.Join(dir, "failover.json")
	base := []string{"issue", "--key", opSeed, "--kid", "operator-1", "--serial", "9", "--heartbeat-timeout", "30s", "--out", policy}
	with := func(extra ...string) []string { return append(append([]string{}, base...), extra...) }

	custodianIDs := map[string]string{}
	for _, name := range []string{"c1", "c2", "c3", "r1"} {
		custodianIDs[name] = identityFile(t, dir, name, nil)
	}
	c := func(name, place string) string {
		return named(custodianIDs[name], "https://"+name+".example:8443", place)
	}
	custody := []string{"--threshold", "2", "--custodian", c("c1", "site-1"), "--custodian", c("c2", "site-2"), "--custodian", c("c3", "site-3"), "--reserve", c("r1", "spare-1")}

	serverIDs := map[string]string{"a": fleetIdentity(t, dir, "a", 1), "b": fleetIdentity(t, dir, "b", 2), "c": fleetIdentity(t, dir, "c", 3)}
	server := func(name, place string) string {
		return "identity=" + serverIDs[name] + ",endpoint=https://" + name + ".example:8443,place=" + place + ",label=" + name
	}
	fleet := []string{"--fleet-server", server("a", "cloud-1"), "--fleet-server", server("b", "cloud-2"), "--fleet-server", server("c", "cloud-3")}
	both := append(append([]string{}, fleet...), custody...)

	code, stdout, stderr := runCmd(failoverRun, with(both...)...)
	require.Equal(t, 0, code, stderr)
	require.Contains(t, stdout, "serial 9")
	require.Contains(t, stdout, "a fleet of 3 servers, the ring starting on server 1 (a), its keys with 3 custodians of whom any 2 release one (a reserve of 1)")

	read := func() (failover.Policy, []string) {
		t.Helper()
		code, stdout, stderr := runCmd(failoverRun, "verify", "--in", policy, "--pubkey", opPub, "--kid", "operator-1", "--json")
		require.Equal(t, 0, code, stderr)
		var v struct {
			Policy    failover.Policy `json:"policy"`
			Sentinels []string        `json:"fleet_sentinels"`
			Sentinel  string          `json:"sentinel"`
		}
		require.NoError(t, json.Unmarshal([]byte(stdout), &v))
		require.Empty(t, v.Sentinel, "a policy with a fleet has no sentinel of its own")
		return v.Policy, v.Sentinels
	}
	p, sentinels := read()
	require.Equal(t, failover.SchemaV5, p.Schema)
	require.NotNil(t, p.Fleet)
	require.Len(t, p.Fleet.Servers, 3)
	require.EqualValues(t, 1, p.Fleet.Primary)
	require.Empty(t, p.SentinelPublicKey)
	require.Equal(t, failover.Standby{}, p.Standby)
	require.NotNil(t, p.Custody)
	require.Len(t, sentinels, 3)
	second := p.Fleet.Servers[1]
	require.EqualValues(t, 2, second.Index)
	require.Equal(t, "b", second.Label)
	require.Equal(t, "cloud-2", second.Place)
	require.Equal(t, "https://b.example:8443", second.Endpoint)
	require.Equal(t, "simulated", second.Kind)
	require.Len(t, second.Sentinel.AttestorPublicKey, 32)
	require.Equal(t, second.Measurements, second.Sentinel.Measurements)
	var printed sentinelIdentity
	raw, err := os.ReadFile(serverIDs["b"])
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &printed))
	want, err := crypto.ParsePublicKeyFile([]byte(printed.SentinelPublicKeyPEM))
	require.NoError(t, err)
	require.Equal(t, want.Bytes, second.Sentinel.PublicKey, "the key the server printed, not one copied by hand")
	require.Equal(t, printed.SentinelKeyID, sentinels[1])
	require.Equal(t, []string{printed.MeasurementHex}, second.Measurements)

	code, stdout, stderr = runCmd(failoverRun, "verify", "--in", policy, "--pubkey", opPub, "--kid", "operator-1")
	require.Equal(t, 0, code, stderr)
	for _, line := range []string{
		"fleet:            3 servers in 3 places; the ring starts on server 1 (a)",
		"server 2:       b — simulated https://b.example:8443, place cloud-2",
		"pinned by its sentinel's attestation key",
		"rule:             a server's statement no older than 1m0s, and at a trigger within 5s; its copy no more than 2m0s behind; a lease of 20s; a score of copy 40, answer 20, headroom 20, processor 20",
		"custody:          any 2 of 3 custodians",
		"triggers:         compromise report, no heartbeat for 30s",
	} {
		require.Contains(t, stdout, line)
	}
	for _, line := range []string{"primary sentinel:", "standby:", "standby sentinel:"} {
		require.NotContains(t, stdout, line)
	}

	// Where the ring starts and the rule, as the operator says them.
	code, _, stderr = runCmd(failoverRun, with(append(append([]string{}, both...), "--heartbeat-timeout", "90s", "--fleet-primary", "2",
		"--fleet-fresh", "30s", "--fleet-lag", "45s", "--fleet-lease", "1m", "--fleet-answer", "10s", "--fleet-weights", "25, 25,25,25",
		"--fleet-min-processors", "8", "--fleet-min-memory-bytes", "34359738368", "--fleet-min-bundle-room-bytes", "107374182400", "--fleet-min-accelerators", "1")...)...)
	require.Equal(t, 0, code, stderr)
	p, _ = read()
	require.EqualValues(t, 2, p.Fleet.Primary)
	require.Equal(t, failover.Rule{FreshSeconds: 30, LagSeconds: 45, LeaseSeconds: 60, AnswerSeconds: 10,
		Weights:   &failover.Weights{Copy: 25, Answer: 25, Headroom: 25, Processor: 25},
		Resources: &failover.Resources{MinProcessors: 8, MinMemoryBytes: 34359738368, MinBundleRoomBytes: 107374182400, MinAccelerators: 1}}, p.Fleet.Rule)

	// The next policy, for the ring that goes round under this one: it is in
	// turn 3, on server 1 as the next policy's order has it. A server is taken
	// out of the fleet and another in.
	before := filepath.Join(dir, "before.json")
	raw, err = os.ReadFile(policy)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(before, raw, 0o644))
	serverIDs["d"] = fleetIdentity(t, dir, "d", 4)
	changed := append([]string{"--fleet-server", server("c", "cloud-3"), "--fleet-server", server("b", "cloud-2"), "--fleet-server", server("d", "cloud-4")}, custody...)
	next := func(extra ...string) []string {
		return append(append([]string{"issue", "--key", opSeed, "--kid", "operator-1", "--serial", "10", "--heartbeat-timeout", "90s", "--out", policy}, changed...), extra...)
	}
	code, stdout, stderr = runCmd(failoverRun, next("--after", before, "--after-turn", "3", "--fleet-primary", "1")...)
	require.Equal(t, 0, code, stderr)
	require.Contains(t, stdout, "serial 10 written to "+policy+": a fleet of 3 servers, the ring going on in turn 3 on server 1 (c), its keys")
	digest := hex.EncodeToString(p.Digest())
	p, _ = read()
	require.Equal(t, &failover.GoesOn{PolicySerial: 9, PolicySHA256: digest, Turn: 3}, p.Fleet.GoesOn)
	code, stdout, stderr = runCmd(failoverRun, "verify", "--in", policy, "--pubkey", opPub, "--kid", "operator-1")
	require.Equal(t, 0, code, stderr)
	require.Contains(t, stdout, "fleet:            3 servers in 3 places; the ring that began under policy serial 9 ("+digest[:12]+") goes on in turn 3, on server 1 (c); the custodians choose each move")
	otherSeed := filepath.Join(dir, "other.seed")
	code, _, stderr = runStop("keygen", "-out", otherSeed, "-pub", filepath.Join(dir, "other.pem"))
	require.Equal(t, 0, code, stderr)
	for name, tc := range map[string]struct {
		args []string
		code int
		want string
	}{
		"the turn not said":            {next("--after", before, "--fleet-primary", "1"), 2, "--after, --after-turn and --fleet-primary go together"},
		"the server not said":          {next("--after", before, "--after-turn", "0"), 2, "--after, --after-turn and --fleet-primary go together"},
		"a turn after nothing":         {next("--after-turn", "0", "--fleet-primary", "1"), 2, "--after, --after-turn and --fleet-primary go together"},
		"no fleet":                     {with("--after", before, "--after-turn", "0"), 2, "--after and --after-turn go with the fleet"},
		"no such policy":               {next("--after", filepath.Join(dir, "none.json"), "--after-turn", "0", "--fleet-primary", "1"), 1, "--after: open "},
		"an empty name for it":         {next("--after", "", "--after-turn", "0", "--fleet-primary", "1"), 1, "--after: open "},
		"signed under another key":     {next("--after", before, "--after-turn", "3", "--fleet-primary", "1", "--key", otherSeed), 1, "--after: failover: "},
		"a server the ring is not on":  {next("--after", before, "--after-turn", "3", "--fleet-primary", "3"), 1, "--after: failover: the ring cannot be on server 3 (d)"},
		"a serial that is not a later": {next("--after", before, "--after-turn", "3", "--fleet-primary", "1", "--serial", "9"), 1, "policy serial 9 is not after serial 9"},
	} {
		code, _, stderr := runCmd(failoverRun, tc.args...)
		require.Equal(t, tc.code, code, "%s: %s", name, stderr)
		require.Contains(t, stderr, tc.want, name)
	}

	// Servers on hardware, each pinned as its family lets it be: a chip
	// where the report names one, with a floor under its firmware, and the
	// provider on EC2.
	chip := strings.Repeat("A1", 64)
	hardware := []string{
		"--fleet-server", "identity=" + hardwareIdentity(t, dir, "g", tee.ProviderGCPSEVSNP) + ",endpoint=https://g.example:8443,place=gcp,label=gcp one,chip=" + chip + ",floor-snp=0x1b,floor-microcode=72,measurement=" + strings.Repeat("CD", 48),
		"--fleet-server", "identity=" + hardwareIdentity(t, dir, "z", tee.ProviderAzureSEVSNP) + ",endpoint=https://z.example:8443,place=azure,label=azure one,chip=" + strings.Repeat("b2", 64) + ",arming=" + strings.Repeat("E", 64),
		"--fleet-server", "identity=" + hardwareIdentity(t, dir, "w", tee.ProviderAWSSEVSNP) + ",endpoint=https://w.example:8443,place=aws,label=aws one,csp=CN=cc-us-east-2.amazonaws.com,csp=CN=cc-eu-west-1.amazonaws.com",
	}
	code, _, stderr = runCmd(failoverRun, with(append(append([]string{}, hardware...), custody...)...)...)
	require.Equal(t, 0, code, stderr)
	p, _ = read()
	g, z, w := p.Fleet.Servers[0], p.Fleet.Servers[1], p.Fleet.Servers[2]
	require.Equal(t, failover.FleetPin{ChipID: strings.ToLower(chip), TCBFloor: &tee.SEVTCBFloor{SNP: 0x1b, Microcode: 72}}, g.Pin)
	require.Equal(t, []string{strings.Repeat("ab", 48), strings.Repeat("cd", 48)}, g.Measurements, "the measurements in lower case, the identity's first")
	require.Equal(t, g.Measurements, g.Sentinel.Measurements)
	require.Empty(t, g.Sentinel.AttestorPublicKey)
	require.Equal(t, strings.Repeat("e", 64), z.Sentinel.Arming)
	require.Equal(t, failover.FleetPin{CSPIDs: []string{"CN=cc-us-east-2.amazonaws.com", "CN=cc-eu-west-1.amazonaws.com"}}, w.Pin)
	code, stdout, stderr = runCmd(failoverRun, "verify", "--in", policy, "--pubkey", opPub, "--kid", "operator-1")
	require.Equal(t, 0, code, stderr)
	require.Contains(t, stdout, "pinned to the chip a1a1a1a1a1a1a1a1…, firmware at or above fmc 0, bootloader 0, tee 0, snp 27, microcode 72")
	require.Contains(t, stdout, "pinned to the provider CN=cc-us-east-2.amazonaws.com or CN=cc-eu-west-1.amazonaws.com and to no machine (its report names no chip)")
	require.Contains(t, stdout, "armed as eeeeeeeeeeeeeeee")

	// What is not a fleet's is refused: by the flags before anything is
	// read (2), by the policy when it is signed (1).
	_, spub, _ := sentinelKeys(t, dir)
	noKey := filepath.Join(dir, "no-key.json")
	require.NoError(t, os.WriteFile(noKey, []byte(`{"tee":"simulated","measurement_hex":"`+strings.Repeat("5a", 32)+`"}`), 0o644))
	standby := []string{"--sentinel-pub", spub, "--standby-kind", "gcp-sev-snp", "--standby-endpoint", "https://standby.example:8443", "--standby-measurement", strings.Repeat("ab", 48)}
	for name, tc := range map[string]struct {
		args []string
		code int
		want string
	}{
		"a sentinel beside the fleet":               {with(append(append([]string{}, both...), "--sentinel-pub", spub)...), 2, "names no sentinel, no standby and no primary of its own"},
		"a standby beside the fleet":                {with(append(append([]string{}, both...), "--standby-kind", "gcp-sev-snp")...), 2, "names no sentinel, no standby and no primary of its own"},
		"an arming beside the fleet":                {with(append(append([]string{}, both...), "--sentinel-arming", strings.Repeat("a", 64))...), 2, "names no sentinel, no standby and no primary of its own"},
		"the rule and no fleet":                     {with(append(append([]string{}, standby...), "--fleet-lease", "10s")...), 2, "go with the fleet"},
		"where it starts and no fleet":              {with(append(append([]string{}, standby...), "--fleet-primary", "2")...), 2, "go with the fleet"},
		"no serial":                                 {append([]string{"issue", "--key", opSeed, "--kid", "operator-1", "--out", policy}, both...), 2, "with --fleet-server, --key, --kid, --serial and --out are required"},
		"two servers":                               {with(append(append([]string{}, fleet[:4]...), custody...)...), 1, "a ring goes round at least 3"},
		"no custodians":                             {with(fleet...), 1, "names the custodians that carry it out"},
		"no heartbeat timeout":                      {append([]string{"issue", "--key", opSeed, "--kid", "operator-1", "--serial", "9", "--out", policy}, both...), 1, "heartbeat_timeout_seconds is required"},
		"a lease as long as the silence":            {with(append(append([]string{}, both...), "--fleet-lease", "25s")...), 1, "shorter than the heartbeat timeout"},
		"a lease of half a second":                  {with(append(append([]string{}, both...), "--fleet-lease", "500ms")...), 2, "a whole number of seconds"},
		"a wait for an answer of half a second":     {with(append(append([]string{}, both...), "--fleet-answer", "500ms")...), 2, "--fleet-answer 500ms: a whole number of seconds"},
		"a wait longer than a statement may be old": {with(append(append([]string{}, both...), "--fleet-answer", "2m")...), 1, "no longer than a statement may be old"},
		"the wait for an answer and no fleet":       {with(append(append([]string{}, standby...), "--fleet-answer", "3s")...), 2, "go with the fleet"},
		"the ring starts past the end":              {with(append(append([]string{}, both...), "--fleet-primary", "4")...), 1, "fleet.primary 4"},
		"the ring starts past every fleet":          {with(append(append([]string{}, both...), "--fleet-primary", "4294967297")...), 2, "--fleet-primary 4294967297: the ring is on one of the fleet's servers, and a fleet is at most 255"},
		"three weights":                             {with(append(append([]string{}, both...), "--fleet-weights", "50,25,25")...), 2, "four numbers that add to 100"},
		"a weight that is no number":                {with(append(append([]string{}, both...), "--fleet-weights", "40,20,20,x")...), 2, "is not a number"},
		"weights of ninety":                         {with(append(append([]string{}, both...), "--fleet-weights", "40,20,20,10")...), 1, "the weights add to 100"},
		"an identity without the key":               {with(append([]string{"--fleet-server", "identity=" + noKey + ",endpoint=https://n.example:8443,place=cloud-9,label=n"}, both...)...), 2, "print the server's identity with its sentinel's key"},
		"an identity that is not there":             {with(append([]string{"--fleet-server", "identity=" + filepath.Join(dir, "absent.json") + ",endpoint=https://n.example:8443,place=cloud-9,label=n"}, both...)...), 2, "--fleet-server 1"},
		"a label twice":                             {with(append([]string{"--fleet-server", server("a", "cloud-1") + ",label=again"}, custody...)...), 2, "label is given twice"},
		"no label":                                  {with(append([]string{"--fleet-server", "identity=" + serverIDs["a"] + ",endpoint=https://a.example:8443,place=cloud-1"}, custody...)...), 2, "no label"},
		"a part that is none":                       {with(append([]string{"--fleet-server", server("a", "cloud-1") + ",colour=red"}, custody...)...), 2, "is not one of identity"},
		"a part with nothing":                       {with(append([]string{"--fleet-server", server("a", "cloud-1") + ",chip="}, custody...)...), 2, "want identity=FILE"},
		"a floor past a byte":                       {with(append([]string{"--fleet-server", server("a", "cloud-1") + ",floor-snp=300"}, custody...)...), 2, "0 to 255"},
		"a floor twice":                             {with(append([]string{"--fleet-server", server("a", "cloud-1") + ",floor-snp=1,floor-snp=2"}, custody...)...), 2, "floor-snp is given twice"},
		"a chip for a simulated server":             {with(append([]string{"--fleet-server", server("a", "cloud-1") + ",chip=" + chip, "--fleet-server", server("b", "cloud-2"), "--fleet-server", server("c", "cloud-3")}, custody...)...), 1, "names no chip, no provider and no floor"},
	} {
		code, _, stderr := runCmd(failoverRun, tc.args...)
		require.Equal(t, tc.code, code, "%s: %s", name, stderr)
		require.Contains(t, stderr, tc.want, name)
	}
}
