// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/keyshare"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// custodianPEMs makes n custodians' escrow keys and writes their public
// halves to dir, as the operator hands them to the sealing machine.
func custodianPEMs(t *testing.T, dir string, n int) ([]*escrow.PrivateKey, []string) {
	t.Helper()
	keys, paths := make([]*escrow.PrivateKey, n), make([]string, n)
	for i := range keys {
		k, err := escrow.GenerateKey(kms.PolicyForThisProcess().Writes())
		require.NoError(t, err)
		pemBytes, err := escrow.PublicPEM(k.PublicKey())
		require.NoError(t, err)
		keys[i], paths[i] = k, filepath.Join(dir, fmt.Sprintf("custodian-%d.pem", i+1))
		require.NoError(t, os.WriteFile(paths[i], pemBytes, 0o644))
	}
	return keys, paths
}

func custodianArgs(paths []string, threshold int) []string {
	args := []string{"--threshold", fmt.Sprint(threshold)}
	for _, p := range paths {
		args = append(args, "--custodian-key", p)
	}
	return args
}

// keyFromShares is what custodians and a destination do together: each
// custodian named opens its own share of doc, and the shares give the key.
func keyFromShares(t *testing.T, doc escrow.Shares, keys ...*escrow.PrivateKey) ([]byte, error) {
	t.Helper()
	shares := make([]keyshare.Share, len(keys))
	for i, k := range keys {
		sh, err := doc.Open(k)
		if err != nil {
			return nil, err
		}
		shares[i] = sh
	}
	return keyshare.Combine(shares, doc.Commitments)
}

// With --custodian-key and --threshold the sealing machine keeps nothing that
// opens the bundle and hands the key to no one whole: beside the bundle
// stand its shares, any two of the three custodians give the key that
// opens it, and one does not.
func TestGenome_SealToCustodians(t *testing.T) {
	work := t.TempDir()
	keyDir := t.TempDir()
	keys, pems := custodianPEMs(t, keyDir, 3)
	content := adapterDir(t, "custody")
	b := filepath.Join(work, "gen-1.genome")

	code, stdout, stderr := runGenome(append([]string{"seal", "--content-dir", content, "--output", b, "--json"}, custodianArgs(pems, 2)...)...)
	require.Equal(t, 0, code, stderr)
	var r sealResult
	require.NoError(t, json.Unmarshal([]byte(stdout), &r))
	require.Equal(t, b+".shares", r.SharesFile)
	require.Equal(t, 2, r.Threshold)
	require.Len(t, r.Sharing, 64)
	require.Empty(t, r.KeyFile)
	require.Empty(t, r.EscrowFile)
	require.Empty(t, r.EscrowKey)
	want := make([]string, len(keys))
	for i, k := range keys {
		want[i] = escrow.KeyTag(k.PublicKey())
	}
	require.Equal(t, want, r.Custodians, "the custodians in the order their keys were given")
	entries, err := os.ReadDir(work)
	require.NoError(t, err)
	names := []string{}
	for _, e := range entries {
		names = append(names, e.Name())
	}
	require.ElementsMatch(t, []string{"gen-1.genome", "gen-1.genome.shares"}, names, "no key file and no envelope to one authority")

	raw, err := os.ReadFile(r.SharesFile)
	require.NoError(t, err)
	doc, err := escrow.ParseShares(raw)
	require.NoError(t, err)
	require.Equal(t, r.KeyID, doc.KeyID)
	require.Equal(t, r.Sharing, doc.Sharing)
	require.Equal(t, r.Custodians, doc.Custodians())

	// Custodians one and three give the key, and it opens the bundle.
	dek, err := keyFromShares(t, doc, keys[0], keys[2])
	require.NoError(t, err)
	require.NoError(t, bundle.CheckKey(r.KeyID, dek))
	k := filepath.Join(keyDir, "released.key")
	require.NoError(t, os.WriteFile(k, dek, 0o600))
	code, _, stderr = runGenome("open", "--bundle", b, "--key-file", k, "--target", filepath.Join(keyDir, "restored"))
	require.Equal(t, 0, code, stderr)
	requireSameTree(t, content, filepath.Join(keyDir, "restored"))
	// One custodian alone does not.
	_, err = keyFromShares(t, doc, keys[1])
	require.ErrorContains(t, err, "needs 2 shares")

	// The text form says where the key went.
	b2 := filepath.Join(work, "gen-2.genome")
	code, stdout, stderr = runGenome(append([]string{"seal", "--content-dir", content, "--output", b2, "--shares-out", filepath.Join(work, "two.shares")}, custodianArgs(pems, 3)...)...)
	require.Equal(t, 0, code, stderr)
	require.Contains(t, stdout, "  shares:        "+filepath.Join(work, "two.shares")+"  (the key in shares: any 3 of the 3 custodians "+strings.Join(want, ", ")+" give it back)")
	require.Contains(t, stdout, "  sharing:       ")
	require.NotContains(t, stdout, "escrow:")

	// A key file as well is the operator's choice, as it is with --escrow-to.
	code, _, stderr = runGenome(append([]string{"seal", "--content-dir", content, "--output", filepath.Join(work, "gen-3.genome"),
		"--key-out", filepath.Join(work, "gen-3.key")}, custodianArgs(pems, 2)...)...)
	require.Equal(t, 0, code, stderr)
}

// What cannot be a custody is refused before anything is sealed, and a
// seal that cannot write its shares leaves nothing behind.
func TestGenome_SealToCustodians_Refusals(t *testing.T) {
	work := t.TempDir()
	keyDir := t.TempDir()
	_, pems := custodianPEMs(t, keyDir, 3)
	authority := escrowPublicPEM(t, keyDir)
	private := filepath.Join(keyDir, "private.pem")
	priv, err := escrow.GenerateKey(kms.PolicyForThisProcess().Writes())
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(private, escrow.PrivatePEM(priv), 0o600))
	content := adapterDir(t, "refusals")
	b := filepath.Join(work, "g.genome")
	base := []string{"seal", "--content-dir", content, "--output", b}
	with := func(extra ...string) []string { return append(append([]string{}, base...), extra...) }

	for name, tc := range map[string]struct {
		args []string
		want string
	}{
		"custodians without a threshold": {with("--custodian-key", pems[0], "--custodian-key", pems[1]), "--custodian-key needs --threshold"},
		"a threshold without custodians": {with("--threshold", "2"), "--threshold needs the custodians"},
		"a threshold of one":             {with(custodianArgs(pems, 1)...), "the threshold is at least 2"},
		"a threshold above the set":      {with(custodianArgs(pems, 4)...), "custody of 4 of 3"},
		"one custodian":                  {with(custodianArgs(pems[:1], 2)...), "custody of 2 of 1"},
		"one key for two custodians":     {with(custodianArgs([]string{pems[0], pems[1], pems[0]}, 2)...), "named for two custodians"},
		"an authority as well":           {with(append(custodianArgs(pems, 2), "--escrow-to", authority)...), "not both"},
		"a custodian's file absent":      {with(custodianArgs([]string{pems[0], filepath.Join(keyDir, "absent.pem"), pems[2]}, 2)...), "--custodian-key 2"},
		"a private key as a custodian":   {with(custodianArgs([]string{pems[0], pems[1], private}, 2)...), "--custodian-key 3"},
		"shares-out without custodians":  {with("--key-out", filepath.Join(work, "g.key"), "--shares-out", filepath.Join(work, "g.shares")), "--shares-out is for a key split among custodians"},
		"nowhere for the key to go":      {base, "--output and one of --key-out, --escrow-to or --custodian-key with --threshold are required"},
	} {
		t.Run(name, func(t *testing.T) {
			code, _, stderr := runGenome(tc.args...)
			require.Equal(t, 2, code, stderr)
			require.Contains(t, stderr, tc.want)
		})
	}
	entries, err := os.ReadDir(work)
	require.NoError(t, err)
	require.Empty(t, entries, "a refused seal wrote nothing")

	// Shares that are in the way are not overwritten.
	taken := filepath.Join(work, "taken.shares")
	require.NoError(t, os.WriteFile(taken, []byte("another bundle's shares"), 0o644))
	code, _, stderr := runGenome(with(append(custodianArgs(pems, 2), "--shares-out", taken)...)...)
	require.Equal(t, 2, code)
	require.Contains(t, stderr, "refusing to overwrite "+taken)

	// The shares cannot be written: no bundle, no staging file, and no key
	// file for a bundle that was never written.
	k := filepath.Join(work, "g.key")
	code, _, stderr = runGenome(with(append(custodianArgs(pems, 2), "--key-out", k, "--shares-out", filepath.Join(work, "absent", "g.shares"))...)...)
	require.Equal(t, 1, code)
	require.Contains(t, stderr, "acpctl genome seal: shares:")
	_, err = os.Stat(k)
	require.True(t, os.IsNotExist(err), "the key of a bundle that was never written is removed")
	entries, err = os.ReadDir(work)
	require.NoError(t, err)
	for _, e := range entries {
		require.NotContains(t, e.Name(), ".genome", "no bundle and no staging file: %s", e.Name())
	}
}

// identityFile writes what `sagvd identity` prints on a custodian's host:
// its signing key, its escrow key, its simulated TEE — and fields a policy
// does not read. edit changes it before it is written.
func identityFile(t *testing.T, dir, name string, edit func(id map[string]any)) string {
	t.Helper()
	signing, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	signingPEM, err := signing.Public().PEM()
	require.NoError(t, err)
	attestor, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	attestorPEM, err := attestor.Public().PEM()
	require.NoError(t, err)
	esc, err := escrow.GenerateKey(kms.PolicyForThisProcess().Writes())
	require.NoError(t, err)
	escrowPEM, err := escrow.PublicPEM(esc.PublicKey())
	require.NoError(t, err)
	id := map[string]any{
		"authority_kid":             name,
		"authority_public_key_pem":  string(signingPEM),
		"authority_signature_suite": "ed25519",
		"tee_provider":              "simulated",
		"tee_measurement_hex":       strings.Repeat("7C", 32),
		"tee_public_key_pem":        string(attestorPEM),
		"sealer":                    "simulated",
		"key_escrow_tag":            escrow.KeyTag(esc.PublicKey()),
		"key_escrow_public_key_pem": string(escrowPEM),
		"key_escrow_storage":        "sealed:simulated",
		"crypto_profile":            "general",
		"kem_suites":                []string{"hpke-x25519-v2"},
	}
	if edit != nil {
		edit(id)
	}
	raw, err := json.MarshalIndent(id, "", "  ")
	require.NoError(t, err)
	path := filepath.Join(dir, name+"-identity.json")
	require.NoError(t, os.WriteFile(path, raw, 0o644))
	return path
}

func named(identity, endpoint, place string) string {
	return "identity=" + identity + ",endpoint=" + endpoint + ",place=" + place
}

// The operator's flow with custodians: each machine's own identity file,
// where it is reached and where it stands; the policy signed is v3, and
// `failover verify` says who holds the keys.
func TestFailover_IssueVerifyWithCustodians(t *testing.T) {
	dir := t.TempDir()
	_, spub, _ := sentinelKeys(t, dir)
	opSeed, opPub := filepath.Join(dir, "operator.seed"), filepath.Join(dir, "operator.pem")
	code, _, stderr := runStop("keygen", "-out", opSeed, "-pub", opPub)
	require.Equal(t, 0, code, stderr)
	policy := filepath.Join(dir, "failover.json")
	base := []string{"issue", "--key", opSeed, "--kid", "operator-1", "--serial", "5", "--sentinel-pub", spub,
		"--standby-kind", "gcp-sev-snp", "--standby-endpoint", "https://standby.example:8443", "--standby-measurement", strings.Repeat("ab", 48),
		"--heartbeat-timeout", "90s", "--out", policy}
	with := func(extra ...string) []string { return append(append([]string{}, base...), extra...) }

	ids := map[string]string{}
	for _, name := range []string{"c1", "c2", "c3", "r1", "r2"} {
		ids[name] = identityFile(t, dir, name, nil)
	}
	c := func(name, place string) string { return named(ids[name], "https://"+name+".example:8443", place) }
	custody := []string{"--threshold", "2",
		"--custodian", c("c1", "site-1"), "--custodian", c("c2", "site-2"), "--custodian", c("c3", "site-3"),
		"--reserve", c("r1", "spare-1"), "--reserve", c("r2", "spare-2")}

	code, stdout, stderr := runCmd(failoverRun, with(custody...)...)
	require.Equal(t, 0, code, stderr)
	require.Contains(t, stdout, "serial 5")
	require.Contains(t, stdout, "its keys with 3 custodians of whom any 2 release one (a reserve of 2)")

	code, stdout, stderr = runCmd(failoverRun, "verify", "--in", policy, "--pubkey", opPub, "--kid", "operator-1", "--json")
	require.Equal(t, 0, code, stderr)
	var v struct {
		Policy failover.Policy `json:"policy"`
	}
	require.NoError(t, json.Unmarshal([]byte(stdout), &v))
	require.Equal(t, failover.SchemaV3, v.Policy.Schema)
	require.NotNil(t, v.Policy.Custody)
	require.Equal(t, 2, v.Policy.Custody.Threshold)
	require.Len(t, v.Policy.Custody.Custodians, 3)
	require.Len(t, v.Policy.Custody.Reserve, 2)
	first := v.Policy.Custody.Custodians[0]
	require.EqualValues(t, 1, first.Index)
	require.Equal(t, "c1", first.SigningKeyID)
	require.Equal(t, "site-1", first.Place)
	require.Equal(t, []string{strings.Repeat("7c", 32)}, first.Measurements, "the measurement in lower case")
	require.Len(t, first.AttestorPublicKey, 32)
	var printed struct {
		Signing string `json:"authority_public_key_pem"`
		Escrow  string `json:"key_escrow_public_key_pem"`
		Tag     string `json:"key_escrow_tag"`
	}
	raw, err := os.ReadFile(ids["c1"])
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &printed))
	wantSigning, err := crypto.ParsePublicKeyFile([]byte(printed.Signing))
	require.NoError(t, err)
	require.Equal(t, wantSigning.Bytes, first.SigningPublicKey, "the key the host printed, not one copied by hand")
	require.Equal(t, printed.Escrow, first.EscrowPublicKeyPEM)
	require.EqualValues(t, 0, v.Policy.Custody.Reserve[1].Index)
	require.Equal(t, "r2", v.Policy.Custody.Reserve[1].SigningKeyID)

	code, stdout, stderr = runCmd(failoverRun, "verify", "--in", policy, "--pubkey", opPub, "--kid", "operator-1")
	require.Equal(t, 0, code, stderr)
	for _, want := range []string{
		"custody:          any 2 of 3 custodians release a genome key; a reserve of 2; each keeps its shares of the 2 newest generations; a decision is open for 15m0s; a custodian not heard for 5m0s is held lost (ADR 0042)",
		"    custodian 1:    c1 (ed25519), escrow key " + printed.Tag + " (",
		"), simulated, measurements " + strings.Repeat("7c", 32) + ", place site-1, https://c1.example:8443",
		"    custodian 3:    c3 (ed25519)",
		"    reserve 2:      r2 (ed25519)",
		"place spare-2, https://r2.example:8443",
	} {
		require.Contains(t, stdout, want)
	}

	// How long a custodian's decision is open is the operator's to say.
	lived := filepath.Join(dir, "lived.json")
	code, _, stderr = runCmd(failoverRun, append(replace(with(custody...), policy, lived), "--decision-life", "3m")...)
	require.Equal(t, 0, code, stderr)
	code, stdout, stderr = runCmd(failoverRun, "verify", "--in", lived, "--pubkey", opPub, "--kid", "operator-1")
	require.Equal(t, 0, code, stderr)
	require.Contains(t, stdout, "each keeps its shares of the 2 newest generations; a decision is open for 3m0s; a custodian not heard for 5m0s is held lost (ADR 0042)")
	raw, err = os.ReadFile(lived)
	require.NoError(t, err)
	require.Contains(t, string(raw), `"decision_seconds": 180`)
	raw, err = os.ReadFile(policy)
	require.NoError(t, err)
	require.NotContains(t, string(raw), "decision_seconds", "a policy that does not say carries no such field")
	require.NotContains(t, string(raw), "lost_seconds", "a policy that does not say carries no such field")

	// And so is how long a custodian goes unheard before the others hold it lost.
	quick := filepath.Join(dir, "quick.json")
	code, _, stderr = runCmd(failoverRun, append(replace(with(custody...), policy, quick), "--lost-after", "90s")...)
	require.Equal(t, 0, code, stderr)
	code, stdout, stderr = runCmd(failoverRun, "verify", "--in", quick, "--pubkey", opPub, "--kid", "operator-1")
	require.Equal(t, 0, code, stderr)
	require.Contains(t, stdout, "a decision is open for 15m0s; a custodian not heard for 1m30s is held lost (ADR 0042)")
	raw, err = os.ReadFile(quick)
	require.NoError(t, err)
	require.Contains(t, string(raw), `"lost_seconds": 90`)

	// A policy without custodians says so.
	plain := filepath.Join(dir, "plain.json")
	code, _, stderr = runCmd(failoverRun, replace(base, policy, plain)...)
	require.Equal(t, 0, code, stderr)
	code, stdout, _ = runCmd(failoverRun, "verify", "--in", plain, "--pubkey", opPub, "--kid", "operator-1")
	require.Equal(t, 0, code)
	require.Contains(t, stdout, "custody:          one release authority (no custodians named)")

	// What the flags cannot mean is refused before anything is read or signed.
	noEscrow := identityFile(t, dir, "no-escrow", func(id map[string]any) { delete(id, "key_escrow_public_key_pem") })
	noSigning := identityFile(t, dir, "no-signing", func(id map[string]any) { delete(id, "authority_public_key_pem") })
	noTEE := identityFile(t, dir, "no-tee", func(id map[string]any) { delete(id, "tee_measurement_hex") })
	noAttestor := identityFile(t, dir, "no-attestor", func(id map[string]any) { delete(id, "tee_public_key_pem") })
	badKey := identityFile(t, dir, "bad-key", func(id map[string]any) { id["authority_public_key_pem"] = "a key" })
	notJSON := filepath.Join(dir, "not-json")
	require.NoError(t, os.WriteFile(notJSON, []byte("sagvd: no such file"), 0o644))
	two := []string{"--custodian", c("c1", "site-1"), "--custodian", c("c2", "site-2")}
	for name, tc := range map[string]struct {
		args []string
		code int
		want string
	}{
		"custodians without a threshold":     {with(two...), 2, "--custodian needs --threshold"},
		"a threshold without custodians":     {with("--threshold", "2"), 2, "--threshold, --reserve, --retain-generations, --decision-life and --lost-after go with the custodians"},
		"a reserve without custodians":       {with("--reserve", c("r1", "spare-1")), 2, "--threshold, --reserve, --retain-generations, --decision-life and --lost-after go with the custodians"},
		"a decision life without custodians": {with("--decision-life", "3m"), 2, "--decision-life and --lost-after go with the custodians"},
		"a time unheard without custodians":  {with("--lost-after", "90s"), 2, "--decision-life and --lost-after go with the custodians"},
		"a time unheard of half a second":    {with(append(two, "--custodian", c("c3", "site-3"), "--threshold", "2", "--lost-after", "1500ms")...), 2, "--lost-after 1.5s: a whole number of seconds"},
		"a time unheard of two days":         {with(append(two, "--custodian", c("c3", "site-3"), "--threshold", "2", "--lost-after", "48h")...), 1, "lost_seconds 172800"},
		"a decision life of half a second":   {with(append(two, "--custodian", c("c3", "site-3"), "--threshold", "2", "--decision-life", "1500ms")...), 2, "--decision-life 1.5s: a whole number of seconds"},
		"a decision life of two days":        {with(append(two, "--custodian", c("c3", "site-3"), "--threshold", "2", "--decision-life", "48h")...), 1, "decision_seconds 172800"},
		"no place":                           {with("--threshold", "2", "--custodian", "identity="+ids["c1"]+",endpoint=https://c1.example"), 2, "--custodian 1: "},
		"an unknown part":                    {with("--threshold", "2", "--custodian", c("c1", "site-1")+",rack=7"), 2, `"rack" is not one of identity, endpoint, place`},
		"a part twice":                       {with("--threshold", "2", "--custodian", c("c1", "site-1")+",place=site-9"), 2, "place is given twice"},
		"a part without a value":             {with("--threshold", "2", "--custodian", "identity="+ids["c1"]+",endpoint=,place=site-1"), 2, "want identity=FILE,endpoint=URL,place=NAME"},
		"no identity file":                   {with("--threshold", "2", "--custodian", c("c1", "site-1"), "--custodian", named(filepath.Join(dir, "absent.json"), "https://x.example", "site-2")), 2, "--custodian 2: "},
		"an identity that is not one":        {with("--threshold", "2", "--custodian", named(notJSON, "https://x.example", "site-1")), 2, "not what `sagvd identity` prints"},
		"a host without an escrow key":       {with("--threshold", "2", "--custodian", named(noEscrow, "https://x.example", "site-1")), 2, "the host has no escrow key yet"},
		"a host without a signing key":       {with("--threshold", "2", "--custodian", named(noSigning, "https://x.example", "site-1")), 2, "no signing key"},
		"a host without a measurement":       {with("--threshold", "2", "--custodian", named(noTEE, "https://x.example", "site-1")), 2, "no TEE and measurement"},
		"a simulated TEE without a key":      {with("--threshold", "2", "--custodian", named(noAttestor, "https://x.example", "site-1")), 2, "pinned by its attestation key"},
		"a signing key that is none":         {with("--threshold", "2", "--custodian", named(badKey, "https://x.example", "site-1")), 2, "authority_public_key_pem"},
		"a reserve machine that is none":     {with(append(append([]string{"--threshold", "2"}, two...), "--reserve", named(noEscrow, "https://x.example", "spare-1"))...), 2, "--reserve 1: "},

		// What a set of custodians must be is the policy's to say, when it is signed.
		"a threshold of one":          {with(append([]string{"--threshold", "1"}, two...)...), 1, "the threshold is at least 2"},
		"a threshold of half":         {with(append([]string{"--threshold", "2", "--custodian", c("c3", "site-3"), "--custodian", c("r1", "site-4")}, two...)...), 1, "custody of 2 of 4: the threshold is more than half the custodians (at least 3 of 4)"},
		"two custodians in one place": {with("--threshold", "2", "--custodian", c("c1", "site-1"), "--custodian", c("c2", "site-1")), 1, `stand in the place "site-1"`},
		"one machine twice":           {with("--threshold", "2", "--custodian", c("c1", "site-1"), "--custodian", named(ids["c1"], "https://other.example", "site-2")), 1, "custodian 2 has the signing key ID of custodian 1"},
		"a place in capitals":         {with("--threshold", "2", "--custodian", c("c1", "Site-1"), "--custodian", c("c2", "site-2")), 1, `place "Site-1"`},
		"plain http to a custodian":   {with("--threshold", "2", "--custodian", named(ids["c1"], "http://c1.example", "site-1"), "--custodian", c("c2", "site-2")), 1, "https required"},
	} {
		t.Run(name, func(t *testing.T) {
			out := filepath.Join(dir, "refused.json")
			code, _, stderr := runCmd(failoverRun, replace(tc.args, policy, out)...)
			require.Equal(t, tc.code, code, stderr)
			require.Contains(t, stderr, tc.want)
			_, err := os.Stat(out)
			require.True(t, os.IsNotExist(err), "a refused policy is not written")
		})
	}
}
