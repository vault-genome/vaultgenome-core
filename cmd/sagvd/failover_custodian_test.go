// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sharekeys"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/replace"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
	"github.com/vault-genome/vaultgenome-core/test/porttest"
)

// freeAddr is a loopback address nothing listens at, of a port this test
// binary holds: no other test takes it while the binary lives (porttest).
func freeAddr(t *testing.T) string {
	t.Helper()
	return porttest.Addr(t)
}

// asCustodianHost makes this authority a custodian's host: a directory
// for its keys and an address to answer the sentinel at.
func (f *failoverFixture) asCustodianHost(t *testing.T) string {
	t.Helper()
	addr := freeAddr(t)
	f.cfg.CrossCloud.Custody = CustodianHostConfig{KeysDir: filepath.Join(f.dir, "share-keys"), ListenAddress: addr}
	f.write(t, "sagvd.json")
	return addr
}

// mine makes the policy's custodian with the given index this authority
// as it is: its escrow key, the key it signs under, and the simulated TEE
// it attests with.
func (f *failoverFixture) mine(t *testing.T, index int) func(c *failover.Custody) {
	t.Helper()
	as := f.asCustodian(t, index, f.cfg.Keys.AuthoritySigning.KeyID)
	mat, err := LoadMaterials(f.cfg, shared_time.NewSystemClock())
	require.NoError(t, err)
	defer func() { mat.Store.Zeroize(); _ = mat.Close() }()
	chip, ok := mat.Producer.(*tee.Simulated)
	require.True(t, ok)
	return func(c *failover.Custody) {
		as(c)
		m := &c.Custodians[index-1]
		m.SigningPublicKey, m.SigningAlg = mat.AuthoritySigningPublicKey, ""
		m.Measurements, m.AttestorPublicKey = []string{hex.EncodeToString(chip.Measurement())}, chip.PublicKey()
	}
}

// readPolicy reads a policy the fixture's operator signed.
func (f *failoverFixture) readPolicy(t *testing.T, path string) failover.Policy {
	t.Helper()
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	p, err := failover.Parse(raw, f.operator.Public(), "operator-test")
	require.NoError(t, err)
	return p
}

// ask asks a custodian for its word until it has one.
func ask(t *testing.T, client *http.Client, url string) []byte {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for {
		resp, err := client.Get(url + sentinel.WordPath)
		if err == nil {
			raw, rerr := io.ReadAll(resp.Body)
			_ = resp.Body.Close()
			if resp.StatusCode == http.StatusOK && rerr == nil {
				require.Equal(t, "application/json", resp.Header.Get("Content-Type"))
				return raw
			}
		}
		if time.Now().After(deadline) {
			t.Fatalf("the custodian at %s gave no word: %v", url, err)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// mirror keeps to a copy of the outbox at from, as what replicates a
// primary's outbox to a custodian does: every file as it stands, written
// under another name and renamed, until the test ends. What it cannot
// read or write at one pass it comes back to at the next.
func mirror(t *testing.T, from, to string) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	t.Cleanup(func() { cancel(); <-done })
	go func() {
		defer close(done)
		for {
			entries, _ := os.ReadDir(from)
			for _, e := range entries {
				name := e.Name()
				if e.IsDir() || name[0] == '.' {
					continue
				}
				raw, err := os.ReadFile(filepath.Join(from, name))
				if err != nil {
					continue
				}
				if was, err := os.ReadFile(filepath.Join(to, name)); err == nil && bytes.Equal(was, raw) {
					continue
				}
				part := filepath.Join(to, "."+name+".part")
				if os.WriteFile(part, raw, 0o644) == nil {
					_ = os.Rename(part, filepath.Join(to, name))
				}
			}
			select {
			case <-ctx.Done():
				return
			case <-time.After(5 * time.Millisecond):
			}
		}
	}()
}

// Under a policy that names this authority one of its custodians, the
// command watches as that custodian and answers the sentinel: its word,
// signed under its key and quoted by its chip, names the key of its next
// share — a key made here and sealed in the directory of its keys.
func TestFailoverCmd_ACustodianAnswersForItsWord(t *testing.T) {
	f := newFailoverFixture(t)
	addr := f.asCustodianHost(t)
	policy := f.custodyPolicyWith(t, "failover-custody-mine.json", f.mine(t, 2))
	pol := f.readPolicy(t, policy)
	report := filepath.Join(f.dir, "report.json")
	run := func() ([]byte, int) {
		ctx, cancel := context.WithCancel(context.Background())
		type result struct {
			code int
			err  error
		}
		done := make(chan result, 1)
		go func() {
			code, err := runFailoverCmd(ctx, []string{"-config", f.cfgPath, "-policy", policy, "-outbox", f.outbox, "-poll", "20ms", "-report", report})
			done <- result{code, err}
		}()
		raw := ask(t, http.DefaultClient, "http://"+addr)
		// Another path is none of its business.
		resp, err := http.Get("http://" + addr + "/v1/crosscloud/custody")
		require.NoError(t, err)
		_ = resp.Body.Close()
		require.Equal(t, http.StatusNotFound, resp.StatusCode)
		resp, err = http.Post("http://"+addr+sentinel.WordPath, "application/json", bytes.NewReader([]byte("{}")))
		require.NoError(t, err)
		_ = resp.Body.Close()
		require.Equal(t, http.StatusMethodNotAllowed, resp.StatusCode)
		cancel()
		res := <-done
		require.NoError(t, res.err)
		return raw, res.code
	}
	raw, code := run()
	require.Equal(t, failoverExitRestored, code)

	verifiers, err := pol.CustodianVerifiers(func(kind tee.Provider) *tee.VerifierSpec { return &tee.VerifierSpec{Provider: kind} })
	require.NoError(t, err)
	_, sid := pol.Sentinel()
	check, err := pol.WordCheck(pol.Custody.Custodians[1], sid, verifiers)
	require.NoError(t, err)
	w, next, err := sentinel.ParseWord(raw, check)
	require.NoError(t, err)
	require.EqualValues(t, 2, w.Index)
	require.EqualValues(t, 1, w.Seq)
	require.Empty(t, w.Held)
	standing, err := pol.Custody.Custodians[1].EscrowKey()
	require.NoError(t, err)
	require.False(t, next.Equal(standing), "the word offers a key of its own, not the escrow key of the policy")
	sealed, err := os.ReadFile(filepath.Join(f.cfg.CrossCloud.Custody.KeysDir, "key-000001.json"))
	require.NoError(t, err)
	require.True(t, escrow.IsSealed(sealed))
	info, err := os.Stat(f.cfg.CrossCloud.Custody.KeysDir)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o700), info.Mode().Perm())

	var out failoverOutput
	rep, err := os.ReadFile(report)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(rep, &out))
	require.Equal(t, "stopped", out.Status)

	// Started again it offers the same key — no share was dealt to it —
	// under the next number.
	raw, _ = run()
	again, nextAgain, err := sentinel.ParseWord(raw, check)
	require.NoError(t, err)
	require.EqualValues(t, 2, again.Seq)
	require.True(t, nextAgain.Equal(next))
}

// A custodian among custodians in other clouds: this authority is the
// policy's custodian 2, custodian 1 stands on EC2 and custodian 3 on
// Azure. With a registry that has an entry of each of their kinds — the
// VLEK chain for EC2, the chain and the boot the vTPM measures for Azure —
// it builds a verifier for each word it will have to check, starts, and
// answers for its own. Without the entry of one of them it says, before
// it watches, whose report it could not verify.
func TestFailoverCmd_ACustodianAmongCustodiansInOtherClouds(t *testing.T) {
	f := newFailoverFixture(t)
	addr := f.asCustodianHost(t)
	mine := f.mine(t, 2)
	policy := f.custodyPolicyWith(t, "failover-custody-clouds.json", func(c *failover.Custody) {
		mine(c)
		for i, kind := range map[int]tee.Provider{0: tee.ProviderAWSSEVSNP, 2: tee.ProviderAzureSEVSNP} {
			c.Custodians[i].Kind, c.Custodians[i].AttestorPublicKey = string(kind), nil
			c.Custodians[i].Measurements = []string{hex.EncodeToString(bytes.Repeat([]byte{byte(0x61 + i)}, 48))}
		}
	})
	testdata := func(parts ...string) string {
		path, err := filepath.Abs(filepath.Join(append([]string{"..", "..", "internal", "shared", "tee", "testdata"}, parts...)...))
		require.NoError(t, err)
		return path
	}
	raw, err := os.ReadFile(f.cfg.CrossCloud.VerifierRegistryPath)
	require.NoError(t, err)
	var standbyOnly tee.RegistryFile
	require.NoError(t, json.Unmarshal(raw, &standbyOnly))
	expected := hex.EncodeToString(bytes.Repeat([]byte{0x11}, 48))
	aws := tee.RegistryEntry{Provider: string(tee.ProviderAWSSEVSNP), ExpectedMeasurementHex: expected,
		AMDCertChainPath: testdata("aws-sev-snp", "20261029T155800Z", "host-a", "kds", "vlek-Milan-cert_chain.pem"), CSPIDs: []string{"CN=cc-us-east-2.amazonaws.com"}}
	azure := tee.RegistryEntry{Provider: string(tee.ProviderAzureSEVSNP), ExpectedMeasurementHex: expected,
		AMDCertChainPath: testdata("amd", "kds-Milan-cert_chain.pem"), VCEKCacheDir: f.dir, PCRDigests: []string{hex.EncodeToString(bytes.Repeat([]byte{0x5a}, 32))}}
	registry := func(name string, entries ...tee.RegistryEntry) {
		out, err := json.Marshal(tee.RegistryFile{Verifiers: append(append([]tee.RegistryEntry(nil), standbyOnly.Verifiers...), entries...)})
		require.NoError(t, err)
		f.cfg.CrossCloud.VerifierRegistryPath = writeFile(t, f.dir, name, out)
		f.write(t, "sagvd.json")
	}

	registry("registry-ec2-only.json", aws)
	_, err = runFailoverCmd(context.Background(), []string{"-config", f.cfgPath, "-policy", policy, "-outbox", f.outbox, "-poll", "20ms"})
	require.ErrorContains(t, err, "the policy pins a azure-sev-snp custodian 3, and nothing was given to verify a azure-sev-snp report with")

	registry("registry-three-clouds.json", aws, azure)
	ctx, cancel := context.WithCancel(context.Background())
	type result struct {
		code int
		err  error
	}
	done := make(chan result, 1)
	go func() {
		code, err := runFailoverCmd(ctx, []string{"-config", f.cfgPath, "-policy", policy, "-outbox", f.outbox, "-poll", "20ms"})
		done <- result{code, err}
	}()
	word := ask(t, http.DefaultClient, "http://"+addr)
	cancel()
	res := <-done
	require.NoError(t, res.err)
	require.Equal(t, failoverExitRestored, res.code)

	// Its word is its own: verified as the policy's custodian 2 by whoever
	// holds the same registry.
	pol := f.readPolicy(t, policy)
	specs, err := tee.LoadRegistrySpecs(f.cfg.CrossCloud.VerifierRegistryPath, true)
	require.NoError(t, err)
	verifiers, err := pol.CustodianVerifiers(tee.Anchors(specs))
	require.NoError(t, err)
	require.Len(t, verifiers, 3)
	_, sid := pol.Sentinel()
	check, err := pol.WordCheck(pol.Custody.Custodians[1], sid, verifiers)
	require.NoError(t, err)
	w, _, err := sentinel.ParseWord(word, check)
	require.NoError(t, err)
	require.EqualValues(t, 2, w.Index)
}

// The custodian answers under the certificate its configuration names,
// when it names one.
func TestFailoverCmd_ACustodianAnswersUnderItsCertificate(t *testing.T) {
	f := newFailoverFixture(t)
	addr := f.asCustodianHost(t)
	certPath, keyPath, pool := loopbackCertificate(t, f.dir)
	f.cfg.CrossCloud.Custody.TLS = TLSConfig{Enabled: true, ServerCert: certPath, ServerKey: keyPath}
	f.write(t, "sagvd.json")
	policy := f.custodyPolicyWith(t, "failover-custody-mine.json", f.mine(t, 1))
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		_, err := runFailoverCmd(ctx, []string{"-config", f.cfgPath, "-policy", policy, "-outbox", f.outbox, "-poll", "20ms"})
		done <- err
	}()
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS13}}}
	raw := ask(t, client, "https://"+addr)
	require.Contains(t, string(raw), sentinel.WordSchema)
	cancel()
	require.NoError(t, <-done)
	require.Contains(t, keyFileNames(f.cfg), "crosscloud.custody.tls.server_key")
}

func keyFileNames(cfg Config) []string {
	var names []string
	for _, k := range keyFiles(cfg) {
		names = append(names, k.name)
	}
	return names
}

// loopbackCertificate writes a self-signed certificate for 127.0.0.1 and
// its key, and returns their paths and a pool that trusts it.
func loopbackCertificate(t *testing.T, dir string) (certPath, keyPath string, pool *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "custodian"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	keyDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	certPath, keyPath = filepath.Join(dir, "custodian.crt"), filepath.Join(dir, "custodian.key")
	require.NoError(t, os.WriteFile(certPath, certPEM, 0o644))
	require.NoError(t, os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600))
	pool = x509.NewCertPool()
	require.True(t, pool.AppendCertsFromPEM(certPEM))
	return certPath, keyPath, pool
}

// What a custodian's host is not started on.
func TestFailoverCmd_ACustodiansHostRefusals(t *testing.T) {
	f := newFailoverFixture(t)
	mine := f.mine(t, 2)
	policy := f.custodyPolicyWith(t, "failover-custody-mine.json", mine)
	start := func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		_, err := runFailoverCmd(ctx, []string{"-config", f.cfgPath, "-policy", policy, "-outbox", f.outbox, "-poll", "20ms"})
		return err
	}
	// No keys of its own, nowhere to answer.
	require.ErrorContains(t, start(), "crosscloud.custody.keys_dir and crosscloud.custody.listen_address required")

	addr := f.asCustodianHost(t)
	// A directory of keys other users can read.
	require.NoError(t, os.Mkdir(f.cfg.CrossCloud.Custody.KeysDir, 0o755))
	require.ErrorContains(t, start(), "is open to other users")
	require.NoError(t, os.Chmod(f.cfg.CrossCloud.Custody.KeysDir, 0o700))

	// An address that is taken.
	ln, err := net.Listen("tcp", addr)
	require.NoError(t, err)
	require.ErrorContains(t, start(), "crosscloud.custody.listen_address")
	require.NoError(t, ln.Close())

	// A certificate that is not there, a key that is not its key.
	certPath, keyPath, _ := loopbackCertificate(t, f.dir)
	f.cfg.CrossCloud.Custody.TLS = TLSConfig{Enabled: true, ServerCert: filepath.Join(f.dir, "absent.crt"), ServerKey: keyPath}
	f.write(t, "sagvd.json")
	require.ErrorContains(t, start(), "crosscloud.custody.tls.server_cert")
	f.cfg.CrossCloud.Custody.TLS = TLSConfig{Enabled: true, ServerCert: certPath, ServerKey: filepath.Join(f.dir, "absent.key")}
	f.write(t, "sagvd.json")
	require.ErrorContains(t, start(), "crosscloud.custody.tls.server_key")
	f.cfg.CrossCloud.Custody.TLS = TLSConfig{Enabled: true, ServerCert: certPath, ServerKey: writeFile(t, f.dir, "other.key", []byte("not a key"))}
	f.write(t, "sagvd.json")
	require.ErrorContains(t, start(), "crosscloud.custody.tls")
	f.cfg.CrossCloud.Custody.TLS = TLSConfig{}
	f.write(t, "sagvd.json")

	// A custodian of a TEE this authority's registry verifies nothing of.
	policy = f.custodyPolicyWith(t, "failover-custody-sev.json", func(c *failover.Custody) {
		mine(c)
		c.Custodians[2].Kind, c.Custodians[2].AttestorPublicKey = string(tee.ProviderGCPSEVSNP), nil
		c.Custodians[2].Measurements = []string{hex.EncodeToString(bytes.Repeat([]byte{0x33}, 48))}
	})
	require.ErrorContains(t, start(), "this authority's verifier registry needs an entry of each custodian's TEE kind")

	// A verifier registry that cannot be read.
	policy = f.custodyPolicyWith(t, "failover-custody-mine.json", mine)
	registry := f.cfg.CrossCloud.VerifierRegistryPath
	require.NoError(t, os.Rename(registry, registry+".away"))
	require.ErrorContains(t, start(), "verifier_registry_path")
	require.NoError(t, os.Rename(registry+".away", registry))

	// The policy names another signing key for this host than the one it
	// signs under: the keeper is not started.
	policy = f.custodyPolicyWith(t, "failover-custody-other-key.json", func(c *failover.Custody) {
		mine(c)
		c.Custodians[1].SigningPublicKey = bytes.Repeat([]byte{0x09}, 32)
	})
	require.ErrorContains(t, start(), "another signing key")
}

// A custodian holds no copy of its escrow key's private half besides its
// store: the store opens the key from its file when a share needs it, and
// the copy LoadMaterials opened — the proof that the key opens on this
// TEE — is cleared once the custodian's keys are open. So when the store
// destroys the key, nothing of it is left in the process; the host keeps
// the key's public half, which the policy names it by (finding A9-6).
func TestCustodianKeys_HoldNoCopyOfTheEscrowKey(t *testing.T) {
	f := newFailoverFixture(t)
	policyPath := f.custodyPolicyWith(t, "failover-custody-mine.json", f.mine(t, 2))
	f.asCustodianHost(t)
	clock := shared_time.NewSystemClock()
	pol := f.readPolicy(t, policyPath)
	mat, err := LoadMaterials(f.cfg, clock)
	require.NoError(t, err)
	defer func() { mat.Store.Zeroize(); _ = mat.Close() }()
	opened := mat.Escrow
	require.NotNil(t, opened, "the key is opened at start: it opens on this TEE")
	public := mat.EscrowPublic

	keys, err := openCustodianKeys(f.cfg, mat, pol)
	require.NoError(t, err)
	require.True(t, mat.Escrow == nil, "a copy of the escrow key's private half beside the store")
	require.True(t, bytes.Count(opened.Bytes(), []byte{0}) == len(opened.Bytes()), "the copy opened at start is not cleared")
	require.True(t, mat.EscrowPublic.Equal(public))

	standing := keys.Keys.Standing()
	require.True(t, standing.Public.Equal(public))
	priv, err := keys.Keys.Private(standing.Tag)
	require.NoError(t, err, "the store opens the key while it holds it")
	priv.Clear()
	require.NoError(t, keys.Keys.Destroy(standing.Tag, clock.Now()))
	_, err = keys.Keys.Private(standing.Tag)
	require.ErrorIs(t, err, sharekeys.ErrDestroyed)
}

// What `sagvd failover` meets only on a host that is failing: a sealer
// that cannot be built, an audit log that does not open when the keeper
// reads it back, a listener that stops under the custodian.
func TestCustodianHost_AHostThatFails(t *testing.T) {
	f := newFailoverFixture(t)
	policyPath := f.custodyPolicyWith(t, "failover-custody-mine.json", f.mine(t, 2))
	f.asCustodianHost(t)
	clock := shared_time.NewSystemClock()
	pol := f.readPolicy(t, policyPath)
	mat, err := LoadMaterials(f.cfg, clock)
	require.NoError(t, err)
	defer func() { mat.Store.Zeroize(); _ = mat.Close() }()

	// No sealer, no key of the directory: said before anything is opened.
	sealer, mode := mat.sealer, mat.tee.Sealer
	mat.sealer, mat.tee.Sealer = nil, "both"
	_, err = openCustodianKeys(f.cfg, mat, pol)
	require.ErrorContains(t, err, "tee.sealer=both")
	mat.sealer, mat.tee.Sealer = sealer, mode

	keys, err := openCustodianKeys(f.cfg, mat, pol)
	require.NoError(t, err)
	var logged bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logged, nil))

	// The keeper reads its audit log back when it starts: a log that does
	// not open is no keeper, and no listener.
	broken := f.cfg
	broken.CrossCloud.AuditLogPath = filepath.Join(f.dir, "absent", "xcc-audit.db")
	_, err = startCustodian(broken, clock, mat, pol, keys, f.outbox, nil, time.Second, logger)
	require.ErrorContains(t, err, "absent")
	ln, err := net.Listen("tcp", f.cfg.CrossCloud.Custody.ListenAddress)
	require.NoError(t, err, "the address was taken though the keeper did not start")
	require.NoError(t, ln.Close())

	// What the keeper asks the standby with, and the operator's stop it
	// destroys nothing under, are held to the configuration before it
	// starts: the verifier registry, a verifier for the standby's TEE, the
	// transport to the standby, the profile the stop list is verified
	// under.
	noRegistry, noTransport, noProfile, otherStandby := f.cfg, f.cfg, f.cfg, pol
	// And the operator's stop list is read before the host is anything: a
	// custodian does not start on a list it cannot verify.
	noStop := f.cfg
	noStop.CrossCloud.OperatorStop.ListPath = filepath.Join(f.dir, "absent-stop.json")
	noRegistry.CrossCloud.VerifierRegistryPath = filepath.Join(f.dir, "absent-registry.json")
	noTransport.CrossCloud.TransportTLS = TLSClientConfig{Enabled: true, ClientCert: filepath.Join(f.dir, "absent.crt"), ClientKey: filepath.Join(f.dir, "absent.key"), CABundle: filepath.Join(f.dir, "absent-ca.crt")}
	noProfile.Crypto.Profile = "no-such-profile"
	otherStandby.Standby.Kind = string(tee.ProviderGCPSEVSNP)
	for name, tc := range map[string]struct {
		cfg  Config
		pol  failover.Policy
		want string
	}{
		"no verifier registry":        {noRegistry, pol, "verifier_registry_path"},
		"no verifier for the standby": {f.cfg, otherStandby, "this authority has no verifier for it"},
		"no transport to the standby": {noTransport, pol, "load mTLS client cert/key"},
		"no such profile":             {noProfile, pol, "failover: crypto"},
		"no stop list":                {noStop, pol, "failover: crosscloud.operator_stop: sagvd: operator_stop: list_path"},
	} {
		_, err = startCustodian(tc.cfg, clock, mat, tc.pol, keys, f.outbox, nil, time.Second, logger)
		require.ErrorContains(t, err, tc.want, name)
	}

	// The operator's stop is read anew each time it is asked: a stop
	// issued while the custodian runs counts, and a list that does not
	// read is an error, not "no stop".
	sigPol, err := f.cfg.Crypto.SignaturePolicy()
	require.NoError(t, err)
	read, _, err := newOperatorStopSource(f.cfg.CrossCloud.OperatorStop, sigPol)
	require.NoError(t, err)
	stops := failover.StopList(read)
	stopped, _, _, err := stops.Denies(tee.ProviderSimulated, nil)
	require.NoError(t, err)
	require.False(t, stopped)
	writeStopList(t, f.cfg.CrossCloud.OperatorStop.ListPath, f.operator, revocation.List{Serial: 2, StopAll: true, Reason: "an intrusion is being looked into"})
	stopped, why, _, err := stops.Denies(tee.ProviderSimulated, nil)
	require.NoError(t, err)
	require.True(t, stopped)
	require.Contains(t, why, "an intrusion is being looked into")
	require.NoError(t, os.WriteFile(f.cfg.CrossCloud.OperatorStop.ListPath, []byte("{"), 0o644))
	_, _, _, err = stops.Denies(tee.ProviderSimulated, nil)
	require.Error(t, err)
	writeStopList(t, f.cfg.CrossCloud.OperatorStop.ListPath, f.operator, revocation.List{Serial: 3})

	// A listener that stops under the custodian is said, once.
	host, err := startCustodian(f.cfg, clock, mat, pol, keys, f.outbox, nil, time.Second, logger)
	require.NoError(t, err)
	require.Equal(t, f.cfg.CrossCloud.Custody.ListenAddress, host.Addr())
	require.NoError(t, host.ln.Close())
	<-host.served
	require.Contains(t, logged.String(), "the custodian's listener stopped")
	host.Close()
}

// A custodian's host has one reader of the operator's stop list for
// everything it does by it (ADR 0042, decisions 8 and 10): the stop under
// which its keepers destroy nothing, the stop of everything that halts the
// rounds of its re-dealings, and the removals its hearing holds a custodian
// lost on. Each reads the list as it stands, and the reader remembers the
// newest list it gave to any of them: once one of the three has gone by a
// list, an earlier one put back in its place is refused to the other two,
// which never read the newer one themselves, and the list that follows is
// taken by all.
func TestCustodianHost_HasOneReaderOfTheStopList(t *testing.T) {
	f := newFailoverFixture(t)
	policyPath := f.custodyPolicyWith(t, "failover-custody-mine.json", f.mine(t, 2))
	f.asCustodianHost(t)
	clock := shared_time.NewSystemClock()
	pol := f.readPolicy(t, policyPath)
	mat, err := LoadMaterials(f.cfg, clock)
	require.NoError(t, err)
	defer func() { mat.Store.Zeroize(); _ = mat.Close() }()
	keys, err := openCustodianKeys(f.cfg, mat, pol)
	require.NoError(t, err)
	path := f.cfg.CrossCloud.OperatorStop.ListPath
	removal := revocation.Removal{PolicySerial: pol.Serial, PolicySHA256: hex.EncodeToString(pol.Digest()), Place: 3, SigningKeyID: "authority-3"}
	list := func(serial uint64, stop bool) {
		t.Helper()
		l := revocation.List{Serial: serial}
		if stop {
			l.StopAll, l.Reason, l.RemovedCustodians = true, "an intrusion is being looked into", []revocation.Removal{removal}
		}
		writeStopList(t, path, f.operator, l)
	}
	// What each of the three says of the list: its serial where it gives
	// one, whether the operator's stop stands by it, and whom it removes.
	type said struct {
		stopped bool
		removed int
	}
	const keeper, rounds, heard = "its keepers", "the rounds of its re-dealings", "its hearing"
	readers := func(h *custodianHost) map[string]func() (said, error) {
		return map[string]func() (said, error){
			keeper: func() (said, error) {
				stopped, _, _, err := h.keeperConfig().Stop.Denies(tee.ProviderSimulated, nil)
				return said{stopped: stopped, removed: -1}, err
			},
			rounds: func() (said, error) {
				stopped, _, err := h.stopsAll()
				return said{stopped: stopped, removed: -1}, err
			},
			heard: func() (said, error) {
				r, err := h.removals()
				return said{stopped: r.Serial == 6, removed: len(r.Of)}, err
			},
		}
	}
	for _, first := range []string{keeper, rounds, heard} {
		list(5, false)
		h, err := newCustodianHost(f.cfg, clock, mat, pol, keys, slog.New(slog.NewJSONHandler(io.Discard, nil)))
		require.NoError(t, err)
		read := readers(h)
		for name, r := range read {
			got, err := r()
			require.NoError(t, err, name)
			require.False(t, got.stopped, name)
			require.LessOrEqual(t, got.removed, 0, name)
		}
		// The operator stops everything and removes custodian 3: one of the
		// three reads it.
		list(6, true)
		got, err := read[first]()
		require.NoError(t, err, first)
		require.True(t, got.stopped, first)
		if first == heard {
			require.Equal(t, 1, got.removed)
		}
		// The list before is put back: nobody takes it — the two that never
		// read the newer one no more than the one that did.
		list(5, false)
		for name, r := range read {
			_, err := r()
			require.ErrorContains(t, err, "list serial 5 is older than serial 6 already consulted (rollback refused)", "%s, after %s read the newer list", name, first)
		}
		// The next list is taken by all.
		list(7, false)
		for name, r := range read {
			got, err := r()
			require.NoError(t, err, name)
			require.False(t, got.stopped, name)
		}
	}
}

// A custodian's escrow key that it has destroyed is still the key the
// policy names it by: the host loads, says so, and prints its identity;
// and one release authority, which opens every envelope with that key,
// does not start on it.
func TestEscrowKey_DestroyedByACustodian(t *testing.T) {
	f := newFailoverFixture(t)
	clock := shared_time.NewSystemClock()
	mat, err := LoadMaterials(f.cfg, clock)
	require.NoError(t, err)
	public := mat.EscrowPublic
	require.True(t, public.Equal(mat.Escrow.PublicKey()))
	// At startup the key is named, and a key kept in the clear is said.
	said := func(m *materials) string {
		var logged bytes.Buffer
		logEscrowKey(slog.New(slog.NewJSONHandler(&logged, nil)), m)
		return logged.String()
	}
	require.Contains(t, said(mat), "sagvd escrow key identity")
	require.Contains(t, said(mat), escrow.KeyTag(public))
	require.Contains(t, said(&materials{Escrow: mat.Escrow, EscrowPublic: public, EscrowSource: escrowSourcePlaintext}), "PLAINTEXT ESCROW KEY")
	require.Empty(t, said(&materials{}))
	sealer, err := mat.TEESealer()
	require.NoError(t, err)
	store, err := sharekeys.Open(filepath.Join(f.dir, "share-keys"), sharekeys.Sealing{Sealer: sealer, Provider: mat.Provider, Measurement: mat.Producer.Measurement()}, f.cfg.CrossCloud.KeyEscrowPath)
	require.NoError(t, err)
	require.NoError(t, store.Destroy(store.Standing().Tag, time.Now()))
	mat.Store.Zeroize()
	require.NoError(t, mat.Close())

	mat, err = LoadMaterials(f.cfg, clock)
	require.NoError(t, err)
	defer func() { mat.Store.Zeroize(); _ = mat.Close() }()
	require.Nil(t, mat.Escrow)
	require.Equal(t, escrowSourceDestroyed, mat.EscrowSource)
	require.True(t, mat.EscrowPublic.Equal(public))

	var out bytes.Buffer
	require.NoError(t, runIdentityCmd([]string{"-config", f.cfgPath}, &out))
	var id struct {
		Tag     string `json:"key_escrow_tag"`
		Storage string `json:"key_escrow_storage"`
		PEM     string `json:"key_escrow_public_key_pem"`
	}
	require.NoError(t, json.Unmarshal(out.Bytes(), &id))
	require.Equal(t, escrow.KeyTag(public), id.Tag)
	require.Equal(t, escrowSourceDestroyed, id.Storage)
	require.NotEmpty(t, id.PEM)

	// One release authority has nothing to open envelopes with.
	one := f.policy(t, string(tee.ProviderSimulated), f.operator)
	_, err = runFailoverCmd(context.Background(), []string{"-config", f.cfgPath, "-policy", one, "-outbox", f.outbox})
	require.ErrorContains(t, err, "the escrow key at crosscloud.key_escrow_path is destroyed")

	// Whatever else opened envelopes with that key says that it is
	// destroyed, and not that the host has none: the daemon at startup, a
	// release by hand, a gate job.
	require.Contains(t, said(mat), "ESCROW KEY DESTROYED")
	require.Contains(t, said(mat), escrow.KeyTag(public))
	err = runCrossCloudRestoreCmd([]string{"-config", f.cfgPath, "-decision-id", "dec-1", "-destination-kind", "simulated",
		"-destination-endpoint", "https://standby.example:8443", "-key-escrow", filepath.Join(f.dir, "any.escrow")})
	require.ErrorContains(t, err, "the escrow key at crosscloud.key_escrow_path is destroyed")
	bundles := t.TempDir()
	_, pubPath := escrowKeyPair(t, t.TempDir())
	sealed := sealTestGenome(t, bundles, genomeOptions{name: "esc", escrowPub: pubPath})
	jobsCfg := DefaultConfig()
	jobsCfg.Genome.BundleDir = bundles
	_, err = newGenomeJobs(jobsCfg, clock, mat.Escrow, mat.EscrowSource == escrowSourceDestroyed).inspect(genomeRef{Bundle: sealed.Bundle})
	require.Equal(t, CodeGenomeNotFound, shared_errors.CodeOf(err))
	require.ErrorContains(t, err, "this authority's escrow key is destroyed")

	// A record that does not read is said.
	require.NoError(t, os.WriteFile(f.cfg.CrossCloud.KeyEscrowPath, []byte(`{"schema":"`+sharekeys.DestroyedSchema+`"}`), 0o600))
	_, err = LoadMaterials(f.cfg, clock)
	require.ErrorContains(t, err, "key_escrow_path")
	require.ErrorContains(t, runIdentityCmd([]string{"-config", f.cfgPath}, &out), "key_escrow_path")
}

// The custodian's section of the configuration.
func TestValidate_CustodianHost(t *testing.T) {
	f := newFailoverFixture(t)
	for name, tc := range map[string]struct {
		edit func(c *Config)
		want string
	}{
		"keys and no address":    {func(c *Config) { c.CrossCloud.Custody = CustodianHostConfig{KeysDir: "/var/lib/vg/keys"} }, "keys_dir and listen_address go together"},
		"an address and no keys": {func(c *Config) { c.CrossCloud.Custody = CustodianHostConfig{ListenAddress: "127.0.0.1:9445"} }, "keys_dir and listen_address go together"},
		"TLS and nothing else":   {func(c *Config) { c.CrossCloud.Custody = CustodianHostConfig{TLS: TLSConfig{Enabled: true}} }, "keys_dir and listen_address go together"},
		"no escrow key": {func(c *Config) {
			c.CrossCloud.KeyEscrowPath = ""
			c.CrossCloud.Custody = CustodianHostConfig{KeysDir: "k", ListenAddress: "127.0.0.1:9445"}
		}, "crosscloud.custody needs crosscloud.key_escrow_path"},
		"an address that is none": {func(c *Config) { c.CrossCloud.Custody = CustodianHostConfig{KeysDir: "k", ListenAddress: "custodian"} }, `crosscloud.custody.listen_address "custodian" invalid`},
		"off loopback without TLS": {func(c *Config) {
			c.CrossCloud.Custody = CustodianHostConfig{KeysDir: "k", ListenAddress: "0.0.0.0:9445"}
		}, "crosscloud.custody.tls.enabled=true required"},
		"TLS without a certificate": {func(c *Config) {
			c.CrossCloud.Custody = CustodianHostConfig{KeysDir: "k", ListenAddress: "0.0.0.0:9445", TLS: TLSConfig{Enabled: true, ServerKey: "k.pem"}}
		}, "crosscloud.custody.tls.server_cert and server_key required"},
		"TLS without a key": {func(c *Config) {
			c.CrossCloud.Custody = CustodianHostConfig{KeysDir: "k", ListenAddress: "0.0.0.0:9445", TLS: TLSConfig{Enabled: true, ServerCert: "c.pem"}}
		}, "crosscloud.custody.tls.server_cert and server_key required"},
	} {
		cfg := f.cfg
		tc.edit(&cfg)
		require.ErrorContains(t, cfg.Validate(), tc.want, name)
	}
	good := f.cfg
	good.CrossCloud.Custody = CustodianHostConfig{KeysDir: "k", ListenAddress: "0.0.0.0:9445", TLS: TLSConfig{Enabled: true, ServerCert: "c.pem", ServerKey: "k.pem"}}
	require.NoError(t, good.Validate())
	require.False(t, CustodianHostConfig{}.Set())
}

// A custodian's host from the sentinel's first generation to the
// primary's failure: it takes its share, records that on its own audit
// log and says so over HTTP; the sentinel, asking it, names what it holds
// in its heartbeat and deals its next share to the key of its word; and
// when the primary fails the custodian decides, on the record. The
// sentinel writes its own outbox and the custodian reads a copy of it, as
// it does of a primary elsewhere.
func TestFailoverCmd_ACustodianTakesItsSharesAndSaysSo(t *testing.T) {
	f := newFailoverFixture(t)
	addr := f.asCustodianHost(t)
	mine := f.mine(t, 2)
	policy := f.custodyPolicyWith(t, "failover-custody-mine.json", func(c *failover.Custody) {
		mine(c)
		c.Custodians[1].Endpoint = "http://" + addr
		c.DecisionSeconds = 1 // a decision of this drill lives a second
	})
	pol := f.readPolicy(t, policy)
	report := filepath.Join(f.dir, "report.json")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	type result struct {
		code int
		err  error
	}
	done := make(chan result, 1)
	go func() {
		code, err := runFailoverCmd(ctx, []string{"-config", f.cfgPath, "-policy", policy, "-outbox", f.outbox, "-poll", "20ms", "-report", report})
		done <- result{code, err}
	}()
	ask(t, http.DefaultClient, "http://"+addr)

	machines, err := pol.MachineVerifiers(func(kind tee.Provider) *tee.VerifierSpec { return &tee.VerifierSpec{Provider: kind} })
	require.NoError(t, err)
	custody, err := pol.SentinelCustody(machines)
	require.NoError(t, err)
	custody.Ask, custody.AskEvery, custody.AskTimeout, custody.Lineage = sentinel.HTTPWords{}, 10*time.Millisecond, 500*time.Millisecond, sentinel.HTTPLineage{}
	primaryOutbox := filepath.Join(f.dir, "primary-outbox")
	mirror(t, primaryOutbox, f.outbox)
	state := modelState(t, "weights v1")
	rec0, canary := sealing(t, sentinel.Config{Source: stateDir{state}, Outbox: primaryOutbox, Key: f.sentinel, Custody: custody}, 0)

	_, sid := pol.Sentinel()
	check, err := pol.WordCheck(pol.Custody.Custodians[1], sid, machines.In(pol.Custody.Custodians))
	require.NoError(t, err)
	holds := func(generation uint64) sentinel.Word {
		t.Helper()
		for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			w, _, err := sentinel.ParseWord(ask(t, http.DefaultClient, "http://"+addr), check)
			require.NoError(t, err)
			if newest, ok := w.Newest(); ok && newest.Generation >= generation {
				return w
			}
			require.True(t, time.Now().Before(deadline), "the custodian never said it holds generation %d", generation)
		}
	}
	w := holds(0)
	require.Equal(t, rec0.KeyID, w.Held[0].KeyID)
	require.Equal(t, rec0.Custody.Commitments.ID(), w.Held[0].Sharing)

	// The sentinel's heartbeat names it.
	for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		h, _, err := sentinel.ReadHeartbeat(f.outbox, f.sentinel.Public())
		if err == nil && h.Custody != nil && h.Custody.Holders[1].Held != nil {
			require.Zero(t, h.Custody.Holders[0].Word, "custodian one never answered")
			break
		}
		require.True(t, time.Now().Before(deadline), "the heartbeat never named what custodian two holds")
	}

	// The next generation's share goes to a key of the custodian's word.
	// And a pass that fails is said and tried again: while the custodian's
	// copy of the outbox cannot be listed it reads no new record, and
	// takes no share; once it can be, it takes it. A file of the copy is
	// still read and written by its name, so the copy goes on being kept;
	// and the sentinel, at its own outbox, is not touched by any of it.
	closed := os.Geteuid() != 0
	if closed {
		require.NoError(t, os.Chmod(f.outbox, 0o300))
		t.Cleanup(func() { _ = os.Chmod(f.outbox, 0o755) })
	}
	require.NoError(t, os.WriteFile(filepath.Join(state, "adapter.safetensors"), []byte("weights v2"), 0o644))
	var rec1 sentinel.SealRecord
	for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if rec1, _, err = sentinel.ReadRecord(f.outbox, 1, f.sentinel.Public()); err == nil {
			break
		}
		require.True(t, time.Now().Before(deadline), "generation 1 was not sealed")
	}
	standing, err := pol.Custody.Custodians[1].EscrowKey()
	require.NoError(t, err)
	require.NotEqual(t, escrow.KeyTag(standing), rec1.Custody.Custodians[1].EscrowKey)
	if closed {
		for deadline := time.Now().Add(15 * time.Second); ; time.Sleep(10 * time.Millisecond) {
			h, _, err := sentinel.ReadHeartbeat(f.outbox, f.sentinel.Public())
			if err == nil && h.Last != nil && h.Last.Generation == 1 {
				break
			}
			require.True(t, time.Now().Before(deadline), "the heartbeat in the custodian's copy never named generation 1")
		}
		time.Sleep(200 * time.Millisecond) // ten looks of the custodian's
		w, _, err := sentinel.ParseWord(ask(t, http.DefaultClient, "http://"+addr), check)
		require.NoError(t, err)
		newest, ok := w.Newest()
		require.True(t, ok)
		require.EqualValues(t, 0, newest.Generation, "the custodian took a share from a copy of the outbox it could not list")
		require.NoError(t, os.Chmod(f.outbox, 0o755))
	}
	holds(1)

	// The primary fails: its sentinel's wire is touched, and it says so.
	// The custodian decides on that report — not on the silence after it —
	// and goes to the standby, which is not there. Its decision runs out
	// its life, a second under this policy, and is closed on the record;
	// the custodian is one still, and the command does not end (ADR 0042,
	// decision 5).
	// Someone has just connected to the custodian's listener and said
	// nothing yet: the decision does not wait for that connection either.
	silent, err := net.Dial("tcp", addr)
	require.NoError(t, err)
	t.Cleanup(func() { _ = silent.Close() })
	require.NoError(t, os.WriteFile(canary, []byte("read by an intruder"), 0o600))
	out := notCompleted(t, report, 30*time.Second, "the custodian did not decide on the sentinel's report: the heartbeat's timeout of this policy is 60 s")
	select {
	case res := <-done:
		t.Fatalf("the command ended with its decision closed: %d, %v", res.code, res.err)
	default:
	}
	cancel()
	<-done
	require.EqualValues(t, failover.TriggerCompromise, out.Trigger.Kind)
	require.Less(t, out.Decision.DecidedAt.Sub(out.Trigger.At), time.Second, "the decision waited after the sentinel's report")
	xcc, err := LoadCrossCloudMaterials(f.cfg, shared_time.NewSystemClock())
	require.NoError(t, err)
	kinds := map[audit_event.Kind]int{}
	for _, e := range xcc.AuditChain.Events() {
		kinds[e.Kind]++
	}
	require.NoError(t, xcc.Close())
	require.GreaterOrEqual(t, kinds[audit_event.KindKeyShareHeld], 2)
	// The decision, and the record that closed it; with the report still
	// standing the custodian may have decided again before it was stopped.
	require.GreaterOrEqual(t, kinds[audit_event.KindFailoverDecided], 1)
	require.GreaterOrEqual(t, kinds[audit_event.KindFailoverNotCompleted], 1)
	require.LessOrEqual(t, kinds[audit_event.KindFailoverDecided]-kinds[audit_event.KindFailoverNotCompleted], 1, "at most one decision is open")
	require.Zero(t, kinds[audit_event.KindCustodyFault])
}

// notCompleted waits until the report at path says that a custodian's
// decision ran out its life with no restore confirmed, and returns it.
func notCompleted(t *testing.T, path string, within time.Duration, otherwise string) failoverOutput {
	t.Helper()
	var out failoverOutput
	require.Eventually(t, func() bool {
		raw, err := os.ReadFile(path)
		if err != nil {
			return false
		}
		var o failoverOutput
		if json.Unmarshal(raw, &o) != nil || o.Status != failover.StatusNotCompleted {
			return false
		}
		out = o
		return true
	}, within, 10*time.Millisecond, otherwise)
	require.Contains(t, out.Error, "no confirmed restore")
	return out
}

// A custodian sees the primary's failure while the standby keeps it
// waiting: the question it put to the standby — which generation do you
// hold whole? — is not answered, and the custodian decides all the same,
// within its looks at the outbox.
func TestFailoverCmd_ACustodianSeesTheFailureWhileTheStandbyKeepsItWaiting(t *testing.T) {
	custodianSeesTheFailure(t, nil, nil, nil)
}

// Under a policy that names a reserve, a custodian keeps the re-dealings of
// its set in crosscloud.custody.redealings_dir, and is a member of them: at
// its listener it answers the other machines — for a key, for what its
// parcel holds and each statement of it — and gives whoever asks how its
// set came to be. Its failover is wired with what it holds between
// failovers (failover.Config.Held): a keeper of the run's own on the log it
// holds open. It decides and goes to the standby as under a policy that
// names none.
func TestFailoverCmd_ACustodianUnderAPolicyThatNamesAReserve(t *testing.T) {
	// Custodian one's signing key, held here: it asks this custodian for a
	// key in a replacement of custodian three.
	one, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	var redealings string
	custodianSeesTheFailure(t, func(t *testing.T, c *failover.Custody) {
		withOneInReserve(t, c)
		c.Custodians[0].SigningPublicKey = one.Public().Bytes
	}, func(t *testing.T, f *failoverFixture, addr string) {
		redealings = filepath.Join(f.dir, "re-dealings")
		f.cfg.CrossCloud.Custody.RedealingsDir = redealings
		f.write(t, "sagvd.json")
	}, func(t *testing.T, addr string, pol failover.Policy) {
		// How its set came to be: the policy's own, by no re-dealing.
		raw := got(t, "http://"+addr+sentinel.LineagePath, http.StatusOK)
		var l replace.Lineage
		require.NoError(t, json.Unmarshal(raw, &l))
		require.Empty(t, l.Steps)
		// Custodian one, which deals in the replacement of custodian three,
		// asks it for a key: the question is held to custodian one's key in
		// the policy, the TEE of every machine is one it can verify, and it
		// answers with its offer, which it keeps where it keeps re-dealings.
		r, err := pol.Replacement(pol.Set(), 3, 1)
		require.NoError(t, err)
		q, err := statement.SignQuestion(statement.Question{PolicySerial: r.PolicySerial, PolicySHA256: r.PolicySHA256, From: "custodian-1",
			SigningKey: statement.KeyDigest(one.Public()), Place: 1, To: pol.Custody.Custodians[1].SigningKeyID, About: statement.AboutOffer,
			Redealing: &r, Number: bytes.Repeat([]byte{7}, statement.NumberSize), At: time.Now().UTC()}, one.Public(), one.Sign)
		require.NoError(t, err)
		question, err := statement.EncodeQuestion(q)
		require.NoError(t, err)
		posted := func(body []byte) (int, string) {
			resp, err := http.Post("http://"+addr+failover.OfferPath, "application/json", bytes.NewReader(body))
			require.NoError(t, err)
			defer func() { _ = resp.Body.Close() }()
			said, _ := io.ReadAll(resp.Body)
			return resp.StatusCode, string(said)
		}
		code, said := posted(question)
		require.Equal(t, http.StatusOK, code, said)
		var offer struct {
			From      string `json:"from"`
			To        string `json:"to"`
			Redealing string `json:"redealing"`
			KeyPEM    string `json:"key_pem"`
		}
		require.NoError(t, json.Unmarshal([]byte(said), &offer))
		require.Equal(t, r.ID(), offer.Redealing)
		require.Equal(t, pol.Custody.Custodians[1].SigningKeyID, offer.From)
		require.Equal(t, "custodian-1", offer.To)
		require.True(t, strings.HasPrefix(offer.KeyPEM, "-----BEGIN PUBLIC KEY-----"), offer.KeyPEM)
		// What is no question is not taken; of the replacement, in which it
		// has taken no round, it has no parcel to give.
		code, _ = posted([]byte("{"))
		require.Equal(t, http.StatusForbidden, code)
		for _, path := range []string{failover.ContentsPath + "?redealing=" + r.ID(), failover.StatementPath + "?redealing=" + r.ID() + "&digest=" + strings.Repeat("ab", 32)} {
			require.Contains(t, string(got(t, "http://"+addr+path, http.StatusNotFound)), "has no parcel of that re-dealing")
		}
	})
	kept, err := os.ReadDir(redealings)
	require.NoError(t, err, "the custodian keeps the re-dealings of its set where its configuration says")
	require.NotEmpty(t, kept, "and keeps there the re-dealing it was asked a key in")
}

// A policy that names a reserve has a custodian keep the re-dealings of its
// set: without crosscloud.custody.redealings_dir it does not start.
func TestFailoverCmd_AReserveWantsWhereTheReDealingsAreKept(t *testing.T) {
	f := newFailoverFixture(t)
	addr := f.asCustodianHost(t)
	mine := f.mine(t, 2)
	policy := f.custodyPolicyWith(t, "failover-custody-reserve.json", func(c *failover.Custody) {
		mine(c)
		c.Custodians[1].Endpoint = "http://" + addr
		withOneInReserve(t, c)
	})
	// A command that started anyway is stopped: the test says so, and does
	// not wait for its deadline.
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, err := runFailoverCmd(ctx, []string{"-config", f.cfgPath, "-policy", policy, "-outbox", f.outbox, "-poll", "20ms"})
	require.ErrorContains(t, err, "crosscloud.custody.redealings_dir required")
}

// withOneInReserve has the policy name a reserve of one machine.
func withOneInReserve(t *testing.T, c *failover.Custody) {
	signing, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	attestor, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	esc, err := escrow.GenerateKey(kms.DefaultSuitePolicy().Writes())
	require.NoError(t, err)
	escrowPEM, err := escrow.PublicPEM(esc.PublicKey())
	require.NoError(t, err)
	c.Reserve = append(c.Reserve, failover.Custodian{
		SigningKeyID: "reserve-1", SigningPublicKey: signing.Public().Bytes, EscrowPublicKeyPEM: string(escrowPEM),
		Kind: string(tee.ProviderSimulated), Measurements: []string{makeMeasurementHex(0x67)}, AttestorPublicKey: attestor.Public().Bytes,
		Endpoint: "https://reserve-1.example:8443", Place: "site-4",
	})
}

// got gets what a listener gives at a URL, held to the status it gives.
func got(t *testing.T, url string, status int) []byte {
	t.Helper()
	resp, err := http.Get(url)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	require.Equal(t, status, resp.StatusCode, "%s: %s", url, raw)
	return raw
}

// custodianSeesTheFailure is the drill of a custodian that sees the
// primary's failure while the standby keeps it waiting, under a policy
// edited by edit, with the custodian's configuration edited by configure,
// and what listening asks of its listener once it answers.
func custodianSeesTheFailure(t *testing.T, edit func(t *testing.T, c *failover.Custody), configure func(t *testing.T, f *failoverFixture, addr string), listening func(t *testing.T, addr string, pol failover.Policy)) {
	f := newFailoverFixture(t)
	addr := f.asCustodianHost(t)
	if configure != nil {
		configure(t, f, addr)
	}
	// A standby that takes a custodian's question and gives no answer
	// until it is let; anything else it refuses at once.
	asked, let := make(chan struct{}, 1), make(chan struct{})
	standby := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/crosscloud/holding" {
			select {
			case asked <- struct{}{}:
			default:
			}
			select {
			case <-let:
			case <-r.Context().Done():
			}
		}
		http.Error(w, "not now", http.StatusServiceUnavailable)
	}))
	t.Cleanup(func() { close(let); standby.Close() })
	f.standby = standby.URL
	mine := f.mine(t, 2)
	policy := f.custodyPolicyWith(t, "failover-custody-waiting.json", func(c *failover.Custody) {
		mine(c)
		c.Custodians[1].Endpoint = "http://" + addr
		c.DecisionSeconds = 1 // a decision of this drill lives a second
		if edit != nil {
			edit(t, c)
		}
	})
	pol := f.readPolicy(t, policy)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	type result struct {
		code int
		err  error
	}
	done, ended := make(chan result, 1), make(chan struct{})
	go func() {
		defer close(ended)
		code, err := runFailoverCmd(ctx, []string{"-config", f.cfgPath, "-policy", policy, "-outbox", f.outbox, "-poll", "20ms",
			"-ask-standby-every", "20ms", "-report", filepath.Join(f.dir, "report.json")})
		done <- result{code, err}
	}()
	// Whatever the test finds, the command is over before the standby is.
	t.Cleanup(func() { cancel(); <-ended })
	ask(t, http.DefaultClient, "http://"+addr)
	if listening != nil {
		listening(t, addr, pol)
	}

	machines, err := pol.MachineVerifiers(func(kind tee.Provider) *tee.VerifierSpec { return &tee.VerifierSpec{Provider: kind} })
	require.NoError(t, err)
	custody, err := pol.SentinelCustody(machines)
	require.NoError(t, err)
	custody.Ask, custody.AskEvery, custody.AskTimeout, custody.Lineage = sentinel.HTTPWords{}, 10*time.Millisecond, 500*time.Millisecond, sentinel.HTTPLineage{}
	state := modelState(t, "weights v1")
	_, canary := sealing(t, sentinel.Config{Source: stateDir{state}, Outbox: f.outbox, Key: f.sentinel, Custody: custody}, 0)

	// The sentinel seals on until a key of the custodian's is due, and the
	// custodian asks the standby what it holds.
	waiting := false
	for _, weights := range []string{"weights v2", "weights v3", "weights v4", "weights v5"} {
		select {
		case <-asked:
			waiting = true
		case <-time.After(2 * time.Second):
			require.NoError(t, os.WriteFile(filepath.Join(state, "adapter.safetensors"), []byte(weights), 0o644))
			continue
		}
		break
	}
	require.True(t, waiting, "the custodian never asked the standby what it holds")

	// The primary fails while the standby keeps the custodian waiting.
	require.NoError(t, os.WriteFile(canary, []byte("read by an intruder"), 0o600))
	for deadline := time.Now().Add(10 * time.Second); ; time.Sleep(10 * time.Millisecond) {
		if _, _, err := sentinel.ReadCompromise(f.outbox, f.sentinel.Public()); err == nil {
			break
		}
		require.True(t, time.Now().Before(deadline), "the sentinel never reported the intrusion")
	}

	// The custodian decides within its looks at the outbox, 20 ms apart,
	// and goes to the standby, which gives it nothing: its decision is on
	// the record, and closed there when its life of a second has run out,
	// while its question is still unanswered.
	notCompleted(t, filepath.Join(f.dir, "report.json"), 10*time.Second, "the custodian did not see the primary's failure while the standby kept it waiting for an answer")
	cancel()
	<-done
	xcc, err := LoadCrossCloudMaterials(f.cfg, shared_time.NewSystemClock())
	require.NoError(t, err)
	kinds := map[audit_event.Kind]int{}
	for _, e := range xcc.AuditChain.Events() {
		kinds[e.Kind]++
	}
	require.NoError(t, xcc.Close())
	require.GreaterOrEqual(t, kinds[audit_event.KindFailoverDecided], 1)
	require.GreaterOrEqual(t, kinds[audit_event.KindFailoverNotCompleted], 1)
}

// A custodian's watch returns only once the tending beside it is over: the
// pass and the rounds under way when the watch ends finish first, and
// nothing of the tending runs after the watch. The command lets go of the
// keys a pass or a round signs with — a question of its hearing, a dealing
// — once the watch has returned. Here the rounds after the first pass wait
// on the operator's stop list until the test lets them go: the watch,
// stopped meanwhile, does not return before.
func TestCustodianHost_TheWatchReturnsOnceTheTendingIsOver(t *testing.T) {
	f := newFailoverFixture(t)
	f.asCustodianHost(t)
	pol := f.readPolicy(t, f.custodyPolicyWith(t, "failover-custody-watch.json", f.mine(t, 2)))
	clock := shared_time.NewSystemClock()
	mat, err := LoadMaterials(f.cfg, clock)
	require.NoError(t, err)
	defer func() { mat.Store.Zeroize(); _ = mat.Close() }()
	keys, err := openCustodianKeys(f.cfg, mat, pol)
	require.NoError(t, err)
	host, err := newCustodianHost(f.cfg, clock, mat, pol, keys, slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	require.NoError(t, host.tendPrimary(f.outbox, nil, time.Second))
	entered, release := make(chan struct{}, 1), make(chan struct{})
	host.replacing, host.said = &failover.Replacements{}, map[string]string{}
	host.stopsAll = func() (bool, string, error) {
		select {
		case entered <- struct{}{}:
		default:
		}
		<-release
		return true, "the drill's stop", nil
	}
	ctx, cancel := context.WithCancel(context.Background())
	watched := make(chan struct{})
	go func() {
		defer close(watched)
		_, _ = host.watch(ctx, failover.NewWatcher(pol, f.outbox, time.Now, nil), 20*time.Millisecond, slog.New(slog.DiscardHandler))
	}()
	<-entered
	cancel()
	select {
	case <-watched:
		t.Fatal("the watch returned while the rounds beside it were under way")
	case <-time.After(300 * time.Millisecond):
	}
	close(release)
	select {
	case <-watched:
	case <-time.After(10 * time.Second):
		t.Fatal("the watch did not return once the rounds beside it were over")
	}
}

// What the run puts on the custodian's log — its failover, and what it
// records once that is carried out, the chain the standby continues among
// it — the host's keepers are told of, as of what one of them records, and
// read before their next pass (failoverRun.onTheHostsLog): the keeper of
// the primary's chain closed by the failover learns from that log alone
// that the chain ended, and only then destroys the key of a share a
// re-dealing replaced. As first built they were not told: a custodian that
// took its share of the standby's first generation before it recorded the
// chain kept that key until something else came on its log — in the dry
// run of part two of the authority-quorum kit, never.
func TestCustodianHost_TheKeepersReadOnWhatTheRunRecords(t *testing.T) {
	f := newFailoverFixture(t)
	f.asCustodianHost(t)
	pol := f.readPolicy(t, f.custodyPolicyWith(t, "failover-custody-told.json", f.mine(t, 2)))
	clock := shared_time.NewSystemClock()
	mat, err := LoadMaterials(f.cfg, clock)
	require.NoError(t, err)
	defer func() { mat.Store.Zeroize(); _ = mat.Close() }()
	keys, err := openCustodianKeys(f.cfg, mat, pol)
	require.NoError(t, err)
	logger := slog.New(slog.DiscardHandler)
	host, err := newCustodianHost(f.cfg, clock, mat, pol, keys, logger)
	require.NoError(t, err)
	require.NoError(t, host.tendPrimary(f.outbox, nil, time.Second))
	tt := host.tendingNow()
	require.NotNil(t, tt)
	unread := func() []bool {
		var out []bool
		for _, k := range tt.keepers() {
			out = append(out, k.Unread())
		}
		return out
	}
	require.NoError(t, tt.tend(t.Context()))
	require.Equal(t, []bool{false}, unread(), "a keeper that has passed has read the log")

	run := &failoverRun{cfg: f.cfg, pol: pol, clock: clock, mat: mat, logger: logger, outbox: f.outbox, poll: 20 * time.Millisecond,
		custodianKeys: &keys, host: host, lastWord: lastWordDir(f.cfg)}
	_, err = run.carryOut(func(*failover.Executor) error {
		require.Equal(t, []bool{false}, unread(), "the keepers are told once the run has let the floor go")
		return nil
	})
	require.NoError(t, err)
	require.Equal(t, []bool{true}, unread(), "what the run put on the log, the keepers are to read")
	require.NoError(t, tt.tend(t.Context()))
	require.Equal(t, []bool{false}, unread(), "and at their next pass they read it")
	require.NoError(t, host.whenTheFloorIsFree(func() error { return nil }), "the floor is free once the run is done")
}

// What the host says of a re-dealing that keeps generations it holds from
// coming in force for it (waited): nothing before the policy's time since
// this run took its first round in it, nor while nothing waits; then each
// generation, with the machines that hold it back by name and place, and
// while the re-dealing does not stand for it the machines whose openings
// and whose acceptances of them have not come — said again only when that
// changes, not as time goes on.
func TestCustodianHost_ARedealingThatWaitsIsSaidAfterThePolicysTime(t *testing.T) {
	to := []statement.Seat{{Place: 1, ID: "reserve-1"}, {Place: 2, ID: "custodian-2"}, {Place: 3, ID: "custodian-3"}}
	began := time.Date(2026, 11, 23, 9, 0, 0, 0, time.UTC)
	lost := 20 * time.Second
	w := replace.Waiting{Openings: []uint32{3}, Agreements: []uint32{1, 3}, Generations: []replace.Awaited{
		{KeyID: "genome-a-g1-b", Generation: 1, Dealings: []uint32{3}},
		{KeyID: "genome-a-g2-b", Generation: 2, Acceptances: []uint32{1}},
	}}
	said, what := waited(w, to, began, began.Add(lost-time.Millisecond), lost)
	require.Nil(t, said)
	require.Empty(t, what, "said before the policy's time")
	said, what = waited(w, to, began, began.Add(lost), lost)
	require.Equal(t, &waitingSaid{NoOpeningFrom: []string{"custodian-3 in place 3"}, NoAgreementFrom: []string{"reserve-1 in place 1", "custodian-3 in place 3"},
		Generations: []awaited{{Generation: 1, NoDealingFrom: []string{"custodian-3 in place 3"}}, {Generation: 2, NoAcceptanceFrom: []string{"reserve-1 in place 1"}}}}, said)
	_, later := waited(w, to, began, began.Add(time.Hour), lost)
	require.Equal(t, what, later, "said again as time goes on")
	stood := began.Add(time.Second)
	w.Stood, w.Openings, w.Agreements = stood, nil, nil
	said, other := waited(w, to, began, began.Add(lost), lost)
	require.NotEqual(t, what, other, "not said again once it stands")
	require.Equal(t, &stood, said.StoodAt)
	_, none := waited(replace.Waiting{Stood: stood}, to, began, began.Add(time.Hour), lost)
	require.Empty(t, none, "said while nothing waits")
}

// logged is a keeper as it says which chain a generation is of: what it has
// read of the machine's log.
type logged map[string]replace.Chain

func (l logged) ChainOf(keyID string) replace.Chain { return l[keyID] }

// Which chain a generation is of — what a machine names in its dealings and
// on its records of a re-dealing (replace.Member.Chain) — its own log says,
// as its keepers have read it: every keeper reads the one log, each as far
// as its last pass, and the first that has the generation says. Nothing
// says it of a generation that is on no keeper's reading of the log.
func TestCustodianHost_WhichChainAGenerationIsOf(t *testing.T) {
	standbys, primarys := replace.Chain{Sentinel: "sentinel-00000000000000a1"}, replace.Chain{Sentinel: "sentinel-00000000000000a2"}
	// Under a fleet a chain is a sentinel's in a turn (ADR 0044, decision 2):
	// the turn comes with it.
	turn := uint64(4)
	ofATurn := replace.Chain{Sentinel: "sentinel-00000000000000a3", Turn: &turn}
	tends := logged{"taken-from-the-standbys": standbys, "read-by-both": standbys, "read-apart": standbys, "of-a-turn": ofATurn}
	closed := logged{"taken-from-the-primarys": primarys, "read-by-both": standbys, "read-by-the-second-alone": primarys, "read-apart": primarys}
	for keyID, want := range map[string]replace.Chain{
		"taken-from-the-standbys":  standbys,
		"taken-from-the-primarys":  primarys,
		"read-by-both":             standbys,
		"read-by-the-second-alone": primarys,
		"read-apart":               standbys, // the keeper that tends is asked first
		"of-a-turn":                ofATurn,
		"on-no-log":                {},
	} {
		require.Equal(t, want, chainOf(keyID, []logged{tends, closed}), keyID)
	}
	require.False(t, chainOf("taken-from-the-primarys", []logged{tends}).Named(), "a keeper that has not read it says nothing")
	require.False(t, chainOf("taken-from-the-primarys", []logged(nil)).Named(), "with no keeper nothing says")
}

// told is a keeper as the tending has it pass: what each of its passes puts
// on the log, in turn; how often it was told that something was put there
// beside it; and how often it had been told when each of its passes began.
type told struct {
	puts    []uint64
	put     uint64
	changed int
	began   []int
	err     error
}

func (k *told) Tend(context.Context) error {
	if n := len(k.began); n < len(k.puts) {
		k.put += k.puts[n]
	}
	k.began = append(k.began, k.changed)
	return k.err
}

func (k *told) Recorded() uint64 { return k.put }
func (k *told) Changed()         { k.changed++ }

// The keepers of a tending read one log, the custodian's. When a pass of
// one has put something on it — a share taken, a fault, a destruction —,
// each of the others is told before its own next pass, and reads the log on
// then: what one took with a key the others count that key by
// (failover.Keeper). The keeper that put it there is not told of its own
// records, and nobody is told of a pass that put nothing there. A pass that
// fails is a pass still: the others are told of what it put on the log
// before it failed, each passes, and the error is the round's.
func TestCustodianHost_AKeeperIsToldWhenAnotherPutSomethingOnTheLog(t *testing.T) {
	tends, closed, before := &told{puts: []uint64{1, 0, 2}}, &told{puts: []uint64{0, 3, 0}}, &told{}
	keepers := []*told{tends, closed, before}
	for round, want := range [][3][]int{
		// The keeper that tends took a share: the two beside it are told
		// before they pass.
		{{0}, {1}, {1}},
		// The keeper of the closed chain destroyed a key: the keeper that
		// tends is told for its next pass, the third for this one.
		{{0, 0}, {1, 1}, {1, 2}},
		{{0, 0, 1}, {1, 1, 2}, {1, 2, 3}},
		// A round that put nothing on the log tells nobody.
		{{0, 0, 1, 1}, {1, 1, 2, 2}, {1, 2, 3, 3}},
	} {
		require.NoError(t, tendEach(t.Context(), keepers))
		for i, k := range keepers {
			require.Equal(t, want[i], k.began, "round %d, keeper %d: how often it had been told when each of its passes began", round+1, i+1)
		}
	}
	require.Equal(t, []int{1, 2, 3}, []int{tends.changed, closed.changed, before.changed})

	failing, last := &told{puts: []uint64{1}, err: errors.New("the copy of the standby's outbox is not read")}, &told{}
	require.ErrorIs(t, tendEach(t.Context(), []*told{failing, last}), failing.err)
	require.Equal(t, []int{1}, last.began, "the keeper after one whose pass failed was told of what that pass put on the log, and passed")
	require.Zero(t, failing.changed)
	require.NoError(t, tendEach(t.Context(), []*told(nil)))
}

// Beside the keeper that tends, the keeper of this policy's chain closed
// after its failover counts the chains before this policy, as the keeper
// of the chain counted them before the failover (tending.before); the
// keeper of a chain before this policy counts nothing. Both act under the
// tending's gate.
func TestCustodianHost_AfterTheFailoverTheClosedChainCountsTheChainsBefore(t *testing.T) {
	h := &custodianHost{}
	tt := &tending{host: h}
	before := []string{"sentinel-00000000000000b4"}
	closed := tt.beside(failover.KeeperConfig{Closed: true}, before)
	require.NotNil(t, closed.Before, "this policy's chain closed after its failover counts no chain before it")
	require.Equal(t, before, closed.Earlier, "this policy's chain closed after its failover counts the generations of no chain before it")
	require.NotNil(t, closed.Acts)
	earlier := tt.beside(failover.KeeperConfig{Closed: true, Under: 3}, before)
	require.Nil(t, earlier.Before, "a keeper of a chain before this policy was given chains before its own")
	require.Nil(t, earlier.Earlier, "a keeper of a chain before this policy was given chains to count")
	require.NotNil(t, earlier.Acts)
	// Each acts through the tending's gate (tending.acts; one act at a time:
	// TestCustodianHost_ActsOneAtATimeAndNoneOnceItHasLeft).
	ran := 0
	require.NoError(t, closed.Acts(func() error { ran++; return nil }))
	require.NoError(t, earlier.Acts(func() error { ran++; return nil }))
	require.Equal(t, 2, ran)

	// What the keepers of a tending are made with (tending.given): the
	// chains before this policy are those of the keepers that tend a chain
	// under a policy after its own, by their sentinels. The keeper that
	// tends counts their generations with its own, and so does the keeper of
	// this policy's chain closed after its failover; a keeper of a chain
	// before counts none.
	under := func(key byte) failover.KeeperConfig {
		return failover.KeeperConfig{Closed: true, Under: 3, Policy: failover.Policy{Serial: 2, SentinelPublicKey: bytes.Repeat([]byte{key}, 32)}}
	}
	_, one := under(1).Policy.Sentinel()
	_, two := under(2).Policy.Sentinel()
	require.NotEqual(t, one, two)
	tends, beside := tt.given(failover.KeeperConfig{Continued: true}, []failover.KeeperConfig{{Closed: true}, under(1), under(2)})
	require.Equal(t, []string{one, two}, tends.Earlier, "the keeper that tends")
	require.NotNil(t, tends.Before)
	require.NotNil(t, tends.Acts)
	require.Len(t, beside, 3)
	require.Equal(t, []string{one, two}, beside[0].Earlier, "the keeper of this policy's chain, closed after its failover")
	require.NotNil(t, beside[0].Before)
	for _, cc := range beside[1:] {
		require.Nil(t, cc.Earlier, "a keeper of a chain before this policy")
		require.Nil(t, cc.Before)
		require.NotNil(t, cc.Acts)
	}
	alone, none := tt.given(failover.KeeperConfig{}, nil)
	require.Empty(t, alone.Earlier, "with no chain before this policy")
	require.Empty(t, none)
}

// The host lets one thing at a time change the custodian's log, keys or
// word; leaving the shares waits for what is under way; and nothing is
// begun once the custodian has left.
func TestCustodianHost_ActsOneAtATimeAndNoneOnceItHasLeft(t *testing.T) {
	notYet := func(what string, c <-chan struct{}) {
		t.Helper()
		select {
		case <-c:
			t.Fatal(what)
		case <-time.After(50 * time.Millisecond):
		}
	}

	// One at a time: a second act waits for the first.
	h := &custodianHost{}
	tending1 := &tending{host: h}
	started, release := make(chan struct{}), make(chan struct{})
	first := make(chan error, 1)
	go func() {
		first <- tending1.acts(func() error { close(started); <-release; return nil })
	}()
	<-started
	begun, second := make(chan struct{}), make(chan error, 1)
	go func() {
		second <- tending1.acts(func() error { close(begun); return nil })
	}()
	notYet("a second act began while the first was under way", begun)
	close(release)
	require.NoError(t, <-first)
	require.NoError(t, <-second)

	// Leaving waits for an act under way, and lets it finish.
	h = &custodianHost{}
	tending1 = &tending{host: h}
	started, release = make(chan struct{}), make(chan struct{})
	go func() {
		first <- tending1.acts(func() error { close(started); <-release; return nil })
	}()
	<-started
	left := make(chan struct{})
	go func() { tending1.leave(); close(left) }()
	notYet("the custodian left its shares while an act was under way", left)
	close(release)
	require.NoError(t, <-first)
	<-left

	// And none is begun after.
	ran := false
	require.ErrorIs(t, tending1.acts(func() error { ran = true; return nil }), errLeft)
	require.False(t, ran)

	// The keeper that comes after it — of the chain the standby continues —
	// has a gate of its own on the same floor: it acts, a pass of the first
	// that was still on its way does not, and the two never act at once.
	tending2 := &tending{host: h}
	started, release = make(chan struct{}), make(chan struct{})
	go func() {
		first <- tending2.acts(func() error { close(started); <-release; return nil })
	}()
	<-started
	late := make(chan error, 1)
	go func() { late <- tending1.acts(func() error { ran = true; return nil }) }()
	notYet("an act of the keeper that left came through while the next keeper's was under way", chanOf(late))
	recorded := make(chan struct{})
	go func() {
		h.floor.Lock() // what the run records after the failover takes the same floor
		close(recorded)
		h.floor.Unlock()
	}()
	notYet("the run recorded while a keeper's act was under way", recorded)
	close(release)
	require.NoError(t, <-first)
	require.ErrorIs(t, <-late, errLeft)
	require.False(t, ran)
	<-recorded
}

// chanOf turns a result that is waited for into a signal that it came.
func chanOf(errs chan error) <-chan struct{} {
	came := make(chan struct{})
	go func() {
		err := <-errs
		close(came)
		errs <- err
	}()
	return came
}
