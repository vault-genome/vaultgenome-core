// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee/ratstest"
)

// selfSignedPair writes a self-signed ECDSA certificate and its key
// beside each other, and returns their paths.
func selfSignedPair(t *testing.T, dir, name string) (certPath, keyPath string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true, IsCA: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	keyDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	certPath, keyPath = filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key")
	require.NoError(t, os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644))
	require.NoError(t, os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), 0o600))
	return certPath, keyPath
}

// `sagvd seal-keys` seals the TLS server key and the REST API token too,
// and the daemon's loaders open them: the vault's mTLS listener, the
// REST token; a key sealed for the cross-cloud transport opens there and
// nowhere else; another host opens none of them.
func TestSealKeys_SealsTheTLSKeysAndTheTokenToo(t *testing.T) {
	f := newMaterialFixture(t)
	cfg := f.cfg
	serverCert, serverKey := selfSignedPair(t, f.dir, "vault")
	clientCert, clientKey := selfSignedPair(t, f.dir, "xcc-client")
	cfg.Vault.TLS = TLSConfig{Enabled: true, ServerCert: serverCert, ServerKey: serverKey, ClientCAs: serverCert}
	cfg.HTTPAPI.BearerTokenFile = filepath.Join(f.dir, "api_token")
	require.NoError(t, os.WriteFile(cfg.HTTPAPI.BearerTokenFile, []byte("  api-token-for-the-rest-endpoint-0123456789  \n"), 0o600))
	require.NoError(t, cfg.Validate())
	serverKeyPEM, err := os.ReadFile(serverKey)
	require.NoError(t, err)

	raw, err := json.Marshal(cfg)
	require.NoError(t, err)
	cfgPath := filepath.Join(f.dir, "sagvd.json")
	require.NoError(t, os.WriteFile(cfgPath, raw, 0o600))
	var stdout, stderr bytes.Buffer
	require.NoError(t, runSealKeysCmd([]string{"-config", cfgPath}, &stdout, &stderr))
	var out sealKeysOutput
	require.NoError(t, json.Unmarshal(stdout.Bytes(), &out))
	names := make([]string, 0, len(out.Sealed))
	for _, e := range out.Sealed {
		names = append(names, e.Name)
	}
	require.Contains(t, names, "vault.tls.server_key")
	require.Contains(t, names, "http_api.bearer_token_file")
	require.NotContains(t, names, "crosscloud.transport_tls.client_key", "not configured, not sealed")
	sealedKey, err := os.ReadFile(serverKey)
	require.NoError(t, err)
	require.True(t, tee.IsSealedSecret(sealedKey))
	require.False(t, bytes.Contains(sealedKey, serverKeyPEM))

	// The daemon's loaders open the sealed files.
	tc, err := loadServerTLS(cfg.TEE, cfg.Vault.TLS)
	require.NoError(t, err)
	require.Len(t, tc.Certificates, 1)
	require.NoError(t, cfg.ResolveSecrets())
	require.Equal(t, "api-token-for-the-rest-endpoint-0123456789", cfg.HTTPAPI.BearerToken, "trimmed, from the sealed file")

	// A key sealed for the cross-cloud transport, by hand under its name,
	// opens for the transport; the vault's listener refuses it.
	sealer, closer, provider, _, err := hostSealer(cfg.TEE)
	require.NoError(t, err)
	if closer != nil {
		defer func() { _ = closer.Close() }()
	}
	_, producer, err := buildTEEProducer(cfg.TEE)
	require.NoError(t, err)
	clientKeyPEM, err := os.ReadFile(clientKey)
	require.NoError(t, err)
	sealedClient, err := tee.SealSecret(clientKeyPEM, sealer, provider, producer.Measurement(), "crosscloud.transport_tls.client_key")
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(clientKey, sealedClient, 0o600))
	ctc, err := buildClientTLSConfig(cfg.TEE, TLSClientConfig{Enabled: true, ClientCert: clientCert, ClientKey: clientKey, CABundle: serverCert})
	require.NoError(t, err)
	require.Len(t, ctc.Certificates, 1)
	_, err = loadServerTLS(cfg.TEE, TLSConfig{Enabled: true, ServerCert: clientCert, ServerKey: clientKey, ClientCAs: serverCert})
	require.Error(t, err, "a key sealed for the transport is not the vault's")
	require.Contains(t, err.Error(), "vault.tls.server_key")

	// Another host opens none of them.
	other := cfg
	other.TEE.WorkloadDescriptor = cfg.TEE.WorkloadDescriptor + "-elsewhere"
	_, err = loadServerTLS(other.TEE, other.Vault.TLS)
	require.Error(t, err)
	require.Contains(t, err.Error(), "vault.tls.server_key")
	other.HTTPAPI.BearerToken = ""
	require.Error(t, other.ResolveSecrets())
	_, err = buildClientTLSConfig(other.TEE, TLSClientConfig{Enabled: true, ClientCert: clientCert, ClientKey: clientKey, CABundle: serverCert})
	require.Error(t, err)

	// A bare PEM key still loads (nothing sealed): the plain deployment.
	bareCert, bareKey := selfSignedPair(t, f.dir, "bare")
	_, err = loadServerTLS(cfg.TEE, TLSConfig{Enabled: true, ServerCert: bareCert, ServerKey: bareKey, ClientCAs: bareCert})
	require.NoError(t, err)
}

// `sagvd seal-keys` seals what the daemon shows to others too: the token of the
// destinations and the client key for an outside Verifier. Its loaders open
// both, each under its own setting and on this host alone.
func TestSealKeys_SealsWhatTheDaemonShowsToOthers(t *testing.T) {
	f := newMaterialFixture(t)
	cfg := f.cfg
	put := func(name string, b []byte) string {
		p := filepath.Join(f.dir, name)
		require.NoError(t, os.WriteFile(p, b, 0o600))
		return p
	}
	const token = "the-destinations-token-0123456789abcdef"
	cfg.CrossCloud.TransportBearerTokenFile = put("xcc_token", []byte(token+"\n"))
	clientCert, clientKey := selfSignedPair(t, f.dir, "to-the-verifier")
	cfg.TEE.Peer.Verifier = &PeerVerifierConfig{Mode: "rats", URL: "https://verifier.bank.example",
		EARPublicKeyPath: put("ear.jwk", (&ratstest.Server{}).PublicJWK()), ClientCertPath: clientCert, ClientKeyPath: clientKey}
	shown, err := transportToken(cfg.TEE, cfg.CrossCloud)
	require.NoError(t, err)
	require.Equal(t, token, shown, "as it is before it is sealed, without the end of its line")

	// One token file for the REST API and the destinations would open for one
	// of them alone.
	shared := cfg
	shared.HTTPAPI.BearerTokenFile = cfg.CrossCloud.TransportBearerTokenFile
	raw, err := json.Marshal(shared)
	require.NoError(t, err)
	var stdout, stderr bytes.Buffer
	require.ErrorContains(t, runSealKeysCmd([]string{"-config", put("shared.json", raw)}, &stdout, &stderr),
		"crosscloud.transport_bearer_token_file and http_api.bearer_token_file name one file")

	raw, err = json.Marshal(cfg)
	require.NoError(t, err)
	require.NoError(t, runSealKeysCmd([]string{"-config", put("sagvd.json", raw)}, &stdout, &stderr))
	for _, p := range []string{cfg.CrossCloud.TransportBearerTokenFile, clientKey} {
		b, err := os.ReadFile(p)
		require.NoError(t, err)
		require.True(t, tee.IsSealedSecret(b), p)
		require.NotContains(t, string(b), token)
		require.NotContains(t, string(b), "PRIVATE KEY")
	}

	shown, err = transportToken(cfg.TEE, cfg.CrossCloud)
	require.NoError(t, err)
	require.Equal(t, token, shown)
	var authorization atomic.Value
	destination := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		authorization.Store(r.Header.Get("Authorization"))
	}))
	defer destination.Close()
	tx, err := buildHTTPTransport(cfg.TEE, cfg.CrossCloud)
	require.NoError(t, err)
	_, err = tx.FetchHolding(t.Context(), destination.URL, []byte("{}"))
	require.NoError(t, err)
	require.Equal(t, "Bearer "+token, authorization.Load(), "what a destination is shown")
	_, v, err := buildPeerVerifier(cfg.TEE)
	require.NoError(t, err)
	require.IsType(t, &tee.RATSVerifier{}, v)

	// One is not taken for the other, nor for the token of the REST API.
	swapped := cfg
	swapped.CrossCloud.TransportBearerTokenFile = clientKey
	_, err = buildHTTPTransport(swapped.TEE, swapped.CrossCloud)
	require.ErrorContains(t, err, `read as "crosscloud.transport_bearer_token_file"`)
	swapped.HTTPAPI.BearerTokenFile = cfg.CrossCloud.TransportBearerTokenFile
	require.ErrorContains(t, swapped.ResolveSecrets(), `read as "http_api.bearer_token_file"`)
	own := *cfg.TEE.Peer.Verifier
	own.ClientKeyPath = cfg.CrossCloud.TransportBearerTokenFile
	swapped.TEE.Peer.Verifier = &own
	_, _, err = buildPeerVerifier(swapped.TEE)
	require.ErrorContains(t, err, `read as "tee.peer.verifier.client_key_path"`)

	// Another host opens neither.
	elsewhere := cfg.TEE
	elsewhere.WorkloadDescriptor += "-elsewhere"
	_, err = buildHTTPTransport(elsewhere, cfg.CrossCloud)
	require.ErrorContains(t, err, "crosscloud.transport_bearer_token_file")
	_, _, err = buildPeerVerifier(elsewhere)
	require.ErrorContains(t, err, "tee.peer.verifier.client_key_path")
}

// The token of the destinations comes from one place: the configuration or a
// file, and a file that is missing or empty stops the daemon by its name.
func TestTransportToken_FromOnePlace(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	blank := filepath.Join(dir, "blank")
	require.NoError(t, os.WriteFile(blank, []byte(" \n"), 0o600))
	for path, want := range map[string]string{
		filepath.Join(dir, "absent"): "read crosscloud.transport_bearer_token_file",
		blank:                        "is empty",
	} {
		_, err := buildHTTPTransport(TEEConfig{}, CrossCloudConfig{TransportBearerTokenFile: path})
		require.ErrorContains(t, err, want)
	}
	shown, err := transportToken(TEEConfig{}, CrossCloudConfig{TransportBearerToken: "inline"})
	require.NoError(t, err)
	require.Equal(t, "inline", shown)

	c := DefaultConfig()
	c.CrossCloud = CrossCloudConfig{Enabled: true, TransportBearerToken: "inline", TransportBearerTokenFile: blank}
	require.ErrorContains(t, c.Validate(), "set only one of transport_bearer_token and transport_bearer_token_file")
}
