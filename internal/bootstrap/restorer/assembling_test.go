// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package restorer

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vault-genome/vaultgenome-core/internal/contentdir"
	"github.com/vault-genome/vaultgenome-core/internal/genome/bundle"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel/sentineltest"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

type treeSource struct{ dir string }

func (d treeSource) Kind() string                 { return bundle.ContentDir }
func (d treeSource) Ref() string                  { return d.dir }
func (d treeSource) Fingerprint() (string, error) { return contentdir.Fingerprint(d.dir) }
func (d treeSource) Capture() bundle.Capture {
	return func(w io.Writer) (json.RawMessage, int64, error) {
		snap, n, err := contentdir.Capture(d.dir, w)
		if err != nil {
			return nil, 0, err
		}
		raw, err := json.Marshal(snap)
		return raw, n, err
	}
}

// primary is a sentinel sealing a tree into the directory a destination
// reads as its copy of the outbox: every generation's key dealt to three
// custodians, two of whom give it back.
type primary struct {
	t     *testing.T
	state string
	key   *crypto.SigningKey
	cfg   sentinel.Config
}

func newPrimary(t *testing.T, outbox string) *primary {
	t.Helper()
	p := &primary{t: t, state: t.TempDir()}
	writeTree(t, p.state, map[string]string{"adapter.safetensors": "weights v0"})
	var err error
	p.key, err = crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	pubs := make([]escrow.PublicKey, 3)
	for i := range pubs {
		k, err := escrow.GenerateKey(kms.PolicyForThisProcess().Writes())
		require.NoError(t, err)
		pubs[i] = k.PublicKey()
	}
	require.NoError(t, os.MkdirAll(outbox, 0o755))
	p.cfg = sentinel.Config{
		Source: treeSource{p.state}, Outbox: outbox, Key: p.key, Interval: 10 * time.Millisecond, Settle: 20 * time.Millisecond,
		Custody: sentineltest.SilentCustody(t, 2, pubs),
	}
	return p
}

// seal changes the tree and runs the sentinel until the outbox's chain
// has n generations.
func (p *primary) seal(n int) []sentinel.SealRecord {
	p.t.Helper()
	writeTree(p.t, p.state, map[string]string{"adapter.safetensors": "weights for a chain of " + string(rune('0'+n))})
	s, err := sentinel.New(p.cfg)
	require.NoError(p.t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _, _ = s.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()
	var chain []sentinel.SealRecord
	require.Eventually(p.t, func() bool {
		chain, _, err = sentinel.ReadChain(p.cfg.Outbox, p.key.Public())
		return err == nil && len(chain) >= n
	}, 10*time.Second, 10*time.Millisecond)
	return chain
}

// A destination under custody tells every custodian which key it is
// assembling: the key of the newest generation it holds whole — the
// bundle, the seal record under the sentinel key of the policy, and the
// shares the record commits to. What is not whole is passed over for the
// newest that is; a file that does not verify is not named.
func TestAssembling_TheNewestGenerationHeldWhole(t *testing.T) {
	f := newFixture(t)
	_, err := f.r.Assembling(crypto.SuitePublicKey{Suite: crypto.SuiteEd25519, Bytes: make([]byte, 32)})
	require.ErrorContains(t, err, "holds no generation whole")

	p := newPrimary(t, f.bundles)
	chain := p.seal(1)
	got, err := f.r.Assembling(p.key.Public())
	require.NoError(t, err)
	require.Equal(t, ids.KeyID(chain[0].KeyID), got)

	chain = p.seal(2)
	got, err = f.r.Assembling(p.key.Public())
	require.NoError(t, err)
	require.Equal(t, ids.KeyID(chain[1].KeyID), got, "the newer generation, once it is here")

	// Under another sentinel's key nothing here is a generation.
	other, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	_, err = f.r.Assembling(other.Public())
	require.ErrorContains(t, err, "holds no generation whole")

	// The newest generation without its shares, or without its bundle, is
	// not whole: the one before it is named.
	shares := filepath.Join(f.bundles, sentinel.SharesName(1))
	raw, err := os.ReadFile(shares)
	require.NoError(t, err)
	require.NoError(t, os.Remove(shares))
	got, err = f.r.Assembling(p.key.Public())
	require.NoError(t, err)
	require.Equal(t, ids.KeyID(chain[0].KeyID), got)
	require.NoError(t, os.WriteFile(shares, raw, 0o644))

	bundlePath := filepath.Join(f.bundles, chain[1].Bundle)
	blob, err := os.ReadFile(bundlePath)
	require.NoError(t, err)
	require.NoError(t, os.Remove(bundlePath))
	got, err = f.r.Assembling(p.key.Public())
	require.NoError(t, err)
	require.Equal(t, ids.KeyID(chain[0].KeyID), got)
	// The bundle under another file name is the same bundle: it is found
	// by the key its header names, as an uploaded one is.
	require.NoError(t, os.WriteFile(filepath.Join(f.bundles, "uploaded.genome"), blob, 0o644))
	got, err = f.r.Assembling(p.key.Public())
	require.NoError(t, err)
	require.Equal(t, ids.KeyID(chain[1].KeyID), got)

	// A bundle that is here in part, or damaged, is not its generation's
	// bundle: its header names the key, and its digest is not the one the
	// seal record names. The generation before it is the newest held
	// whole, and that is said once for the file as it is.
	whole, ok, err := f.r.Whole(p.key.Public())
	require.NoError(t, err)
	require.True(t, ok)
	require.Equal(t, sentinel.WholeGeneration{Generation: 1, KeyID: chain[1].KeyID, BundleSHA256: chain[1].BundleSHA256}, whole)
	uploaded := filepath.Join(f.bundles, "uploaded.genome")
	later := time.Now().Add(time.Hour)
	for name, damaged := range map[string][]byte{
		"in part": blob[:len(blob)-7],
		"damaged": append(append([]byte{}, blob[:len(blob)-1]...), blob[len(blob)-1]^0x01),
	} {
		require.NoError(t, os.WriteFile(uploaded, damaged, 0o644), name)
		later = later.Add(time.Hour)
		require.NoError(t, os.Chtimes(uploaded, later, later))
		f.logs.Reset()
		for range 2 {
			got, err = f.r.Assembling(p.key.Public())
			require.NoError(t, err, name)
			require.Equal(t, ids.KeyID(chain[0].KeyID), got, name)
		}
		require.Equal(t, 1, strings.Count(f.logs.String(), "is not the one its generation's record names"), name)
	}
	// A bundle that cannot be read is not whole either.
	require.NoError(t, os.WriteFile(uploaded, blob, 0o644))
	later = later.Add(time.Hour)
	require.NoError(t, os.Chtimes(uploaded, later, later))
	if os.Geteuid() != 0 {
		got, err = f.r.Assembling(p.key.Public())
		require.NoError(t, err)
		require.Equal(t, ids.KeyID(chain[1].KeyID), got, "the scan has read its header")
		f.r.index[uploaded] = indexed{size: int64(len(blob)), mtime: later, kid: chain[1].KeyID}
		require.NoError(t, os.Chmod(uploaded, 0o000))
		got, err = f.r.Assembling(p.key.Public())
		require.NoError(t, err)
		require.Equal(t, ids.KeyID(chain[0].KeyID), got)
		require.NoError(t, os.Chmod(uploaded, 0o644))
	}
	// What is not there, and what is no file, has no digest.
	_, _, err = f.r.digest(filepath.Join(f.bundles, "absent.genome"))
	require.ErrorIs(t, err, os.ErrNotExist)
	_, _, err = f.r.digest(f.bundles)
	require.Error(t, err)
	// Whole again, it is named again.
	later = later.Add(time.Hour)
	require.NoError(t, os.Chtimes(uploaded, later, later))
	got, err = f.r.Assembling(p.key.Public())
	require.NoError(t, err)
	require.Equal(t, ids.KeyID(chain[1].KeyID), got)
	require.NoError(t, os.Remove(uploaded))

	// A generation whose key went to one authority's escrow has no shares
	// to assemble: the newest one dealt to custodians is named. (The
	// sentinel goes on only from an outbox whose newest bundle is in its
	// place.)
	require.NoError(t, os.WriteFile(bundlePath, blob, 0o644))
	one, err := escrow.GenerateKey(kms.PolicyForThisProcess().Writes())
	require.NoError(t, err)
	p.cfg.Custody, p.cfg.Escrow = nil, one.PublicKey()
	chain = p.seal(3)
	require.Nil(t, chain[2].Custody)
	got, err = f.r.Assembling(p.key.Public())
	require.NoError(t, err)
	require.Equal(t, ids.KeyID(chain[1].KeyID), got)

	// A directory that cannot be read is an error, not an empty answer.
	gone := newFixture(t)
	require.NoError(t, os.RemoveAll(gone.bundles))
	_, err = gone.r.Assembling(p.key.Public())
	require.ErrorIs(t, err, os.ErrNotExist)
}

// The records and the shares files this destination holds are given to
// whoever may ask it — a custodian whose own copy is behind — as they
// stand; a bundle is not, and no other path is read.
func TestHTTP_OutboxRecordsAreServedAndBundlesAreNot(t *testing.T) {
	f := newFixture(t)
	p := newPrimary(t, f.bundles)
	chain := p.seal(1)
	mux := http.NewServeMux()
	for path, h := range f.r.Routes("s3cret") {
		mux.HandleFunc(path, h)
	}
	srv := httptest.NewServer(mux)
	defer srv.Close()
	get := func(name, token string) (int, []byte) {
		req, err := http.NewRequest(http.MethodGet, srv.URL+"/v1/genome/outbox?name="+name, nil)
		require.NoError(t, err)
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}
		resp, err := srv.Client().Do(req)
		require.NoError(t, err)
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		return resp.StatusCode, body
	}
	for _, name := range []string{sentinel.RecordName(0), sentinel.SharesName(0), sentinel.HeartbeatFile} {
		want, err := os.ReadFile(filepath.Join(f.bundles, name))
		require.NoError(t, err)
		status, body := get(name, "s3cret")
		require.Equal(t, http.StatusOK, status, name)
		require.Equal(t, want, body, "%s as it stands", name)
	}
	status, _ := get(sentinel.RecordName(0), "")
	require.Equal(t, http.StatusUnauthorized, status)
	status, body := get(sentinel.RecordName(9), "s3cret")
	require.Equal(t, http.StatusNotFound, status)
	require.Contains(t, string(body), "holds no gen-000009.seal.json")
	for _, name := range []string{chain[0].Bundle, "..%2F" + sentinel.RecordName(0), "", "%2Fetc%2Fpasswd"} {
		status, _ := get(name, "s3cret")
		require.Equal(t, http.StatusBadRequest, status, "name %q", name)
	}
	// What is there under a record's name and cannot be read is the
	// destination's fault, said as such.
	require.NoError(t, os.Mkdir(filepath.Join(f.bundles, sentinel.RecordName(5)), 0o755))
	status, _ = get(sentinel.RecordName(5), "s3cret")
	require.Equal(t, http.StatusInternalServerError, status)
}
