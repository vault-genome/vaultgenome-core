// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package restorer

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// wired gives the primary a tripwire, so that its sentinel can report.
func (p *primary) wired() (canary string) {
	p.t.Helper()
	canary = filepath.Join(p.t.TempDir(), "canary")
	require.NoError(p.t, os.WriteFile(canary, []byte("no process reads this"), 0o600))
	p.cfg.Wires = []sentinel.Wire{&sentinel.PathWire{Path: canary}}
	return canary
}

// reports touches the tripwire and runs the sentinel until it has reported
// the compromise.
func (p *primary) reports(canary string) {
	p.t.Helper()
	s, err := sentinel.New(p.cfg)
	require.NoError(p.t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	done := make(chan sentinel.Result, 1)
	go func() { res, _ := s.Run(ctx); done <- res }()
	// The sentinel is watching once it has said so.
	require.Eventually(p.t, func() bool {
		h, _, err := sentinel.ReadHeartbeat(p.cfg.Outbox, p.key.Public())
		return err == nil && h.Status != sentinel.StatusStopped
	}, 5*time.Second, 5*time.Millisecond)
	require.NoError(p.t, os.WriteFile(canary, []byte("read by an intruder"), 0o600))
	require.Equal(p.t, sentinel.OutcomeCompromised, (<-done).Outcome)
}

func file(t *testing.T, dir, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(dir, name))
	require.NoError(t, err)
	return raw
}

// A destination under custody names the words of the sentinel's that its
// copy of the outbox holds, each by its file and the digest of the file:
// the latest heartbeat it has read, and the report of a compromise. A file
// that is not the sentinel's under the policy's key is no word and is not
// named; and what the copy once showed it stays the latest when the copy
// is given an earlier heartbeat, or something else, in its place.
func TestWords_TheSentinelsWordsThisCopyHolds(t *testing.T) {
	f := newFixture(t)
	p := newPrimary(t, f.bundles)
	canary := p.wired()
	heartbeat := func(raw []byte) kms.OutboxWord {
		return kms.OutboxWord{Name: sentinel.HeartbeatFile, SHA256: sha256Hex(raw)}
	}

	words, err := f.r.Words(p.key.Public())
	require.NoError(t, err)
	require.Empty(t, words, "a copy that holds no word of the sentinel's names none")

	p.seal(1)
	first := file(t, f.bundles, sentinel.HeartbeatFile)
	words, err = f.r.Words(p.key.Public())
	require.NoError(t, err)
	require.Equal(t, []kms.OutboxWord{heartbeat(first)}, words)

	// Under another sentinel's key the file is no word of the sentinel's:
	// it is not named, and that is said once.
	other, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	stranger := f.open()
	for range 3 {
		words, err = stranger.Words(other.Public())
		require.NoError(t, err)
		require.Empty(t, words)
	}
	require.Equal(t, 1, strings.Count(f.logs.String(), "is not a word of the sentinel's"))

	// The copy moves on, and so does what is named; the file named before
	// is still given by its digest.
	p.seal(2)
	later := file(t, f.bundles, sentinel.HeartbeatFile)
	require.NotEqual(t, first, later)
	words, err = f.r.Words(p.key.Public())
	require.NoError(t, err)
	require.Equal(t, []kms.OutboxWord{heartbeat(later)}, words)
	kept, ok := f.r.NamedWord(sentinel.HeartbeatFile, sha256Hex(first))
	require.True(t, ok)
	require.Equal(t, first, kept)
	_, ok = f.r.NamedWord(sentinel.HeartbeatFile, strings.Repeat("0", 64))
	require.False(t, ok, "a digest it never named")
	_, ok = f.r.NamedWord(sentinel.CompromiseFile, sha256Hex(first))
	require.False(t, ok, "a digest under another file's name")

	// An earlier heartbeat put back into the copy, and a file that is not
	// the sentinel's: neither takes the place of the latest it has read.
	path := filepath.Join(f.bundles, sentinel.HeartbeatFile)
	for what, put := range map[string][]byte{"an earlier heartbeat": first, "a file that is not the sentinel's": []byte(`{"schema":"vault-genome/heartbeat/v3"}`)} {
		require.NoError(t, os.WriteFile(path, put, 0o644))
		words, err = f.r.Words(p.key.Public())
		require.NoError(t, err)
		require.Equal(t, []kms.OutboxWord{heartbeat(later)}, words, what)
	}
	// A destination that is started again has read nothing: it names what
	// its copy holds.
	require.NoError(t, os.WriteFile(path, first, 0o644))
	words, err = f.open().Words(p.key.Public())
	require.NoError(t, err)
	require.Equal(t, []kms.OutboxWord{heartbeat(first)}, words)
	require.NoError(t, os.WriteFile(path, later, 0o644))

	// The sentinel's report of a compromise is named beside its heartbeat.
	p.reports(canary)
	last, report := file(t, f.bundles, sentinel.HeartbeatFile), file(t, f.bundles, sentinel.CompromiseFile)
	words, err = f.r.Words(p.key.Public())
	require.NoError(t, err)
	require.Equal(t, []kms.OutboxWord{heartbeat(last), {Name: sentinel.CompromiseFile, SHA256: sha256Hex(report)}}, words)

	// A copy that cannot be read names nothing under the quote: an error.
	require.NoError(t, os.Remove(path))
	require.NoError(t, os.Mkdir(path, 0o755))
	_, err = f.open().Words(p.key.Public())
	require.Error(t, err)
}

// The files a destination named are kept by their digests, the last
// keptWords of each kind: a custodian that was told a digest is given that
// file while the copy moves on, and what is older than those is let go —
// a sentinel says a word every few seconds for as long as it runs.
// What a request named stays on one line of this destination's log: a line
// break inside it is a space there, so that a caller puts no record of its
// own into the log.
func TestLogSafe_KeepsWhatARequestNamedOnOneLine(t *testing.T) {
	require.Equal(t, `heartbeat.json level=ERROR msg="forged"  more`, logSafe("heartbeat.json\nlevel=ERROR msg=\"forged\"\r\nmore"))
	require.Equal(t, sentinel.HeartbeatFile, logSafe(sentinel.HeartbeatFile))
}

func TestWords_TheLastNamedAreKept(t *testing.T) {
	f := newFixture(t)
	p := newPrimary(t, f.bundles)
	s, err := sentinel.New(p.cfg)
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { _, _ = s.Run(ctx); close(done) }()
	defer func() { cancel(); <-done }()

	// The sentinel goes on saying heartbeats; each one this destination
	// reads it names, by its digest.
	var named []string
	for deadline := time.Now().Add(20 * time.Second); len(named) < keptWords+3; time.Sleep(time.Millisecond) {
		require.True(t, time.Now().Before(deadline), "in twenty seconds this destination named %d heartbeats", len(named))
		words, err := f.r.Words(p.key.Public())
		require.NoError(t, err)
		if len(words) != 0 && (len(named) == 0 || named[len(named)-1] != words[0].SHA256) {
			require.Equal(t, sentinel.HeartbeatFile, words[0].Name)
			named = append(named, words[0].SHA256)
		}
	}
	cancel()
	<-done
	for i, sum := range named {
		raw, ok := f.r.NamedWord(sentinel.HeartbeatFile, sum)
		if i < len(named)-keptWords {
			require.False(t, ok, "heartbeat %d of %d named is still kept", i+1, len(named))
			continue
		}
		require.True(t, ok, "heartbeat %d of %d named is not kept", i+1, len(named))
		require.Equal(t, sum, sha256Hex(raw))
		h, err := sentinel.ParseHeartbeat(raw, p.key.Public())
		require.NoError(t, err)
		require.NotZero(t, h.Seq)
	}
}

// A custodian that was told a word's digest in a handshake is given the
// file of that digest — also when the copy has moved on to a later word —
// and nothing else under it.
func TestHTTP_ANamedWordIsGivenByItsDigest(t *testing.T) {
	f := newFixture(t)
	p := newPrimary(t, f.bundles)
	mux := http.NewServeMux()
	for path, h := range f.r.Routes("") {
		mux.HandleFunc(path, h)
	}
	srv := httptest.NewServer(mux)
	defer srv.Close()
	get := func(name, sum string) (int, []byte) {
		resp, err := srv.Client().Get(srv.URL + "/v1/genome/outbox?name=" + name + "&sha256=" + sum)
		require.NoError(t, err)
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		return resp.StatusCode, body
	}

	p.seal(1)
	first := file(t, f.bundles, sentinel.HeartbeatFile)
	// A file the copy holds is given by its digest whether it was named or not.
	status, body := get(sentinel.HeartbeatFile, sha256Hex(first))
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, first, body)
	_, err := f.r.Words(p.key.Public())
	require.NoError(t, err)

	p.seal(2)
	later := file(t, f.bundles, sentinel.HeartbeatFile)
	require.NotEqual(t, first, later)
	// The copy has moved on: the word named before is still given as named.
	status, body = get(sentinel.HeartbeatFile, sha256Hex(first))
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, first, body)
	// The file as it stands, by its own digest.
	status, body = get(sentinel.HeartbeatFile, sha256Hex(later))
	require.Equal(t, http.StatusOK, status)
	require.Equal(t, later, body)
	// A digest of nothing this destination holds or named.
	status, body = get(sentinel.HeartbeatFile, strings.Repeat("0", 64))
	require.Equal(t, http.StatusNotFound, status)
	require.Contains(t, string(body), "of that digest")
	// A file it does not hold.
	status, _ = get(sentinel.CompromiseFile, sha256Hex(first))
	require.Equal(t, http.StatusNotFound, status)
}

// The lineage of the set of custodians in force, as this destination's
// copy of the outbox keeps it beside the sentinel's records: as it lies,
// that of the policy asked for, none when the copy keeps none, and one too
// long for a lineage is not read.
func TestWords_TheLineageThisCopyKeeps(t *testing.T) {
	f := newFixture(t)
	require.NoError(t, os.MkdirAll(f.bundles, 0o700))
	got, err := f.r.Lineage(7)
	require.NoError(t, err)
	require.Nil(t, got, "a copy that keeps no lineage")
	require.NoError(t, os.WriteFile(filepath.Join(f.bundles, sentinel.LineageFile(7)), []byte("the lineage of serial 7"), 0o600))
	require.NoError(t, os.WriteFile(filepath.Join(f.bundles, sentinel.LineageFile(6)), []byte("the lineage of serial 6"), 0o600))
	got, err = f.r.Lineage(7)
	require.NoError(t, err)
	require.Equal(t, "the lineage of serial 7", string(got))
	require.NoError(t, os.WriteFile(filepath.Join(f.bundles, sentinel.LineageFile(7)), make([]byte, sentinel.MaxLineageBytes+1), 0o600))
	_, err = f.r.Lineage(7)
	require.ErrorContains(t, err, "over")
}
