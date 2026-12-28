// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/audit/chain"
	"github.com/vault-genome/vaultgenome-core/internal/audit/store"
	"github.com/vault-genome/vaultgenome-core/internal/console"
	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/observability/metrics"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
	"github.com/vault-genome/vaultgenome-core/test/audittest"
)

// consoleFixture is the listener on loopback over a simulated chip, an audit
// log and one sealed genome.
type consoleFixture struct {
	srv      *consoleServer
	fx       *testHTTPFixture
	chip     *tee.Simulated
	verifier tee.Verifier
	dir      string
	stop     OperatorStopConfig
	cfg      Config
	certDER  []byte
	clock    shared_time.Clock
}

func newConsoleFixture(t *testing.T) *consoleFixture {
	t.Helper()
	fx := newTestFixture(t, "")
	dir := t.TempDir()
	chip, err := tee.NewSimulated([]byte("sagvd-console-test"), bytes.Repeat([]byte{7}, crypto.Ed25519SeedSize))
	require.NoError(t, err)
	cfg := DefaultConfig()
	cfg.Console = ConsoleConfig{ListenAddress: "127.0.0.1:0", Dir: dir}
	cfg.OperatorStop = OperatorStopConfig{KeyID: console.StopKeyID, PublicKeyPath: filepath.Join(dir, "operator_stop.pem"), ListPath: filepath.Join(dir, "stop_list.json")}
	cfg.Genome.BundleDir = fx.dir
	fx.log.OperatorStop, fx.log.Console, fx.audit.stops = cfg.OperatorStop, cfg.Console, true // as a daemon with a console opens it
	f := &consoleFixture{fx: fx, chip: chip, verifier: tee.NewSimulatedVerifier(chip.PublicKey(), chip.Measurement()), dir: dir, stop: cfg.OperatorStop, cfg: cfg, clock: shared_time.NewSystemClock()}
	f.serves(t)
	f.certDER = f.srv.cert.Certificate[0]
	return f
}

// serves starts the listener as the daemon does, on what is on the disk:
// with the daemon's one reader of the stop list, held to its log.
func (f *consoleFixture) serves(t *testing.T) {
	t.Helper()
	logger := slog.New(slog.DiscardHandler)
	mat := &materials{Producer: f.chip, Provider: tee.ProviderSimulated, tee: f.cfg.TEE}
	if f.srv != nil {
		mat.Escrow = f.srv.mat.Escrow
	}
	cert, err := consoleTLSCertificate(f.cfg, mat, f.clock)
	require.NoError(t, err)
	stop, err := daemonStop(f.cfg, f.fx.audit, true, cert, logger)
	require.NoError(t, err)
	srv, err := newConsoleServer(f.cfg, mat, f.fx.server, f.fx.queue, f.fx.audit, stop, cert, f.clock, logger)
	require.NoError(t, err)
	require.NoError(t, srv.Start())
	t.Cleanup(func() { closeConsole(srv) })
	f.srv = srv
}

func closeConsole(srv *consoleServer) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = srv.Close(ctx)
}

// startedAgain ends the daemon's console and its log, and starts both again;
// whoever knew the listener comes to it at its new address.
func (f *consoleFixture) startedAgain(t *testing.T, people ...*consolePerson) {
	t.Helper()
	closeConsole(f.srv)
	require.NoError(t, f.fx.audit.Close())
	var err error
	f.fx.audit, err = openReturnPathAudit(f.fx.log, f.clock, metrics.NewRegistry(), slog.New(slog.DiscardHandler))
	require.NoError(t, err)
	t.Cleanup(func() { _ = f.fx.audit.Close() })
	f.serves(t)
	for _, p := range people {
		p.base = "https://" + f.srv.Addr()
	}
}

// person is one console: a key of its own and a client that pins the listener.
type consolePerson struct {
	priv   ed25519.PrivateKey
	client *http.Client
	base   string
}

func (f *consoleFixture) person(t *testing.T) *consolePerson {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	return f.personWith(t, priv)
}

func (f *consoleFixture) personWith(t *testing.T, priv ed25519.PrivateKey) *consolePerson {
	t.Helper()
	leaf, err := x509.ParseCertificate(f.certDER)
	require.NoError(t, err)
	pinned := x509.NewCertPool()
	pinned.AddCert(leaf)
	return newConsolePerson(t, priv, f.srv.Addr(), pinned)
}

// newConsolePerson is the console of whoever holds priv, which knows the
// listener at addr by those issuers.
func newConsolePerson(t *testing.T, priv ed25519.PrivateKey, addr string, issuers *x509.CertPool) *consolePerson {
	t.Helper()
	serial, err := rand.Int(rand.Reader, big.NewInt(1<<62))
	require.NoError(t, err)
	tmpl := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: "test"}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, priv.Public(), priv)
	require.NoError(t, err)
	return &consolePerson{priv: priv, base: "https://" + addr, client: &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{
		TLSClientConfig: &tls.Config{RootCAs: issuers, ServerName: console.ServerName, MinVersion: tls.VersionTLS13,
			Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}}},
	}}}
}

// key is the person's public key, as a people list names it.
func (p *consolePerson) key() string {
	return console.PublicKeyHex(p.priv.Public().(ed25519.PublicKey))
}

// keyFile is that key as IT puts it in the place of the stop's by hand.
func (p *consolePerson) keyFile(t *testing.T) []byte {
	t.Helper()
	return pemOf(t, crypto.SuitePublicKey{Suite: crypto.SuiteEd25519, Bytes: p.priv.Public().(ed25519.PublicKey)})
}

func (p *consolePerson) do(t *testing.T, method, path string, body []byte) (int, []byte) {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), method, p.base+path, bytes.NewReader(body))
	require.NoError(t, err)
	resp, err := p.client.Do(req)
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, raw
}

// waitsInside sends a request whose body is not there yet when the door has
// let the person in: meanwhile happens before it comes.
func (p *consolePerson) waitsInside(t *testing.T, method, path string, body []byte, meanwhile func()) (int, []byte) {
	t.Helper()
	way := p.client.Transport.(*http.Transport).Clone()
	way.ExpectContinueTimeout = time.Minute // whoever let them in asks for the body
	defer way.CloseIdleConnections()
	late := &lateBody{Reader: bytes.NewReader(body), asked: make(chan struct{}), comes: make(chan struct{})}
	req, err := http.NewRequestWithContext(context.Background(), method, p.base+path, late)
	require.NoError(t, err)
	req.Header.Set("Expect", "100-continue")
	req.Header.Set(consoleSHA256Header, revocation.FileDigest(body))
	var resp *http.Response
	answered := make(chan struct{})
	go func() {
		defer close(answered)
		resp, err = (&http.Client{Timeout: time.Minute, Transport: way}).Do(req)
	}()
	select {
	case <-late.asked:
		meanwhile()
	case <-answered:
	}
	close(late.comes)
	<-answered
	require.NoError(t, err)
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	require.NoError(t, err)
	return resp.StatusCode, raw
}

// lateBody is a request's body that comes some time after it was asked for.
type lateBody struct {
	io.Reader
	once         sync.Once
	asked, comes chan struct{}
}

func (b *lateBody) Read(p []byte) (int, error) {
	b.once.Do(func() { close(b.asked) })
	<-b.comes
	return b.Reader.Read(p)
}

func (p *consolePerson) doJSON(t *testing.T, method, path string, in any) (int, []byte) {
	t.Helper()
	body, err := json.Marshal(in)
	require.NoError(t, err)
	return p.do(t, method, path, body)
}

func errCode(t *testing.T, raw []byte) string {
	t.Helper()
	var e console.ErrorBody
	require.NoError(t, json.Unmarshal(raw, &e))
	return e.Code
}

// invite writes what `acpctl console invite` writes and returns the code.
func (f *consoleFixture) invite(t *testing.T, name string, role console.Role, ttl time.Duration) string {
	t.Helper()
	code := hex.EncodeToString(bytes.Repeat([]byte{byte(len(name)), byte(len(role)), byte(ttl / time.Hour)}, 10))
	raw, err := json.Marshal(console.Invite{Name: name, Role: role, ExpiresAt: time.Now().Add(ttl)})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(f.srv.invitePath(code), raw, 0o600))
	return code
}

func (f *consoleFixture) join(t *testing.T, name string, role console.Role) *consolePerson {
	t.Helper()
	return f.joins(t, f.person(t), name, role)
}

func (f *consoleFixture) joins(t *testing.T, p *consolePerson, name string, role console.Role) *consolePerson {
	t.Helper()
	status, raw := p.doJSON(t, http.MethodPost, "/v1/console/join", console.JoinRequest{Code: f.invite(t, name, role, time.Hour)})
	require.Equal(t, http.StatusOK, status, string(raw))
	return p
}

func (f *consoleFixture) check(t *testing.T, p *consolePerson) console.State {
	t.Helper()
	challenge := make([]byte, console.NonceBytes)
	_, err := rand.Read(challenge)
	require.NoError(t, err)
	status, raw := p.doJSON(t, http.MethodPost, "/v1/console/check", console.CheckRequest{NonceHex: hex.EncodeToString(challenge)})
	require.Equal(t, http.StatusOK, status, string(raw))
	var resp console.CheckResponse
	require.NoError(t, json.Unmarshal(raw, &resp))
	v, err := console.VerifyCheck(f.verifier, challenge, f.certDER, resp)
	require.NoError(t, err)
	return v.State
}

// signStop is a stop list as a console of v0.15.0 signs it: under the name
// that is every server's.
func (p *consolePerson) signStop(t *testing.T, serial uint64, stop bool) []byte {
	t.Helper()
	return p.signStopAs(t, console.StopKeyID, revocation.List{Serial: serial, StopAll: stop})
}

func (p *consolePerson) signStopAs(t *testing.T, name string, l revocation.List) []byte {
	t.Helper()
	key, err := crypto.LoadSigningKey(crypto.SuiteEd25519, p.priv.Seed())
	require.NoError(t, err)
	defer key.Zeroize()
	l.IssuedAt, l.SigningKeyID = time.Now().UTC().Truncate(time.Second), name
	signed, err := revocation.Sign(l, key)
	require.NoError(t, err)
	raw, err := json.Marshal(signed)
	require.NoError(t, err)
	return raw
}

// byHand has an owner join, who then holds the stop because their key was put
// in its place by hand: the server's record says of nobody that they hold it.
func (f *consoleFixture) byHand(t *testing.T, name string) *consolePerson {
	t.Helper()
	require.NoError(t, os.WriteFile(f.stop.ListPath, []byte("{}"), 0o644)) // somebody's, so the stop is not given out
	owner := f.join(t, name, console.RoleOwner)
	require.NoError(t, os.Remove(f.stop.ListPath))
	require.NoError(t, os.WriteFile(f.stop.PublicKeyPath, owner.keyFile(t), 0o644))
	return owner
}

// own is the name of this server's own stop lists.
func (f *consoleFixture) own() string { return console.StopKeyIDAt(console.StopKeyID, f.certDER) }

// stops says whether the stop keeps every model where it is.
func (f *consoleFixture) stops() bool { return errors.Is(f.srv.mayGo(chip{}), errStopped) }

func (f *consoleFixture) actions(t *testing.T) map[string]int {
	out := map[string]int{}
	for _, p := range f.done(t) {
		out[p.Action]++
	}
	return out
}

// done is what the console did, as it stands on the record.
func (f *consoleFixture) done(t *testing.T) []console.ActionPayload {
	t.Helper()
	var out []console.ActionPayload
	for i := f.srv.audit.Base(); i < f.srv.audit.Len(); i++ {
		e, ok := audittest.EventAt(t, f.srv.audit, i)
		require.True(t, ok)
		if e.Kind == audit_event.KindConsoleAction {
			var p console.ActionPayload
			require.NoError(t, json.Unmarshal(e.Payload, &p))
			out = append(out, p)
		}
	}
	return out
}

// A pass opens once, for one key, before its time is up; everything else at
// the door is refused, and a key nobody listed gets nothing past it.
func TestConsoleJoinIsSingleUse(t *testing.T) {
	f := newConsoleFixture(t)
	stranger := f.person(t)

	status, raw := stranger.doJSON(t, http.MethodPost, "/v1/console/check", console.CheckRequest{NonceHex: strings.Repeat("00", console.NonceBytes)})
	require.Equal(t, http.StatusForbidden, status)
	require.Equal(t, "not_listed", errCode(t, raw))
	status, raw = stranger.do(t, http.MethodGet, "/v1/console/journal", nil)
	require.Equal(t, http.StatusForbidden, status)
	require.Equal(t, "not_listed", errCode(t, raw))

	status, raw = stranger.doJSON(t, http.MethodPost, "/v1/console/join", console.JoinRequest{Code: "made-up"})
	require.Equal(t, http.StatusForbidden, status)
	require.Equal(t, "invite_unknown", errCode(t, raw))
	status, raw = stranger.doJSON(t, http.MethodPost, "/v1/console/join", console.JoinRequest{})
	require.Equal(t, http.StatusForbidden, status)
	require.Equal(t, "invite_unknown", errCode(t, raw))

	expired := f.invite(t, "Late", console.RoleViewer, -time.Hour)
	status, raw = stranger.doJSON(t, http.MethodPost, "/v1/console/join", console.JoinRequest{Code: expired})
	require.Equal(t, http.StatusForbidden, status)
	require.Equal(t, "invite_expired", errCode(t, raw))
	require.NoFileExists(t, f.srv.invitePath(expired))

	code := f.invite(t, "Anna", console.RoleViewer, time.Hour)
	anna := f.person(t)
	status, raw = anna.doJSON(t, http.MethodPost, "/v1/console/join", console.JoinRequest{Code: code})
	require.Equal(t, http.StatusOK, status, string(raw))
	require.NoFileExists(t, f.srv.invitePath(code))
	status, raw = stranger.doJSON(t, http.MethodPost, "/v1/console/join", console.JoinRequest{Code: code})
	require.Equal(t, http.StatusForbidden, status)
	require.Equal(t, "invite_unknown", errCode(t, raw))
	// Opening the pass again on the same computer is not an error.
	status, _ = anna.doJSON(t, http.MethodPost, "/v1/console/join", console.JoinRequest{Code: code})
	require.Equal(t, http.StatusOK, status)
	st := f.check(t, anna)
	require.Equal(t, "Anna", st.You.Name)
	require.Len(t, st.People, 1)
	require.Equal(t, 1, f.actions(t)[console.ActionPersonJoined], "joining is on the record, once")
	// Another pass is used up by somebody who is in already, and changes
	// nothing of who they are.
	code = f.invite(t, "Boris", console.RoleOwner, time.Hour)
	status, raw = anna.doJSON(t, http.MethodPost, "/v1/console/join", console.JoinRequest{Code: code})
	require.Equal(t, http.StatusOK, status, string(raw))
	require.NoFileExists(t, f.srv.invitePath(code))
	require.Equal(t, st.People, f.check(t, anna).People)
	status, raw = stranger.doJSON(t, http.MethodPost, "/v1/console/join", console.JoinRequest{Code: code})
	require.Equal(t, http.StatusForbidden, status)
	require.Equal(t, "invite_unknown", errCode(t, raw))

	// The list survives a restart of the listener's process.
	raw, err := os.ReadFile(peoplePath(f.cfg.Console))
	require.NoError(t, err)
	var people []console.Person
	require.NoError(t, json.Unmarshal(raw, &people))
	require.Equal(t, "Anna", people[0].Name)
}

// A client that does not show a key does not get in at all.
func TestConsoleRefusesAClientWithoutAKey(t *testing.T) {
	f := newConsoleFixture(t)
	p := f.person(t)
	tr := p.client.Transport.(*http.Transport)
	tr.TLSClientConfig.Certificates = nil
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost, p.base+"/v1/console/check", strings.NewReader("{}"))
	require.NoError(t, err)
	resp, err := p.client.Do(req)
	if err == nil {
		_ = resp.Body.Close()
		t.Fatal("a client with no key was served")
	}
}

// The check's answer carries the state as it stands, verified on the caller's
// side; a malformed challenge gets no report.
func TestConsoleCheck(t *testing.T) {
	f := newConsoleFixture(t)
	owner := f.join(t, "Serhii", console.RoleOwner)
	st := f.check(t, owner)
	require.Equal(t, console.StateSchema, st.Schema)
	require.Equal(t, string(tee.ProviderSimulated), st.Provider)
	require.Equal(t, hex.EncodeToString(f.chip.Measurement()), st.MeasurementHex)
	require.Equal(t, f.srv.audit.Tip(), st.Audit.TipHex)
	require.Equal(t, f.srv.audit.Len(), st.Audit.Events)
	require.NotEmpty(t, st.Audit.KeyID)
	require.Equal(t, string(f.srv.audit.KeyID()), st.Audit.KeyID)
	require.NotEmpty(t, st.Genomes)
	require.Equal(t, hex.EncodeToString(owner.priv.Public().(ed25519.PublicKey)), st.Stop.HolderPublicKeyHex, "the first owner holds the stop")

	status, raw := owner.doJSON(t, http.MethodPost, "/v1/console/check", console.CheckRequest{NonceHex: "abcd"})
	require.Equal(t, http.StatusBadRequest, status)
	require.Equal(t, "nonce_invalid", errCode(t, raw))
	status, _ = owner.do(t, http.MethodPost, "/v1/console/check", []byte(`{"nonce_hex":"00","extra":1}`))
	require.Equal(t, http.StatusBadRequest, status, "unknown fields")
}

// The journal is read from the running daemon and verifies under the audit
// key on the caller's side.
func TestConsoleJournal(t *testing.T) {
	f := newConsoleFixture(t)
	owner := f.join(t, "Serhii", console.RoleOwner)
	status, raw := owner.do(t, http.MethodGet, "/v1/console/journal?from=0", nil)
	require.Equal(t, http.StatusOK, status, string(raw))
	var page console.JournalPage
	require.NoError(t, json.Unmarshal(raw, &page))
	require.Equal(t, f.srv.audit.Len(), len(page.Events))
	tip, err := console.VerifyEvents(page.Events, page.From, nil, f.fx.audit.keys)
	require.NoError(t, err)
	require.Equal(t, f.srv.audit.Tip(), hex.EncodeToString(tip))
	status, raw = owner.do(t, http.MethodGet, "/v1/console/journal?from=abc", nil)
	require.Equal(t, http.StatusBadRequest, status)
	require.Equal(t, "from_invalid", errCode(t, raw))
	status, raw = owner.do(t, http.MethodGet, "/v1/console/journal?from=100000", nil)
	require.Equal(t, http.StatusOK, status)
	require.NoError(t, json.Unmarshal(raw, &page))
	require.Empty(t, page.Events)
}

// The count of the journal's records and the hash of the last are of one
// moment, while others add to it: a person's console holds the record it
// finds there to that hash.
func TestConsoleState_NamesTheJournalAtOneMoment(t *testing.T) {
	f := newConsoleFixture(t)
	var adding sync.WaitGroup
	done := make(chan struct{})
	defer adding.Wait()
	defer close(done)
	for range 2 {
		adding.Go(func() {
			for {
				select {
				case <-done:
					return
				default:
				}
				if err := f.srv.record(console.ActionPayload{Schema: console.ActionSchema, Action: console.ActionInviteMade, Subject: "somebody"}); err != nil {
					t.Errorf("the record: %v", err)
					return
				}
			}
		})
	}
	for began := time.Now(); time.Since(began) < 300*time.Millisecond; {
		at := f.srv.buildState(console.Person{}).Audit
		if at.Events == 0 {
			continue
		}
		last, ok, err := f.fx.audit.EventAt(at.Events - 1)
		require.NoError(t, err)
		require.True(t, ok)
		require.Equal(t, hex.EncodeToString(last.Hash), at.TipHex)
	}
}

// The stop list is only ever signed on the holder's side: the daemon verifies
// it, refuses any other signer and any list not newer than the one in force,
// and puts the list on the record first, whole. What is on the record is in
// force from then on, whatever comes to be in its file's place.
func TestConsoleStop(t *testing.T) {
	f := newConsoleFixture(t)
	owner := f.join(t, "Serhii", console.RoleOwner)

	first := owner.signStop(t, 1, false)
	status, raw := owner.do(t, http.MethodPut, "/v1/console/stop", first)
	require.Equal(t, http.StatusOK, status, string(raw))
	st := f.check(t, owner)
	require.Equal(t, uint64(1), st.Stop.Serial)
	require.False(t, st.Stop.StopAll)
	require.Equal(t, first, st.Stop.List, "the list in force, byte for byte, for the holder to carry what it revokes and removes")

	status, raw = owner.do(t, http.MethodPut, "/v1/console/stop", owner.signStop(t, 2, true))
	require.Equal(t, http.StatusOK, status, string(raw))
	st = f.check(t, owner)
	require.True(t, st.Stop.StopAll)

	status, raw = owner.do(t, http.MethodPut, "/v1/console/stop", owner.signStop(t, 2, false))
	require.Equal(t, http.StatusConflict, status)
	require.Equal(t, "list_old", errCode(t, raw))

	other := f.join(t, "Second Owner", console.RoleOwner)
	for _, list := range [][]byte{other.signStop(t, 3, false), owner.signStop(t, 3, false)} { // of their own making, or the holder's own
		status, raw = other.do(t, http.MethodPut, "/v1/console/stop", list)
		require.Equal(t, http.StatusForbidden, status)
		require.Equal(t, "not_the_holder", errCode(t, raw))
	}
	status, raw = owner.do(t, http.MethodPut, "/v1/console/stop", other.signStop(t, 3, false))
	require.Equal(t, http.StatusForbidden, status)
	require.Equal(t, "list_refused", errCode(t, raw))
	require.Equal(t, hex.EncodeToString(owner.priv.Public().(ed25519.PublicKey)), f.check(t, other).Stop.HolderPublicKeyHex, "the second owner does not take the stop")

	status, _ = owner.do(t, http.MethodPut, "/v1/console/stop", []byte("not a list"))
	require.Equal(t, http.StatusForbidden, status)

	third := owner.signStop(t, 3, false)
	status, raw = owner.do(t, http.MethodPut, "/v1/console/stop", third)
	require.Equal(t, http.StatusOK, status, string(raw))
	require.False(t, f.check(t, owner).Stop.StopAll)

	status, raw = owner.do(t, http.MethodPut, "/v1/console/stop", third)
	require.Equal(t, http.StatusOK, status, "the list in force, brought again, is what it is: "+string(raw))

	// The list in force cannot be read: nothing is released, and the state
	// names the one on the record. The holder's next list is taken over it all
	// the same: the record has the newest whole, and who holds the stop signs
	// over that.
	refuses := func(why string) console.State {
		t.Helper()
		st := f.check(t, owner)
		require.Contains(t, st.Stop.Error, why)
		require.False(t, st.Stop.StopAll)
		require.True(t, f.stops())
		return st
	}
	require.NoError(t, os.WriteFile(f.stop.ListPath, []byte("not a list"), 0o644))
	st = refuses("decode")
	require.Equal(t, uint64(3), st.Stop.Serial)
	require.Equal(t, third, st.Stop.List)
	fourth := owner.signStop(t, 4, true)
	status, raw = owner.do(t, http.MethodPut, "/v1/console/stop", fourth)
	require.Equal(t, http.StatusOK, status, string(raw))
	require.True(t, f.check(t, owner).Stop.StopAll)

	// Gone, it is no first list; the record has it.
	require.NoError(t, os.Remove(f.stop.ListPath))
	require.Equal(t, fourth, refuses("without a valid list nothing is released").Stop.List)

	// An older list in its place undoes nothing, before a restart or after:
	// nothing is released. The newest list, brought again, is put back.
	require.NoError(t, os.WriteFile(f.stop.ListPath, owner.signStop(t, 2, false), 0o644))
	for range 2 {
		st = refuses("rollback refused")
		require.Equal(t, uint64(4), st.Stop.Serial)
		require.Equal(t, fourth, st.Stop.List)
		f.startedAgain(t, owner)
	}
	status, raw = owner.do(t, http.MethodPut, "/v1/console/stop", owner.signStop(t, 4, false))
	require.Equal(t, http.StatusConflict, status)
	require.Equal(t, "list_old", errCode(t, raw))
	status, raw = owner.do(t, http.MethodPut, "/v1/console/stop", fourth)
	require.Equal(t, http.StatusOK, status, string(raw))
	in, err := os.ReadFile(f.stop.ListPath)
	require.NoError(t, err)
	require.Equal(t, fourth, in)
	require.True(t, f.check(t, owner).Stop.StopAll)

	// The very list the newest one took the place of, put back: the newest
	// is in force all the same, after a restart too.
	fifth := owner.signStop(t, 5, false)
	status, raw = owner.do(t, http.MethodPut, "/v1/console/stop", fifth)
	require.Equal(t, http.StatusOK, status, string(raw))
	require.NoError(t, os.WriteFile(f.stop.ListPath, fourth, 0o644))
	for range 2 {
		st = f.check(t, owner)
		require.Empty(t, st.Stop.Error)
		require.Equal(t, fifth, st.Stop.List)
		require.False(t, st.Stop.StopAll)
		f.startedAgain(t, owner)
	}

	acts := f.actions(t)
	require.Equal(t, 1, acts[console.ActionStopReady])
	require.Equal(t, 2, acts[console.ActionStopSet])
	require.Equal(t, 2, acts[console.ActionStopLifted], "a list brought again is on the record once")
}

// A stop is in force once it is on the record: a server whose disk does not
// take its file says so, and goes by it all the same, started again too. The
// person's console brings it again, and it is written then.
func TestConsoleStop_InForceWhateverTheDiskTakes(t *testing.T) {
	f := newConsoleFixture(t)
	owner := f.join(t, "Serhii", console.RoleOwner)
	first := owner.signStop(t, 1, false)
	status, raw := owner.do(t, http.MethodPut, "/v1/console/stop", first)
	require.Equal(t, http.StatusOK, status, string(raw))

	stop := owner.signStop(t, 2, true)
	logs := &syncBuffer{}
	f.srv.log = slog.New(slog.NewTextHandler(logs, nil))
	if os.Geteuid() != 0 { // root opens a directory whatever its mode
		// A file that stands in its place is written, though the disk does not say
		// that it keeps it: the list, which the record has too, and the key of
		// whoever signs it.
		was := f.srv.stop.logger
		f.srv.stop.logger = f.srv.log
		require.NoError(t, os.Chmod(f.dir, 0o300))
		require.NoError(t, errors.Join(os.Remove(f.stop.ListPath), os.Remove(f.stop.PublicKeyPath)))
		status, raw = owner.do(t, http.MethodPut, "/v1/console/stop", first)
		require.NoError(t, os.Chmod(f.dir, 0o700))
		f.srv.stop.logger = was
		require.Equal(t, http.StatusOK, status, string(raw))
		for _, path := range []string{f.stop.ListPath, f.stop.PublicKeyPath} {
			require.Contains(t, logs.String(), `level=WARN msg="sagvd console: a power cut may undo what was written" err="sagvd: console: write `+path)
		}
		require.NotContains(t, logs.String(), "level=ERROR")
	}
	require.NoError(t, os.Chmod(f.dir, 0o500))
	status, raw = owner.do(t, http.MethodPut, "/v1/console/stop", stop)
	require.NoError(t, os.Chmod(f.dir, 0o700))
	require.Equal(t, http.StatusInternalServerError, status, string(raw))
	require.Equal(t, "list_not_written", errCode(t, raw))
	require.Contains(t, logs.String(), `level=ERROR msg="sagvd console: this machine could not do what it was asked" code=list_not_written err=`)
	require.Contains(t, logs.String(), "permission denied")
	in, err := os.ReadFile(f.stop.ListPath)
	require.NoError(t, err)
	require.Equal(t, first, in)
	for range 2 {
		st := f.check(t, owner)
		require.Empty(t, st.Stop.Error)
		require.True(t, st.Stop.StopAll)
		require.Equal(t, uint64(2), st.Stop.Serial)
		f.startedAgain(t, owner)
	}
	status, raw = owner.do(t, http.MethodPut, "/v1/console/stop", stop)
	require.Equal(t, http.StatusOK, status, string(raw))
	in, err = os.ReadFile(f.stop.ListPath)
	require.NoError(t, err)
	require.Equal(t, stop, in)
	require.Equal(t, 1, f.actions(t)[console.ActionStopSet])
}

// The key that the stop is signed with, gone from a server that went by a
// list, leaves a stop that somebody holds, though the record does not say who:
// nothing is released, the next owner is not given it, and no list is taken
// until the key is back.
func TestConsoleStop_AKeyGoneIsNoStopThatNobodyHolds(t *testing.T) {
	f := newConsoleFixture(t)
	owner := f.byHand(t, "Serhii")
	require.NoError(t, os.WriteFile(f.stop.ListPath, owner.signStop(t, 1, true), 0o644))
	key, err := os.ReadFile(f.stop.PublicKeyPath)
	require.NoError(t, err)
	require.NoError(t, os.Remove(f.stop.PublicKeyPath))
	for range 2 {
		logs := &syncBuffer{}
		f.srv.log = slog.New(slog.NewTextHandler(logs, nil))
		for range 5 { // whoever looks on, looks again and again
			st := f.check(t, owner)
			require.Contains(t, st.Stop.Error, "public_key_path")
			require.NotContains(t, st.Stop.Error, f.dir, "where it was is for this server's log")
			require.Empty(t, st.Stop.HolderPublicKeyHex)
		}
		require.Equal(t, 3, strings.Count(logs.String(), `level=ERROR msg="sagvd console: the operator's stop cannot be read, and nothing is released while it cannot" err=`), logs.String())
		require.Contains(t, logs.String(), f.stop.PublicKeyPath)
		require.True(t, f.stops())
		f.startedAgain(t, owner)
	}

	next := f.join(t, "Second Owner", console.RoleOwner)
	require.NoFileExists(t, f.stop.PublicKeyPath, "the stop is not given to whoever comes next")
	for _, p := range []*consolePerson{owner, next} {
		status, raw := p.do(t, http.MethodPut, "/v1/console/stop", p.signStop(t, 2, false))
		require.Equal(t, http.StatusConflict, status)
		require.Equal(t, "stop_key_unreadable", errCode(t, raw))
		require.NotContains(t, string(raw), f.dir)
	}
	// Who holds the stop cannot be told, so it may be whoever is to go.
	status, raw := next.doJSON(t, http.MethodPost, "/v1/console/people/remove", console.RemoveRequest{PublicKeyHex: owner.key()})
	require.Equal(t, http.StatusConflict, status)
	require.Equal(t, "stop_key_unreadable", errCode(t, raw))
	require.NoError(t, os.WriteFile(f.stop.PublicKeyPath, key, 0o644))
	logs := &syncBuffer{}
	f.srv.log = slog.New(slog.NewTextHandler(logs, nil))
	require.True(t, f.check(t, owner).Stop.StopAll)
	require.Empty(t, logs.String(), "a stop that is on is no fault")
	status, raw = owner.do(t, http.MethodPut, "/v1/console/stop", owner.signStop(t, 2, false))
	require.Equal(t, http.StatusOK, status, string(raw))
}

// A list whose key's file is away is somebody's, though nothing on the record
// says so: whoever put it there by hand holds the stop, and not the next owner
// to join. Nor is it theirs where both files are gone and an owner is in: the
// first of them was given it, as far as this server can tell.
func TestConsoleStop_AListWhoseKeyIsAwayIsSomebodys(t *testing.T) {
	f := newConsoleFixture(t)
	f.join(t, "Viewer", console.RoleViewer)
	require.False(t, f.stops())
	require.NoError(t, os.WriteFile(f.stop.ListPath, []byte("{}"), 0o644))
	require.True(t, f.stops())
	owner := f.join(t, "Serhii", console.RoleOwner)
	require.NoFileExists(t, f.stop.PublicKeyPath)
	st := f.check(t, owner)
	require.Contains(t, st.Stop.Error, "public_key_path")
	require.Empty(t, st.Stop.HolderPublicKeyHex)

	require.NoError(t, os.Remove(f.stop.ListPath))
	for range 2 {
		require.True(t, f.stops())
		f.join(t, "Another Owner", console.RoleOwner)
		require.NoFileExists(t, f.stop.PublicKeyPath)
		require.Empty(t, f.check(t, owner).Stop.HolderPublicKeyHex)
		f.startedAgain(t, owner)
	}
	require.NoError(t, os.WriteFile(peoplePath(f.cfg.Console), []byte("{"), 0o600))
	require.True(t, f.stops(), "who came in cannot be told")
	require.NoError(t, os.Remove(peoplePath(f.cfg.Console)))
	require.False(t, f.stops(), "nobody came in yet")
}

// A link is there, though it leads nowhere: what it leads to may be on a disk that
// is not mounted yet. While the stop's key or its list is one, the stop is
// somebody's. An owner who joins is not given it, and the link is left.
func TestConsoleStop_AKeyThatIsALinkLeadingNowhere(t *testing.T) {
	f := newConsoleFixture(t)
	f.join(t, "Viewer", console.RoleViewer)
	require.False(t, f.stops())
	require.NoError(t, os.Symlink("not mounted", f.stop.ListPath))
	require.True(t, f.stops())
	require.NoError(t, os.Remove(f.stop.ListPath))
	require.False(t, f.stops())
	require.NoError(t, os.Symlink("not mounted", f.stop.PublicKeyPath))
	require.True(t, f.stops())
	owner := f.join(t, "Serhii", console.RoleOwner)
	st := f.check(t, owner)
	require.Contains(t, st.Stop.Error, "public_key_path")
	require.Empty(t, st.Stop.HolderPublicKeyHex)
	to, err := os.Readlink(f.stop.PublicKeyPath)
	require.NoError(t, err)
	require.Equal(t, "not mounted", to)
}

// A role is enforced by the listener, not by the page.
func TestConsoleRoles(t *testing.T) {
	f := newConsoleFixture(t)
	owner := f.join(t, "Serhii", console.RoleOwner)
	viewer := f.join(t, "Viewer", console.RoleViewer)
	operator := f.join(t, "Operator", console.RoleOperator)

	status, raw := viewer.do(t, http.MethodPost, "/v1/console/restore-check", nil)
	require.Equal(t, http.StatusForbidden, status)
	require.Equal(t, "role_refused", errCode(t, raw))
	status, raw = viewer.do(t, http.MethodPut, "/v1/console/stop", owner.signStop(t, 1, true))
	require.Equal(t, http.StatusForbidden, status)
	require.Equal(t, "role_refused", errCode(t, raw))
	status, raw = operator.do(t, http.MethodPut, "/v1/console/stop", owner.signStop(t, 1, true))
	require.Equal(t, http.StatusForbidden, status)
	require.Equal(t, "role_refused", errCode(t, raw))
	status, raw = operator.doJSON(t, http.MethodPost, "/v1/console/invites", console.InviteRequest{Name: "X", Role: console.RoleViewer})
	require.Equal(t, http.StatusForbidden, status)
	require.Equal(t, "role_refused", errCode(t, raw))

	status, raw = operator.do(t, http.MethodPost, "/v1/console/restore-check", nil)
	require.Equal(t, http.StatusAccepted, status, string(raw))
	var r console.RestoreResponse
	require.NoError(t, json.Unmarshal(raw, &r))
	require.Equal(t, "gen-0.genome", r.Bundle)

	// The journal says whose request it was.
	found := false
	for i := f.srv.audit.Base(); i < f.srv.audit.Len(); i++ {
		e, ok := audittest.EventAt(t, f.srv.audit, i)
		if ok && e.Kind == audit_event.KindRequestReceived && strings.Contains(string(e.Payload), `"requester_identity":"person:Operator"`) {
			found = true
		}
	}
	require.True(t, found, "REQUEST_RECEIVED names the person")

	status, raw = viewer.do(t, http.MethodGet, "/v1/console/jobs/"+r.JobID, nil)
	require.Equal(t, http.StatusOK, status, string(raw))
	require.NotContains(t, string(raw), "bytes_hex", "a job as the console shows it carries no model output")
	status, _ = viewer.do(t, http.MethodGet, "/v1/console/jobs/nope", nil)
	require.Equal(t, http.StatusNotFound, status)
}

// A finished job whose record does not read is the machine's fault, and its log
// has it.
func TestConsole_AJobThatCannotBeRead(t *testing.T) {
	f := newConsoleFixture(t)
	viewer := f.join(t, "Viewer", console.RoleViewer)
	store := openTestStore(t)
	f.fx.queue.AttachStore(store, 3, nil)
	require.NoError(t, store.PutView("job-1", []byte("{")))
	logs := &syncBuffer{}
	f.srv.log = slog.New(slog.NewTextHandler(logs, nil))
	status, raw := viewer.do(t, http.MethodGet, "/v1/console/jobs/job-1", nil)
	require.Equal(t, http.StatusInternalServerError, status, string(raw))
	require.Equal(t, "job_unreadable", errCode(t, raw))
	require.Contains(t, logs.String(), "level=ERROR msg=\"sagvd console: this machine could not do what it was asked\" code=job_unreadable err=\"unexpected end of JSON input\"")

	// Nor is anybody told that there is no such job where the store gives nothing.
	require.NoError(t, store.Close())
	status, raw = viewer.do(t, http.MethodGet, "/v1/console/jobs/job-2", nil)
	require.Equal(t, http.StatusInternalServerError, status, string(raw))
	require.Equal(t, "job_unreadable", errCode(t, raw))
	require.Contains(t, logs.String(), "database not open")
}

// Inviting and removing go on the record; the holder of the stop cannot be
// removed, and a removed person is out at once.
func TestConsoleInviteAndRemove(t *testing.T) {
	f := newConsoleFixture(t)
	owner := f.join(t, "Serhii", console.RoleOwner)

	status, raw := owner.doJSON(t, http.MethodPost, "/v1/console/invites", console.InviteRequest{Name: "<script>", Role: console.RoleViewer})
	require.Equal(t, http.StatusBadRequest, status)
	require.Equal(t, "invite_invalid", errCode(t, raw))
	status, raw = owner.doJSON(t, http.MethodPost, "/v1/console/invites", console.InviteRequest{Name: "Anna", Role: "admin"})
	require.Equal(t, http.StatusBadRequest, status)
	require.Equal(t, "invite_invalid", errCode(t, raw))

	status, raw = owner.doJSON(t, http.MethodPost, "/v1/console/invites", console.InviteRequest{Name: "Анна К.", Role: console.RoleViewer})
	require.Equal(t, http.StatusOK, status, string(raw))
	var inv console.InviteResponse
	require.NoError(t, json.Unmarshal(raw, &inv))
	anna := f.person(t)
	status, raw = anna.doJSON(t, http.MethodPost, "/v1/console/join", console.JoinRequest{Code: inv.Code})
	require.Equal(t, http.StatusOK, status, string(raw))
	annaKey := hex.EncodeToString(anna.priv.Public().(ed25519.PublicKey))

	ownerKey := hex.EncodeToString(owner.priv.Public().(ed25519.PublicKey))
	status, raw = owner.doJSON(t, http.MethodPost, "/v1/console/people/remove", console.RemoveRequest{PublicKeyHex: ownerKey})
	require.Equal(t, http.StatusConflict, status)
	require.Equal(t, "holder_not_removed", errCode(t, raw))
	status, raw = owner.doJSON(t, http.MethodPost, "/v1/console/people/remove", console.RemoveRequest{PublicKeyHex: "00"})
	require.Equal(t, http.StatusNotFound, status)
	require.Equal(t, "not_listed", errCode(t, raw))

	status, raw = owner.doJSON(t, http.MethodPost, "/v1/console/people/remove", console.RemoveRequest{PublicKeyHex: annaKey})
	require.Equal(t, http.StatusOK, status, string(raw))
	status, raw = anna.doJSON(t, http.MethodPost, "/v1/console/check", console.CheckRequest{NonceHex: strings.Repeat("00", console.NonceBytes)})
	require.Equal(t, http.StatusForbidden, status)
	require.Equal(t, "not_listed", errCode(t, raw))
	acts := f.actions(t)
	require.Equal(t, 1, acts[console.ActionInviteMade])
	require.Equal(t, 1, acts[console.ActionPersonRemoved])
}

// Whoever is taken off the people list does nothing here from then on, nor
// what a role of theirs that is over allowed, by what they had asked for before
// either: here a check of bringing the model back, and a model's file that was
// on its way.
func TestConsole_NothingIsDoneForWhoIsOffTheList(t *testing.T) {
	f := newConsoleFixture(t)
	owner := f.join(t, "Serhii", console.RoleOwner)
	owner.puts(t, owner.signStopAs(t, f.own(), revocation.List{Serial: 1}))
	for _, asks := range []struct {
		by                 console.Role
		method, path, body string
	}{
		{console.RoleOperator, http.MethodPost, "/v1/console/restore-check", "{}"},
		{console.RolePeer, http.MethodPut, "/v1/console/incoming/new.genome", "ciphertext"},
	} {
		for code, comesBack := range map[string]bool{"not_listed": false, "role_refused": true} {
			p := f.join(t, "Somebody", asks.by)
			var done int
			status, raw := p.waitsInside(t, asks.method, asks.path, []byte(asks.body), func() {
				status, raw := owner.doJSON(t, http.MethodPost, "/v1/console/people/remove", console.RemoveRequest{PublicKeyHex: p.key()})
				require.Equal(t, http.StatusOK, status, string(raw))
				if comesBack {
					f.joins(t, p, "Somebody", console.RoleViewer)
				}
				done = f.srv.audit.Len()
			})
			require.Equal(t, http.StatusForbidden, status, asks.path)
			require.Equal(t, code, errCode(t, raw), asks.path)
			require.Equal(t, done, f.srv.audit.Len(), "nothing was done, and nothing recorded")
			require.NoFileExists(t, filepath.Join(f.fx.dir, "new.genome"))
		}
	}
}

// Nothing changes when the record cannot be written.
func TestConsoleChangesNothingOffTheRecord(t *testing.T) {
	f := newConsoleFixture(t)
	owner := f.join(t, "Serhii", console.RoleOwner)
	logs := &syncBuffer{}
	f.srv.log = slog.New(slog.NewTextHandler(logs, nil))
	require.NoError(t, f.fx.audit.Close())
	status, raw := owner.do(t, http.MethodPut, "/v1/console/stop", owner.signStop(t, 1, true))
	require.Equal(t, http.StatusServiceUnavailable, status)
	require.Equal(t, "audit_unavailable", errCode(t, raw))
	require.Contains(t, logs.String(), "level=ERROR msg=\"sagvd console: this machine could not do what it was asked\" code=audit_unavailable err=")
	require.NoFileExists(t, f.stop.ListPath)

	m := newMoveFixture(t)
	logs = &syncBuffer{}
	m.from.srv.log = slog.New(slog.NewTextHandler(logs, nil))
	require.NoError(t, m.from.fx.audit.log.Close())
	status, raw = m.owner.do(t, http.MethodPost, "/v1/console/move", m.order(t, "order-1", nil))
	require.Equal(t, http.StatusServiceUnavailable, status)
	require.Equal(t, "audit_unavailable", errCode(t, raw))
	require.Contains(t, string(raw), "nothing was changed")
	require.Contains(t, logs.String(), "code=audit_unavailable err=")
	require.False(t, m.targetHasModel())
	require.Zero(t, m.to.actions(t)[console.ActionModelReceived], "nor was the new server asked for anything")
}

// Whose orders a server takes is said by the operator's key. One that does not
// read is somebody's, and so is one that is gone where an owner is in.
func TestConsoleMove_ByNobodysOrder(t *testing.T) {
	m := newMoveFixture(t)
	refused := func(code string) {
		t.Helper()
		status, raw := m.owner.do(t, http.MethodPost, "/v1/console/move", m.order(t, "order-1", nil))
		require.Equal(t, http.StatusConflict, status)
		require.Equal(t, code, errCode(t, raw))
	}
	key, err := os.ReadFile(m.from.stop.PublicKeyPath)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(m.from.stop.PublicKeyPath, []byte("not a key"), 0o644))
	refused("stop_key_unreadable")
	require.Zero(t, m.from.actions(t)[console.ActionMoveOrdered])
	require.NoError(t, os.WriteFile(m.from.stop.PublicKeyPath, key, 0o644))
	status, raw := m.owner.do(t, http.MethodPost, "/v1/console/move", m.order(t, "order-1", nil))
	require.Equal(t, http.StatusOK, status, string(raw))

	f := newConsoleFixture(t)
	owner := f.byHand(t, "Olena")
	require.NoError(t, os.Remove(f.stop.PublicKeyPath))
	status, raw = owner.do(t, http.MethodPost, "/v1/console/move", m.order(t, "order-2", nil))
	require.Equal(t, http.StatusConflict, status)
	require.Equal(t, "stop_key_unreadable", errCode(t, raw))
}

// The listener's identity outlives a restart: the key is read back, and a
// pass made before the restart still pins it.
func TestConsoleCertificatePersists(t *testing.T) {
	f := newConsoleFixture(t)
	cfg := DefaultConfig()
	cfg.Console = ConsoleConfig{ListenAddress: "127.0.0.1:0", Dir: f.dir}
	cfg.OperatorStop = f.stop
	again, err := consoleTLSCertificate(cfg, f.srv.mat, shared_time.NewSystemClock())
	require.NoError(t, err)
	require.Equal(t, f.certDER, again.Certificate[0])

	cfg.Console.Dir = filepath.Join(f.dir, "tls.crt")
	_, err = consoleTLSCertificate(cfg, f.srv.mat, shared_time.NewSystemClock())
	require.ErrorContains(t, err, "sagvd: console.dir: ")
}

// A certificate that is there and does not read is not made anew: every pass
// pins it, and its key would be written over with it.
func TestConsoleCertificate_OneThatDoesNotReadIsLeft(t *testing.T) {
	f := newConsoleFixture(t)
	cert, key := filepath.Join(f.dir, consoleCertFile), filepath.Join(f.dir, consoleKeyFile)
	was, err := os.ReadFile(key)
	require.NoError(t, err)
	for name, to := range map[string]string{"a link to itself": cert, "a link that leads nowhere": filepath.Join(f.dir, "nowhere")} {
		require.NoError(t, os.Remove(cert), name)
		require.NoError(t, os.Symlink(to, cert), name)
		_, err = consoleTLSCertificate(f.cfg, f.srv.mat, f.clock)
		require.ErrorContains(t, err, "sagvd: console certificate: open "+cert, name)
		now, err := os.ReadFile(key)
		require.NoError(t, err, name)
		require.Equal(t, was, now, name)
		led, err := os.Readlink(cert)
		require.NoError(t, err, name)
		require.Equal(t, to, led, name)
	}
}

// What a console keeps is its own: nobody else on the machine looks into its
// directory, or reads the key of its listener, its people and its invites.
// What is no secret anybody may read: the certificate, which everybody is
// shown, the key of the stop, and the stop list.
func TestConsole_WhoMayReadWhatItKeeps(t *testing.T) {
	f := newConsoleFixture(t)
	owner := f.join(t, "Olena", console.RoleOwner)
	status, raw := owner.doJSON(t, http.MethodPost, "/v1/console/invites", console.InviteRequest{Name: "Anna", Role: console.RoleViewer})
	require.Equal(t, http.StatusOK, status, string(raw))
	var invite console.InviteResponse
	require.NoError(t, json.Unmarshal(raw, &invite))
	status, raw = owner.do(t, http.MethodPut, "/v1/console/stop", owner.signStop(t, 1, true))
	require.Equal(t, http.StatusOK, status, string(raw))
	made := f.cfg
	made.Console.Dir = filepath.Join(f.dir, "not there before the daemon")
	_, err := consoleTLSCertificate(made, f.srv.mat, f.clock)
	require.NoError(t, err)
	for path, mode := range map[string]fs.FileMode{
		made.Console.Dir:                      0o700,
		filepath.Join(f.dir, "invites"):       0o700,
		filepath.Join(f.dir, consoleKeyFile):  0o600,
		peoplePath(f.cfg.Console):             0o600,
		f.srv.invitePath(invite.Code):         0o600,
		filepath.Join(f.dir, consoleCertFile): 0o644,
		f.stop.PublicKeyPath:                  0o644,
		f.stop.ListPath:                       0o644,
	} {
		info, err := os.Stat(path)
		require.NoError(t, err)
		require.Equal(t, mode, info.Mode().Perm(), path)
	}
}

// moveFixture is two listeners: the source with a sealed model, the target with
// none of its own and an escrow key, its private half with the target.
type moveFixture struct {
	from, to *consoleFixture
	owner    *consolePerson
	toOwner  *consolePerson
	pin      console.Pin
	key      *crypto.SigningKey
	bundle   string
}

func newMoveFixture(t *testing.T) *moveFixture {
	t.Helper()
	from := newConsoleFixture(t)
	to := newConsoleFixture(t)
	require.NoError(t, os.Remove(filepath.Join(to.fx.dir, "gen-0.genome")))
	require.NoError(t, os.Remove(filepath.Join(to.fx.dir, "gen-0.key")))
	kem, err := escrow.GenerateKey(kms.SuiteHPKEP384)
	require.NoError(t, err)
	to.srv.mat.Escrow = kem
	to.fx.server.genomes.escrow = kem
	owner, toOwner := from.join(t, "Serhii", console.RoleOwner), to.join(t, "Serhii", console.RoleOwner)
	for _, p := range []*consolePerson{owner, toOwner} { // as a person's console does once they have joined
		status, raw := p.do(t, http.MethodPut, "/v1/console/stop", p.signStop(t, 1, false))
		require.Equal(t, http.StatusOK, status, string(raw))
	}
	key, err := crypto.LoadSigningKey(crypto.SuiteEd25519, owner.priv.Seed())
	require.NoError(t, err)
	t.Cleanup(key.Zeroize)
	pin := console.Pin{Provider: string(tee.ProviderSimulated), MeasurementHex: hex.EncodeToString(to.chip.Measurement()), AttestorPublicKeyHex: hex.EncodeToString(to.chip.PublicKey())}
	return &moveFixture{from: from, to: to, owner: owner, toOwner: toOwner, pin: pin, key: key, bundle: "gen-0.genome"}
}

func (m *moveFixture) code(t *testing.T) string {
	t.Helper()
	status, raw := m.toOwner.doJSON(t, http.MethodPost, "/v1/console/invites", console.InviteRequest{Name: "Source (server)", Role: console.RolePeer, Hours: console.MovePeerHours})
	require.Equal(t, http.StatusOK, status, string(raw))
	var inv console.InviteResponse
	require.NoError(t, json.Unmarshal(raw, &inv))
	return inv.Code
}

func (m *moveFixture) order(t *testing.T, id string, mutate func(*console.MoveOrder)) []byte {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Second)
	o := console.MoveOrder{
		OrderID: id, IssuedAt: now, ExpiresAt: now.Add(10 * time.Minute), FromCertSHA256: console.CertSHA256(m.from.certDER),
		Bundle: m.bundle, SigningKeyID: console.StopKeyID,
		To: console.MoveTarget{Label: "Target", Address: m.to.srv.Addr(), ServerCertPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: m.to.certDER})), Pin: m.pin, JoinCode: m.code(t)},
	}
	if mutate != nil {
		mutate(&o)
	}
	signed, err := console.SignMoveOrder(o, m.key)
	require.NoError(t, err)
	raw, err := json.Marshal(signed)
	require.NoError(t, err)
	return raw
}

func (m *moveFixture) targetHasModel() bool {
	_, err := os.Stat(filepath.Join(m.to.fx.dir, m.bundle))
	return err == nil
}

// The move: the source verifies the target's chip itself, wraps the key to the
// key that chip named, sends the ciphertext; the target can open the model and
// the source's journal and the target's say so.
func TestConsoleMove(t *testing.T) {
	m := newMoveFixture(t)
	status, raw := m.owner.do(t, http.MethodPost, "/v1/console/move", m.order(t, "order-1", nil))
	require.Equal(t, http.StatusOK, status, string(raw))
	var resp console.MoveResponse
	require.NoError(t, json.Unmarshal(raw, &resp))
	require.Equal(t, m.bundle, resp.Bundle)
	require.Equal(t, hex.EncodeToString(m.to.chip.Measurement()), resp.TargetMeasurement)
	require.Equal(t, escrow.KeyTag(m.to.srv.mat.Escrow.PublicKey()), resp.EscrowKey)
	require.True(t, m.targetHasModel())

	got, err := os.ReadFile(filepath.Join(m.to.fx.dir, m.bundle))
	require.NoError(t, err)
	want, err := os.ReadFile(filepath.Join(m.from.fx.dir, m.bundle))
	require.NoError(t, err)
	require.Equal(t, want, got, "the bundle arrives byte for byte")

	// The target opens it with its own key, from the envelope alone.
	info, err := m.to.fx.server.genomes.inspect(genomeRef{Bundle: m.bundle})
	require.NoError(t, err)
	require.Equal(t, "escrow", info.View.KeySource)

	// The restore check on the target picks the moved model by name.
	status, raw = m.toOwner.doJSON(t, http.MethodPost, "/v1/console/restore-check", console.RestoreRequest{Bundle: m.bundle})
	require.Equal(t, http.StatusAccepted, status, string(raw))
	status, raw = m.toOwner.doJSON(t, http.MethodPost, "/v1/console/restore-check", console.RestoreRequest{Bundle: "other.genome"})
	require.Equal(t, http.StatusNotFound, status)
	require.Equal(t, "no_genome", errCode(t, raw))

	acts := m.from.actions(t)
	require.Equal(t, 1, acts[console.ActionMoveOrdered])
	require.Equal(t, 1, acts[console.ActionModelReleased])
	require.Equal(t, 1, acts[console.ActionModelSent])
	require.Equal(t, 2, m.to.actions(t)[console.ActionModelReceived], "the bundle and its envelope")

	// One order, one move.
	status, raw = m.owner.do(t, http.MethodPost, "/v1/console/move", m.order(t, "order-1", nil))
	require.Equal(t, http.StatusConflict, status)
	require.Equal(t, "order_used", errCode(t, raw))
	// And a model is not replaced under its name.
	status, raw = m.owner.do(t, http.MethodPost, "/v1/console/move", m.order(t, "order-2", nil))
	require.Equal(t, http.StatusConflict, status)
	require.Equal(t, "already_here", errCode(t, raw))
	require.Equal(t, 1, m.from.actions(t)[console.ActionModelReleased], "no key is released for a model already there")
}

// relayTo is a way to a listener that passes on whatever goes there, and
// what comes back from it once back has returned.
func relayTo(t *testing.T, to string, back func()) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = ln.Close() })
	carry := func(in net.Conn) {
		defer func() { _ = in.Close() }()
		out, err := net.Dial("tcp", to)
		if err != nil {
			t.Errorf("the relay: %v", err)
			return
		}
		defer func() { _ = out.Close() }()
		go func() {
			_, _ = io.Copy(out, in)
			_ = out.Close()
		}()
		buf := make([]byte, 64<<10)
		for {
			n, err := out.Read(buf)
			if n > 0 {
				back()
				if _, err := in.Write(buf[:n]); err != nil {
					return
				}
			}
			if err != nil {
				return
			}
		}
	}
	go func() {
		for {
			in, err := ln.Accept()
			if err != nil {
				return
			}
			go carry(in)
		}
	}()
	return ln.Addr().String()
}

// Nothing moves while the stop is on at either end, and a stop that is
// pressed while a model is on its way keeps the model's key: the key goes
// last, and neither server lets it by under a stop. The bundle that arrived
// is then a model that nothing opens on the new server. A new order after
// the lift ends the move, and the bundle is not sent again.
func TestConsoleMove_AStopInItsMiddleKeepsTheKey(t *testing.T) {
	for _, end := range []struct {
		name, code string
		released   int // what the source's journal says of the key while the stop is on
	}{{"the source", "stopped", 0}, {"the target", "target_stopped", 0}} {
		t.Run(end.name, func(t *testing.T) {
			m := newMoveFixture(t)
			by := m.owner
			if end.name == "the target" {
				by = m.toOwner
			}
			var pressed sync.Once
			way := relayTo(t, m.to.srv.Addr(), func() {
				if !m.targetHasModel() {
					return
				}
				pressed.Do(func() {
					if status, raw := by.do(t, http.MethodPut, "/v1/console/stop", by.signStop(t, 2, true)); status != http.StatusOK {
						t.Errorf("the stop was not taken: %d %s", status, raw)
					}
				})
			})
			through := func(o *console.MoveOrder) { o.To.Address = way }
			status, raw := m.owner.do(t, http.MethodPost, "/v1/console/move", m.order(t, "order-1", through))
			require.Equal(t, http.StatusConflict, status, string(raw))
			require.Equal(t, end.code, errCode(t, raw))
			require.True(t, m.targetHasModel())
			require.NoFileExists(t, filepath.Join(m.to.fx.dir, m.bundle+".escrow"))
			require.Equal(t, end.released, m.from.actions(t)[console.ActionModelReleased])
			require.Zero(t, m.from.actions(t)[console.ActionModelSent])
			require.Equal(t, 1, m.to.actions(t)[console.ActionModelReceived])

			st := m.to.check(t, m.toOwner)
			require.Equal(t, []string{m.bundle}, st.Genomes)
			require.Equal(t, []string{m.bundle}, st.Keyless)
			require.Empty(t, st.Newest())
			status, raw = m.toOwner.doJSON(t, http.MethodPost, "/v1/console/restore-check", nil)
			require.Equal(t, http.StatusConflict, status)
			require.Equal(t, "no_genome", errCode(t, raw), "there is no model that opens here")

			status, raw = m.owner.do(t, http.MethodPost, "/v1/console/move", m.order(t, "order-2", through))
			require.Equal(t, http.StatusConflict, status, "while the stop is on")
			require.Equal(t, end.code, errCode(t, raw))
			status, raw = by.do(t, http.MethodPut, "/v1/console/stop", by.signStop(t, 3, false))
			require.Equal(t, http.StatusOK, status, string(raw))
			status, raw = m.owner.do(t, http.MethodPost, "/v1/console/move", m.order(t, "order-3", through))
			require.Equal(t, http.StatusOK, status, string(raw))
			require.Equal(t, end.released+1, m.from.actions(t)[console.ActionModelReleased])
			require.Equal(t, 1, m.from.actions(t)[console.ActionModelSent])
			require.Equal(t, 2, m.to.actions(t)[console.ActionModelReceived], "the bundle once, and its envelope")
			st = m.to.check(t, m.toOwner)
			require.Empty(t, st.Keyless)
			require.Equal(t, m.bundle, st.Newest())
			info, err := m.to.fx.server.genomes.inspect(genomeRef{Bundle: m.bundle})
			require.NoError(t, err)
			require.Equal(t, "escrow", info.View.KeySource)
		})
	}
}

// An order is good for one move, whether or not the server was started again
// after it, and whether or not the segment of the log that has it is closed.
// Where it is, an order that was signed before the closing is not taken: it
// may be one of those.
func TestConsoleMove_AnOrderIsGoodForOneMoveOverRestarts(t *testing.T) {
	m := newMoveFixture(t)
	refused := func(order []byte, code string) string {
		t.Helper()
		status, raw := m.owner.do(t, http.MethodPost, "/v1/console/move", order)
		require.Equal(t, http.StatusConflict, status, string(raw))
		require.Equal(t, code, errCode(t, raw))
		return string(raw)
	}
	order := m.order(t, "order-1", nil)
	status, raw := m.owner.do(t, http.MethodPost, "/v1/console/move", order)
	require.Equal(t, http.StatusOK, status, string(raw))
	m.from.startedAgain(t, m.owner)
	refused(order, "order_used")
	refused(m.order(t, "order-2", nil), "already_here") // taken: the model is there

	// The segment is closed, with both orders in it.
	clock := shared_time.NewFakeClock(time.Now())
	m.from.clock, m.from.fx.log.Audit.SegmentEvents = clock, 2
	m.from.startedAgain(t, m.owner)
	m.from.join(t, "Anna", console.RoleViewer)
	require.Equal(t, 1, m.from.fx.audit.Len()-m.from.fx.audit.Base(), "the segment's closing opens the next one")
	refused(order, "order_used")
	m.from.startedAgain(t, m.owner)
	issued := func(o *console.MoveOrder) {
		o.IssuedAt = clock.Now().UTC().Truncate(time.Second)
		o.ExpiresAt = o.IssuedAt.Add(10 * time.Minute)
	}
	require.Contains(t, refused(order, "order_too_early"), "before this server was started")
	require.Contains(t, refused(m.order(t, "order-3", issued), "order_too_early"), "sign a new one in a few minutes")
	clock.Step(console.MoveOrderSkew - time.Minute) // as a clock that goes that far ahead would have signed one before the closing
	refused(m.order(t, "order-3", issued), "order_too_early")
	clock.Step(2 * time.Minute)
	refused(m.order(t, "order-4", issued), "already_here")
	refused(m.order(t, "order-4", issued), "order_used")

	// Past the time that an order lives there is none to be kept from.
	clock.Step(console.MoveOrderMaxAge + console.MoveOrderSkew + time.Minute)
	m.from.startedAgain(t, m.owner)
	require.Empty(t, m.from.srv.movesDone)
	require.Zero(t, m.from.srv.movesSince)
	refused(m.order(t, "order-5", issued), "already_here")
}

// An order on the record counts for as long as it could be carried out, to
// the moment, and no other record names one.
func TestConsoleMove_AnOrderCountsForAsLongAsItLives(t *testing.T) {
	const life = console.MoveOrderMaxAge + console.MoveOrderSkew
	f := newConsoleFixture(t)
	require.NoError(t, f.srv.record(console.ActionPayload{Action: console.ActionMoveOrdered, OrderID: "order-1"}))
	ordered, ok := audittest.EventAt(t, f.fx.audit, f.fx.audit.Len()-1)
	require.True(t, ok)
	require.NoError(t, f.fx.audit.emit(audit_event.KindTrustEvaluated, map[string]any{"action": console.ActionMoveOrdered, "order_id": "order-2"}))
	for after, counts := range map[time.Duration]map[string]bool{0: {"order-1": true}, life: {"order-1": true}, life + 1: {}} {
		again := &consoleServer{consoleDoor: &consoleDoor{clock: f.clock}, audit: f.fx.audit, started: ordered.OccurredAt.Add(after), movesDone: map[string]bool{}}
		require.NoError(t, again.ordersOnRecord())
		require.Equal(t, counts, again.movesDone, "%v after it", after)
	}
}

// An order may be all there is in the segment that was closed.
func TestConsoleMove_AnOrderAloneInItsSegment(t *testing.T) {
	cfg, clock := segmentedAuditConfig(t, 0, 0), shared_time.NewSystemClock()
	a, _ := openSegmentedAudit(t, cfg, clock)
	require.NoError(t, os.MkdirAll(cfg.Audit.ArchiveDirectory(), 0o700))
	require.NoError(t, a.emit(audit_event.KindConsoleAction, console.ActionPayload{Schema: console.ActionSchema, Action: console.ActionMoveOrdered, OrderID: "order-1"}))
	closeAsV0150(t, a)
	closing, ok := audittest.EventAt(t, a, 1)
	require.True(t, ok)
	again := &consoleServer{consoleDoor: &consoleDoor{clock: clock}, audit: a, started: closing.OccurredAt, movesDone: map[string]bool{}}
	require.NoError(t, again.ordersOnRecord())
	require.Empty(t, again.movesDone)
	require.Equal(t, closing.OccurredAt.Add(console.MoveOrderSkew), again.movesSince, "no order signed before then is taken")
}

// A new server that says nothing is waited for half a minute, and whoever
// ordered the move is told then.
func TestConsoleMove_ToAServerThatSaysNothing(t *testing.T) {
	system := net.DefaultResolver
	defer func() { net.DefaultResolver = system }()
	names := func(wait time.Duration) *net.Resolver {
		return &net.Resolver{PreferGo: true, Dial: func(context.Context, string, string) (net.Conn, error) {
			time.Sleep(wait)
			return nil, errors.New("nobody tells names")
		}}
	}
	// What package net reads once of this system's settings, it reads before
	// the clock of the test.
	_, err := names(0).LookupHost(t.Context(), "server.example.")
	require.ErrorContains(t, err, "nobody tells names")
	synctest.Test(t, func(t *testing.T) {
		net.DefaultResolver = names(time.Hour)
		began := time.Now()
		_, err := (&consolePeer{}).dial(t.Context(), "tcp", "server.example.:443")
		require.ErrorContains(t, err, "i/o timeout")
		require.Equal(t, 30*time.Second, time.Since(began))
		time.Sleep(24 * time.Hour) // until package net asks no more
	})
}

// An answer is a refusal from 300 on.
func TestRefusalIn(t *testing.T) {
	said := []byte(`{"code":"stopped","message":"the emergency stop is on"}`)
	require.NoError(t, refusalIn(299, said))
	for _, status := range []int{300, http.StatusConflict} {
		require.Equal(t, &peerRefusal{status, console.ErrorBody{Code: "stopped", Message: "the emergency stop is on"}}, refusalIn(status, said))
	}
	require.EqualError(t, refusalIn(http.StatusConflict, said), "409 stopped: the emergency stop is on")
}

// Why a file did not get to the new server says which file it was.
func TestConsoleMove_WhatWasNotTaken(t *testing.T) {
	require.EqualError(t, notTaken("the model", errors.New("the network is gone")), "sending the model: the network is gone")
}

// The source is on the target's list until the move is over: a model may be
// under way for as long as a move may take, and its key comes after it. The
// place an earlier order left there is no shorter one.
func TestConsoleMove_TheSourceIsLetInForTheWholeMove(t *testing.T) {
	m := newMoveFixture(t)
	clock := shared_time.NewFakeClock(time.Now())
	m.to.clock = clock
	m.to.startedAgain(t, m.toOwner)
	status, raw := m.toOwner.do(t, http.MethodPut, "/v1/console/stop", m.toOwner.signStop(t, 2, true))
	require.Equal(t, http.StatusOK, status, string(raw))
	status, raw = m.owner.do(t, http.MethodPost, "/v1/console/move", m.order(t, "order-1", nil))
	require.Equal(t, http.StatusConflict, status, string(raw))
	require.Equal(t, "target_stopped", errCode(t, raw))
	status, raw = m.toOwner.do(t, http.MethodPut, "/v1/console/stop", m.toOwner.signStop(t, 3, false))
	require.Equal(t, http.StatusOK, status, string(raw))

	clock.Step(time.Duration(console.MovePeerHours)*time.Hour - time.Minute) // the last minute of that place
	var arrived sync.Once
	way := relayTo(t, m.to.srv.Addr(), func() {
		if m.targetHasModel() {
			arrived.Do(func() { clock.Step(console.MoveMaxTime) })
		}
	})
	status, raw = m.owner.do(t, http.MethodPost, "/v1/console/move", m.order(t, "order-2", func(o *console.MoveOrder) { o.To.Address = way }))
	require.Equal(t, http.StatusOK, status, string(raw))
	require.FileExists(t, filepath.Join(m.to.fx.dir, m.bundle+".escrow"))
	require.Len(t, m.to.check(t, m.toOwner).People, 2, "the source once")
}

// closedMeanwhile is a segment of the log that is closed while it is read:
// what it had before from is there no more.
type closedMeanwhile struct {
	*store.BBoltStore
	from int
}

func (c closedMeanwhile) At(idx int) (audit_event.AuditEvent, bool, error) {
	if idx < c.from {
		return audit_event.AuditEvent{}, false, nil
	}
	return c.BBoltStore.At(idx)
}

// The orders carried out are read from the log of a daemon that is at work:
// where its segment is closed meanwhile, what was not read of it counts as
// closed, and none of it is carried out a second time.
func TestConsoleMove_AnOrderIsNotLostWhereTheSegmentIsClosedAsItIsRead(t *testing.T) {
	m := newMoveFixture(t)
	order := m.order(t, "order-1", nil)
	status, raw := m.owner.do(t, http.MethodPost, "/v1/console/move", order)
	require.Equal(t, http.StatusOK, status, string(raw))
	audit := m.from.fx.audit
	live, err := chain.OpenPersistentChain(closedMeanwhile{audit.log, audit.Len() - 1}, audit.keys)
	require.NoError(t, err)
	audit.persistent = live
	m.from.srv.movesDone = map[string]bool{}
	require.NoError(t, m.from.srv.ordersOnRecord())
	require.Empty(t, m.from.srv.movesDone, "the order's record was not read")
	status, raw = m.owner.do(t, http.MethodPost, "/v1/console/move", order)
	require.Equal(t, http.StatusConflict, status)
	require.Equal(t, "order_too_early", errCode(t, raw))
}

// Two servers hand each other a model at one time, and neither waits for the
// other. A server hands over one at a time, and says so to whoever orders a
// second.
func TestConsoleMove_TwoServersToEachOther(t *testing.T) {
	m := newMoveFixture(t)
	kem, err := escrow.GenerateKey(kms.SuiteHPKEP384)
	require.NoError(t, err)
	m.from.srv.mat.Escrow, m.from.fx.server.genomes.escrow = kem, kem
	for _, kind := range []string{".genome", ".key"} {
		raw, err := os.ReadFile(filepath.Join(m.from.fx.dir, "gen-0"+kind))
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(m.to.fx.dir, "gen-1"+kind), raw, 0o600))
	}
	key, err := crypto.LoadSigningKey(crypto.SuiteEd25519, m.toOwner.priv.Seed())
	require.NoError(t, err)
	t.Cleanup(key.Zeroize)
	back := &moveFixture{from: m.to, to: m.from, owner: m.toOwner, toOwner: m.owner, key: key, bundle: "gen-1.genome",
		pin: console.Pin{Provider: string(tee.ProviderSimulated), MeasurementHex: hex.EncodeToString(m.from.chip.Measurement()), AttestorPublicKeyHex: hex.EncodeToString(m.from.chip.PublicKey())}}

	// orders is an order that is answered, or fails, within some seconds.
	orders := func(f *moveFixture, raw []byte) (int, string) {
		ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, f.owner.base+"/v1/console/move", bytes.NewReader(raw))
		if err != nil {
			return 0, err.Error()
		}
		resp, err := f.owner.client.Do(req)
		if err != nil {
			return 0, err.Error()
		}
		defer func() { _ = resp.Body.Close() }()
		body, err := io.ReadAll(resp.Body)
		if err != nil {
			return 0, err.Error()
		}
		return resp.StatusCode, string(body)
	}
	theOther, another := back.order(t, "order-2", nil), m.order(t, "order-3", nil)
	var once sync.Once
	relay := relayTo(t, m.to.srv.Addr(), func() {
		once.Do(func() {
			status, said := orders(back, theOther)
			assert.Equal(t, http.StatusOK, status, "the other server's move: %s", said)
			status, said = orders(m, another)
			assert.Equal(t, http.StatusConflict, status, "a second one from here: %s", said)
			assert.Contains(t, said, "move_under_way")
		})
	})
	status, raw := m.owner.do(t, http.MethodPost, "/v1/console/move", m.order(t, "order-1", func(o *console.MoveOrder) { o.To.Address = relay }))
	require.Equal(t, http.StatusOK, status, string(raw))
	require.True(t, m.targetHasModel())
	require.True(t, back.targetHasModel())
}

// The record of a model's key given to another chip says what the source's own
// check of that chip saw, as the record of a peer's does: its firmware, the
// floor it was held to, and AMD's bulletins it shows no fix for.
func TestModelReleased_HasWhatTheTargetsChipShowed(t *testing.T) {
	seen := &tee.AttestationDetail{Provider: tee.ProviderGCPSEVSNP, Product: "Milan", ReportedTCB: 7,
		SEVSNP: &tee.SEVSNPReportDetail{FloorSource: "sev_snp.tcb_floor: snp 0x1f", Bulletins: &tee.SEVSNPBulletinsDetail{NotShown: []string{"AMD-SB-3016"}}}}
	order := console.MoveOrder{OrderID: "order-1", Bundle: "gen-0.genome", To: console.MoveTarget{Label: "Target"}}
	to := console.MoveResponse{TargetMeasurement: "abcd", EscrowKey: "tag"}
	record := modelReleased(console.Person{Name: "Anna"}, order, to, console.Verdict{Detail: seen})
	require.Equal(t, console.ActionPayload{Schema: console.ActionSchema, Action: console.ActionModelReleased, Person: "Anna", Subject: "Target",
		OrderID: "order-1", Bundle: "gen-0.genome", Measurement: "abcd", EscrowKey: "tag", TargetDetail: seen}, record)
	raw, err := json.Marshal(record)
	require.NoError(t, err)
	var as struct {
		Target struct {
			SEVSNP struct {
				FloorSource string `json:"floor_source"`
				Bulletins   struct {
					NotShown []string `json:"not_shown"`
				} `json:"bulletins"`
			} `json:"sev_snp"`
		} `json:"target_detail"`
	}
	require.NoError(t, json.Unmarshal(raw, &as))
	require.Equal(t, "sev_snp.tcb_floor: snp 0x1f", as.Target.SEVSNP.FloorSource)
	require.Equal(t, []string{"AMD-SB-3016"}, as.Target.SEVSNP.Bulletins.NotShown)
	// A chip that shows nothing beyond its measurement adds nothing.
	raw, err = json.Marshal(modelReleased(console.Person{Name: "Anna"}, order, to, console.Verdict{}))
	require.NoError(t, err)
	require.NotContains(t, string(raw), "target_detail")
}

// Every way an order can be wrong is refused before anything moves.
func TestConsoleMoveRefusals(t *testing.T) {
	m := newMoveFixture(t)
	refused := func(name string, body []byte, status int, code string) string {
		t.Helper()
		got, raw := m.owner.do(t, http.MethodPost, "/v1/console/move", body)
		require.Equal(t, status, got, name+": "+string(raw))
		require.Equal(t, code, errCode(t, raw), name)
		require.False(t, m.targetHasModel(), name+": nothing arrived")
		return string(raw)
	}
	logs := &syncBuffer{}
	m.from.srv.log = slog.New(slog.NewTextHandler(logs, nil))
	stranger, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	defer stranger.Zeroize()
	now := time.Now().UTC().Truncate(time.Second)
	unsigned := console.MoveOrder{OrderID: "x", IssuedAt: now, ExpiresAt: now.Add(time.Minute), FromCertSHA256: console.CertSHA256(m.from.certDER), Bundle: m.bundle, SigningKeyID: console.StopKeyID,
		To: console.MoveTarget{Address: m.to.srv.Addr(), ServerCertPEM: "x", Pin: m.pin, JoinCode: "x"}}
	forged, err := console.SignMoveOrder(unsigned, stranger)
	require.NoError(t, err)
	rawForged, err := json.Marshal(forged)
	require.NoError(t, err)

	refused("a code the target does not know", m.order(t, "e", func(o *console.MoveOrder) { o.To.JoinCode = "made-up" }), http.StatusBadGateway, "target_refused")
	refused("not an order", []byte("{}"), http.StatusForbidden, "order_refused")
	refused("another signer", rawForged, http.StatusForbidden, "order_refused")
	refused("another server", m.order(t, "a", func(o *console.MoveOrder) { o.FromCertSHA256 = console.CertSHA256(m.to.certDER) }), http.StatusForbidden, "order_refused")
	refused("out of its time", m.order(t, "b", func(o *console.MoveOrder) {
		o.IssuedAt = now.Add(-time.Hour)
		o.ExpiresAt = now.Add(-50 * time.Minute)
	}), http.StatusForbidden, "order_refused")
	refused("no such model", m.order(t, "c", func(o *console.MoveOrder) { o.Bundle = "other.genome" }), http.StatusConflict, "no_genome")
	garbledCert := m.order(t, "c1", func(o *console.MoveOrder) { o.To.ServerCertPEM = "not a certificate" })
	refused("a target with no certificate", garbledCert, http.StatusBadRequest, "target_unreadable")
	nobody, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	require.NoError(t, nobody.Close())
	refused("nobody at the target's address", m.order(t, "c3", func(o *console.MoveOrder) { o.To.Address = nobody.Addr().String() }), http.StatusBadGateway, "target_refused")
	refused("to itself", m.order(t, "c2", func(o *console.MoveOrder) {
		o.To.Address = m.from.srv.Addr()
		o.To.ServerCertPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: m.from.certDER}))
	}), http.StatusConflict, "target_is_source")

	wrong := m.pin
	wrong.MeasurementHex = strings.Repeat("ab", 32)
	refused("the target does not show the pin", m.order(t, "d", func(o *console.MoveOrder) { o.To.Pin = wrong }), http.StatusConflict, "target_unproven")
	refused("a pin that nothing can be verified by", m.order(t, "d1", func(o *console.MoveOrder) { o.To.Pin.Provider = "a chip that nobody makes" }), http.StatusConflict, "target_unproven")

	// The stop on the source releases nothing.
	status, raw := m.owner.do(t, http.MethodPut, "/v1/console/stop", m.owner.signStop(t, 2, true))
	require.Equal(t, http.StatusOK, status, string(raw))
	refused("the stop is on", m.order(t, "f", nil), http.StatusConflict, "stopped")
	status, raw = m.owner.do(t, http.MethodPut, "/v1/console/stop", m.owner.signStop(t, 3, false))
	require.Equal(t, http.StatusOK, status, string(raw))

	// The stop on the target, or one that cannot be read there: its chip's
	// answer says so, and nothing is offered to it.
	byItsAnswer := func(said string) {
		t.Helper()
		require.Contains(t, said, "is on at the new server, or cannot be read there")
		require.NotContains(t, said, "it did not take", "what it was not offered it did not refuse")
	}
	status, raw = m.toOwner.do(t, http.MethodPut, "/v1/console/stop", m.toOwner.signStop(t, 2, true))
	require.Equal(t, http.StatusOK, status, string(raw))
	byItsAnswer(refused("the stop is on at the target", m.order(t, "g", nil), http.StatusConflict, "target_stopped"))
	lift := m.toOwner.signStop(t, 3, false)
	status, raw = m.toOwner.do(t, http.MethodPut, "/v1/console/stop", lift)
	require.Equal(t, http.StatusOK, status, string(raw))
	require.NoError(t, os.WriteFile(m.to.stop.ListPath, []byte("{"), 0o644))
	byItsAnswer(refused("the stop does not read at the target", m.order(t, "g1", nil), http.StatusConflict, "target_stopped"))
	require.NoError(t, os.WriteFile(m.to.stop.ListPath, lift, 0o644))

	// This server's own key of the model does not open the model.
	own := filepath.Join(m.from.fx.dir, "gen-0.key")
	kept, err := os.ReadFile(own)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(own, []byte("no key"), 0o600))
	said := refused("no key to open the model with", m.order(t, "g2", nil), http.StatusInternalServerError, "key_unavailable")
	require.Contains(t, said, "this server could not open the model's key: ")
	require.NoError(t, os.WriteFile(own, kept, 0o600))

	// A target whose escrow key does not read cannot receive one. Its chip answers
	// for what it says.
	inside := m.to.srv.server.Handler
	m.to.srv.server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/console/check" {
			inside.ServeHTTP(w, r)
			return
		}
		challenge, ok := decodeChallenge(w, r)
		assert.True(t, ok)
		st := m.to.srv.buildState(console.Person{})
		st.EscrowPublicKeyPEM = "no key"
		state, err := json.Marshal(st)
		assert.NoError(t, err)
		evidence, err := m.to.chip.Quote(console.BindingNonce(challenge, m.to.certDER, state))
		assert.NoError(t, err)
		writeJSON(w, http.StatusOK, console.CheckResponse{State: state, Evidence: evidence})
	})
	said = refused("a key to receive under that does not read", m.order(t, "g3", nil), http.StatusConflict, "target_no_key")
	require.Contains(t, said, "the new server's key does not read: ")
	m.to.srv.server.Handler = inside

	// Nor can one with none.
	m.to.srv.mat.Escrow = nil
	refused("no key to receive under", m.order(t, "h", nil), http.StatusConflict, "target_no_key")

	// A chip whose answer does not come has proved nothing, and neither has one
	// whose answer this server has no place to verify in.
	m.to.around("/v1/console/check", func(*http.Request, func()) {})
	refused("no answer of its chip", m.order(t, "i", nil), http.StatusConflict, "target_unproven")
	file := filepath.Join(t.TempDir(), "file")
	require.NoError(t, os.WriteFile(file, nil, 0o600))
	m.from.srv.cacheDir = filepath.Join(file, "cache")
	said = refused("no place for what its chip is verified by", m.order(t, "k", nil), http.StatusConflict, "target_unproven")
	require.Contains(t, said, "the new server did not prove itself to this one: mkdir file: not a directory", "why, and not where that is on this server")
	require.Contains(t, logs.String(), `level=WARN msg="sagvd console: the move did not happen" order=k code=target_unproven detail="the new server did not prove itself to this one: `)
	require.Contains(t, logs.String(), file+": not a directory", "that is in its log")
	require.Zero(t, m.from.actions(t)[console.ActionModelSent])
}

// Two people may go by one name. What each of them does is on the record
// under their own key, and so is what a server does at another.
func TestConsole_ARecordNamesTheKeyItWasDoneUnder(t *testing.T) {
	m := newMoveFixture(t)
	first, second := m.from.join(t, "Anna", console.RoleOwner), m.from.join(t, "Anna", console.RoleOwner)
	status, raw := second.doJSON(t, http.MethodPost, "/v1/console/invites", console.InviteRequest{Name: "Boris", Role: console.RoleViewer})
	require.Equal(t, http.StatusOK, status, string(raw))
	status, raw = second.doJSON(t, http.MethodPost, "/v1/console/people/remove", console.RemoveRequest{PublicKeyHex: first.key()})
	require.Equal(t, http.StatusOK, status, string(raw))
	status, raw = m.owner.do(t, http.MethodPost, "/v1/console/move", m.order(t, "order-1", nil))
	require.Equal(t, http.StatusOK, status, string(raw))

	did := func(f *consoleFixture) map[string][]string {
		by := map[string][]string{}
		for _, p := range f.done(t) {
			by[p.Action] = append(by[p.Action], p.ByKeyHex)
		}
		return by
	}
	server, err := x509.ParseCertificate(m.from.certDER)
	require.NoError(t, err)
	source := console.PublicKeyHex(server.PublicKey.(ed25519.PublicKey))
	owner, toOwner := m.owner.key(), m.toOwner.key()
	require.Equal(t, map[string][]string{
		console.ActionPersonJoined:  {owner, first.key(), second.key()},
		console.ActionStopReady:     {owner},
		console.ActionInviteMade:    {second.key()},
		console.ActionPersonRemoved: {second.key()},
		console.ActionMoveOrdered:   {owner},
		console.ActionModelReleased: {owner},
		console.ActionModelSent:     {owner},
	}, did(m.from))
	require.Equal(t, map[string][]string{
		console.ActionPersonJoined:  {toOwner, source},
		console.ActionStopReady:     {toOwner},
		console.ActionInviteMade:    {toOwner},
		console.ActionModelReceived: {source, source},
	}, did(m.to))
}

// asked is a file on its way that knows whether anything was read of it.
type asked struct{ read atomic.Bool }

func (a *asked) Read(p []byte) (int, error) {
	a.read.Store(true)
	return len(p), nil
}

// A file is not sent to a server that does not take it: it says so before
// the first byte of it, and what is sent waits for its word.
func TestConsoleMove_NothingIsSentToAServerThatDoesNotTakeIt(t *testing.T) {
	m := newMoveFixture(t)
	var to console.MoveTarget
	m.order(t, "order-1", func(o *console.MoveOrder) { to = o.To })
	target, err := m.from.srv.dialTarget(to)
	require.NoError(t, err)
	require.NoError(t, target.call(t.Context(), http.MethodPost, "/v1/console/join", jsonBody(console.JoinRequest{Code: to.JoinCode}), nil))
	status, raw := m.toOwner.do(t, http.MethodPut, "/v1/console/stop", m.toOwner.signStop(t, 2, true))
	require.Equal(t, http.StatusOK, status, string(raw))

	var model asked
	err = target.put(t.Context(), m.bundle, &model, 1<<20, strings.Repeat("0", 64))
	require.ErrorContains(t, err, "it takes no model in")
	require.False(t, model.read.Load())
}

// The door a model comes in by: a peer or an owner, a proper name, the hash the
// sender stated, and never over a file already here. A peer gets nothing else.
func TestConsoleIncoming(t *testing.T) {
	f := newConsoleFixture(t)
	peer := f.join(t, "Other (server)", console.RolePeer)
	viewer := f.join(t, "Viewer", console.RoleViewer)
	put := func(p *consolePerson, name string, body []byte, sum string) (int, []byte) {
		req, err := http.NewRequestWithContext(context.Background(), http.MethodPut, p.base+"/v1/console/incoming/"+name, bytes.NewReader(body))
		require.NoError(t, err)
		if sum != "" {
			req.Header.Set(consoleSHA256Header, sum)
		}
		resp, err := p.client.Do(req)
		require.NoError(t, err)
		defer func() { _ = resp.Body.Close() }()
		raw, err := io.ReadAll(resp.Body)
		require.NoError(t, err)
		return resp.StatusCode, raw
	}
	body := []byte("ciphertext")
	digest := sha256.Sum256(body)
	sum := hex.EncodeToString(digest[:])

	status, raw := viewer.waitsInside(t, http.MethodPut, "/v1/console/incoming/new.genome", body, func() { t.Error("a file is asked for that is not taken from them") })
	require.Equal(t, http.StatusForbidden, status)
	require.Equal(t, "role_refused", errCode(t, raw))
	status, raw = put(peer, "..%2Fescape.genome", body, sum)
	require.Equal(t, http.StatusBadRequest, status, string(raw))
	status, raw = put(peer, "notamodel.txt", body, sum)
	require.Equal(t, http.StatusBadRequest, status)
	require.Equal(t, "name_invalid", errCode(t, raw))
	status, raw = put(peer, "new.genome", body, "")
	require.Equal(t, http.StatusBadRequest, status)
	require.Equal(t, "hash_required", errCode(t, raw))
	status, raw = put(peer, "new.genome", body, strings.Repeat("0", 64))
	require.Equal(t, http.StatusBadRequest, status)
	require.Equal(t, "hash_mismatch", errCode(t, raw))
	require.NoFileExists(t, filepath.Join(f.fx.dir, "new.genome"))

	status, raw = put(peer, "new.genome", body, sum)
	require.Equal(t, http.StatusOK, status, string(raw))
	require.FileExists(t, filepath.Join(f.fx.dir, "new.genome"))
	status, raw = put(peer, "new.genome.escrow", make([]byte, maxEnvelopeBytes+1), revocation.FileDigest(make([]byte, maxEnvelopeBytes+1)))
	require.Equal(t, http.StatusBadRequest, status)
	require.Equal(t, "not_received", errCode(t, raw), "no envelope is as long as that")
	require.NoFileExists(t, filepath.Join(f.fx.dir, "new.genome.escrow"))
	// Until its key is here too, the very file that is here is taken as that:
	// a move that was cut off between the two is begun again. Another is not.
	status, raw = put(peer, "new.genome", nil, sum)
	require.Equal(t, http.StatusOK, status, string(raw))
	var in console.IncomingResponse
	require.NoError(t, json.Unmarshal(raw, &in))
	require.Equal(t, console.IncomingResponse{Name: "new.genome", SHA256: sum, Bytes: int64(len(body))}, in)
	other := []byte("something else")
	digest = sha256.Sum256(other)
	status, raw = put(peer, "new.genome", other, hex.EncodeToString(digest[:]))
	require.Equal(t, http.StatusConflict, status)
	require.Equal(t, "already_here", errCode(t, raw))
	kept, err := os.ReadFile(filepath.Join(f.fx.dir, "new.genome"))
	require.NoError(t, err)
	require.Equal(t, body, kept)
	info, err := os.Stat(filepath.Join(f.fx.dir, "new.genome"))
	require.NoError(t, err)
	require.Equal(t, fs.FileMode(0o600), info.Mode().Perm())
	require.Equal(t, 1, f.actions(t)[console.ActionModelReceived])
	status, _ = put(peer, "new.genome.escrow", []byte("{}"), revocation.FileDigest([]byte("{}")))
	require.Equal(t, http.StatusOK, status)
	for _, name := range []string{"new.genome", "new.genome.escrow", "gen-0.genome"} {
		there, _, err := fileSHA256(filepath.Join(f.fx.dir, name))
		require.NoError(t, err)
		status, raw = put(peer, name, body, there)
		require.Equal(t, http.StatusConflict, status, "a model that opens here is not replaced: "+name)
		require.Equal(t, "already_here", errCode(t, raw))
	}

	// An owner brings one by hand, once their stop stands.
	owner := f.join(t, "Owner", console.RoleOwner)
	status, raw = owner.do(t, http.MethodPut, "/v1/console/stop", owner.signStop(t, 1, false))
	require.Equal(t, http.StatusOK, status, string(raw))
	status, raw = put(owner, "by-hand.genome", body, sum)
	require.Equal(t, http.StatusOK, status, string(raw))
	require.FileExists(t, filepath.Join(f.fx.dir, "by-hand.genome"))

	// A peer may ask the chip and hand over a model, and nothing else.
	f.check(t, peer)
	status, raw = peer.do(t, http.MethodGet, "/v1/console/journal", nil)
	require.Equal(t, http.StatusForbidden, status)
	require.Equal(t, "role_refused", errCode(t, raw))
	status, raw = peer.do(t, http.MethodPost, "/v1/console/restore-check", nil)
	require.Equal(t, http.StatusForbidden, status)
	require.Equal(t, "role_refused", errCode(t, raw))

	// Of a file whose way has ended nothing is kept that a stop would end.
	require.Eventually(t, func() bool {
		f.srv.arriveMu.Lock()
		defer f.srv.arriveMu.Unlock()
		return len(f.srv.arriving) == 0
	}, 5*time.Second, time.Millisecond)

	// What a file on its way left behind, where the daemon was cut off, is
	// removed at the next start; nothing else is.
	part := filepath.Join(f.fx.dir, incomingPrefix+"123")
	require.NoError(t, os.WriteFile(part, body, 0o600))
	require.NoError(t, os.Mkdir(filepath.Join(f.fx.dir, incomingPrefix+"dir"), 0o700))
	here, read := f.srv.bundles()
	require.True(t, read)
	f.startedAgain(t, peer)
	require.NoFileExists(t, part)
	require.DirExists(t, filepath.Join(f.fx.dir, incomingPrefix+"dir"))
	still, read := f.srv.bundles()
	require.True(t, read)
	require.Equal(t, here, still)

	// A server that keeps no models takes none in, to no other place either.
	t.Chdir(t.TempDir())
	f.srv.genomeDir = ""
	status, raw = put(peer, "another.genome", body, sum)
	require.Equal(t, http.StatusConflict, status)
	require.Equal(t, "no_genomes_here", errCode(t, raw))
	require.NoFileExists(t, "another.genome")
	still, read = f.srv.bundles()
	require.True(t, read, "it has none, and says so")
	require.Empty(t, still)
}

// A server that cannot read where it keeps its sealed models does not say that
// it has none: not at a check, and not where one is to be tried or moved.
func TestConsole_ModelsThatItCannotRead(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root reads files whatever their mode")
	}
	m := newMoveFixture(t)
	logs, at, clock := &syncBuffer{}, m.from.fx.dir, shared_time.NewFakeClock(time.Now())
	m.from.srv.log, m.from.srv.clock = slog.New(slog.NewTextHandler(logs, nil)), clock
	t.Cleanup(func() { _ = os.Chmod(at, 0o700) })
	for mode, says := range map[os.FileMode]string{0: "open " + at, 0o600: "lstat " + filepath.Join(at, m.bundle)} {
		require.NoError(t, os.Chmod(at, mode))
		st := m.from.check(t, m.owner)
		require.True(t, st.GenomesUnread)
		require.Empty(t, st.Genomes)
		status, raw := m.owner.doJSON(t, http.MethodPost, "/v1/console/restore-check", nil)
		require.Equal(t, http.StatusInternalServerError, status)
		require.Equal(t, "state_unreadable", errCode(t, raw))
		status, raw = m.owner.do(t, http.MethodPost, "/v1/console/move", m.order(t, fmt.Sprintf("closed-%o", mode), nil))
		require.Equal(t, http.StatusInternalServerError, status)
		require.Equal(t, "state_unreadable", errCode(t, raw))
		require.Equal(t, 3, strings.Count(logs.String(), says+": permission denied"), logs.String())
		again := func() int { // it is said once a minute then
			require.True(t, m.from.check(t, m.owner).GenomesUnread)
			return strings.Count(logs.String(), says+": permission denied")
		}
		require.Equal(t, 3, again())
		clock.Step(time.Minute)
		require.Equal(t, 4, again())
		require.Equal(t, 4, again())
		clock.Step(3 * time.Minute)

		require.NoError(t, os.Chmod(at, 0o700))
		st = m.from.check(t, m.owner)
		require.False(t, st.GenomesUnread)
		require.Equal(t, []string{m.bundle}, st.Genomes)
	}
	require.Empty(t, m.to.check(t, m.toOwner).Genomes)
}

// A model that the server has and cannot read is not one that is not there: a
// person who has it tried is told to have the server looked at, and the
// daemon's log names the file and the reason. Whoever names one that is not
// there names another.
func TestConsole_ATrialOfAModelThatItCannotRead(t *testing.T) {
	f := newConsoleFixture(t)
	owner := f.join(t, "Serhii", console.RoleOwner)
	logs := &syncBuffer{}
	f.fx.server.log = slog.New(slog.NewTextHandler(logs, nil))
	_, refused := f.fx.server.admit(submitRequest{Genome: genomeRef{Bundle: "other.genome"}}, admitOptions{})
	require.Equal(t, CodeGenomeNotFound, refused.code)
	require.Empty(t, logs.String())

	at, away := filepath.Join(f.fx.dir, "gen-0.key"), filepath.Join(t.TempDir(), "gen-0.key")
	require.NoError(t, os.Rename(at, away))
	require.NoError(t, os.Symlink(away, at)) // out of the folder: not to be opened by root either
	status, raw := owner.doJSON(t, http.MethodPost, "/v1/console/restore-check", nil)
	require.Equal(t, http.StatusBadRequest, status)
	require.Equal(t, CodeGenomeNotFound, errCode(t, raw))
	require.Contains(t, logs.String(), "level=ERROR msg=\"sagvd gate job refused: this host cannot read what it names\" err=")
	require.Contains(t, logs.String(), "key file gen-0.key cannot be read: openat gen-0.key: path escapes from parent")

	// Where the server keeps its models is in its log alone.
	folder := f.fx.server.genomes.cfg.BundleDir
	f.fx.server.genomes.cfg.BundleDir = filepath.Join(folder, "gen-0.genome") // it is a file
	status, raw = owner.doJSON(t, http.MethodPost, "/v1/console/restore-check", nil)
	f.fx.server.genomes.cfg.BundleDir = folder
	require.Equal(t, http.StatusInternalServerError, status)
	require.Equal(t, CodeBundleDirUnavailable, errCode(t, raw))
	require.Contains(t, string(raw), "genome.bundle_dir cannot be opened: open gen-0.genome: not a directory")
	require.Contains(t, logs.String(), "genome.bundle_dir cannot be opened: open "+folder+"/gen-0.genome: not a directory")

	// Whoever submits it again every second does not fill the log: it is said
	// the first few times, and then once a minute.
	clock := shared_time.NewFakeClock(time.Now().Add(time.Hour))
	f.fx.server.clock = clock
	again := func() int {
		_, refused := f.fx.server.admit(submitRequest{Genome: genomeRef{Bundle: "gen-0.genome", KeyFile: "gen-0.key"}}, admitOptions{})
		require.Equal(t, CodeGenomeNotFound, refused.code)
		return strings.Count(logs.String(), "level=ERROR")
	}
	for _, said := range []int{3, 4, 5, 5, 5} {
		require.Equal(t, said, again())
	}
	clock.Step(time.Minute)
	require.Equal(t, 6, again())
	require.Equal(t, 6, again())
}

// silentChip is a chip that gives no evidence.
type silentChip struct{ tee.Producer }

func (silentChip) Quote(tee.Nonce) (tee.Evidence, error) {
	return nil, errors.New("the device is gone")
}

// A server whose chip does not answer says that, and not how it stands.
func TestConsoleCheck_AChipThatDoesNotAnswer(t *testing.T) {
	f := newConsoleFixture(t)
	owner := f.join(t, "Serhii", console.RoleOwner)
	logs := &syncBuffer{}
	f.srv.log = slog.New(slog.NewTextHandler(logs, nil))
	f.srv.mat.Producer = silentChip{f.srv.mat.Producer}
	status, raw := owner.doJSON(t, http.MethodPost, "/v1/console/check", console.CheckRequest{NonceHex: strings.Repeat("00", console.NonceBytes)})
	require.Equal(t, http.StatusServiceUnavailable, status)
	require.Equal(t, "chip_unavailable", errCode(t, raw))
	require.Contains(t, logs.String(), "level=ERROR msg=\"sagvd console: this machine could not do what it was asked\" code=chip_unavailable err=\"the device is gone\"")
}

// The newest is first. One that goes while the list is made is not there.
func TestSealedAmong(t *testing.T) {
	dir := t.TempDir()
	for i, name := range []string{"older.genome", "gone.genome", "newer.genome", "newer.key"} {
		at, when := filepath.Join(dir, name), time.Now().Add(time.Duration(i)*time.Minute)
		require.NoError(t, os.WriteFile(at, nil, 0o600))
		require.NoError(t, os.Chtimes(at, when, when))
	}
	require.NoError(t, os.Mkdir(filepath.Join(dir, "directory.genome"), 0o700))
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.NoError(t, os.Remove(filepath.Join(dir, "gone.genome")))
	names, err := sealedAmong(entries)
	require.NoError(t, err)
	require.Equal(t, []string{"newer.genome", "older.genome"}, names)
}

// The hash of a file that does not read is no hash.
func TestConsoleIncoming_TheHashOfAFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "file")
	_, _, err := fileSHA256(path)
	require.ErrorIs(t, err, fs.ErrNotExist)
	require.NoError(t, os.WriteFile(path, []byte("abc"), 0o600))
	sum, size, err := fileSHA256(path)
	require.NoError(t, err)
	require.EqualValues(t, 3, size)
	require.Equal(t, "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad", sum)
	_, _, err = fileSHA256(filepath.Dir(path))
	require.Error(t, err)
}

// handsOver has p bring a file to a server's door, as another server does.
func (p *consolePerson) handsOver(ctx context.Context, name string, from io.Reader, whole []byte) (status int, said string) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, p.base+"/v1/console/incoming/"+name, from)
	if err != nil {
		return 0, err.Error()
	}
	req.Header.Set(consoleSHA256Header, revocation.FileDigest(whole))
	resp, err := p.client.Do(req)
	if err != nil {
		return 0, err.Error()
	}
	defer func() { _ = resp.Body.Close() }()
	raw, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(raw)
}

// slowly has p bring a file in two parts, and does something between them,
// once the first is on the server.
func (f *consoleFixture) slowly(t *testing.T, p *consolePerson, name string, whole []byte, between func()) (status int, said string) {
	t.Helper()
	coming, rest := io.Pipe()
	answered := make(chan struct{})
	go func() {
		defer close(answered)
		status, said = p.handsOver(t.Context(), name, coming, whole)
	}()
	_, err := rest.Write(whole[:4])
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		there, err := filepath.Glob(filepath.Join(f.fx.dir, incomingPrefix+"*"))
		return err == nil && len(there) == 1
	}, 5*time.Second, 5*time.Millisecond)
	between()
	_, err = rest.Write(whole[4:])
	require.NoError(t, err)
	require.NoError(t, rest.Close())
	<-answered
	return status, said
}

// A file that is long in coming keeps no other out, and takes nobody's name:
// of two that come under one, the first to be here whole is kept.
func TestConsoleIncoming_NothingWaitsForAFileOnItsWay(t *testing.T) {
	f := newConsoleFixture(t)
	peer := f.join(t, "Other (server)", console.RolePeer)
	quick := []byte("the quick one")
	status, said := f.slowly(t, peer, "new.genome", []byte("the slow one"), func() {
		status, said := peer.handsOver(t.Context(), "new.genome", bytes.NewReader(quick), quick)
		require.Equal(t, http.StatusOK, status, said)
	})
	require.Equal(t, http.StatusConflict, status, said)
	require.Equal(t, "already_here", errCode(t, []byte(said)))
	kept, err := os.ReadFile(filepath.Join(f.fx.dir, "new.genome"))
	require.NoError(t, err)
	require.Equal(t, quick, kept)
	require.Equal(t, 1, f.actions(t)[console.ActionModelReceived])
}

// Whether a file that has come whole is kept is asked then: of the list as it
// stands, which may have been put there by hand and so cut nothing off, of the
// record, and of the disk, which may be full before that. One that is not kept
// has no name here, and where that is a fault of the server its log has it.
func TestConsoleIncoming_OneThatIsNotKept(t *testing.T) {
	for name, tc := range map[string]struct {
		between func(t *testing.T, m *moveFixture)
		status  int
		code    string
		fault   string
	}{
		"a stop that was put there by hand": {func(t *testing.T, m *moveFixture) {
			list := m.toOwner.signStopAs(t, m.to.own(), revocation.List{Serial: 2, StopAll: true})
			require.NoError(t, os.WriteFile(m.to.stop.ListPath, list, 0o644))
		}, http.StatusConflict, "stopped", ""},
		"a record that is not written": {func(t *testing.T, m *moveFixture) {
			require.NoError(t, m.to.fx.audit.log.Close())
		}, http.StatusServiceUnavailable, "audit_unavailable", "closed"},
		"a disk that is full": {func(t *testing.T, _ *moveFixture) {
			noFileGrowsPast(t, 4)
		}, http.StatusInternalServerError, "not_written", "file too large"},
		"a directory that takes no name": {func(t *testing.T, m *moveFixture) {
			require.NoError(t, os.Chmod(m.to.fx.dir, 0o500))
		}, http.StatusInternalServerError, "not_written", "permission denied"},
		"a disk that does not say that it keeps it": {func(t *testing.T, m *moveFixture) {
			require.NoError(t, os.Chmod(m.to.fx.dir, 0o300))
		}, http.StatusInternalServerError, "not_written", "err=\"the disk did not say that it keeps the file: open "},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMoveFixture(t)
			peer := m.to.join(t, "Other (server)", console.RolePeer)
			logs := &syncBuffer{}
			m.to.srv.log = slog.New(slog.NewTextHandler(logs, nil))
			status, said := m.to.slowly(t, peer, m.bundle, []byte("ciphertext"), func() { tc.between(t, m) })
			require.NoError(t, os.Chmod(m.to.fx.dir, 0o700))
			require.Equal(t, tc.status, status, said)
			require.Equal(t, tc.code, errCode(t, []byte(said)))
			require.False(t, m.targetHasModel())
			if tc.code == "not_written" { // its name is free, and it comes when it is brought again
				noFileGrowsPast(t, 1<<40)
				status, said := peer.handsOver(t.Context(), m.bundle, strings.NewReader("ciphertext"), []byte("ciphertext"))
				require.Equal(t, http.StatusOK, status, said)
				require.True(t, m.targetHasModel())
				require.NotContains(t, logs.String(), "remove ", "a name that it did not get is not its to take away")
			}
			if tc.fault == "" {
				require.Empty(t, logs.String())
				return
			}
			require.Contains(t, logs.String(), "level=ERROR msg=\"sagvd console: this machine could not do what it was asked\" code="+tc.code+" err=")
			require.Contains(t, logs.String(), tc.fault)
		})
	}
}

// A name that is free is seen to be free, or nothing goes there: what is there
// would be written over. It is looked at before a file comes and once it has
// come, and nothing is on the record of one that was not kept.
func TestConsoleIncoming_ANameThatCannotBeLookedAt(t *testing.T) {
	m := newMoveFixture(t)
	peer := m.to.join(t, "Other (server)", console.RolePeer)
	logs := &syncBuffer{}
	m.to.srv.log = slog.New(slog.NewTextHandler(logs, nil))
	dir, away := m.to.fx.dir, m.to.fx.dir+"-away"
	hidden := func() { // the folder leads to itself: root does not look into it either
		require.NoError(t, os.Rename(dir, away))
		require.NoError(t, os.Symlink(dir, dir))
	}
	back := func() {
		require.NoError(t, os.Remove(dir))
		require.NoError(t, os.Rename(away, dir))
		require.False(t, m.targetHasModel())
		require.Zero(t, m.to.actions(t)[console.ActionModelReceived])
	}
	body := []byte("ciphertext")
	status, said := m.to.slowly(t, peer, m.bundle, body, hidden)
	back()
	require.Equal(t, http.StatusInternalServerError, status, said)
	require.Equal(t, "not_written", errCode(t, []byte(said)))
	require.Contains(t, logs.String(), `code=not_written err="lstat `)

	hidden()
	status, said = peer.handsOver(t.Context(), m.bundle, bytes.NewReader(body), body)
	back()
	require.Equal(t, http.StatusInternalServerError, status, said)
	require.Equal(t, "state_unreadable", errCode(t, []byte(said)))
	require.Contains(t, logs.String(), `code=state_unreadable err="lstat `)

	// One that is there and does not read is not another model, and not the same.
	require.NoError(t, os.Mkdir(filepath.Join(dir, m.bundle), 0o700))
	status, said = peer.handsOver(t.Context(), m.bundle, bytes.NewReader(body), body)
	require.Equal(t, http.StatusInternalServerError, status, said)
	require.Equal(t, "state_unreadable", errCode(t, []byte(said)))
	require.Contains(t, logs.String(), "is a directory")
}

func TestConsole_AKeyThatCannotBeLookedAt(t *testing.T) {
	for name, tc := range map[string]struct{ at, to, says string }{
		"a link to itself":                           {"gen-0.key", "gen-0.key", "key file gen-0.key cannot be read"},
		"a link that leads nowhere":                  {"gen-0.key", "not mounted/gen-0.key", "key file gen-0.key cannot be read"},
		"an envelope that is a link leading nowhere": {"gen-0.genome.escrow", "not mounted/gen-0.genome.escrow", ""},
	} {
		t.Run(name, func(t *testing.T) {
			f := newConsoleFixture(t)
			logs := &syncBuffer{}
			f.fx.server.log = slog.New(slog.NewTextHandler(logs, nil))
			require.Equal(t, "gen-0.key", f.srv.keyFileOf("gen-0.genome"))
			require.NoError(t, os.Remove(filepath.Join(f.fx.dir, "gen-0.key")))
			require.Empty(t, f.srv.keyFileOf("gen-0.genome"))
			require.True(t, f.srv.keyless("gen-0.genome"))
			require.NoError(t, os.Symlink(tc.to, filepath.Join(f.fx.dir, tc.at)))
			require.False(t, f.srv.keyless("gen-0.genome"))
			if tc.says == "" {
				require.Empty(t, f.srv.keyFileOf("gen-0.genome"))
				return
			}
			require.Equal(t, "gen-0.key", f.srv.keyFileOf("gen-0.genome"))
			owner := f.join(t, "Serhii", console.RoleOwner)
			status, raw := owner.doJSON(t, http.MethodPost, "/v1/console/restore-check", nil)
			require.Equal(t, http.StatusBadRequest, status)
			require.Contains(t, string(raw), tc.says)
			require.Contains(t, logs.String(), `level=ERROR msg="sagvd gate job refused: this host cannot read what it names" err=`)
			require.Contains(t, logs.String(), tc.says)
		})
	}
}

// A server that cannot begin a file says that before the file is sent.
func TestConsoleIncoming_AFolderThatTakesNoFile(t *testing.T) {
	m := newMoveFixture(t)
	peer := m.to.join(t, "Other (server)", console.RolePeer)
	logs := &syncBuffer{}
	m.to.srv.log = slog.New(slog.NewTextHandler(logs, nil))
	m.to.srv.genomeDir = filepath.Join(m.to.fx.dir, "not there")
	body := []byte("ciphertext")
	status, said := peer.handsOver(t.Context(), m.bundle, bytes.NewReader(body), body)
	require.Equal(t, http.StatusInternalServerError, status, said)
	require.Equal(t, "not_written", errCode(t, []byte(said)))
	require.Contains(t, logs.String(), "code=not_written err=")
	require.Contains(t, logs.String(), "no such file or directory")
}

// A server is on another's list for the time its invite says, whatever else
// happens: a console that crashed mid-move leaves no standing door.
func TestConsolePeerExpires(t *testing.T) {
	f := newConsoleFixture(t)
	peer := f.person(t)
	code := f.invite(t, "Other (server)", console.RolePeer, time.Hour)
	status, raw := peer.doJSON(t, http.MethodPost, "/v1/console/join", console.JoinRequest{Code: code})
	require.Equal(t, http.StatusOK, status, string(raw))
	f.check(t, peer)
	past, people := time.Now().Add(-time.Minute), slices.Clone(*f.srv.people.Load())
	people[0].ExpiresAt = &past
	f.srv.people.Store(&people)
	status, raw = peer.doJSON(t, http.MethodPost, "/v1/console/check", console.CheckRequest{NonceHex: strings.Repeat("00", console.NonceBytes)})
	require.Equal(t, http.StatusForbidden, status)
	require.Equal(t, "not_listed", errCode(t, raw))

	// A person's access does not expire with their pass.
	owner := f.join(t, "Serhii", console.RoleOwner)
	require.Nil(t, f.check(t, owner).You.ExpiresAt)
}

// A misconfigured port is refused at start, not in a crash loop.
func TestConsolePortMustBeItsOwn(t *testing.T) {
	require.True(t, sameListenPort("0.0.0.0:9443", "127.0.0.1:9443"))
	require.False(t, sameListenPort("0.0.0.0:9444", "127.0.0.1:9443", "127.0.0.1:9080"))
	require.False(t, sameListenPort("127.0.0.1:0", "127.0.0.1:0"))
	require.False(t, sameListenPort("nonsense", "127.0.0.1:9443"))
}
