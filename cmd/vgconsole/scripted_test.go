// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/console"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// script is a server as its listener and its chip answer, with no daemon
// behind them. It takes the holder's stop lists as a daemon does, each above the
// one in force; whatever else becomes of a request is said by a test (onItsWay).
type script struct {
	t       *testing.T
	chip    *tee.Simulated
	cert    []byte
	journal *aJournal
	pass    console.Pass
	says    console.State // what it says of itself beside its stop and its journal

	mu    sync.Mutex
	stop  console.StopState
	lists []arrived
}

// arrived is a stop list that came to a script.
type arrived struct {
	at   time.Time
	list revocation.List
	raw  []byte
}

// scripted is this person's program over a directory, with one server, whose
// owner they are and whose stop they hold: a script. A server of v0.15.0 has no
// name of its own, and gives none.
func scripted(t *testing.T, dir string, v0150 bool) (*page, *server, *script) {
	t.Helper()
	p := startedOver(t, dir)
	s, x := p.has("Bank 1", v0150)
	return p, s, x
}

// has is one more such server of this person's.
func (p *page) has(label string, v0150 bool) (*server, *script) {
	t := p.t
	t.Helper()
	chip, err := tee.NewSimulated([]byte(label), nil)
	require.NoError(t, err)
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	of := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, of, of, pub, priv)
	require.NoError(t, err)
	x := &script{t: t, chip: chip, cert: der, journal: newJournal(t, nil)}
	x.journal.adds(t, 3, "person_joined")
	audit, err := x.journal.keys.Resolve("audit-test", keys.PurposeSigningAudit)
	require.NoError(t, err)
	spki, err := x509.MarshalPKIXPublicKey(ed25519.PublicKey(audit.PublicKey))
	require.NoError(t, err)
	x.pass = console.Pass{
		Schema: console.PassSchema, ServerLabel: label, Address: "127.0.0.1:1",
		ServerCertPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})),
		Pin: console.Pin{Provider: string(tee.ProviderSimulated), MeasurementHex: hex.EncodeToString(chip.Measurement()),
			AttestorPublicKeyHex: hex.EncodeToString(chip.PublicKey())},
		AuditPublicKeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: spki})), AuditKeyID: "audit-test",
	}
	s, err := p.app.newServer(x.pass)
	require.NoError(t, err)
	s.you = console.Person{Name: "Anna", Role: console.RoleOwner, PublicKeyHex: p.app.publicKeyHex()}
	require.NoError(t, s.keep())
	p.app.servers[s.id] = s
	s.client.Transport = x

	x.stop = console.StopState{HolderPublicKeyHex: p.app.publicKeyHex(), KeyID: console.StopKeyID}
	if !v0150 {
		x.stop.SignAs = console.StopKeyIDAt(console.StopKeyID, der)
		x.stop.KeyID = x.stop.SignAs
	}
	x.enforces(x.signed(p.app, revocation.List{Serial: 1}))
	return s, x
}

// startedAgain is the program that is started over the same directory, and the
// server in it.
func (x *script) startedAgain(p *page) (*page, *server) {
	x.t.Helper()
	p = startedOver(x.t, p.app.dir)
	s, err := p.app.Server("")
	require.NoError(x.t, err)
	s.client.Transport = x
	return p, s
}

// signed is a list as another computer of the holder's would bring it.
func (x *script) signed(a *App, l revocation.List) (revocation.List, []byte) {
	x.t.Helper()
	l.IssuedAt, l.SigningKeyID = time.Now().UTC().Truncate(time.Second), x.stop.KeyID
	signed, err := a.signList(l)
	require.NoError(x.t, err)
	return signed.List, signed.raw
}

// enforces has a list in force there.
func (x *script) enforces(l revocation.List, raw []byte) {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.stop.KeyID, x.stop.Serial, x.stop.StopAll, x.stop.Reason, x.stop.IssuedAt, x.stop.List = l.SigningKeyID, l.Serial, l.StopAll, l.Reason, l.IssuedAt, raw
}

// unread has it unable to read whose its stop is: it says what stands all the
// same, as a daemon does (operatorStop.state).
func (x *script) unread() {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.stop.HolderPublicKeyHex, x.stop.Error = "", "public_key_path: permission denied"
}

// broughtUpToDate has a server of v0.15.0 run the release of now from here on.
func (x *script) broughtUpToDate() {
	x.mu.Lock()
	defer x.mu.Unlock()
	x.stop.SignAs = console.StopKeyIDAt(console.StopKeyID, x.cert)
}

// keepsNothing is how a server of now takes a list where its disk takes nothing.
func (x *script) keepsNothing(r *http.Request, _ func(*http.Request) (*http.Response, error)) (*http.Response, error) {
	x.enforces(x.arrives(r))
	return refusal(x.t, http.StatusInternalServerError, "list_not_written"), nil
}

func (x *script) inForce() console.StopState {
	x.mu.Lock()
	defer x.mu.Unlock()
	return x.stop
}

// came are the numbers of the lists that came there, in their order.
func (x *script) came() []uint64 {
	x.mu.Lock()
	defer x.mu.Unlock()
	var out []uint64
	for _, a := range x.lists {
		out = append(out, a.list.Serial)
	}
	return out
}

func (x *script) RoundTrip(r *http.Request) (*http.Response, error) {
	if err := r.Context().Err(); err != nil {
		return nil, err // as http.Transport has it before anything is sent
	}
	switch r.Method + " " + r.URL.Path {
	case "POST /v1/console/check":
		var asked console.CheckRequest
		assert.NoError(x.t, json.NewDecoder(r.Body).Decode(&asked))
		nonce, err := hex.DecodeString(asked.NonceHex)
		assert.NoError(x.t, err)
		says := x.says
		says.Schema, says.Version, says.Stop, says.Audit = console.StateSchema, "test", x.inForce(), x.journal.stands()
		state, err := json.Marshal(says)
		assert.NoError(x.t, err)
		evidence, err := x.chip.Quote(console.BindingNonce(nonce, x.cert, state))
		assert.NoError(x.t, err)
		return answer(x.t, http.StatusOK, console.CheckResponse{State: state, Evidence: evidence}), nil
	case "GET /v1/console/journal":
		rec := httptest.NewRecorder()
		x.journal.ServeHTTP(rec, r)
		return rec.Result(), nil
	case "PUT /v1/console/stop":
		l, raw := x.arrives(r)
		if l.Serial <= x.inForce().Serial {
			return refusal(x.t, http.StatusConflict, "list_old"), nil
		}
		x.enforces(l, raw)
		return answer(x.t, http.StatusOK, x.inForce()), nil
	}
	return refusal(x.t, http.StatusNotFound, "not_scripted"), nil
}

// arrives notes a list that came.
func (x *script) arrives(r *http.Request) (l revocation.List, raw []byte) {
	raw, err := io.ReadAll(r.Body)
	assert.NoError(x.t, err)
	assert.NoError(x.t, json.Unmarshal(raw, &l))
	r.Body = io.NopCloser(bytes.NewReader(raw))
	x.mu.Lock()
	defer x.mu.Unlock()
	x.lists = append(x.lists, arrived{at: time.Now(), list: l, raw: raw})
	return l, raw
}

func refusal(t *testing.T, status int, code string) *http.Response {
	t.Helper()
	return answer(t, status, console.ErrorBody{Code: code, Message: code})
}

// errCutOff is a connection that broke off: what was sent may have come there.
var errCutOff = errors.New("read: connection reset by peer")

// finds is a verifier that says of whatever a chip shows what a test has it say.
type finds struct {
	err   error
	after time.Duration // how long it waits for the chip's maker first
}

func (f finds) Verify(tee.Evidence, tee.Nonce) (tee.Measurement, error) {
	time.Sleep(f.after)
	return nil, f.err
}

// verifies is a verifier that does something before it says what it found.
type verifies func() error

func (f verifies) Verify(tee.Evidence, tee.Nonce) (tee.Measurement, error) { return nil, f() }
