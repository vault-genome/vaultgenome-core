// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/console"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
)

// doorHouse is a house with a door and one room behind it, which says who
// came in.
type doorHouse struct {
	t       *testing.T
	dir     string
	clock   *shared_time.FakeClock
	door    *consoleDoor
	issuers *x509.CertPool

	recorded []console.ActionPayload
	known    console.Person // whom the house lets in by itself
	holder   string         // whose key signs its stop list
}

func (h *doorHouse) record(p console.ActionPayload) error {
	h.recorded = append(h.recorded, p)
	return nil
}

func (h *doorHouse) knows(keyHex string) (console.Person, bool) {
	return h.known, h.known.PublicKeyHex == keyHex
}

func (h *doorHouse) stopHolder() string { return h.holder }

func (h *doorHouse) stopFor(owner ed25519.PublicKey) func() error {
	if h.holder != "" {
		return nil
	}
	return func() error { h.holder = console.PublicKeyHex(owner); return nil }
}

func newDoorHouse(t *testing.T) *doorHouse {
	t.Helper()
	h := &doorHouse{t: t, dir: t.TempDir(), clock: shared_time.NewFakeClock(time.Now().UTC().Truncate(time.Second))}
	h.opens()
	return h
}

// opens opens the door on what is in the house's directory, as a start of
// its program does.
func (h *doorHouse) opens() {
	h.t.Helper()
	d, err := newConsoleDoor(ConsoleConfig{ListenAddress: "127.0.0.1:0", Dir: h.dir}, h, h.clock, slog.New(slog.NewTextHandler(io.Discard, nil)))
	require.NoError(h.t, err)
	public, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(h.t, err)
	own := &x509.Certificate{DNSNames: []string{console.ServerName}, NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, own, own, public, key)
	require.NoError(h.t, err)
	leaf, err := x509.ParseCertificate(der)
	require.NoError(h.t, err)
	h.issuers = x509.NewCertPool()
	h.issuers.AddCert(leaf)
	d.cert = tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	mux := d.entrance()
	mux.HandleFunc("GET /room", d.listed(console.RolePeer, func(w http.ResponseWriter, _ *http.Request, p console.Person) { writeJSON(w, http.StatusOK, p) }))
	require.NoError(h.t, d.serve(mux))
	h.t.Cleanup(func() { _ = d.Close(context.Background()) })
	h.door = d
}

// person comes to the door as it stands now with a key of their own, or with
// that one's.
func (h *doorHouse) person(again ...*consolePerson) *consolePerson {
	h.t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(h.t, err)
	for _, p := range again {
		key = p.priv
	}
	return newConsolePerson(h.t, key, h.door.Addr(), h.issuers)
}

func (h *doorHouse) invited(name string, role console.Role, until time.Time) (code string) {
	h.t.Helper()
	raw, err := json.Marshal(console.Invite{Name: name, Role: role, ExpiresAt: until})
	require.NoError(h.t, err)
	code = rand.Text()
	require.NoError(h.t, os.WriteFile(h.door.invitePath(code), raw, 0o600))
	return code
}

// joins has p use that code, and gives who p is from then on.
func (h *doorHouse) joins(p *consolePerson, code string) (is console.Person) {
	h.t.Helper()
	status, raw := p.doJSON(h.t, http.MethodPost, "/v1/console/join", console.JoinRequest{Code: code})
	require.Equal(h.t, http.StatusOK, status, string(raw))
	require.NoError(h.t, json.Unmarshal(raw, &is))
	return is
}

// inside says whom the room took p for; "" where p was not let in.
func (h *doorHouse) inside(p *consolePerson) string {
	h.t.Helper()
	status, raw := p.do(h.t, http.MethodGet, "/room", nil)
	if status == http.StatusForbidden {
		require.Equal(h.t, "not_listed", errCode(h.t, raw))
		return ""
	}
	var is console.Person
	require.NoError(h.t, json.Unmarshal(raw, &is))
	return is.Name
}

// The house's stop is given to the first owner who comes, and to nobody of
// another role; whom the house knows by itself uses nobody's invitation; and
// what is let in as a server is let in for the time its invitation says.
func TestConsoleDoor_WhoComesIn(t *testing.T) {
	h := newDoorHouse(t)
	soon := h.clock.Now().Add(time.Hour)
	viewer, owner, second := h.person(), h.person(), h.person()
	h.joins(viewer, h.invited("Viewer", console.RoleViewer, soon))
	require.Empty(t, h.holder)
	require.False(t, h.recorded[0].HoldsStop)
	h.joins(owner, h.invited("Owner", console.RoleOwner, soon))
	require.Equal(t, owner.key(), h.holder)
	require.True(t, h.recorded[1].HoldsStop)
	h.joins(second, h.invited("Second", console.RoleOwner, soon))
	require.Equal(t, owner.key(), h.holder)
	require.False(t, h.recorded[2].HoldsStop)

	operator, anna := h.person(), h.person()
	h.known = console.Person{Name: "the operator", Role: console.RoleOwner, PublicKeyHex: operator.key()}
	forAnna := h.invited("Anna", console.RoleViewer, soon)
	require.Equal(t, "the operator", h.joins(operator, forAnna).Name)
	require.Equal(t, "the operator", h.inside(operator))
	require.Equal(t, "Anna", h.joins(anna, forAnna).Name)

	server := h.person()
	is := h.joins(server, h.invited("Another server", console.RolePeer, soon))
	require.Equal(t, soon, *is.ExpiresAt)
	require.Nil(t, h.joins(anna, forAnna).ExpiresAt, "a person stays")
}

// A server whose time on the list has run out comes in again by a new
// invitation, for that one's time, and is on the list once. The old place is
// not its way in, and uses up no invitation.
func TestConsoleDoor_AServerComesAgain(t *testing.T) {
	h := newDoorHouse(t)
	owner, server := h.person(), h.person()
	h.joins(owner, h.invited("Owner", console.RoleOwner, h.clock.Now().Add(time.Hour)))
	h.joins(server, h.invited("Before (server)", console.RolePeer, h.clock.Now().Add(time.Hour)))
	h.clock.Step(time.Hour)
	require.Equal(t, "Before (server)", h.inside(server), "to the last second")
	h.clock.Step(time.Second)
	require.Empty(t, h.inside(server))
	status, raw := server.doJSON(t, http.MethodPost, "/v1/console/join", console.JoinRequest{Code: "made up"})
	require.Equal(t, http.StatusForbidden, status)
	require.Equal(t, "invite_unknown", errCode(t, raw))

	until := h.clock.Now().Add(time.Hour)
	code := h.invited("Again (server)", console.RolePeer, until)
	is := h.joins(server, code)
	require.Equal(t, "Again (server)", is.Name)
	require.Equal(t, until, *is.ExpiresAt)
	require.NoFileExists(t, h.door.invitePath(code))
	require.Equal(t, "Again (server)", h.inside(server))
	status, raw = owner.do(t, http.MethodGet, "/v1/console/people", nil)
	require.Equal(t, http.StatusOK, status)
	var listed console.PeopleList
	require.NoError(t, json.Unmarshal(raw, &listed))
	require.Equal(t, []string{"Owner", "Again (server)"}, []string{listed.People[0].Name, listed.People[1].Name})
	require.Len(t, listed.People, 2)
	require.Len(t, h.recorded, 3)
}

// The door is for a key shown under TLS 1.3, and for requests of their shape.
func TestConsoleDoor_WhatItTakes(t *testing.T) {
	h := newDoorHouse(t)
	p := h.person()
	status, raw := p.do(t, http.MethodPost, "/v1/console/join", []byte(`{"code":"x","name":"and more"}`))
	require.Equal(t, http.StatusBadRequest, status)
	require.Equal(t, "decode_body", errCode(t, raw))

	old := h.person()
	c := old.client.Transport.(*http.Transport).TLSClientConfig
	c.MinVersion, c.MaxVersion = tls.VersionTLS12, tls.VersionTLS12
	resp, err := old.client.Get(old.base + "/room")
	if err == nil {
		_ = resp.Body.Close()
	}
	require.ErrorContains(t, err, "protocol version not supported")
}

// Who was let in is let in after a restart, and who was taken off is not. A
// door does not open on a list it cannot read.
func TestConsoleDoor_ThePeopleOutliveTheProgram(t *testing.T) {
	h := newDoorHouse(t)
	soon := h.clock.Now().Add(time.Hour)
	owner, anna, boris := h.person(), h.person(), h.person()
	h.joins(owner, h.invited("Owner", console.RoleOwner, soon))
	h.joins(anna, h.invited("Anna", console.RoleViewer, soon))
	h.joins(boris, h.invited("Boris", console.RoleViewer, soon))
	status, raw := owner.doJSON(t, http.MethodPost, "/v1/console/people/remove", console.RemoveRequest{PublicKeyHex: anna.key()})
	require.Equal(t, http.StatusOK, status, string(raw))
	require.NoError(t, h.door.Close(context.Background()))
	h.opens()
	require.Equal(t, "Owner", h.inside(h.person(owner)))
	require.Empty(t, h.inside(h.person(anna)))
	require.Equal(t, "Boris", h.inside(h.person(boris)))

	refuses := func() {
		t.Helper()
		_, err := newConsoleDoor(ConsoleConfig{Dir: h.dir}, h, h.clock, nil)
		require.ErrorContains(t, err, "console people list")
	}
	list := filepath.Join(h.dir, "people.json")
	require.NoError(t, os.WriteFile(list, []byte("{"), 0o600))
	refuses()
	require.NoError(t, os.Remove(list))
	require.NoError(t, os.Mkdir(list, 0o700))
	refuses()
}

// An invitation is good for three days, or for as long as its maker says, up
// to thirty.
func TestConsoleDoor_HowLongAnInvitationIsGood(t *testing.T) {
	h := newDoorHouse(t)
	owner := h.person()
	h.joins(owner, h.invited("Owner", console.RoleOwner, h.clock.Now().Add(time.Hour)))
	for asked, good := range map[int]time.Duration{0: 72 * time.Hour, -1: 72 * time.Hour, 5: 5 * time.Hour, 24 * 30: 30 * 24 * time.Hour, 24*30 + 1: 72 * time.Hour} {
		status, raw := owner.doJSON(t, http.MethodPost, "/v1/console/invites", console.InviteRequest{Name: "Anna", Role: console.RoleViewer, Hours: asked})
		require.Equal(t, http.StatusOK, status, string(raw))
		var made console.InviteResponse
		require.NoError(t, json.Unmarshal(raw, &made))
		require.Equal(t, h.clock.Now().Add(good), made.ExpiresAt, asked)
		code, err := hex.DecodeString(made.Code)
		require.NoError(t, err)
		require.Len(t, code, 32)
	}
}
