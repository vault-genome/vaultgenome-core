// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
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
	unread   error          // why it cannot say whose does
	full     error          // why its record takes nothing
}

func (h *doorHouse) record(p console.ActionPayload) error {
	if h.full != nil {
		return h.full
	}
	h.recorded = append(h.recorded, p)
	return nil
}

func (h *doorHouse) knows(keyHex string) (console.Person, bool) {
	return h.known, h.known.PublicKeyHex == keyHex
}

func (h *doorHouse) stopHolder() (string, error) { return h.holder, h.unread }

func (h *doorHouse) stopFor(owner ed25519.PublicKey) func() {
	if h.holder != "" {
		return nil
	}
	return func() { h.holder = console.PublicKeyHex(owner) }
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

// joins has p use that code, and gives who p is from then on, and whether
// there was a pass with this code to be used up.
func (h *doorHouse) joins(p *consolePerson, code string) (is console.JoinResponse) {
	h.t.Helper()
	status, raw := p.doJSON(h.t, http.MethodPost, "/v1/console/join", console.JoinRequest{Code: code})
	require.Equal(h.t, http.StatusOK, status, string(raw))
	require.NoError(h.t, json.Unmarshal(raw, &is))
	require.NotNil(h.t, is.UsedUp)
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

// An invite that the server cannot read is not told as a pass that is not known
// or was used already: a new pass might fare the same. The server's log says
// what is wrong with it.
func TestConsoleDoor_AnInviteThatCannotBeRead(t *testing.T) {
	h := newDoorHouse(t)
	logs := &syncBuffer{}
	h.door.log = slog.New(slog.NewTextHandler(logs, nil))
	borys := h.person()
	code := h.invited("Borys", console.RoleOperator, h.clock.Now().Add(time.Hour))
	at := h.door.invitePath(code)
	good, err := os.ReadFile(at)
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.Chmod(filepath.Dir(at), 0o700) })
	for says, spoils := range map[string]func() error{
		"unexpected end of JSON input": func() error { return os.WriteFile(at, good[:len(good)-1], 0o600) },
		`it names the role \"king\"`: func() error {
			return os.WriteFile(at, bytes.Replace(good, []byte(console.RoleOperator), []byte("king"), 1), 0o600)
		},
		"permission denied": func() error { return os.Chmod(filepath.Dir(at), 0) },
	} {
		if says == "permission denied" && os.Geteuid() == 0 {
			continue // root reads files whatever their mode
		}
		require.NoError(t, spoils())
		status, raw := borys.doJSON(t, http.MethodPost, "/v1/console/join", console.JoinRequest{Code: code})
		require.Equal(t, http.StatusInternalServerError, status, says)
		require.Equal(t, "invite_unreadable", errCode(t, raw), says)
		last := logs.String()[strings.LastIndex(logs.String(), "level="):]
		require.Contains(t, last, "level=ERROR")
		require.Contains(t, last, "code=invite_unreadable err=")
		require.Contains(t, last, at+": "+says)
		require.Empty(t, h.inside(borys))
		require.NoError(t, os.Chmod(filepath.Dir(at), 0o700))
		require.NoError(t, os.WriteFile(at, good, 0o600))
	}
	require.Equal(t, "Borys", h.joins(borys, code).Name)
}

// A pass that cannot be used up lets nobody in, and whoever is in already is
// told that it still can.
func TestConsoleDoor_APassThatCannotBeUsedUp(t *testing.T) {
	h := newDoorHouse(t)
	soon := h.clock.Now().Add(time.Hour)
	anna, borys := h.person(), h.person()
	h.joins(anna, h.invited("Anna", console.RoleOperator, soon))
	code := h.invited("Borys", console.RoleOperator, soon)
	invites := filepath.Dir(h.door.invitePath(code))
	require.NoError(t, os.Chmod(invites, 0o500))
	t.Cleanup(func() { _ = os.Chmod(invites, 0o700) })
	for _, p := range []*consolePerson{anna, borys} {
		logs := &syncBuffer{}
		h.door.log = slog.New(slog.NewTextHandler(logs, nil))
		status, raw := p.doJSON(t, http.MethodPost, "/v1/console/join", console.JoinRequest{Code: code})
		require.Equal(t, http.StatusInternalServerError, status)
		require.Equal(t, "invite_not_consumed", errCode(t, raw))
		require.Contains(t, logs.String(), "code=invite_not_consumed err=")
		require.Contains(t, logs.String(), "permission denied")
	}
	require.Equal(t, "Anna", h.inside(anna))
	require.Empty(t, h.inside(borys))
	require.NoError(t, os.Chmod(invites, 0o700))
	require.Equal(t, "Borys", h.joins(borys, code).Name)

	// What the record says is so, whatever comes after it: the first owner has
	// the stop, and comes in by the same pass once it can be used up.
	owner, code := h.person(), h.invited("Owner", console.RoleOwner, soon)
	require.NoError(t, os.Chmod(invites, 0o500))
	status, _ := owner.doJSON(t, http.MethodPost, "/v1/console/join", console.JoinRequest{Code: code})
	require.Equal(t, http.StatusInternalServerError, status)
	require.True(t, h.recorded[len(h.recorded)-1].HoldsStop)
	require.Equal(t, owner.key(), h.holder)
	require.NoError(t, os.Chmod(invites, 0o700))
	records := len(h.recorded)
	h.joins(owner, code)
	require.Len(t, h.recorded, records, "it is given once, and that they join is on the record")
	require.Equal(t, owner.key(), h.holder)

	// Nothing is given that the record has not first: not at a later try either.
	h.holder = ""
	next, code := h.person(), h.invited("Next", console.RoleOwner, soon)
	require.NoError(t, os.Chmod(invites, 0o500))
	for range 2 {
		h.holder = ""
		status, _ := next.doJSON(t, http.MethodPost, "/v1/console/join", console.JoinRequest{Code: code})
		require.Equal(t, http.StatusInternalServerError, status)
		require.Equal(t, next.key(), h.holder)
	}
	require.NoError(t, os.Chmod(invites, 0o700))
	require.Len(t, h.recorded, records+2)
	require.True(t, h.recorded[records].HoldsStop && h.recorded[records+1].HoldsStop)

	// A pass whose time ran out meanwhile is nobody's any more.
	require.NotEmpty(t, h.door.joining)
	h.clock.Step(2 * time.Hour)
	status, raw := next.doJSON(t, http.MethodPost, "/v1/console/join", console.JoinRequest{Code: code})
	require.Equal(t, http.StatusForbidden, status)
	require.Equal(t, "invite_expired", errCode(t, raw))
	require.Empty(t, h.door.joining)
}

// A pass by which nobody came in stays good: where the disk does not take the
// list of people the same person comes in by it later, and nobody after them.
func TestConsoleDoor_APassIsGoodUntilSomebodyIsIn(t *testing.T) {
	h := newDoorHouse(t)
	soon := h.clock.Now().Add(time.Hour)
	h.joins(h.person(), h.invited("Anna", console.RoleOperator, soon))
	code := h.invited("Borys", console.RoleOperator, soon)
	invites, list := filepath.Dir(h.door.invitePath(code)), peoplePath(h.door.cfg)
	require.NoError(t, os.WriteFile(filepath.Join(invites, "aside"), nil, 0o600), "one that a daemon left which was ended just then")
	was, err := os.ReadFile(list)
	require.NoError(t, err)
	require.NoError(t, errors.Join(os.Remove(list), os.Mkdir(list, 0o700)))
	borys := h.person()
	for range 2 {
		status, raw := borys.doJSON(t, http.MethodPost, "/v1/console/join", console.JoinRequest{Code: code})
		require.Equal(t, http.StatusInternalServerError, status)
		require.Equal(t, "people_not_written", errCode(t, raw))
		require.Empty(t, h.inside(borys))
	}
	joined := func(p *consolePerson) (n int) {
		for _, r := range h.recorded {
			if r.Action == console.ActionPersonJoined && r.PublicKeyHex == p.key() {
				n++
			}
		}
		return n
	}
	require.Equal(t, 1, joined(borys), "that they join is on the record once, however often they come")
	other := h.person()
	for _, p := range []*consolePerson{other, borys} { // who it was that comes in by the pass is not known until somebody has
		status, _ := p.doJSON(t, http.MethodPost, "/v1/console/join", console.JoinRequest{Code: code})
		require.Equal(t, http.StatusInternalServerError, status)
	}
	require.Equal(t, []int{1, 2}, []int{joined(other), joined(borys)})
	require.NoError(t, errors.Join(os.Remove(list), os.WriteFile(list, was, 0o600)))
	require.Equal(t, "Borys", h.joins(borys, code).Name)
	require.Equal(t, "Borys", h.inside(borys))
	require.Equal(t, 2, joined(borys))
	require.Empty(t, h.door.joining)
	status, raw := h.person().doJSON(t, http.MethodPost, "/v1/console/join", console.JoinRequest{Code: code})
	require.Equal(t, http.StatusForbidden, status)
	require.Equal(t, "invite_unknown", errCode(t, raw))
	left, err := os.ReadDir(invites)
	require.NoError(t, err)
	require.Empty(t, left)
}

// What stands in its place is written, though the disk does not say that it keeps
// it: whoever comes in is in, by a pass that is used up, now and once the program
// is started again; so is whoever goes gone, and a pass that was made is good. The
// log says that a power cut may undo it.
func TestConsoleDoor_WhatIsInItsPlaceIsWritten(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root opens a directory whatever its mode")
	}
	h := newDoorHouse(t)
	soon := h.clock.Now().Add(time.Hour)
	owner := h.person()
	h.joins(owner, h.invited("Anna", console.RoleOwner, soon))
	logs := &syncBuffer{}
	unsynced := func(dir string, does func()) {
		t.Helper()
		h.door.log = slog.New(slog.NewTextHandler(logs, nil))
		before := len(logs.String())
		require.NoError(t, os.Chmod(dir, 0o300)) // it takes a file, and is not opened to be synced
		does()
		require.NoError(t, os.Chmod(dir, 0o700))
		said := logs.String()[before:]
		require.Equal(t, 1, strings.Count(said, `level=WARN msg="sagvd console: a power cut may undo what was written" err="sagvd: console: write `+dir+"/"), said)
		require.NotContains(t, said, "level=ERROR")
	}
	in := func(want bool, p *consolePerson) {
		t.Helper()
		require.Equal(t, want, h.inside(p) != "")
		h.opens() // the program is started again
		require.Equal(t, want, h.inside(h.person(p)) != "")
	}

	code, borys := h.invited("Borys", console.RoleViewer, soon), h.person()
	unsynced(h.dir, func() { require.True(t, *h.joins(borys, code).UsedUp) })
	in(true, borys)
	status, raw := h.person().doJSON(t, http.MethodPost, "/v1/console/join", console.JoinRequest{Code: code})
	require.Equal(t, http.StatusForbidden, status, "two are in by one pass")
	require.Equal(t, "invite_unknown", errCode(t, raw))

	owner = h.person(owner)
	unsynced(h.dir, func() {
		status, raw := owner.doJSON(t, http.MethodPost, "/v1/console/people/remove", console.RemoveRequest{PublicKeyHex: borys.key()})
		require.Equal(t, http.StatusOK, status, string(raw))
	})
	in(false, h.person(borys))

	owner = h.person(owner)
	var made console.InviteResponse
	unsynced(filepath.Join(h.dir, "invites"), func() {
		status, raw := owner.doJSON(t, http.MethodPost, "/v1/console/invites", console.InviteRequest{Name: "Vira", Role: console.RoleViewer})
		require.Equal(t, http.StatusOK, status, string(raw))
		require.NoError(t, json.Unmarshal(raw, &made))
	})
	require.Equal(t, "Vira", h.joins(h.person(), made.Code).Name)
}

// Whoever is refused for a fault of the machine is told to have it looked at.
// Whoever looks finds the reason in its log, under the code of the answer.
func TestConsoleDoor_AFaultIsInTheLog(t *testing.T) {
	join := func(h *doorHouse, _ *consolePerson) (int, []byte) {
		return h.person().doJSON(h.t, http.MethodPost, "/v1/console/join", console.JoinRequest{Code: h.invited("Borys", console.RoleViewer, h.clock.Now().Add(time.Hour))})
	}
	invite := func(h *doorHouse, owner *consolePerson) (int, []byte) {
		return owner.doJSON(h.t, http.MethodPost, "/v1/console/invites", console.InviteRequest{Name: "Borys", Role: console.RoleViewer})
	}
	remove := func(h *doorHouse, owner *consolePerson) (int, []byte) {
		return owner.doJSON(h.t, http.MethodPost, "/v1/console/people/remove", console.RemoveRequest{PublicKeyHex: owner.key()})
	}
	noPeople := func(h *doorHouse) error {
		at := peoplePath(h.door.cfg)
		return errors.Join(os.Remove(at), os.Mkdir(at, 0o700))
	}
	for name, tc := range map[string]struct {
		spoil  func(h *doorHouse) error
		asks   func(h *doorHouse, owner *consolePerson) (int, []byte)
		status int
		code   string
		says   string
	}{
		"no record":                 {func(h *doorHouse) error { h.full = errors.New("no space left on device"); return nil }, join, http.StatusServiceUnavailable, "audit_unavailable", "level=ERROR no space left on device"},
		"a record that others have": {func(h *doorHouse) error { h.full = errLogTaken; return nil }, invite, http.StatusServiceUnavailable, "audit_unavailable", "level=WARN held by an act on it"},
		"one that says it so":       {func(h *doorHouse) error { h.full = fmt.Errorf("no record of it: %w", errLogTaken); return nil }, invite, http.StatusServiceUnavailable, "audit_unavailable", "level=WARN held by an act on it"},
		"no list for who comes in":  {noPeople, join, http.StatusInternalServerError, "people_not_written", "level=ERROR people.json"},
		"no list for who goes":      {noPeople, remove, http.StatusInternalServerError, "people_not_written", "level=ERROR people.json"},
		"no place for a pass": {func(h *doorHouse) error {
			at := filepath.Join(h.dir, "invites")
			return errors.Join(os.RemoveAll(at), os.WriteFile(at, nil, 0o600))
		}, invite, http.StatusInternalServerError, "invite_not_made", "level=ERROR not a directory"},
		"no word on who holds the stop": {func(h *doorHouse) error { h.unread = errors.New("no such key"); return nil }, remove, http.StatusConflict, "stop_key_unreadable", "level=ERROR no such key"},
	} {
		h := newDoorHouse(t)
		owner := h.person()
		h.joins(owner, h.invited("Owner", console.RoleOwner, h.clock.Now().Add(time.Hour)))
		logs := &syncBuffer{}
		h.door.log = slog.New(slog.NewTextHandler(logs, nil))
		h.holder = "somebody else's"
		require.NoError(t, tc.spoil(h), name)
		status, raw := tc.asks(h, owner)
		require.Equal(t, tc.status, status, name)
		require.Equal(t, tc.code, errCode(t, raw), name)
		level, why, _ := strings.Cut(tc.says, " ")
		require.Contains(t, logs.String(), level+` msg="sagvd console: this machine could not do what it was asked" code=`+tc.code+" err=", name)
		require.Contains(t, logs.String(), why, name)
	}
}

// No fault of the machine is answered in another way than by fault, but where
// the reason is said by whoever met it: the sealed models that cannot be read
// (bundles), a move that broke off (carryOut), and what cannot be told of a
// fleet (sayRing).
func TestConsole_AFaultIsNotAnsweredWithoutTheLog(t *testing.T) {
	said := map[string]int{"state_unreadable": 1, "move_failed": 1, "fleet_untold": 1}
	silent := regexp.MustCompile(`consoleError\(w, http\.Status(?:InternalServerError|BadGateway|ServiceUnavailable|InsufficientStorage), "([a-z_]+)"|stopRefused\{http\.Status(?:InternalServerError|BadGateway|ServiceUnavailable|InsufficientStorage), "([a-z_]+)",\s*"[^"]*", nil\}`)
	files, err := filepath.Glob("*.go")
	require.NoError(t, err)
	found := map[string]int{}
	for _, f := range files {
		raw, err := os.ReadFile(f)
		require.NoError(t, err)
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		for _, m := range silent.FindAllStringSubmatch(string(raw), -1) {
			found[m[1]+m[2]]++
		}
	}
	require.Equal(t, said, found)
}

// A program may ask again every second. The log hears of it the first three
// times, and then once a minute, and of another fault beside it at once.
func TestConsoleDoor_AFaultThatStandsDoesNotFillTheLog(t *testing.T) {
	h := newDoorHouse(t)
	logs := &syncBuffer{}
	h.door.log = slog.New(slog.NewTextHandler(logs, nil))
	fault := func(code string) {
		h.door.fault(httptest.NewRecorder(), http.StatusInternalServerError, code, "it could not", errors.New("the same reason"))
	}
	lines := func(code string) int { return strings.Count(logs.String(), "code="+code+" ") }
	var said []int
	for second := range 125 {
		before := lines("this")
		if fault("this"); lines("this") > before {
			said = append(said, second)
		}
		h.clock.Step(time.Second)
	}
	require.Equal(t, []int{0, 1, 2, 60, 120}, said)
	fault("that")
	require.Equal(t, 1, lines("that"))
}

// The house's stop is given to the first owner who comes, and to nobody of
// another role; whom the house knows by itself comes in as who they are, and
// the invitation they showed is used up; and what is let in as a server is
// let in for the time its invitation says.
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
	came := h.joins(operator, forAnna)
	require.Equal(t, "the operator", came.Name)
	require.True(t, *came.UsedUp)
	require.Equal(t, "the operator", h.inside(operator))
	require.NoFileExists(t, h.door.invitePath(forAnna))
	came = h.joins(operator, forAnna)
	require.Equal(t, "the operator", came.Name)
	require.False(t, *came.UsedUp, "somebody has used it before")
	forAnna = h.invited("Anna", console.RoleViewer, soon)
	came = h.joins(anna, forAnna)
	require.Equal(t, "Anna", came.Name)
	require.True(t, *came.UsedUp)
	require.False(t, *h.joins(anna, forAnna).UsedUp)
	require.False(t, *h.joins(anna, "nobody gave this one").UsedUp)

	server := h.person()
	is := h.joins(server, h.invited("Another server", console.RolePeer, soon))
	require.Equal(t, soon, *is.ExpiresAt)
	require.Nil(t, h.joins(anna, forAnna).ExpiresAt, "a person stays")
}

// Whoever is taken off the list, or is on it as another since, is given nothing
// more by what they had asked for before.
func TestConsoleDoor_NothingIsDoneForWhoIsOffTheList(t *testing.T) {
	h := newDoorHouse(t)
	olena, ivan := h.person(), h.person()
	h.joins(olena, h.invited("Olena", console.RoleOwner, h.clock.Now().Add(time.Hour)))
	h.joins(ivan, h.invited("Ivan", console.RoleViewer, h.clock.Now().Add(time.Hour)))
	for path, asks := range map[string]any{
		"/v1/console/invites":       console.InviteRequest{Name: "Petro again", Role: console.RoleOwner},
		"/v1/console/people/remove": console.RemoveRequest{PublicKeyHex: ivan.key()},
	} {
		body, err := json.Marshal(asks)
		require.NoError(t, err)
		for code, comesBack := range map[string]bool{"not_listed": false, "role_refused": true} {
			petro := h.person()
			h.joins(petro, h.invited("Petro", console.RoleOwner, h.clock.Now().Add(time.Hour)))
			var done int
			status, raw := petro.waitsInside(t, http.MethodPost, path, body, func() {
				status, raw := olena.doJSON(t, http.MethodPost, "/v1/console/people/remove", console.RemoveRequest{PublicKeyHex: petro.key()})
				require.Equal(t, http.StatusOK, status, string(raw))
				if comesBack {
					h.joins(petro, h.invited("Petro", console.RoleViewer, h.clock.Now().Add(time.Hour)))
				}
				done = len(h.recorded)
			})
			require.Equal(t, http.StatusForbidden, status, path)
			require.Equal(t, code, errCode(t, raw), path)
			require.Len(t, h.recorded, done, "nothing was done, and nothing recorded")
		}
	}
	require.Equal(t, "Ivan", h.inside(ivan))
}

// A server comes in again by a new invitation, for that one's time, whether
// or not its time on the list has run out, and is on the list once. The old
// place is not its way in, and uses up no invitation.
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

	// Its time has not run out yet, and the next invitation is for longer.
	h.clock.Step(time.Hour)
	require.Equal(t, "Again (server)", h.inside(server))
	until = h.clock.Now().Add(2 * time.Hour)
	code = h.invited("Once more (server)", console.RolePeer, until)
	require.Equal(t, until, *h.joins(server, code).ExpiresAt)
	require.NoFileExists(t, h.door.invitePath(code))
	h.clock.Step(2 * time.Hour)
	require.Equal(t, "Once more (server)", h.inside(server), "to that one's last second")
	require.Len(t, *h.door.people.Load(), 2)
	require.Len(t, h.recorded, 4)
	status, raw = server.doJSON(t, http.MethodPost, "/v1/console/join", console.JoinRequest{Code: code})
	require.Equal(t, http.StatusForbidden, status)
	require.Equal(t, "invite_unknown", errCode(t, raw), "an invitation is used once")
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

	refuses := func(why string) {
		t.Helper()
		_, err := newConsoleDoor(ConsoleConfig{Dir: h.dir}, h, h.clock, nil)
		require.ErrorContains(t, err, "console people list: "+why)
	}
	list := filepath.Join(h.dir, "people.json")
	require.NoError(t, os.WriteFile(list, []byte("{"), 0o600))
	refuses("unexpected end of JSON input")
	require.NoError(t, os.Remove(list))
	require.NoError(t, os.Mkdir(list, 0o700))
	refuses("read " + list)
}

// Whoever holds the emergency stop stays on the list. While it cannot be told
// who that is, nobody is taken off it.
func TestConsoleDoor_WhoHoldsTheStopStays(t *testing.T) {
	h := newDoorHouse(t)
	soon := h.clock.Now().Add(time.Hour)
	owner, anna := h.person(), h.person()
	h.joins(owner, h.invited("Owner", console.RoleOwner, soon))
	h.joins(anna, h.invited("Anna", console.RoleOwner, soon))
	refused := func(p *consolePerson, code string) {
		t.Helper()
		status, raw := owner.doJSON(t, http.MethodPost, "/v1/console/people/remove", console.RemoveRequest{PublicKeyHex: p.key()})
		require.Equal(t, http.StatusConflict, status)
		require.Equal(t, code, errCode(t, raw))
	}
	refused(owner, "holder_not_removed")
	h.unread = errors.New("the key's file: permission denied")
	refused(owner, "stop_key_unreadable")
	refused(anna, "stop_key_unreadable")
	require.Len(t, h.recorded, 2, "nothing was changed, and nothing recorded")

	h.unread = nil
	status, raw := owner.doJSON(t, http.MethodPost, "/v1/console/people/remove", console.RemoveRequest{PublicKeyHex: anna.key()})
	require.Equal(t, http.StatusOK, status, string(raw))
	require.Empty(t, h.inside(anna))
	require.Equal(t, "Owner", h.inside(owner))

	// While nobody holds it, whoever is named by no key is nobody.
	h.holder = ""
	status, raw = owner.doJSON(t, http.MethodPost, "/v1/console/people/remove", console.RemoveRequest{})
	require.Equal(t, http.StatusNotFound, status)
	require.Equal(t, "not_listed", errCode(t, raw))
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
