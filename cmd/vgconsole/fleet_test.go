// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"math"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/console"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
	"github.com/vault-genome/vaultgenome-core/test/fleettest"
)

// custody is the machines that keep a fleet's keys, as this program meets
// them: each has a listener under a certificate it issued, knows people by
// their keys, and answers what a custodian does
// (cmd/sagvd/custodian_console.go). The fleet they tell of is at work on
// server 1, whose sentinel takes the newest stop list a custodian holds. The
// two programs themselves meet in the dry run of the fleet-ring kit.
type custody struct {
	t        *testing.T
	ring     *fleettest.Ring
	machines []*keeper

	mu sync.Mutex
	// under is the number of a list the primary has that no machine tells of,
	// and halted says that it stops everything.
	under  uint64
	halted bool
}

// keeper is one of the machines.
type keeper struct {
	fleettest.Machine
	custody *custody
	srv     *httptest.Server

	// Under the custody's lock. policy is the one it stands under, and list
	// the stop list it goes by, or unread why it can read none; unrecorded is
	// why its record does not have that list yet.
	policy     failover.Policy
	list       []byte
	unread     string
	unrecorded string
	people     []console.Person
	codes      map[string]console.Person
	// codesFor is how long the codes it makes are good.
	codesFor time.Duration
	// asked counts the requests that reached it, and instead answers in its
	// place, where it says it did.
	asked   map[string]int
	instead func(w http.ResponseWriter, r *http.Request) bool
}

const (
	askJoin   = "POST /v1/console/join"
	askFleet  = "POST /v1/console/fleet"
	askStop   = "PUT /v1/console/stop"
	askInvite = "POST /v1/console/invites"
	askPeople = "GET /v1/console/people"
	askRemove = "POST /v1/console/people/remove"
)

func newCustody(t *testing.T, edit ...func(p *failover.Policy)) *custody {
	t.Helper()
	c := &custody{t: t, ring: fleettest.NewRing(t, 3, edit...)}
	list := c.ring.StopList(1, false, time.Now().Add(-time.Hour))
	for _, m := range c.ring.Custody {
		k := &keeper{Machine: m, custody: c, policy: c.ring.Policy, list: list, codes: map[string]console.Person{}, codesFor: 72 * time.Hour, asked: map[string]int{}}
		k.listens(k.certificate(m))
		c.machines = append(c.machines, k)
	}
	return c
}

// nextPolicy is the one the operator signed after the fleet's.
func (c *custody) nextPolicy() failover.Policy {
	next, fleet := c.ring.Policy, *c.ring.Policy.Fleet
	next.Serial, next.Fleet = c.ring.Policy.Serial+1, &fleet
	fleet.GoesOn = &failover.GoesOn{PolicySerial: c.ring.Policy.Serial, PolicySHA256: hex.EncodeToString(c.ring.Policy.Digest())}
	next, err := failover.Sign(next, c.ring.Operator)
	require.NoError(c.t, err)
	return next
}

// certificate is one that machine issues to a listener's new key.
func (k *keeper) certificate(issuer fleettest.Machine) tls.Certificate {
	public, key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(k.custody.t, err)
	der, err := failover.ConsoleCertificate(console.ServerName, public, issuer.Custodian, issuer.Sign)
	require.NoError(k.custody.t, err)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// listens has the machine answer under those certificates, and with none over
// a connection nobody proves anything on: at the address it had, or a first.
func (k *keeper) listens(shown ...tls.Certificate) {
	t := k.custody.t
	t.Helper()
	at := "127.0.0.1:0"
	if k.srv != nil {
		at = k.addr()
		k.srv.Close()
	}
	var ln net.Listener
	require.Eventually(t, func() (ok bool) {
		var err error
		ln, err = net.Listen("tcp", at)
		return err == nil
	}, 10*time.Second, 10*time.Millisecond)
	k.srv = &httptest.Server{Listener: ln, Config: &http.Server{Handler: http.HandlerFunc(k.serve), ErrorLog: log.New(io.Discard, "", 0), ReadHeaderTimeout: 5 * time.Second}}
	if len(shown) > 0 {
		k.srv.TLS = &tls.Config{Certificates: shown, ClientAuth: tls.RequireAnyClientCert, MinVersion: tls.VersionTLS13}
		k.srv.StartTLS()
	} else {
		k.srv.Start()
	}
	t.Cleanup(k.srv.Close)
}

func (k *keeper) addr() string { return k.srv.Listener.Addr().String() }

func (k *keeper) serve(w http.ResponseWriter, r *http.Request) {
	c, what := k.custody, r.Method+" "+r.URL.Path
	c.mu.Lock()
	k.asked[what]++
	instead := k.instead
	c.mu.Unlock()
	if instead != nil && instead(w, r) {
		return
	}
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	status, answer := k.answer(what, console.PublicKeyHex(r.TLS.PeerCertificates[0].PublicKey.(ed25519.PublicKey)), body)
	if code, refused := answer.(string); refused {
		answer = console.ErrorBody{Code: code, Message: "no"}
	}
	w.WriteHeader(status)
	if raw, ok := answer.([]byte); ok {
		_, _ = w.Write(raw)
		return
	}
	_ = json.NewEncoder(w).Encode(answer)
}

// answer is what the machine does when it is asked, and says.
func (k *keeper) answer(what, key string, body []byte) (int, any) {
	c, now := k.custody, time.Now()
	who := slices.IndexFunc(k.people, func(p console.Person) bool { return p.PublicKeyHex == key })
	var me console.Person
	switch {
	case key == console.PublicKeyHex(c.ring.Operator.Public().Bytes):
		me = console.Person{Name: fleettest.OperatorKeyID, Role: console.RoleOwner, PublicKeyHex: key}
	case who >= 0:
		me = k.people[who]
	}
	read := func(v any) { require.NoError(c.t, json.Unmarshal(body, v)) }
	if what == askJoin {
		var asked console.JoinRequest
		read(&asked)
		invited, known := k.codes[asked.Code]
		switch {
		case me.Name != "":
			return http.StatusOK, me
		case !known:
			return http.StatusForbidden, "invite_unknown"
		}
		delete(k.codes, asked.Code)
		invited.PublicKeyHex, invited.AddedAt = key, now
		k.people = append(k.people, invited)
		return http.StatusOK, invited
	}
	switch {
	case me.Name == "":
		return http.StatusForbidden, "not_listed"
	case what != askFleet && me.Role != console.RoleOwner:
		return http.StatusForbidden, "role_refused"
	}
	switch what {
	case askFleet:
		var asked console.CheckRequest
		read(&asked)
		nonce, err := hex.DecodeString(asked.NonceHex)
		require.NoError(c.t, err)
		return http.StatusOK, k.view(k.Machine, failover.ConsoleAsk{Asker: key, Nonce: nonce}, now)
	case askStop:
		return k.take(body)
	case askInvite:
		var asked console.InviteRequest
		read(&asked)
		code := k.SigningKeyID + "-" + asked.Name
		k.codes[code] = console.Person{Name: asked.Name, Role: asked.Role}
		return http.StatusOK, console.InviteResponse{Code: code, ExpiresAt: now.Add(k.codesFor)}
	case askPeople:
		return http.StatusOK, console.PeopleList{People: k.people}
	case askRemove:
		var asked console.RemoveRequest
		read(&asked)
		gone := slices.IndexFunc(k.people, func(p console.Person) bool { return p.PublicKeyHex == asked.PublicKeyHex })
		if gone < 0 {
			return http.StatusNotFound, "not_listed"
		}
		k.people = slices.Delete(k.people, gone, gone+1)
		return http.StatusOK, console.PeopleList{People: k.people}
	}
	return http.StatusNotFound, "no_such"
}

// view is what a machine that signs as that one tells of the fleet.
func (k *keeper) view(as fleettest.Machine, ask failover.ConsoleAsk, at time.Time) []byte {
	c := k.custody
	var seen *failover.RingSeen
	if k.Index != 0 {
		seen = c.ring.Seen(at, at.Add(-time.Hour), 1)
		seen.Heartbeat, seen.HeardAt = c.heartbeat(at), at.UTC()
	}
	stop := failover.StopSeen{List: k.list, NotRecorded: k.unrecorded}
	if k.unread != "" {
		stop = failover.StopSeen{Error: k.unread}
	}
	v, err := failover.SignFleetView(k.policy, seen, stop, ask, at, as.Custodian, as.Sign)
	require.NoError(c.t, err)
	raw, err := failover.EncodeFleetView(v)
	require.NoError(c.t, err)
	return raw
}

// heartbeat is what the primary's sentinel says.
func (c *custody) heartbeat(at time.Time) []byte {
	var newest revocation.List
	for _, k := range c.machines[:3] {
		if l := c.read(k.list); l.Serial > newest.Serial {
			newest = l
		}
	}
	return c.ring.Heartbeat(1, c.ring.Policy.RingFrom(), uint64(at.Unix()), at, func(h *sentinel.Heartbeat) {
		h.StopSerial = max(newest.Serial, c.under)
		if newest.StopAll && newest.Serial >= c.under || c.halted {
			h.Status, h.Halt = sentinel.StatusStopped, &sentinel.Halt{Reason: sentinel.HaltOperator}
		}
	})
}

func (c *custody) read(raw []byte) revocation.List {
	l, err := revocation.Parse(raw, c.ring.Operator.Public(), fleettest.OperatorKeyID)
	require.NoError(c.t, err)
	return l
}

// take takes a stop list the operator signed, as custodianConsole.handleStop
// does.
func (k *keeper) take(raw []byte) (int, any) {
	c := k.custody
	l, err := revocation.Parse(raw, c.ring.Operator.Public(), fleettest.OperatorKeyID)
	if err != nil {
		return http.StatusForbidden, "list_refused"
	}
	cur := c.read(k.list)
	switch {
	case k.unread != "" && string(raw) == string(k.list): // the one its record names, put back in its place
		k.unread = ""
	case k.unread != "":
		return http.StatusConflict, "list_unreadable"
	case l.Serial == cur.Serial && string(l.Digest()) == string(cur.Digest()):
	case l.Serial <= cur.Serial:
		return http.StatusConflict, "list_old"
	}
	k.list = raw
	return http.StatusOK, console.StopState{Serial: l.Serial, StopAll: l.StopAll, List: raw, NotRecorded: k.unrecorded}
}

// times is how often the machine was asked that.
func (k *keeper) times(what string) int {
	k.custody.mu.Lock()
	defer k.custody.mu.Unlock()
	return k.asked[what]
}

// does changes the machines while they answer.
func (c *custody) does(change func()) {
	c.mu.Lock()
	defer c.mu.Unlock()
	change()
}

// refusing answers every request to that address so.
func refusing(what string, status int, code string) func(w http.ResponseWriter, r *http.Request) bool {
	return func(w http.ResponseWriter, r *http.Request) bool {
		if what != "" && what != r.Method+" "+r.URL.Path {
			return false
		}
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(console.ErrorBody{Code: code, Message: "no"})
		return true
	}
}

// pass is the pass of the fleet, with a code of every machine for that person
// where one is named.
func (c *custody) pass(name string) []byte {
	c.t.Helper()
	at := map[string]string{}
	for _, k := range c.machines {
		at[k.SigningKeyID] = k.addr()
	}
	p, err := console.NewFleetPass(c.ring.Raw, c.ring.Operator.Public(), fleettest.OperatorKeyID, at)
	require.NoError(c.t, err)
	if name != "" {
		c.does(func() {
			for i, k := range c.machines {
				p.Machines[i].InviteCode = k.SigningKeyID + "-" + name
				k.codes[p.Machines[i].InviteCode] = console.Person{Name: name, Role: console.RoleViewer}
			}
		})
	}
	raw, err := json.Marshal(p)
	require.NoError(c.t, err)
	return raw
}

// person is somebody's console, and operator that of whoever holds the
// operator's key. Each has the pass of the fleet, and asks nobody yet.
func (c *custody) person(name string) *fleet {
	c.t.Helper()
	a, err := newApp(c.t.TempDir())
	require.NoError(c.t, err)
	require.NoError(c.t, a.Open(c.pass(name)))
	return a.Fleet()
}

func (c *custody) operator() *fleet {
	c.t.Helper()
	dir := c.t.TempDir()
	require.NoError(c.t, os.WriteFile(filepath.Join(dir, "identity.seed"), c.ring.Operator.Seed(), 0o600))
	a, err := newApp(dir)
	require.NoError(c.t, err)
	require.NoError(c.t, a.Open(c.pass("Anna"))) // the pass they are about to send
	return a.Fleet()
}

// again is that person's console, closed and started anew.
func (c *custody) again(f *fleet) *fleet {
	c.t.Helper()
	f.app.close()
	a, err := newApp(f.app.dir)
	require.NoError(c.t, err)
	return a.Fleet()
}

// asks has the machines asked once, each in its turn, by a person who looks
// at the page, and gives what the page then shows.
func asks(f *fleet) console.FleetShown {
	f.See()
	for _, m := range f.machines {
		m.ask(context.Background())
	}
	return f.See()
}

// brings has the machines brought the list they lack, each in its turn.
func brings(f *fleet) {
	for _, m := range f.machines {
		m.bring(context.Background())
	}
}

// states is what the page says of the custodians, in the pass's order.
func states(shown console.FleetShown) (s []console.MachineState) {
	for _, c := range shown.Custodians {
		s = append(s, c.State)
	}
	return s
}

// checked is what `vgconsole check` prints of that person's fleet, and how it
// ends.
func checked(t *testing.T, f *fleet) (fleetAnswer, int) {
	t.Helper()
	var (
		out   bytes.Buffer
		shown fleetAnswer
	)
	rc := checkCmd([]string{"--data-dir", f.app.dir}, &out)
	require.NoError(t, json.Unmarshal(out.Bytes(), &shown), out.String())
	return shown, rc
}

// From a terminal the fleet is checked as the page has it: every machine is
// asked once, and lets the person in by their pass. The turn and the primary
// are there, which the operator signs the next policy with. A script learns by
// the exit code whether every machine proved itself, and whether the
// custodians agree.
func TestFleet_CheckedFromATerminal(t *testing.T) {
	t.Parallel()
	c := newCustody(t, func(p *failover.Policy) {
		p.Fleet.GoesOn = &failover.GoesOn{PolicySerial: 6, PolicySHA256: strings.Repeat("06", 32), Turn: 4}
	})
	f := c.person("Anna")
	shown, rc := checked(t, f)
	require.Zero(t, rc, "%+v", shown.FleetShown)
	require.True(t, shown.Pass)
	require.False(t, shown.CanStop)
	require.Equal(t, console.FleetRunning, shown.State)
	require.Equal(t, []uint64{4, 1}, []uint64{shown.Turn, uint64(shown.Primary)})
	for _, k := range c.machines {
		require.Equal(t, []int{1, 1}, []int{k.times(askJoin), k.times(askFleet)})
	}
	shown, rc = checked(t, f)
	require.Zero(t, rc)
	require.Equal(t, 1, c.machines[0].times(askJoin), "the code is used once")

	// Nor does a fleet stand for a server beside it that could not be opened.
	beside := filepath.Join(f.app.dir, "servers", strings.Repeat("01", 8)+".json")
	require.NoError(t, os.MkdirAll(filepath.Dir(beside), 0o700))
	require.NoError(t, os.WriteFile(beside, []byte("{"), 0o600))
	shown, rc = checked(t, f)
	require.Equal(t, 1, rc)
	require.Equal(t, console.FleetRunning, shown.State)
	require.NoError(t, os.Remove(beside))

	// One that does not answer, or cannot read a stop list, did not prove
	// itself: the reserve too. The others show the fleet still.
	for i := range c.machines {
		c.does(func() { c.machines[i].instead = refusing("", http.StatusServiceUnavailable, "fleet_untold") })
		shown, rc = checked(t, f)
		require.Equal(t, 1, rc, "machine %d", i)
		require.Equal(t, console.FleetRunning, shown.State)
		require.Equal(t, console.MachineBusy, shown.Custodians[i].State)
		c.does(func() { c.machines[i].instead = nil })
	}
	c.does(func() { c.machines[1].unread = "no such file" })
	shown, rc = checked(t, f)
	require.Equal(t, 1, rc)
	require.Equal(t, console.MachineLocked, shown.Custodians[1].State)

	// Under the next policy there is nothing to be told by this pass, and no
	// turn: the page says so, and the exit code.
	next := c.ring.Policy
	next.Serial = 8
	next, err := failover.Sign(next, c.ring.Operator)
	require.NoError(t, err)
	c.does(func() {
		c.machines[1].unread = ""
		for _, k := range c.machines {
			k.policy = next
		}
	})
	shown, rc = checked(t, f)
	require.Equal(t, 1, rc)
	require.Equal(t, console.FleetOtherPolicy, shown.State)
	require.Equal(t, []uint64{0, 0, 8}, []uint64{shown.Turn, uint64(shown.Primary), shown.Custodians[0].Policy})
}

// The operator's lists are the open page's to keep, to sign and to bring: a
// check beside it tells which is in force, and leaves everything as it was.
func TestFleet_ACheckTouchesNoStop(t *testing.T) {
	t.Parallel()
	c := newCustody(t)
	f := c.operator()
	require.NoError(t, f.Stop(true)) // 1, as the list the machines hold: nobody was asked before
	kept, err := os.ReadFile(f.app.stopsPath())
	require.NoError(t, err)
	shown, rc := checked(t, f)
	require.Zero(t, rc)
	require.True(t, shown.CanStop)
	require.True(t, shown.StopAll, "it is signed on this computer")
	require.Equal(t, console.FleetStopping, shown.State)
	require.False(t, shown.Custodians[0].Stop, "a list of that number, and another one")

	c.does(func() { c.machines[2].list = c.ring.StopList(5, false, time.Now()) }) // signed elsewhere
	shown, _ = checked(t, f)
	require.False(t, shown.StopAll, "the newest list lifts it")
	require.Equal(t, []bool{false, false, true}, []bool{shown.Custodians[0].Stop, shown.Custodians[1].Stop, shown.Custodians[2].Stop})
	after, err := os.ReadFile(f.app.stopsPath())
	require.NoError(t, err)
	require.Equal(t, string(kept), string(after))
	for _, k := range c.machines {
		require.Zero(t, k.times(askStop))
	}
}

// Which views prove the fleet, and which do not.
func TestProved(t *testing.T) {
	t.Parallel()
	view := func(primary uint32, states ...console.MachineState) console.FleetShown {
		shown := console.FleetShown{Primary: primary}
		for _, s := range states {
			shown.Custodians = append(shown.Custodians, console.CustodianShown{State: s})
		}
		return shown
	}
	require.True(t, proved(view(1, console.MachineAnswers, console.MachineAnswers, console.MachineAnswers)))
	require.True(t, proved(view(3, console.MachineAnswers, console.MachineAnswers, console.MachineReplaced)), "nothing is asked of one that was replaced")
	require.False(t, proved(view(0, console.MachineAnswers, console.MachineAnswers, console.MachineAnswers)), "they do not agree")
	for _, s := range []console.MachineState{console.MachineAsking, console.MachineSilent, console.MachineBusy, console.MachineOtherPolicy, console.MachineClosed, console.MachinePassUntaken, console.MachineUnproven, console.MachineLocked} {
		require.False(t, proved(view(1, console.MachineAnswers, console.MachineAnswers, s)), s)
	}
}

// A person who was invited opens the pass, and sees the fleet: each machine
// lets them in by the code it made, once, and knows them by their key from
// then on.
func TestFleet_AnInvitedPersonSeesIt(t *testing.T) {
	t.Parallel()
	c := newCustody(t)
	f := c.person("Anna")
	shown := f.See()
	require.Equal(t, console.FleetAsking, shown.State)
	require.Zero(t, c.machines[0].times(askJoin), "nobody is asked by drawing the page")

	shown = asks(f)
	require.Equal(t, console.FleetRunning, shown.State, "%+v", shown)
	require.Equal(t, uint32(1), shown.Primary)
	require.Equal(t, uint32(3), shown.Next)
	require.Equal(t, []console.MachineState{console.MachineAnswers, console.MachineAnswers, console.MachineAnswers, console.MachineAnswers}, states(shown))
	raw, err := os.ReadFile(f.app.fleetPath())
	require.NoError(t, err)
	require.NotContains(t, string(raw), "-Anna", "a code that was used is kept nowhere")
	info, err := os.Stat(f.app.fleetPath())
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())

	f = c.again(f)
	require.Equal(t, console.FleetRunning, asks(f).State)
	for _, k := range c.machines {
		require.Equal(t, 1, k.times(askJoin))
		require.Equal(t, 2, k.times(askFleet))
	}

	// The operator's lists are the operator's to sign, and to bring.
	require.ErrorIs(t, f.Stop(true), errNotOperator)
	c.does(func() { c.machines[2].list = c.ring.StopList(2, true, time.Now()) })
	require.True(t, asks(f).StopAll)
	c.does(func() { c.machines[1].list = c.ring.StopList(9, false, time.Now().Add(-time.Hour)) })
	asks(f)
	brings(f)
	for _, k := range c.machines {
		require.Zero(t, k.times(askStop))
	}
	require.Empty(t, f.stops.Signed)
	require.False(t, f.bringing())
}

// A code one of the machines does not know any more keeps nobody out who is
// on its list, and a machine that lets nobody in says so.
func TestFleet_ACodeOfNoUse(t *testing.T) {
	t.Parallel()
	c := newCustody(t)
	f := c.person("Anna")
	c.does(func() { clear(c.machines[1].codes) })
	shown := asks(f)
	require.Equal(t, console.FleetRunning, shown.State)
	require.Equal(t, console.MachineClosed, shown.Custodians[1].State)
	require.Empty(t, f.machines[1].code)

	// So it is with one that came too late.
	f = c.person("Vera")
	c.does(func() { c.machines[1].instead = refusing(askJoin, http.StatusForbidden, "invite_expired") })
	require.Equal(t, console.MachineClosed, asks(f).Custodians[1].State)
	require.Empty(t, f.machines[1].code)
	c.does(func() { c.machines[1].instead = nil })

	// A machine that cannot answer now is asked with the code again.
	f = c.person("Boris")
	c.does(func() { c.machines[0].instead = refusing(askJoin, http.StatusServiceUnavailable, "audit_unavailable") })
	require.Equal(t, console.MachineBusy, asks(f).Custodians[0].State)
	require.NotEmpty(t, f.machines[0].code)
	require.Equal(t, 2, c.machines[0].times(askFleet), "Anna's question and Vera's, and no other")
	c.does(func() { c.machines[0].instead = nil })
	require.Equal(t, console.MachineAnswers, asks(f).Custodians[0].State)
	require.Empty(t, f.machines[0].code)
}

// A machine that cannot take a pass for a reason of its own is one to have
// looked at, and not one that is busy: the screen says so, and the pass is
// kept, and brought to it once a minute, not once a second. Whoever is on its
// list already sees the fleet all the same.
func TestFleet_APassThatAMachineCannotTake(t *testing.T) {
	t.Parallel()
	for _, says := range []string{"invite_unreadable", "invite_not_consumed", "people_not_written"} {
		c := newCustody(t)
		require.Equal(t, console.FleetRunning, asks(c.person("Olga")).State)
		f := c.person("Anna")
		c.does(func() {
			for _, k := range c.machines[:2] {
				k.instead = refusing(askJoin, http.StatusInternalServerError, says)
			}
		})
		joins := func() []int { return []int{c.machines[0].times(askJoin), c.machines[1].times(askJoin)} }
		for range 3 {
			shown := asks(f)
			require.Equal(t, console.FleetPassUntaken, shown.State)
			require.Equal(t, []console.MachineState{console.MachinePassUntaken, console.MachinePassUntaken, console.MachineAnswers}, states(shown)[:3])
			require.Equal(t, []int{2, 2}, joins(), "Olga's and one of Anna's")
		}
		raw, err := os.ReadFile(f.app.fleetPath())
		require.NoError(t, err)
		require.Contains(t, string(raw), f.machines[0].code, "the next start of the program has it")

		// The first is put right: it takes the pass a minute after it said that
		// it could not, and not before.
		c.does(func() { c.machines[0].instead = nil })
		for _, m := range f.machines[:2] {
			m.untaken.at = wallClock().Add(-59 * time.Second)
		}
		require.Equal(t, console.FleetPassUntaken, asks(f).State)
		require.Equal(t, []int{2, 2}, joins())
		for _, m := range f.machines[:2] {
			m.untaken.at = wallClock().Add(-time.Minute)
		}
		shown := asks(f)
		require.Equal(t, console.FleetRunning, shown.State)
		require.Equal(t, []console.MachineState{console.MachineAnswers, console.MachinePassUntaken, console.MachineAnswers}, states(shown)[:3])
		require.Equal(t, []int{3, 3}, joins())
		require.Empty(t, f.machines[0].code)
		require.Nil(t, f.machines[0].untaken)

		// Anna gets another pass, which the first cannot take: she is let in there.
		c.does(func() { c.machines[0].instead = refusing(askJoin, http.StatusInternalServerError, says) })
		f.machines[0].code = "another"
		require.Equal(t, console.MachineAnswers, asks(f).Custodians[0].State)
		require.Equal(t, 4, c.machines[0].times(askJoin))
		require.Equal(t, "another", f.machines[0].code)

		// She is off its list: what it told her before counts no more.
		c.does(func() { c.machines[0].people = nil })
		require.NotNil(t, f.machines[0].told)
		require.Equal(t, console.MachinePassUntaken, asks(f).Custodians[0].State)
		require.Nil(t, f.machines[0].told)
	}
}

// What a machine comes to that does not answer as it should, in one word, and
// what the console believes of it then. The other two custodians show the
// fleet still.
func TestFleet_AMachineThatDoesNotAnswerAsItShould(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct {
		does func(c *custody, k *keeper)
		want console.MachineState
		// kept says that what the machine told before counts for a while yet,
		// and reached that its listener was sent the question.
		kept, reached bool
	}{
		"gone":      {does: func(_ *custody, k *keeper) { k.srv.Close() }, want: console.MachineSilent, kept: true},
		"no answer": {does: func(_ *custody, k *keeper) { k.instead = hangs }, want: console.MachineSilent, kept: true, reached: true},
		"cut off": {does: func(_ *custody, k *keeper) {
			k.instead = func(http.ResponseWriter, *http.Request) bool { panic(http.ErrAbortHandler) }
		}, want: console.MachineSilent, kept: true, reached: true},
		"busy": {does: func(_ *custody, k *keeper) {
			k.instead = refusing(askFleet, http.StatusServiceUnavailable, "fleet_untold")
		}, want: console.MachineBusy, kept: true, reached: true},
		"sent elsewhere": {does: func(c *custody, k *keeper) {
			k.instead = func(w http.ResponseWriter, r *http.Request) bool {
				http.Redirect(w, r, "https://"+c.machines[1].addr()+"/elsewhere", http.StatusTemporaryRedirect)
				return true
			}
		}, want: console.MachineBusy, kept: true, reached: true},
		"does not know me": {does: func(_ *custody, k *keeper) { k.people = nil }, want: console.MachineClosed, reached: true},
		"another machine's listener": {does: func(c *custody, k *keeper) {
			k.listens(k.certificate(c.machines[1].Machine))
		}, want: console.MachineUnproven},
		"a listener nobody vouches for": {does: func(_ *custody, k *keeper) {
			k.listens(httptestCertificate())
		}, want: console.MachineUnproven},
		"no secure listener": {does: func(_ *custody, k *keeper) { k.listens() }, want: console.MachineUnproven},
		"another signs for it": {does: func(c *custody, k *keeper) {
			k.instead = tells(k, func(ask failover.ConsoleAsk) []byte {
				as := k.Machine
				as.Key = c.machines[1].Key
				return k.view(as, ask, time.Now())
			})
		}, want: console.MachineUnproven, reached: true},
		"another answers": {does: func(c *custody, k *keeper) {
			k.instead = tells(k, func(ask failover.ConsoleAsk) []byte {
				return c.machines[1].view(c.machines[1].Machine, ask, time.Now())
			})
		}, want: console.MachineUnproven, reached: true},
		"an answer to somebody else": {does: func(_ *custody, k *keeper) {
			k.instead = tells(k, func(ask failover.ConsoleAsk) []byte {
				ask.Asker = strings.Repeat("ab", 32)
				return k.view(k.Machine, ask, time.Now())
			})
		}, want: console.MachineUnproven, reached: true},
		"an old answer": {does: func(_ *custody, k *keeper) {
			k.instead = tells(k, func(ask failover.ConsoleAsk) []byte {
				ask.Nonce = make([]byte, console.NonceBytes)
				return k.view(k.Machine, ask, time.Now())
			})
		}, want: console.MachineUnproven, reached: true},
		"no view": {does: func(_ *custody, k *keeper) {
			k.instead = tells(k, func(failover.ConsoleAsk) []byte { return []byte("{}") })
		}, want: console.MachineUnproven, reached: true},
		"more than a view": {does: func(_ *custody, k *keeper) {
			k.instead = tells(k, func(ask failover.ConsoleAsk) []byte {
				return append(k.view(k.Machine, ask, time.Now()), strings.Repeat(" ", failover.MaxFleetViewBytes)...)
			})
		}, want: console.MachineUnproven, reached: true},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			c := newCustody(t)
			f := c.person("Anna")
			require.Equal(t, console.FleetRunning, asks(f).State)
			k, m := c.machines[0], f.machines[0]
			before := k.times(askFleet)
			c.does(func() { tc.does(c, k) })
			m.client.CloseIdleConnections()
			m.client.Timeout = time.Second
			shown := asks(f)
			require.Equal(t, tc.want, m.state, "%+v", shown)
			require.Equal(t, tc.kept, m.told != nil)
			require.Equal(t, tc.reached, k.times(askFleet) > before)
			require.Equal(t, console.FleetRunning, shown.State)
			require.Zero(t, c.machines[1].times("POST /elsewhere"))
		})
	}
}

func hangs(_ http.ResponseWriter, r *http.Request) bool {
	_, _ = io.Copy(io.Discard, r.Body) // the server sees the caller go only then
	<-r.Context().Done()
	return true
}

// tells answers the questions of the machine with those bytes.
func tells(k *keeper, view func(ask failover.ConsoleAsk) []byte) func(w http.ResponseWriter, r *http.Request) bool {
	return func(w http.ResponseWriter, r *http.Request) bool {
		var asked console.CheckRequest
		if r.URL.Path != console.FleetPath || json.NewDecoder(r.Body).Decode(&asked) != nil {
			return false
		}
		nonce, err := hex.DecodeString(asked.NonceHex)
		if err != nil {
			return false
		}
		k.custody.mu.Lock()
		defer k.custody.mu.Unlock()
		_, _ = w.Write(view(failover.ConsoleAsk{Asker: console.PublicKeyHex(r.TLS.PeerCertificates[0].PublicKey.(ed25519.PublicKey)), Nonce: nonce}))
		return true
	}
}

// httptestCertificate is one that names the console's listener and that no
// machine issued.
func httptestCertificate() tls.Certificate {
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		panic(err)
	}
	cert, err := selfSigned(key)
	if err != nil {
		panic(err)
	}
	return cert
}

// Machines under another policy than the pass has are not listened to about
// the fleet: the page says which policy they stand under. The stop list they
// go by is the operator's all the same.
func TestFleet_MachinesUnderAnotherPolicy(t *testing.T) {
	t.Parallel()
	c := newCustody(t)
	f := c.operator()
	next := c.nextPolicy()
	stop := c.ring.StopList(5, true, time.Now())
	first := c.machines[0]
	c.does(func() {
		for _, k := range c.machines {
			k.policy = next
		}
		// A list that is not the operator's is none, whoever holds it.
		first.instead = tells(first, func(ask failover.ConsoleAsk) []byte {
			at, another := time.Now(), bytes.Replace(stop, []byte(`"serial": 5`), []byte(`"serial": 9`), 1)
			require.NotEqual(t, stop, another)
			v, err := failover.SignFleetView(next, c.ring.Seen(at, at.Add(-time.Hour), 1), failover.StopSeen{List: another}, ask, at, first.Custodian, first.Sign)
			require.NoError(t, err)
			raw, err := failover.EncodeFleetView(v)
			require.NoError(t, err)
			return raw
		})
	})
	shown := asks(f)
	require.Equal(t, uint64(8), shown.Custodians[0].Policy)
	require.False(t, shown.StopAll || shown.Custodians[0].Stop)
	require.Equal(t, uint64(1), f.stops.last(), "the others' list")

	c.does(func() { first.instead, first.list = nil, stop })
	shown = asks(f)
	require.Equal(t, console.FleetOtherPolicy, shown.State, "%+v", shown)
	for _, k := range shown.Custodians {
		require.Equal(t, console.MachineOtherPolicy, k.State)
		require.Equal(t, uint64(8), k.Policy)
	}
	require.Equal(t, uint64(5), f.stops.last())
	require.True(t, shown.StopAll)

	// It stops the fleet as well: what the machines go by is one list.
	brings(f)
	shown = asks(f)
	require.Equal(t, console.FleetOtherPolicy, shown.State)
	for i, k := range c.machines {
		require.Equal(t, uint64(5), c.read(k.list).Serial)
		require.True(t, shown.Custodians[i].Stop, "and the page says who has it")
	}
	require.NoError(t, f.Stop(false), "each said lately which list it holds")
	brings(f)
	require.Equal(t, uint64(6), c.read(c.machines[3].list).Serial)

	// With the pass of that policy the fleet is there.
	raw, err := json.Marshal(next)
	require.NoError(t, err)
	c.ring.Raw = raw
	require.NoError(t, f.app.Open(c.pass("")))
	require.Equal(t, console.FleetRunning, asks(f.app.Fleet()).State)
}

// The operator stops everything, and lifts the stop: the list goes to every
// machine, and the page says "stopped" by the primary's own word.
func TestFleet_TheOperatorStopsItAndLiftsTheStop(t *testing.T) {
	t.Parallel()
	c := newCustody(t)
	f := c.operator()
	require.Equal(t, console.FleetRunning, asks(f).State)
	for i, k := range c.machines {
		require.Zero(t, k.times(askJoin), "the operator needs no code")
		require.NotEmpty(t, f.machines[i].code, "and leaves it to whom it was made for")
	}
	require.False(t, f.bringing())
	require.NoError(t, f.Stop(false), "nothing is stopped")
	require.Empty(t, f.stops.Signed)

	press := func(stop bool, serial uint64, before, after console.FleetState, arrived int) {
		t.Helper()
		require.NoError(t, f.Stop(stop))
		shown := f.See()
		require.Equal(t, before, shown.State)
		require.Equal(t, stop, shown.StopAll)
		require.Equal(t, serial, f.stops.last())
		for i, m := range f.machines {
			require.Equal(t, i < arrived, f.bringing(), "%d machines have it", i)
			m.bring(context.Background())
			require.Equal(t, serial, c.read(c.machines[i].list).Serial)
		}
		require.Equal(t, after, asks(f).State)
		require.NoError(t, f.Stop(stop), "a second press is no new list")
		require.Equal(t, serial, f.stops.last())
		brings(f)
		for _, k := range c.machines {
			require.Equal(t, int(serial)-1, k.times(askStop), "and each list goes to a machine once")
		}
	}
	press(true, 2, console.FleetStopping, console.FleetStopped, 2)
	press(false, 3, console.FleetResuming, console.FleetRunning, 2)

	// What was signed is on this computer's disk.
	f = c.again(f)
	require.Equal(t, []uint64{3, 3, 3}, []uint64{f.stops.last(), f.stops.Taken, f.stops.Arrived})
	require.False(t, f.bringing())
	brings(f)
	require.Equal(t, 2, c.machines[0].times(askStop), "a list that is in force is not brought to a machine that has not said what it holds")
	asks(f)
	c.does(func() { c.machines[0].list = c.ring.StopList(1, false, time.Now().Add(-time.Hour)) })
	asks(f)
	brings(f)
	require.Equal(t, uint64(3), c.read(c.machines[0].list).Serial, "one that was put back to an older one is")
}

// A stop needs nobody's answer: pressed while no machine answers it is
// signed, said, and brought to each machine as soon as that is back, the page
// open or not, by this process or the next.
func TestFleet_AStopWaitsForTheMachinesToComeBack(t *testing.T) {
	t.Parallel()
	c := newCustody(t)
	f := c.operator()
	for _, k := range c.machines {
		k.srv.Close()
	}
	shown := asks(f)
	require.Equal(t, console.FleetUnreached, shown.State)
	require.NoError(t, f.Stop(true))
	brings(f)
	shown = f.See()
	require.Equal(t, console.FleetUnreached, shown.State)
	require.True(t, shown.StopAll)
	require.True(t, f.bringing())
	require.ErrorIs(t, f.Stop(false), errTooFewToLift, "nobody here knows which list is in force")

	signed := f.stops.mine().raw
	f = c.again(f)
	require.Equal(t, string(signed), string(f.stops.mine().raw), "it is kept as it was signed")
	require.True(t, f.bringing())
	for _, k := range c.machines {
		k.listens(k.certificate(k.Machine))
	}
	for _, m := range f.machines {
		m.bring(context.Background())
	}
	for _, k := range c.machines {
		require.Equal(t, uint64(1), c.read(k.list).Serial, "it was signed with no list known, and the machines have one of that number")
	}
	for _, m := range f.machines {
		m.ask(context.Background()) // nobody looks at the page
	}
	require.Equal(t, uint64(2), f.stops.last(), "signed again, over the one they told of")
	brings(f)
	require.False(t, f.bringing())
	require.Equal(t, console.FleetStopped, asks(f).State)
}

// Until it is in force a stop goes at once, to a machine that has not said yet
// which list it holds as well. A list that stops nothing waits until it has: it
// may be the very one that is there, and the machine would record an act of the
// operator's that nobody did. So the machine is asked, with nobody looking too.
func TestFleet_AListThatStopsNothingWaitsForAnAnswer(t *testing.T) {
	t.Parallel()
	c := newCustody(t)
	f := c.operator()
	brought := func() (times []int) {
		for _, k := range c.machines {
			times = append(times, k.times(askStop))
		}
		return times
	}

	// The page is opened, and one machine has told of the first list so far.
	f.See()
	f.machines[1].ask(context.Background())
	require.True(t, f.bringing())
	brings(f)
	require.Equal(t, []int{0, 0, 0, 0}, brought())
	asks(f)
	brings(f)
	require.Equal(t, []int{0, 0, 0, 0}, brought(), "each of them holds it")
	require.False(t, f.bringing())

	require.NoError(t, f.Stop(true))
	f = c.again(f)
	f.machines[0].bring(context.Background())
	require.Equal(t, []int{1, 0, 0, 0}, brought(), "a stop waits for no answer")
	brings(f)
	asks(f)
	brings(f)
	require.Equal(t, []int{1, 1, 1, 1}, brought())
	f = c.again(f)
	brings(f)
	require.Equal(t, []int{1, 1, 1, 1}, brought(), "the stop is in force: it waits for an answer now")
	asks(f)

	require.NoError(t, f.Stop(false))
	f = c.again(f)
	brings(f)
	require.Equal(t, []int{1, 1, 1, 1}, brought())
	for _, m := range f.machines {
		m.ask(context.Background())
	}
	brings(f)
	require.Equal(t, []int{2, 2, 2, 2}, brought())
	require.False(t, f.bringing())
	for _, k := range c.machines {
		require.Equal(t, uint64(3), c.read(k.list).Serial)
	}
}

// A machine that does not take a list is brought it again after a while, and
// one that could not is at the next turn.
func TestFleet_AListAMachineDoesNotTake(t *testing.T) {
	t.Parallel()
	c := newCustody(t)
	f := c.operator()
	asks(f)
	c.does(func() {
		c.machines[0].unread = "it does not parse"
		c.machines[1].instead = refusing(askStop, http.StatusInternalServerError, "list_not_written")
	})
	shown := asks(f)
	require.Equal(t, console.MachineLocked, shown.Custodians[0].State)
	require.NoError(t, f.Stop(true))
	brings(f)
	brings(f)
	require.Equal(t, 1, c.machines[0].times(askStop))
	require.Equal(t, 2, c.machines[1].times(askStop))
	require.True(t, f.bringing())
	f.machines[0].until = wallClock()
	c.does(func() { c.machines[0].unread, c.machines[1].instead = "", nil })
	brings(f)
	require.False(t, f.bringing())
	require.Equal(t, console.FleetStopped, asks(f).State)
}

// A custodian that goes by a stop may not have it on its record yet, and then
// it can still lose it. The page says so, and the program stays, with nobody
// looking too, and asks on, until enough have it for good. None that goes by
// it is brought it again; one that lost it is.
func TestFleet_AStopThatIsNotOnTheRecordYet(t *testing.T) {
	t.Parallel()
	c := newCustody(t)
	f := c.operator()
	c.does(func() { c.machines[2].policy = c.nextPolicy() }) // it tells of its list all the same
	asks(f)
	before := c.machines[0].list
	c.does(func() {
		for _, k := range c.machines {
			k.unrecorded = "the log is held by another act"
		}
	})
	require.NoError(t, f.Stop(true))
	brings(f)
	for range 2 {
		brings(f)
		shown := asks(f)
		require.True(t, shown.StopAll)
		for i, k := range c.machines {
			require.Equal(t, 1, k.times(askStop))
			require.True(t, shown.Custodians[i].Stop)
			require.True(t, shown.Custodians[i].NotRecorded)
		}
		require.True(t, f.bringing(), "it has not arrived")
	}

	// Nobody looks at the page.
	f.watched = wallClock().Add(-watchedFor)
	ask := func() (asked int) {
		before := c.machines[0].times(askFleet)
		for _, m := range f.machines {
			m.ask(context.Background())
		}
		return c.machines[0].times(askFleet) - before
	}
	c.does(func() { c.machines[0].unrecorded, c.machines[3].unrecorded = "", "" })
	require.Equal(t, 1, ask())
	require.True(t, f.bringing(), "one custodian has it for good, and the reserve does not count")
	c.does(func() { c.machines[1].list = before }) // it was started again, and its stop is gone
	require.Equal(t, 0, ask())
	require.True(t, f.bringing())
	f.machines[1].bring(context.Background())
	require.Equal(t, 2, c.machines[1].times(askStop))
	c.does(func() { c.machines[1].unrecorded = "" })
	require.True(t, f.bringing())
	ask()
	require.False(t, f.bringing(), "two of three have it for good")
	require.Zero(t, ask(), "and the third is asked no more, with nobody looking")

	shown := asks(f)
	recorded := func(shown console.FleetShown) (of []bool) {
		for _, s := range shown.Custodians {
			of = append(of, s.NotRecorded)
		}
		return of
	}
	require.Equal(t, []bool{false, false, true, false}, recorded(shown))
	require.Equal(t, recorded(shown), recorded(f.check(context.Background())), "a check in a terminal tells the same")
	c.does(func() { c.machines[2].unread = "it does not parse" })
	require.Equal(t, []bool{false, false, false, false}, recorded(asks(f)), "of a machine that goes by no list it is not said")

	// An answer that nobody can read says nothing of the record.
	c.does(func() {
		c.machines[2].unread, c.machines[2].unrecorded, c.machines[2].instead = "", "", func(w http.ResponseWriter, r *http.Request) bool {
			if askStop != r.Method+" "+r.URL.Path {
				return false
			}
			_, _ = io.WriteString(w, "taken")
			return true
		}
	})
	f.machines[2].bring(context.Background())
	require.Equal(t, []bool{false, false, true, false}, recorded(f.See()))
}

// What a machine says of its stop list is taken as it says it: which one it
// goes by, whether its record has that one, and that it can read none. One that
// stands under another policy says all of that too. A list that is not the
// operator's is none, and what was known of the machine before stays.
func TestFleet_WhatAMachineSaysOfItsStop(t *testing.T) {
	t.Parallel()
	c := newCustody(t)
	f := c.operator()
	ours := c.ring.StopList(4, true, time.Now())
	theirs := newCustody(t).ring.StopList(4, true, time.Now())
	list := c.read(ours)
	goesBy := &signedList{List: list, raw: ours}
	told := func(stop failover.StopSeen, list *revocation.List) *console.Told {
		return &console.Told{View: failover.FleetView{Stop: stop}, Stop: list}
	}
	const why = "the log is held by another act"
	for name, tc := range map[string]struct {
		told *console.Told
		err  error
		is   stopToldOf
	}{
		"a list on its record":     {told(failover.StopSeen{List: ours}, &list), nil, stopToldOf{list: goesBy}},
		"a list not on its record": {told(failover.StopSeen{List: ours, NotRecorded: why}, &list), nil, stopToldOf{list: goesBy, unrecorded: true}},
		"none that it can read":    {told(failover.StopSeen{Error: "no such file"}, nil), nil, stopToldOf{unread: true}},
		"under another policy, a list on its record": {nil, &failover.OtherPolicyError{PolicySerial: 9, Stop: failover.StopSeen{List: ours}},
			stopToldOf{list: goesBy, policy: 9}},
		"under another policy, a list not on its record": {nil, &failover.OtherPolicyError{PolicySerial: 9, Stop: failover.StopSeen{List: ours, NotRecorded: why}},
			stopToldOf{list: goesBy, unrecorded: true, policy: 9}},
		"under another policy, none that it can read": {nil, &failover.OtherPolicyError{PolicySerial: 9, Stop: failover.StopSeen{Error: "no such file"}},
			stopToldOf{unread: true, policy: 9}},
		"under another policy, somebody else's list": {nil, &failover.OtherPolicyError{PolicySerial: 9, Stop: failover.StopSeen{List: theirs}},
			stopToldOf{policy: 9}},
		"nothing": {nil, io.ErrUnexpectedEOF, stopToldOf{}},
	} {
		require.Equal(t, tc.is, f.stopAt(tc.told, tc.err), name)
	}
}

// A machine that held the newest list and can read none now is brought it
// again: it goes by none until its record's own is back in its place. So is
// one that stands under another policy. Only the operator brings it.
func TestFleet_AMachineWhoseListIsNotInItsPlace(t *testing.T) {
	t.Parallel()
	c := newCustody(t)
	f, other := c.operator(), c.person("Anna")
	c.does(func() { c.machines[0].unrecorded = "the log is held by another act" })
	asks(f)
	require.True(t, f.machines[0].unrecorded)
	c.does(func() { c.machines[0].unrecorded, c.machines[0].unread = "", "no such file" })
	asks(f)
	require.False(t, f.machines[0].unrecorded, "it goes by none that its record could lack")
	brings(f)
	require.Equal(t, 1, c.machines[0].times(askStop), "it goes by none, and the first list of all is newer")
	require.Equal(t, console.MachineAnswers, asks(f).Custodians[0].State)
	require.NoError(t, f.Stop(true))
	brings(f)
	require.Equal(t, console.FleetStopped, asks(f).State)
	asks(other)
	was := c.machines[1].times(askStop)
	require.Equal(t, was, c.machines[2].times(askStop))
	c.does(func() {
		c.machines[1].unread = "rollback refused"
		c.machines[2].unread, c.machines[2].policy = "rollback refused", c.nextPolicy()
	})
	shown := asks(f)
	require.Equal(t, console.MachineLocked, shown.Custodians[1].State)
	require.False(t, shown.Custodians[1].Stop)
	require.Equal(t, console.MachineOtherPolicy, shown.Custodians[2].State)
	require.False(t, shown.Custodians[2].Stop)
	asks(other)
	brings(other)
	require.Equal(t, was, c.machines[1].times(askStop))
	require.Equal(t, was, c.machines[2].times(askStop))
	brings(f)
	require.Equal(t, was+1, c.machines[1].times(askStop))
	require.Equal(t, was+1, c.machines[2].times(askStop))
	shown = asks(f)
	require.Equal(t, console.MachineAnswers, shown.Custodians[1].State)
	require.True(t, shown.Custodians[1].Stop)
	require.True(t, shown.Custodians[2].Stop)
}

// To lift a stop takes as many custodians as give a key back, each of whom
// said lately which list it holds; the reserve does not count.
func TestFleet_LiftingTakesEnoughCustodians(t *testing.T) {
	t.Parallel()
	c := newCustody(t)
	f := c.operator()
	asks(f)
	require.NoError(t, f.Stop(true))
	brings(f)
	require.Equal(t, console.FleetStopped, asks(f).State)
	long := wallClock().Add(-console.AnswerKept)
	f.machines[0].listed, f.machines[1].listed = long, long
	require.ErrorIs(t, f.Stop(false), errTooFewToLift)
	require.True(t, f.stops.newest().StopAll)
	f.machines[1].listed = wallClock()
	require.NoError(t, f.Stop(false))
}

// The operator signs lists elsewhere too: one that turns up at a machine is
// brought to the others, and one this computer signed without knowing of it
// is signed again over it.
func TestFleet_AListSignedElsewhere(t *testing.T) {
	t.Parallel()
	c := newCustody(t)
	f := c.operator()
	revoked := map[string][]string{"simulated": {strings.Repeat("66", 32)}}
	elsewhere := c.ring.StopList(4, false, time.Now(), func(l *revocation.List) { l.RevokedMeasurements = revoked })
	asks(f)
	c.does(func() { c.machines[3].list = elsewhere })
	require.NoError(t, f.Stop(true))
	require.Equal(t, uint64(2), f.stops.last())
	asks(f)
	require.Equal(t, uint64(5), f.stops.last())
	brings(f)
	for _, k := range c.machines {
		l := c.read(k.list)
		require.Equal(t, uint64(5), l.Serial)
		require.True(t, l.StopAll)
		require.Equal(t, revoked, l.RevokedMeasurements)
	}

	// The operator's later word, from elsewhere, is brought on as it is.
	later := c.ring.StopList(6, false, time.Now().Add(time.Minute), func(l *revocation.List) { l.RevokedMeasurements = revoked })
	c.does(func() { c.machines[2].list = later })
	asks(f) // the first two tell of the primary under it, before anybody tells of the list
	asks(f)
	brings(f)
	for _, k := range c.machines {
		require.Equal(t, string(later), string(k.list))
	}
	f = c.again(f)
	require.Equal(t, string(later), string(f.stops.newest().raw), "and kept as it is: a machine that has a list has the digest of its bytes on the log")
	require.Equal(t, console.FleetRunning, asks(f).State)

	// One that somebody signed who did not know of the stop lifts none.
	require.NoError(t, f.Stop(true))
	brings(f)
	c.does(func() { c.machines[1].list = c.ring.StopList(9, false, time.Now().Add(-time.Hour)) })
	require.Equal(t, console.FleetStopping, asks(f).State)
	require.Equal(t, uint64(10), f.stops.last())
	brings(f)
	require.Equal(t, console.FleetStopped, asks(f).State)
}

// The page may be closed as soon as the stop is pressed. A machine that does
// not take the stop, for it was given another list since, is asked which one,
// and the stop is signed again over that.
func TestFleet_AStopIsCarriedOutWithNobodyLooking(t *testing.T) {
	t.Parallel()
	c := newCustody(t)
	f := c.operator()
	asks(f)
	require.NoError(t, f.Stop(true))
	f.watched = time.Time{}
	elsewhere := c.ring.StopList(7, false, time.Now().Add(-time.Minute))
	c.does(func() {
		for _, k := range c.machines {
			k.list = elsewhere
		}
	})
	brings(f)
	require.Equal(t, uint64(2), f.stops.last(), "each refuses a list older than the one it has")
	for _, m := range f.machines {
		m.ask(context.Background())
	}
	require.Equal(t, uint64(8), f.stops.last())
	brings(f)
	for _, k := range c.machines {
		l := c.read(k.list)
		require.Equal(t, uint64(8), l.Serial)
		require.True(t, l.StopAll)
	}
}

// The primary may stand under a list of a machine that does not answer now:
// a stop of too low a number is signed again, over that one, by itself.
func TestFleet_ThePrimaryHasAListNobodyTellsOf(t *testing.T) {
	t.Parallel()
	c := newCustody(t)
	f := c.operator()
	asks(f)
	c.does(func() { c.under = 9 })
	require.NoError(t, f.Stop(true))
	require.Equal(t, uint64(2), f.stops.last())
	brings(f)
	require.Equal(t, console.FleetStopping, asks(f).State, "the primary goes on under its list")
	require.Equal(t, uint64(2), f.stops.last(), "a machine may tell of it yet")
	asks(f)
	require.Equal(t, uint64(10), f.stops.last())
	brings(f)
	require.Equal(t, console.FleetStopped, asks(f).State)

	// Stopped under a list nobody tells of, it is resumed over that one.
	require.NoError(t, f.Stop(false))
	brings(f)
	require.Equal(t, console.FleetRunning, asks(f).State)
	c.does(func() { c.under, c.halted = 14, true })
	require.Equal(t, console.FleetStopped, asks(f).State)
	require.NoError(t, f.Stop(false))
	require.Equal(t, uint64(15), f.stops.last())
	c.does(func() { c.halted = false })
	brings(f)

	// One that never takes a list has a few signed for it, and no more.
	require.NoError(t, f.Stop(true))
	pressed := f.stops.last()
	for range 3 * maxUnseen {
		c.does(func() { c.under = f.stops.last() + 1 })
		asks(f)
		brings(f)
	}
	require.Greater(t, f.stops.last(), pressed)
	require.LessOrEqual(t, f.stops.last(), pressed+maxUnseen)
	require.Equal(t, console.FleetStopping, f.See().State)
	last := f.stops.last()
	c.does(func() { c.under = math.MaxUint64 })
	asks(f)
	asks(f)
	require.Equal(t, last, f.stops.last())
}

// A stop goes out though this computer cannot keep it; what lifts one is kept
// first, or not signed.
func TestFleet_AListThatCannotBeKept(t *testing.T) {
	t.Parallel()
	c := newCustody(t)
	f := c.operator()
	asks(f)
	path := f.app.stopsPath()
	require.NoError(t, os.RemoveAll(path))
	require.NoError(t, os.MkdirAll(filepath.Join(path, "in the way"), 0o700))
	require.NoError(t, f.Stop(true))
	brings(f)
	require.Equal(t, console.FleetStopped, asks(f).State)
	err := f.Stop(false)
	require.Error(t, err)
	require.Equal(t, "This computer could not write the program's file, so nothing was changed.", plainError("en", err))
	require.True(t, f.stops.newest().StopAll)
	require.False(t, f.bringing())
	left, err := filepath.Glob(filepath.Join(f.app.dir, ".keep-*"))
	require.NoError(t, err)
	require.Empty(t, left)

	require.NoError(t, os.RemoveAll(path))
	require.NoError(t, f.Stop(false))
}

// The machines are asked while the page is open. What they told is dropped
// once nobody has looked for a while.
func TestFleet_NobodyLooks(t *testing.T) {
	t.Parallel()
	c := newCustody(t)
	f := c.person("Anna")
	ask := func() {
		for _, m := range f.machines {
			m.ask(context.Background())
		}
	}
	ask()
	require.Zero(t, c.machines[0].times(askJoin)+c.machines[0].times(askFleet), "the page was never open")
	require.Equal(t, console.FleetRunning, asks(f).State)
	f.watched = wallClock().Add(-watchedFor)
	ask()
	require.Equal(t, 1, c.machines[0].times(askFleet))
	shown := f.See()
	require.Equal(t, console.FleetAsking, shown.State)
	require.Equal(t, console.MachineAsking, shown.Custodians[0].State)
	ask()
	require.Equal(t, console.FleetRunning, f.See().State)
	f.watched = wallClock().Add(time.Hour)
	require.Equal(t, console.FleetAsking, f.See().State, "the clock was set back since")
}

// A console watches one fleet: a later pass of its operator takes the place of
// the one before, with the codes that were not used yet; one of another fleet,
// or an older one, changes nothing.
func TestFleet_TheNextPass(t *testing.T) {
	t.Parallel()
	c := newCustody(t)
	f := c.person("Anna")
	a := f.app
	c.does(func() { c.machines[3].instead = refusing("", http.StatusServiceUnavailable, "fleet_untold") })
	asks(f)

	require.ErrorIs(t, a.Open(newCustody(t).pass("")), errAnotherFleet)
	require.ErrorIs(t, a.Open([]byte("{}")), console.ErrNotAPass)
	was := c.ring.Raw
	sign := func(serial uint64, days int) []byte {
		p := c.ring.Policy
		p.Serial, p.NotAfter = serial, p.NotAfter.Add(time.Duration(days)*24*time.Hour)
		p, err := failover.Sign(p, c.ring.Operator)
		require.NoError(t, err)
		raw, err := json.Marshal(p)
		require.NoError(t, err)
		return raw
	}
	for _, older := range [][]byte{sign(6, 0), sign(7, 1)} {
		c.ring.Raw = older
		require.ErrorIs(t, a.Open(c.pass("")), errOlderPass)
	}
	require.Same(t, f, a.Fleet())

	c.ring.Raw = was
	require.NoError(t, a.Open(c.pass("")), "the same pass again")
	require.Equal(t, "reserve-1-Anna", a.Fleet().machines[3].code)
	require.Empty(t, a.Fleet().machines[0].code)
	c.ring.Raw = sign(8, 1)
	require.NoError(t, a.Open(c.pass("Boris")))
	require.Equal(t, "reserve-1-Boris", a.Fleet().machines[3].code, "the new pass's own code")
	require.Equal(t, uint64(8), c.again(a.Fleet()).pass.Policy().Serial)

	// A file that does not read is no fleet that is not there: the person is told
	// until they have opened its pass again.
	require.NoError(t, os.WriteFile(a.fleetPath(), []byte("{}"), 0o600))
	p := startedOver(t, a.dir)
	require.Nil(t, p.app.Fleet())
	told := p.act("en", "fleet.json", actOpen)
	require.NotNil(t, told)
	require.Equal(t, "The fleet was not opened", told.Title)
	require.Contains(t, told.Text, "Open the fleet's pass again")
	require.NotEqual(t, told.Title, p.act("ru", "fleet.json", actOpen).Title)
	_, page := p.do(http.MethodGet, "/", "", nil)
	require.Equal(t, string(indexHTML), page, "and is told where that is said")
	require.NoError(t, p.app.Open(c.pass("Boris")))
	require.NotNil(t, p.app.Fleet())
	require.Nil(t, p.act("en", "fleet.json", actOpen))

	// Without the stop lists that this computer keeps, no fleet is opened: one of
	// them may not have reached the custodians yet.
	require.NoError(t, os.WriteFile(a.stopsPath(), []byte("{"), 0o600))
	p = startedOver(t, a.dir)
	require.NotNil(t, p.act("en", "fleet.json", actOpen))
	require.ErrorIs(t, p.app.Open(c.pass("Boris")), errStopsUnread)
	require.NoError(t, os.Remove(a.stopsPath()))
	require.NoError(t, os.Mkdir(a.stopsPath(), 0o700))
	saysFirst(t, p.app.Open(c.pass("Boris")), errStopsUnread)
	require.Nil(t, p.app.Fleet())
}

// attended has the machines of a person's fleet asked and brought to by
// themselves, as the program does while it runs.
func attended(t *testing.T, f *fleet) {
	f.app.attend()
	t.Cleanup(f.app.close)
}

func shows(t *testing.T, a *App, state console.FleetState) {
	t.Helper()
	var shown console.FleetShown
	require.Eventually(t, func() bool { shown = a.Fleet().See(); return shown.State == state }, 20*time.Second, 10*time.Millisecond, "%+v", &shown)
}

// The program at work: the page is drawn, the operator presses, and the rest
// goes by itself. A stop waits for no question, and closing for nobody.
func TestFleet_ByItself(t *testing.T) {
	t.Parallel()
	c := newCustody(t)
	f := c.operator()
	attended(t, f)
	shows(t, f.app, console.FleetRunning)

	// One machine answers no question any more, and takes the stop at once.
	c.does(func() {
		c.machines[0].instead = func(w http.ResponseWriter, r *http.Request) bool {
			return r.URL.Path == console.FleetPath && hangs(w, r)
		}
	})
	before := c.machines[0].times(askFleet)
	require.Eventually(t, func() bool { f.See(); return c.machines[0].times(askFleet) > before }, 10*time.Second, 10*time.Millisecond)
	pressed := time.Now()
	require.NoError(t, f.Stop(true))
	require.Eventually(t, func() bool { return c.machines[0].times(askStop) == 1 }, askWithin/2, 5*time.Millisecond)
	shows(t, f.app, console.FleetStopped)
	// The primary stops with the first custodian that has the stop. It is on its
	// way to the others for a moment yet.
	require.Eventually(t, func() bool { return !f.app.bringing() }, 20*time.Second, 5*time.Millisecond)
	require.Less(t, time.Since(pressed), askWithin)

	// A pass opened now is attended as well, and the one before is not.
	closing := time.Now()
	require.NoError(t, f.app.Open(c.pass("")))
	require.NotSame(t, f, f.app.Fleet())
	shows(t, f.app, console.FleetStopped)
	f.app.close()
	require.Less(t, time.Since(closing), askWithin, "closing waits for no answer")
	// A question that was on its way may come to a machine after the close. A
	// program that went on would ask once a second.
	asked, since := c.machines[1].times(askFleet), time.Now()
	require.Eventually(t, func() bool {
		if n := c.machines[1].times(askFleet); n != asked {
			asked, since = n, time.Now()
		}
		return time.Since(since) > askEvery+askEvery/2
	}, 4*askEvery, askEvery/100, "the program is closed, and goes on asking")
}

// A press while the machines are asked goes through, whoever is first.
func TestFleet_PressedWhileAsked(t *testing.T) {
	t.Parallel()
	c := newCustody(t)
	f := c.operator()
	attended(t, f)
	shows(t, f.app, console.FleetRunning)
	for range 2 {
		var presses sync.WaitGroup
		for range 4 {
			presses.Go(func() {
				if err := f.Stop(true); err != nil {
					t.Error(err)
				}
			})
		}
		presses.Wait()
		shows(t, f.app, console.FleetStopped)
		require.NoError(t, f.Stop(false))
		shows(t, f.app, console.FleetRunning)
	}
	require.Len(t, f.stops.Signed, 4)
}
