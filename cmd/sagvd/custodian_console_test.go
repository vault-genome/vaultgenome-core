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
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/console"
	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/genome/sentinel"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/failover"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// custodyConsole is custodian 2 of a ring, started as its command starts it
// with a console, and the computer of the operator who signed its policy.
type custodyConsole struct {
	f        *failoverFixture
	pol      failover.Policy
	polPath  string
	host     *custodianHost
	operator *consolePerson
	log      *syncBuffer
}

// newCustodyConsole starts it. with edits the policy before the operator
// signs it.
func newCustodyConsole(t *testing.T, with ...func(p *failover.Policy)) *custodyConsole {
	t.Helper()
	c := &custodyConsole{f: newFailoverFixture(t)}
	c.f.asCustodianHost(t)
	c.f.cfg.CrossCloud.Custody.Console = ConsoleConfig{ListenAddress: freeAddr(t), Dir: filepath.Join(c.f.dir, "custody-console")}
	c.f.write(t, "sagvd.json")
	c.polPath, c.pol = c.f.ringPolicy(t, "failover-fleet-mine.json", c.f.mine(t, 2), with...)
	c.start(t)
	return c
}

// start starts the custodian on what is on its disk, until the test ends or
// stops it.
func (c *custodyConsole) start(t *testing.T) {
	t.Helper()
	clock := shared_time.NewSystemClock()
	mat := holdingMaterials(t, c.f.cfg, clock)
	keys, err := openCustodianKeys(c.f.cfg, mat, c.pol)
	require.NoError(t, err)
	c.log = &syncBuffer{}
	c.host, err = startRing(context.Background(), c.f.cfg, clock, mat, c.pol, keys, false, 100*time.Millisecond, slog.New(slog.NewJSONHandler(c.log, nil)))
	require.NoError(t, err)
	t.Cleanup(c.host.Close)
	c.operator = c.person(t, ed25519.NewKeyFromSeed(c.f.operator.Seed()))
}

// watches has the custodian keep the turn the ring is in, as its command
// does, until the test ends.
func (c *custodyConsole) watches(t *testing.T) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan error, 1)
	r := &failoverRun{cfg: c.f.cfg, pol: c.pol, clock: c.host.clock, mat: c.host.mat, logger: c.host.logger, poll: 100 * time.Millisecond,
		custodianKeys: &c.host.keys, lastWord: lastWordDir(c.f.cfg), host: c.host}
	go func() {
		_, err := r.turns(ctx, c.host)
		ended <- err
	}()
	t.Cleanup(func() {
		cancel()
		require.NoError(t, <-ended)
	})
}

func (c *custodyConsole) console() *custodianConsole { return c.host.ring.console }

// person is the console of whoever holds that key: it knows the machine by
// the policy alone.
func (c *custodyConsole) person(t *testing.T, priv ed25519.PrivateKey) *consolePerson {
	t.Helper()
	issuer, err := c.pol.ConsoleIssuer(c.console().me.SigningKeyID)
	require.NoError(t, err)
	return newConsolePerson(t, priv, c.console().Addr(), issuer)
}

func (c *custodyConsole) stranger(t *testing.T) *consolePerson {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	return c.person(t, priv)
}

// joins is a person the operator invited in that role, come in.
func (c *custodyConsole) joins(t *testing.T, name string, role console.Role) *consolePerson {
	t.Helper()
	status, raw := c.operator.doJSON(t, http.MethodPost, "/v1/console/invites", console.InviteRequest{Name: name, Role: role})
	require.Equal(t, http.StatusOK, status, string(raw))
	var inv console.InviteResponse
	require.NoError(t, json.Unmarshal(raw, &inv))
	p := c.stranger(t)
	status, raw = p.doJSON(t, http.MethodPost, "/v1/console/join", console.JoinRequest{Code: inv.Code})
	require.Equal(t, http.StatusOK, status, string(raw))
	return p
}

func aNonce(t *testing.T) []byte {
	t.Helper()
	n := make([]byte, console.NonceBytes)
	_, err := rand.Read(n)
	require.NoError(t, err)
	return n
}

// asks is the machine's answer to p's question, held to the policy as p's
// own computer holds it.
func (c *custodyConsole) asks(t *testing.T, p *consolePerson) failover.FleetView {
	t.Helper()
	nonce := aNonce(t)
	status, raw := p.doJSON(t, http.MethodPost, console.FleetPath, console.CheckRequest{NonceHex: hex.EncodeToString(nonce)})
	require.Equal(t, http.StatusOK, status, string(raw))
	v, err := failover.ParseFleetView(raw, c.pol, c.console().me.SigningKeyID, failover.ConsoleAsk{Asker: p.key(), Nonce: nonce})
	require.NoError(t, err)
	return v
}

// list is a stop list the fixture's operator signs, as it is sent.
func (c *custodyConsole) list(t *testing.T, serial uint64, stop bool, reason string) []byte {
	t.Helper()
	return signList(t, c.f.operator, revocation.List{Serial: serial, IssuedAt: time.Now().UTC().Truncate(time.Second), StopAll: stop, Reason: reason, SigningKeyID: "operator-test"})
}

func signList(t *testing.T, key *crypto.SigningKey, l revocation.List) []byte {
	t.Helper()
	signed, err := revocation.Sign(l, key)
	require.NoError(t, err)
	raw, err := json.Marshal(signed)
	require.NoError(t, err)
	return raw
}

// puts sends a stop list, and gives the machine's answer.
func (c *custodyConsole) puts(t *testing.T, p *consolePerson, list []byte) (int, []byte) {
	t.Helper()
	return p.do(t, http.MethodPut, "/v1/console/stop", list)
}

// inForce is the stop list everything on this host goes by.
func (c *custodyConsole) inForce(t *testing.T) (serial uint64, stopAll bool) {
	t.Helper()
	l, err := c.host.stops()
	require.NoError(t, err)
	return l.Serial, l.StopAll
}

// done are the people's acts on the custodian's audit log, in their order.
func (c *custodyConsole) done(t *testing.T) []console.ActionPayload {
	t.Helper()
	var out []console.ActionPayload
	require.Eventually(t, func() bool {
		events, err := c.host.readLog()
		if err != nil {
			return false
		}
		out = nil
		for _, e := range events {
			if e.Kind == audit_event.KindConsoleAction {
				var p console.ActionPayload
				require.NoError(t, json.Unmarshal(e.Payload, &p))
				require.Equal(t, console.ActionSchema, p.Schema)
				out = append(out, p)
			}
		}
		return true
	}, 10*time.Second, 5*time.Millisecond)
	return out
}

func actions(done []console.ActionPayload) []string {
	out := []string{}
	for _, p := range done {
		out = append(out, p.Action)
	}
	return out
}

// The operator comes in with no invitation, by the key the policy is signed
// with, and is told what the custodian knows: the turn and its primary,
// every server on its board, and the stop list in force as the operator
// signed it. Nobody else is.
func TestCustodianConsole_TheOperatorIsToldOfTheFleet(t *testing.T) {
	c := newCustodyConsole(t)
	require.EqualValues(t, 2, c.console().me.Index)
	status, raw := c.stranger(t).doJSON(t, http.MethodPost, console.FleetPath, console.CheckRequest{NonceHex: hex.EncodeToString(aNonce(t))})
	require.Equal(t, http.StatusForbidden, status)
	require.Equal(t, "not_listed", errCode(t, raw))
	status, raw = c.operator.doJSON(t, http.MethodPost, console.FleetPath, console.CheckRequest{NonceHex: "00"})
	require.Equal(t, http.StatusBadRequest, status)
	require.Equal(t, "nonce_invalid", errCode(t, raw))

	asked := time.Now()
	v := c.asks(t, c.operator)
	require.EqualValues(t, 2, v.Index)
	require.WithinDuration(t, asked, v.At, 5*time.Second)
	require.NotNil(t, v.Ring)
	require.Zero(t, v.Ring.Turn)
	require.EqualValues(t, 1, v.Ring.Primary)
	require.Len(t, v.Ring.Servers, len(c.pol.Fleet.Servers))
	require.Empty(t, v.Ring.Heartbeat, "its watch has counted none")
	list, ok, err := v.Stop.InForce(c.f.operator.Public(), "operator-test")
	require.NoError(t, err)
	require.True(t, ok)
	require.EqualValues(t, 1, list.Serial)
	require.False(t, list.StopAll)

	// The machine counts once a second, for whoever asks; what it holds of
	// the stop list is as it stands.
	c.console().countMu.Lock()
	c.console().triedAt = time.Now().Add(-time.Millisecond)
	c.console().countMu.Unlock()
	first := c.asks(t, c.operator)
	require.NoError(t, os.WriteFile(c.f.cfg.CrossCloud.OperatorStop.ListPath, []byte("{"), 0o600))
	second := c.asks(t, c.operator)
	require.Equal(t, first.Ring.CountedAt, second.Ring.CountedAt)
	require.True(t, second.At.After(first.At))
	_, ok, err = second.Stop.InForce(c.f.operator.Public(), "operator-test")
	require.NoError(t, err)
	require.False(t, ok, "a list it cannot read is told as that")
	require.NotEmpty(t, second.Stop.Error)
	require.Eventually(t, func() bool { return c.asks(t, c.operator).Ring.CountedAt.After(first.Ring.CountedAt) }, 10*time.Second, 50*time.Millisecond)
}

// A console that goes by the policy comes to this custodian and to no other
// machine of it: for a console that calls another custodian, this one's
// listener is a stranger's. Its key is made anew at each start, and the
// console knows it again with nothing learned.
func TestCustodianConsole_IsKnownByThePolicyAlone(t *testing.T) {
	c := newCustodyConsole(t)
	calls := func(signingKeyID string) error {
		issuer, err := c.pol.ConsoleIssuer(signingKeyID)
		require.NoError(t, err)
		p := newConsolePerson(t, c.operator.priv, c.console().Addr(), issuer)
		resp, err := p.client.Get(p.base + "/v1/console/people")
		if err == nil {
			require.Equal(t, http.StatusOK, resp.StatusCode)
			require.NoError(t, resp.Body.Close())
		}
		return err
	}
	me, first := c.console().me.SigningKeyID, c.console().cert.Certificate[0]
	require.NoError(t, calls(me))
	for _, other := range c.pol.Custody.Custodians {
		if other.SigningKeyID != me {
			var refused *tls.CertificateVerificationError
			require.ErrorAs(t, calls(other.SigningKeyID), &refused)
		}
	}
	c.host.Close()
	c.start(t)
	require.NotEqual(t, first, c.console().cert.Certificate[0])
	require.NoError(t, calls(me))
	require.NoFileExists(t, filepath.Join(c.f.cfg.CrossCloud.Custody.Console.Dir, "tls.key"))
}

// What the watch of the custodian's run holds of the turn's primary is
// told: the sentinel's own heartbeat, and since when the custodian counts
// its silence.
func TestCustodianConsole_TellsThePrimarysHeartbeat(t *testing.T) {
	key, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	chip, err := tee.NewSimulated([]byte("a fleet server's sentinel"), bytes.Repeat([]byte{7}, 32))
	require.NoError(t, err)
	c := newCustodyConsole(t, func(p *failover.Policy) {
		p.Fleet.Servers[0].Sentinel = failover.FleetSentinel{PublicKey: key.Public().Bytes, Measurements: []string{hex.EncodeToString(chip.Measurement())}, AttestorPublicKey: chip.PublicKey()}
	})
	now, turn := time.Now().UTC(), uint64(0)
	heartbeat := sentinel.Heartbeat{Sentinel: sentinel.KeyID(key.Public()), Seq: 9, At: now, StartedAt: now.Add(-time.Minute), Status: sentinel.StatusWatching, Wires: 1,
		Last: &sentinel.Link{Generation: 1, BundleSHA256: strings.Repeat("1", 64), SealedAt: now.Add(-time.Second)},
		Custody: &sentinel.HeartbeatCustody{PolicySerial: c.pol.Serial, PolicySHA256: hex.EncodeToString(c.pol.Digest()), Turn: &turn,
			Holders: []sentinel.Holder{{Index: 1, Custodian: "custodian-1"}, {Index: 2, Custodian: c.console().me.SigningKeyID}, {Index: 3, Custodian: "custodian-3"}}},
		Nonce: bytes.Repeat([]byte{9}, sentinel.HeartbeatNonceBytes)}
	writes := func(h sentinel.Heartbeat) []byte {
		h, err := sentinel.AttestHeartbeat(h, chip, tee.ProviderSimulated)
		require.NoError(t, err)
		h, err = sentinel.SignHeartbeat(h, key)
		require.NoError(t, err)
		raw, err := json.Marshal(h)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(filepath.Join(c.host.fleetCopy(1, 0), sentinel.HeartbeatFile), raw, 0o600))
		return raw
	}
	raw := writes(heartbeat)

	c.watches(t)
	var v failover.FleetView
	require.Eventually(t, func() bool { v = c.asks(t, c.operator); return len(v.Ring.Heartbeat) > 0 }, 10*time.Second, 100*time.Millisecond)
	require.JSONEq(t, string(raw), string(v.Ring.Heartbeat))
	require.False(t, v.Ring.HeardAt.After(v.At))
	require.WithinDuration(t, now, v.Ring.HeardAt, 10*time.Second)
	told, ok, err := v.Ring.Heard(c.pol)
	require.NoError(t, err)
	require.True(t, ok)
	require.EqualValues(t, 9, told.Seq)

	// While an act has the log, the heartbeats that come are told, with the
	// ring as it was counted before that act.
	c.host.floor.Lock()
	defer c.host.floor.Unlock()
	counted := c.asks(t, c.operator).Ring.CountedAt
	next := heartbeat
	next.Seq, next.At, next.Nonce = 10, time.Now().UTC(), bytes.Repeat([]byte{10}, sentinel.HeartbeatNonceBytes)
	raw = writes(next)
	require.Eventually(t, func() bool { v = c.asks(t, c.operator); return bytes.Equal(v.Ring.Heartbeat, raw) }, 10*time.Second, 100*time.Millisecond)
	require.Equal(t, counted, v.Ring.CountedAt)
	require.False(t, v.Ring.HeardAt.After(v.At))
}

// The operator invites a person to look. That person sees the fleet and
// changes nothing; the operator sees who is on the list, and takes them off
// it. Each of it is on the custodian's own record.
func TestCustodianConsole_APersonIsInvitedToLook(t *testing.T) {
	c := newCustodyConsole(t)
	anna := c.joins(t, "Anna", console.RoleViewer)
	require.EqualValues(t, 1, c.asks(t, anna).Ring.Primary)

	status, raw := c.puts(t, anna, c.list(t, 2, true, ""))
	require.Equal(t, http.StatusForbidden, status)
	require.Equal(t, "role_refused", errCode(t, raw))
	serial, stopped := c.inForce(t)
	require.EqualValues(t, 1, serial)
	require.False(t, stopped)
	status, raw = anna.do(t, http.MethodGet, "/v1/console/people", nil)
	require.Equal(t, http.StatusForbidden, status)
	require.Equal(t, "role_refused", errCode(t, raw))

	people := func() []console.Person {
		status, raw := c.operator.do(t, http.MethodGet, "/v1/console/people", nil)
		require.Equal(t, http.StatusOK, status, string(raw))
		var l console.PeopleList
		require.NoError(t, json.Unmarshal(raw, &l))
		return l.People
	}
	listed := people()
	require.Len(t, listed, 1)
	require.Equal(t, "Anna", listed[0].Name)
	require.Equal(t, anna.key(), listed[0].PublicKeyHex)

	// The operator is no person of the list, and is not taken off it.
	status, raw = c.operator.doJSON(t, http.MethodPost, "/v1/console/people/remove", console.RemoveRequest{PublicKeyHex: c.operator.key()})
	require.Equal(t, http.StatusConflict, status)
	require.Equal(t, "holder_not_removed", errCode(t, raw))
	status, raw = c.operator.doJSON(t, http.MethodPost, "/v1/console/people/remove", console.RemoveRequest{PublicKeyHex: anna.key()})
	require.Equal(t, http.StatusOK, status, string(raw))
	require.Empty(t, people())
	status, raw = anna.doJSON(t, http.MethodPost, console.FleetPath, console.CheckRequest{NonceHex: hex.EncodeToString(aNonce(t))})
	require.Equal(t, http.StatusForbidden, status)
	require.Equal(t, "not_listed", errCode(t, raw))

	done := c.done(t)
	require.Equal(t, []string{console.ActionInviteMade, console.ActionPersonJoined, console.ActionPersonRemoved}, actions(done))
	require.Equal(t, "operator-test", done[0].Person)
	require.Equal(t, "Anna", done[1].Person)
	require.False(t, done[1].HoldsStop)
}

// The operator's stop is in force once the machine has it: everything on the
// host goes by it, its words to the sentinels say it, the console tells of
// it, and it is on the record with the list's digest. The same list again
// is what is in force; an older one, another of the same number, one of
// another's hand and one over a list that cannot be read are refused.
func TestCustodianConsole_TheOperatorStopsAndLifts(t *testing.T) {
	c := newCustodyConsole(t)
	c.watches(t)
	stop := c.list(t, 2, true, "a drill")
	status, raw := c.puts(t, c.operator, stop)
	require.Equal(t, http.StatusOK, status, string(raw))
	var st console.StopState
	require.NoError(t, json.Unmarshal(raw, &st))
	require.True(t, st.StopAll)
	require.EqualValues(t, 2, st.Serial)
	require.Equal(t, "a drill", st.Reason)
	require.Equal(t, c.operator.key(), st.HolderPublicKeyHex)
	require.Equal(t, stop, []byte(st.List))
	serial, stopped := c.inForce(t)
	require.EqualValues(t, 2, serial)
	require.True(t, stopped)
	told, ok, err := c.asks(t, c.operator).Stop.InForce(c.f.operator.Public(), "operator-test")
	require.NoError(t, err)
	require.True(t, ok)
	require.True(t, told.StopAll)
	require.Eventually(t, func() bool {
		var w sentinel.Word
		require.NoError(t, json.Unmarshal(ask(t, http.DefaultClient, "http://"+c.f.cfg.CrossCloud.Custody.ListenAddress), &w))
		return w.Stop != nil && w.Stop.StopAll && w.Stop.Reason == "a drill"
	}, 20*time.Second, 50*time.Millisecond, "the word to the sentinels says the stop")

	status, raw = c.puts(t, c.operator, stop)
	require.Equal(t, http.StatusOK, status, string(raw))
	stranger, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	for name, tc := range map[string]struct {
		list   []byte
		status int
		code   string
	}{
		"the list before":             {c.list(t, 1, false, ""), http.StatusConflict, "list_old"},
		"another of the same number":  {c.list(t, 2, false, "another"), http.StatusConflict, "list_old"},
		"one of another's hand":       {signList(t, stranger, revocation.List{Serial: 3, IssuedAt: time.Now().UTC(), SigningKeyID: "operator-test"}), http.StatusForbidden, "list_refused"},
		"no list":                     {[]byte("{}"), http.StatusForbidden, "list_refused"},
		"more than a list ever takes": {bytes.Repeat([]byte(" "), consoleMaxBody+1), http.StatusBadRequest, "decode_body"},
	} {
		status, raw := c.puts(t, c.operator, tc.list)
		require.Equal(t, tc.status, status, name)
		require.Equal(t, tc.code, errCode(t, raw), name)
	}

	lift := c.list(t, 3, false, "over")
	status, raw = c.puts(t, c.operator, lift)
	require.Equal(t, http.StatusOK, status, string(raw))
	serial, stopped = c.inForce(t)
	require.EqualValues(t, 3, serial)
	require.False(t, stopped)

	done := c.done(t)
	require.Equal(t, []string{console.ActionStopSet, console.ActionStopLifted}, actions(done), "the list brought twice is on the record once")
	for i, list := range [][]byte{stop, lift} {
		digest := sha256.Sum256(list)
		require.EqualValues(t, i+2, done[i].Serial)
		require.Equal(t, hex.EncodeToString(digest[:]), done[i].ListSHA256)
		require.Equal(t, "operator-test", done[i].Person)
	}

	path := c.f.cfg.CrossCloud.OperatorStop.ListPath
	require.NoError(t, os.WriteFile(path, []byte("{"), 0o600))
	status, raw = c.puts(t, c.operator, c.list(t, 4, true, ""))
	require.Equal(t, http.StatusConflict, status)
	require.Equal(t, "list_unreadable", errCode(t, raw))
	left, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, "{", string(left))
}

// Nothing keeps a stop back. While another act has the custodian's log, the
// stop is in force at once and on the record as soon as the log is free;
// what it lifts waits for the record.
func TestCustodianConsole_AStopWaitsForNoRecord(t *testing.T) {
	c := newCustodyConsole(t)
	c.host.floor.Lock()
	began := time.Now()
	status, raw := c.puts(t, c.operator, c.list(t, 2, true, "first"))
	require.Equal(t, http.StatusOK, status, string(raw))
	require.Less(t, time.Since(began), 5*time.Second)
	var st console.StopState
	require.NoError(t, json.Unmarshal(raw, &st))
	require.EqualValues(t, 2, st.Serial)
	require.True(t, st.StopAll)
	serial, stopped := c.inForce(t)
	require.EqualValues(t, 2, serial)
	require.True(t, stopped)
	require.FileExists(t, c.console().unrecordedPath())
	status, raw = c.puts(t, c.operator, c.list(t, 3, true, "second"))
	require.Equal(t, http.StatusOK, status, string(raw))

	status, raw = c.puts(t, c.operator, c.list(t, 4, false, ""))
	require.Equal(t, http.StatusServiceUnavailable, status)
	require.Equal(t, "audit_unavailable", errCode(t, raw))
	serial, stopped = c.inForce(t)
	require.EqualValues(t, 3, serial, "what is not on the record is not lifted")
	require.True(t, stopped)
	c.host.floor.Unlock()

	require.Eventually(t, func() bool { return len(c.done(t)) == 2 }, 20*time.Second, 50*time.Millisecond)
	done := c.done(t)
	require.Equal(t, []string{console.ActionStopSet, console.ActionStopSet}, actions(done))
	require.Equal(t, []string{"first", "second"}, []string{done[0].Reason, done[1].Reason})
	require.Eventually(t, func() bool { _, err := os.Stat(c.console().unrecordedPath()); return os.IsNotExist(err) }, 10*time.Second, 5*time.Millisecond)
	status, raw = c.puts(t, c.operator, c.list(t, 4, false, ""))
	require.Equal(t, http.StatusOK, status, string(raw))
	require.Equal(t, console.ActionStopLifted, c.done(t)[2].Action)

	// Lifted before it was put on the record by itself, it is there before its
	// lift.
	con, by := c.console(), console.Person{Name: "operator-test", Role: console.RoleOwner}
	con.stopMu.Lock()
	con.unrecorded = []console.ActionPayload{{Schema: console.ActionSchema, Action: console.ActionStopSet, Person: by.Name, Serial: 5, StopAll: true}}
	lift := c.list(t, 6, false, "")
	taken := con.takeNext(httptest.NewRecorder(), stopAction(by, revocation.List{Serial: 6}, lift), lift)
	con.stopMu.Unlock()
	require.True(t, taken)
	done = c.done(t)
	require.Equal(t, []string{console.ActionStopSet, console.ActionStopLifted}, actions(done[3:]))
	require.EqualValues(t, 5, done[3].Serial)
}

// A stop that could not be put in force is said to be that, and leaves
// nothing that is recorded later.
func TestCustodianConsole_AStopThatIsNotWritten(t *testing.T) {
	c := newCustodyConsole(t)
	dir := filepath.Dir(c.f.cfg.CrossCloud.OperatorStop.ListPath)
	require.NotEqual(t, dir, c.console().cfg.Dir)
	require.NoError(t, os.Chmod(dir, 0o500))
	status, raw := c.puts(t, c.operator, c.list(t, 2, true, ""))
	require.NoError(t, os.Chmod(dir, 0o700))
	require.Equal(t, http.StatusInternalServerError, status, string(raw))
	require.Equal(t, "list_not_written", errCode(t, raw))
	serial, stopped := c.inForce(t)
	require.EqualValues(t, 1, serial)
	require.False(t, stopped)
	require.NoFileExists(t, c.console().unrecordedPath())
	require.Empty(t, c.console().unrecorded)
	require.Empty(t, c.done(t))
}

// A failover has the custodian's log open for as long as it is carried out:
// a stop that comes meanwhile is on the record at once, through the same
// handle, and the console goes on telling by it.
func TestCustodianConsole_AStopDuringAMoveIsOnTheRecord(t *testing.T) {
	c := newCustodyConsole(t)
	c.host.floor.Lock()
	xcc, err := openCrossCloudMaterials(c.f.cfg, c.host.clock, c.host.mat.crossCloud)
	require.NoError(t, err)
	c.host.logOpen.Store(&openLog{events: xcc.AuditChain.Events, record: xcc.record})
	status, raw := c.puts(t, c.operator, c.list(t, 2, true, "mid-move"))
	require.Equal(t, http.StatusOK, status, string(raw))
	require.NoFileExists(t, c.console().unrecordedPath())
	require.NotNil(t, c.asks(t, c.operator).Ring)
	c.host.logOpen.Store(nil)
	require.NoError(t, xcc.Close())
	c.host.floor.Unlock()
	done := c.done(t)
	require.Equal(t, []string{console.ActionStopSet}, actions(done))
	require.Equal(t, "mid-move", done[0].Reason)
}

// A stop that was in force when the process ended, and not on the record
// yet, is recorded by the console after it: once, and only where it had
// come into force.
func TestCustodianConsole_TakesUpTheStopsLeftUnrecorded(t *testing.T) {
	c := newCustodyConsole(t)
	listPath, notes := c.f.cfg.CrossCloud.OperatorStop.ListPath, c.console().unrecordedPath()
	noted := func(list []byte, reason string) console.ActionPayload {
		l, err := c.host.stop.verify(list)
		require.NoError(t, err)
		a := stopAction(console.Person{Name: "operator-test", Role: console.RoleOwner}, l, list)
		require.Equal(t, reason, a.Reason)
		a.Schema = console.ActionSchema
		return a
	}
	restarted := func(left ...console.ActionPayload) {
		c.host.Close()
		raw, err := json.Marshal(left)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(notes, raw, 0o600))
		c.start(t)
	}

	// One that was in force: noted, in its place, and the process ended.
	first := c.list(t, 2, true, "first")
	require.NoError(t, writeConsoleFile(listPath, first, 0o644))
	restarted(noted(first, "first"))
	require.Eventually(t, func() bool { return len(c.done(t)) == 1 }, 20*time.Second, 50*time.Millisecond)
	require.Equal(t, "first", c.done(t)[0].Reason)

	// Recorded already, the note still beside; and one noted that never came
	// into force.
	second := c.list(t, 3, true, "second")
	restarted(noted(first, "first"), noted(second, "second"))
	require.NoFileExists(t, notes)
	require.Contains(t, string(c.log.Bytes()), "never came into force")
	serial, _ := c.inForce(t)
	require.EqualValues(t, 2, serial)
	status, raw := c.puts(t, c.operator, c.list(t, 4, false, "over"))
	require.Equal(t, http.StatusOK, status, string(raw))
	require.Equal(t, []string{console.ActionStopSet, console.ActionStopLifted}, actions(c.done(t)))

	// Two that were in force one after the other.
	fifth, sixth := c.list(t, 5, true, "fifth"), c.list(t, 6, true, "sixth")
	require.NoError(t, writeConsoleFile(listPath, sixth, 0o644))
	restarted(noted(fifth, "fifth"), noted(sixth, "sixth"))
	require.Eventually(t, func() bool { return len(c.done(t)) == 4 }, 20*time.Second, 50*time.Millisecond)
	last := c.done(t)[2:]
	require.Equal(t, []string{"fifth", "sixth"}, []string{last[0].Reason, last[1].Reason})

	// Notes that do not read are not passed over.
	c.host.Close()
	require.NoError(t, os.WriteFile(notes, []byte("{"), 0o600))
	_, err := newCustodianConsole(c.host)
	require.ErrorContains(t, err, "the stops that are not on the record yet")
}

// The console counts for whoever asks once a second at the most. While an
// act has the log for longer than a moment it tells what it counted before,
// as of then, and after a while that it cannot tell.
func TestCustodianConsole_TellsAnOlderCountForAWhileOnly(t *testing.T) {
	c := newCustodyConsole(t)
	clock := shared_time.NewFakeClock(time.Now().UTC())
	con := &custodianConsole{consoleDoor: &consoleDoor{clock: clock}, host: c.host, me: c.console().me}
	first, err := con.tell()
	require.NoError(t, err)
	require.Equal(t, clock.Now(), first.at)
	require.EqualValues(t, 2, first.board.Place())
	require.Len(t, first.ring.Servers, len(c.pol.Fleet.Servers))

	clock.Step(consoleLogEvery - time.Millisecond)
	again, err := con.tell()
	require.NoError(t, err)
	require.Equal(t, first.at, again.at)
	clock.Step(time.Millisecond)
	again, err = con.tell()
	require.NoError(t, err)
	require.Equal(t, clock.Now(), again.at)

	// Another act has the log.
	c.host.floor.Lock()
	began := time.Now()
	clock.Step(consoleOldest - time.Millisecond)
	held, err := con.tell()
	require.NoError(t, err)
	require.Equal(t, again.at, held.at)
	tried := time.Since(began)
	require.GreaterOrEqual(t, tried, c.host.floorWait())
	began = time.Now()
	_, err = con.tell()
	require.NoError(t, err)
	require.Less(t, time.Since(began), tried/2, "asked again within the second, it does not wait for the log again")
	clock.Step(time.Millisecond)
	_, err = con.tell()
	require.ErrorIs(t, err, errLogTaken)
	c.host.floor.Unlock()

	// The log free, the count is taken anew; and set back, the clock keeps
	// nobody from being told.
	clock.Step(consoleLogEvery)
	now, err := con.tell()
	require.NoError(t, err)
	require.Equal(t, clock.Now(), now.at)
	clock.SetNow(clock.Now().Add(-time.Hour))
	back, err := con.tell()
	require.NoError(t, err)
	require.Equal(t, clock.Now(), back.at)
}

// A machine of the reserve has its console before it has a place among the
// custodians: it tells of no ring, and takes the operator's stop.
func TestCustodianConsole_AMachineOfTheReserve(t *testing.T) {
	c := &custodyConsole{f: newFailoverFixture(t), log: &syncBuffer{}}
	f := c.f
	f.asCustodianHost(t)
	f.cfg.CrossCloud.Custody.RedealingsDir = filepath.Join(f.dir, "redealings")
	f.cfg.CrossCloud.Custody.Console = ConsoleConfig{ListenAddress: freeAddr(t), Dir: filepath.Join(f.dir, "custody-console")}
	spare := f.asReserve(t, "a-place-of-its-own")
	spare.Endpoint = "https://spare.example:9445"
	_, c.pol = f.ringPolicy(t, "failover-fleet-reserve.json", func(cu *failover.Custody) { cu.Reserve = []failover.Custodian{spare} })
	clock := shared_time.NewSystemClock()
	mat := holdingMaterials(t, f.cfg, clock)
	keys, err := openCustodianKeys(f.cfg, mat, c.pol)
	require.NoError(t, err)
	ctx, cancel := context.WithCancel(context.Background())
	ended := make(chan error, 1)
	go func() {
		_, err := startRing(ctx, f.cfg, clock, mat, c.pol, keys, true, 100*time.Millisecond, slog.New(slog.NewJSONHandler(c.log, nil)))
		ended <- err
	}()
	addr := f.cfg.CrossCloud.Custody.Console.ListenAddress
	listens := func() bool {
		conn, err := net.DialTimeout("tcp", addr, time.Second)
		if err == nil {
			_ = conn.Close()
		}
		return err == nil
	}
	require.Eventually(t, listens, 20*time.Second, 20*time.Millisecond)
	issuer, err := c.pol.ConsoleIssuer(spare.SigningKeyID)
	require.NoError(t, err)
	operator := newConsolePerson(t, ed25519.NewKeyFromSeed(f.operator.Seed()), addr, issuer)

	nonce := aNonce(t)
	status, raw := operator.doJSON(t, http.MethodPost, console.FleetPath, console.CheckRequest{NonceHex: hex.EncodeToString(nonce)})
	require.Equal(t, http.StatusOK, status, string(raw))
	v, err := failover.ParseFleetView(raw, c.pol, spare.SigningKeyID, failover.ConsoleAsk{Asker: operator.key(), Nonce: nonce})
	require.NoError(t, err)
	require.Zero(t, v.Index)
	require.Nil(t, v.Ring)
	status, raw = c.puts(t, operator, c.list(t, 2, true, ""))
	require.Equal(t, http.StatusOK, status, string(raw))
	in, err := loadOperatorStop(f.cfg.CrossCloud.OperatorStop, kms.DefaultSignaturePolicy())
	require.NoError(t, err)
	require.True(t, in.StopAll)

	// Stopped before it had a place, it leaves nothing open.
	cancel()
	require.ErrorIs(t, <-ended, context.Canceled)
	require.False(t, listens())
}

// A custodian that has not taken its place says so, and does not start on a
// console nobody could come to as the operator.
func TestCustodianConsole_Refusals(t *testing.T) {
	c := newCustodyConsole(t)
	board := c.host.ring.board
	c.host.ring.mu.Lock()
	c.host.ring.board = nil
	c.host.ring.mu.Unlock()
	status, raw := c.operator.doJSON(t, http.MethodPost, console.FleetPath, console.CheckRequest{NonceHex: hex.EncodeToString(aNonce(t))})
	require.Equal(t, http.StatusServiceUnavailable, status)
	require.Equal(t, "fleet_untold", errCode(t, raw))
	require.Contains(t, string(c.log.Bytes()), "this machine could not tell a person of the fleet")
	con := &custodianConsole{consoleDoor: c.console().consoleDoor, host: c.host, me: c.console().me, last: ringTold{at: c.host.clock.Now(), board: board}}
	_, err := con.tell()
	require.ErrorContains(t, err, "has not taken its place in the ring yet", "and not what it counted before")
	c.host.ring.mu.Lock()
	c.host.ring.board = board
	c.host.ring.mu.Unlock()

	p384, err := crypto.GenerateSigningKey(crypto.SuiteECDSAP384SHA384, nil)
	require.NoError(t, err)
	pub, err := p384.Public().PEM()
	require.NoError(t, err)
	stop := c.f.cfg.CrossCloud.OperatorStop
	stop.PublicKeyPath = writeFile(t, c.f.dir, "operator-p384.pem", pub)
	h := &custodianHost{cfg: c.f.cfg, clock: c.host.clock, mat: c.host.mat, pol: c.pol, logger: c.host.logger, stop: &operatorStop{cfg: stop, pol: kms.DefaultSignaturePolicy()}}
	_, err = newCustodianConsole(h)
	require.ErrorContains(t, err, "nobody could come in as the operator")

	h.cfg.CrossCloud.Custody.Console = ConsoleConfig{}
	require.NoError(t, h.openConsole(), "a custodian without one starts as it did")
}

// Under a policy that names no fleet a custodian has nothing to tell: a
// console configured there is refused before anything is watched.
func TestFailoverCmd_AConsoleWithNoFleetIsRefused(t *testing.T) {
	f := newFailoverFixture(t)
	f.asCustodianHost(t)
	f.cfg.CrossCloud.Custody.Console = ConsoleConfig{ListenAddress: freeAddr(t), Dir: filepath.Join(f.dir, "custody-console")}
	f.write(t, "sagvd.json")
	path := f.custodyPolicyWith(t, "failover-custody-mine.json", f.mine(t, 2))
	code, err := runFailoverCmd(context.Background(), []string{"-config", f.cfgPath, "-policy", path, "-outbox", f.outbox})
	require.Equal(t, failoverExitFailed, code)
	require.ErrorContains(t, err, "a custodian's console tells of the fleet it keeps the keys of")
}

func TestConfig_ACustodiansConsole(t *testing.T) {
	f := newFailoverFixture(t)
	f.asCustodianHost(t)
	good := f.cfg
	good.CrossCloud.Custody.Console = ConsoleConfig{ListenAddress: "0.0.0.0:9447", Dir: "/var/lib/vg/custody-console"}
	require.NoError(t, good.Validate(), "off loopback too: the door admits only whom it knows")
	for name, tc := range map[string]struct {
		edit func(c *Config)
		want string
	}{
		"an address and no directory": {func(c *Config) { c.CrossCloud.Custody.Console.Dir = "" }, "crosscloud.custody.console: listen_address and dir go together"},
		"a directory and no address":  {func(c *Config) { c.CrossCloud.Custody.Console.ListenAddress = "" }, "crosscloud.custody.console: listen_address and dir go together"},
		"on the custodian's own port": {func(c *Config) { c.CrossCloud.Custody.Console.ListenAddress = c.CrossCloud.Custody.ListenAddress }, "crosscloud.custody.console.listen_address must not share a port"},
		"in the daemon's directory":   {func(c *Config) { c.Console.Dir = "/var/lib/vg/custody-console/" }, "must be different directories"},
		"and nothing of a custodian":  {func(c *Config) { c.CrossCloud.Custody = CustodianHostConfig{Console: c.CrossCloud.Custody.Console} }, "keys_dir and listen_address go together"},
	} {
		cfg := good
		tc.edit(&cfg)
		require.ErrorContains(t, cfg.Validate(), tc.want, name)
	}
}
