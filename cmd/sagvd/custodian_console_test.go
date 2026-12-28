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
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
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
	require.NoError(t, c.starts(t))
	t.Cleanup(c.host.Close)
	c.operator = c.person(t, ed25519.NewKeyFromSeed(c.f.operator.Seed()))
}

// starts is the custodian's start, and what it says where it does not.
func (c *custodyConsole) starts(t *testing.T) error {
	t.Helper()
	clock := shared_time.NewSystemClock()
	mat := holdingMaterials(t, c.f.cfg, clock)
	keys, err := openCustodianKeys(c.f.cfg, mat, c.pol)
	require.NoError(t, err)
	c.log = &syncBuffer{}
	c.host, err = startRing(context.Background(), c.f.cfg, clock, mat, c.pol, keys, false, 100*time.Millisecond, slog.New(slog.NewJSONHandler(c.log, nil)))
	return err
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

// lacks is why the record lacks the stop in force; empty where it does not.
func (c *custodyConsole) lacks(t *testing.T) string {
	t.Helper()
	now, err := c.host.stop.read()
	require.NoError(t, err)
	return c.console().lacks(now.list)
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
				require.NotEmpty(t, p.ByKeyHex)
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

// under are the serials of the stop lists that acts were done under.
func under(done []console.ActionPayload) []uint64 {
	out := []uint64{}
	for _, p := range done {
		out = append(out, p.StopSerial)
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
		require.Equal(t, list, done[i].List, "the record holds the list whole")
		require.Equal(t, "operator-test", done[i].Person)
	}
	require.Equal(t, done[0].ListSHA256, done[1].Replaces, "and names the one before it")

	// A file that does not read keeps no stop back where the record has the
	// newest list whole.
	path := c.f.cfg.CrossCloud.OperatorStop.ListPath
	require.NoError(t, os.WriteFile(path, []byte("{"), 0o600))
	stop = c.list(t, 4, true, "")
	status, raw = c.puts(t, c.operator, stop)
	require.Equal(t, http.StatusOK, status, string(raw))
	left, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, stop, left)
}

// A custodian whose operator placed the list by hand has it on no record but
// by its number: over one that does not read any more none is taken, since the
// next could leave out what it revokes. Whoever else is an owner brings none.
func TestCustodianConsole_OverAListThatNobodyCanRead(t *testing.T) {
	c := newCustodyConsole(t)
	path := c.f.cfg.CrossCloud.OperatorStop.ListPath
	was, err := os.ReadFile(path)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(path, []byte("{"), 0o600))
	status, raw := c.puts(t, c.operator, c.list(t, 4, true, ""))
	require.Equal(t, http.StatusConflict, status)
	require.Equal(t, "list_unreadable", errCode(t, raw))
	require.Contains(t, string(raw), "--kid operator-test")
	require.Contains(t, c.log.String(), `"msg":"sagvd console: this machine could not do what it was asked","code":"list_unreadable","err":"`)
	left, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, "{", string(left))

	require.NoError(t, os.WriteFile(path, was, 0o600))
	anna := c.joins(t, "Anna", console.RoleOwner)
	status, raw = c.puts(t, anna, c.list(t, 4, true, ""))
	require.Equal(t, http.StatusForbidden, status)
	require.Equal(t, "not_the_holder", errCode(t, raw))
	require.Equal(t, []string{console.ActionInviteMade, console.ActionPersonJoined}, actions(c.done(t)))
}

// The operator is known by the key this custodian goes by, as it reads at
// each request. While its file does not read, whoever shows that key is
// nobody's operator, a person who was invited looks on, and nobody is taken
// off the list.
func TestCustodianConsole_WhileTheOperatorsKeyDoesNotRead(t *testing.T) {
	c := newCustodyConsole(t)
	anna := c.joins(t, "Anna", console.RoleOwner)
	path := c.f.cfg.CrossCloud.OperatorStop.PublicKeyPath
	require.NoError(t, os.Rename(path, path+".away"))
	for _, list := range [][]byte{c.list(t, 2, true, "a drill"), []byte("{}")} {
		status, raw := c.puts(t, c.operator, list)
		require.Equal(t, http.StatusForbidden, status)
		require.Equal(t, "not_listed", errCode(t, raw))
		status, raw = c.puts(t, anna, list)
		require.Equal(t, http.StatusConflict, status)
		require.Equal(t, "stop_key_unreadable", errCode(t, raw))
	}
	status, raw := anna.doJSON(t, http.MethodPost, "/v1/console/people/remove", console.RemoveRequest{PublicKeyHex: c.operator.key()})
	require.Equal(t, http.StatusConflict, status)
	require.Equal(t, "stop_key_unreadable", errCode(t, raw))
	seen := c.asks(t, anna).Stop
	require.Empty(t, seen.List)
	require.Contains(t, seen.Error, "public_key_path")
	require.NotContains(t, seen.Error, filepath.Dir(path), "where it is, is for this machine's log")
	_, err := c.host.stops()
	require.Error(t, err, "and nothing is released meanwhile")

	require.NoError(t, os.Rename(path+".away", path))
	status, raw = c.puts(t, c.operator, c.list(t, 2, true, "a drill"))
	require.Equal(t, http.StatusOK, status, string(raw))
	done := c.done(t)
	require.Equal(t, []string{console.ActionInviteMade, console.ActionPersonJoined, console.ActionStopSet}, actions(done))
	require.Equal(t, []uint64{1, 1, 0}, under(done))
}

// Nothing keeps a stop back. While another act has the custodian's log, the
// stop is in force at once and on the record as soon as the log is free, and
// whoever asks is told meanwhile that the record lacks it; what lifts it waits
// for the record.
func TestCustodianConsole_AStopWaitsForNoRecord(t *testing.T) {
	c := newCustodyConsole(t)
	require.Empty(t, c.asks(t, c.operator).Stop.NotRecorded)
	c.host.floor.Lock()
	began := time.Now()
	first := make(chan string)
	go func() { // whoever asks while the stop waits for the log
		now, err := c.host.stop.read()
		for ; now.list.Serial != 2; now, err = c.host.stop.read() {
			time.Sleep(time.Millisecond)
		}
		assert.NoError(t, err)
		first <- c.console().lacks(now.list)
	}()
	status, raw := c.puts(t, c.operator, c.list(t, 2, true, "first"))
	require.Equal(t, http.StatusOK, status, string(raw))
	require.Less(t, time.Since(began), 5*time.Second)
	require.NotEmpty(t, <-first, "from the moment on in which it is in force")
	var st console.StopState
	require.NoError(t, json.Unmarshal(raw, &st))
	require.EqualValues(t, 2, st.Serial)
	require.True(t, st.StopAll)
	require.Equal(t, errLogTaken.Error(), st.NotRecorded)
	require.Equal(t, st.NotRecorded, c.asks(t, c.operator).Stop.NotRecorded)
	serial, stopped := c.inForce(t)
	require.EqualValues(t, 2, serial)
	require.True(t, stopped)
	note, err := os.Stat(c.console().unrecordedPath())
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), note.Mode(), "who stopped, and why, is told by the console alone")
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
	con := c.console()
	by, _ := con.knows(c.operator.key())
	con.stopMu.Lock()
	for _, list := range [][]byte{c.list(t, 5, true, "third"), c.list(t, 6, false, "")} {
		in, again, refused := c.host.stop.bring(by, list, con.beforeItIsInForce)
		require.Nil(t, refused)
		require.False(t, again)
		if in.StopAll {
			require.Equal(t, "it came into force at this moment", con.lacks(in), "nobody has tried to record it yet")
		}
		require.NoError(t, c.host.stop.putBack())
	}
	con.stopMu.Unlock()
	done = c.done(t)
	require.Equal(t, []string{console.ActionStopSet, console.ActionStopLifted}, actions(done[3:]))
	require.EqualValues(t, 5, done[3].Serial)
	for _, line := range []string{
		`"level":"WARN","msg":"sagvd console: a stop is in force and not on the record yet: it is put there once the log takes it","stops":1,"why":"` + errLogTaken.Error(),
		`"level":"INFO","msg":"sagvd console: the stops in force are on the record"`,
	} {
		require.Equal(t, 1, bytes.Count(c.log.Bytes(), []byte(line)), line)
	}
}

// A list that lifts a stop is on the record after it, or not at all. Where the
// log does not take the stop it is refused, though the log would take it.
func TestCustodianConsole_NothingIsLiftedThatIsNotOnTheRecord(t *testing.T) {
	c := newCustodyConsole(t)
	c.host.floor.Lock()
	xcc, err := openCrossCloudMaterials(c.f.cfg, c.host.clock, c.host.mat.crossCloud)
	require.NoError(t, err)
	c.host.logOpen.lend(&openLog{events: xcc.AuditChain.Events, record: func(kind audit_event.Kind, payload []byte) error {
		var p console.ActionPayload
		if json.Unmarshal(payload, &p) == nil && p.StopAll {
			return errors.New("no room for this one")
		}
		return xcc.record(kind, payload)
	}})
	set := c.list(t, 2, true, "incident 12")
	status, raw := c.puts(t, c.operator, set)
	require.Equal(t, http.StatusOK, status, string(raw))
	status, raw = c.puts(t, c.operator, c.list(t, 3, false, "over"))
	require.Equal(t, http.StatusServiceUnavailable, status, string(raw))
	require.Equal(t, "audit_unavailable", errCode(t, raw))
	serial, stopped := c.inForce(t)
	require.EqualValues(t, 2, serial)
	require.True(t, stopped)
	require.Empty(t, c.done(t))

	// Meanwhile somebody puts a stop in its place by hand. The record says of
	// this one too which list it followed, so that nobody undoes it by putting
	// that one back.
	place := func(list []byte) {
		t.Helper()
		require.NoError(t, writeConsoleFile(c.f.cfg.CrossCloud.OperatorStop.ListPath, list, 0o644))
	}
	place(c.list(t, 4, true, "incident 13"))
	c.console().recordInForce()
	c.host.logOpen.lend(nil)
	require.NoError(t, xcc.Close())
	c.host.floor.Unlock()
	c.console().recordInForce()
	require.Equal(t, []string{console.ActionStopSet, console.ActionStopSet}, actions(c.done(t)))
	place(set)
	serial, stopped = c.inForce(t)
	require.EqualValues(t, 4, serial)
	require.True(t, stopped)

	status, raw = c.puts(t, c.operator, c.list(t, 5, false, "over"))
	require.Equal(t, http.StatusOK, status, string(raw))
	require.Equal(t, []string{console.ActionStopSet, console.ActionStopSet, console.ActionStopLifted}, actions(c.done(t)))
}

// A stop that is in its place and nowhere else is taken up once the custodian
// has its log, which another act may hold for long. Meanwhile the custodian
// tells that its record lacks the stop, and says once what it waits for.
func TestCustodianConsole_AStopInItsPlaceWaitsForTheLog(t *testing.T) {
	c := newCustodyConsole(t)
	c.joins(t, "Anna", console.RoleViewer) // the log is there
	lacks := func() string {
		t.Helper()
		now, err := c.host.stop.read()
		require.NoError(t, err)
		require.EqualValues(t, 2, now.list.Serial)
		return c.console().lacks(now.list)
	}
	c.host.floor.Lock()
	err := writeConsoleFile(c.f.cfg.CrossCloud.OperatorStop.ListPath, c.list(t, 2, true, "incident 12"), 0o644)
	for range 2 {
		c.console().recordInForce()
	}
	why := lacks()
	c.host.floor.Unlock()
	require.NoError(t, err)
	require.Equal(t, inItsFileAlone, why)
	const waits = `"level":"WARN","msg":"sagvd console: a stop is in force that nothing but its file has, and it could not be taken up yet"`
	require.Equal(t, 1, bytes.Count(c.log.Bytes(), []byte(waits)))
	c.console().recordInForce()
	require.Empty(t, lacks())
	require.True(t, c.done(t)[2].Found)
	require.Equal(t, 1, bytes.Count(c.log.Bytes(), []byte(waits)))
}

// Where it is no other act that keeps such a stop from being taken up, or off
// the record once it is, somebody has to put that right: the log says so as an
// error, and as another that the disk does not take the note of it either. Each
// is said once for as long as it stands, and once that it is over.
func TestCustodianConsole_AStopInItsPlaceThatTheDiskDoesNotTake(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes a file whatever its mode")
	}
	c := newCustodyConsole(t)
	c.joins(t, "Anna", console.RoleViewer) // the log is there
	con, log := c.console(), c.f.cfg.CrossCloud.AuditLogPath
	notes := filepath.Dir(con.unrecordedPath())
	mode := func(path string, to os.FileMode) {
		t.Helper()
		require.NoError(t, os.Chmod(path, to))
	}
	t.Cleanup(func() { _, _ = os.Chmod(log, 0o600), os.Chmod(notes, 0o700) })
	const (
		shut     = `"level":"ERROR","msg":"sagvd console: a stop is in force that nothing but its file has, and it could not be taken up yet","why":"sagvd: open crosscloud.audit_log_path: `
		taken    = `"level":"WARN","msg":"sagvd console: a stop is in force that nothing but its file has, and is taken up","serial":2`
		unlogged = `"level":"ERROR","msg":"sagvd console: a stop is in force and not on the record yet: it is put there once the log takes it","stops":1,"why":"sagvd: open crosscloud.audit_log_path: `
		unnoted  = `"level":"ERROR","msg":"sagvd console: a stop in force has no note beside it: it is on the record only if this process puts it there","err":"sagvd: console: write `
		noted    = `"level":"WARN","msg":"sagvd console: the note of a stop that is not on the record yet is beside again: it was gone, or the disk had not taken it","stops":1`
		over     = `"level":"INFO","msg":"sagvd console: the stops in force are on the record"`
	)
	says := func(after string, lines ...string) {
		t.Helper()
		for range 3 {
			con.recordInForce()
		}
		for _, line := range []string{shut, taken, unlogged, unnoted, noted, over} {
			times := 0
			if slices.Contains(lines, line) {
				times = 1
			}
			require.Equal(t, times, bytes.Count(c.log.Bytes(), []byte(line)), "%s: %s", after, line)
		}
	}
	says("nothing is in the way")

	mode(log, 0o400)
	mode(notes, 0o500)
	require.NoError(t, writeConsoleFile(c.f.cfg.CrossCloud.OperatorStop.ListPath, c.list(t, 2, true, "incident 12"), 0o644))
	says("the log is shut", shut)
	require.Equal(t, inItsFileAlone, c.lacks(t))

	con.stopMu.Lock()
	mode(log, 0o600)
	con.takeUpInForce()
	mode(log, 0o400)
	con.stopMu.Unlock()
	says("it was open for a moment, and takes no record", shut, taken, unlogged, unnoted)

	mode(notes, 0o700)
	says("the note is taken", shut, taken, unlogged, unnoted, noted)
	require.FileExists(t, con.unrecordedPath())

	mode(log, 0o600)
	says("the record is taken", shut, taken, unlogged, unnoted, noted, over)
	require.NoFileExists(t, con.unrecordedPath())
	require.Empty(t, c.lacks(t))
	require.True(t, c.done(t)[2].Found)
}

// What people do under a stop is on the record with its number, and that is
// not the stop: one that was put in its place by hand is taken up all the
// same, and the record holds it whole from then on.
func TestCustodianConsole_AStopThatTheRecordOnlyNames(t *testing.T) {
	c := newCustodyConsole(t)
	con, second := c.console(), c.list(t, 2, true, "incident 12")
	func() {
		con.stopMu.Lock() // nobody takes it up yet
		defer con.stopMu.Unlock()
		require.NoError(t, writeConsoleFile(c.f.cfg.CrossCloud.OperatorStop.ListPath, second, 0o644))
		require.Equal(t, inItsFileAlone, c.lacks(t))
		c.joins(t, "Anna", console.RoleViewer)
		require.Equal(t, []uint64{2, 2}, under(c.done(t)))
		require.Equal(t, inItsFileAlone, c.lacks(t))
	}()
	con.recordInForce()
	require.Empty(t, c.lacks(t))
	done := c.done(t)
	require.Equal(t, []string{console.ActionInviteMade, console.ActionPersonJoined, console.ActionStopSet}, actions(done))
	require.True(t, done[2].Found)
	require.Equal(t, second, done[2].List)
}

// A list is in force whatever the disk takes of it. A machine that cannot
// write its file says so, and goes by the list all the same; it is on the
// record, and so the custodian that is started again there goes by it too.
// Brought again, the list is written.
func TestCustodianConsole_AListThatIsNotWritten(t *testing.T) {
	c := newCustodyConsole(t)
	c.joins(t, "Anna", console.RoleViewer) // the log is there
	path := c.f.cfg.CrossCloud.OperatorStop.ListPath
	dir := filepath.Dir(path)
	require.NotEqual(t, dir, c.console().cfg.Dir)
	for serial, stop := uint64(2), true; serial < 4; serial, stop = serial+1, !stop {
		before, err := os.ReadFile(path)
		require.NoError(t, err)
		list := c.list(t, serial, stop, "")
		require.NoError(t, os.Chmod(dir, 0o500))
		status, raw := c.puts(t, c.operator, list)
		require.NoError(t, os.Chmod(dir, 0o700))
		require.Equal(t, http.StatusInternalServerError, status, string(raw))
		require.Equal(t, "list_not_written", errCode(t, raw))
		require.NoFileExists(t, c.console().unrecordedPath())
		in, err := os.ReadFile(path)
		require.NoError(t, err)
		require.Equal(t, before, in)
		for range 2 {
			now, stopped := c.inForce(t)
			require.Equal(t, serial, now)
			require.Equal(t, stop, stopped)
			c.host.Close()
			c.start(t)
		}
		status, raw = c.puts(t, c.operator, list)
		require.Equal(t, http.StatusOK, status, string(raw))
		in, err = os.ReadFile(path)
		require.NoError(t, err)
		require.Equal(t, list, in)
	}
	require.Equal(t, []string{console.ActionStopSet, console.ActionStopLifted}, actions(c.done(t))[2:])
}

// A note that is in its place is one, though the disk did not say that it keeps
// it: the log says that a power cut may undo it, and not that the stop has none.
func TestCustodianConsole_ANoteInItsPlaceIsOne(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root opens a directory whatever its mode")
	}
	c := newCustodyConsole(t)
	list := c.list(t, 2, true, "")
	of := c.console()
	of.stopMu.Lock()
	defer of.stopMu.Unlock()
	require.NoError(t, os.Chmod(of.cfg.Dir, 0o300)) // it takes a file, and is not opened to be synced
	require.NoError(t, of.beforeItIsInForce(console.ActionPayload{Action: console.ActionStopSet, StopAll: true, Serial: 2, List: list}))
	require.NoError(t, os.Chmod(of.cfg.Dir, 0o700))
	require.True(t, of.noted())
	require.Contains(t, c.log.String(), `"msg":"sagvd console: a power cut may undo what was written","err":"sagvd: console: write `+of.unrecordedPath())
	require.NotContains(t, c.log.String(), "has no note beside it")
}

// A stop that finds room on the disk again brings the note of the one before it too,
// and the log says that it is beside.
func TestCustodianConsole_TheNextStopBringsTheNoteOfTheOneBefore(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root writes into a directory whatever its mode")
	}
	c := newCustodyConsole(t)
	of := c.console()
	of.stopMu.Lock()
	defer of.stopMu.Unlock()
	t.Cleanup(func() { _ = os.Chmod(of.cfg.Dir, 0o700) })
	for i, mode := range []os.FileMode{0o500, 0o700} {
		serial := uint64(i + 2)
		require.NoError(t, os.Chmod(of.cfg.Dir, mode))
		require.NoError(t, of.beforeItIsInForce(console.ActionPayload{Action: console.ActionStopSet, StopAll: true, Serial: serial, List: c.list(t, serial, true, "")}))
		require.Equal(t, mode == 0o700, of.noted())
	}
	require.Equal(t, 1, bytes.Count(c.log.Bytes(), []byte("has no note beside it")))
	require.Contains(t, c.log.String(), `is beside again: it was gone, or the disk had not taken it","stops":2`)
}

// Of a stop the disk may take the list's file, the record and the note of it,
// each or none. In force it is in any case. Where one of the three is there it
// is in force after the next start too, and on the record, once, where that was
// the record or the note. Whoever brought it is told what keeps it: that its
// file is not there; that the record lacks it; and that it is not kept, where
// neither the record nor the note has it; and the log names each place that
// did not take it, with the reason. Brought again once there is room it is kept.
func TestCustodianConsole_WhatTheDiskTakesOfAStop(t *testing.T) {
	for n := range 8 {
		file, record, note := n&1 > 0, n&2 > 0, n&4 > 0
		t.Run(fmt.Sprintf("the file %t, the record %t, the note %t", file, record, note), func(t *testing.T) {
			t.Parallel()
			c := newCustodyConsole(t)
			c.joins(t, "Anna", console.RoleViewer) // the log is there
			list, log, notes := c.f.cfg.CrossCloud.OperatorStop.ListPath, c.f.cfg.CrossCloud.AuditLogPath, c.console().cfg.Dir
			takes := func(file, record, note bool) {
				t.Helper()
				for _, place := range []struct {
					path  string
					takes bool
					mode  os.FileMode
				}{{filepath.Dir(list), file, 0o700}, {log, record, 0o600}, {notes, note, 0o700}} {
					if !place.takes {
						place.mode &^= 0o200
					}
					require.NoError(t, os.Chmod(place.path, place.mode))
				}
			}
			says := func(times int, line string) {
				t.Helper()
				require.Equal(t, times, bytes.Count(c.log.Bytes(), []byte(line)), line)
			}
			times := func(n int, where bool) int {
				if where {
					return n
				}
				return 0
			}
			t.Cleanup(func() { takes(true, true, true) })
			takes(file, record, note)
			stop, kept := c.list(t, 2, true, "incident 12"), file || record || note
			for range 2 {
				status, raw := c.puts(t, c.operator, stop)
				if file && (record || note) {
					require.Equal(t, http.StatusOK, status, string(raw))
					var now console.StopState
					require.NoError(t, json.Unmarshal(raw, &now))
					require.EqualValues(t, 2, now.Serial)
					require.Equal(t, record, now.NotRecorded == "", "%q", now.NotRecorded)
				} else {
					require.Equal(t, http.StatusInternalServerError, status)
					code, says := "list_not_written", "the list is in force on this machine, and its file could not be written"
					switch {
					case !record && !note && file:
						code, says = "stop_not_kept", "nothing but its file has it"
					case !record && !note:
						code, says = "stop_not_kept", "for as long as its custodian runs, and no longer"
					case !record:
						says = "its file could not be written, and it is not on the record yet"
					}
					require.Equal(t, code, errCode(t, raw))
					require.Contains(t, string(raw), says)
				}
				serial, stopped := c.inForce(t)
				require.EqualValues(t, 2, serial)
				require.True(t, stopped)
				require.Equal(t, record, c.lacks(t) == "")
			}
			says(1, "the stop list changed")
			says(times(1, !record), `"level":"ERROR","msg":"sagvd console: a stop is in force and not on the record yet: it is put there once the log takes it","stops":1,"why":"sagvd: open crosscloud.audit_log_path: operational[resource_exhausted]: audit/store: open \"`+log+`\" failed: open `+log+`: permission denied"`)
			says(times(1, record && !note), `"level":"INFO","msg":"sagvd console: the stops in force are on the record"`)
			says(0, "is beside again")
			says(times(1, !note), `"level":"ERROR","msg":"sagvd console: a stop in force has no note beside it: it is on the record only if this process puts it there","err":"sagvd: console: write `+notes+`/stops-unrecorded.json: open `+notes+`/.replace-`)
			says(times(2, !file && (record || note)), `"level":"ERROR","msg":"sagvd console: this machine could not do what it was asked","code":"list_not_written","err":`)
			says(times(2, !record && !note), `"level":"ERROR","msg":"sagvd console: this machine could not do what it was asked","code":"stop_not_kept","err":`)
			for line := range strings.Lines(string(c.log.Bytes())) {
				if !strings.Contains(line, `"code":"list_not_written"`) && !strings.Contains(line, `"code":"stop_not_kept"`) {
					continue
				}
				require.Equal(t, !file, strings.Contains(line, "open "+filepath.Dir(list)+"/.replace-"), line)
				require.Equal(t, !record, strings.Contains(line, "crosscloud.audit_log_path"), line)
				first := "sagvd: open crosscloud.audit_log_path: "
				if !file {
					first = "sagvd: console: write " + list + ": "
				}
				require.Contains(t, line, `"err":"`+first)
				require.Equal(t, !file && !record, strings.Contains(line, `\nsagvd: open crosscloud.audit_log_path: `), line)
				require.Equal(t, !record && !note, strings.Contains(line, "; the note of it: sagvd: console: write "+notes+"/stops-unrecorded.json: open "+notes+"/.replace-"), line)
			}

			c.host.Close()
			takes(file, true, true)
			c.start(t)
			_, stopped := c.inForce(t)
			require.Equal(t, kept, stopped)
			says(times(1, note && !record), "a stop that was brought before this start is taken up")
			says(times(1, note && !record && !file), "was not written where it is kept")
			says(times(1, file && !record && !note), "a stop is in force that nothing but its file has")
			done := []string{console.ActionInviteMade, console.ActionPersonJoined}
			if kept {
				done = append(done, console.ActionStopSet)
			}
			require.Eventually(t, func() bool { return slices.Equal(done, actions(c.done(t))) }, 20*time.Second, 50*time.Millisecond, "%v", done)
			require.Eventually(t, func() bool { return c.lacks(t) == "" }, 20*time.Second, 50*time.Millisecond, "what is on the record is not told as if it were not")

			takes(true, true, true)
			status, raw := c.puts(t, c.operator, stop)
			require.Equal(t, http.StatusOK, status, string(raw))
			in, err := os.ReadFile(list)
			require.NoError(t, err)
			require.Equal(t, stop, in)
			require.Equal(t, []string{console.ActionInviteMade, console.ActionPersonJoined, console.ActionStopSet}, actions(c.done(t)))
		})
	}
}

// The custodian goes on trying for a stop that its log does not take: the note
// that the disk did not take is written once it does, and one that somebody
// took away, or wrote another in its place, is written again. The record has
// the stop once it can, and the note goes.
func TestCustodianConsole_AStopIsKeptOnceTheDiskTakesIt(t *testing.T) {
	c := newCustodyConsole(t)
	c.joins(t, "Anna", console.RoleViewer) // the log is there
	log, notes := c.f.cfg.CrossCloud.AuditLogPath, c.console().unrecordedPath()
	t.Cleanup(func() { _, _ = os.Chmod(log, 0o600), os.Chmod(filepath.Dir(notes), 0o700) })
	require.NoError(t, os.Chmod(log, 0o400))
	require.NoError(t, os.Chmod(filepath.Dir(notes), 0o500))
	stop := c.list(t, 2, true, "incident 12")
	status, raw := c.puts(t, c.operator, stop)
	require.Equal(t, http.StatusInternalServerError, status)
	require.Equal(t, "stop_not_kept", errCode(t, raw))

	want, err := json.Marshal([][]byte{stop})
	require.NoError(t, err)
	comes := func(what string) {
		t.Helper()
		require.Eventually(t, func() bool {
			in, _ := os.ReadFile(notes)
			return string(in) == string(want)+"\n"
		}, 20*time.Second, 20*time.Millisecond, what)
	}
	require.NoError(t, os.Chmod(filepath.Dir(notes), 0o700))
	comes("the disk has room")
	require.NoError(t, os.Remove(notes))
	comes("it was taken away")
	require.NoError(t, os.WriteFile(notes, []byte("[]"), 0o600))
	comes("another was put in its place")
	con := c.console()
	con.stopMu.Lock()
	gone := os.Remove(notes)
	kept, unrecorded := con.keepStops()
	con.stopMu.Unlock()
	require.NoError(t, gone)
	require.Error(t, unrecorded)
	require.True(t, kept, "the note has it again")
	require.FileExists(t, notes)
	status, raw = c.puts(t, c.operator, stop)
	require.Equal(t, http.StatusOK, status, string(raw))
	var now console.StopState
	require.NoError(t, json.Unmarshal(raw, &now))
	require.Contains(t, now.NotRecorded, "crosscloud.audit_log_path")
	require.NotContains(t, now.NotRecorded, filepath.Dir(log), "where that is, is for this machine's log")

	require.NoError(t, os.Chmod(log, 0o600))
	require.Eventually(t, func() bool { return c.asks(t, c.operator).Stop.NotRecorded == "" }, 20*time.Second, 20*time.Millisecond)
	con.stopMu.Lock() // whoever puts it on the record is through with it then
	next := con.lacks(revocation.List{Serial: 3, StopAll: true})
	con.stopMu.Unlock()
	require.Equal(t, inItsFileAlone, next, "what kept this one off the record is over")
	require.NoFileExists(t, notes)
	require.Equal(t, console.ActionStopSet, actions(c.done(t))[2])
	require.Equal(t, 4, bytes.Count(c.log.Bytes(), []byte("is beside again: it was gone, or the disk had not taken it")))
	time.Sleep(consoleLogEvery + consoleLogEvery/2)
	require.Equal(t, 1, bytes.Count(c.log.Bytes(), []byte("the stops in force are on the record")), "and of none nothing is said")
	require.Equal(t, 1, bytes.Count(c.log.Bytes(), []byte("a stop is in force and not on the record yet")), "why it was not there, at however many tries")
	require.Equal(t, 1, bytes.Count(c.log.Bytes(), []byte("has no note beside it")), "nor had it one, at however many")
}

// A custodian's log may be another act's for as long as it takes, and what
// others change at the console waits for it, one after the other, behind the
// door's lock. A stop does not stand behind them: whoever comes to the door is
// known without that lock, and so is what the machine tells of the fleet.
func TestCustodianConsole_AStopWaitsForNobodyAtTheDoor(t *testing.T) {
	c := newCustodyConsole(t)
	door := c.console().consoleDoor
	door.mu.Lock() // as whoever changes the people list holds it, until that is on the record
	status, raw := c.puts(t, c.operator, c.list(t, 2, true, "incident 12"))
	told := c.asks(t, c.operator)
	door.mu.Unlock()
	require.Equal(t, http.StatusOK, status, string(raw))
	require.NotEmpty(t, told.Stop.List)
	_, stopped := c.inForce(t)
	require.True(t, stopped)
}

// A custodian takes the operator's lists by the key that its record has for
// their name: a stranger's key and a list of theirs in their places lift no
// stop, and it does not start on them.
func TestCustodianConsole_AnotherKeyLiftsNoStop(t *testing.T) {
	c := newCustodyConsole(t)
	status, raw := c.puts(t, c.operator, c.list(t, 2, true, "incident 12"))
	require.Equal(t, http.StatusOK, status, string(raw))
	key, err := crypto.GenerateSigningKey(crypto.SuiteEd25519, nil)
	require.NoError(t, err)
	op := c.f.cfg.CrossCloud.OperatorStop
	require.NoError(t, os.WriteFile(op.PublicKeyPath, key.Public().Bytes, 0o644))
	require.NoError(t, os.WriteFile(op.ListPath, signList(t, key, revocation.List{Serial: 3, IssuedAt: time.Now().UTC(), SigningKeyID: op.KeyID}), 0o644))
	const why = "this is not the key that signs the lists under"
	_, err = c.host.stops()
	require.ErrorContains(t, err, why)
	c.host.Close()
	require.ErrorContains(t, c.starts(t), why)
}

// An older list put back in the newest one's place undoes nothing. Where it
// is the very one the newest took the place of, the newest is in force all
// the same; on any other the custodian releases nothing, whether it runs or
// is started again: it does not start.
func TestCustodianConsole_AnOlderListPutBackUndoesNothing(t *testing.T) {
	c := newCustodyConsole(t)
	path := c.f.cfg.CrossCloud.OperatorStop.ListPath
	first, err := os.ReadFile(path)
	require.NoError(t, err)
	stop, lift := c.list(t, 2, true, "a drill"), c.list(t, 3, false, "over")
	status, raw := c.puts(t, c.operator, stop)
	require.Equal(t, http.StatusOK, status, string(raw))
	require.NoError(t, os.WriteFile(path, first, 0o644))
	for range 2 {
		serial, stopped := c.inForce(t)
		require.EqualValues(t, 2, serial)
		require.True(t, stopped)
		c.host.Close()
		c.start(t)
	}

	require.NoError(t, os.WriteFile(path, stop, 0o644))
	status, raw = c.puts(t, c.operator, lift)
	require.Equal(t, http.StatusOK, status, string(raw))
	require.NoError(t, os.WriteFile(path, first, 0o644))
	_, err = c.host.stops()
	require.ErrorIs(t, err, revocation.ErrRollback)
	told := c.asks(t, c.operator)
	require.Contains(t, told.Stop.Error, "rollback refused", "and the console tells why")
	status, raw = c.puts(t, c.operator, lift)
	require.Equal(t, http.StatusOK, status, string(raw))
	in, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, lift, in, "the newest list, brought again, is put back")

	// The next list, whichever it is, follows the newest and not the one that
	// is in its place.
	for serial, stop := uint64(4), false; serial < 6; serial, stop = serial+1, !stop {
		require.NoError(t, os.WriteFile(path, first, 0o644))
		next := c.list(t, serial, stop, "")
		status, raw = c.puts(t, c.operator, next)
		require.Equal(t, http.StatusOK, status, string(raw))
		done := c.done(t)
		last, before := done[len(done)-1], done[len(done)-2]
		require.Equal(t, serial, last.Serial)
		require.Equal(t, before.ListSHA256, last.Replaces)
		in, err = os.ReadFile(path)
		require.NoError(t, err)
		require.Equal(t, next, in)
	}

	require.NoError(t, os.WriteFile(path, first, 0o644))
	c.host.Close()
	require.ErrorIs(t, c.starts(t), revocation.ErrRollback)
	require.NoError(t, os.WriteFile(path, in, 0o644))
	c.start(t)
	serial, stopped := c.inForce(t)
	require.EqualValues(t, 5, serial)
	require.True(t, stopped)
}

// A failover has the custodian's log open for as long as it is carried out:
// a stop that comes meanwhile is on the record at once, through the same
// handle, and the console goes on telling by it.
func TestCustodianConsole_AStopDuringAMoveIsOnTheRecord(t *testing.T) {
	c := newCustodyConsole(t)
	c.host.floor.Lock()
	xcc, err := openCrossCloudMaterials(c.f.cfg, c.host.clock, c.host.mat.crossCloud)
	require.NoError(t, err)
	c.host.logOpen.lend(&openLog{events: xcc.AuditChain.Events, record: xcc.record})
	status, raw := c.puts(t, c.operator, c.list(t, 2, true, "mid-move"))
	require.Equal(t, http.StatusOK, status, string(raw))
	require.NoFileExists(t, c.console().unrecordedPath())
	require.NotNil(t, c.asks(t, c.operator).Ring)
	c.host.logOpen.lend(nil)
	require.NoError(t, xcc.Close())
	c.host.floor.Unlock()
	done := c.done(t)
	require.Equal(t, []string{console.ActionStopSet}, actions(done))
	require.Equal(t, "mid-move", done[0].Reason)
}

// A stop that a custodian took and did not get on the record before its
// process ended is in force from its next start on, whatever is in the
// list's place then, and on the record, once. So is one that was put in its
// place by hand. Of what is noted beside the record that alone is taken: what
// the operator signed, a stop, newer than the newest list there.
func TestCustodianConsole_TakesUpTheStopsLeftUnrecorded(t *testing.T) {
	c := newCustodyConsole(t)
	listPath, notes := c.f.cfg.CrossCloud.OperatorStop.ListPath, c.console().unrecordedPath()
	place := func(list []byte) {
		t.Helper()
		require.NoError(t, writeConsoleFile(listPath, list, 0o644))
	}
	// restarted has the custodian start with those noted beside, and with that
	// list in its place, where there is one to be put there.
	restarted := func(inPlace []byte, noted ...[]byte) {
		t.Helper()
		c.host.Close()
		if inPlace != nil {
			place(inPlace)
		}
		raw, err := json.Marshal(noted)
		require.NoError(t, err)
		require.NoError(t, os.WriteFile(notes, raw, 0o600))
		c.start(t)
	}
	// recorded has the stops on the record be those, besides what people did
	// meanwhile, and the last of them in force and in its place.
	recorded := func(last []byte, reasons ...string) {
		t.Helper()
		var done []console.ActionPayload
		require.Eventually(t, func() bool {
			done = slices.DeleteFunc(c.done(t), func(d console.ActionPayload) bool { return d.Subject == "Anna" || d.Person == "Anna" })
			return len(done) >= len(reasons)
		}, 20*time.Second, 50*time.Millisecond)
		var got []string
		for _, d := range done {
			got = append(got, d.Reason)
			require.Equal(t, console.ActionStopSet, d.Action)
			require.Equal(t, "operator-test", d.Person)
			require.Equal(t, c.operator.key(), d.ByKeyHex)
		}
		require.Equal(t, reasons, got)
		require.Eventually(t, func() bool { _, err := os.Stat(notes); return os.IsNotExist(err) }, 10*time.Second, 5*time.Millisecond)
		in, err := os.ReadFile(listPath)
		require.NoError(t, err)
		require.Equal(t, last, in)
		list, err := c.host.stops()
		require.NoError(t, err)
		require.True(t, list.Is(last))
	}

	// One that was put in its place by hand while the custodian runs. Nobody
	// brought it, and the record says so; the list before it undoes it no more.
	first, err := os.ReadFile(listPath)
	require.NoError(t, err)
	second := c.list(t, 2, true, "second")
	place(second)
	recorded(second, "second")
	require.Eventually(t, func() bool { return c.lacks(t) == "" }, 20*time.Second, 5*time.Millisecond)
	require.True(t, c.done(t)[0].Found)
	require.Equal(t, 1, bytes.Count(c.log.Bytes(), []byte("a stop is in force that nothing but its file has, and is taken up")))
	c.joins(t, "Anna", console.RoleViewer)
	require.Equal(t, []uint64{0, 2, 2}, under(c.done(t)))
	place(first)
	_, err = c.host.stops()
	require.ErrorIs(t, err, revocation.ErrRollback)

	// One that the process ended before it wrote.
	third := c.list(t, 3, true, "third")
	restarted(second, second, third) // the one before, on the record already, is noted still
	recorded(third, "second", "third")
	require.False(t, c.done(t)[3].Found)
	require.Contains(t, string(c.log.Bytes()), "a stop that was brought before this start is taken up")
	place(second)
	list, err := c.host.stops()
	require.NoError(t, err, "it is known which list it followed")
	require.True(t, list.Is(third))
	place(third)

	// One in whose place the list before it was put back.
	fourth := c.list(t, 4, true, "fourth")
	restarted(nil, fourth)
	recorded(fourth, "second", "third", "fourth")

	// One in whose place another list of its number was put by hand.
	fifth := c.list(t, 5, true, "fifth")
	restarted(c.list(t, 5, false, "another"), fifth)
	recorded(fifth, "second", "third", "fourth", "fifth")

	// Two, one after the other, the last of them in its place.
	sixth, seventh := c.list(t, 6, true, "sixth"), c.list(t, 7, true, "seventh")
	restarted(seventh, sixth, seventh)
	recorded(seventh, "second", "third", "fourth", "fifth", "sixth", "seventh")
	require.Contains(t, string(c.log.Bytes()), `"serial":6,"serial_in_force":7`)

	// What another hand signed, a list that stops nothing, one that is no
	// newer than the record's or than one before it here, and what is no list
	// are told of and dropped.
	other, err := crypto.LoadSigningKey(crypto.SuiteEd25519, bytes.Repeat([]byte{0x77}, crypto.Ed25519SeedSize))
	require.NoError(t, err)
	t.Cleanup(other.Zeroize)
	theirs := signList(t, other, revocation.List{Serial: 8, IssuedAt: time.Now().UTC(), StopAll: true, Reason: "eighth", SigningKeyID: "operator-test"})
	ninth := c.list(t, 9, true, "ninth")
	restarted(nil, theirs, c.list(t, 8, false, "a lift"), fourth, []byte("{}"), ninth, ninth, c.list(t, 8, true, "eighth"))
	recorded(ninth, "second", "third", "fourth", "fifth", "sixth", "seventh", "ninth")
	require.Equal(t, 6, bytes.Count(c.log.Bytes(), []byte("is none, and is dropped")))

	// One that was put in its place by hand a moment before a person brings the
	// next.
	tenth, eleventh := c.list(t, 10, true, "tenth"), c.list(t, 11, true, "eleventh")
	place(tenth)
	status, raw := c.puts(t, c.operator, eleventh)
	require.Equal(t, http.StatusOK, status, string(raw))
	recorded(eleventh, "second", "third", "fourth", "fifth", "sixth", "seventh", "ninth", "tenth", "eleventh")

	// Nothing is taken while it cannot be told who the operator is. (The console
	// that runs looks no more from here on.)
	con := c.console()
	con.stopMu.Lock()
	defer con.stopMu.Unlock()
	last := c.list(t, 12, true, "last")
	raw, err = json.Marshal([][]byte{last})
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(notes, raw, 0o600))
	key, err := os.ReadFile(c.f.cfg.CrossCloud.OperatorStop.PublicKeyPath)
	require.NoError(t, err)
	require.NoError(t, os.Remove(c.f.cfg.CrossCloud.OperatorStop.PublicKeyPath))
	require.ErrorIs(t, con.takeUpNoted(), fs.ErrNotExist)
	require.NoError(t, os.WriteFile(c.f.cfg.CrossCloud.OperatorStop.PublicKeyPath, key, 0o644))

	// It is on the record before the console answers anybody, and the custodian
	// starts whether or not its disk lets the note go then.
	t.Cleanup(func() { _ = os.Chmod(filepath.Dir(notes), 0o700) })
	starts := func(letsGo bool) {
		t.Helper()
		mode := map[bool]os.FileMode{false: 0o500, true: 0o700}[letsGo]
		require.NoError(t, os.Chmod(filepath.Dir(notes), mode))
		again, err := newCustodianConsole(c.host)
		require.NoError(t, err)
		now, err := c.host.stop.read()
		require.NoError(t, err)
		require.True(t, now.list.Is(last))
		require.Empty(t, again.lacks(now.list))
		_, err = os.Stat(notes)
		require.Equal(t, letsGo, os.IsNotExist(err))
	}
	starts(false)
	require.Equal(t, 1, bytes.Count(c.log.Bytes(), []byte("a stop is on the record, and its note is still beside")))
	starts(false)
	require.Equal(t, 1, bytes.Count(c.log.Bytes(), []byte("a note that has no stop to be recorded is still beside")))
	starts(true)

	// Notes that do not read are not passed over.
	require.NoError(t, os.WriteFile(notes, []byte("{"), 0o600))
	_, err = newCustodianConsole(c.host)
	require.ErrorContains(t, err, "the stops that are not on the record yet")
	require.NoError(t, os.Remove(notes))
	require.NoError(t, os.Mkdir(notes, 0o700))
	_, err = newCustodianConsole(c.host)
	var at *fs.PathError
	require.ErrorAs(t, err, &at, "what cannot be read is told as that")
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
	in, err := newOperatorStop(f.cfg.CrossCloud.OperatorStop, kms.DefaultSignaturePolicy(), revocation.Newest{}, nil).list()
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
	require.Contains(t, c.log.String(), `"level":"WARN","msg":"this machine could not tell a person of the fleet","why":"failover: this custodian has not taken its place in the ring yet"`)
	con := &custodianConsole{consoleDoor: c.console().consoleDoor, host: c.host, me: c.console().me, last: ringTold{at: c.host.clock.Now(), board: board}}
	_, err := con.tell()
	require.ErrorContains(t, err, "has not taken its place in the ring yet", "and not what it counted before")
	c.host.ring.mu.Lock()
	c.host.ring.board = board
	c.host.ring.mu.Unlock()

	// Nor does it say where its log is that does not open: its log has that.
	if log := c.f.cfg.CrossCloud.AuditLogPath; os.Geteuid() != 0 {
		require.NoError(t, os.Chmod(log, 0))
		require.Eventually(t, func() bool { // it tells what it counted before for a while
			status, raw = c.operator.doJSON(t, http.MethodPost, console.FleetPath, console.CheckRequest{NonceHex: hex.EncodeToString(aNonce(t))})
			return status == http.StatusServiceUnavailable && strings.Contains(string(raw), filepath.Base(log)+": permission denied")
		}, 20*time.Second, 50*time.Millisecond)
		require.Contains(t, string(raw), "this machine cannot tell of the fleet now: ")
		require.NotContains(t, string(raw), filepath.Dir(log))
		require.Contains(t, c.log.String(), log+": permission denied")
		require.Contains(t, c.log.String(), `"level":"ERROR","msg":"this machine could not tell a person of the fleet"`)
		require.Empty(t, c.host.fleetChains())
		require.Contains(t, c.log.String(), `"level":"ERROR","msg":"this custodian copies nothing of the fleet this pass: its log could not be read"`)
		require.NoError(t, os.Chmod(log, 0o600))
	}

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

// Why this machine could not tell a person of the fleet is said once for as long as
// that stands, and once more when it comes back.
func TestCustodianConsole_WhatComesBackIsSaidAgain(t *testing.T) {
	c := newCustodyConsole(t)
	con, board := c.console(), c.host.ring.board
	for n := range 2 {
		for _, as := range []struct {
			board  *failover.Board
			status int
		}{{nil, http.StatusServiceUnavailable}, {nil, http.StatusServiceUnavailable}, {board, http.StatusOK}} {
			c.host.ring.mu.Lock()
			c.host.ring.board = as.board
			c.host.ring.mu.Unlock()
			con.countMu.Lock()
			con.triedAt = time.Time{} // it counts anew at once
			con.countMu.Unlock()
			status, raw := c.operator.doJSON(t, http.MethodPost, console.FleetPath, console.CheckRequest{NonceHex: hex.EncodeToString(aNonce(t))})
			require.Equal(t, as.status, status, string(raw))
		}
		require.Equal(t, n+1, bytes.Count(c.log.Bytes(), []byte("this machine could not tell a person of the fleet")))
	}
	require.NotContains(t, c.log.String(), `"msg":""`, "that it is over is no line")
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
