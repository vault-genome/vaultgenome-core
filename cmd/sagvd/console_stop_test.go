// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/console"
	"github.com/vault-genome/vaultgenome-core/internal/genome/escrow"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	shared_time "github.com/vault-genome/vaultgenome-core/internal/shared/time"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// What the emergency stop at a server's console holds, and what it reaches
// (ADR 0010, ADR 0039).

// around has what comes to a place at this listener served inside do.
func (f *consoleFixture) around(path string, do func(r *http.Request, serve func())) {
	inside := f.srv.server.Handler
	f.srv.server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != path {
			inside.ServeHTTP(w, r)
			return
		}
		do(r, func() { inside.ServeHTTP(w, r) })
	})
}

// puts brings a list to the console, which takes it.
func (p *consolePerson) puts(t *testing.T, list []byte) {
	t.Helper()
	if status, raw := p.do(t, http.MethodPut, "/v1/console/stop", list); status != http.StatusOK {
		t.Errorf("the list was not taken: %d %s", status, raw)
	}
}

// While nobody holds the stop the state names what the first list is signed
// under, in both its places: v0.15.0's window reads the one that later lists
// are named by. The first of all is on the record as what it is, a list that
// readies the stop or a stop. What came into force is told of in the daemon's
// log, once.
func TestConsoleStop_TheFirstListOfAll(t *testing.T) {
	for _, stop := range []bool{false, true} {
		f := newConsoleFixture(t)
		var said syncBuffer
		f.srv.log = slog.New(slog.NewTextHandler(&said, nil))
		viewer := f.join(t, "Anna", console.RoleViewer)
		require.Equal(t, console.StopState{KeyID: f.own(), SignAs: f.own()}, f.check(t, viewer).Stop)
		owner := f.byHand(t, "Olena")
		first := owner.signStopAs(t, f.own(), revocation.List{Serial: 1, StopAll: stop})
		for range 2 {
			status, raw := owner.do(t, http.MethodPut, "/v1/console/stop", first)
			require.Equal(t, http.StatusOK, status, string(raw))
			var answered console.StopState
			require.NoError(t, json.Unmarshal(raw, &answered))
			require.Equal(t, f.check(t, owner).Stop, answered)
			require.Equal(t, stop, answered.StopAll)
		}
		done := f.done(t)
		require.Len(t, done, 3, "who joined, and the list once")
		require.Equal(t, map[bool]string{false: console.ActionStopReady, true: console.ActionStopSet}[stop], done[2].Action)
		require.Equal(t, stop, done[2].StopAll)
		require.Equal(t, 1, bytes.Count(said.Bytes(), []byte("sagvd console: the stop list changed")))
	}
}

// One person holds the stop at each of their servers by one key. A list that
// they signed for one server, which every person there is shown, lifts no
// stop at another: not where it is put in the list's place by hand, before a
// restart or after, and not where somebody else who is an owner there brings
// it to the console.
func TestConsoleStop_AListSignedForAnotherServer(t *testing.T) {
	a, b := newConsoleFixture(t), newConsoleFixture(t)
	onA := a.join(t, "Serhii", console.RoleOwner)
	onB := b.joins(t, b.personWith(t, onA.priv), "Serhii", console.RoleOwner)
	second := b.join(t, "Olena", console.RoleOwner)
	for i, names := range [][2]string{{console.StopKeyID, console.StopKeyID}, {a.own(), b.own()}} { // as v0.15.0 signs, and by the servers' own names
		onA.puts(t, onA.signStopAs(t, names[0], revocation.List{Serial: uint64(10*i + 5)}))
		stop := onB.signStopAs(t, names[1], revocation.List{Serial: uint64(10*i + 2), StopAll: true, Reason: "incident 12"})
		onB.puts(t, stop)
		fromA := a.check(t, onA).Stop.List

		status, raw := second.do(t, http.MethodPut, "/v1/console/stop", fromA)
		require.Equal(t, http.StatusForbidden, status, string(raw))
		require.Equal(t, "not_the_holder", errCode(t, raw))
		require.NoError(t, os.WriteFile(b.stop.ListPath, fromA, 0o644))
		for range 2 {
			require.True(t, b.stops(), "the stop at B was lifted, and nobody lifted it for B")
			st := b.check(t, onB).Stop
			require.Contains(t, st.Error, "a list of another host's is not taken")
			require.Contains(t, st.Error, "is signed under \""+b.own()+"\"")
			require.Equal(t, stop, st.List, "the holder's program signs the next one over the newest")
			require.Equal(t, names[1], st.KeyID)
			require.Equal(t, b.own(), st.SignAs)
			b.startedAgain(t, onB, second)
		}
		require.NoError(t, os.WriteFile(b.stop.ListPath, stop, 0o644))
		require.True(t, b.check(t, onB).Stop.StopAll)
	}

	// Under B's own name it is B's, however it comes: the operator of a server
	// that nobody can reach by its console puts it there by hand.
	byHand := onB.signStopAs(t, b.own(), revocation.List{Serial: 20})
	require.NoError(t, os.WriteFile(b.stop.ListPath, byHand, 0o644))
	require.False(t, b.stops())
	require.Equal(t, byHand, b.check(t, onB).Stop.List)
	status, raw := onB.do(t, http.MethodPut, "/v1/console/stop", onB.signStopAs(t, a.own(), revocation.List{Serial: 21}))
	require.Equal(t, http.StatusForbidden, status, "from the holder's own hands too: "+string(raw))
	require.Equal(t, "list_refused", errCode(t, raw))
}

// A list under the name that all servers share, put there by hand, is refused
// where the record names an older one. Its holder's console is shown it, and
// signs the next over it: nobody is locked out by the name.
func TestConsoleStop_TheNextOneOverAListThatIsNotTakenForItsName(t *testing.T) {
	f := newConsoleFixture(t)
	owner := f.join(t, "Serhii", console.RoleOwner)
	// v0.15.0 put the digest of a list on the record, and not the list.
	first := owner.signStop(t, 1, false)
	require.NoError(t, os.WriteFile(f.stop.ListPath, first, 0o644))
	require.NoError(t, f.srv.record(console.ActionPayload{Schema: console.ActionSchema, Action: console.ActionStopReady, Serial: 1, ListSHA256: revocation.FileDigest(first)}))
	f.startedAgain(t, owner)
	require.False(t, f.stops(), "the list that the record names, under whatever name")

	second := owner.signStopAs(t, console.StopKeyID, revocation.List{Serial: 2, StopAll: true})
	require.NoError(t, os.WriteFile(f.stop.ListPath, second, 0o644))
	st := f.check(t, owner).Stop
	require.Contains(t, st.Error, "a list of another host's is not taken")
	require.True(t, f.stops())
	require.Equal(t, second, st.List)
	require.EqualValues(t, 2, st.Serial)
	require.Equal(t, console.StopKeyID, st.KeyID)
	status, raw := owner.do(t, http.MethodPut, "/v1/console/stop", owner.signStop(t, 2, false))
	require.Equal(t, http.StatusConflict, status, "the next one is newer than what is there: "+string(raw))
	require.Equal(t, "list_old", errCode(t, raw))

	// The very one that is there, from its holder's own hands, is taken: that
	// is how whoever put it there has it in force.
	owner.puts(t, second)
	require.Empty(t, f.check(t, owner).Stop.Error)
	done := f.done(t)
	require.Equal(t, second, done[len(done)-1].List)
	third := owner.signStopAs(t, st.SignAs, revocation.List{Serial: 3})
	owner.puts(t, third)
	require.Equal(t, third, f.check(t, owner).Stop.List)
	require.False(t, f.stops())
}

// The stop is held by the key that the server's record names. Another owner
// whose key is put in its file brings no list by it, and one of theirs that is
// put beside it is none: nothing is released, before a restart or after, until
// the key is the holder's again. A key that is gone the server puts back
// itself, from the moment the first owner has the stop, before their first
// list too; and nobody who joins later is given it.
func TestConsoleStop_TheKeyIsTheOneOnTheRecord(t *testing.T) {
	for _, first := range []bool{true, false} { // whether the holder has signed a list
		f := newConsoleFixture(t)
		holder, other := f.join(t, "Serhii", console.RoleOwner), f.join(t, "Olena", console.RoleOwner)
		joined := f.done(t)
		require.Equal(t, []string{f.own(), ""}, []string{joined[0].SignAs, joined[1].SignAs}, "who is given the stop, and the name of their lists")
		if first {
			holder.puts(t, holder.signStopAs(t, f.own(), revocation.List{Serial: 2, StopAll: true, Reason: "incident 12"}))
		}
		key, err := os.ReadFile(f.stop.PublicKeyPath)
		require.NoError(t, err)

		theirs := other.keyFile(t)
		lift := other.signStopAs(t, f.own(), revocation.List{Serial: 3})
		require.NoError(t, os.WriteFile(f.stop.PublicKeyPath, theirs, 0o644))
		require.NoError(t, os.WriteFile(f.stop.ListPath, lift, 0o644))
		for range 2 {
			require.True(t, f.stops())
			status, raw := other.do(t, http.MethodPut, "/v1/console/stop", lift)
			require.Equal(t, http.StatusConflict, status, string(raw))
			require.Equal(t, "stop_key_unreadable", errCode(t, raw))
			require.Contains(t, string(raw), "a new key takes a new key ID")
			st := f.check(t, other).Stop
			require.Contains(t, st.Error, "this is not the key that signs the lists under")
			require.Empty(t, st.HolderPublicKeyHex)
			f.startedAgain(t, holder, other)
		}

		require.NoError(t, os.Remove(f.stop.ListPath))
		for range 2 {
			require.NoError(t, os.Remove(f.stop.PublicKeyPath))
			require.True(t, f.stops())
			require.Equal(t, holder.key(), f.check(t, holder).Stop.HolderPublicKeyHex)
			back, err := os.ReadFile(f.stop.PublicKeyPath)
			require.NoError(t, err)
			require.Equal(t, key, back)
			f.startedAgain(t, holder, other)
		}
		require.NoError(t, os.Remove(f.stop.PublicKeyPath))
		next := f.join(t, "Anna", console.RoleOwner)
		require.Equal(t, holder.key(), f.check(t, next).Stop.HolderPublicKeyHex)
		holder.puts(t, holder.signStopAs(t, f.own(), revocation.List{Serial: 4}))
		require.False(t, f.stops())
	}
}

// The first owner has the stop from its record on, on a disk that takes no file
// for their key too. Until it takes one nothing is released, and nobody who
// joins meanwhile is given the stop in their place. Then the server puts the
// key there itself.
func TestConsoleStop_GivenOnADiskThatTakesNoKey(t *testing.T) {
	f := newConsoleFixture(t)
	away := filepath.Join(f.dir, "away")
	f.cfg.OperatorStop.PublicKeyPath = filepath.Join(away, "operator_stop.pem")
	f.fx.log.OperatorStop = f.cfg.OperatorStop
	f.startedAgain(t)
	var said syncBuffer
	f.srv.stop.logger = slog.New(slog.NewTextHandler(&said, nil))
	first, next := f.join(t, "Serhii", console.RoleOwner), f.join(t, "Olena", console.RoleOwner)
	require.Equal(t, 1, bytes.Count(said.Bytes(), []byte("the key of the emergency stop was not written where it is kept")))
	for range 2 {
		require.True(t, f.stops())
		st := f.check(t, next).Stop
		require.Contains(t, st.Error, "cannot be put there again")
		require.Empty(t, st.HolderPublicKeyHex)
		f.startedAgain(t, first, next)
	}
	require.NoError(t, os.Mkdir(away, 0o700))
	require.Equal(t, first.key(), f.check(t, next).Stop.HolderPublicKeyHex)
	first.puts(t, first.signStopAs(t, f.own(), revocation.List{Serial: 1}))
	require.False(t, f.stops())
}

// The stop is handed on in the server's configuration: the new holder's key
// in the place of the one before, under a key ID of its own. The list of the
// one before does not read by it, and nothing is released until the new
// holder has signed one, with a number above it. From then on the key before
// is nobody's there.
func TestConsoleStop_HandedOn(t *testing.T) {
	f := newConsoleFixture(t)
	before, after := f.join(t, "Serhii", console.RoleOwner), f.join(t, "Olena", console.RoleOwner)
	last := before.signStopAs(t, f.own(), revocation.List{Serial: 2, StopAll: true, Reason: "incident 12"})
	before.puts(t, last)
	was, err := os.ReadFile(f.stop.PublicKeyPath)
	require.NoError(t, err)

	require.NoError(t, os.WriteFile(f.stop.PublicKeyPath, after.keyFile(t), 0o644))
	f.cfg.OperatorStop.KeyID = "operator-2"
	own := console.StopKeyIDAt("operator-2", f.certDER)
	f.startedAgain(t, before, after)
	require.True(t, f.stops())
	st := f.check(t, after).Stop
	require.Equal(t, after.key(), st.HolderPublicKeyHex)
	require.Equal(t, own, st.SignAs)
	require.NotEmpty(t, st.Error)
	require.Equal(t, last, st.List, "what the next list has to name again")
	for code, p := range map[string]*consolePerson{"not_the_holder": before, "list_old": after} {
		status, raw := p.do(t, http.MethodPut, "/v1/console/stop", p.signStopAs(t, own, revocation.List{Serial: 2}))
		require.NotEqual(t, http.StatusOK, status)
		require.Equal(t, code, errCode(t, raw))
	}
	after.puts(t, after.signStopAs(t, own, revocation.List{Serial: 3}))
	for range 2 {
		require.False(t, f.stops())
		require.Equal(t, after.key(), f.check(t, before).Stop.HolderPublicKeyHex)
		f.startedAgain(t, before, after)
	}
	require.NoError(t, os.WriteFile(f.stop.PublicKeyPath, was, 0o644))
	require.True(t, f.stops())
}

// While the stop is on it is read as on, or as one that cannot be read: a key
// file that is gone for a moment, as a deployment replaces it, never makes it
// a stop that nobody holds. A server that knows whose the stop is puts the key
// back itself: one that gave the stop out does, and so does one that has read a
// list under a key that was put there by hand. Until it has read one, a stop
// whose key is gone is one that cannot be read.
func TestConsoleStop_AKeyThatIsGoneForAMoment(t *testing.T) {
	for _, given := range []bool{true, false} {
		f := newConsoleFixture(t)
		var said syncBuffer
		f.srv.stop.logger = slog.New(slog.NewTextHandler(&said, nil))
		key := f.stop.PublicKeyPath
		if given {
			owner := f.join(t, "Serhii", console.RoleOwner)
			owner.puts(t, owner.signStop(t, 1, true))
		} else {
			owner := f.byHand(t, "Serhii")
			require.NoError(t, os.WriteFile(f.stop.ListPath, owner.signStop(t, 1, true), 0o644))
			require.NoError(t, os.Rename(key, key+".away"))
			require.NotEmpty(t, f.srv.stop.state().Error)
			require.True(t, f.stops())
			require.NoFileExists(t, key, "it does not know whose it was")
			require.NoError(t, os.Rename(key+".away", key))
			require.Empty(t, f.srv.stop.state().Error)
		}
		var over atomic.Bool
		replaced := make(chan struct{})
		go func() {
			defer close(replaced)
			for !over.Load() {
				_ = os.Rename(key, key+".away")
				time.Sleep(50 * time.Microsecond)
				_ = os.Rename(key+".away", key)
				time.Sleep(200 * time.Microsecond)
			}
		}()
		var asked, away int
		for end := time.Now().Add(time.Second); time.Now().Before(end); asked++ {
			st := f.srv.stop.state()
			if st.Error != "" {
				away++
			}
			if !st.StopAll && st.Error == "" || !f.stops() {
				t.Errorf("asked %d times, %d of them with no key there: the stop was read as %+v", asked, away, st)
				break
			}
		}
		over.Store(true)
		<-replaced
		require.False(t, t.Failed())

		require.NoError(t, os.Remove(key))
		require.True(t, f.srv.stop.state().StopAll)
		require.FileExists(t, key)
		require.Contains(t, said.String(), "is there again: this server knows whose it is")
	}
}

// A stop that was put in its place by hand first and is then brought to the
// console, as its holder's program does when they press it, is on the record
// whole, as any other a person brings: the file before it undoes nothing after
// a restart. Brought again, it is there once.
func TestConsoleStop_BroughtOverTheSameListPutThereByHand(t *testing.T) {
	f := newConsoleFixture(t)
	owner := f.join(t, "Serhii", console.RoleOwner)
	first := owner.signStop(t, 1, false)
	owner.puts(t, first)
	second := owner.signStopAs(t, f.own(), revocation.List{Serial: 2, StopAll: true})
	require.NoError(t, os.WriteFile(f.stop.ListPath, second, 0o644))
	require.True(t, f.stops(), "in force by its place alone")
	for range 2 {
		owner.puts(t, second)
	}
	done := f.done(t)
	require.Equal(t, []string{console.ActionPersonJoined, console.ActionStopReady, console.ActionStopSet}, actions(done))
	require.Equal(t, second, done[2].List)
	require.NoError(t, os.WriteFile(f.stop.ListPath, first, 0o644))
	for range 2 {
		require.True(t, f.stops(), "a stop that was pressed and answered is undone by the file before it")
		f.startedAgain(t, owner)
	}
}

// A stop put in its place by hand is on the record with the first act at the
// console under it, whoever's: neither the file before it undoes it, nor
// another list of its number that its holder signed for other servers, before
// a restart or after. Until its holder brings it, the record has its serial
// and its digest alone.
func TestConsoleStop_PutThereByHandIsNamedByTheNextAct(t *testing.T) {
	f := newConsoleFixture(t)
	owner := f.join(t, "Serhii", console.RoleOwner)
	first := owner.signStop(t, 1, false)
	owner.puts(t, first)
	f.join(t, "Anna", console.RoleViewer)
	byHand := owner.signStopAs(t, f.own(), revocation.List{Serial: 2, StopAll: true})
	require.NoError(t, os.WriteFile(f.stop.ListPath, byHand, 0o644))
	require.True(t, f.check(t, owner).Stop.StopAll)
	status, raw := owner.doJSON(t, http.MethodPost, "/v1/console/invites", console.InviteRequest{Name: "Oleg", Role: console.RoleViewer})
	require.Equal(t, http.StatusOK, status, string(raw))
	require.Equal(t, []uint64{0, 0, 1, 2}, under(f.done(t)), "each act names the list it was done under")

	for what, file := range map[string][]byte{"the file before it": first, "another of its number": owner.signStopAs(t, console.StopKeyID, revocation.List{Serial: 2})} {
		require.NoError(t, os.WriteFile(f.stop.ListPath, file, 0o644))
		for range 2 {
			require.True(t, f.stops(), "a stop put in its place by hand is undone by "+what)
			require.Contains(t, f.check(t, owner).Stop.Error, "rollback refused", what)
			f.startedAgain(t, owner)
		}
	}
	require.NoError(t, os.WriteFile(f.stop.ListPath, byHand, 0o644))
	owner.puts(t, owner.signStopAs(t, f.own(), revocation.List{Serial: 3}))
	done := f.done(t)
	last := done[len(done)-1]
	require.EqualValues(t, 3, last.Serial)
	require.Zero(t, last.StopSerial, "a list that is brought is named once")
}

// A newer list that the operator puts in its place by hand, while an older one
// that was brought goes on the record, is not written over: it is in force,
// and stays.
func TestOperatorStop_ANewerListPutThereMeanwhile(t *testing.T) {
	k := newStopKept(t)
	k.place(t, k.sign(t, revocation.List{Serial: 5}))
	stop := newOperatorStop(k.cfg, kms.DefaultSignaturePolicy(), revocation.Newest{}, nil)
	lift := k.sign(t, revocation.List{Serial: 6})
	byHand := k.sign(t, revocation.List{Serial: 7, StopAll: true, Reason: "incident 12"})
	_, _, refused := stop.bring(k.holder(), lift, func(console.ActionPayload) error {
		k.place(t, byHand)
		return nil
	})
	require.Nil(t, refused)
	require.NoError(t, stop.putBack())
	in, err := os.ReadFile(k.cfg.ListPath)
	require.NoError(t, err)
	require.Equal(t, byHand, in)
	list, err := stop.list()
	require.NoError(t, err)
	require.True(t, list.StopAll)

	// What is newer and does not verify is no list of the operator's.
	require.NoError(t, os.WriteFile(k.cfg.ListPath, bytes.Replace(byHand, []byte("incident 12"), []byte("incident 13"), 1), 0o644))
	stop = newOperatorStop(k.cfg, kms.DefaultSignaturePolicy(), k.brought(t, lift, ""), nil)
	require.NoError(t, stop.putBack())
	in, err = os.ReadFile(k.cfg.ListPath)
	require.NoError(t, err)
	require.Equal(t, lift, in)
}

// reaching are the lists that end a move to the fixture's target.
func (m *moveFixture) reaching() map[string]revocation.List {
	return map[string]revocation.List{
		"stopped":        {Serial: 2, StopAll: true},
		"target_revoked": {Serial: 2, RevokedMeasurements: map[string][]string{string(tee.ProviderSimulated): {hex.EncodeToString(m.to.chip.Measurement())}}},
	}
}

// The key of a model that moves leaves the server at the moment the new one
// takes it, and not before: a stop that is pressed while the new server is
// silent keeps it here, ends the move at once, and nothing of the key is on
// the record or on its way. So does a list that revokes the new server's
// chip.
func TestConsoleMove_AStopWhileTheNewServerIsSilent(t *testing.T) {
	for code := range newMoveFixture(t).reaching() {
		t.Run(code, func(t *testing.T) {
			m := newMoveFixture(t)
			answered, served := make(chan struct{}), make(chan struct{})
			m.to.around("/v1/console/incoming/"+m.bundle+".escrow", func(_ *http.Request, serve func()) {
				m.owner.puts(t, m.owner.signStopAs(t, m.from.own(), m.reaching()[code]))
				<-answered
				serve()
				close(served)
			})
			status, raw := m.owner.do(t, http.MethodPost, "/v1/console/move", m.order(t, "order-1", nil))
			close(answered)
			<-served
			require.Equal(t, http.StatusConflict, status, string(raw))
			require.Equal(t, code, errCode(t, raw))
			require.Contains(t, string(raw), "the model's key has not left this server")
			require.NoFileExists(t, filepath.Join(m.to.fx.dir, m.bundle+".escrow"))
			require.Equal(t, 1, m.to.actions(t)[console.ActionModelReceived], "the bundle, which nothing there opens")
			acts := m.from.actions(t)
			require.Equal(t, 1, acts[console.ActionMoveOrdered])
			require.Zero(t, acts[console.ActionModelReleased])
			require.Zero(t, acts[console.ActionModelSent])
		})
	}
}

// A key that had left when the stop was pressed is on the record before it.
// The move ends without the new server's word, and says that the key may be
// there: the stop has to be pressed at that server too.
func TestConsoleMove_AStopWhileTheKeyIsOnItsWay(t *testing.T) {
	for code, says := range map[string]string{"stopped": "the stop has to be pressed there too", "target_revoked": "it may have reached that server"} {
		t.Run(code, func(t *testing.T) {
			m := newMoveFixture(t)
			served := make(chan struct{})
			m.to.around("/v1/console/incoming/"+m.bundle+".escrow", func(r *http.Request, serve func()) {
				key, err := io.ReadAll(r.Body)
				assert.NoError(t, err)
				m.owner.puts(t, m.owner.signStopAs(t, m.from.own(), m.reaching()[code]))
				r.Body = io.NopCloser(bytes.NewReader(key))
				serve()
				close(served)
			})
			status, raw := m.owner.do(t, http.MethodPost, "/v1/console/move", m.order(t, "order-1", nil))
			<-served
			require.Equal(t, http.StatusBadGateway, status, string(raw))
			require.Equal(t, "key_on_its_way", errCode(t, raw))
			require.Contains(t, string(raw), says)
			acts := actions(m.from.done(t))
			require.Equal(t, []string{console.ActionMoveOrdered, console.ActionModelReleased}, acts[len(acts)-3:len(acts)-1], "before the stop, and nothing of the move after it")
			require.FileExists(t, filepath.Join(m.to.fx.dir, m.bundle+".escrow"))
		})
	}
}

// meanwhile is a clock that has something happen as it is asked the time.
type meanwhile struct {
	shared_time.Clock
	next chan func()
}

func (c meanwhile) Now() time.Time {
	select {
	case happens := <-c.next:
		happens()
	default:
	}
	return c.Clock.Now()
}

// Between the question whether a model's key may leave and the record that it
// does no other list comes into force: a stop that is pressed just then stands
// on the record after the key, and the source says that it had left.
func TestConsoleMove_AStopBetweenTheQuestionAndTheRecord(t *testing.T) {
	m := newMoveFixture(t)
	record, pressed := make(chan func(), 1), make(chan struct{})
	emitter := m.from.srv.audit.emitter
	emitter.clock = meanwhile{emitter.clock, record}
	m.to.around("/v1/console/incoming/"+m.bundle+".escrow", func(_ *http.Request, serve func()) {
		record <- func() {
			go func() {
				defer close(pressed)
				m.owner.puts(t, m.owner.signStopAs(t, m.from.own(), revocation.List{Serial: 2, StopAll: true}))
			}()
			select {
			case <-pressed:
			case <-time.After(300 * time.Millisecond): // it waits for the record
			}
		}
		serve()
	})
	_, _ = m.owner.do(t, http.MethodPost, "/v1/console/move", m.order(t, "order-1", nil))
	<-pressed
	require.True(t, m.from.stops())
	var acts []string
	for _, act := range actions(m.from.done(t)) {
		if act == console.ActionModelReleased || act == console.ActionStopSet {
			acts = append(acts, act)
		}
	}
	require.Equal(t, []string{console.ActionModelReleased, console.ActionStopSet}, acts)
}

// inBetween is the address of a machine between the two servers of a move. Once
// the model is on its way meanwhile is called; ends waits for the connection
// from the old server to end, and says how it did.
func (m *moveFixture) inBetween(t *testing.T, meanwhile func()) (address string, ends func() error) {
	t.Helper()
	between, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	t.Cleanup(func() { _ = between.Close() })
	var broke error
	ended := make(chan struct{})
	go func() {
		defer close(ended)
		in, err := between.Accept()
		if !assert.NoError(t, err) {
			return
		}
		defer func() { _ = in.Close() }()
		assert.NoError(t, in.SetReadDeadline(time.Now().Add(20*time.Second)))
		out, err := net.Dial("tcp", m.to.srv.Addr())
		if !assert.NoError(t, err) {
			return
		}
		defer func() { _ = out.Close() }()
		go func() { _, _ = io.Copy(in, out) }()
		_, broke = io.Copy(out, in)
	}()
	// The new server answers once it has been seen how the connection ends: on
	// Linux an answer that is written there takes the news of a break, and
	// whoever reads after it sees an ordinary end.
	m.to.around("/v1/console/incoming/"+m.bundle, func(_ *http.Request, serve func()) {
		meanwhile()
		<-ended
		serve()
	})
	return between.Addr().String(), func() error { <-ended; return broke }
}

// What a stop finds on its way and not sent yet is dropped: to the new server
// the connection breaks in its middle, and does not come to its end with what
// was still to come. The stop closes it itself, and leaves it to nobody. A move
// that speaks to nobody yet is ended as well.
func TestConsoleMove_AStopDropsWhatIsOnItsWay(t *testing.T) {
	m := newMoveFixture(t)
	var under *moveAway
	address, ends := m.inBetween(t, func() {
		under = m.from.srv.away.Load()
		m.owner.puts(t, m.owner.signStopAs(t, m.from.own(), revocation.List{Serial: 2, StopAll: true}))
	})
	status, raw := m.owner.do(t, http.MethodPost, "/v1/console/move", m.order(t, "order-1", func(o *console.MoveOrder) { o.To.Address = address }))
	require.Equal(t, http.StatusConflict, status, string(raw))
	require.Equal(t, "stopped", errCode(t, raw))
	require.ErrorIs(t, ends(), syscall.ECONNRESET)
	require.False(t, m.targetHasModel())
	under.mu.Lock()
	peer := under.peer
	under.mu.Unlock()
	require.NotNil(t, peer)
	_, err := peer.dial(t.Context(), "tcp", m.to.srv.Addr())
	require.ErrorIs(t, err, net.ErrClosed)

	// After it no other connection is made for that move; before it, one that
	// was not made is none to close.
	cut := &consolePeer{}
	_, err = cut.dial(t.Context(), "tcp", "127.0.0.1:0")
	require.Error(t, err)
	require.Empty(t, cut.conns)
	cut.cut()
	_, err = cut.dial(t.Context(), "tcp", m.to.srv.Addr())
	require.ErrorIs(t, err, net.ErrClosed)

	var why error
	nobody := &consoleServer{}
	nobody.away.Store(&moveAway{end: func(err error) { why = err }})
	nobody.cutMove(revocation.List{StopAll: true})
	require.ErrorIs(t, why, errStopped)
}

// Whoever ordered a move and leaves before it is over ends it. What was not
// sent yet is dropped then as well.
func TestConsoleMove_WhoeverOrderedItLeaves(t *testing.T) {
	m := newMoveFixture(t)
	ctx, leaves := context.WithCancel(t.Context())
	defer leaves()
	address, ends := m.inBetween(t, leaves)
	order := m.order(t, "order-1", func(o *console.MoveOrder) { o.To.Address = address })
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, m.owner.base+"/v1/console/move", bytes.NewReader(order))
	require.NoError(t, err)
	resp, err := m.owner.client.Do(req)
	if err == nil {
		_ = resp.Body.Close()
	}
	require.ErrorIs(t, err, context.Canceled)
	require.ErrorIs(t, ends(), syscall.ECONNRESET)
	require.False(t, m.targetHasModel())
}

// A stop closes the connections of a move, and so does whatever waits on one
// once the move is over, which may be quicker: what was not sent is dropped
// whoever it is.
func TestConsoleMove_WhoeverClosesDropsWhatWasNotSent(t *testing.T) {
	for what, closes := range map[string]func(*consolePeer, net.Conn){
		"what waits on it": func(_ *consolePeer, conn net.Conn) { _ = conn.Close() },
		"the stop": func(peer *consolePeer, _ net.Conn) { // before it is answered, for nobody else closes this one
			here := &consoleServer{}
			here.away.Store(&moveAway{end: func(error) {}, peer: peer})
			here.cutMove(revocation.List{StopAll: true})
		},
	} {
		door, err := net.Listen("tcp", "127.0.0.1:0")
		require.NoError(t, err)
		t.Cleanup(func() { _ = door.Close() })
		peer := &consolePeer{}
		out, err := peer.dial(t.Context(), "tcp", door.Addr().String())
		require.NoError(t, err)
		in, err := door.Accept()
		require.NoError(t, err)
		t.Cleanup(func() { _ = in.Close() })
		require.NoError(t, in.SetReadDeadline(time.Now().Add(10*time.Second)))
		_, err = out.Write([]byte("a model's key"))
		require.NoError(t, err, what)
		closes(peer, out)
		_, err = io.Copy(io.Discard, in)
		require.ErrorIs(t, err, syscall.ECONNRESET, what)
	}
}

// noFileGrowsPast has no file of this program written past so many bytes until
// the test is over, as on a disk that is full.
func noFileGrowsPast(t *testing.T, size uint64) {
	t.Helper()
	var was syscall.Rlimit
	require.NoError(t, syscall.Getrlimit(syscall.RLIMIT_FSIZE, &was))
	t.Cleanup(func() { require.NoError(t, syscall.Setrlimit(syscall.RLIMIT_FSIZE, &was)) })
	require.NoError(t, syscall.Setrlimit(syscall.RLIMIT_FSIZE, &syscall.Rlimit{Cur: size, Max: was.Max}))
}

// A list that is put in its place by hand cuts no move off, and is asked all
// the same: before anything is offered to the new server, and before the key
// leaves. So is the record: a key that cannot be put on it stays.
func TestConsoleMove_AskedAtEachStep(t *testing.T) {
	places := func(code string) func(t *testing.T, m *moveFixture) {
		return func(t *testing.T, m *moveFixture) {
			require.NoError(t, os.WriteFile(m.from.stop.ListPath, m.owner.signStopAs(t, m.from.own(), m.reaching()[code]), 0o644))
		}
	}
	chip := func(*moveFixture) string { return "/v1/console/check" }
	key := func(m *moveFixture) string { return "/v1/console/incoming/" + m.bundle + ".escrow" }
	for name, tc := range map[string]struct {
		at      func(m *moveFixture) string
		do      func(t *testing.T, m *moveFixture)
		status  int
		code    string
		says    string
		offered bool
	}{
		"a stop while the chip is asked":         {chip, places("stopped"), http.StatusConflict, "stopped", "this server releases nothing", false},
		"a stop before the key":                  {key, places("stopped"), http.StatusConflict, "stopped", "its key has not left this one", true},
		"the chip is revoked before the key":     {key, places("target_revoked"), http.StatusConflict, "target_revoked", "its key has not left this server", true},
		"a record that is not taken for the key": {key, func(t *testing.T, m *moveFixture) { require.NoError(t, m.from.fx.audit.log.Close()) }, http.StatusServiceUnavailable, "audit_unavailable", "the model's key was not sent: operational[", true},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMoveFixture(t)
			m.to.around(tc.at(m), func(_ *http.Request, serve func()) {
				tc.do(t, m)
				serve()
			})
			status, raw := m.owner.do(t, http.MethodPost, "/v1/console/move", m.order(t, "order-1", nil))
			require.Equal(t, tc.status, status, string(raw))
			require.Equal(t, tc.code, errCode(t, raw))
			require.Contains(t, string(raw), tc.says)
			require.NoFileExists(t, filepath.Join(m.to.fx.dir, m.bundle+".escrow"))
			require.Equal(t, tc.offered, m.to.actions(t)[console.ActionModelReceived] == 1)
		})
	}

	// A server that says that it has the key, and never took it, has none.
	m := newMoveFixture(t)
	m.to.around("/v1/console/incoming/"+m.bundle+".escrow", func(*http.Request, func()) {})
	status, raw := m.owner.do(t, http.MethodPost, "/v1/console/move", m.order(t, "order-1", nil))
	require.Equal(t, http.StatusBadGateway, status, string(raw))
	require.Equal(t, "move_failed", errCode(t, raw))
	require.Contains(t, string(raw), "it answered before it was given it")
	require.Zero(t, m.from.actions(t)[console.ActionModelReleased])

	// Nor is it released once nobody waits for its way to end.
	late := &leavingKey{envelope: strings.NewReader("the key"), release: func() error { t.Error("released"); return nil }}
	left, refused := late.over()
	require.False(t, left)
	require.NoError(t, refused)
	n, err := late.Read(make([]byte, 16))
	require.Zero(t, n)
	require.ErrorContains(t, err, "stays here")
}

// What became of a key that had left is said by the new server alone: one
// that it refused is not there, and where it says nothing the key may be.
func TestConsoleMove_AKeyThatDidNotArrive(t *testing.T) {
	for name, tc := range map[string]struct {
		then   func(t *testing.T, m *moveFixture, r *http.Request, serve func())
		status int
		code   string
		says   string
	}{
		"refused by a stop there": {func(t *testing.T, m *moveFixture, _ *http.Request, serve func()) {
			m.toOwner.puts(t, m.toOwner.signStopAs(t, m.to.own(), revocation.List{Serial: 2, StopAll: true}))
			serve()
		}, http.StatusConflict, "target_stopped", "it did not take the model's key"},
		"not what was sent": {func(_ *testing.T, _ *moveFixture, r *http.Request, serve func()) {
			r.Body = io.NopCloser(strings.NewReader("something else"))
			serve()
		}, http.StatusBadGateway, "move_failed", "hash_mismatch"},
		"no answer": {func(*testing.T, *moveFixture, *http.Request, func()) { panic(http.ErrAbortHandler) },
			http.StatusBadGateway, "key_on_its_way", "was on its way when the move failed, and it may have reached the new server: "},
	} {
		t.Run(name, func(t *testing.T) {
			m := newMoveFixture(t)
			m.to.around("/v1/console/incoming/"+m.bundle+".escrow", func(r *http.Request, serve func()) {
				key, err := io.ReadAll(r.Body)
				assert.NoError(t, err)
				r.Body = io.NopCloser(bytes.NewReader(key))
				tc.then(t, m, r, serve)
			})
			status, raw := m.owner.do(t, http.MethodPost, "/v1/console/move", m.order(t, "order-1", nil))
			require.Equal(t, tc.status, status, string(raw))
			require.Equal(t, tc.code, errCode(t, raw))
			require.Contains(t, string(raw), tc.says)
			require.NoFileExists(t, filepath.Join(m.to.fx.dir, m.bundle+".escrow"))
			acts := m.from.actions(t)
			require.Equal(t, 1, acts[console.ActionModelReleased])
			require.Zero(t, acts[console.ActionModelSent])
		})
	}
	require.NoError(t, refusalIn(http.StatusIMUsed, nil))
	require.ErrorContains(t, refusalIn(http.StatusMultipleChoices, nil), "300")
}

// No model goes to a chip that the stop list revokes; one that it does not
// name is no matter of the list, whenever it comes into force.
func TestConsoleMove_ToAChipThatTheListRevokes(t *testing.T) {
	m := newMoveFixture(t)
	m.owner.puts(t, m.owner.signStopAs(t, m.from.own(), m.reaching()["target_revoked"]))
	status, raw := m.owner.do(t, http.MethodPost, "/v1/console/move", m.order(t, "order-1", nil))
	require.Equal(t, http.StatusConflict, status, string(raw))
	require.Equal(t, "target_revoked", errCode(t, raw))
	require.Contains(t, string(raw), "no model goes there")
	require.False(t, m.targetHasModel())
	require.Zero(t, m.from.actions(t)[console.ActionModelReleased])

	m.owner.puts(t, m.owner.signStopAs(t, m.from.own(), revocation.List{Serial: 3}))
	m.to.around("/v1/console/incoming/"+m.bundle, func(_ *http.Request, serve func()) {
		m.owner.puts(t, m.owner.signStopAs(t, m.from.own(), revocation.List{Serial: 4, RevokedMeasurements: anotherChip()}))
		serve()
	})
	status, raw = m.owner.do(t, http.MethodPost, "/v1/console/move", m.order(t, "order-2", nil))
	require.Equal(t, http.StatusOK, status, string(raw))
	require.EqualValues(t, 4, m.from.check(t, m.owner).Stop.Serial)
}

// Where nobody answers who says which chips are genuine, the new server is not
// told to have failed its proof, and gets nothing all the same. Here its chip's
// answer is a report recorded on Google Cloud, and AMD's service is the test's.
func TestConsoleMove_WhereTheChipsMakerDoesNotAnswer(t *testing.T) {
	m := newMoveFixture(t)
	report, err := os.ReadFile("../../scripts/hardware-test/gcp-sev-snp/boot-chain/evidence/20261024T153800Z/B/snp-report.bin")
	require.NoError(t, err)
	chain, err := os.ReadFile("../../internal/shared/tee/testdata/amd/kds-Milan-cert_chain.pem")
	require.NoError(t, err)
	inside := m.to.srv.server.Handler
	m.to.srv.server.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/console/check" {
			writeJSON(w, http.StatusOK, console.CheckResponse{State: []byte("{}"), Evidence: report})
			return
		}
		inside.ServeHTTP(w, r)
	})
	amd := httptest.NewServer(http.NotFoundHandler())
	refused := func(id string) (int, string) {
		t.Helper()
		status, raw := m.owner.do(t, http.MethodPost, "/v1/console/move", m.order(t, id, func(o *console.MoveOrder) {
			o.To.Pin = console.Pin{Provider: string(tee.ProviderGCPSEVSNP), MeasurementHex: strings.Repeat("ab", 48), AMDCertChainPEM: string(chain), AMDKDSURL: amd.URL}
		}))
		require.False(t, m.targetHasModel())
		return status, errCode(t, raw)
	}
	status, code := refused("order-1")
	require.Equal(t, http.StatusConflict, status)
	require.Equal(t, "target_unproven", code, "AMD has no such chip")
	amd.Close()
	status, code = refused("order-2")
	require.Equal(t, http.StatusBadGateway, status)
	require.Equal(t, "target_unverified", code)
}

// anotherChip is a measurement that is no fixture's.
func anotherChip() map[string][]string {
	return map[string][]string{string(tee.ProviderSimulated): {strings.Repeat("ab", 48)}}
}

// zeros is a file without an end, and comes no faster than over a network: a
// test that fails must not fill the disk.
type zeros struct{}

func (zeros) Read(p []byte) (int, error) {
	time.Sleep(time.Millisecond)
	p = p[:min(len(p), 32<<10)]
	clear(p)
	return len(p), nil
}

// A stop ends the way of a file that a server is receiving: it reads no more of
// it, keeps nothing, and tells the sender why. A list that stops not
// everything lets it arrive.
func TestConsoleIncoming_AStopEndsAFileOnItsWay(t *testing.T) {
	m := newMoveFixture(t)
	var to console.MoveTarget
	m.order(t, "order-1", func(o *console.MoveOrder) { to = o.To })
	target, err := m.from.srv.dialTarget(to)
	require.NoError(t, err)
	require.NoError(t, target.call(t.Context(), http.MethodPost, "/v1/console/join", jsonBody(console.JoinRequest{Code: to.JoinCode}), nil))
	arriving := func() (sizes []int64) {
		there, err := filepath.Glob(filepath.Join(m.to.fx.dir, incomingPrefix+"*"))
		require.NoError(t, err)
		for _, name := range there {
			if info, err := os.Stat(name); err == nil {
				sizes = append(sizes, info.Size())
			}
		}
		return sizes
	}
	sent := make(chan error, 1)
	go func() {
		sent <- target.put(t.Context(), m.bundle, zeros{}, consoleBundleLimit, strings.Repeat("0", 64))
	}()
	begun := func(more int64) func() bool {
		return func() bool { s := arriving(); return len(s) == 1 && s[0] > more }
	}
	require.Eventually(t, begun(1<<20), 5*time.Second, 5*time.Millisecond)
	m.toOwner.puts(t, m.toOwner.signStopAs(t, m.to.own(), revocation.List{Serial: 2, RevokedMeasurements: anotherChip()}))
	require.Eventually(t, begun(arriving()[0]+1<<20), 5*time.Second, 5*time.Millisecond, "it goes on under a list that stops something else")

	m.toOwner.puts(t, m.toOwner.signStopAs(t, m.to.own(), revocation.List{Serial: 3, StopAll: true}))
	select {
	case err = <-sent:
	case <-time.After(5 * time.Second):
		t.Fatal("the file is still on its way")
	}
	require.ErrorContains(t, err, "stopped")
	require.Empty(t, arriving())
	require.False(t, m.targetHasModel())
	require.Zero(t, m.to.actions(t)[console.ActionModelReceived])
}

// An order that cannot be put on the record is not carried out: the new server
// is asked for nothing.
func TestConsoleMove_AnOrderThatIsNotOnTheRecord(t *testing.T) {
	m := newMoveFixture(t)
	order, there := m.order(t, "order-1", nil), m.to.actions(t)
	require.NoError(t, m.from.fx.audit.Close())
	status, raw := m.owner.do(t, http.MethodPost, "/v1/console/move", order)
	require.Equal(t, http.StatusServiceUnavailable, status, string(raw))
	require.Equal(t, "audit_unavailable", errCode(t, raw))
	require.Equal(t, there, m.to.actions(t))
	require.False(t, m.targetHasModel())
}

// A model that is on the new server with its key has moved, whether or not the
// source can still put that on its record: the answer says what is not there.
func TestConsoleMove_ThatIsNotOnTheRecordAtItsEnd(t *testing.T) {
	m := newMoveFixture(t)
	m.to.around("/v1/console/incoming/"+m.bundle+".escrow", func(_ *http.Request, serve func()) {
		serve()
		assert.NoError(t, m.from.fx.audit.Close())
	})
	status, raw := m.owner.do(t, http.MethodPost, "/v1/console/move", m.order(t, "order-1", nil))
	require.Equal(t, http.StatusOK, status, string(raw))
	var moved console.MoveResponse
	require.NoError(t, json.Unmarshal(raw, &moved))
	require.NotEmpty(t, moved.NotRecorded)
	require.Equal(t, escrow.KeyTag(m.to.srv.mat.Escrow.PublicKey()), moved.EscrowKey)
	require.Equal(t, m.bundle, m.to.check(t, m.toOwner).Newest())
}
