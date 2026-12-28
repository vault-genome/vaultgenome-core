// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/console"
	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// stopKept is an operator's key and the place of a host's stop list.
type stopKept struct {
	cfg OperatorStopConfig
	key *crypto.SigningKey
}

func newStopKept(t *testing.T) stopKept {
	t.Helper()
	k := stopKeptUnder(t, crypto.SuiteEd25519)
	require.NoError(t, os.WriteFile(k.cfg.PublicKeyPath, k.key.Public().Bytes, 0o644)) // a file of such a key may be its bytes alone
	return k
}

func stopKeptUnder(t *testing.T, suite crypto.SignatureSuite) stopKept {
	t.Helper()
	dir := t.TempDir()
	key, err := crypto.GenerateSigningKey(suite, nil)
	require.NoError(t, err)
	return stopKept{cfg: OperatorStopConfig{KeyID: "operator-test", PublicKeyPath: writeFile(t, dir, "operator.pub", pemOf(t, key.Public())), ListPath: filepath.Join(dir, "stop.json")}, key: key}
}

// pemOf is the file of a key.
func pemOf(t *testing.T, key crypto.SuitePublicKey) []byte {
	t.Helper()
	file, err := key.PEM()
	require.NoError(t, err)
	return file
}

func (k stopKept) sign(t *testing.T, l revocation.List) []byte {
	t.Helper()
	l.IssuedAt, l.SigningKeyID = time.Now().UTC().Truncate(time.Second), k.cfg.KeyID
	return signList(t, k.key, l)
}

func (k stopKept) place(t *testing.T, list []byte) {
	t.Helper()
	require.NoError(t, os.WriteFile(k.cfg.ListPath, list, 0o644))
}

// holder is the operator, as a console knows them.
func (k stopKept) holder() console.Person {
	return console.Person{Name: "Olena", Role: console.RoleOwner, PublicKeyHex: hex.EncodeToString(k.key.Public().Bytes)}
}

// brought is a list of the operator's as the record of a console has it.
func (k stopKept) brought(t *testing.T, list []byte, replaces string) revocation.Newest {
	t.Helper()
	var l revocation.List
	require.NoError(t, json.Unmarshal(list, &l))
	l, err := revocation.Parse(list, k.key.Public(), l.SigningKeyID)
	require.NoError(t, err)
	return revocation.AsBrought(l, list, replaces)
}

// brings has the operator bring a list to the console of that host, where
// what was done goes on the record.
func (k stopKept) brings(stop *operatorStop, list []byte) (done console.ActionPayload, again bool, refused *stopRefused) {
	_, again, refused = stop.bring(k.holder(), list, func(a console.ActionPayload) error { done = a; return nil })
	return done, again, refused
}

// The operator's stop list is read and verified once before a host starts,
// then again each time it is asked for; a newer list takes effect at once,
// an older one put back is refused, and a list that cannot be read stops
// releases rather than letting them through.
func TestOperatorStop_IsReadAnewEachTime(t *testing.T) {
	k := newStopKept(t)
	pol := kms.DefaultSignaturePolicy()

	_, err := openOperatorStop(k.cfg, pol, revocation.Newest{}, nil)
	require.ErrorContains(t, err, "sagvd: operator_stop: list_path", "no list on disk: the host does not start")
	require.ErrorContains(t, err, "without a valid list nothing is released")

	k.place(t, k.sign(t, revocation.List{Serial: 3}))
	stop, err := openOperatorStop(k.cfg, pol, revocation.Newest{}, nil)
	require.NoError(t, err)
	require.EqualValues(t, 3, stop.goesBy().Serial)
	list, err := stop.list()
	require.NoError(t, err)
	require.Equal(t, uint64(3), list.Serial)
	require.False(t, list.StopAll)

	k.place(t, k.sign(t, revocation.List{Serial: 4, StopAll: true, Reason: "incident 12"}))
	list, err = stop.list()
	require.NoError(t, err)
	require.Equal(t, uint64(4), list.Serial)
	require.True(t, list.StopAll, "the new list is in force at the next asking")

	k.place(t, k.sign(t, revocation.List{Serial: 3}))
	_, err = stop.list()
	require.ErrorIs(t, err, revocation.ErrRollback)

	k.place(t, k.sign(t, revocation.List{Serial: 4}))
	_, err = stop.list()
	require.ErrorIs(t, err, revocation.ErrRollback, "of two lists of one serial it goes by the one it has read")
	require.ErrorContains(t, err, "another list of serial 4")

	require.NoError(t, os.Remove(k.cfg.ListPath))
	_, err = stop.list()
	require.ErrorContains(t, err, "without a valid list nothing is released")
	require.ErrorIs(t, err, fs.ErrNotExist)
}

// A host that is started again goes by what its log says it went by: an
// older list put back while it was down does not undo a stop, and one that
// is on the record and was not written yet is in force all the same.
func TestOperatorStop_AHostStartedAgainGoesByItsLog(t *testing.T) {
	k := newStopKept(t)
	pol := kms.DefaultSignaturePolicy()
	first, second := k.sign(t, revocation.List{Serial: 1}), k.sign(t, revocation.List{Serial: 2})
	third := k.sign(t, revocation.List{Serial: 3, StopAll: true, Reason: "incident 12"})
	stopped := k.brought(t, third, revocation.FileDigest(second))

	k.place(t, first)
	for name, onRecord := range map[string]revocation.Newest{"a stop put in force at a console": stopped, "a list placed by hand": {Serial: 3}} {
		_, err := openOperatorStop(k.cfg, pol, onRecord, nil)
		require.ErrorIs(t, err, revocation.ErrRollback, name)
	}

	k.place(t, second)
	var log bytes.Buffer
	stop, err := openOperatorStop(k.cfg, pol, stopped, slog.New(slog.NewTextHandler(&log, nil)))
	require.NoError(t, err)
	for range 3 {
		now, err := stop.read()
		require.NoError(t, err)
		require.True(t, now.list.StopAll)
		require.Equal(t, third, now.signed, "in force is what the log holds, byte for byte")
		require.Equal(t, hex.EncodeToString(k.key.Public().Bytes), now.holder)
	}
	require.Equal(t, 1, bytes.Count(log.Bytes(), []byte("is not in its place")), "it is said once for a file")
	require.Contains(t, log.String(), "sha256="+revocation.FileDigest(second)+" serial_in_force=3", "which file is there, and what is in force")
	require.NoError(t, stop.putBack())
	in, err := os.ReadFile(k.cfg.ListPath)
	require.NoError(t, err)
	require.Equal(t, third, in)
	readBy(t, 0o644, k.cfg.ListPath)
	_, err = stop.list()
	require.NoError(t, err)

	k.place(t, second)
	_, err = stop.list()
	require.NoError(t, err)
	require.Equal(t, 2, bytes.Count(log.Bytes(), []byte("is not in its place")), "and again when it is put back again")

	// In whose place the newest is put is told where it is not the list it
	// followed.
	again := []byte("is in its place again")
	require.NoError(t, stop.putBack())
	require.Zero(t, bytes.Count(log.Bytes(), again))
	k.place(t, first)
	for range 2 {
		require.NoError(t, stop.putBack())
		require.Equal(t, 1, bytes.Count(log.Bytes(), again))
	}
	in, err = os.ReadFile(k.cfg.ListPath)
	require.NoError(t, err)
	require.Equal(t, third, in)

	// A place that cannot be read is not one that has nothing in it, which is
	// where the first list of all goes.
	require.NoError(t, os.Remove(k.cfg.ListPath))
	firstOfAll, err := openOperatorStop(k.cfg, pol, k.brought(t, third, ""), nil)
	require.NoError(t, err)
	require.NoError(t, os.Mkdir(k.cfg.ListPath, 0o755))
	_, err = firstOfAll.list()
	require.ErrorContains(t, err, "list_path")
}

// Before the first owner has joined at a console nobody holds the stop and
// nothing is refused for it; from the moment the key exists, ADR 0010's rule:
// no valid list, nothing released; an older one, refused. A key gone from a
// host that went by a list is no stop that nobody holds.
func TestOperatorStop_WhereAConsoleGivesOutTheKey(t *testing.T) {
	k := newStopKept(t)
	pub, err := os.ReadFile(k.cfg.PublicKeyPath)
	require.NoError(t, err)
	require.NoError(t, os.Remove(k.cfg.PublicKeyPath))
	pol := kms.DefaultSignaturePolicy()
	console := func(onRecord revocation.Newest) *operatorStop {
		s := newOperatorStop(k.cfg, pol, onRecord, nil)
		s.own, s.gives = k.cfg.KeyID+"@its own", true
		return s
	}
	stop := console(revocation.Newest{})
	list, err := stop.list()
	require.NoError(t, err)
	require.Zero(t, list.Serial)
	require.False(t, list.StopAll)

	for what, onRecord := range map[string]revocation.Newest{
		"the log names a list, so somebody holds the stop":      {Serial: 1},
		"it says who, and v0.15.0 did not say under which name": {Holder: revocation.HolderOf(k.key.Public(), "")},
	} {
		_, err = console(onRecord).list()
		require.ErrorContains(t, err, "public_key_path", what)
	}
	_, err = newOperatorStop(k.cfg, pol, revocation.Newest{}, nil).list()
	require.ErrorContains(t, err, "public_key_path", "a host with no console is given the key by hand")
	require.NoError(t, os.WriteFile(k.cfg.PublicKeyPath, []byte("not a key"), 0o644))
	_, err = stop.list()
	require.ErrorContains(t, err, "public_key_path", "a key that does not read is somebody's")
	_, held, err := stop.operator()
	require.Error(t, err)
	require.False(t, held, "whose it is it does not say")

	require.NoError(t, os.WriteFile(k.cfg.PublicKeyPath, pub, 0o644))
	_, err = stop.list()
	require.ErrorContains(t, err, "without a valid list nothing is released")
	k.place(t, k.sign(t, revocation.List{Serial: 2, StopAll: true}))
	list, err = stop.list()
	require.NoError(t, err)
	require.True(t, list.StopAll)
	k.place(t, k.sign(t, revocation.List{Serial: 1}))
	_, err = stop.list()
	require.ErrorIs(t, err, revocation.ErrRollback)
	require.NoError(t, os.Remove(k.cfg.PublicKeyPath))
	_, err = stop.list()
	require.ErrorIs(t, err, revocation.ErrRollback, "nor is the stop nobody's once its key is gone")
	back, err := loadSigningPublicKey(k.cfg.PublicKeyPath)
	require.NoError(t, err)
	require.Equal(t, k.key.Public(), back, "the key that a list was taken by is known, and is there again")
}

// The key that a host's lists are signed with is the one its record has for
// their name, whatever its file says. Where the host's console gave the stop
// out, a key that is gone is put back as the record has it: a record of what
// was done under a list has no more of the key than its digest, and by that a
// key is known and none is put back. What v0.15.0 put on the record names no
// name, and holds nobody to it.
func TestOperatorStop_TheKeyIsTheOneOnTheRecord(t *testing.T) {
	const shared, own = "operator-test", "operator-test@its own"
	const notTheirs = "this is not the key that signs the lists under"
	for name, tc := range map[string]struct {
		gives    bool   // the host's console gave the stop out
		recorded string // the name that the record has the holder's key under
		digest   bool   // the record has the digest of the key, and not the key
		file     string // whose key is in its place, and whose list
		says     string // why nothing is released; empty where it is
	}{
		"theirs":                                {true, own, false, "theirs", ""},
		"gone":                                  {true, own, false, "nobody's", ""},
		"another's":                             {true, own, false, "another's", notTheirs},
		"gone, by a list under the shared name": {true, shared, false, "nobody's", ""},
		"another's, by a list under the shared name":   {true, shared, false, "another's", notTheirs},
		"theirs, by its digest":                        {true, own, true, "theirs", ""},
		"gone, by its digest":                          {true, own, true, "nobody's", "no such file"},
		"another's, by its digest":                     {true, own, true, "another's", notTheirs},
		"gone, as v0.15.0 recorded who holds it":       {true, "", false, "nobody's", "no such file"},
		"another's, as v0.15.0 recorded who holds it":  {true, "", false, "another's", ""},
		"theirs, on a host that gives nobody the stop": {false, shared, true, "theirs", ""},
		"gone, on such a host":                         {false, shared, false, "nobody's", "no such file"},
		"another's, on such a host":                    {false, shared, true, "another's", notTheirs},
		"another's, for a new name on such a host":     {false, "operator-before", true, "another's", ""},
	} {
		k, another := newStopKept(t), newStopKept(t)
		signs := k
		switch tc.file {
		case "nobody's":
			require.NoError(t, os.Remove(k.cfg.PublicKeyPath))
		case "another's":
			signs = another
			require.NoError(t, os.WriteFile(k.cfg.PublicKeyPath, another.key.Public().Bytes, 0o644))
		}
		k.place(t, signs.sign(t, revocation.List{Serial: 5}))
		holder := revocation.HolderOf(k.key.Public(), tc.recorded)
		if tc.digest {
			holder.KeyHex = ""
		}
		stop := newOperatorStop(k.cfg, kms.DefaultSignaturePolicy(), revocation.Newest{Holder: holder}, nil)
		if tc.gives {
			stop.own, stop.gives = own, true
		}
		for range 2 {
			_, err := stop.list()
			_, _, refused := signs.brings(stop, signs.sign(t, revocation.List{Serial: 6}))
			if tc.says == "" {
				require.NoError(t, err, name)
				require.Nil(t, refused, name)
				break
			}
			require.ErrorContains(t, err, tc.says, name)
			require.NotNil(t, refused, name)
			require.Equal(t, "stop_key_unreadable", refused.code, name)
			require.Contains(t, refused.message, tc.says, name)
			if tc.file == "nobody's" {
				require.NoFileExists(t, k.cfg.PublicKeyPath, name)
			}
		}
		if tc.gives && tc.file == "nobody's" && tc.says == "" {
			back, err := os.ReadFile(k.cfg.PublicKeyPath)
			require.NoError(t, err, name)
			require.Equal(t, string(pemOf(t, k.key.Public())), string(back), name)
			readBy(t, 0o644, k.cfg.PublicKeyPath)
		}
	}

	k := newStopKept(t)
	require.NoError(t, os.Remove(k.cfg.PublicKeyPath))
	stop := newOperatorStop(k.cfg, kms.DefaultSignaturePolicy(), revocation.Newest{Holder: revocation.Holder{KeySHA256: "a digest", KeyHex: "no key", SignsAs: own}}, nil)
	stop.own, stop.gives = own, true
	_, err := stop.list()
	require.ErrorContains(t, err, fmt.Sprintf("public_key_path %q: the key is not there, and cannot be put there again: encoding/hex: ", k.cfg.PublicKeyPath))
	require.NoFileExists(t, k.cfg.PublicKeyPath, "what is no key is not put in its place")

	// A key that was put there by hand may be of another suite than a person's
	// is, and is put back as what it is: as this run read it, and as the record
	// of that has it.
	for _, suite := range []crypto.SignatureSuite{crypto.SuiteECDSAP384SHA384, crypto.SuiteMLDSA87} {
		if suite.Available() != nil {
			continue
		}
		k := stopKeptUnder(t, suite)
		k.place(t, k.sign(t, revocation.List{Serial: 5}))
		var onRecord revocation.Newest
		for range 2 {
			stop := newOperatorStop(k.cfg, kms.DefaultSignaturePolicy(), onRecord, nil)
			stop.own, stop.gives = own, true
			if onRecord.Serial == 0 {
				_, err := stop.list()
				require.NoError(t, err)
			}
			require.NoError(t, os.Remove(k.cfg.PublicKeyPath))
			_, err := stop.list()
			require.NoError(t, err, suite)
			back, err := os.ReadFile(k.cfg.PublicKeyPath)
			require.NoError(t, err)
			require.Equal(t, string(pemOf(t, k.key.Public())), string(back), suite)
			raw, err := json.Marshal(stop.goesBy())
			require.NoError(t, err)
			require.NoError(t, json.Unmarshal(raw, &onRecord))
		}
	}
}

// readBy holds the file at path to its mode: who may read it.
func readBy(t *testing.T, mode os.FileMode, path string) {
	t.Helper()
	info, err := os.Stat(path)
	require.NoError(t, err)
	require.Equal(t, mode, info.Mode().Perm(), path)
}

// What a console noted of a stop before this start is taken up where it is
// one: signed by the operator, a stop, and newer than what the record holds.
// The reason that anything else is not says which of them it lacks.
func TestOperatorStop_TakesUp(t *testing.T) {
	k := newStopKept(t)
	noted := k.sign(t, revocation.List{Serial: 3, StopAll: true, Reason: "incident 12"})
	stop := newOperatorStop(k.cfg, kms.DefaultSignaturePolicy(), revocation.Newest{}, nil)
	for why, tc := range map[string]struct {
		noted  []byte
		before uint64
	}{
		"signature does not verify":                   {newStopKept(t).sign(t, revocation.List{Serial: 3, StopAll: true}), 0},
		"this list stops nothing":                     {k.sign(t, revocation.List{Serial: 3}), 0},
		"list 3 is known already, and this is list 3": {noted, 3},
		"list 4 is known already, and this is list 3": {noted, 4},
	} {
		_, err := stop.takeUp(k.holder(), tc.noted, revocation.Newest{Serial: tc.before})
		require.ErrorContains(t, err, why)
		require.Zero(t, stop.goesBy(), why)
	}
	key, err := os.ReadFile(k.cfg.PublicKeyPath)
	require.NoError(t, err)
	require.NoError(t, os.Remove(k.cfg.PublicKeyPath))
	_, err = stop.takeUp(k.holder(), noted, revocation.Newest{Serial: 2})
	require.ErrorContains(t, err, "public_key_path")
	require.NoError(t, os.WriteFile(k.cfg.PublicKeyPath, key, 0o644))

	done, err := stop.takeUp(k.holder(), noted, revocation.Newest{Serial: 2})
	require.NoError(t, err)
	require.Equal(t, console.ActionStopSet, done.Action)
	require.Equal(t, noted, done.List)
	list, err := stop.list()
	require.NoError(t, err)
	require.True(t, list.StopAll)

	// It is in force whether or not the disk takes its file, over any older
	// list that is there. Another of its number is refused, as ever, until the
	// file is written; and the record says what it took the place of.
	first, second, theirs := k.sign(t, revocation.List{Serial: 1}), k.sign(t, revocation.List{Serial: 2}), newStopKept(t).sign(t, revocation.List{Serial: 9})
	for name, tc := range map[string]struct {
		there, replaces []byte
		refused         bool
	}{
		"over the list before it":                    {second, second, false},
		"over one that the record does not hold":     {first, first, false},
		"over no list":                               {nil, nil, false},
		"over what is no list":                       {[]byte("{"), []byte("{"), false},
		"over a later one that somebody else signed": {theirs, theirs, false},
		"where it is written already":                {noted, second, false},
		"over another of its number, put there":      {k.sign(t, revocation.List{Serial: 3}), second, true},
		"over the list after it, which is in force":  {k.sign(t, revocation.List{Serial: 4, StopAll: true}), second, false},
	} {
		require.NoError(t, os.WriteFile(k.cfg.ListPath, tc.there, 0o644), name)
		if tc.there == nil {
			require.NoError(t, os.Remove(k.cfg.ListPath), name)
		}
		stop := newOperatorStop(k.cfg, kms.DefaultSignaturePolicy(), revocation.Newest{}, slog.New(slog.DiscardHandler))
		done, err := stop.takeUp(k.holder(), noted, revocation.Newest{Serial: 2, Signed: second})
		require.NoError(t, err, name)
		require.Equal(t, revocation.FileDigest(tc.replaces), done.Replaces, name)
		list, err := stop.list()
		if tc.refused {
			require.ErrorIs(t, err, revocation.ErrRollback, name)
			require.NoError(t, stop.putBack(), name)
			list, err = stop.list()
		}
		require.NoError(t, err, name)
		require.True(t, list.StopAll, name)
	}
}

// A record names the list that something was done under by its digest: after a
// restart too no other list of its number is taken for it. v0.15.0 recorded
// the number alone.
func TestOperatorStop_AnotherListOfTheSameNumber(t *testing.T) {
	audit, cfg := newTestAudit(t)
	k := newStopKept(t)
	cfg.OperatorStop = k.cfg
	started := func() (revocation.List, error) {
		stop, err := daemonStop(cfg, audit, true, tls.Certificate{}, slog.New(slog.DiscardHandler))
		if err != nil {
			return revocation.List{}, err
		}
		return stop.list()
	}
	stopped, another := k.sign(t, revocation.List{Serial: 2, StopAll: true}), k.sign(t, revocation.List{Serial: 2})
	require.NoError(t, audit.emit(audit_event.KindTrustEvaluated, map[string]any{"verdict": "denied", "stop_serial": 2}))
	k.place(t, another)
	_, err := started()
	require.NoError(t, err)

	k.place(t, stopped)
	list, err := started()
	require.NoError(t, err)
	require.NoError(t, audit.emit(audit_event.KindTrustEvaluated, list.Under()))
	k.place(t, another)
	_, err = started()
	require.ErrorIs(t, err, revocation.ErrRollback)
	require.ErrorContains(t, err, "another list of serial 2")
	k.place(t, stopped)
	list, err = started()
	require.NoError(t, err)
	require.True(t, list.StopAll)
}

// A list that is put in force while others ask is never read back as an
// older one: what a reader has of the file it gives before the newer list is
// in its place, or after.
func TestOperatorStop_IsPutInForceWhileOthersAsk(t *testing.T) {
	k := newStopKept(t)
	k.place(t, k.sign(t, revocation.List{Serial: 1}))
	stop, err := openOperatorStop(k.cfg, kms.DefaultSignaturePolicy(), revocation.Newest{}, nil)
	require.NoError(t, err)
	var asking sync.WaitGroup
	done := make(chan struct{})
	for range 4 {
		asking.Go(func() {
			last := uint64(1)
			for {
				select {
				case <-done:
					return
				default:
				}
				list, err := stop.list()
				if err != nil || list.Serial < last {
					t.Errorf("after list %d: list %d, %v", last, list.Serial, err)
					return
				}
				last = list.Serial
			}
		})
	}
	for serial := uint64(2); serial < 40; serial++ {
		raw := k.sign(t, revocation.List{Serial: serial, StopAll: serial%2 == 0})
		_, _, refused := k.brings(stop, raw)
		require.Nil(t, refused)
		require.NoError(t, stop.putBack())
	}
	close(done)
	asking.Wait()
}

// The daemon has one reader of operator_stop, held to the newest list its
// Return Path log names. Without a console it does not start on an older
// one; with one it starts, releases nothing, and its console tells why.
func TestDaemonStop_IsHeldToTheReturnPathsLog(t *testing.T) {
	audit, cfg := newTestAudit(t)
	k := newStopKept(t)
	cfg.OperatorStop = k.cfg
	k.place(t, k.sign(t, revocation.List{Serial: 1}))
	logger := slog.New(slog.DiscardHandler)
	shows := tls.Certificate{Certificate: [][]byte{[]byte("a certificate")}}
	withConsole := cfg
	withConsole.Console = ConsoleConfig{ListenAddress: "127.0.0.1:0", Dir: t.TempDir()}

	for name, tc := range map[string]struct {
		cfg  Config
		jobs bool
		some bool
	}{
		"nothing asks for it":       {cfg, false, false},
		"no operator_stop":          {func() Config { c := cfg; c.OperatorStop = OperatorStopConfig{}; return c }(), true, false},
		"gate jobs":                 {cfg, true, true},
		"a console":                 {withConsole, false, true},
		"gate jobs, with a console": {withConsole, true, true},
	} {
		stop, err := daemonStop(tc.cfg, audit, tc.jobs, shows, logger)
		require.NoError(t, err, name)
		require.Equal(t, tc.some, stop != nil, name)
	}
	_, err := daemonStop(cfg, nil, true, shows, logger)
	require.NoError(t, err, "a daemon that keeps no Return Path log has no memory of one")
	other := cfg
	other.Crypto.Profile = "none-such"
	_, err = daemonStop(other, audit, true, shows, logger)
	require.ErrorContains(t, err, "none-such", "what keys a profile takes has to be known before a list is held to one")

	require.NoError(t, audit.emit(audit_event.KindTrustEvaluated, map[string]any{"stop_serial": 2}))
	_, err = daemonStop(cfg, audit, true, shows, logger)
	require.ErrorIs(t, err, revocation.ErrRollback, "a job was admitted or refused under list 2")
	stop, err := daemonStop(withConsole, audit, true, shows, logger)
	require.NoError(t, err)
	_, err = stop.list()
	require.ErrorIs(t, err, revocation.ErrRollback)

	// The same after a restart, from the log as it is opened.
	list := k.sign(t, revocation.List{Serial: 3, StopAll: true})
	require.NoError(t, audit.emit(audit_event.KindConsoleAction, stopAction(k.holder(), revocation.List{Serial: 3, StopAll: true}, k.brought(t, list, ""))))
	require.NoError(t, audit.Close())
	again, _ := openSegmentedAudit(t, cfg, audit.clock)
	require.Equal(t, k.brought(t, list, ""), again.StopOnRecord())
	_, err = daemonStop(cfg, again, true, shows, logger)
	require.ErrorIs(t, err, revocation.ErrRollback)
}

// A list of another host's in the place of this one's is nobody's here: the
// next list follows the newest on this host's record, whatever the other's
// number is. Where the record does not have that one whole, whoever holds the
// stop is shown the list that is there, and signs over it.
func TestOperatorStop_TheNextOneOverAnotherHostsList(t *testing.T) {
	k := newStopKept(t)
	const own = "operator-test@its own"
	sign := func(name string, serial uint64) []byte {
		return signList(t, k.key, revocation.List{Serial: serial, IssuedAt: time.Now().UTC().Truncate(time.Second), SigningKeyID: name})
	}
	for name, tc := range map[string]struct {
		went   revocation.Newest
		brings uint64
		says   string // empty where the list may follow
	}{
		"the newest is whole on the record": {k.brought(t, sign(own, 4), "x"), 5, ""},
		"known by its number, over that":    {revocation.Newest{Serial: 4}, 5, "not newer than the one in force (9)"},
		"known by its number, over both":    {revocation.Newest{Serial: 4}, 10, ""},
	} {
		k.place(t, sign("operator-test@another's", 9)) // the host puts its own newest there where it has that whole
		stop := newOperatorStop(k.cfg, kms.DefaultSignaturePolicy(), tc.went, nil)
		stop.own = own
		_, again, refused := k.brings(stop, sign(own, tc.brings))
		if tc.says == "" {
			require.Nil(t, refused, name)
			require.False(t, again, name)
			continue
		}
		require.NotNil(t, refused, name)
		require.Equal(t, "list_old", refused.code, name)
		require.Contains(t, refused.message, tc.says, name)
	}
}

// What an act of the operator's could not have on the record does not come
// into force, and whoever asked is told so.
func TestOperatorStop_WhatIsNotOnTheRecordIsNotInForce(t *testing.T) {
	k := newStopKept(t)
	first, second := k.sign(t, revocation.List{Serial: 1}), k.sign(t, revocation.List{Serial: 2, StopAll: true})
	k.place(t, first)
	stop, err := openOperatorStop(k.cfg, kms.DefaultSignaturePolicy(), revocation.Newest{}, nil)
	require.NoError(t, err)
	_, _, refused := stop.bring(k.holder(), second, func(console.ActionPayload) error { return errors.New("the disk is full") })
	require.NotNil(t, refused)
	require.Equal(t, "audit_unavailable", refused.code)
	require.EqualValues(t, 1, stop.goesBy().Serial)
	list, err := stop.list()
	require.NoError(t, err)
	require.False(t, list.StopAll)

	done, again, refused := k.brings(stop, second)
	require.Nil(t, refused)
	require.False(t, again)
	require.Equal(t, second, done.List)
	require.Equal(t, revocation.FileDigest(first), done.Replaces)
	require.Equal(t, k.brought(t, second, revocation.FileDigest(first)), stop.goesBy())
	list, err = stop.list()
	require.NoError(t, err)
	require.True(t, list.StopAll, "from the record on, whether or not its file is written")
}

// The newest list is put over no file of which it cannot be told whether it
// is a newer one: the operator's key is away for a moment.
func TestOperatorStop_IsPutOverNothingUnread(t *testing.T) {
	k := newStopKept(t)
	second, third := k.sign(t, revocation.List{Serial: 2}), k.sign(t, revocation.List{Serial: 3, StopAll: true})
	k.place(t, third)
	stop := newOperatorStop(k.cfg, kms.DefaultSignaturePolicy(), k.brought(t, second, ""), nil)
	key, err := os.ReadFile(k.cfg.PublicKeyPath)
	require.NoError(t, err)
	require.NoError(t, os.Remove(k.cfg.PublicKeyPath))
	require.ErrorContains(t, stop.putBack(), "public_key_path")
	require.NoError(t, os.WriteFile(k.cfg.PublicKeyPath, key, 0o644))
	require.NoError(t, stop.putBack())
	in, err := os.ReadFile(k.cfg.ListPath)
	require.NoError(t, err)
	require.Equal(t, third, in)
	list, err := stop.list()
	require.NoError(t, err)
	require.True(t, list.StopAll)
}

// What brings a list is told whether it is the one in force already, whether
// it may follow, or why it may not; and a list may follow the newest one
// whatever is in that one's place, where the host has it whole.
func TestOperatorStop_WhatAPersonBrings(t *testing.T) {
	pol := kms.DefaultSignaturePolicy()
	var none revocation.Newest
	second := revocation.Newest{Serial: 2}
	for name, tc := range map[string]struct {
		went   revocation.Newest // what the host remembers: that list's number
		whole  bool              // and the list itself
		file   int               // which list is in the place; 0 none, -1 what does not read
		brings int
		again  bool
		code   string
	}{
		"the first list of all":                      {none, false, 0, 1, false, ""},
		"the next one":                               {none, false, 2, 3, false, ""},
		"the one in force, placed by hand":           {none, false, 2, 2, false, ""}, // for the record to have it whole
		"another of its number":                      {none, false, 2, -2, false, "list_old"},
		"an older one":                               {none, false, 2, 1, false, "list_old"},
		"one over a list that does not read":         {none, false, -1, 3, false, "list_unreadable"},
		"one over a list that is gone":               {second, false, 0, 3, false, "list_unreadable"},
		"one over a list put back":                   {second, false, 1, 3, false, "list_unreadable"},
		"one over a list gone, on the record":        {second, true, 0, 3, false, ""},
		"one over a list put back, on the record":    {second, true, 1, 3, false, ""},
		"one over what does not read, on the record": {second, true, -1, 3, false, ""},
		"the newest, gone from its place":            {second, true, 0, 2, true, ""},
		"an older one while the newest is gone":      {second, true, 0, 1, false, "list_old"},
	} {
		k := newStopKept(t)
		lists := map[int][]byte{-1: []byte("{"), -2: k.sign(t, revocation.List{Serial: 2, Reason: "another"})}
		for serial := 1; serial <= 3; serial++ {
			lists[serial] = k.sign(t, revocation.List{Serial: uint64(serial)})
		}
		if tc.file != 0 {
			k.place(t, lists[tc.file])
		}
		went := tc.went
		if tc.whole {
			went = k.brought(t, lists[int(went.Serial)], "x")
		}
		stop := newOperatorStop(k.cfg, pol, went, nil)
		_, again, refused := k.brings(stop, lists[tc.brings])
		require.Equal(t, tc.again, again, name)
		if tc.code == "" {
			require.Nil(t, refused, name)
			continue
		}
		require.NotNil(t, refused, name)
		require.Equal(t, tc.code, refused.code, name)
		switch tc.code { // it says what a list has to be that is taken
		case "list_unreadable":
			require.Contains(t, refused.message, fmt.Sprintf("under --kid operator-test and with a number above %d (", tc.went.Serial), name)
			require.NotContains(t, refused.message, filepath.Dir(k.cfg.ListPath), name)
		case "list_old":
			require.Equal(t, fmt.Sprintf("this list's number %d is not newer than the one in force (2)", max(tc.brings, -tc.brings)), refused.message, name)
		}
	}
}
