// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/json"
	"fmt"
	"math"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
	"github.com/vault-genome/vaultgenome-core/internal/vault/revocation"
)

// operatorsApp is the console of whoever holds the operator's key.
func operatorsApp(t *testing.T) (*App, crypto.SuitePublicKey) {
	t.Helper()
	a, err := newApp(t.TempDir())
	require.NoError(t, err)
	key, err := crypto.LoadSigningKey(crypto.SuiteEd25519, a.seed)
	require.NoError(t, err)
	return a, key.Public()
}

// A press signs the list that follows all that are known, and carries what
// the newest one signed elsewhere revokes and removes. A list that turns up
// which was signed without knowing of the newest, or the newest without
// knowing of it, has one signed over both.
func TestStopLists_EachListFollowsTheNewestSeen(t *testing.T) {
	a, operator := operatorsApp(t)
	now := time.Now().UTC().Truncate(time.Second)
	revoked := map[string][]string{"simulated": {strings.Repeat("66", 32)}}
	const earlier, later = -10 * time.Minute, 10 * time.Minute
	elsewhere := func(serial uint64, stop bool, revokes map[string][]string, after time.Duration) signedList {
		l, err := a.signList(revocation.List{Serial: serial, IssuedAt: now.Add(after), StopAll: stop, RevokedMeasurements: revokes, SigningKeyID: "operator", Reason: "signed elsewhere"})
		require.NoError(t, err)
		return l
	}
	signs := func(s *stopLists, stop bool, under uint64) signedList {
		l, err := a.signList(s.next(stop, under, "operator", now))
		require.NoError(t, err)
		s.signed(l)
		return l
	}
	press := func(s *stopLists, stop bool) signedList {
		s.press()
		return signs(s, stop, 0)
	}
	knows := func(lists ...signedList) *stopLists {
		s := &stopLists{}
		for _, l := range lists {
			again, _, news := s.learn(l)
			require.Equal(t, []bool{false, true}, []bool{again, news})
		}
		return s
	}
	learns := func(s *stopLists, l signedList, again, stop bool) {
		t.Helper()
		gotAgain, gotStop, _ := s.learn(l)
		require.Equal(t, again, gotAgain)
		if again {
			require.Equal(t, stop, gotStop)
		}
	}
	type said struct {
		serial  uint64
		stop    bool
		revokes bool
	}
	newest := func(s *stopLists) said {
		l := s.newest()
		return said{l.Serial, l.StopAll, len(l.RevokedMeasurements) > 0}
	}

	t.Run("one computer signs them all", func(t *testing.T) {
		s := &stopLists{}
		require.Nil(t, s.newest())
		require.True(t, s.says(false, 0))
		learns(s, elsewhere(5, false, revoked, earlier), false, false)
		stop := press(s, true)
		require.Equal(t, said{6, true, true}, newest(s))
		require.True(t, s.says(true, 0))
		require.False(t, s.says(false, 0))
		learns(s, elsewhere(5, false, revoked, earlier), false, false) // a machine it has not reached
		require.Zero(t, s.Taken)
		learns(s, stop, false, false)
		require.Equal(t, uint64(6), s.Taken)
		lift := press(s, false)
		require.Equal(t, said{7, false, true}, newest(s))
		learns(s, stop, false, false) // a machine the lift has not reached: its own list, not a stop from elsewhere
		require.Equal(t, said{7, false, true}, newest(s))
		learns(s, lift, false, false)
		require.Equal(t, uint64(7), s.Taken)
	})

	t.Run("a list is later than those it follows", func(t *testing.T) {
		s := knows(elsewhere(5, false, nil, later))
		first := press(s, true)
		require.Equal(t, now.Add(later+time.Second), first.IssuedAt)
		require.Equal(t, now.Add(later+2*time.Second), press(s, false).IssuedAt)
		require.Equal(t, now, press(knows(elsewhere(5, false, nil, earlier)), true).IssuedAt)
	})

	t.Run("a stop no machine has had", func(t *testing.T) {
		s := &stopLists{}
		press(s, true)
		require.Equal(t, said{1, true, false}, newest(s))
		learns(s, elsewhere(5, false, revoked, later), true, true) // nobody can have known of it
		signs(s, true, 0)
		require.Equal(t, said{6, true, true}, newest(s))
		// The list in force stops everything already.
		s = &stopLists{}
		press(s, true)
		learns(s, elsewhere(5, true, nil, later), false, false)
		require.Equal(t, said{5, true, false}, newest(s))
	})

	t.Run("the operator's later word from elsewhere counts", func(t *testing.T) {
		s := knows(elsewhere(5, false, nil, earlier))
		learns(s, press(s, true), false, false)
		learns(s, elsewhere(7, false, revoked, later), false, false)
		require.Equal(t, said{7, false, true}, newest(s), "the stop was in force, and was lifted")
		press(s, false)
		learns(s, elsewhere(9, true, nil, earlier), false, false)
		require.Equal(t, said{9, true, false}, newest(s), "and a stop counts whenever it was signed")
	})

	t.Run("a list signed without knowing of the stop", func(t *testing.T) {
		for _, after := range []time.Duration{earlier, 0} {
			s := knows(elsewhere(5, false, nil, earlier))
			learns(s, press(s, true), false, false)
			learns(s, elsewhere(9, false, revoked, after), true, true)
			signs(s, true, 0)
			require.Equal(t, said{10, true, true}, newest(s))
			// The stop may have been signed elsewhere as well.
			s = knows(elsewhere(5, true, nil, 0))
			learns(s, elsewhere(9, false, revoked, after), true, true)
		}
	})

	t.Run("two lists of one number", func(t *testing.T) {
		for _, tc := range []struct {
			here, there bool
			after       time.Duration
			stop        bool
		}{
			{true, false, earlier, true}, {true, false, 0, true}, {true, false, later, false},
			{false, true, earlier, false}, {false, true, 0, true}, {false, true, later, true},
			{true, true, later, true}, {false, false, later, false},
		} {
			s := knows(elsewhere(5, !tc.here, nil, -time.Hour))
			learns(s, press(s, tc.here), false, false)
			learns(s, elsewhere(6, tc.there, revoked, tc.after), true, tc.stop)
			signs(s, tc.stop, 0)
			require.Equal(t, said{7, tc.stop, true}, newest(s))
		}
		// Two that say the same are as good as one.
		s := knows(elsewhere(5, false, revoked, earlier))
		press(s, true)
		learns(s, elsewhere(6, true, revoked, later), false, false)
		s = knows(elsewhere(5, false, revoked, earlier))
		press(s, true)
		learns(s, elsewhere(6, true, nil, later), true, true) // this one revokes less
	})

	t.Run("a list that turns up late", func(t *testing.T) {
		pressed := func(stop bool) *stopLists {
			s := knows(elsewhere(5, false, nil, -time.Hour))
			for range 3 {
				learns(s, press(s, stop), false, false)
			}
			require.Equal(t, uint64(8), s.last())
			return s
		}
		for _, after := range []time.Duration{earlier, later} {
			s := pressed(true)
			learns(s, elsewhere(7, true, nil, after), false, false)
			require.Equal(t, said{8, true, false}, newest(s))
			s = pressed(false)
			learns(s, elsewhere(7, false, nil, after), false, false) // it withdraws nothing
			learns(pressed(true), elsewhere(7, false, revoked, after), true, after == earlier)
			learns(pressed(false), elsewhere(7, true, nil, after), after == later, true) // a stop that was overtaken, or was not
		}
		s := pressed(false)
		learns(s, elsewhere(7, true, revoked, earlier), true, false) // what it revokes is carried on
		signs(s, false, 0)
		require.Equal(t, said{9, false, true}, newest(s))
		learns(s, elsewhere(6, false, nil, later), false, false)
		require.Equal(t, uint64(7), s.Seen.Serial)
	})

	t.Run("a custodian that was removed stays removed", func(t *testing.T) {
		removes := func(serial uint64, places ...uint32) signedList {
			l := revocation.List{Serial: serial, IssuedAt: now.Add(earlier), SigningKeyID: "operator"}
			for _, n := range places {
				l.RemovedCustodians = append(l.RemovedCustodians, revocation.Removal{PolicySerial: 7, PolicySHA256: strings.Repeat("cd", 32), Place: n, SigningKeyID: fmt.Sprintf("custodian-%d", n)})
			}
			signed, err := a.signList(l)
			require.NoError(t, err)
			return signed
		}
		s := knows(removes(5, 3))
		stop := press(s, true)
		require.Equal(t, removes(5, 3).RemovedCustodians, stop.RemovedCustodians)
		learns(s, removes(6, 3), true, true) // it does not stop everything
		s = knows(removes(5, 3))
		press(s, true)
		press(s, true)
		learns(s, removes(6, 3), false, false)
		s = knows(removes(5, 3))
		press(s, true)
		press(s, true)
		learns(s, removes(6, 2, 3), true, true)
		require.Equal(t, removes(5, 2, 3).RemovedCustodians, press(s, true).RemovedCustodians)
	})

	t.Run("the number the primary says", func(t *testing.T) {
		s := knows(elsewhere(5, false, nil, earlier))
		require.False(t, s.says(false, 9), "it stands under a list no machine told of, which may stop everything")
		for under, serial := range map[uint64]uint64{0: 6, 4: 6, 5: 6, 6: 7, 9: 10, 5 + maxUnseen: 6 + maxUnseen, 6 + maxUnseen: 6, math.MaxUint64: 6} {
			require.Equal(t, serial, s.next(true, under, "operator", now).Serial, "under %d", under)
		}
		// One that lies about it has a few lists signed for it, and no more,
		// until a person presses again.
		press(s, true)
		for s.unseen(s.last() + 1) {
			signs(s, true, s.last()+1)
		}
		require.LessOrEqual(t, s.last(), uint64(5+maxUnseen+1))
		s.press()
		require.True(t, s.unseen(s.last()+1))
	})

	t.Run("as the file has them", func(t *testing.T) {
		s := knows(elsewhere(5, false, revoked, earlier))
		stop := press(s, true)
		learns(s, stop, false, false)
		s.Arrived = 6
		press(s, false)
		raw, err := json.Marshal(s)
		require.NoError(t, err)
		read, err := readStopLists(raw, operator, "operator")
		require.NoError(t, err)
		require.Equal(t, s.newest().Digest(), read.newest().Digest())
		require.Equal(t, []uint64{2, 5, 6, 6, 7}, []uint64{uint64(len(read.Signed)), read.Seen.Serial, read.Taken, read.Arrived, read.pressed})
		learns(&read, stop, false, false)
		empty, err := readStopLists([]byte("{}"), operator, "operator")
		require.NoError(t, err)
		require.Nil(t, empty.newest())
		_, other := operatorsApp(t)
		_, err = readStopLists(raw, other, "operator")
		require.Error(t, err)
		_, err = readStopLists([]byte("nothing"), operator, "operator")
		require.Error(t, err)
	})

	t.Run("the newest are kept", func(t *testing.T) {
		s := knows(elsewhere(5, false, nil, earlier))
		first := press(s, true)
		for i := range keptLists {
			press(s, i%2 == 1)
		}
		require.Len(t, s.Signed, keptLists)
		require.Equal(t, uint64(7), s.Signed[0].Serial)
		learns(s, first, false, false)
		require.Equal(t, uint64(5), s.Seen.Serial, "one signed here and forgotten is not taken for another's")
	})
}
