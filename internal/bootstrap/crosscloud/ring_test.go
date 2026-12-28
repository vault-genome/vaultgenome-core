// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package crosscloud

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"strings"
	"testing"
	stdtime "time"

	"github.com/stretchr/testify/require"

	krt "github.com/vault-genome/vaultgenome-core/internal/contracts/key_release_token"
	"github.com/vault-genome/vaultgenome-core/internal/genome/receipt"
	shared_errors "github.com/vault-genome/vaultgenome-core/internal/shared/errors"
	"github.com/vault-genome/vaultgenome-core/internal/shared/ids"
	"github.com/vault-genome/vaultgenome-core/internal/shared/tee"
	"github.com/vault-genome/vaultgenome-core/internal/vault/keys"
	"github.com/vault-genome/vaultgenome-core/internal/vault/kms"
)

// The policy the fleet of the tests is under.
const ringSerial = 7

var ringDigest = strings.Repeat("ab", sha256.Size)

// ofFleet makes the fixture's destination a server of a fleet under that
// policy.
func ofFleet(c *Config) {
	c.Custody.Ring, c.Custody.PolicySerial, c.Custody.PolicySHA256 = true, ringSerial, ringDigest
}

// inTurn is that turn of the fleet's ring, as a token names it.
func inTurn(n uint64) *krt.Ring {
	return &krt.Ring{PolicySerial: ringSerial, PolicySHA256: bytes.Repeat([]byte{0xab}, sha256.Size), Turn: n}
}

// releaseIn is release by a custodian that releases in that turn; nil
// for a custodian of a policy that names no fleet.
func (f *custodyFixture) releaseIn(index uint32, ring *krt.Ring, gs ...genomeKey) (kms.CoordinationResult, error) {
	req := kms.CoordinationRequest{
		DecisionID:          ids.DecisionID(fmt.Sprintf("dec-of-custodian-%d", index)),
		DestinationKind:     tee.ProviderSimulated,
		DestinationEndpoint: "https://standby.test",
		OpenFor:             func() stdtime.Duration { return 10 * stdtime.Minute },
		Ring:                ring,
	}
	for _, g := range gs {
		req.KeysToRelease = append(req.KeysToRelease, g.material(index))
	}
	return f.coords[index].CoordinateRestore(context.Background(), req)
}

func turnOf(n uint64) *uint64 { return &n }

// At a server of a fleet two custodians' shares released in one turn give
// the key, and what the destination signs for names that turn (ADR 0044,
// decision 2): the policy it stands under, by serial and digest, and the
// turn the shares were released in.
func TestRing_SharesOfOneTurnGiveTheKey(t *testing.T) {
	t.Parallel()
	for _, n := range []uint64{0, 2} {
		f := makeCustodyFixture(t, ofFleet)
		g := dealGenomeKey(t, 3)
		first, err := f.releaseIn(1, inTurn(n), g)
		require.NoError(t, err)
		require.Nil(t, f.registered.key(g.kid), "one share gives no key")
		v := f.view(t)
		require.Equal(t, []HeldView{{Index: 1, Custodian: "custodian-1", Sharing: g.cm.ID(), TokenID: string(first.TokenID), Turn: turnOf(n),
			KeptUntil: f.clock.Now().Add(10 * stdtime.Minute).UTC()}}, v.Keys[0].Held)

		_, err = f.releaseIn(3, inTurn(n), g)
		require.NoError(t, err)
		require.Equal(t, g.key, f.registered.key(g.kid))
		got := f.deliveries.all()
		require.Len(t, got, 1)
		want := &receipt.Ring{PolicySerial: ringSerial, PolicySHA256: ringDigest, Turn: n}
		require.Equal(t, want, got[0].Custody.Ring)
		require.Equal(t, receipt.SchemaV3, receipt.SchemaOf(got[0].Custody))
		require.Len(t, got[0].Custody.Releases, 2)
		v = f.view(t)
		require.Equal(t, "assembled", v.Keys[0].State)
		require.Equal(t, want, v.Keys[0].Custody.Ring)
		// What was delivered is the delivery's own: the view does not move with it.
		got[0].Custody.Ring.Turn++
		require.Equal(t, want, f.view(t).Keys[0].Custody.Ring)
	}

	// A destination of a policy that names no fleet takes shares of no
	// turn, and signs for none.
	f := makeCustodyFixture(t)
	g := dealGenomeKey(t, 3)
	for _, index := range []uint32{1, 2} {
		_, err := f.release(index, g)
		require.NoError(t, err)
	}
	require.Nil(t, f.deliveries.all()[0].Custody.Ring)
	require.Equal(t, receipt.SchemaV2, receipt.SchemaOf(f.deliveries.all()[0].Custody))
}

// One turn performs one move, and what was released in one turn gives no
// key with what was released in another: a custodian that is a turn behind
// and one that is in the turn give nothing together. The key comes of the
// shares of one turn — the latest that has as many as the threshold — and
// the receipt names the releases of that turn and no other.
func TestRing_SharesOfTwoTurnsDoNotAddUp(t *testing.T) {
	t.Parallel()
	f := makeCustodyFixture(t, ofFleet)
	g := dealGenomeKey(t, 3)
	_, err := f.releaseIn(1, inTurn(1), g)
	require.NoError(t, err)
	second, err := f.releaseIn(2, inTurn(2), g)
	require.NoError(t, err)
	require.Nil(t, f.registered.key(g.kid), "a share of turn 1 and a share of turn 2 gave a key")
	require.Empty(t, f.deliveries.all())
	v := f.view(t)
	require.Len(t, v.Keys[0].Held, 2)
	require.Equal(t, turnOf(1), v.Keys[0].Held[0].Turn)
	require.Equal(t, turnOf(2), v.Keys[0].Held[1].Turn)

	third, err := f.releaseIn(3, inTurn(2), g)
	require.NoError(t, err)
	require.Equal(t, g.key, f.registered.key(g.kid))
	got := f.deliveries.all()
	require.Len(t, got, 1)
	require.Equal(t, &receipt.Ring{PolicySerial: ringSerial, PolicySHA256: ringDigest, Turn: 2}, got[0].Custody.Ring)
	require.Equal(t, []receipt.Release{
		{Index: 2, Custodian: "custodian-2", DecisionID: "dec-of-custodian-2", RequestID: string(second.HandshakeRequestID), TokenID: string(second.TokenID)},
		{Index: 3, Custodian: "custodian-3", DecisionID: "dec-of-custodian-3", RequestID: string(third.HandshakeRequestID), TokenID: string(third.TokenID)},
	}, got[0].Custody.Releases)
	require.Empty(t, f.view(t).Keys[0].Held, "nothing of a share stays once the key is assembled, of whatever turn")
	require.Empty(t, f.receiver.Late(g.kid), "a share of a turn before is of no release of this one")

	// The custodian that was behind takes up the turn and releases again:
	// its share is checked, not needed, and named as one that came late.
	late, err := f.releaseIn(1, inTurn(2), g)
	require.NoError(t, err)
	require.Equal(t, []receipt.Release{{Index: 1, Custodian: "custodian-1", DecisionID: "dec-of-custodian-1", RequestID: string(late.HandshakeRequestID), TokenID: string(late.TokenID)}},
		f.receiver.Late(g.kid))
}

// The shares of one sharing that give a key are those of one turn: the
// latest that has as many as the threshold.
func TestRing_TheLatestTurnWithSharesEnough(t *testing.T) {
	t.Parallel()
	share := func(index uint32, turn *uint64) *heldShare {
		return &heldShare{sharing: "s", release: receipt.Release{Index: index}, turn: turn}
	}
	indices := func(of []*heldShare) []uint32 {
		var out []uint32
		for _, h := range of {
			out = append(out, h.release.Index)
		}
		return out
	}
	for name, tc := range map[string]struct {
		shares []*heldShare
		want   []uint32
	}{
		"one turn":                         {[]*heldShare{share(1, turnOf(2)), share(2, turnOf(2)), share(3, turnOf(2))}, []uint32{1, 2}},
		"two turns, one share of each":     {[]*heldShare{share(1, turnOf(1)), share(2, turnOf(2))}, nil},
		"the later turn has enough":        {[]*heldShare{share(1, turnOf(1)), share(2, turnOf(2)), share(3, turnOf(2))}, []uint32{2, 3}},
		"only the earlier turn has enough": {[]*heldShare{share(1, turnOf(1)), share(2, turnOf(1)), share(3, turnOf(2))}, []uint32{1, 2}},
		"both have enough":                 {[]*heldShare{share(1, turnOf(1)), share(2, turnOf(1)), share(3, turnOf(2)), share(4, turnOf(2))}, []uint32{3, 4}},
		"turn 0 is a turn":                 {[]*heldShare{share(1, turnOf(0)), share(2, turnOf(1)), share(3, turnOf(0))}, []uint32{1, 3}},
		"no turn at all":                   {[]*heldShare{share(1, nil), share(2, nil), share(3, nil)}, []uint32{1, 2}},
		"one share":                        {[]*heldShare{share(1, turnOf(2))}, nil},
	} {
		require.Equal(t, tc.want, indices(ofOneTurn(tc.shares, 2)), name)
	}
}

// Two shares are of one turn where both name the same, or neither names any.
func TestSameTurn(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		one, other *uint64
		same       bool
	}{
		{nil, nil, true}, {turnOf(0), nil, false}, {nil, turnOf(0), false},
		{turnOf(1), turnOf(1), true}, {turnOf(1), turnOf(2), false},
	} {
		require.Equal(t, tc.same, sameTurn(tc.one, tc.other), "%v and %v", tc.one, tc.other)
	}
}

// A custodian may hold a share of more than one sharing of a key, and the
// sharings give the same key: the shares that give it are those of the
// latest turn that has as many as the threshold, of whichever sharing —
// and, where two sharings have that many in one turn, or no share is of a
// turn, of the first sharing by name, as it was.
func TestRing_TheLatestTurnAmongTheSharingsOfAKey(t *testing.T) {
	t.Parallel()
	held := func(shares ...*heldShare) *assembly {
		a := &assembly{held: map[uint32]map[string]*heldShare{}, failed: map[string]string{}}
		for _, h := range shares {
			if a.held[h.release.Index] == nil {
				a.held[h.release.Index] = map[string]*heldShare{}
			}
			a.held[h.release.Index][h.sharing] = h
		}
		return a
	}
	share := func(sharing string, index uint32, turn *uint64) *heldShare {
		return &heldShare{sharing: sharing, release: receipt.Release{Index: index}, turn: turn}
	}
	indices := func(of []*heldShare) []uint32 {
		var out []uint32
		for _, h := range of {
			out = append(out, h.release.Index)
		}
		return out
	}
	for name, tc := range map[string]struct {
		a       *assembly
		sharing string
		want    []uint32
	}{
		"the later turn is of the sharing named second": {held(share("a", 1, turnOf(1)), share("a", 2, turnOf(1)), share("b", 3, turnOf(3)), share("b", 4, turnOf(3))), "b", []uint32{3, 4}},
		"the later turn is of the sharing named first":  {held(share("a", 1, turnOf(3)), share("a", 2, turnOf(3)), share("b", 3, turnOf(1)), share("b", 4, turnOf(1))), "a", []uint32{1, 2}},
		"one turn in both":                         {held(share("a", 1, turnOf(2)), share("a", 2, turnOf(2)), share("b", 3, turnOf(2)), share("b", 4, turnOf(2))), "a", []uint32{1, 2}},
		"no turn in either":                        {held(share("a", 1, nil), share("a", 2, nil), share("b", 3, nil), share("b", 4, nil)), "a", []uint32{1, 2}},
		"only the sharing named second has enough": {held(share("a", 1, turnOf(5)), share("b", 3, turnOf(1)), share("b", 4, turnOf(1))), "b", []uint32{3, 4}},
		"neither has enough":                       {held(share("a", 1, turnOf(1)), share("b", 3, turnOf(1))), "", nil},
	} {
		sharing, of := tc.a.ready(2)
		require.Equal(t, tc.sharing, sharing, name)
		require.Equal(t, tc.want, indices(of), name)
	}
	// A sharing whose shares gave no key is not looked at again, whatever its turn.
	a := held(share("a", 1, turnOf(1)), share("a", 2, turnOf(1)), share("b", 3, turnOf(3)), share("b", 4, turnOf(3)))
	a.failed["b"] = "gave no key"
	sharing, of := a.ready(2)
	require.Equal(t, "a", sharing)
	require.Equal(t, []uint32{1, 2}, indices(of))
}

// A server that assembled a key in one turn takes no share released in a
// turn before it — for that key or for any other —, and nothing goes on
// record against the custodian that is behind: its share is what it says
// it is. A share of the same turn, or of a later one, is taken. What the
// destination's records keep of the turns before it was started counts
// the same way.
func TestRing_NoShareOfATurnBeforeOneAKeyWasAssembledIn(t *testing.T) {
	t.Parallel()
	f := makeCustodyFixture(t, ofFleet)
	g, older, other := dealGenomeKey(t, 5), dealGenomeKey(t, 4), dealGenomeKey(t, 6)
	for _, index := range []uint32{1, 2} {
		_, err := f.releaseIn(index, inTurn(2), g)
		require.NoError(t, err)
	}
	require.Equal(t, g.key, f.registered.key(g.kid))

	_, err := f.releaseIn(3, inTurn(1), older)
	require.ErrorContains(t, err, "the token's shares were released in turn 1; a key was assembled here in turn 2, and no share of a turn before it is taken")
	v := f.view(t)
	require.Len(t, v.Keys, 1, "nothing of the share of the turn before is kept")
	require.Empty(t, v.Keys[0].Refused, "and nothing is on record against its custodian")

	_, err = f.releaseIn(3, inTurn(2), older)
	require.NoError(t, err, "a share of the same turn, of another key")
	_, err = f.releaseIn(3, inTurn(3), other)
	require.NoError(t, err, "a share of a later turn")

	// Started again: what its records keep.
	for name, tc := range map[string]struct {
		kept  func() (uint64, bool)
		turn  uint64
		taken bool
	}{
		"a turn before the one on record":   {func() (uint64, bool) { return 4, true }, 3, false},
		"the turn on record":                {func() (uint64, bool) { return 4, true }, 4, true},
		"a turn after the one on record":    {func() (uint64, bool) { return 4, true }, 5, true},
		"turn 0, with turn 0 on record":     {func() (uint64, bool) { return 0, true }, 0, true},
		"any turn, with nothing on record":  {func() (uint64, bool) { return 0, false }, 0, true},
		"a turn before, nothing in the run": {func() (uint64, bool) { return 1, true }, 0, false},
	} {
		again := makeCustodyFixture(t, ofFleet, func(c *Config) { c.Custody.LastTurn = tc.kept })
		_, err := again.releaseIn(1, inTurn(tc.turn), dealGenomeKey(t, 9))
		if tc.taken {
			require.NoError(t, err, name)
			continue
		}
		require.ErrorContains(t, err, "and no share of a turn before it is taken", name)
		require.Empty(t, again.view(t).Keys, name)
	}
}

// A key assembled in one turn is the key of that turn's move: a share of
// it released in another turn is no part of that restore, and is not named
// in what the destination signs for it.
func TestRing_AKeyAssembledInOneTurnTakesNoShareOfAnother(t *testing.T) {
	t.Parallel()
	f := makeCustodyFixture(t, ofFleet)
	g := dealGenomeKey(t, 3)
	for _, index := range []uint32{1, 2} {
		_, err := f.releaseIn(index, inTurn(2), g)
		require.NoError(t, err)
	}
	_, err := f.releaseIn(3, inTurn(3), g)
	require.ErrorContains(t, err, "released in turn 3; the key was assembled here from shares released in turn 2, and a share of another turn is no part of that restore")
	require.Empty(t, f.receiver.Late(g.kid), "a share of another turn is not a release that came late")
	require.Empty(t, f.receiver.Refused(g.kid), "nor a share that was refused")
	require.Len(t, f.deliveries.all(), 1)

	_, err = f.releaseIn(3, inTurn(2), g)
	require.NoError(t, err)
	require.Len(t, f.receiver.Late(g.kid), 1, "a share of the same turn that came late is named")
}

// A token is held to the ring its destination is of: a server of a fleet
// takes a share released in a turn of the policy it stands under, and a
// destination of a policy that names no fleet takes none that names a
// turn. Nothing of a token that is refused so is kept.
func TestRing_ATokenIsHeldToTheDestinationsPolicy(t *testing.T) {
	t.Parallel()
	other := inTurn(2)
	other.PolicySerial = 8
	digest := inTurn(2)
	digest.PolicySHA256 = bytes.Repeat([]byte{0xcd}, sha256.Size)
	for name, tc := range map[string]struct {
		fleet bool
		ring  *krt.Ring
		want  string
	}{
		"a token of no turn, to a server of a fleet": {true, nil, "this destination is a server of a fleet, and takes a share released in a turn of its policy's ring (ADR 0044); the token names none"},
		"a token under another policy serial":        {true, other, "the token's shares were released under policy serial 8 (abababababab); this destination stands under serial 7 (abababababab)"},
		"a token under another policy digest":        {true, digest, "the token's shares were released under policy serial 7 (cdcdcdcdcdcd); this destination stands under serial 7 (abababababab)"},
		"a token of a turn, where no fleet is named": {false, inTurn(0), "the token's shares were released in turn 0 of a fleet's ring; the policy this destination stands under names no fleet (ADR 0044)"},
	} {
		var tune []func(*Config)
		if tc.fleet {
			tune = append(tune, ofFleet)
		}
		f := makeCustodyFixture(t, tune...)
		g := dealGenomeKey(t, 3)
		_, err := f.releaseIn(1, tc.ring, g)
		require.ErrorContains(t, err, tc.want, name)
		require.Empty(t, f.view(t).Keys, "%s: nothing is kept", name)
		_, err = f.releaseIn(2, tc.ring, g)
		require.ErrorContains(t, err, tc.want, name)
		require.Nil(t, f.registered.key(g.kid), name)
		// As the destination says it: no fault of the bytes, and no outage —
		// the token is one this destination has no part in.
		_, err = f.receiver.turnOf(krt.KeyReleaseToken{Ring: tc.ring})
		require.ErrorContains(t, err, tc.want, name)
		require.Equal(t, shared_errors.CategoryAuthority, shared_errors.CategoryOf(err), name)
		require.Equal(t, shared_errors.CodeAttestationDenied, shared_errors.CodeOf(err), name)
	}
}

// A server of a fleet is one under a policy: its serial and its digest.
func TestRing_ConfigIsHeldToItsForm(t *testing.T) {
	t.Parallel()
	three := func() map[ids.KeyID]uint32 { return map[ids.KeyID]uint32{"a": 1, "b": 2, "c": 3} }
	for name, tc := range map[string]struct {
		custody Custody
		want    string
	}{
		"a fleet under no policy":       {Custody{Threshold: 2, Custodians: three(), Ring: true}, "a server of a fleet takes shares in the turns of one policy's ring"},
		"a policy by its serial alone":  {Custody{Threshold: 2, Custodians: three(), Ring: true, PolicySerial: 7}, "a server of a fleet takes shares in the turns of one policy's ring"},
		"a policy by what is no digest": {Custody{Threshold: 2, Custodians: three(), Ring: true, PolicySerial: 7, PolicySHA256: strings.Repeat("ab", 31) + "zz"}, "a server of a fleet takes shares in the turns of one policy's ring"},
		"a digest in capitals":          {Custody{Threshold: 2, Custodians: three(), Ring: true, PolicySerial: 7, PolicySHA256: strings.Repeat("AB", 32)}, "a server of a fleet takes shares in the turns of one policy's ring"},
		"a record of turns, no fleet":   {Custody{Threshold: 2, Custodians: three(), LastTurn: func() (uint64, bool) { return 0, false }}, "LastTurn is a fleet server's"},
	} {
		custody := tc.custody
		clock := makeReceiverFixture(t).clock
		prod, err := tee.NewSimulated([]byte("test"), bytes.Repeat([]byte{7}, 32))
		require.NoError(t, err)
		_, err = NewReceiver(Config{SourceAuthorityKeys: keys.NewInMemoryStore(clock), LocalTEE: prod, Kind: tee.ProviderSimulated,
			Registrar: keys.NewInMemoryStore(clock), Custody: &custody})
		require.ErrorContains(t, err, tc.want, name)
		require.True(t, shared_errors.Is(err, shared_errors.CategoryStructural), name)
	}
}
