// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package kept

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// The store keeps of one machine, of one kind, as many statements as a
// machine makes of that kind in one re-dealing, and no more. What comes
// past that is not kept. A statement that is kept comes again and changes
// nothing, at the bound as before it; another machine's count is its own,
// and so is another kind's.
func TestPut_KeepsOfOneMakerNoMoreThanAMachineMakes(t *testing.T) {
	r := replaces(1)
	members := len(r.To)
	require.Equal(t, 1+statement.MaxGenerations, MaxDealingsOf)
	require.Equal(t, 1+statement.MaxGenerations, MaxAcceptancesOf)
	for kind, most := range map[Kind]int{
		Dealing: MaxDealingsOf, Refused: MaxDealingsOf, Acceptance: MaxAcceptancesOf, InForce: MaxAcceptancesOf, Accusation: (members - 1) * MaxDealingsOf,
	} {
		require.Equal(t, most, kind.Most(members), kind)
		k := newHost(t).of(r)
		said := func(place uint32, n int) []byte {
			return fmt.Appendf(nil, "a statement of kind %s, of place %d, number %d", kind, place, n)
		}
		for n := range most {
			_, err := k.Put(kind, 2, said(2, n))
			require.NoError(t, err, "%s, number %d", kind, n)
		}
		_, err := k.Put(kind, 2, said(2, most))
		require.ErrorIs(t, err, ErrMost, kind)
		require.ErrorContains(t, err, fmt.Sprintf("%d of kind %q of the machine in place 2", most, kind))
		kept, err := k.Said(kind)
		require.NoError(t, err)
		require.Len(t, kept, most, kind)
		for _, s := range kept {
			require.NotEqual(t, said(2, most), s.Raw, kind)
		}
		// One that is kept comes again.
		digest, err := k.Put(kind, 2, said(2, 0))
		require.NoError(t, err, kind)
		require.Equal(t, statement.Digest(said(2, 0)), digest)
		// Another machine's statements of the kind, and this machine's of
		// another kind.
		_, err = k.Put(kind, 3, said(3, 0))
		require.NoError(t, err, kind)
		for _, other := range []Kind{Dealing, Refused, Acceptance, InForce, Accusation} {
			if other != kind {
				_, err = k.Put(other, 2, said(2, 0))
				require.NoError(t, err, "%s, then %s", kind, other)
			}
		}
		// Started again, the count is what the directory holds.
		_, err = newHostAt(t, k).Put(kind, 2, said(2, most+1))
		require.ErrorIs(t, err, ErrMost, kind)
	}
	// A kind the store does not keep has no count, and an accuser in a
	// re-dealing of one member has nobody to accuse.
	require.Zero(t, Kind("offer").Most(members))
	require.Zero(t, Accusation.Most(1))
	require.Zero(t, Accusation.Most(0))
}

// newHostAt opens again the store a re-dealing is kept in, as the machine
// does when it starts, and gives what it keeps of that re-dealing.
func newHostAt(t *testing.T, k *Redealing) *Redealing {
	t.Helper()
	s, err := Open(k.s.dir, k.s.sealing)
	require.NoError(t, err)
	again, err := s.Of(k.r)
	require.NoError(t, err)
	return again
}

// Any says whether a statement of a kind is kept, and reads one to say
// it: the first by its name, held to that name. What lies after it is not
// read — a statement changed where it lies stops whoever reads them all,
// and not this.
func TestAny_ReadsOneStatement(t *testing.T) {
	k := newHost(t).of(replaces(1))
	some, err := k.Any(Refused)
	require.NoError(t, err)
	require.False(t, some)
	one, two := []byte("a dealing that shows a fault"), []byte("another")
	d1, err := k.Put(Refused, 2, one)
	require.NoError(t, err)
	d2, err := k.Put(Refused, 2, two)
	require.NoError(t, err)
	some, err = k.Any(Refused)
	require.NoError(t, err)
	require.True(t, some)
	some, err = k.Any(Accusation)
	require.NoError(t, err)
	require.False(t, some, "of another kind")

	first, second := d1, d2
	if d2 < d1 {
		first, second = d2, d1
	}
	// The second by its name is changed where it lies.
	require.NoError(t, os.WriteFile(filepath.Join(k.dir, saidFile(Refused, 2, second)), []byte("changed where it lies"), 0o600))
	_, err = k.Said(Refused)
	require.ErrorContains(t, err, "is not the statement its name says")
	some, err = k.Any(Refused)
	require.NoError(t, err)
	require.True(t, some)
	// The first: nothing in the directory is taken on its word.
	require.NoError(t, os.WriteFile(filepath.Join(k.dir, saidFile(Refused, 2, first)), []byte("changed where it lies"), 0o600))
	_, err = k.Any(Refused)
	require.ErrorContains(t, err, "is not the statement its name says")
}
