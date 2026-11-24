// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package replace

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/kept"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// A dealer that deals the same generations again and again shows itself
// wrong with each dealing, and this machine keeps what shows it and puts
// the fault on its log — of as many dealings as a dealer makes in one
// re-dealing, and of no more: what comes past that is not kept, nothing of
// it is on the log, and whoever brought it is told which bound it met.
// What the machine took of that dealer stays, and another dealer's
// dealings are taken as before. Before this was built the machine kept
// every one, each of up to four mebibytes, with a fault for each, for as
// long as the dealer went on.
func TestMember_KeepsOfADealerNoMoreThanADealerMakes(t *testing.T) {
	x := newRig(t)
	m := x.member()
	offer, to := x.offerOf(m, 2)
	two := x.deals(2, offer, to, nil)
	for _, raw := range [][]byte{x.opens(two), two} {
		out, err := m.Dealt(raw)
		require.NoError(t, err)
		require.True(t, out.Taken())
	}
	require.Equal(t, kept.Refused.Most(len(x.r.To)), MaxDealings)
	var past [][]byte
	for n := 1; n <= MaxDealings+3; n++ {
		again := x.deals(2, offer, to, nil)
		out, err := m.Dealt(again)
		if n <= MaxDealings {
			require.NoError(t, err, "dealing %d", n)
			require.ErrorIs(t, out.Fault, statement.ErrDealerFault, "dealing %d", n)
			continue
		}
		// An error: nothing was taken, and nothing is shown by what came.
		require.ErrorIs(t, err, kept.ErrMost, "dealing %d", n)
		past = append(past, again)
	}
	refused := x.kept(m, kept.Refused)
	require.Len(t, refused, MaxDealings)
	require.Len(t, x.faults(), MaxDealings)
	for _, raw := range past {
		require.False(t, has(refused, 2, statement.Digest(raw)), "a dealing past the count is kept")
		for _, f := range x.faults() {
			require.NotEqual(t, statement.Digest(raw), f.Dealing, "a dealing past the count is on the log")
		}
	}
	// Past the count it comes again to the same, started again or not.
	for _, again := range []Member{m, x.member()} {
		_, err := again.Dealt(past[0])
		require.ErrorIs(t, err, kept.ErrMost)
	}
	require.Len(t, x.faults(), MaxDealings)
	// One that is kept comes again to what it came to.
	out, err := m.Dealt(refused[0].Raw)
	require.NoError(t, err)
	require.ErrorContains(t, out.Fault, "")
	require.Len(t, x.kept(m, kept.Refused), MaxDealings)
	// What it took of the dealer stays, and the other dealer's dealings
	// are taken.
	require.Len(t, x.kept(m, kept.Dealing), 2)
	offer3, to3 := x.offerOf(m, 3)
	three := x.deals(3, offer3, to3, nil)
	for _, raw := range [][]byte{x.opens(three), three} {
		out, err := m.Dealt(raw)
		require.NoError(t, err)
		require.True(t, out.Taken(), "the other dealer's dealing: %v", out.Fault)
	}
	require.Len(t, x.kept(m, kept.Dealing), 4)
}

// With a fault on its record of a re-dealing a machine accepts nothing of
// it, and says so at every act. To say it, it reads one of the statements
// that show the fault, and not every one a faulty machine had it keep.
func TestMember_StoppedReadsOneStatement(t *testing.T) {
	x := newRig(t)
	m := x.member()
	require.NoError(t, m.stopped())
	offer, to := x.offerOf(m, 2)
	two := x.deals(2, offer, to, nil)
	for _, raw := range [][]byte{x.opens(two), two} {
		_, err := m.Dealt(raw)
		require.NoError(t, err)
	}
	require.NoError(t, m.stopped(), "with dealings taken and none refused")
	for range 2 {
		out, err := m.Dealt(x.deals(2, offer, to, nil))
		require.NoError(t, err)
		require.ErrorIs(t, out.Fault, statement.ErrDealerFault)
	}
	require.ErrorIs(t, m.stopped(), ErrStopped)
	require.ErrorContains(t, m.stopped(), `it keeps a statement of kind "refused"`)
	refused := x.kept(m, kept.Refused)
	require.Len(t, refused, 2)
	// The second by its name is changed where it lies: whoever reads them
	// all is stopped by it, and the machine still says why it accepts
	// nothing.
	second := filepath.Join(x.dir, x.r.ID(), "refused-002-"+refused[1].Digest+".json")
	require.NoError(t, os.WriteFile(second, []byte("changed where it lies"), 0o600))
	_, err := m.Kept.Said(kept.Refused)
	require.ErrorContains(t, err, "is not the statement its name says")
	require.ErrorIs(t, m.stopped(), ErrStopped)
}
