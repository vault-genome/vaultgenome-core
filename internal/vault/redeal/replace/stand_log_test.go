// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package replace

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/contracts/audit_event"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/kept"
)

// What a re-dealing stands on of a machine's own is on its log before any
// record that names it. Custodian 2's log takes no record of its
// acceptances: they are kept, and the others take them; with every
// member's acceptances in hand nothing stands for custodian 2 while its log
// takes no record of its own, and nothing more is on its log. Once the log
// takes records again, its acceptances go on it, and then the records that
// the re-dealing stands and that the generation is in force.
func TestStand_NothingStandsOnAnAcceptanceOfItsOwnThatIsNotOnItsLog(t *testing.T) {
	x := newRig(t)
	p := x.parties()
	x.opened(p, 0)
	join := func(q *party) [][]byte {
		t.Helper()
		_, err := q.member().Join()
		if q.refuses == "" {
			require.NoError(t, err)
		}
		return ownOf(q, kept.Acceptance)
	}
	acceptances := map[uint32][][]byte{3: join(p[3])}
	p[2].refuses = audit_event.KindKeySharesRedealt
	logged := len(p[2].log)
	acceptances[2] = join(p[2])
	require.Len(t, acceptances[2], 2, "kept: of the openings, and of the generation")
	require.Len(t, p[2].log, logged, "its log took no record of them")
	// The machine that comes in takes the acceptances of the two that deal
	// before it accepts.
	for _, from := range []uint32{2, 3} {
		for _, raw := range acceptances[from] {
			require.NoError(t, p[1].member().Accepted(raw))
		}
	}
	acceptances[1] = join(p[1])
	for _, from := range []uint32{1, 3} {
		for _, raw := range acceptances[from] {
			require.NoError(t, p[2].member().Accepted(raw))
		}
	}

	got, err := p[2].member().Stand()
	require.ErrorContains(t, err, "the audit log does not take the record")
	require.Nil(t, got)
	require.Empty(t, p[2].stood())
	require.Empty(t, ownOf(p[2], kept.InForce))
	require.Len(t, p[2].log, logged, "nothing more on its log")

	p[2].refuses = ""
	got, err = p[2].member().Stand()
	require.NoError(t, err)
	require.Len(t, got, 2, "that the re-dealing stands, and the generation")
	accepted, stood := -1, -1
	for i, e := range p[2].log[logged:] {
		switch e.Kind {
		case audit_event.KindKeySharesRedealt:
			var r RedealtPayload
			require.NoError(t, json.Unmarshal(e.Payload, &r))
			require.Equal(t, ActAccepted, r.Act)
			accepted = i
		case audit_event.KindCustodySetChanged:
			if stood < 0 {
				stood = i
			}
		}
	}
	require.Len(t, p[2].redealt(), 2, "both acceptances of its own, on its log once")
	require.GreaterOrEqual(t, stood, 0, "the record that the re-dealing stands")
	require.Less(t, accepted, stood, "its acceptances are on its log before the records that name them")
}

// ownOf are the statements of that kind the machine keeps as its own.
func ownOf(q *party, kind kept.Kind) [][]byte {
	q.x.t.Helper()
	var out [][]byte
	for _, s := range q.said(kind) {
		if s.Place == q.place {
			out = append(out, s.Raw)
		}
	}
	return out
}
