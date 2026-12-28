// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package replace

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/shared/safejson"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/kept"
	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// A lineage is decoded as it is: its re-dealings, the sets of each, and
// what stands beside each as it came. What came with a list longer than a
// lineage's may be is not decoded — a lineage of the greatest length made
// of re-dealings that say nothing, of sets of nobody, of acceptances and
// records that are none —, and what is no lineage is refused by its
// decoder.
func TestParseLineage(t *testing.T) {
	seat := func(place uint32, id string) statement.Seat { return statement.Seat{Place: place, ID: id} }
	l := Lineage{Schema: LineageSchema, Steps: []Step{{
		Redealing: statement.Redealing{PolicySerial: 7, PolicySHA256: strings.Repeat("ab", 32), Rank: 1,
			From: []statement.Seat{seat(1, "custodian-1"), seat(2, "custodian-2")}, To: []statement.Seat{seat(1, "reserve-1"), seat(2, "custodian-2")}},
		Acceptances: [][]byte{[]byte("an acceptance"), []byte("another")}, Stands: [][]byte{[]byte("a record")},
	}}}
	raw, err := json.Marshal(l)
	require.NoError(t, err)
	got, err := ParseLineage(raw)
	require.NoError(t, err)
	require.Equal(t, l, got)

	of := func(before, unit, after string, n int) []byte {
		return []byte(before + strings.Repeat(unit+",", n-1) + unit + after)
	}
	// As many of each as a lineage holds.
	full, err := ParseLineage(of(`{"schema":"`+LineageSchema+`","steps":[`, `{}`, `]}`, MaxSteps))
	require.NoError(t, err)
	require.Len(t, full.Steps, MaxSteps)
	for name, parts := range map[string][3]string{
		"re-dealings":            {`{"steps":[`, `{}`, `]}`},
		"the set dealt anew":     {`{"steps":[{"redealing":{"from":[`, `{}`, `]}}]}`},
		"the set dealt to":       {`{"steps":[{"redealing":{"to":[`, `{}`, `]}}]}`},
		"acceptances":            {`{"steps":[{"acceptances":[`, `null`, `]}]}`},
		"records that it stands": {`{"steps":[{"stands":[`, `""`, `]}]}`},
	} {
		_, err := ParseLineage(of(parts[0], parts[1], parts[2], MaxSteps+1))
		require.ErrorIs(t, err, safejson.ErrLongList, name)
		require.EqualError(t, err, "replace: a list holds more than its reader takes: more than 255", name)
		// Of the greatest length a lineage is kept and carried at.
		n := (kept.MaxLineageBytes - len(parts[0]) - len(parts[2])) / (len(parts[1]) + 1)
		great := of(parts[0], parts[1], parts[2], n)
		require.Greater(t, len(great), kept.MaxLineageBytes-8)
		_, err = ParseLineage(great)
		require.ErrorIs(t, err, safejson.ErrLongList, "%s, of the greatest length", name)
	}
	for name, raw := range map[string]string{"junk": "junk", "what does not end": `{"steps":[`, "a list": `[]`, "two lineages": `{}{}`, "nothing": ``} {
		_, err := ParseLineage([]byte(raw))
		require.Error(t, err, name)
		require.NotErrorIs(t, err, safejson.ErrLongList, name)
		require.ErrorContains(t, err, "replace: ", name)
	}
}
