// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package kept

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/vault/redeal/statement"
)

// What a machine found of a dealing is kept before anything else of it and
// until all that follows it is done (finding A2-5): as it was kept, across
// a restart, in the place of what is kept of the same dealing, and taken
// off once. Of one dealer no more are kept than it may have dealings kept
// as refused; nothing in the directory is taken on its word.
func TestFault_IsKeptUntilAllOfItIsDone(t *testing.T) {
	r := replaces(1)
	k := newHost(t).of(r)
	d1, d2 := statement.Digest([]byte("a dealing")), statement.Digest([]byte("another dealing"))
	found := Fault{Dealer: 2, Dealing: d1, Record: []byte(`{"reason":"found"}`), Accusation: []byte("an accusation")}
	require.NoError(t, k.PutFault(found))
	require.NoError(t, k.PutFault(Fault{Dealer: 3, Dealing: d2, Record: []byte(`{"reason":"by itself"}`)}))
	faults, err := newHostAt(t, k).Faults()
	require.NoError(t, err)
	require.Equal(t, []Fault{found, {Dealer: 3, Dealing: d2, Record: []byte(`{"reason":"by itself"}`)}}, faults, "as it was kept, a restart or not")
	// What is found now takes the place of what is kept of the same dealing.
	now := Fault{Dealer: 2, Dealing: d1, Record: []byte(`{"reason":"found now"}`)}
	require.NoError(t, k.PutFault(now))
	faults, err = k.Faults()
	require.NoError(t, err)
	require.Equal(t, now, faults[0])
	require.Len(t, faults, 2)
	// Taken off once; taking off what is not kept changes nothing.
	for range 2 {
		require.NoError(t, k.DropFault(2, d1))
	}
	faults, err = k.Faults()
	require.NoError(t, err)
	require.Equal(t, []Fault{{Dealer: 3, Dealing: d2, Record: []byte(`{"reason":"by itself"}`)}}, faults)
	require.NotContains(t, names(t, k.dir), faultFile(2, d1))

	// Of one dealer, as many as it may have dealings kept as refused.
	most := Refused.Most(len(r.To))
	digest := func(n int) string { return statement.Digest(fmt.Appendf(nil, "dealing %d", n)) }
	for n := range most {
		require.NoError(t, k.PutFault(Fault{Dealer: 2, Dealing: digest(n), Record: []byte("found")}), n)
	}
	err = k.PutFault(Fault{Dealer: 2, Dealing: digest(most), Record: []byte("found")})
	require.ErrorIs(t, err, ErrMost)
	require.ErrorContains(t, err, fmt.Sprintf("%d faults kept of the dealings of the machine in place 2", most))
	require.NoError(t, k.PutFault(Fault{Dealer: 2, Dealing: digest(0), Record: []byte("found again")}), "one that is kept, in its place")
	require.NoError(t, k.PutFault(Fault{Dealer: 4, Dealing: digest(most), Record: []byte("found")}), "another dealer's are its own")
	err = newHostAt(t, k).PutFault(Fault{Dealer: 2, Dealing: digest(most + 1), Record: []byte("found")})
	require.ErrorIs(t, err, ErrMost, "started again, the count is what the directory holds")

	for name, c := range map[string]struct {
		f    Fault
		says string
	}{
		"of a machine in no place":    {Fault{Dealer: 0, Dealing: d1, Record: []byte("r")}, "a fault of the machine in place 0"},
		"of a machine past all":       {Fault{Dealer: 256, Dealing: d1, Record: []byte("r")}, "a fault of the machine in place 256"},
		"of no dealing":               {Fault{Dealer: 2, Dealing: "d1", Record: []byte("r")}, `"d1" names no dealing`},
		"with no record":              {Fault{Dealer: 2, Dealing: d1}, "the record of a fault of 0 bytes"},
		"with a record too long":      {Fault{Dealer: 2, Dealing: d1, Record: bytes.Repeat([]byte(" "), statement.MaxBytes+1)}, "one is 1 to 65536"},
		"with an accusation too long": {Fault{Dealer: 2, Dealing: d1, Record: []byte("r"), Accusation: bytes.Repeat([]byte(" "), statement.MaxBytes+1)}, "an accusation of 65537 bytes"},
	} {
		require.ErrorContains(t, k.PutFault(c.f), c.says, name)
	}
	require.ErrorContains(t, k.DropFault(2, "d1"), `"d1" names no dealing`)
	require.ErrorContains(t, k.DropFault(0, d1), "a fault of the machine in place 0")

	// Nothing in the directory is taken on its word: a fault that names
	// another dealing than its name, or another re-dealing, or that is not
	// one, stops whoever reads them.
	path := filepath.Join(k.dir, faultFile(3, d2))
	kept, err := os.ReadFile(path)
	require.NoError(t, err)
	for name, spoilt := range map[string][]byte{
		"another dealing":    bytes.Replace(kept, []byte(d2), []byte(d1), 1),
		"another re-dealing": bytes.Replace(kept, []byte(k.id), []byte(statement.Digest([]byte("elsewhere"))), 1),
		"another schema":     bytes.Replace(kept, []byte(FaultSchema), []byte("vault-genome/pending-fault/v2"), 1),
		"no fault":           []byte(`{"schema": "` + FaultSchema + `"}`),
		"a field of more":    bytes.Replace(kept, []byte(`"schema"`), []byte(`"more": 1, "schema"`), 1),
	} {
		require.NotEqual(t, kept, spoilt, name)
		require.NoError(t, os.WriteFile(path, spoilt, 0o600), name)
		_, err := k.Faults()
		require.Error(t, err, name)
	}
}
