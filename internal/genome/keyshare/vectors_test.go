// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package keyshare

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// The vectors file holds sharings dealt from written-down coefficients:
// the key, the coefficients of the two polynomials, and what follows from
// them — the commitments, the shares, the sharing's ID. This package must
// give exactly that from those coefficients, and the second reader
// (tools/keyshare/reader.py, in the differential test) must too.
//
// VG_KEYSHARE_WRITE_VECTORS=1 writes the file again from the fixed stream
// below; a change in it is a change of the format or of the arithmetic.
const vectorsFile = "testdata/vectors.json"

type vectorShare struct {
	Index uint32 `json:"index"`
	S     string `json:"s"`
	T     string `json:"t"`
}

type vectorCase struct {
	Name        string        `json:"name"`
	Threshold   int           `json:"threshold"`
	Shares      int           `json:"shares"`
	Key         string        `json:"key"`
	F           []string      `json:"f"`
	G           []string      `json:"g"`
	Commitments []string      `json:"commitments"`
	Sharing     string        `json:"sharing"`
	Dealt       []vectorShare `json:"dealt"`
}

type vectorsDoc struct {
	Scheme          string       `json:"scheme"`
	SecondGenerator string       `json:"second_generator"`
	Cases           []vectorCase `json:"cases"`
}

func makeVectors(t *testing.T) vectorsDoc {
	t.Helper()
	f := scalars
	doc := vectorsDoc{Scheme: Scheme, SecondGenerator: hex.EncodeToString(pedersenHBytes)}
	for _, c := range []struct {
		name string
		k, n int
		key  []byte
	}{
		{"2 of 3", 2, 3, nil},
		{"2 of 2", 2, 2, nil},
		{"3 of 5", 3, 5, nil},
		{"4 of 7", 4, 7, nil},
		{"2 of 3, the key all zero", 2, 3, make([]byte, KeySize)},
		{"2 of 3, the key all ones", 2, 3, allOnes()},
	} {
		rnd := &stream{label: "vectors " + c.name}
		key := c.key
		if key == nil {
			key = make([]byte, KeySize)
			_, err := rnd.Read(key)
			require.NoError(t, err)
		}
		fc, gc := make([]elem, c.k), make([]elem, c.k)
		kb := make([]byte, scalarSize)
		copy(kb[scalarSize-KeySize:], key)
		var err error
		fc[0], err = f.parse(kb)
		require.NoError(t, err)
		for j := range fc {
			if j > 0 {
				fc[j], err = f.random(rnd)
				require.NoError(t, err)
			}
			gc[j], err = f.random(rnd)
			require.NoError(t, err)
		}
		shares, cm, err := deal(fc, gc, c.n)
		require.NoError(t, err)
		vc := vectorCase{Name: c.name, Threshold: c.k, Shares: c.n, Key: hex.EncodeToString(key), Sharing: cm.ID()}
		for j := range fc {
			vc.F = append(vc.F, hex.EncodeToString(f.encode(fc[j])))
			vc.G = append(vc.G, hex.EncodeToString(f.encode(gc[j])))
			vc.Commitments = append(vc.Commitments, hex.EncodeToString(cm[j]))
		}
		for _, sh := range shares {
			vc.Dealt = append(vc.Dealt, vectorShare{Index: sh.Index, S: hex.EncodeToString(f.encode(sh.s)), T: hex.EncodeToString(f.encode(sh.t))})
		}
		doc.Cases = append(doc.Cases, vc)
	}
	return doc
}

func allOnes() []byte {
	b := make([]byte, KeySize)
	for i := range b {
		b[i] = 0xff
	}
	return b
}

func TestVectors(t *testing.T) {
	made := makeVectors(t)
	want, err := json.MarshalIndent(made, "", "  ")
	require.NoError(t, err)
	want = append(want, '\n')
	if os.Getenv("VG_KEYSHARE_WRITE_VECTORS") == "1" {
		require.NoError(t, os.MkdirAll(filepath.Dir(vectorsFile), 0o755))
		require.NoError(t, os.WriteFile(vectorsFile, want, 0o644))
	}
	have, err := os.ReadFile(vectorsFile)
	require.NoError(t, err)
	require.Equal(t, string(want), string(have), "the vectors file is not what this package gives from the same coefficients")

	// and the file as a reader meets it: through the public functions
	var doc vectorsDoc
	require.NoError(t, json.Unmarshal(have, &doc))
	require.Equal(t, Scheme, doc.Scheme)
	for _, c := range doc.Cases {
		key, err := hex.DecodeString(c.Key)
		require.NoError(t, err)
		cm := make(Commitments, len(c.Commitments))
		for j, e := range c.Commitments {
			cm[j], err = hex.DecodeString(e)
			require.NoError(t, err)
		}
		require.Equal(t, c.Sharing, cm.ID(), c.Name)
		shares := make([]Share, len(c.Dealt))
		for i, d := range c.Dealt {
			s, err := hex.DecodeString(d.S)
			require.NoError(t, err)
			tt, err := hex.DecodeString(d.T)
			require.NoError(t, err)
			b := append(append([]byte{0, 0, 0, byte(d.Index)}, s...), tt...)
			shares[i], err = ParseShare(b)
			require.NoError(t, err)
			require.NoError(t, cm.Check(shares[i]), "%s, index %d", c.Name, d.Index)
		}
		subsets(c.Shares, c.Threshold, func(s []int) {
			got, err := Combine(pick(shares, s), cm)
			require.NoErrorf(t, err, "%s, shares %v", c.Name, s)
			require.Equal(t, key, got)
		})
	}
}
