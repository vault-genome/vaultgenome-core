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
// them — the commitments, the shares, the sharing's ID. And re-dealings
// of those sharings (ADR 0042, decision 8): who deals, the fresh
// coefficients of each dealer, and what follows — the dealings, the
// sub-shares, the commitments of the new sharing and its shares. This
// package must give exactly that from those coefficients, and the second
// reader (tools/keyshare/reader.py, in the differential test) must too.
//
// VG_KEYSHARE_WRITE_VECTORS=1 writes the file again from the fixed stream
// below; a change in it is a change of the format or of the arithmetic.
const vectorsFile = "testdata/vectors.json"

// vectorShare is a share, or a sub-share, by its index and its two
// values, and as its bytes are written (Share.Bytes, SubShare.Bytes): what
// the second reader encodes again and parses back (finding A1-9).
type vectorShare struct {
	Index uint32 `json:"index"`
	S     string `json:"s"`
	T     string `json:"t"`
	Bytes string `json:"bytes"`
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

// vectorDealing is one holder's dealing of its own share: the fresh
// coefficients of its two polynomials, the terms above the constant ones,
// the commitments to them, and the sub-share for each member.
type vectorDealing struct {
	Dealer uint32        `json:"dealer"`
	F      []string      `json:"f"`
	G      []string      `json:"g"`
	Fresh  []string      `json:"fresh"`
	ID     string        `json:"id"`
	Dealt  []vectorShare `json:"dealt"`
}

// vectorRedealing is one re-dealing of the sharing of the case named in
// Of: the new threshold and the indices of the new set, the dealings, the
// commitments of the new sharing, its ID, and each member's new share.
type vectorRedealing struct {
	Name        string          `json:"name"`
	Of          string          `json:"of"`
	Threshold   int             `json:"threshold"`
	Members     []uint32        `json:"members"`
	Dealings    []vectorDealing `json:"dealings"`
	Commitments []string        `json:"commitments"`
	Sharing     string          `json:"sharing"`
	Joined      []vectorShare   `json:"joined"`
}

type vectorsDoc struct {
	Scheme          string            `json:"scheme"`
	SecondGenerator string            `json:"second_generator"`
	Cases           []vectorCase      `json:"cases"`
	Redealings      []vectorRedealing `json:"redealings"`
}

func makeVectors(t *testing.T) vectorsDoc {
	t.Helper()
	f := scalars
	doc := vectorsDoc{Scheme: Scheme, SecondGenerator: hex.EncodeToString(pedersenHBytes)}
	type dealt struct {
		shares []Share
		cm     Commitments
	}
	byName := map[string]dealt{}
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
			vc.Dealt = append(vc.Dealt, vectorShare{Index: sh.Index, S: hex.EncodeToString(f.encode(sh.s)), T: hex.EncodeToString(f.encode(sh.t)), Bytes: hex.EncodeToString(sh.Bytes())})
		}
		doc.Cases = append(doc.Cases, vc)
		byName[c.name] = dealt{shares, cm}
	}
	for _, c := range []struct {
		name, of  string
		threshold int
		members   []uint32
		from      []uint32
	}{
		{"2 of 3, share 1 lost", "2 of 3", 2, []uint32{1, 2, 3}, []uint32{2, 3}},
		{"2 of 3, share 3 lost", "2 of 3", 2, []uint32{1, 2, 3}, []uint32{1, 2}},
		{"2 of 3, renewed by all three", "2 of 3", 2, []uint32{1, 2, 3}, []uint32{1, 2, 3}},
		{"3 of 5, share 2 lost, dealt by the four that stay", "3 of 5", 3, []uint32{1, 2, 3, 4, 5}, []uint32{1, 3, 4, 5}},
		{"3 of 5, share 2 lost, dealt by three", "3 of 5", 3, []uint32{1, 2, 3, 4, 5}, []uint32{1, 4, 5}},
		{"2 of 3 to 3 of 4 at other indices", "2 of 3", 3, []uint32{2, 5, 7, 11}, []uint32{1, 3}},
	} {
		base := byName[c.of]
		vr := vectorRedealing{Name: c.name, Of: c.of, Threshold: c.threshold, Members: c.members}
		var dealings []Dealing
		subs := map[uint32][]SubShare{}
		for _, d := range c.from {
			label := "redeal " + c.name + " dealer " + string(rune('0'+d))
			// the fresh coefficients, as Deal draws them from the same stream
			written := &stream{label: label}
			vd := vectorDealing{Dealer: d}
			fc, gc := []elem{base.shares[d-1].s}, []elem{base.shares[d-1].t}
			for j := 1; j < c.threshold; j++ {
				a, err := f.random(written)
				require.NoError(t, err)
				b, err := f.random(written)
				require.NoError(t, err)
				fc, gc = append(fc, a), append(gc, b)
				vd.F = append(vd.F, hex.EncodeToString(f.encode(a)))
				vd.G = append(vd.G, hex.EncodeToString(f.encode(b)))
			}
			dealtSubs, dealing, err := Deal(base.shares[d-1], base.cm, c.threshold, c.members, &stream{label: label})
			require.NoError(t, err)
			require.Equal(t, f.subShares(d, fc, gc, c.members), dealtSubs, "%s: Deal draws the coefficients written down", c.name)
			for _, e := range dealing.Fresh {
				vd.Fresh = append(vd.Fresh, hex.EncodeToString(e))
			}
			vd.ID = dealing.ID()
			for _, ss := range dealtSubs {
				vd.Dealt = append(vd.Dealt, vectorShare{Index: ss.Index, S: hex.EncodeToString(f.encode(ss.s)), T: hex.EncodeToString(f.encode(ss.t)), Bytes: hex.EncodeToString(ss.Bytes())})
				subs[ss.Index] = append(subs[ss.Index], ss)
			}
			vr.Dealings = append(vr.Dealings, vd)
			dealings = append(dealings, dealing)
		}
		cm, err := Redealt(base.cm, dealings)
		require.NoError(t, err)
		for _, e := range cm {
			vr.Commitments = append(vr.Commitments, hex.EncodeToString(e))
		}
		vr.Sharing = cm.ID()
		for _, j := range c.members {
			sh, joined, err := Join(base.cm, dealings, subs[j])
			require.NoError(t, err)
			require.Equal(t, cm, joined)
			vr.Joined = append(vr.Joined, vectorShare{Index: sh.Index, S: hex.EncodeToString(f.encode(sh.s)), T: hex.EncodeToString(f.encode(sh.t)), Bytes: hex.EncodeToString(sh.Bytes())})
		}
		doc.Redealings = append(doc.Redealings, vr)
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
			require.Equal(t, hex.EncodeToString(b), d.Bytes, "%s, index %d: the bytes of the share", c.Name, d.Index)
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

	// and the re-dealings as a reader meets them: the dealings and the
	// sub-shares from their encodings, through the public functions
	points := func(hexes []string) [][]byte {
		out := make([][]byte, len(hexes))
		for j, e := range hexes {
			var err error
			out[j], err = hex.DecodeString(e)
			require.NoError(t, err)
		}
		return out
	}
	cases := map[string]vectorCase{}
	for _, c := range doc.Cases {
		cases[c.Name] = c
	}
	require.Len(t, doc.Redealings, 6)
	for _, r := range doc.Redealings {
		base, ok := cases[r.Of]
		require.True(t, ok, r.Name)
		key, err := hex.DecodeString(base.Key)
		require.NoError(t, err)
		old := Commitments(points(base.Commitments))
		var dealings []Dealing
		subs := map[uint32][]SubShare{}
		for _, d := range r.Dealings {
			dealing := Dealing{Dealer: d.Dealer, Fresh: points(d.Fresh)}
			require.Equal(t, d.ID, dealing.ID(), "%s: the ID of the dealing of share %d", r.Name, d.Dealer)
			require.Len(t, d.Dealt, len(r.Members), r.Name)
			for i, v := range d.Dealt {
				require.Equal(t, r.Members[i], v.Index, r.Name)
				b := []byte{0, 0, 0, byte(d.Dealer), 0, 0, 0, byte(v.Index)}
				b = append(append(b, points([]string{v.S})[0]...), points([]string{v.T})[0]...)
				require.Equal(t, hex.EncodeToString(b), v.Bytes, "%s: the bytes of the sub-share of share %d for index %d", r.Name, d.Dealer, v.Index)
				ss, err := ParseSubShare(b)
				require.NoError(t, err)
				require.NoError(t, dealing.Check(old, ss), "%s, the sub-share of share %d for index %d", r.Name, d.Dealer, v.Index)
				subs[v.Index] = append(subs[v.Index], ss)
			}
			dealings = append(dealings, dealing)
		}
		cm, err := Redealt(old, dealings)
		require.NoError(t, err)
		require.Equal(t, Commitments(points(r.Commitments)), cm, r.Name)
		require.Equal(t, r.Sharing, cm.ID(), r.Name)
		require.Equal(t, old[0], cm[0], "%s: the first commitment is the old one", r.Name)
		require.Equal(t, r.Threshold, cm.Threshold(), r.Name)
		joined := make([]Share, len(r.Members))
		for i, j := range r.Members {
			sh, _, err := Join(old, dealings, subs[j])
			require.NoError(t, err)
			require.Equal(t, r.Joined[i].Index, sh.Index, r.Name)
			require.Equal(t, r.Joined[i].S, hex.EncodeToString(scalars.encode(sh.s)), "%s, index %d", r.Name, j)
			require.Equal(t, r.Joined[i].T, hex.EncodeToString(scalars.encode(sh.t)), "%s, index %d", r.Name, j)
			require.Equal(t, r.Joined[i].Bytes, hex.EncodeToString(sh.Bytes()), "%s, index %d", r.Name, j)
			joined[i] = sh
		}
		subsets(len(joined), r.Threshold, func(s []int) {
			got, err := Combine(pick(joined, s), cm)
			require.NoErrorf(t, err, "%s, new shares %v", r.Name, s)
			require.Equal(t, key, got)
		})
	}
}
