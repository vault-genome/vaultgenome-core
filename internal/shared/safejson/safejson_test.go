// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package safejson

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func list(unit string, n int) string {
	if n == 0 {
		return "[]"
	}
	return "[" + strings.Repeat(unit+",", n-1) + unit + "]"
}

// A list is counted as a decoder reads it, at any depth, and nothing else
// is: the members of an object, what stands in a string, and what comes
// after the value.
func TestLists(t *testing.T) {
	const most = 16
	for name, raw := range map[string]string{
		"a list as long as one may be":    list(`{}`, most),
		"of numbers":                      list(`1`, most),
		"of nothing":                      list(`null`, most),
		"of lists as long":                list(list(`""`, most), most),
		"in an object, and in its list":   `{"a":` + list(`null`, most) + `,"b":` + list(`{"c":`+list(`1`, most)+`}`, 2) + `,"d":[]}`,
		"an object of more members":       `{` + strings.Repeat(`"k":[],`, 2*most) + `"k":1}`,
		"a string of more":                `["` + strings.Repeat(`[1,`, 2*most) + `"]`,
		"a name of more":                  `{"` + strings.Repeat(`[1,`, 2*most) + `":[1]}`,
		"with spaces":                     " [ 1 ,\n\t2 ] ",
		"an empty list":                   `[]`,
		"a number":                        `7`,
		"a string":                        `"a"`,
		"null":                            `null`,
		"a longer list after the value":   `{"a":[1]} ` + list(`1`, most+1),
		"a longer list after a number":    `7 ` + list(`1`, most+1),
		"what is no JSON":                 `[1,2,}`,
		"what is no JSON, before a list":  `{"a" 1,"b":` + list(`1`, most+1) + `}`,
		"a list that closes as an object": `[1,2}`,
		"no bytes":                        ``,
	} {
		require.NoError(t, Lists([]byte(raw), most), name)
	}
	for name, raw := range map[string]string{
		"a list of one more":         list(`{}`, most+1),
		"of nothing":                 list(`null`, most+1),
		"of empty strings":           list(`""`, most+1),
		"of lists":                   list(`[]`, most+1),
		"in a list, after another":   `[[1],` + list(`1`, most+1) + `]`,
		"in an object in a list":     `[{"a":{"b":` + list(`""`, most+1) + `}}]`,
		"the last of as many as fit": `[` + strings.Repeat(list(`1`, most)+`,`, most-1) + list(`1`, most+1) + `]`,
		"before what is no JSON":     `{"a":` + list(`1`, most+1) + `]]`,
		"that does not end":          `[` + strings.Repeat(`1,`, most+1),
		"a member said twice":        `{"a":[1],"a":` + list(`1`, most+1) + `}`,
		"a great list":               list(`{}`, 1<<20),
	} {
		err := Lists([]byte(raw), most)
		require.ErrorIs(t, err, ErrLongList, name)
		require.EqualError(t, err, "a list holds more than its reader takes: more than 16", name)
	}
	require.NoError(t, Lists([]byte(`[]`), 0))
	require.ErrorIs(t, Lists([]byte(`[1]`), 0), ErrLongList)
}

// What it lets through is what a decoder then decodes with no more things
// in a list than the bound: the count is the decoder's.
func TestLists_CountsAsTheDecoderDoes(t *testing.T) {
	const most = 8
	type inner struct {
		C []int `json:"c"`
	}
	type outer struct {
		A []inner  `json:"a"`
		B [][]byte `json:"b"`
	}
	longest := func(o outer) int {
		n := max(len(o.A), len(o.B))
		for _, in := range o.A {
			n = max(n, len(in.C))
		}
		return n
	}
	for a := 0; a <= most+1; a += 3 {
		for b := 0; b <= most+1; b += 4 {
			for c := 0; c <= most+1; c++ {
				raw := `{"a":` + list(`{"c":`+list(`1`, c)+`}`, a) + `,"b":` + list(`""`, b) + `}`
				var o outer
				require.NoError(t, json.Unmarshal([]byte(raw), &o))
				err := Lists([]byte(raw), most)
				if longest(o) > most {
					require.ErrorIs(t, err, ErrLongList, raw)
				} else {
					require.NoError(t, err, raw)
				}
			}
		}
	}
}

// A decoder has ended when nothing but white space follows the value it
// decoded: not before a bracket or a brace that closes nothing, which
// Decoder.More takes for the end.
func TestEnded(t *testing.T) {
	for raw, ended := range map[string]bool{
		`{"a":1}`:             true,
		`{"a":1}` + "\n":      true,
		`{"a":1} ` + "\t\r\n": true,
		`[1]`:                 true,
		`7`:                   true,
		`{"a":1}}`:            false,
		`{"a":1}]`:            false,
		`{"a":1} }`:           false,
		`{"a":1}` + "\n]":     false,
		`{"a":1}{}`:           false,
		`{"a":1} 1`:           false,
		`{"a":1},`:            false,
		`{"a":1}:`:            false,
		`{"a":1}x`:            false,
		`[1]]`:                false,
		`7 }`:                 false,
	} {
		dec := json.NewDecoder(strings.NewReader(raw))
		var v any
		require.NoError(t, dec.Decode(&v), "%q", raw)
		require.Equal(t, ended, Ended(dec), "%q", raw)
	}
	// What Decoder.More says where a brace or a bracket follows the value:
	// no more.
	for _, raw := range []string{`{"a":1}}`, `{"a":1}]`, `[1]]`} {
		dec := json.NewDecoder(strings.NewReader(raw))
		var v any
		require.NoError(t, dec.Decode(&v), "%q", raw)
		require.False(t, dec.More(), "%q", raw)
		require.False(t, Ended(dec), "%q", raw)
	}
}
