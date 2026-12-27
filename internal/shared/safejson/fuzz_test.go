// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package safejson

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// tokens is how many there are in a JSON document.
func tokens(t *testing.T, raw []byte) (n int) {
	t.Helper()
	for dec := json.NewDecoder(bytes.NewReader(raw)); ; n++ {
		if _, err := dec.Token(); errors.Is(err, io.EOF) {
			return n
		} else if err != nil {
			t.Fatal(err)
		}
	}
}

// inside says whether is holds of a value or of anything in it.
func inside(v any, is func(any) bool) bool {
	if is(v) {
		return true
	}
	switch x := v.(type) {
	case []any:
		for _, w := range x {
			if inside(w, is) {
				return true
			}
		}
	case map[string]any:
		for _, w := range x {
			if inside(w, is) {
				return true
			}
		}
	}
	return false
}

// alike says whether v is an object with two names that are one but for case.
func alike(v any) bool {
	object, _ := v.(map[string]any)
	for a := range object {
		for b := range object {
			if a != b && strings.EqualFold(a, b) {
				return true
			}
		}
	}
	return false
}

// FuzzNamesAndLists: what a document's own text shows of names given twice
// and of long lists is what a decoder makes of it. The decoder drops the
// first of two values, so the document it gives, written again, is shorter.
func FuzzNamesAndLists(f *testing.F) {
	for _, raw := range []string{
		`{"serial": 1, "inner": {"kind": "a"}, "lists": [{"kind": "b"}, {"kind": "b"}]}`,
		`{"a": [1, 2, 3, 4], "a": 1}`, `{"a": {"b": 1, "B": 2}}`, `[[], [[1, 2], {"\u212a": 0, "k": 0}]]`,
		`{"a": "a", "b": ["a", "a", "a"]}`, `"\ud800"`, `{"": 0, "\u0000": 0}`, ` [ ] `, `7`, `{"a":1}{"a":2}`, `{"a"`,
	} {
		f.Add([]byte(raw))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		const most = 2
		twice, long := once(raw) != nil, Lists(raw, most) != nil
		var v any
		if json.Unmarshal(raw, &v) != nil {
			return
		}
		again, err := json.Marshal(v)
		require.NoError(t, err)
		require.Equal(t, tokens(t, raw) != tokens(t, again) || inside(v, alike), twice, "names")
		if holds := inside(v, func(v any) bool { l, _ := v.([]any); return len(l) > most }); !twice || holds {
			require.Equal(t, holds, long, "lists")
		}
	})
}

// FuzzStrict: what Strict takes, a decoder reads the same, and it is all of it.
func FuzzStrict(f *testing.F) {
	for _, raw := range []string{
		`{"serial": 7, "note": "n", "by_kind": {"x": ["1"]}, "inner": {"kind": "a"}, "lists": [{"kind": "b"}]}`,
		`{"SERIAL": 1}`, `{"serial": 1, "serila": 2}`, `{"serial": 1, "Serial": 2}`, `{"serial": 1} ]`, `null`, `{}`,
	} {
		f.Add([]byte(raw))
	}
	f.Fuzz(func(t *testing.T, raw []byte) {
		var d, loose doc
		if Strict(raw, &d) != nil {
			return
		}
		require.NoError(t, json.Unmarshal(raw, &loose))
		require.Equal(t, loose, d)
		require.NoError(t, once(raw))
	})
}
