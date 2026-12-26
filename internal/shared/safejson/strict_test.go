// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package safejson

import (
	"strings"
	"testing"
)

// A file a person writes says one thing, and all of it is read: a name the
// program does not have, a name given twice, though in another case, and
// anything after the document are refused, at any depth, and not passed over.
func TestStrict(t *testing.T) {
	for raw, want := range map[string]string{
		`{"serial": 1, "inner": {"kind": "a"}, "lists": [{"kind": "b"}, {"kind": "b"}], "by_kind": {"x": ["1"], "y": ["1"]}}`: "",
		`{}`:                                    "",
		" {\"serial\": 1}\n\n":                  "",
		`{"Serial": 1}`:                         "", // read as serial is: what it says is in force
		`{"serial": 1, "serila": 2}`:            `json: unknown field "serila"`,
		`{"serial": 1, "inner": {"knid": "a"}}`: `json: unknown field "knid"`,
		`{"serial": 1, "serial": 2}`:            `the name "serial" is given twice in one object`,
		`{"serial": 1, "Serial": 2}`:            `the name "Serial" is given twice in one object`,
		`{"serial": 1, "inner": {"kind": "a", "kind": "b"}}`:   `the name "kind" is given twice in one object`,
		`{"serial": 1, "lists": [{"kind": "b", "KIND": "c"}]}`: `the name "KIND" is given twice in one object`,
		`{"serial": 1, "by_kind": {"x": ["1"], "x": []}}`:      `the name "x" is given twice in one object`,
		`{"serial": 1} {"serial": 2}`:                          "there is more after the end of the document",
		`{"serial": 1}]`:                                       "there is more after the end of the document",
		`{"serial": "1"}`:                                      "cannot unmarshal string",
		`{"serial": 1`:                                         "unexpected EOF",
		``:                                                     "EOF",
	} {
		var d doc
		err := Strict([]byte(raw), &d)
		switch {
		case want == "" && err != nil:
			t.Errorf("%s: refused: %v", raw, err)
		case want != "" && (err == nil || !strings.Contains(err.Error(), want)):
			t.Errorf("%s: %v, want %q", raw, err, want)
		}
	}
	var d doc
	if err := Strict([]byte(`{"serial": 7, "note": "n", "by_kind": {"x": ["1"]}}`), &d); err != nil || d.Serial != 7 || d.Note != "n" || len(d.ByKind["x"]) != 1 {
		t.Errorf("read as %+v: %v", d, err)
	}
}
