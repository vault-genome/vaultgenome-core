// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package safejson

import (
	"encoding/json"
	"strings"
	"testing"
)

type inner struct {
	Kind string `json:"kind"`
}

type doc struct {
	Serial uint64              `json:"serial"`
	Note   string              `json:"note,omitempty"`
	Inner  *inner              `json:"inner,omitempty"`
	Lists  []inner             `json:"lists,omitempty"`
	ByKind map[string][]string `json:"by_kind,omitempty"`
}

// A document reads the same to every reader: no name twice in an object,
// nor twice but for case, at any depth; no name a field took only by
// folding its case; an empty value where the struct gives none is as
// written by many a writer.
func TestExact(t *testing.T) {
	for raw, want := range map[string]string{
		`{"serial": 1, "inner": {"kind": "a"}, "lists": [{"kind": "b"}], "by_kind": {"x": ["1"], "X2": []}}`: "",
		`{"serial": 1, "note": "", "inner": null, "lists": [], "by_kind": {}}`:                               "",
		`{"serial": 1, "serial": 1}`:                           `the name "serial" is given twice in one object`,
		`{"serial": 1, "SERIAL": 1}`:                           `the name "SERIAL" is given twice in one object`,
		`{"serial": 1, "inner": {"kind": "a", "Kind": "a"}}`:   `the name "Kind" is given twice in one object`,
		`{"serial": 1, "lists": [{"kind": "b", "kind": "c"}]}`: `the name "kind" is given twice in one object`,
		`{"serial": 1, "by_kind": {"x": [], "x": ["1"]}}`:      `the name "x" is given twice in one object`,
		`{"Serial": 1}`:                           `the name "Serial" in the document is no field's as it is written`,
		`{"serial": 1, "inner": {"KIND": "a"}}`:   `the name "KIND" in "inner" is no field's as it is written`,
		`{"serial": 1, "lists": [{"Kind": "b"}]}`: `the name "Kind" in "lists" is no field's as it is written`,
		`{"serial": 1, "ſerial": 2}`:              `the name "ſerial" is given twice in one object`,
	} {
		var d doc
		if err := json.Unmarshal([]byte(raw), &d); err != nil {
			t.Fatalf("%s: %v", raw, err)
		}
		err := Exact([]byte(raw), d)
		switch {
		case want == "" && err != nil:
			t.Errorf("%s: refused: %v", raw, err)
		case want != "" && (err == nil || !strings.Contains(err.Error(), want)):
			t.Errorf("%s: %v, want %q", raw, err, want)
		}
	}
}
