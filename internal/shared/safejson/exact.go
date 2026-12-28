// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package safejson

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"unicode"
)

// Exact holds the JSON value raw begins with to what v, decoded from it
// already, reads of it, so that it reads the same to every reader. A name
// is given once in an object, and not twice but for the case of its
// letters: a decoder takes the last of two, another reader the first, and
// a decoder into a struct folds case where a name matches a field. And no
// name that says something is one that v, encoded again, does not give:
// a struct field took it only by folding its letters, and a reader that
// matches names exactly reads that field as not there. A name whose value
// says nothing — null, false, 0, "", [], {} — may be given where v gives
// none: many a writer leaves an empty field out, many writes it.
//
// It is for a document whose signature is over what was decoded of it:
// the signature holds the meaning, and Exact holds the file to showing
// that meaning, and no other, to whoever reads it.
func Exact(raw []byte, v any) error {
	if err := once(raw); err != nil {
		return err
	}
	var as, again any
	if err := json.Unmarshal(raw, &as); err != nil {
		return err
	}
	re, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if err := json.Unmarshal(re, &again); err != nil {
		return err
	}
	return given(as, again, "the document")
}

// once refuses an object of raw that gives a name twice, or twice but for
// the case of its letters.
func once(raw []byte) error {
	type frame struct {
		object, key bool
		seen        map[string]bool
	}
	var stack []frame
	dec := json.NewDecoder(bytes.NewReader(raw))
	for {
		t, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return nil // bytes that are no JSON are their decoder's to refuse
		}
		top := len(stack) - 1
		d, delim := t.(json.Delim)
		if name, ok := t.(string); ok && !delim && top >= 0 && stack[top].object && stack[top].key {
			if stack[top].seen[folded(name)] {
				return fmt.Errorf("the name %q is given twice in one object", name)
			}
			stack[top].seen[folded(name)] = true
			stack[top].key = false
			continue
		}
		switch {
		case delim && d == '{':
			stack = append(stack, frame{object: true, key: true, seen: map[string]bool{}})
		case delim && d == '[':
			stack = append(stack, frame{})
		case delim:
			stack = stack[:len(stack)-1]
			if top = len(stack) - 1; top >= 0 && stack[top].object {
				stack[top].key = true
			}
		case top >= 0 && stack[top].object:
			stack[top].key = true
		}
		if len(stack) == 0 {
			return nil // the value has ended: a decoder reads no further
		}
	}
}

// folded is s with every letter as the least of its case: two names that
// are equal but for case are folded alike, as strings.EqualFold has them.
func folded(s string) string {
	var b strings.Builder
	for _, r := range s {
		least := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			least = min(least, f)
		}
		b.WriteRune(least)
	}
	return b.String()
}

// given refuses a name of as, that says something, that again does not
// give at the same place.
func given(as, again any, at string) error {
	switch a := as.(type) {
	case map[string]any:
		g, _ := again.(map[string]any)
		for name, v := range a {
			w, ok := g[name]
			switch {
			case !ok && !empty(v):
				return fmt.Errorf("the name %q in %s is no field's as it is written", name, at)
			case ok:
				if err := given(v, w, fmt.Sprintf("%q", name)); err != nil {
					return err
				}
			}
		}
	case []any:
		g, _ := again.([]any)
		for i, v := range a {
			if i < len(g) {
				if err := given(v, g[i], at); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// empty says whether a decoded value says nothing.
func empty(v any) bool {
	switch x := v.(type) {
	case nil:
		return true
	case bool:
		return !x
	case float64:
		return x == 0
	case string:
		return x == ""
	case []any:
		return len(x) == 0
	case map[string]any:
		return len(x) == 0
	}
	return false
}
