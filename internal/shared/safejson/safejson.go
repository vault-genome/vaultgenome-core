// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

// Package safejson holds JSON that came from elsewhere to a bound before
// it is decoded.
//
// A list of things that say nothing is a few bytes each as it comes —
// {}, null, "" — and a whole value each once it is decoded: where a
// record's lists are of structures, some hundred times its length, and
// several times that again when a canonical form is made of what was
// decoded, as it is to check a signature. The bound on a record's length
// does not bound that work, and it is done for whoever sent the record,
// under nobody's signature. The length of its lists does bound it. It is
// held here, in one pass over the bytes that makes nothing of them, by the
// decoder's own reading of where a list begins and ends.
package safejson

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// ErrLongList says that a list in what came holds more things than its
// reader takes.
var ErrLongList = errors.New("a list holds more than its reader takes")

// Lists holds every list of the JSON value raw begins with — at any depth
// — to most things. Its error wraps ErrLongList, for the first list that
// holds more. Bytes that are no JSON are not for it to refuse: their
// decoder does, with its own word for what is wrong with them.
func Lists(raw []byte, most int) error {
	dec := json.NewDecoder(bytes.NewReader(raw))
	var open []int // the things in each list that is open; -1 for an object
	for {
		t, err := dec.Token()
		if err != nil {
			return nil
		}
		d, delim := t.(json.Delim)
		if in := len(open) - 1; in >= 0 && open[in] >= 0 && (!delim || d == '[' || d == '{') {
			// A thing begins in a list.
			if open[in]++; open[in] > most {
				return fmt.Errorf("%w: more than %d", ErrLongList, most)
			}
		}
		switch {
		case delim && d == '[':
			open = append(open, 0)
		case delim && d == '{':
			open = append(open, -1)
		case delim:
			open = open[:len(open)-1]
		}
		if len(open) == 0 {
			return nil // the value has ended: a decoder reads no further
		}
	}
}

// Ended says whether dec has read all there was: nothing but white space
// follows the value it decoded. Decoder.More says less — it is false
// before a ']' and before a '}' —, so that a document with one of them
// after it passed for the document alone.
func Ended(dec *json.Decoder) bool {
	_, err := dec.Token()
	return errors.Is(err, io.EOF)
}
