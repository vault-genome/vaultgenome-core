// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package errors

import (
	"strings"
	"unicode"
)

// lastWords is how many bytes of what another program wrote stand in an error,
// and keptWords how many are kept to find where a line of them begins.
const (
	lastWords = 400
	keptWords = 2000
)

// LastWords keeps the end of what another program writes, for the text of an
// error: it says there why it failed, however much it wrote before. The zero
// value is one that wrote nothing.
type LastWords struct {
	end  []byte
	more bool // there was more before it
}

// Write implements io.Writer.
func (w *LastWords) Write(p []byte) (int, error) {
	w.end = append(w.end, p...)
	if over := len(w.end) - keptWords; over > 0 {
		w.end, w.more = append(w.end[:0], w.end[over:]...), true
	}
	return len(p), nil
}

// String is the last lines that fit in lastWords, or the last alone where it is
// longer. It begins where a line does: ForPeer would not know the name of a file
// that is cut in two for one, and there may be a blank in it. A line longer than
// what is kept begins at a blank.
func (w *LastWords) String() string {
	end := strings.TrimRightFunc(string(w.end), unicode.IsSpace)
	from := 0 // or the end of the line before the first that stands there
	if w.more || len(end) > lastWords {
		cut := max(0, len(end)-lastWords-1) // a line that begins after this one fits
		first, last := strings.IndexAny(end[cut:], "\r\n"), strings.LastIndexAny(end[:cut], "\r\n")
		switch {
		case first >= 0:
			from = cut + first
		case last >= 0:
			from = last
		case w.more:
			if from = strings.IndexFunc(end, unicode.IsSpace); from < 0 { // it is all one word
				from = len(end)
			}
		}
	}
	said := strings.TrimSpace(end[from:])
	if from > 0 || w.more {
		return "…" + said
	}
	return said
}
