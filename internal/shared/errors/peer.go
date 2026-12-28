// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package errors

import (
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// aside is an error with words after it that are for this host alone.
type aside struct {
	error
	words string
}

func (e *aside) Error() string { return e.error.Error() + e.words }
func (e *aside) Unwrap() error { return e.error }

// Aside is err with words after it that are for this host alone: where it keeps
// a document, say, and why that one is not taken. They stand in its text, for
// this host's log and its records. ForPeer leaves them out.
func Aside(err error, words string) error { return &aside{err, words} }

// place is a file or a directory of this host, and what whoever is at the other
// end is told that it is: its last word where that is empty.
type place struct{ at, is string }

// placed is an error in whose words these places may stand.
type placed struct {
	error
	places []place
}

func (e *placed) Unwrap() error { return e.error }

// Naming is err, whose words may name files of this host with a blank in their
// names, which ForPeer does not know by their form: another program wrote them,
// say. words are the files, or what that program was told in its command and in
// its environment.
func Naming(err error, words ...string) error {
	var places []place
	for _, word := range words {
		if _, value, ok := strings.Cut(word, "="); ok {
			word = value
		}
		for _, file := range filepath.SplitList(word) {
			places = append(places, place{at: file})
		}
	}
	return &placed{err, places}
}

// Calling is err, in whose words ForPeer calls these directories of this host
// (the keys) by what they are, and says what lies below one.
func Calling(err error, dirs map[string]string) error {
	var places []place
	for at, is := range dirs {
		places = append(places, place{at, is})
	}
	return &placed{err, places}
}

// ForPeer is what a machine says of err to whoever is at the other end. It is
// err's text without the words that are for this host alone (Aside), and each
// file of this host stands in it by its last word, without where it is: whatever
// begins at the root, and is not the rest of a word, is one, whoever wrote it.
//
// An error that is made of others, and does not unwrap to them, names them by a
// method Parts() []error.
func ForPeer(err error) string {
	said := err.Error()
	var places []place
	as := func(words string) string { return words } // how they stand in said
	each(err, func(err error) {
		switch e := err.(type) { //nolint:errorlint // each of the tree is looked at
		case *reworded:
			outer := as
			as = func(words string) string { return outer(e.words(words)) }
		case *aside:
			said = strings.ReplaceAll(said, as(e.words), "")
		case *placed:
			places = append(places, e.places...)
		case *fs.PathError:
			places = append(places, place{at: e.Path})
		case *os.LinkError:
			places = append(places, place{at: e.Old}, place{at: e.New})
		}
	})
	for i := range places {
		places[i].at = filepath.Clean(as(places[i].at))
	}
	slices.SortFunc(places, func(a, b place) int { return len(b.at) - len(a.at) }) // of two, the one within the other

	var told strings.Builder
	from := 0
	for at := 0; at < len(said); at++ {
		if said[at] != '/' {
			continue
		}
		end, is := fileAt(said, at, places)
		told.WriteString(said[from:at] + is)
		from, at = end, end
	}
	return told.String() + said[from:]
}

// fileAt is where the name of a file ends that begins with the slash at said[at],
// and what is told in its place; at itself where none begins there.
func fileAt(said string, at int, places []place) (end int, is string) {
	if within(said[:at]) {
		return at, ""
	}
	before, _ := utf8.DecodeLastRuneInString(said[:at])
	rest := said[at:]
	name := strings.TrimLeft(rest, "/")
	next, _ := utf8.DecodeRuneInString(name)
	switch {
	case name == "", ends(next): // the root itself
		return at, ""
	case before == ':' && len(rest)-len(name) == 2: // https://host
		return at, ""
	}
	n := -1
	if strings.ContainsRune("\"'`", before) { // in quotes a name may have a blank in it
		n = strings.IndexFunc(rest, func(r rune) bool { return r == before || r == '\n' })
	}
	if n < 0 || rest[n] == '\n' {
		known := 0
		for _, p := range places {
			if isAt(rest, p.at) {
				known = len(p.at)
				break
			}
		}
		if n = strings.IndexFunc(rest[known:], ends); n < 0 {
			n = len(rest) - known
		}
		n += known
	}
	file := filepath.Clean(rest[:n])
	for _, p := range places {
		if p.is != "" && isAt(file, p.at) {
			return at + n, p.is + file[len(p.at):]
		}
	}
	return at + n, filepath.Base(file)
}

// isAt reports whether what said begins with is that file, or lies below it.
func isAt(said, file string) bool {
	below, ok := strings.CutPrefix(said, file)
	next, _ := utf8.DecodeRuneInString(below)
	return ok && (below == "" || next == '/' || ends(next))
}

// within reports whether a slash after these words goes on with the last of them, as
// it does in a/b, in ./b and after the host in an address. It does not where that
// word is a flag of a program (-I/opt/x) or its sign for a file (@/opt/x), nor
// after a bracket ([door]/opt/x) but that of an address ([::1]/x).
//
// It looks back no further than to the slash before, or as far as an address goes:
// whoever is at the other end may have written these words, and as many as they liked.
func within(said string) bool {
	head := strings.TrimRightFunc(said, func(r rune) bool { return r != '/' && r != '=' && !ends(r) })
	if word := said[len(head):]; !strings.HasSuffix(head, "/") && (word == "@" || flag(word)) {
		return false
	}
	last, _ := utf8.DecodeLastRuneInString(said)
	if last == ']' {
		host := said[max(0, len(said)-64):]
		return strings.HasSuffix(host[:max(0, strings.LastIndexByte(host, '['))], "//")
	}
	return unicode.IsLetter(last) || unicode.IsDigit(last) || strings.ContainsRune("._-~+%@*/)}", last)
}

// flag reports whether that word is a flag of a program that a file may be joined to:
// a dash or two, and a name. One is none that a path from elsewhere is joined to
// (-I../x, -I~/x, -I*/x).
func flag(word string) bool {
	name := strings.TrimLeft(word, "-")
	first, _ := utf8.DecodeRuneInString(name)
	return name != word && unicode.IsLetter(first) && !strings.ContainsAny(name, ".~+*")
}

// ends reports whether the name of a file ends before r, where it is in no quotes.
func ends(r rune) bool { return unicode.IsSpace(r) || strings.ContainsRune("\"'`,;:()[]{}<>|", r) }

// each goes through err and what it is made of.
func each(err error, look func(error)) {
	look(err)
	switch e := err.(type) { //nolint:errorlint // each of the tree is looked at
	case interface{ Unwrap() error }:
		each(e.Unwrap(), look)
	case interface{ Unwrap() []error }:
		for _, err := range e.Unwrap() {
			each(err, look)
		}
	case interface{ Parts() []error }:
		for _, err := range e.Parts() {
			each(err, look)
		}
	}
}
