// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package errors

import (
	"regexp"
	"strings"
)

// reworded is an error in whose text something is called otherwise. What it is
// made of says it as it did.
type reworded struct {
	error
	words func(string) string
}

func (e *reworded) Error() string { return e.words(e.error.Error()) }
func (e *reworded) Unwrap() error { return e.error }

// Unnumbered is err, in whose text each file or directory that os.CreateTemp or
// os.MkdirTemp made after pattern is called by the pattern, whoever wrote those
// words: its number tells nobody anything, and whoever says once what stands in
// the way (trouble.Said) would have another reason at each try. It is nil where
// err is.
func Unnumbered(err error, pattern string) error {
	if err == nil {
		return nil
	}
	star := strings.LastIndex(pattern, "*")
	numbered := regexp.MustCompile(regexp.QuoteMeta(pattern[:star]) + "[0-9]+" + regexp.QuoteMeta(pattern[star+1:]))
	return &reworded{err, func(said string) string { return numbered.ReplaceAllLiteralString(said, pattern) }}
}
