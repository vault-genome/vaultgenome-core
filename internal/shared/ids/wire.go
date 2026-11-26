// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package ids

import (
	"errors"
	"fmt"
	"unicode"
	"unicode/utf8"
)

// MaxWireLen bounds an ID that comes off the wire: what this project's
// generators make is a prefix and 32 hex digits, and an operator's is a
// name.
const MaxWireLen = 256

// CheckWire holds an ID that came off the wire to what an ID is here: 1 to
// MaxWireLen bytes of UTF-8 text with no control character. A document a
// peer sends is held to it before anything of it is kept or logged: an ID
// of any length, or one a log line or a record would carry as something
// else, is no ID (finding A8-6).
func CheckWire(v string) error {
	switch {
	case v == "":
		return errors.New("an empty ID")
	case len(v) > MaxWireLen:
		return fmt.Errorf("an ID of %d bytes; one is at most %d", len(v), MaxWireLen)
	case !utf8.ValidString(v):
		return errors.New("an ID that is not UTF-8")
	}
	for _, r := range v {
		if unicode.IsControl(r) {
			return errors.New("an ID with a control character")
		}
	}
	return nil
}
