// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package errors

import "strings"

// Brief is said in no more than limit bytes. How an error begins says what was
// done, and how it ends why that came to nothing: what is too long goes from
// between them, and no character is cut in two.
func Brief(said string, limit int) string {
	if len(said) <= limit {
		return said
	}
	const gone = " … "
	end := limit / 3
	return strings.ToValidUTF8(said[:limit-len(gone)-end], "") + gone + strings.ToValidUTF8(said[len(said)-end:], "")
}
