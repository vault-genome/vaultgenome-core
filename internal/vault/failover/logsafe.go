// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package failover

import "strings"

// logSafe keeps a value another machine gave on one log line: a carriage
// return or a newline inside it would otherwise let whoever sent it forge
// a record in this machine's log (CodeQL go/log-injection).
func logSafe(s string) string {
	return strings.NewReplacer("\n", " ", "\r", " ").Replace(s)
}
