// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build !unix

package sentinel

import (
	"fmt"
	"time"
)

var outboxLockWait = 10 * time.Second

// lockOutbox says, on a system where no sentinel watches, that this one
// does not run: an outbox is taken for a run by a lock the system keeps
// (outbox_lock_unix.go), and there is none here.
func lockOutbox(dir string, _ time.Duration) (func(), error) {
	return nil, fmt.Errorf("sentinel: %s is not taken for a run on this system: a sentinel runs on Linux", dir)
}
