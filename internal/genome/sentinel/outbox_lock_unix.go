// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package sentinel

import (
	"errors"
	"fmt"
	"os"
	"syscall"
	"time"
)

// outboxLockWait is how long a sentinel that is started waits for its
// outbox to be free of the one that ran there before it: a service manager
// may start the next while the last is writing its last heartbeat.
var outboxLockWait = 10 * time.Second

// lockOutbox takes the outbox for this sentinel's run: an exclusive lock on
// the directory itself (flock), which the system lets go when the run ends
// or the process does, however it ends. Another sentinel that holds it is
// waited for no longer than wait.
func lockOutbox(dir string, wait time.Duration) (func(), error) {
	d, err := os.Open(dir)
	if err != nil {
		return nil, fmt.Errorf("sentinel: %s cannot be taken for this run: %w", dir, err)
	}
	fd := int(d.Fd())
	until := time.After(wait)
	every := time.NewTicker(50 * time.Millisecond)
	defer every.Stop()
	for {
		err = syscall.Flock(fd, syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() { _ = syscall.Flock(fd, syscall.LOCK_UN); _ = d.Close() }, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) {
			_ = d.Close()
			return nil, fmt.Errorf("sentinel: %s cannot be taken for this run: %w", dir, err)
		}
		select {
		case <-until:
			_ = d.Close()
			return nil, fmt.Errorf("sentinel: another sentinel runs in %s: two in one outbox would write over each other's records. Stop it, or give this one an outbox of its own", dir)
		case <-every.C:
		}
	}
}
