// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package sentinel

import (
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"
)

// A FIFO put in the place of an outbox file does not hold its reader
// until something writes to it: the read is refused at once, for what it
// opened is not a regular file (finding A8-8).
func TestAFIFOInTheHeartbeatsPlaceDoesNotHoldTheReader(t *testing.T) {
	dir := t.TempDir()
	must(t, syscall.Mkfifo(filepath.Join(dir, HeartbeatFile), 0o600))
	read := make(chan error, 1)
	go func() {
		_, err := ReadPublicFile(dir, HeartbeatFile)
		read <- err
	}()
	select {
	case err := <-read:
		if err == nil || !strings.Contains(err.Error(), "heartbeat.json is not a regular file") {
			t.Fatalf("a FIFO in the heartbeat's place: %v", err)
		}
	case <-time.After(5 * time.Second):
		// Something to write to the FIFO lets the read go, so that the test
		// leaves nothing waiting behind it.
		if w, err := os.OpenFile(filepath.Join(dir, HeartbeatFile), os.O_WRONLY, 0); err == nil {
			_ = w.Close()
		}
		t.Fatal("the read of a FIFO in the heartbeat's place waited for something to write to it")
	}
}
