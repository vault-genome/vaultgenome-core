// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package sentinel

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A file of an outbox is read as the file at its name, and nothing else
// (readBounded): a link put in its place — to a file of the host the
// outbox has no business with — is not followed, and nothing of that file
// is read, nor served to whoever asks for the outbox's files (finding
// A8-8). A file past its bound is refused, and so is one that grows past
// it as it is read.
func TestAnOutboxFileIsReadAsTheFileAtItsName(t *testing.T) {
	dir := t.TempDir()
	secret := filepath.Join(t.TempDir(), "the-host's-own")
	must(t, os.WriteFile(secret, []byte("a secret of the host"), 0o600))
	heartbeat := filepath.Join(dir, HeartbeatFile)
	must(t, os.Symlink(secret, heartbeat))
	raw, err := ReadPublicFile(dir, HeartbeatFile)
	if err == nil || bytes.Contains(raw, []byte("a secret of the host")) || !strings.Contains(err.Error(), "heartbeat.json is not a regular file") {
		t.Fatalf("a link in the heartbeat's place: %q, %v", raw, err)
	}

	must(t, os.Remove(heartbeat))
	must(t, os.WriteFile(heartbeat, bytes.Repeat([]byte(" "), maxRecordBytes+1), 0o600))
	if raw, err := ReadPublicFile(dir, HeartbeatFile); err == nil || len(raw) != 0 || !strings.Contains(err.Error(), fmt.Sprintf("heartbeat.json is %d bytes, over %d", maxRecordBytes+1, maxRecordBytes)) {
		t.Fatalf("a heartbeat past its bound: %d bytes, %v", len(raw), err)
	}

	must(t, os.WriteFile(heartbeat, []byte(`{"heartbeat":"small when opened"}`), 0o600))
	t.Cleanup(func() { beforeRead = nil })
	beforeRead = func(path string) {
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_APPEND, 0)
		must(t, err)
		_, err = f.Write(bytes.Repeat([]byte(" "), maxRecordBytes))
		must(t, err)
		must(t, f.Close())
	}
	if raw, err := ReadPublicFile(dir, HeartbeatFile); err == nil || len(raw) > maxRecordBytes || !strings.Contains(err.Error(), "grew over") {
		t.Fatalf("a heartbeat that grew past its bound as it was read: %d bytes, %v", len(raw), err)
	}

	beforeRead = nil
	must(t, os.WriteFile(heartbeat, []byte(`{"heartbeat":"as it is"}`), 0o600))
	raw, err = ReadPublicFile(dir, HeartbeatFile)
	must(t, err)
	if string(raw) != `{"heartbeat":"as it is"}` {
		t.Fatalf("the heartbeat as it is: %q", raw)
	}
}

// A file its writer puts in its place — written beside it and renamed
// into place, as writeAtomic does — while a reader reads it is read whole,
// the old or the new, as the writer promises, and is never refused: the
// sentinel's heartbeat is put in its place so every few seconds, and a
// reader that took the rename for a file put in another's place would
// take it for no word of the sentinel's (A8-8 as first built did).
func TestAFileRenamedIntoItsPlaceAsItIsReadIsReadWhole(t *testing.T) {
	dir := t.TempDir()
	old, renewed := []byte(`{"heartbeat":"the old"}`), []byte(`{"heartbeat":"the new"}`)
	must(t, os.WriteFile(filepath.Join(dir, HeartbeatFile), old, 0o600))
	stop, done := make(chan struct{}), make(chan error, 1)
	go func() {
		for i := 0; ; i++ {
			select {
			case <-stop:
				done <- nil
				return
			default:
			}
			beside := filepath.Join(dir, ".heartbeat.next")
			data := old
			if i%2 == 1 {
				data = renewed
			}
			if err := os.WriteFile(beside, data, 0o600); err != nil {
				done <- err
				return
			}
			if err := os.Rename(beside, filepath.Join(dir, HeartbeatFile)); err != nil {
				done <- err
				return
			}
		}
	}()
	refused, reads := 0, 20000
	var first error
	for range reads {
		raw, err := ReadPublicFile(dir, HeartbeatFile)
		switch {
		case err != nil:
			if refused++; first == nil {
				first = err
			}
		case !bytes.Equal(raw, old) && !bytes.Equal(raw, renewed):
			close(stop)
			<-done
			t.Fatalf("a read gave neither the old file nor the new: %q", raw)
		}
	}
	close(stop)
	must(t, <-done)
	if refused > 0 {
		t.Fatalf("%d reads of %d refused a file its writer put in its place, the first: %v", refused, reads, first)
	}
}
