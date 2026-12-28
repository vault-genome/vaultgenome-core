// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package restorer

import (
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/genome/restore"
)

// What a destination gives of a restore names no path of its host's: the
// bundle by its file name, the restored tree by the restore, and what the
// after-restore command came to by how it ended — its words carry the
// paths it was given and its own. The record keeps them as they were.
func TestRecord_OnTheWireNamesNoPathOfTheHost(t *testing.T) {
	rec := Record{KeyID: "genome-k", Bundle: "/var/lib/vg/bundles/ab12.genome",
		Result: &restore.Result{Target: "/var/lib/vg/restores/genome-k", Files: 3},
		Error:  "restore: the restore directory/genome-k: no space left on device"}
	for name, c := range map[string]struct {
		after *AfterRestoreResult
		says  string
	}{
		"a command that did not start": {&AfterRestoreResult{ExitCode: -1, Error: "fork/exec /opt/serve/bin/start: no such file or directory"},
			"the command did not start, or was ended by a signal"},
		"a command that failed": {&AfterRestoreResult{ExitCode: 3, Error: "exit status 3: could not read /var/lib/vg/restores/genome-k/weights.bin"},
			"the command exited with code 3"},
		"a command out of time": {&AfterRestoreResult{ExitCode: -1, Error: "ran out of time after 30s: loading /var/lib/vg/restores/genome-k"},
			"ran out of time after 30s"},
	} {
		in := rec
		in.AfterRestore = c.after
		kept := *c.after
		out := in.onTheWire()
		require.Equal(t, "ab12.genome", out.Bundle, name)
		require.Equal(t, "genome-k", out.Result.Target, name)
		require.Equal(t, 3, out.Result.Files, name)
		require.Equal(t, rec.Error, out.Error, name)
		require.Equal(t, c.says, out.AfterRestore.Error, name)
		require.Equal(t, c.after.ExitCode, out.AfterRestore.ExitCode, name)
		// The record given is as it was.
		require.Equal(t, "/var/lib/vg/bundles/ab12.genome", in.Bundle, name)
		require.Equal(t, "/var/lib/vg/restores/genome-k", in.Result.Target, name)
		require.Equal(t, kept, *in.AfterRestore, name)
	}
	// A record of nothing yet gives nothing more.
	require.Equal(t, Record{KeyID: "genome-k", State: StateWaiting}, Record{KeyID: "genome-k", State: StateWaiting}.onTheWire())
}
