// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build differential

package keyshare

import (
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// The second reader (tools/keyshare/reader.py: the standard library of
// Python, its own curve, its own hash to the curve, its own field) deals
// the sharings of the vectors file again from the written-down
// coefficients, and deals them anew as the file's re-dealings do, and
// must arrive at the same second generator, the same commitments, the
// same shares, the same sub-shares and the same keys as this package.
func TestDifferential_SecondReader(t *testing.T) {
	python, err := exec.LookPath("python3")
	if err != nil {
		t.Skip("python3 not on PATH")
	}
	root, err := filepath.Abs("../../..")
	require.NoError(t, err)
	_, err = os.Stat(filepath.Join(root, "go.mod"))
	require.NoError(t, err, "the repository root")
	reader := filepath.Join(root, "tools", "keyshare", "reader.py")
	vectors, err := filepath.Abs(vectorsFile)
	require.NoError(t, err)
	out, err := exec.Command(python, "-I", reader, "--vectors", vectors).CombinedOutput()
	t.Logf("second reader: %s", out)
	require.NoError(t, err, "the second reader does not agree")
	require.Contains(t, string(out), "OK: 6 cases and 6 re-dealings")
}
