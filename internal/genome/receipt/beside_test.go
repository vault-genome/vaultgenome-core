// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package receipt

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// The end of a decision and a restore closed, kept beside a restore, read
// back whole, and a save leaves no temporary file beside them; saved
// again, each is replaced whole.
func TestDecisionEndAndClosed_KeptWhole(t *testing.T) {
	dir := t.TempDir()
	at := time.Date(2026, 12, 18, 5, 0, 0, 0, time.UTC)
	ends := filepath.Join(dir, "k.ends.json")
	require.NoError(t, SaveDecisionEnd(ends, DecisionEnd{KeyID: "k", EndsAt: at}))
	e, err := LoadDecisionEnd(ends)
	require.NoError(t, err)
	require.Equal(t, DecisionEnd{KeyID: "k", EndsAt: at}, e)
	require.NoError(t, SaveDecisionEnd(ends, DecisionEnd{KeyID: "k", EndsAt: at.Add(time.Hour)}))
	e, err = LoadDecisionEnd(ends)
	require.NoError(t, err)
	require.Equal(t, at.Add(time.Hour), e.EndsAt)

	closed := filepath.Join(dir, "k.closed.json")
	c := Closed{KeyID: "k", EndsAt: at, ClosedAt: at.Add(time.Second), Reason: "the move did not go on"}
	require.NoError(t, SaveClosed(closed, c))
	raw, err := os.ReadFile(closed)
	require.NoError(t, err)
	var back Closed
	require.NoError(t, json.Unmarshal(raw, &back))
	require.Equal(t, c, back)

	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, entries, 2, "no temporary file is left beside them")
}

// Neither is kept without what it names, nor where it cannot be written
// whole; and only the end of a decision, and nothing after it, reads as
// one.
func TestDecisionEndAndClosed_HeldToTheirForm(t *testing.T) {
	dir := t.TempDir()
	at := time.Now().UTC()
	for _, e := range []DecisionEnd{{EndsAt: at}, {KeyID: "k"}} {
		require.ErrorContains(t, SaveDecisionEnd(filepath.Join(dir, "e"), e), "names a key and a time")
	}
	for _, c := range []Closed{
		{EndsAt: at, ClosedAt: at, Reason: "r"},
		{KeyID: "k", ClosedAt: at, Reason: "r"},
		{KeyID: "k", EndsAt: at, Reason: "r"},
		{KeyID: "k", EndsAt: at, ClosedAt: at},
	} {
		require.ErrorContains(t, SaveClosed(filepath.Join(dir, "c"), c), "a restore closed names")
	}
	entries, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Empty(t, entries, "nothing is written for what is refused")
	require.ErrorContains(t, SaveDecisionEnd(filepath.Join(dir, "absent", "e"), DecisionEnd{KeyID: "k", EndsAt: at}), "receipt: save:")
	require.ErrorContains(t, SaveClosed(filepath.Join(dir, "absent", "c"), Closed{KeyID: "k", EndsAt: at, ClosedAt: at, Reason: "r"}), "receipt: save:")

	for name, body := range map[string]string{
		"no-key":        `{"ends_at":"2026-12-18T05:00:00Z"}`,
		"no-time":       `{"key_id":"k"}`,
		"unknown-field": `{"key_id":"k","ends_at":"2026-12-18T05:00:00Z","turn":4}`,
		"trailing-data": `{"key_id":"k","ends_at":"2026-12-18T05:00:00Z"} {}`,
		"not-json":      `not json`,
	} {
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, []byte(body), 0o600))
		_, err := LoadDecisionEnd(path)
		require.ErrorContains(t, err, "not the end of a decision", name)
	}
	_, err = LoadDecisionEnd(filepath.Join(dir, "absent.json"))
	require.ErrorIs(t, err, fs.ErrNotExist)
}
