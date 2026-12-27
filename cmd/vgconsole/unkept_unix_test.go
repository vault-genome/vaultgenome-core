// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

//go:build unix

package main

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

// A key that this computer does not keep is none to come to a server with:
// the person would be let in once.
func TestNewApp_AKeyThatIsNotKept(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	require.NoError(t, os.Mkdir(filepath.Join(dir, "servers"), 0o700))
	require.NoError(t, os.Chmod(dir, 0o500))
	_, err := newApp(dir)
	require.NoError(t, os.Chmod(dir, 0o700))
	require.ErrorIs(t, err, fs.ErrPermission)
}

// What was found wrong with a journal while this computer's disk took nothing
// is written down once it does, though it is found no more: whoever looks at the
// server next knows of it.
func TestAWrongJournalIsNotedLater(t *testing.T) {
	t.Parallel()
	p, s, x := scripted(t, t.TempDir(), false)
	x.journal.adds(t, 7, "stop_set")
	p.overview("")
	was := x.journal
	x.journal = newJournal(t, was.keys) // the log was put back as it was, and went on
	x.journal.adds(t, 6, "person_joined")
	require.NoError(t, os.Chmod(s.marks.dir, 0o500))
	wrong := lineTitled(p.overview(""), "Журнал повреждён")
	require.NotNil(t, wrong)
	require.NoError(t, os.Chmod(s.marks.dir, 0o700))
	require.NoError(t, s.marks.wrong())
	x.journal.adds(t, 20, "stop_set") // past where it was verified to: nothing is missing any more
	require.Equal(t, wrong, lineTitled(p.overview(""), "Журнал повреждён"))
	noted := func() os.FileInfo {
		t.Helper()
		info, err := os.Stat(filepath.Join(s.marks.dir, wrongName(s.marks.wrong())+"-"+s.marks.since))
		require.NoError(t, err)
		return info
	}
	once := noted()
	p.overview("")
	require.True(t, os.SameFile(once, noted()), "it is written once")

	p, _ = x.startedAgain(p)
	require.Equal(t, wrong, lineTitled(p.overview(""), "Журнал повреждён"))
}

// A mark that is there and does not open, such as a link to nothing, is told of
// as what it is.
func TestMarks_OneThatDoesNotOpen(t *testing.T) {
	t.Parallel()
	m := marks{dir: t.TempDir(), since: "pass-1"}
	require.NoError(t, m.raise(journalMark{Events: 5, TipHex: "a0"}))
	require.NoError(t, os.Symlink(filepath.Join(t.TempDir(), "gone"), filepath.Join(m.dir, "000000000099-pass-1")))
	_, err := m.newest()
	require.ErrorIs(t, err, fs.ErrNotExist)
}

// A journal that is found wrong is no proof, and that is written down. Where
// this computer does not take it, whoever runs the program in a terminal reads
// that there.
func TestTheProgramSaysThatAWrongJournalIsNotNoted(t *testing.T) {
	p, s := owns(t, startDeployment(t, false))
	mark, err := s.marks.newest()
	require.NoError(t, err)
	mark.Events += 100
	require.NoError(t, s.marks.raise(mark))
	require.NoError(t, os.Chmod(s.marks.dir, 0o500))
	_, complained, code := itself(t, "check", "--data-dir", p.app.dir)
	require.NoError(t, os.Chmod(s.marks.dir, 0o700))
	require.Equal(t, 1, code)
	require.Contains(t, complained, "vgconsole: what is wrong with the journal of "+s.pass.ServerLabel+": ")
	for range 2 {
		_, complained, code = itself(t, "check", "--data-dir", p.app.dir)
		require.Equal(t, 1, code)
		require.Empty(t, complained)
		require.Error(t, s.marks.wrong())
	}
}
