// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"github.com/vault-genome/vaultgenome-core/internal/console"
	"github.com/vault-genome/vaultgenome-core/internal/shared/crypto"
)

// said is what one of the commands printed, and how it ended.
func said(command string, f *fleet, args ...string) (string, error) {
	var out strings.Builder
	err := peopleCmds[command](append([]string{"--data-dir", f.app.dir}, args...), &out)
	return out.String(), err
}

// What the program says of itself names every one of its commands.
func TestUsage_NamesEveryCommand(t *testing.T) {
	t.Parallel()
	commands := []string{"check", "version", "help"}
	for command := range peopleCmds {
		commands = append(commands, command)
	}
	for _, command := range commands {
		require.Regexp(t, `(?m)^  vgconsole `+command+`\b`, usage)
	}
	reference, err := os.ReadFile("../../docs/reference/cli.md")
	require.NoError(t, err)
	require.Contains(t, string(reference), usage, "the reference is made of this text: make cli-reference")
}

// The operator invites a person with one command, who opens the file and sees
// the fleet; sees whom the machines let in; and takes the person off again.
func TestPeople_InvitedListedAndRemoved(t *testing.T) {
	t.Parallel()
	c := newCustody(t)
	op := c.operator()
	c.does(func() { c.machines[1].codesFor = 5 * time.Hour })
	first := time.Now().Add(5 * time.Hour)
	file := filepath.Join(t.TempDir(), "olga.vgpass")
	out, err := said("invite", op, "--name", "Olga", "--out", file)
	require.NoError(t, err)
	_, until, _ := strings.Cut(strings.TrimSpace(out), "the pass of Olga (viewer), for one person and until ")
	ends, err := time.ParseInLocation("2006-01-02 15:04", until, time.Local)
	require.NoError(t, err, out)
	require.WithinDuration(t, first, ends, 2*time.Minute, "when the first of its codes ends")
	info, err := os.Stat(file)
	require.NoError(t, err)
	require.Equal(t, os.FileMode(0o600), info.Mode().Perm())
	pass, err := os.ReadFile(file)
	require.NoError(t, err)
	parsed, err := console.ParseFleetPass(pass)
	require.NoError(t, err)
	require.Equal(t, op.pass.Policy().Digest(), parsed.Policy().Digest())

	olga, err := newApp(t.TempDir())
	require.NoError(t, err)
	require.NoError(t, olga.Open(pass))
	require.Equal(t, console.FleetRunning, asks(olga.Fleet()).State)
	_, err = said("people", olga.Fleet())
	require.ErrorContains(t, err, "custodian-1 (127.0.0.1:", "a viewer sees the fleet, and not who else does")

	// One of the machines was given another name for her.
	c.does(func() { c.machines[1].people[0].Name = "Olya" })
	out, err = said("people", op)
	require.NoError(t, err)
	require.Regexp(t, `(?m)^Olga .* custodian-1, custodian-3, reserve-1$`, out)
	require.Regexp(t, `(?m)^Olya .* custodian-2$`, out)

	c.does(func() { c.machines[1].people = nil })
	out, err = said("people", op)
	require.NoError(t, err)
	lines := strings.Split(strings.TrimSpace(out), "\n")
	require.Len(t, lines, 2, out)
	require.Regexp(t, `^NAME +ROLE +SINCE +KEY +LET IN BY$`, lines[0])
	require.Regexp(t, `^Olga +viewer +\d{4}-\d\d-\d\d \d\d:\d\d +`+olga.publicKeyHex()+` +custodian-1, custodian-3, reserve-1$`, lines[1])

	out, err = said("remove", op, "--key", olga.publicKeyHex())
	require.NoError(t, err)
	require.Equal(t, "taken off at 3 of 4 machines, and unknown to the others\n", out)
	require.Equal(t, console.FleetClosed, asks(olga.Fleet()).State)
	_, err = said("remove", op, "--key", olga.publicKeyHex())
	require.EqualError(t, err, "no machine knows that key")
}

// What some of the machines did not do is said of each, and a pass that shows
// nobody the fleet is not written.
func TestPeople_AMachineThatDoesNotAnswer(t *testing.T) {
	t.Parallel()
	c := newCustody(t)
	op := c.operator()
	c.machines[0].srv.Close()
	file := filepath.Join(t.TempDir(), "olga.vgpass")
	out, err := said("invite", op, "--name", "Olga", "--role", "owner", "--out", file)
	require.ErrorContains(t, err, "the pass does not let them in at these machines; invite them again once those answer:\ncustodian-1 (127.0.0.1:")
	require.Contains(t, out, "the pass of Olga (owner)")
	pass, err := os.ReadFile(file)
	require.NoError(t, err)
	olga, err := newApp(t.TempDir())
	require.NoError(t, err)
	require.NoError(t, olga.Open(pass))
	require.Equal(t, console.FleetRunning, asks(olga.Fleet()).State)

	// She is an owner, and does as the operator does but for the stop.
	out, err = said("people", olga.Fleet())
	require.ErrorContains(t, err, "custodian-1 (127.0.0.1:")
	require.Contains(t, out, "custodian-2, custodian-3, reserve-1")
	_, err = said("remove", olga.Fleet(), "--key", olga.publicKeyHex())
	require.ErrorContains(t, err, "taken off at 3 machines, and not at these; run it again once they answer:\ncustodian-1 (127.0.0.1:")

	c.does(func() {
		c.machines[1].instead = refusing(askRemove, http.StatusServiceUnavailable, "audit_unavailable")
	})
	_, err = said("remove", op, "--key", olga.publicKeyHex())
	require.ErrorContains(t, err, "\ncustodian-2 (127.0.0.1:")
	c.does(func() {
		c.machines[1].instead = nil
		c.machines[2].instead = refusing(askInvite, http.StatusServiceUnavailable, "audit_unavailable")
	})
	other := filepath.Join(t.TempDir(), "boris.vgpass")
	_, err = said("invite", op, "--name", "Boris", "--out", other)
	require.ErrorContains(t, err, "no pass is written, as too few custodians made a code for it:\ncustodian-1 (127.0.0.1:")
	require.ErrorContains(t, err, "custodian-3 (127.0.0.1:")
	require.NoFileExists(t, other)
	asked := c.machines[1].times(askInvite)
	_, err = said("invite", op, "--name", "Boris", "--out", file)
	require.ErrorIs(t, err, os.ErrExist)
	require.Equal(t, asked, c.machines[1].times(askInvite), "no code is made that is written nowhere")
	kept, err := os.ReadFile(file)
	require.NoError(t, err)
	require.Equal(t, pass, kept)
}

// The key command prints what the policy's operator puts at the custodians;
// and a command that is not given what it needs does nothing.
func TestPeople_TheKeyAndTheUsage(t *testing.T) {
	t.Parallel()
	c := newCustody(t)
	op := c.operator()
	out, err := said("key", op)
	require.NoError(t, err)
	key, err := crypto.ParsePublicKeyFile([]byte(out))
	require.NoError(t, err)
	require.Equal(t, c.ring.Operator.Public(), key)

	file := filepath.Join(t.TempDir(), "x")
	for _, args := range [][]string{{"invite"}, {"invite", "--name", "Olga"}, {"invite", "--out", file}, {"invite", "--name", "Olga", "--role", "king", "--out", file},
		{"invite", "--name", "Olga", "--out", file, "y"}, {"remove"}, {"remove", "--key", "ab", "y"}, {"key", "--no-such"}, {"people", "--no-such"}} {
		_, err := said(args[0], op, args[1:]...)
		require.Error(t, err, args)
		require.NoFileExists(t, file)
	}
	for _, k := range c.machines {
		require.Empty(t, k.asked)
	}
	nobody, err := newApp(t.TempDir())
	require.NoError(t, err)
	for _, args := range [][]string{{"invite", "--name", "Olga", "--out", filepath.Join(t.TempDir(), "x")}, {"people"}, {"remove", "--key", "ab"}} {
		_, err := said(args[0], &fleet{app: nobody}, args[1:]...)
		require.ErrorContains(t, err, "has no pass of a fleet: open one first")
	}
}

// A command asked for its help prints it, and has not failed.
func TestMain_HelpOfACommandIsNoFailure(t *testing.T) {
	args, stderr := os.Args, os.Stderr
	defer func() { os.Args, os.Stderr = args, stderr }()
	for _, command := range []string{"key", "invite", "people", "remove"} {
		said, err := os.Create(filepath.Join(t.TempDir(), command))
		require.NoError(t, err)
		os.Args, os.Stderr = []string{"vgconsole", command, "-h"}, said
		main()
		require.NoError(t, said.Close())
		text, err := os.ReadFile(said.Name())
		require.NoError(t, err)
		require.Contains(t, string(text), "  -data-dir string", command)
		require.NotContains(t, string(text), "help requested", command)
	}
}
