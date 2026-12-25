// Copyright (C) 2026 Serhii Nikolaichuk, Rodion Sorokin
// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"io"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// groups are the commands that have commands of their own.
var groups = map[string]func([]string, io.Writer, io.Writer) int{"audit": auditCmd, "genome": genomeCmd, "stop": stopCmd, "escrow": escrowCmd,
	"sentinel": sentinelCmd, "failover": failoverCmd, "console": consoleCmd, "tee": teeCmd}

// commandsOf are the commands a group lists when it is asked for its help.
func commandsOf(t *testing.T, group string) []string {
	t.Helper()
	var said bytes.Buffer
	require.Zero(t, groups[group]([]string{"help"}, &said, &said), group)
	var names []string
	for _, m := range regexp.MustCompile(`(?m)^  ([a-z][a-z-]+) {2,}`).FindAllStringSubmatch(said.String(), -1) {
		names = append(names, m[1])
	}
	require.NotEmpty(t, names, "%s lists no command", group)
	return names
}

// The help of a command names a flag's value by a word. Go takes for it what
// the flag's text has in back quotes first, a whole phrase as well.
func TestHelp_NamesAFlagsValueByAWord(t *testing.T) {
	for group, run := range groups {
		for _, name := range commandsOf(t, group) {
			var said bytes.Buffer
			run([]string{name, "-h"}, &said, &said)
			for _, line := range strings.Split(said.String(), "\n") {
				if strings.HasPrefix(line, "  -") {
					require.LessOrEqual(t, len(strings.Fields(line)), 2, "acpctl %s %s: %s", group, name, line)
				}
			}
		}
	}
}

// The usage text names every command main dispatches, so an operator who
// reads it finds each one. printUsage writes to the process's stdout, so
// the test lends it a pipe; it runs alone, never in parallel.
func TestPrintUsage_NamesEveryCommand(t *testing.T) {
	r, w, err := os.Pipe()
	require.NoError(t, err)
	saved := os.Stdout
	os.Stdout = w
	t.Cleanup(func() { os.Stdout = saved })

	done := make(chan struct{})
	var out bytes.Buffer
	go func() {
		defer close(done)
		_, _ = io.Copy(&out, r)
	}()
	printUsage()
	os.Stdout = saved
	require.NoError(t, w.Close())
	<-done
	require.NoError(t, r.Close())

	text := out.String()
	reference, err := os.ReadFile("../../docs/reference/cli.md")
	require.NoError(t, err)
	require.Contains(t, string(reference), text, "the reference is made of this text: make cli-reference")
	require.True(t, strings.HasPrefix(text, "acpctl — AI Continuity Platform administrative CLI\n"))
	commands := []string{"version", "help", "provision", "recover", "status", "lineage", "attest nitro"}
	for group := range groups {
		for _, name := range commandsOf(t, group) {
			commands = append(commands, group+" "+name)
		}
	}
	for _, cmd := range commands {
		require.Regexp(t, `(?m)^  `+cmd+` +\S`, text, "command %q is listed with a description", cmd)
	}
	require.True(t, strings.HasSuffix(text, "Run `acpctl <command> --help` for per-subcommand flags.\n"))
}
